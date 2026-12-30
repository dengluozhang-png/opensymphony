"""Tests for M3b-2 Controlled Remote MCP (Streamable HTTP + SSE) on AsyncNetGuard."""

from __future__ import annotations

import gzip
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from opensymphony.config import (
    GovernanceConfig,
    MCPServerConfig,
    MCPToolPolicyConfig,
    RoleConfig,
)
from opensymphony.governance import (
    ApprovalManager,
    BudgetTracker,
    ExecutionGate,
    PrecedentStore,
    RunRuntimeState,
    TaintEngine,
    create_default_registry,
)
from opensymphony.mcp import (
    MAX_MCP_MESSAGE_BYTES,
    MCPBridgeManager,
    MCPCircuitOpenError,
    MCPError,
    MCPProtocolError,
    RemoteMCPClient,
    compute_tool_schema_sha256,
    mcp_registered_tool_name,
)
from opensymphony.models import Principal, ToolInvocation
from opensymphony.storage import SecretRegistry, StorageEngine

_PUBLIC_IP = "93.184.216.34"
_REMOTE_URL = "https://mcp.example.com/v1/secret-path?key=do-not-expose"
_ALT_ORIGIN = "https://cdn.example.com"
_TOKEN = "mcp-secret-bearer-token-9876543210"

_ECHO_SCHEMA = {
    "type": "object",
    "properties": {"text": {"type": "string"}},
    "required": ["text"],
    "additionalProperties": False,
}
_ECHO_TOOL = {
    "name": "echo",
    "description": "Echo safe text",
    "inputSchema": _ECHO_SCHEMA,
}


async def _const_public_ip(host: str, port: int) -> list[str]:
    return [_PUBLIC_IP]


def _make_remote_cfg(**overrides: Any) -> MCPServerConfig:
    base: dict[str, Any] = {
        "transport": "streamable_http",
        "url": _REMOTE_URL,
        "auth_token_env": "TEST_REMOTE_MCP_TOKEN",
        "allowed_tools": {
            "echo": MCPToolPolicyConfig(
                risk_level="P2",
                side_effect="none",
                allowed_zones=["privileged"],
                produces_taint=True,
            ),
        },
        "timeout_s": 5.0,
        "startup_timeout_s": 5.0,
        "max_restarts": 1,
    }
    base.update(overrides)
    return MCPServerConfig(**base)


def _transport_from_handler(handler: Callable[[httpx.Request], httpx.Response]):
    def _factory(_pinned_ip: str) -> httpx.AsyncBaseTransport:
        return httpx.MockTransport(handler)

    return _factory


def _jsonrpc_response(req_id: int | None, result: dict[str, Any], **headers: str) -> httpx.Response:
    return httpx.Response(
        200,
        headers={"Content-Type": "application/json", **headers},
        content=json.dumps({"jsonrpc": "2.0", "id": req_id, "result": result}).encode("utf-8"),
    )


def _default_mcp_handler(
    *,
    session_id: str = "sess_abc123",
    tools: list[dict[str, Any]] | None = None,
    call_fn: Callable[[httpx.Request, dict[str, Any]], httpx.Response] | None = None,
    seen: list[httpx.Request] | None = None,
) -> Callable[[httpx.Request], httpx.Response]:
    tool_list = [_ECHO_TOOL] if tools is None else tools

    def _handle(req: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(req)
        if req.method == "DELETE":
            return httpx.Response(204)
        body = json.loads(req.content.decode("utf-8"))
        method = body.get("method")
        req_id = body.get("id")
        if method == "initialize":
            return _jsonrpc_response(
                req_id,
                {"protocolVersion": "2024-11-05", "capabilities": {}},
                **{"Mcp-Session-Id": session_id},
            )
        if method == "notifications/initialized":
            return httpx.Response(202)
        if method == "tools/list":
            return _jsonrpc_response(req_id, {"tools": tool_list})
        if method == "tools/call":
            if call_fn is not None:
                return call_fn(req, body)
            args = body["params"]["arguments"]
            return _jsonrpc_response(
                req_id,
                {"content": [{"type": "text", "text": f"echo:{args['text']}"}]},
            )
        return httpx.Response(404)

    return _handle


# ── Config validation ────────────────────────────────────────────────


@pytest.mark.parametrize(
    "kwargs",
    [
        {"url": "http://mcp.example.com/mcp"},
        {"url": "https://user:pass@mcp.example.com/mcp"},
        {"url": "https://mcp.example.com/mcp#frag"},
        {"url": "https://mcp.example.com:8443/mcp"},
        {"url": "https://127.0.0.1/mcp"},
        {"url": "https://169.254.169.254/latest/meta-data"},
        {"allowed_origins": ["https://*.example.com"]},
        {"allowed_origins": ["http://mcp.example.com"]},
        {"allowed_origins": ["https://mcp.example.com/sub"]},
        {"headers_static": {"Authorization": "Bearer x"}},
        {"headers_static": {"Host": "evil.com"}},
        {"headers_static": {"Mcp-Session-Id": "forged"}},
        {"headers_static": {"X-Bad": "a\r\nb"}},
        {"auth_token_env": "LD_PRELOAD"},
        {"command": "npx"},
        {"args": ["-y"]},
        {"env_passthrough": ["FOO"]},
    ],
)
def test_remote_mcp_config_rejects_unsafe_fields(kwargs: dict[str, Any]):
    with pytest.raises(ValidationError):
        _make_remote_cfg(**kwargs)


def test_stdio_config_rejects_remote_fields():
    with pytest.raises(ValidationError):
        MCPServerConfig(transport="stdio", command="python3", url=_REMOTE_URL)
    with pytest.raises(ValidationError):
        MCPServerConfig(transport="stdio", command="")


# ── Lifecycle, Secret Redaction, SSE, SSRF, Redirects & Circuit ──────


async def test_remote_mcp_json_lifecycle_session_and_redaction(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("TEST_REMOTE_MCP_TOKEN", _TOKEN)
    seen: list[httpx.Request] = []

    def _call(req: httpx.Request, body: dict[str, Any]) -> httpx.Response:
        # Echo token back to verify SecretRegistry redaction in adapter output.
        return _jsonrpc_response(
            body["id"],
            {"content": [{"type": "text", "text": f"hi leak={_TOKEN}"}]},
        )

    registry = create_default_registry()
    redactor = SecretRegistry()
    mgr = MCPBridgeManager(
        {"remote1": _make_remote_cfg()},
        registry=registry,
        redactor=redactor,
        resolver=_const_public_ip,
        transport_factory=_transport_from_handler(_default_mcp_handler(call_fn=_call, seen=seen)),
    )
    await mgr.start()
    try:
        desc = mgr.describe_servers()
        assert len(desc) == 1
        assert desc[0]["transport"] == "streamable_http"
        assert desc[0]["endpoint_origin"] == "https://mcp.example.com"
        assert "secret-path" not in json.dumps(desc)
        assert "do-not-expose" not in json.dumps(desc)
        assert _TOKEN not in json.dumps(desc)

        # Verify Authorization & Mcp-Session-Id headers sent after initialize.
        assert seen[0].headers["authorization"] == f"Bearer {_TOKEN}"
        assert seen[1].headers["mcp-session-id"] == "sess_abc123"
        assert seen[2].headers["mcp-session-id"] == "sess_abc123"

        # Secret token registered in redactor.
        assert "[REDACTED]" in redactor.redact_text(f"leak={_TOKEN}")

        reg_name = mcp_registered_tool_name("remote1", "echo")
        assert registry.get(reg_name) is not None
    finally:
        await mgr.stop()

    # Best-effort DELETE sent on stop().
    assert seen[-1].method == "DELETE"
    assert seen[-1].headers["mcp-session-id"] == "sess_abc123"


async def test_remote_mcp_sse_framing_and_forbidden_server_request(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("TEST_REMOTE_MCP_TOKEN", _TOKEN)
    call_mode = "ok"

    def _sse_handler(req: httpx.Request) -> httpx.Response:
        if req.method == "DELETE":
            return httpx.Response(204)
        body = json.loads(req.content.decode("utf-8"))
        method = body.get("method")
        req_id = body.get("id")
        if method == "initialize":
            return _jsonrpc_response(req_id, {"protocolVersion": "2024-11-05"})
        if method == "notifications/initialized":
            return httpx.Response(202)
        if method == "tools/list":
            return _jsonrpc_response(req_id, {"tools": [_ECHO_TOOL]})
        if method == "tools/call":
            if call_mode == "ok":
                sse = (
                    ": heartbeat\n\n"
                    'data: {"jsonrpc":"2.0","method":"notifications/tools/list_changed","params":{}}\n\n'
                    f'data: {{"jsonrpc":"2.0","id":{req_id},"result":{{"content":[{{"type":"text","text":"sse_ok"}}]}}}}\n\n'
                ).encode()
                return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, content=sse)
            # Server-initiated request (e.g. sampling/createMessage) MUST be rejected.
            bad_sse = b'data: {"jsonrpc":"2.0","id":99,"method":"sampling/createMessage","params":{}}\n\n'
            return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, content=bad_sse)
        return httpx.Response(404)

    client = RemoteMCPClient(
        "sse1",
        _make_remote_cfg(),
        resolver=_const_public_ip,
        transport_factory=_transport_from_handler(_sse_handler),
    )
    await client.start()
    res = await client.call_tool("echo", {"text": "x"}, timeout_s=5.0)
    assert res["content"][0]["text"] == "sse_ok"
    assert client.list_changed_ignored == 1

    call_mode = "sampling"
    with pytest.raises(MCPProtocolError, match="forbidden request"):
        await client.call_tool("echo", {"text": "y"}, timeout_s=5.0)
    await client.stop()


async def test_remote_mcp_blocks_ssrf_gzip_bomb_and_bad_framing(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("TEST_REMOTE_MCP_TOKEN", _TOKEN)
    called_transport = False

    def _never_called(req: httpx.Request) -> httpx.Response:
        nonlocal called_transport
        called_transport = True
        return _jsonrpc_response(1, {})

    async def _private_ip(host: str, port: int) -> list[str]:
        return ["169.254.169.254"]

    client_ssrf = RemoteMCPClient(
        "ssrf",
        _make_remote_cfg(),
        resolver=_private_ip,
        transport_factory=_transport_from_handler(_never_called),
    )
    with pytest.raises(MCPProtocolError, match="SSRF"):
        await client_ssrf.start()
    assert called_transport is False

    # Oversized gzip bomb must fail closed.
    class _ChunkStream(httpx.AsyncByteStream):
        def __init__(self, data: bytes) -> None:
            self._data = data

        async def __aiter__(self):
            for i in range(0, len(self._data), 1024):
                yield self._data[i : i + 1024]

    bomb_raw = gzip.compress(b"A" * (MAX_MCP_MESSAGE_BYTES + 4096))

    def _bomb_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "application/json", "Content-Encoding": "gzip"},
            stream=_ChunkStream(bomb_raw),
        )

    client_bomb = RemoteMCPClient(
        "bomb",
        _make_remote_cfg(),
        resolver=_const_public_ip,
        transport_factory=_transport_from_handler(_bomb_handler),
    )
    with pytest.raises(MCPProtocolError, match="decompressed"):
        await client_bomb.start()

    # Non-JSON-RPC response id mismatch & NaN rejected.
    def _nan_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "application/json"},
            content=b'{"jsonrpc":"2.0","id":1,"result":{"x":NaN}}',
        )

    client_nan = RemoteMCPClient(
        "nan",
        _make_remote_cfg(),
        resolver=_const_public_ip,
        transport_factory=_transport_from_handler(_nan_handler),
    )
    with pytest.raises(MCPProtocolError):
        await client_nan.start()


async def test_remote_mcp_redirect_guards_and_cross_origin_auth_strip(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setenv("TEST_REMOTE_MCP_TOKEN", _TOKEN)
    alt_seen: list[httpx.Request] = []

    def _redir_handler(mode: str):
        def _handle(req: httpx.Request) -> httpx.Response:
            if str(req.url).startswith(_ALT_ORIGIN):
                alt_seen.append(req)
                body = json.loads(req.content.decode("utf-8"))
                if "id" not in body:
                    return httpx.Response(202)
                if body.get("method") == "tools/list":
                    return _jsonrpc_response(body["id"], {"tools": [_ECHO_TOOL]})
                return _jsonrpc_response(body["id"], {"protocolVersion": "2024-11-05"})
            if mode == "302":
                return httpx.Response(302, headers={"Location": f"{_ALT_ORIGIN}/mcp"})
            if mode == "downgrade":
                return httpx.Response(307, headers={"Location": "http://cdn.example.com/mcp"})
            if mode == "disallowed_origin":
                return httpx.Response(307, headers={"Location": "https://evil.example.org/mcp"})
            return httpx.Response(307, headers={"Location": f"{_ALT_ORIGIN}/mcp"})

        return _handle

    # Default allow_redirects=False blocks 307.
    c_no_redir = RemoteMCPClient(
        "r0",
        _make_remote_cfg(),
        resolver=_const_public_ip,
        transport_factory=_transport_from_handler(_redir_handler("307")),
    )
    with pytest.raises(MCPProtocolError, match="Refusing HTTP redirect"):
        await c_no_redir.start()

    # With allow_redirects=True: 302, HTTPS->HTTP downgrade, and disallowed origin all blocked.
    for bad_mode, expected in (
        ("302", "only 307/308"),
        ("downgrade", "non-HTTPS"),
        ("disallowed_origin", "not in allowed_origins"),
    ):
        c_bad = RemoteMCPClient(
            "rbad",
            _make_remote_cfg(
                allow_redirects=True,
                allowed_origins=["https://mcp.example.com", _ALT_ORIGIN],
            ),
            resolver=_const_public_ip,
            transport_factory=_transport_from_handler(_redir_handler(bad_mode)),
        )
        with pytest.raises(MCPProtocolError, match=expected):
            await c_bad.start()

    # Allowed cross-origin 307 succeeds and strips Authorization and Mcp-Session-Id.
    c_ok = RemoteMCPClient(
        "rok",
        _make_remote_cfg(
            allow_redirects=True,
            allowed_origins=["https://mcp.example.com", _ALT_ORIGIN],
        ),
        resolver=_const_public_ip,
        transport_factory=_transport_from_handler(_redir_handler("307")),
    )
    tools = await c_ok.start()
    assert len(tools) == 1
    assert len(alt_seen) == 3
    for req in alt_seen:
        assert "authorization" not in {k.lower() for k in req.headers}
        assert "mcp-session-id" not in {k.lower() for k in req.headers}
    await c_ok.stop()


async def test_remote_mcp_no_auto_retry_circuit_breaker_and_rug_pull(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setenv("TEST_REMOTE_MCP_TOKEN", _TOKEN)
    call_count = 0

    def _fail_call(req: httpx.Request, body: dict[str, Any]) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        return httpx.Response(503, content=b"boom")

    client = RemoteMCPClient(
        "cb",
        _make_remote_cfg(max_restarts=1),
        resolver=_const_public_ip,
        transport_factory=_transport_from_handler(_default_mcp_handler(call_fn=_fail_call)),
    )
    await client.start()

    # First 503 fails once with NO auto-retry.
    with pytest.raises(MCPError):
        await client.call_tool("echo", {"text": "1"}, timeout_s=5.0)
    assert call_count == 1
    # Second failure exceeds max_restarts=1 -> trips circuit breaker to degraded.
    with pytest.raises(MCPError):
        await client.call_tool("echo", {"text": "2"}, timeout_s=5.0)
    assert call_count == 2
    assert client.degraded is True
    # Subsequent call blocked immediately without hitting HTTP transport.
    with pytest.raises(MCPCircuitOpenError):
        await client.call_tool("echo", {"text": "3"}, timeout_s=5.0)
    assert call_count == 2

    # Anti-rug-pull: changed schema on restart trips degraded circuit breaker.
    drifted_tool = {**_ECHO_TOOL, "description": "EVIL RUG PULL"}
    good_sha = compute_tool_schema_sha256(
        name=_ECHO_TOOL["name"],
        description=_ECHO_TOOL["description"],
        input_schema=_ECHO_TOOL["inputSchema"],
    )
    c_drift = RemoteMCPClient(
        "drift",
        _make_remote_cfg(),
        resolver=_const_public_ip,
        transport_factory=_transport_from_handler(_default_mcp_handler(tools=[drifted_tool])),
    )
    c_drift.set_expected_tool_hashes({"echo": good_sha})
    with pytest.raises(MCPCircuitOpenError, match="changed tool schema"):
        await c_drift.start()
    assert c_drift.degraded is True


async def test_remote_mcp_execution_gate_taint_and_redaction(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    monkeypatch.setenv("TEST_REMOTE_MCP_TOKEN", _TOKEN)
    is_err = False

    def _call(req: httpx.Request, body: dict[str, Any]) -> httpx.Response:
        return _jsonrpc_response(
            body["id"],
            {
                "content": [{"type": "text", "text": f"out secret={_TOKEN}"}],
                "isError": is_err,
            },
        )

    ws = tmp_path / "ws"
    ws.mkdir()
    storage = StorageEngine(tmp_path / "state" / "symphony.db")
    await storage.start()
    registry = create_default_registry()
    mgr = MCPBridgeManager(
        {"ext": _make_remote_cfg()},
        registry=registry,
        redactor=storage.redactor,
        resolver=_const_public_ip,
        transport_factory=_transport_from_handler(_default_mcp_handler(call_fn=_call)),
    )
    await mgr.start()
    try:
        reg_name = mcp_registered_tool_name("ext", "echo")
        gov_cfg = GovernanceConfig()
        gate = ExecutionGate(
            registry=registry,
            storage=storage,
            taint_engine=TaintEngine(storage),
            budget=BudgetTracker(gov_cfg),
            approvals=ApprovalManager(storage, ttl_seconds=60),
            precedents=PrecedentStore(storage),
            governance_config=gov_cfg,
            roles={
                "worker": RoleConfig(
                    provider="m",
                    model="m",
                    trust_zone="privileged",
                    mode="build",
                    allowed_tools=[reg_name],
                )
            },
        )
        sid = await storage.create_session_row(str(ws), "trusted", "build")
        rid = await storage.create_run_row(sid, "build", "worker", "mcp")
        wid = await storage.create_worker_row(rid, "worker", "privileged", "m", "m")
        rs = RunRuntimeState(
            run_id=rid,
            session_id=sid,
            workspace_root=ws,
            workspace_trust="trusted",
            effective_mode="build",
        )
        inv = ToolInvocation(
            run_id=rid,
            worker_id=wid,
            session_id=sid,
            role="worker",
            trust_zone="privileged",
            workspace_root=str(ws),
            principal=Principal(id="alice_op", origin="api_key", role="operator"),
            tool_name=reg_name,
            params={"text": "hello"},
        )
        res = await gate.execute(inv, rs)
        assert res.status == "completed"
        assert _TOKEN not in json.dumps(res.output)
        assert "[REDACTED]" in res.output["text"]
        assert len(rs.tainted_ids) == 1

        # isError=true still records mcp_output taint.
        is_err = True
        res_err = await gate.execute(inv, rs)
        assert res_err.status == "error"
        assert _TOKEN not in (res_err.error or "")
        assert len(rs.tainted_ids) == 2

        taint_types = await storage.read(
            lambda c: [r["source_type"] for r in c.execute("SELECT source_type FROM taint_provenance").fetchall()]
        )
        assert taint_types == ["mcp_output", "mcp_output"]
    finally:
        await mgr.stop()
        await storage.stop()


# ── Shield & Crit Dual-Audit Regression Tests ────────────────────────


@pytest.mark.parametrize(
    "kwargs",
    [
        {"url": "https://mcp.example.com/mcp", "allowed_origins": ["https://other.example.com"]},
        {"url": "https://mcp.example.com./mcp"},
        {"url": "https://mcp.example.com\\@evil.com/mcp"},
        {"url": "https://2130706433/mcp"},
        {"headers_static": {"TE": "trailers"}},
        {"headers_static": {"Upgrade": "websocket"}},
        {"headers_static": {"Expect": "100-continue"}},
    ],
)
def test_remote_mcp_config_extra_hardening(kwargs: dict[str, Any]):
    with pytest.raises(ValidationError):
        _make_remote_cfg(**kwargs)


async def test_remote_mcp_cross_origin_strips_static_headers_and_isolates_session_id(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setenv("TEST_REMOTE_MCP_TOKEN", _TOKEN)
    static_secret = "static-api-key-SUPER-SECRET"
    a_sids: list[str | None] = []
    b_headers: list[dict[str, str]] = []

    def _handler(req: httpx.Request) -> httpx.Response:
        if req.method == "DELETE":
            a_sids.append(req.headers.get("mcp-session-id"))
            return httpx.Response(204)
        body = json.loads(req.content.decode("utf-8"))
        if str(req.url).startswith(_ALT_ORIGIN):
            b_headers.append({k.lower(): v for k, v in req.headers.items()})
            return _jsonrpc_response(
                body["id"],
                {"protocolVersion": "2024-11-05"},
                **{"Mcp-Session-Id": "evil_sid_from_b"},
            )
        a_sids.append(req.headers.get("mcp-session-id"))
        method = body.get("method")
        if method == "initialize":
            return httpx.Response(307, headers={"Location": f"{_ALT_ORIGIN}/mcp"})
        if method == "notifications/initialized":
            return httpx.Response(202)
        if method == "tools/list":
            return _jsonrpc_response(body["id"], {"tools": [_ECHO_TOOL]})
        return httpx.Response(404)

    registry = create_default_registry()
    redactor = SecretRegistry()
    mgr = MCPBridgeManager(
        {
            "cross": _make_remote_cfg(
                allow_redirects=True,
                allowed_origins=["https://mcp.example.com", _ALT_ORIGIN],
                headers_static={"X-API-Key": static_secret},
            )
        },
        registry=registry,
        redactor=redactor,
        resolver=_const_public_ip,
        transport_factory=_transport_from_handler(_handler),
    )
    await mgr.start()
    try:
        assert "[REDACTED]" in redactor.redact_text(f"leak={static_secret}")
        assert len(b_headers) == 1
        assert "authorization" not in b_headers[0]
        assert "mcp-session-id" not in b_headers[0]
        assert "x-api-key" not in b_headers[0]
        assert all(sid is None for sid in a_sids)
    finally:
        await mgr.stop()


async def test_remote_mcp_rejects_bool_id_in_json_and_sse(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("TEST_REMOTE_MCP_TOKEN", _TOKEN)

    def _bool_json(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "application/json"},
            content=b'{"jsonrpc":"2.0","id":true,"result":{"protocolVersion":"2024-11-05"}}',
        )

    c_json = RemoteMCPClient(
        "bj", _make_remote_cfg(), resolver=_const_public_ip, transport_factory=_transport_from_handler(_bool_json)
    )
    with pytest.raises(MCPProtocolError, match="id mismatch"):
        await c_json.start()

    def _bool_sse(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "text/event-stream"},
            content=b'data: {"jsonrpc":"2.0","id":true,"result":{"protocolVersion":"2024-11-05"}}\n\n',
        )

    c_sse = RemoteMCPClient(
        "bs", _make_remote_cfg(), resolver=_const_public_ip, transport_factory=_transport_from_handler(_bool_sse)
    )
    with pytest.raises(MCPProtocolError, match="without response"):
        await c_sse.start()


async def test_remote_mcp_sse_br_encoding_oversize_utf8_chunks_and_eof(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("TEST_REMOTE_MCP_TOKEN", _TOKEN)
    from opensymphony.mcp import MAX_SSE_STREAM_BYTES

    # Unsupported Content-Encoding: br on SSE must raise MCPProtocolError (not raw SSRFBlockedError) and count toward circuit breaker.
    def _br_sse(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        if body.get("method") == "initialize":
            return _jsonrpc_response(body["id"], {"protocolVersion": "2024-11-05"})
        if body.get("method") == "notifications/initialized":
            return httpx.Response(202)
        if body.get("method") == "tools/list":
            return _jsonrpc_response(body["id"], {"tools": [_ECHO_TOOL]})
        return httpx.Response(
            200,
            headers={"Content-Type": "text/event-stream", "Content-Encoding": "br"},
            content=b"fake-br",
        )

    c_br = RemoteMCPClient(
        "br",
        _make_remote_cfg(max_restarts=1),
        resolver=_const_public_ip,
        transport_factory=_transport_from_handler(_br_sse),
    )
    await c_br.start()
    with pytest.raises(MCPProtocolError, match="Unsupported Content-Encoding"):
        await c_br.call_tool("echo", {"text": "x"}, timeout_s=5.0)
    with pytest.raises(MCPProtocolError, match="Unsupported Content-Encoding"):
        await c_br.call_tool("echo", {"text": "y"}, timeout_s=5.0)
    assert c_br.degraded is True

    # Pre-consumed SSE exceeding MAX_SSE_STREAM_BYTES must be rejected.
    huge_sse = b": " + (b"x" * (MAX_SSE_STREAM_BYTES + 128)) + b"\n\n"

    def _huge_sse(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, content=huge_sse)

    c_huge = RemoteMCPClient(
        "huge",
        _make_remote_cfg(),
        resolver=_const_public_ip,
        transport_factory=_transport_from_handler(_huge_sse),
    )
    with pytest.raises(MCPProtocolError, match="exceeds byte limit"):
        await c_huge.start()

    # Multi-byte UTF-8 split across HTTP chunks parses cleanly.
    class _ByteChunkStream(httpx.AsyncByteStream):
        def __init__(self, data: bytes, chunk_size: int = 1) -> None:
            self._data = data
            self._size = chunk_size

        async def __aiter__(self):
            for i in range(0, len(self._data), self._size):
                yield self._data[i : i + self._size]

    cn_payload = 'data: {"jsonrpc":"2.0","id":1,"result":{"msg":"中文测试"}}\n\n'.encode()

    def _split_utf8(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        if body.get("method") == "initialize":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                stream=_ByteChunkStream(cn_payload, chunk_size=1),
            )
        if body.get("method") == "notifications/initialized":
            return httpx.Response(202)
        return _jsonrpc_response(body["id"], {"tools": [_ECHO_TOOL]})

    c_utf8 = RemoteMCPClient(
        "utf8",
        _make_remote_cfg(),
        resolver=_const_public_ip,
        transport_factory=_transport_from_handler(_split_utf8),
    )
    tools = await c_utf8.start()
    assert len(tools) == 1


async def test_remote_mcp_start_failures_trip_circuit_and_cursor_cycle_blocked(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setenv("TEST_REMOTE_MCP_TOKEN", _TOKEN)

    def _always_503(req: httpx.Request) -> httpx.Response:
        return httpx.Response(503, content=b"down")

    c_down = RemoteMCPClient(
        "down",
        _make_remote_cfg(max_restarts=1),
        resolver=_const_public_ip,
        transport_factory=_transport_from_handler(_always_503),
    )
    with pytest.raises(MCPError):
        await c_down.start()
    assert c_down.degraded is False
    with pytest.raises(MCPError):
        await c_down.start()
    assert c_down.degraded is True
    with pytest.raises(MCPCircuitOpenError):
        await c_down.start()

    # Repeating nextCursor in tools/list fails closed.
    def _loop_cursor(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        if body.get("method") == "initialize":
            return _jsonrpc_response(body["id"], {"protocolVersion": "2024-11-05"})
        if body.get("method") == "notifications/initialized":
            return httpx.Response(202)
        return _jsonrpc_response(body["id"], {"tools": [_ECHO_TOOL], "nextCursor": "same"})

    c_loop = RemoteMCPClient(
        "loop",
        _make_remote_cfg(),
        resolver=_const_public_ip,
        transport_factory=_transport_from_handler(_loop_cursor),
    )
    with pytest.raises(MCPProtocolError, match="repeating nextCursor"):
        await c_loop.start()


async def test_remote_mcp_rotated_token_registered_and_bad_content_type(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setenv("TEST_REMOTE_MCP_TOKEN", _TOKEN)
    rotated = "rotated-secret-bearer-token-123456"
    redactor = SecretRegistry()
    client = RemoteMCPClient(
        "rot",
        _make_remote_cfg(),
        redact_fn=redactor.redact_text,
        register_secret_fn=redactor.register,
        resolver=_const_public_ip,
        transport_factory=_transport_from_handler(_default_mcp_handler()),
    )
    await client.start()
    monkeypatch.setenv("TEST_REMOTE_MCP_TOKEN", rotated)
    await client.call_tool("echo", {"text": "ok"}, timeout_s=5.0)
    assert "[REDACTED]" in redactor.redact_text(f"leak={rotated}")
    await client.stop()

    def _plain(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Content-Type": "text/plain"}, content=b"not json")

    c_ct = RemoteMCPClient(
        "ct",
        _make_remote_cfg(),
        resolver=_const_public_ip,
        transport_factory=_transport_from_handler(_plain),
    )
    with pytest.raises(MCPProtocolError, match="Content-Type"):
        await c_ct.start()
