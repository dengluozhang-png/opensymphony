"""Controlled remote MCP client (Streamable HTTP + SSE) built on AsyncNetGuard IP pinning."""

from __future__ import annotations

import asyncio
import json
import os
import time
from collections import deque
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from ..config import MCPServerConfig
from ..tools.net_guard import (
    MAX_REDIRECTS,
    SSRFBlockedError,
    _decompress_chunk,  # internal transport helper reused intentionally
    _make_decompressor,  # internal transport helper reused intentionally
    _PinnedPoolTransport,  # internal transport helper reused intentionally
    resolve_and_validate_host,
    validate_ip_is_public_unicast,
    validate_url,
)
from .schema_validator import MCPValidationError, compute_tool_schema_sha256
from .stdio_client import (
    CIRCUIT_WINDOW_S,
    MAX_MCP_MESSAGE_BYTES,
    MAX_TOOLS_LIST_COUNT,
    MAX_TOOLS_LIST_PAGES,
    MCP_PROTOCOL_VERSION,
    MCPCircuitOpenError,
    MCPError,
    MCPProtocolError,
    MCPServerState,
    MCPTimeoutError,
    _reject_json_constant,
)

MAX_SSE_EVENTS_PER_CALL = 256
MAX_SSE_STREAM_BYTES = MAX_MCP_MESSAGE_BYTES * 4
MAX_SESSION_ID_BYTES = 256
_DELETE_SESSION_TIMEOUT_S = 2.0
_SAFE_CROSS_ORIGIN_MCP_HEADERS = frozenset({"accept", "accept-encoding", "content-type"})


def _origin_of_url(url: str) -> str:
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = parsed.port
    default_port = 443 if scheme == "https" else 80
    if port is not None and port != default_port:
        return f"{scheme}://{host}:{port}"
    return f"{scheme}://{host}"


def _valid_session_id(raw: str | None) -> str | None:
    if not raw:
        return None
    s = raw.strip()
    if not s or len(s.encode("utf-8")) > MAX_SESSION_ID_BYTES:
        return None
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in s):
        return None
    return s


def _id_matches(raw_id: Any, req_id: int) -> bool:
    """Strict JSON-RPC integer id match (rejects Python bool True == 1 / False == 0)."""
    return isinstance(raw_id, int) and not isinstance(raw_id, bool) and raw_id == req_id


def _parse_json_rpc_object(raw_bytes: bytes) -> dict[str, Any]:
    if len(raw_bytes) > MAX_MCP_MESSAGE_BYTES:
        raise MCPProtocolError("Remote MCP JSON-RPC payload exceeds byte limit")
    try:
        text = raw_bytes.decode("utf-8")
        obj = json.loads(text, parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
        raise MCPProtocolError(f"Invalid JSON-RPC payload from remote MCP: {exc}") from exc
    if not isinstance(obj, dict) or obj.get("jsonrpc") != "2.0":
        raise MCPProtocolError("Remote MCP response is not a valid JSON-RPC 2.0 object")
    return obj


class RemoteMCPClient:
    """Hardened Streamable HTTP / SSE MCP client enforcing SSRF pinning and fail-closed framing.

    Security invariants:
    - Strictly enforces ``https://`` (no HTTP downgrade) and explicit ``allowed_origins``.
    - Re-resolves DNS and pins every TCP connection to a validated public unicast IP.
    - Rejects redirects by default (``allow_redirects=False``); if enabled, allows only 307/308
      HTTPS redirects inside ``allowed_origins`` and keeps only safe headers cross-origin.
    - Adopts ``Mcp-Session-Id`` strictly from the primary ``endpoint_origin``.
    - Bounds wire and decompressed bytes for both JSON and SSE streams (including ``flush()``).
    - Rejects server-initiated JSON-RPC requests (e.g. ``sampling/createMessage``).
    - Never auto-retries a sent ``tools/call`` request on timeout, 5xx, or transport error.
    - Enforces ``schema_sha256`` verification, cursor cycle detection, and circuit breaker.
    """

    def __init__(
        self,
        server_id: str,
        config: MCPServerConfig,
        *,
        redact_fn: Callable[[str], str] | None = None,
        register_secret_fn: Callable[[str], None] | None = None,
        resolver: Callable[[str, int], Awaitable[list[str]]] | None = None,
        transport_factory: Callable[[str], httpx.AsyncBaseTransport] | None = None,
    ) -> None:
        if config.transport != "streamable_http" or not config.url:
            raise MCPError(f"RemoteMCPClient requires streamable_http config with url for {server_id!r}")
        self.server_id = server_id
        self.config = config
        self._url = config.url
        self._endpoint_origin = _origin_of_url(config.url)
        self._allowed_origins = (
            frozenset(config.allowed_origins)
            if config.allowed_origins
            else frozenset({self._endpoint_origin})
        )
        if self._endpoint_origin not in self._allowed_origins:
            raise MCPError(
                f"Remote MCP server {server_id!r} url origin {self._endpoint_origin!r} "
                "is not in allowed_origins"
            )
        self._redact_fn = redact_fn
        self._register_secret_fn = register_secret_fn
        self._resolver = resolver or resolve_and_validate_host
        self._transport_factory = transport_factory or (
            lambda ip: _PinnedPoolTransport(ip, verify=True)
        )

        self._lifecycle_lock = asyncio.Lock()
        self._in_flight_sem = asyncio.Semaphore(config.max_in_flight)
        self._next_id = 0
        self._session_id: str | None = None
        self._failure_timestamps: deque[float] = deque()
        self._state: MCPServerState = "stopped"
        self._last_error = ""
        self._list_changed_ignored = 0
        self._server_requests_rejected = 0
        self._expected_tool_hashes: dict[str, str] = {}

    @property
    def endpoint_origin(self) -> str:
        return self._endpoint_origin

    @property
    def state(self) -> MCPServerState:
        return self._state

    @property
    def degraded(self) -> bool:
        return self._state == "degraded"

    @property
    def last_error(self) -> str:
        return self._last_error

    @property
    def list_changed_ignored(self) -> int:
        return self._list_changed_ignored

    def set_expected_tool_hashes(self, hashes: dict[str, str]) -> None:
        self._expected_tool_hashes = dict(hashes)

    def _safe_error(self, text: str) -> str:
        out = self._redact_fn(text) if self._redact_fn is not None else text
        return out[:300]

    def _record_failure(self, reason: str) -> None:
        now = time.monotonic()
        cutoff = now - CIRCUIT_WINDOW_S
        while self._failure_timestamps and self._failure_timestamps[0] < cutoff:
            self._failure_timestamps.popleft()
        self._failure_timestamps.append(now)
        self._last_error = self._safe_error(reason)
        if len(self._failure_timestamps) > self.config.max_restarts:
            self._state = "degraded"

    def _build_headers(self, *, accept: str) -> dict[str, str]:
        headers: dict[str, str] = {
            "Accept": accept,
            "Accept-Encoding": "gzip, deflate, identity",
            "Content-Type": "application/json",
        }
        for k, v in self.config.headers_static.items():
            headers[k] = v
        if self.config.auth_token_env:
            token = os.environ.get(self.config.auth_token_env, "")
            if not token:
                raise MCPError(
                    f"Missing environment variable {self.config.auth_token_env!r} "
                    f"for remote MCP server {self.server_id!r}"
                )
            if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in token):
                raise MCPError(
                    f"Auth token for remote MCP server {self.server_id!r} contains whitespace or control characters"
                )
            if self._register_secret_fn is not None:
                self._register_secret_fn(token)
            headers["Authorization"] = f"Bearer {token}"
        if self._session_id is not None:
            headers["Mcp-Session-Id"] = self._session_id
        return headers

    def _validate_target(self, url: str) -> tuple[str, str, int, str]:
        try:
            scheme, host, port = validate_url(url)
        except SSRFBlockedError as exc:
            raise MCPProtocolError(f"Blocked remote MCP URL: {exc}") from exc
        if scheme != "https":
            raise MCPProtocolError(f"Refusing non-HTTPS remote MCP URL: {scheme!r}")
        origin = _origin_of_url(url)
        if origin not in self._allowed_origins:
            raise MCPProtocolError(f"Remote MCP origin {origin!r} is not in allowed_origins")
        return scheme, host, port, origin

    async def _resolve_pinned_ip(self, host: str, port: int, remaining: float) -> str:
        try:
            ips = await asyncio.wait_for(self._resolver(host, port), timeout=max(0.05, remaining))
            if not ips:
                raise SSRFBlockedError(f"DNS returned no addresses for {host!r}")
            for ip in ips:
                validate_ip_is_public_unicast(ip)
            return ips[0]
        except TimeoutError as exc:
            raise MCPTimeoutError(
                f"DNS resolution timed out for remote MCP server {self.server_id!r}"
            ) from exc
        except SSRFBlockedError as exc:
            raise MCPProtocolError(f"SSRF check blocked remote MCP host: {exc}") from exc

    async def _read_bounded_body(
        self, resp: httpx.Response, *, deadline: float
    ) -> bytes:
        encoding, decompressor = _make_decompressor(resp.headers.get("content-encoding", ""))
        wire_total = 0
        dec_total = 0
        chunks: list[bytes] = []
        if resp.is_stream_consumed:
            if encoding != "identity":
                raise MCPProtocolError(
                    "Refusing pre-consumed encoded remote MCP response stream"
                )
            body = resp.content
            if len(body) > MAX_MCP_MESSAGE_BYTES:
                raise MCPProtocolError("Remote MCP response exceeds byte limit")
            return body
        first_chunk = True
        async for raw_chunk in resp.aiter_raw():
            if time.monotonic() > deadline:
                raise MCPTimeoutError(f"Remote MCP response timed out on {self.server_id!r}")
            wire_total += len(raw_chunk)
            if wire_total > MAX_MCP_MESSAGE_BYTES:
                raise MCPProtocolError("Remote MCP wire response exceeds byte limit")
            if decompressor is not None:
                rem = MAX_MCP_MESSAGE_BYTES - dec_total + 1
                inflated, decompressor = _decompress_chunk(
                    raw_chunk, encoding, decompressor, rem, is_first_chunk=first_chunk
                )
                first_chunk = False
                dec_total += len(inflated)
                if dec_total > MAX_MCP_MESSAGE_BYTES or decompressor.unconsumed_tail:
                    raise MCPProtocolError("Remote MCP decompressed response exceeds byte limit")
                chunks.append(inflated)
            else:
                dec_total += len(raw_chunk)
                if dec_total > MAX_MCP_MESSAGE_BYTES:
                    raise MCPProtocolError("Remote MCP response exceeds byte limit")
                chunks.append(raw_chunk)
        if decompressor is not None:
            tail = decompressor.flush()
            dec_total += len(tail)
            if dec_total > MAX_MCP_MESSAGE_BYTES:
                raise MCPProtocolError("Remote MCP decompressed response exceeds byte limit")
            if tail:
                chunks.append(tail)
        return b"".join(chunks)

    async def _read_sse_for_id(
        self, resp: httpx.Response, *, req_id: int, deadline: float
    ) -> dict[str, Any]:
        wire_total = 0
        dec_total = 0
        line_buf = bytearray()
        data_lines: list[bytes] = []
        event_count = 0
        first_chunk = True

        def _dispatch_event() -> dict[str, Any] | None:
            nonlocal event_count
            if not data_lines:
                return None
            payload = b"\n".join(data_lines)
            data_lines.clear()
            if not payload.strip():
                return None
            event_count += 1
            if event_count > MAX_SSE_EVENTS_PER_CALL:
                raise MCPProtocolError("Remote MCP SSE stream exceeded max event count")
            obj = _parse_json_rpc_object(payload)
            if "method" in obj and "id" in obj:
                self._server_requests_rejected += 1
                raise MCPProtocolError(
                    f"Remote MCP server sent forbidden request {obj.get('method')!r}"
                )
            if "method" in obj:
                if obj.get("method") == "notifications/tools/list_changed":
                    self._list_changed_ignored += 1
                return None
            if _id_matches(obj.get("id"), req_id):
                return obj
            return None

        try:
            encoding, decompressor = _make_decompressor(resp.headers.get("content-encoding", ""))

            async def _iter_decoded() -> Any:
                nonlocal wire_total, dec_total, first_chunk, decompressor
                if resp.is_stream_consumed:
                    if encoding != "identity":
                        raise MCPProtocolError("Refusing pre-consumed encoded SSE stream")
                    if len(resp.content) > MAX_SSE_STREAM_BYTES:
                        raise MCPProtocolError("Remote MCP pre-consumed SSE stream exceeds byte limit")
                    yield resp.content
                    return
                async for raw_chunk in resp.aiter_raw():
                    if time.monotonic() > deadline:
                        raise MCPTimeoutError(f"Remote MCP SSE timed out on {self.server_id!r}")
                    wire_total += len(raw_chunk)
                    if wire_total > MAX_SSE_STREAM_BYTES:
                        raise MCPProtocolError("Remote MCP SSE wire stream exceeded byte limit")
                    if decompressor is not None:
                        rem = MAX_SSE_STREAM_BYTES - dec_total + 1
                        inflated, decompressor = _decompress_chunk(
                            raw_chunk, encoding, decompressor, rem, is_first_chunk=first_chunk
                        )
                        first_chunk = False
                        dec_total += len(inflated)
                        if dec_total > MAX_SSE_STREAM_BYTES or decompressor.unconsumed_tail:
                            raise MCPProtocolError("Remote MCP decompressed SSE exceeded byte limit")
                        yield inflated
                    else:
                        dec_total += len(raw_chunk)
                        if dec_total > MAX_SSE_STREAM_BYTES:
                            raise MCPProtocolError("Remote MCP SSE stream exceeded byte limit")
                        yield raw_chunk
                if decompressor is not None:
                    tail = decompressor.flush()
                    dec_total += len(tail)
                    if dec_total > MAX_SSE_STREAM_BYTES:
                        raise MCPProtocolError("Remote MCP decompressed SSE exceeded byte limit")
                    if tail:
                        yield tail

            async for chunk in _iter_decoded():
                line_buf.extend(chunk)
                while True:
                    nl_idx = line_buf.find(b"\n")
                    if nl_idx == -1:
                        if len(line_buf) > MAX_MCP_MESSAGE_BYTES:
                            raise MCPProtocolError("Remote MCP SSE line exceeds byte limit")
                        break
                    raw_line = bytes(line_buf[:nl_idx]).rstrip(b"\r")
                    del line_buf[: nl_idx + 1]
                    if len(raw_line) > MAX_MCP_MESSAGE_BYTES:
                        raise MCPProtocolError("Remote MCP SSE line exceeds byte limit")
                    if not raw_line:
                        matched = _dispatch_event()
                        if matched is not None:
                            return matched
                        continue
                    if raw_line.startswith(b":"):
                        continue
                    if raw_line.startswith(b"data:"):
                        val = raw_line[5:]
                        if val.startswith(b" "):
                            val = val[1:]
                        data_lines.append(val)
                        if sum(len(x) for x in data_lines) > MAX_MCP_MESSAGE_BYTES:
                            raise MCPProtocolError("Remote MCP SSE event exceeds byte limit")
            if line_buf:
                rem_line = bytes(line_buf).rstrip(b"\r")
                if rem_line.startswith(b"data:"):
                    val = rem_line[5:]
                    if val.startswith(b" "):
                        val = val[1:]
                    data_lines.append(val)
                    if sum(len(x) for x in data_lines) > MAX_MCP_MESSAGE_BYTES:
                        raise MCPProtocolError("Remote MCP SSE event exceeds byte limit")
            matched = _dispatch_event()
            if matched is not None:
                return matched
        except SSRFBlockedError as exc:
            raise MCPProtocolError(str(exc)) from exc

        raise MCPProtocolError(
            f"Remote MCP SSE stream ended without response for request id {req_id}"
        )

    async def _post_jsonrpc(
        self,
        payload: dict[str, Any],
        *,
        req_id: int | None,
        timeout_s: float,
    ) -> dict[str, Any] | None:
        encoded = json.dumps(
            payload, allow_nan=False, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        if len(encoded) > MAX_MCP_MESSAGE_BYTES:
            raise MCPProtocolError("Outgoing remote MCP message exceeds byte limit")

        deadline = time.monotonic() + timeout_s
        current_url = self._url
        req_headers = self._build_headers(accept="application/json, text/event-stream")
        max_hops = MAX_REDIRECTS if self.config.allow_redirects else 0

        for hop in range(max_hops + 1):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise MCPTimeoutError(
                    f"Remote MCP request on {self.server_id!r} timed out after {timeout_s}s"
                )
            _scheme, host, port, origin = self._validate_target(current_url)
            pinned_ip = await self._resolve_pinned_ip(host, port, remaining)
            remaining = max(0.05, deadline - time.monotonic())
            transport = self._transport_factory(pinned_ip)
            timeout = httpx.Timeout(remaining, connect=min(remaining, 10.0))

            try:
                async with (
                    httpx.AsyncClient(
                        transport=transport,
                        trust_env=False,
                        follow_redirects=False,
                        verify=True,
                        timeout=timeout,
                    ) as client,
                    client.stream(
                        "POST",
                        current_url,
                        headers=req_headers,
                        content=encoded,
                    ) as resp,
                ):
                    if resp.status_code in (301, 302, 303, 307, 308):
                        if not self.config.allow_redirects:
                            raise MCPProtocolError(
                                f"Refusing HTTP redirect ({resp.status_code}) on remote MCP server"
                            )
                        if resp.status_code not in (307, 308):
                            raise MCPProtocolError(
                                f"Refusing POST redirect status {resp.status_code} (only 307/308 allowed)"
                            )
                        if hop >= max_hops:
                            raise MCPProtocolError("Exceeded max redirects on remote MCP server")
                        loc = resp.headers.get("location")
                        if not loc:
                            raise MCPProtocolError("Remote MCP redirect missing Location header")
                        next_url = urljoin(current_url, loc)
                        _ns, _nh, _np, next_origin = self._validate_target(next_url)
                        if next_origin != origin:
                            # Strict allowlist: strip Authorization, Mcp-Session-Id, and ALL headers_static.
                            req_headers = {
                                k: v
                                for k, v in req_headers.items()
                                if k.lower() in _SAFE_CROSS_ORIGIN_MCP_HEADERS
                            }
                        current_url = next_url
                        continue

                    # Adopt Mcp-Session-Id strictly from the primary endpoint origin (never cross-origin).
                    if origin == self._endpoint_origin and self._session_id is None:
                        new_sid = _valid_session_id(resp.headers.get("mcp-session-id"))
                        if new_sid is not None:
                            self._session_id = new_sid

                    if req_id is None:
                        if resp.status_code not in (200, 202, 204):
                            raise MCPError(
                                f"Remote MCP notification failed (HTTP {resp.status_code})"
                            )
                        return None

                    if resp.status_code < 200 or resp.status_code >= 300:
                        raise MCPError(
                            f"Remote MCP request failed (HTTP {resp.status_code}) on {self.server_id!r}"
                        )

                    ctype = resp.headers.get("content-type", "").split(";", 1)[0].strip().lower()
                    if ctype == "text/event-stream":
                        try:
                            return await self._read_sse_for_id(resp, req_id=req_id, deadline=deadline)
                        except SSRFBlockedError as exc:
                            raise MCPProtocolError(str(exc)) from exc
                    if ctype != "application/json":
                        raise MCPProtocolError(
                            f"Unsupported remote MCP Content-Type: {ctype!r}"
                        )
                    try:
                        body = await self._read_bounded_body(resp, deadline=deadline)
                    except SSRFBlockedError as exc:
                        raise MCPProtocolError(str(exc)) from exc
                    obj = _parse_json_rpc_object(body)
                    if "method" in obj and "id" in obj:
                        self._server_requests_rejected += 1
                        raise MCPProtocolError(
                            f"Remote MCP server sent forbidden request {obj.get('method')!r}"
                        )
                    if not _id_matches(obj.get("id"), req_id):
                        raise MCPProtocolError(
                            f"Remote MCP response id mismatch (expected {req_id}, got {obj.get('id')!r})"
                        )
                    return obj
            except httpx.TimeoutException as exc:
                raise MCPTimeoutError(
                    f"Remote MCP request on {self.server_id!r} timed out after {timeout_s}s"
                ) from exc
            except httpx.HTTPError as exc:
                raise MCPError(
                    f"Remote MCP transport error ({type(exc).__name__}) on {self.server_id!r}"
                ) from exc

        raise MCPProtocolError("Exceeded max redirects on remote MCP server")

    async def _send_request(
        self, method: str, params: dict[str, Any], *, timeout_s: float
    ) -> dict[str, Any]:
        self._next_id += 1
        req_id = self._next_id
        msg = await self._post_jsonrpc(
            {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params},
            req_id=req_id,
            timeout_s=timeout_s,
        )
        if msg is None:
            raise MCPProtocolError(f"Missing response for remote MCP request {method!r}")
        if "error" in msg:
            err = msg["error"]
            code = err.get("code", -32000) if isinstance(err, dict) else -32000
            raise MCPError(f"MCP JSON-RPC error (code={code}) on {self.server_id!r}")
        result = msg.get("result")
        if not isinstance(result, dict):
            raise MCPProtocolError(f"MCP response for {method!r} missing object 'result'")
        return result

    async def _list_tools_unlocked(self, *, timeout_s: float) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = []
        cursor: str | None = None
        seen_cursors: set[str] = set()
        for _ in range(MAX_TOOLS_LIST_PAGES):
            params: dict[str, Any] = {}
            if cursor is not None:
                params["cursor"] = cursor
            result = await self._send_request("tools/list", params, timeout_s=timeout_s)
            page_tools = result.get("tools")
            if not isinstance(page_tools, list):
                raise MCPProtocolError("MCP tools/list missing 'tools' array")
            for item in page_tools:
                if isinstance(item, dict):
                    tools.append(item)
                    if len(tools) >= MAX_TOOLS_LIST_COUNT:
                        return tools
            next_cursor = result.get("nextCursor")
            if isinstance(next_cursor, str) and next_cursor:
                if next_cursor in seen_cursors:
                    raise MCPProtocolError("Remote MCP tools/list returned repeating nextCursor")
                seen_cursors.add(next_cursor)
                cursor = next_cursor
            else:
                break
        return tools

    def _verify_expected_hashes(self, raw_tools: list[dict[str, Any]]) -> None:
        if not self._expected_tool_hashes:
            return
        seen_hashes: dict[str, str] = {}
        duplicate_tools: set[str] = set()
        for item in raw_tools:
            tname = item.get("name")
            if not isinstance(tname, str) or not tname:
                continue
            if tname in seen_hashes:
                duplicate_tools.add(tname)
                continue
            try:
                seen_hashes[tname] = compute_tool_schema_sha256(
                    name=tname,
                    description=str(item.get("description") or ""),
                    input_schema=item.get("inputSchema"),
                )
            except MCPValidationError:
                seen_hashes[tname] = ""
        for expected_name, expected_hash in self._expected_tool_hashes.items():
            if expected_name in duplicate_tools or seen_hashes.get(expected_name) != expected_hash:
                self._state = "degraded"
                self._last_error = f"schema_drift_on_restart:{expected_name}"
                raise MCPCircuitOpenError(
                    f"Remote MCP server {self.server_id!r} changed tool schema on restart; blocked"
                )

    async def start(self) -> list[dict[str, Any]]:
        async with self._lifecycle_lock:
            if self._state == "degraded":
                raise MCPCircuitOpenError(
                    f"Remote MCP server {self.server_id!r} is degraded (circuit open)"
                )
            self._state = "starting"
            self._last_error = ""
            self._session_id = None
            try:
                init_res = await self._send_request(
                    "initialize",
                    {
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "capabilities": {},
                        "clientInfo": {"name": "opensymphony", "version": "0.4.0"},
                    },
                    timeout_s=self.config.startup_timeout_s,
                )
                if not isinstance(init_res, dict):
                    raise MCPProtocolError("MCP initialize returned non-object result")
                await self._post_jsonrpc(
                    {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                    req_id=None,
                    timeout_s=self.config.startup_timeout_s,
                )
                raw_tools = await self._list_tools_unlocked(timeout_s=self.config.startup_timeout_s)
                self._verify_expected_hashes(raw_tools)
                self._failure_timestamps.clear()
                self._state = "ready"
                return raw_tools
            except Exception as exc:
                safe_msg = self._safe_error(f"{type(exc).__name__}: {exc}")
                if isinstance(exc, MCPCircuitOpenError):
                    self._last_error = safe_msg
                    self._state = "degraded"
                    raise
                self._record_failure(safe_msg)
                if self._state != "degraded":
                    self._state = "error"
                if isinstance(exc, MCPError):
                    raise
                raise MCPError(
                    f"Failed to start remote MCP server {self.server_id!r}: {safe_msg}"
                ) from exc

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        timeout_s: float,
    ) -> dict[str, Any]:
        """Invoke a single remote MCP tool with bounded concurrency, timeout, and NO auto-retry."""
        if self._state == "degraded":
            raise MCPCircuitOpenError(
                f"Remote MCP server {self.server_id!r} is degraded (circuit open)"
            )
        if self._state != "ready":
            raise MCPError(f"Remote MCP server {self.server_id!r} is not ready ({self._state})")
        try:
            await asyncio.wait_for(self._in_flight_sem.acquire(), timeout=timeout_s)
        except TimeoutError as exc:
            raise MCPTimeoutError(
                f"Remote MCP server {self.server_id!r} concurrency queue timed out"
            ) from exc
        try:
            return await self._send_request(
                "tools/call",
                {"name": tool_name, "arguments": arguments},
                timeout_s=timeout_s,
            )
        except (MCPTimeoutError, MCPProtocolError, MCPError) as exc:
            self._record_failure(f"{type(exc).__name__}: {exc}")
            raise
        finally:
            self._in_flight_sem.release()

    async def stop(self) -> None:
        async with self._lifecycle_lock:
            sid = self._session_id
            self._session_id = None
            if sid is not None:
                try:
                    _s, host, port, _o = self._validate_target(self._url)
                    pinned_ip = await self._resolve_pinned_ip(host, port, _DELETE_SESSION_TIMEOUT_S)
                    transport = self._transport_factory(pinned_ip)
                    headers = self._build_headers(accept="application/json")
                    headers["Mcp-Session-Id"] = sid
                    async with httpx.AsyncClient(
                        transport=transport,
                        trust_env=False,
                        follow_redirects=False,
                        verify=True,
                        timeout=httpx.Timeout(_DELETE_SESSION_TIMEOUT_S),
                    ) as client:
                        await client.delete(self._url, headers=headers)
                except (httpx.HTTPError, MCPError, OSError, TimeoutError):
                    pass
            if self._state not in ("degraded", "error"):
                self._state = "stopped"


__all__ = [
    "MAX_SSE_EVENTS_PER_CALL",
    "MAX_SSE_STREAM_BYTES",
    "RemoteMCPClient",
]
