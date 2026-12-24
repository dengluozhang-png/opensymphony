"""Unit & headless Textual Pilot integration tests for OpenSymphony M2 multi-track TUI."""

from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from asgi_lifespan import LifespanManager
from rich.markup import render as rich_render
from textual.widgets import Button, Input, Label, RichLog, Static, TabbedContent, TabPane

from opensymphony.config import (
    GovernanceConfig,
    ModelPricing,
    ProviderConfig,
    RoleConfig,
    ServerConfig,
    SymphonyConfig,
    WorkspaceConfig,
)
from opensymphony.runtime import SymphonyEngine
from opensymphony.server import create_app
from opensymphony.tui import (
    SymphonyAPIClient,
    TUIState,
    escape_rich_text,
    sanitize_terminal_text,
)
from opensymphony.tui.app import ApprovalScreen, HandoffCleanScreen, SymphonyTUI
from opensymphony.tui.client import MAX_SSE_LINE_BYTES, APIClientError
from opensymphony.tui.state import MAX_TIMELINE_EVENTS, MAX_TOOL_EVENTS, MAX_TRACK_CHARS


def _make_cfg(tmp_path: Path, *, trusted_roots: list[Path] | None = None) -> SymphonyConfig:
    ws = tmp_path / "projects" / "app"
    ws.mkdir(parents=True, exist_ok=True)
    return SymphonyConfig(
        state_dir=str(tmp_path / "state"),
        server=ServerConfig(host="127.0.0.1", port=18792),
        workspace=WorkspaceConfig(
            allowed_roots=[str(tmp_path / "projects")],
            trusted_roots=[str(p) for p in (trusted_roots or [])],
            default_trust="untrusted",
        ),
        providers={
            "deepseek": ProviderConfig(
                type="openai_compat",
                base_url="https://api.deepseek.com/v1",
                api_key_env="TEST_M2_DS_KEY",
                max_concurrency=4,
                models={
                    "deepseek-chat": ModelPricing(
                        price_per_1m_in=0.27,
                        price_per_1m_cached=0.07,
                        price_per_1m_cache_write=0.27,
                        price_per_1m_out=1.10,
                    )
                },
            ),
            "anthropic": ProviderConfig(
                type="anthropic",
                base_url="https://api.anthropic.com",
                api_key_env="TEST_M2_ANT_KEY",
                max_concurrency=2,
            ),
        },
        roles={
            "worker": RoleConfig(
                provider="deepseek",
                model="deepseek-chat",
                trust_zone="privileged",
                mode="build",
                allowed_tools=["file_read", "file_write", "file_edit", "list_dir", "search_corpus"],
            ),
            "scout": RoleConfig(
                provider="deepseek",
                model="deepseek-chat",
                trust_zone="untrusted",
                mode="read_only",
                allowed_tools=["web_fetch"],
            ),
            "crit": RoleConfig(
                provider="anthropic",
                model="claude-sonnet-4-6",
                trust_zone="judge_isolated",
                mode="read_only",
                must_differ_from=["worker"],
                allowed_tools=["file_read", "search_corpus"],
            ),
        },
        governance=GovernanceConfig(),
    )


def _oai_text_sse(chunks: list[str]) -> httpx.Response:
    parts = [
        "data: " + json.dumps({"choices": [{"delta": {"content": c}, "finish_reason": None}]}) + "\n\n"
        for c in chunks
    ]
    parts.append(
        "data: "
        + json.dumps(
            {
                "choices": [{"delta": {}, "finish_reason": "stop"}],
                "usage": {
                    "prompt_tokens": 100,
                    "completion_tokens": 10,
                    "prompt_tokens_details": {"cached_tokens": 50},
                },
            }
        )
        + "\n\ndata: [DONE]\n\n"
    )
    return httpx.Response(200, headers={"content-type": "text/event-stream"}, content="".join(parts).encode())


def _oai_tool_sse(call_id: str, name: str, args: dict[str, Any]) -> httpx.Response:
    body = (
        "data: "
        + json.dumps(
            {
                "choices": [
                    {
                        "delta": {
                            "tool_calls": [
                                {
                                    "index": 0,
                                    "id": call_id,
                                    "function": {"name": name, "arguments": json.dumps(args)},
                                }
                            ]
                        },
                        "finish_reason": "tool_calls",
                    }
                ]
            }
        )
        + "\n\ndata: [DONE]\n\n"
    )
    return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body.encode())


# ── 1. Pure State Reducer & Sanitization ──────────────────────────────


def test_tui_state_reducer_dedups_and_sanitizes_ansi_and_rich_markup():
    dirty = "\x1b[31mRED\x1b[0m \x1b]0;HIJACK\x07 [bold green]FAKE_APPROVED[/] \x00ok"
    clean = sanitize_terminal_text(dirty)
    assert "\x1b" not in clean and "HIJACK" not in clean and "\x00" not in clean
    assert "RED" in clean and "ok" in clean
    escaped = escape_rich_text(dirty)
    assert r"\[bold green]" in escaped

    st = TUIState()
    assert st.apply_event({"seq": 1, "type": "run.started", "payload": {"mode": "build", "entry_role": "worker"}})
    assert not st.apply_event({"seq": 1, "type": "run.started", "payload": {"mode": "plan"}})  # dup ignored
    assert st.active_run_mode == "build"

    st.apply_event({"seq": 2, "worker_id": "w1", "type": "worker.started", "payload": {"role": "worker", "provider": "deepseek", "model": "deepseek-chat", "prefix_hash": "abcdef123456"}})
    st.apply_event({"seq": 3, "worker_id": "w1", "type": "worker.delta", "payload": {"text": "hello "}})
    st.apply_event({"seq": 4, "worker_id": "w1", "type": "worker.delta", "payload": {"text": "\x1b[31mworld\x1b[0m"}})
    assert st.tracks["w1"].text == "hello world"

    st.apply_event({"seq": 5, "worker_id": "w1", "type": "taint.created", "payload": {"taint_id": "t_1"}})
    assert st.run_tainted is True and st.taint_ids == ["t_1"]

    st.apply_event({"seq": 6, "worker_id": "w1", "type": "approval.required", "payload": {"approval_id": "ap_1", "tool_name": "file_write", "risk_level": "P1", "tainted": True}})
    assert "ap_1" in st.pending_approvals and st.tracks["w1"].status == "waiting_approval"

    st.apply_event({"seq": 7, "worker_id": "w1", "type": "judge.verdict", "payload": {"approval_id": "ap_1", "verdict": "approve", "findings": []}})
    assert st.pending_approvals["ap_1"]["shield_verdict"] == "approve"

    st.apply_event({"seq": 8, "worker_id": "w1", "type": "approval.resolved", "payload": {"approval_id": "ap_1", "status": "allowed_once"}})
    assert st.pending_approvals == {} and st.tracks["w1"].status == "running"

    st.apply_event({"seq": 9, "worker_id": "", "type": "run.mode_downgraded", "payload": {"mode": "plan"}})
    assert st.active_run_mode == "plan"

    st.apply_event({"seq": 10, "worker_id": "", "type": "run.completed", "payload": {}})
    assert st.active_run_status == "completed"

    st.telemetry = {
        "known_cost_usd": 0.0125,
        "unpriced_calls": 1,
        "llm_by_role_model": [{"prompt_tokens": 200, "cached_tokens": 100}],
    }
    summary = st.format_telemetry_summary()
    assert "$0.0125" in summary and "1 unpriced" in summary and "cache 50%" in summary


def test_sanitize_terminal_text_and_rich_escape_bypass_vectors():
    vectors = [
        ("\x9b31mC1_CSI\x9bm", "C1_CSI"),
        ("\x9d0;OSC_SPOOF\x9cOK", "OK"),
        ("\x1bP1;2|DCS_PAYLOAD\x1b\\OK", "OK"),
        ("\x1b_APC_PAYLOAD\x1b\\OK", "OK"),
        ("\x1b^PM_PAYLOAD\x1b\\OK", "OK"),
        ("\x1bXSOS_PAYLOAD\x1b\\OK", "OK"),
        ("SAFE\x1b]0;UNCLOSED_SPOOF", "SAFE"),
        ("BEFORE\rAFTER", "BEFOREAFTER"),
        ("a\u202eb\u2067c\u200fd", "abcd"),
        ("x\u200by\ufeffz", "xyz"),
        ("\x85\x90DCS_NO_ESC\x9cEND", "END"),
    ]
    for raw, expected in vectors:
        assert sanitize_terminal_text(raw) == expected

    # Backslash-bracket Rich markup bypass must produce zero styled spans.
    payload = r"\[bold red]FAKE[/bold red] \\[green]ALSO_FAKE[/green]"
    escaped = escape_rich_text(payload)
    rendered = rich_render(escaped)
    assert rendered.spans == []
    assert rendered.plain == payload


def test_judge_verdict_terminal_cleanup_and_memory_bounds():
    st = TUIState()
    st.apply_event({"seq": 1, "worker_id": "w1", "type": "worker.started", "payload": {"role": "worker"}})
    st.apply_event({"seq": 2, "worker_id": "w1", "type": "approval.required", "payload": {"approval_id": "ap_d", "tool_name": "file_write"}})
    st.apply_event({"seq": 3, "worker_id": "w1", "type": "judge.verdict", "payload": {"approval_id": "ap_d", "verdict": "block", "next_status": "denied", "judge_role": "\x1b[31mshield\x1b[0m"}})
    assert "ap_d" not in st.pending_approvals
    assert st.tracks["w1"].status == "running"
    assert "\x1b" not in st.timeline[-1][1]

    st.apply_event({"seq": 4, "worker_id": "w1", "type": "approval.required", "payload": {"approval_id": "ap_e", "tool_name": "file_write"}})
    st.apply_event({"seq": 5, "worker_id": "w1", "type": "judge.verdict", "payload": {"approval_id": "ap_e", "verdict": "escalate", "next_status": "expired"}})
    assert "ap_e" not in st.pending_approvals
    assert st.tracks["w1"].status == "running"

    # Memory bounds on timeline, tool_events, and track text.
    seq = 10
    for i in range(MAX_TIMELINE_EVENTS + 50):
        st.apply_event({"seq": seq, "worker_id": "w1", "type": "tool.started", "payload": {"tool_name": f"t{i}"}})
        seq += 1
    assert len(st.timeline) == MAX_TIMELINE_EVENTS
    assert len(st.tracks["w1"].tool_events) == MAX_TOOL_EVENTS

    big_chunk = "A" * 4096
    for _ in range((MAX_TRACK_CHARS // 4096) + 10):
        st.apply_event({"seq": seq, "worker_id": "w1", "type": "worker.delta", "payload": {"text": big_chunk}})
        seq += 1
    assert len(st.tracks["w1"].text) <= MAX_TRACK_CHARS


# ── 2. SymphonyAPIClient Security & Error Handling ────────────────────


async def test_api_client_sse_reconnect_preserves_every_frame():
    calls = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(
                200,
                content=(
                    b'id: 1\nevent: run.started\ndata: {"seq":1,"type":"run.started","payload":{}}\n\n'
                    b'id: 2\nevent: worker.delta\ndata: {"seq":2,"type":"worker.delta","payload":{"text":"a"}}\n\n'
                    b": lag-disconnect\n\n"
                ),
            )
        assert req.headers.get("last-event-id") == "2"
        return httpx.Response(
            200,
            content=(
                b'id: 2\nevent: worker.delta\ndata: {"seq":2,"type":"worker.delta","payload":{"text":"dup"}}\n\n'
                b'id: 3\nevent: run.completed\ndata: {"seq":3,"type":"run.completed","payload":{}}\n\n'
            ),
        )

    client = SymphonyAPIClient(
        base_url="http://127.0.0.1:18792",
        token="T" * 40,
        transport=httpx.MockTransport(handler),
    )
    try:
        events = [ev async for ev in client.iter_run_events("r1")]
    finally:
        await client.aclose()

    assert [e["seq"] for e in events] == [1, 2, 3]
    assert events[1]["payload"]["text"] == "a"


async def test_api_client_security_and_error_wrapping():
    with pytest.raises(ValueError, match="https://"):
        SymphonyAPIClient(base_url="http://example.com:8080", token="T" * 40)
    with pytest.raises(ValueError, match="Unsupported server scheme"):
        SymphonyAPIClient(base_url="ftp://127.0.0.1:8080", token="T" * 40)

    secret = "SUPER_SECRET_BEARER_TOKEN_1234567890123456"

    # Token scrubbing + non-JSON/non-dict 200 + ConnectError wrapping.
    mode = "echo_secret"

    def handler(req: httpx.Request) -> httpx.Response:
        if mode == "echo_secret":
            return httpx.Response(500, json={"detail": f"leaked {secret} \x1b[31mred\x1b[0m"})
        if mode == "connect_err":
            raise httpx.ConnectError(f"cannot reach host with {secret}", request=req)
        if mode == "bad_json":
            return httpx.Response(200, content=b"<html>oops</html>")
        if mode == "list_json":
            return httpx.Response(200, json=[1, 2, 3])
        if mode == "sse_incomplete":
            return httpx.Response(200, content=b'data: {"seq":1,"type":"run.started","payload":{}}\n\n')
        if mode == "sse_huge":
            return httpx.Response(200, content=b"data: " + b"x" * (MAX_SSE_LINE_BYTES + 10) + b"\n\n")
        return httpx.Response(200, json={})

    client = SymphonyAPIClient(
        base_url="https://remote.example.test",
        token=secret,
        transport=httpx.MockTransport(handler),
    )
    try:
        with pytest.raises(APIClientError) as exc_info:
            await client.get_status()
        assert secret not in str(exc_info.value) and "[REDACTED]" in str(exc_info.value)
        assert "\x1b" not in str(exc_info.value)

        mode = "connect_err"
        with pytest.raises(APIClientError) as exc_info:
            await client.get_status()
        assert exc_info.value.status_code == 0 and secret not in str(exc_info.value)

        mode = "bad_json"
        with pytest.raises(APIClientError, match="Invalid JSON"):
            await client.get_status()

        mode = "list_json"
        with pytest.raises(APIClientError, match="JSON object"):
            await client.get_status()

        mode = "sse_incomplete"
        with pytest.raises(APIClientError, match="disconnected before terminal"):
            _ = [ev async for ev in client.iter_run_events("r1", max_reconnects=1)]

        mode = "sse_huge"
        with pytest.raises(APIClientError, match="1 MiB"):
            _ = [ev async for ev in client.iter_run_events("r1", max_reconnects=0)]
    finally:
        await client.aclose()


# ── 3. Headless Textual Pilot E2E Tests Against Real M1 Server ────────


async def test_tui_pilot_multi_track_stream_mode_toggle_and_handoff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("TEST_M2_DS_KEY", "sk-m2-ds-secret-123456")
    ws = tmp_path / "projects" / "app"
    cfg = _make_cfg(tmp_path)
    eng = SymphonyEngine(
        cfg,
        use_scout_subprocess=False,
        llm_transports={
            "deepseek": httpx.MockTransport(
                lambda r: _oai_text_sse(["Hello ", "[bold red]SPOOF[/] ", "\x1b[32mTUI\x1b[0m"])
            )
        },
    )
    token = "M" * 40
    app_asgi = create_app(eng, auth_token=token)

    async with LifespanManager(app_asgi):
        client = SymphonyAPIClient(
            base_url="http://127.0.0.1:18792",
            token=token,
            transport=httpx.ASGITransport(app=app_asgi),
        )
        tui = SymphonyTUI(client, workspace_root=str(ws), initial_mode="plan", auto_open_approvals=False)
        try:
            async with tui.run_test(size=(120, 40)) as pilot:
                await pilot.pause(0.1)
                assert tui.state.active_session_id != ""
                assert str(tui.query_one("#badge-mode", Label).render()) == "PLAN"

                # Submit prompt in composer -> runs real worker, creates worker tab, updates telemetry.
                inp = tui.query_one("#prompt-input", Input)
                inp.value = "say hello"
                await inp.action_submit()
                for _ in range(40):
                    if tui.state.active_run_status == "completed" and tui.state.telemetry:
                        break
                    await pilot.pause(0.05)

                assert tui.state.active_run_status == "completed"
                assert len(tui.state.tracks) == 1
                wid = next(iter(tui.state.tracks))
                dom_id = tui._worker_dom_id(wid)
                panes = list(tui.query_one("#track-tabs", TabbedContent).query(TabPane))
                assert f"tab-w-{dom_id}" in {p.id for p in panes}
                # Inline streaming renders as a single line without forced newlines per delta.
                worker_static = tui.query_one(f"#log-w-{dom_id}", Static)
                assert str(worker_static.render()) == "Hello [bold red]SPOOF[/] TUI"
                assert "\x1b" not in tui.state.tracks[wid].text
                assert "cache 50%" in str(tui.query_one("#badge-telemetry", Label).render())

                # Second consecutive run in same session does NOT accumulate old tab-w-* panes.
                inp.value = "say hello again"
                await inp.action_submit()
                for _ in range(40):
                    if tui.state.active_run_status == "completed" and tui.state.telemetry:
                        break
                    await pilot.pause(0.05)
                worker_tabs = [
                    p.id for p in tui.query_one("#track-tabs", TabbedContent).query(TabPane)
                    if p.id and p.id.startswith("tab-w-")
                ]
                assert len(worker_tabs) == 1

                # Toggle mode via Ctrl+M -> BUILD.
                await pilot.press("ctrl+m")
                await pilot.pause(0.05)
                assert tui.state.active_session["mode"] == "build"

                # Clean handoff modal creates NEW session via Enter key, clears old tracks/tabs.
                old_sid = tui.state.active_session_id
                await pilot.press("ctrl+h")
                await pilot.pause(0.05)
                assert isinstance(tui.screen, HandoffCleanScreen)
                h_inp = tui.screen.query_one("#handoff-input", Input)
                h_inp.value = "clean follow-up"
                await h_inp.action_submit()
                for _ in range(40):
                    if tui.state.active_session_id != old_sid and not tui.state.tracks:
                        break
                    await pilot.pause(0.05)
                assert tui.state.active_session_id != old_sid
                assert tui.state.active_session["workspace_trust"] == "untrusted"
                assert tui.state.tracks == {}
                assert tui.state.pending_approvals == {}
                leaked_tabs = [
                    p.id for p in tui.query_one("#track-tabs", TabbedContent).query(TabPane)
                    if p.id and p.id.startswith("tab-w-")
                ]
                assert leaked_tabs == []
        finally:
            await client.aclose()


async def test_tui_pilot_approval_modal_approves_tainted_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("TEST_M2_DS_KEY", "sk-m2-ds-secret-123456")
    cfg = _make_cfg(tmp_path)  # default_trust='untrusted' -> file_read taints run!
    ws = tmp_path / "projects" / "app"
    (ws / "seed.txt").write_text("untrusted seed", encoding="utf-8")

    turn = 0

    def llm_handler(_req: httpx.Request) -> httpx.Response:
        nonlocal turn
        turn += 1
        if turn == 1:
            return _oai_tool_sse("tc1", "file_read", {"path": "seed.txt"})
        if turn == 2:
            return _oai_tool_sse("tc2", "file_write", {"path": "approved.txt", "content": "verified"})
        return _oai_text_sse(["wrote approved.txt"])

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])
    cfg.server.port = port
    eng = SymphonyEngine(
        cfg,
        use_scout_subprocess=False,
        llm_transports={"deepseek": httpx.MockTransport(llm_handler)},
    )
    token = "N" * 40
    app_asgi = create_app(eng, auth_token=token)
    base_url = f"http://127.0.0.1:{port}"
    server = uvicorn.Server(uvicorn.Config(app_asgi, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 5.0
        async with httpx.AsyncClient(trust_env=False, timeout=0.3) as hc:
            while time.monotonic() < deadline:
                try:
                    if (await hc.get(f"{base_url}/v1/health")).status_code == 200:
                        break
                except httpx.HTTPError:
                    await asyncio.sleep(0.05)

        client = SymphonyAPIClient(base_url=base_url, token=token)
        tui = SymphonyTUI(client, workspace_root=str(ws), initial_mode="build", auto_open_approvals=True)
        try:
            async with tui.run_test(size=(120, 40)) as pilot:
                await pilot.pause(0.15)
                inp = tui.query_one("#prompt-input", Input)
                inp.value = "read seed and write approved.txt"
                await inp.action_submit()

                # Wait for ApprovalScreen modal to auto-open on tainted P1 write over live SSE.
                for _ in range(80):
                    if isinstance(tui.screen, ApprovalScreen):
                        break
                    await pilot.pause(0.05)
                assert isinstance(tui.screen, ApprovalScreen)
                await pilot.pause(0.05)
                diff_log = tui.screen.query_one("#approval-diff", RichLog)
                assert diff_log is not None

                # Default focus must be #btn-deny.
                assert tui.screen.focused is not None
                assert tui.screen.focused.id == "btn-deny"

                # Bare 'y' hotkey MUST NOT approve/dismiss.
                await pilot.press("y")
                await pilot.pause(0.05)
                assert isinstance(tui.screen, ApprovalScreen)

                # Wait past 0.5s anti-misclick cooldown, then press ctrl+y to allow_once.
                await asyncio.sleep(0.55)
                await pilot.press("ctrl+y")
                for _ in range(80):
                    if tui.state.active_run_status == "completed":
                        break
                    await pilot.pause(0.05)

                assert tui.state.active_run_status == "completed"
                assert (ws / "approved.txt").read_text(encoding="utf-8") == "verified"
                assert tui.state.run_tainted is True
                assert "TAINTED" in str(tui.query_one("#badge-taint", Label).render())
                await asyncio.sleep(0.05)
        finally:
            await client.aclose()
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)


async def test_tui_approval_modal_guards_and_multi_approval_queue():
    decisions: list[tuple[str, str]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if path == "/v1/status":
            return httpx.Response(200, json={"providers": {}, "honest_security_boundaries": []})
        if path == "/v1/sessions" and req.method == "GET":
            return httpx.Response(200, json={"sessions": [{"id": "s1", "mode": "build", "workspace_trust": "untrusted"}]})
        if path == "/v1/sessions/s1":
            return httpx.Response(200, json={"id": "s1", "mode": "build", "workspace_trust": "untrusted"})
        if path == "/v1/sessions/s1/messages":
            return httpx.Response(200, json={"messages": []})
        if path.endswith("/decide"):
            aid = path.split("/")[-2]
            body = json.loads(req.content.decode())
            decisions.append((aid, body["decision"]))
            if aid == "ap_exp":
                return httpx.Response(410, json={"detail": "Approval expired"})
            return httpx.Response(200, json={"status": "denied"})
        return httpx.Response(200, json={})

    client = SymphonyAPIClient(
        base_url="http://127.0.0.1:18792",
        token="Q" * 40,
        transport=httpx.MockTransport(handler),
    )
    tui = SymphonyTUI(client, workspace_root="/tmp/ws", auto_open_approvals=True)
    try:
        async with tui.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.1)

            # 1) Shield-running approval disables #btn-allow and #btn-shield and blocks ctrl+y.
            tui.state.pending_approvals["ap_sr"] = {
                "approval_id": "ap_sr",
                "tool_name": "file_write",
                "risk_level": "P1",
                "action_digest": "deadbeef",
                "require_shield_approve": True,
                "status": "shield_running",
                "shield_verdict": "",
            }
            await tui.action_open_approval(manual=True)
            await pilot.pause(0.05)
            assert isinstance(tui.screen, ApprovalScreen)
            assert tui.screen.query_one("#btn-allow", Button).disabled is True
            assert tui.screen.query_one("#btn-shield", Button).disabled is True
            await asyncio.sleep(0.55)
            await pilot.press("ctrl+y")
            await pilot.pause(0.05)
            assert isinstance(tui.screen, ApprovalScreen)
            await pilot.press("escape")
            await pilot.pause(0.05)
            tui.state.pending_approvals.pop("ap_sr", None)

            # 2) Empty #scope-input keeps modal open with inline error.
            tui.state.pending_approvals["ap_scope"] = {
                "approval_id": "ap_scope",
                "tool_name": "file_write",
                "risk_level": "P1",
                "side_effect": "local_write",
                "action_digest": "cafebabe",
                "require_shield_approve": False,
                "status": "pending",
            }
            await tui.action_open_approval(manual=True)
            await pilot.pause(0.05)
            await pilot.click("#btn-scope")
            await pilot.pause(0.05)
            assert isinstance(tui.screen, ApprovalScreen)
            err_text = str(tui.screen.query_one("#approval-error", Static).render())
            assert "scope path" in err_text.lower()
            await pilot.press("escape")
            await pilot.pause(0.05)
            tui.state.pending_approvals.pop("ap_scope", None)

            # 3) Multi-approval queue & 410 cleanup: dismissing ap_exp auto-opens ap_2.
            tui.state.active_run_id = "r1"
            tui.state.pending_approvals["ap_exp"] = {
                "approval_id": "ap_exp",
                "tool_name": "file_write",
                "risk_level": "P1",
                "action_digest": "1111",
                "status": "pending",
            }
            tui.state.pending_approvals["ap_2"] = {
                "approval_id": "ap_2",
                "tool_name": "file_edit",
                "risk_level": "P1",
                "action_digest": "2222",
                "status": "pending",
            }
            await tui.action_open_approval(manual=False)
            await pilot.pause(0.05)
            assert isinstance(tui.screen, ApprovalScreen)
            assert tui.screen._approval["approval_id"] == "ap_exp"
            await pilot.press("n")
            await pilot.pause(0.1)
            # ap_exp removed on 410, ap_2 auto-opened!
            assert "ap_exp" not in tui.state.pending_approvals
            assert isinstance(tui.screen, ApprovalScreen)
            assert tui.screen._approval["approval_id"] == "ap_2"
            await pilot.press("n")
            await pilot.pause(0.1)
            assert tui.state.pending_approvals == {}
            assert decisions == [("ap_exp", "deny"), ("ap_2", "deny")]
    finally:
        await client.aclose()


async def test_tui_bootstrap_connect_error_and_unsafe_worker_id_dom_safety():
    # 1) _bootstrap experiencing ConnectError must NOT crash the app.
    def fail_handler(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=req)

    fail_client = SymphonyAPIClient(
        base_url="http://127.0.0.1:18792",
        token="Z" * 40,
        transport=httpx.MockTransport(fail_handler),
    )
    fail_tui = SymphonyTUI(fail_client, workspace_root="/tmp/ws", auto_open_approvals=False)
    try:
        async with fail_tui.run_test(size=(100, 30)) as pilot:
            await pilot.pause(0.1)
            status_text = str(fail_tui.query_one("#status-bar", Static).render())
            assert "Connection error" in status_text
    finally:
        await fail_client.aclose()

    # 2) worker_id with invalid CSS chars creates a valid DOM tab without BadIdentifier.
    def ok_handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if path == "/v1/status":
            return httpx.Response(200, json={"providers": {}, "honest_security_boundaries": []})
        if path == "/v1/sessions" and req.method == "GET":
            return httpx.Response(200, json={"sessions": [{"id": "s1", "mode": "plan", "workspace_trust": "untrusted"}]})
        if path == "/v1/sessions/s1":
            return httpx.Response(200, json={"id": "s1", "mode": "plan", "workspace_trust": "untrusted"})
        if path == "/v1/sessions/s1/messages":
            return httpx.Response(200, json={"messages": []})
        return httpx.Response(200, json={})

    ok_client = SymphonyAPIClient(
        base_url="http://127.0.0.1:18792",
        token="Y" * 40,
        transport=httpx.MockTransport(ok_handler),
    )
    ok_tui = SymphonyTUI(ok_client, workspace_root="/tmp/ws", auto_open_approvals=False)
    try:
        async with ok_tui.run_test(size=(100, 30)) as pilot:
            await pilot.pause(0.1)
            tricky_wid = "w:bad/id 1[bold]"
            wlog = await ok_tui._ensure_worker_tab(tricky_wid, "worker")
            wlog.update("inline-ok")
            await pilot.pause(0.05)
            safe_id = ok_tui._worker_dom_id(tricky_wid)
            assert str(ok_tui.query_one(f"#log-w-{safe_id}", Static).render()) == "inline-ok"
            panes = [p.id for p in ok_tui.query_one("#track-tabs", TabbedContent).query(TabPane)]
            assert f"tab-w-{safe_id}" in panes
    finally:
        await ok_client.aclose()
