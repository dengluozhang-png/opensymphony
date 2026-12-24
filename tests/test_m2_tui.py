"""Unit & headless Textual Pilot integration tests for OpenSymphony M2 multi-track TUI."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from asgi_lifespan import LifespanManager
from textual.widgets import Input, Label, RichLog, TabbedContent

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


# ── 2. SymphonyAPIClient SSE Reconnect & Cursor Correctness ───────────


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
                assert f"tab-w-{wid}" in {p.id for p in tui.query_one("#track-tabs", TabbedContent).query("TabPane")}
                assert "SPOOF" in tui.state.tracks[wid].text
                assert "\x1b" not in tui.state.tracks[wid].text
                assert "cache 50%" in str(tui.query_one("#badge-telemetry", Label).render())

                # Toggle mode via Ctrl+M -> BUILD.
                await pilot.press("ctrl+m")
                await pilot.pause(0.05)
                assert tui.state.active_session["mode"] == "build"

                # Clean handoff modal creates NEW session inheriting workspace_trust='untrusted'.
                old_sid = tui.state.active_session_id
                await pilot.press("ctrl+h")
                await pilot.pause(0.05)
                assert isinstance(tui.screen, HandoffCleanScreen)
                tui.screen.query_one("#handoff-input", Input).value = "clean follow-up"
                await pilot.click("#btn-handoff-ok")
                await pilot.pause(0.1)
                assert tui.state.active_session_id != old_sid
                assert tui.state.active_session["workspace_trust"] == "untrusted"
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

    import socket
    import threading
    import time

    import uvicorn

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
                diff_log = tui.screen.query_one("#approval-diff", RichLog)
                assert diff_log is not None

                # Press 'y' to allow_once.
                await pilot.press("y")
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
