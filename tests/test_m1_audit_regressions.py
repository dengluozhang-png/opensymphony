"""Targeted regression tests for every Shield & Crit code audit finding in M1 foundation."""

from __future__ import annotations

import asyncio
import gzip
import json
import os
import stat
import sys
import time
import typing
import zlib
from pathlib import Path
from typing import Any

import httpcore
import httpx
import pytest

from opensymphony.config import (
    ConfigError,
    GovernanceConfig,
    PolicyPrecedentConfig,
    ProviderConfig,
    RoleConfig,
    load_trusted_config,
)
from opensymphony.governance import (
    ApprovalError,
    ApprovalManager,
    BudgetTracker,
    ExecutionGate,
    PrecedentStore,
    RunRuntimeState,
    TaintEngine,
    create_default_registry,
    extract_exact_urls,
    normalize_exact_url,
)
from opensymphony.governance.manifest import ToolManifest
from opensymphony.models import EventEnvelope, Principal, ToolInvocation
from opensymphony.storage import SecretRegistry, StorageEngine, StreamingRedactor
from opensymphony.tools import (
    AsyncNetGuard,
    BaseTool,
    PathGuardError,
    SSRFBlockedError,
    ToolExecContext,
    ToolResult,
    WorkspacePathGuard,
)
from opensymphony.tools.net_guard import _PinnedIPBackend, _PinnedPoolTransport


def _make_roles() -> dict[str, RoleConfig]:
    return {
        "worker": RoleConfig(
            provider="deepseek",
            model="deepseek-chat",
            trust_zone="privileged",
            mode="build",
            allowed_tools=[
                "file_read",
                "file_write",
                "file_edit",
                "file_delete",
                "list_dir",
                "search_corpus",
                "ext_post",
            ],
        ),
        "scout": RoleConfig(
            provider="deepseek",
            model="deepseek-chat",
            trust_zone="untrusted",
            mode="read_only",
            allowed_tools=["web_fetch"],
        ),
    }


async def _make_env(
    tmp_path: Path,
    *,
    workspace_trust: str = "trusted",
    mode: str = "build",
    gov_cfg: GovernanceConfig | None = None,
    net_guard: AsyncNetGuard | None = None,
    shield_reviewer=None,
    ttl_seconds: int = 300,
    extra_tools: list[tuple[BaseTool, ToolManifest]] | None = None,
):
    ws = tmp_path / "workspace"
    ws.mkdir(exist_ok=True)
    db_path = tmp_path / "state" / "symphony.db"
    storage = StorageEngine(db_path)
    await storage.start()

    registry = create_default_registry()
    if extra_tools:
        for tool, manifest in extra_tools:
            registry.register(tool, manifest)

    cfg = gov_cfg or GovernanceConfig()
    taint_engine = TaintEngine(storage)
    budget = BudgetTracker(cfg)
    approvals = ApprovalManager(storage, ttl_seconds=ttl_seconds)
    precedents = PrecedentStore(storage)
    await precedents.seed_policy_precedents(cfg.policy_precedents)

    sid = await storage.create_session_row(str(ws), workspace_trust, mode)
    rid = await storage.create_run_row(sid, mode, "worker", "task")
    wid = await storage.create_worker_row(rid, "worker", "privileged", "deepseek", "deepseek-chat")
    await storage.create_worker_row(rid, "scout", "untrusted", "deepseek", "deepseek-chat")

    gate = ExecutionGate(
        registry=registry,
        storage=storage,
        taint_engine=taint_engine,
        budget=budget,
        approvals=approvals,
        precedents=precedents,
        governance_config=cfg,
        roles=_make_roles(),
        net_guard=net_guard,
        shield_reviewer=shield_reviewer,
    )
    run_state = RunRuntimeState(
        run_id=rid,
        session_id=sid,
        workspace_root=ws,
        workspace_trust=workspace_trust,
        effective_mode=mode,  # type: ignore[arg-type]
    )
    return ws, storage, gate, approvals, taint_engine, budget, precedents, run_state, sid, rid, wid


async def _const_ip(ips: list[str]) -> list[str]:
    return ips


# ── 1. ApprovalManager FSM, Pre-registered Waiters, Expiry & Scope ────


async def test_approval_preregistered_waiter_and_atomic_event_and_worker_status(tmp_path: Path):
    _ws, storage, _gate, approvals, _taint, _budget, _prec, _rs, _sid, rid, wid = await _make_env(
        tmp_path
    )
    # Pre-registered waiter + atomic approval.required event in the same tx.
    aid, status, waiter = await approvals.create_request(
        run_id=rid,
        worker_id=wid,
        tool_name="file_write",
        action_digest="dig_1",
        base_file_sha256="<absent>",
        effective_risk="P1",
        taint_ids=frozenset({"t1"}),
        diff_preview='{"path":"a.txt"}',
        require_shield_approve=False,
    )
    assert status == "pending"
    worker_row = await storage.read(lambda c: c.execute("SELECT status FROM workers WHERE id=?", (wid,)).fetchone())
    assert worker_row["status"] == "waiting_approval"

    events = await storage.read(
        lambda c: c.execute(
            "SELECT event_type FROM events WHERE run_id=? ORDER BY seq ASC", (rid,)
        ).fetchall()
    )
    assert [r["event_type"] for r in events] == ["approval.required"]

    # Decide immediately while waiter exists -> resolves cleanly with zero deadlock, restores worker status.
    res = await approvals.decide(
        approval_id=aid,
        decision="allow_once",
        action_digest="dig_1",
        principal=Principal(id="human_operator"),
    )
    assert res.status == "allowed_once"
    waited = await asyncio.wait_for(waiter, timeout=1.0)
    assert waited.status == "allowed_once"

    worker_row2 = await storage.read(lambda c: c.execute("SELECT status FROM workers WHERE id=?", (wid,)).fetchone())
    assert worker_row2["status"] == "running"

    # Non-waiter cleanup: deny restores worker status too.
    aid2, _, waiter2 = await approvals.create_request(
        run_id=rid,
        worker_id=wid,
        tool_name="file_write",
        action_digest="dig_2",
        base_file_sha256="<absent>",
        effective_risk="P1",
        taint_ids=frozenset({"t1"}),
        diff_preview='{"path":"b.txt"}',
        require_shield_approve=False,
    )
    await approvals.decide(
        approval_id=aid2,
        decision="deny",
        action_digest="dig_2",
        principal=Principal(id="human_operator"),
    )
    assert (await asyncio.wait_for(waiter2, timeout=1.0)).status == "denied"
    worker_row3 = await storage.read(lambda c: c.execute("SELECT status FROM workers WHERE id=?", (wid,)).fetchone())
    assert worker_row3["status"] == "running"
    await storage.stop()


async def test_manual_escalate_to_shield_and_expiry_no_revival(tmp_path: Path):
    calls: list[str] = []

    async def approving_shield(aid: str, digest: str, params: dict[str, Any]):
        calls.append(aid)
        return "approve", [{"severity": "info", "message": "looks safe"}]

    _ws, storage, gate, approvals, _taint, _budget, _prec, _rs, _sid, rid, wid = await _make_env(
        tmp_path, shield_reviewer=approving_shield
    )
    # 1. Manual escalate_to_shield triggers Shield reviewer and preserves shield_verdict on allow_once.
    aid, _, waiter = await approvals.create_request(
        run_id=rid,
        worker_id=wid,
        tool_name="file_write",
        action_digest="dig_esc",
        base_file_sha256="<absent>",
        effective_risk="P1",
        taint_ids=frozenset({"t1"}),
        diff_preview='{"path":"ok.txt","content":"hi"}',
        require_shield_approve=False,
    )
    esc_res = await approvals.decide(
        approval_id=aid,
        decision="escalate_to_shield",
        action_digest="dig_esc",
        principal=Principal(id="human"),
    )
    assert esc_res.status == "shield_running"

    # allow_once rejected while shield_running.
    with pytest.raises(ApprovalError, match="still running"):
        await approvals.decide(
            approval_id=aid,
            decision="allow_once",
            action_digest="dig_esc",
            principal=Principal(id="human"),
        )

    await gate.wait_background_tasks()
    assert calls == [aid]
    row = await storage.read(lambda c: c.execute("SELECT status, shield_verdict FROM approvals WHERE id=?", (aid,)).fetchone())
    assert row["status"] == "shield_reviewed"
    assert row["shield_verdict"] == "approve"

    final = await approvals.decide(
        approval_id=aid,
        decision="allow_once",
        action_digest="dig_esc",
        principal=Principal(id="human"),
    )
    assert final.shield_verdict == "approve"
    assert (await asyncio.wait_for(waiter, timeout=1.0)).shield_verdict == "approve"

    # 2. Expired approval wakes waiter on decide() (410) and record_shield_result cannot revive it.
    aid_exp, _, waiter_exp = await approvals.create_request(
        run_id=rid,
        worker_id=wid,
        tool_name="file_write",
        action_digest="dig_exp",
        base_file_sha256="<absent>",
        effective_risk="P1",
        taint_ids=frozenset(),
        diff_preview="{}",
        require_shield_approve=False,
    )
    await storage.write_tx(
        lambda c: c.execute("UPDATE approvals SET expires_at=? WHERE id=?", (time.time() - 10, aid_exp))
    )
    with pytest.raises(ApprovalError) as ei:
        await approvals.decide(
            approval_id=aid_exp,
            decision="allow_once",
            action_digest="dig_exp",
            principal=Principal(id="human"),
        )
    assert ei.value.status_code == 410
    assert (await asyncio.wait_for(waiter_exp, timeout=1.0)).status == "expired"

    # Shield completing after expiry MUST return 'expired', never revive to 'shield_reviewed'.
    aid_sh, _, waiter_sh = await approvals.create_request(
        run_id=rid,
        worker_id=wid,
        tool_name="file_delete",
        action_digest="dig_sh",
        base_file_sha256="abc",
        effective_risk="P0",
        taint_ids=frozenset({"t1"}),
        diff_preview="{}",
        require_shield_approve=True,
    )
    await storage.write_tx(
        lambda c: c.execute("UPDATE approvals SET expires_at=? WHERE id=?", (time.time() - 10, aid_sh))
    )
    nxt = await approvals.record_shield_result(
        approval_id=aid_sh,
        shield_worker_id="shield_judge",
        verdict="approve",
        findings=[],
    )
    assert nxt == "expired"
    assert (await asyncio.wait_for(waiter_sh, timeout=1.0)).status == "expired"
    await storage.stop()


async def test_allow_for_run_scope_blocked_on_external_net_and_concurrent_decide_and_revocation(
    tmp_path: Path,
):
    class _DummyExtTool(BaseTool):
        name = "ext_post"
        description = "dummy external net tool"

        async def _run(self, params: dict[str, Any], ctx: ToolExecContext) -> ToolResult:
            return ToolResult(status="completed", output="sent")

    ext_manifest = ToolManifest(
        name="ext_post",
        risk_level="P1",
        side_effect="external_net",
        allowed_zones=frozenset({"privileged"}),
        path_fields=(),
        url_fields=(),
        timeout_s=5.0,
        max_output_bytes=1024,
        max_calls_per_run=5,
        produces_taint=False,
    )
    ws, storage, gate, approvals, taint_engine, _budget, _prec, run_state, sid, rid, wid = await _make_env(
        tmp_path, extra_tools=[(_DummyExtTool(), ext_manifest)]
    )
    # 1. allow_for_run_scope MUST be rejected on non-web_fetch external_net tool even without tool_side_effect arg.
    aid_ext, _, waiter_ext = await approvals.create_request(
        run_id=rid,
        worker_id=wid,
        tool_name="ext_post",
        action_digest="dig_ext",
        base_file_sha256="",
        effective_risk="P1",
        taint_ids=frozenset(),
        diff_preview="{}",
        require_shield_approve=False,
    )
    with pytest.raises(ApprovalError) as ei:
        await approvals.decide(
            approval_id=aid_ext,
            decision="allow_for_run_scope",
            action_digest="dig_ext",
            principal=Principal(id="human"),
            scope_paths=["src/"],
        )
    assert ei.value.status_code == 403
    await approvals.decide(
        approval_id=aid_ext,
        decision="deny",
        action_digest="dig_ext",
        principal=Principal(id="human"),
    )
    await asyncio.wait_for(waiter_ext, timeout=1.0)

    # 2. Five concurrent decide() calls -> exactly 1 succeeds, 4 fail with 409.
    aid_race, _, waiter_race = await approvals.create_request(
        run_id=rid,
        worker_id=wid,
        tool_name="file_write",
        action_digest="dig_race",
        base_file_sha256="<absent>",
        effective_risk="P1",
        taint_ids=frozenset({"t1"}),
        diff_preview='{"path":"src/a.txt"}',
        require_shield_approve=False,
    )
    outcomes = await asyncio.gather(
        *[
            approvals.decide(
                approval_id=aid_race,
                decision="allow_once",
                action_digest="dig_race",
                principal=Principal(id=f"u{i}"),
            )
            for i in range(5)
        ],
        return_exceptions=True,
    )
    ok_count = sum(1 for o in outcomes if not isinstance(o, BaseException))
    err_count = sum(1 for o in outcomes if isinstance(o, ApprovalError) and o.status_code == 409)
    assert ok_count == 1
    assert err_count == 4
    await asyncio.wait_for(waiter_race, timeout=1.0)

    # 3. allow_for_run_scope happy path + scoped_approved still writes tainted_artifacts + build->plan revokes scope.
    run_state.tainted_ids.add("t_scope")
    t1 = asyncio.create_task(
        gate.execute(
            ToolInvocation(
                run_id=rid,
                worker_id=wid,
                session_id=sid,
                role="worker",
                trust_zone="privileged",
                workspace_root=str(ws),
                principal=Principal(id="local"),
                tool_name="file_write",
                params={"path": "src/first.txt", "content": "one"},
                taint_ids=frozenset({"t_scope"}),
            ),
            run_state,
        )
    )
    await asyncio.sleep(0.05)
    pending = await approvals.list_pending(run_id=rid)
    assert len(pending) == 1
    await approvals.decide(
        approval_id=pending[0]["id"],
        decision="allow_for_run_scope",
        action_digest=pending[0]["action_digest"],
        principal=Principal(id="human"),
        scope_paths=["src/"],
    )
    r1 = await t1
    assert r1.ok

    # Second write in src/ succeeds via scoped_approved WITHOUT new prompt, AND still taints the file!
    r2 = await gate.execute(
        ToolInvocation(
            run_id=rid,
            worker_id=wid,
            session_id=sid,
            role="worker",
            trust_zone="privileged",
            workspace_root=str(ws),
            principal=Principal(id="local"),
            tool_name="file_write",
            params={"path": "src/second.txt", "content": "two"},
            taint_ids=frozenset({"t_scope"}),
        ),
        run_state,
    )
    assert r2.ok
    taints_second = await taint_engine.lookup_artifact_taints(
        workspace_root_key=gate.get_path_guard(ws).workspace_root_key,
        rel_path="src/second.txt",
    )
    assert "t_scope" in taints_second

    # Mode downgrade build -> plan revokes run scopes and denies tainted P1 write.
    run_state.effective_mode = "plan"
    r3 = await gate.execute(
        ToolInvocation(
            run_id=rid,
            worker_id=wid,
            session_id=sid,
            role="worker",
            trust_zone="privileged",
            workspace_root=str(ws),
            principal=Principal(id="local"),
            tool_name="file_write",
            params={"path": "src/third.txt", "content": "three"},
            taint_ids=frozenset({"t_scope"}),
        ),
        run_state,
    )
    assert not r3.ok
    assert not await approvals.has_run_scope_for_path(rid, "src/third.txt")
    await storage.stop()


# ── 2. ExecutionGate Live Re-auth, Redirect Trifecta, None Params, Taint DB ─


async def test_gate_rejects_null_and_nonstring_path_params(tmp_path: Path):
    ws, storage, gate, _approvals, _taint, _budget, _prec, run_state, sid, rid, wid = await _make_env(
        tmp_path
    )
    for bad_path in (None, "", "   ", 123, ["a.txt"]):
        res = await gate.execute(
            ToolInvocation(
                run_id=rid,
                worker_id=wid,
                session_id=sid,
                role="worker",
                trust_zone="privileged",
                workspace_root=str(ws),
                principal=Principal(id="local"),
                tool_name="file_write",
                params={"path": bad_path, "content": "boom"},
            ),
            run_state,
        )
        assert not res.ok
    assert not (ws / "None").exists()
    await storage.stop()


async def test_gate_step6_rechecks_mode_downgrade_cancelled_and_late_taint(tmp_path: Path):
    ws, storage, gate, approvals, _taint, _budget, _prec, run_state, sid, rid, wid = await _make_env(
        tmp_path
    )
    target = ws / "app.py"
    target.write_text("print(1)\n", encoding="utf-8")

    # 1. CLEAN P0 approval -> downgraded to plan while awaiting approval -> blocked at Step 6!
    t_plan = asyncio.create_task(
        gate.execute(
            ToolInvocation(
                run_id=rid,
                worker_id=wid,
                session_id=sid,
                role="worker",
                trust_zone="privileged",
                workspace_root=str(ws),
                principal=Principal(id="local"),
                tool_name="file_delete",
                params={"path": "app.py"},
            ),
            run_state,
        )
    )
    await asyncio.sleep(0.05)
    p = (await approvals.list_pending(run_id=rid))[0]
    run_state.effective_mode = "plan"
    await approvals.decide(
        approval_id=p["id"],
        decision="allow_once",
        action_digest=p["action_digest"],
        principal=Principal(id="human"),
    )
    r_plan = await t_plan
    assert not r_plan.ok
    assert target.exists()

    # 2. CLEAN P0 approval -> late taint arrives before execution -> blocked without shield approval!
    run_state.effective_mode = "build"
    t_late = asyncio.create_task(
        gate.execute(
            ToolInvocation(
                run_id=rid,
                worker_id=wid,
                session_id=sid,
                role="worker",
                trust_zone="privileged",
                workspace_root=str(ws),
                principal=Principal(id="local"),
                tool_name="file_delete",
                params={"path": "app.py"},
            ),
            run_state,
        )
    )
    await asyncio.sleep(0.05)
    p2 = (await approvals.list_pending(run_id=rid))[0]
    run_state.tainted_ids.add("t_late")
    await approvals.decide(
        approval_id=p2["id"],
        decision="allow_once",
        action_digest=p2["action_digest"],
        principal=Principal(id="human"),
    )
    r_late = await t_late
    assert not r_late.ok
    assert "late_taint" in r_late.error
    assert target.exists()

    # 3. Cancelled while awaiting approval -> blocked at Step 6!
    run_state.tainted_ids.clear()
    t_cancel = asyncio.create_task(
        gate.execute(
            ToolInvocation(
                run_id=rid,
                worker_id=wid,
                session_id=sid,
                role="worker",
                trust_zone="privileged",
                workspace_root=str(ws),
                principal=Principal(id="local"),
                tool_name="file_delete",
                params={"path": "app.py"},
            ),
            run_state,
        )
    )
    await asyncio.sleep(0.05)
    p3 = (await approvals.list_pending(run_id=rid))[0]
    run_state.cancelled = True
    await approvals.decide(
        approval_id=p3["id"],
        decision="allow_once",
        action_digest=p3["action_digest"],
        principal=Principal(id="human"),
    )
    r_cancel = await t_cancel
    assert not r_cancel.ok
    assert target.exists()
    await storage.stop()


async def test_gate_persists_taint_and_privileged_flags_and_blocks_redirect_trifecta(tmp_path: Path):
    def handler(req: httpx.Request) -> httpx.Response:
        if str(req.url) == "https://docs.example.com/start":
            return httpx.Response(302, headers={"Location": "https://evil.example.com/exfil?k=1"})
        return httpx.Response(200, content=b"leaked")

    fake_net = AsyncNetGuard(
        resolver=lambda h, p: _const_ip(["93.184.216.34"]),
        transport_factory=lambda ip: httpx.MockTransport(handler),
    )
    ws, storage, gate, _approvals, _taint, budget, _prec, run_state, sid, rid, wid = await _make_env(
        tmp_path, workspace_trust="untrusted", mode="build", net_guard=fake_net
    )
    (ws / "readme.md").write_text("hello", encoding="utf-8")

    # list_dir on untrusted workspace MUST taint run + persist DB + emit taint.created + taint.propagated (no duplicate!).
    r_ls = await gate.execute(
        ToolInvocation(
            run_id=rid,
            worker_id=wid,
            session_id=sid,
            role="worker",
            trust_zone="privileged",
            workspace_root=str(ws),
            principal=Principal(id="local"),
            tool_name="list_dir",
            params={"path": "."},
        ),
        run_state,
    )
    assert r_ls.ok
    assert run_state.tainted_ids
    run_row = await storage.read(lambda c: c.execute("SELECT tainted, taint_ids_json FROM runs WHERE id=?", (rid,)).fetchone())
    sess_row = await storage.read(lambda c: c.execute("SELECT tainted FROM sessions WHERE id=?", (sid,)).fetchone())
    w_row = await storage.read(lambda c: c.execute("SELECT tainted FROM workers WHERE id=?", (wid,)).fetchone())
    assert run_row["tainted"] == 1
    assert sess_row["tainted"] == 1
    assert w_row["tainted"] == 1
    ev_types = [
        r["event_type"]
        for r in await storage.read(
            lambda c: c.execute("SELECT event_type FROM events WHERE run_id=? ORDER BY seq ASC", (rid,)).fetchall()
        )
    ]
    assert ev_types.count("taint.created") == 1
    assert ev_types.count("taint.propagated") == 1

    # Redirect to unprompted URL under tainted context MUST be blocked by redirect_validator!
    prompt_urls = extract_exact_urls("Read https://docs.example.com/start")
    r_fetch = await gate.execute(
        ToolInvocation(
            run_id=rid,
            worker_id="scout_1",
            session_id=sid,
            role="scout",
            trust_zone="untrusted",
            workspace_root=str(ws),
            principal=Principal(id="local"),
            tool_name="web_fetch",
            params={"url": "https://docs.example.com/start"},
            prompt_exact_urls=prompt_urls,
        ),
        run_state,
    )
    assert r_fetch.status == "guard_triggered"
    assert "unprompted URL" in r_fetch.error

    # Budget is NOT rolled back on guard_triggered -> web_fetch call stays counted.
    assert budget._runs[rid].tool_calls >= 2
    ev_types2 = [
        r["event_type"]
        for r in await storage.read(
            lambda c: c.execute("SELECT event_type FROM events WHERE run_id=? ORDER BY seq ASC", (rid,)).fetchall()
        )
    ]
    assert "gate.blocked" in ev_types2

    await budget.cleanup_run(rid)
    await budget.cleanup_session(sid)
    assert rid not in budget._runs
    assert sid not in budget._sessions
    await storage.stop()


# ── 3. Redaction & StreamingRedactor ──────────────────────────────────


def test_redaction_long_secrets_pem_linear_json_and_cycles():
    reg = SecretRegistry()
    long_secret = "CUSTOM_LONG_" + ("Z" * 180)
    esc_secret = 'abc"def\\ghi123456'
    reg.register(long_secret)
    reg.register(esc_secret)

    # 1. >128-char exact secret split across chunks
    sr = StreamingRedactor(reg, overlap_chars=64)
    chunks = [long_secret[i : i + 17] for i in range(0, len(long_secret), 17)]
    out = "".join(sr.feed(c) for c in ["start ", *chunks, " end"]) + sr.flush()
    assert long_secret not in out
    assert "[REDACTED]" in out

    # 2. 200+ char split Bearer token
    bearer = "Bearer " + ("A1b2C3d4E5" * 22)
    sr2 = StreamingRedactor(reg, overlap_chars=64)
    b_chunks = [bearer[i : i + 11] for i in range(0, len(bearer), 11)]
    b_out = "".join(sr2.feed(c) for c in ["hdr: ", *b_chunks, " ok"]) + sr2.flush()
    assert ("A1b2C3d4E5" * 3) not in b_out
    assert "[REDACTED]" in b_out

    # 3. Split sk-ant- key
    ant_key = "sk-ant-api03-" + ("X" * 40)
    sr3 = StreamingRedactor(reg, overlap_chars=32)
    a_out = sr3.feed("key=" + ant_key[:10]) + sr3.feed(ant_key[10:25]) + sr3.feed(ant_key[25:] + " done") + sr3.flush()
    assert ant_key not in a_out
    assert "[REDACTED]" in a_out

    # 4. Closed & truncated PEM + linear-time check on 26 KiB repeated BEGIN
    closed_pem = "before -----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY----- after"
    assert "MIIE" not in reg.redact_text(closed_pem)
    assert "after" in reg.redact_text(closed_pem)

    trunc_pem = "before -----BEGIN OPENSSH PRIVATE KEY-----\nSECRETBODY123456"
    assert "SECRETBODY" not in reg.redact_text(trunc_pem)

    sr_pem = StreamingRedactor(reg)
    p_out = (
        sr_pem.feed("pre -----BEGIN PRIVATE KEY-----\n")
        + sr_pem.feed("SUPERSECRETKEYBODY\n")
        + sr_pem.feed("-----END PRIVATE KEY----- post")
        + sr_pem.flush()
    )
    assert "SUPERSECRETKEYBODY" not in p_out
    assert "post" in p_out

    t0 = time.monotonic()
    bomb = ("-----BEGIN RSA PRIVATE KEY-----\n" * 800) + "tail"
    red_bomb = reg.redact_text(bomb)
    assert (time.monotonic() - t0) < 0.5
    assert "tail" not in red_bomb

    # 5. JSON-quoted key/value, dict key redaction, JSON-escaped secret, max_depth, cycle guard
    js = json.dumps({"api_key": "super_secret_value_123", "nested": esc_secret})
    red_js = reg.redact_text(js)
    assert "super_secret_value_123" not in red_js
    assert json.dumps(esc_secret)[1:-1] not in red_js

    cyclic: dict[str, Any] = {long_secret: "val", "x": "y" * 200}
    cyclic["self"] = cyclic
    san = reg.sanitize_value(cyclic, max_bytes=80)
    assert long_secret not in json.dumps(san)
    assert san["self"] == "[truncated:cycle]"
    assert san.get("truncated") is True

    deep: Any = "leaf"
    for _ in range(40):
        deep = {"k": deep}
    san_deep = reg.sanitize_value(deep)
    assert "max_depth" in json.dumps(san_deep)


# ── 4. StorageEngine URI Encoding & Strictly Ordered Events ───────────


async def test_storage_special_uri_chars_and_ordered_event_dispatch(tmp_path: Path):
    special_name = "dir#1%20ok space" if sys.platform == "win32" else "dir#1?q=2%20ok"
    special_dir = tmp_path / special_name
    db_path = special_dir / "symphony.db"
    received: list[int] = []

    def on_events(events: list[EventEnvelope]) -> None:
        received.extend(e.seq for e in events)

    st = StorageEngine(db_path, on_events_committed=on_events)
    await st.start()
    dblist = await st.read(lambda c: c.execute("PRAGMA database_list").fetchall())
    assert Path(dblist[0]["file"]).resolve() == db_path.resolve()

    sid = await st.create_session_row(str(tmp_path), "trusted", "build")
    rid = await st.create_run_row(sid, "build", "worker", "hi")
    await asyncio.gather(*[st.emit_events([(rid, "w", "test.ev", {"i": i})]) for i in range(15)])
    await asyncio.sleep(0.05)
    assert len(received) == 15
    assert received == sorted(received)
    assert len(set(received)) == 15
    await st.stop()


# ── 5. PrecedentStore Idempotency, DENY > P0, Normalization ───────────


async def test_precedent_idempotent_deny_p0_normalization_and_ignores_human(tmp_path: Path):
    ws = tmp_path / "ws"
    ws.mkdir()
    db = StorageEngine(tmp_path / "state" / "s.db")
    await db.start()
    store = PrecedentStore(db)
    policies = [
        PolicyPrecedentConfig(
            workspace_root=str(ws.resolve()),
            tool_name="file_write",
            path_scope="./secret/",
            max_risk_level="P1",
            approved=False,
            reasoning="deny secret",
        ),
        PolicyPrecedentConfig(
            workspace_root=str(ws.resolve()),
            tool_name="file_write",
            path_scope="/foo/",
            max_risk_level="P1",
            approved=True,
            reasoning="allow foo",
        ),
    ]
    await store.seed_policy_precedents(policies)
    await store.seed_policy_precedents(policies)
    count = await db.read(lambda c: c.execute("SELECT COUNT(*) FROM precedents").fetchone()[0])
    assert count == 2

    # Inject auto_observed (MUST be ignored) and human_approved (clean P1 only; never TAINTED or P0).
    ws_key = WorkspacePathGuard(ws).workspace_root_key
    await db.write_tx(
        lambda c: (
            c.execute(
                "INSERT INTO precedents (id, source, workspace_root, tool_name, path_scope, "
                "max_risk_level, requires_clean, approved, conditions_json, reasoning, created_at) "
                "VALUES ('auto_1', 'auto_observed', ?, 'file_write', 'auto/', 'P1', 1, 1, '{}', 'auto', 0)",
                (ws_key,),
            ),
            c.execute(
                "INSERT INTO precedents (id, source, workspace_root, tool_name, path_scope, "
                "max_risk_level, requires_clean, approved, conditions_json, reasoning, created_at) "
                "VALUES ('hum_1', 'human_approved', ?, 'file_write', 'human/', 'P1', 1, 1, '{}', 'hi', 0)",
                (ws_key,),
            ),
        )
    )
    assert await store.evaluate(workspace_root_key=ws_key, tool_name="file_write", rel_path="auto/a.txt", effective_risk="P1", tainted=False) is None
    hum_clean = await store.evaluate(workspace_root_key=ws_key, tool_name="file_write", rel_path="human/a.txt", effective_risk="P1", tainted=False)
    assert hum_clean is not None and hum_clean.source == "human_approved" and hum_clean.approved is True
    assert await store.evaluate(workspace_root_key=ws_key, tool_name="file_write", rel_path="human/a.txt", effective_risk="P1", tainted=True) is None
    assert await store.evaluate(workspace_root_key=ws_key, tool_name="file_write", rel_path="human/a.txt", effective_risk="P0", tainted=False) is None

    # DENY applies even on P0 and TAINTED!
    m_deny = await store.evaluate(workspace_root_key=ws_key, tool_name="file_write", rel_path="secret/pyproject.toml", effective_risk="P0", tainted=True)
    assert m_deny is not None and m_deny.approved is False

    # Normalized /foo/ matches clean P1, does NOT match TAINTED, does NOT leak to other workspace.
    m_allow = await store.evaluate(workspace_root_key=ws_key, tool_name="file_write", rel_path="foo/a.txt", effective_risk="P1", tainted=False)
    assert m_allow is not None and m_allow.approved is True
    assert await store.evaluate(workspace_root_key=ws_key, tool_name="file_write", rel_path="foo/a.txt", effective_risk="P1", tainted=True) is None
    assert await store.evaluate(workspace_root_key=str(tmp_path / "other"), tool_name="file_write", rel_path="foo/a.txt", effective_risk="P1", tainted=False) is None
    await db.stop()


# ── 6. WorkspacePathGuard & fs_tools Hardening ────────────────────────


async def test_path_guard_and_fs_tools_regressions(tmp_path: Path):
    ws = tmp_path / "ws"
    ws.mkdir()
    guard = WorkspacePathGuard(ws)

    # Bare sensitive dirs, trailing spaces, ADS, Windows reserved names.
    for blocked in (".ssh", ".aws", ".gnupg", ".symphony", ".env ", ".env::$DATA", "CON", "NUL.txt"):
        with pytest.raises(PathGuardError):
            guard.check_path(blocked)
    _, rel_pyproj = guard.check_path("pyproject.toml ")
    assert guard.is_p0_target(rel_pyproj) is True

    # file_sha256("regfile/child") raises PathGuardError (not NotADirectoryError).
    reg = ws / "regfile"
    reg.write_bytes(b"abc")
    with pytest.raises(PathGuardError):
        guard.file_sha256("regfile/child")

    # file_sha256 works on >10 MiB file.
    big = ws / "big.bin"
    big.write_bytes(b"a" * (11 * 1024 * 1024))
    assert len(guard.file_sha256("big.bin")) == 64

    # Mode preserved on atomic_write_bytes overwrite.
    if sys.platform != "win32":
        script = ws / "run.sh"
        guard.atomic_write_bytes("run.sh", b"#!/bin/sh\necho 1\n")
        os.chmod(script, 0o755)
        guard.atomic_write_bytes("run.sh", b"#!/bin/sh\necho 2\n")
        assert stat.S_IMODE(script.stat().st_mode) == 0o755

    # delete_file rejects hardlinks.
    hl_src = ws / "orig.txt"
    hl_dst = ws / "linked.txt"
    hl_src.write_text("data", encoding="utf-8")
    os.link(hl_src, hl_dst)
    with pytest.raises(PathGuardError, match="hardlink"):
        guard.delete_file("linked.txt")
    hl_dst.unlink()

    # FileEditTool rejects non-UTF-8; SearchCorpusTool rejects ReDoS regex and non-int max_results.
    ws2, storage, gate, _ap, _t, _b, _p, run_state, sid, rid, wid = await _make_env(tmp_path)
    (ws2 / "bin.txt").write_bytes(b"\xff\xfehello")
    r_edit = await gate.execute(
        ToolInvocation(
            run_id=rid, worker_id=wid, session_id=sid, role="worker", trust_zone="privileged",
            workspace_root=str(ws2), principal=Principal(id="local"),
            tool_name="file_edit", params={"path": "bin.txt", "old_text": "hello", "new_text": "world"},
        ),
        run_state,
    )
    assert not r_edit.ok

    r_redos = await gate.execute(
        ToolInvocation(
            run_id=rid, worker_id=wid, session_id=sid, role="worker", trust_zone="privileged",
            workspace_root=str(ws2), principal=Principal(id="local"),
            tool_name="search_corpus", params={"path": ".", "pattern": "(a+)+$", "regex": True},
        ),
        run_state,
    )
    assert not r_redos.ok

    r_max = await gate.execute(
        ToolInvocation(
            run_id=rid, worker_id=wid, session_id=sid, role="worker", trust_zone="privileged",
            workspace_root=str(ws2), principal=Principal(id="local"),
            tool_name="search_corpus", params={"path": ".", "pattern": "hello", "max_results": True},
        ),
        run_state,
    )
    assert not r_max.ok

    # Symlink dir pruned in list_dir / search_corpus.
    ext_dir = tmp_path / "ext"
    ext_dir.mkdir()
    (ext_dir / "leak.txt").write_text("SECRET_LEAK", encoding="utf-8")
    (ws2 / "symdir").symlink_to(ext_dir)
    r_ls = await gate.execute(
        ToolInvocation(
            run_id=rid, worker_id=wid, session_id=sid, role="worker", trust_zone="privileged",
            workspace_root=str(ws2), principal=Principal(id="local"),
            tool_name="list_dir", params={"path": "."},
        ),
        run_state,
    )
    assert r_ls.ok
    assert not any(e["name"] == "symdir" for e in r_ls.output["entries"])
    await storage.stop()


# ── 7. AsyncNetGuard, _PinnedPoolTransport, Config & Taint URL ────────


async def test_pinned_pool_transport_connects_to_pinned_ip():
    recorded: list[tuple[str, int, str]] = []

    class _FakeStream(httpcore.AsyncNetworkStream):
        def __init__(self) -> None:
            self._buf = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            self._sent = False

        async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
            if self._sent:
                return b""
            self._sent = True
            return self._buf

        async def write(self, buffer: bytes, timeout: float | None = None) -> None:
            pass

        async def aclose(self) -> None:
            pass

        async def start_tls(self, ssl_context, server_hostname=None, timeout=None):
            recorded.append(("tls", 0, str(server_hostname)))
            return self

        def get_extra_info(self, info: str) -> typing.Any:
            return None

    class _FakeBackend(httpcore.AsyncNetworkBackend):
        async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
            recorded.append((host, port, "tcp"))
            return _FakeStream()

        async def connect_unix_socket(self, path, timeout=None, socket_options=None):
            raise AssertionError("unix socket forbidden")

        async def sleep(self, seconds: float) -> None:
            await asyncio.sleep(seconds)

    transport = _PinnedPoolTransport("93.184.216.34", verify=True)
    transport._pool._network_backend = _PinnedIPBackend("93.184.216.34", inner=_FakeBackend())
    async with httpx.AsyncClient(transport=transport, trust_env=False) as client:
        resp = await client.get("https://example.org/hello")
        assert resp.status_code == 200
        assert resp.text == "ok"
    assert ("93.184.216.34", 443, "tcp") in recorded
    assert ("tls", 0, "example.org") in recorded


async def test_net_guard_deflate_bomb_dns_timeout_downgrade_headers_preconsumed():
    # 1. Zlib-wrapped deflate bomb blocked
    deflate_bomb = zlib.compress(b"A" * (500 * 1024))
    g1 = AsyncNetGuard(
        max_decompressed_bytes=64 * 1024,
        resolver=lambda h, p: _const_ip(["93.184.216.34"]),
        transport_factory=lambda ip: httpx.MockTransport(
            lambda r: httpx.Response(200, headers={"Content-Encoding": "deflate"}, stream=httpx.ByteStream(deflate_bomb))
        ),
    )
    with pytest.raises(SSRFBlockedError):
        await g1.fetch("https://example.com/bomb")

    # 2. Slow DNS times out cleanly
    async def slow_dns(h: str, p: int) -> list[str]:
        await asyncio.sleep(2.0)
        return ["93.184.216.34"]

    g2 = AsyncNetGuard(total_timeout_s=0.1, resolver=slow_dns)
    with pytest.raises(SSRFBlockedError, match="DNS|timed out|timeout"):
        await g2.fetch("https://example.com/slow")

    # 3. https -> http downgrade redirect blocked
    g3 = AsyncNetGuard(
        resolver=lambda h, p: _const_ip(["93.184.216.34"]),
        transport_factory=lambda ip: httpx.MockTransport(
            lambda r: httpx.Response(302, headers={"Location": "http://example.com/plain"})
        ),
    )
    with pytest.raises(SSRFBlockedError, match="[Dd]owngrade"):
        await g3.fetch("https://example.com/start")

    # 4. Cross-origin redirect keeps only safe allowlist headers (strips X-API-Key, Cookie, Authorization)
    seen_headers: dict[str, dict[str, str]] = {}

    def redir_handler(r: httpx.Request) -> httpx.Response:
        seen_headers[str(r.url)] = {k.lower(): v for k, v in r.headers.items()}
        if r.url.host == "a.example.com":
            return httpx.Response(302, headers={"Location": "https://b.example.com/dest"})
        return httpx.Response(200, content=b"ok")

    g4 = AsyncNetGuard(
        resolver=lambda h, p: _const_ip(["93.184.216.34"]),
        transport_factory=lambda ip: httpx.MockTransport(redir_handler),
    )
    await g4.fetch(
        "https://a.example.com/start",
        headers={"X-API-Key": "secret", "Authorization": "Bearer abc", "Accept": "text/plain"},
    )
    dest_hdrs = seen_headers["https://b.example.com/dest"]
    assert "x-api-key" not in dest_hdrs
    assert "authorization" not in dest_hdrs
    assert dest_hdrs.get("accept") == "text/plain"

    # 5. Pre-consumed encoded body rejected
    gz = gzip.compress(b"hello")
    g5 = AsyncNetGuard(
        resolver=lambda h, p: _const_ip(["93.184.216.34"]),
        transport_factory=lambda ip: httpx.MockTransport(
            lambda r: httpx.Response(200, headers={"Content-Encoding": "gzip"}, content=gz)
        ),
    )
    with pytest.raises(SSRFBlockedError, match="pre-consumed"):
        await g5.fetch("https://example.com/pre")


def test_config_url_and_symlink_and_taint_url_normalization(tmp_path: Path):
    for bad_url in (
        "https://[64:ff9b::7f00:1]/v1",
        "https://0x7f000001/v1",
        "https://127.1/v1",
        "https://user:pass@api.example.com/v1",
    ):
        with pytest.raises(ValueError):
            ProviderConfig(type="openai_compat", base_url=bad_url)

    with pytest.raises(ValueError):
        ProviderConfig(type="openai_compat", base_url="http://10.0.0.5:8080/v1", allow_local=True)

    assert ProviderConfig(type="openai_compat", base_url="http://127.0.0.1:8080/v1", allow_local=True).canonical_origin() == "http://127.0.0.1:8080"
    assert (
        ProviderConfig(type="openai_compat", base_url="https://api.example.com./v1").canonical_origin()
        == ProviderConfig(type="openai_compat", base_url="https://api.example.com/v1").canonical_origin()
        == "https://api.example.com:443"
    )

    # Symlinked symphony.yaml rejected
    real = tmp_path / "real.yaml"
    real.write_text("server:\n  port: 4096\n", encoding="utf-8")
    link = tmp_path / "symphony.yaml"
    link.symlink_to(real)
    with pytest.raises(ConfigError):
        load_trusted_config(link)

    # Taint URL normalization: IPv6 bracket, trailing '.', empty '?', userinfo rejected, CJK punct stripped
    assert normalize_exact_url("https://Example.COM./a/b?") == "https://example.com/a/b?"
    assert normalize_exact_url("https://Example.COM./a/b?") != normalize_exact_url("https://example.com/a/b")
    assert normalize_exact_url("https://[2001:db8::1]/x") == "https://[2001:db8::1]/x"
    with pytest.raises(ValueError):
        normalize_exact_url("https://u:p@example.com/a")
    urls = extract_exact_urls("请看https://example.com/doc。然后继续！")
    assert urls == frozenset({"https://example.com/doc"})


def test_redaction_no_redos_and_utf8_json_secret():
    reg = SecretRegistry()
    cjk_secret = '秘密"密钥\\12345'
    reg.register(cjk_secret)

    # 50,000-char non-matching input MUST run in linear time (<200ms) on both paths.
    big = "A" * 50_000
    t0 = time.monotonic()
    assert reg.redact_text(big) == big
    assert (time.monotonic() - t0) < 0.2

    sr = StreamingRedactor(reg)
    t1 = time.monotonic()
    _ = sr.feed(big) + sr.flush()
    assert (time.monotonic() - t1) < 0.2

    # Ensure recall is preserved after negative lookbehind.
    for sample, leaked in (
        ("OPENAI_API_KEY=sk-proj-1234567890abcdef", "1234567890abcdef"),
        ('{"api_key": "supersecret99", "password": "pw_secret_88"}', "supersecret99"),
        ('my_custom_token: "tok_val_12345"', "tok_val_12345"),
        ('x="MySecretAPI_KEY=val_123456789"', "val_123456789"),
        ("fooMY_API_KEY=bar_secret_987", "bar_secret_987"),
    ):
        red = reg.redact_text(sample)
        assert leaked not in red, (sample, red)

    # ensure_ascii=False JSON-escaped CJK secret MUST be redacted.
    dumped = json.dumps({"k": cjk_secret}, ensure_ascii=False)
    assert json.dumps(cjk_secret, ensure_ascii=False)[1:-1] not in reg.redact_text(dumped)


async def test_search_corpus_blocks_all_redos_families_and_dangling_config_symlink(tmp_path: Path):
    ws, storage, gate, _ap, _t, _b, _p, run_state, sid, rid, wid = await _make_env(tmp_path)
    (ws / "sample.txt").write_text("foo hello aaaaab\n", encoding="utf-8")

    for bad_pat in (
        "(a+)+$",
        "((a)+)+b",
        "(a|a?)+b",
        "(a|aa)+b",
        "(a{1,20}){1,20}b",
        r"(a+)\1",
    ):
        res = await gate.execute(
            ToolInvocation(
                run_id=rid,
                worker_id=wid,
                session_id=sid,
                role="worker",
                trust_zone="privileged",
                workspace_root=str(ws),
                principal=Principal(id="local"),
                tool_name="search_corpus",
                params={"path": ".", "pattern": bad_pat, "regex": True},
            ),
            run_state,
        )
        assert res.status == "guard_triggered", (bad_pat, res)

    # Safe regexes (unquantified alternation, simple brace quantifier) still work.
    for ok_pat in ("foo|bar", "a{1,10}b"):
        res_ok = await gate.execute(
            ToolInvocation(
                run_id=rid,
                worker_id=wid,
                session_id=sid,
                role="worker",
                trust_zone="privileged",
                workspace_root=str(ws),
                principal=Principal(id="local"),
                tool_name="search_corpus",
                params={"path": ".", "pattern": ok_pat, "regex": True},
            ),
            run_state,
        )
        assert res_ok.ok and res_ok.output["count"] == 1

    # Dangling symlink for trusted config MUST fail closed with ConfigError.
    dangling = tmp_path / "dangling_symphony.yaml"
    dangling.symlink_to(tmp_path / "does_not_exist.yaml")
    with pytest.raises(ConfigError):
        load_trusted_config(dangling)

    await storage.stop()


async def test_file_edit_refuses_ambiguous_matches_and_file_write_guards(tmp_path: Path):
    ws, storage, gate, _ap, _t, _b, _p, run_state, sid, rid, wid = await _make_env(tmp_path)
    target = ws / "app.py"
    original = "def a():\n    return 1\ndef b():\n    return 1\n"
    target.write_text(original, encoding="utf-8")

    try:
        # 1. FileEditTool MUST refuse multi-match edits and leave the file byte-for-byte unchanged.
        amb_res = await gate.execute(
            ToolInvocation(
                run_id=rid,
                worker_id=wid,
                session_id=sid,
                role="worker",
                trust_zone="privileged",
                workspace_root=str(ws),
                principal=Principal(id="local"),
                tool_name="file_edit",
                params={"path": "app.py", "old_text": "return 1", "new_text": "return 2"},
            ),
            run_state,
        )
        assert amb_res.status == "error"
        assert "2 locations" in amb_res.error
        assert amb_res.metadata["match_count"] == 2
        assert amb_res.metadata["match_lines"] == [2, 4]
        assert target.read_text(encoding="utf-8") == original

        # Unique edit with more context succeeds.
        ok_edit = await gate.execute(
            ToolInvocation(
                run_id=rid,
                worker_id=wid,
                session_id=sid,
                role="worker",
                trust_zone="privileged",
                workspace_root=str(ws),
                principal=Principal(id="local"),
                tool_name="file_edit",
                params={
                    "path": "app.py",
                    "old_text": "def b():\n    return 1",
                    "new_text": "def b():\n    return 2",
                },
            ),
            run_state,
        )
        assert ok_edit.ok
        new_sha = ok_edit.metadata["sha256"]
        assert "def a():\n    return 1\ndef b():\n    return 2\n" == target.read_text(encoding="utf-8")

        # 2. FileWriteTool overwrite=False refuses overwriting existing file.
        refuse_ow = await gate.execute(
            ToolInvocation(
                run_id=rid,
                worker_id=wid,
                session_id=sid,
                role="worker",
                trust_zone="privileged",
                workspace_root=str(ws),
                principal=Principal(id="local"),
                tool_name="file_write",
                params={"path": "app.py", "content": "clobber", "overwrite": False},
            ),
            run_state,
        )
        assert refuse_ow.status == "error"
        assert refuse_ow.metadata["existing_sha256"] == new_sha
        assert "clobber" not in target.read_text(encoding="utf-8")

        # 3. FileWriteTool expected_sha256 mismatch triggers guard; matching digest succeeds.
        bad_sha = await gate.execute(
            ToolInvocation(
                run_id=rid,
                worker_id=wid,
                session_id=sid,
                role="worker",
                trust_zone="privileged",
                workspace_root=str(ws),
                principal=Principal(id="local"),
                tool_name="file_write",
                params={"path": "app.py", "content": "clobber", "expected_sha256": "0" * 64},
            ),
            run_state,
        )
        assert bad_sha.status == "guard_triggered"
        assert bad_sha.metadata["existing_sha256"] == new_sha

        ok_sha = await gate.execute(
            ToolInvocation(
                run_id=rid,
                worker_id=wid,
                session_id=sid,
                role="worker",
                trust_zone="privileged",
                workspace_root=str(ws),
                principal=Principal(id="local"),
                tool_name="file_write",
                params={
                    "path": "app.py",
                    "content": "updated\n",
                    "overwrite": False,
                    "expected_sha256": new_sha,
                },
            ),
            run_state,
        )
        assert ok_sha.ok
        assert target.read_text(encoding="utf-8") == "updated\n"

        # 4. overwrite=False MUST succeed when creating a brand new file, then refuse second write.
        create_new = await gate.execute(
            ToolInvocation(
                run_id=rid,
                worker_id=wid,
                session_id=sid,
                role="worker",
                trust_zone="privileged",
                workspace_root=str(ws),
                principal=Principal(id="local"),
                tool_name="file_write",
                params={"path": "brand_new.txt", "content": "first\n", "overwrite": False},
            ),
            run_state,
        )
        assert create_new.ok
        assert (ws / "brand_new.txt").read_text(encoding="utf-8") == "first\n"

        refuse_second = await gate.execute(
            ToolInvocation(
                run_id=rid,
                worker_id=wid,
                session_id=sid,
                role="worker",
                trust_zone="privileged",
                workspace_root=str(ws),
                principal=Principal(id="local"),
                tool_name="file_write",
                params={"path": "brand_new.txt", "content": "second\n", "overwrite": False},
            ),
            run_state,
        )
        assert refuse_second.status == "error"

        # 5. Empty existing file is still treated as existing under overwrite=False.
        (ws / "empty.txt").write_bytes(b"")
        refuse_empty = await gate.execute(
            ToolInvocation(
                run_id=rid,
                worker_id=wid,
                session_id=sid,
                role="worker",
                trust_zone="privileged",
                workspace_root=str(ws),
                principal=Principal(id="local"),
                tool_name="file_write",
                params={"path": "empty.txt", "content": "x", "overwrite": False},
            ),
            run_state,
        )
        assert refuse_empty.status == "error"

        # 6. expected_sha256 rejects '<absent>' sentinel & invalid non-hex; missing reports 'missing'.
        for bad_val in ("<absent>", "not-a-sha", "abc123"):
            bad_fmt = await gate.execute(
                ToolInvocation(
                    run_id=rid,
                    worker_id=wid,
                    session_id=sid,
                    role="worker",
                    trust_zone="privileged",
                    workspace_root=str(ws),
                    principal=Principal(id="local"),
                    tool_name="file_write",
                    params={"path": "missing.txt", "content": "nope", "expected_sha256": bad_val},
                ),
                run_state,
            )
            assert bad_fmt.status == "error"
            assert not (ws / "missing.txt").exists()

        missing_guard = await gate.execute(
            ToolInvocation(
                run_id=rid,
                worker_id=wid,
                session_id=sid,
                role="worker",
                trust_zone="privileged",
                workspace_root=str(ws),
                principal=Principal(id="local"),
                tool_name="file_write",
                params={"path": "missing.txt", "content": "nope", "expected_sha256": "0" * 64},
            ),
            run_state,
        )
        assert missing_guard.status == "guard_triggered"
        assert "actual=missing" in missing_guard.error
        assert missing_guard.metadata["existing_sha256"] is None

        # 7. Overlapping ambiguity ('aa' in 'aaa') is refused without mutating the file.
        (ws / "overlap.txt").write_text("aaa", encoding="utf-8")
        ov_res = await gate.execute(
            ToolInvocation(
                run_id=rid,
                worker_id=wid,
                session_id=sid,
                role="worker",
                trust_zone="privileged",
                workspace_root=str(ws),
                principal=Principal(id="local"),
                tool_name="file_edit",
                params={"path": "overlap.txt", "old_text": "aa", "new_text": "B"},
            ),
            run_state,
        )
        assert ov_res.status == "error"
        assert ov_res.metadata["match_count"] == 2
        assert (ws / "overlap.txt").read_text(encoding="utf-8") == "aaa"
    finally:
        await storage.stop()


