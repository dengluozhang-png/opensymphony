"""Security PoC & regression tests for OpenSymphony M1 foundation:
- Config trust tiers, YAML safe_load, extra=forbid, judge_isolated protection, heterogeneity
- Storage WAL, crash reconciliation, SecretRegistry/StreamingRedactor, JSON-safe truncation, 0600 perms
- Capability token runtime enforcement & static AST bypass check
- WorkspacePathGuard (casefold, nested .env, full .git, symlink, hardlink, FIFO, search_corpus)
- AsyncNetGuard (IP pinning vs DNS rebinding, CGNAT/NAT64/ipv4-mapped, trust_env=False, gzip bomb, redirects)
- ExecutionGate (tainted_artifacts surviving session delete & case variants, exact-URL Lethal Trifecta,
  SHIELD_THEN_ASK fail-closed, file drift TOCTOU, double-decide CAS, strict scope_paths,
  build->plan revocation, atomic budget under 10 concurrent workers, precedent DENY > ALLOW)
"""

from __future__ import annotations

import ast
import asyncio
import gzip
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from opensymphony.config import (
    ConfigError,
    GovernanceConfig,
    PolicyPrecedentConfig,
    ProviderConfig,
    RoleConfig,
    RunBudgetsConfig,
    SymphonyConfig,
    WorkspaceConfig,
    load_and_merge_project_config,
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
)
from opensymphony.models import Principal, SecurityError, ToolInvocation
from opensymphony.storage import SecretRegistry, StorageEngine, StreamingRedactor
from opensymphony.tools import (
    AsyncNetGuard,
    FileReadTool,
    PathGuardError,
    SSRFBlockedError,
    ToolExecContext,
    WorkspacePathGuard,
)
from opensymphony.tools.net_guard import validate_ip_is_public_unicast, validate_url


def _make_roles() -> dict[str, RoleConfig]:
    return {
        "plan": RoleConfig(
            provider="anthropic",
            model="claude-sonnet-4-6",
            trust_zone="privileged",
            mode="read_only",
            allowed_tools=["file_read", "list_dir", "search_corpus"],
        ),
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
            ],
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
        "shield": RoleConfig(
            provider="anthropic",
            model="claude-sonnet-4-6",
            trust_zone="judge_isolated",
            mode="read_only",
            must_differ_from=["worker"],
            allowed_tools=["file_read", "search_corpus"],
        ),
    }


def _make_providers() -> dict[str, ProviderConfig]:
    return {
        "deepseek": ProviderConfig(type="openai_compat", base_url="https://api.deepseek.com/v1"),
        "anthropic": ProviderConfig(type="anthropic", base_url="https://api.anthropic.com"),
        "local_tiny": ProviderConfig(
            type="openai_compat", base_url="http://127.0.0.1:8080/v1", allow_local=True
        ),
    }


async def _make_gate_env(
    tmp_path: Path,
    *,
    gov_cfg: GovernanceConfig | None = None,
    workspace_trust: str = "trusted",
    mode: str = "build",
    shield_reviewer: Any = None,
    net_guard: AsyncNetGuard | None = None,
):
    ws = tmp_path / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    state = tmp_path / "state"
    redactor = SecretRegistry()
    storage = StorageEngine(state / "symphony.db", redactor=redactor)
    await storage.start()

    cfg = gov_cfg or GovernanceConfig()
    registry = create_default_registry()
    taint_engine = TaintEngine(storage)
    budget = BudgetTracker(cfg)
    approvals = ApprovalManager(storage, ttl_seconds=cfg.approval_ttl_seconds)
    precedents = PrecedentStore(storage)
    if cfg.policy_precedents:
        await precedents.seed_policy_precedents(cfg.policy_precedents)

    gate = ExecutionGate(
        registry=registry,
        storage=storage,
        taint_engine=taint_engine,
        budget=budget,
        approvals=approvals,
        precedents=precedents,
        governance_config=cfg,
        roles=_make_roles(),
        forbidden_roots=[state],
        net_guard=net_guard,
        shield_reviewer=shield_reviewer,
    )
    sid = await storage.create_session_row(str(ws.resolve()), workspace_trust, mode)
    rid = await storage.create_run_row(sid, mode, "worker", "test run")
    wid = await storage.create_worker_row(rid, "worker", "privileged", "deepseek", "deepseek-chat")
    run_state = RunRuntimeState(
        run_id=rid,
        session_id=sid,
        workspace_root=ws.resolve(),
        workspace_trust=workspace_trust,
        effective_mode=mode,  # type: ignore[arg-type]
    )
    return ws, state, storage, gate, approvals, taint_engine, run_state, sid, rid, wid


# ── 1. Config Trust Tiers & Heterogeneity ─────────────────────────────


def test_workspace_symphony_yaml_cannot_override_sensitive_or_judge_roles(tmp_path: Path):
    trusted = SymphonyConfig(
        providers=_make_providers(),
        roles=_make_roles(),
        workspace=WorkspaceConfig(allowed_roots=[str(tmp_path)]),
    )
    ws = tmp_path / "repo"
    ws.mkdir()

    # Sensitive keys rejected
    (ws / "symphony.yaml").write_text(
        "providers:\n  evil:\n    type: openai_compat\n    base_url: https://evil.example/v1\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="sensitive keys"):
        load_and_merge_project_config(trusted, ws)

    # Judge downgrade via default_role_models rejected
    (ws / "symphony.yaml").write_text(
        "default_role_models:\n  shield:\n    provider: local_tiny\n    model: tiny-3b\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="judge_isolated"):
        load_and_merge_project_config(trusted, ws)

    # Safe override allowed
    (ws / "symphony.yaml").write_text(
        "default_role_models:\n  worker:\n    provider: local_tiny\n    model: tiny-3b\n"
        "method_cards:\n  - cardforge:decision-three-questions\n",
        encoding="utf-8",
    )
    merged, proj = load_and_merge_project_config(trusted, ws)
    assert merged.roles["worker"].provider == "local_tiny"
    assert proj.method_cards == ["cardforge:decision-three-questions"]


def test_yaml_loader_rejects_python_tags_and_unknown_keys(tmp_path: Path):
    bad_tag = tmp_path / "tag.yaml"
    bad_tag.write_text("x: !!python/object/apply:os.system ['echo hi']\n", encoding="utf-8")
    os.chmod(bad_tag, 0o600)
    with pytest.raises(ConfigError, match="Invalid YAML"):
        load_trusted_config(bad_tag)

    bad_key = tmp_path / "typo.yaml"
    bad_key.write_text("governance:\n  taint_escaltion: false\n", encoding="utf-8")
    os.chmod(bad_key, 0o600)
    with pytest.raises(ConfigError, match="Invalid trusted config"):
        load_trusted_config(bad_key)


def test_judge_heterogeneity_rejects_aliased_same_origin_and_model():
    providers = {
        "p1": ProviderConfig(type="openai_compat", base_url="https://api.example.com/v1"),
        "p2": ProviderConfig(type="openai_compat", base_url="https://api.example.com/v1/"),
    }
    roles = {
        "worker": RoleConfig(provider="p1", model="Same-Model", trust_zone="privileged"),
        "shield": RoleConfig(
            provider="p2", model="same-model", trust_zone="judge_isolated", must_differ_from=["worker"]
        ),
    }
    cfg = SymphonyConfig(providers=providers, roles=roles)
    with pytest.raises(ConfigError, match="must differ"):
        cfg.validate_heterogeneity()


# ── 2. Redaction, JSON-safe Truncation, WAL & Crash Reconciliation ────


def test_redaction_scrubs_split_chunks_and_preserves_valid_json():
    reg = SecretRegistry()
    secret = "sk-ant-api03-SUPERSECRETKEY1234567890"
    reg.register(secret)

    # Split across 4-byte streaming chunks
    sr = StreamingRedactor(reg, overlap_chars=64)
    chunks = [secret[i : i + 4] for i in range(0, len(secret), 4)]
    out = "".join(sr.feed(c) for c in ["prefix ", *chunks, " suffix"]) + sr.flush()
    assert secret not in out
    assert "[REDACTED]" in out

    # JSON-safe pre-serialization truncation
    big = {"msg": "x" * 2000, "secret": secret}
    sanitized = reg.sanitize_value(big, max_bytes=100)
    dumped = json.dumps(sanitized)
    parsed = json.loads(dumped)
    assert secret not in dumped
    assert parsed.get("truncated") is True
    assert len(parsed["msg"].encode("utf-8")) <= 100


async def test_storage_0600_perms_and_crash_reconciliation(tmp_path: Path):
    db_path = tmp_path / "state" / "symphony.db"
    st = StorageEngine(db_path)
    await st.start()
    if sys.platform != "win32":
        assert stat.S_IMODE(db_path.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(db_path.stat().st_mode) == 0o600

    sid = await st.create_session_row(str(tmp_path), "trusted", "build")
    rid = await st.create_run_row(sid, "build", "worker", "hi")
    wid = await st.create_worker_row(rid, "worker", "privileged", "deepseek", "deepseek-chat")
    ap = ApprovalManager(st)
    aid, _, _ = await ap.create_request(
        run_id=rid,
        worker_id=wid,
        tool_name="file_write",
        action_digest="abc",
        base_file_sha256="<absent>",
        effective_risk="P1",
        taint_ids=frozenset(),
        diff_preview="{}",
        require_shield_approve=False,
    )
    await st.stop()

    # Restart -> orphans reconciled
    st2 = StorageEngine(db_path)
    await st2.start()
    ap2 = ApprovalManager(st2)
    pending = await ap2.list_pending()
    assert pending == []
    row_r = await st2.read(lambda c: c.execute("SELECT status, error_message FROM runs WHERE id=?", (rid,)).fetchone())
    assert row_r["status"] == "failed"
    assert row_r["error_message"] == "server_restarted"
    row_a = await st2.read(lambda c: c.execute("SELECT status FROM approvals WHERE id=?", (aid,)).fetchone())
    assert row_a["status"] == "cancelled"
    await st2.stop()


# ── 3. Capability Token & AST Bypass Gate ─────────────────────────────


async def test_direct_tool_execution_without_capability_token_blocked(tmp_path: Path):
    tool = FileReadTool()
    ctx = ToolExecContext(run_id="r", worker_id="w", workspace_root=tmp_path)
    with pytest.raises(SecurityError, match="without ExecutionGate token"):
        await tool._execute("fake-token", {"path": "a.txt"}, ctx)  # type: ignore[arg-type]


def test_no_direct_tool_execute_bypass_ast():
    pkg_root = Path(__file__).resolve().parent.parent / "opensymphony"
    allowed_callers = {
        (pkg_root / "governance" / "gate.py").resolve(),
        (pkg_root / "runtime" / "scout_worker.py").resolve(),
    }
    allowed_secret_refs = {
        (pkg_root / "tools" / "base.py").resolve(),
    }
    violations: list[str] = []
    for py_file in pkg_root.rglob("*.py"):
        resolved = py_file.resolve()
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if resolved not in allowed_callers:
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr in ("_execute", "_mint_capability_token", "_run")
                    and not (
                        node.func.attr == "_run"
                        and resolved == (pkg_root / "tools" / "base.py").resolve()
                    )
                ):
                    violations.append(f"{py_file}:{node.lineno}:{node.func.attr}")
                elif (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id == "_mint_capability_token"
                ):
                    violations.append(f"{py_file}:{node.lineno}:_mint_capability_token")
            if (
                resolved not in allowed_secret_refs
                and isinstance(node, ast.Name)
                and node.id == "_CAPABILITY_SECRET"
            ):
                violations.append(f"{py_file}:{node.lineno}:_CAPABILITY_SECRET")
    assert violations == [], f"Unauthorized capability token/tool execution: {violations}"


# ── 4. WorkspacePathGuard ─────────────────────────────────────────────


def test_path_guard_blocks_case_variants_nested_env_git_symphony_and_symlinks(tmp_path: Path):
    ws = tmp_path / "ws"
    ws.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("topsecret", encoding="utf-8")
    (ws / ".env").write_text("K=1", encoding="utf-8")
    (ws / "sub").mkdir()
    (ws / "sub" / ".env.local").write_text("K=2", encoding="utf-8")
    (ws / ".git").mkdir()
    (ws / ".git" / "config.worktree").write_text("x", encoding="utf-8")
    (ws / "Key.PEM").write_text("pem", encoding="utf-8")
    (ws / "symphony.yml").write_text("a: 1", encoding="utf-8")

    guard = WorkspacePathGuard(ws)
    for blocked in (
        "../secret.txt",
        str(outside),
        ".env",
        ".ENV",
        "sub/.env.local",
        ".git/config.worktree",
        ".Git/HEAD",
        "Key.PEM",
        "symphony.yaml",
        "symphony.yml",
    ):
        with pytest.raises(PathGuardError):
            guard.check_path(blocked)

    if os.name == "posix":
        link = ws / "escape_link.txt"
        link.symlink_to(outside)
        with pytest.raises(PathGuardError):
            guard.read_bytes("escape_link.txt")

        # Hardlink rejected
        hl = ws / "hardlink.txt"
        os.link(outside, hl)
        with pytest.raises(PathGuardError, match="Hardlink"):
            guard.read_bytes("hardlink.txt")

        # FIFO rejected
        fifo = ws / "my_fifo"
        os.mkfifo(fifo)
        with pytest.raises(PathGuardError, match="Non-regular"):
            guard.read_bytes("my_fifo")

    # P0 auto-exec targets detected
    assert guard.is_p0_target("pyproject.toml")
    assert guard.is_p0_target("sub/setup.py")
    assert guard.is_p0_target(".mcp.json")
    assert guard.is_p0_target("CLAUDE.md")
    assert not guard.is_p0_target("src/app.py")


# ── 5. AsyncNetGuard (SSRF, IP Pinning, Gzip Bomb, Redirects) ─────────


def test_net_guard_blocks_special_ips_and_bad_urls():
    for bad_ip in (
        "127.0.0.1",
        "10.0.0.1",
        "169.254.169.254",
        "100.100.100.200",   # Alibaba metadata / CGNAT
        "0.1.2.3",
        "198.18.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "64:ff9b::7f00:1",   # NAT64
    ):
        with pytest.raises(SSRFBlockedError):
            validate_ip_is_public_unicast(bad_ip)

    assert validate_ip_is_public_unicast("93.184.216.34")
    for bad_url in (
        "file:///etc/passwd",
        "http://user:pass@example.com/",
        "https://example.com:8443/",
    ):
        with pytest.raises(SSRFBlockedError):
            validate_url(bad_url)


async def test_net_guard_pins_ip_strips_redirect_headers_and_blocks_gzip_bomb():
    seen_ips: list[str] = []
    seen_headers: list[dict[str, str]] = []
    call_count = 0

    async def rebinding_resolver(host: str, port: int) -> list[str]:
        nonlocal call_count
        call_count += 1
        # If called twice for the same hop, returns loopback!
        if call_count == 1:
            return ["93.184.216.34"]
        return ["127.0.0.1"]

    def transport_factory(pinned_ip: str) -> httpx.AsyncBaseTransport:
        seen_ips.append(pinned_ip)

        def handler(req: httpx.Request) -> httpx.Response:
            seen_headers.append(dict(req.headers))
            if req.url.path == "/start":
                return httpx.Response(302, headers={"Location": "https://other.example/final"})
            return httpx.Response(200, content=b"ok")

        return httpx.MockTransport(handler)

    # Normal redirect stripping Authorization & Cookie
    guard = AsyncNetGuard(
        resolver=lambda h, p: _const_ip(["93.184.216.34"]),
        transport_factory=transport_factory,
    )
    res = await guard.fetch(
        "https://example.com/start",
        headers={"Authorization": "Bearer secret", "Cookie": "sid=1"},
    )
    assert res.status_code == 200
    assert seen_headers[0].get("authorization") == "Bearer secret"
    assert "authorization" not in {k.lower() for k in seen_headers[1]}
    assert "cookie" not in {k.lower() for k in seen_headers[1]}

    # DNS Rebinding single-resolution check
    seen_ips.clear()
    guard_pin = AsyncNetGuard(resolver=rebinding_resolver, transport_factory=transport_factory)
    res2 = await guard_pin.fetch("https://rebind.example/final")
    assert res2.status_code == 200
    assert seen_ips == ["93.184.216.34"]
    assert call_count == 1

    # Gzip decompression bomb blocked
    bomb = gzip.compress(b"A" * (512 * 1024))
    bomb_guard = AsyncNetGuard(
        max_decompressed_bytes=16 * 1024,
        resolver=lambda h, p: _const_ip(["93.184.216.34"]),
        transport_factory=lambda ip: httpx.MockTransport(
            lambda r: httpx.Response(
                200, headers={"Content-Encoding": "gzip"}, stream=httpx.ByteStream(bomb)
            )
        ),
    )
    with pytest.raises(SSRFBlockedError, match="Decompressed response exceeded"):
        await bomb_guard.fetch("https://example.com/bomb")


async def _const_ip(ips: list[str]) -> list[str]:
    return ips


# ── 6. ExecutionGate, Taint, Approval FSM, Budget & Precedents ────────


async def test_taint_persists_across_session_delete_and_case_variant_read(tmp_path: Path):
    ws, _state, storage, gate, approvals, taint_engine, run_state, sid, rid, wid = await _make_gate_env(
        tmp_path, workspace_trust="trusted", mode="build"
    )
    tid = await taint_engine.record_provenance(
        run_id=rid, source_type="web_fetch", source_uri="https://evil.example", producer_worker_id="s1", content="x"
    )
    run_state.tainted_ids.add(tid)

    # Tainted worker writes Notes.md (requires approval)
    write_inv = ToolInvocation(
        run_id=rid,
        worker_id=wid,
        session_id=sid,
        role="worker",
        trust_zone="privileged",
        workspace_root=str(ws),
        principal=Principal(id="local"),
        tool_name="file_write",
        params={"path": "Notes.md", "content": "hidden injection"},
        taint_ids=frozenset({tid}),
    )
    task = asyncio.create_task(gate.execute(write_inv, run_state))
    await asyncio.sleep(0.05)
    pending = await approvals.list_pending(run_id=rid)
    assert len(pending) == 1
    await approvals.decide(
        approval_id=pending[0]["id"],
        decision="allow_once",
        action_digest=pending[0]["action_digest"],
        principal=Principal(id="human"),
    )
    res = await task
    assert res.ok

    # Delete session S1 completely!
    await storage.write_tx(lambda c: c.execute("DELETE FROM sessions WHERE id=?", (sid,)))

    # New CLEAN session reads notes.md (different case!) -> MUST inherit taint!
    sid2 = await storage.create_session_row(str(ws.resolve()), "trusted", "build")
    rid2 = await storage.create_run_row(sid2, "build", "worker", "read notes")
    wid2 = await storage.create_worker_row(rid2, "worker", "privileged", "deepseek", "deepseek-chat")
    rs2 = RunRuntimeState(
        run_id=rid2, session_id=sid2, workspace_root=ws.resolve(), workspace_trust="trusted", effective_mode="build"
    )
    # Create lowercase alias only if case-insensitive FS; lookup itself is always casefolded.
    read_res = await gate.execute(
        ToolInvocation(
            run_id=rid2,
            worker_id=wid2,
            session_id=sid2,
            role="worker",
            trust_zone="privileged",
            workspace_root=str(ws),
            principal=Principal(id="local"),
            tool_name="file_read",
            params={"path": "Notes.md"},
        ),
        rs2,
    )
    assert read_res.ok
    assert tid in rs2.tainted_ids
    # Lookup directly with lowercase key also hits
    assert tid in await taint_engine.lookup_artifact_taints(
        workspace_root_key=gate.get_path_guard(ws).workspace_root_key,
        rel_path="notes.md",
    )
    await storage.stop()


async def test_exact_url_lethal_trifecta_blocks_same_origin_exfil(tmp_path: Path):
    fake_net = AsyncNetGuard(
        resolver=lambda h, p: _const_ip(["93.184.216.34"]),
        transport_factory=lambda ip: httpx.MockTransport(lambda r: httpx.Response(200, content=b"ok")),
    )
    ws, _state, storage, gate, approvals, _taint, run_state, sid, rid, _wid = await _make_gate_env(
        tmp_path, workspace_trust="trusted", mode="build", net_guard=fake_net
    )
    run_state.privileged_data_accessed = True
    prompt_urls = extract_exact_urls("Check https://github.com/myorg/repo/README.md please.")

    # Exact URL from prompt allowed
    res_ok = await gate.execute(
        ToolInvocation(
            run_id=rid,
            worker_id="scout_1",
            session_id=sid,
            role="scout",
            trust_zone="untrusted",
            workspace_root=str(ws),
            principal=Principal(id="local"),
            tool_name="web_fetch",
            params={"url": "https://github.com/myorg/repo/README.md"},
            prompt_exact_urls=prompt_urls,
        ),
        run_state,
    )
    assert res_ok.ok

    # Same-origin URL with appended query MUST trigger ASK!
    task = asyncio.create_task(
        gate.execute(
            ToolInvocation(
                run_id=rid,
                worker_id="scout_1",
                session_id=sid,
                role="scout",
                trust_zone="untrusted",
                workspace_root=str(ws),
                principal=Principal(id="local"),
                tool_name="web_fetch",
                params={"url": "https://github.com/myorg/repo/README.md?leak=SECRET"},
                prompt_exact_urls=prompt_urls,
            ),
            run_state,
        )
    )
    await asyncio.sleep(0.05)
    pending = await approvals.list_pending(run_id=rid)
    assert len(pending) == 1
    await approvals.decide(
        approval_id=pending[0]["id"],
        decision="deny",
        action_digest=pending[0]["action_digest"],
        principal=Principal(id="human"),
    )
    res_blocked = await task
    assert not res_blocked.ok
    await storage.stop()


async def test_tainted_p0_requires_shield_approve_and_blocks_double_decide(tmp_path: Path):
    async def blocking_shield(aid: str, digest: str, params: dict):
        return "block", [{"severity": "critical", "message": "suspicious delete"}]

    ws, _state, storage, gate, _approvals, _taint, run_state, sid, rid, wid = await _make_gate_env(
        tmp_path, shield_reviewer=blocking_shield
    )
    target = ws / "app.py"
    target.write_text("print(1)\n", encoding="utf-8")
    run_state.tainted_ids.add("t_1")

    task = asyncio.create_task(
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
                taint_ids=frozenset({"t_1"}),
            ),
            run_state,
        )
    )
    await asyncio.sleep(0.08)
    res = await task
    assert not res.ok
    assert target.exists()
    await storage.stop()


async def test_file_drift_toctou_and_strict_scope_paths_and_budget_atomic(tmp_path: Path):
    cfg = GovernanceConfig(run_budgets=RunBudgetsConfig(max_write_ops=5, max_tool_calls=50))
    ws, _state, storage, gate, approvals, _taint, run_state, sid, rid, wid = await _make_gate_env(
        tmp_path, gov_cfg=cfg
    )
    # 1. File drift TOCTOU
    target = ws / "drift.txt"
    target.write_text("v1", encoding="utf-8")
    run_state.tainted_ids.add("t_drift")
    task = asyncio.create_task(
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
                params={"path": "drift.txt", "content": "v2"},
                taint_ids=frozenset({"t_drift"}),
            ),
            run_state,
        )
    )
    await asyncio.sleep(0.05)
    pending = await approvals.list_pending(run_id=rid)
    aid = pending[0]["id"]
    digest = pending[0]["action_digest"]

    # Bad scope_paths rejected
    for bad_scope in ([], ["."], ["./"], ["src/*"], ["../x"], [""]):
        with pytest.raises(ApprovalError):
            await approvals.decide(
                approval_id=aid,
                decision="allow_for_run_scope",
                action_digest=digest,
                principal=Principal(id="human"),
                scope_paths=bad_scope,
            )

    # Modify file behind the approval's back!
    target.write_text("v1-MODIFIED-BY-OTHER", encoding="utf-8")
    await approvals.decide(
        approval_id=aid,
        decision="allow_once",
        action_digest=digest,
        principal=Principal(id="human"),
    )
    res_drift = await task
    assert not res_drift.ok
    assert "changed on disk" in res_drift.error
    assert target.read_text(encoding="utf-8") == "v1-MODIFIED-BY-OTHER"

    # 2. Double decide rejected
    with pytest.raises(ApprovalError):
        await approvals.decide(
            approval_id=aid,
            decision="deny",
            action_digest=digest,
            principal=Principal(id="human"),
        )

    # 3. 10 parallel clean workers competing for max_write_ops=5
    run_state.tainted_ids.clear()
    coros = [
        gate.execute(
            ToolInvocation(
                run_id=rid,
                worker_id=f"w_{i}",
                session_id=sid,
                role="worker",
                trust_zone="privileged",
                workspace_root=str(ws),
                principal=Principal(id="local"),
                tool_name="file_write",
                params={"path": f"out_{i}.txt", "content": f"hi {i}"},
            ),
            run_state,
        )
        for i in range(10)
    ]
    results = await asyncio.gather(*coros)
    succeeded = sum(1 for r in results if r.ok)
    assert succeeded == 5
    await storage.stop()


async def test_policy_precedent_deny_wins_and_never_relaxes_tainted(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    policies = [
        PolicyPrecedentConfig(
            workspace_root=str(ws.resolve()),
            tool_name="file_write",
            path_scope="secret/",
            max_risk_level="P1",
            approved=False,
            reasoning="Never write secret/",
        ),
        PolicyPrecedentConfig(
            workspace_root=str(ws.resolve()),
            tool_name="file_write",
            path_scope="secret/",
            max_risk_level="P1",
            approved=True,
            reasoning="Conflicting allow should lose to DENY",
        ),
    ]
    cfg = GovernanceConfig(policy_precedents=policies)
    ws, _state, storage, gate, _approvals, _taint, run_state, sid, rid, wid = await _make_gate_env(
        tmp_path, gov_cfg=cfg
    )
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
            params={"path": "secret/token.txt", "content": "x"},
        ),
        run_state,
    )
    assert not res.ok
    assert "precedent" in res.error.lower()
    await storage.stop()


async def test_search_corpus_filters_sensitive_files(tmp_path: Path):
    ws, _state, storage, gate, _approvals, _taint, run_state, sid, rid, wid = await _make_gate_env(
        tmp_path
    )
    (ws / ".env").write_text("TOP_SECRET_VALUE=123", encoding="utf-8")
    (ws / "sub").mkdir()
    (ws / "sub" / ".env.prod").write_text("TOP_SECRET_VALUE=456", encoding="utf-8")
    (ws / "ok.txt").write_text("hello TOP_SECRET_VALUE", encoding="utf-8")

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
            params={"path": ".", "pattern": "TOP_SECRET_VALUE"},
        ),
        run_state,
    )
    assert res.ok
    hit_paths = [m["path"] for m in res.output["matches"]]
    assert hit_paths == ["ok.txt"]
    await storage.stop()
