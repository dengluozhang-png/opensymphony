"""Tests for Phase 2A (Multi-Principal RBAC & Scoped Credentials) and Phase 2B (ALLOW->ASK reauth)."""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from opensymphony.config import (
    AuthKeyConfig,
    ConfigError,
    GovernanceConfig,
    RoleConfig,
    ServerConfig,
    SymphonyConfig,
    WorkspaceConfig,
    load_and_merge_project_config,
)
from opensymphony.extensions import MemoryRecallItem
from opensymphony.governance import (
    ApprovalManager,
    BudgetTracker,
    ExecutionGate,
    PrecedentStore,
    RunRuntimeState,
    TaintEngine,
    create_default_registry,
)
from opensymphony.models import Principal, SecurityError, ToolInvocation
from opensymphony.runtime.engine import SymphonyEngine
from opensymphony.server import (
    ResolvedAuthKey,
    create_app,
    is_workspace_permitted,
    load_auth_keys,
    match_auth_key,
)
from opensymphony.storage import StorageEngine

_VIEWER_TOK = "v" * 36
_OP_A_TOK = "a" * 36
_OP_B_TOK = "b" * 36
_ADMIN_TOK = "d" * 36
_ADMIN_A_TOK = "f" * 36
_EXPIRED_TOK = "e" * 36


def _make_cfg(state_dir: Path, ws_a: Path, ws_b: Path) -> SymphonyConfig:
    return SymphonyConfig(
        state_dir=str(state_dir),
        workspace=WorkspaceConfig(
            allowed_roots=[str(ws_a), str(ws_b)],
            trusted_roots=[str(ws_a), str(ws_b)],
        ),
        roles={
            "worker": RoleConfig(
                provider="missing",
                model="m",
                trust_zone="privileged",
                mode="build",
                allowed_tools=["file_read", "file_write"],
            ),
        },
    )


def _make_keys(ws_a: Path, ws_b: Path) -> list[ResolvedAuthKey]:
    return [
        ResolvedAuthKey(
            key_id="k_viewer",
            principal_id="alice_viewer",
            role="viewer",
            origin="api_key",
            token=_VIEWER_TOK,
        ),
        ResolvedAuthKey(
            key_id="k_op_a",
            principal_id="bob_op_a",
            role="operator",
            origin="api_key",
            token=_OP_A_TOK,
            allowed_workspaces=(str(ws_a.resolve()),),
        ),
        ResolvedAuthKey(
            key_id="k_op_b",
            principal_id="carol_op_b",
            role="operator",
            origin="api_key",
            token=_OP_B_TOK,
            allowed_workspaces=(str(ws_b.resolve()),),
        ),
        ResolvedAuthKey(
            key_id="k_admin",
            principal_id="dave_admin",
            role="admin",
            origin="api_key",
            token=_ADMIN_TOK,
        ),
        ResolvedAuthKey(
            key_id="k_admin_a",
            principal_id="grace_admin_a",
            role="admin",
            origin="api_key",
            token=_ADMIN_A_TOK,
            allowed_workspaces=(str(ws_a.resolve()),),
        ),
        ResolvedAuthKey(
            key_id="k_expired",
            principal_id="eve_expired",
            role="admin",
            origin="api_key",
            token=_EXPIRED_TOK,
            expires_at=time.time() - 60.0,
        ),
    ]


def _hdr(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}", "Host": "127.0.0.1:18792"}


class _StubRecallProvider:
    async def store_clean_summary(
        self,
        *,
        session_id: str,
        text: str,
        principal_id: str,
        parent_session_id: str | None = None,
    ) -> str:
        return "mem_stub"

    async def recall_advisory(
        self,
        query: str,
        *,
        top_k: int = 3,
        min_confidence: float = 0.0,
    ) -> list[MemoryRecallItem]:
        return [
            MemoryRecallItem(
                memory_id="mem_ws_b",
                kind="citation",
                text="WS_B_SECRET_CONTEXT",
                confidence=0.95,
            )
        ]


# ── Config & key loading validation ──────────────────────────────────


def test_auth_key_config_validation_and_project_lock(tmp_path: Path):
    with pytest.raises(ValidationError):
        AuthKeyConfig(id="bad id!", principal_id="u1", role="viewer", token_env="TOK_A")
    with pytest.raises(ValidationError):
        AuthKeyConfig(id="k1", principal_id="u1", role="viewer", token_env="LD_PRELOAD")
    with pytest.raises(ValidationError):
        AuthKeyConfig(
            id="k1", principal_id="u1", role="viewer", token_env="TOK_A", expires_at=float("nan")
        )
    with pytest.raises(ValidationError):
        AuthKeyConfig(
            id="k1", principal_id="u1", role="viewer", token_env="TOK_A", expires_at=True  # type: ignore[arg-type]
        )
    with pytest.raises(ValidationError):
        AuthKeyConfig(id="k1", principal_id="u1", role="viewer", token_env="TOK_A", expires_at=-5)

    with pytest.raises(ValidationError, match="Duplicate auth_key id"):
        ServerConfig(
            auth_keys=[
                AuthKeyConfig(id="k1", principal_id="u1", role="viewer", token_env="TOK_A"),
                AuthKeyConfig(id="k1", principal_id="u2", role="admin", token_env="TOK_B"),
            ]
        )
    with pytest.raises(ValidationError, match="Duplicate auth_key token_env"):
        ServerConfig(
            auth_keys=[
                AuthKeyConfig(id="k1", principal_id="u1", role="viewer", token_env="TOK_A"),
                AuthKeyConfig(id="k2", principal_id="u2", role="admin", token_env="TOK_A"),
            ]
        )

    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "symphony.yaml").write_text("auth_keys: []\n", encoding="utf-8")
    trusted = _make_cfg(tmp_path / "state", ws, ws)
    with pytest.raises(ConfigError, match="sensitive keys"):
        load_and_merge_project_config(trusted, ws)


def test_load_auth_keys_and_create_app_fail_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    ws = tmp_path / "ws"
    outside = tmp_path / "outside"
    ws.mkdir()
    outside.mkdir()

    monkeypatch.delenv("SYMPHONY_API_KEY", raising=False)
    monkeypatch.setenv("SYM_K1", "x" * 32)
    cfg = ServerConfig(
        auth_keys=[
            AuthKeyConfig(
                id="k_off", principal_id="off", role="admin", token_env="SYM_MISSING", disabled=True
            ),
            AuthKeyConfig(
                id="k1",
                principal_id="u1",
                role="operator",
                token_env="SYM_K1",
                allowed_workspaces=[str(ws)],
            ),
        ]
    )
    loaded = load_auth_keys(cfg, [ws])
    assert len(loaded) == 1 and loaded[0].key_id == "k1"

    # Unreferenced SYMPHONY_API_KEY alongside server.auth_keys fails closed and is redacted.
    sym_secret = "s" * 36
    monkeypatch.setenv("SYMPHONY_API_KEY", sym_secret)
    with pytest.raises(SecurityError, match="SYMPHONY_API_KEY"):
        load_auth_keys(cfg, [ws])
    eng_conflict = SymphonyEngine(_make_cfg(tmp_path / "sc", ws, ws), use_scout_subprocess=False)
    eng_conflict.config.server.auth_keys = cfg.auth_keys
    with pytest.raises(SecurityError, match="SYMPHONY_API_KEY"):
        create_app(eng_conflict)
    assert "[REDACTED]" in eng_conflict.storage.redactor.redact_text(f"leak={sym_secret}")
    monkeypatch.delenv("SYMPHONY_API_KEY", raising=False)

    # All disabled fails closed.
    cfg_all_off = ServerConfig(
        auth_keys=[
            AuthKeyConfig(
                id="k_off", principal_id="off", role="admin", token_env="SYM_MISSING", disabled=True
            )
        ]
    )
    with pytest.raises(SecurityError, match="no enabled keys"):
        load_auth_keys(cfg_all_off, [ws])

    # Duplicate secret token fails closed.
    monkeypatch.setenv("SYM_K2", "x" * 32)
    cfg_dup = ServerConfig(
        auth_keys=[
            AuthKeyConfig(id="k1", principal_id="u1", role="viewer", token_env="SYM_K1"),
            AuthKeyConfig(id="k2", principal_id="u2", role="admin", token_env="SYM_K2"),
        ]
    )
    with pytest.raises(SecurityError, match="Duplicate secret token"):
        load_auth_keys(cfg_dup, [ws])

    # Workspace outside host allowed_roots fails closed.
    cfg_oob = ServerConfig(
        auth_keys=[
            AuthKeyConfig(
                id="k1",
                principal_id="u1",
                role="operator",
                token_env="SYM_K1",
                allowed_workspaces=[str(outside)],
            ),
        ]
    )
    with pytest.raises(SecurityError, match="outside host workspace.allowed_roots"):
        load_auth_keys(cfg_oob, [ws])

    # Direct create_app(auth_keys=...) also enforces duplicate token, duplicate key_id, and OOB workspace.
    eng = SymphonyEngine(_make_cfg(tmp_path / "sd", ws, ws), use_scout_subprocess=False)
    with pytest.raises(SecurityError, match="Duplicate secret token"):
        create_app(
            eng,
            auth_keys=[
                ResolvedAuthKey(key_id="k1", principal_id="u1", role="viewer", origin="api_key", token=_VIEWER_TOK),
                ResolvedAuthKey(key_id="k2", principal_id="u2", role="admin", origin="api_key", token=_VIEWER_TOK),
            ],
        )
    with pytest.raises(SecurityError, match="Duplicate auth_key id"):
        create_app(
            eng,
            auth_keys=[
                ResolvedAuthKey(key_id="k1", principal_id="u1", role="viewer", origin="api_key", token=_VIEWER_TOK),
                ResolvedAuthKey(key_id="k1", principal_id="u2", role="admin", origin="api_key", token=_ADMIN_TOK),
            ],
        )
    with pytest.raises(SecurityError, match="outside host workspace.allowed_roots"):
        create_app(
            eng,
            auth_keys=[
                ResolvedAuthKey(
                    key_id="k1",
                    principal_id="u1",
                    role="operator",
                    origin="api_key",
                    token=_OP_A_TOK,
                    allowed_workspaces=(str(outside),),
                ),
            ],
        )
    with pytest.raises(SecurityError, match="whitespace or control"):
        create_app(
            eng,
            auth_keys=[
                ResolvedAuthKey(
                    key_id="k1", principal_id="u1", role="viewer", origin="api_key", token="a" * 32 + "\n"
                ),
            ],
        )


def test_match_auth_key_expiry_and_ambiguity():
    k1 = ResolvedAuthKey(
        key_id="k1", principal_id="u1", role="viewer", origin="api_key", token=_ADMIN_TOK, expires_at=1000.0
    )
    k2 = ResolvedAuthKey(
        key_id="k2", principal_id="u2", role="admin", origin="api_key", token=_ADMIN_TOK, expires_at=1000.0
    )
    assert match_auth_key(_ADMIN_TOK, [k1], now=999.0)[0] is k1
    matched, err = match_auth_key(_ADMIN_TOK, [k1], now=1000.0)
    assert matched is None and "expired" in err
    matched_amb, err_amb = match_auth_key(_ADMIN_TOK, [k1, k2], now=500.0)
    assert matched_amb is None and "Ambiguous" in err_amb
    matched2, err2 = match_auth_key("z" * 36, [k1], now=500.0)
    assert matched2 is None and "Invalid" in err2


def test_is_workspace_permitted_edge_cases(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    fake_home = tmp_path / "home"
    allowed = fake_home / "repo"
    allowed.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))
    p = Principal(
        id="scoped",
        origin="api_key",
        role="operator",
        allowed_workspaces=(str(allowed.resolve()),),
    )
    assert is_workspace_permitted(p, "~/repo") is True
    assert is_workspace_permitted(p, f"{allowed}\x00evil") is False
    assert is_workspace_permitted(p, "*") is False
    # Even when CWD is inside allowed_workspaces, literal "*" must be rejected.
    monkeypatch.chdir(allowed)
    assert is_workspace_permitted(p, "*") is False


# ── HTTP RBAC Matrix, Uniform 404, Pagination & Memory Isolation ─────


async def test_multi_principal_rbac_matrix_and_workspace_scoping(tmp_path: Path):
    ws_a = tmp_path / "ws_a"
    ws_b = tmp_path / "ws_b"
    ws_a.mkdir()
    ws_b.mkdir()
    cfg = _make_cfg(tmp_path / "state", ws_a, ws_b)
    engine = SymphonyEngine(
        cfg, use_scout_subprocess=False, memory_recall_provider=_StubRecallProvider()
    )
    keys = _make_keys(ws_a, ws_b)
    app = create_app(engine, auth_keys=keys)

    for k in keys:
        assert "[REDACTED]" in engine.storage.redactor.redact_text(f"leak={k.token}")

    with pytest.raises(SecurityError, match="not both"):
        create_app(engine, auth_token=_ADMIN_TOK, auth_keys=keys)

    await engine.start()
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:18792") as cli:
            assert (
                await cli.get("/v1/health", headers={"Host": "127.0.0.1:18792"})
            ).status_code == 200

            # NUL in workspace_root returns 400 (never 500).
            r_nul = await cli.post(
                "/v1/sessions",
                headers=_hdr(_ADMIN_TOK),
                json={"workspace_root": f"{ws_a}\x00bad"},
            )
            assert r_nul.status_code == 400

            # Expired key rejected with 401.
            r_exp = await cli.get("/v1/auth/whoami", headers=_hdr(_EXPIRED_TOK))
            assert r_exp.status_code == 401 and "expired" in r_exp.text

            # whoami returns non-secret identity.
            me = await cli.get("/v1/auth/whoami", headers=_hdr(_OP_A_TOK))
            assert me.status_code == 200
            me_j = me.json()
            assert me_j["id"] == "bob_op_a" and me_j["role"] == "operator" and me_j["key_id"] == "k_op_a"
            assert _OP_A_TOK not in me.text

            sa = (
                await cli.post("/v1/sessions", headers=_hdr(_OP_A_TOK), json={"workspace_root": str(ws_a)})
            ).json()
            sb = (
                await cli.post("/v1/sessions", headers=_hdr(_OP_B_TOK), json={"workspace_root": str(ws_b)})
            ).json()
            rid_b = await engine.storage.create_run_row(sb["id"], "build", "worker", "b")
            wid_b = await engine.storage.create_worker_row(rid_b, "worker", "privileged", "missing", "m")
            rid_a = await engine.storage.create_run_row(sa["id"], "build", "worker", "a")
            wid_a = await engine.storage.create_worker_row(rid_a, "worker", "privileged", "missing", "m")

            # Explicit out-of-scope workspace_root in body/query returns 403; opaque cross-ws IDs return uniform 404.
            assert (
                await cli.post("/v1/sessions", headers=_hdr(_OP_A_TOK), json={"workspace_root": str(ws_b)})
            ).status_code == 403
            for method, path, body in (
                ("GET", f"/v1/sessions/{sb['id']}", None),
                ("DELETE", f"/v1/sessions/{sb['id']}", None),
                ("PATCH", f"/v1/sessions/{sb['id']}/mode", {"mode": "build"}),
                ("GET", f"/v1/sessions/{sb['id']}/messages", None),
                ("GET", f"/v1/sessions/{sb['id']}/runs", None),
                ("POST", f"/v1/sessions/{sb['id']}/runs", {"prompt": "hi"}),
                ("POST", f"/v1/sessions/{sb['id']}/handoff_clean", {"clean_prompt": "ok"}),
                ("GET", f"/v1/runs/{rid_b}", None),
                ("GET", f"/v1/runs/{rid_b}/events", None),
                ("GET", f"/v1/runs/{rid_b}/telemetry", None),
                ("POST", f"/v1/runs/{rid_b}/cancel", None),
                ("GET", f"/v1/approvals/pending?run_id={rid_b}", None),
            ):
                resp = await cli.request(method, path, headers=_hdr(_OP_A_TOK), json=body)
                assert resp.status_code == 404, f"{method} {path} returned {resp.status_code}"

            # List sessions filters to caller's allowed_workspaces.
            la = (await cli.get("/v1/sessions", headers=_hdr(_OP_A_TOK))).json()["sessions"]
            assert [s["id"] for s in la] == [sa["id"]]

            # Viewer read-only enforcement.
            assert (await cli.get("/v1/status", headers=_hdr(_VIEWER_TOK))).status_code == 200
            assert (await cli.get("/v1/sessions", headers=_hdr(_VIEWER_TOK))).status_code == 200
            assert (await cli.get("/v1/precedents", headers=_hdr(_VIEWER_TOK))).status_code == 200
            assert (await cli.get("/v1/approvals/pending", headers=_hdr(_VIEWER_TOK))).status_code == 200
            assert (await cli.get("/v1/mcp/servers", headers=_hdr(_VIEWER_TOK))).status_code == 200
            assert (
                await cli.post("/v1/sessions", headers=_hdr(_VIEWER_TOK), json={"workspace_root": str(ws_a)})
            ).status_code == 403
            assert (await cli.delete(f"/v1/sessions/{sa['id']}", headers=_hdr(_VIEWER_TOK))).status_code == 403
            assert (
                await cli.patch(f"/v1/sessions/{sa['id']}/mode", headers=_hdr(_VIEWER_TOK), json={"mode": "build"})
            ).status_code == 403
            assert (
                await cli.post(
                    f"/v1/sessions/{sa['id']}/handoff_clean",
                    headers=_hdr(_VIEWER_TOK),
                    json={"clean_prompt": "ok"},
                )
            ).status_code == 403
            assert (
                await cli.post(f"/v1/sessions/{sa['id']}/runs", headers=_hdr(_VIEWER_TOK), json={"prompt": "hi"})
            ).status_code == 403
            assert (
                await cli.post(
                    "/v1/approvals/apr_none/decide",
                    headers=_hdr(_VIEWER_TOK),
                    json={"decision": "deny", "action_digest": "d"},
                )
            ).status_code == 403

            # Operator cannot create/revoke precedents; scoped admin cannot delete cross-ws precedent (404).
            prec_a = {
                "workspace_root": str(ws_a),
                "tool_name": "file_write",
                "path_scope": "docs/note.md",
                "max_risk_level": "P1",
                "approved": False,
                "reasoning": "block docs write",
            }
            prec_b = {**prec_a, "workspace_root": str(ws_b)}
            assert (await cli.post("/v1/precedents", headers=_hdr(_OP_A_TOK), json=prec_a)).status_code == 403
            assert (await cli.post("/v1/precedents", headers=_hdr(_ADMIN_A_TOK), json=prec_b)).status_code == 403
            assert (
                await cli.post("/v1/precedents", headers=_hdr(_ADMIN_A_TOK), json={**prec_a, "workspace_root": "*"})
            ).status_code == 403

            r_pa = await cli.post("/v1/precedents", headers=_hdr(_ADMIN_TOK), json=prec_a)
            assert r_pa.status_code == 201, r_pa.text
            pid_a = r_pa.json()["id"]
            r_pb = await cli.post("/v1/precedents", headers=_hdr(_ADMIN_TOK), json=prec_b)
            assert r_pb.status_code == 201, r_pb.text
            pid_b = r_pb.json()["id"]

            assert (await cli.delete(f"/v1/precedents/{pid_a}", headers=_hdr(_OP_A_TOK))).status_code == 403
            assert (await cli.delete(f"/v1/precedents/{pid_b}", headers=_hdr(_ADMIN_A_TOK))).status_code == 404

            # Precedent audit log records immutable admin principal_id.
            audit_rows = await engine.storage.read(
                lambda c: c.execute(
                    "SELECT principal_id FROM precedent_audit_log WHERE precedent_id=?", (pid_a,)
                ).fetchall()
            )
            assert [r["principal_id"] for r in audit_rows] == ["dave_admin"]

            # Insert 505 newer precedents in ws_b -> ws_a scoped caller MUST still see pid_a!
            now = time.time() + 10.0

            def _bulk_insert(conn: sqlite3.Connection) -> None:
                ws_b_key = str(ws_b.resolve()).replace("\\", "/").casefold()
                conn.executemany(
                    "INSERT INTO precedents "
                    "(id, source, workspace_root, tool_name, path_scope, max_risk_level, "
                    "requires_clean, approved, conditions_json, reasoning, expires_at, created_at) "
                    "VALUES (?, 'human_approved', ?, 'file_write', ?, 'P1', 1, 0, '[]', 'bulk', NULL, ?)",
                    [(f"bulk_{i}", ws_b_key, f"f_{i}.txt", now + i) for i in range(505)],
                )

            await engine.storage.write_tx(_bulk_insert)
            pa_list = (await cli.get("/v1/precedents", headers=_hdr(_ADMIN_A_TOK))).json()["precedents"]
            assert any(p["id"] == pid_a for p in pa_list), "ws_a precedent truncated by ws_b rows"

            # Scoped pending approvals must NOT leak global unscoped advisory_memory (WS_B_SECRET_CONTEXT).
            aid_a, _, _ = await engine.approvals.create_request(
                run_id=rid_a,
                worker_id=wid_a,
                tool_name="file_write",
                action_digest="dig_a",
                base_file_sha256="",
                effective_risk="P1",
                taint_ids=frozenset(),
                diff_preview="a",
                require_shield_approve=False,
            )
            aid_b, _, _ = await engine.approvals.create_request(
                run_id=rid_b,
                worker_id=wid_b,
                tool_name="file_write",
                action_digest="dig_b",
                base_file_sha256="",
                effective_risk="P1",
                taint_ids=frozenset(),
                diff_preview="b",
                require_shield_approve=False,
            )
            pending_a = (await cli.get("/v1/approvals/pending", headers=_hdr(_OP_A_TOK))).json()["approvals"]
            assert [p["id"] for p in pending_a] == [aid_a]
            assert pending_a[0]["advisory_memory"] == []

            # Unrestricted admin still gets advisory_memory.
            pending_admin = (await cli.get("/v1/approvals/pending", headers=_hdr(_ADMIN_TOK))).json()["approvals"]
            assert any(p["advisory_memory"] for p in pending_admin)

            # Cross-workspace decide returns uniform 404; valid workspace decide records immutable decided_by.
            assert (
                await cli.post(
                    f"/v1/approvals/{aid_b}/decide",
                    headers=_hdr(_OP_A_TOK),
                    json={"decision": "deny", "action_digest": "dig_b"},
                )
            ).status_code == 404
            dec_b = await cli.post(
                f"/v1/approvals/{aid_b}/decide",
                headers=_hdr(_OP_B_TOK),
                json={"decision": "deny", "action_digest": "dig_b"},
            )
            assert dec_b.status_code == 200 and dec_b.json()["decided_by"] == "carol_op_b"
    finally:
        await engine.stop()


# ── Storage migration (with existing rows) & Live Reauthorization ────


async def test_tool_calls_principal_id_migration_preserves_rows(tmp_path: Path):
    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """
        CREATE TABLE tool_calls (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT NOT NULL,
            worker_id TEXT NOT NULL,
            role TEXT NOT NULL,
            trust_zone TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            action_digest TEXT NOT NULL,
            decision TEXT NOT NULL,
            risk_level TEXT NOT NULL,
            tainted INTEGER NOT NULL DEFAULT 0,
            taint_ids_json TEXT NOT NULL DEFAULT '[]',
            params_preview TEXT NOT NULL DEFAULT '',
            result_status TEXT NOT NULL DEFAULT '',
            duration_ms REAL NOT NULL DEFAULT 0.0,
            created_at REAL NOT NULL
        )
        """
    )
    conn.execute(
        "INSERT INTO tool_calls "
        "(run_id, worker_id, role, trust_zone, tool_name, action_digest, decision, "
        "risk_level, created_at) VALUES ('r1', 'w1', 'worker', 'privileged', 'file_read', 'd1', 'allow', 'P2', 1.0)"
    )
    conn.commit()
    conn.close()

    storage = StorageEngine(db_path)
    await storage.start()
    try:
        rows = await storage.read(lambda c: [dict(r) for r in c.execute("SELECT * FROM tool_calls").fetchall()])
        assert len(rows) == 1
        assert rows[0]["run_id"] == "r1"
        assert rows[0]["principal_id"] == ""
    finally:
        await storage.stop()


async def test_live_reauthorization_blocks_drift_and_records_principal(tmp_path: Path):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "hello.txt").write_bytes(b"hi\n")
    storage = StorageEngine(tmp_path / "state" / "symphony.db")
    await storage.start()
    try:
        cfg = GovernanceConfig()
        approvals = ApprovalManager(storage, ttl_seconds=60)
        precedents = PrecedentStore(storage)
        gate = ExecutionGate(
            registry=create_default_registry(),
            storage=storage,
            taint_engine=TaintEngine(storage),
            budget=BudgetTracker(cfg),
            approvals=approvals,
            precedents=precedents,
            governance_config=cfg,
            roles={
                "worker": RoleConfig(
                    provider="m",
                    model="m",
                    trust_zone="privileged",
                    mode="build",
                    allowed_tools=["file_read", "file_write"],
                )
            },
        )
        sid = await storage.create_session_row(str(ws), "trusted", "build")
        rid = await storage.create_run_row(sid, "build", "worker", "test")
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
            tool_name="file_write",
            params={"path": "out.txt", "content": "ok"},
        )

        # Clean invocation -> ALLOW succeeds and attributes principal_id='alice_op'.
        res = await gate.execute(inv, rs)
        assert res.status == "completed"
        pids = await storage.read(
            lambda c: [r["principal_id"] for r in c.execute("SELECT principal_id FROM tool_calls").fetchall()]
        )
        assert pids == ["alice_op"]

        # Inject late taint between initial ALLOW and _check_live_reauthorization -> MUST block ALLOW->ASK!
        rs.tainted_ids.add("late_taint_1")
        err = await gate._check_live_reauthorization(
            inv=inv,
            run_state=rs,
            side_effect="local_write",
            effective_risk="P1",
            target_url=None,
            had_shield_approval=False,
            decision_used="allow",
            primary_rel_path="out.txt",
        )
        assert err is not None and "policy_downgraded_to_ask" in err

        # Late taint arriving AFTER human approval -> MUST require reapproval!
        err_late = await gate._check_live_reauthorization(
            inv=inv,
            run_state=rs,
            side_effect="local_write",
            effective_risk="P1",
            target_url=None,
            had_shield_approval=False,
            decision_used="approved",
            primary_rel_path="out.txt",
            approved_taint_ids=frozenset(),
        )
        assert err_late == "late_taint_after_approval_requires_reapproval"

        # Same taint set that was approved remains allowed.
        assert (
            await gate._check_live_reauthorization(
                inv=inv,
                run_state=rs,
                side_effect="local_write",
                effective_risk="P1",
                target_url=None,
                had_shield_approval=False,
                decision_used="approved",
                primary_rel_path="out.txt",
                approved_taint_ids=frozenset({"late_taint_1"}),
            )
            is None
        )

        # P0 SHIELD_THEN_ASK with late taint arriving after approval MUST require reapproval.
        err_p0_late = await gate._check_live_reauthorization(
            inv=inv,
            run_state=rs,
            side_effect="local_write",
            effective_risk="P0",
            target_url=None,
            had_shield_approval=True,
            decision_used="approved",
            primary_rel_path="pyproject.toml",
            approved_taint_ids=frozenset(),
        )
        assert err_p0_late == "late_taint_after_approval_requires_reapproval"

        # P0 SHIELD_THEN_ASK with matching approved taint snapshot remains allowed.
        assert (
            await gate._check_live_reauthorization(
                inv=inv,
                run_state=rs,
                side_effect="local_write",
                effective_risk="P0",
                target_url=None,
                had_shield_approval=True,
                decision_used="approved",
                primary_rel_path="pyproject.toml",
                approved_taint_ids=frozenset({"late_taint_1"}),
            )
            is None
        )

        # P0 SHIELD_THEN_ASK with scoped_approved MUST fail closed.
        err_p0_scope = await gate._check_live_reauthorization(
            inv=inv,
            run_state=rs,
            side_effect="local_write",
            effective_risk="P0",
            target_url=None,
            had_shield_approval=True,
            decision_used="scoped_approved",
            primary_rel_path="pyproject.toml",
        )
        assert err_p0_scope == "run_scope_revoked_requires_approval"

        # scoped_approved without an active run scope -> MUST block!
        err_scope = await gate._check_live_reauthorization(
            inv=inv,
            run_state=rs,
            side_effect="local_write",
            effective_risk="P1",
            target_url=None,
            had_shield_approval=False,
            decision_used="scoped_approved",
            primary_rel_path="out.txt",
        )
        assert err_scope == "run_scope_revoked_requires_approval"

        # Newly added DENY precedent during in-flight wait MUST block in Step 6.
        prec = await precedents.create_human_precedent(
            workspace_root=str(ws),
            tool_name="file_write",
            path_scope="out.txt",
            max_risk_level="P1",
            approved=False,
            principal=Principal(id="admin", origin="api_key", role="admin"),
            reasoning="freeze out.txt",
            tool_side_effect="local_write",
        )
        err_prec = await gate._check_live_reauthorization(
            inv=inv,
            run_state=rs,
            side_effect="local_write",
            effective_risk="P1",
            target_url=None,
            had_shield_approval=False,
            decision_used="approved",
            primary_rel_path="out.txt",
            approved_taint_ids=frozenset({"late_taint_1"}),
            workspace_root_key=str(ws.resolve()).replace("\\", "/").casefold(),
            precedent_rel_path="out.txt",
        )
        assert err_prec == f"precedent_deny_added:{prec.id}"
    finally:
        await storage.stop()
