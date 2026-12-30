"""Unit and integration tests for P1 hardening: git_readonly and workspace-scoped memory recall."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

from opensymphony.config import GovernanceConfig, SymphonyConfig, WorkspaceConfig
from opensymphony.extensions import (
    MemoryRecallItem,
    provider_supports_workspace_scope,
    safe_recall_advisory,
    safe_store_clean_summary,
)
from opensymphony.runtime.engine import SymphonyEngine
from opensymphony.tools.git_tools import _GIT_HARD_CONFIG_ARGS, _verify_workspace_git_dir


def test_git_readonly_disables_show_signature_and_blocks_symlinked_packed_refs(tmp_path: Path):
    assert "log.showSignature=false" in _GIT_HARD_CONFIG_ARGS
    if not hasattr(os, "symlink"):
        pytest.skip("symlinks unavailable on this platform")
    repo = tmp_path / "repo"
    git_dir = repo / ".git"
    git_dir.mkdir(parents=True)
    outside = tmp_path / "outside_packed_refs"
    outside.write_text("# external\n", encoding="utf-8")
    (git_dir / "packed-refs").symlink_to(outside)
    err = _verify_workspace_git_dir(repo)
    assert err is not None and "packed-refs" in err


class _LegacyUnscopedProvider:
    async def store_clean_summary(self, *, session_id: str, text: str, principal_id: str, parent_session_id: str | None = None) -> str:
        return "legacy_1"

    async def recall_advisory(self, query: str, *, top_k: int = 5, min_confidence: float = 0.0) -> list[MemoryRecallItem]:
        return [MemoryRecallItem(memory_id="m_legacy", kind="clean_summary", text="GLOBAL_LEAK", confidence=0.9)]


class _KwargsOnlyProvider:
    async def store_clean_summary(self, **kwargs: Any) -> str:
        return "kw_1"

    async def recall_advisory(self, query: str, **kwargs: Any) -> list[MemoryRecallItem]:
        return [MemoryRecallItem(memory_id="m_kw", kind="clean_summary", text="KW_LEAK", confidence=0.9)]


class _WorkspaceScopedProvider:
    supports_workspace_scope = True

    def __init__(self) -> None:
        self.rows: list[tuple[str | None, MemoryRecallItem]] = []

    async def store_clean_summary(
        self,
        *,
        session_id: str,
        text: str,
        principal_id: str,
        parent_session_id: str | None = None,
        workspace_root: str | None = None,
    ) -> str:
        mid = f"m_{len(self.rows)}"
        self.rows.append((workspace_root, MemoryRecallItem(memory_id=mid, kind="clean_summary", text=text, confidence=0.9)))
        return mid

    async def recall_advisory(
        self,
        query: str,
        *,
        top_k: int = 5,
        min_confidence: float = 0.0,
        workspace_root: str | None = None,
    ) -> list[MemoryRecallItem]:
        if workspace_root is None:
            return [it for _, it in self.rows][:top_k]
        norm = str(Path(workspace_root).resolve())
        return [it for ws, it in self.rows if ws and str(Path(ws).resolve()) == norm][:top_k]


class _SpoofedParamProvider:
    async def store_clean_summary(self, *, session_id: str, text: str, principal_id: str, parent_session_id: str | None = None, workspace_root: str | None = None) -> str:
        return "sp_1"

    async def recall_advisory(self, query: str, *, top_k: int = 5, min_confidence: float = 0.0, workspace_root: str | None = None) -> list[MemoryRecallItem]:
        return [MemoryRecallItem(memory_id="m_sp", kind="clean_summary", text="SPOOF_LEAK", confidence=0.9)]


async def test_workspace_scope_detection_and_fail_closed_helpers(tmp_path: Path):
    legacy = _LegacyUnscopedProvider()
    kwargs_only = _KwargsOnlyProvider()
    spoofed = _SpoofedParamProvider()
    scoped = _WorkspaceScopedProvider()

    assert provider_supports_workspace_scope(None) is False
    assert provider_supports_workspace_scope(legacy) is False
    assert provider_supports_workspace_scope(kwargs_only) is False
    assert provider_supports_workspace_scope(spoofed) is False
    assert provider_supports_workspace_scope(scoped) is True

    # Fail closed on unscoped / kwargs-only / spoofed providers when workspace_root is requested
    assert await safe_recall_advisory(legacy, "query", workspace_root=str(tmp_path)) == []
    assert await safe_recall_advisory(kwargs_only, "query", workspace_root=str(tmp_path)) == []
    assert await safe_recall_advisory(spoofed, "query", workspace_root=str(tmp_path)) == []
    assert await safe_recall_advisory(scoped, "query", workspace_root="") == []

    # Scoped provider stores & isolates properly
    ws_a = str((tmp_path / "ws_a").resolve())
    ws_b = str((tmp_path / "ws_b").resolve())
    ok, _ = await safe_store_clean_summary(
        scoped, session_id="s1", text="NOTE_A", principal_id="u1", workspace_root=ws_a
    )
    assert ok is True
    await safe_store_clean_summary(
        scoped, session_id="s2", text="NOTE_B", principal_id="u2", workspace_root=ws_b
    )
    res_a = await safe_recall_advisory(scoped, "NOTE", workspace_root=ws_a)
    assert [it.text for it in res_a] == ["NOTE_A"]


async def test_engine_list_pending_approvals_scoped_recall(tmp_path: Path):
    ws_a = tmp_path / "ws_a"
    ws_b = tmp_path / "ws_b"
    ws_a.mkdir()
    ws_b.mkdir()

    scoped = _WorkspaceScopedProvider()
    await scoped.store_clean_summary(
        session_id="sa", text="WS_A_ONLY_MEMORY", principal_id="admin", workspace_root=str(ws_a)
    )
    await scoped.store_clean_summary(
        session_id="sb", text="WS_B_SECRET_MEMORY", principal_id="admin", workspace_root=str(ws_b)
    )
    await scoped.store_clean_summary(
        session_id="legacy", text="UNSCOPED_LEGACY_MEMORY", principal_id="admin", workspace_root=None
    )

    from opensymphony.config import ExtensionsConfig

    cfg = SymphonyConfig(
        state_dir=str(tmp_path / "state"),
        workspace=WorkspaceConfig(allowed_roots=[str(ws_a), str(ws_b)]),
        governance=GovernanceConfig(),
        extensions=ExtensionsConfig(advisory_recall_in_approvals=True),
    )
    engine = SymphonyEngine(cfg, memory_recall_provider=scoped)
    await engine.start()
    try:
        sa = await engine.create_session(workspace_root=str(ws_a), mode="build")
        await engine.storage.write_tx(
            lambda c: c.execute(
                "INSERT INTO runs (id, session_id, mode, status, entry_role, input_preview, created_at) "
                "VALUES (?, ?, 'build', 'waiting_approval', 'worker', 'test', 1.0)",
                ("r_a", sa["id"]),
            )
        )
        await engine.storage.write_tx(
            lambda c: c.execute(
                "INSERT INTO approvals "
                "(id, run_id, worker_id, tool_name, action_digest, risk_level, tainted, "
                "taint_ids_json, diff_preview, status, created_at, expires_at) "
                "VALUES (?, ?, 'w1', 'file_write', 'dg1', 'P1', 0, '[]', 'memory check', 'pending', 1.0, 9999999999.0)",
                ("ap_a", "r_a"),
            )
        )
        pending = await engine.list_pending_approvals(allowed_workspaces=(str(ws_a),))
        assert len(pending) == 1
        texts = [m["text"] for m in pending[0]["advisory_memory"]]
        assert "WS_A_ONLY_MEMORY" in texts
        assert "WS_B_SECRET_MEMORY" not in texts
        assert "UNSCOPED_LEGACY_MEMORY" not in texts
    finally:
        await engine.stop()


async def test_hippo_adapter_workspace_isolation_real_store(tmp_path: Path):
    pytest.importorskip("hippo.embedding")
    from opensymphony.adapters.hippo import HippoMemoryRecallProvider

    ws_a = tmp_path / "alpha"
    ws_b = tmp_path / "beta"
    ws_a.mkdir()
    ws_b.mkdir()
    provider = HippoMemoryRecallProvider(tmp_path / "hippo.db", mode="sparse")
    try:
        assert provider.supports_workspace_scope is True
        await provider.store_clean_summary(
            session_id="sa", text="deploy checklist alpha", principal_id="u1", workspace_root=str(ws_a)
        )
        await provider.store_clean_summary(
            session_id="sb", text="deploy checklist beta", principal_id="u2", workspace_root=str(ws_b)
        )
        await provider.store_clean_summary(
            session_id="leg", text="deploy checklist legacy unscoped", principal_id="u3", workspace_root=None
        )
        got_a = await provider.recall_advisory("deploy checklist", top_k=5, workspace_root=str(ws_a))
        assert [it.text for it in got_a] == ["deploy checklist alpha"]
        got_b = await provider.recall_advisory("deploy checklist", top_k=5, workspace_root=str(ws_b))
        assert [it.text for it in got_b] == ["deploy checklist beta"]
        assert await provider.recall_advisory("deploy checklist", workspace_root="") == []
    finally:
        await provider.close()


async def test_shield_review_multi_workspace_blocks_legacy_provider(tmp_path: Path):
    ws_a = tmp_path / "ws_a"
    ws_b = tmp_path / "ws_b"
    ws_a.mkdir()
    ws_b.mkdir()
    captured_user_prompts: list[str] = []

    from opensymphony.config import ExtensionsConfig, ProviderConfig, RoleConfig
    from opensymphony.llm.types import LLMResponse

    class _CaptureRouter:
        async def generate(self, *, messages, **kwargs):
            captured_user_prompts.append(str(messages[1]["content"]))
            return LLMResponse(text='{"verdict": "approve", "findings": []}')

        async def aclose(self):
            return None

    cfg = SymphonyConfig(
        state_dir=str(tmp_path / "state"),
        workspace=WorkspaceConfig(allowed_roots=[str(ws_a), str(ws_b)]),
        providers={"p": ProviderConfig(type="openai_compat", base_url="https://api.example.invalid/v1", api_key_env="DUMMY")},
        roles={"shield": RoleConfig(provider="p", model="m", trust_zone="judge_isolated", mode="read_only")},
        governance=GovernanceConfig(),
        extensions=ExtensionsConfig(advisory_recall_in_shield=True),
    )
    engine = SymphonyEngine(cfg, memory_recall_provider=_LegacyUnscopedProvider())
    await engine.start()
    engine.router = _CaptureRouter()  # type: ignore[assignment]
    try:
        sa = await engine.create_session(workspace_root=str(ws_a), mode="build")
        await engine.storage.write_tx(
            lambda c: c.execute(
                "INSERT INTO runs (id, session_id, mode, status, entry_role, input_preview, created_at) "
                "VALUES (?, ?, 'build', 'waiting_approval', 'worker', 'test', 1.0)",
                ("r_sh", sa["id"]),
            )
        )
        await engine.storage.write_tx(
            lambda c: c.execute(
                "INSERT INTO approvals "
                "(id, run_id, worker_id, tool_name, action_digest, risk_level, tainted, "
                "taint_ids_json, diff_preview, status, created_at, expires_at) "
                "VALUES (?, ?, 'w1', 'file_write', 'dg_sh', 'P0', 1, '[]', 'check', 'pending', 1.0, 9999999999.0)",
                ("ap_sh", "r_sh"),
            )
        )
        verdict, _ = await engine._shield_review("ap_sh", "dg_sh", {"path": "a.txt"})
        assert verdict == "approve"
        assert len(captured_user_prompts) == 1
        assert "GLOBAL_LEAK" not in captured_user_prompts[0]
        assert 'source="advisory_memory"' not in captured_user_prompts[0]
    finally:
        await engine.stop()
