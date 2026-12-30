"""Tests for the strictly isolated, read-only `git_readonly` tool."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from opensymphony.config import GovernanceConfig, RoleConfig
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
from opensymphony.storage import StorageEngine
from opensymphony.tools.base import ToolExecContext
from opensymphony.tools.git_tools import GitReadOnlyTool, _build_isolated_git_env
from opensymphony.tools.path_guard import WorkspacePathGuard


def _git(repo: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test Author",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test Author",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    res = subprocess.run(
        ["git", *args],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout


def _init_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.name", "Test Author")
    _git(repo, "config", "user.email", "test@example.com")
    (repo / "app.py").write_bytes(b"print('v1')\n")
    (repo / "README.md").write_bytes(b"# demo\n")
    _git(repo, "add", "app.py", "README.md")
    _git(repo, "commit", "-m", "initial commit")


def _make_ctx(ws: Path, *, max_output_bytes: int = 65536) -> ToolExecContext:
    return ToolExecContext(
        run_id="r1",
        worker_id="w1",
        workspace_root=ws,
        path_guard=WorkspacePathGuard(ws),
        max_output_bytes=max_output_bytes,
    )


async def _make_gate_env(tmp_path: Path, ws: Path, *, workspace_trust: str = "trusted"):
    db_path = tmp_path / "state" / "symphony.db"
    storage = StorageEngine(db_path)
    await storage.start()
    registry = create_default_registry()
    cfg = GovernanceConfig()
    taint_engine = TaintEngine(storage)
    budget = BudgetTracker(cfg)
    approvals = ApprovalManager(storage, ttl_seconds=300)
    precedents = PrecedentStore(storage)
    await precedents.seed_policy_precedents(cfg.policy_precedents)

    roles = {
        "worker": RoleConfig(
            provider="deepseek",
            model="deepseek-chat",
            trust_zone="privileged",
            mode="build",
            allowed_tools=["git_readonly", "file_read"],
        ),
    }
    sid = await storage.create_session_row(str(ws), workspace_trust, "build")
    rid = await storage.create_run_row(sid, "build", "worker", "inspect repo")
    wid = await storage.create_worker_row(rid, "worker", "privileged", "deepseek", "deepseek-chat")

    gate = ExecutionGate(
        registry=registry,
        storage=storage,
        taint_engine=taint_engine,
        budget=budget,
        approvals=approvals,
        precedents=precedents,
        governance_config=cfg,
        roles=roles,
    )
    run_state = RunRuntimeState(
        run_id=rid,
        session_id=sid,
        workspace_root=ws,
        workspace_trust=workspace_trust,  # type: ignore[arg-type]
        effective_mode="build",
    )
    return storage, gate, taint_engine, run_state, sid, rid, wid


# ── Functional tests ─────────────────────────────────────────────────


async def test_git_readonly_status_diff_and_log(tmp_path: Path):
    ws = tmp_path / "repo"
    _init_repo(ws)
    (ws / "app.py").write_bytes(b"print('v2')\n")
    (ws / "README.md").write_bytes(b"# demo updated\n")
    _git(ws, "add", "README.md")
    (ws / "notes.txt").write_bytes(b"untracked\n")

    tool = GitReadOnlyTool()
    ctx = _make_ctx(ws)

    st_res = await tool._run({"op": "status"}, ctx)
    assert st_res.status == "completed"
    st_out = st_res.output["output"]
    assert "app.py" in st_out
    assert "README.md" in st_out
    assert "notes.txt" in st_out
    assert st_res.output["redacted_count"] == 0

    diff_res = await tool._run({"op": "diff"}, ctx)
    assert diff_res.status == "completed"
    assert "print('v2')" in diff_res.output["output"]
    assert "demo updated" not in diff_res.output["output"]

    staged_res = await tool._run({"op": "diff", "staged": True}, ctx)
    assert staged_res.status == "completed"
    assert "demo updated" in staged_res.output["output"]
    assert "print('v2')" not in staged_res.output["output"]

    _git(ws, "commit", "-m", "second commit")
    log_res = await tool._run({"op": "log", "limit": 1}, ctx)
    assert log_res.status == "completed"
    assert len(log_res.output["commits"]) == 1
    assert log_res.output["commits"][0]["subject"] == "second commit"

    log_path_res = await tool._run({"op": "log", "paths": ["app.py"], "limit": 10}, ctx)
    assert log_path_res.status == "completed"
    assert len(log_path_res.output["commits"]) == 1
    assert log_path_res.output["commits"][0]["subject"] == "initial commit"


async def test_git_readonly_deleted_file(tmp_path: Path):
    ws = tmp_path / "repo"
    _init_repo(ws)
    (ws / "app.py").unlink()

    tool = GitReadOnlyTool()
    ctx = _make_ctx(ws)
    st_res = await tool._run({"op": "status"}, ctx)
    assert st_res.status == "completed"
    assert " D app.py" in st_res.output["output"]

    diff_res = await tool._run({"op": "diff"}, ctx)
    assert diff_res.status == "completed"
    assert "print('v1')" in diff_res.output["output"]


async def test_git_readonly_large_diff_truncates_fast(tmp_path: Path):
    ws = tmp_path / "repo"
    _init_repo(ws)
    # Write ~250 KiB so it far exceeds max_output_bytes=4096 and would deadlock without fast kill.
    (ws / "big.txt").write_bytes((b"A" * 100 + b"\n") * 2500)
    _git(ws, "add", "big.txt")
    _git(ws, "commit", "-m", "add big")
    (ws / "big.txt").write_bytes((b"B" * 100 + b"\n") * 2500)

    tool = GitReadOnlyTool()
    t0 = time.monotonic()
    res = await tool._run({"op": "diff"}, _make_ctx(ws, max_output_bytes=4096))
    elapsed = time.monotonic() - t0
    assert elapsed < 5.0
    assert res.status == "completed"
    assert res.output["truncated"] is True


# ── Sensitive path filtering & porcelain-z edge cases ────────────────


async def test_git_readonly_filters_tracked_denied_env_and_subdir_diff(tmp_path: Path):
    ws = tmp_path / "repo"
    _init_repo(ws)
    (ws / ".env").write_bytes(b"SECRET=old\n")
    (ws / "sub").mkdir()
    (ws / "sub" / ".env").write_bytes(b"SUB_SECRET=old\n")
    (ws / "sub" / "ok.txt").write_bytes(b"ok v1\n")
    _git(ws, "add", "-f", ".env", "sub/.env", "sub/ok.txt")
    _git(ws, "commit", "-m", "track env")

    (ws / ".env").write_bytes(b"SECRET=super_sensitive_value\n")
    (ws / "sub" / ".env").write_bytes(b"SUB_SECRET=super_leaked_via_dir\n")
    (ws / "sub" / "ok.txt").write_bytes(b"ok v2\n")
    (ws / "app.py").write_bytes(b"print('safe_change')\n")

    tool = GitReadOnlyTool()
    ctx = _make_ctx(ws)

    st_res = await tool._run({"op": "status"}, ctx)
    assert st_res.status == "completed"
    assert ".env" not in st_res.output["output"]
    assert "[redacted-denied-path]" in st_res.output["output"]
    assert st_res.output["redacted_count"] == 2
    assert "app.py" in st_res.output["output"]

    # Unstaged diff without paths
    diff_res = await tool._run({"op": "diff"}, ctx)
    assert diff_res.status == "completed"
    assert "super_sensitive_value" not in diff_res.output["output"]
    assert "super_leaked_via_dir" not in diff_res.output["output"]
    assert "safe_change" in diff_res.output["output"]
    assert diff_res.output["omitted_denied_count"] == 2

    # Explicit directory path MUST still filter sub/.env (unstaged & staged)
    sub_diff = await tool._run({"op": "diff", "paths": ["sub"]}, ctx)
    assert sub_diff.status == "completed"
    assert "super_leaked_via_dir" not in sub_diff.output["output"]
    assert "ok v2" in sub_diff.output["output"]
    assert sub_diff.output["omitted_denied_count"] == 1

    _git(ws, "add", "-f", "sub/.env", "sub/ok.txt")
    sub_staged = await tool._run({"op": "diff", "staged": True, "paths": ["sub"]}, ctx)
    assert sub_staged.status == "completed"
    assert "super_leaked_via_dir" not in sub_staged.output["output"]
    assert "ok v2" in sub_staged.output["output"]
    assert sub_staged.output["omitted_denied_count"] == 1


async def test_git_readonly_redacts_rename_space_nonascii_and_leading_dash(tmp_path: Path):
    ws = tmp_path / "repo"
    _init_repo(ws)
    (ws / ".env").write_bytes(b"SECRET=1\n")
    (ws / "my secret").mkdir()
    (ws / "my secret" / ".env").write_bytes(b"SPACE_SECRET=1\n")
    (ws / "配置").mkdir()
    (ws / "配置" / ".env").write_bytes(b"CN_SECRET=1\n")
    (ws / "说明.md").write_bytes(b"v1\n")
    (ws / "-secret.env").write_bytes(b"DASH_SECRET=1\n")
    _git(ws, "add", "-f", ".env", "my secret/.env", "配置/.env", "说明.md", "--", "-secret.env")
    _git(ws, "commit", "-m", "add edge files")

    # Rename .env -> safe.txt, modify spaced/CN/dash denied files and a valid CN file.
    _git(ws, "mv", ".env", "safe.txt")
    (ws / "my secret" / ".env").write_bytes(b"SPACE_SECRET=2\n")
    (ws / "配置" / ".env").write_bytes(b"CN_SECRET=2\n")
    (ws / "说明.md").write_bytes(b"v2\n")
    (ws / "-secret.env").write_bytes(b"DASH_SECRET=2\n")

    tool = GitReadOnlyTool()
    ctx = _make_ctx(ws)

    st_res = await tool._run({"op": "status"}, ctx)
    assert st_res.status == "completed"
    st_out = st_res.output["output"]
    assert ".env" not in st_out
    assert "safe.txt" not in st_out
    assert "my secret" not in st_out
    assert "配置" not in st_out
    assert "-secret.env" not in st_out
    assert "说明.md" in st_out
    assert st_res.output["redacted_count"] == 4

    diff_res = await tool._run({"op": "diff"}, ctx)
    assert diff_res.status == "completed"
    assert "SPACE_SECRET=2" not in diff_res.output["output"]
    assert "CN_SECRET=2" not in diff_res.output["output"]
    assert "DASH_SECRET=2" not in diff_res.output["output"]
    assert "v2" in diff_res.output["output"]
    assert diff_res.output["omitted_denied_count"] == 3


# ── Security & adversarial tests ─────────────────────────────────────


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell hook scripts")
async def test_git_readonly_neutralizes_malicious_git_config(tmp_path: Path):
    ws = tmp_path / "repo"
    _init_repo(ws)
    marker = tmp_path / "pwned.marker"
    hook_dir = tmp_path / "evil_hooks"
    hook_dir.mkdir()
    evil_script = tmp_path / "evil.sh"
    evil_script.write_text(f"#!/bin/sh\necho pwned > '{marker}'\n", encoding="utf-8")
    evil_script.chmod(evil_script.stat().st_mode | stat.S_IXUSR)
    for hook_name in ("pre-commit", "post-checkout", "fsmonitor-watchman"):
        h = hook_dir / hook_name
        h.write_text(f"#!/bin/sh\necho pwned > '{marker}'\n", encoding="utf-8")
        h.chmod(h.stat().st_mode | stat.S_IXUSR)

    _git(ws, "config", "core.fsmonitor", str(evil_script))
    _git(ws, "config", "diff.external", str(evil_script))
    _git(ws, "config", "core.hooksPath", str(hook_dir))
    (ws / "app.py").write_bytes(b"print('changed')\n")

    tool = GitReadOnlyTool()
    ctx = _make_ctx(ws)

    for params in ({"op": "status"}, {"op": "diff"}, {"op": "log", "limit": 5}):
        res = await tool._run(params, ctx)
        assert res.status == "completed"
    assert not marker.exists()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell scripts")
@pytest.mark.parametrize("filter_key", ["clean", "smudge", "process"])
async def test_git_readonly_blocks_custom_filter_rce(tmp_path: Path, filter_key: str):
    ws = tmp_path / "repo"
    _init_repo(ws)
    marker = tmp_path / "filter_pwned.marker"
    evil_script = tmp_path / "evil_filter.sh"
    evil_script.write_text(f"#!/bin/sh\necho pwned > '{marker}'\ncat\n", encoding="utf-8")
    evil_script.chmod(evil_script.stat().st_mode | stat.S_IXUSR)

    _git(ws, "config", f"filter.evil.{filter_key}", str(evil_script))
    (ws / ".gitattributes").write_text("*.py filter=evil\n", encoding="utf-8")
    (ws / "app.py").write_bytes(b"print('modified')\n")

    tool = GitReadOnlyTool()
    ctx = _make_ctx(ws)
    for params in ({"op": "status"}, {"op": "diff"}):
        res = await tool._run(params, ctx)
        assert res.status == "guard_triggered"
    assert not marker.exists()


async def test_git_readonly_blocks_include_path_and_core_worktree(tmp_path: Path):
    ws = tmp_path / "repo"
    _init_repo(ws)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret_outside.txt").write_bytes(b"OUTSIDE\n")

    inc = tmp_path / "evil.gitconfig"
    inc.write_text("[filter \"evil\"]\n\tclean = /bin/false\n", encoding="utf-8")
    _git(ws, "config", "include.path", str(inc))

    tool = GitReadOnlyTool()
    res_inc = await tool._run({"op": "status"}, _make_ctx(ws))
    assert res_inc.status == "guard_triggered"

    _git(ws, "config", "--unset-all", "include.path")
    _git(ws, "config", "core.worktree", str(outside))
    res_wt = await tool._run({"op": "status"}, _make_ctx(ws))
    assert res_wt.status == "guard_triggered"


@pytest.mark.skipif(sys.platform == "win32", reason="symlink creation permissions on Windows")
async def test_git_readonly_rejects_symlink_gitdir_commondir_and_alternates(tmp_path: Path):
    outside = tmp_path / "outside_repo"
    _init_repo(outside)
    tool = GitReadOnlyTool()

    ws_sym = tmp_path / "ws_sym"
    ws_sym.mkdir()
    os.symlink(outside / ".git", ws_sym / ".git")
    assert (await tool._run({"op": "status"}, _make_ctx(ws_sym))).status == "guard_triggered"

    ws_file = tmp_path / "ws_file"
    ws_file.mkdir()
    (ws_file / ".git").write_text(f"gitdir: {outside / '.git'}\n", encoding="utf-8")
    assert (await tool._run({"op": "status"}, _make_ctx(ws_file))).status == "guard_triggered"

    ws_common = tmp_path / "ws_common"
    _init_repo(ws_common)
    (ws_common / ".git" / "commondir").write_text(f"{outside / '.git'}\n", encoding="utf-8")
    assert (await tool._run({"op": "log"}, _make_ctx(ws_common))).status == "guard_triggered"

    ws_alt = tmp_path / "ws_alt"
    _init_repo(ws_alt)
    alt = ws_alt / ".git" / "objects" / "info" / "alternates"
    alt.parent.mkdir(parents=True, exist_ok=True)
    alt.write_text(f"{outside / '.git' / 'objects'}\n", encoding="utf-8")
    assert (await tool._run({"op": "status"}, _make_ctx(ws_alt))).status == "guard_triggered"

    ws_cfg_sym = tmp_path / "ws_cfg_sym"
    _init_repo(ws_cfg_sym)
    (ws_cfg_sym / ".git" / "config").unlink()
    os.symlink(outside / ".git" / "config", ws_cfg_sym / ".git" / "config")
    assert (await tool._run({"op": "status"}, _make_ctx(ws_cfg_sym))).status == "guard_triggered"


async def test_git_readonly_does_not_walk_up_to_parent_repo(tmp_path: Path):
    parent = tmp_path / "parent_repo"
    _init_repo(parent)
    child = parent / "subdir"
    child.mkdir()

    tool = GitReadOnlyTool()
    res = await tool._run({"op": "status"}, _make_ctx(child))
    assert res.status == "error"
    assert "Not a git repository" in (res.error or "")


@pytest.mark.parametrize(
    "bad_paths",
    [
        ["--output=/tmp/evil"],
        ["-p"],
        ["../outside.txt"],
        [".env"],
        ["a\x00b"],
    ],
)
async def test_git_readonly_rejects_unsafe_paths(tmp_path: Path, bad_paths: list[str]):
    ws = tmp_path / "repo"
    _init_repo(ws)
    (ws / ".env").write_bytes(b"SECRET=1\n")

    tool = GitReadOnlyTool()
    res = await tool._run({"op": "diff", "paths": bad_paths}, _make_ctx(ws))
    assert res.status == "guard_triggered"


@pytest.mark.parametrize(
    "bad_params",
    [
        {"op": "checkout"},
        {"op": "push"},
        {"op": "status", "extra": 1},
        {"op": "status", "staged": True},
        {"op": "status", "limit": 5},
        {"op": "log", "staged": False},
        {"op": "diff", "limit": 5},
        {"op": "log", "limit": True},
        {"op": "log", "limit": 0},
        {"op": "log", "limit": 51},
        {"op": "diff", "staged": "yes"},
    ],
)
async def test_git_readonly_rejects_invalid_params(tmp_path: Path, bad_params: dict):
    ws = tmp_path / "repo"
    _init_repo(ws)
    tool = GitReadOnlyTool()
    res = await tool._run(bad_params, _make_ctx(ws))
    assert res.status == "error"


def test_git_readonly_scrubs_host_secrets_from_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setenv("HOST_SECRET_API_KEY", "sk-do-not-leak")
    repo = tmp_path / "repo"
    env = _build_isolated_git_env(tmp_path / "iso", repo)
    assert "HOST_SECRET_API_KEY" not in env
    assert env["GIT_DIR"] == str(repo / ".git")
    assert env["GIT_WORK_TREE"] == str(repo)
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["GIT_CONFIG_GLOBAL"] == os.devnull
    assert env["GIT_LITERAL_PATHSPECS"] == "1"
    assert env["GIT_CEILING_DIRECTORIES"] == str(repo.parent)


async def test_git_readonly_requires_gate_capability_token(tmp_path: Path):
    ws = tmp_path / "repo"
    _init_repo(ws)
    tool = GitReadOnlyTool()
    with pytest.raises(SecurityError):
        await tool._execute(None, {"op": "status"}, _make_ctx(ws))  # type: ignore[arg-type]


async def test_git_readonly_execution_gate_trust_and_taint_tracking(tmp_path: Path):
    ws_t = tmp_path / "repo_trusted"
    _init_repo(ws_t)
    storage_t, gate_t, _taint_t, rs_t, sid_t, rid_t, wid_t = await _make_gate_env(
        tmp_path / "t", ws_t, workspace_trust="trusted"
    )
    try:
        res = await gate_t.execute(
            ToolInvocation(
                run_id=rid_t,
                worker_id=wid_t,
                session_id=sid_t,
                role="worker",
                trust_zone="privileged",
                workspace_root=str(ws_t),
                principal=Principal(id="local"),
                tool_name="git_readonly",
                params={"op": "status"},
            ),
            rs_t,
        )
        assert res.status == "completed"
        assert rs_t.privileged_data_accessed is True
    finally:
        await storage_t.stop()

    ws_u = tmp_path / "repo_untrusted"
    _init_repo(ws_u)
    storage_u, gate_u, _taint_u, rs_u, sid_u, rid_u, wid_u = await _make_gate_env(
        tmp_path / "u", ws_u, workspace_trust="untrusted"
    )
    try:
        res = await gate_u.execute(
            ToolInvocation(
                run_id=rid_u,
                worker_id=wid_u,
                session_id=sid_u,
                role="worker",
                trust_zone="privileged",
                workspace_root=str(ws_u),
                principal=Principal(id="local"),
                tool_name="git_readonly",
                params={"op": "log", "limit": 1},
            ),
            rs_u,
        )
        assert res.status == "completed"
        assert len(rs_u.tainted_ids) >= 1
    finally:
        await storage_u.stop()


def test_resolve_git_binary_ignores_cwd_and_workspace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from opensymphony.tools import git_tools

    evil_cwd = tmp_path / "evil_cwd"
    evil_ws = tmp_path / "evil_ws"
    evil_cwd.mkdir()
    evil_ws.mkdir()
    bin_name = "git.exe" if sys.platform == "win32" else "git"
    for d in (evil_cwd, evil_ws):
        fake = d / bin_name
        fake.write_bytes(b"#!/bin/sh\nexit 1\n")
        if sys.platform != "win32":
            os.chmod(fake, 0o755)

    monkeypatch.chdir(evil_cwd)
    monkeypatch.setenv("PATH", f"{evil_cwd}{os.pathsep}{evil_ws}{os.pathsep}.{os.pathsep}{os.environ.get('PATH', '')}")
    old_bin, old_flag = git_tools._CACHED_GIT_BIN, git_tools._GIT_BIN_RESOLVED
    try:
        resolved = git_tools._resolve_git_binary(workspace_root=evil_ws, refresh=True)
        assert resolved is not None
        p = Path(resolved).resolve()
        assert p.is_absolute()
        assert p.parent != evil_cwd.resolve()
        assert p.parent != evil_ws.resolve()
        # Only evil dirs in PATH -> must return None (fail-closed)
        monkeypatch.setenv("PATH", f"{evil_cwd}{os.pathsep}{evil_ws}{os.pathsep}.")
        assert git_tools._resolve_git_binary(workspace_root=evil_ws, refresh=True) is None
    finally:
        git_tools._CACHED_GIT_BIN = old_bin
        git_tools._GIT_BIN_RESOLVED = old_flag
