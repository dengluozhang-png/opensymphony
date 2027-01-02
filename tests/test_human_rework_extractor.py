from __future__ import annotations

import math
import os
import re
import subprocess
import time
from pathlib import Path

import pytest

from opensymphony.governance.human_rework_extractor import (
    DEFAULT_AGENT_REGEX,
    CommitRecord,
    extract_human_rework,
    is_agent_commit,
    parse_git_log,
)


def _git(repo: Path, args: list[str], *, ts: int | None = None, author: str = "Human Dev <human@example.com>") -> str:
    env = os.environ.copy()
    if ts is not None:
        env["GIT_AUTHOR_DATE"] = f"{ts} +0000"
        env["GIT_COMMITTER_DATE"] = f"{ts} +0000"
    name, email = author.split(" <")
    email = email.rstrip(">")
    env["GIT_AUTHOR_NAME"] = name
    env["GIT_AUTHOR_EMAIL"] = email
    env["GIT_COMMITTER_NAME"] = name
    env["GIT_COMMITTER_EMAIL"] = email
    res = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    return res.stdout.strip()


def _init_repo(tmp_path: Path, base_ts: int) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, ["init", "-b", "main"], ts=base_ts)
    (repo / "README.md").write_text("# init\n", encoding="utf-8")
    _git(repo, ["add", "."], ts=base_ts)
    _git(repo, ["commit", "-m", "initial commit"], ts=base_ts)
    return repo


def test_pr_merge_commit_triggers_human_rework(tmp_path: Path) -> None:
    now = int(time.time())
    repo = _init_repo(tmp_path, now - 5 * 86400)

    # 在 agent/* 分支提交 20 行代码并 --no-ff 合并进 main（模拟标准 PR 合并）
    _git(repo, ["checkout", "-b", "agent/feat-guard"], ts=now - 2 * 86400)
    lines = [f"line_{i} = {i}" for i in range(20)]
    (repo / "core.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
    _git(repo, ["add", "core.py"], ts=now - 2 * 86400)
    _git(repo, ["commit", "-m", "add guard"], ts=now - 2 * 86400, author="OpenSymphony Bot <bot@example.com>")

    _git(repo, ["checkout", "main"], ts=now - 2 * 86400)
    _git(repo, ["merge", "--no-ff", "agent/feat-guard", "-m", "Merge branch 'agent/feat-guard'"], ts=now - 2 * 86400)

    # 12 小时后人类重写其中 8 行（8 / 20 = 0.40 >= 0.30）
    reworked = [f"fixed_{i} = {i}" if i < 8 else lines[i] for i in range(20)]
    (repo / "core.py").write_text("\n".join(reworked) + "\n", encoding="utf-8")
    _git(repo, ["add", "core.py"], ts=now - 2 * 86400 + 12 * 3600)
    _git(repo, ["commit", "-m", "manual fix core"], ts=now - 2 * 86400 + 12 * 3600)

    events = extract_human_rework(repo, since_days=30, window_hours=48.0, min_rework_ratio=0.30)
    assert len(events) == 1
    assert events[0].file_path == "core.py"
    assert events[0].human_rework_ratio == 0.4
    assert events[0].hours_since_agent == 12.0


def test_in_place_edit_below_threshold_not_double_counted(tmp_path: Path) -> None:
    now = int(time.time())
    repo = _init_repo(tmp_path, now - 5 * 86400)

    # 30 行文件，人类原地改写 6 行：max(6, 6)/30 = 0.20 < 0.30（旧公式 (6+6)/30=0.40 会误报）
    lines = [f"val_{i} = {i}" for i in range(30)]
    (repo / "app.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
    _git(repo, ["add", "app.py"], ts=now - 36 * 3600)
    _git(repo, ["commit", "-m", "[agent] scaffold app"], ts=now - 36 * 3600)

    edited = [f"edited_{i} = {i}" if i < 6 else lines[i] for i in range(30)]
    (repo / "app.py").write_text("\n".join(edited) + "\n", encoding="utf-8")
    _git(repo, ["add", "app.py"], ts=now - 24 * 3600)
    _git(repo, ["commit", "-m", "small human tweak"], ts=now - 24 * 3600)

    events = extract_human_rework(repo, since_days=30, window_hours=48.0, min_rework_ratio=0.30)
    assert events == []


def test_rework_outside_48h_window_ignored(tmp_path: Path) -> None:
    now = int(time.time())
    repo = _init_repo(tmp_path, now - 10 * 86400)

    lines = [f"x_{i} = {i}" for i in range(20)]
    (repo / "late.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
    _git(repo, ["add", "late.py"], ts=now - 5 * 86400)
    _git(repo, ["commit", "-m", "[agent] add late"], ts=now - 5 * 86400)

    # 72 小时后大幅重写，超出 48h 窗口不应记为静默接管
    rewritten = [f"y_{i} = {i}" for i in range(20)]
    (repo / "late.py").write_text("\n".join(rewritten) + "\n", encoding="utf-8")
    _git(repo, ["add", "late.py"], ts=now - 2 * 86400)
    _git(repo, ["commit", "-m", "refactor later"], ts=now - 2 * 86400)

    events = extract_human_rework(repo, since_days=30, window_hours=48.0, min_rework_ratio=0.30)
    assert events == []


def _agent_module(tmp_path: Path, now: int, name: str, prefix: str, ts: int) -> tuple[Path, list[str]]:
    repo = _init_repo(tmp_path, now - 5 * 86400)
    lines = [f"{prefix}_{i} = {i}" for i in range(20)]
    (repo / name).write_text("\n".join(lines) + "\n", encoding="utf-8")
    _git(repo, ["add", name], ts=ts)
    _git(repo, ["commit", "-m", "[agent] add module"], ts=ts)
    return repo, lines


def test_pure_rename_is_not_rework(tmp_path: Path) -> None:
    now = int(time.time())
    repo, _ = _agent_module(tmp_path, now, "old_name.py", "r", now - 30 * 3600)

    # 纯 git mv：内容零改动，不得被算成旧文件 100% 删除返工
    _git(repo, ["mv", "old_name.py", "new_name.py"], ts=now - 20 * 3600)
    _git(repo, ["commit", "-m", "rename file"], ts=now - 20 * 3600)

    events = extract_human_rework(repo, since_days=30, window_hours=48.0, min_rework_ratio=0.30)
    assert events == []


def test_rename_with_heavy_edit_is_attributed_to_new_path(tmp_path: Path) -> None:
    now = int(time.time())
    repo, lines = _agent_module(tmp_path, now, "old_mod.py", "m", now - 30 * 3600)

    # 重命名同时改写 8/20 行 = 0.40
    edited = [f"human_{i} = {i}" if i < 8 else lines[i] for i in range(20)]
    _git(repo, ["mv", "old_mod.py", "new_mod.py"], ts=now - 20 * 3600)
    (repo / "new_mod.py").write_text("\n".join(edited) + "\n", encoding="utf-8")
    _git(repo, ["add", "new_mod.py"], ts=now - 20 * 3600)
    _git(repo, ["commit", "-m", "rename and rework"], ts=now - 20 * 3600)

    events = extract_human_rework(repo, since_days=30, window_hours=48.0, min_rework_ratio=0.30)
    assert len(events) == 1
    assert events[0].file_path == "new_mod.py"
    assert events[0].human_rework_ratio == 0.4
    assert events[0].hours_since_agent == 10.0


def test_agent_touch_follows_rename_then_later_rework(tmp_path: Path) -> None:
    now = int(time.time())
    repo, lines = _agent_module(tmp_path, now, "a_old.py", "f", now - 40 * 3600)

    _git(repo, ["mv", "a_old.py", "a_new.py"], ts=now - 30 * 3600)
    _git(repo, ["commit", "-m", "rename only"], ts=now - 30 * 3600)

    edited = [f"later_{i} = {i}" if i < 8 else lines[i] for i in range(20)]
    (repo / "a_new.py").write_text("\n".join(edited) + "\n", encoding="utf-8")
    _git(repo, ["add", "a_new.py"], ts=now - 20 * 3600)
    _git(repo, ["commit", "-m", "rework after rename"], ts=now - 20 * 3600)

    events = extract_human_rework(repo, since_days=30, window_hours=48.0, min_rework_ratio=0.30)
    assert len(events) == 1
    assert events[0].file_path == "a_new.py"
    assert events[0].human_rework_ratio == 0.4
    assert events[0].hours_since_agent == 20.0


def test_unicode_and_space_paths_parse(tmp_path: Path) -> None:
    now = int(time.time())
    repo, lines = _agent_module(tmp_path, now, "中文 模块.py", "u", now - 30 * 3600)

    edited = [f"h_{i} = {i}" if i < 10 else lines[i] for i in range(20)]
    (repo / "中文 模块.py").write_text("\n".join(edited) + "\n", encoding="utf-8")
    _git(repo, ["add", "."], ts=now - 20 * 3600)
    _git(repo, ["commit", "-m", "rework"], ts=now - 20 * 3600)

    events = extract_human_rework(repo, since_days=30, window_hours=48.0, min_rework_ratio=0.30)
    assert len(events) == 1
    assert events[0].file_path == "中文 模块.py"
    assert events[0].human_rework_ratio == 0.5


def test_generated_by_trailer_detects_squash_merge(tmp_path: Path) -> None:
    now = int(time.time())
    repo = _init_repo(tmp_path, now - 5 * 86400)

    # 模拟人类账号执行 Squash Merge：无 agent 作者名、无 agent/ 标题，仅靠标准 Trailer 识别
    lines = [f"s_{i} = {i}" for i in range(20)]
    (repo / "squash.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
    _git(repo, ["add", "squash.py"], ts=now - 24 * 3600)
    _git(
        repo,
        ["commit", "-m", "fix pipeline\n\nGenerated-By: opensymphony-agent"],
        ts=now - 24 * 3600,
    )

    # 6 小时后人类返工 10 行（10 / 20 = 0.50）
    rewritten = [f"human_{i} = {i}" if i < 10 else lines[i] for i in range(20)]
    (repo / "squash.py").write_text("\n".join(rewritten) + "\n", encoding="utf-8")
    _git(repo, ["add", "squash.py"], ts=now - 18 * 3600)
    _git(repo, ["commit", "-m", "rewrite pipeline"], ts=now - 18 * 3600)

    events = extract_human_rework(repo, since_days=30, window_hours=48.0, min_rework_ratio=0.30)
    assert len(events) == 1
    assert events[0].file_path == "squash.py"
    assert events[0].human_rework_ratio == 0.5


def test_human_subject_mentioning_opensymphony_is_not_agent_commit(tmp_path: Path) -> None:
    now = int(time.time())
    repo, lines = _agent_module(tmp_path, now, "service.py", "svc", now - 30 * 3600)

    # 人类返工提交标题含 opensymphony，不得被误判为 Agent 提交而吞掉返工信号
    edited = [f"human_{i} = {i}" if i < 10 else lines[i] for i in range(20)]
    (repo / "service.py").write_text("\n".join(edited) + "\n", encoding="utf-8")
    _git(repo, ["add", "service.py"], ts=now - 20 * 3600)
    _git(repo, ["commit", "-m", "fix: opensymphony readme typo and rewrite service"], ts=now - 20 * 3600)

    events = extract_human_rework(repo, since_days=30, window_hours=48.0, min_rework_ratio=0.30)
    assert len(events) == 1
    assert events[0].file_path == "service.py"
    assert events[0].human_rework_ratio == 0.5


def test_subagent_word_in_subject_is_not_agent_prefix(tmp_path: Path) -> None:
    now = int(time.time())
    repo, lines = _agent_module(tmp_path, now, "worker.py", "wk", now - 30 * 3600)

    edited = [f"human_{i} = {i}" if i < 10 else lines[i] for i in range(20)]
    (repo / "worker.py").write_text("\n".join(edited) + "\n", encoding="utf-8")
    _git(repo, ["add", "worker.py"], ts=now - 20 * 3600)
    _git(repo, ["commit", "-m", "fix(subagent/router): rewrite worker"], ts=now - 20 * 3600)

    events = extract_human_rework(repo, since_days=30, window_hours=48.0, min_rework_ratio=0.30)
    assert len(events) == 1
    assert events[0].file_path == "worker.py"


def test_human_subject_with_agent_file_path_or_scope_is_not_agent_commit(tmp_path: Path) -> None:
    now = int(time.time())
    for idx, subj in enumerate(
        [
            "fix: src/agent/loop.py typo",
            "docs: update docs/agent/guide.md",
            "fix(agent/router): rewrite timeout handler",
            'Revert "[agent] add module"',
            'Revert "Merge pull request #42 from octocat/agent/pr-guard"',
        ]
    ):
        case_dir = tmp_path / f"case_{idx}"
        case_dir.mkdir()
        repo, lines = _agent_module(case_dir, now, "loop.py", "lp", now - 30 * 3600)
        edited = [f"human_{i} = {i}" if i < 10 else lines[i] for i in range(20)]
        (repo / "loop.py").write_text("\n".join(edited) + "\n", encoding="utf-8")
        _git(repo, ["add", "loop.py"], ts=now - 20 * 3600)
        _git(repo, ["commit", "-m", subj], ts=now - 20 * 3600)

        events = extract_human_rework(repo, since_days=30, window_hours=48.0, min_rework_ratio=0.30)
        assert len(events) == 1, f"Subject {subj!r} was misclassified as agent commit"
        assert events[0].file_path == "loop.py"


def test_github_pr_merge_from_agent_branch_is_detected(tmp_path: Path) -> None:
    now = int(time.time())
    repo = _init_repo(tmp_path, now - 5 * 86400)

    _git(repo, ["checkout", "-b", "agent/pr-guard"], ts=now - 30 * 3600)
    lines = [f"g_{i} = {i}" for i in range(20)]
    (repo / "guard.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
    _git(repo, ["add", "guard.py"], ts=now - 30 * 3600)
    _git(repo, ["commit", "-m", "impl guard"], ts=now - 30 * 3600)

    _git(repo, ["checkout", "main"], ts=now - 30 * 3600)
    _git(
        repo,
        ["merge", "--no-ff", "agent/pr-guard", "-m", "Merge pull request #42 from octocat/agent/pr-guard"],
        ts=now - 30 * 3600,
    )

    edited = [f"human_{i} = {i}" if i < 10 else lines[i] for i in range(20)]
    (repo / "guard.py").write_text("\n".join(edited) + "\n", encoding="utf-8")
    _git(repo, ["add", "guard.py"], ts=now - 20 * 3600)
    _git(repo, ["commit", "-m", "fix guard logic"], ts=now - 20 * 3600)

    events = extract_human_rework(repo, since_days=30, window_hours=48.0, min_rework_ratio=0.30)
    assert len(events) == 1
    assert events[0].file_path == "guard.py"


def test_custom_agent_regex_controls_subject_matching_exclusively(tmp_path: Path) -> None:
    now = int(time.time())
    repo = _init_repo(tmp_path, now - 5 * 86400)

    # 1. 自定义 regex 应能匹配 subject 中的 [claude-code]
    lines = [f"c_{i} = {i}" for i in range(20)]
    (repo / "custom.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
    _git(repo, ["add", "custom.py"], ts=now - 30 * 3600)
    _git(repo, ["commit", "-m", "[claude-code] scaffold"], ts=now - 30 * 3600)

    # 2. 人类提交含 [agent] 但在 custom regex=claude-code 下不得被硬编码规则抢走
    edited = [f"h_{i} = {i}" if i < 10 else lines[i] for i in range(20)]
    (repo / "custom.py").write_text("\n".join(edited) + "\n", encoding="utf-8")
    _git(repo, ["add", "custom.py"], ts=now - 20 * 3600)
    _git(repo, ["commit", "-m", "[agent] manual human rewrite"], ts=now - 20 * 3600)

    events = extract_human_rework(
        repo,
        since_days=30,
        window_hours=48.0,
        min_rework_ratio=0.30,
        agent_regex=r"(?i)claude-code",
    )
    assert len(events) == 1
    assert events[0].file_path == "custom.py"

    # 3. subject_agent_regex="" 应彻底禁用 subject 匹配（不退化为匹配任意非空串）
    events_no_subj = extract_human_rework(
        repo,
        since_days=30,
        window_hours=48.0,
        min_rework_ratio=0.30,
        agent_regex=r"(?i)claude-code",
        subject_agent_regex="",
    )
    assert events_no_subj == []


def test_is_agent_commit_two_arg_default_matches_extractor_and_ignores_robot() -> None:
    pat = re.compile(DEFAULT_AGENT_REGEX)
    c_os = CommitRecord("a", 1000, "Human Dev", "human@example.com", "fix: opensymphony readme typo", "", {})
    c_robot = CommitRecord("b", 1000, "Human Dev", "human@example.com", "fix: [robot] icon alignment", "", {})
    c_bot = CommitRecord("c", 1000, "Human Dev", "human@example.com", "chore: [opensymphony-bot] update", "", {})
    c_dep = CommitRecord("d", 1000, "Human Dev", "human@example.com", "dependabot[bot]: bump dep", "", {})
    assert is_agent_commit(c_os, pat) is False
    assert is_agent_commit(c_robot, pat) is False
    assert is_agent_commit(c_bot, pat) is True
    assert is_agent_commit(c_dep, pat) is True


def test_empty_agent_regex_raises_value_error(tmp_path: Path) -> None:
    now = int(time.time())
    repo = _init_repo(tmp_path, now - 5 * 86400)
    with pytest.raises(ValueError, match="non-empty"):
        extract_human_rework(repo, agent_regex="")


def test_co_authored_by_trailer_detects_agent_and_ignores_human(tmp_path: Path) -> None:
    now = int(time.time())
    repo = _init_repo(tmp_path, now - 5 * 86400)

    lines = [f"v_{i} = {i}" for i in range(40)]
    (repo / "mod.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
    _git(repo, ["add", "mod.py"], ts=now - 30 * 3600)
    _git(
        repo,
        ["commit", "-m", "feat: add module\n\nCo-Authored-By: opensymphony-agent <agent@example.com>"],
        ts=now - 30 * 3600,
    )

    # Human pair-programmer co-author must NOT be treated as an agent commit
    edited = [f"h_{i} = {i}" if i < 6 else lines[i] for i in range(40)]
    (repo / "mod.py").write_text("\n".join(edited) + "\n", encoding="utf-8")
    _git(repo, ["add", "mod.py"], ts=now - 20 * 3600)
    _git(
        repo,
        ["commit", "-m", "fix: rewrite broken loop\n\nCo-Authored-By: Alice <alice@example.com>"],
        ts=now - 20 * 3600,
    )

    events = extract_human_rework(repo, since_days=30, window_hours=48.0)
    assert len(events) == 1
    assert events[0].file_path == "mod.py"
    assert events[0].human_rework_ratio == 0.15
    assert events[0].deletion_ratio == 0.15
    assert events[0].max_ratio == 0.15
    assert events[0].deleted_lines == 6
    assert events[0].added_lines == 6
    assert events[0].base_lines == 40
    assert events[0].metric == "del"


def test_deletion_metric_ignores_pure_addition_and_catches_review_fix(tmp_path: Path) -> None:
    now = int(time.time())
    repo = _init_repo(tmp_path, now - 5 * 86400)

    # 1. Pure test/feature expansion (+30/-0 on 20-line file) -> ignored by default del metric, caught by max
    small = [f"t_{i} = {i}" for i in range(20)]
    (repo / "test_x.py").write_text("\n".join(small) + "\n", encoding="utf-8")
    _git(repo, ["add", "test_x.py"], ts=now - 30 * 3600)
    _git(repo, ["commit", "-m", "add tests\n\nGenerated-By: opensymphony-agent"], ts=now - 30 * 3600)

    expanded = small + [f"extra_{i} = {i}" for i in range(30)]
    (repo / "test_x.py").write_text("\n".join(expanded) + "\n", encoding="utf-8")
    _git(repo, ["add", "test_x.py"], ts=now - 20 * 3600)
    _git(repo, ["commit", "-m", "add more regression tests"], ts=now - 20 * 3600)

    # 2. Realistic review fix on 200-line file (+60/-25 -> del_ratio=0.125, max_ratio=0.30)
    big = [f"line_{i} = {i}" for i in range(200)]
    (repo / "core.py").write_text("\n".join(big) + "\n", encoding="utf-8")
    _git(repo, ["add", "core.py"], ts=now - 30 * 3600)
    _git(repo, ["commit", "-m", "add core\n\nGenerated-By: opensymphony-agent"], ts=now - 30 * 3600)

    fixed = [f"fix_{i} = {i}" for i in range(60)] + big[25:]
    (repo / "core.py").write_text("\n".join(fixed) + "\n", encoding="utf-8")
    _git(repo, ["add", "core.py"], ts=now - 20 * 3600)
    _git(repo, ["commit", "-m", "fix core edge cases"], ts=now - 20 * 3600)

    del_events = extract_human_rework(repo, since_days=30, window_hours=48.0)
    assert [e.file_path for e in del_events] == ["core.py"]
    assert del_events[0].human_rework_ratio == 0.125
    assert del_events[0].deletion_ratio == 0.125
    assert del_events[0].max_ratio == 0.3
    assert del_events[0].added_lines == 60
    assert del_events[0].deleted_lines == 25
    assert del_events[0].base_lines == 200
    assert del_events[0].metric == "del"

    max_events = extract_human_rework(repo, since_days=30, window_hours=48.0, metric="max", min_rework_ratio=0.30)
    assert {e.file_path for e in max_events} == {"test_x.py", "core.py"}


def test_invalid_metric_raises_value_error(tmp_path: Path) -> None:
    now = int(time.time())
    repo = _init_repo(tmp_path, now - 5 * 86400)
    with pytest.raises(ValueError, match="metric"):
        extract_human_rework(repo, metric="avg")  # type: ignore[arg-type]


def test_merge_commit_inherits_side_branch_trailers(tmp_path: Path) -> None:
    now = int(time.time())
    repo = _init_repo(tmp_path, now - 5 * 86400)

    # 模拟真实 GitHub PR Merge Commit：分支名中性、合并消息中性，trailer 仅存在于侧分支提交中
    for idx, trailer in enumerate(
        [
            "Generated-By: opensymphony-agent",
            "Co-Authored-By: opensymphony-agent <agent@example.com>",
        ]
    ):
        branch = f"feat/neutral-{idx}"
        fname = f"merged_{idx}.py"
        _git(repo, ["checkout", "-b", branch], ts=now - 30 * 3600)
        lines = [f"m_{i} = {i}" for i in range(40)]
        (repo / fname).write_text("\n".join(lines) + "\n", encoding="utf-8")
        _git(repo, ["add", fname], ts=now - 30 * 3600)
        _git(repo, ["commit", "-m", f"feat: neutral change {idx}\n\n{trailer}"], ts=now - 30 * 3600)

        _git(repo, ["checkout", "main"], ts=now - 30 * 3600)
        _git(
            repo,
            ["merge", "--no-ff", branch, "-m", f"Merge pull request #{10 + idx} from org/{branch}"],
            ts=now - 30 * 3600,
        )

        # 10h 后人类重写 6/40 = 0.15
        edited = [f"fix_{i} = {i}" if i < 6 else lines[i] for i in range(40)]
        (repo / fname).write_text("\n".join(edited) + "\n", encoding="utf-8")
        _git(repo, ["add", fname], ts=now - 20 * 3600)
        _git(repo, ["commit", "-m", f"fix: rework {fname}"], ts=now - 20 * 3600)

    events = extract_human_rework(repo, since_days=30, window_hours=48.0)
    assert {e.file_path for e in events} == {"merged_0.py", "merged_1.py"}
    assert all(e.deletion_ratio == 0.15 for e in events)


def test_merge_commit_does_not_leak_trailers_from_main_history(tmp_path: Path) -> None:
    now = int(time.time())
    repo = _init_repo(tmp_path, now - 5 * 86400)

    # 先在 main 上有一笔带 Generated-By 的 Agent 提交
    (repo / "agent_file.py").write_text("a = 1\n", encoding="utf-8")
    _git(repo, ["add", "agent_file.py"], ts=now - 40 * 3600)
    _git(repo, ["commit", "-m", "agent commit\n\nGenerated-By: opensymphony-agent"], ts=now - 40 * 3600)

    # 随后纯人类侧分支（无任何 trailer）合入 main，不应被 main 历史污染为 Agent 提交
    _git(repo, ["checkout", "-b", "feat/human-only"], ts=now - 30 * 3600)
    lines = [f"h_{i} = {i}" for i in range(40)]
    (repo / "human_mod.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
    _git(repo, ["add", "human_mod.py"], ts=now - 30 * 3600)
    _git(repo, ["commit", "-m", "feat: pure human work"], ts=now - 30 * 3600)

    _git(repo, ["checkout", "main"], ts=now - 30 * 3600)
    _git(
        repo,
        ["merge", "--no-ff", "feat/human-only", "-m", "Merge pull request #77 from org/feat/human-only"],
        ts=now - 30 * 3600,
    )

    edited = [f"h2_{i} = {i}" if i < 10 else lines[i] for i in range(40)]
    (repo / "human_mod.py").write_text("\n".join(edited) + "\n", encoding="utf-8")
    _git(repo, ["add", "human_mod.py"], ts=now - 20 * 3600)
    _git(repo, ["commit", "-m", "refactor human module"], ts=now - 20 * 3600)

    events = extract_human_rework(repo, since_days=30, window_hours=48.0)
    assert events == []


def test_merge_commit_with_human_co_author_unions_side_branch_agent_trailer(tmp_path: Path) -> None:
    now = int(time.time())
    repo = _init_repo(tmp_path, now - 5 * 86400)

    _git(repo, ["checkout", "-b", "feat/co-union"], ts=now - 30 * 3600)
    lines = [f"u_{i} = {i}" for i in range(40)]
    (repo / "union.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
    _git(repo, ["add", "union.py"], ts=now - 30 * 3600)
    _git(
        repo,
        ["commit", "-m", "feat: add union\n\nCo-Authored-By: opensymphony-agent <agent@example.com>"],
        ts=now - 30 * 3600,
    )

    _git(repo, ["checkout", "main"], ts=now - 30 * 3600)
    # 合并提交本身自带人类 Co-Authored-By（含逗号人名），不得覆盖掉侧分支的 Agent Co-Authored-By
    _git(
        repo,
        [
            "merge",
            "--no-ff",
            "feat/co-union",
            "-m",
            "Merge pull request #88 from org/feat/co-union\n\nCo-Authored-By: Doe, John <john@example.com>",
        ],
        ts=now - 30 * 3600,
    )

    parsed = parse_git_log(repo, since_days=30)
    merge_rec = parsed[-1]
    assert "Doe, John <john@example.com>" in merge_rec.co_authored_by
    assert "opensymphony-agent <agent@example.com>" in merge_rec.co_authored_by

    edited = [f"fix_{i} = {i}" if i < 6 else lines[i] for i in range(40)]
    (repo / "union.py").write_text("\n".join(edited) + "\n", encoding="utf-8")
    _git(repo, ["add", "union.py"], ts=now - 20 * 3600)
    _git(repo, ["commit", "-m", "fix: rework union"], ts=now - 20 * 3600)

    events = extract_human_rework(repo, since_days=30, window_hours=48.0)
    assert len(events) == 1
    assert events[0].file_path == "union.py"
    assert events[0].deletion_ratio == 0.15


@pytest.mark.parametrize(
    "kwargs",
    [
        {"since_days": 0},
        {"since_days": -1},
        {"since_days": True},
        {"window_hours": 0.0},
        {"window_hours": -5.0},
        {"window_hours": math.nan},
        {"min_rework_ratio": -0.1},
        {"min_rework_ratio": 1.1},
        {"min_rework_ratio": math.nan},
        {"min_changed_lines": 0},
        {"min_changed_lines": True},
    ],
)
def test_invalid_numeric_parameters_raise_value_error(tmp_path: Path, kwargs: dict[str, object]) -> None:
    now = int(time.time())
    repo = _init_repo(tmp_path, now - 5 * 86400)
    with pytest.raises(ValueError):
        extract_human_rework(repo, **kwargs)  # type: ignore[arg-type]
