from __future__ import annotations

import argparse
import json
import math
import re
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Literal

RECORD_SEP = "\x1e"
FIELD_SEP = "\x1f"
TRAILER_SEP = "\x1d"


@dataclass(frozen=True)
class CommitRecord:
    sha: str
    timestamp: int
    author_name: str
    author_email: str
    subject: str
    generated_by: str
    files: dict[str, tuple[int, int]]  # path(重命名取新路径) -> (added, deleted)
    renames: dict[str, str] = field(default_factory=dict)  # new_path -> old_path
    co_authored_by: str = ""


@dataclass(frozen=True)
class ReworkEvent:
    trace_id: str
    task_id: str
    root_commit: str
    timestamp_epoch: int
    exit_code: int | None
    file_path: str
    agent_commit: str
    human_commit: str
    human_rework_ratio: float
    hours_since_agent: float
    deletion_ratio: float = 0.0
    max_ratio: float = 0.0
    added_lines: int = 0
    deleted_lines: int = 0
    base_lines: int = 0
    metric: str = "del"


def run_git(repo_root: Path, args: list[str]) -> str:
    res = subprocess.run(
        ["git", "-C", str(repo_root), *args],
        capture_output=True,
        text=True,
        timeout=30,
        shell=False,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed ({res.returncode}): {res.stderr.strip()}")
    return res.stdout


def _parse_numstat_z(body: str) -> tuple[dict[str, tuple[int, int]], dict[str, str]]:
    """解析 `git log -z --numstat -M` 的 NUL 分隔文件变动块。

    普通项: `add\tdel\tpath\0`；重命名项: `add\tdel\t\0old_path\0new_path\0`。
    -z 下路径不会被引号转义，天然兼容空格与非 ASCII 路径。
    """
    files: dict[str, tuple[int, int]] = {}
    renames: dict[str, str] = {}
    tokens = body.split("\0")
    i = 0
    while i < len(tokens):
        token = tokens[i].lstrip("\n")
        i += 1
        if not token:
            continue
        parts = token.split("\t", maxsplit=2)
        if len(parts) != 3:
            continue
        add_s, del_s, path = parts
        if path == "":  # 重命名：后续两个 token 依次为 old、new
            if i + 1 >= len(tokens):
                break
            old_path, new_path = tokens[i], tokens[i + 1]
            i += 2
            path = new_path
            if add_s == "-" or del_s == "-":
                continue
            renames[new_path] = old_path
        elif add_s == "-" or del_s == "-":
            continue  # 二进制文件无行级统计
        files[path] = (int(add_s), int(del_s))
    return files, renames


HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
MAX_MERGE_TRAILER_COMMITS = 200


def _merge_trailer_values(*raw_blocks: str) -> str:
    """保序去重合并多个 TRAILER_SEP 分隔的 trailer 值块，完整保留人名中的逗号。"""
    seen: dict[str, None] = {}
    for block in raw_blocks:
        for item in block.split(TRAILER_SEP):
            val = item.strip()
            if val:
                seen[val] = None
    return "\n".join(seen)


def _collect_merged_branch_trailers(repo_root: Path, parents: list[str]) -> tuple[str, str]:
    """收集合并提交引入的侧分支提交中的 Generated-By / Co-Authored-By trailer。

    使用 `<p2...> --not <p1>` 严格限定在被合入分支自身，绝不泄漏主分支历史。
    """
    if len(parents) < 2 or not all(HEX_SHA_RE.match(p) for p in parents):
        return "", ""
    fmt = (
        f"{RECORD_SEP}%(trailers:key=Generated-By,valueonly,separator=%x1d)"
        f"{FIELD_SEP}%(trailers:key=Co-Authored-By,valueonly,separator=%x1d)"
    )
    raw = run_git(
        repo_root,
        [
            "log",
            f"-n{MAX_MERGE_TRAILER_COMMITS}",
            f"--format={fmt}",
            *parents[1:],
            "--not",
            parents[0],
        ],
    )
    gen_blocks: list[str] = []
    co_blocks: list[str] = []
    for chunk in raw.split(RECORD_SEP):
        cleaned = chunk.strip("\r\n")
        if not cleaned:
            continue
        parts = cleaned.split(FIELD_SEP, maxsplit=1)
        if len(parts) != 2:
            continue
        g_raw, c_raw = parts
        if g_raw:
            gen_blocks.append(g_raw)
        if c_raw:
            co_blocks.append(c_raw)
    return _merge_trailer_values(*gen_blocks), _merge_trailer_values(*co_blocks)


def parse_git_log(repo_root: Path, since_days: int) -> list[CommitRecord]:
    # -m --first-parent: 让 PR Merge Commit 输出相对主分支的文件变动
    # -z -M: NUL 分隔 + 重命名检测，纯 git mv 表现为 0/0 的 rename 项而非 旧文件全删 + 新文件全增
    # -w: 忽略纯空白/缩进格式化噪音
    fmt = (
        f"{RECORD_SEP}%H{FIELD_SEP}%ct{FIELD_SEP}%an{FIELD_SEP}%ae{FIELD_SEP}%s"
        f"{FIELD_SEP}%(trailers:key=Generated-By,valueonly,separator=%x1d)"
        f"{FIELD_SEP}%(trailers:key=Co-Authored-By,valueonly,separator=%x1d)"
        f"{FIELD_SEP}%P"
    )
    raw = run_git(
        repo_root,
        [
            "log",
            f"--since={since_days}.days",
            "--reverse",
            "-m",
            "--first-parent",
            "-M",
            "--numstat",
            "-z",
            "-w",
            f"--format={fmt}",
        ],
    )
    commits: list[CommitRecord] = []
    for chunk in raw.split(RECORD_SEP):
        if not chunk.strip("\r\n\0"):
            continue
        header_str, _, body = chunk.partition("\0")
        header = header_str.split(FIELD_SEP, maxsplit=7)
        if len(header) != 8:
            continue
        sha, ts_str, author_name, author_email, subject, generated_by, co_authored_by, parents_str = header
        parents = parents_str.strip().split()
        # 普通 GitHub Merge Commit 不会把侧分支提交里的 trailer 复制到自身 message 上；
        # 始终与侧分支 trailer 做并集合并，防止合并提交自带人类 Co-Authored-By 时吞掉侧分支 Agent 标记
        if len(parents) >= 2:
            branch_gen, branch_co = _collect_merged_branch_trailers(repo_root, parents)
            generated_by = _merge_trailer_values(generated_by, branch_gen.replace("\n", TRAILER_SEP))
            co_authored_by = _merge_trailer_values(co_authored_by, branch_co.replace("\n", TRAILER_SEP))
        else:
            generated_by = _merge_trailer_values(generated_by)
            co_authored_by = _merge_trailer_values(co_authored_by)
        files, renames = _parse_numstat_z(body)
        commits.append(
            CommitRecord(
                sha=sha,
                timestamp=int(ts_str),
                author_name=author_name,
                author_email=author_email,
                subject=subject,
                generated_by=generated_by,
                files=files,
                renames=renames,
                co_authored_by=co_authored_by,
            )
        )
    return commits


def get_file_line_count(repo_root: Path, commit_sha: str, file_path: str) -> int:
    res = subprocess.run(
        ["git", "-C", str(repo_root), "show", f"{commit_sha}:{file_path}"],
        capture_output=True,
        text=True,
        timeout=15,
        shell=False,
        check=False,
    )
    if res.returncode != 0:
        return 0
    return len(res.stdout.splitlines())


DEFAULT_AGENT_REGEX = r"(?i)(agent/|opensymphony|bot\]|\[agent\])"
DEFAULT_SUBJECT_AGENT_REGEX = (
    r"(?i)^(?!revert\b)(?:"
    r"merge pull request #\d+ from [^\s/]+/agent/|"
    r"merge (?:remote-tracking )?branch ['\"](?:[^\s/'\"]+/)?agent/|"
    r"[^\n]*(?:\[agent\]|(?:\[|-)bot\]|(?:^|[\s'\"])agent/)"
    r")"
)
DEFAULT_SUBJECT_AGENT_PATTERN = re.compile(DEFAULT_SUBJECT_AGENT_REGEX)


DEFAULT_MIN_REWORK_RATIO = 0.05
DEFAULT_METRIC: Literal["del", "max"] = "del"


def is_agent_commit(
    commit: CommitRecord,
    agent_pattern: re.Pattern[str],
    subject_pattern: re.Pattern[str] | None = None,
) -> bool:
    if commit.generated_by and agent_pattern.search(commit.generated_by):
        return True
    if commit.co_authored_by and agent_pattern.search(commit.co_authored_by):
        return True
    identity = f"{commit.author_name} {commit.author_email}"
    if agent_pattern.search(identity):
        return True
    if subject_pattern is None:
        subj_pat = DEFAULT_SUBJECT_AGENT_PATTERN if agent_pattern.pattern == DEFAULT_AGENT_REGEX else agent_pattern
    else:
        subj_pat = subject_pattern
    return bool(subj_pat.search(commit.subject))


def extract_human_rework(
    repo_root: Path,
    *,
    since_days: int = 30,
    window_hours: float = 48.0,
    min_rework_ratio: float = DEFAULT_MIN_REWORK_RATIO,
    min_changed_lines: int = 5,
    metric: Literal["del", "max"] = DEFAULT_METRIC,
    agent_regex: str = DEFAULT_AGENT_REGEX,
    subject_agent_regex: str | None = None,
) -> list[ReworkEvent]:
    if not agent_regex:
        raise ValueError("agent_regex must be a non-empty regular expression")
    if metric not in ("del", "max"):
        raise ValueError(f"metric must be 'del' or 'max', got {metric!r}")
    if isinstance(since_days, bool) or not isinstance(since_days, int) or since_days < 1:
        raise ValueError(f"since_days must be a positive integer, got {since_days!r}")
    if isinstance(window_hours, bool) or not math.isfinite(window_hours) or window_hours <= 0:
        raise ValueError(f"window_hours must be a finite positive number, got {window_hours!r}")
    if isinstance(min_rework_ratio, bool) or not math.isfinite(min_rework_ratio) or not (0.0 <= min_rework_ratio <= 1.0):
        raise ValueError(f"min_rework_ratio must be in [0.0, 1.0], got {min_rework_ratio!r}")
    if isinstance(min_changed_lines, bool) or not isinstance(min_changed_lines, int) or min_changed_lines < 1:
        raise ValueError(f"min_changed_lines must be a positive integer, got {min_changed_lines!r}")
    commits = parse_git_log(repo_root, since_days=since_days)
    pattern = re.compile(agent_regex)
    if subject_agent_regex is not None:
        subject_pattern = re.compile(r"(?!)") if subject_agent_regex == "" else re.compile(subject_agent_regex)
    elif agent_regex == DEFAULT_AGENT_REGEX:
        subject_pattern = DEFAULT_SUBJECT_AGENT_PATTERN
    else:
        subject_pattern = pattern
    window_sec = int(window_hours * 3600)

    # 当前路径 -> (最近一次 agent 提交, 该文件在该提交中的原始路径)
    last_agent_touch: dict[str, tuple[CommitRecord, str]] = {}
    events: list[ReworkEvent] = []

    for c in commits:
        # 先一次性摘下本提交所有被重命名的旧路径，避免互换重命名时互相覆盖
        moved = {new: last_agent_touch.pop(old, None) for new, old in c.renames.items()}

        if is_agent_commit(c, pattern, subject_pattern):
            for path in c.files:
                last_agent_touch[path] = (c, path)
            continue

        for path, (added, deleted) in c.files.items():
            touch = moved.get(path) if path in c.renames else last_agent_touch.get(path)
            if touch is None:
                continue
            agent_c, base_path = touch
            renamed = path in c.renames

            if renamed and (added, deleted) == (0, 0):
                last_agent_touch[path] = touch  # 纯重命名：迁移归属，不计返工
                continue

            delta_sec = c.timestamp - agent_c.timestamp
            if delta_sec < 0 or delta_sec > window_sec:
                if renamed:
                    last_agent_touch[path] = touch
                continue

            # 默认按 deleted/base_lines 衡量破坏性返工，避免纯扩功能/补测试误报；max 口径保留用于对照
            changed_lines = deleted if metric == "del" else max(added, deleted)
            base_lines = 0
            del_ratio = 0.0
            max_ratio = 0.0
            ratio = 0.0
            if changed_lines >= min_changed_lines:
                base_lines = get_file_line_count(repo_root, agent_c.sha, base_path)
                if base_lines > 0:
                    del_ratio = round(min(deleted / base_lines, 1.0), 4)
                    max_ratio = round(min(max(added, deleted) / base_lines, 1.0), 4)
                    ratio = del_ratio if metric == "del" else max_ratio

            if ratio >= min_rework_ratio:
                events.append(
                    ReworkEvent(
                        trace_id=f"rework:{agent_c.sha[:8]}->{c.sha[:8]}:{path}",
                        task_id=f"rework-{agent_c.sha[:12]}",
                        root_commit=agent_c.sha,
                        timestamp_epoch=c.timestamp,
                        exit_code=0,
                        file_path=path,
                        agent_commit=agent_c.sha,
                        human_commit=c.sha,
                        human_rework_ratio=ratio,
                        hours_since_agent=round(delta_sec / 3600.0, 2),
                        deletion_ratio=del_ratio,
                        max_ratio=max_ratio,
                        added_lines=added,
                        deleted_lines=deleted,
                        base_lines=base_lines,
                        metric=metric,
                    )
                )
                last_agent_touch.pop(path, None)  # 已消费，防重复计数
            elif renamed:
                last_agent_touch[path] = touch  # 重命名且未达阈值：归属随文件迁移

    return events


def main() -> int:
    parser = argparse.ArgumentParser(description="Extract silent human rework signals from git log.")
    parser.add_argument("--repo", type=Path, default=Path("."), help="Path to git repository.")
    parser.add_argument("--since-days", type=int, default=30)
    parser.add_argument("--window-hours", type=float, default=48.0)
    parser.add_argument("--min-ratio", type=float, default=DEFAULT_MIN_REWORK_RATIO)
    parser.add_argument("--min-lines", type=int, default=5)
    parser.add_argument("--metric", choices=("del", "max"), default=DEFAULT_METRIC)
    parser.add_argument("--agent-regex", type=str, default=DEFAULT_AGENT_REGEX)
    parser.add_argument("--subject-agent-regex", type=str, default=None)
    args = parser.parse_args()

    events = extract_human_rework(
        args.repo.resolve(),
        since_days=args.since_days,
        window_hours=args.window_hours,
        min_rework_ratio=args.min_ratio,
        min_changed_lines=args.min_lines,
        metric=args.metric,
        agent_regex=args.agent_regex,
        subject_agent_regex=args.subject_agent_regex,
    )
    for ev in events:
        print(json.dumps(asdict(ev), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
