from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

RECORD_SEP = "\x1e"
FIELD_SEP = "\x1f"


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


def parse_git_log(repo_root: Path, since_days: int) -> list[CommitRecord]:
    # -m --first-parent: 让 PR Merge Commit 输出相对主分支的文件变动
    # -z -M: NUL 分隔 + 重命名检测，纯 git mv 表现为 0/0 的 rename 项而非 旧文件全删 + 新文件全增
    # -w: 忽略纯空白/缩进格式化噪音
    fmt = (
        f"{RECORD_SEP}%H{FIELD_SEP}%ct{FIELD_SEP}%an{FIELD_SEP}%ae{FIELD_SEP}%s"
        f"{FIELD_SEP}%(trailers:key=Generated-By,valueonly,separator=%x2c)"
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
        header = header_str.split(FIELD_SEP, maxsplit=5)
        if len(header) != 6:
            continue
        sha, ts_str, author_name, author_email, subject, generated_by = header
        files, renames = _parse_numstat_z(body)
        commits.append(
            CommitRecord(
                sha=sha,
                timestamp=int(ts_str),
                author_name=author_name,
                author_email=author_email,
                subject=subject,
                generated_by=generated_by.strip(),
                files=files,
                renames=renames,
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


def is_agent_commit(
    commit: CommitRecord,
    agent_pattern: re.Pattern[str],
    subject_pattern: re.Pattern[str] | None = None,
) -> bool:
    if commit.generated_by and agent_pattern.search(commit.generated_by):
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
    min_rework_ratio: float = 0.30,
    min_changed_lines: int = 5,
    agent_regex: str = DEFAULT_AGENT_REGEX,
    subject_agent_regex: str | None = None,
) -> list[ReworkEvent]:
    if not agent_regex:
        raise ValueError("agent_regex must be a non-empty regular expression")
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

            # 使用 max(added, deleted) 消除原地改写一行被重复计为 1 add + 1 del 的双倍虚高
            changed_lines = max(added, deleted)
            ratio = 0.0
            if changed_lines >= min_changed_lines:
                base_lines = get_file_line_count(repo_root, agent_c.sha, base_path)
                if base_lines > 0:
                    ratio = round(min(changed_lines / base_lines, 1.0), 4)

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
    parser.add_argument("--min-ratio", type=float, default=0.30)
    parser.add_argument("--agent-regex", type=str, default=DEFAULT_AGENT_REGEX)
    parser.add_argument("--subject-agent-regex", type=str, default=None)
    args = parser.parse_args()

    events = extract_human_rework(
        args.repo.resolve(),
        since_days=args.since_days,
        window_hours=args.window_hours,
        min_rework_ratio=args.min_ratio,
        agent_regex=args.agent_regex,
        subject_agent_regex=args.subject_agent_regex,
    )
    for ev in events:
        print(json.dumps(asdict(ev), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
