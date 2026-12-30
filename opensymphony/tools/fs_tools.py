"""Capability-gated filesystem tools backed by WorkspacePathGuard."""

from __future__ import annotations

import asyncio
import os
import re
from pathlib import Path
from typing import Any, ClassVar

from .base import BaseTool, ToolExecContext, ToolResult
from .path_guard import PathGuardError, WorkspacePathGuard

_MAX_FILES_SCANNED = 10_000
_MAX_REGEX_LEN = 256
_BACKREF_RE = re.compile(r"(?<!\\)(?:\\\\)*(\\[1-9]|\(\?P=)")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _unsafe_regex_reason(pattern: str) -> str | None:
    """Reject common catastrophic-backtracking regex constructs for stdlib ``re``."""
    if _BACKREF_RE.search(pattern):
        return "backreferences are rejected for ReDoS safety"
    in_class = False
    escaped = False
    # Stack frames: (has_inner_quantifier, has_alternation)
    stack: list[list[bool]] = []
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if ch == "\\":
            escaped = True
            i += 1
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
            i += 1
            continue
        if ch == "(":
            if len(stack) >= 1:
                return "nested groups are rejected for ReDoS safety"
            stack.append([False, False])
            i += 1
            continue
        if ch == ")" and stack:
            has_inner_q, has_alt = stack.pop()
            next_ch = pattern[i + 1] if i + 1 < n else ""
            if next_ch in ("+", "*", "?", "{") and (has_inner_q or has_alt):
                return "quantified group with inner quantifier or alternation risks ReDoS"
            i += 1
            continue
        if stack:
            if ch == "|":
                stack[-1][1] = True
            elif ch in ("+", "*", "{"):
                stack[-1][0] = True
        i += 1
    return None


def _require_str_path(params: dict[str, Any], *, default_dot: bool = False) -> tuple[str | None, str]:
    raw = params.get("path")
    if raw is None and default_dot:
        return ".", ""
    if not isinstance(raw, str) or not raw.strip():
        return None, "path must be a non-empty string"
    return raw, ""


class FileReadTool(BaseTool):
    name = "file_read"
    description = "Read a regular text file inside the workspace."
    parameters_schema: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {"path": {"type": "string"}},
        "required": ["path"],
    }

    async def _run(self, params: dict[str, Any], ctx: ToolExecContext) -> ToolResult:
        raw_path, err = _require_str_path(params)
        if raw_path is None:
            return ToolResult(status="error", error=err)
        guard: WorkspacePathGuard = ctx.path_guard or WorkspacePathGuard(ctx.workspace_root)
        try:
            data, rel_posix, digest = await asyncio.to_thread(guard.read_bytes, raw_path)
        except PathGuardError as exc:
            return ToolResult(status="guard_triggered", error=str(exc))
        except FileNotFoundError:
            return ToolResult(status="error", error=f"File not found: {raw_path}")
        except OSError as exc:
            return ToolResult(status="error", error=str(exc))

        text = data.decode("utf-8", errors="replace")
        raw_len = len(data)
        encoded = text.encode("utf-8")
        truncated = len(encoded) > ctx.max_output_bytes
        if truncated:
            text = encoded[: ctx.max_output_bytes].decode("utf-8", errors="ignore")
        return ToolResult(
            status="completed",
            output={
                "path": rel_posix,
                "content": text,
                "size": raw_len,
                "sha256": digest,
                "truncated": truncated,
            },
            metadata={"rel_path": rel_posix, "sha256": digest, "truncated": truncated},
        )


def _find_match_lines(content: str, needle: str, *, max_lines: int = 50) -> tuple[int, list[int]]:
    """Return ``(total_count, sample_1based_lines)`` including overlapping exact matches."""
    if not needle:
        return 0, []
    count = 0
    lines: list[int] = []
    pos = 0
    while True:
        idx = content.find(needle, pos)
        if idx == -1:
            break
        count += 1
        if len(lines) < max_lines:
            lines.append(content.count("\n", 0, idx) + 1)
        pos = idx + 1
    return count, lines


class FileWriteTool(BaseTool):
    name = "file_write"
    description = (
        "Atomically write text content to a file inside the workspace. "
        "Optionally set overwrite=false or expected_sha256 to prevent blind overwrites."
    )
    parameters_schema: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "content": {"type": "string"},
            "overwrite": {"type": "boolean"},
            "expected_sha256": {"type": "string"},
        },
        "required": ["path", "content"],
    }

    async def _run(self, params: dict[str, Any], ctx: ToolExecContext) -> ToolResult:
        raw_path, err = _require_str_path(params)
        if raw_path is None:
            return ToolResult(status="error", error=err)
        content = params.get("content")
        if not isinstance(content, str):
            return ToolResult(status="error", error="content must be a string")
        overwrite = params.get("overwrite", True)
        if not isinstance(overwrite, bool):
            return ToolResult(status="error", error="overwrite must be a boolean")
        expected_sha = params.get("expected_sha256")
        expected_sha_norm: str | None = None
        if expected_sha is not None:
            if not isinstance(expected_sha, str):
                return ToolResult(status="error", error="expected_sha256 must be a string")
            candidate = expected_sha.strip().lower()
            if not _SHA256_HEX_RE.match(candidate):
                return ToolResult(
                    status="error",
                    error="expected_sha256 must be a 64-char hex SHA-256 digest",
                )
            expected_sha_norm = candidate

        guard: WorkspacePathGuard = ctx.path_guard or WorkspacePathGuard(ctx.workspace_root)
        data = content.encode("utf-8")
        try:
            if not overwrite or expected_sha_norm is not None:
                existing_sha = await asyncio.to_thread(guard.file_sha256, raw_path)
                file_exists = bool(existing_sha and existing_sha != "<absent>")
                if not overwrite and expected_sha_norm is None and file_exists:
                    return ToolResult(
                        status="error",
                        error=(
                            f"Refusing to overwrite existing file {raw_path!r} "
                            f"(sha256={existing_sha[:12]}...); pass overwrite=true or expected_sha256"
                        ),
                        metadata={"existing_sha256": existing_sha},
                    )
                if expected_sha_norm is not None and (
                    not file_exists or existing_sha.lower() != expected_sha_norm
                ):
                    return ToolResult(
                        status="guard_triggered",
                        error=(
                            f"File content mismatch for {raw_path!r}: "
                            f"expected sha256={expected_sha_norm[:12]}..., "
                            f"actual={existing_sha[:12] if file_exists else 'missing'}"
                        ),
                        metadata={"existing_sha256": existing_sha if file_exists else None},
                    )
            rel_posix, digest = await asyncio.to_thread(guard.atomic_write_bytes, raw_path, data)
        except PathGuardError as exc:
            return ToolResult(status="guard_triggered", error=str(exc))
        except OSError as exc:
            return ToolResult(status="error", error=str(exc))
        return ToolResult(
            status="completed",
            output={"path": rel_posix, "size": len(data), "sha256": digest},
            metadata={"rel_path": rel_posix, "sha256": digest, "mutated": True},
        )


class FileEditTool(BaseTool):
    name = "file_edit"
    description = (
        "Replace an exact unique text match once inside an existing UTF-8 workspace file. "
        "Fails without modifying the file if old_text matches multiple locations."
    )
    parameters_schema: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "old_text": {"type": "string"},
            "new_text": {"type": "string"},
        },
        "required": ["path", "old_text", "new_text"],
    }

    async def _run(self, params: dict[str, Any], ctx: ToolExecContext) -> ToolResult:
        raw_path, err = _require_str_path(params)
        if raw_path is None:
            return ToolResult(status="error", error=err)
        old_text = params.get("old_text")
        new_text = params.get("new_text")
        if not isinstance(old_text, str) or not old_text or not isinstance(new_text, str):
            return ToolResult(status="error", error="non-empty old_text and new_text strings are required")
        guard: WorkspacePathGuard = ctx.path_guard or WorkspacePathGuard(ctx.workspace_root)
        try:
            data, rel_posix, pre_sha = await asyncio.to_thread(guard.read_bytes, raw_path)
            try:
                content = data.decode("utf-8", errors="strict")
            except UnicodeDecodeError as exc:
                return ToolResult(
                    status="error", error=f"Refusing to edit non-UTF-8 file {rel_posix!r}: {exc}"
                )
            match_count, match_lines = _find_match_lines(content, old_text)
            if match_count == 0:
                return ToolResult(status="error", error="old_text not found in file")
            if match_count > 1:
                suffix = ", ..." if match_count > len(match_lines) else ""
                lines_str = ", ".join(str(ln) for ln in match_lines) + suffix
                return ToolResult(
                    status="error",
                    error=(
                        f"Ambiguous edit: old_text matched {match_count} locations in "
                        f"{rel_posix!r} (lines: {lines_str}); provide more surrounding context"
                    ),
                    metadata={
                        "rel_path": rel_posix,
                        "match_count": match_count,
                        "match_lines": match_lines,
                    },
                )
            current_sha = await asyncio.to_thread(guard.file_sha256, rel_posix)
            if current_sha != pre_sha:
                return ToolResult(
                    status="guard_triggered",
                    error=f"File changed concurrently during edit: {rel_posix!r}",
                )
            updated = content.replace(old_text, new_text, 1).encode("utf-8")
            rel_posix, digest = await asyncio.to_thread(guard.atomic_write_bytes, rel_posix, updated)
        except PathGuardError as exc:
            return ToolResult(status="guard_triggered", error=str(exc))
        except FileNotFoundError:
            return ToolResult(status="error", error=f"File not found: {raw_path}")
        except OSError as exc:
            return ToolResult(status="error", error=str(exc))
        return ToolResult(
            status="completed",
            output={"path": rel_posix, "size": len(updated), "sha256": digest},
            metadata={"rel_path": rel_posix, "sha256": digest, "mutated": True},
        )


class FileDeleteTool(BaseTool):
    name = "file_delete"
    description = "Delete a regular file inside the workspace (P0)."
    parameters_schema: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {"path": {"type": "string"}},
        "required": ["path"],
    }

    async def _run(self, params: dict[str, Any], ctx: ToolExecContext) -> ToolResult:
        raw_path, err = _require_str_path(params)
        if raw_path is None:
            return ToolResult(status="error", error=err)
        guard: WorkspacePathGuard = ctx.path_guard or WorkspacePathGuard(ctx.workspace_root)
        try:
            rel_posix = await asyncio.to_thread(guard.delete_file, raw_path)
        except PathGuardError as exc:
            return ToolResult(status="guard_triggered", error=str(exc))
        except FileNotFoundError:
            return ToolResult(status="error", error=f"File not found: {raw_path}")
        except OSError as exc:
            return ToolResult(status="error", error=str(exc))
        return ToolResult(
            status="completed",
            output={"path": rel_posix, "deleted": True},
            metadata={"rel_path": rel_posix, "deleted": True},
        )


class ListDirTool(BaseTool):
    name = "list_dir"
    description = "List non-sensitive entries in a workspace directory."
    parameters_schema: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {"path": {"type": "string"}},
        "required": ["path"],
    }

    async def _run(self, params: dict[str, Any], ctx: ToolExecContext) -> ToolResult:
        raw_path, err = _require_str_path(params, default_dot=True)
        if raw_path is None:
            return ToolResult(status="error", error=err)
        guard: WorkspacePathGuard = ctx.path_guard or WorkspacePathGuard(ctx.workspace_root)
        try:
            target, rel_posix = guard.check_path(raw_path, allow_root=True)
        except PathGuardError as exc:
            return ToolResult(status="guard_triggered", error=str(exc))
        if not target.exists() or not target.is_dir():
            return ToolResult(status="error", error=f"Directory not found: {raw_path}")

        def _scan() -> tuple[list[dict[str, Any]], bool]:
            entries: list[dict[str, Any]] = []
            truncated = False
            with os.scandir(target) as it:
                for de in it:
                    if ctx.cancel_event.is_set():
                        truncated = True
                        break
                    item = Path(de.path)
                    entry_rel = guard.check_entry(item)
                    if entry_rel is None:
                        continue
                    entries.append(
                        {
                            "name": de.name,
                            "path": entry_rel,
                            "type": "dir" if de.is_dir(follow_symlinks=False) else "file",
                        }
                    )
                    if len(entries) >= 200:
                        truncated = True
                        break
            entries.sort(key=lambda e: e["name"])
            return entries, truncated

        entries, truncated = await asyncio.to_thread(_scan)
        return ToolResult(
            status="completed",
            output={"path": rel_posix, "entries": entries, "count": len(entries), "truncated": truncated},
        )


class SearchCorpusTool(BaseTool):
    name = "search_corpus"
    description = "Search text across non-sensitive regular workspace files."
    parameters_schema: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "pattern": {"type": "string"},
            "regex": {"type": "boolean"},
            "max_results": {"type": "integer"},
        },
        "required": ["pattern"],
    }

    async def _run(self, params: dict[str, Any], ctx: ToolExecContext) -> ToolResult:
        raw_path, err = _require_str_path(params, default_dot=True)
        if raw_path is None:
            return ToolResult(status="error", error=err)
        pattern = params.get("pattern")
        if not isinstance(pattern, str) or not pattern:
            return ToolResult(status="error", error="pattern must be a non-empty string")
        use_regex = bool(params.get("regex", False))
        raw_max = params.get("max_results", 50)
        if isinstance(raw_max, bool) or not isinstance(raw_max, int):
            return ToolResult(status="error", error="max_results must be an integer")
        max_results = min(max(1, raw_max), 200)

        if use_regex:
            if len(pattern) > _MAX_REGEX_LEN:
                return ToolResult(
                    status="error", error=f"Regex pattern exceeds max length ({_MAX_REGEX_LEN})"
                )
            reason = _unsafe_regex_reason(pattern)
            if reason is not None:
                return ToolResult(
                    status="guard_triggered",
                    error=f"Regex pattern rejected: {reason}",
                )

        guard: WorkspacePathGuard = ctx.path_guard or WorkspacePathGuard(ctx.workspace_root)
        try:
            root, _ = guard.check_path(raw_path, allow_root=True)
        except PathGuardError as exc:
            return ToolResult(status="guard_triggered", error=str(exc))

        if use_regex:
            try:
                compiled = re.compile(pattern)
                match_fn = compiled.search
            except re.error as exc:
                return ToolResult(status="error", error=f"Invalid regex: {exc}")
        else:
            needle = pattern.lower()

            def match_fn(line: str) -> Any:
                return needle in line.lower()

        def _search() -> tuple[list[dict[str, Any]], int, bool, list[str]]:
            matches: list[dict[str, Any]] = []
            matched_files: list[str] = []
            files_scanned = 0
            truncated = False
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                if ctx.cancel_event.is_set():
                    truncated = True
                    break
                dirnames[:] = sorted(
                    d for d in dirnames if guard.check_entry(Path(dirpath) / d) is not None
                )
                for fname in sorted(filenames):
                    if ctx.cancel_event.is_set():
                        truncated = True
                        break
                    if files_scanned >= _MAX_FILES_SCANNED or len(matches) >= max_results:
                        truncated = True
                        break
                    fpath = Path(dirpath) / fname
                    entry_rel = guard.check_entry(fpath)
                    if entry_rel is None:
                        continue
                    files_scanned += 1
                    try:
                        data, rel_posix, _ = guard.read_bytes(entry_rel, max_bytes=500_000)
                    except (PathGuardError, OSError):
                        continue
                    text = data.decode("utf-8", errors="replace")
                    file_hit = False
                    for idx, line in enumerate(text.splitlines(), 1):
                        if ctx.cancel_event.is_set():
                            truncated = True
                            break
                        if match_fn(line):
                            matches.append({"path": rel_posix, "line": idx, "text": line[:400]})
                            file_hit = True
                            if len(matches) >= max_results:
                                truncated = True
                                break
                    if file_hit:
                        matched_files.append(rel_posix)
                if truncated:
                    break
            return matches, files_scanned, truncated, matched_files

        matches, scanned, truncated, matched_files = await asyncio.to_thread(_search)
        return ToolResult(
            status="completed",
            output={
                "matches": matches,
                "count": len(matches),
                "files_scanned": scanned,
                "truncated": truncated,
            },
            metadata={"matched_files": matched_files},
        )


__all__ = [
    "FileDeleteTool",
    "FileEditTool",
    "FileReadTool",
    "FileWriteTool",
    "ListDirTool",
    "SearchCorpusTool",
]
