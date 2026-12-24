"""Capability-gated filesystem tools backed by WorkspacePathGuard."""

from __future__ import annotations

import asyncio
import os
import re
from pathlib import Path
from typing import Any

from .base import BaseTool, ToolExecContext, ToolResult
from .path_guard import PathGuardError, WorkspacePathGuard

_MAX_FILES_SCANNED = 10_000
_MAX_REGEX_LEN = 256


class FileReadTool(BaseTool):
    name = "file_read"
    description = "Read a regular text file inside the workspace."
    parameters_schema = {
        "type": "object",
        "properties": {"path": {"type": "string"}},
        "required": ["path"],
    }

    async def _run(self, params: dict[str, Any], ctx: ToolExecContext) -> ToolResult:
        raw_path = str(params.get("path", ""))
        if not raw_path:
            return ToolResult(status="error", error="path is required")
        guard: WorkspacePathGuard = ctx.path_guard or WorkspacePathGuard(ctx.workspace_root)
        try:
            data, rel_posix, digest = await asyncio.to_thread(guard.read_bytes, raw_path)
        except PathGuardError as exc:
            return ToolResult(status="guard_triggered", error=str(exc))
        except FileNotFoundError:
            return ToolResult(status="error", error=f"File not found: {raw_path}")
        except Exception as exc:
            return ToolResult(status="error", error=str(exc))

        text = data.decode("utf-8", errors="replace")
        raw_len = len(data)
        if len(text.encode("utf-8")) > ctx.max_output_bytes:
            text = text.encode("utf-8")[: ctx.max_output_bytes].decode("utf-8", errors="ignore")
        return ToolResult(
            status="completed",
            output={"path": rel_posix, "content": text, "size": raw_len, "sha256": digest},
            metadata={"rel_path": rel_posix, "sha256": digest},
        )


class FileWriteTool(BaseTool):
    name = "file_write"
    description = "Atomically write text content to a file inside the workspace."
    parameters_schema = {
        "type": "object",
        "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
        "required": ["path", "content"],
    }

    async def _run(self, params: dict[str, Any], ctx: ToolExecContext) -> ToolResult:
        raw_path = str(params.get("path", ""))
        content = params.get("content")
        if not raw_path or not isinstance(content, str):
            return ToolResult(status="error", error="path and string content are required")
        guard: WorkspacePathGuard = ctx.path_guard or WorkspacePathGuard(ctx.workspace_root)
        data = content.encode("utf-8")
        try:
            rel_posix, digest = await asyncio.to_thread(guard.atomic_write_bytes, raw_path, data)
        except PathGuardError as exc:
            return ToolResult(status="guard_triggered", error=str(exc))
        except Exception as exc:
            return ToolResult(status="error", error=str(exc))
        return ToolResult(
            status="completed",
            output={"path": rel_posix, "size": len(data), "sha256": digest},
            metadata={"rel_path": rel_posix, "sha256": digest, "mutated": True},
        )


class FileEditTool(BaseTool):
    name = "file_edit"
    description = "Replace exact text once inside an existing workspace file."
    parameters_schema = {
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "old_text": {"type": "string"},
            "new_text": {"type": "string"},
        },
        "required": ["path", "old_text", "new_text"],
    }

    async def _run(self, params: dict[str, Any], ctx: ToolExecContext) -> ToolResult:
        raw_path = str(params.get("path", ""))
        old_text = params.get("old_text")
        new_text = params.get("new_text")
        if not raw_path or not isinstance(old_text, str) or not old_text or not isinstance(new_text, str):
            return ToolResult(status="error", error="path, non-empty old_text, and new_text are required")
        guard: WorkspacePathGuard = ctx.path_guard or WorkspacePathGuard(ctx.workspace_root)
        try:
            data, rel_posix, _ = await asyncio.to_thread(guard.read_bytes, raw_path)
            content = data.decode("utf-8", errors="replace")
            if old_text not in content:
                return ToolResult(status="error", error="old_text not found in file")
            updated = content.replace(old_text, new_text, 1).encode("utf-8")
            rel_posix, digest = await asyncio.to_thread(guard.atomic_write_bytes, rel_posix, updated)
        except PathGuardError as exc:
            return ToolResult(status="guard_triggered", error=str(exc))
        except FileNotFoundError:
            return ToolResult(status="error", error=f"File not found: {raw_path}")
        except Exception as exc:
            return ToolResult(status="error", error=str(exc))
        return ToolResult(
            status="completed",
            output={"path": rel_posix, "size": len(updated), "sha256": digest},
            metadata={"rel_path": rel_posix, "sha256": digest, "mutated": True},
        )


class FileDeleteTool(BaseTool):
    name = "file_delete"
    description = "Delete a regular file inside the workspace (P0)."
    parameters_schema = {
        "type": "object",
        "properties": {"path": {"type": "string"}},
        "required": ["path"],
    }

    async def _run(self, params: dict[str, Any], ctx: ToolExecContext) -> ToolResult:
        raw_path = str(params.get("path", ""))
        if not raw_path:
            return ToolResult(status="error", error="path is required")
        guard: WorkspacePathGuard = ctx.path_guard or WorkspacePathGuard(ctx.workspace_root)
        try:
            rel_posix = await asyncio.to_thread(guard.delete_file, raw_path)
        except PathGuardError as exc:
            return ToolResult(status="guard_triggered", error=str(exc))
        except FileNotFoundError:
            return ToolResult(status="error", error=f"File not found: {raw_path}")
        except Exception as exc:
            return ToolResult(status="error", error=str(exc))
        return ToolResult(
            status="completed",
            output={"path": rel_posix, "deleted": True},
            metadata={"rel_path": rel_posix, "deleted": True},
        )


class ListDirTool(BaseTool):
    name = "list_dir"
    description = "List non-sensitive entries in a workspace directory."
    parameters_schema = {
        "type": "object",
        "properties": {"path": {"type": "string"}},
        "required": ["path"],
    }

    async def _run(self, params: dict[str, Any], ctx: ToolExecContext) -> ToolResult:
        raw_path = str(params.get("path", "."))
        guard: WorkspacePathGuard = ctx.path_guard or WorkspacePathGuard(ctx.workspace_root)
        try:
            target, rel_posix = guard.check_path(raw_path, allow_root=True)
        except PathGuardError as exc:
            return ToolResult(status="guard_triggered", error=str(exc))
        if not target.exists() or not target.is_dir():
            return ToolResult(status="error", error=f"Directory not found: {raw_path}")

        def _scan() -> list[dict[str, Any]]:
            entries: list[dict[str, Any]] = []
            for item in sorted(target.iterdir()):
                if ctx.cancel_event.is_set():
                    break
                entry_rel = guard.check_entry(item)
                if entry_rel is None:
                    continue
                entries.append(
                    {
                        "name": item.name,
                        "path": entry_rel,
                        "type": "dir" if item.is_dir() else "file",
                    }
                )
                if len(entries) >= 200:
                    break
            return entries

        entries = await asyncio.to_thread(_scan)
        return ToolResult(
            status="completed",
            output={"path": rel_posix, "entries": entries, "count": len(entries)},
        )


class SearchCorpusTool(BaseTool):
    name = "search_corpus"
    description = "Search text across non-sensitive regular workspace files."
    parameters_schema = {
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
        raw_path = str(params.get("path", "."))
        pattern = str(params.get("pattern", ""))
        use_regex = bool(params.get("regex", False))
        max_results = min(max(1, int(params.get("max_results", 50))), 200)
        if not pattern:
            return ToolResult(status="error", error="pattern is required")
        if use_regex and len(pattern) > _MAX_REGEX_LEN:
            return ToolResult(status="error", error=f"Regex pattern exceeds max length ({_MAX_REGEX_LEN})")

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
            match_fn = lambda line: needle in line.lower()  # noqa: E731

        def _search() -> tuple[list[dict[str, Any]], int, bool, list[str]]:
            matches: list[dict[str, Any]] = []
            matched_files: list[str] = []
            files_scanned = 0
            truncated = False
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                if ctx.cancel_event.is_set():
                    truncated = True
                    break
                # Prune denied or symlinked directories before descending.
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
