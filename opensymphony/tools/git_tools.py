"""Strictly isolated, read-only Git query tool (no shell, no hooks, no filters/ext-diff/textconv)."""

from __future__ import annotations

import asyncio
import os
import signal
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, ClassVar

from .base import BaseTool, ToolExecContext, ToolResult
from .path_guard import PathGuardError, WorkspacePathGuard

_ALLOWED_OPS = frozenset({"status", "diff", "log"})
_ALLOWED_PARAM_KEYS = frozenset({"op", "paths", "staged", "limit"})
_MAX_PATHS = 20
_MAX_LOG_LIMIT = 50
_DEFAULT_LOG_LIMIT = 10
_DEFAULT_TIMEOUT_S = 15.0
_MAX_STDERR_BYTES = 8192
_MAX_GIT_CONFIG_BYTES = 1024 * 1024  # 1 MiB

_POSIX_BASE_ENV = ("PATH", "LANG", "LC_ALL", "SYSTEMROOT")
_WINDOWS_BASE_ENV = ("PATH", "SYSTEMROOT", "WINDIR", "PATHEXT")
_WINDOWS_SHIM_EXTS = frozenset({".bat", ".cmd", ".ps1"})

# Hard config overrides prepended to every git invocation to neutralize untrusted .git/config.
_GIT_HARD_CONFIG_ARGS = (
    "--no-pager",
    "-c", "core.fsmonitor=false",
    "-c", "core.pager=cat",
    "-c", "core.sshCommand=false",
    "-c", "core.editor=false",
    "-c", "core.quotepath=false",
    "-c", "core.bare=false",
    "-c", "diff.external=",
    "-c", "diff.algorithm=myers",
    "-c", "filter.lfs.smudge=",
    "-c", "filter.lfs.process=",
    "-c", "filter.lfs.clean=",
    "-c", "protocol.file.allow=never",
    "-c", "log.showSignature=false",
)

# Config keys in .git/config (or .git/config.worktree) that could execute code or escape workspace.
_DANGEROUS_CONFIG_PREFIXES = ("include.", "includeif.", "pager.")
_FORBIDDEN_CONFIG_EXACT = frozenset({
    "core.worktree",
    "core.attributesfile",
    "core.excludesfile",
    "core.alternaterefscommand",
})
_FORBIDDEN_FILTER_SUFFIXES = (".clean", ".smudge", ".process")
_FORBIDDEN_DIFF_SUFFIXES = (".command", ".textconv")
_FORBIDDEN_MERGE_SUFFIXES = (".driver",)

# Paths inside .git that must not be symlinks if they exist.
_GIT_NO_SYMLINK_SUBPATHS = (
    "config",
    "config.worktree",
    "HEAD",
    "index",
    "packed-refs",
    "objects",
    "refs",
    "info",
    "objects/info",
)
# Files inside .git that allow referencing external repositories or object stores.
_GIT_FORBIDDEN_SUBPATHS = (
    "commondir",
    "objects/info/alternates",
    "objects/info/http-alternates",
)


_CACHED_GIT_BIN: str | None = None
_GIT_BIN_RESOLVED = False


def _is_inside_dir(candidate: Path, parent: Path) -> bool:
    try:
        candidate.resolve().relative_to(parent.resolve())
        return True
    except (OSError, ValueError):
        return False


def _resolve_absolute_path_binary(
    name: str,
    *,
    forbidden_roots: tuple[Path, ...] = (),
) -> str | None:
    """Resolve ``name`` strictly from absolute PATH directories (never CWD or forbidden roots)."""
    raw_path = os.environ.get("PATH", "")
    if not raw_path:
        return None
    try:
        cwd_resolved = Path.cwd().resolve()
    except OSError:
        cwd_resolved = None

    exts = (".exe",) if sys.platform == "win32" else ("",)
    names = [name] if (sys.platform != "win32" or name.lower().endswith(".exe")) else [f"{name}{e}" for e in exts]
    if sys.platform == "win32":
        # Reject .bat/.cmd/.ps1 shims implicitly by checking only .exe when bare name given.
        if Path(name).suffix.lower() in _WINDOWS_SHIM_EXTS:
            return None

    for raw_dir in raw_path.split(os.pathsep):
        if not raw_dir:
            continue
        dir_path = Path(raw_dir)
        if not dir_path.is_absolute():
            continue
        try:
            dir_resolved = dir_path.resolve()
        except OSError:
            continue
        if cwd_resolved is not None and dir_resolved == cwd_resolved:
            continue
        if any(_is_inside_dir(dir_resolved, root) for root in forbidden_roots):
            continue
        for candidate_name in names:
            cand = dir_resolved / candidate_name
            try:
                if cand.is_file() and (sys.platform == "win32" or os.access(cand, os.X_OK)):
                    if cand.is_absolute() and not any(_is_inside_dir(cand, root) for root in forbidden_roots):
                        return str(cand)
            except OSError:
                continue
    return None


def _resolve_git_binary(*, workspace_root: Path | None = None, refresh: bool = False) -> str | None:
    """Resolve and cache an absolute git executable outside CWD and workspace_root."""
    global _CACHED_GIT_BIN, _GIT_BIN_RESOLVED
    if refresh or not _GIT_BIN_RESOLVED:
        roots = (workspace_root,) if workspace_root is not None else ()
        _CACHED_GIT_BIN = _resolve_absolute_path_binary("git", forbidden_roots=roots)
        _GIT_BIN_RESOLVED = True
    if _CACHED_GIT_BIN is None:
        return None
    git_path = Path(_CACHED_GIT_BIN)
    if not git_path.is_absolute():
        return None
    if workspace_root is not None and _is_inside_dir(git_path, workspace_root):
        return None
    return _CACHED_GIT_BIN


def _build_isolated_git_env(isolated_tmp: Path, workspace_root: Path) -> dict[str, str]:
    """Build a minimal scrubbed environment with system/global git config disabled."""
    tmp_str = str(isolated_tmp)
    env: dict[str, str] = {
        "HOME": tmp_str,
        "GIT_DIR": str(workspace_root / ".git"),
        "GIT_WORK_TREE": str(workspace_root),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_LITERAL_PATHSPECS": "1",
        "GIT_PAGER": "cat",
        "PAGER": "cat",
        "GIT_CEILING_DIRECTORIES": str(workspace_root.parent),
    }
    if sys.platform == "win32":
        for key in _WINDOWS_BASE_ENV:
            val = os.environ.get(key)
            if val:
                env[key] = val
        env["USERPROFILE"] = tmp_str
        env["TEMP"] = tmp_str
        env["TMP"] = tmp_str
    else:
        for key in _POSIX_BASE_ENV:
            val = os.environ.get(key)
            if val:
                env[key] = val
        env["TMPDIR"] = tmp_str
        env.setdefault("LC_ALL", "C.UTF-8")
    return env


def _terminate_process_group(proc: asyncio.subprocess.Process, *, force: bool = False) -> None:
    if proc.returncode is not None:
        return
    try:
        if sys.platform == "win32":
            proc.kill() if force else proc.terminate()
        else:
            sig = signal.SIGKILL if force else signal.SIGTERM
            os.killpg(proc.pid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill() if force else proc.terminate()
        except ProcessLookupError:
            pass


async def _read_stream_bounded(stream: asyncio.StreamReader | None, limit_bytes: int) -> tuple[bytes, bool]:
    if stream is None:
        return b"", False
    chunks: list[bytes] = []
    total = 0
    truncated = False
    while True:
        chunk = await stream.read(4096)
        if not chunk:
            break
        remaining = limit_bytes - total
        if remaining <= 0:
            truncated = True
            break
        if len(chunk) > remaining:
            chunks.append(chunk[:remaining])
            total += remaining
            truncated = True
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks), truncated


async def _run_git_argv_bytes(
    git_bin: str,
    args: list[str],
    *,
    workspace_root: Path,
    empty_hooks_dir: Path,
    isolated_tmp: Path,
    timeout_s: float = _DEFAULT_TIMEOUT_S,
    max_output_bytes: int = 65536,
) -> tuple[int, bytes, str, bool]:
    """Execute git with fixed argv, isolated config, bounded stdout/stderr, and fast truncation kill."""
    argv = [
        git_bin,
        *_GIT_HARD_CONFIG_ARGS,
        "-c", f"core.worktree={workspace_root}",
        "-c", f"core.hooksPath={empty_hooks_dir}",
        *args,
    ]
    env = _build_isolated_git_env(isolated_tmp, workspace_root)
    popen_kwargs: dict[str, Any] = {
        "cwd": str(workspace_root),
        "env": env,
        "stdin": asyncio.subprocess.DEVNULL,
        "stdout": asyncio.subprocess.PIPE,
        "stderr": asyncio.subprocess.PIPE,
    }
    if sys.platform == "win32":
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
    else:
        popen_kwargs["start_new_session"] = True

    proc = await asyncio.create_subprocess_exec(*argv, **popen_kwargs)
    out_bytes = b""
    out_trunc = False
    err_bytes = b""
    try:
        stdout_task = asyncio.create_task(_read_stream_bounded(proc.stdout, max_output_bytes))
        stderr_task = asyncio.create_task(_read_stream_bounded(proc.stderr, _MAX_STDERR_BYTES))
        tasks = {stdout_task, stderr_task}
        try:
            loop = asyncio.get_running_loop()
            deadline = loop.time() + timeout_s
            while tasks:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise TimeoutError
                done, tasks = await asyncio.wait(
                    tasks,
                    timeout=remaining,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if not done:
                    raise TimeoutError
                if stdout_task in done:
                    out_bytes, out_trunc = stdout_task.result()
                    if out_trunc:
                        # Kill immediately on stdout truncation so git cannot block on a full pipe.
                        _terminate_process_group(proc, force=True)
                        for pending in tasks:
                            pending.cancel()
                        if tasks:
                            await asyncio.gather(*tasks, return_exceptions=True)
                        break
                if stderr_task in done:
                    err_bytes, _ = stderr_task.result()
            try:
                rc = await asyncio.wait_for(proc.wait(), timeout=2.0)
            except TimeoutError:
                _terminate_process_group(proc, force=True)
                rc = -9
        except TimeoutError:
            _terminate_process_group(proc, force=True)
            for t in (stdout_task, stderr_task):
                if not t.done():
                    t.cancel()
            await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except TimeoutError:
                pass
            raise
    except BaseException:
        if proc.returncode is None:
            _terminate_process_group(proc, force=True)
            try:
                await asyncio.wait_for(proc.wait(), timeout=1.0)
            except (TimeoutError, OSError):
                pass
        raise
    finally:
        transport = getattr(proc, "_transport", None)
        if transport is not None:
            transport.close()

    err_text = err_bytes.decode("utf-8", errors="replace").replace("\x00", "").strip()
    return rc, out_bytes, err_text, out_trunc


async def _run_git_argv(
    git_bin: str,
    args: list[str],
    *,
    workspace_root: Path,
    empty_hooks_dir: Path,
    isolated_tmp: Path,
    timeout_s: float = _DEFAULT_TIMEOUT_S,
    max_output_bytes: int = 65536,
) -> tuple[int, str, str, bool]:
    rc, out_bytes, err_text, out_trunc = await _run_git_argv_bytes(
        git_bin,
        args,
        workspace_root=workspace_root,
        empty_hooks_dir=empty_hooks_dir,
        isolated_tmp=isolated_tmp,
        timeout_s=timeout_s,
        max_output_bytes=max_output_bytes,
    )
    out_text = out_bytes.decode("utf-8", errors="replace").replace("\x00", "")
    return rc, out_text, err_text, out_trunc


def _verify_workspace_git_dir(workspace_root: Path) -> str | None:
    """Require a real `.git` directory directly inside `workspace_root` with no escapes/symlinks."""
    git_dir = workspace_root / ".git"
    if not os.path.lexists(git_dir):
        return "Not a git repository inside workspace_root"
    try:
        st = os.lstat(git_dir)
    except OSError as exc:
        return f"Cannot inspect .git directory: {exc}"
    if stat.S_ISLNK(st.st_mode):
        return "Refusing symlinked .git entry inside workspace_root"
    if not stat.S_ISDIR(st.st_mode):
        return "Refusing non-directory .git file (external gitdir pointer not permitted)"

    for rel in _GIT_FORBIDDEN_SUBPATHS:
        target = git_dir / rel
        if os.path.lexists(target):
            return f"Refusing repository with external reference .git/{rel}"

    for rel in _GIT_NO_SYMLINK_SUBPATHS:
        target = git_dir / rel
        if not os.path.lexists(target):
            continue
        try:
            sub_st = os.lstat(target)
        except OSError as exc:
            return f"Cannot inspect .git/{rel}: {exc}"
        if stat.S_ISLNK(sub_st.st_mode):
            return f"Refusing symlinked .git/{rel} entry"
        if rel in ("config", "config.worktree") and not stat.S_ISREG(sub_st.st_mode):
            return f"Refusing non-regular .git/{rel} file"
        if rel in ("config", "config.worktree") and sub_st.st_size > _MAX_GIT_CONFIG_BYTES:
            return f"Refusing oversized .git/{rel} file"

    return None


def _is_forbidden_config_entry(key: str, value: str) -> str | None:
    """Return reason string if a git config key/value can execute code or escape workspace."""
    k = key.lower()
    if any(k.startswith(prefix) for prefix in _DANGEROUS_CONFIG_PREFIXES):
        return f"Refusing git config key {key!r} (includes/custom pagers are forbidden)"
    if k in _FORBIDDEN_CONFIG_EXACT:
        return f"Refusing git config key {key!r} (workspace/attr/exclude override is forbidden)"
    if k == "core.bare" and value.strip().lower() in ("true", "1", "yes", "on"):
        return "Refusing bare repository (core.bare=true)"
    if k.startswith("filter.") and k.endswith(_FORBIDDEN_FILTER_SUFFIXES) and value.strip():
        return f"Refusing git filter command {key!r}"
    if k.startswith("diff.") and k.endswith(_FORBIDDEN_DIFF_SUFFIXES) and value.strip():
        return f"Refusing git diff driver/textconv command {key!r}"
    if k.startswith("merge.") and k.endswith(_FORBIDDEN_MERGE_SUFFIXES) and value.strip():
        return f"Refusing git merge driver command {key!r}"
    return None


async def _inspect_git_config(
    git_bin: str,
    workspace_root: Path,
    empty_hooks_dir: Path,
    isolated_tmp: Path,
) -> str | None:
    """Parse local git config with --no-includes (zero execution) and block dangerous directives."""
    git_dir = workspace_root / ".git"
    for cfg_name in ("config", "config.worktree"):
        cfg_path = git_dir / cfg_name
        if not os.path.lexists(cfg_path):
            continue
        rc, out_bytes, err_text, trunc = await _run_git_argv_bytes(
            git_bin,
            ["config", "--file", str(cfg_path), "--no-includes", "--null", "--list"],
            workspace_root=workspace_root,
            empty_hooks_dir=empty_hooks_dir,
            isolated_tmp=isolated_tmp,
            max_output_bytes=_MAX_GIT_CONFIG_BYTES,
        )
        if trunc:
            return f"Refusing .git/{cfg_name}: config output exceeded safety cap"
        if rc != 0:
            return f"Refusing unreadable .git/{cfg_name}: {err_text or f'exit {rc}'}"
        for record in out_bytes.split(b"\x00"):
            if not record:
                continue
            decoded = record.decode("utf-8", errors="replace")
            if "\n" in decoded:
                key, value = decoded.split("\n", 1)
            elif "=" in decoded:
                key, value = decoded.split("=", 1)
            else:
                key, value = decoded, ""
            reason = _is_forbidden_config_entry(key.strip(), value)
            if reason is not None:
                return reason
    return None


def _validate_safe_paths(
    raw_paths: Any, guard: WorkspacePathGuard
) -> tuple[list[str] | None, str]:
    if raw_paths is None:
        return [], ""
    if not isinstance(raw_paths, list):
        return None, "paths must be a list of strings"
    if len(raw_paths) > _MAX_PATHS:
        return None, f"At most {_MAX_PATHS} paths are allowed per git_readonly call"
    safe: list[str] = []
    for entry in raw_paths:
        if not isinstance(entry, str) or not entry:
            return None, "Each path must be a non-empty string"
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in entry):
            return None, "Path must not contain control characters or NUL"
        if entry.startswith("-"):
            return None, f"Path must not start with '-': {entry!r}"
        try:
            _resolved, rel_posix = guard.check_path(entry, allow_root=False)
        except PathGuardError as exc:
            return None, str(exc)
        safe.append(rel_posix)
    return safe, ""


def _filter_allowed_rel_paths(
    rel_paths: list[str], guard: WorkspacePathGuard
) -> tuple[list[str], list[str]]:
    allowed: list[str] = []
    denied: list[str] = []
    for rel in rel_paths:
        if not rel or rel.startswith("-"):
            if rel:
                denied.append(rel)
            continue
        try:
            _resolved, norm = guard.check_path(rel, allow_root=False)
            allowed.append(norm)
        except PathGuardError:
            denied.append(rel)
    return allowed, denied


def _parse_porcelain_z(raw: bytes, *, truncated: bool) -> list[tuple[str, str, str | None]]:
    """Parse `git status --porcelain=v1 -z` into `(xy, path, orig_path)` tuples."""
    if not raw:
        return []
    parts = raw.split(b"\x00")
    # When truncated, drop the trailing record so a partial denied filename cannot leak.
    if parts and (truncated or parts[-1] == b""):
        parts = parts[:-1]

    entries: list[tuple[str, str, str | None]] = []
    i = 0
    while i < len(parts):
        rec = parts[i].decode("utf-8", errors="replace")
        i += 1
        if len(rec) < 4 or rec[2] != " ":
            continue
        xy = rec[:2]
        path = rec[3:]
        orig_path: str | None = None
        if "R" in xy or "C" in xy:
            if i < len(parts):
                orig_path = parts[i].decode("utf-8", errors="replace")
                i += 1
            elif truncated:
                # Truncated rename pair; drop to avoid leaking partial orig_path.
                break
        entries.append((xy, path, orig_path))
    return entries


class GitReadOnlyTool(BaseTool):
    """Isolated read-only Git query tool (`status`, `diff`, `log` only; never runs hooks or shell)."""

    name = "git_readonly"
    description = (
        "Run strictly isolated read-only git queries (`status`, `diff`, or `log`) inside the "
        "workspace repository. Uses fixed argv with no shell, disabled hooks/fsmonitor/filters/"
        "ext-diff/textconv, scrubbed environment, and bounded output. Does NOT run tests or arbitrary commands."
    )
    parameters_schema: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "op": {"type": "string", "enum": ["status", "diff", "log"]},
            "paths": {
                "type": "array",
                "items": {"type": "string", "minLength": 1},
                "maxItems": _MAX_PATHS,
            },
            "staged": {"type": "boolean"},
            "limit": {"type": "integer", "minimum": 1, "maximum": _MAX_LOG_LIMIT},
        },
        "required": ["op"],
        "additionalProperties": False,
    }

    async def _run(self, params: dict[str, Any], ctx: ToolExecContext) -> ToolResult:
        if not isinstance(params, dict):
            return ToolResult(status="error", error="params must be an object")
        extra_keys = sorted(k for k in params if k not in _ALLOWED_PARAM_KEYS)
        if extra_keys:
            return ToolResult(status="error", error=f"Unexpected parameter(s): {extra_keys}")

        op = params.get("op")
        if not isinstance(op, str) or op not in _ALLOWED_OPS:
            return ToolResult(
                status="error",
                error=f"Unsupported git_readonly op {op!r} (allowed: status, diff, log)",
            )

        if op != "diff" and "staged" in params:
            return ToolResult(status="error", error="staged parameter is only valid for op='diff'")
        if op != "log" and "limit" in params:
            return ToolResult(status="error", error="limit parameter is only valid for op='log'")

        staged = params.get("staged", False)
        if not isinstance(staged, bool):
            return ToolResult(status="error", error="staged must be a boolean")

        raw_limit = params.get("limit", _DEFAULT_LOG_LIMIT)
        if isinstance(raw_limit, bool) or not isinstance(raw_limit, int):
            return ToolResult(status="error", error="limit must be an integer")
        if raw_limit < 1 or raw_limit > _MAX_LOG_LIMIT:
            return ToolResult(
                status="error", error=f"limit must be between 1 and {_MAX_LOG_LIMIT}"
            )

        workspace_root = ctx.workspace_root.resolve()
        git_dir_err = _verify_workspace_git_dir(workspace_root)
        if git_dir_err is not None:
            status = "guard_triggered" if "Refusing" in git_dir_err else "error"
            return ToolResult(status=status, error=git_dir_err)

        guard: WorkspacePathGuard = ctx.path_guard or WorkspacePathGuard(workspace_root)
        safe_paths, path_err = _validate_safe_paths(params.get("paths"), guard)
        if safe_paths is None:
            return ToolResult(status="guard_triggered", error=path_err)

        git_bin = _resolve_git_binary(workspace_root=workspace_root)
        if git_bin is None:
            return ToolResult(status="error", error="git executable not found (or rejected shim)")

        max_bytes = max(1024, min(int(ctx.max_output_bytes), 262144))

        with tempfile.TemporaryDirectory(prefix="symphony_git_ro_") as td:
            isolated_tmp = Path(td)
            empty_hooks = isolated_tmp / "hooks"
            empty_hooks.mkdir(mode=0o700)

            try:
                cfg_err = await _inspect_git_config(
                    git_bin, workspace_root, empty_hooks, isolated_tmp
                )
                if cfg_err is not None:
                    return ToolResult(status="guard_triggered", error=cfg_err)

                if op == "status":
                    args = ["status", "--porcelain=v1", "-z", "--untracked-files=normal"]
                    if safe_paths:
                        args.extend(["--", *safe_paths])
                    rc, out_bytes, err, trunc = await _run_git_argv_bytes(
                        git_bin,
                        args,
                        workspace_root=workspace_root,
                        empty_hooks_dir=empty_hooks,
                        isolated_tmp=isolated_tmp,
                        max_output_bytes=max_bytes,
                    )
                    if not trunc and rc != 0:
                        return ToolResult(status="error", error=err or f"git status failed ({rc})")

                    entries = _parse_porcelain_z(out_bytes, truncated=trunc)
                    matched_files: list[str] = []
                    filtered_lines: list[str] = []
                    redacted_count = 0
                    for xy, path, orig_path in entries:
                        candidates = [path] if orig_path is None else [orig_path, path]
                        allowed, denied = _filter_allowed_rel_paths(candidates, guard)
                        if denied:
                            redacted_count += 1
                            filtered_lines.append(f"{xy} [redacted-denied-path]")
                        else:
                            matched_files.extend(allowed)
                            if orig_path is not None:
                                filtered_lines.append(f"{xy} {orig_path} -> {path}")
                            else:
                                filtered_lines.append(f"{xy} {path}")
                    return ToolResult(
                        status="completed",
                        output={
                            "op": "status",
                            "output": "\n".join(filtered_lines),
                            "truncated": trunc,
                            "redacted_count": redacted_count,
                        },
                        metadata={"matched_files": matched_files, "truncated": trunc},
                    )

                if op == "diff":
                    diff_base = ["diff", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames"]
                    if staged:
                        diff_base.append("--cached")

                    name_args = [*diff_base, "--name-only", "-z"]
                    if safe_paths:
                        name_args.extend(["--", *safe_paths])
                    name_rc, name_bytes, name_err, name_trunc = await _run_git_argv_bytes(
                        git_bin,
                        name_args,
                        workspace_root=workspace_root,
                        empty_hooks_dir=empty_hooks,
                        isolated_tmp=isolated_tmp,
                        max_output_bytes=max_bytes,
                    )
                    if name_trunc:
                        return ToolResult(
                            status="error",
                            error="git diff changed-file list exceeded output cap; narrow paths",
                        )
                    if name_rc != 0:
                        return ToolResult(
                            status="error", error=name_err or f"git diff failed ({name_rc})"
                        )
                    changed = [
                        part.decode("utf-8", errors="replace")
                        for part in name_bytes.split(b"\x00")
                        if part
                    ]
                    target_paths, denied = _filter_allowed_rel_paths(changed, guard)
                    omitted_denied = len(denied)
                    if not target_paths:
                        return ToolResult(
                            status="completed",
                            output={
                                "op": "diff",
                                "staged": staged,
                                "output": "",
                                "truncated": False,
                                "omitted_denied_count": omitted_denied,
                            },
                            metadata={"matched_files": [], "truncated": False},
                        )

                    rc, out, err, trunc = await _run_git_argv(
                        git_bin,
                        [*diff_base, "--", *target_paths],
                        workspace_root=workspace_root,
                        empty_hooks_dir=empty_hooks,
                        isolated_tmp=isolated_tmp,
                        max_output_bytes=max_bytes,
                    )
                    if not trunc and rc != 0:
                        return ToolResult(status="error", error=err or f"git diff failed ({rc})")
                    return ToolResult(
                        status="completed",
                        output={
                            "op": "diff",
                            "staged": staged,
                            "output": out,
                            "truncated": trunc,
                            "omitted_denied_count": omitted_denied,
                        },
                        metadata={"matched_files": target_paths, "truncated": trunc},
                    )

                # op == "log"
                log_args = [
                    "log",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--no-color",
                    "-n",
                    str(raw_limit),
                    "--pretty=format:%H%x09%an%x09%aI%x09%s",
                ]
                if safe_paths:
                    log_args.extend(["--", *safe_paths])
                rc, out, err, trunc = await _run_git_argv(
                    git_bin,
                    log_args,
                    workspace_root=workspace_root,
                    empty_hooks_dir=empty_hooks,
                    isolated_tmp=isolated_tmp,
                    max_output_bytes=max_bytes,
                )
                if not trunc and rc != 0:
                    return ToolResult(status="error", error=err or f"git log failed ({rc})")
                commits: list[dict[str, str]] = []
                for line in out.splitlines():
                    parts = line.split("\t", 3)
                    if len(parts) == 4:
                        commits.append(
                            {
                                "sha": parts[0],
                                "author": parts[1],
                                "date": parts[2],
                                "subject": parts[3],
                            }
                        )
                return ToolResult(
                    status="completed",
                    output={
                        "op": "log",
                        "commits": commits,
                        "truncated": trunc,
                    },
                    metadata={"matched_files": safe_paths, "truncated": trunc},
                )
            except TimeoutError:
                return ToolResult(status="timeout", error=f"git {op} timed out")
            except OSError as exc:
                return ToolResult(status="error", error=f"Failed to run git {op}: {exc}")


__all__ = ["GitReadOnlyTool"]
