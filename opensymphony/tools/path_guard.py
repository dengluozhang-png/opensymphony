"""Hardened workspace filesystem guard."""

from __future__ import annotations

import errno
import hashlib
import os
import posixpath
import re
import stat
import sys
import tempfile
import time
import unicodedata
from collections.abc import Iterable
from pathlib import Path

from ..models import SecurityError, normalize_key
from ..utils.pathsafe import _WINDOWS_RESERVED_NAMES, is_within

BUILTIN_DENY_GLOBS: tuple[str, ...] = (
    "**/.git",
    "**/.git/**",
    "**/.gitmodules",
    "**/.gitattributes",
    "**/.env",
    "**/.env.*",
    "**/.envrc",
    "**/symphony.yaml",
    "**/symphony.yml",
    "**/.symphony",
    "**/.symphony/**",
    "**/*.pem",
    "**/*.key",
    "**/*.p12",
    "**/*.pfx",
    "**/*id_rsa*",
    "**/*id_ed25519*",
    "**/.npmrc",
    "**/.pypirc",
    "**/.netrc",
    "**/.ssh",
    "**/.ssh/**",
    "**/.aws",
    "**/.aws/**",
    "**/.gnupg",
    "**/.gnupg/**",
)

P0_AUTO_EXEC_GLOBS: tuple[str, ...] = (
    "**/.vscode/**",
    "**/.github/workflows/**",
    "**/AGENTS.md",
    "**/CLAUDE.md",
    "**/Makefile",
    "**/pyproject.toml",
    "**/setup.py",
    "**/conftest.py",
    "**/package.json",
    "**/.mcp.json",
)

_MAX_GLOBSTARS = 4
_WINDOWS_BACKOFF = (0.01, 0.03, 0.06, 0.12)


class PathGuardError(SecurityError):
    """Raised when a path violates WorkspacePathGuard invariants."""


def _compile_glob(pattern: str) -> re.Pattern[str]:
    """Compile a linear-friendly casefolded POSIX glob supporting ``**``, ``*``, and ``?``."""
    pat = unicodedata.normalize("NFC", pattern.replace("\\", "/")).casefold()
    # Collapse repeated '**/' segments to avoid ReDoS backtracking.
    pat = re.sub(r"(?:\*\*/)+", "**/", pat)
    if pat.count("**") > _MAX_GLOBSTARS:
        raise PathGuardError(f"Glob pattern has too many '**' wildcards: {pattern!r}")
    i = 0
    n = len(pat)
    out = ["^"]
    while i < n:
        ch = pat[i]
        if ch == "*":
            if i + 1 < n and pat[i + 1] == "*":
                if i + 2 < n and pat[i + 2] == "/":
                    out.append("(?:.*/)?")
                    i += 3
                else:
                    out.append(".*")
                    i += 2
            else:
                out.append("[^/]*")
                i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(ch))
            i += 1
    out.append("$")
    return re.compile("".join(out))


def _canonical_rel_for_match(rel_posix: str) -> str:
    """Strip trailing dots/spaces per segment so Windows aliases like `.env ` still match."""
    norm = unicodedata.normalize("NFC", rel_posix.replace("\\", "/")).casefold().lstrip("/")
    if not norm:
        return ""
    segments = [seg.rstrip(" .") for seg in norm.split("/") if seg]
    return "/".join(segments)


def _validate_windows_segment_safety(rel_posix: str) -> None:
    """Reject NTFS Alternate Data Streams (``:``) and Windows reserved device names."""
    for seg in rel_posix.split("/"):
        if not seg or seg == ".":
            continue
        if ":" in seg:
            raise PathGuardError(f"NTFS ADS / colon in path segment denied: {rel_posix!r}")
        stripped = seg.rstrip(" .")
        stem = stripped.split(".", 1)[0].upper()
        if stem in _WINDOWS_RESERVED_NAMES:
            raise PathGuardError(f"Windows reserved device name denied: {rel_posix!r}")


class WorkspacePathGuard:
    """Enforces containment, denylists, symlink/hardlink/FIFO safety on a workspace."""

    def __init__(
        self,
        workspace_root: Path | str,
        *,
        extra_deny_globs: Iterable[str] = (),
        forbidden_roots: Iterable[Path | str] = (),
        reject_hardlinks: bool = True,
    ) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self.workspace_root_key = normalize_key(str(self.workspace_root))
        self.reject_hardlinks = reject_hardlinks
        self._deny_patterns = [
            _compile_glob(g) for g in (*BUILTIN_DENY_GLOBS, *extra_deny_globs)
        ]
        self._p0_patterns = [_compile_glob(g) for g in P0_AUTO_EXEC_GLOBS]
        self._forbidden_roots = [Path(r).resolve() for r in forbidden_roots]

    def _matches_any(self, rel_posix: str, patterns: list[re.Pattern[str]]) -> bool:
        norm = _canonical_rel_for_match(rel_posix)
        if not norm:
            return False
        raw_norm = unicodedata.normalize("NFC", rel_posix.replace("\\", "/")).casefold().lstrip("/")
        return any(p.match(norm) or p.match(raw_norm) for p in patterns)

    def _to_rel_posix(self, raw_path: str | Path) -> tuple[Path, str]:
        p = Path(raw_path)
        candidate = p if p.is_absolute() else self.workspace_root / p
        lex_norm = posixpath.normpath(str(candidate).replace("\\", "/"))
        lex_root = posixpath.normpath(str(self.workspace_root).replace("\\", "/"))
        try:
            rel_lex = os.path.relpath(lex_norm, lex_root).replace("\\", "/")
        except ValueError as exc:
            raise PathGuardError(f"Path outside workspace root: {raw_path!r}") from exc
        if rel_lex == ".." or rel_lex.startswith("../"):
            raise PathGuardError(f"Path traversal outside workspace root: {raw_path!r}")

        if rel_lex not in ("", "."):
            _validate_windows_segment_safety(rel_lex)

        self._check_no_symlink_components(rel_lex)

        try:
            resolved = candidate.resolve()
        except (OSError, ValueError) as exc:
            raise PathGuardError(f"Invalid path: {raw_path!r}") from exc

        for forb in self._forbidden_roots:
            if is_within(resolved, forb):
                raise PathGuardError(
                    f"Access to forbidden system/state directory denied: {raw_path!r}"
                )

        if not is_within(resolved, self.workspace_root):
            raise PathGuardError(f"Resolved path escapes workspace root: {raw_path!r}")

        rel_posix = resolved.relative_to(self.workspace_root).as_posix()
        if rel_posix not in ("", "."):
            _validate_windows_segment_safety(rel_posix)
        return resolved, rel_posix

    def _check_no_symlink_components(self, rel_posix: str) -> None:
        if rel_posix in ("", "."):
            return
        cur = self.workspace_root
        for part in rel_posix.split("/"):
            if part in ("", "."):
                continue
            cur = cur / part
            try:
                if cur.is_symlink():
                    raise PathGuardError(f"Symlink traversal denied: {rel_posix!r}")
            except OSError:
                break

    def check_path(self, raw_path: str | Path, *, allow_root: bool = False) -> tuple[Path, str]:
        resolved, rel_posix = self._to_rel_posix(raw_path)
        if rel_posix in ("", "."):
            if allow_root:
                return resolved, "."
            raise PathGuardError("Workspace root directory cannot be targeted as a file")
        if self._matches_any(rel_posix, self._deny_patterns):
            raise PathGuardError(f"Path matches sensitive denylist: {rel_posix!r}")
        return resolved, rel_posix

    def check_entry(self, entry_path: Path) -> str | None:
        try:
            if entry_path.is_symlink():
                return None
            _, rel_posix = self.check_path(entry_path, allow_root=False)
            return rel_posix
        except PathGuardError:
            return None

    def is_p0_target(self, rel_posix: str) -> bool:
        return self._matches_any(rel_posix, self._p0_patterns)

    def rel_path_key(self, rel_posix: str) -> str:
        return normalize_key(rel_posix)

    def _open_parent_dir_fd_posix(
        self, rel_posix: str, *, create_dirs: bool = False
    ) -> tuple[int, str]:
        parts = [p for p in rel_posix.split("/") if p not in ("", ".")]
        if not parts:
            raise PathGuardError("Empty relative path")
        leaf = parts[-1]
        dir_parts = parts[:-1]

        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        cur_fd = os.open(str(self.workspace_root), dir_flags)
        try:
            for part in dir_parts:
                if part == "..":
                    raise PathGuardError(f"Parent traversal denied: {rel_posix!r}")
                try:
                    next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                except FileNotFoundError:
                    if not create_dirs:
                        raise
                    os.mkdir(part, mode=0o755, dir_fd=cur_fd)
                    next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                        raise PathGuardError(f"Invalid directory segment: {rel_posix!r}") from exc
                    raise
                os.close(cur_fd)
                cur_fd = next_fd
            return cur_fd, leaf
        except Exception:
            os.close(cur_fd)
            raise

    def read_bytes(self, raw_path: str | Path, max_bytes: int = 500_000) -> tuple[bytes, str, str]:
        resolved, rel_posix = self.check_path(raw_path)
        if os.name == "posix":
            try:
                dir_fd, leaf = self._open_parent_dir_fd_posix(rel_posix, create_dirs=False)
            except NotADirectoryError as exc:
                raise PathGuardError(f"Parent path is not a directory: {rel_posix!r}") from exc
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            try:
                try:
                    fd = os.open(leaf, flags, dir_fd=dir_fd)
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                        raise PathGuardError(f"Rejected symlink/non-dir: {rel_posix!r}") from exc
                    raise
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode):
                        raise PathGuardError(
                            f"Non-regular file rejected (FIFO/device/dir): {rel_posix!r}"
                        )
                    if self.reject_hardlinks and st.st_nlink > 1:
                        raise PathGuardError(
                            f"Hardlinked file rejected (st_nlink={st.st_nlink}): {rel_posix!r}"
                        )
                    if st.st_size > max_bytes:
                        raise PathGuardError(f"File too large ({st.st_size} bytes, max {max_bytes})")
                    chunks: list[bytes] = []
                    total = 0
                    while True:
                        chunk = os.read(fd, 65536)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > max_bytes:
                            raise PathGuardError(f"File exceeded size limit ({max_bytes} bytes)")
                        chunks.append(chunk)
                    data = b"".join(chunks)
                finally:
                    os.close(fd)
            finally:
                os.close(dir_fd)
        else:
            st = os.lstat(resolved)
            if not stat.S_ISREG(st.st_mode):
                raise PathGuardError(f"Non-regular file rejected: {rel_posix!r}")
            if self.reject_hardlinks and st.st_nlink > 1:
                raise PathGuardError(f"Hardlinked file rejected: {rel_posix!r}")
            if st.st_size > max_bytes:
                raise PathGuardError(f"File too large ({st.st_size} bytes, max {max_bytes})")
            data = resolved.read_bytes()
        return data, rel_posix, hashlib.sha256(data).hexdigest()

    def file_sha256(self, raw_path: str | Path) -> str:
        """Stream-hash an existing regular file without size limit, or ``'<absent>'``."""
        resolved, rel_posix = self.check_path(raw_path)
        hasher = hashlib.sha256()
        if os.name == "posix":
            try:
                dir_fd, leaf = self._open_parent_dir_fd_posix(rel_posix, create_dirs=False)
            except FileNotFoundError:
                return "<absent>"
            except NotADirectoryError as exc:
                raise PathGuardError(f"Parent path is not a directory: {rel_posix!r}") from exc
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            try:
                try:
                    fd = os.open(leaf, flags, dir_fd=dir_fd)
                except FileNotFoundError:
                    return "<absent>"
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                        raise PathGuardError(f"Rejected symlink/non-dir: {rel_posix!r}") from exc
                    raise
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode):
                        raise PathGuardError(f"Non-regular file rejected: {rel_posix!r}")
                    if self.reject_hardlinks and st.st_nlink > 1:
                        raise PathGuardError(f"Hardlinked file rejected: {rel_posix!r}")
                    while True:
                        chunk = os.read(fd, 65536)
                        if not chunk:
                            break
                        hasher.update(chunk)
                finally:
                    os.close(fd)
            finally:
                os.close(dir_fd)
            return hasher.hexdigest()

        try:
            st = os.lstat(resolved)
        except FileNotFoundError:
            cur = resolved.parent
            while cur != self.workspace_root and cur != cur.parent:
                try:
                    pst = os.lstat(cur)
                except FileNotFoundError:
                    cur = cur.parent
                    continue
                if not stat.S_ISDIR(pst.st_mode):
                    raise PathGuardError(f"Parent path is not a directory: {rel_posix!r}") from None
                break
            return "<absent>"
        except NotADirectoryError as exc:
            raise PathGuardError(f"Parent path is not a directory: {rel_posix!r}") from exc
        if not stat.S_ISREG(st.st_mode):
            raise PathGuardError(f"Non-regular file rejected: {rel_posix!r}")
        if self.reject_hardlinks and st.st_nlink > 1:
            raise PathGuardError(f"Hardlinked file rejected: {rel_posix!r}")
        with resolved.open("rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                hasher.update(chunk)
        return hasher.hexdigest()

    def atomic_write_bytes(self, raw_path: str | Path, data: bytes) -> tuple[str, str]:
        resolved, rel_posix = self.check_path(raw_path)
        digest = hashlib.sha256(data).hexdigest()
        if os.name == "posix":
            dir_fd, leaf = self._open_parent_dir_fd_posix(rel_posix, create_dirs=True)
            tmp_name = f".symphony_tmp_{os.getpid()}_{time.monotonic_ns()}"
            create_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            target_mode = 0o644
            try:
                try:
                    existing_st = os.stat(leaf, dir_fd=dir_fd, follow_symlinks=False)
                    if stat.S_ISLNK(existing_st.st_mode):
                        raise PathGuardError(f"Target symlink rejected: {rel_posix!r}")
                    if not stat.S_ISREG(existing_st.st_mode):
                        raise PathGuardError(f"Target non-regular file rejected: {rel_posix!r}")
                    if self.reject_hardlinks and existing_st.st_nlink > 1:
                        raise PathGuardError(f"Target hardlink rejected: {rel_posix!r}")
                    target_mode = stat.S_IMODE(existing_st.st_mode)
                except FileNotFoundError:
                    pass

                tmp_fd = os.open(tmp_name, create_flags, target_mode, dir_fd=dir_fd)
                try:
                    view = memoryview(data)
                    written = 0
                    while written < len(view):
                        written += os.write(tmp_fd, view[written:])
                    os.fchmod(tmp_fd, target_mode)
                except Exception:
                    os.close(tmp_fd)
                    try:
                        os.unlink(tmp_name, dir_fd=dir_fd)
                    except OSError:
                        pass
                    raise
                os.close(tmp_fd)
                try:
                    os.replace(tmp_name, leaf, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                except Exception:
                    try:
                        os.unlink(tmp_name, dir_fd=dir_fd)
                    except OSError:
                        pass
                    raise
            finally:
                os.close(dir_fd)
        else:
            if os.path.lexists(resolved):
                existing_st = os.lstat(resolved)
                if stat.S_ISLNK(existing_st.st_mode):
                    raise PathGuardError(f"Target symlink rejected: {rel_posix!r}")
                if not stat.S_ISREG(existing_st.st_mode):
                    raise PathGuardError(f"Target non-regular file rejected: {rel_posix!r}")
                if self.reject_hardlinks and existing_st.st_nlink > 1:
                    raise PathGuardError(f"Target hardlink rejected: {rel_posix!r}")
            resolved.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_path = tempfile.mkstemp(prefix=".symphony_tmp_", dir=str(resolved.parent))
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
                last_exc: Exception | None = None
                for delay in (*_WINDOWS_BACKOFF, 0.0):
                    try:
                        os.replace(tmp_path, resolved)
                        last_exc = None
                        break
                    except PermissionError as exc:
                        last_exc = exc
                        if delay and sys.platform == "win32":
                            time.sleep(delay)
                            continue
                        raise
                if last_exc is not None:
                    raise last_exc
            except Exception:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                raise
        return rel_posix, digest

    def delete_file(self, raw_path: str | Path) -> str:
        resolved, rel_posix = self.check_path(raw_path)
        if os.name == "posix":
            dir_fd, leaf = self._open_parent_dir_fd_posix(rel_posix, create_dirs=False)
            try:
                st = os.stat(leaf, dir_fd=dir_fd, follow_symlinks=False)
                if stat.S_ISLNK(st.st_mode):
                    raise PathGuardError(f"Refusing to delete symlink: {rel_posix!r}")
                if not stat.S_ISREG(st.st_mode):
                    raise PathGuardError(f"Refusing to delete non-regular file: {rel_posix!r}")
                if self.reject_hardlinks and st.st_nlink > 1:
                    raise PathGuardError(f"Refusing to delete hardlink: {rel_posix!r}")
                os.unlink(leaf, dir_fd=dir_fd)
            finally:
                os.close(dir_fd)
        else:
            st = os.lstat(resolved)
            if not stat.S_ISREG(st.st_mode):
                raise PathGuardError(f"Refusing to delete non-regular file: {rel_posix!r}")
            if self.reject_hardlinks and st.st_nlink > 1:
                raise PathGuardError(f"Refusing to delete hardlink: {rel_posix!r}")
            resolved.unlink()
        return rel_posix


__all__ = [
    "BUILTIN_DENY_GLOBS",
    "P0_AUTO_EXEC_GLOBS",
    "PathGuardError",
    "WorkspacePathGuard",
]
