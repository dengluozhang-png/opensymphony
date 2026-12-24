"""Locate external CLI tools without hardcoding machine-specific paths.

Hardcoding an absolute path (e.g. ``C:\\Users\\<name>\\...``) in a published
package leaks the author's directory layout and breaks on every other
machine. Resolution is therefore done at runtime, in a fixed order:

1. an explicit environment variable (the user knows best),
2. the tool on ``PATH``,
3. the tool's default install location under the user's home directory.

Two Windows-specific hazards are handled here as well:

* **batch files are refused.** ``CreateProcess`` hands ``.bat`` / ``.cmd``
  files to ``cmd.exe``, whose quoting rules are not compatible with the
  argv escaping ``subprocess`` applies — a value that reaches an argument
  (an LLM-authored prompt, say) can break out and execute commands.
* **the current directory is not searched.** ``shutil.which`` on Windows
  silently prepends the working directory to ``PATH``, so a file dropped in
  a writable working directory would win over the real installation.
"""

from __future__ import annotations

import logging
import os
import shutil
from pathlib import Path

__all__ = ["resolve_dreamina_cli", "resolve_cli", "not_found_hint"]

logger = logging.getLogger("symphony.utils.cli_path")

_BATCH_SUFFIXES = (".bat", ".cmd")


def not_found_hint(env_var: str) -> str:
    """Human-readable hint on how to make an external CLI discoverable."""
    return (f"install it and put it on PATH, or set the {env_var} "
            "environment variable explicitly")


def _is_batch_file(path: str) -> bool:
    return os.name == "nt" and path.lower().endswith(_BATCH_SUFFIXES)


def _windows_path_search(tool_name: str) -> str | None:
    """Look ``tool_name`` up on PATH without searching the current directory."""
    exts = [e.strip() for e in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(os.pathsep)
            if e.strip()] or [".EXE", ".COM"]
    try:
        cwd = os.path.normcase(os.path.abspath(os.getcwd()))
    except OSError:
        cwd = None

    for directory in os.environ.get("PATH", "").split(os.pathsep):
        directory = directory.strip().strip('"')
        if not directory or directory == os.curdir:
            continue
        try:
            if cwd and os.path.normcase(os.path.abspath(directory)) == cwd:
                continue
        except OSError:
            continue
        for ext in exts:
            candidate = os.path.join(directory, tool_name + ext)
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                if _is_batch_file(candidate):
                    logger.warning(
                        "ignoring batch file on PATH (unsafe argument quoting): %s", candidate)
                    continue
                return candidate
    return None


def _which(tool_name: str) -> str | None:
    """Platform ``PATH`` lookup (single seam; tests replace this)."""
    if os.name == "nt":
        return _windows_path_search(tool_name)
    return shutil.which(tool_name)


def resolve_cli(env_var: str, tool_name: str, install_dir: Path | None = None) -> str | None:
    """Return the path of an external CLI, or ``None`` when it cannot be found.

    Args:
        env_var: environment variable holding an explicit path (highest priority).
        tool_name: executable name looked up on ``PATH``.
        install_dir: optional directory to probe for the executable.

    A ``.bat`` / ``.cmd`` target is refused on Windows (see module docstring).
    """
    override = os.environ.get(env_var, "").strip()
    if override:
        if _is_batch_file(override):
            logger.warning(
                "%s points at a batch file (%s) — refusing to run it: cmd.exe argument "
                "quoting is unsafe; point it at the real executable instead",
                env_var, override)
            return None
        return override

    found = _which(tool_name)
    if found:
        return found

    if install_dir is not None:
        for name in (f"{tool_name}.exe", tool_name):
            candidate = install_dir / name
            if candidate.is_file() and not _is_batch_file(str(candidate)):
                return str(candidate)
    return None


def resolve_dreamina_cli() -> str | None:
    """Return the path to the Jimeng (dreamina) CLI, or ``None`` if not found.

    Resolution order: ``DREAMINA_CLI`` → ``dreamina`` on ``PATH`` →
    ``~/.dreamina_cli/bin/dreamina[.exe]``.
    """
    return resolve_cli(
        "DREAMINA_CLI",
        "dreamina",
        Path.home() / ".dreamina_cli" / "bin",
    )
