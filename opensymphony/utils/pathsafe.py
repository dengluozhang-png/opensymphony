"""Reduce untrusted strings to safe path components.

Task ids, scene ids and names arrive from queue files or LLM output and end
up as directory / file names. This helper collapses them to a single
traversal-free component and neutralises Windows reserved device names
(``CON``, ``NUL``, ``COM1`` ...), which Windows treats as devices no matter
the extension.
"""

from __future__ import annotations

import re

__all__ = ["is_within", "safe_path_component"]

_WINDOWS_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)


def safe_path_component(name: str, fallback: str = "unnamed", max_len: int = 80) -> str:
    """Reduce ``name`` to a single, traversal-free path component.

    Separators and ``..`` never survive; Windows device names are prefixed
    with ``_``; the result is capped at ``max_len`` characters.
    """
    cleaned = re.sub(r"[^\w.-]", "_", str(name)).strip("._")
    cleaned = cleaned[:max_len]
    if not cleaned:
        return fallback
    if cleaned.split(".")[0].upper() in _WINDOWS_RESERVED_NAMES:
        cleaned = "_" + cleaned
    return cleaned


def is_within(candidate, root) -> bool:
    """True when ``candidate`` resolves to a path inside ``root``."""
    from pathlib import Path

    try:
        c = Path(candidate).resolve()
        r = Path(root).resolve()
    except (OSError, ValueError):
        return False
    return c == r or r in c.parents
