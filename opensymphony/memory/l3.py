"""Memory L3 — Raw audit log (append-only file with SHA-256 hash chain)."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


def _compute_entry_hash(entry_without_hash: dict[str, Any]) -> str:
    """Compute canonical SHA-256 digest for an L3 audit entry."""
    canonical = json.dumps(
        entry_without_hash,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class L3Memory:
    """Append-only tamper-evident audit log. Never delete, never modify."""

    def __init__(self, log_dir: Path | str = "memory/audit"):
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _last_hash(self, path: Path) -> str:
        """Return the last entry_hash in ``path``, or GENESIS_HASH if empty."""
        if not path.exists():
            return GENESIS_HASH
        last_line = ""
        with open(path, encoding="utf-8") as f:
            for line in f:
                stripped = line.strip()
                if stripped:
                    last_line = stripped
        if not last_line:
            return GENESIS_HASH
        try:
            parsed = json.loads(last_line)
            if isinstance(parsed, dict) and isinstance(parsed.get("entry_hash"), str):
                return parsed["entry_hash"]
        except json.JSONDecodeError:
            pass
        # Legacy/corrupt trailing line: chain from its raw digest so append never crashes
        return hashlib.sha256(last_line.encode("utf-8")).hexdigest()

    def append(self, event_type: str, data: dict[str, Any], agent_id: str | None = None) -> dict[str, Any]:
        # One file per day; lock guarantees read-last-hash + append is atomic in-process
        filename = time.strftime("%Y-%m-%d", time.localtime()) + ".jsonl"
        path = self.log_dir / filename
        with self._lock:
            entry: dict[str, Any] = {
                "ts": time.time(),
                "type": event_type,
                "agent_id": agent_id,
                "data": data,
                "prev_hash": self._last_hash(path),
            }
            entry["entry_hash"] = _compute_entry_hash(entry)
            with open(path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return entry

    def verify_chain(self, date_str: str | None = None) -> tuple[bool, str | None]:
        """Verify SHA-256 hash chain integrity for a day's audit log.

        Returns ``(True, None)`` when valid (or when no log exists yet),
        otherwise ``(False, reason)``.
        """
        if date_str is None:
            date_str = time.strftime("%Y-%m-%d", time.localtime())
        path = self.log_dir / f"{date_str}.jsonl"
        with self._lock:
            if not path.exists():
                return True, None

            expected_prev = GENESIS_HASH
            with open(path, encoding="utf-8") as f:
                for lineno, line in enumerate(f, start=1):
                    stripped = line.strip()
                    if not stripped:
                        continue
                    try:
                        entry = json.loads(stripped)
                    except json.JSONDecodeError as exc:
                        return False, f"Line {lineno}: invalid JSON ({exc})"
                    if not isinstance(entry, dict):
                        return False, f"Line {lineno}: entry is not a JSON object"
                    prev_hash = entry.get("prev_hash")
                    entry_hash = entry.get("entry_hash")
                    if not isinstance(prev_hash, str) or not isinstance(entry_hash, str):
                        return False, f"Line {lineno}: missing hash fields"
                    if prev_hash != expected_prev:
                        return False, f"Line {lineno}: prev_hash mismatch"
                    payload = {k: v for k, v in entry.items() if k != "entry_hash"}
                    recomputed = _compute_entry_hash(payload)
                    if entry_hash != recomputed:
                        return False, f"Line {lineno}: entry_hash mismatch"
                    expected_prev = entry_hash
            return True, None

    def read(self, date_str: str | None = None, event_type: str | None = None, limit: int = 50) -> list[dict]:
        if date_str is None:
            date_str = time.strftime("%Y-%m-%d", time.localtime())
        path = self.log_dir / f"{date_str}.jsonl"
        if not path.exists():
            return []

        entries = []
        with open(path, encoding="utf-8") as f:
            for line in f:
                stripped = line.strip()
                if not stripped:
                    continue
                entry = json.loads(stripped)
                if event_type and entry.get("type") != event_type:
                    continue
                entries.append(entry)
        return entries[-limit:]

    def count(self, date_str: str | None = None) -> int:
        if date_str is None:
            date_str = time.strftime("%Y-%m-%d", time.localtime())
        path = self.log_dir / f"{date_str}.jsonl"
        if not path.exists():
            return 0
        with open(path, encoding="utf-8") as f:
            return sum(1 for line in f if line.strip())
