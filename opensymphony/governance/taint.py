"""Monotonic taint engine, file-level taint ledger, and exact-URL exfiltration guard."""

from __future__ import annotations

import json
import re
import sqlite3
import time
import uuid
from typing import Literal
from urllib.parse import urlsplit, urlunsplit

from ..models import RiskLevel, RunMode, SideEffect, TaintSourceType, normalize_key, sha256_text
from ..storage.db import StorageEngine

PolicyAction = Literal["ALLOW", "ASK", "DENY", "SHIELD_THEN_ASK"]

_URL_RE = re.compile(r"https?://[^\s<>'\"`)\]]+")


def normalize_exact_url(url: str) -> str:
    """Normalize ``scheme + host + port + exact path + exact query``, dropping ``#fragment``."""
    parts = urlsplit(url.strip())
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port
    default_port = 443 if scheme == "https" else 80
    netloc = host if (port is None or port == default_port) else f"{host}:{port}"
    return urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))


def extract_exact_urls(text: str) -> frozenset[str]:
    """Extract normalized exact URLs explicitly written by the human prompt."""
    urls: set[str] = set()
    for match in _URL_RE.findall(text or ""):
        cleaned = match.rstrip(".,;:!?")
        try:
            urls.add(normalize_exact_url(cleaned))
        except ValueError:
            continue
    return frozenset(urls)


def decide_policy(
    *,
    tainted: bool,
    privileged_data_accessed: bool,
    side_effect: SideEffect,
    effective_risk: RiskLevel,
    mode: RunMode,
    target_url: str | None = None,
    prompt_exact_urls: frozenset[str] = frozenset(),
    taint_escalation_enabled: bool = True,
) -> PolicyAction:
    """Single source of truth for risk decisions (ordered highest priority first)."""
    # Priority 1: Lethal Trifecta exfiltration guard (exact full URL only — NO origin matching).
    if side_effect == "external_net" and (tainted or privileged_data_accessed):
        if target_url is None:
            return "ASK"
        try:
            norm = normalize_exact_url(target_url)
        except ValueError:
            return "DENY"
        if norm not in prompt_exact_urls:
            return "ASK"

    effective_tainted = tainted and taint_escalation_enabled

    if not effective_tainted:
        if effective_risk == "P2":
            return "ALLOW"
        if effective_risk == "P1":
            return "ASK" if mode == "plan" else "ALLOW"
        # P0
        return "DENY" if mode == "plan" else "ASK"

    # TAINTED branch
    if effective_risk == "P2":
        return "ALLOW"
    if effective_risk == "P1":
        return "DENY" if mode == "plan" else "ASK"
    # TAINTED + P0
    return "DENY" if mode == "plan" else "SHIELD_THEN_ASK"


class TaintEngine:
    """Persists taint provenance and the session-independent file taint ledger."""

    def __init__(self, storage: StorageEngine) -> None:
        self.storage = storage

    async def record_provenance(
        self,
        *,
        run_id: str,
        source_type: TaintSourceType,
        source_uri: str,
        producer_worker_id: str,
        content: str,
    ) -> str:
        taint_id = f"t_{uuid.uuid4().hex[:12]}"
        digest = sha256_text(content)
        now = time.time()

        def _insert(conn: sqlite3.Connection) -> str:
            conn.execute(
                "INSERT INTO taint_provenance "
                "(id, run_id, source_type, source_uri, producer_worker_id, content_sha256, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (taint_id, run_id, source_type, source_uri[:1024], producer_worker_id, digest, now),
            )
            return taint_id

        return await self.storage.write_tx(_insert)

    async def mark_artifact_tainted(
        self,
        *,
        workspace_root_key: str,
        rel_path: str,
        content_sha256: str,
        taint_ids: frozenset[str] | set[str] | list[str],
        run_id: str,
    ) -> None:
        rel_key = normalize_key(rel_path)
        now = time.time()
        new_ids = set(taint_ids)

        def _upsert(conn: sqlite3.Connection) -> None:
            row = conn.execute(
                "SELECT taint_ids_json FROM tainted_artifacts "
                "WHERE workspace_root_key=? AND rel_path_key=?",
                (workspace_root_key, rel_key),
            ).fetchone()
            if row:
                existing = set(json.loads(row["taint_ids_json"]))
                merged = sorted(existing | new_ids)
                conn.execute(
                    "UPDATE tainted_artifacts SET rel_path_display=?, content_sha256=?, "
                    "taint_ids_json=?, last_run_id=?, updated_at=? "
                    "WHERE workspace_root_key=? AND rel_path_key=?",
                    (rel_path, content_sha256, json.dumps(merged), run_id, now, workspace_root_key, rel_key),
                )
            else:
                conn.execute(
                    "INSERT INTO tainted_artifacts "
                    "(workspace_root_key, rel_path_key, rel_path_display, content_sha256, "
                    "taint_ids_json, last_run_id, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        workspace_root_key,
                        rel_key,
                        rel_path,
                        content_sha256,
                        json.dumps(sorted(new_ids)),
                        run_id,
                        now,
                    ),
                )

        await self.storage.write_tx(_upsert)

    async def clear_artifact_taint(self, *, workspace_root_key: str, rel_path: str) -> None:
        rel_key = normalize_key(rel_path)

        def _delete(conn: sqlite3.Connection) -> None:
            conn.execute(
                "DELETE FROM tainted_artifacts WHERE workspace_root_key=? AND rel_path_key=?",
                (workspace_root_key, rel_key),
            )

        await self.storage.write_tx(_delete)

    async def lookup_artifact_taints(self, *, workspace_root_key: str, rel_path: str) -> frozenset[str]:
        rel_key = normalize_key(rel_path)

        def _query(conn: sqlite3.Connection) -> list[str]:
            row = conn.execute(
                "SELECT taint_ids_json FROM tainted_artifacts "
                "WHERE workspace_root_key=? AND rel_path_key=?",
                (workspace_root_key, rel_key),
            ).fetchone()
            if not row:
                return []
            return list(json.loads(row["taint_ids_json"]))

        return frozenset(await self.storage.read(_query))


__all__ = [
    "PolicyAction",
    "TaintEngine",
    "decide_policy",
    "extract_exact_urls",
    "normalize_exact_url",
]
