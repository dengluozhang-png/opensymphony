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

_URL_RE = re.compile(r"https?://[^\s<>'\"`)\]。，；！？）]+")


def normalize_exact_url(url: str) -> str:
    """Normalize ``scheme + host + port + exact path + exact query``, dropping ``#fragment``."""
    stripped = url.strip()
    parts = urlsplit(stripped)
    if parts.username is not None or parts.password is not None:
        raise ValueError(f"Refusing URL with userinfo credentials: {url!r}")
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise ValueError(f"URL missing host: {url!r}")
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = parts.port
    default_port = 443 if scheme == "https" else 80
    netloc = host if (port is None or port == default_port) else f"{host}:{port}"
    path = parts.path or "/"
    normalized = urlunsplit((scheme, netloc, path, parts.query, ""))
    # Preserve explicit trailing empty '?' so `https://a/b?` != `https://a/b`.
    if "?" in stripped.split("#", 1)[0] and not parts.query:
        normalized += "?"
    return normalized


def extract_exact_urls(text: str) -> frozenset[str]:
    """Extract normalized exact URLs explicitly written by the human prompt."""
    urls: set[str] = set()
    for match in _URL_RE.findall(text or ""):
        cleaned = match.rstrip(".,;:!?。，；！？）")
        try:
            urls.add(normalize_exact_url(cleaned))
        except ValueError:
            continue
    return frozenset(urls)


_POLICY_STRICTNESS: dict[PolicyAction, int] = {
    "ALLOW": 0,
    "ASK": 1,
    "SHIELD_THEN_ASK": 2,
    "DENY": 3,
}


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
    """Single source of truth for risk decisions (strictest of Lethal Trifecta & risk matrix)."""
    # 1. Lethal Trifecta exfiltration guard (exact full URL only — NO origin matching).
    trifecta_action: PolicyAction = "ALLOW"
    if side_effect == "external_net" and (tainted or privileged_data_accessed):
        if target_url is None:
            trifecta_action = "ASK"
        else:
            try:
                norm = normalize_exact_url(target_url)
            except ValueError:
                trifecta_action = "DENY"
            else:
                if norm not in prompt_exact_urls:
                    trifecta_action = "ASK"

    # 2. Risk × Mode × Taint matrix.
    effective_tainted = tainted and taint_escalation_enabled
    if not effective_tainted:
        if effective_risk == "P2":
            matrix_action: PolicyAction = "ALLOW"
        elif effective_risk == "P1":
            matrix_action = "ASK" if mode == "plan" else "ALLOW"
        else:
            matrix_action = "DENY" if mode == "plan" else "ASK"
    else:
        if effective_risk == "P2":
            matrix_action = "ALLOW"
        elif effective_risk == "P1":
            matrix_action = "DENY" if mode == "plan" else "ASK"
        else:
            matrix_action = "DENY" if mode == "plan" else "SHIELD_THEN_ASK"

    return (
        trifecta_action
        if _POLICY_STRICTNESS[trifecta_action] >= _POLICY_STRICTNESS[matrix_action]
        else matrix_action
    )


class TaintEngine:
    """Persists taint provenance and the session-independent file taint ledger."""

    def __init__(self, storage: StorageEngine) -> None:
        self.storage = storage

    async def record_provenance(
        self,
        *,
        run_id: str,
        session_id: str | None = None,
        source_type: TaintSourceType,
        source_uri: str,
        producer_worker_id: str,
        content: str,
    ) -> str:
        taint_id = f"t_{uuid.uuid4().hex[:12]}"
        digest = sha256_text(content)
        now = time.time()
        safe_uri = self.storage.sanitize_text(source_uri, max_bytes=1024)
        collected: list = []

        def _insert(conn: sqlite3.Connection) -> str:
            conn.execute(
                "INSERT INTO taint_provenance "
                "(id, run_id, source_type, source_uri, producer_worker_id, content_sha256, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (taint_id, run_id, source_type, safe_uri, producer_worker_id, digest, now),
            )
            collected.extend(
                self.storage._insert_events_in_tx(
                    conn,
                    [
                        (
                            run_id,
                            producer_worker_id,
                            "taint.created",
                            {
                                "taint_id": taint_id,
                                "source_type": source_type,
                                "source_uri": safe_uri,
                                "content_sha256": digest,
                            },
                        )
                    ],
                    now=now,
                )
            )
            return taint_id

        tid = await self.storage.write_tx(_insert, event_collector=collected)
        if session_id:
            await self.persist_taint_state(
                run_id=run_id,
                session_id=session_id,
                worker_id=producer_worker_id,
                taint_ids={tid},
            )
        return tid

    async def persist_taint_state(
        self,
        *,
        run_id: str,
        session_id: str,
        worker_id: str,
        taint_ids: frozenset[str] | set[str],
        privileged_data_accessed: bool = False,
    ) -> None:
        if not taint_ids and not privileged_data_accessed:
            return
        new_ids = set(taint_ids)
        now = time.time()
        collected: list = []

        def _merge_update(conn: sqlite3.Connection, table: str, row_id: str) -> list[str]:
            row = conn.execute(
                f"SELECT taint_ids_json FROM {table} WHERE id=?", (row_id,)
            ).fetchone()
            if not row:
                return []
            existing = set(json.loads(row["taint_ids_json"]))
            merged = sorted(existing | new_ids)
            if table in ("runs", "sessions"):
                priv_col = 1 if privileged_data_accessed else 0
                conn.execute(
                    f"UPDATE {table} SET tainted=CASE WHEN ? THEN 1 ELSE tainted END, "
                    f"taint_ids_json=?, "
                    f"privileged_data_accessed=CASE WHEN ?=1 THEN 1 ELSE privileged_data_accessed END "
                    f"WHERE id=?",
                    (bool(merged), json.dumps(merged), priv_col, row_id),
                )
            else:
                conn.execute(
                    f"UPDATE {table} SET tainted=CASE WHEN ? THEN 1 ELSE tainted END, "
                    f"taint_ids_json=? WHERE id=?",
                    (bool(merged), json.dumps(merged), row_id),
                )
            return merged

        def _tx(conn: sqlite3.Connection) -> None:
            merged_run = _merge_update(conn, "runs", run_id)
            _merge_update(conn, "sessions", session_id)
            _merge_update(conn, "workers", worker_id)
            if new_ids:
                collected.extend(
                    self.storage._insert_events_in_tx(
                        conn,
                        [
                            (
                                run_id,
                                worker_id,
                                "taint.propagated",
                                {"taint_ids": sorted(new_ids), "run_taint_ids": merged_run},
                            )
                        ],
                        now=now,
                    )
                )

        await self.storage.write_tx(_tx, event_collector=collected)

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
                    (
                        rel_path,
                        content_sha256,
                        json.dumps(merged),
                        run_id,
                        now,
                        workspace_root_key,
                        rel_key,
                    ),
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

    async def lookup_artifact_taints(
        self, *, workspace_root_key: str, rel_path: str
    ) -> frozenset[str]:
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
