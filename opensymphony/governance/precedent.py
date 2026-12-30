"""Scoped policy + human_approved precedent store (DENY > ALLOW, never relaxes TAINTED/P0)."""

from __future__ import annotations

import json
import math
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from ..config import PolicyPrecedentConfig, normalize_precedent_scope
from ..models import Principal, RiskLevel, canonical_json, normalize_key, sha256_text
from ..storage.db import StorageEngine


class PrecedentError(Exception):
    """Structured error raised on invalid or forbidden precedent mutations."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class PrecedentMatch:
    id: str
    source: str
    approved: bool
    reasoning: str


@dataclass(frozen=True)
class PrecedentRecord:
    id: str
    source: str
    workspace_root: str
    tool_name: str
    path_scope: str
    max_risk_level: str
    requires_clean: bool
    approved: bool
    reasoning: str
    expires_at: float | None
    created_at: float

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "source": self.source,
            "workspace_root": self.workspace_root,
            "tool_name": self.tool_name,
            "path_scope": self.path_scope,
            "max_risk_level": self.max_risk_level,
            "requires_clean": self.requires_clean,
            "approved": self.approved,
            "reasoning": self.reasoning,
            "expires_at": self.expires_at,
            "created_at": self.created_at,
        }


def _normalize_ws_root(workspace_root: str) -> str:
    norm = normalize_key(str(Path(workspace_root).resolve()))
    stripped = norm.rstrip("/")
    return stripped if stripped else norm


def _row_to_record(row: sqlite3.Row) -> PrecedentRecord:
    return PrecedentRecord(
        id=str(row["id"]),
        source=str(row["source"]),
        workspace_root=str(row["workspace_root"]),
        tool_name=str(row["tool_name"]),
        path_scope=str(row["path_scope"]),
        max_risk_level=str(row["max_risk_level"]),
        requires_clean=bool(row["requires_clean"]),
        approved=bool(row["approved"]),
        reasoning=str(row["reasoning"]),
        expires_at=float(row["expires_at"]) if row["expires_at"] is not None else None,
        created_at=float(row["created_at"]),
    )


class PrecedentStore:
    """Scoped precedent store supporting ``policy`` (read-only config) and ``human_approved``.

    Invariants:
    - Evaluates ``source IN ('policy', 'human_approved')`` only (``auto_observed`` is ignored).
    - ``DENY`` (``approved=0``) applies unconditionally (including ``P0`` and ``TAINTED``)
      and always overrides ``ALLOW``.
    - ``ALLOW`` (``approved=1``) always enforces ``requires_clean=1`` and never relaxes
      ``TAINTED``, ``P0``, ``external_net``, or path/net guards.
    - ``policy`` precedents are read-only at runtime (cannot be revoked via API).
    """

    def __init__(self, storage: StorageEngine) -> None:
        self.storage = storage

    async def seed_policy_precedents(self, policies: list[PolicyPrecedentConfig]) -> None:
        if not policies:
            return
        now = time.time()

        def _seed(conn: sqlite3.Connection) -> None:
            for p in policies:
                ws_norm = _normalize_ws_root(p.workspace_root)
                scope_norm = normalize_precedent_scope(p.path_scope)
                pid = (
                    "pol_"
                    + sha256_text(
                        canonical_json(
                            {
                                "workspace_root": ws_norm,
                                "tool_name": p.tool_name,
                                "path_scope": scope_norm,
                                "max_risk_level": p.max_risk_level,
                                "approved": bool(p.approved),
                            }
                        )
                    )[:16]
                )
                conn.execute(
                    "INSERT OR REPLACE INTO precedents "
                    "(id, source, workspace_root, tool_name, path_scope, max_risk_level, "
                    "requires_clean, approved, conditions_json, reasoning, expires_at, created_at) "
                    "VALUES (?, 'policy', ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)",
                    (
                        pid,
                        ws_norm,
                        p.tool_name,
                        scope_norm,
                        p.max_risk_level,
                        int(p.approved),
                        json.dumps(p.conditions),
                        self.storage.sanitize_text(p.reasoning, max_bytes=1024),
                        p.expires_at,
                        now,
                    ),
                )

        await self.storage.write_tx(_seed)

    async def create_human_precedent(
        self,
        *,
        workspace_root: str,
        tool_name: str,
        path_scope: str,
        max_risk_level: Literal["P1", "P2"],
        approved: bool,
        principal: Principal,
        reasoning: str = "",
        expires_at: float | None = None,
        tool_side_effect: str | None = None,
    ) -> PrecedentRecord:
        if max_risk_level not in ("P1", "P2"):
            raise PrecedentError("max_risk_level must be 'P1' or 'P2' (P0 cannot be waived)", 400)
        if approved and (
            tool_name == "web_fetch"
            or tool_side_effect is None
            or tool_side_effect == "external_net"
        ):
            raise PrecedentError(
                "ALLOW precedents require an explicit non-external_net tool_side_effect "
                "and are forbidden for web_fetch",
                400,
            )
        try:
            scope_norm = normalize_precedent_scope(path_scope)
        except ValueError as exc:
            raise PrecedentError(str(exc), 400) from exc

        now = time.time()
        if expires_at is not None and (not math.isfinite(expires_at) or expires_at <= now):
            raise PrecedentError("expires_at must be a finite future timestamp", 400)

        ws_norm = _normalize_ws_root(workspace_root)
        pid = (
            "hum_"
            + sha256_text(
                canonical_json(
                    {
                        "workspace_root": ws_norm,
                        "tool_name": tool_name,
                        "path_scope": scope_norm,
                        "max_risk_level": max_risk_level,
                        "approved": bool(approved),
                    }
                )
            )[:16]
        )
        prefix = f"[{principal.id}]"
        raw_reason = f"{prefix} {reasoning.strip()}" if reasoning.strip() else prefix
        safe_reason = self.storage.sanitize_text(raw_reason, max_bytes=1024)
        def _insert(conn: sqlite3.Connection) -> tuple[str, PrecedentRecord | None]:
            existing = conn.execute(
                "SELECT source, reasoning FROM precedents WHERE id=?", (pid,)
            ).fetchone()
            action = "created"
            if existing is not None:
                if existing["source"] != "human_approved":
                    return "forbidden_source", None
                existing_reason = str(existing["reasoning"] or "")
                if not (
                    existing_reason == prefix or existing_reason.startswith(f"{prefix} ")
                ):
                    return "conflict", None
                action = "updated"

            conn.execute(
                "INSERT OR REPLACE INTO precedents "
                "(id, source, workspace_root, tool_name, path_scope, max_risk_level, "
                "requires_clean, approved, conditions_json, reasoning, expires_at, created_at) "
                "VALUES (?, 'human_approved', ?, ?, ?, ?, 1, ?, '[]', ?, ?, ?)",
                (
                    pid,
                    ws_norm,
                    tool_name,
                    scope_norm,
                    max_risk_level,
                    int(bool(approved)),
                    safe_reason,
                    expires_at,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT id, source, workspace_root, tool_name, path_scope, max_risk_level, "
                "requires_clean, approved, reasoning, expires_at, created_at "
                "FROM precedents WHERE id=?",
                (pid,),
            ).fetchone()
            assert row is not None
            rec = _row_to_record(row)
            audit_payload = self.storage.redactor.sanitize_value(
                {
                    "workspace_root": rec.workspace_root,
                    "tool_name": rec.tool_name,
                    "path_scope": rec.path_scope,
                    "max_risk_level": rec.max_risk_level,
                    "approved": rec.approved,
                    "expires_at": rec.expires_at,
                    "reasoning": rec.reasoning,
                }
            )
            conn.execute(
                "INSERT INTO precedent_audit_log "
                "(precedent_id, action, principal_id, payload_json, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (rec.id, action, principal.id, canonical_json(audit_payload), now),
            )
            return "ok", rec

        status, record = await self.storage.write_tx(_insert)
        if status == "forbidden_source":
            raise PrecedentError("Cannot overwrite a non-human_approved precedent", 403)
        if status == "conflict":
            raise PrecedentError(
                f"Precedent {pid!r} already exists and was created by a different principal; "
                "revoke it first before replacing",
                409,
            )
        assert record is not None
        return record

    async def list_precedents(
        self,
        *,
        workspace_root: str | None = None,
        source: str | None = None,
        include_expired: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> list[PrecedentRecord]:
        now = time.time()
        clauses: list[str] = []
        params: list[object] = []
        if workspace_root:
            ws_norm = _normalize_ws_root(workspace_root)
            clauses.append("workspace_root = ?")
            params.append(ws_norm)
        if source:
            clauses.append("source = ?")
            params.append(source)
        if not include_expired:
            clauses.append("(expires_at IS NULL OR expires_at > ?)")
            params.append(now)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.extend([limit, offset])

        def _query(conn: sqlite3.Connection) -> list[sqlite3.Row]:
            return conn.execute(
                "SELECT id, source, workspace_root, tool_name, path_scope, max_risk_level, "
                "requires_clean, approved, reasoning, expires_at, created_at "
                f"FROM precedents {where_sql} ORDER BY created_at DESC, id ASC LIMIT ? OFFSET ?",
                tuple(params),
            ).fetchall()

        rows = await self.storage.read(_query)
        return [_row_to_record(r) for r in rows]

    async def revoke_precedent(
        self, precedent_id: str, *, principal: Principal | None = None
    ) -> None:
        """Revoke a ``human_approved`` precedent and append to ``precedent_audit_log``."""
        now = time.time()
        actor_id = principal.id if principal is not None else "unknown"

        def _delete(conn: sqlite3.Connection) -> tuple[str, str]:
            row = conn.execute(
                "SELECT id, source, workspace_root, tool_name, path_scope, "
                "max_risk_level, approved FROM precedents WHERE id=?",
                (precedent_id,),
            ).fetchone()
            if row is None:
                return "not_found", ""
            src = str(row["source"])
            if src != "human_approved":
                return "forbidden", src
            conn.execute(
                "DELETE FROM precedents WHERE id=? AND source='human_approved'",
                (precedent_id,),
            )
            audit_payload = self.storage.redactor.sanitize_value(
                {
                    "workspace_root": str(row["workspace_root"]),
                    "tool_name": str(row["tool_name"]),
                    "path_scope": str(row["path_scope"]),
                    "max_risk_level": str(row["max_risk_level"]),
                    "approved": bool(row["approved"]),
                }
            )
            conn.execute(
                "INSERT INTO precedent_audit_log "
                "(precedent_id, action, principal_id, payload_json, created_at) "
                "VALUES (?, 'revoked', ?, ?, ?)",
                (precedent_id, actor_id, canonical_json(audit_payload), now),
            )
            return "deleted", src

        outcome, src = await self.storage.write_tx(_delete)
        if outcome == "not_found":
            raise PrecedentError(f"Precedent not found: {precedent_id!r}", 404)
        if outcome == "forbidden":
            raise PrecedentError(
                f"Cannot revoke {src!r} precedent via API; only human_approved rows are mutable",
                403,
            )

    async def evaluate(
        self,
        *,
        workspace_root_key: str,
        tool_name: str,
        rel_path: str,
        effective_risk: RiskLevel,
        tainted: bool,
    ) -> PrecedentMatch | None:
        now = time.time()
        raw_ws = normalize_key(workspace_root_key)
        ws_key = raw_ws.rstrip("/") or raw_ws
        rel_key = normalize_key(rel_path).lstrip("/")

        def _query(conn: sqlite3.Connection) -> list[sqlite3.Row]:
            return conn.execute(
                "SELECT id, source, path_scope, max_risk_level, requires_clean, approved, reasoning "
                "FROM precedents "
                "WHERE source IN ('policy', 'human_approved') "
                "AND workspace_root = ? "
                "AND tool_name = ? "
                "AND (expires_at IS NULL OR expires_at > ?)",
                (ws_key, tool_name, now),
            ).fetchall()

        rows = await self.storage.read(_query)
        matched_deny: PrecedentMatch | None = None
        matched_allow: PrecedentMatch | None = None

        risk_rank = {"P2": 0, "P1": 1, "P0": 2}
        for row in rows:
            scope = row["path_scope"]
            hit = rel_key.startswith(scope) if scope.endswith("/") else rel_key == scope
            if not hit:
                continue

            if not row["approved"]:
                # DENY applies unconditionally (including P0 and TAINTED) and overrides ALLOW.
                matched_deny = PrecedentMatch(
                    id=row["id"],
                    source=row["source"],
                    approved=False,
                    reasoning=row["reasoning"],
                )
                break

            # ALLOW never applies to P0 or TAINTED.
            if effective_risk == "P0" or (tainted and bool(row["requires_clean"])):
                continue
            if risk_rank[effective_risk] > risk_rank[row["max_risk_level"]]:
                continue
            if matched_allow is None:
                matched_allow = PrecedentMatch(
                    id=row["id"],
                    source=row["source"],
                    approved=True,
                    reasoning=row["reasoning"],
                )

        return matched_deny or matched_allow


__all__ = ["PrecedentError", "PrecedentMatch", "PrecedentRecord", "PrecedentStore"]
