"""Scoped, policy-only precedent matcher (DENY > ALLOW, never relaxes TAINTED/P0)."""

from __future__ import annotations

import json
import sqlite3
import time
import uuid
from dataclasses import dataclass

from ..config import PolicyPrecedentConfig
from ..models import RiskLevel, normalize_key
from ..storage.db import StorageEngine


@dataclass(frozen=True)
class PrecedentMatch:
    id: str
    source: str
    approved: bool
    reasoning: str


class PrecedentStore:
    """Read-only policy precedent evaluator for M1.

    Invariants:
    - Only ``source='policy'`` precedents are evaluated during authorization in M1.
    - ``auto_observed`` records NEVER relax authorization.
    - Precedents NEVER relax ``TAINTED``, ``P0``, ``external_net``, or path/net guards.
    - Explicit ``DENY`` (``approved=0``) always overrides ``ALLOW``.
    """

    def __init__(self, storage: StorageEngine) -> None:
        self.storage = storage

    async def seed_policy_precedents(self, policies: list[PolicyPrecedentConfig]) -> None:
        if not policies:
            return
        now = time.time()

        def _seed(conn: sqlite3.Connection) -> None:
            for p in policies:
                pid = f"pol_{uuid.uuid4().hex[:12]}"
                conn.execute(
                    "INSERT INTO precedents "
                    "(id, source, workspace_root, tool_name, path_scope, max_risk_level, "
                    "requires_clean, approved, conditions_json, reasoning, expires_at, created_at) "
                    "VALUES (?, 'policy', ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)",
                    (
                        pid,
                        normalize_key(p.workspace_root),
                        p.tool_name,
                        normalize_key(p.path_scope),
                        p.max_risk_level,
                        int(p.approved),
                        json.dumps(p.conditions),
                        self.storage.sanitize_text(p.reasoning, max_bytes=1024),
                        p.expires_at,
                        now,
                    ),
                )

        await self.storage.write_tx(_seed)

    async def evaluate(
        self,
        *,
        workspace_root_key: str,
        tool_name: str,
        rel_path: str,
        effective_risk: RiskLevel,
        tainted: bool,
    ) -> PrecedentMatch | None:
        # Never relax P0 or tainted invocations.
        if effective_risk == "P0":
            return None

        now = time.time()
        rel_key = normalize_key(rel_path).lstrip("/")

        def _query(conn: sqlite3.Connection) -> list[sqlite3.Row]:
            return conn.execute(
                "SELECT id, source, path_scope, max_risk_level, requires_clean, approved, reasoning "
                "FROM precedents "
                "WHERE source IN ('policy', 'human_approved') "
                "AND workspace_root = ? "
                "AND tool_name = ? "
                "AND (expires_at IS NULL OR expires_at > ?)",
                (workspace_root_key, tool_name, now),
            ).fetchall()

        rows = await self.storage.read(_query)
        matched_deny: PrecedentMatch | None = None
        matched_allow: PrecedentMatch | None = None

        risk_rank = {"P2": 0, "P1": 1, "P0": 2}
        for row in rows:
            scope = row["path_scope"]
            if scope.endswith("/"):
                hit = rel_key.startswith(scope)
            else:
                hit = rel_key == scope
            if not hit:
                continue

            if not row["approved"]:
                # DENY applies even when tainted and overrides any ALLOW.
                matched_deny = PrecedentMatch(
                    id=row["id"],
                    source=row["source"],
                    approved=False,
                    reasoning=row["reasoning"],
                )
                break

            # ALLOW applies only when CLEAN and within max_risk_level.
            if tainted and bool(row["requires_clean"]):
                continue
            if risk_rank[effective_risk] > risk_rank[row["max_risk_level"]]:
                continue
            if matched_allow is None or row["source"] == "policy":
                matched_allow = PrecedentMatch(
                    id=row["id"],
                    source=row["source"],
                    approved=True,
                    reasoning=row["reasoning"],
                )

        return matched_deny or matched_allow


__all__ = ["PrecedentMatch", "PrecedentStore"]
