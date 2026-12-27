"""Scoped, policy-only precedent matcher (DENY > ALLOW, never relaxes TAINTED/P0)."""

from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

from ..config import PolicyPrecedentConfig, normalize_precedent_scope
from ..models import RiskLevel, canonical_json, normalize_key, sha256_text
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
    - Strictly evaluates ``source='policy'`` precedents in M1 (``human_approved``
      and ``auto_observed`` are ignored).
    - ``DENY`` (``approved=0``) applies even on ``P0`` and ``TAINTED`` invocations
      and always overrides ``ALLOW``.
    - ``ALLOW`` never relaxes ``TAINTED``, ``P0``, ``external_net``, or path/net guards.
    """

    def __init__(self, storage: StorageEngine) -> None:
        self.storage = storage

    async def seed_policy_precedents(self, policies: list[PolicyPrecedentConfig]) -> None:
        if not policies:
            return
        now = time.time()

        def _seed(conn: sqlite3.Connection) -> None:
            for p in policies:
                ws_norm = normalize_key(str(Path(p.workspace_root).resolve())).rstrip("/")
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
        ws_key = normalize_key(workspace_root_key).rstrip("/")
        rel_key = normalize_key(rel_path).lstrip("/")

        def _query(conn: sqlite3.Connection) -> list[sqlite3.Row]:
            return conn.execute(
                "SELECT id, source, path_scope, max_risk_level, requires_clean, approved, reasoning "
                "FROM precedents "
                "WHERE source = 'policy' "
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


__all__ = ["PrecedentMatch", "PrecedentStore"]
