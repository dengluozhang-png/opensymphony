"""Atomic CAS Approval FSM with pre-registered waiters, expiry guards, and strict run_scope."""

from __future__ import annotations

import asyncio
import json
import posixpath
import sqlite3
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Literal

from ..models import (
    ApprovalDecision,
    ApprovalStatus,
    Principal,
    RiskLevel,
    canonical_json,
    normalize_key,
    sha256_text,
)
from ..storage.db import StorageEngine
from .manifest import ToolRegistry


class ApprovalError(Exception):
    def __init__(self, message: str, status_code: int = 409) -> None:
        super().__init__(message)
        self.status_code = status_code


def compute_action_digest(
    *,
    run_id: str,
    worker_id: str,
    tool_name: str,
    normalized_params: dict[str, Any],
    workspace_root: str,
    effective_risk: RiskLevel,
    taint_ids: frozenset[str] | set[str] | list[str],
    base_file_sha256: str,
) -> str:
    payload = {
        "run_id": run_id,
        "worker_id": worker_id,
        "tool_name": tool_name,
        "normalized_params": normalized_params,
        "workspace_root": workspace_root,
        "effective_risk": effective_risk,
        "taint_ids": sorted(set(taint_ids)),
        "base_file_sha256": base_file_sha256,
    }
    return sha256_text(canonical_json(payload))


def validate_scope_paths(scope_paths: list[str] | None) -> list[str]:
    if not scope_paths:
        raise ApprovalError("allow_for_run_scope requires non-empty explicit scope_paths", 400)
    normalized: list[str] = []
    for raw in scope_paths:
        if not isinstance(raw, str):
            raise ApprovalError("scope_paths entries must be strings", 400)
        s = raw.strip().replace("\\", "/")
        if not s:
            raise ApprovalError("Empty entry in scope_paths is forbidden", 400)
        if any(ch in s for ch in ("*", "?", "[", "]")):
            raise ApprovalError(f"Wildcards are forbidden in scope_paths: {raw!r}", 400)
        if s.startswith("/") or (len(s) >= 2 and s[1] == ":"):
            raise ApprovalError(f"Absolute paths are forbidden in scope_paths: {raw!r}", 400)
        parts = [p for p in s.split("/") if p != ""]
        if not parts or any(p == ".." for p in parts):
            raise ApprovalError(f"Invalid or traversing entry in scope_paths: {raw!r}", 400)
        norm = posixpath.normpath(s)
        if norm in ("", ".", "./") or norm == ".." or norm.startswith("../"):
            raise ApprovalError(f"Broad root/parent scope is forbidden: {raw!r}", 400)
        if s.endswith("/") and not norm.endswith("/"):
            norm += "/"
        normalized.append(normalize_key(norm))
    return normalized


def path_matches_scope(rel_posix: str, scope_keys: list[str]) -> bool:
    rel_key = normalize_key(rel_posix).lstrip("/")
    for scope in scope_keys:
        if scope.endswith("/"):
            if rel_key.startswith(scope):
                return True
        elif rel_key == scope:
            return True
    return False


@dataclass(frozen=True)
class ApprovalResolution:
    approval_id: str
    status: ApprovalStatus
    scope_paths: tuple[str, ...] = ()
    shield_verdict: str = ""
    decided_by: str = ""


EscalateCallback = Callable[[str, str, dict[str, Any]], Awaitable[None]]


class ApprovalManager:
    """SQLite-backed atomic CAS Approval FSM with deadlock-free waiter registration."""

    def __init__(
        self,
        storage: StorageEngine,
        ttl_seconds: int = 300,
        *,
        registry: ToolRegistry | None = None,
        on_escalate: EscalateCallback | None = None,
    ) -> None:
        self.storage = storage
        self.ttl_seconds = ttl_seconds
        self._registry = registry
        self._on_escalate = on_escalate
        self._waiters: dict[str, asyncio.Future[ApprovalResolution]] = {}
        self._lock = asyncio.Lock()
        self._run_scopes: dict[str, list[str]] = {}

    def set_registry(self, registry: ToolRegistry) -> None:
        self._registry = registry

    def set_on_escalate(self, cb: EscalateCallback | None) -> None:
        self._on_escalate = cb

    async def revoke_run_scopes(self, run_id: str) -> None:
        async with self._lock:
            self._run_scopes.pop(run_id, None)

    async def has_run_scope_for_path(self, run_id: str, rel_posix: str) -> bool:
        async with self._lock:
            scopes = self._run_scopes.get(run_id)
            if not scopes:
                return False
            return path_matches_scope(rel_posix, scopes)

    async def create_request(
        self,
        *,
        run_id: str,
        worker_id: str,
        tool_name: str,
        action_digest: str,
        base_file_sha256: str,
        effective_risk: RiskLevel,
        taint_ids: frozenset[str],
        diff_preview: str,
        require_shield_approve: bool,
    ) -> tuple[str, ApprovalStatus, asyncio.Future[ApprovalResolution]]:
        approval_id = f"apr_{uuid.uuid4().hex[:12]}"
        status: ApprovalStatus = "shield_running" if require_shield_approve else "pending"
        now = time.time()
        expires_at = now + self.ttl_seconds
        sanitized_diff = self.storage.sanitize_text(diff_preview)
        taints_json = json.dumps(sorted(taint_ids))

        # Register waiter BEFORE committing to DB so concurrent decide()/cancel() can never race past it.
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[ApprovalResolution] = loop.create_future()
        async with self._lock:
            self._waiters[approval_id] = fut

        collected: list = []

        def _insert_tx(conn: sqlite3.Connection) -> None:
            conn.execute(
                "INSERT INTO approvals "
                "(id, run_id, worker_id, tool_name, action_digest, base_file_sha256, risk_level, "
                "tainted, taint_ids_json, diff_preview, require_shield_approve, status, "
                "created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    approval_id,
                    run_id,
                    worker_id,
                    tool_name,
                    action_digest,
                    base_file_sha256,
                    effective_risk,
                    int(bool(taint_ids)),
                    taints_json,
                    sanitized_diff,
                    int(require_shield_approve),
                    status,
                    now,
                    expires_at,
                ),
            )
            conn.execute("UPDATE workers SET status='waiting_approval' WHERE id=?", (worker_id,))
            collected.extend(
                self.storage._insert_events_in_tx(
                    conn,
                    [
                        (
                            run_id,
                            worker_id,
                            "approval.required",
                            {
                                "approval_id": approval_id,
                                "tool_name": tool_name,
                                "action_digest": action_digest,
                                "risk_level": effective_risk,
                                "tainted": bool(taint_ids),
                                "taint_ids": sorted(taint_ids),
                                "diff_preview": sanitized_diff,
                                "require_shield_approve": require_shield_approve,
                                "status": status,
                                "expires_at": expires_at,
                            },
                        )
                    ],
                    now=now,
                )
            )

        try:
            await self.storage.write_tx(_insert_tx, event_collector=collected)
        except Exception:
            async with self._lock:
                self._waiters.pop(approval_id, None)
            raise

        return approval_id, status, fut

    async def expire_approval(self, approval_id: str) -> None:
        now = time.time()

        def _exp(conn: sqlite3.Connection) -> bool:
            row = conn.execute(
                "SELECT worker_id FROM approvals WHERE id=?", (approval_id,)
            ).fetchone()
            cur = conn.execute(
                "UPDATE approvals SET status='expired', decided_at=? "
                "WHERE id=? AND status IN ('pending', 'shield_running', 'shield_reviewed')",
                (now, approval_id),
            )
            if cur.rowcount == 1 and row:
                conn.execute(
                    "UPDATE workers SET status='running' WHERE id=? AND status='waiting_approval'",
                    (row["worker_id"],),
                )
            return cur.rowcount == 1

        await self.storage.write_tx(_exp)
        await self._resolve_waiter(ApprovalResolution(approval_id=approval_id, status="expired"))

    async def record_shield_result(
        self,
        *,
        approval_id: str,
        shield_worker_id: str,
        verdict: Literal["approve", "block"],
        findings: list[dict[str, Any]],
    ) -> ApprovalStatus:
        """Complete a ``shield_running`` review, refusing to revive expired approvals."""
        now = time.time()
        new_expires = now + self.ttl_seconds
        findings_json = self.storage.sanitize_json(findings)
        collected: list = []

        def _update(conn: sqlite3.Connection) -> tuple[str, str, ApprovalStatus]:
            row = conn.execute(
                "SELECT run_id, worker_id, status, require_shield_approve, expires_at "
                "FROM approvals WHERE id=?",
                (approval_id,),
            ).fetchone()
            if not row:
                raise ApprovalError(f"Approval {approval_id!r} not found", 404)
            if row["status"] != "shield_running":
                raise ApprovalError(
                    f"Approval {approval_id!r} is in status {row['status']!r}, expected 'shield_running'",
                    409,
                )
            if row["expires_at"] <= now:
                conn.execute(
                    "UPDATE approvals SET status='expired', decided_at=? "
                    "WHERE id=? AND status='shield_running'",
                    (now, approval_id),
                )
                conn.execute(
                    "UPDATE workers SET status='running' WHERE id=? AND status='waiting_approval'",
                    (row["worker_id"],),
                )
                return row["run_id"], row["worker_id"], "expired"

            require_approve = bool(row["require_shield_approve"])
            if require_approve and verdict != "approve":
                next_status: ApprovalStatus = "denied"
                conn.execute(
                    "UPDATE approvals SET status='denied', shield_worker_id=?, shield_verdict=?, "
                    "shield_findings_json=?, decided_by='shield', decision_note='shield_blocked', "
                    "decided_at=? WHERE id=? AND status='shield_running' AND expires_at > ?",
                    (shield_worker_id, verdict, findings_json, now, approval_id, now),
                )
                conn.execute(
                    "UPDATE workers SET status='running' WHERE id=? AND status='waiting_approval'",
                    (row["worker_id"],),
                )
            else:
                next_status = "shield_reviewed"
                conn.execute(
                    "UPDATE approvals SET status='shield_reviewed', shield_worker_id=?, "
                    "shield_verdict=?, shield_findings_json=?, expires_at=? "
                    "WHERE id=? AND status='shield_running' AND expires_at > ?",
                    (shield_worker_id, verdict, findings_json, new_expires, approval_id, now),
                )
            collected.extend(
                self.storage._insert_events_in_tx(
                    conn,
                    [
                        (
                            row["run_id"],
                            row["worker_id"],
                            "judge.verdict",
                            {
                                "approval_id": approval_id,
                                "judge_role": "shield",
                                "verdict": verdict,
                                "findings": findings,
                                "next_status": next_status,
                            },
                        )
                    ],
                    now=now,
                )
            )
            return row["run_id"], row["worker_id"], next_status

        _run_id, _worker_id, next_status = await self.storage.write_tx(
            _update, event_collector=collected
        )
        if next_status in ("denied", "expired"):
            await self._resolve_waiter(
                ApprovalResolution(
                    approval_id=approval_id,
                    status=next_status,
                    shield_verdict=verdict,
                    decided_by="shield" if next_status == "denied" else "",
                )
            )
        return next_status

    async def decide(
        self,
        *,
        approval_id: str,
        decision: ApprovalDecision,
        action_digest: str,
        principal: Principal,
        scope_paths: list[str] | None = None,
        note: str = "",
        tool_side_effect: str | None = None,
    ) -> ApprovalResolution:
        """Execute an atomic SQL CAS transition for human approval decisions."""
        now = time.time()
        validated_scopes: list[str] = []
        if decision == "allow_for_run_scope":
            validated_scopes = validate_scope_paths(scope_paths)

        clean_note = self.storage.sanitize_text(note, max_bytes=1024)
        collected: list = []
        expired_hit = False
        escalate_payload: tuple[str, str, dict[str, Any]] | None = None

        def _cas(conn: sqlite3.Connection) -> tuple[str, str, ApprovalStatus, str]:
            nonlocal expired_hit, escalate_payload
            row = conn.execute(
                "SELECT run_id, worker_id, tool_name, action_digest, risk_level, diff_preview, "
                "require_shield_approve, shield_verdict, status, expires_at "
                "FROM approvals WHERE id=?",
                (approval_id,),
            ).fetchone()
            if not row:
                raise ApprovalError(f"Approval {approval_id!r} not found", 404)
            if row["action_digest"] != action_digest:
                raise ApprovalError("action_digest mismatch", 400)
            if row["status"] in ("allowed_once", "allowed_run_scope", "denied", "expired", "cancelled"):
                raise ApprovalError(f"Approval already finalized ({row['status']})", 409)
            shield_verdict = str(row["shield_verdict"] or "")
            if row["expires_at"] <= now:
                conn.execute(
                    "UPDATE approvals SET status='expired', decided_at=? "
                    "WHERE id=? AND status IN ('pending', 'shield_running', 'shield_reviewed')",
                    (now, approval_id),
                )
                conn.execute(
                    "UPDATE workers SET status='running' WHERE id=? AND status='waiting_approval'",
                    (row["worker_id"],),
                )
                expired_hit = True
                return row["run_id"], row["worker_id"], "expired", shield_verdict

            if decision == "escalate_to_shield":
                if row["status"] != "pending":
                    raise ApprovalError(
                        f"Cannot escalate approval from status {row['status']!r}", 409
                    )
                cur = conn.execute(
                    "UPDATE approvals SET status='shield_running' "
                    "WHERE id=? AND action_digest=? AND status='pending' AND expires_at > ?",
                    (approval_id, action_digest, now),
                )
                if cur.rowcount != 1:
                    raise ApprovalError("Approval state changed concurrently", 409)
                try:
                    params_obj = json.loads(row["diff_preview"])
                    if not isinstance(params_obj, dict):
                        params_obj = {"preview": row["diff_preview"]}
                except ValueError:
                    params_obj = {"preview": row["diff_preview"]}
                escalate_payload = (approval_id, action_digest, params_obj)
                next_status: ApprovalStatus = "shield_running"
            elif decision == "deny":
                cur = conn.execute(
                    "UPDATE approvals SET status='denied', decided_by=?, decision_note=?, decided_at=? "
                    "WHERE id=? AND action_digest=? "
                    "AND status IN ('pending', 'shield_running', 'shield_reviewed') AND expires_at > ?",
                    (principal.id, clean_note, now, approval_id, action_digest, now),
                )
                if cur.rowcount != 1:
                    raise ApprovalError("Approval state changed concurrently", 409)
                conn.execute(
                    "UPDATE workers SET status='running' WHERE id=? AND status='waiting_approval'",
                    (row["worker_id"],),
                )
                next_status = "denied"
            elif row["status"] == "shield_running":
                raise ApprovalError("Cannot approve while shield review is still running", 409)
            elif decision == "allow_once":
                cur = conn.execute(
                    "UPDATE approvals SET status='allowed_once', decided_by=?, decision_note=?, decided_at=? "
                    "WHERE id=? AND action_digest=? AND status IN ('pending', 'shield_reviewed') "
                    "AND (require_shield_approve = 0 OR shield_verdict = 'approve') "
                    "AND expires_at > ?",
                    (principal.id, clean_note, now, approval_id, action_digest, now),
                )
                if cur.rowcount != 1:
                    raise ApprovalError("Approval cannot be granted in current state", 409)
                conn.execute(
                    "UPDATE workers SET status='running' WHERE id=? AND status='waiting_approval'",
                    (row["worker_id"],),
                )
                next_status = "allowed_once"
            else:
                # Authoritatively resolve side_effect from ToolRegistry (never default to local_write).
                effective_side_effect = tool_side_effect
                if self._registry is not None:
                    manifest = self._registry.get_manifest(row["tool_name"])
                    effective_side_effect = manifest.side_effect if manifest else None
                if effective_side_effect != "local_write":
                    raise ApprovalError(
                        "allow_for_run_scope applies only to verified local_write tools", 403
                    )
                if row["risk_level"] != "P1" or row["require_shield_approve"] != 0:
                    raise ApprovalError(
                        "allow_for_run_scope is permitted only for P1 local_write without shield requirement",
                        403,
                    )
                cur = conn.execute(
                    "UPDATE approvals SET status='allowed_run_scope', scope_paths_json=?, decided_by=?, "
                    "decision_note=?, decided_at=? "
                    "WHERE id=? AND action_digest=? AND status IN ('pending', 'shield_reviewed') "
                    "AND tool_name != 'web_fetch' "
                    "AND risk_level = 'P1' AND require_shield_approve = 0 AND expires_at > ?",
                    (
                        json.dumps(validated_scopes),
                        principal.id,
                        clean_note,
                        now,
                        approval_id,
                        action_digest,
                        now,
                    ),
                )
                if cur.rowcount != 1:
                    raise ApprovalError("Approval state changed concurrently", 409)
                conn.execute(
                    "UPDATE workers SET status='running' WHERE id=? AND status='waiting_approval'",
                    (row["worker_id"],),
                )
                next_status = "allowed_run_scope"

            collected.extend(
                self.storage._insert_events_in_tx(
                    conn,
                    [
                        (
                            row["run_id"],
                            row["worker_id"],
                            "approval.resolved",
                            {
                                "approval_id": approval_id,
                                "status": next_status,
                                "decided_by": principal.id,
                                "scope_paths": validated_scopes,
                            },
                        )
                    ],
                    now=now,
                )
            )
            return row["run_id"], row["worker_id"], next_status, shield_verdict

        run_id, _worker_id, next_status, shield_verdict = await self.storage.write_tx(
            _cas, event_collector=collected
        )

        if expired_hit:
            await self._resolve_waiter(
                ApprovalResolution(
                    approval_id=approval_id, status="expired", shield_verdict=shield_verdict
                )
            )
            raise ApprovalError("Approval expired", 410)

        if next_status == "allowed_run_scope":
            async with self._lock:
                existing = self._run_scopes.setdefault(run_id, [])
                for sk in validated_scopes:
                    if sk not in existing:
                        existing.append(sk)

        res = ApprovalResolution(
            approval_id=approval_id,
            status=next_status,
            scope_paths=tuple(validated_scopes),
            shield_verdict=shield_verdict,
            decided_by=principal.id,
        )
        if next_status in ("allowed_once", "allowed_run_scope", "denied"):
            await self._resolve_waiter(res)
        elif next_status == "shield_running" and escalate_payload and self._on_escalate:
            aid, digest, params_obj = escalate_payload
            await self._on_escalate(aid, digest, params_obj)
        return res

    async def cancel_for_run(self, run_id: str) -> int:
        now = time.time()
        await self.revoke_run_scopes(run_id)

        def _cancel(conn: sqlite3.Connection) -> list[str]:
            rows = conn.execute(
                "SELECT id FROM approvals WHERE run_id=? "
                "AND status IN ('pending', 'shield_running', 'shield_reviewed')",
                (run_id,),
            ).fetchall()
            ids = [r["id"] for r in rows]
            if ids:
                conn.execute(
                    "UPDATE approvals SET status='cancelled', decision_note='run_cancelled', decided_at=? "
                    "WHERE run_id=? AND status IN ('pending', 'shield_running', 'shield_reviewed')",
                    (now, run_id),
                )
            return ids

        cancelled_ids = await self.storage.write_tx(_cancel)
        for aid in cancelled_ids:
            await self._resolve_waiter(ApprovalResolution(approval_id=aid, status="cancelled"))
        return len(cancelled_ids)

    async def list_pending(
        self, *, session_id: str | None = None, run_id: str | None = None
    ) -> list[dict[str, Any]]:
        def _query(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            clauses = ["a.status IN ('pending', 'shield_running', 'shield_reviewed')"]
            params: list[Any] = []
            if run_id:
                clauses.append("a.run_id = ?")
                params.append(run_id)
            if session_id:
                clauses.append("r.session_id = ?")
                params.append(session_id)
            where = " AND ".join(clauses)
            rows = conn.execute(
                f"SELECT a.*, s.workspace_root FROM approvals a "
                f"JOIN runs r ON r.id = a.run_id "
                f"JOIN sessions s ON s.id = r.session_id "
                f"WHERE {where} ORDER BY a.created_at ASC",
                params,
            ).fetchall()
            return [dict(r) for r in rows]

        return await self.storage.read(_query)

    async def _resolve_waiter(self, resolution: ApprovalResolution) -> None:
        async with self._lock:
            fut = self._waiters.pop(resolution.approval_id, None)
        if fut is not None and not fut.done():
            fut.set_result(resolution)


__all__ = [
    "ApprovalError",
    "ApprovalManager",
    "ApprovalResolution",
    "EscalateCallback",
    "compute_action_digest",
    "path_matches_scope",
    "validate_scope_paths",
]
