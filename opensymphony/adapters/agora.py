"""Optional lazy adapter connecting ``opensymphony`` to ``agora-governance``.

Install extra: ``pip install opensymphony[agora]``

Security invariants:
- Local SHA-256 hash chains in ``agora-governance`` are **tamper-evident**
  (detect corruption/partial tampering), NOT tamper-proof against same-UID rewrites.
- ``opensymphony`` retains authoritative SQLite WAL state for runs, taints,
  budgets, approvals, and precedent evaluation.
- Replacement writes append the new entry **before** overruling prior active entries
  so a failed write can never drop an active mirrored ``DENY``.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


class AgoraPrecedentBackend:
    """Async ``PrecedentBackend`` adapter backed by ``agora_governance.audit.PrecedentStore``."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        redact_fn: Callable[[str], str] | None = None,
    ) -> None:
        try:
            from agora_governance.audit import Precedent, PrecedentStore
            from agora_governance.core import OperationClassifier
        except ImportError as exc:
            raise ImportError(
                "agora-governance is required for AgoraPrecedentBackend; "
                "install with: pip install opensymphony[agora]"
            ) from exc

        self._precedent_cls = Precedent
        self._store = PrecedentStore(str(db_path))
        self._classifier = OperationClassifier()
        self._redact_fn = redact_fn
        self._lock = asyncio.Lock()
        # Maps opensymphony precedent id -> ALL active (non-overruled) agora decision_ids
        # so reloads after crashes and replacements revoke every stale duplicate cleanly.
        self._active_ids: dict[str, list[str]] = {}
        self._seq = 0
        for p in self._store.precedents:
            if not p.overruled and p.task_id:
                self._active_ids.setdefault(p.task_id, []).append(p.decision_id)

    @property
    def load_error(self) -> str | None:
        return self._store.load_error

    def _redact(self, text: str) -> str:
        return self._redact_fn(text) if self._redact_fn is not None else text

    def _next_decision_id(self, base_id: str) -> str:
        self._seq += 1
        return f"{base_id}:{time.time_ns()}:{self._seq}"

    async def record_precedent(self, record: dict[str, Any]) -> str:
        """Append a mirrored precedent record to the tamper-evident SHA-256 chain."""
        base_id = str(record["id"])
        approved = bool(record["approved"])
        tool_name = self._redact(str(record["tool_name"]))
        path_scope = self._redact(str(record.get("path_scope", "")))
        workspace_root = self._redact(str(record.get("workspace_root", "")))
        max_risk = str(record.get("max_risk_level", "P1"))
        source = str(record.get("source", "human_approved"))
        reasoning = self._redact(str(record.get("reasoning", "")))
        review_status = "human_approved" if source == "human_approved" else "executed"

        def _write() -> str:
            if self._store.load_error is not None:
                raise RuntimeError(
                    f"Refusing to mirror to corrupted precedent chain: {self._store.load_error}"
                )
            prev_ids = list(self._active_ids.get(base_id, ()))
            decision_id = self._next_decision_id(base_id)
            ts = datetime.now(UTC).isoformat()
            prec = self._precedent_cls(
                decision_id=decision_id,
                timestamp=ts,
                task_id=base_id,
                description=f"{tool_name} {path_scope} [{max_risk}] ws={workspace_root}",
                approved=approved,
                stage="opensymphony_mirror",
                reasoning=reasoning,
                precedent=True,
                precedent_weight=1.0,
                tags=[source, max_risk, "allow" if approved else "deny"],
                category=tool_name,
                review_status=review_status,
                source=source,
            )
            # Append new entry FIRST so a failed write never overrules an active DENY.
            entry_hash = self._store.add(prec)
            self._active_ids[base_id] = [decision_id]
            for prev_id in prev_ids:
                self._store.overrule(prev_id, reason="replaced by updated precedent")
            return entry_hash

        async with self._lock:
            return await asyncio.to_thread(_write)

    async def record_revocation(
        self, precedent_id: str, *, principal_id: str, reason: str = ""
    ) -> bool:
        """Append overrule events for all active mirrored entries matching ``precedent_id``."""

        def _revoke() -> bool:
            if self._store.load_error is not None:
                raise RuntimeError(
                    f"Refusing to revoke on corrupted precedent chain: {self._store.load_error}"
                )
            active_ids = list(self._active_ids.get(precedent_id, ()))
            if not active_ids:
                return False
            safe_reason = self._redact(reason.strip()) if reason else ""
            note = f"[{principal_id}] {safe_reason}" if safe_reason else f"[{principal_id}] revoked"
            any_revoked = False
            remaining = list(active_ids)
            try:
                for active_id in active_ids:
                    if self._store.overrule(active_id, reason=note):
                        any_revoked = True
                    remaining.remove(active_id)
            finally:
                if remaining:
                    self._active_ids[precedent_id] = remaining
                else:
                    self._active_ids.pop(precedent_id, None)
            return any_revoked

        async with self._lock:
            return await asyncio.to_thread(_revoke)

    async def verify_chain(self) -> tuple[bool, str | None]:
        """Verify the underlying append-only SHA-256 hash chain."""
        async with self._lock:
            return await asyncio.to_thread(self._store.verify_chain)

    def evaluate_structured(self, action: dict[str, Any]) -> dict[str, Any]:
        """Optional synchronous Layer 1 structured-tool check via ``agora_governance``."""
        risk = self._classifier.classify_structured(action)
        return {
            "level": risk.level.value,
            "default_action": risk.default_action,
            "policy_action": risk.policy_action,
            "matched_category": risk.matched_category,
            "requires_audit": risk.requires_audit,
            "reasoning": risk.reasoning,
        }


__all__ = ["AgoraPrecedentBackend"]
