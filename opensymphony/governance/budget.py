"""Atomic reserve/rollback budget and sliding-window rate limiter."""

from __future__ import annotations

import asyncio
import time
from collections import deque
from dataclasses import dataclass, field

from ..config import GovernanceConfig
from ..models import SideEffect


@dataclass
class BudgetReservation:
    run_id: str
    session_id: str
    tool_name: str
    side_effect: SideEffect
    ts: float
    released: bool = False


@dataclass
class _RunCounters:
    tool_calls: int = 0
    write_ops: int = 0
    external_calls: int = 0
    tokens: int = 0
    per_tool: dict[str, int] = field(default_factory=dict)


@dataclass
class _SessionWindow:
    write_timestamps: deque[float] = field(default_factory=deque)
    token_events: deque[tuple[float, int]] = field(default_factory=deque)
    tool_timestamps: dict[str, deque[float]] = field(default_factory=dict)


class BudgetTracker:
    """Enforces Run, Session, per-tool, and sliding-window budgets atomically."""

    def __init__(self, config: GovernanceConfig) -> None:
        self._cfg = config
        self._lock = asyncio.Lock()
        self._runs: dict[str, _RunCounters] = {}
        self._sessions: dict[str, _SessionWindow] = {}

    def _prune(self, window: _SessionWindow, now: float) -> None:
        hour_ago = now - 3600.0
        while window.write_timestamps and window.write_timestamps[0] < hour_ago:
            window.write_timestamps.popleft()
        while window.token_events and window.token_events[0][0] < hour_ago:
            window.token_events.popleft()
        rate_cutoff = now - float(self._cfg.rate_limit_window_seconds)
        for dq in window.tool_timestamps.values():
            while dq and dq[0] < rate_cutoff:
                dq.popleft()

    async def reserve_tool(
        self,
        *,
        run_id: str,
        session_id: str,
        tool_name: str,
        side_effect: SideEffect,
        max_calls_per_run: int,
    ) -> tuple[bool, str, BudgetReservation | None]:
        async with self._lock:
            now = time.monotonic()
            rc = self._runs.setdefault(run_id, _RunCounters())
            sw = self._sessions.setdefault(session_id, _SessionWindow())
            self._prune(sw, now)

            if rc.tool_calls >= self._cfg.run_budgets.max_tool_calls:
                return False, "run max_tool_calls exceeded", None
            if rc.per_tool.get(tool_name, 0) >= max_calls_per_run:
                return (
                    False,
                    f"tool {tool_name!r} max_calls_per_run ({max_calls_per_run}) exceeded",
                    None,
                )

            dq = sw.tool_timestamps.setdefault(tool_name, deque())
            if len(dq) >= self._cfg.max_same_tool_calls_per_window:
                return False, f"rate limit exceeded for tool {tool_name!r}", None

            if side_effect == "local_write":
                if rc.write_ops >= self._cfg.run_budgets.max_write_ops:
                    return False, "run max_write_ops exceeded", None
                if len(sw.write_timestamps) >= self._cfg.session_budgets.max_write_ops_per_hour:
                    return False, "session max_write_ops_per_hour exceeded", None

            if side_effect == "external_net" and rc.external_calls >= self._cfg.run_budgets.max_external_calls:
                return False, "run max_external_calls exceeded", None

            rc.tool_calls += 1
            rc.per_tool[tool_name] = rc.per_tool.get(tool_name, 0) + 1
            dq.append(now)
            if side_effect == "local_write":
                rc.write_ops += 1
                sw.write_timestamps.append(now)
            elif side_effect == "external_net":
                rc.external_calls += 1

            return (
                True,
                "ok",
                BudgetReservation(
                    run_id=run_id,
                    session_id=session_id,
                    tool_name=tool_name,
                    side_effect=side_effect,
                    ts=now,
                ),
            )

    async def rollback(self, reservation: BudgetReservation | None) -> None:
        if reservation is None or reservation.released:
            return
        async with self._lock:
            if reservation.released:
                return
            reservation.released = True
            rc = self._runs.get(reservation.run_id)
            if rc:
                rc.tool_calls = max(0, rc.tool_calls - 1)
                if rc.per_tool.get(reservation.tool_name, 0) > 0:
                    rc.per_tool[reservation.tool_name] -= 1
                if reservation.side_effect == "local_write":
                    rc.write_ops = max(0, rc.write_ops - 1)
                elif reservation.side_effect == "external_net":
                    rc.external_calls = max(0, rc.external_calls - 1)
            sw = self._sessions.get(reservation.session_id)
            if sw:
                dq = sw.tool_timestamps.get(reservation.tool_name)
                if dq:
                    try:
                        dq.remove(reservation.ts)
                    except ValueError:
                        pass
                if reservation.side_effect == "local_write":
                    try:
                        sw.write_timestamps.remove(reservation.ts)
                    except ValueError:
                        pass

    async def record_tokens(self, *, run_id: str, session_id: str, tokens: int) -> tuple[bool, str]:
        if tokens <= 0:
            return True, "ok"
        async with self._lock:
            now = time.monotonic()
            rc = self._runs.setdefault(run_id, _RunCounters())
            sw = self._sessions.setdefault(session_id, _SessionWindow())
            self._prune(sw, now)
            rc.tokens += tokens
            sw.token_events.append((now, tokens))
            if rc.tokens > self._cfg.run_budgets.max_tokens_per_run:
                return False, "run max_tokens_per_run exceeded"
            session_total = sum(t for _, t in sw.token_events)
            if session_total > self._cfg.session_budgets.max_tokens_per_hour:
                return False, "session max_tokens_per_hour exceeded"
            return True, "ok"

    async def cleanup_run(self, run_id: str) -> None:
        async with self._lock:
            self._runs.pop(run_id, None)

    async def cleanup_session(self, session_id: str) -> None:
        async with self._lock:
            self._sessions.pop(session_id, None)


__all__ = ["BudgetReservation", "BudgetTracker"]
