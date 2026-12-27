"""EventBroker and lossless CATCHUP -> LIVE SSE streaming state machine."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from collections.abc import AsyncIterator
from typing import Any

from ..models import EventEnvelope
from ..storage.db import StorageEngine

TERMINAL_EVENTS = frozenset({"run.completed", "run.failed", "run.cancelled"})
TERMINAL_RUN_STATUSES = frozenset({"completed", "failed", "cancelled"})
CATCHUP_PAGE_SIZE = 500
SUBSCRIBER_QUEUE_MAXSIZE = 256
HEARTBEAT_INTERVAL_S = 15.0


class _Subscriber:
    __slots__ = ("overflowed", "queue")

    def __init__(self, maxsize: int) -> None:
        self.queue: asyncio.Queue[EventEnvelope] = asyncio.Queue(maxsize=maxsize)
        self.overflowed = False


class EventBroker:
    """In-memory per-run pub/sub invoked strictly from ``call_soon_threadsafe`` post-COMMIT."""

    def __init__(self, *, max_subscribers_per_run: int = 16) -> None:
        self._max_subs = max(1, max_subscribers_per_run)
        self._subs: dict[str, list[_Subscriber]] = {}

    def subscribe(self, run_id: str) -> _Subscriber | None:
        subs = self._subs.setdefault(run_id, [])
        if len(subs) >= self._max_subs:
            return None
        sub = _Subscriber(SUBSCRIBER_QUEUE_MAXSIZE)
        subs.append(sub)
        return sub

    def unsubscribe(self, run_id: str, sub: _Subscriber) -> None:
        subs = self._subs.get(run_id)
        if not subs:
            return
        try:
            subs.remove(sub)
        except ValueError:
            pass
        if not subs:
            self._subs.pop(run_id, None)

    def publish_ordered(self, events: list[EventEnvelope]) -> None:
        """Called on the asyncio event loop in strict SQLite COMMIT seq order."""
        for ev in events:
            subs = self._subs.get(ev.run_id)
            if not subs:
                continue
            for sub in list(subs):
                try:
                    sub.queue.put_nowait(ev)
                except asyncio.QueueFull:
                    sub.overflowed = True

    def subscriber_count(self, run_id: str) -> int:
        return len(self._subs.get(run_id, ()))


def format_sse_frame(ev: EventEnvelope) -> str:
    data = json.dumps(ev.to_sse_dict(), ensure_ascii=False, separators=(",", ":"))
    return f"id: {ev.seq}\nevent: {ev.event_type}\ndata: {data}\n\n"


def _fetch_events_page(
    storage: StorageEngine, run_id: str, cursor_seq: int, limit: int = CATCHUP_PAGE_SIZE
) -> Any:
    def _q(conn: sqlite3.Connection) -> list[EventEnvelope]:
        rows = conn.execute(
            "SELECT seq, run_id, worker_id, event_type, payload_json, created_at "
            "FROM events WHERE run_id=? AND seq > ? ORDER BY seq ASC LIMIT ?",
            (run_id, cursor_seq, limit),
        ).fetchall()
        out: list[EventEnvelope] = []
        for r in rows:
            try:
                payload = json.loads(r["payload_json"])
            except json.JSONDecodeError:
                payload = {"raw": r["payload_json"]}
            out.append(
                EventEnvelope(
                    seq=int(r["seq"]),
                    run_id=r["run_id"],
                    worker_id=r["worker_id"],
                    event_type=r["event_type"],
                    payload=payload if isinstance(payload, dict) else {"value": payload},
                    created_at=float(r["created_at"]),
                )
            )
        return out

    return storage.read(_q)


async def _drain_to_end(
    storage: StorageEngine, run_id: str, cursor_seq: int
) -> AsyncIterator[tuple[int, str]]:
    while True:
        page = await _fetch_events_page(storage, run_id, cursor_seq, CATCHUP_PAGE_SIZE)
        if not page:
            return
        for ev in page:
            cursor_seq = ev.seq
            yield cursor_seq, format_sse_frame(ev)
        if len(page) < CATCHUP_PAGE_SIZE:
            return


async def stream_run_events(
    *,
    storage: StorageEngine,
    broker: EventBroker,
    run_id: str,
    last_event_id: int = 0,
    heartbeat_s: float = HEARTBEAT_INTERVAL_S,
) -> AsyncIterator[str]:
    """Lossless CATCHUP -> LIVE SSE generator guaranteeing strict seq order and zero gaps.

    - Subscribes BEFORE querying DB so no event committed during catchup is missed.
    - Queue overflow during CATCHUP simply resets the flag & drains the queue,
      continuing paginated DB reads without disconnect storms.
    - LIVE deduplicates ``ev.seq <= cursor_seq`` and closes cleanly on terminal events.
    """
    sub = broker.subscribe(run_id)
    if sub is None:
        yield 'event: error\ndata: {"error":"too_many_subscribers"}\n\n'
        return

    cursor_seq = max(0, last_event_id)
    try:
        # Phase 1: CATCHUP (loop paginated reads until caught up and no overflow).
        while True:
            page = await _fetch_events_page(storage, run_id, cursor_seq, CATCHUP_PAGE_SIZE)
            saw_terminal = False
            for ev in page:
                yield format_sse_frame(ev)
                cursor_seq = ev.seq
                if ev.event_type in TERMINAL_EVENTS:
                    saw_terminal = True
            if saw_terminal:
                return
            if len(page) < CATCHUP_PAGE_SIZE:
                if sub.overflowed:
                    # Drain stale live buffer and loop CATCHUP again without disconnecting.
                    sub.overflowed = False
                    while not sub.queue.empty():
                        try:
                            sub.queue.get_nowait()
                        except asyncio.QueueEmpty:
                            break
                    continue
                break

        # Check if Run became terminal between CATCHUP page read and now; drain ALL tail pages.
        row = await storage.read(
            lambda c: c.execute("SELECT status FROM runs WHERE id=?", (run_id,)).fetchone()
        )
        if row is not None and row["status"] in TERMINAL_RUN_STATUSES:
            async for new_cursor, frame in _drain_to_end(storage, run_id, cursor_seq):
                cursor_seq = new_cursor
                yield frame
            return

        # Phase 2: LIVE
        while True:
            if sub.overflowed:
                # Persistent LIVE lag: close cleanly so client resumes via Last-Event-ID.
                yield ": lag-disconnect\n\n"
                return
            try:
                ev = await asyncio.wait_for(sub.queue.get(), timeout=heartbeat_s)
            except TimeoutError:
                row = await storage.read(
                    lambda c: c.execute("SELECT status FROM runs WHERE id=?", (run_id,)).fetchone()
                )
                if row is not None and row["status"] in TERMINAL_RUN_STATUSES:
                    async for new_cursor, frame in _drain_to_end(storage, run_id, cursor_seq):
                        cursor_seq = new_cursor
                        yield frame
                    return
                yield ": heartbeat\n\n"
                continue

            if ev.seq <= cursor_seq:
                continue
            cursor_seq = ev.seq
            yield format_sse_frame(ev)
            if ev.event_type in TERMINAL_EVENTS:
                return
    finally:
        broker.unsubscribe(run_id, sub)


__all__ = [
    "CATCHUP_PAGE_SIZE",
    "HEARTBEAT_INTERVAL_S",
    "SUBSCRIBER_QUEUE_MAXSIZE",
    "TERMINAL_EVENTS",
    "TERMINAL_RUN_STATUSES",
    "EventBroker",
    "format_sse_frame",
    "stream_run_events",
]
