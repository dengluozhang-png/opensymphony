"""Thread-safe SQLite WAL storage engine with single writer and read pool."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sqlite3
import sys
import threading
import time
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from importlib.resources import files
from pathlib import Path
from typing import Any, TypeVar

from ..models import EventEnvelope
from .redaction import DEFAULT_FIELD_MAX_BYTES, MESSAGE_CONTENT_MAX_BYTES, SecretRegistry

logger = logging.getLogger("symphony.storage")

T = TypeVar("T")

_SCHEMA_VERSION = "0.4.0a1"


def _set_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        os.chmod(path, 0o700)


def _set_private_file(path: Path) -> None:
    if sys.platform != "win32" and path.exists():
        os.chmod(path, 0o600)


def _apply_common_pragmas(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute("PRAGMA temp_store=MEMORY;")


class StorageEngine:
    """Single-writer + bounded read-pool SQLite WAL storage engine.

    Invariants:
    - All mutations run sequentially on a dedicated single-thread executor inside
      explicit ``BEGIN IMMEDIATE ... COMMIT`` transactions.
    - All read queries run on a bounded read-only pool opened with RFC-encoded
      ``Path.as_uri() + '?mode=ro'`` and ``PRAGMA query_only=ON``.
    - Committed events are scheduled on the asyncio loop via
      ``call_soon_threadsafe`` strictly from the writer thread AFTER ``COMMIT``
      succeeds, preserving exact ``seq`` broadcast order.
    """

    def __init__(
        self,
        db_path: Path | str,
        redactor: SecretRegistry | None = None,
        read_workers: int = 4,
        on_events_committed: Callable[[list[EventEnvelope]], None] | None = None,
    ) -> None:
        self.db_path = Path(db_path).resolve()
        self.redactor = redactor or SecretRegistry()
        self._read_workers = max(1, read_workers)
        self._on_events_committed = on_events_committed
        self._loop: asyncio.AbstractEventLoop | None = None
        self._write_exec: ThreadPoolExecutor | None = None
        self._read_exec: ThreadPoolExecutor | None = None
        self._write_conn: sqlite3.Connection | None = None
        self._read_local = threading.local()
        self._read_conns: list[sqlite3.Connection] = []
        self._read_conns_lock = threading.Lock()
        self._started = False

    def set_event_callback(self, cb: Callable[[list[EventEnvelope]], None] | None) -> None:
        self._on_events_committed = cb

    def _dispatch_committed_events(self, events: list[EventEnvelope]) -> None:
        """Called ONLY from the writer thread right after COMMIT succeeds."""
        cb = self._on_events_committed
        if not cb or not events:
            return
        loop = self._loop
        if loop is not None and not loop.is_closed():
            loop.call_soon_threadsafe(cb, events)

    def _init_writer_sync(self) -> None:
        _set_private_dir(self.db_path.parent)
        conn = sqlite3.connect(str(self.db_path), isolation_level=None, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        _apply_common_pragmas(conn)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA wal_autocheckpoint=1000;")

        schema_sql = files("opensymphony.storage").joinpath("schema.sql").read_text(encoding="utf-8")
        try:
            conn.executescript(schema_sql)
            self._migrate_taint_provenance_if_needed(conn)
            self._migrate_tool_calls_if_needed(conn)
            conn.execute(
                "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?, ?)",
                ("schema_version", _SCHEMA_VERSION),
            )
        except Exception:
            conn.close()
            raise

        self._write_conn = conn
        for suffix in ("", "-wal", "-shm"):
            _set_private_file(Path(f"{self.db_path}{suffix}"))

    @staticmethod
    def _migrate_taint_provenance_if_needed(conn: sqlite3.Connection) -> None:
        """Upgrade pre-M3b taint_provenance CHECK constraint to include 'mcp_output' losslessly."""
        row = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='taint_provenance'"
        ).fetchone()
        if row is None or "'mcp_output'" in str(row["sql"] or ""):
            return
        conn.execute("PRAGMA foreign_keys=OFF;")
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                CREATE TABLE taint_provenance__new (
                    id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
                    source_type TEXT NOT NULL CHECK (source_type IN (
                        'web_fetch', 'untrusted_workspace_file', 'scout_output',
                        'tainted_artifact', 'mcp_output'
                    )),
                    source_uri TEXT NOT NULL,
                    producer_worker_id TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    created_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                "INSERT INTO taint_provenance__new "
                "(id, run_id, source_type, source_uri, producer_worker_id, content_sha256, created_at) "
                "SELECT id, run_id, source_type, source_uri, producer_worker_id, content_sha256, created_at "
                "FROM taint_provenance"
            )
            conn.execute("DROP TABLE taint_provenance")
            conn.execute("ALTER TABLE taint_provenance__new RENAME TO taint_provenance")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_taint_run ON taint_provenance(run_id)"
            )
            conn.execute("COMMIT;")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.execute("PRAGMA foreign_keys=ON;")

    @staticmethod
    def _migrate_tool_calls_if_needed(conn: sqlite3.Connection) -> None:
        """Add principal_id column to pre-Phase-2 tool_calls tables losslessly."""
        cols = {
            str(r["name"])
            for r in conn.execute("PRAGMA table_info(tool_calls)").fetchall()
        }
        if not cols or "principal_id" in cols:
            return
        conn.execute(
            "ALTER TABLE tool_calls ADD COLUMN principal_id TEXT NOT NULL DEFAULT ''"
        )

    def _get_read_conn(self) -> sqlite3.Connection:
        conn: sqlite3.Connection | None = getattr(self._read_local, "conn", None)
        if conn is not None:
            return conn
        uri = f"{self.db_path.as_uri()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, isolation_level=None, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        _apply_common_pragmas(conn)
        conn.execute("PRAGMA query_only=ON;")
        self._read_local.conn = conn
        with self._read_conns_lock:
            self._read_conns.append(conn)
        return conn

    async def start(self) -> None:
        if self._started:
            return
        self._loop = asyncio.get_running_loop()
        write_exec = ThreadPoolExecutor(max_workers=1, thread_name_prefix="symphony-db-w")
        try:
            await self._loop.run_in_executor(write_exec, self._init_writer_sync)
            self._write_exec = write_exec
            # Crash reconciliation must complete before read pool opens.
            await self.reconcile_orphans_on_startup()
            self._read_exec = ThreadPoolExecutor(
                max_workers=self._read_workers, thread_name_prefix="symphony-db-r"
            )
            self._started = True
        except Exception:
            self._write_exec = None
            write_exec.shutdown(wait=True)
            raise

    async def stop(self) -> None:
        if not self._started:
            return
        self._started = False
        if self._read_exec is not None:
            self._read_exec.shutdown(wait=True)
            self._read_exec = None
        with self._read_conns_lock:
            for conn in self._read_conns:
                try:
                    conn.close()
                except sqlite3.Error as exc:
                    logger.warning("Failed closing read SQLite connection: %s", exc)
            self._read_conns.clear()
        if self._write_exec is not None:
            loop = asyncio.get_running_loop()
            await loop.run_in_executor(self._write_exec, self._shutdown_writer_sync)
            self._write_exec.shutdown(wait=True)
            self._write_exec = None

    def _shutdown_writer_sync(self) -> None:
        conn = self._write_conn
        if conn is None:
            return
        try:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        except sqlite3.Error as exc:
            logger.warning("WAL checkpoint during shutdown failed: %s", exc)
        finally:
            conn.close()
            self._write_conn = None

    def checkpoint_sync(self) -> tuple[int, int, int]:
        assert self._write_conn is not None
        row = self._write_conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
        return (int(row[0]), int(row[1]), int(row[2]))

    async def checkpoint(self) -> tuple[int, int, int]:
        assert self._write_exec is not None
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(self._write_exec, self.checkpoint_sync)

    def _insert_events_in_tx(
        self,
        conn: sqlite3.Connection,
        items: list[tuple[str, str, str, dict[str, Any]]],
        now: float | None = None,
    ) -> list[EventEnvelope]:
        ts = now if now is not None else time.time()
        committed: list[EventEnvelope] = []
        for run_id, worker_id, event_type, payload in items:
            sanitized_obj = self.redactor.sanitize_value(
                payload, max_bytes=DEFAULT_FIELD_MAX_BYTES
            )
            payload_json = json.dumps(sanitized_obj, ensure_ascii=False, separators=(",", ":"))
            cur = conn.execute(
                "INSERT INTO events (run_id, worker_id, event_type, payload_json, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (run_id, worker_id, event_type, payload_json, ts),
            )
            committed.append(
                EventEnvelope(
                    seq=int(cur.lastrowid),
                    run_id=run_id,
                    worker_id=worker_id,
                    event_type=event_type,
                    payload=(
                        sanitized_obj
                        if isinstance(sanitized_obj, dict)
                        else {"value": sanitized_obj}
                    ),
                    created_at=ts,
                )
            )
        return committed

    async def write_tx(
        self,
        fn: Callable[[sqlite3.Connection], T],
        *,
        event_collector: list[EventEnvelope] | None = None,
    ) -> T:
        """Execute ``fn(conn)`` inside an atomic ``BEGIN IMMEDIATE`` write transaction.

        If ``event_collector`` is populated during ``fn``, those events are dispatched
        from the writer thread strictly after ``COMMIT`` succeeds.
        """
        if self._write_exec is None:
            raise RuntimeError("StorageEngine not started")
        loop = asyncio.get_running_loop()

        def _runner() -> T:
            assert self._write_conn is not None
            conn = self._write_conn
            conn.execute("BEGIN IMMEDIATE;")
            try:
                result = fn(conn)
                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    try:
                        conn.execute("ROLLBACK;")
                    except sqlite3.Error as rb_exc:
                        logger.warning("SQLite ROLLBACK failed: %s", rb_exc)
                raise
            if event_collector:
                self._dispatch_committed_events(list(event_collector))
            return result

        return await loop.run_in_executor(self._write_exec, _runner)

    async def read(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        """Execute a read-only query on the bounded read pool."""
        if self._read_exec is None:
            raise RuntimeError("StorageEngine not started")
        loop = asyncio.get_running_loop()

        def _runner() -> T:
            conn = self._get_read_conn()
            try:
                return fn(conn)
            finally:
                if conn.in_transaction:
                    try:
                        conn.execute("ROLLBACK;")
                    except sqlite3.Error as rb_exc:
                        logger.warning("Read-pool ROLLBACK failed: %s", rb_exc)

        return await loop.run_in_executor(self._read_exec, _runner)

    def sanitize_json(self, payload: Any, max_bytes: int = DEFAULT_FIELD_MAX_BYTES) -> str:
        sanitized = self.redactor.sanitize_value(payload, max_bytes=max_bytes)
        return json.dumps(sanitized, ensure_ascii=False, separators=(",", ":"))

    def sanitize_text(self, text: str, max_bytes: int = DEFAULT_FIELD_MAX_BYTES) -> str:
        clipped, truncated = self.redactor.truncate_text(text, max_bytes=max_bytes)
        return f"{clipped}…[truncated]" if truncated else clipped

    async def emit_events(
        self, items: list[tuple[str, str, str, dict[str, Any]]]
    ) -> list[EventEnvelope]:
        """Persist a batch of events atomically and broadcast in commit seq order."""
        if not items:
            return []
        collected: list[EventEnvelope] = []

        def _insert(conn: sqlite3.Connection) -> list[EventEnvelope]:
            committed = self._insert_events_in_tx(conn, items)
            collected.extend(committed)
            return committed

        return await self.write_tx(_insert, event_collector=collected)

    async def reconcile_orphans_on_startup(self) -> dict[str, int]:
        """Converge non-terminal runs, workers, and approvals left by a previous crash."""
        now = time.time()

        def _reconcile(conn: sqlite3.Connection) -> tuple[int, int, int]:
            cur_a = conn.execute(
                "UPDATE approvals SET status='cancelled', decision_note='server_restarted', "
                "decided_at=? WHERE status IN ('pending', 'shield_running', 'shield_reviewed')",
                (now,),
            )
            cur_w = conn.execute(
                "UPDATE workers SET status='failed', finished_at=? "
                "WHERE status IN ('created', 'running', 'waiting_approval', 'suspended')",
                (now,),
            )
            orphan_runs = conn.execute(
                "SELECT id FROM runs WHERE status IN ('queued', 'running', 'waiting_approval')"
            ).fetchall()
            for row in orphan_runs:
                conn.execute(
                    "UPDATE runs SET status='failed', error_message='server_restarted', "
                    "finished_at=? WHERE id=?",
                    (now, row["id"]),
                )
                conn.execute(
                    "INSERT INTO events (run_id, worker_id, event_type, payload_json, created_at) "
                    "VALUES (?, '', 'run.failed', ?, ?)",
                    (row["id"], json.dumps({"reason": "server_restarted"}), now),
                )
            return (cur_a.rowcount, cur_w.rowcount, len(orphan_runs))

        approvals, workers, runs = await self.write_tx(_reconcile)
        return {"approvals_cancelled": approvals, "workers_failed": workers, "runs_failed": runs}

    async def append_session_message(
        self,
        session_id: str,
        role: str,
        content: Any,
        *,
        run_id: str | None = None,
        worker_id: str = "",
        taint_ids: list[str] | frozenset[str] = (),
    ) -> int:
        content_json = self.sanitize_json(content, max_bytes=MESSAGE_CONTENT_MAX_BYTES)
        taint_json = json.dumps(sorted(set(taint_ids)), ensure_ascii=False)
        now = time.time()

        def _insert(conn: sqlite3.Connection) -> int:
            cur = conn.execute(
                "INSERT INTO session_messages "
                "(session_id, run_id, worker_id, role, content_json, taint_ids_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (session_id, run_id, worker_id, role, content_json, taint_json, now),
            )
            return int(cur.lastrowid)

        return await self.write_tx(_insert)

    async def create_session_row(
        self,
        workspace_root: str,
        workspace_trust: str,
        mode: str = "plan",
        *,
        session_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> str:
        sid = session_id or f"sess_{uuid.uuid4().hex[:12]}"
        now = time.time()
        meta_json = self.sanitize_json(metadata or {})

        def _insert(conn: sqlite3.Connection) -> str:
            conn.execute(
                "INSERT INTO sessions "
                "(id, workspace_root, workspace_trust, mode, created_at, updated_at, metadata_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (sid, workspace_root, workspace_trust, mode, now, now, meta_json),
            )
            return sid

        return await self.write_tx(_insert)

    async def create_run_row(
        self,
        session_id: str,
        mode: str,
        entry_role: str,
        input_preview: str = "",
        *,
        run_id: str | None = None,
        parent_run_id: str | None = None,
        taint_ids: list[str] | frozenset[str] = (),
        privileged_data_accessed: bool = False,
    ) -> str:
        rid = run_id or f"run_{uuid.uuid4().hex[:12]}"
        now = time.time()
        preview = self.sanitize_text(input_preview)
        sorted_taints = sorted(set(taint_ids))

        def _insert(conn: sqlite3.Connection) -> str:
            conn.execute(
                "INSERT INTO runs "
                "(id, session_id, parent_run_id, mode, status, entry_role, input_preview, "
                "tainted, taint_ids_json, privileged_data_accessed, created_at, started_at) "
                "VALUES (?, ?, ?, ?, 'running', ?, ?, ?, ?, ?, ?, ?)",
                (
                    rid,
                    session_id,
                    parent_run_id,
                    mode,
                    entry_role,
                    preview,
                    int(bool(sorted_taints)),
                    json.dumps(sorted_taints),
                    int(privileged_data_accessed),
                    now,
                    now,
                ),
            )
            return rid

        return await self.write_tx(_insert)

    async def create_worker_row(
        self,
        run_id: str,
        role: str,
        trust_zone: str,
        provider: str,
        model: str,
        *,
        worker_id: str | None = None,
        taint_ids: list[str] | frozenset[str] = (),
        prefix_hash: str = "",
    ) -> str:
        wid = worker_id or f"w_{uuid.uuid4().hex[:10]}"
        now = time.time()
        sorted_taints = sorted(set(taint_ids))

        def _insert(conn: sqlite3.Connection) -> str:
            conn.execute(
                "INSERT INTO workers "
                "(id, run_id, role, trust_zone, provider, model, status, tainted, "
                "taint_ids_json, prefix_hash, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, 'running', ?, ?, ?, ?)",
                (
                    wid,
                    run_id,
                    role,
                    trust_zone,
                    provider,
                    model,
                    int(bool(sorted_taints)),
                    json.dumps(sorted_taints),
                    prefix_hash,
                    now,
                ),
            )
            return wid

        return await self.write_tx(_insert)


__all__ = ["StorageEngine"]
