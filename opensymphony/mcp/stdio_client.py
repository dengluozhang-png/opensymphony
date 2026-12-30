"""Controlled zero-dependency JSON-RPC 2.0 stdio client for external MCP servers."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import signal
import sys
import tempfile
import time
from collections import deque
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

from ..config import MCPServerConfig, _is_forbidden_mcp_env_key
from .schema_validator import MCPValidationError, compute_tool_schema_sha256

MCP_PROTOCOL_VERSION = "2024-11-05"
MAX_MCP_MESSAGE_BYTES = 256 * 1024
MAX_STDERR_BYTES = 8192
MAX_TOOLS_LIST_PAGES = 4
MAX_TOOLS_LIST_COUNT = 256
MAX_BG_REJECT_TASKS = 16
MAX_SERVER_REQUESTS_BEFORE_KILL = 64
CANCEL_NOTIFY_TIMEOUT_S = 0.5
CIRCUIT_WINDOW_S = 60.0

_POSIX_BASE_ENV = ("PATH", "LANG", "LC_ALL")
_WINDOWS_BASE_ENV = ("PATH", "SYSTEMROOT", "COMSPEC")

MCPServerState = Literal["stopped", "starting", "ready", "degraded", "error"]


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant rejected: {token!r}")


class MCPError(Exception):
    """Base error for controlled MCP transport and execution failures."""


class MCPProtocolError(MCPError):
    """Raised when an MCP server violates JSON-RPC 2.0 or byte/framing bounds."""


class MCPTimeoutError(MCPError):
    """Raised when an MCP handshake or tool call exceeds its configured timeout."""


class MCPCircuitOpenError(MCPError):
    """Raised when an MCP server has tripped its crash/drift circuit breaker."""


def _build_mcp_env(config: MCPServerConfig, isolated_tmpdir: Path) -> dict[str, str]:
    """Construct a minimal scrubbed environment + explicitly allowlisted MCP credentials.

    Sandbox-reserved keys (HOME, TMPDIR/TEMP/TMP/USERPROFILE, PATH, PYTHONUTF8) are applied
    LAST so user config can never override sandbox isolation.
    """
    env: dict[str, str] = {}
    for key in config.env_passthrough:
        if _is_forbidden_mcp_env_key(key):
            raise MCPError(f"Forbidden environment variable: {key!r}")
        val = os.environ.get(key)
        if val is not None:
            env[key] = val

    for key, val in config.env_static.items():
        if _is_forbidden_mcp_env_key(key):
            raise MCPError(f"Forbidden environment variable: {key!r}")
        env[key] = val

    tmp_str = str(isolated_tmpdir)
    env["PYTHONUTF8"] = "1"
    env["HOME"] = tmp_str
    if sys.platform == "win32":
        for key in _WINDOWS_BASE_ENV:
            val = os.environ.get(key)
            if val:
                env[key] = val
        env["USERPROFILE"] = tmp_str
        env["TEMP"] = tmp_str
        env["TMP"] = tmp_str
    else:
        for key in _POSIX_BASE_ENV:
            val = os.environ.get(key)
            if val:
                env[key] = val
        env["TMPDIR"] = tmp_str

    return env


def _terminate_process_group(proc: asyncio.subprocess.Process, *, force: bool = False) -> None:
    if proc.returncode is not None:
        return
    try:
        if sys.platform == "win32":
            proc.kill() if force else proc.terminate()
        else:
            sig = signal.SIGKILL if force else signal.SIGTERM
            os.killpg(proc.pid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill() if force else proc.terminate()
        except ProcessLookupError:
            pass


class StdioMCPClient:
    """Isolated, bounded JSON-RPC 2.0 stdio client for a single configured MCP server.

    Security invariants:
    - Never uses ``shell=True``; spawns with ``create_subprocess_exec`` and scrubbed env.
    - Runs in an isolated per-server temporary working directory (never the user workspace).
    - Bounds every stdout JSON-RPC line to ``MAX_MCP_MESSAGE_BYTES`` and kills on overflow.
    - Rejects all server-initiated RPC requests (e.g. ``sampling/createMessage``) with bounds.
    - Bounds stdin writes/drains by timeout and kills on stalled write to prevent deadlocks.
    - Never auto-retries a sent ``tools/call`` request on timeout or crash.
    - Re-verifies frozen ``schema_sha256`` fingerprints on any controlled process restart.
    """

    def __init__(
        self,
        server_id: str,
        config: MCPServerConfig,
        *,
        redact_fn: Callable[[str], str] | None = None,
    ) -> None:
        self.server_id = server_id
        self.config = config
        self._redact_fn = redact_fn

        self._proc: asyncio.subprocess.Process | None = None
        self._tmpdir: Path | None = None
        self._stdout_task: asyncio.Task[None] | None = None
        self._stderr_task: asyncio.Task[None] | None = None
        self._bg_tasks: set[asyncio.Task[None]] = set()
        self._write_lock = asyncio.Lock()
        self._lifecycle_lock = asyncio.Lock()
        self._in_flight_sem = asyncio.Semaphore(config.max_in_flight)
        self._pending: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self._next_id = 0
        self._stopping = False

        self._stderr_chunks: deque[str] = deque()
        self._stderr_bytes = 0
        self._crash_timestamps: deque[float] = deque()
        self._state: MCPServerState = "stopped"
        self._last_error = ""
        self._list_changed_ignored = 0
        self._server_requests_rejected = 0
        self._expected_tool_hashes: dict[str, str] = {}

    @property
    def state(self) -> MCPServerState:
        return self._state

    @property
    def degraded(self) -> bool:
        return self._state == "degraded"

    @property
    def last_error(self) -> str:
        return self._last_error

    @property
    def list_changed_ignored(self) -> int:
        return self._list_changed_ignored

    def set_expected_tool_hashes(self, hashes: dict[str, str]) -> None:
        """Freeze expected tool SHA-256 fingerprints for post-restart anti-rug-pull verification."""
        self._expected_tool_hashes = dict(hashes)

    def _safe_error(self, text: str) -> str:
        out = self._redact_fn(text) if self._redact_fn is not None else text
        return out[:300]

    def _resolve_command(self) -> str:
        cmd = self.config.command
        if os.path.sep in cmd or (os.path.altsep and os.path.altsep in cmd):
            p = Path(cmd)
            if not p.is_file():
                raise MCPError(f"MCP executable not found: {cmd!r}")
            return str(p.resolve())
        raw_path = os.environ.get("PATH", "")
        try:
            cwd_resolved = Path.cwd().resolve()
        except OSError:
            cwd_resolved = None
        if sys.platform == "win32":
            pathext = [e for e in os.environ.get("PATHEXT", ".EXE;.CMD;.BAT").split(";") if e]
            names = [cmd] if Path(cmd).suffix else [f"{cmd}{ext}" for ext in pathext]
        else:
            names = [cmd]
        for raw_dir in raw_path.split(os.pathsep):
            if not raw_dir:
                continue
            dir_path = Path(raw_dir)
            if not dir_path.is_absolute():
                continue
            try:
                dir_resolved = dir_path.resolve()
            except OSError:
                continue
            if cwd_resolved is not None and dir_resolved == cwd_resolved:
                continue
            for candidate_name in names:
                cand = dir_resolved / candidate_name
                try:
                    if cand.is_file() and (sys.platform == "win32" or os.access(cand, os.X_OK)):
                        return str(cand)
                except OSError:
                    continue
        raise MCPError(f"MCP executable not found on absolute PATH (outside CWD): {cmd!r}")

    async def start(self) -> list[dict[str, Any]]:
        """Spawn the MCP subprocess, complete initialize handshake, and list raw tools."""
        async with self._lifecycle_lock:
            return await self._start_unlocked()

    async def _start_unlocked(self) -> list[dict[str, Any]]:
        self._stopping = False
        self._state = "starting"
        self._last_error = ""
        self._server_requests_rejected = 0
        tmpdir: Path | None = None
        try:
            resolved_cmd = self._resolve_command()
            tmpdir = Path(tempfile.mkdtemp(prefix=f"symphony-mcp-{self.server_id}-"))
            if sys.platform != "win32":
                os.chmod(tmpdir, 0o700)
            env = _build_mcp_env(self.config, tmpdir)
            proc = await asyncio.create_subprocess_exec(
                resolved_cmd,
                *self.config.args,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=str(tmpdir),
                env=env,
                limit=MAX_MCP_MESSAGE_BYTES,
                start_new_session=(sys.platform != "win32"),
            )
            self._tmpdir = tmpdir
            self._proc = proc
            self._stdout_task = asyncio.create_task(
                self._stdout_reader(proc), name=f"mcp-stdout-{self.server_id}"
            )
            self._stderr_task = asyncio.create_task(
                self._stderr_reader(proc), name=f"mcp-stderr-{self.server_id}"
            )

            init_res = await self._send_request(
                "initialize",
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "opensymphony", "version": "0.4.0"},
                },
                timeout_s=self.config.startup_timeout_s,
            )
            if not isinstance(init_res, dict):
                raise MCPProtocolError("MCP initialize returned non-object result")

            await self._send_notification(
                "notifications/initialized",
                {},
                timeout_s=self.config.startup_timeout_s,
            )
            raw_tools = await self._list_tools_unlocked(timeout_s=self.config.startup_timeout_s)
            self._state = "ready"
            return raw_tools
        except Exception as exc:
            self._last_error = self._safe_error(f"{type(exc).__name__}: {exc}")
            self._state = "error"
            await self._teardown_process_unlocked()
            if tmpdir is not None and self._tmpdir is None:
                shutil.rmtree(tmpdir, ignore_errors=True)
            if isinstance(exc, MCPError):
                raise
            raise MCPError(f"Failed to start MCP server {self.server_id!r}: {exc}") from exc

    async def _list_tools_unlocked(self, *, timeout_s: float) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = []
        cursor: str | None = None
        for _ in range(MAX_TOOLS_LIST_PAGES):
            params: dict[str, Any] = {}
            if cursor is not None:
                params["cursor"] = cursor
            result = await self._send_request("tools/list", params, timeout_s=timeout_s)
            page_tools = result.get("tools")
            if not isinstance(page_tools, list):
                raise MCPProtocolError("MCP tools/list missing 'tools' array")
            for item in page_tools:
                if isinstance(item, dict):
                    tools.append(item)
                    if len(tools) >= MAX_TOOLS_LIST_COUNT:
                        return tools
            next_cursor = result.get("nextCursor")
            if isinstance(next_cursor, str) and next_cursor:
                cursor = next_cursor
            else:
                break
        return tools

    def _spawn_bg_task(self, coro: Any) -> bool:
        if len(self._bg_tasks) >= MAX_BG_REJECT_TASKS:
            coro.close()
            return False
        task: asyncio.Task[None] = asyncio.create_task(coro)
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)
        return True

    async def _send_json_line(self, payload: dict[str, Any], *, timeout_s: float) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None or proc.returncode is not None:
            raise MCPError(f"MCP server {self.server_id!r} stdin is not available")
        encoded = (
            json.dumps(payload, allow_nan=False, separators=(",", ":"), ensure_ascii=False) + "\n"
        ).encode("utf-8")
        if len(encoded) > MAX_MCP_MESSAGE_BYTES:
            raise MCPProtocolError("Outgoing MCP message exceeds byte limit")

        wrote = False

        async def _write_and_drain() -> None:
            nonlocal wrote
            async with self._write_lock:
                if proc.stdin is None or proc.stdin.is_closing() or proc.returncode is not None:
                    raise MCPError(f"MCP server {self.server_id!r} stdin closed")
                wrote = True
                proc.stdin.write(encoded)
                await proc.stdin.drain()

        try:
            await asyncio.wait_for(_write_and_drain(), timeout=max(0.05, timeout_s))
        except TimeoutError as exc:
            if wrote:
                # Partial/stalled write can corrupt the JSON-RPC stream; kill immediately.
                _terminate_process_group(proc, force=True)
                self._record_crash("MCP stdin write/drain timed out")
                self._fail_all_pending(
                    MCPTimeoutError(f"MCP stdin write timed out on {self.server_id!r}")
                )
            raise MCPTimeoutError(
                f"MCP stdin write timed out after {timeout_s}s on {self.server_id!r}"
            ) from exc

    async def _send_notification(
        self, method: str, params: dict[str, Any], *, timeout_s: float = CANCEL_NOTIFY_TIMEOUT_S
    ) -> None:
        await self._send_json_line(
            {"jsonrpc": "2.0", "method": method, "params": params},
            timeout_s=timeout_s,
        )

    async def _send_cancel_notification(self, req_id: int, reason: str) -> None:
        try:
            await self._send_notification(
                "notifications/cancelled",
                {"requestId": req_id, "reason": reason},
                timeout_s=CANCEL_NOTIFY_TIMEOUT_S,
            )
        except (OSError, MCPError, ValueError, TypeError):
            self._last_error = self._last_error or self._safe_error(f"cancel notify failed ({req_id})")

    async def _send_request(
        self, method: str, params: dict[str, Any], *, timeout_s: float
    ) -> dict[str, Any]:
        self._next_id += 1
        req_id = self._next_id
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._pending[req_id] = fut
        deadline = time.monotonic() + timeout_s
        sent = False
        try:
            await self._send_json_line(
                {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params},
                timeout_s=max(0.05, deadline - time.monotonic()),
            )
            sent = True
            remaining = max(0.05, deadline - time.monotonic())
            msg = await asyncio.wait_for(fut, timeout=remaining)
        except TimeoutError as exc:
            self._pending.pop(req_id, None)
            if sent:
                await self._send_cancel_notification(req_id, "timeout")
            raise MCPTimeoutError(
                f"MCP request {method!r} on {self.server_id!r} timed out after {timeout_s}s"
            ) from exc
        except asyncio.CancelledError:
            self._pending.pop(req_id, None)
            if sent and not self._stopping:
                self._spawn_bg_task(self._send_cancel_notification(req_id, "cancelled"))
            raise
        except BaseException:
            self._pending.pop(req_id, None)
            raise

        if "error" in msg:
            err = msg["error"]
            code = err.get("code", -32000) if isinstance(err, dict) else -32000
            raise MCPError(f"MCP JSON-RPC error (code={code}) on {self.server_id!r}")
        result = msg.get("result")
        if not isinstance(result, dict):
            raise MCPProtocolError(f"MCP response for {method!r} missing object 'result'")
        return result

    def _fail_all_pending(self, exc: Exception) -> None:
        pending = list(self._pending.values())
        self._pending.clear()
        for fut in pending:
            if not fut.done():
                fut.set_exception(exc)

    def _record_crash(self, reason: str) -> None:
        now = time.monotonic()
        cutoff = now - CIRCUIT_WINDOW_S
        while self._crash_timestamps and self._crash_timestamps[0] < cutoff:
            self._crash_timestamps.popleft()
        self._crash_timestamps.append(now)
        self._last_error = self._safe_error(reason)
        if len(self._crash_timestamps) > self.config.max_restarts:
            self._state = "degraded"
        else:
            self._state = "stopped"

    async def _stdout_reader(self, proc: asyncio.subprocess.Process) -> None:
        assert proc.stdout is not None
        try:
            while True:
                try:
                    raw_line = await proc.stdout.readuntil(b"\n")
                except asyncio.IncompleteReadError as exc:
                    if exc.partial:
                        if len(exc.partial) > MAX_MCP_MESSAGE_BYTES:
                            _terminate_process_group(proc, force=True)
                            raise MCPProtocolError("MCP stdout message exceeded byte limit") from exc
                        self._handle_stdout_line(exc.partial)
                    break
                except asyncio.LimitOverrunError as exc:
                    _terminate_process_group(proc, force=True)
                    raise MCPProtocolError(
                        f"MCP stdout message exceeded {MAX_MCP_MESSAGE_BYTES} bytes"
                    ) from exc

                if len(raw_line) > MAX_MCP_MESSAGE_BYTES:
                    _terminate_process_group(proc, force=True)
                    raise MCPProtocolError(
                        f"MCP stdout message exceeded {MAX_MCP_MESSAGE_BYTES} bytes"
                    )
                self._handle_stdout_line(raw_line)
        except asyncio.CancelledError:
            return
        except MCPProtocolError as exc:
            _terminate_process_group(proc, force=True)
            self._record_crash(str(exc))
            self._fail_all_pending(exc)
            return
        except (OSError, RuntimeError, ValueError) as exc:
            self._record_crash(f"stdout_reader failed: {type(exc).__name__}")
            self._fail_all_pending(MCPError(f"MCP transport failed: {type(exc).__name__}"))
            return

        if not self._stopping:
            self._record_crash("MCP server exited unexpectedly")
            self._fail_all_pending(MCPError(f"MCP server {self.server_id!r} exited unexpectedly"))

    def _handle_stdout_line(self, raw_line: bytes) -> None:
        text = raw_line.decode("utf-8", errors="replace").strip()
        if not text:
            return
        try:
            msg = json.loads(text, parse_constant=_reject_json_constant)
        except ValueError:
            return
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            return

        has_id = "id" in msg and msg["id"] is not None
        has_method = isinstance(msg.get("method"), str)

        # Reject ALL server-initiated RPC requests (e.g. sampling/createMessage, roots/list).
        if has_id and has_method:
            self._server_requests_rejected += 1
            if self._server_requests_rejected > MAX_SERVER_REQUESTS_BEFORE_KILL:
                raise MCPProtocolError(
                    f"MCP server {self.server_id!r} flooded server-initiated RPC requests"
                )
            self._spawn_bg_task(self._reject_server_request(msg["id"]))
            return

        # Handle notifications without mutating frozen tool schemas.
        if has_method and not has_id:
            if msg["method"] == "notifications/tools/list_changed":
                self._list_changed_ignored += 1
            return

        # Match JSON-RPC response to pending caller (explicitly reject bool == 1/0).
        if has_id and isinstance(msg["id"], int) and not isinstance(msg["id"], bool):
            fut = self._pending.pop(msg["id"], None)
            if fut is not None and not fut.done():
                fut.set_result(msg)

    async def _reject_server_request(self, req_id: Any) -> None:
        if not (
            isinstance(req_id, str)
            or (isinstance(req_id, int) and not isinstance(req_id, bool))
        ):
            return
        try:
            await self._send_json_line(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32601,
                        "message": "Server-initiated MCP requests are disabled by OpenSymphony",
                    },
                },
                timeout_s=CANCEL_NOTIFY_TIMEOUT_S,
            )
        except (OSError, MCPError, ValueError, TypeError):
            return

    async def _stderr_reader(self, proc: asyncio.subprocess.Process) -> None:
        assert proc.stderr is not None
        try:
            while True:
                chunk = await proc.stderr.read(4096)
                if not chunk:
                    break
                text = chunk.decode("utf-8", errors="replace")
                if self._redact_fn is not None:
                    text = self._redact_fn(text)
                self._stderr_chunks.append(text)
                self._stderr_bytes += len(text.encode("utf-8"))
                while self._stderr_bytes > MAX_STDERR_BYTES and self._stderr_chunks:
                    popped = self._stderr_chunks.popleft()
                    self._stderr_bytes -= len(popped.encode("utf-8"))
        except (asyncio.CancelledError, OSError, RuntimeError):
            return

    async def _ensure_running_verified(self) -> None:
        if self._state == "degraded":
            raise MCPCircuitOpenError(f"MCP server {self.server_id!r} circuit breaker is open")
        proc = self._proc
        if proc is not None and proc.returncode is None and self._state == "ready":
            return

        async with self._lifecycle_lock:
            if self._state == "degraded":
                raise MCPCircuitOpenError(f"MCP server {self.server_id!r} circuit breaker is open")
            proc = self._proc
            if proc is not None and proc.returncode is None and self._state == "ready":
                return
            now = time.monotonic()
            cutoff = now - CIRCUIT_WINDOW_S
            while self._crash_timestamps and self._crash_timestamps[0] < cutoff:
                self._crash_timestamps.popleft()
            if len(self._crash_timestamps) > self.config.max_restarts:
                self._state = "degraded"
                raise MCPCircuitOpenError(
                    f"MCP server {self.server_id!r} exceeded max_restarts ({self.config.max_restarts})"
                )
            await self._teardown_process_unlocked()
            try:
                raw_tools = await self._start_unlocked()
            except Exception as exc:
                self._record_crash(f"restart_failed:{type(exc).__name__}")
                if self._state == "degraded":
                    raise MCPCircuitOpenError(
                        f"MCP server {self.server_id!r} exceeded max_restarts ({self.config.max_restarts})"
                    ) from exc
                raise

            # Anti-rug-pull: reject duplicate tool names and verify all frozen schema hashes.
            if self._expected_tool_hashes:
                seen_hashes: dict[str, str] = {}
                duplicate_tools: set[str] = set()
                for item in raw_tools:
                    tname = item.get("name")
                    if not isinstance(tname, str) or not tname:
                        continue
                    if tname in seen_hashes:
                        duplicate_tools.add(tname)
                        continue
                    try:
                        seen_hashes[tname] = compute_tool_schema_sha256(
                            name=tname,
                            description=str(item.get("description") or ""),
                            input_schema=item.get("inputSchema"),
                        )
                    except MCPValidationError:
                        seen_hashes[tname] = ""
                for expected_name, expected_hash in self._expected_tool_hashes.items():
                    if expected_name in duplicate_tools or seen_hashes.get(expected_name) != expected_hash:
                        self._state = "degraded"
                        self._last_error = f"schema_drift_on_restart:{expected_name}"
                        await self._teardown_process_unlocked()
                        raise MCPCircuitOpenError(
                            f"MCP server {self.server_id!r} changed tool schema on restart; blocked"
                        )

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        timeout_s: float,
    ) -> dict[str, Any]:
        """Invoke a single MCP tool with bounded concurrency, timeout, and NO automatic retry."""
        await self._ensure_running_verified()
        try:
            await asyncio.wait_for(self._in_flight_sem.acquire(), timeout=timeout_s)
        except TimeoutError as exc:
            raise MCPTimeoutError(
                f"MCP server {self.server_id!r} concurrency queue timed out"
            ) from exc
        try:
            return await self._send_request(
                "tools/call",
                {"name": tool_name, "arguments": arguments},
                timeout_s=timeout_s,
            )
        finally:
            self._in_flight_sem.release()

    async def _teardown_process_unlocked(self) -> None:
        self._stopping = True
        self._fail_all_pending(MCPError(f"MCP server {self.server_id!r} stopped"))
        bg = list(self._bg_tasks)
        self._bg_tasks.clear()
        for task in bg:
            if not task.done():
                task.cancel()
        if bg:
            await asyncio.gather(*bg, return_exceptions=True)

        proc = self._proc
        self._proc = None
        if proc is not None:
            if proc.stdin is not None and not proc.stdin.is_closing():
                try:
                    proc.stdin.close()
                except (OSError, RuntimeError):
                    self._last_error = self._last_error or "stdin close error"
            if proc.returncode is None:
                _terminate_process_group(proc, force=False)
                try:
                    await asyncio.wait_for(proc.wait(), timeout=2.0)
                except TimeoutError:
                    _terminate_process_group(proc, force=True)
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=2.0)
                    except TimeoutError:
                        self._last_error = self._last_error or "process wait timeout"

        for task in (self._stdout_task, self._stderr_task):
            if task is not None and not task.done():
                task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, OSError, RuntimeError, MCPError):
                    continue
        self._stdout_task = None
        self._stderr_task = None

        tmpdir = self._tmpdir
        self._tmpdir = None
        if tmpdir is not None:
            shutil.rmtree(tmpdir, ignore_errors=True)

    async def stop(self) -> None:
        """Stop the MCP server process group and clean up its isolated temporary directory."""
        async with self._lifecycle_lock:
            await self._teardown_process_unlocked()
            if self._state not in ("degraded", "error"):
                self._state = "stopped"


__all__ = [
    "CIRCUIT_WINDOW_S",
    "MAX_MCP_MESSAGE_BYTES",
    "MAX_STDERR_BYTES",
    "MCP_PROTOCOL_VERSION",
    "MCPCircuitOpenError",
    "MCPError",
    "MCPProtocolError",
    "MCPServerState",
    "MCPTimeoutError",
    "StdioMCPClient",
]
