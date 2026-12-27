"""Host-side isolated Scout subprocess runner (env-scrubbed, bounded pipes, group kill)."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from ..tools.base import ToolResult

MAX_PIPE_BYTES = 256 * 1024

_POSIX_ENV_KEYS = ("PATH", "LANG", "LC_ALL")
_WINDOWS_ENV_KEYS = ("PATH", "SYSTEMROOT", "COMSPEC")


def build_scrubbed_env(isolated_tmpdir: Path) -> dict[str, str]:
    """Construct a minimal allowlisted environment with zero API keys/tokens/proxies."""
    tmp_str = str(isolated_tmpdir)
    env: dict[str, str] = {"PYTHONUTF8": "1", "HOME": tmp_str}
    if sys.platform == "win32":
        for key in _WINDOWS_ENV_KEYS:
            val = os.environ.get(key)
            if val:
                env[key] = val
        env["USERPROFILE"] = tmp_str
        env["TEMP"] = tmp_str
        env["TMP"] = tmp_str
    else:
        for key in _POSIX_ENV_KEYS:
            val = os.environ.get(key)
            if val:
                env[key] = val
        env["TMPDIR"] = tmp_str
    return env


def _kill_process_group(proc: asyncio.subprocess.Process) -> None:
    if proc.returncode is not None:
        return
    try:
        if sys.platform == "win32":
            proc.kill()
        else:
            os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except ProcessLookupError:
            pass


async def _read_bounded(stream: asyncio.StreamReader | None, limit: int) -> tuple[bytes, bool]:
    if stream is None:
        return b"", False
    chunks: list[bytes] = []
    total = 0
    overflowed = False
    while True:
        chunk = await stream.read(16384)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            overflowed = True
            break
        chunks.append(chunk)
    return b"".join(chunks), overflowed


class ScoutSubprocessRunner:
    """Runs untrusted ``web_fetch`` inside an isolated, env-scrubbed subprocess."""

    def __init__(
        self,
        *,
        worker_script: Path | None = None,
        pkg_root: Path | None = None,
        max_pipe_bytes: int = MAX_PIPE_BYTES,
    ) -> None:
        default_script = Path(__file__).resolve().parent / "scout_worker.py"
        default_pkg_root = Path(__file__).resolve().parent.parent.parent
        self._worker_script = (worker_script or default_script).resolve()
        self._pkg_root = (pkg_root or default_pkg_root).resolve()
        self._max_pipe_bytes = max_pipe_bytes

    async def execute_raw_payload(
        self,
        payload: dict[str, Any],
        *,
        timeout_s: float = 20.0,
    ) -> tuple[bytes, bytes, bool, int | None]:
        """Spawn isolated worker, enforce byte caps & timeout, kill process group on violation."""
        tmpdir = Path(tempfile.mkdtemp(prefix="symphony_scout_"))
        if sys.platform != "win32":
            os.chmod(tmpdir, 0o700)
        env = build_scrubbed_env(tmpdir)
        kwargs: dict[str, Any] = {
            "cwd": str(tmpdir),
            "env": env,
            "stdin": asyncio.subprocess.PIPE,
            "stdout": asyncio.subprocess.PIPE,
            "stderr": asyncio.subprocess.PIPE,
            "close_fds": True,
        }
        if sys.platform == "win32":
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            kwargs["start_new_session"] = True

        proc: asyncio.subprocess.Process | None = None
        killed_reason = False
        try:
            proc = await asyncio.create_subprocess_exec(
                sys.executable,
                "-I",
                str(self._worker_script),
                "--pkg-root",
                str(self._pkg_root),
                **kwargs,
            )
            req_bytes = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
            if proc.stdin is not None:
                try:
                    proc.stdin.write(req_bytes)
                    await proc.stdin.drain()
                except (BrokenPipeError, ConnectionResetError):
                    pass
                finally:
                    proc.stdin.close()

            async def _collect() -> tuple[bytes, bytes, bool]:
                out_task = asyncio.create_task(_read_bounded(proc.stdout, self._max_pipe_bytes))
                err_task = asyncio.create_task(_read_bounded(proc.stderr, self._max_pipe_bytes))
                try:
                    done, pending = await asyncio.wait(
                        {out_task, err_task}, return_when=asyncio.FIRST_COMPLETED
                    )
                    overflow = False
                    for d in done:
                        _b, ov = d.result()
                        if ov:
                            overflow = True
                    if overflow:
                        _kill_process_group(proc)
                        return b"", b"", True
                    if pending:
                        await asyncio.gather(*pending, return_exceptions=True)
                    out_b, out_ov = out_task.result()
                    err_b, err_ov = err_task.result()
                    if out_ov or err_ov:
                        _kill_process_group(proc)
                        return out_b, err_b, True
                    return out_b, err_b, False
                finally:
                    for t in (out_task, err_task):
                        if not t.done():
                            t.cancel()
                    await asyncio.gather(out_task, err_task, return_exceptions=True)

            try:
                stdout_b, stderr_b, overflowed = await asyncio.wait_for(_collect(), timeout=timeout_s)
                if overflowed:
                    killed_reason = True
                    _kill_process_group(proc)
            except TimeoutError:
                killed_reason = True
                _kill_process_group(proc)
                stdout_b, stderr_b = b"", b""
            except asyncio.CancelledError:
                _kill_process_group(proc)
                try:
                    await asyncio.wait_for(asyncio.shield(proc.wait()), timeout=2.0)
                except (TimeoutError, asyncio.CancelledError):
                    pass
                raise

            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except TimeoutError:
                _kill_process_group(proc)
                await proc.wait()
            return stdout_b, stderr_b, killed_reason, proc.returncode
        finally:
            if proc is not None:
                if proc.returncode is None:
                    _kill_process_group(proc)
                transport = getattr(proc, "_transport", None)
                if transport is not None:
                    try:
                        transport.close()
                    except OSError:
                        pass
            shutil.rmtree(tmpdir, ignore_errors=True)

    async def fetch_url(
        self,
        url: str,
        redirect_allowlist: frozenset[str] | None,
        max_output_bytes: int,
        timeout_s: float,
    ) -> ToolResult:
        payload: dict[str, Any] = {
            "url": url,
            "max_output_bytes": max_output_bytes,
            "timeout_s": timeout_s,
            "redirect_allowlist": sorted(redirect_allowlist) if redirect_allowlist is not None else None,
        }
        stdout_b, stderr_b, killed, _rc = await self.execute_raw_payload(
            payload, timeout_s=max(2.0, timeout_s + 5.0)
        )
        if killed:
            return ToolResult(
                status="guard_triggered",
                error="Scout subprocess terminated (timeout or pipe output exceeded 256 KiB)",
            )
        if not stdout_b:
            err_preview = stderr_b.decode("utf-8", errors="replace")[:300]
            return ToolResult(
                status="error",
                error=f"Scout subprocess returned empty output: {err_preview}",
            )
        try:
            data = json.loads(stdout_b.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return ToolResult(status="error", error=f"Invalid Scout RPC response: {exc}")

        status = str(data.get("status", "error"))
        if status not in ("completed", "timeout", "denied", "escalated", "guard_triggered", "error"):
            status = "error"
        output = data.get("output")
        metadata = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
        if isinstance(output, dict) and isinstance(output.get("content"), str):
            raw_content = output["content"].encode("utf-8")
            if len(raw_content) > max_output_bytes:
                output = {
                    **output,
                    "content": raw_content[:max_output_bytes].decode("utf-8", errors="ignore"),
                    "truncated": True,
                }
                metadata = {**metadata, "truncated": True}
        elif isinstance(output, str):
            raw_str = output.encode("utf-8")
            if len(raw_str) > max_output_bytes:
                output = raw_str[:max_output_bytes].decode("utf-8", errors="ignore")
                metadata = {**metadata, "truncated": True}
        # Never let a compromised subprocess spoof source_uri away from the requested URL.
        metadata = {**metadata, "source_uri": url}
        return ToolResult(
            status=status,  # type: ignore[arg-type]
            output=output,
            error=str(data.get("error", "")),
            metadata=metadata,
        )


__all__ = ["MAX_PIPE_BYTES", "ScoutSubprocessRunner", "build_scrubbed_env"]
