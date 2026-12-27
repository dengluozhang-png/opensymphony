"""Isolated Scout subprocess entry point (invoked with ``python -I``).

Security invariants:
- First lines duplicate real stdout to ``rpc_fd`` and redirect fd 1 -> stderr so
  stray prints or C-level stdout cannot corrupt the JSON-RPC channel.
- POSIX resource limits (``setrlimit``) are applied before loading app/third-party modules.
- Loads ONLY read-only ``WebFetchTool`` + ``AsyncNetGuard``; never holds API keys or write tools.
"""

from __future__ import annotations

import os
import sys

# Step 1: Isolate JSON-RPC stdout channel BEFORE importing anything else.
_RPC_FD = os.dup(1)
os.dup2(2, 1)


def _apply_posix_rlimits() -> None:
    if sys.platform == "win32":
        return
    try:
        import resource
    except ImportError:
        return

    def _cap(res_id: int, soft: int) -> None:
        try:
            _cur_soft, cur_hard = resource.getrlimit(res_id)
            target_hard = soft if cur_hard == resource.RLIM_INFINITY else min(soft, cur_hard)
            target_soft = min(soft, target_hard)
            resource.setrlimit(res_id, (target_soft, target_hard))
        except (OSError, ValueError):
            pass

    _cap(resource.RLIMIT_AS, 512 * 1024 * 1024)
    _cap(resource.RLIMIT_CPU, 20)
    _cap(resource.RLIMIT_FSIZE, 4 * 1024 * 1024)
    _cap(resource.RLIMIT_NOFILE, 64)


def _parse_pkg_root(argv: list[str]) -> str | None:
    for idx, arg in enumerate(argv):
        if arg == "--pkg-root" and idx + 1 < len(argv):
            return argv[idx + 1]
    return None


def main(argv: list[str] | None = None) -> int:
    _apply_posix_rlimits()
    args = sys.argv[1:] if argv is None else argv
    pkg_root = _parse_pkg_root(args)
    if pkg_root and os.path.isdir(pkg_root) and pkg_root not in sys.path:
        sys.path.insert(0, pkg_root)

    import asyncio
    import json
    from pathlib import Path

    from opensymphony.governance.taint import normalize_exact_url
    from opensymphony.tools.base import ToolExecContext, _mint_capability_token
    from opensymphony.tools.net_guard import AsyncNetGuard, RedirectBlockedByPolicyError
    from opensymphony.tools.web_tools import WebFetchTool

    rpc_out = os.fdopen(_RPC_FD, "wb", buffering=0)

    def _send(obj: dict) -> None:
        line = (json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        rpc_out.write(line)

    async def _handle_request(req: dict) -> dict:
        url = req.get("url")
        if not isinstance(url, str) or not url.strip():
            return {"ok": False, "status": "error", "error": "url must be a non-empty string"}
        max_output_bytes = int(req.get("max_output_bytes") or 65536)
        timeout_s = float(req.get("timeout_s") or 15.0)
        allowlist_raw = req.get("redirect_allowlist")
        allowlist: frozenset[str] | None = None
        if isinstance(allowlist_raw, list):
            allowlist = frozenset(str(u) for u in allowlist_raw)

        def _redirect_validator(next_url: str) -> None:
            if allowlist is None:
                return
            try:
                norm_next = normalize_exact_url(next_url)
            except ValueError as exc:
                raise RedirectBlockedByPolicyError(str(exc)) from exc
            if norm_next not in allowlist:
                raise RedirectBlockedByPolicyError(
                    f"Redirect to unprompted URL blocked under tainted/privileged context: {norm_next!r}"
                )

        guard = AsyncNetGuard(total_timeout_s=min(timeout_s, 15.0))
        tool = WebFetchTool()
        ctx = ToolExecContext(
            run_id=str(req.get("run_id", "")),
            worker_id=str(req.get("worker_id", "")),
            workspace_root=Path(os.getcwd()),
            net_guard=guard,
            redirect_validator=_redirect_validator if allowlist is not None else None,
            max_output_bytes=max_output_bytes,
        )
        cap = _mint_capability_token(
            tool_name="web_fetch",
            run_id=ctx.run_id,
            worker_id=ctx.worker_id,
        )
        res = await tool._execute(cap, {"url": url.strip()}, ctx)
        return {
            "ok": res.ok,
            "status": res.status,
            "output": res.output,
            "error": res.error,
            "metadata": res.metadata,
        }

    raw_line = sys.stdin.buffer.readline(256 * 1024 + 1)
    if not raw_line:
        _send({"ok": False, "status": "error", "error": "empty RPC request"})
        return 1
    if len(raw_line) > 256 * 1024:
        _send({"ok": False, "status": "error", "error": "RPC request exceeded 256 KiB"})
        return 1
    try:
        req_obj = json.loads(raw_line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        _send({"ok": False, "status": "error", "error": f"invalid RPC JSON: {exc}"})
        return 1

    try:
        resp = asyncio.run(_handle_request(req_obj))
    except Exception as exc:  # noqa: BLE001 - isolate worker failure into structured error
        resp = {"ok": False, "status": "error", "error": f"{type(exc).__name__}: {exc}"}
    _send(resp)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
