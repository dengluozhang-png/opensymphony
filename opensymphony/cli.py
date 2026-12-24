"""CLI entry point for OpenSymphony: ``symphony serve`` and ``symphony run``."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import socket
import sys
import threading
import time
from pathlib import Path

import httpx
import uvicorn

from . import HONEST_SECURITY_BOUNDARIES, __version__
from .config import ConfigError, SymphonyConfig, load_trusted_config
from .models import SecurityError
from .runtime.engine import SymphonyEngine
from .server.app import create_app, resolve_bind_and_auth

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_DENIED = 2
EXIT_CONFIG_OR_AUTH = 3


def _load_cli_config(path: str | None) -> SymphonyConfig:
    return load_trusted_config(Path(path) if path else None)


def _cmd_serve(args: argparse.Namespace) -> int:
    try:
        cfg = _load_cli_config(args.config)
        if args.host is not None:
            cfg.server.host = args.host
        if args.port is not None:
            cfg.server.port = args.port
        token, origin, token_path, _is_loopback = resolve_bind_and_auth(
            cfg.server, cfg.resolved_state_dir(), persist_token=True
        )
        engine = SymphonyEngine(cfg, strict_startup=args.strict_startup)
        app = create_app(engine, auth_token=token, principal_origin=origin)
    except (ConfigError, SecurityError, ValueError) as exc:
        print(f"Configuration/security error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_OR_AUTH

    print(f"OpenSymphony {__version__} listening on http://{cfg.server.host}:{cfg.server.port}")
    if token_path is not None:
        print(f"Ephemeral daemon token written (0600) to: {token_path}")
    print("Security boundaries:")
    for note in HONEST_SECURITY_BOUNDARIES:
        print(f"  - {note}")

    uvicorn.run(app, host=cfg.server.host, port=cfg.server.port, log_level="info")
    return EXIT_OK


def _read_existing_token(state_dir: Path) -> str | None:
    env_key = os.environ.get("SYMPHONY_API_KEY", "")
    if env_key:
        return env_key
    token_path = state_dir / "daemon.token"
    if token_path.exists():
        try:
            tok = token_path.read_text(encoding="utf-8").strip()
            return tok or None
        except OSError:
            return None
    return None


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _EphemeralDaemon:
    """Runs an isolated loopback server on a random free port with a private in-memory token."""

    def __init__(self, cfg: SymphonyConfig) -> None:
        self.port = _pick_free_port()
        cfg.server.host = "127.0.0.1"
        cfg.server.port = self.port
        self.token = secrets.token_urlsafe(32)
        self.base_url = f"http://127.0.0.1:{self.port}"
        engine = SymphonyEngine(cfg, strict_startup=False)
        app = create_app(
            engine,
            auth_token=self.token,
            principal_origin="local_token",
            persist_token=False,
        )
        config = uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="warning")
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(target=self._server.run, daemon=True)

    def start(self) -> None:
        self._thread.start()
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            try:
                r = httpx.get(f"{self.base_url}/v1/health", timeout=0.5, trust_env=False)
                if r.status_code == 200:
                    return
            except httpx.HTTPError:
                time.sleep(0.05)
        raise RuntimeError("Ephemeral OpenSymphony server failed to start")

    def stop(self) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=5.0)


async def _run_client(
    *,
    base_url: str,
    token: str,
    workspace: Path,
    mode: str,
    role: str | None,
    prompt: str,
    non_interactive: bool,
) -> int:
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    async with httpx.AsyncClient(
        base_url=base_url, headers=headers, trust_env=False, timeout=60.0
    ) as client:
        sess_resp = await client.post(
            "/v1/sessions",
            json={"workspace_root": str(workspace.resolve()), "mode": mode},
        )
        if sess_resp.status_code in (401, 403):
            print(f"Auth/workspace error ({sess_resp.status_code}): {sess_resp.text}", file=sys.stderr)
            return EXIT_CONFIG_OR_AUTH
        if sess_resp.status_code >= 400:
            print(f"Session error ({sess_resp.status_code}): {sess_resp.text}", file=sys.stderr)
            return EXIT_FAILED
        sid = sess_resp.json()["id"]

        run_body: dict[str, object] = {"kind": "single", "prompt": prompt}
        if role:
            run_body["role"] = role
        run_resp = await client.post(f"/v1/sessions/{sid}/runs", json=run_body)
        if run_resp.status_code >= 400:
            print(f"Run error ({run_resp.status_code}): {run_resp.text}", file=sys.stderr)
            return EXIT_CONFIG_OR_AUTH if run_resp.status_code in (401, 403) else EXIT_FAILED
        rid = run_resp.json()["id"]

        exit_code = EXIT_OK
        async with client.stream(
            "GET",
            f"/v1/runs/{rid}/events",
            headers={"Authorization": f"Bearer {token}", "Accept": "text/event-stream"},
            timeout=None,
        ) as stream:
            async for line in stream.aiter_lines():
                if not line.startswith("data:"):
                    continue
                try:
                    ev = json.loads(line[5:].strip())
                except json.JSONDecodeError:
                    continue
                etype = ev.get("type", "")
                payload = ev.get("payload") or {}
                if etype == "worker.delta":
                    sys.stdout.write(str(payload.get("text", "")))
                    sys.stdout.flush()
                elif etype == "approval.required":
                    aid = str(payload.get("approval_id", ""))
                    digest = str(payload.get("action_digest", ""))
                    if non_interactive or not sys.stdin.isatty():
                        decision = "deny"
                        exit_code = EXIT_DENIED
                    else:
                        print(
                            f"\n[Approval required] tool={payload.get('tool_name')} "
                            f"risk={payload.get('risk_level')} tainted={payload.get('tainted')}\n"
                            f"diff_preview: {payload.get('diff_preview')}\n"
                            f"taint_ids: {payload.get('taint_ids')}"
                        )
                        ans = input("Decision [y=allow_once / s=escalate_to_shield / n=deny]: ").strip().lower()
                        decision = (
                            "allow_once"
                            if ans == "y"
                            else ("escalate_to_shield" if ans == "s" else "deny")
                        )
                        if decision == "deny":
                            exit_code = EXIT_DENIED
                    await client.post(
                        f"/v1/approvals/{aid}/decide",
                        json={"decision": decision, "action_digest": digest},
                    )
                elif etype == "run.completed":
                    if not sys.stdout.isatty():
                        sys.stdout.write("\n")
                    return exit_code
                elif etype == "run.cancelled":
                    return EXIT_DENIED
                elif etype == "run.failed":
                    print(f"\nRun failed: {payload.get('error', '')}", file=sys.stderr)
                    return EXIT_FAILED
        return exit_code


def _cmd_run(args: argparse.Namespace) -> int:
    try:
        cfg = _load_cli_config(args.config)
    except (ConfigError, ValueError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_OR_AUTH

    ws = Path(args.workspace).resolve()
    # Ensure workspace is allowed when spinning up an ephemeral CLI daemon.
    ephemeral: _EphemeralDaemon | None = None
    if args.server:
        base_url = args.server.rstrip("/")
        token = _read_existing_token(cfg.resolved_state_dir())
        if not token:
            print("Missing SYMPHONY_API_KEY or daemon.token for --server", file=sys.stderr)
            return EXIT_CONFIG_OR_AUTH
    else:
        default_url = f"http://127.0.0.1:{cfg.server.port}"
        daemon_alive = False
        try:
            r = httpx.get(f"{default_url}/v1/health", timeout=0.3, trust_env=False)
            daemon_alive = r.status_code == 200
        except httpx.HTTPError:
            daemon_alive = False

        if daemon_alive:
            base_url = default_url
            token = _read_existing_token(cfg.resolved_state_dir())
            if not token:
                print("Daemon is running but token could not be read", file=sys.stderr)
                return EXIT_CONFIG_OR_AUTH
        else:
            if not any(ws == ar or str(ws).startswith(str(ar) + os.sep) for ar in cfg.workspace.resolved_allowed_roots()):
                cfg.workspace.allowed_roots = [str(ws)]
            try:
                ephemeral = _EphemeralDaemon(cfg)
                ephemeral.start()
            except (SecurityError, RuntimeError) as exc:
                print(f"Failed starting ephemeral daemon: {exc}", file=sys.stderr)
                return EXIT_CONFIG_OR_AUTH
            base_url = ephemeral.base_url
            token = ephemeral.token

    try:
        return asyncio.run(
            _run_client(
                base_url=base_url,
                token=token,
                workspace=ws,
                mode=args.mode,
                role=args.role,
                prompt=args.prompt,
                non_interactive=args.non_interactive,
            )
        )
    finally:
        if ephemeral is not None:
            ephemeral.stop()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="symphony",
        description="OpenSymphony high-concurrency heterogeneous multi-role agent engine.",
    )
    parser.add_argument("--version", action="version", version=f"opensymphony {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Run the persistent OpenSymphony HTTP/SSE daemon")
    p_serve.add_argument("--config", default=None, help="Path to trusted symphony.yaml")
    p_serve.add_argument("--host", default=None, help="Override server host")
    p_serve.add_argument("--port", type=int, default=None, help="Override server port")
    p_serve.add_argument("--strict-startup", action="store_true", help="Fail if any role key is missing")
    p_serve.set_defaults(func=_cmd_serve)

    p_run = sub.add_parser("run", help="Submit a task to a running or ephemeral OpenSymphony daemon")
    p_run.add_argument("--config", default=None, help="Path to trusted symphony.yaml")
    p_run.add_argument("--server", default=None, help="Explicit server URL (e.g. http://127.0.0.1:18792)")
    p_run.add_argument("--workspace", default=".", help="Workspace directory path")
    p_run.add_argument("--mode", choices=["plan", "build"], default="plan")
    p_run.add_argument("--role", choices=["plan", "worker", "scout", "crit", "shield"], default=None)
    p_run.add_argument("--non-interactive", action="store_true", help="Auto-deny approvals (exit 2)")
    p_run.add_argument("prompt", help="Instruction to execute")
    p_run.set_defaults(func=_cmd_run)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
