"""CLI entry point for OpenSymphony: ``symphony serve`` and ``symphony run``."""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import os
import secrets
import socket
import stat
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlparse

import httpx
import uvicorn

from . import HONEST_SECURITY_BOUNDARIES, __version__
from .config import ConfigError, SymphonyConfig, default_trusted_config_path, load_trusted_config
from .models import SecurityError
from .runtime.engine import SymphonyEngine
from .server.app import create_app, resolve_bind_and_auth
from .server.auth import load_auth_keys
from .utils.pathsafe import is_within

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_DENIED = 2
EXIT_CONFIG_OR_AUTH = 3
MAX_SSE_RECONNECTS = 5


def _load_cli_config(path: str | None) -> tuple[SymphonyConfig, Path | None]:
    explicit = Path(path).resolve() if path else None
    return load_trusted_config(explicit), explicit


def _is_url_loopback(url: str) -> bool:
    parsed = urlparse(url)
    host = (parsed.hostname or "").strip().strip("[]").lower()
    if not host:
        return False
    if host == "localhost":
        try:
            infos = socket.getaddrinfo(host, parsed.port or None, type=socket.SOCK_STREAM)
        except OSError:
            return False
        if not infos:
            return False
        try:
            return all(
                ipaddress.ip_address(str(info[4][0]).split("%", 1)[0]).is_loopback for info in infos
            )
        except ValueError:
            return False
    try:
        return ipaddress.ip_address(host.split("%", 1)[0]).is_loopback
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, parsed.port or None, type=socket.SOCK_STREAM)
    except OSError:
        return False
    if not infos:
        return False
    try:
        return all(
            ipaddress.ip_address(str(info[4][0]).split("%", 1)[0]).is_loopback for info in infos
        )
    except ValueError:
        return False


def _read_token_file_safe(token_path: Path) -> str | None:
    if not os.path.lexists(token_path):
        return None
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(token_path), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if sys.platform != "win32" and (st.st_mode & (stat.S_IRWXG | stat.S_IRWXO)):
            return None
        raw = os.read(fd, 4096)
        tok = raw.decode("utf-8", errors="ignore").strip()
        return tok or None
    except OSError:
        return None
    finally:
        os.close(fd)


def _resolve_client_token(server_url: str, state_dir: Path) -> tuple[str | None, str]:
    """Resolve client Bearer token safely; never send loopback daemon.token to remote/HTTP."""
    parsed = urlparse(server_url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return None, f"Unsupported server scheme: {scheme!r}"
    is_lb = _is_url_loopback(server_url)
    env_key = os.environ.get("SYMPHONY_API_KEY", "")
    if not is_lb:
        if scheme != "https":
            return None, "Refusing to send credentials over plaintext http:// to non-loopback server"
        if not env_key:
            return None, "Non-loopback --server requires SYMPHONY_API_KEY (never sends daemon.token)"
        return env_key, ""
    if env_key:
        return env_key, ""
    tok = _read_token_file_safe(state_dir / "daemon.token")
    if not tok:
        return None, "Missing SYMPHONY_API_KEY or safe 0600 daemon.token"
    return tok, ""


def _cmd_serve(args: argparse.Namespace) -> int:
    try:
        cfg, explicit_path = _load_cli_config(args.config)
        if args.host is not None:
            cfg.server.host = args.host
        if args.port is not None:
            cfg.server.port = args.port
        engine = SymphonyEngine(
            cfg,
            config_path=explicit_path,
            strict_startup=args.strict_startup,
        )
        token_path: Path | None = None
        if cfg.server.auth_keys:
            loaded_keys = load_auth_keys(cfg.server, cfg.workspace.resolved_allowed_roots())
            app = create_app(engine, auth_keys=loaded_keys)
            auth_mode = f"multi-principal RBAC ({len(loaded_keys)} enabled key(s))"
        else:
            token, origin, token_path, _is_loopback = resolve_bind_and_auth(
                cfg.server, cfg.resolved_state_dir(), persist_token=True
            )
            app = create_app(engine, auth_token=token, principal_origin=origin)
            auth_mode = f"single-token ({origin})"
    except (ConfigError, SecurityError, ValueError) as exc:
        print(f"Configuration/security error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_OR_AUTH

    print(
        f"OpenSymphony {__version__} listening on http://{cfg.server.host}:{cfg.server.port} "
        f"[auth={auth_mode}]"
    )
    if token_path is not None:
        print(f"Ephemeral daemon token written (0600) to: {token_path}")
    print("Security boundaries:")
    for note in HONEST_SECURITY_BOUNDARIES:
        print(f"  - {note}")

    uvicorn.run(app, host=cfg.server.host, port=cfg.server.port, log_level="info")
    return EXIT_OK


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _EphemeralDaemon:
    """Runs an isolated loopback server on a random free port with a private in-memory token."""

    def __init__(self, cfg: SymphonyConfig, *, config_path: Path | None = None) -> None:
        self.port = _pick_free_port()
        cfg.server.host = "127.0.0.1"
        cfg.server.port = self.port
        self.token = secrets.token_urlsafe(32)
        self.base_url = f"http://127.0.0.1:{self.port}"
        engine = SymphonyEngine(cfg, config_path=config_path, strict_startup=False)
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
    transport: httpx.AsyncBaseTransport | None = None,
) -> int:
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    async with httpx.AsyncClient(
        base_url=base_url,
        headers=headers,
        trust_env=False,
        timeout=60.0,
        transport=transport,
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
        last_event_id = 0
        saw_terminal = False
        for attempt in range(MAX_SSE_RECONNECTS + 1):
            sse_headers = {"Authorization": f"Bearer {token}", "Accept": "text/event-stream"}
            if last_event_id > 0:
                sse_headers["Last-Event-ID"] = str(last_event_id)
            async with client.stream(
                "GET", f"/v1/runs/{rid}/events", headers=sse_headers, timeout=None
            ) as stream:
                if stream.status_code >= 400:
                    print(f"SSE error ({stream.status_code})", file=sys.stderr)
                    return EXIT_FAILED
                async for line in stream.aiter_lines():
                    if line.startswith("id:"):
                        raw_id = line[3:].strip()
                        if raw_id.isdigit():
                            last_event_id = max(last_event_id, int(raw_id))
                        continue
                    if not line.startswith("data:"):
                        continue
                    try:
                        ev = json.loads(line[5:].strip())
                    except json.JSONDecodeError:
                        continue
                    if isinstance(ev.get("seq"), int):
                        last_event_id = max(last_event_id, int(ev["seq"]))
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
                            ans = (
                                await asyncio.to_thread(
                                    input,
                                    "Decision [y=allow_once / s=escalate_to_shield / n=deny]: ",
                                )
                            ).strip().lower()
                            decision = (
                                "allow_once"
                                if ans == "y"
                                else ("escalate_to_shield" if ans == "s" else "deny")
                            )
                            if decision == "deny":
                                exit_code = EXIT_DENIED
                        dec_resp = await client.post(
                            f"/v1/approvals/{aid}/decide",
                            json={"decision": decision, "action_digest": digest},
                        )
                        if dec_resp.status_code >= 400:
                            print(
                                f"\nApproval decision failed ({dec_resp.status_code}): {dec_resp.text}",
                                file=sys.stderr,
                            )
                            return EXIT_FAILED
                    elif etype == "run.completed":
                        saw_terminal = True
                        if not sys.stdout.isatty():
                            sys.stdout.write("\n")
                        return exit_code
                    elif etype == "run.cancelled":
                        return EXIT_DENIED
                    elif etype == "run.failed":
                        print(f"\nRun failed: {payload.get('error', '')}", file=sys.stderr)
                        return EXIT_FAILED
            if not saw_terminal and attempt < MAX_SSE_RECONNECTS:
                await asyncio.sleep(0.05)

        # Fallback: verify final run state after exhausting SSE reconnects.
        final_resp = await client.get(f"/v1/runs/{rid}")
        if final_resp.status_code == 200:
            st = final_resp.json().get("status")
            if st == "completed":
                return exit_code
            if st == "cancelled":
                return EXIT_DENIED
        print("SSE stream disconnected before terminal run event", file=sys.stderr)
        return EXIT_FAILED


def _acquire_daemon_connection(
    args: argparse.Namespace,
    cfg: SymphonyConfig,
    explicit_path: Path | None,
    ws: Path,
) -> tuple[str | None, str | None, _EphemeralDaemon | None, str]:
    if args.server:
        base_url = args.server.rstrip("/")
        token, err = _resolve_client_token(base_url, cfg.resolved_state_dir())
        return (base_url, token, None, "") if token else (None, None, None, err)

    default_url = f"http://127.0.0.1:{cfg.server.port}"
    daemon_alive = False
    try:
        r = httpx.get(f"{default_url}/v1/health", timeout=0.3, trust_env=False)
        daemon_alive = r.status_code == 200
    except httpx.HTTPError:
        daemon_alive = False

    if daemon_alive:
        token, err = _resolve_client_token(default_url, cfg.resolved_state_dir())
        return (default_url, token, None, "") if token else (None, None, None, err)

    has_trusted_file = explicit_path is not None or os.path.lexists(default_trusted_config_path())
    allowed = cfg.workspace.resolved_allowed_roots()
    if not has_trusted_file and not any(ws == ar or is_within(ws, ar) for ar in allowed):
        cfg.workspace.allowed_roots = [str(ws)]
    try:
        ephemeral = _EphemeralDaemon(cfg, config_path=explicit_path)
        ephemeral.start()
    except (SecurityError, RuntimeError) as exc:
        return None, None, None, f"Failed starting ephemeral daemon: {exc}"
    return ephemeral.base_url, ephemeral.token, ephemeral, ""


def _cmd_run(args: argparse.Namespace) -> int:
    try:
        cfg, explicit_path = _load_cli_config(args.config)
    except (ConfigError, ValueError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_OR_AUTH

    ws = Path(args.workspace).resolve()
    base_url, token, ephemeral, err = _acquire_daemon_connection(args, cfg, explicit_path, ws)
    if not base_url or not token:
        print(err, file=sys.stderr)
        return EXIT_CONFIG_OR_AUTH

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


def _cmd_tui(args: argparse.Namespace) -> int:
    try:
        from .tui.app import SymphonyTUI
        from .tui.client import SymphonyAPIClient
    except ImportError:
        print(
            "Textual is required for `symphony tui`. Install with: pip install 'opensymphony[tui]'",
            file=sys.stderr,
        )
        return EXIT_CONFIG_OR_AUTH

    try:
        cfg, explicit_path = _load_cli_config(args.config)
    except (ConfigError, ValueError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_OR_AUTH

    ws = Path(args.workspace).resolve()
    base_url, token, ephemeral, err = _acquire_daemon_connection(args, cfg, explicit_path, ws)
    if not base_url or not token:
        print(err, file=sys.stderr)
        return EXIT_CONFIG_OR_AUTH

    async def _launch() -> None:
        client = SymphonyAPIClient(base_url=base_url, token=token)
        try:
            app = SymphonyTUI(client, workspace_root=str(ws), initial_mode=args.mode)
            await app.run_async()
        finally:
            await client.aclose()

    try:
        asyncio.run(_launch())
        return EXIT_OK
    except KeyboardInterrupt:
        return EXIT_DENIED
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

    p_tui = sub.add_parser("tui", help="Launch the interactive multi-track Textual TUI")
    p_tui.add_argument("--config", default=None, help="Path to trusted symphony.yaml")
    p_tui.add_argument("--server", default=None, help="Explicit server URL (e.g. http://127.0.0.1:18792)")
    p_tui.add_argument("--workspace", default=".", help="Workspace directory path")
    p_tui.add_argument("--mode", choices=["plan", "build"], default="plan")
    p_tui.set_defaults(func=_cmd_tui)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
