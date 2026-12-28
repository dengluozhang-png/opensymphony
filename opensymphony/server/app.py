"""FastAPI app factory with forced Bearer auth, Host/Origin rebinding guards, and body limits."""

from __future__ import annotations

import ipaddress
import os
import secrets
import socket
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from ..config import ServerConfig
from ..models import Principal, SecurityError
from ..runtime.engine import SymphonyEngine
from .auth import (
    MIN_API_KEY_LENGTH,
    ResolvedAuthKey,
    load_auth_keys,
    match_auth_key,
    principal_from_key,
    validate_resolved_auth_keys,
)
from .routes import router

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})


def _is_host_all_loopback(host: str, port: int) -> bool:
    clean = host.strip().strip("[]").lower()
    if clean == "localhost":
        try:
            infos = socket.getaddrinfo(clean, port or None, type=socket.SOCK_STREAM)
        except socket.gaierror:
            return True
        for info in infos:
            ip_str = info[4][0].split("%", 1)[0]
            try:
                if not ipaddress.ip_address(ip_str).is_loopback:
                    return False
            except ValueError:
                return False
        return True
    try:
        ip = ipaddress.ip_address(clean)
        return ip.is_loopback
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(clean, port or None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SecurityError(f"Cannot resolve server host {host!r}: {exc}") from exc
    if not infos:
        raise SecurityError(f"Server host {host!r} resolved to no addresses")
    for info in infos:
        ip_str = info[4][0].split("%", 1)[0]
        try:
            if not ipaddress.ip_address(ip_str).is_loopback:
                return False
        except ValueError:
            return False
    return True


def write_ephemeral_token_file(state_dir: Path, token: str) -> Path:
    state_dir.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        os.chmod(state_dir, 0o700)
    token_path = state_dir / "daemon.token"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(token_path), flags, 0o600)
    try:
        os.write(fd, token.encode("utf-8"))
        if sys.platform != "win32":
            os.fchmod(fd, 0o600)
    finally:
        os.close(fd)
    return token_path


def resolve_bind_and_auth(
    server_cfg: ServerConfig,
    state_dir: Path,
    *,
    persist_token: bool = True,
) -> tuple[str, str, Path | None, bool]:
    """Validate bind addresses and resolve Bearer token.

    Returns ``(token, principal_origin, token_path_or_none, is_loopback)``.
    """
    is_loopback = _is_host_all_loopback(server_cfg.host, server_cfg.port)
    env_key = os.environ.get("SYMPHONY_API_KEY", "")

    if env_key:
        if len(env_key) < MIN_API_KEY_LENGTH:
            raise SecurityError(
                f"SYMPHONY_API_KEY must be at least {MIN_API_KEY_LENGTH} characters long"
            )
        return env_key, "api_key", None, is_loopback

    if not is_loopback:
        raise SecurityError(
            f"Non-loopback bind {server_cfg.host!r} requires SYMPHONY_API_KEY "
            f"(>= {MIN_API_KEY_LENGTH} chars)"
        )

    token = secrets.token_urlsafe(32)
    token_path = write_ephemeral_token_file(state_dir, token) if persist_token else None
    return token, "local_token", token_path, True


def _build_allowed_hosts(server_cfg: ServerConfig, is_loopback: bool) -> frozenset[str]:
    if not is_loopback:
        return frozenset(h.strip().lower() for h in server_cfg.allowed_hosts if h.strip())
    hosts: set[str] = set()
    port = server_cfg.port
    for h in _LOOPBACK_HOSTS:
        hosts.add(h)
        if port:
            if h == "::1":
                hosts.add(f"[::1]:{port}")
            elif h.startswith("["):
                hosts.add(f"{h}:{port}")
            else:
                hosts.add(f"{h}:{port}")
    for extra in server_cfg.allowed_hosts:
        if extra.strip():
            hosts.add(extra.strip().lower())
    return frozenset(hosts)


def _host_allowed(
    raw_host: str, allowed_hosts: frozenset[str], is_loopback: bool, bound_port: int
) -> bool:
    host = raw_host.strip().lower()
    if not host:
        return False
    if host in allowed_hosts:
        return True
    if is_loopback and bound_port == 0:
        if host.startswith("[::1]:"):
            return host[6:].isdigit()
        if ":" in host:
            name_part, port_part = host.rsplit(":", 1)
            return name_part in ("127.0.0.1", "localhost") and port_part.isdigit()
    return False


def create_app(
    engine: SymphonyEngine,
    *,
    auth_token: str | None = None,
    auth_keys: list[ResolvedAuthKey] | None = None,
    principal_origin: str = "local_token",
    persist_token: bool = False,
    allowed_hosts: list[str] | None = None,
) -> FastAPI:
    """Create the hardened FastAPI app wrapping ``SymphonyEngine``."""
    if auth_token is not None and auth_keys is not None:
        raise SecurityError("Specify either auth_token or auth_keys, not both")

    server_cfg = engine.config.server
    active_keys: list[ResolvedAuthKey]
    token_path: Path | None = None

    host_roots = engine.config.workspace.resolved_allowed_roots()
    if auth_keys is not None:
        active_keys = validate_resolved_auth_keys(auth_keys, host_roots)
        is_loopback = _is_host_all_loopback(server_cfg.host, server_cfg.port)
    elif auth_token is not None:
        if len(auth_token) < MIN_API_KEY_LENGTH:
            raise SecurityError(f"auth_token must be at least {MIN_API_KEY_LENGTH} characters")
        active_keys = [
            ResolvedAuthKey(
                key_id="default",
                principal_id="human_api" if principal_origin == "api_key" else "human_local",
                role="admin",
                origin=principal_origin,  # type: ignore[arg-type]
                token=auth_token,
            )
        ]
        is_loopback = _is_host_all_loopback(server_cfg.host, server_cfg.port)
    elif server_cfg.auth_keys:
        is_loopback = _is_host_all_loopback(server_cfg.host, server_cfg.port)
        env_sym_key = os.environ.get("SYMPHONY_API_KEY", "")
        if env_sym_key:
            engine.storage.redactor.register(env_sym_key)
        active_keys = load_auth_keys(server_cfg, host_roots)
    else:
        token, origin, token_path, is_loopback = resolve_bind_and_auth(
            server_cfg, engine.state_dir, persist_token=persist_token
        )
        active_keys = [
            ResolvedAuthKey(
                key_id="default",
                principal_id="human_api" if origin == "api_key" else "human_local",
                role="admin",
                origin=origin,  # type: ignore[arg-type]
                token=token,
            )
        ]

    for k in active_keys:
        engine.storage.redactor.register(k.token)
    eff_allowed = _build_allowed_hosts(server_cfg, is_loopback)
    if allowed_hosts:
        eff_allowed = eff_allowed | frozenset(h.strip().lower() for h in allowed_hosts)
    max_body = server_cfg.max_request_body_bytes
    bound_port = server_cfg.port

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await engine.start()
        try:
            yield
        finally:
            await engine.stop()

    app = FastAPI(title="OpenSymphony", version="0.4.0a1", lifespan=lifespan)
    app.state.engine = engine
    app.state.token_path = token_path

    @app.middleware("http")
    async def security_middleware(request: Request, call_next: Any):
        # 1. Host header validation (DNS rebinding guard).
        raw_host = request.headers.get("host", "")
        if not _host_allowed(raw_host, eff_allowed, is_loopback, bound_port):
            return JSONResponse(status_code=403, content={"detail": "Forbidden Host header"})

        # 2. CSRF / cross-origin guard (no CORS enabled by default).
        if request.headers.get("origin"):
            return JSONResponse(status_code=403, content={"detail": "Cross-origin requests denied"})
        if request.headers.get("sec-fetch-site", "").lower() == "cross-site":
            return JSONResponse(status_code=403, content={"detail": "Cross-site requests denied"})

        # 3. Reject token smuggling via query parameters.
        if "token" in request.query_params or "api_key" in request.query_params:
            return JSONResponse(
                status_code=401, content={"detail": "Credentials must not be passed in query string"}
            )

        # 4. Bearer authentication on all /v1/* routes except GET /v1/health.
        path = request.url.path
        is_health = path == "/v1/health" and request.method == "GET"
        if not is_health:
            auth_header = request.headers.get("authorization", "")
            if not auth_header.startswith("Bearer "):
                return JSONResponse(status_code=401, content={"detail": "Missing Bearer token"})
            presented = auth_header[7:].strip()
            matched_key, auth_err = match_auth_key(presented, active_keys)
            if matched_key is None:
                return JSONResponse(status_code=401, content={"detail": auth_err})
            request.state.principal = principal_from_key(matched_key)
        else:
            request.state.principal = Principal(id="health", origin="local_token", role="viewer")

        # 5. Enforce streaming body size cap (handles chunked bodies) & JSON Content-Type.
        if request.method in ("POST", "PATCH", "PUT"):
            cl = request.headers.get("content-length")
            if cl is not None:
                try:
                    if int(cl) > max_body:
                        return JSONResponse(
                            status_code=413, content={"detail": "Request body exceeds limit"}
                        )
                except ValueError:
                    return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length"})
            chunks: list[bytes] = []
            total = 0
            async for chunk in request.stream():
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_body:
                    return JSONResponse(
                        status_code=413, content={"detail": "Request body exceeds limit"}
                    )
                chunks.append(chunk)
            body_bytes = b"".join(chunks)
            request._body = body_bytes  # Cache so downstream route handlers can read normally.
            if body_bytes:
                ctype = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
                if ctype != "application/json":
                    return JSONResponse(
                        status_code=415,
                        content={"detail": "Content-Type must be application/json"},
                    )

        return await call_next(request)

    app.include_router(router)
    return app


__all__ = [
    "MIN_API_KEY_LENGTH",
    "create_app",
    "resolve_bind_and_auth",
    "write_ephemeral_token_file",
]
