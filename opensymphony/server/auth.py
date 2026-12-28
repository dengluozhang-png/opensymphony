"""Multi-principal RBAC, scoped API key loading, and workspace authorization helpers."""

from __future__ import annotations

import hmac
import os
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from fastapi import HTTPException, Request

from ..config import ServerConfig
from ..models import Principal, PrincipalRole, SecurityError
from ..utils.pathsafe import is_within

MIN_API_KEY_LENGTH = 32
ROLE_RANK: dict[str, int] = {
    "viewer": 1,
    "operator": 2,
    "admin": 3,
}


@dataclass(frozen=True)
class ResolvedAuthKey:
    """Validated runtime representation of an API credential (never serialized)."""

    key_id: str
    principal_id: str
    role: PrincipalRole
    origin: Literal["human", "agent", "local_token", "api_key"]
    token: str
    expires_at: float | None = None
    allowed_workspaces: tuple[str, ...] = ()


def _resolve_key_workspaces(
    raw_workspaces: Sequence[str], host_allowed_roots: Sequence[Path]
) -> tuple[str, ...]:
    if not raw_workspaces:
        return ()
    resolved_host = [p.resolve() for p in host_allowed_roots]
    out: list[str] = []
    for raw in raw_workspaces:
        if not raw or not raw.strip() or "\x00" in raw or raw.strip() == "*":
            raise SecurityError(f"Invalid auth_key workspace path: {raw!r}")
        try:
            candidate = Path(os.path.expanduser(raw)).resolve()
        except (OSError, ValueError) as exc:
            raise SecurityError(f"Cannot resolve auth_key workspace {raw!r}: {exc}") from exc
        if not any(is_within(candidate, hroot) for hroot in resolved_host):
            raise SecurityError(
                f"auth_key workspace {raw!r} is outside host workspace.allowed_roots"
            )
        out.append(str(candidate))
    return tuple(out)


def _validate_token_secret(key_id: str, token: str) -> None:
    if len(token) < MIN_API_KEY_LENGTH:
        raise SecurityError(
            f"auth_key {key_id!r} must be at least {MIN_API_KEY_LENGTH} characters long"
        )
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in token):
        raise SecurityError(
            f"auth_key {key_id!r} token must not contain whitespace or control characters"
        )


def validate_resolved_auth_keys(
    keys: Sequence[ResolvedAuthKey],
    host_allowed_roots: Sequence[Path],
) -> list[ResolvedAuthKey]:
    """Validate uniqueness, token hygiene, and workspace bounds for resolved auth keys."""
    if not keys:
        raise SecurityError("auth_keys must not be empty")
    seen_ids: set[str] = set()
    validated: list[ResolvedAuthKey] = []
    for entry in keys:
        if not entry.key_id or not entry.key_id.strip():
            raise SecurityError("auth_key key_id must be non-empty")
        if entry.key_id in seen_ids:
            raise SecurityError(f"Duplicate auth_key id: {entry.key_id!r}")
        _validate_token_secret(entry.key_id, entry.token)
        for existing in validated:
            if hmac.compare_digest(existing.token.encode("utf-8"), entry.token.encode("utf-8")):
                raise SecurityError(
                    f"Duplicate secret token value shared by auth_keys "
                    f"{existing.key_id!r} and {entry.key_id!r}"
                )
        ws_tuple = _resolve_key_workspaces(entry.allowed_workspaces, host_allowed_roots)
        seen_ids.add(entry.key_id)
        validated.append(
            ResolvedAuthKey(
                key_id=entry.key_id,
                principal_id=entry.principal_id,
                role=entry.role,
                origin=entry.origin,
                token=entry.token,
                expires_at=entry.expires_at,
                allowed_workspaces=ws_tuple,
            )
        )
    return validated


def load_auth_keys(
    server_cfg: ServerConfig,
    host_allowed_roots: Sequence[Path],
) -> list[ResolvedAuthKey]:
    """Resolve enabled ``server.auth_keys`` from environment variables (fail-closed)."""
    resolved: list[ResolvedAuthKey] = []
    referenced_envs: set[str] = set()
    for entry in server_cfg.auth_keys:
        if entry.disabled:
            continue
        referenced_envs.add(entry.token_env)
        token = os.environ.get(entry.token_env, "")
        if not token:
            raise SecurityError(
                f"Missing environment variable {entry.token_env!r} for auth_key {entry.id!r}"
            )
        resolved.append(
            ResolvedAuthKey(
                key_id=entry.id,
                principal_id=entry.principal_id,
                role=entry.role,
                origin="api_key",
                token=token,
                expires_at=entry.expires_at,
                allowed_workspaces=tuple(entry.allowed_workspaces),
            )
        )
    if not resolved:
        raise SecurityError(
            "server.auth_keys is configured but contains no enabled keys (fail-closed)"
        )
    # Fail closed if SYMPHONY_API_KEY is set alongside auth_keys without being referenced.
    if os.environ.get("SYMPHONY_API_KEY", "") and "SYMPHONY_API_KEY" not in referenced_envs:
        raise SecurityError(
            "SYMPHONY_API_KEY is set alongside server.auth_keys but is not referenced by any "
            "enabled auth_key token_env; unset it or reference it explicitly"
        )
    return validate_resolved_auth_keys(resolved, host_allowed_roots)


def match_auth_key(
    presented: str,
    keys: Sequence[ResolvedAuthKey],
    *,
    now: float | None = None,
) -> tuple[ResolvedAuthKey | None, str]:
    """Match a Bearer token across all keys in constant time; reject ambiguous or expired keys."""
    presented_bytes = presented.encode("utf-8")
    matched: ResolvedAuthKey | None = None
    match_count = 0
    for key in keys:
        if hmac.compare_digest(presented_bytes, key.token.encode("utf-8")):
            matched = key
            match_count += 1
    if match_count > 1:
        return None, "Ambiguous Bearer token"
    if matched is None:
        return None, "Invalid Bearer token"
    current = time.time() if now is None else now
    if matched.expires_at is not None and current >= matched.expires_at:
        return None, "Bearer token expired"
    return matched, ""


def principal_from_key(key: ResolvedAuthKey) -> Principal:
    return Principal(
        id=key.principal_id,
        origin=key.origin,
        role=key.role,
        key_id=key.key_id,
        allowed_workspaces=key.allowed_workspaces,
    )


def require_role(min_role: PrincipalRole) -> Callable[[Request], Principal]:
    """FastAPI dependency enforcing minimum RBAC role on the authenticated Principal."""
    needed = ROLE_RANK[min_role]

    def _dependency(request: Request) -> Principal:
        principal: Principal | None = getattr(request.state, "principal", None)
        if principal is None:
            raise HTTPException(status_code=401, detail="Missing authenticated principal")
        actual = ROLE_RANK.get(principal.role, 0)
        if actual < needed:
            raise HTTPException(
                status_code=403,
                detail=f"Role {principal.role!r} does not have required {min_role!r} access",
            )
        return principal

    return _dependency


def is_workspace_permitted(principal: Principal, workspace_root: str) -> bool:
    """Return True if ``workspace_root`` is within ``principal.allowed_workspaces`` (or unrestricted)."""
    if not workspace_root or "\x00" in workspace_root:
        return False
    if not principal.allowed_workspaces:
        return True
    if workspace_root.strip() == "*":
        return False
    try:
        target = Path(os.path.expanduser(workspace_root)).resolve()
    except (OSError, ValueError):
        return False
    for allowed in principal.allowed_workspaces:
        try:
            if is_within(target, Path(os.path.expanduser(allowed)).resolve()):
                return True
        except (OSError, ValueError):
            continue
    return False


def ensure_workspace_permitted(principal: Principal, workspace_root: str) -> None:
    if not workspace_root or "\x00" in workspace_root:
        raise HTTPException(status_code=400, detail="Invalid workspace_root")
    if not is_workspace_permitted(principal, workspace_root):
        raise HTTPException(
            status_code=403,
            detail="Principal is not authorized for this workspace",
        )


__all__ = [
    "MIN_API_KEY_LENGTH",
    "ROLE_RANK",
    "ResolvedAuthKey",
    "ensure_workspace_permitted",
    "is_workspace_permitted",
    "load_auth_keys",
    "match_auth_key",
    "principal_from_key",
    "require_role",
    "validate_resolved_auth_keys",
]
