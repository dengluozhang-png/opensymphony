"""FastAPI /v1 HTTP server, auth middleware, and lossless SSE streaming."""

from .app import MIN_API_KEY_LENGTH, create_app, resolve_bind_and_auth, write_ephemeral_token_file
from .auth import (
    ROLE_RANK,
    ResolvedAuthKey,
    ensure_workspace_permitted,
    is_workspace_permitted,
    load_auth_keys,
    match_auth_key,
    require_role,
    validate_resolved_auth_keys,
)
from .routes import router
from .sse import EventBroker, format_sse_frame, stream_run_events

__all__ = [
    "MIN_API_KEY_LENGTH",
    "ROLE_RANK",
    "EventBroker",
    "ResolvedAuthKey",
    "create_app",
    "ensure_workspace_permitted",
    "format_sse_frame",
    "is_workspace_permitted",
    "load_auth_keys",
    "match_auth_key",
    "require_role",
    "resolve_bind_and_auth",
    "router",
    "stream_run_events",
    "validate_resolved_auth_keys",
    "write_ephemeral_token_file",
]
