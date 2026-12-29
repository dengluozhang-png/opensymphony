"""Two-tier trusted configuration loader for OpenSymphony M1."""

from __future__ import annotations

import ipaddress
import math
import os
import posixpath
import re
import stat
import sys
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .models import (
    PrincipalRole,
    RiskLevel,
    RoleName,
    RunMode,
    SideEffect,
    TrustZone,
    WorkspaceTrust,
    normalize_key,
)
from .tools.net_guard import SSRFBlockedError, validate_ip_is_public_unicast
from .utils.pathsafe import is_within

_METHOD_CARD_RE = re.compile(r"^[a-z0-9_:/-]{1,64}$")
_MCP_SERVER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_MCP_TOOL_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
_ENV_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_AUTH_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_FORBIDDEN_MCP_ENV_KEYS = frozenset(
    {
        # Sandbox isolation keys that user config must never override.
        "HOME",
        "TMPDIR",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "PATH",
        "SYSTEMROOT",
        "COMSPEC",
        # Dynamic loader, runtime hook, shell startup, and TLS trust overrides.
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "LD_DYNAMIC_WEAK",
        "GLIBC_TUNABLES",
        "NODE_OPTIONS",
        "NODE_PATH",
        "NODE_EXTRA_CA_CERTS",
        "RUBYOPT",
        "PERL5OPT",
        "PERL5LIB",
        "BASH_ENV",
        "ENV",
        "CDPATH",
        "GCONV_PATH",
        "IFS",
        "PROMPT_COMMAND",
        "SHELL",
        "ZDOTDIR",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "DOTNET_STARTUP_HOOKS",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "GIT_SSH_COMMAND",
        "GIT_EXEC_PATH",
    }
)
_FORBIDDEN_MCP_ENV_PREFIXES = ("DYLD_", "LD_", "BASH_FUNC_", "PYTHON")
_ALT_IP_HOST_RE = re.compile(
    r"^(?:0x[0-9a-f]+|0[0-7]+|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|\d+)){0,3}$",
    re.IGNORECASE,
)
_MAX_YAML_BYTES = 64 * 1024
_SENSITIVE_PROJECT_KEYS = frozenset(
    {
        "state_dir",
        "server",
        "auth_keys",
        "providers",
        "roles",
        "governance",
        "allowed_roots",
        "trusted_roots",
        "trust_zone",
        "allowed_tools",
        "api_key_env",
        "default_trust",
        "workspace",
        "mcp",
        "mcp_servers",
        "extensions",
    }
)


class ConfigError(ValueError):
    """Raised when configuration violates schema or trust-tier rules."""


def default_trusted_config_path() -> Path:
    if sys.platform == "win32":
        base = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        return Path(base) / "opensymphony" / "symphony.yaml"
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else Path.home() / ".config"
    return base / "opensymphony" / "symphony.yaml"


def default_state_dir() -> Path:
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "opensymphony"
    xdg = os.environ.get("XDG_STATE_HOME")
    base = Path(xdg) if xdg else Path.home() / ".local" / "state"
    return base / "opensymphony"


def _expand_path(raw: str | Path) -> Path:
    return Path(os.path.expanduser(str(raw))).resolve()


def _format_host(host: str) -> str:
    clean = host.rstrip(".").lower()
    if ":" in clean and not clean.startswith("["):
        return f"[{clean}]"
    return clean


def _is_loopback_host(host: str) -> bool:
    clean = host.rstrip(".").lower()
    if clean == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped.is_loopback
    return ip.is_loopback


def normalize_precedent_scope(path_scope: str) -> str:
    s = path_scope.strip().replace("\\", "/")
    if not s or any(ch in s for ch in ("*", "?", "[", "]")):
        raise ValueError(f"Invalid or wildcard path_scope: {path_scope!r}")
    if len(s) >= 2 and s[1] == ":":
        raise ValueError(f"Absolute Windows path_scope forbidden: {path_scope!r}")
    trailing_slash = s.endswith("/")
    s = s.lstrip("/")
    norm = posixpath.normpath(s)
    if norm in ("", ".", "..") or norm.startswith("../"):
        raise ValueError(f"Invalid or traversing path_scope: {path_scope!r}")
    if trailing_slash and not norm.endswith("/"):
        norm += "/"
    return normalize_key(norm)


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AuthKeyConfig(_StrictModel):
    """Trusted multi-principal API key definition (token value read from env var only)."""

    id: str
    principal_id: str
    role: PrincipalRole
    token_env: str
    expires_at: float | None = None
    allowed_workspaces: list[str] = Field(default_factory=list)
    disabled: bool = False

    @field_validator("id", "principal_id")
    @classmethod
    def _validate_identifier(cls, value: str) -> str:
        s = value.strip()
        if not _AUTH_ID_RE.match(s):
            raise ValueError(
                f"Invalid auth identifier {value!r} (expected alphanumeric, '.', '_', '-'; max 64)"
            )
        return s

    @field_validator("token_env")
    @classmethod
    def _validate_token_env(cls, value: str) -> str:
        s = value.strip()
        if not _ENV_VAR_NAME_RE.match(s):
            raise ValueError(f"Invalid token_env variable name: {value!r}")
        if _is_forbidden_mcp_env_key(s):
            raise ValueError(f"Forbidden environment variable name for token_env: {s!r}")
        return s

    @field_validator("expires_at", mode="before")
    @classmethod
    def _validate_expires_at(cls, value: Any) -> float | None:
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("expires_at must be a finite numeric UNIX timestamp")  # noqa: TRY004
        fv = float(value)
        if not math.isfinite(fv) or fv <= 0:
            raise ValueError("expires_at must be a positive finite UNIX timestamp")
        return fv

    @field_validator("allowed_workspaces")
    @classmethod
    def _validate_allowed_workspaces(cls, value: list[str]) -> list[str]:
        if len(value) > 32:
            raise ValueError("At most 32 allowed_workspaces per auth key")
        cleaned: list[str] = []
        for entry in value:
            s = entry.strip()
            if not s or "\x00" in s:
                raise ValueError(f"Invalid workspace path in auth_key: {entry!r}")
            cleaned.append(s)
        return cleaned


class ServerConfig(_StrictModel):
    host: str = "127.0.0.1"
    port: int = Field(default=18792, ge=0, le=65535)
    allowed_hosts: list[str] = Field(default_factory=list)
    max_request_body_bytes: int = Field(default=1024 * 1024, ge=1024)
    max_concurrent_runs: int = Field(default=16, ge=1)
    max_sse_subscribers_per_run: int = Field(default=16, ge=1)
    run_rate_limit_per_minute: int = Field(default=30, ge=1)
    auth_keys: list[AuthKeyConfig] = Field(default_factory=list)

    @field_validator("auth_keys")
    @classmethod
    def _validate_auth_keys(cls, value: list[AuthKeyConfig]) -> list[AuthKeyConfig]:
        if len(value) > 64:
            raise ValueError("At most 64 auth_keys may be configured")
        seen_ids: set[str] = set()
        seen_envs: set[str] = set()
        for entry in value:
            if entry.id in seen_ids:
                raise ValueError(f"Duplicate auth_key id: {entry.id!r}")
            if entry.token_env in seen_envs:
                raise ValueError(f"Duplicate auth_key token_env: {entry.token_env!r}")
            seen_ids.add(entry.id)
            seen_envs.add(entry.token_env)
        return value


class WorkspaceConfig(_StrictModel):
    allowed_roots: list[str] = Field(default_factory=lambda: ["."])
    trusted_roots: list[str] = Field(default_factory=list)
    default_trust: WorkspaceTrust = "untrusted"
    deny_globs: list[str] = Field(default_factory=list)

    def resolved_allowed_roots(self) -> list[Path]:
        return [_expand_path(p) for p in self.allowed_roots]

    def resolved_trusted_roots(self) -> list[Path]:
        return [_expand_path(p) for p in self.trusted_roots]


class ModelPricing(_StrictModel):
    price_per_1m_in: float = Field(ge=0.0)
    price_per_1m_cached: float = Field(default=0.0, ge=0.0)
    price_per_1m_cache_write: float = Field(default=0.0, ge=0.0)
    price_per_1m_out: float = Field(ge=0.0)


class ProviderConfig(_StrictModel):
    type: Literal["openai_compat", "anthropic"]
    base_url: str
    api_key_env: str = ""
    allow_local: bool = False
    max_concurrency: int = Field(default=4, ge=1)
    connect_timeout_s: float = Field(default=10.0, gt=0.0)
    read_timeout_s: float = Field(default=120.0, gt=0.0)
    max_retries: int = Field(default=2, ge=0, le=5)
    models: dict[str, ModelPricing] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_url(self) -> ProviderConfig:
        parsed = urlparse(self.base_url)
        scheme = parsed.scheme.lower()
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("Provider base_url must not contain userinfo credentials")
        raw_host = (parsed.hostname or "").rstrip(".").lower()
        if not raw_host:
            raise ValueError(f"Provider base_url missing host: {self.base_url!r}")
        if self.allow_local:
            if scheme not in ("http", "https"):
                raise ValueError(f"Invalid scheme in provider base_url: {self.base_url!r}")
            if not _is_loopback_host(raw_host):
                raise ValueError(
                    f"Provider with allow_local=true must target loopback only, got {raw_host!r}"
                )
            return self

        if scheme != "https":
            raise ValueError(
                f"Provider base_url must use https:// unless allow_local=true: {self.base_url!r}"
            )
        # Reject alternate numeric/hex/octal/shortened IPv4 representations (e.g. 0x7f000001, 127.1).
        try:
            ipaddress.ip_address(raw_host)
            is_std_ip = True
        except ValueError:
            is_std_ip = False
        if is_std_ip:
            try:
                validate_ip_is_public_unicast(raw_host)
            except SSRFBlockedError as exc:
                raise ValueError(str(exc)) from exc
        elif _ALT_IP_HOST_RE.match(raw_host):
            raise ValueError(f"Non-canonical numeric IP host rejected: {raw_host!r}")
        return self

    def canonical_origin(self) -> str:
        parsed = urlparse(self.base_url)
        scheme = parsed.scheme.lower()
        host = _format_host(parsed.hostname or "")
        port = parsed.port or (443 if scheme == "https" else 80)
        return f"{scheme}://{host}:{port}"


class RoleConfig(_StrictModel):
    provider: str
    model: str
    trust_zone: TrustZone
    mode: Literal["read_only", "build"] = "read_only"
    max_concurrency: int = Field(default=4, ge=1)
    max_turns: int = Field(default=12, ge=1, le=100)
    shared_prefix: bool = True
    must_differ_from: list[str] = Field(default_factory=list)
    allowed_tools: list[str] = Field(default_factory=list)


class RunBudgetsConfig(_StrictModel):
    max_tool_calls: int = Field(default=60, ge=1)
    max_write_ops: int = Field(default=20, ge=0)
    max_external_calls: int = Field(default=15, ge=0)
    max_tokens_per_run: int = Field(default=200_000, ge=1)


class SessionBudgetsConfig(_StrictModel):
    max_write_ops_per_hour: int = Field(default=100, ge=0)
    max_tokens_per_hour: int = Field(default=1_000_000, ge=1)


class PolicyPrecedentConfig(_StrictModel):
    workspace_root: str
    tool_name: str
    path_scope: str
    max_risk_level: Literal["P1", "P2"]
    approved: bool
    conditions: list[str] = Field(default_factory=list)
    reasoning: str = ""
    expires_at: float | None = None

    @field_validator("path_scope")
    @classmethod
    def _validate_scope(cls, v: str) -> str:
        return normalize_precedent_scope(v)


class GovernanceConfig(_StrictModel):
    taint_escalation: bool = True
    approval_ttl_seconds: int = Field(default=300, ge=10, le=3600)
    allow_same_model_judge_for_dev: bool = False
    rate_limit_window_seconds: int = Field(default=60, ge=1)
    max_same_tool_calls_per_window: int = Field(default=15, ge=1)
    run_budgets: RunBudgetsConfig = Field(default_factory=RunBudgetsConfig)
    session_budgets: SessionBudgetsConfig = Field(default_factory=SessionBudgetsConfig)
    policy_precedents: list[PolicyPrecedentConfig] = Field(default_factory=list)


class RoleModelOverride(_StrictModel):
    provider: str
    model: str

    @field_validator("model", "provider")
    @classmethod
    def _non_empty(cls, v: str) -> str:
        s = v.strip()
        if not s:
            raise ValueError("provider and model must be non-empty")
        return s


class ProjectConfig(_StrictModel):
    """Restricted schema allowed in untrusted ``<workspace>/symphony.yaml``."""

    default_role_models: dict[str, RoleModelOverride] = Field(default_factory=dict)
    method_cards: list[str] = Field(default_factory=list)
    search_ignore_globs: list[str] = Field(default_factory=list)
    extra_deny_globs: list[str] = Field(default_factory=list)

    @field_validator("method_cards")
    @classmethod
    def _validate_cards(cls, value: list[str]) -> list[str]:
        if len(value) > 10:
            raise ValueError("method_cards cannot exceed 10 entries")
        for cid in value:
            if not _METHOD_CARD_RE.match(cid):
                raise ValueError(f"Invalid method card ID: {cid!r}")
        return value


def _is_forbidden_mcp_env_key(key: str) -> bool:
    upper = key.upper()
    if upper in _FORBIDDEN_MCP_ENV_KEYS:
        return True
    return any(upper.startswith(prefix) for prefix in _FORBIDDEN_MCP_ENV_PREFIXES)


class MCPToolPolicyConfig(_StrictModel):
    """Per-tool governance policy for an explicitly allowlisted MCP tool (trusted config only)."""

    risk_level: RiskLevel = "P0"
    side_effect: SideEffect = "external_net"
    produces_taint: bool = True
    allowed_zones: list[Literal["untrusted", "privileged"]] = Field(
        default_factory=lambda: ["privileged"]
    )
    timeout_s: float | None = Field(default=None, ge=1.0, le=300.0)
    max_calls_per_run: int = Field(default=10, ge=1, le=100)
    max_output_bytes: int = Field(default=65536, ge=1024, le=262144)
    schema_sha256: str | None = None
    description_override: str | None = None

    @field_validator("schema_sha256")
    @classmethod
    def _validate_sha(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip().lower()
        if not _SHA256_HEX_RE.match(cleaned):
            raise ValueError("schema_sha256 must be a 64-char lowercase hex SHA-256 digest")
        return cleaned

    @field_validator("description_override")
    @classmethod
    def _validate_desc_override(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if len(value.encode("utf-8")) > 512:
            raise ValueError("description_override cannot exceed 512 UTF-8 bytes")
        return value

    @model_validator(mode="after")
    def _validate_invariants(self) -> MCPToolPolicyConfig:
        if not self.allowed_zones:
            raise ValueError("MCP tool allowed_zones must not be empty")
        if self.side_effect == "external_net" and not self.produces_taint:
            raise ValueError("MCP tools with side_effect='external_net' must set produces_taint=True")
        return self


_FORBIDDEN_MCP_STATIC_HEADERS = frozenset(
    {
        "host",
        "authorization",
        "proxy-authorization",
        "proxy-connection",
        "cookie",
        "content-length",
        "content-type",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "te",
        "trailer",
        "upgrade",
        "expect",
        "origin",
        "referer",
        "mcp-session-id",
        "accept-encoding",
        "accept",
    }
)
_HTTP_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}$")
_AMBIGUOUS_NUMERIC_HOST_RE = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+))*$", re.IGNORECASE)


def _validate_https_mcp_url(raw_url: str, *, origin_only: bool = False) -> str:
    s = raw_url.strip()
    if not s or "\\" in s or any(ord(ch) <= 32 or ord(ch) == 127 for ch in s):
        raise ValueError(f"Invalid MCP URL: {raw_url!r}")
    parsed = urlparse(s)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"Remote MCP requires https:// scheme (got {parsed.scheme!r})")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Remote MCP URL must not contain embedded userinfo credentials")
    if parsed.fragment:
        raise ValueError("Remote MCP URL must not contain a fragment")
    host = parsed.hostname
    if not host or "*" in host or host.endswith("."):
        raise ValueError(f"Remote MCP URL missing valid non-wildcard host: {raw_url!r}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in remote MCP URL: {raw_url!r}") from exc
    if port is not None and port != 443:
        raise ValueError(f"Remote MCP requires standard HTTPS port 443 (got {port})")
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        try:
            validate_ip_is_public_unicast(str(literal))
        except SSRFBlockedError as exc:
            raise ValueError(str(exc)) from exc
    elif _AMBIGUOUS_NUMERIC_HOST_RE.match(host):
        raise ValueError(f"Ambiguous numeric host literal rejected: {host!r}")
    if origin_only:
        if parsed.path not in ("", "/") or parsed.query or parsed.params:
            raise ValueError(
                f"allowed_origins entry must be bare origin https://host (got {raw_url!r})"
            )
        norm_host = f"[{host.lower()}]" if ":" in host else host.lower()
        return f"https://{norm_host}"
    return s


class MCPServerConfig(_StrictModel):
    """Controlled stdio or streamable_http MCP server definition (trusted host config ONLY)."""

    transport: Literal["stdio", "streamable_http"] = "stdio"
    # stdio-only fields
    command: str = ""
    args: list[str] = Field(default_factory=list)
    env_passthrough: list[str] = Field(default_factory=list)
    env_static: dict[str, str] = Field(default_factory=dict)
    secret_env_keys: list[str] = Field(default_factory=list)
    # streamable_http-only fields
    url: str | None = None
    allowed_origins: list[str] = Field(default_factory=list)
    auth_token_env: str | None = None
    headers_static: dict[str, str] = Field(default_factory=dict)
    allow_redirects: bool = False
    # shared lifecycle/policy fields
    timeout_s: float = Field(default=30.0, ge=1.0, le=300.0)
    startup_timeout_s: float = Field(default=15.0, ge=1.0, le=120.0)
    max_in_flight: int = Field(default=4, ge=1, le=32)
    max_restarts: int = Field(default=3, ge=0, le=10)
    required: bool = False
    allowed_tools: dict[str, MCPToolPolicyConfig] = Field(default_factory=dict)

    @field_validator("command")
    @classmethod
    def _validate_command(cls, value: str) -> str:
        s = value.strip()
        if not s:
            return ""
        if "\x00" in s or "\n" in s or "\r" in s:
            raise ValueError("MCP server command must be a single-line executable")
        return s

    @field_validator("args")
    @classmethod
    def _validate_args(cls, value: list[str]) -> list[str]:
        if len(value) > 64:
            raise ValueError("MCP server args cannot exceed 64 entries")
        for arg in value:
            if "\x00" in arg:
                raise ValueError("MCP server args must not contain NUL bytes")
        return value

    @field_validator("env_passthrough", "secret_env_keys")
    @classmethod
    def _validate_env_names(cls, value: list[str]) -> list[str]:
        for name in value:
            if not _ENV_VAR_NAME_RE.match(name):
                raise ValueError(f"Invalid environment variable name: {name!r}")
            if _is_forbidden_mcp_env_key(name):
                raise ValueError(f"Forbidden loader/injection environment variable: {name!r}")
        return value

    @field_validator("env_static")
    @classmethod
    def _validate_env_static(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > 64:
            raise ValueError("env_static cannot exceed 64 entries")
        for k, v in value.items():
            if not _ENV_VAR_NAME_RE.match(k):
                raise ValueError(f"Invalid environment variable name: {k!r}")
            if _is_forbidden_mcp_env_key(k):
                raise ValueError(f"Forbidden loader/injection environment variable: {k!r}")
            if "\x00" in v:
                raise ValueError(f"env_static value for {k!r} must not contain NUL bytes")
        return value

    @field_validator("url")
    @classmethod
    def _validate_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_https_mcp_url(value, origin_only=False)

    @field_validator("allowed_origins")
    @classmethod
    def _validate_allowed_origins(cls, value: list[str]) -> list[str]:
        if len(value) > 16:
            raise ValueError("At most 16 allowed_origins per remote MCP server")
        return [_validate_https_mcp_url(o, origin_only=True) for o in value]

    @field_validator("auth_token_env")
    @classmethod
    def _validate_auth_token_env(cls, value: str | None) -> str | None:
        if value is None:
            return None
        s = value.strip()
        if not _ENV_VAR_NAME_RE.match(s):
            raise ValueError(f"Invalid auth_token_env variable name: {value!r}")
        if _is_forbidden_mcp_env_key(s):
            raise ValueError(f"Forbidden environment variable name for auth_token_env: {s!r}")
        return s

    @field_validator("headers_static")
    @classmethod
    def _validate_headers_static(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > 16:
            raise ValueError("headers_static cannot exceed 16 entries")
        for k, v in value.items():
            if not _HTTP_HEADER_NAME_RE.match(k):
                raise ValueError(f"Invalid HTTP header name: {k!r}")
            if k.lower() in _FORBIDDEN_MCP_STATIC_HEADERS:
                raise ValueError(f"Forbidden static header for remote MCP: {k!r}")
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in v):
                raise ValueError(f"Static header value for {k!r} contains control characters")
            if len(v.encode("utf-8")) > 1024:
                raise ValueError(f"Static header value for {k!r} exceeds 1024 bytes")
        return value

    @field_validator("allowed_tools")
    @classmethod
    def _validate_allowed_tools(
        cls, value: dict[str, MCPToolPolicyConfig]
    ) -> dict[str, MCPToolPolicyConfig]:
        if len(value) > 64:
            raise ValueError("At most 64 allowed_tools per MCP server")
        for tname in value:
            if tname == "*" or not _MCP_TOOL_NAME_RE.match(tname):
                raise ValueError(
                    f"Invalid MCP allowed_tool name {tname!r} (wildcards are forbidden)"
                )
        return value

    @model_validator(mode="after")
    def _validate_transport_fields(self) -> MCPServerConfig:
        if self.transport == "stdio":
            if not self.command:
                raise ValueError("stdio MCP server requires a non-empty 'command'")
            if (
                self.url is not None
                or self.allowed_origins
                or self.auth_token_env is not None
                or self.headers_static
                or self.allow_redirects
            ):
                raise ValueError("Remote HTTP fields are not permitted on transport='stdio'")
        else:
            if not self.url:
                raise ValueError("streamable_http MCP server requires a non-empty 'url'")
            if (
                self.command
                or self.args
                or self.env_passthrough
                or self.env_static
                or self.secret_env_keys
            ):
                raise ValueError("stdio fields are not permitted on transport='streamable_http'")
            if self.allowed_origins:
                parsed = urlparse(self.url)
                host = (parsed.hostname or "").lower()
                norm_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
                url_origin = f"https://{norm_host}"
                if url_origin not in self.allowed_origins:
                    raise ValueError(
                        f"Remote MCP url origin {url_origin!r} must be included in allowed_origins"
                    )
        return self


class ExtensionsConfig(_StrictModel):
    """Trusted host configuration for optional ecosystem adapters (agora-governance, hippo).

    Allowed ONLY in the host's trusted ``symphony.yaml`` (rejected in untrusted project configs).
    """

    agora_precedent_path: str | None = None
    hippo_memory_path: str | None = None
    hippo_mode: Literal["sparse"] = "sparse"
    advisory_recall_top_k: int = Field(default=3, ge=1, le=10)
    advisory_recall_min_confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    advisory_recall_in_shield: bool = True
    advisory_recall_in_approvals: bool = True

    @field_validator("agora_precedent_path", "hippo_memory_path")
    @classmethod
    def _validate_optional_path(cls, value: str | None) -> str | None:
        if value is None:
            return None
        s = value.strip()
        if not s:
            raise ValueError("Extension storage path must be a non-empty string or null")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in s):
            raise ValueError("Extension storage path must not contain control characters or NUL")
        return s

    @field_validator("advisory_recall_top_k", mode="before")
    @classmethod
    def _reject_bool_top_k(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError("advisory_recall_top_k must be an integer, not bool")  # noqa: TRY004
        return value

    @field_validator("advisory_recall_min_confidence", mode="before")
    @classmethod
    def _validate_finite_conf(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError(  # noqa: TRY004
                "advisory_recall_min_confidence must be a finite float, not bool"
            )
        if isinstance(value, (int, float)) and not math.isfinite(value):
            raise ValueError("advisory_recall_min_confidence must be finite")
        return value


class SymphonyConfig(_StrictModel):
    state_dir: str = Field(default_factory=lambda: str(default_state_dir()))
    server: ServerConfig = Field(default_factory=ServerConfig)
    workspace: WorkspaceConfig = Field(default_factory=WorkspaceConfig)
    providers: dict[str, ProviderConfig] = Field(default_factory=dict)
    roles: dict[str, RoleConfig] = Field(default_factory=dict)
    governance: GovernanceConfig = Field(default_factory=GovernanceConfig)
    mcp_servers: dict[str, MCPServerConfig] = Field(default_factory=dict)
    extensions: ExtensionsConfig = Field(default_factory=ExtensionsConfig)

    @field_validator("mcp_servers")
    @classmethod
    def _validate_mcp_servers(cls, value: dict[str, MCPServerConfig]) -> dict[str, MCPServerConfig]:
        if len(value) > 16:
            raise ValueError("At most 16 mcp_servers may be configured")
        for sid in value:
            if not _MCP_SERVER_ID_RE.match(sid):
                raise ValueError(f"Invalid MCP server ID: {sid!r}")
        return value

    @model_validator(mode="after")
    def _validate_mcp_role_isolation(self) -> SymphonyConfig:
        for role_name, role in self.roles.items():
            if role.trust_zone == "judge_isolated":
                bad = [t for t in role.allowed_tools if t.startswith("mcp__")]
                if bad:
                    raise ValueError(
                        f"judge_isolated role {role_name!r} cannot be granted MCP tools: {bad}"
                    )
        return self

    def resolved_state_dir(self) -> Path:
        return _expand_path(self.state_dir)

    def role_fingerprint(self, role_name: str) -> tuple[str, str]:
        role = self.roles[role_name]
        prov = self.providers[role.provider]
        return (prov.canonical_origin(), role.model.strip().lower())

    def validate_heterogeneity(self) -> list[str]:
        warnings: list[str] = []
        for role_name, role in self.roles.items():
            if role.provider not in self.providers:
                raise ConfigError(
                    f"Role {role_name!r} references unknown provider {role.provider!r}"
                )
            for target_name in role.must_differ_from:
                if target_name not in self.roles:
                    raise ConfigError(
                        f"Role {role_name!r} must_differ_from unknown role {target_name!r}"
                    )
                if self.role_fingerprint(role_name) == self.role_fingerprint(target_name):
                    if self.governance.allow_same_model_judge_for_dev:
                        warnings.append(
                            f"heterogeneity_degraded: role {role_name!r} shares "
                            f"(origin, model) with {target_name!r}"
                        )
                    else:
                        raise ConfigError(
                            f"Role {role_name!r} must differ from {target_name!r} "
                            f"(same normalized origin and model: {self.role_fingerprint(role_name)})"
                        )
        return warnings


def _read_yaml_nofollow(path: Path) -> str:
    if os.name == "posix":
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(str(path), flags)
        except OSError as exc:
            raise ConfigError(f"Refusing to open config {path}: {exc}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ConfigError(f"Config path is not a regular file: {path}")
            if st.st_size > _MAX_YAML_BYTES:
                raise ConfigError(f"Config file exceeds max size ({_MAX_YAML_BYTES} bytes): {path}")
            with os.fdopen(fd, "r", encoding="utf-8") as f:
                fd = -1
                return f.read(_MAX_YAML_BYTES + 1)
        finally:
            if fd >= 0:
                os.close(fd)
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ConfigError(f"Refusing symlink or non-regular config file: {path}")
    if st.st_size > _MAX_YAML_BYTES:
        raise ConfigError(f"Config file exceeds max size ({_MAX_YAML_BYTES} bytes): {path}")
    return path.read_text(encoding="utf-8")


def _safe_load_yaml(path: Path) -> dict[str, Any]:
    raw_text = _read_yaml_nofollow(path)
    try:
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in {path}: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"Expected YAML mapping in {path}, got {type(data).__name__}")
    return data


def _check_trusted_file_permissions(path: Path) -> None:
    if sys.platform == "win32":
        return
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise ConfigError(f"Trusted config must be a regular file (not symlink): {path}")
    if st.st_uid != os.getuid():
        raise ConfigError(f"Trusted config {path} is not owned by current user")
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise ConfigError(
            f"Refusing to load trusted config {path}: writable by group or others "
            f"(mode={oct(stat.S_IMODE(st.st_mode))})"
        )


def load_trusted_config(path: Path | None = None) -> SymphonyConfig:
    cfg_path = path or default_trusted_config_path()
    if not os.path.lexists(cfg_path):
        return SymphonyConfig()
    _check_trusted_file_permissions(cfg_path)
    data = _safe_load_yaml(cfg_path)
    try:
        cfg = SymphonyConfig.model_validate(data)
    except Exception as exc:
        raise ConfigError(f"Invalid trusted config {cfg_path}: {exc}") from exc
    cfg.validate_heterogeneity()
    return cfg


def load_and_merge_project_config(
    trusted: SymphonyConfig,
    workspace_root: Path,
) -> tuple[SymphonyConfig, ProjectConfig]:
    candidates = [workspace_root / "symphony.yaml", workspace_root / "symphony.yml"]
    proj_path = next((p for p in candidates if os.path.lexists(p)), None)
    if proj_path is None:
        return trusted, ProjectConfig()

    raw = _safe_load_yaml(proj_path)
    forbidden = sorted(k for k in raw if k in _SENSITIVE_PROJECT_KEYS)
    if forbidden:
        raise ConfigError(
            f"Untrusted project config {proj_path} attempts to override sensitive keys: {forbidden}"
        )

    try:
        project = ProjectConfig.model_validate(raw)
    except Exception as exc:
        raise ConfigError(f"Invalid project config {proj_path}: {exc}") from exc

    merged_roles = dict(trusted.roles)
    for role_name, override in project.default_role_models.items():
        if role_name not in merged_roles:
            raise ConfigError(f"Project config references unknown role {role_name!r}")
        target_role = merged_roles[role_name]
        if target_role.trust_zone == "judge_isolated":
            raise ConfigError(
                f"Untrusted project config cannot override judge_isolated role {role_name!r}"
            )
        if override.provider not in trusted.providers:
            raise ConfigError(
                f"Project config references unregistered provider {override.provider!r}"
            )
        merged_roles[role_name] = target_role.model_copy(
            update={"provider": override.provider, "model": override.model}
        )

    merged_deny = list(dict.fromkeys([*trusted.workspace.deny_globs, *project.extra_deny_globs]))
    merged_ws = trusted.workspace.model_copy(update={"deny_globs": merged_deny})
    merged = trusted.model_copy(update={"roles": merged_roles, "workspace": merged_ws})
    merged.validate_heterogeneity()
    return merged, project


def is_root_in_list(candidate: Path, roots: list[Path]) -> bool:
    resolved = candidate.resolve()
    return any(is_within(resolved, r.resolve()) for r in roots)


__all__ = [
    "ConfigError",
    "ExtensionsConfig",
    "GovernanceConfig",
    "MCPServerConfig",
    "MCPToolPolicyConfig",
    "ModelPricing",
    "PolicyPrecedentConfig",
    "ProjectConfig",
    "ProviderConfig",
    "RiskLevel",
    "RoleConfig",
    "RoleModelOverride",
    "RoleName",
    "RunBudgetsConfig",
    "RunMode",
    "ServerConfig",
    "SessionBudgetsConfig",
    "SymphonyConfig",
    "TrustZone",
    "WorkspaceConfig",
    "WorkspaceTrust",
    "default_state_dir",
    "default_trusted_config_path",
    "is_root_in_list",
    "load_and_merge_project_config",
    "load_trusted_config",
    "normalize_precedent_scope",
]
