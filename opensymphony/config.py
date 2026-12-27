"""Two-tier trusted configuration loader for OpenSymphony M1."""

from __future__ import annotations

import ipaddress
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

from .models import RiskLevel, RoleName, RunMode, TrustZone, WorkspaceTrust, normalize_key
from .tools.net_guard import SSRFBlockedError, validate_ip_is_public_unicast
from .utils.pathsafe import is_within

_METHOD_CARD_RE = re.compile(r"^[a-z0-9_:/-]{1,64}$")
_ALT_IP_HOST_RE = re.compile(
    r"^(?:0x[0-9a-f]+|0[0-7]+|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|\d+)){0,3}$",
    re.IGNORECASE,
)
_MAX_YAML_BYTES = 64 * 1024
_SENSITIVE_PROJECT_KEYS = frozenset(
    {
        "state_dir",
        "server",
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


class ServerConfig(_StrictModel):
    host: str = "127.0.0.1"
    port: int = Field(default=18792, ge=0, le=65535)
    allowed_hosts: list[str] = Field(default_factory=list)
    max_request_body_bytes: int = Field(default=1024 * 1024, ge=1024)
    max_concurrent_runs: int = Field(default=16, ge=1)
    max_sse_subscribers_per_run: int = Field(default=16, ge=1)
    run_rate_limit_per_minute: int = Field(default=30, ge=1)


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


class SymphonyConfig(_StrictModel):
    state_dir: str = Field(default_factory=lambda: str(default_state_dir()))
    server: ServerConfig = Field(default_factory=ServerConfig)
    workspace: WorkspaceConfig = Field(default_factory=WorkspaceConfig)
    providers: dict[str, ProviderConfig] = Field(default_factory=dict)
    roles: dict[str, RoleConfig] = Field(default_factory=dict)
    governance: GovernanceConfig = Field(default_factory=GovernanceConfig)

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
    "GovernanceConfig",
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
