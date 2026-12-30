"""Controlled MCP bridge: capability-gated ToolAdapter and Engine lifecycle manager."""

from __future__ import annotations

import json
import os
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx

from ..config import MCPServerConfig, MCPToolPolicyConfig
from ..governance.manifest import ToolManifest, ToolRegistry
from ..storage.redaction import SecretRegistry
from ..tools.base import BaseTool, ToolExecContext, ToolResult
from .http_client import RemoteMCPClient
from .schema_validator import (
    MAX_MCP_DESCRIPTION_BYTES,
    MCPValidationError,
    compute_tool_schema_sha256,
    sanitize_mcp_text,
    sanitize_tool_schema,
    truncate_utf8,
    validate_mcp_arguments,
)
from .stdio_client import (
    MCPCircuitOpenError,
    MCPError,
    MCPServerState,
    MCPTimeoutError,
    StdioMCPClient,
)


class _MCPClientProtocol(Protocol):
    @property
    def state(self) -> MCPServerState: ...
    @property
    def degraded(self) -> bool: ...
    @property
    def last_error(self) -> str: ...
    @property
    def list_changed_ignored(self) -> int: ...
    def set_expected_tool_hashes(self, hashes: dict[str, str]) -> None: ...
    async def start(self) -> list[dict[str, Any]]: ...
    async def call_tool(
        self, tool_name: str, arguments: dict[str, Any], *, timeout_s: float
    ) -> dict[str, Any]: ...
    async def stop(self) -> None: ...

MAX_MCP_CONTENT_BLOCKS = 256
_OUTER_GATE_TIMEOUT_HEADROOM_S = 1.5
_SENSITIVE_ENV_SUBSTRINGS = (
    "KEY",
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "CRED",
    "AUTH",
    "PRIVATE",
    "BEARER",
    "DSN",
    "COOKIE",
    "HMAC",
    "JWT",
)


def mcp_registered_tool_name(server_id: str, remote_tool_name: str) -> str:
    return f"mcp__{server_id}__{remote_tool_name}"


@dataclass(frozen=True)
class FrozenMCPTool:
    """Immutable startup snapshot of an allowlisted MCP tool."""

    registered_name: str
    server_id: str
    remote_name: str
    description: str
    parameters_schema: dict[str, Any]
    schema_sha256: str
    policy: MCPToolPolicyConfig


def _flatten_mcp_call_result(
    raw_result: dict[str, Any],
    *,
    byte_limit: int,
    max_blocks: int = MAX_MCP_CONTENT_BLOCKS,
) -> tuple[str, bool]:
    """Flatten MCP CallToolResult content blocks into bounded plain text (drops binary blobs)."""
    parts: list[str] = []
    acc_bytes = 0
    soft_cap = byte_limit + 1024
    early_truncated = False

    def _append_bounded(piece: str) -> bool:
        nonlocal acc_bytes, early_truncated
        encoded = piece.encode("utf-8")
        if acc_bytes + len(encoded) > soft_cap:
            rem = max(0, soft_cap - acc_bytes)
            if rem > 0:
                clipped, _ = truncate_utf8(piece, rem)
                parts.append(clipped)
                acc_bytes += len(clipped.encode("utf-8"))
            early_truncated = True
            return False
        parts.append(piece)
        acc_bytes += len(encoded) + 1
        return True

    content = raw_result.get("content")
    if isinstance(content, list):
        for idx, block in enumerate(content):
            if idx >= max_blocks:
                early_truncated = True
                break
            if not isinstance(block, dict):
                continue
            btype = block.get("type")
            if btype == "text" and isinstance(block.get("text"), str):
                piece = block["text"]
            elif btype == "resource" and isinstance(block.get("resource"), dict):
                res = block["resource"]
                if isinstance(res.get("text"), str):
                    piece = res["text"]
                else:
                    piece = "[omitted binary resource block]"
            else:
                safe_type = sanitize_mcp_text(str(btype), max_bytes=32) or "unknown"
                piece = f"[omitted non-text block: {safe_type}]"
            if not _append_bounded(piece):
                break

    structured = raw_result.get("structuredContent")
    if structured is not None and not early_truncated:
        try:
            s_text = json.dumps(
                structured,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            )
        except (TypeError, ValueError):
            s_text = str(structured)[:soft_cap]
        _append_bounded(s_text)

    return "\n".join(parts), early_truncated


class MCPToolAdapter(BaseTool):
    """Capability-gated adapter bridging one allowlisted MCP tool into ExecutionGate."""

    def __init__(
        self,
        frozen: FrozenMCPTool,
        client: _MCPClientProtocol,
        *,
        timeout_s: float,
        redact_fn: Callable[[str], str] | None = None,
    ) -> None:
        self._frozen = frozen
        self._client = client
        self._timeout_s = timeout_s
        self._redact_fn = redact_fn
        self.name = frozen.registered_name
        self.description = frozen.description
        self.parameters_schema = frozen.parameters_schema  # type: ignore[misc]

    async def _run(self, params: dict[str, Any], ctx: ToolExecContext) -> ToolResult:
        try:
            validated = validate_mcp_arguments(params, self._frozen.parameters_schema)
        except MCPValidationError as exc:
            return ToolResult(status="denied", error=f"Invalid MCP arguments: {exc}")

        try:
            raw_result = await self._client.call_tool(
                self._frozen.remote_name,
                validated,
                timeout_s=self._timeout_s,
            )
        except MCPTimeoutError:
            return ToolResult(
                status="timeout",
                error=f"MCP tool {self.name!r} timed out after {self._timeout_s}s",
            )
        except MCPCircuitOpenError:
            return ToolResult(
                status="error",
                error=f"MCP server {self._frozen.server_id!r} is degraded (circuit open)",
            )
        except MCPError as exc:
            return ToolResult(
                status="error",
                error=f"MCP tool call failed ({type(exc).__name__})",
            )

        byte_limit = min(ctx.max_output_bytes, self._frozen.policy.max_output_bytes)
        raw_text, early_truncated = _flatten_mcp_call_result(raw_result, byte_limit=byte_limit)
        if self._redact_fn is not None:
            raw_text = self._redact_fn(raw_text)
        bounded_text, end_truncated = truncate_utf8(raw_text, byte_limit)
        was_truncated = early_truncated or end_truncated
        is_error = bool(raw_result.get("isError", False))

        meta: dict[str, Any] = {
            "mcp_server": self._frozen.server_id,
            "mcp_tool": self._frozen.remote_name,
            "source_uri": f"mcp://{self._frozen.server_id}/{self._frozen.remote_name}",
            "truncated": was_truncated,
        }
        if is_error:
            err_msg, _ = truncate_utf8(bounded_text or "MCP tool returned isError=true", 2048)
            return ToolResult(
                status="error",
                error=err_msg,
                metadata={**meta, "taint_from_error": True},
            )
        return ToolResult(
            status="completed",
            output={"text": bounded_text, "truncated": was_truncated},
            metadata=meta,
        )


@dataclass
class _ManagedServer:
    server_id: str
    config: MCPServerConfig
    client: _MCPClientProtocol
    frozen_tools: list[FrozenMCPTool] = field(default_factory=list)
    rejected_tools: dict[str, str] = field(default_factory=dict)


class MCPBridgeManager:
    """Manages configured stdio and streamable_http MCP servers and statically registers frozen tools."""

    def __init__(
        self,
        servers_cfg: dict[str, MCPServerConfig],
        *,
        registry: ToolRegistry,
        redactor: SecretRegistry,
        resolver: Callable[[str, int], Awaitable[list[str]]] | None = None,
        transport_factory: Callable[[str], httpx.AsyncBaseTransport] | None = None,
    ) -> None:
        self._servers_cfg = dict(servers_cfg)
        self._registry = registry
        self._redactor = redactor
        self._resolver = resolver
        self._transport_factory = transport_factory
        self._managed: dict[str, _ManagedServer] = {}
        self._registered_tool_names: list[str] = []

    def _register_mcp_secrets(self, cfg: MCPServerConfig) -> None:
        if cfg.auth_token_env:
            token = os.environ.get(cfg.auth_token_env)
            if token:
                self._redactor.register(token)
        explicit = set(cfg.secret_env_keys)

        def _is_secret_key(k: str) -> bool:
            if k in explicit:
                return True
            u = k.upper()
            return any(tok in u for tok in _SENSITIVE_ENV_SUBSTRINGS)

        for key, val in cfg.headers_static.items():
            if _is_secret_key(key) and val:
                self._redactor.register(val)
        for key in cfg.env_passthrough:
            if _is_secret_key(key):
                val = os.environ.get(key)
                if val:
                    self._redactor.register(val)
        for key, val in cfg.env_static.items():
            if _is_secret_key(key) and val:
                self._redactor.register(val)

    async def start(self) -> None:
        """Start all configured MCP servers, freeze allowlisted tools, and register into ToolRegistry."""
        for server_id, scfg in self._servers_cfg.items():
            self._register_mcp_secrets(scfg)
            client: _MCPClientProtocol
            if scfg.transport == "streamable_http":
                client = RemoteMCPClient(
                    server_id,
                    scfg,
                    redact_fn=self._redactor.redact_text,
                    register_secret_fn=self._redactor.register,
                    resolver=self._resolver,
                    transport_factory=self._transport_factory,
                )
            else:
                client = StdioMCPClient(
                    server_id,
                    scfg,
                    redact_fn=self._redactor.redact_text,
                )
            managed = _ManagedServer(server_id=server_id, config=scfg, client=client)
            self._managed[server_id] = managed
            try:
                raw_tools = await client.start()
            except Exception:
                if scfg.required:
                    await self.stop()
                    raise
                continue

            by_remote_name: dict[str, dict[str, Any]] = {}
            duplicate_names: set[str] = set()
            for item in raw_tools:
                rname = item.get("name")
                if not isinstance(rname, str) or not rname:
                    continue
                if rname in by_remote_name:
                    duplicate_names.add(rname)
                else:
                    by_remote_name[rname] = item

            def _reject(name: str, reason: str, target: _ManagedServer = managed) -> None:
                safe_reason = sanitize_mcp_text(
                    self._redactor.redact_text(reason), max_bytes=256
                )
                target.rejected_tools[name] = safe_reason

            expected_hashes: dict[str, str] = {}
            for remote_name, policy in scfg.allowed_tools.items():
                if remote_name in duplicate_names:
                    _reject(remote_name, "duplicate_tool_name_exposed")
                    continue
                raw_tool = by_remote_name.get(remote_name)
                if raw_tool is None:
                    _reject(remote_name, "not_exposed_by_server")
                    continue

                raw_desc = str(raw_tool.get("description") or "")
                raw_schema = raw_tool.get("inputSchema")
                try:
                    actual_sha = compute_tool_schema_sha256(
                        name=remote_name,
                        description=raw_desc,
                        input_schema=raw_schema,
                    )
                except MCPValidationError as exc:
                    _reject(remote_name, f"invalid_schema:{exc}")
                    continue
                if policy.schema_sha256 is not None and actual_sha != policy.schema_sha256:
                    _reject(remote_name, f"schema_sha256_mismatch(got={actual_sha[:12]})")
                    continue

                try:
                    clean_schema = sanitize_tool_schema(raw_schema)
                except MCPValidationError as exc:
                    _reject(remote_name, f"invalid_schema:{exc}")
                    continue

                desc_source = (
                    policy.description_override
                    if policy.description_override is not None
                    else raw_desc
                )
                clean_desc = sanitize_mcp_text(
                    desc_source or f"MCP tool {server_id}/{remote_name}",
                    max_bytes=MAX_MCP_DESCRIPTION_BYTES,
                )

                reg_name = mcp_registered_tool_name(server_id, remote_name)
                frozen = FrozenMCPTool(
                    registered_name=reg_name,
                    server_id=server_id,
                    remote_name=remote_name,
                    description=clean_desc,
                    parameters_schema=clean_schema,
                    schema_sha256=actual_sha,
                    policy=policy,
                )
                eff_timeout = policy.timeout_s if policy.timeout_s is not None else scfg.timeout_s
                adapter = MCPToolAdapter(
                    frozen,
                    client,
                    timeout_s=eff_timeout,
                    redact_fn=self._redactor.redact_text,
                )
                manifest = ToolManifest(
                    name=reg_name,
                    risk_level=policy.risk_level,
                    side_effect=policy.side_effect,
                    allowed_zones=frozenset(policy.allowed_zones),
                    produces_taint=policy.produces_taint,
                    taint_source_type="mcp_output",
                    # Keep outer Gate timeout above inner MCPToolAdapter timeout so
                    # notifications/cancelled is sent before outer cancellation fires.
                    timeout_s=eff_timeout + _OUTER_GATE_TIMEOUT_HEADROOM_S,
                    max_output_bytes=policy.max_output_bytes,
                    max_calls_per_run=policy.max_calls_per_run,
                )
                self._registry.register(adapter, manifest)
                self._registered_tool_names.append(reg_name)
                managed.frozen_tools.append(frozen)
                expected_hashes[remote_name] = actual_sha

            client.set_expected_tool_hashes(expected_hashes)

    async def stop(self) -> None:
        """Unregister all MCP tools and cleanly tear down every managed MCP subprocess."""
        for reg_name in self._registered_tool_names:
            self._registry.unregister(reg_name)
        self._registered_tool_names.clear()
        for managed in self._managed.values():
            try:
                await managed.client.stop()
            except (OSError, MCPError):
                continue
        self._managed.clear()

    def summary(self) -> dict[str, dict[str, Any]]:
        """Compact, secret-free server status summary for /v1/status."""
        out: dict[str, dict[str, Any]] = {}
        for sid, managed in sorted(self._managed.items()):
            out[sid] = {
                "transport": managed.config.transport,
                "status": managed.client.state,
                "degraded": managed.client.degraded,
                "tools_registered": len(managed.frozen_tools),
                "tools_rejected": len(managed.rejected_tools),
                "list_changed_ignored": managed.client.list_changed_ignored,
            }
        return out

    def describe_servers(self) -> list[dict[str, Any]]:
        """Read-only detailed view for GET /v1/mcp/servers (never exposes env or raw args)."""
        items: list[dict[str, Any]] = []
        for sid, managed in sorted(self._managed.items()):
            entry: dict[str, Any] = {
                "server_id": sid,
                "transport": managed.config.transport,
                "status": managed.client.state,
                "degraded": managed.client.degraded,
                "required": managed.config.required,
                "last_error": managed.client.last_error,
                "list_changed_ignored": managed.client.list_changed_ignored,
                "registered_tools": [
                    {
                        "registered_name": t.registered_name,
                        "remote_name": t.remote_name,
                        "description": t.description,
                        "risk_level": t.policy.risk_level,
                        "side_effect": t.policy.side_effect,
                        "produces_taint": t.policy.produces_taint,
                        "allowed_zones": list(t.policy.allowed_zones),
                        "schema_sha256": t.schema_sha256,
                    }
                    for t in managed.frozen_tools
                ],
                "rejected_tools": dict(sorted(managed.rejected_tools.items())),
            }
            if isinstance(managed.client, RemoteMCPClient):
                entry["endpoint_origin"] = managed.client.endpoint_origin
            items.append(entry)
        return items


__all__ = [
    "FrozenMCPTool",
    "MCPBridgeManager",
    "MCPToolAdapter",
    "mcp_registered_tool_name",
]
