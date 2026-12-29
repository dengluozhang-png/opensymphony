"""Controlled MCP (Model Context Protocol) bridge for OpenSymphony M3b."""

from .bridge import FrozenMCPTool, MCPBridgeManager, MCPToolAdapter, mcp_registered_tool_name
from .http_client import MAX_SSE_EVENTS_PER_CALL, MAX_SSE_STREAM_BYTES, RemoteMCPClient
from .schema_validator import (
    MAX_MCP_ARGS_BYTES,
    MAX_MCP_ARGS_DEPTH,
    MAX_MCP_DESCRIPTION_BYTES,
    MAX_MCP_SCHEMA_BYTES,
    MAX_MCP_SCHEMA_DEPTH,
    MCPValidationError,
    compute_tool_schema_sha256,
    sanitize_mcp_text,
    sanitize_tool_schema,
    validate_mcp_arguments,
)
from .stdio_client import (
    CIRCUIT_WINDOW_S,
    MAX_MCP_MESSAGE_BYTES,
    MAX_STDERR_BYTES,
    MCP_PROTOCOL_VERSION,
    MCPCircuitOpenError,
    MCPError,
    MCPProtocolError,
    MCPServerState,
    MCPTimeoutError,
    StdioMCPClient,
)

__all__ = [
    "CIRCUIT_WINDOW_S",
    "MAX_MCP_ARGS_BYTES",
    "MAX_MCP_ARGS_DEPTH",
    "MAX_MCP_DESCRIPTION_BYTES",
    "MAX_MCP_MESSAGE_BYTES",
    "MAX_MCP_SCHEMA_BYTES",
    "MAX_MCP_SCHEMA_DEPTH",
    "MAX_SSE_EVENTS_PER_CALL",
    "MAX_SSE_STREAM_BYTES",
    "MAX_STDERR_BYTES",
    "MCP_PROTOCOL_VERSION",
    "FrozenMCPTool",
    "MCPBridgeManager",
    "MCPCircuitOpenError",
    "MCPError",
    "MCPProtocolError",
    "MCPServerState",
    "MCPTimeoutError",
    "MCPToolAdapter",
    "MCPValidationError",
    "RemoteMCPClient",
    "StdioMCPClient",
    "compute_tool_schema_sha256",
    "mcp_registered_tool_name",
    "sanitize_mcp_text",
    "sanitize_tool_schema",
    "validate_mcp_arguments",
]
