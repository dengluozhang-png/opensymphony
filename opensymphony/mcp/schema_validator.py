"""Zero-dependency schema validation, hashing, and prompt-injection sanitization for MCP tools."""

from __future__ import annotations

import json
import math
import re
from typing import Any

from ..models import canonical_json, sha256_text

MAX_MCP_DESCRIPTION_BYTES = 512
MAX_MCP_SCHEMA_BYTES = 8192
# JSON Schema wraps object fields in `properties` and array elements in `items`, so
# ordinary 2-level array-of-objects schemas (e.g. server-memory create_entities) hit depth 7.
MAX_MCP_SCHEMA_DEPTH = 10
MAX_MCP_ARGS_BYTES = 32768
MAX_MCP_ARGS_DEPTH = 6

_WS_CTRL_RE = re.compile(r"[\r\n\t]+")
_OTHER_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]+")
_DELIMITER_OPEN_RE = re.compile(
    r"(?i)<\s*(method_card\b|task_context\b|user_instruction\b|untrusted_data_|untrusted_artifact_)"
)
_DELIMITER_CLOSE_RE = re.compile(
    r"(?i)<\s*/\s*(method_card\s*>|task_context\s*>|user_instruction\s*>|untrusted_data_|untrusted_artifact_)"
)


class MCPValidationError(ValueError):
    """Raised when an MCP tool schema or invocation argument violates safety bounds."""


def truncate_utf8(text: str, max_bytes: int) -> tuple[str, bool]:
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text, False
    return encoded[:max_bytes].decode("utf-8", errors="ignore"), True


def sanitize_mcp_text(text: str, *, max_bytes: int = MAX_MCP_DESCRIPTION_BYTES) -> str:
    """Strip control/BiDi characters, escape delimiter tags, and bound UTF-8 byte length."""
    cleaned = _WS_CTRL_RE.sub(" ", text)
    cleaned = _OTHER_CTRL_RE.sub("", cleaned).strip()
    cleaned = _DELIMITER_CLOSE_RE.sub(lambda m: m.group(0).replace("/", "\\/", 1), cleaned)
    cleaned = _DELIMITER_OPEN_RE.sub(lambda m: "&lt;" + m.group(0)[1:], cleaned)
    out, _ = truncate_utf8(cleaned, max_bytes)
    return out


def compute_tool_schema_sha256(
    *,
    name: str,
    description: str,
    input_schema: Any,
) -> str:
    """Compute a deterministic SHA-256 fingerprint over a server-declared tool definition."""
    payload = {
        "name": name,
        "description": description,
        "inputSchema": input_schema if isinstance(input_schema, dict) else {},
    }
    try:
        serialized = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise MCPValidationError(f"MCP tool schema is not valid JSON: {exc}") from exc
    return sha256_text(serialized)


def _sanitize_schema_node(node: Any, *, depth: int) -> Any:
    if depth > MAX_MCP_SCHEMA_DEPTH:
        raise MCPValidationError(f"MCP inputSchema exceeds max depth ({MAX_MCP_SCHEMA_DEPTH})")
    if node is None or isinstance(node, (bool, int)):
        return node
    if isinstance(node, float):
        if not math.isfinite(node):
            raise MCPValidationError("MCP inputSchema contains non-finite float")
        return node
    if isinstance(node, str):
        return sanitize_mcp_text(node, max_bytes=256)
    if isinstance(node, list):
        if len(node) > 128:
            raise MCPValidationError("MCP inputSchema list exceeds 128 items")
        return [_sanitize_schema_node(item, depth=depth + 1) for item in node]
    if isinstance(node, dict):
        if len(node) > 128:
            raise MCPValidationError("MCP inputSchema object exceeds 128 keys")
        out: dict[str, Any] = {}
        for k, v in node.items():
            if not isinstance(k, str):
                raise MCPValidationError("MCP inputSchema keys must be strings")
            safe_k = sanitize_mcp_text(k, max_bytes=128)
            out[safe_k] = _sanitize_schema_node(v, depth=depth + 1)
        return out
    raise MCPValidationError(f"Unsupported value type in MCP inputSchema: {type(node).__name__}")


def sanitize_tool_schema(raw_schema: Any) -> dict[str, Any]:
    """Validate and sanitize a remote MCP tool's inputSchema before registering in ToolRegistry."""
    if raw_schema is None:
        return {"type": "object", "properties": {}, "required": []}
    if not isinstance(raw_schema, dict):
        raise MCPValidationError("MCP inputSchema must be a JSON object")

    schema_type = raw_schema.get("type", "object")
    if schema_type != "object":
        raise MCPValidationError(f"MCP tool inputSchema root type must be 'object', got {schema_type!r}")

    sanitized = _sanitize_schema_node(raw_schema, depth=0)
    assert isinstance(sanitized, dict)
    sanitized["type"] = "object"
    props = sanitized.get("properties")
    if props is None:
        sanitized["properties"] = {}
    elif not isinstance(props, dict):
        raise MCPValidationError("MCP inputSchema 'properties' must be an object")

    req = sanitized.get("required")
    if req is None:
        sanitized["required"] = []
    elif not isinstance(req, list) or not all(isinstance(x, str) for x in req):
        raise MCPValidationError("MCP inputSchema 'required' must be a list of strings")

    encoded = canonical_json(sanitized).encode("utf-8")
    if len(encoded) > MAX_MCP_SCHEMA_BYTES:
        raise MCPValidationError(
            f"MCP inputSchema exceeds max size ({len(encoded)} > {MAX_MCP_SCHEMA_BYTES} bytes)"
        )
    return sanitized


def _check_value_depth(value: Any, *, depth: int, max_depth: int) -> None:
    if depth > max_depth:
        raise MCPValidationError(f"MCP tool arguments exceed max nesting depth ({max_depth})")
    if isinstance(value, float) and not math.isfinite(value):
        raise MCPValidationError("MCP tool arguments contain non-finite float")
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise MCPValidationError("MCP argument object keys must be strings")
            _check_value_depth(v, depth=depth + 1, max_depth=max_depth)
    elif isinstance(value, list):
        for item in value:
            _check_value_depth(item, depth=depth + 1, max_depth=max_depth)


def _matches_json_type(value: Any, expected: str) -> bool:
    if expected == "null":
        return value is None
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "string":
        return isinstance(value, str)
    if expected == "array":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, dict)
    return False


def _validate_against_schema(value: Any, schema: dict[str, Any], path: str) -> None:
    expected_type = schema.get("type")
    if isinstance(expected_type, str):
        if not _matches_json_type(value, expected_type):
            raise MCPValidationError(
                f"Argument {path!r} expected type {expected_type!r}, got {type(value).__name__}"
            )
    elif isinstance(expected_type, list) and not any(
        isinstance(t, str) and _matches_json_type(value, t) for t in expected_type
    ):
        raise MCPValidationError(
            f"Argument {path!r} does not match allowed types {expected_type!r}"
        )

    if "enum" in schema and isinstance(schema["enum"], list) and not any(
        isinstance(value, bool) == isinstance(allowed, bool) and value == allowed
        for allowed in schema["enum"]
    ):
        raise MCPValidationError(f"Argument {path!r} must be one of {schema['enum']!r}")

    if isinstance(value, str):
        min_len = schema.get("minLength")
        max_len = schema.get("maxLength")
        if isinstance(min_len, int) and not isinstance(min_len, bool) and len(value) < min_len:
            raise MCPValidationError(f"Argument {path!r} shorter than minLength {min_len}")
        if isinstance(max_len, int) and not isinstance(max_len, bool) and len(value) > max_len:
            raise MCPValidationError(f"Argument {path!r} exceeds maxLength {max_len}")

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        minimum = schema.get("minimum")
        maximum = schema.get("maximum")
        if isinstance(minimum, (int, float)) and not isinstance(minimum, bool) and value < minimum:
            raise MCPValidationError(f"Argument {path!r} < minimum {minimum}")
        if isinstance(maximum, (int, float)) and not isinstance(maximum, bool) and value > maximum:
            raise MCPValidationError(f"Argument {path!r} > maximum {maximum}")

    if isinstance(value, list):
        items_schema = schema.get("items")
        if isinstance(items_schema, dict):
            for idx, item in enumerate(value):
                _validate_against_schema(item, items_schema, f"{path}[{idx}]")

    if isinstance(value, dict):
        props = schema.get("properties")
        props_dict = props if isinstance(props, dict) else {}
        required = schema.get("required")
        if isinstance(required, list):
            for req_key in required:
                if isinstance(req_key, str) and req_key not in value:
                    raise MCPValidationError(f"Missing required argument {req_key!r} at {path!r}")

        additional = schema.get("additionalProperties")
        # Fail-closed: reject unexpected keys unless additionalProperties is explicitly True or a schema dict.
        for k, v in value.items():
            child_path = f"{path}.{k}" if path else k
            if k in props_dict and isinstance(props_dict[k], dict):
                _validate_against_schema(v, props_dict[k], child_path)
            elif additional is True:
                continue
            elif isinstance(additional, dict):
                _validate_against_schema(v, additional, child_path)
            else:
                raise MCPValidationError(f"Unexpected argument {child_path!r} not in schema")


def validate_mcp_arguments(params: Any, schema: dict[str, Any]) -> dict[str, Any]:
    """Strictly validate MCP tool call arguments against the frozen sanitized schema."""
    if not isinstance(params, dict):
        raise MCPValidationError(f"MCP tool arguments must be an object, got {type(params).__name__}")
    _check_value_depth(params, depth=0, max_depth=MAX_MCP_ARGS_DEPTH)
    try:
        raw = json.dumps(params, allow_nan=False, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError) as exc:
        raise MCPValidationError(f"MCP tool arguments are not valid JSON: {exc}") from exc
    if len(raw.encode("utf-8")) > MAX_MCP_ARGS_BYTES:
        raise MCPValidationError(
            f"MCP tool arguments exceed max size ({MAX_MCP_ARGS_BYTES} bytes)"
        )
    _validate_against_schema(params, schema, "")
    return dict(params)


__all__ = [
    "MAX_MCP_ARGS_BYTES",
    "MAX_MCP_ARGS_DEPTH",
    "MAX_MCP_DESCRIPTION_BYTES",
    "MAX_MCP_SCHEMA_BYTES",
    "MAX_MCP_SCHEMA_DEPTH",
    "MCPValidationError",
    "compute_tool_schema_sha256",
    "sanitize_mcp_text",
    "sanitize_tool_schema",
    "truncate_utf8",
    "validate_mcp_arguments",
]
