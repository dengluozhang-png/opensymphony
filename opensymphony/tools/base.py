"""Base tool protocol protected by an unforgeable runtime capability token."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from ..models import SecurityError

ToolStatus = Literal["completed", "timeout", "denied", "escalated", "guard_triggered", "error"]

_CAPABILITY_SECRET = object()


class _GateCapabilityToken:
    """Opaque runtime token minted exclusively by ExecutionGate or scout_worker."""

    __slots__ = ("_secret", "tool_name", "run_id", "worker_id")

    def __init__(self, *, _secret: object, tool_name: str, run_id: str, worker_id: str) -> None:
        if _secret is not _CAPABILITY_SECRET:
            raise SecurityError("Cannot forge _GateCapabilityToken outside ExecutionGate")
        self._secret = _secret
        self.tool_name = tool_name
        self.run_id = run_id
        self.worker_id = worker_id


def _mint_capability_token(*, tool_name: str, run_id: str, worker_id: str) -> _GateCapabilityToken:
    return _GateCapabilityToken(
        _secret=_CAPABILITY_SECRET,
        tool_name=tool_name,
        run_id=run_id,
        worker_id=worker_id,
    )


def verify_capability_token(token: Any, expected_tool_name: str) -> None:
    if not isinstance(token, _GateCapabilityToken) or token._secret is not _CAPABILITY_SECRET:
        raise SecurityError(
            f"Direct invocation of tool {expected_tool_name!r} without ExecutionGate token blocked"
        )
    if token.tool_name != expected_tool_name:
        raise SecurityError(
            f"Capability token tool mismatch: expected {expected_tool_name!r}, got {token.tool_name!r}"
        )


@dataclass
class ToolExecContext:
    """Execution context injected by ExecutionGate into tools."""

    run_id: str
    worker_id: str
    workspace_root: Path
    path_guard: Any | None = None
    net_guard: Any | None = None
    cancel_event: threading.Event = field(default_factory=threading.Event)
    max_output_bytes: int = 65536


@dataclass(frozen=True)
class ToolResult:
    """Bounded structured result returned by every tool."""

    status: ToolStatus
    output: Any = None
    error: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.status == "completed"


class BaseTool:
    """Abstract base class for all M1 tools.

    Subclasses implement ``_run()``; callers must go through ``_execute()``
    with a valid ``_GateCapabilityToken`` minted by ``ExecutionGate``.
    """

    name: str = ""
    description: str = ""
    parameters_schema: dict[str, Any] = {"type": "object", "properties": {}, "required": []}

    async def _execute(
        self,
        capability: _GateCapabilityToken,
        params: dict[str, Any],
        ctx: ToolExecContext,
    ) -> ToolResult:
        verify_capability_token(capability, self.name)
        return await self._run(params, ctx)

    async def _run(self, params: dict[str, Any], ctx: ToolExecContext) -> ToolResult:
        raise NotImplementedError

    def to_openai_schema(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters_schema,
            },
        }


__all__ = [
    "BaseTool",
    "ToolExecContext",
    "ToolResult",
    "ToolStatus",
    "_GateCapabilityToken",
    "_mint_capability_token",
    "verify_capability_token",
]
