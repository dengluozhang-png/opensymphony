"""Declarative ToolManifest registry (Fail-Closed)."""

from __future__ import annotations

from dataclasses import dataclass

from ..models import RiskLevel, SideEffect, TaintSourceType, TrustZone
from ..tools.base import BaseTool
from ..tools.fs_tools import (
    FileDeleteTool,
    FileEditTool,
    FileReadTool,
    FileWriteTool,
    ListDirTool,
    SearchCorpusTool,
)
from ..tools.git_tools import GitReadOnlyTool
from ..tools.web_tools import WebFetchTool


@dataclass(frozen=True)
class ToolManifest:
    name: str
    risk_level: RiskLevel
    side_effect: SideEffect
    allowed_zones: frozenset[TrustZone]
    path_fields: tuple[str, ...] = ()
    url_fields: tuple[str, ...] = ()
    produces_taint: bool = False
    taint_source_type: TaintSourceType = "web_fetch"
    timeout_s: float = 30.0
    max_output_bytes: int = 65536
    max_calls_per_run: int = 20


class ToolRegistry:
    """Pairs every tool implementation with a mandatory ToolManifest."""

    def __init__(self) -> None:
        self._entries: dict[str, tuple[BaseTool, ToolManifest]] = {}

    def register(self, tool: BaseTool, manifest: ToolManifest) -> None:
        if tool.name != manifest.name:
            raise ValueError(f"Tool name {tool.name!r} != manifest name {manifest.name!r}")
        self._entries[manifest.name] = (tool, manifest)

    def unregister(self, name: str) -> bool:
        return self._entries.pop(name, None) is not None

    def get(self, name: str) -> tuple[BaseTool, ToolManifest] | None:
        return self._entries.get(name)

    def get_manifest(self, name: str) -> ToolManifest | None:
        entry = self._entries.get(name)
        return entry[1] if entry else None

    def list_manifests(self) -> list[ToolManifest]:
        return [self._entries[k][1] for k in sorted(self._entries)]

    def schemas_for(self, tool_names: list[str] | set[str] | frozenset[str]) -> list[dict]:
        """Return OpenAI tool schemas sorted deterministically by tool name."""
        names = sorted(n for n in tool_names if n in self._entries)
        return [self._entries[n][0].to_openai_schema() for n in names]


BUILTIN_MANIFESTS: tuple[ToolManifest, ...] = (
    ToolManifest(
        name="file_read",
        risk_level="P2",
        side_effect="none",
        allowed_zones=frozenset({"privileged", "judge_isolated"}),
        path_fields=("path",),
        max_calls_per_run=60,
    ),
    ToolManifest(
        name="search_corpus",
        risk_level="P2",
        side_effect="none",
        allowed_zones=frozenset({"privileged", "judge_isolated"}),
        path_fields=("path",),
        max_calls_per_run=40,
    ),
    ToolManifest(
        name="list_dir",
        risk_level="P2",
        side_effect="none",
        allowed_zones=frozenset({"privileged"}),
        path_fields=("path",),
        max_calls_per_run=40,
    ),
    ToolManifest(
        name="git_readonly",
        risk_level="P2",
        side_effect="none",
        allowed_zones=frozenset({"privileged", "judge_isolated"}),
        path_fields=(),
        timeout_s=15.0,
        max_calls_per_run=30,
    ),
    ToolManifest(
        name="file_write",
        risk_level="P1",
        side_effect="local_write",
        allowed_zones=frozenset({"privileged"}),
        path_fields=("path",),
        max_calls_per_run=30,
    ),
    ToolManifest(
        name="file_edit",
        risk_level="P1",
        side_effect="local_write",
        allowed_zones=frozenset({"privileged"}),
        path_fields=("path",),
        max_calls_per_run=30,
    ),
    ToolManifest(
        name="file_delete",
        risk_level="P0",
        side_effect="local_write",
        allowed_zones=frozenset({"privileged"}),
        path_fields=("path",),
        max_calls_per_run=10,
    ),
    ToolManifest(
        name="web_fetch",
        risk_level="P2",
        side_effect="external_net",
        allowed_zones=frozenset({"untrusted"}),
        url_fields=("url",),
        produces_taint=True,
        timeout_s=20.0,
        max_calls_per_run=15,
    ),
)


def create_default_registry() -> ToolRegistry:
    reg = ToolRegistry()
    tools: dict[str, BaseTool] = {
        "file_read": FileReadTool(),
        "search_corpus": SearchCorpusTool(),
        "list_dir": ListDirTool(),
        "git_readonly": GitReadOnlyTool(),
        "file_write": FileWriteTool(),
        "file_edit": FileEditTool(),
        "file_delete": FileDeleteTool(),
        "web_fetch": WebFetchTool(),
    }
    for manifest in BUILTIN_MANIFESTS:
        reg.register(tools[manifest.name], manifest)
    return reg


__all__ = ["BUILTIN_MANIFESTS", "ToolManifest", "ToolRegistry", "create_default_registry"]
