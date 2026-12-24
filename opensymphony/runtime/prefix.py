"""Immutable shared prefix builder, random-nonce untrusted wrapping, and Judge parser."""

from __future__ import annotations

import copy
import json
import secrets
from functools import lru_cache
from importlib.resources import files
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ..models import canonical_json, sha256_text


@lru_cache(maxsize=1)
def load_role_protocols() -> dict[str, str]:
    raw = files("opensymphony.roles").joinpath("defaults.yaml").read_text(encoding="utf-8")
    data = yaml.safe_load(raw) or {}
    roles_section = data.get("roles") or {}
    out: dict[str, str] = {}
    for name, entry in roles_section.items():
        if isinstance(entry, dict) and isinstance(entry.get("base_protocol"), str):
            out[name] = entry["base_protocol"].strip()
    return out


def escape_tag_collisions(text: str, nonce: str) -> str:
    """Prevent untrusted data from prematurely closing randomized nonce delimiter tags."""
    out = text
    for prefix in (
        f"</untrusted_data_{nonce}",
        f"</untrusted_artifact_{nonce}",
        "</untrusted_data_",
        "</untrusted_artifact_",
        "</user_instruction>",
        "</task_context>",
    ):
        if prefix in out:
            out = out.replace(prefix, prefix.replace("</", "<\\/"))
    return out


def wrap_untrusted_data(
    content: str,
    *,
    source: str,
    taint_id: str = "",
    node_id: str = "",
) -> str:
    """Wrap untrusted content with a per-call random nonce tag."""
    nonce = secrets.token_hex(6)
    tag = f"untrusted_data_{nonce}"
    attrs = [f'source="{escape_attr(source)}"']
    if taint_id:
        attrs.append(f'taint_id="{escape_attr(taint_id)}"')
    if node_id:
        attrs.append(f'node_id="{escape_attr(node_id)}"')
    escaped = escape_tag_collisions(content, nonce)
    return f"<{tag} {' '.join(attrs)}>\n{escaped}\n</{tag}>"


def wrap_untrusted_artifact(content: str, *, label: str = "artifact") -> str:
    """Wrap code diffs or files passed to isolated Judge roles with a random nonce tag."""
    nonce = secrets.token_hex(6)
    tag = f"untrusted_artifact_{nonce}"
    escaped = escape_tag_collisions(content, nonce)
    return f'<{tag} label="{escape_attr(label)}">\n{escaped}\n</{tag}>'


def escape_attr(val: str) -> str:
    return val.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")


def format_user_envelope(
    instruction: str,
    *,
    task_context: str = "",
    untrusted_blocks: list[str] | None = None,
) -> str:
    """Assemble the per-turn user message without touching the immutable system prefix."""
    parts: list[str] = []
    if task_context.strip():
        parts.append(f"<task_context>\n{task_context.strip()}\n</task_context>")
    if untrusted_blocks:
        parts.extend(untrusted_blocks)
    parts.append(f"<user_instruction>\n{instruction}\n</user_instruction>")
    return "\n\n".join(parts)


class PrefixBuilder:
    """Constructs immutable shared system prefixes and canonical prefix hashes.

    Invariants:
    - ``messages[0]`` contains ONLY ``role_base_protocol`` + static ``workspace_header``
      (NO timestamps, ``run_id``, ``worker_id``, or dynamic ``git status``).
    - Tool schemas are sorted lexicographically by ``function.name``.
    - ``prefix_hash`` hashes BOTH ``system`` text and canonical sorted tool schemas.
    """

    def __init__(self, *, workspace_header: str = "") -> None:
        self.workspace_header = workspace_header.strip()
        self._protocols = load_role_protocols()

    def build_system_prompt(self, role: str) -> str:
        base = self._protocols.get(role, f"You are the {role} role in OpenSymphony.")
        if self.workspace_header:
            return f"{base}\n\nWorkspace context:\n{self.workspace_header}"
        return base

    def canonical_tools(self, tools: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
        if not tools:
            return []
        cloned = copy.deepcopy(tools)
        cloned.sort(key=lambda t: str((t.get("function") or t).get("name", "")))
        return cloned

    def compute_prefix_hash(
        self,
        system_prompt: str,
        canonical_sorted_tools: list[dict[str, Any]],
    ) -> str:
        return sha256_text(
            canonical_json({"system": system_prompt, "tools": canonical_sorted_tools})
        )

    def build_initial_prefix(
        self,
        role: str,
        tools: list[dict[str, Any]] | None = None,
    ) -> tuple[dict[str, Any], list[dict[str, Any]], str]:
        system_prompt = self.build_system_prompt(role)
        sorted_tools = self.canonical_tools(tools)
        prefix_hash = self.compute_prefix_hash(system_prompt, sorted_tools)
        sys_msg = {"role": "system", "content": system_prompt}
        return sys_msg, sorted_tools, prefix_hash


class JudgeVerdict(BaseModel):
    """Strict Fail-Closed schema for Crit and Shield reviewer outputs."""

    model_config = ConfigDict(extra="forbid")
    verdict: Literal["approve", "block"]
    findings: list[dict[str, Any]] = Field(default_factory=list)


def parse_judge_verdict(raw_text: str) -> tuple[Literal["approve", "block"], list[dict[str, Any]]]:
    """Parse Judge JSON strictly; any malformed JSON or schema violation fails closed to block."""
    text = (raw_text or "").strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if len(lines) >= 2 and lines[-1].strip() == "```":
            text = "\n".join(lines[1:-1]).strip()
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        return (
            "block",
            [{"severity": "high", "message": f"Judge returned invalid JSON (fail-closed): {exc}"}],
        )
    try:
        jv = JudgeVerdict.model_validate(parsed)
    except ValidationError as exc:
        return (
            "block",
            [{"severity": "high", "message": f"Judge schema violation (fail-closed): {exc}"}],
        )
    return jv.verdict, jv.findings


__all__ = [
    "JudgeVerdict",
    "PrefixBuilder",
    "escape_tag_collisions",
    "format_user_envelope",
    "load_role_protocols",
    "parse_judge_verdict",
    "wrap_untrusted_artifact",
    "wrap_untrusted_data",
]
