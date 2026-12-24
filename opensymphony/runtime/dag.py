"""Deterministic DAG + FanOut scheduler with sibling taint isolation and Join merging."""

from __future__ import annotations

import asyncio
import re
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .prefix import wrap_untrusted_data

MAX_DAG_NODES = 32
MAX_FANOUT_WIDTH = 10
_NODE_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
_MAX_PROMPT_BYTES = 64 * 1024


class DAGValidationError(ValueError):
    """Raised when a DAG definition violates schema, cycle, or size limits."""


class DAGNodeSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    role: Literal["plan", "worker", "scout", "crit", "shield"]
    prompt: str
    depends_on: list[str] = Field(default_factory=list)

    @field_validator("id")
    @classmethod
    def _validate_id(cls, v: str) -> str:
        if not _NODE_ID_RE.match(v):
            raise ValueError(f"Invalid DAG node id {v!r}")
        return v

    @field_validator("prompt")
    @classmethod
    def _validate_prompt(cls, v: str) -> str:
        if len(v.encode("utf-8")) > _MAX_PROMPT_BYTES:
            raise ValueError("DAG node prompt exceeds 64 KiB")
        return v


@dataclass(frozen=True)
class DAGNodeResult:
    node_id: str
    role: str
    output_text: str
    taint_ids: frozenset[str]
    status: Literal["completed", "failed", "cancelled"]
    error: str = ""


def validate_and_layer_dag(nodes: list[DAGNodeSpec]) -> list[list[DAGNodeSpec]]:
    """Validate uniqueness, references, acyclicity, node cap, and FanOut width per layer."""
    if not nodes:
        raise DAGValidationError("DAG must contain at least 1 node")
    if len(nodes) > MAX_DAG_NODES:
        raise DAGValidationError(f"DAG exceeds max node count ({MAX_DAG_NODES})")

    by_id: dict[str, DAGNodeSpec] = {}
    for node in nodes:
        if node.id in by_id:
            raise DAGValidationError(f"Duplicate DAG node id: {node.id!r}")
        by_id[node.id] = node

    indegree: dict[str, int] = {n.id: 0 for n in nodes}
    children: dict[str, list[str]] = {n.id: [] for n in nodes}
    for node in nodes:
        seen_deps: set[str] = set()
        for dep in node.depends_on:
            if dep not in by_id:
                raise DAGValidationError(f"Node {node.id!r} depends on unknown node {dep!r}")
            if dep == node.id:
                raise DAGValidationError(f"Node {node.id!r} cannot depend on itself")
            if dep not in seen_deps:
                seen_deps.add(dep)
                indegree[node.id] += 1
                children[dep].append(node.id)

    # Topological layering (Kahn's algorithm) preserves deterministic layer order.
    current = deque(n.id for n in nodes if indegree[n.id] == 0)
    layers: list[list[DAGNodeSpec]] = []
    visited = 0
    while current:
        layer_ids = list(current)
        current.clear()
        if len(layer_ids) > MAX_FANOUT_WIDTH:
            raise DAGValidationError(
                f"DAG layer width {len(layer_ids)} exceeds MAX_FANOUT_WIDTH ({MAX_FANOUT_WIDTH})"
            )
        layers.append([by_id[nid] for nid in layer_ids])
        visited += len(layer_ids)
        next_ready: list[str] = []
        for nid in layer_ids:
            for ch in children[nid]:
                indegree[ch] -= 1
                if indegree[ch] == 0:
                    next_ready.append(ch)
        current.extend(next_ready)

    if visited != len(nodes):
        raise DAGValidationError("DAG contains a cycle")
    return layers


def build_upstream_context(
    node: DAGNodeSpec,
    results: dict[str, DAGNodeResult],
) -> tuple[str, list[str], frozenset[str]]:
    """Inject upstream outputs strictly along ``depends_on`` edges.

    - Clean upstream -> ``<upstream_output node_id="...">``
    - Tainted upstream -> random-nonce ``<untrusted_data_<nonce> node_id="...">`` + taint union.
    """
    clean_parts: list[str] = []
    untrusted_blocks: list[str] = []
    merged_taints: set[str] = set()
    seen: set[str] = set()
    for dep_id in node.depends_on:
        if dep_id in seen:
            continue
        seen.add(dep_id)
        dep_res = results.get(dep_id)
        if dep_res is None:
            continue
        if dep_res.taint_ids:
            merged_taints.update(dep_res.taint_ids)
            untrusted_blocks.append(
                wrap_untrusted_data(
                    dep_res.output_text,
                    source=f"dag:{dep_id}",
                    taint_id=",".join(sorted(dep_res.taint_ids)),
                    node_id=dep_id,
                )
            )
        else:
            clean_parts.append(
                f'<upstream_output node_id="{dep_id}">\n{dep_res.output_text}\n</upstream_output>'
            )
    return "\n\n".join(clean_parts), untrusted_blocks, frozenset(merged_taints)


NodeExecutorFn = Callable[
    [DAGNodeSpec, str, list[str], frozenset[str]],
    Awaitable[tuple[str, frozenset[str]]],
]


async def execute_dag(
    nodes: list[DAGNodeSpec],
    executor: NodeExecutorFn,
    *,
    fail_fast: bool = False,
) -> dict[str, DAGNodeResult]:
    """Execute validated DAG layers concurrently with sibling taint isolation."""
    layers = validate_and_layer_dag(nodes)
    results: dict[str, DAGNodeResult] = {}

    aborted = False
    for layer_idx, layer in enumerate(layers):
        async def _run_one(spec: DAGNodeSpec) -> DAGNodeResult:
            failed_deps = [
                d for d in spec.depends_on if d in results and results[d].status != "completed"
            ]
            if failed_deps:
                return DAGNodeResult(
                    node_id=spec.id,
                    role=spec.role,
                    output_text="",
                    taint_ids=frozenset(),
                    status="cancelled",
                    error=f"Skipped because upstream failed: {failed_deps}",
                )
            task_ctx, untrusted_blocks, merged_taints = build_upstream_context(spec, results)
            try:
                out_text, out_taints = await executor(
                    spec, task_ctx, untrusted_blocks, merged_taints
                )
                return DAGNodeResult(
                    node_id=spec.id,
                    role=spec.role,
                    output_text=out_text,
                    taint_ids=frozenset(merged_taints) | frozenset(out_taints),
                    status="completed",
                )
            except asyncio.CancelledError:
                return DAGNodeResult(
                    node_id=spec.id,
                    role=spec.role,
                    output_text="",
                    taint_ids=merged_taints,
                    status="cancelled",
                    error="Node cancelled",
                )
            except Exception as exc:  # noqa: BLE001 - capture per-node failure
                return DAGNodeResult(
                    node_id=spec.id,
                    role=spec.role,
                    output_text="",
                    taint_ids=merged_taints,
                    status="failed",
                    error=str(exc),
                )

        if fail_fast:
            pending: set[asyncio.Task[DAGNodeResult]] = {
                asyncio.create_task(_run_one(spec)) for spec in layer
            }
            while pending:
                done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    res = task.result()
                    results[res.node_id] = res
                    if res.status != "completed":
                        aborted = True
                if aborted and pending:
                    for rem in pending:
                        rem.cancel()
                    cancelled_results = await asyncio.gather(*pending)
                    for cres in cancelled_results:
                        results[cres.node_id] = cres
                    pending.clear()
                    break
            if aborted:
                for rest_layer in layers[layer_idx + 1 :]:
                    for spec in rest_layer:
                        results[spec.id] = DAGNodeResult(
                            node_id=spec.id,
                            role=spec.role,
                            output_text="",
                            taint_ids=frozenset(),
                            status="cancelled",
                            error="Skipped due to fail_fast abort",
                        )
                break
        else:
            layer_results = await asyncio.gather(*(_run_one(spec) for spec in layer))
            for res in layer_results:
                results[res.node_id] = res

    return results


__all__ = [
    "MAX_DAG_NODES",
    "MAX_FANOUT_WIDTH",
    "DAGNodeResult",
    "DAGNodeSpec",
    "DAGValidationError",
    "NodeExecutorFn",
    "build_upstream_context",
    "execute_dag",
    "validate_and_layer_dag",
]
