"""Ephemeral async Worker loop, streaming delta coalescer, and Judge runner."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

from ..config import RoleConfig
from ..governance.budget import BudgetTracker
from ..governance.gate import ExecutionGate, RunRuntimeState
from ..llm.router import ModelRouter
from ..llm.types import LLMError
from ..models import Principal, ToolInvocation, canonical_json
from ..storage.db import StorageEngine
from ..storage.redaction import StreamingRedactor
from .prefix import (
    PrefixBuilder,
    format_user_envelope,
    parse_judge_verdict,
    wrap_untrusted_artifact,
    wrap_untrusted_data,
)

DELTA_COALESCE_INTERVAL_S = 0.075
DELTA_COALESCE_BYTES = 512


class StreamingDeltaCoalescer:
    """Redacts cross-chunk secrets via ``StreamingRedactor`` and coalesces deltas (75ms / 512B)."""

    def __init__(
        self,
        *,
        storage: StorageEngine,
        run_id: str,
        worker_id: str,
        interval_s: float = DELTA_COALESCE_INTERVAL_S,
        max_bytes: int = DELTA_COALESCE_BYTES,
    ) -> None:
        self._storage = storage
        self._run_id = run_id
        self._worker_id = worker_id
        self._redactor = StreamingRedactor(storage.redactor)
        self._interval_s = interval_s
        self._max_bytes = max_bytes
        self._pending: list[str] = []
        self._pending_bytes = 0
        self._last_flush = time.monotonic()

    async def push(self, raw_chunk: str) -> None:
        if not raw_chunk:
            return
        safe = self._redactor.feed(raw_chunk)
        if not safe:
            return
        self._pending.append(safe)
        self._pending_bytes += len(safe.encode("utf-8"))
        now = time.monotonic()
        if self._pending_bytes >= self._max_bytes or (now - self._last_flush) >= self._interval_s:
            await self._emit_pending(now)

    async def flush(self) -> None:
        tail = self._redactor.flush()
        if tail:
            self._pending.append(tail)
            self._pending_bytes += len(tail.encode("utf-8"))
        if self._pending:
            await self._emit_pending(time.monotonic())

    async def _emit_pending(self, now: float) -> None:
        text = "".join(self._pending)
        self._pending.clear()
        self._pending_bytes = 0
        self._last_flush = now
        if text:
            await self._storage.emit_events(
                [(self._run_id, self._worker_id, "worker.delta", {"text": text})]
            )


async def run_worker_loop(
    *,
    worker_id: str,
    role_name: str,
    role_cfg: RoleConfig,
    user_instruction: str,
    principal: Principal,
    run_state: RunRuntimeState,
    storage: StorageEngine,
    router: ModelRouter,
    gate: ExecutionGate,
    budget: BudgetTracker,
    prefix_builder: PrefixBuilder,
    prior_messages: list[dict[str, Any]] | None = None,
    task_context: str = "",
    untrusted_blocks: list[str] | None = None,
    initial_taint_ids: frozenset[str] = frozenset(),
    prompt_exact_urls: frozenset[str] = frozenset(),
    max_turns: int | None = None,
) -> tuple[str, frozenset[str], str]:
    """Execute one ephemeral Worker ReAct/FC loop.

    Returns ``(output_text, final_taint_ids, prefix_hash)``.
    """
    worker_taints = set(initial_taint_ids)
    # Build canonical sorted tool schemas strictly from role allowed_tools registered in gate.
    raw_schemas: list[dict[str, Any]] = []
    for tname in role_cfg.allowed_tools:
        entry = gate.registry.get(tname)
        if entry is not None:
            tool, manifest = entry
            if role_cfg.trust_zone in manifest.allowed_zones:
                raw_schemas.append(tool.to_openai_schema())

    sys_msg, sorted_tools, prefix_hash = prefix_builder.build_initial_prefix(
        role_name, raw_schemas
    )
    await storage.create_worker_row(
        run_state.run_id,
        role_name,
        role_cfg.trust_zone,
        role_cfg.provider,
        role_cfg.model,
        worker_id=worker_id,
        taint_ids=worker_taints,
        prefix_hash=prefix_hash,
    )
    run_state.worker_statuses[worker_id] = "running"
    await storage.emit_events(
        [
            (
                run_state.run_id,
                worker_id,
                "worker.started",
                {
                    "role": role_name,
                    "trust_zone": role_cfg.trust_zone,
                    "provider": role_cfg.provider,
                    "model": role_cfg.model,
                    "prefix_hash": prefix_hash,
                },
            )
        ]
    )

    # Immutable messages[0] + append-only history.
    messages: list[dict[str, Any]] = [sys_msg]
    if prior_messages:
        messages.extend(prior_messages)
    user_content = format_user_envelope(
        user_instruction,
        task_context=task_context,
        untrusted_blocks=untrusted_blocks,
    )
    messages.append({"role": "user", "content": user_content})

    turns_limit = max_turns or role_cfg.max_turns
    final_text = ""
    try:
        for _turn in range(turns_limit):
            if run_state.is_cancelled():
                raise asyncio.CancelledError("Run cancelled")

            coalescer = StreamingDeltaCoalescer(
                storage=storage, run_id=run_state.run_id, worker_id=worker_id
            )
            resp = await router.generate(
                run_id=run_state.run_id,
                worker_id=worker_id,
                role=role_name,
                messages=messages,
                tools=sorted_tools or None,
                prefix_hash=prefix_hash,
                on_delta=coalescer.push,
            )
            await coalescer.flush()

            ok_tok, tok_reason = await budget.record_tokens(
                run_id=run_state.run_id,
                session_id=run_state.session_id,
                tokens=resp.usage.total_tokens,
            )
            if not ok_tok:
                raise LLMError(
                    f"Token budget exceeded: {tok_reason}",
                    status_code=429,
                    error_type="token_budget_exceeded",
                )

            safe_text = storage.redactor.redact_text(resp.text)
            if safe_text:
                final_text = safe_text

            if not resp.tool_calls:
                messages.append({"role": "assistant", "content": resp.text})
                await storage.append_session_message(
                    run_state.session_id,
                    "assistant",
                    {"text": resp.text, "role_name": role_name},
                    run_id=run_state.run_id,
                    worker_id=worker_id,
                    taint_ids=worker_taints | run_state.tainted_ids,
                )
                break

            # Record assistant message with tool_calls in append-only history.
            messages.append(
                {
                    "role": "assistant",
                    "content": resp.text,
                    "tool_calls": [
                        {
                            "id": tc.id,
                            "type": "function",
                            "function": {
                                "name": tc.name,
                                "arguments": tc.raw_arguments or json.dumps(tc.arguments),
                            },
                        }
                        for tc in resp.tool_calls
                    ],
                }
            )

            for tc in resp.tool_calls:
                if run_state.is_cancelled():
                    raise asyncio.CancelledError("Run cancelled")
                combined_taints = frozenset(worker_taints) | frozenset(run_state.tainted_ids)
                inv = ToolInvocation(
                    run_id=run_state.run_id,
                    worker_id=worker_id,
                    session_id=run_state.session_id,
                    role=role_name,
                    trust_zone=role_cfg.trust_zone,
                    workspace_root=str(run_state.workspace_root),
                    principal=principal,
                    tool_name=tc.name,
                    params=tc.arguments,
                    taint_ids=combined_taints,
                    privileged_data_accessed=run_state.privileged_data_accessed,
                    prompt_exact_urls=prompt_exact_urls,
                )
                await storage.emit_events(
                    [
                        (
                            run_state.run_id,
                            worker_id,
                            "tool.started",
                            {"tool_name": tc.name, "call_id": tc.id},
                        )
                    ]
                )
                tool_res = await gate.execute(inv, run_state)
                new_tids = tool_res.metadata.get("taint_ids") or []
                worker_taints.update(new_tids)
                await storage.emit_events(
                    [
                        (
                            run_state.run_id,
                            worker_id,
                            "tool.finished",
                            {
                                "tool_name": tc.name,
                                "call_id": tc.id,
                                "status": tool_res.status,
                                "tainted": bool(new_tids),
                            },
                        )
                    ]
                )
                tool_payload = (
                    tool_res.output
                    if tool_res.ok
                    else {"status": tool_res.status, "error": tool_res.error}
                )
                tool_str = canonical_json(tool_payload)
                if new_tids:
                    tool_str = wrap_untrusted_data(
                        tool_str,
                        source=f"tool:{tc.name}",
                        taint_id=",".join(sorted(new_tids)),
                    )
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "content": tool_str,
                    }
                )
        else:
            if not final_text:
                final_text = f"Reached max_turns ({turns_limit}) without final message."

        all_taints = frozenset(worker_taints)
        now = time.time()
        safe_out = storage.sanitize_text(final_text)
        run_state.worker_statuses[worker_id] = "completed"
        await storage.write_tx(
            lambda c: c.execute(
                "UPDATE workers SET status='completed', output_text=?, tainted=?, "
                "taint_ids_json=?, finished_at=? WHERE id=?",
                (
                    safe_out,
                    int(bool(all_taints)),
                    json.dumps(sorted(all_taints)),
                    now,
                    worker_id,
                ),
            )
        )
        await storage.emit_events(
            [
                (
                    run_state.run_id,
                    worker_id,
                    "worker.message_completed",
                    {"role": role_name, "text": safe_out, "taint_ids": sorted(all_taints)},
                )
            ]
        )
        return final_text, all_taints, prefix_hash
    except asyncio.CancelledError:
        now = time.time()
        run_state.worker_statuses[worker_id] = "cancelled"
        await storage.write_tx(
            lambda c: c.execute(
                "UPDATE workers SET status='cancelled', finished_at=? "
                "WHERE id=? AND status NOT IN ('completed', 'failed', 'cancelled')",
                (now, worker_id),
            )
        )
        await storage.emit_events(
            [(run_state.run_id, worker_id, "worker.cancelled", {"role": role_name})]
        )
        raise
    except Exception:
        now = time.time()
        run_state.worker_statuses[worker_id] = "failed"
        await storage.write_tx(
            lambda c: c.execute(
                "UPDATE workers SET status='failed', finished_at=? "
                "WHERE id=? AND status NOT IN ('completed', 'failed', 'cancelled')",
                (now, worker_id),
            )
        )
        raise


async def run_isolated_judge(
    *,
    judge_role: str,
    run_id: str,
    worker_id: str,
    artifact_label: str,
    artifact_content: str,
    review_prompt: str,
    router: ModelRouter,
    prefix_builder: PrefixBuilder,
    extra_untrusted_blocks: list[str] | None = None,
    timeout_s: float = 30.0,
) -> tuple[str, list[dict[str, Any]]]:
    """Invoke an isolated Judge role (crit/shield) strictly Fail-Closed."""
    sys_msg, sorted_tools, prefix_hash = prefix_builder.build_initial_prefix(judge_role, None)
    wrapped = wrap_untrusted_artifact(artifact_content, label=artifact_label)
    blocks = [wrapped]
    if extra_untrusted_blocks:
        blocks.extend(b for b in extra_untrusted_blocks if isinstance(b, str) and b.strip())
    user_msg = {
        "role": "user",
        "content": format_user_envelope(review_prompt, untrusted_blocks=blocks),
    }
    try:
        resp = await asyncio.wait_for(
            router.generate(
                run_id=run_id,
                worker_id=worker_id,
                role=judge_role,
                messages=[sys_msg, user_msg],
                tools=sorted_tools or None,
                prefix_hash=prefix_hash,
                max_tokens=1024,
            ),
            timeout=timeout_s,
        )
    except Exception as exc:  # noqa: BLE001 - judge failure must always fail closed
        return (
            "block",
            [{"severity": "high", "message": f"Judge {judge_role} failed (fail-closed): {exc}"}],
        )
    return parse_judge_verdict(resp.text)


__all__ = [
    "DELTA_COALESCE_BYTES",
    "DELTA_COALESCE_INTERVAL_S",
    "StreamingDeltaCoalescer",
    "run_isolated_judge",
    "run_worker_loop",
]
