"""ExecutionGate — the single mandatory fail-closed gateway for every tool call."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..config import GovernanceConfig, RoleConfig
from ..models import (
    GateDecisionKind,
    RiskLevel,
    RunMode,
    ToolInvocation,
    canonical_json,
)
from ..storage.db import StorageEngine
from ..tools.base import ToolExecContext, ToolResult, _mint_capability_token
from ..tools.net_guard import AsyncNetGuard, SSRFBlockedError, validate_url
from ..tools.path_guard import PathGuardError, WorkspacePathGuard
from .approval import ApprovalManager, compute_action_digest
from .budget import BudgetTracker
from .manifest import ToolRegistry
from .precedent import PrecedentStore
from .taint import TaintEngine, decide_policy


@dataclass
class RunRuntimeState:
    """In-memory fast state checked synchronously without waiting on SQLite."""

    run_id: str
    session_id: str
    workspace_root: Path
    workspace_trust: str
    effective_mode: RunMode
    cancelled: bool = False
    tainted_ids: set[str] = field(default_factory=set)
    privileged_data_accessed: bool = False
    worker_statuses: dict[str, str] = field(default_factory=dict)


ShieldReviewerFn = Callable[[str, str, dict[str, Any]], Awaitable[tuple[str, list[dict[str, Any]]]]]


class ExecutionGate:
    """Mandatory 7-step fail-closed gate for all tool invocations."""

    def __init__(
        self,
        *,
        registry: ToolRegistry,
        storage: StorageEngine,
        taint_engine: TaintEngine,
        budget: BudgetTracker,
        approvals: ApprovalManager,
        precedents: PrecedentStore,
        governance_config: GovernanceConfig,
        roles: dict[str, RoleConfig],
        forbidden_roots: list[Path] | None = None,
        extra_deny_globs: list[str] | None = None,
        net_guard: AsyncNetGuard | None = None,
        shield_reviewer: ShieldReviewerFn | None = None,
    ) -> None:
        self.registry = registry
        self.storage = storage
        self.taint_engine = taint_engine
        self.budget = budget
        self.approvals = approvals
        self.precedents = precedents
        self.gov_cfg = governance_config
        self.roles = roles
        self._forbidden_roots = forbidden_roots or []
        self._extra_deny_globs = extra_deny_globs or []
        self._net_guard = net_guard or AsyncNetGuard()
        self._shield_reviewer = shield_reviewer
        self._path_locks: dict[str, asyncio.Lock] = {}
        self._path_locks_guard = asyncio.Lock()
        self._path_guards: dict[str, WorkspacePathGuard] = {}

    def get_path_guard(self, workspace_root: str | Path) -> WorkspacePathGuard:
        key = str(Path(workspace_root).resolve())
        guard = self._path_guards.get(key)
        if guard is None:
            guard = WorkspacePathGuard(
                key,
                extra_deny_globs=self._extra_deny_globs,
                forbidden_roots=self._forbidden_roots,
            )
            self._path_guards[key] = guard
        return guard

    async def _get_path_lock(self, key: str) -> asyncio.Lock:
        async with self._path_locks_guard:
            lock = self._path_locks.get(key)
            if lock is None:
                lock = asyncio.Lock()
                self._path_locks[key] = lock
            return lock

    async def _audit_tool_call(
        self,
        *,
        inv: ToolInvocation,
        action_digest: str,
        decision: GateDecisionKind,
        risk_level: RiskLevel,
        result_status: str,
        duration_ms: float,
    ) -> None:
        now = time.time()
        params_preview = self.storage.sanitize_json(inv.params)
        taints = sorted(inv.taint_ids)

        def _insert(conn: sqlite3.Connection) -> None:
            conn.execute(
                "INSERT INTO tool_calls "
                "(run_id, worker_id, role, trust_zone, tool_name, action_digest, decision, "
                "risk_level, tainted, taint_ids_json, params_preview, result_status, duration_ms, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    inv.run_id,
                    inv.worker_id,
                    inv.role,
                    inv.trust_zone,
                    inv.tool_name,
                    action_digest,
                    decision,
                    risk_level,
                    int(bool(taints)),
                    json.dumps(taints),
                    params_preview,
                    result_status,
                    duration_ms,
                    now,
                ),
            )

        await self.storage.write_tx(_insert)

    async def execute(self, inv: ToolInvocation, run_state: RunRuntimeState) -> ToolResult:
        t0 = time.monotonic()

        # Step 1: Fast in-memory run/worker lifecycle check.
        w_status = run_state.worker_statuses.get(inv.worker_id, "running")
        if run_state.cancelled or w_status in ("suspended", "cancelled", "failed", "completed"):
            return ToolResult(
                status="denied",
                error=f"Invocation denied: run cancelled or worker status={w_status}",
            )

        # Step 2: Manifest & zone/role whitelist (Fail-Closed).
        entry = self.registry.get(inv.tool_name)
        if entry is None:
            await self._audit_tool_call(
                inv=inv,
                action_digest="",
                decision="deny",
                risk_level="P0",
                result_status="unregistered_tool",
                duration_ms=(time.monotonic() - t0) * 1000,
            )
            return ToolResult(status="denied", error=f"Unregistered tool: {inv.tool_name!r}")

        tool, manifest = entry
        role_cfg = self.roles.get(inv.role)
        if role_cfg is None or inv.tool_name not in role_cfg.allowed_tools:
            await self._audit_tool_call(
                inv=inv,
                action_digest="",
                decision="deny",
                risk_level=manifest.risk_level,
                result_status="role_tool_denied",
                duration_ms=(time.monotonic() - t0) * 1000,
            )
            return ToolResult(
                status="denied",
                error=f"Tool {inv.tool_name!r} not allowed for role {inv.role!r}",
            )
        if inv.trust_zone not in manifest.allowed_zones:
            await self._audit_tool_call(
                inv=inv,
                action_digest="",
                decision="deny",
                risk_level=manifest.risk_level,
                result_status="zone_denied",
                duration_ms=(time.monotonic() - t0) * 1000,
            )
            return ToolResult(
                status="denied",
                error=f"Tool {inv.tool_name!r} not allowed in trust_zone {inv.trust_zone!r}",
            )

        # Step 3: Declarative path / URL guards + dynamic P0 escalation.
        path_guard = self.get_path_guard(inv.workspace_root)
        normalized_params = dict(inv.params)
        effective_risk: RiskLevel = manifest.risk_level
        primary_rel_path = ""
        target_url: str | None = None

        for pf in manifest.path_fields:
            raw_val = inv.params.get(pf)
            if raw_val is None and inv.tool_name in ("list_dir", "search_corpus"):
                raw_val = "."
            if raw_val is None:
                continue
            allow_root = inv.tool_name in ("list_dir", "search_corpus")
            try:
                _resolved, rel_posix = path_guard.check_path(str(raw_val), allow_root=allow_root)
            except PathGuardError as exc:
                await self._audit_tool_call(
                    inv=inv,
                    action_digest="",
                    decision="guard_triggered",
                    risk_level=effective_risk,
                    result_status="path_guard_blocked",
                    duration_ms=(time.monotonic() - t0) * 1000,
                )
                return ToolResult(status="guard_triggered", error=str(exc))
            normalized_params[pf] = rel_posix
            if not primary_rel_path:
                primary_rel_path = rel_posix
            if manifest.side_effect == "local_write" and path_guard.is_p0_target(rel_posix):
                effective_risk = "P0"

        for uf in manifest.url_fields:
            raw_url = inv.params.get(uf)
            if not raw_url:
                continue
            target_url = str(raw_url).strip()
            try:
                validate_url(target_url)
            except SSRFBlockedError as exc:
                await self._audit_tool_call(
                    inv=inv,
                    action_digest="",
                    decision="guard_triggered",
                    risk_level=effective_risk,
                    result_status="net_guard_blocked",
                    duration_ms=(time.monotonic() - t0) * 1000,
                )
                return ToolResult(status="guard_triggered", error=str(exc))

        base_file_sha256 = ""
        if manifest.side_effect == "local_write" and primary_rel_path:
            try:
                base_file_sha256 = path_guard.file_sha256(primary_rel_path)
            except PathGuardError as exc:
                await self._audit_tool_call(
                    inv=inv,
                    action_digest="",
                    decision="guard_triggered",
                    risk_level=effective_risk,
                    result_status="path_guard_blocked",
                    duration_ms=(time.monotonic() - t0) * 1000,
                )
                return ToolResult(status="guard_triggered", error=str(exc))

        combined_taints = frozenset(inv.taint_ids) | frozenset(run_state.tainted_ids)
        action_digest = compute_action_digest(
            run_id=inv.run_id,
            worker_id=inv.worker_id,
            tool_name=inv.tool_name,
            normalized_params=normalized_params,
            workspace_root=str(path_guard.workspace_root),
            effective_risk=effective_risk,
            taint_ids=combined_taints,
            base_file_sha256=base_file_sha256,
        )

        # Step 4: Atomic budget reservation & rate limit.
        ok_budget, budget_reason, reservation = await self.budget.reserve_tool(
            run_id=inv.run_id,
            session_id=inv.session_id,
            tool_name=inv.tool_name,
            side_effect=manifest.side_effect,
            max_calls_per_run=manifest.max_calls_per_run,
        )
        if not ok_budget:
            await self._audit_tool_call(
                inv=inv,
                action_digest=action_digest,
                decision="budget_exceeded",
                risk_level=effective_risk,
                result_status=budget_reason,
                duration_ms=(time.monotonic() - t0) * 1000,
            )
            return ToolResult(status="denied", error=f"Budget exceeded: {budget_reason}")

        # Step 5: Policy, precedents, taint escalation, and approval FSM.
        decision_used: GateDecisionKind = "allow"
        is_tainted = bool(combined_taints)
        priv_accessed = inv.privileged_data_accessed or run_state.privileged_data_accessed

        policy_action = decide_policy(
            tainted=is_tainted,
            privileged_data_accessed=priv_accessed,
            side_effect=manifest.side_effect,
            effective_risk=effective_risk,
            mode=run_state.effective_mode,
            target_url=target_url,
            prompt_exact_urls=inv.prompt_exact_urls,
            taint_escalation_enabled=self.gov_cfg.taint_escalation,
        )

        # Precedent DENY always wins; ALLOW never relaxes tainted/P0/external_net.
        prec = await self.precedents.evaluate(
            workspace_root_key=path_guard.workspace_root_key,
            tool_name=inv.tool_name,
            rel_path=primary_rel_path,
            effective_risk=effective_risk,
            tainted=is_tainted,
        )
        if prec is not None and not prec.approved:
            await self.budget.rollback(reservation)
            await self._audit_tool_call(
                inv=inv,
                action_digest=action_digest,
                decision="deny",
                risk_level=effective_risk,
                result_status=f"precedent_deny:{prec.id}",
                duration_ms=(time.monotonic() - t0) * 1000,
            )
            return ToolResult(status="denied", error=f"Denied by policy precedent {prec.id}: {prec.reasoning}")

        # Scoped run permission only applies to TAINTED + P1 local_write in build mode.
        if (
            policy_action == "ASK"
            and is_tainted
            and effective_risk == "P1"
            and manifest.side_effect == "local_write"
            and run_state.effective_mode == "build"
            and primary_rel_path
            and await self.approvals.has_run_scope_for_path(inv.run_id, primary_rel_path)
        ):
            policy_action = "ALLOW"
            decision_used = "scoped_approved"

        if policy_action == "DENY":
            await self.budget.rollback(reservation)
            await self._audit_tool_call(
                inv=inv,
                action_digest=action_digest,
                decision="deny",
                risk_level=effective_risk,
                result_status="policy_denied",
                duration_ms=(time.monotonic() - t0) * 1000,
            )
            return ToolResult(
                status="denied",
                error=f"Policy denied {inv.tool_name} (risk={effective_risk}, mode={run_state.effective_mode}, tainted={is_tainted})",
            )

        if policy_action in ("ASK", "SHIELD_THEN_ASK"):
            require_shield = policy_action == "SHIELD_THEN_ASK"
            diff_preview = canonical_json(normalized_params)
            approval_id, _status, waiter = await self.approvals.create_request(
                run_id=inv.run_id,
                worker_id=inv.worker_id,
                tool_name=inv.tool_name,
                action_digest=action_digest,
                base_file_sha256=base_file_sha256,
                effective_risk=effective_risk,
                taint_ids=combined_taints,
                diff_preview=diff_preview,
                require_shield_approve=require_shield,
            )
            if require_shield:
                asyncio.create_task(
                    self._run_shield_review(approval_id, action_digest, normalized_params)
                )

            resolution = await waiter
            if resolution.status not in ("allowed_once", "allowed_run_scope"):
                await self.budget.rollback(reservation)
                await self._audit_tool_call(
                    inv=inv,
                    action_digest=action_digest,
                    decision="deny",
                    risk_level=effective_risk,
                    result_status=f"approval_{resolution.status}",
                    duration_ms=(time.monotonic() - t0) * 1000,
                )
                return ToolResult(
                    status="denied",
                    error=f"Approval {approval_id} resolved as {resolution.status}",
                )
            decision_used = "scoped_approved" if resolution.status == "allowed_run_scope" else "approved"

        # Step 6: Bounded execution (with path lock & base_file_sha256 drift check for writes).
        cancel_event = threading.Event()
        exec_ctx = ToolExecContext(
            run_id=inv.run_id,
            worker_id=inv.worker_id,
            workspace_root=path_guard.workspace_root,
            path_guard=path_guard,
            net_guard=self._net_guard,
            cancel_event=cancel_event,
            max_output_bytes=manifest.max_output_bytes,
        )

        lock_key = f"{path_guard.workspace_root_key}:{path_guard.rel_path_key(primary_rel_path)}"
        try:
            if manifest.side_effect == "local_write" and primary_rel_path:
                path_lock = await self._get_path_lock(lock_key)
                async with path_lock:
                    # Re-check effective_mode in case build -> plan happened while waiting approval.
                    if run_state.effective_mode == "plan" and is_tainted:
                        await self.budget.rollback(reservation)
                        return ToolResult(status="denied", error="Mode downgraded to plan while awaiting approval")
                    current_sha = path_guard.file_sha256(primary_rel_path)
                    if current_sha != base_file_sha256:
                        await self.budget.rollback(reservation)
                        await self._audit_tool_call(
                            inv=inv,
                            action_digest=action_digest,
                            decision="conflict",
                            risk_level=effective_risk,
                            result_status="base_file_sha256_drift",
                            duration_ms=(time.monotonic() - t0) * 1000,
                        )
                        return ToolResult(
                            status="guard_triggered",
                            error=f"File changed on disk while awaiting approval: {primary_rel_path!r}",
                        )
                    cap = _mint_capability_token(
                        tool_name=inv.tool_name, run_id=inv.run_id, worker_id=inv.worker_id
                    )
                    result = await asyncio.wait_for(
                        tool._execute(cap, normalized_params, exec_ctx),
                        timeout=manifest.timeout_s,
                    )
            else:
                cap = _mint_capability_token(
                    tool_name=inv.tool_name, run_id=inv.run_id, worker_id=inv.worker_id
                )
                result = await asyncio.wait_for(
                    tool._execute(cap, normalized_params, exec_ctx),
                    timeout=manifest.timeout_s,
                )
        except asyncio.TimeoutError:
            cancel_event.set()
            await self.budget.rollback(reservation)
            await self._audit_tool_call(
                inv=inv,
                action_digest=action_digest,
                decision="timeout",
                risk_level=effective_risk,
                result_status="timeout",
                duration_ms=(time.monotonic() - t0) * 1000,
            )
            return ToolResult(status="timeout", error=f"Tool {inv.tool_name!r} timed out")

        # Step 7: Persist audit record & update taint ledger / privileged_data_accessed.
        new_taints: set[str] = set()
        if result.ok:
            if manifest.side_effect == "local_write" and primary_rel_path:
                if result.metadata.get("deleted"):
                    await self.taint_engine.clear_artifact_taint(
                        workspace_root_key=path_guard.workspace_root_key,
                        rel_path=primary_rel_path,
                    )
                elif is_tainted and result.metadata.get("mutated"):
                    await self.taint_engine.mark_artifact_tainted(
                        workspace_root_key=path_guard.workspace_root_key,
                        rel_path=primary_rel_path,
                        content_sha256=str(result.metadata.get("sha256", "")),
                        taint_ids=combined_taints,
                        run_id=inv.run_id,
                    )
            elif manifest.side_effect == "none" and inv.tool_name in ("file_read", "search_corpus"):
                if run_state.workspace_trust == "trusted":
                    run_state.privileged_data_accessed = True
                files_checked = (
                    [primary_rel_path]
                    if inv.tool_name == "file_read" and primary_rel_path
                    else list(result.metadata.get("matched_files", []))
                )
                for fp in files_checked:
                    found = await self.taint_engine.lookup_artifact_taints(
                        workspace_root_key=path_guard.workspace_root_key, rel_path=fp
                    )
                    new_taints.update(found)
                if run_state.workspace_trust == "untrusted" and files_checked:
                    tid = await self.taint_engine.record_provenance(
                        run_id=inv.run_id,
                        source_type="untrusted_workspace_file",
                        source_uri=files_checked[0],
                        producer_worker_id=inv.worker_id,
                        content=canonical_json(result.output),
                    )
                    new_taints.add(tid)
            elif manifest.produces_taint:
                tid = await self.taint_engine.record_provenance(
                    run_id=inv.run_id,
                    source_type="web_fetch",
                    source_uri=str(result.metadata.get("source_uri", target_url or "")),
                    producer_worker_id=inv.worker_id,
                    content=canonical_json(result.output),
                )
                new_taints.add(tid)
        else:
            await self.budget.rollback(reservation)

        if new_taints:
            run_state.tainted_ids.update(new_taints)
            result = ToolResult(
                status=result.status,
                output=result.output,
                error=result.error,
                metadata={**result.metadata, "taint_ids": sorted(new_taints)},
            )

        await self._audit_tool_call(
            inv=inv,
            action_digest=action_digest,
            decision=decision_used if result.ok else "guard_triggered" if result.status == "guard_triggered" else decision_used,
            risk_level=effective_risk,
            result_status=result.status,
            duration_ms=(time.monotonic() - t0) * 1000,
        )
        return result

    async def _run_shield_review(
        self, approval_id: str, action_digest: str, params: dict[str, Any]
    ) -> None:
        verdict: Any = "block"
        findings: list[dict[str, Any]] = []
        if self._shield_reviewer is None:
            findings = [{"severity": "high", "message": "No shield reviewer configured (fail-closed)"}]
        else:
            try:
                raw_verdict, raw_findings = await self._shield_reviewer(approval_id, action_digest, params)
                verdict = "approve" if raw_verdict == "approve" else "block"
                findings = raw_findings if isinstance(raw_findings, list) else []
            except Exception as exc:
                verdict = "block"
                findings = [{"severity": "high", "message": f"Shield review failed (fail-closed): {exc}"}]
        try:
            await self.approvals.record_shield_result(
                approval_id=approval_id,
                shield_worker_id="shield_judge",
                verdict=verdict,
                findings=findings,
            )
        except Exception:
            pass


__all__ = ["ExecutionGate", "RunRuntimeState", "ShieldReviewerFn"]
