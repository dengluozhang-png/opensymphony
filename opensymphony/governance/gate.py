"""ExecutionGate — the single mandatory fail-closed gateway for every tool call."""

from __future__ import annotations

import asyncio
import json
import logging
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
from ..tools.net_guard import (
    AsyncNetGuard,
    RedirectBlockedByPolicyError,
    SSRFBlockedError,
    validate_url,
)
from ..tools.path_guard import PathGuardError, WorkspacePathGuard
from .approval import ApprovalError, ApprovalManager, compute_action_digest
from .budget import BudgetTracker
from .manifest import ToolRegistry
from .precedent import PrecedentStore
from .taint import TaintEngine, decide_policy, normalize_exact_url

logger = logging.getLogger("symphony.gate")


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
    parent: RunRuntimeState | None = None

    def is_cancelled(self) -> bool:
        return self.cancelled or (self.parent is not None and self.parent.is_cancelled())

    def current_mode(self) -> RunMode:
        if self.parent is not None and self.parent.current_mode() == "plan":
            return "plan"
        return self.effective_mode


ShieldReviewerFn = Callable[[str, str, dict[str, Any]], Awaitable[tuple[str, list[dict[str, Any]]]]]
ScoutFetchFn = Callable[
    [str, frozenset[str] | None, int, float], Awaitable[ToolResult]
]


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
        scout_runner: ScoutFetchFn | None = None,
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
        self._scout_runner = scout_runner
        self._path_locks: dict[str, asyncio.Lock] = {}
        self._path_locks_guard = asyncio.Lock()
        self._path_guards: dict[str, WorkspacePathGuard] = {}
        self._bg_tasks: set[asyncio.Task[None]] = set()

        # Wire authoritative registry and manual escalation hook into ApprovalManager.
        self.approvals.set_registry(self.registry)
        self.approvals.set_on_escalate(self._schedule_shield_review)

    def set_shield_reviewer(self, reviewer: ShieldReviewerFn | None) -> None:
        self._shield_reviewer = reviewer

    def set_scout_runner(self, runner: ScoutFetchFn | None) -> None:
        self._scout_runner = runner

    def _schedule_shield_review(
        self, approval_id: str, action_digest: str, params: dict[str, Any]
    ) -> Awaitable[None]:
        async def _spawn() -> None:
            task = asyncio.create_task(self._run_shield_review(approval_id, action_digest, params))
            self._bg_tasks.add(task)
            task.add_done_callback(self._bg_tasks.discard)

        return _spawn()

    async def wait_background_tasks(self) -> None:
        while self._bg_tasks:
            await asyncio.gather(*list(self._bg_tasks), return_exceptions=True)

    def set_workspace_deny_globs(
        self, workspace_root: str | Path, extra_globs: list[str]
    ) -> None:
        key = str(Path(workspace_root).resolve())
        merged = list(dict.fromkeys([*self._extra_deny_globs, *extra_globs]))
        if not hasattr(self, "_workspace_deny_globs"):
            self._workspace_deny_globs: dict[str, list[str]] = {}
        self._workspace_deny_globs[key] = merged
        self._path_guards.pop(key, None)

    def get_path_guard(self, workspace_root: str | Path) -> WorkspacePathGuard:
        key = str(Path(workspace_root).resolve())
        guard = self._path_guards.get(key)
        if guard is None:
            ws_globs = getattr(self, "_workspace_deny_globs", {}).get(key, self._extra_deny_globs)
            guard = WorkspacePathGuard(
                key,
                extra_deny_globs=ws_globs,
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
        collected: list = []

        def _insert(conn: sqlite3.Connection) -> None:
            conn.execute(
                "INSERT INTO tool_calls "
                "(run_id, worker_id, principal_id, role, trust_zone, tool_name, action_digest, decision, "
                "risk_level, tainted, taint_ids_json, params_preview, result_status, duration_ms, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    inv.run_id,
                    inv.worker_id,
                    inv.principal.id,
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
            if decision in ("deny", "guard_triggered", "budget_exceeded", "conflict"):
                collected.extend(
                    self.storage._insert_events_in_tx(
                        conn,
                        [
                            (
                                inv.run_id,
                                inv.worker_id,
                                "gate.blocked",
                                {
                                    "tool_name": inv.tool_name,
                                    "decision": decision,
                                    "risk_level": risk_level,
                                    "reason": result_status,
                                },
                            )
                        ],
                        now=now,
                    )
                )

        await self.storage.write_tx(_insert, event_collector=collected)

    async def _check_live_reauthorization(
        self,
        *,
        inv: ToolInvocation,
        run_state: RunRuntimeState,
        side_effect: Any,
        effective_risk: RiskLevel,
        target_url: str | None,
        had_shield_approval: bool,
        decision_used: GateDecisionKind = "allow",
        primary_rel_path: str = "",
        approved_taint_ids: frozenset[str] = frozenset(),
        workspace_root_key: str = "",
        precedent_rel_path: str = "",
    ) -> str | None:
        """Re-check cancellation, mode downgrade, ALLOW->ASK drift, late taints, and live DENY precedents."""
        w_status = run_state.worker_statuses.get(inv.worker_id, "running")
        if run_state.is_cancelled() or w_status in ("suspended", "cancelled", "failed", "completed"):
            return f"run_cancelled_or_worker_{w_status}"
        live_mode = run_state.current_mode()
        if live_mode == "plan":
            await self.approvals.revoke_run_scopes(inv.run_id)

        latest_taints = frozenset(inv.taint_ids) | frozenset(run_state.tainted_ids)
        if workspace_root_key:
            live_prec = await self.precedents.evaluate(
                workspace_root_key=workspace_root_key,
                tool_name=inv.tool_name,
                rel_path=precedent_rel_path,
                effective_risk=effective_risk,
                tainted=bool(latest_taints),
            )
            if live_prec is not None and not live_prec.approved:
                return f"precedent_deny_added:{live_prec.id}"

        rechecked = decide_policy(
            tainted=bool(latest_taints),
            privileged_data_accessed=inv.privileged_data_accessed or run_state.privileged_data_accessed,
            side_effect=side_effect,
            effective_risk=effective_risk,
            mode=live_mode,
            target_url=target_url,
            prompt_exact_urls=inv.prompt_exact_urls,
            taint_escalation_enabled=self.gov_cfg.taint_escalation,
        )
        if rechecked == "DENY":
            return f"policy_downgraded_to_deny(mode={live_mode},tainted={bool(latest_taints)})"
        if rechecked == "SHIELD_THEN_ASK" and not had_shield_approval:
            return "late_taint_requires_shield_approval"
        if rechecked in ("ASK", "SHIELD_THEN_ASK"):
            if decision_used == "approved":
                if not latest_taints.issubset(approved_taint_ids):
                    return "late_taint_after_approval_requires_reapproval"
                return None
            if decision_used == "scoped_approved":
                still_scoped = (
                    side_effect == "local_write"
                    and effective_risk == "P1"
                    and live_mode == "build"
                    and bool(primary_rel_path)
                    and await self.approvals.has_run_scope_for_path(inv.run_id, primary_rel_path)
                )
                if still_scoped:
                    return None
                return "run_scope_revoked_requires_approval"
            return f"policy_downgraded_to_ask(mode={live_mode},tainted={bool(latest_taints)})"
        return None

    async def execute(self, inv: ToolInvocation, run_state: RunRuntimeState) -> ToolResult:
        t0 = time.monotonic()

        # Step 1: Fast in-memory run/worker lifecycle check.
        w_status = run_state.worker_statuses.get(inv.worker_id, "running")
        if run_state.is_cancelled() or w_status in ("suspended", "cancelled", "failed", "completed"):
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

        # Step 3: Declarative path / URL guards + strict non-null typing + dynamic P0 escalation.
        path_guard = self.get_path_guard(inv.workspace_root)
        normalized_params = dict(inv.params)
        effective_risk: RiskLevel = manifest.risk_level
        primary_rel_path = ""
        target_url: str | None = None

        for pf in manifest.path_fields:
            raw_val = inv.params.get(pf)
            if raw_val is None and inv.tool_name in ("list_dir", "search_corpus"):
                raw_val = "."
            if not isinstance(raw_val, str) or not raw_val.strip():
                await self._audit_tool_call(
                    inv=inv,
                    action_digest="",
                    decision="deny",
                    risk_level=effective_risk,
                    result_status="invalid_path_param",
                    duration_ms=(time.monotonic() - t0) * 1000,
                )
                return ToolResult(
                    status="denied", error=f"Parameter {pf!r} must be a non-empty string"
                )
            allow_root = inv.tool_name in ("list_dir", "search_corpus")
            try:
                _resolved, rel_posix = path_guard.check_path(raw_val, allow_root=allow_root)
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
            if not isinstance(raw_url, str) or not raw_url.strip():
                await self._audit_tool_call(
                    inv=inv,
                    action_digest="",
                    decision="deny",
                    risk_level=effective_risk,
                    result_status="invalid_url_param",
                    duration_ms=(time.monotonic() - t0) * 1000,
                )
                return ToolResult(
                    status="denied", error=f"Parameter {uf!r} must be a non-empty string"
                )
            target_url = raw_url.strip()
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
            normalized_params[uf] = target_url

        base_file_sha256 = ""
        if manifest.side_effect == "local_write" and primary_rel_path:
            try:
                base_file_sha256 = await asyncio.to_thread(path_guard.file_sha256, primary_rel_path)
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

        # Step 5: Policy, precedents, taint escalation, and atomic approval FSM.
        decision_used: GateDecisionKind = "allow"
        had_shield_approval = False
        is_tainted = bool(combined_taints)
        priv_accessed = inv.privileged_data_accessed or run_state.privileged_data_accessed

        live_mode = run_state.current_mode()
        policy_action = decide_policy(
            tainted=is_tainted,
            privileged_data_accessed=priv_accessed,
            side_effect=manifest.side_effect,
            effective_risk=effective_risk,
            mode=live_mode,
            target_url=target_url,
            prompt_exact_urls=inv.prompt_exact_urls,
            taint_escalation_enabled=self.gov_cfg.taint_escalation,
        )

        precedent_rel_path = (
            primary_rel_path
            if primary_rel_path
            else (
                inv.tool_name
                if not manifest.path_fields and inv.tool_name.startswith("mcp__")
                else ""
            )
        )
        prec = await self.precedents.evaluate(
            workspace_root_key=path_guard.workspace_root_key,
            tool_name=inv.tool_name,
            rel_path=precedent_rel_path,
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
            return ToolResult(
                status="denied", error=f"Denied by policy precedent {prec.id}: {prec.reasoning}"
            )

        if live_mode == "plan":
            await self.approvals.revoke_run_scopes(inv.run_id)

        if (
            policy_action == "ASK"
            and is_tainted
            and effective_risk == "P1"
            and manifest.side_effect == "local_write"
            and live_mode == "build"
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
                error=(
                    f"Policy denied {inv.tool_name} "
                    f"(risk={effective_risk}, mode={live_mode}, tainted={is_tainted})"
                ),
            )

        if policy_action in ("ASK", "SHIELD_THEN_ASK"):
            require_shield = policy_action == "SHIELD_THEN_ASK"
            sanitized_preview_obj = self.storage.redactor.sanitize_value(normalized_params)
            diff_preview = canonical_json(sanitized_preview_obj)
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
                await self._schedule_shield_review(approval_id, action_digest, normalized_params)

            try:
                resolution = await asyncio.wait_for(
                    waiter, timeout=float(self.approvals.ttl_seconds) + 5.0
                )
            except TimeoutError:
                await self.approvals.expire_approval(approval_id)
                await self.budget.rollback(reservation)
                await self._audit_tool_call(
                    inv=inv,
                    action_digest=action_digest,
                    decision="timeout",
                    risk_level=effective_risk,
                    result_status="approval_wait_timeout",
                    duration_ms=(time.monotonic() - t0) * 1000,
                )
                return ToolResult(status="timeout", error=f"Approval {approval_id} timed out")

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
            had_shield_approval = require_shield or resolution.shield_verdict == "approve"
            decision_used = (
                "scoped_approved" if resolution.status == "allowed_run_scope" else "approved"
            )

        # Build redirect validator enforcing exact-URL policy on every hop under Lethal Trifecta.
        redirect_validator: Callable[[str], None] | None = None
        if manifest.side_effect == "external_net":

            def _validate_redirect(next_url: str) -> None:
                latest_tainted = bool(inv.taint_ids) or bool(run_state.tainted_ids)
                latest_priv = inv.privileged_data_accessed or run_state.privileged_data_accessed
                if latest_tainted or latest_priv:
                    try:
                        norm_next = normalize_exact_url(next_url)
                    except ValueError as exc:
                        raise RedirectBlockedByPolicyError(str(exc)) from exc
                    if norm_next not in inv.prompt_exact_urls:
                        raise RedirectBlockedByPolicyError(
                            f"Redirect to unprompted URL blocked under tainted/privileged context: {norm_next!r}"
                        )

            redirect_validator = _validate_redirect

        # Step 6: Live re-authorization & bounded execution.
        cancel_event = threading.Event()
        exec_ctx = ToolExecContext(
            run_id=inv.run_id,
            worker_id=inv.worker_id,
            workspace_root=path_guard.workspace_root,
            path_guard=path_guard,
            net_guard=self._net_guard,
            redirect_validator=redirect_validator,
            cancel_event=cancel_event,
            max_output_bytes=manifest.max_output_bytes,
        )

        lock_key = f"{path_guard.workspace_root_key}:{path_guard.rel_path_key(primary_rel_path)}"
        try:
            if manifest.side_effect == "local_write" and primary_rel_path:
                path_lock = await self._get_path_lock(lock_key)
                async with path_lock:
                    reauth_err = await self._check_live_reauthorization(
                        inv=inv,
                        run_state=run_state,
                        side_effect=manifest.side_effect,
                        effective_risk=effective_risk,
                        target_url=target_url,
                        had_shield_approval=had_shield_approval,
                        decision_used=decision_used,
                        primary_rel_path=primary_rel_path,
                        approved_taint_ids=combined_taints,
                        workspace_root_key=path_guard.workspace_root_key,
                        precedent_rel_path=precedent_rel_path,
                    )
                    if reauth_err is not None:
                        await self.budget.rollback(reservation)
                        await self._audit_tool_call(
                            inv=inv,
                            action_digest=action_digest,
                            decision="deny",
                            risk_level=effective_risk,
                            result_status=reauth_err,
                            duration_ms=(time.monotonic() - t0) * 1000,
                        )
                        return ToolResult(status="denied", error=f"Blocked before execution: {reauth_err}")

                    current_sha = await asyncio.to_thread(path_guard.file_sha256, primary_rel_path)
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
                reauth_err = await self._check_live_reauthorization(
                    inv=inv,
                    run_state=run_state,
                    side_effect=manifest.side_effect,
                    effective_risk=effective_risk,
                    target_url=target_url,
                    had_shield_approval=had_shield_approval,
                    decision_used=decision_used,
                    primary_rel_path=primary_rel_path,
                    approved_taint_ids=combined_taints,
                    workspace_root_key=path_guard.workspace_root_key,
                    precedent_rel_path=precedent_rel_path,
                )
                if reauth_err is not None:
                    await self.budget.rollback(reservation)
                    await self._audit_tool_call(
                        inv=inv,
                        action_digest=action_digest,
                        decision="deny",
                        risk_level=effective_risk,
                        result_status=reauth_err,
                        duration_ms=(time.monotonic() - t0) * 1000,
                    )
                    return ToolResult(status="denied", error=f"Blocked before execution: {reauth_err}")

                if (
                    inv.tool_name == "web_fetch"
                    and inv.trust_zone == "untrusted"
                    and self._scout_runner is not None
                    and target_url is not None
                ):
                    latest_tainted = bool(inv.taint_ids) or bool(run_state.tainted_ids)
                    latest_priv = (
                        inv.privileged_data_accessed or run_state.privileged_data_accessed
                    )
                    allowlist = inv.prompt_exact_urls if (latest_tainted or latest_priv) else None
                    result = await asyncio.wait_for(
                        self._scout_runner(
                            target_url,
                            allowlist,
                            manifest.max_output_bytes,
                            manifest.timeout_s,
                        ),
                        timeout=manifest.timeout_s + 6.0,
                    )
                else:
                    cap = _mint_capability_token(
                        tool_name=inv.tool_name, run_id=inv.run_id, worker_id=inv.worker_id
                    )
                    result = await asyncio.wait_for(
                        tool._execute(cap, normalized_params, exec_ctx),
                        timeout=manifest.timeout_s,
                    )
        except TimeoutError:
            cancel_event.set()
            # Keep budget consumed on timeout to prevent free DoS retry loops.
            await self._audit_tool_call(
                inv=inv,
                action_digest=action_digest,
                decision="timeout",
                risk_level=effective_risk,
                result_status="timeout",
                duration_ms=(time.monotonic() - t0) * 1000,
            )
            return ToolResult(status="timeout", error=f"Tool {inv.tool_name!r} timed out")

        # Step 7: Persist audit record, taint ledger, DB taint/privileged flags, and events.
        new_taints: set[str] = set()
        priv_updated = False
        latest_taints_for_write = frozenset(inv.taint_ids) | frozenset(run_state.tainted_ids)
        if result.ok:
            if manifest.side_effect == "local_write" and primary_rel_path:
                if result.metadata.get("deleted"):
                    await self.taint_engine.clear_artifact_taint(
                        workspace_root_key=path_guard.workspace_root_key,
                        rel_path=primary_rel_path,
                    )
                elif latest_taints_for_write and result.metadata.get("mutated"):
                    await self.taint_engine.mark_artifact_tainted(
                        workspace_root_key=path_guard.workspace_root_key,
                        rel_path=primary_rel_path,
                        content_sha256=str(result.metadata.get("sha256", "")),
                        taint_ids=latest_taints_for_write,
                        run_id=inv.run_id,
                    )
            elif manifest.side_effect == "none" and inv.tool_name in (
                "file_read",
                "search_corpus",
                "list_dir",
                "git_readonly",
            ):
                if (
                    inv.tool_name in ("file_read", "search_corpus", "git_readonly")
                    and run_state.workspace_trust == "trusted"
                ):
                    if not run_state.privileged_data_accessed:
                        priv_updated = True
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
                if run_state.workspace_trust == "untrusted" and (
                    files_checked or inv.tool_name in ("list_dir", "git_readonly")
                ):
                    tid = await self.taint_engine.record_provenance(
                        run_id=inv.run_id,
                        session_id=None,
                        source_type="untrusted_workspace_file",
                        source_uri=files_checked[0] if files_checked else primary_rel_path or inv.tool_name,
                        producer_worker_id=inv.worker_id,
                        content=canonical_json(result.output),
                    )
                    new_taints.add(tid)
            elif manifest.produces_taint:
                tid = await self.taint_engine.record_provenance(
                    run_id=inv.run_id,
                    session_id=None,
                    source_type=manifest.taint_source_type,
                    source_uri=str(result.metadata.get("source_uri", target_url or inv.tool_name)),
                    producer_worker_id=inv.worker_id,
                    content=canonical_json(result.output),
                )
                new_taints.add(tid)
        elif manifest.produces_taint and result.metadata.get("taint_from_error"):
            tid = await self.taint_engine.record_provenance(
                run_id=inv.run_id,
                session_id=None,
                source_type=manifest.taint_source_type,
                source_uri=str(result.metadata.get("source_uri", target_url or inv.tool_name)),
                producer_worker_id=inv.worker_id,
                content=str(result.error),
            )
            new_taints.add(tid)

        if new_taints or priv_updated:
            run_state.tainted_ids.update(new_taints)
            await self.taint_engine.persist_taint_state(
                run_id=inv.run_id,
                session_id=inv.session_id,
                worker_id=inv.worker_id,
                taint_ids=new_taints,
                privileged_data_accessed=run_state.privileged_data_accessed,
            )
            if new_taints:
                result = ToolResult(
                    status=result.status,
                    output=result.output,
                    error=result.error,
                    metadata={**result.metadata, "taint_ids": sorted(new_taints)},
                )

        if result.ok:
            audit_decision: GateDecisionKind = decision_used
        elif result.status == "guard_triggered":
            audit_decision = "guard_triggered"
        elif result.status == "timeout":
            audit_decision = "timeout"
        else:
            audit_decision = "deny"

        await self._audit_tool_call(
            inv=inv,
            action_digest=action_digest,
            decision=audit_decision,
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
            findings = [
                {"severity": "high", "message": "No shield reviewer configured (fail-closed)"}
            ]
        else:
            try:
                raw_verdict, raw_findings = await self._shield_reviewer(
                    approval_id, action_digest, params
                )
                verdict = "approve" if raw_verdict == "approve" else "block"
                findings = raw_findings if isinstance(raw_findings, list) else []
            except Exception as exc:  # noqa: BLE001 - shield failure must always fail closed
                verdict = "block"
                findings = [
                    {"severity": "high", "message": f"Shield review failed (fail-closed): {exc}"}
                ]
        try:
            await self.approvals.record_shield_result(
                approval_id=approval_id,
                shield_worker_id="shield_judge",
                verdict=verdict,
                findings=findings,
            )
        except ApprovalError as exc:
            logger.warning("Failed recording shield result for %s: %s", approval_id, exc)


__all__ = ["ExecutionGate", "RunRuntimeState", "ShieldReviewerFn"]
