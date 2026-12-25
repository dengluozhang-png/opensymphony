"""Mandatory governance gate, manifests, taint engine, budgets, approvals, and precedents."""

from .approval import (
    ApprovalError,
    ApprovalManager,
    ApprovalResolution,
    compute_action_digest,
    path_matches_scope,
    validate_scope_paths,
)
from .budget import BudgetReservation, BudgetTracker
from .gate import ExecutionGate, RunRuntimeState, ShieldReviewerFn
from .manifest import BUILTIN_MANIFESTS, ToolManifest, ToolRegistry, create_default_registry
from .precedent import PrecedentError, PrecedentMatch, PrecedentRecord, PrecedentStore
from .taint import PolicyAction, TaintEngine, decide_policy, extract_exact_urls, normalize_exact_url

__all__ = [
    "BUILTIN_MANIFESTS",
    "ApprovalError",
    "ApprovalManager",
    "ApprovalResolution",
    "BudgetReservation",
    "BudgetTracker",
    "ExecutionGate",
    "PolicyAction",
    "PrecedentError",
    "PrecedentMatch",
    "PrecedentRecord",
    "PrecedentStore",
    "RunRuntimeState",
    "ShieldReviewerFn",
    "TaintEngine",
    "ToolManifest",
    "ToolRegistry",
    "compute_action_digest",
    "create_default_registry",
    "decide_policy",
    "extract_exact_urls",
    "normalize_exact_url",
    "path_matches_scope",
    "validate_scope_paths",
]
