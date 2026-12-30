"""Shared immutable domain models for OpenSymphony M1."""

from __future__ import annotations

import hashlib
import json
import time
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Literal

RunMode = Literal["plan", "build"]
WorkspaceTrust = Literal["trusted", "untrusted"]
TrustZone = Literal["untrusted", "privileged", "judge_isolated"]
RiskLevel = Literal["P2", "P1", "P0"]
SideEffect = Literal["none", "local_write", "external_net"]
RoleName = Literal["plan", "worker", "scout", "crit", "shield"]
RunStatus = Literal["queued", "running", "waiting_approval", "completed", "failed", "cancelled"]
WorkerStatus = Literal[
    "created", "running", "waiting_approval", "suspended", "completed", "failed", "cancelled"
]
ApprovalStatus = Literal[
    "pending",
    "shield_running",
    "shield_reviewed",
    "allowed_once",
    "allowed_run_scope",
    "denied",
    "expired",
    "cancelled",
]
ApprovalDecision = Literal["allow_once", "allow_for_run_scope", "deny", "escalate_to_shield"]
GateDecisionKind = Literal[
    "allow",
    "deny",
    "ask",
    "approved",
    "scoped_approved",
    "guard_triggered",
    "budget_exceeded",
    "timeout",
    "conflict",
]
TaintSourceType = Literal[
    "web_fetch", "untrusted_workspace_file", "scout_output", "tainted_artifact", "mcp_output"
]
PrecedentSource = Literal["policy", "human_approved", "auto_observed"]
PrincipalRole = Literal["viewer", "operator", "admin"]


class SecurityError(Exception):
    """Raised when a runtime security invariant is violated."""


def canonical_json(data: Any) -> str:
    """Serialize data deterministically for hashing and signatures."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def normalize_key(text: str) -> str:
    """Normalize a filesystem path string to a cross-platform casefolded POSIX key."""
    posix = text.replace("\\", "/")
    return unicodedata.normalize("NFC", posix).casefold()


@dataclass(frozen=True)
class Principal:
    """Authenticated caller identity derived exclusively by the server."""

    id: str
    origin: Literal["human", "agent", "local_token", "api_key"] = "local_token"
    role: PrincipalRole = "admin"
    key_id: str = ""
    allowed_workspaces: tuple[str, ...] = ()


@dataclass(frozen=True)
class TaintRef:
    """Immutable provenance reference for untrusted data."""

    id: str
    source_type: TaintSourceType
    source_uri: str
    producer_worker_id: str
    content_sha256: str
    created_at: float = field(default_factory=time.time)


@dataclass(frozen=True)
class EventEnvelope:
    """Committed SSE event envelope emitted strictly in database seq order."""

    seq: int
    run_id: str
    worker_id: str
    event_type: str
    payload: dict[str, Any]
    created_at: float

    def to_sse_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "ts": self.created_at,
            "run_id": self.run_id,
            "worker_id": self.worker_id,
            "type": self.event_type,
            "payload": self.payload,
        }


@dataclass(frozen=True)
class ToolInvocation:
    """Immutable invocation record entering ExecutionGate."""

    run_id: str
    worker_id: str
    session_id: str
    role: str
    trust_zone: TrustZone
    workspace_root: str
    principal: Principal
    tool_name: str
    params: dict[str, Any]
    taint_ids: frozenset[str] = frozenset()
    privileged_data_accessed: bool = False
    prompt_exact_urls: frozenset[str] = frozenset()
