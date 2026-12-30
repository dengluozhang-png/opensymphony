"""Versioned /v1 REST & SSE endpoints with strict Pydantic schemas and multi-principal RBAC."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..extensions import MAX_METHOD_CARDS, METHOD_CARD_ID_RE
from ..governance.approval import ApprovalError
from ..models import ApprovalDecision, PrecedentSource, Principal, RunMode, WorkspaceTrust
from ..runtime.dag import DAGNodeSpec
from ..runtime.engine import EngineError, SymphonyEngine
from .auth import ensure_workspace_permitted, is_workspace_permitted, require_role
from .sse import stream_run_events

router = APIRouter(prefix="/v1")

_Viewer = Annotated[Principal, Depends(require_role("viewer"))]
_Operator = Annotated[Principal, Depends(require_role("operator"))]
_Admin = Annotated[Principal, Depends(require_role("admin"))]


class _StrictBody(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CreateSessionRequest(_StrictBody):
    workspace_root: str
    mode: RunMode = "plan"
    workspace_trust: WorkspaceTrust | None = None


class UpdateModeRequest(_StrictBody):
    mode: RunMode


class HandoffCleanRequest(_StrictBody):
    clean_prompt: str
    mode: RunMode = "plan"


class CreateRunRequest(_StrictBody):
    kind: Literal["single", "dag"] = "single"
    prompt: str | None = None
    role: Literal["plan", "worker", "scout", "crit", "shield"] | None = None
    dag_nodes: list[DAGNodeSpec] = Field(default_factory=list)
    fail_fast: bool = False
    method_cards: list[str] = Field(default_factory=list)

    @field_validator("method_cards")
    @classmethod
    def _validate_method_cards(cls, v: list[str]) -> list[str]:
        if len(v) > MAX_METHOD_CARDS:
            raise ValueError(f"At most {MAX_METHOD_CARDS} method_cards allowed per run")
        for cid in v:
            if not METHOD_CARD_ID_RE.match(cid):
                raise ValueError(f"Invalid method_card id (must be allowlisted id): {cid!r}")
        return v


class ApprovalDecisionRequest(_StrictBody):
    decision: ApprovalDecision
    action_digest: str
    scope_paths: list[str] | None = None
    note: str = ""
    # Note: decided_by is intentionally NOT accepted from clients (strictly derived from auth principal).


class CreatePrecedentRequest(_StrictBody):
    workspace_root: str
    tool_name: str
    path_scope: str
    max_risk_level: Literal["P1", "P2"]
    approved: bool
    reasoning: str = ""
    expires_at: float | None = None
    # Note: source and requires_clean are strictly server-controlled (human_approved, requires_clean=1).


def _engine(request: Request) -> SymphonyEngine:
    return request.app.state.engine


def _handle_engine_error(exc: EngineError) -> HTTPException:
    return HTTPException(status_code=exc.status_code, detail=str(exc))


def _ensure_resource_ws(
    principal: Principal, workspace_root: str | None, not_found_detail: str
) -> None:
    """For workspace-scoped principals, return uniform 404 for missing or out-of-scope resources."""
    if not principal.allowed_workspaces:
        return
    if not workspace_root or not is_workspace_permitted(principal, workspace_root):
        raise HTTPException(status_code=404, detail=not_found_detail)


@router.get("/health")
async def health() -> dict[str, str]:
    """Unauthenticated minimal liveness probe."""
    return {"status": "ok"}


@router.get("/auth/whoami")
async def auth_whoami(principal: _Viewer) -> dict[str, Any]:
    """Return the authenticated caller's non-secret identity, role, and workspace scope."""
    return {
        "id": principal.id,
        "role": principal.role,
        "origin": principal.origin,
        "key_id": principal.key_id,
        "allowed_workspaces": list(principal.allowed_workspaces),
    }


@router.get("/status")
async def status(request: Request, _principal: _Viewer) -> dict[str, Any]:
    return _engine(request).status_summary()


@router.post("/sessions", status_code=201)
async def create_session(
    body: CreateSessionRequest, request: Request, principal: _Operator
) -> dict[str, Any]:
    ensure_workspace_permitted(principal, body.workspace_root)
    try:
        return await _engine(request).create_session(
            workspace_root=body.workspace_root,
            mode=body.mode,
            workspace_trust=body.workspace_trust,
        )
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc


@router.get("/sessions")
async def list_sessions(
    request: Request,
    principal: _Viewer,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    items = await _engine(request).list_sessions(
        limit=limit,
        offset=offset,
        allowed_workspaces=principal.allowed_workspaces,
    )
    return {"sessions": items, "limit": limit, "offset": offset}


@router.get("/sessions/{session_id}")
async def get_session(
    session_id: str, request: Request, principal: _Viewer
) -> dict[str, Any]:
    try:
        sess = await _engine(request).get_session(session_id)
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc
    _ensure_resource_ws(principal, sess["workspace_root"], f"Session {session_id!r} not found")
    return sess


@router.delete("/sessions/{session_id}")
async def delete_session(
    session_id: str, request: Request, principal: _Operator
) -> dict[str, Any]:
    eng = _engine(request)
    try:
        sess = await eng.get_session(session_id)
        _ensure_resource_ws(principal, sess["workspace_root"], f"Session {session_id!r} not found")
        return await eng.delete_session(session_id)
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc


@router.get("/sessions/{session_id}/messages")
async def list_session_messages(
    session_id: str,
    request: Request,
    principal: _Viewer,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    eng = _engine(request)
    try:
        sess = await eng.get_session(session_id)
        _ensure_resource_ws(principal, sess["workspace_root"], f"Session {session_id!r} not found")
        items = await eng.list_session_messages(session_id, limit=limit, offset=offset)
        return {"messages": items, "limit": limit, "offset": offset}
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc


@router.patch("/sessions/{session_id}/mode")
async def update_session_mode(
    session_id: str, body: UpdateModeRequest, request: Request, principal: _Operator
) -> dict[str, Any]:
    eng = _engine(request)
    try:
        sess = await eng.get_session(session_id)
        _ensure_resource_ws(principal, sess["workspace_root"], f"Session {session_id!r} not found")
        return await eng.set_session_mode(session_id, body.mode)
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc


@router.post("/sessions/{session_id}/handoff_clean", status_code=201)
async def handoff_clean(
    session_id: str, body: HandoffCleanRequest, request: Request, principal: _Operator
) -> dict[str, Any]:
    eng = _engine(request)
    try:
        sess = await eng.get_session(session_id)
        _ensure_resource_ws(principal, sess["workspace_root"], f"Session {session_id!r} not found")
        return await eng.handoff_clean(
            session_id,
            clean_prompt=body.clean_prompt,
            principal=principal,
            mode=body.mode,
        )
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc


@router.post("/sessions/{session_id}/runs", status_code=202)
async def create_run(
    session_id: str, body: CreateRunRequest, request: Request, principal: _Operator
) -> JSONResponse:
    eng = _engine(request)
    try:
        sess = await eng.get_session(session_id)
        _ensure_resource_ws(principal, sess["workspace_root"], f"Session {session_id!r} not found")
        run = await eng.start_run(
            session_id,
            principal=principal,
            kind=body.kind,
            prompt=body.prompt,
            role=body.role,
            dag_nodes=body.dag_nodes,
            fail_fast=body.fail_fast,
            method_cards=body.method_cards,
        )
        return JSONResponse(status_code=202, content=run)
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc


@router.get("/sessions/{session_id}/runs")
async def list_session_runs(
    session_id: str,
    request: Request,
    principal: _Viewer,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    eng = _engine(request)
    try:
        sess = await eng.get_session(session_id)
        _ensure_resource_ws(principal, sess["workspace_root"], f"Session {session_id!r} not found")
        items = await eng.list_session_runs(session_id, limit=limit, offset=offset)
        return {"runs": items, "limit": limit, "offset": offset}
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc


@router.get("/runs/{run_id}")
async def get_run(run_id: str, request: Request, principal: _Viewer) -> dict[str, Any]:
    eng = _engine(request)
    try:
        ws_root = await eng.get_run_workspace_root(run_id)
        _ensure_resource_ws(principal, ws_root, f"Run {run_id!r} not found")
        return await eng.get_run(run_id)
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc


@router.post("/runs/{run_id}/cancel")
async def cancel_run(run_id: str, request: Request, principal: _Operator) -> dict[str, Any]:
    eng = _engine(request)
    try:
        ws_root = await eng.get_run_workspace_root(run_id)
        _ensure_resource_ws(principal, ws_root, f"Run {run_id!r} not found")
        return await eng.cancel_run(run_id)
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc


@router.get("/runs/{run_id}/events")
async def get_run_events(
    run_id: str, request: Request, principal: _Viewer
) -> StreamingResponse:
    eng = _engine(request)
    try:
        ws_root = await eng.get_run_workspace_root(run_id)
        _ensure_resource_ws(principal, ws_root, f"Run {run_id!r} not found")
        await eng.get_run(run_id)
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc

    raw_last = request.headers.get("last-event-id")
    last_event_id = 0
    if raw_last is not None and raw_last.strip() != "":
        try:
            last_event_id = int(raw_last.strip())
        except ValueError as exc:
            raise HTTPException(
                status_code=400, detail=f"Invalid Last-Event-ID header: {raw_last!r}"
            ) from exc
        if last_event_id < 0:
            raise HTTPException(status_code=400, detail="Last-Event-ID must be non-negative")

    if eng.broker.subscriber_count(run_id) >= eng.config.server.max_sse_subscribers_per_run:
        raise HTTPException(status_code=429, detail="Too many SSE subscribers for this run")

    gen = stream_run_events(
        storage=eng.storage,
        broker=eng.broker,
        run_id=run_id,
        last_event_id=last_event_id,
    )
    return StreamingResponse(
        gen,
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/approvals/pending")
async def list_pending_approvals(
    request: Request,
    principal: _Viewer,
    session_id: str | None = Query(default=None),
    run_id: str | None = Query(default=None),
) -> dict[str, Any]:
    eng = _engine(request)
    try:
        if session_id is not None:
            sess = await eng.get_session(session_id)
            _ensure_resource_ws(
                principal, sess["workspace_root"], f"Session {session_id!r} not found"
            )
        if run_id is not None:
            ws_root = await eng.get_run_workspace_root(run_id)
            _ensure_resource_ws(principal, ws_root, f"Run {run_id!r} not found")
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc
    out = await eng.list_pending_approvals(
        session_id=session_id,
        run_id=run_id,
        allowed_workspaces=principal.allowed_workspaces,
    )
    return {"approvals": out}


@router.post("/approvals/{approval_id}/decide")
async def decide_approval(
    approval_id: str,
    body: ApprovalDecisionRequest,
    request: Request,
    principal: _Operator,
) -> dict[str, Any]:
    eng = _engine(request)
    if principal.allowed_workspaces:
        ws_root = await eng.get_approval_workspace_root(approval_id)
        _ensure_resource_ws(principal, ws_root, f"Approval {approval_id!r} not found")
    try:
        res = await eng.approvals.decide(
            approval_id=approval_id,
            decision=body.decision,
            action_digest=body.action_digest,
            principal=principal,
            scope_paths=body.scope_paths,
            note=body.note,
        )
        return {
            "approval_id": res.approval_id,
            "status": res.status,
            "scope_paths": list(res.scope_paths),
            "shield_verdict": res.shield_verdict,
            "decided_by": res.decided_by,
        }
    except ApprovalError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.get("/runs/{run_id}/telemetry")
async def get_run_telemetry(
    run_id: str, request: Request, principal: _Viewer
) -> dict[str, Any]:
    eng = _engine(request)
    try:
        ws_root = await eng.get_run_workspace_root(run_id)
        _ensure_resource_ws(principal, ws_root, f"Run {run_id!r} not found")
        return await eng.get_run_telemetry(run_id)
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc


@router.get("/precedents")
async def list_precedents(
    request: Request,
    principal: _Viewer,
    workspace_root: str | None = Query(default=None),
    source: Annotated[PrecedentSource | None, Query()] = None,
    include_expired: bool = Query(default=False),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    if workspace_root is not None:
        ensure_workspace_permitted(principal, workspace_root)
    try:
        items = await _engine(request).list_precedents(
            workspace_root=workspace_root,
            source=source,
            include_expired=include_expired,
            limit=limit,
            offset=offset,
            allowed_workspaces=principal.allowed_workspaces,
        )
        return {"precedents": items, "limit": limit, "offset": offset}
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc


@router.post("/precedents", status_code=201)
async def create_precedent(
    body: CreatePrecedentRequest, request: Request, principal: _Admin
) -> dict[str, Any]:
    ensure_workspace_permitted(principal, body.workspace_root)
    try:
        return await _engine(request).create_human_precedent(
            workspace_root=body.workspace_root,
            tool_name=body.tool_name,
            path_scope=body.path_scope,
            max_risk_level=body.max_risk_level,
            approved=body.approved,
            principal=principal,
            reasoning=body.reasoning,
            expires_at=body.expires_at,
        )
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc


@router.delete("/precedents/{precedent_id}")
async def revoke_precedent(
    precedent_id: str, request: Request, principal: _Admin
) -> dict[str, Any]:
    eng = _engine(request)
    if principal.allowed_workspaces:
        ws_root = await eng.get_precedent_workspace_root(precedent_id)
        _ensure_resource_ws(principal, ws_root, f"Precedent {precedent_id!r} not found")
    try:
        return await eng.revoke_precedent(precedent_id, principal=principal)
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc


@router.get("/mcp/servers")
async def list_mcp_servers(request: Request, _principal: _Viewer) -> dict[str, Any]:
    return {"servers": _engine(request).list_mcp_servers()}


__all__ = [
    "ApprovalDecisionRequest",
    "CreatePrecedentRequest",
    "CreateRunRequest",
    "CreateSessionRequest",
    "HandoffCleanRequest",
    "UpdateModeRequest",
    "router",
]
