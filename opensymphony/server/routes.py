"""Versioned /v1 REST & SSE endpoints with strict Pydantic schemas (extra=forbid)."""

from __future__ import annotations

import json
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..extensions import MAX_METHOD_CARDS, METHOD_CARD_ID_RE
from ..governance.approval import ApprovalError
from ..models import ApprovalDecision, PrecedentSource, Principal, RunMode, WorkspaceTrust
from ..runtime.dag import DAGNodeSpec
from ..runtime.engine import EngineError, SymphonyEngine
from .sse import stream_run_events

router = APIRouter(prefix="/v1")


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


def _principal(request: Request) -> Principal:
    return request.state.principal


def _handle_engine_error(exc: EngineError) -> HTTPException:
    return HTTPException(status_code=exc.status_code, detail=str(exc))


@router.get("/health")
async def health() -> dict[str, str]:
    """Unauthenticated minimal liveness probe."""
    return {"status": "ok"}


@router.get("/status")
async def status(request: Request) -> dict[str, Any]:
    return _engine(request).status_summary()


@router.post("/sessions", status_code=201)
async def create_session(body: CreateSessionRequest, request: Request) -> dict[str, Any]:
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
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    items = await _engine(request).list_sessions(limit=limit, offset=offset)
    return {"sessions": items, "limit": limit, "offset": offset}


@router.get("/sessions/{session_id}")
async def get_session(session_id: str, request: Request) -> dict[str, Any]:
    try:
        return await _engine(request).get_session(session_id)
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc


@router.delete("/sessions/{session_id}")
async def delete_session(session_id: str, request: Request) -> dict[str, Any]:
    try:
        return await _engine(request).delete_session(session_id)
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc


@router.get("/sessions/{session_id}/messages")
async def list_session_messages(
    session_id: str,
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    try:
        items = await _engine(request).list_session_messages(session_id, limit=limit, offset=offset)
        return {"messages": items, "limit": limit, "offset": offset}
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc


@router.patch("/sessions/{session_id}/mode")
async def update_session_mode(
    session_id: str, body: UpdateModeRequest, request: Request
) -> dict[str, Any]:
    try:
        return await _engine(request).set_session_mode(session_id, body.mode)
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc


@router.post("/sessions/{session_id}/handoff_clean", status_code=201)
async def handoff_clean(
    session_id: str, body: HandoffCleanRequest, request: Request
) -> dict[str, Any]:
    try:
        return await _engine(request).handoff_clean(
            session_id,
            clean_prompt=body.clean_prompt,
            principal=_principal(request),
            mode=body.mode,
        )
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc


@router.post("/sessions/{session_id}/runs", status_code=202)
async def create_run(
    session_id: str, body: CreateRunRequest, request: Request
) -> JSONResponse:
    try:
        run = await _engine(request).start_run(
            session_id,
            principal=_principal(request),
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
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    try:
        items = await _engine(request).list_session_runs(session_id, limit=limit, offset=offset)
        return {"runs": items, "limit": limit, "offset": offset}
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc


@router.get("/runs/{run_id}")
async def get_run(run_id: str, request: Request) -> dict[str, Any]:
    try:
        return await _engine(request).get_run(run_id)
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc


@router.post("/runs/{run_id}/cancel")
async def cancel_run(run_id: str, request: Request) -> dict[str, Any]:
    try:
        return await _engine(request).cancel_run(run_id)
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc


@router.get("/runs/{run_id}/events")
async def get_run_events(run_id: str, request: Request) -> StreamingResponse:
    eng = _engine(request)
    try:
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
    session_id: str | None = Query(default=None),
    run_id: str | None = Query(default=None),
) -> dict[str, Any]:
    rows = await _engine(request).approvals.list_pending(session_id=session_id, run_id=run_id)
    out: list[dict[str, Any]] = []
    for r in rows:
        out.append(
            {
                "id": r["id"],
                "run_id": r["run_id"],
                "worker_id": r["worker_id"],
                "tool_name": r["tool_name"],
                "action_digest": r["action_digest"],
                "base_file_sha256": r["base_file_sha256"],
                "risk_level": r["risk_level"],
                "tainted": bool(r["tainted"]),
                "taint_chain": json.loads(r["taint_ids_json"]),
                "diff_preview": r["diff_preview"],
                "require_shield_approve": bool(r["require_shield_approve"]),
                "shield_verdict": r["shield_verdict"],
                "shield_findings": json.loads(r["shield_findings_json"]),
                "status": r["status"],
                "created_at": r["created_at"],
                "expires_at": r["expires_at"],
            }
        )
    return {"approvals": out}


@router.post("/approvals/{approval_id}/decide")
async def decide_approval(
    approval_id: str, body: ApprovalDecisionRequest, request: Request
) -> dict[str, Any]:
    try:
        res = await _engine(request).approvals.decide(
            approval_id=approval_id,
            decision=body.decision,
            action_digest=body.action_digest,
            principal=_principal(request),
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
async def get_run_telemetry(run_id: str, request: Request) -> dict[str, Any]:
    try:
        return await _engine(request).get_run_telemetry(run_id)
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc


@router.get("/precedents")
async def list_precedents(
    request: Request,
    workspace_root: str | None = Query(default=None),
    source: Annotated[PrecedentSource | None, Query()] = None,
    include_expired: bool = Query(default=False),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    try:
        items = await _engine(request).list_precedents(
            workspace_root=workspace_root,
            source=source,
            include_expired=include_expired,
            limit=limit,
            offset=offset,
        )
        return {"precedents": items, "limit": limit, "offset": offset}
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc


@router.post("/precedents", status_code=201)
async def create_precedent(body: CreatePrecedentRequest, request: Request) -> dict[str, Any]:
    try:
        return await _engine(request).create_human_precedent(
            workspace_root=body.workspace_root,
            tool_name=body.tool_name,
            path_scope=body.path_scope,
            max_risk_level=body.max_risk_level,
            approved=body.approved,
            principal=_principal(request),
            reasoning=body.reasoning,
            expires_at=body.expires_at,
        )
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc


@router.delete("/precedents/{precedent_id}")
async def revoke_precedent(precedent_id: str, request: Request) -> dict[str, Any]:
    try:
        return await _engine(request).revoke_precedent(
            precedent_id, principal=_principal(request)
        )
    except EngineError as exc:
        raise _handle_engine_error(exc) from exc


@router.get("/mcp/servers")
async def list_mcp_servers(request: Request) -> dict[str, Any]:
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
