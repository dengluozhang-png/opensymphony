"""Async HTTP + lossless SSE client for M2 TUI (consumes M1 /v1 strictly over Bearer auth)."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Any

import httpx

TERMINAL_EVENTS = frozenset({"run.completed", "run.failed", "run.cancelled"})


class APIClientError(Exception):
    """Structured error raised when an M1 /v1 API call fails."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(f"HTTP {status_code}: {message}")
        self.status_code = status_code
        self.message = message


class SymphonyAPIClient:
    """Thin async client strictly targeting M1's versioned /v1 REST + SSE protocol."""

    def __init__(
        self,
        *,
        base_url: str,
        token: str,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout_s: float = 30.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._token = token
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
            trust_env=False,
            timeout=timeout_s,
            transport=transport,
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _request(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        resp = await self._client.request(method, path, **kwargs)
        if resp.status_code >= 400:
            try:
                detail = resp.json().get("detail", resp.text)
            except (ValueError, AttributeError):
                detail = resp.text
            raise APIClientError(resp.status_code, str(detail))
        if not resp.content:
            return {}
        return dict(resp.json())

    async def get_status(self) -> dict[str, Any]:
        return await self._request("GET", "/v1/status")

    async def list_sessions(self, *, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        data = await self._request("GET", "/v1/sessions", params={"limit": limit, "offset": offset})
        return list(data.get("sessions") or [])

    async def create_session(
        self,
        workspace_root: str,
        *,
        mode: str = "plan",
        workspace_trust: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"workspace_root": workspace_root, "mode": mode}
        if workspace_trust is not None:
            body["workspace_trust"] = workspace_trust
        return await self._request("POST", "/v1/sessions", json=body)

    async def get_session(self, session_id: str) -> dict[str, Any]:
        return await self._request("GET", f"/v1/sessions/{session_id}")

    async def delete_session(self, session_id: str) -> dict[str, Any]:
        return await self._request("DELETE", f"/v1/sessions/{session_id}")

    async def list_session_messages(
        self, session_id: str, *, limit: int = 100, offset: int = 0
    ) -> list[dict[str, Any]]:
        data = await self._request(
            "GET",
            f"/v1/sessions/{session_id}/messages",
            params={"limit": limit, "offset": offset},
        )
        return list(data.get("messages") or [])

    async def set_session_mode(self, session_id: str, mode: str) -> dict[str, Any]:
        return await self._request("PATCH", f"/v1/sessions/{session_id}/mode", json={"mode": mode})

    async def handoff_clean(
        self, session_id: str, clean_prompt: str, *, mode: str = "plan"
    ) -> dict[str, Any]:
        return await self._request(
            "POST",
            f"/v1/sessions/{session_id}/handoff_clean",
            json={"clean_prompt": clean_prompt, "mode": mode},
        )

    async def list_session_runs(
        self, session_id: str, *, limit: int = 50, offset: int = 0
    ) -> list[dict[str, Any]]:
        data = await self._request(
            "GET",
            f"/v1/sessions/{session_id}/runs",
            params={"limit": limit, "offset": offset},
        )
        return list(data.get("runs") or [])

    async def start_run(
        self,
        session_id: str,
        *,
        kind: str = "single",
        prompt: str | None = None,
        role: str | None = None,
        dag_nodes: list[dict[str, Any]] | None = None,
        fail_fast: bool = False,
        method_cards: list[str] | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"kind": kind, "fail_fast": fail_fast}
        if prompt is not None:
            body["prompt"] = prompt
        if role is not None:
            body["role"] = role
        if dag_nodes is not None:
            body["dag_nodes"] = dag_nodes
        if method_cards is not None:
            body["method_cards"] = method_cards
        return await self._request("POST", f"/v1/sessions/{session_id}/runs", json=body)

    async def get_run(self, run_id: str) -> dict[str, Any]:
        return await self._request("GET", f"/v1/runs/{run_id}")

    async def cancel_run(self, run_id: str) -> dict[str, Any]:
        return await self._request("POST", f"/v1/runs/{run_id}/cancel")

    async def list_pending_approvals(
        self, *, session_id: str | None = None, run_id: str | None = None
    ) -> list[dict[str, Any]]:
        params: dict[str, str] = {}
        if session_id:
            params["session_id"] = session_id
        if run_id:
            params["run_id"] = run_id
        data = await self._request("GET", "/v1/approvals/pending", params=params)
        return list(data.get("approvals") or [])

    async def decide_approval(
        self,
        approval_id: str,
        *,
        decision: str,
        action_digest: str,
        scope_paths: list[str] | None = None,
        note: str = "",
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "decision": decision,
            "action_digest": action_digest,
            "note": note,
        }
        if scope_paths is not None:
            body["scope_paths"] = scope_paths
        return await self._request("POST", f"/v1/approvals/{approval_id}/decide", json=body)

    async def get_run_telemetry(self, run_id: str) -> dict[str, Any]:
        return await self._request("GET", f"/v1/runs/{run_id}/telemetry")

    async def iter_run_events(
        self,
        run_id: str,
        *,
        last_event_id: int = 0,
        max_reconnects: int = 5,
    ) -> AsyncIterator[dict[str, Any]]:
        """Stream committed SSE events for ``run_id`` with lossless Last-Event-ID reconnect."""
        cursor = max(0, last_event_id)
        for attempt in range(max_reconnects + 1):
            headers = {
                "Authorization": f"Bearer {self._token}",
                "Accept": "text/event-stream",
            }
            if cursor > 0:
                headers["Last-Event-ID"] = str(cursor)
            saw_terminal = False
            async with self._client.stream(
                "GET", f"/v1/runs/{run_id}/events", headers=headers, timeout=None
            ) as stream:
                if stream.status_code >= 400:
                    raw = (await stream.aread()).decode("utf-8", errors="replace")
                    raise APIClientError(stream.status_code, raw[:300])
                async for line in stream.aiter_lines():
                    if line.startswith("id:"):
                        # Do not advance cursor before parsing this frame's data: line.
                        continue
                    if not line.startswith("data:"):
                        continue
                    try:
                        ev = json.loads(line[5:].strip())
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(ev, dict):
                        continue
                    seq = ev.get("seq")
                    if isinstance(seq, int):
                        if seq <= cursor:
                            continue
                        cursor = seq
                    yield ev
                    if ev.get("type") in TERMINAL_EVENTS:
                        saw_terminal = True
                        return
            if not saw_terminal and attempt < max_reconnects:
                await asyncio.sleep(0.05)


__all__ = ["TERMINAL_EVENTS", "APIClientError", "SymphonyAPIClient"]
