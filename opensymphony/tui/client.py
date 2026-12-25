"""Async HTTP + lossless SSE client for M2 TUI (consumes M1 /v1 strictly over Bearer auth)."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import socket
from collections.abc import AsyncIterator
from typing import Any
from urllib.parse import urlparse

import httpx

from .state import sanitize_terminal_text

TERMINAL_EVENTS = frozenset({"run.completed", "run.failed", "run.cancelled"})
MAX_SSE_LINE_BYTES = 1024 * 1024


class APIClientError(Exception):
    """Structured error raised when an M1 /v1 API call fails."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(f"HTTP {status_code}: {message}")
        self.status_code = status_code
        self.message = message


def _is_loopback_base_url(url: str) -> bool:
    parsed = urlparse(url)
    host = (parsed.hostname or "").strip().strip("[]").lower()
    if not host:
        return False
    try:
        return ipaddress.ip_address(host.split("%", 1)[0]).is_loopback
    except ValueError:
        pass
    if host != "localhost":
        return False
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return False
    ips = {str(info[4][0]).split("%", 1)[0] for info in infos if info[4]}
    if not ips:
        return False
    try:
        return all(ipaddress.ip_address(ip).is_loopback for ip in ips)
    except ValueError:
        return False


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
        parsed = urlparse(base_url)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            raise ValueError(f"Unsupported server scheme: {scheme!r}")
        if scheme == "http" and not _is_loopback_base_url(base_url):
            raise ValueError("Non-loopback SymphonyAPIClient base_url must use https://")
        self.base_url = base_url.rstrip("/")
        self._token = token
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
            trust_env=False,
            follow_redirects=False,
            timeout=timeout_s,
            transport=transport,
        )

    def _scrub_error(self, text: str) -> str:
        out = sanitize_terminal_text(text)
        if self._token and self._token in out:
            out = out.replace(self._token, "[REDACTED]")
        return out[:400]

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _request(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        try:
            resp = await self._client.request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            raise APIClientError(0, self._scrub_error(str(exc))) from exc
        if resp.status_code >= 400:
            try:
                detail = resp.json().get("detail", resp.text)
            except (ValueError, AttributeError):
                detail = resp.text
            raise APIClientError(resp.status_code, self._scrub_error(str(detail)))
        if not resp.content:
            return {}
        try:
            data = resp.json()
        except ValueError as exc:
            raise APIClientError(resp.status_code, f"Invalid JSON response: {exc}") from exc
        if not isinstance(data, dict):
            raise APIClientError(resp.status_code, "Expected JSON object response")
        return data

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

    async def list_precedents(
        self,
        *,
        workspace_root: str | None = None,
        source: str | None = None,
        include_expired: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {
            "include_expired": str(include_expired).lower(),
            "limit": limit,
            "offset": offset,
        }
        if workspace_root is not None:
            params["workspace_root"] = workspace_root
        if source is not None:
            params["source"] = source
        data = await self._request("GET", "/v1/precedents", params=params)
        return list(data.get("precedents") or [])

    async def create_precedent(
        self,
        *,
        workspace_root: str,
        tool_name: str,
        path_scope: str,
        max_risk_level: str,
        approved: bool,
        reasoning: str = "",
        expires_at: float | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "workspace_root": workspace_root,
            "tool_name": tool_name,
            "path_scope": path_scope,
            "max_risk_level": max_risk_level,
            "approved": approved,
            "reasoning": reasoning,
        }
        if expires_at is not None:
            body["expires_at"] = expires_at
        return await self._request("POST", "/v1/precedents", json=body)

    async def revoke_precedent(self, precedent_id: str) -> dict[str, Any]:
        return await self._request("DELETE", f"/v1/precedents/{precedent_id}")

    async def list_mcp_servers(self) -> list[dict[str, Any]]:
        data = await self._request("GET", "/v1/mcp/servers")
        return list(data.get("servers") or [])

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
            try:
                async with self._client.stream(
                    "GET", f"/v1/runs/{run_id}/events", headers=headers, timeout=None
                ) as stream:
                    if stream.status_code >= 400:
                        raw = (await stream.aread()).decode("utf-8", errors="replace")
                        raise APIClientError(stream.status_code, self._scrub_error(raw))
                    async for line in stream.aiter_lines():
                        if len(line.encode("utf-8")) > MAX_SSE_LINE_BYTES:
                            raise APIClientError(0, "SSE frame exceeded 1 MiB limit")
                        if line.startswith("id:"):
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
            except httpx.HTTPError as exc:
                if attempt >= max_reconnects:
                    raise APIClientError(0, self._scrub_error(str(exc))) from exc
            if not saw_terminal and attempt < max_reconnects:
                await asyncio.sleep(0.05)

        raise APIClientError(0, "SSE stream disconnected before terminal event")


__all__ = ["MAX_SSE_LINE_BYTES", "TERMINAL_EVENTS", "APIClientError", "SymphonyAPIClient"]
