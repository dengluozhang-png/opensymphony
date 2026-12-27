"""Capability-gated web_fetch tool restricted to the untrusted Scout zone."""

from __future__ import annotations

from typing import Any, ClassVar

import httpx

from .base import BaseTool, ToolExecContext, ToolResult
from .net_guard import AsyncNetGuard, SSRFBlockedError


class WebFetchTool(BaseTool):
    name = "web_fetch"
    description = "Fetch an external public HTTP(S) URL inside the untrusted Scout zone."
    parameters_schema: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {"url": {"type": "string"}},
        "required": ["url"],
    }

    async def _run(self, params: dict[str, Any], ctx: ToolExecContext) -> ToolResult:
        raw_url = params.get("url")
        if not isinstance(raw_url, str) or not raw_url.strip():
            return ToolResult(status="error", error="url must be a non-empty string")
        url = raw_url.strip()
        guard: AsyncNetGuard = ctx.net_guard or AsyncNetGuard()
        try:
            res = await guard.fetch(url, redirect_validator=ctx.redirect_validator)
        except SSRFBlockedError as exc:
            return ToolResult(status="guard_triggered", error=str(exc))
        except (httpx.HTTPError, OSError, TimeoutError) as exc:
            return ToolResult(status="error", error=str(exc))

        raw = res.body[: ctx.max_output_bytes]
        truncated = len(res.body) > ctx.max_output_bytes
        text = raw.decode("utf-8", errors="replace")
        return ToolResult(
            status="completed",
            output={
                "url": res.url,
                "status_code": res.status_code,
                "content_type": res.content_type,
                "content": text,
                "redirects": list(res.redirects),
                "truncated": truncated,
            },
            metadata={"source_uri": res.url, "produces_taint": True, "truncated": truncated},
        )


__all__ = ["WebFetchTool"]
