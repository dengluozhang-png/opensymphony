"""Capability-gated web_fetch tool restricted to the untrusted Scout zone."""

from __future__ import annotations

from typing import Any

from .base import BaseTool, ToolExecContext, ToolResult
from .net_guard import AsyncNetGuard, SSRFBlockedError


class WebFetchTool(BaseTool):
    name = "web_fetch"
    description = "Fetch an external public HTTP(S) URL inside the untrusted Scout zone."
    parameters_schema = {
        "type": "object",
        "properties": {"url": {"type": "string"}},
        "required": ["url"],
    }

    async def _run(self, params: dict[str, Any], ctx: ToolExecContext) -> ToolResult:
        url = str(params.get("url", "")).strip()
        if not url:
            return ToolResult(status="error", error="url is required")
        guard: AsyncNetGuard = ctx.net_guard or AsyncNetGuard()
        try:
            res = await guard.fetch(url)
        except SSRFBlockedError as exc:
            return ToolResult(status="guard_triggered", error=str(exc))
        except Exception as exc:
            return ToolResult(status="error", error=str(exc))

        raw = res.body[: ctx.max_output_bytes]
        text = raw.decode("utf-8", errors="replace")
        return ToolResult(
            status="completed",
            output={
                "url": res.url,
                "status_code": res.status_code,
                "content_type": res.content_type,
                "content": text,
                "redirects": list(res.redirects),
            },
            metadata={"source_uri": res.url, "produces_taint": True},
        )


__all__ = ["WebFetchTool"]
