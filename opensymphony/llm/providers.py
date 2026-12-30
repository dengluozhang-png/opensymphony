"""Async OpenAI-compatible and Anthropic streaming adapters (never mutate caller messages)."""

from __future__ import annotations

import asyncio
import copy
import email.utils
import json
import logging
import math
import os
import random
import re
import ssl
import time
from collections.abc import Awaitable, Callable
from datetime import UTC
from typing import Any

import httpx

from ..config import ProviderConfig
from .types import LLMError, LLMResponse, LLMUsage, ToolCall

logger = logging.getLogger("symphony.llm")

_RETRYABLE_STATUS = frozenset({429, 502, 503, 504})
_MAX_ERROR_BYTES = 8 * 1024
_RETRY_BASE_DELAY_S = 0.5
_RETRY_429_BASE_DELAY_S = 2.0
_RETRY_MAX_BACKOFF_S = 30.0
_MAX_RETRY_AFTER_S = 60.0
OnTextDelta = Callable[[str], Awaitable[None]]


async def _read_error_preview(resp: httpx.Response, api_key: str) -> str:
    chunks: list[bytes] = []
    total = 0
    async for ch in resp.aiter_bytes():
        chunks.append(ch)
        total += len(ch)
        if total >= _MAX_ERROR_BYTES:
            break
    raw = b"".join(chunks)[:_MAX_ERROR_BYTES].decode("utf-8", errors="replace")
    if api_key and api_key in raw:
        raw = raw.replace(api_key, "[REDACTED]")
    return raw[:300]


def _resolve_tls_verify() -> bool:
    if os.environ.get("LLM_INSECURE_SKIP_TLS_VERIFY") == "1":
        logger.warning(
            "LLM_INSECURE_SKIP_TLS_VERIFY=1 is enabled — TLS certificate verification disabled!"
        )
        return False
    return True


def _build_tls_verify() -> bool | ssl.SSLContext:
    """Build httpx ``verify`` value honoring ``SSL_CERT_FILE`` / ``SSL_CERT_DIR``.

    Keeps ``trust_env=False`` on ``httpx.AsyncClient`` (so ambient proxy vars cannot
    redirect outbound LLM calls) while still honoring explicit OS CA bundle configuration
    with ``CERT_REQUIRED`` and ``check_hostname=True``. Fails closed on invalid paths.
    """
    if not _resolve_tls_verify():
        return False
    raw_cafile = os.environ.get("SSL_CERT_FILE", "").strip()
    raw_capath = os.environ.get("SSL_CERT_DIR", "").strip()
    if not raw_cafile and not raw_capath:
        return True
    if raw_cafile and not os.path.isfile(raw_cafile):
        raise LLMError(
            f"Configured SSL_CERT_FILE does not exist or is not a file: {raw_cafile!r}",
            status_code=502,
            retryable=False,
            error_type="tls_config_error",
        )
    if raw_capath and not os.path.isdir(raw_capath):
        raise LLMError(
            f"Configured SSL_CERT_DIR does not exist or is not a directory: {raw_capath!r}",
            status_code=502,
            retryable=False,
            error_type="tls_config_error",
        )
    try:
        ctx = ssl.create_default_context(
            cafile=raw_cafile or None,
            capath=raw_capath or None,
        )
    except (ssl.SSLError, OSError) as exc:
        raise LLMError(
            f"Failed to load TLS CA configuration: {exc}",
            status_code=502,
            retryable=False,
            error_type="tls_config_error",
        ) from exc
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


_RETRY_AFTER_NUM_RE = re.compile(r"\d+(?:\.\d+)?")


def _parse_retry_after(header_value: str | None, *, now: float | None = None) -> float | None:
    """Parse HTTP ``Retry-After`` (delta-seconds or HTTP-date), clamped to ``[0.0, 60.0]``."""
    if not header_value:
        return None
    raw = header_value.strip()
    if not raw:
        return None
    if _RETRY_AFTER_NUM_RE.fullmatch(raw):
        try:
            seconds = float(raw)
        except ValueError:
            return None
        if not math.isfinite(seconds) or seconds < 0.0:
            return None
        return 0.0 if seconds == 0.0 else min(seconds, _MAX_RETRY_AFTER_S)
    try:
        dt = email.utils.parsedate_to_datetime(raw)
        if dt is None:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        ref = time.time() if now is None else now
        delta = dt.timestamp() - ref
        if not math.isfinite(delta):
            return None
        return min(max(0.0, delta), _MAX_RETRY_AFTER_S)
    except (TypeError, ValueError, OverflowError):
        return None


def _compute_retry_delay(
    attempt: int,
    *,
    status_code: int | None = None,
    retry_after_s: float | None = None,
) -> float:
    """Compute bounded retry delay honoring ``Retry-After`` or jittered exponential backoff."""
    if retry_after_s is not None and math.isfinite(retry_after_s) and retry_after_s >= 0.0:
        return min(retry_after_s, _MAX_RETRY_AFTER_S)
    base = _RETRY_429_BASE_DELAY_S if status_code == 429 else _RETRY_BASE_DELAY_S
    exp = min(base * (2 ** max(0, attempt - 1)), _RETRY_MAX_BACKOFF_S)
    if exp >= _RETRY_MAX_BACKOFF_S:
        # Downward jitter at the cap avoids synchronized retries across clients.
        return exp * (0.75 + 0.25 * random.random())
    return min(exp * (1.0 + 0.25 * random.random()), _RETRY_MAX_BACKOFF_S)


def _parse_json_args(raw: str) -> dict[str, Any]:
    if not raw or not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {"value": parsed}
    except json.JSONDecodeError:
        return {"_raw_invalid_json": raw}


class BaseLLMProvider:
    """Base async streaming adapter preserving caller-supplied message immutability."""

    def __init__(
        self,
        name: str,
        config: ProviderConfig,
        *,
        api_key: str,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.name = name
        self.config = config
        self._api_key = api_key
        self._transport = transport
        self._client: httpx.AsyncClient | None = None

    @property
    def configured(self) -> bool:
        if self.config.allow_local and not self.config.api_key_env:
            return True
        if not self.config.api_key_env:
            return True
        return bool(self._api_key)

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            timeout = httpx.Timeout(
                connect=self.config.connect_timeout_s,
                read=self.config.read_timeout_s,
                write=self.config.connect_timeout_s,
                pool=self.config.connect_timeout_s,
            )
            self._client = httpx.AsyncClient(
                timeout=timeout,
                trust_env=False,
                verify=_build_tls_verify(),
                transport=self._transport,
                follow_redirects=False,
            )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
        self._client = None

    async def complete_stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        on_delta: OnTextDelta | None = None,
        max_tokens: int = 4096,
    ) -> LLMResponse:
        raise NotImplementedError


class OpenAICompatProvider(BaseLLMProvider):
    """Streaming Chat Completions adapter with cached ``stream_options`` fallback."""

    def __init__(
        self,
        name: str,
        config: ProviderConfig,
        *,
        api_key: str,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        super().__init__(name, config, api_key=api_key, transport=transport)
        self._no_stream_options_models: set[tuple[str, str]] = set()

    def _endpoint(self) -> str:
        return self.config.base_url.rstrip("/") + "/chat/completions"

    def _build_body(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        max_tokens: int,
        include_usage: bool,
    ) -> dict[str, Any]:
        # Deep-copy to guarantee caller messages/tools are never mutated in place.
        body: dict[str, Any] = {
            "model": model,
            "messages": copy.deepcopy(messages),
            "stream": True,
            "max_tokens": max_tokens,
        }
        if tools:
            body["tools"] = copy.deepcopy(tools)
        if include_usage:
            body["stream_options"] = {"include_usage": True}
        return body

    async def complete_stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        on_delta: OnTextDelta | None = None,
        max_tokens: int = 4096,
    ) -> LLMResponse:
        client = self._get_client()
        url = self._endpoint()
        headers = {"Content-Type": "application/json", "Accept": "text/event-stream"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"

        cache_key = (self.config.base_url.rstrip("/"), model)
        include_usage = cache_key not in self._no_stream_options_models
        stream_opt_retried = False
        attempt = 0
        t0 = time.monotonic()

        while True:
            emitted_any_token = False
            text_parts: list[str] = []
            tool_accum: dict[int, dict[str, str]] = {}
            usage = LLMUsage()
            finish_reason = "stop"
            body = self._build_body(
                model=model,
                messages=messages,
                tools=tools,
                max_tokens=max_tokens,
                include_usage=include_usage,
            )
            try:
                async with client.stream("POST", url, headers=headers, json=body) as resp:
                    if resp.status_code == 400 and include_usage and not stream_opt_retried:
                        raw_err = await _read_error_preview(resp, self._api_key)
                        if "stream_options" in raw_err or "include_usage" in raw_err:
                            self._no_stream_options_models.add(cache_key)
                            include_usage = False
                            stream_opt_retried = True
                            continue
                        raise LLMError(
                            f"OpenAI-compat HTTP 400: {raw_err}",
                            status_code=400,
                            error_type="bad_request",
                        )

                    if resp.status_code >= 400:
                        raw_err = await _read_error_preview(resp, self._api_key)
                        retryable = resp.status_code in _RETRYABLE_STATUS
                        retry_after_s = (
                            _parse_retry_after(resp.headers.get("retry-after"))
                            if retryable
                            else None
                        )
                        raise LLMError(
                            f"OpenAI-compat HTTP {resp.status_code}: {raw_err}",
                            status_code=resp.status_code,
                            retryable=retryable,
                            error_type=f"http_{resp.status_code}",
                            retry_after_s=retry_after_s,
                        )

                    async for line in resp.aiter_lines():
                        if not line or not line.startswith("data:"):
                            continue
                        data_str = line[5:].strip()
                        if data_str == "[DONE]":
                            break
                        try:
                            event = json.loads(data_str)
                        except json.JSONDecodeError:
                            continue
                        if event.get("error"):
                            err_msg = str(event["error"])
                            if self._api_key and self._api_key in err_msg:
                                err_msg = err_msg.replace(self._api_key, "[REDACTED]")
                            raise LLMError(
                                f"OpenAI-compat stream error: {err_msg[:300]}",
                                status_code=502,
                                retryable=not emitted_any_token,
                                error_type="stream_error",
                            )
                        if event.get("usage"):
                            usage = LLMUsage.from_openai(event["usage"])
                        choices = event.get("choices") or []
                        if not choices:
                            continue
                        choice = choices[0]
                        if choice.get("finish_reason"):
                            finish_reason = str(choice["finish_reason"])
                        delta = choice.get("delta") or {}
                        content_delta = delta.get("content")
                        if isinstance(content_delta, str) and content_delta:
                            emitted_any_token = True
                            text_parts.append(content_delta)
                            if on_delta is not None:
                                await on_delta(content_delta)
                        for tc in delta.get("tool_calls") or []:
                            idx = int(tc.get("index", 0))
                            slot = tool_accum.setdefault(idx, {"id": "", "name": "", "args": ""})
                            if tc.get("id"):
                                slot["id"] = str(tc["id"])
                            fn = tc.get("function") or {}
                            if fn.get("name"):
                                slot["name"] += str(fn["name"])
                            if fn.get("arguments"):
                                emitted_any_token = True
                                slot["args"] += str(fn["arguments"])
                break
            except LLMError as exc:
                if exc.retryable and not emitted_any_token and attempt < self.config.max_retries:
                    attempt += 1
                    await asyncio.sleep(
                        _compute_retry_delay(
                            attempt,
                            status_code=exc.status_code,
                            retry_after_s=exc.retry_after_s,
                        )
                    )
                    continue
                raise
            except (httpx.ConnectError, httpx.ReadTimeout, httpx.RemoteProtocolError) as exc:
                if not emitted_any_token and attempt < self.config.max_retries:
                    attempt += 1
                    await asyncio.sleep(_compute_retry_delay(attempt))
                    continue
                raise LLMError(
                    f"OpenAI-compat transport error: {exc}",
                    status_code=502,
                    retryable=False,
                    error_type=type(exc).__name__,
                ) from exc

        tool_calls = tuple(
            ToolCall(
                id=slot["id"] or f"call_{idx}",
                name=slot["name"],
                arguments=_parse_json_args(slot["args"]),
                raw_arguments=slot["args"],
            )
            for idx, slot in sorted(tool_accum.items())
            if slot["name"]
        )
        return LLMResponse(
            text="".join(text_parts),
            tool_calls=tool_calls,
            usage=usage,
            finish_reason=finish_reason,
            provider=self.name,
            model=model,
            latency_ms=(time.monotonic() - t0) * 1000.0,
        )


class AnthropicProvider(BaseLLMProvider):
    """Streaming Anthropic Messages adapter with request-body ephemeral cache_control."""

    def _endpoint(self) -> str:
        base = self.config.base_url.rstrip("/")
        if base.endswith("/v1"):
            return f"{base}/messages"
        return f"{base}/v1/messages"

    def _build_body(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        max_tokens: int,
    ) -> dict[str, Any]:
        # Copy-only conversion; never mutate caller messages or tools.
        system_blocks: list[dict[str, Any]] = []
        anth_messages: list[dict[str, Any]] = []

        for msg in messages:
            role = msg.get("role", "user")
            content = msg.get("content", "")
            if role == "system":
                text = content if isinstance(content, str) else json.dumps(content, ensure_ascii=False)
                system_blocks.append(
                    {"type": "text", "text": text, "cache_control": {"type": "ephemeral"}}
                )
            elif role == "tool":
                tool_block = {
                    "type": "tool_result",
                    "tool_use_id": str(msg.get("tool_call_id", "")),
                    "content": content if isinstance(content, str) else json.dumps(content, ensure_ascii=False),
                }
                if anth_messages and anth_messages[-1]["role"] == "user" and isinstance(
                    anth_messages[-1]["content"], list
                ):
                    anth_messages[-1]["content"].append(tool_block)
                else:
                    anth_messages.append({"role": "user", "content": [tool_block]})
            elif role == "assistant" and msg.get("tool_calls"):
                blocks: list[dict[str, Any]] = []
                if isinstance(content, str) and content:
                    blocks.append({"type": "text", "text": content})
                for tc in msg["tool_calls"]:
                    fn = tc.get("function") or {}
                    args_raw = fn.get("arguments", "{}")
                    args_obj = _parse_json_args(args_raw) if isinstance(args_raw, str) else copy.deepcopy(args_raw)
                    blocks.append(
                        {
                            "type": "tool_use",
                            "id": str(tc.get("id", "")),
                            "name": str(fn.get("name", "")),
                            "input": args_obj,
                        }
                    )
                anth_messages.append({"role": "assistant", "content": blocks})
            else:
                text = content if isinstance(content, str) else json.dumps(content, ensure_ascii=False)
                anth_messages.append({"role": "user" if role != "assistant" else "assistant", "content": text})

        body: dict[str, Any] = {
            "model": model,
            "max_tokens": max_tokens,
            "stream": True,
            "messages": anth_messages,
        }
        if system_blocks:
            body["system"] = system_blocks
        if tools:
            anth_tools: list[dict[str, Any]] = []
            for t in tools:
                fn = t.get("function") or t
                anth_tools.append(
                    {
                        "name": fn["name"],
                        "description": fn.get("description", ""),
                        "input_schema": copy.deepcopy(fn.get("parameters", {"type": "object"})),
                    }
                )
            anth_tools[-1]["cache_control"] = {"type": "ephemeral"}
            body["tools"] = anth_tools
        return body

    async def complete_stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        on_delta: OnTextDelta | None = None,
        max_tokens: int = 4096,
    ) -> LLMResponse:
        client = self._get_client()
        url = self._endpoint()
        headers = {
            "Content-Type": "application/json",
            "Accept": "text/event-stream",
            "anthropic-version": "2023-06-01",
        }
        if self._api_key:
            headers["x-api-key"] = self._api_key

        attempt = 0
        t0 = time.monotonic()
        while True:
            emitted_any_token = False
            text_parts: list[str] = []
            tool_blocks: dict[int, dict[str, str]] = {}
            usage_raw: dict[str, Any] = {}
            finish_reason = "stop"
            body = self._build_body(
                model=model, messages=messages, tools=tools, max_tokens=max_tokens
            )
            try:
                async with client.stream("POST", url, headers=headers, json=body) as resp:
                    if resp.status_code >= 400:
                        raw_err = await _read_error_preview(resp, self._api_key)
                        retryable = resp.status_code in _RETRYABLE_STATUS
                        retry_after_s = (
                            _parse_retry_after(resp.headers.get("retry-after"))
                            if retryable
                            else None
                        )
                        raise LLMError(
                            f"Anthropic HTTP {resp.status_code}: {raw_err}",
                            status_code=resp.status_code,
                            retryable=retryable,
                            error_type=f"http_{resp.status_code}",
                            retry_after_s=retry_after_s,
                        )
                    async for line in resp.aiter_lines():
                        if not line or not line.startswith("data:"):
                            continue
                        data_str = line[5:].strip()
                        if not data_str or data_str == "[DONE]":
                            break
                        try:
                            event = json.loads(data_str)
                        except json.JSONDecodeError:
                            continue
                        etype = event.get("type", "")
                        if etype == "error" or event.get("error"):
                            err_msg = str(event.get("error") or event)
                            if self._api_key and self._api_key in err_msg:
                                err_msg = err_msg.replace(self._api_key, "[REDACTED]")
                            raise LLMError(
                                f"Anthropic stream error: {err_msg[:300]}",
                                status_code=502,
                                retryable=not emitted_any_token,
                                error_type="stream_error",
                            )
                        if etype == "message_start":
                            msg_usage = (event.get("message") or {}).get("usage") or {}
                            for k, v in msg_usage.items():
                                if v is not None:
                                    usage_raw[k] = v
                        elif etype == "message_delta":
                            delta = event.get("delta") or {}
                            if delta.get("stop_reason"):
                                finish_reason = str(delta["stop_reason"])
                            d_usage = event.get("usage") or {}
                            for k, v in d_usage.items():
                                if v is not None:
                                    usage_raw[k] = v
                        elif etype == "content_block_start":
                            idx = int(event.get("index", 0))
                            blk = event.get("content_block") or {}
                            if blk.get("type") == "tool_use":
                                emitted_any_token = True
                                tool_blocks[idx] = {
                                    "id": str(blk.get("id", f"toolu_{idx}")),
                                    "name": str(blk.get("name", "")),
                                    "args": json.dumps(blk["input"]) if blk.get("input") else "",
                                }
                        elif etype == "content_block_delta":
                            idx = int(event.get("index", 0))
                            delta = event.get("delta") or {}
                            if delta.get("type") == "text_delta":
                                chunk = delta.get("text", "")
                                if chunk:
                                    emitted_any_token = True
                                    text_parts.append(chunk)
                                    if on_delta is not None:
                                        await on_delta(chunk)
                            elif delta.get("type") == "input_json_delta":
                                emitted_any_token = True
                                slot = tool_blocks.setdefault(
                                    idx, {"id": f"toolu_{idx}", "name": "", "args": ""}
                                )
                                slot["args"] += str(delta.get("partial_json", ""))
                break
            except LLMError as exc:
                if exc.retryable and not emitted_any_token and attempt < self.config.max_retries:
                    attempt += 1
                    await asyncio.sleep(
                        _compute_retry_delay(
                            attempt,
                            status_code=exc.status_code,
                            retry_after_s=exc.retry_after_s,
                        )
                    )
                    continue
                raise
            except (httpx.ConnectError, httpx.ReadTimeout, httpx.RemoteProtocolError) as exc:
                if not emitted_any_token and attempt < self.config.max_retries:
                    attempt += 1
                    await asyncio.sleep(_compute_retry_delay(attempt))
                    continue
                raise LLMError(
                    f"Anthropic transport error: {exc}",
                    status_code=502,
                    retryable=False,
                    error_type=type(exc).__name__,
                ) from exc

        tool_calls = tuple(
            ToolCall(
                id=slot["id"],
                name=slot["name"],
                arguments=_parse_json_args(slot["args"]),
                raw_arguments=slot["args"],
            )
            for _, slot in sorted(tool_blocks.items())
            if slot["name"]
        )
        return LLMResponse(
            text="".join(text_parts),
            tool_calls=tool_calls,
            usage=LLMUsage.from_anthropic(usage_raw),
            finish_reason=finish_reason,
            provider=self.name,
            model=model,
            latency_ms=(time.monotonic() - t0) * 1000.0,
        )


def build_provider(
    name: str,
    config: ProviderConfig,
    *,
    api_key: str,
    transport: httpx.AsyncBaseTransport | None = None,
) -> BaseLLMProvider:
    if config.type == "anthropic":
        return AnthropicProvider(name, config, api_key=api_key, transport=transport)
    return OpenAICompatProvider(name, config, api_key=api_key, transport=transport)


__all__ = [
    "AnthropicProvider",
    "BaseLLMProvider",
    "OnTextDelta",
    "OpenAICompatProvider",
    "build_provider",
]
