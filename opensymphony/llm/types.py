"""Normalized LLM streaming types, usage accounting, and error contracts."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal


class LLMError(Exception):
    """Structured error raised by LLM provider adapters."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 502,
        retryable: bool = False,
        error_type: str = "llm_error",
        retry_after_s: float | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retryable = retryable
        self.error_type = error_type
        self.retry_after_s = retry_after_s


class ProviderNotConfiguredError(LLMError):
    """Raised when a scheduled role references a provider without required credentials."""

    def __init__(self, provider_name: str, env_var: str) -> None:
        msg = (
            f"Provider {provider_name!r} is not configured"
            + (f" (missing env var {env_var})" if env_var else "")
        )
        super().__init__(msg, status_code=503, retryable=False, error_type="provider_unconfigured")
        self.provider_name = provider_name
        self.env_var = env_var


@dataclass(frozen=True)
class LLMUsage:
    """Normalized usage across OpenAI-compatible and Anthropic providers.

    Invariant: ``cached_tokens + cache_creation_tokens <= prompt_tokens``.
    """

    prompt_tokens: int = 0
    cached_tokens: int = 0
    cache_creation_tokens: int = 0
    completion_tokens: int = 0

    @classmethod
    def from_openai(cls, raw: dict[str, Any] | None) -> LLMUsage:
        if not raw:
            return cls()
        prompt = max(0, int(raw.get("prompt_tokens") or 0))
        details = raw.get("prompt_tokens_details") or {}
        cached = max(0, int(details.get("cached_tokens") or 0))
        completion = max(0, int(raw.get("completion_tokens") or 0))
        prompt = max(prompt, cached)
        return cls(
            prompt_tokens=prompt,
            cached_tokens=cached,
            cache_creation_tokens=0,
            completion_tokens=completion,
        )

    @classmethod
    def from_anthropic(cls, raw: dict[str, Any] | None) -> LLMUsage:
        if not raw:
            return cls()
        base_in = max(0, int(raw.get("input_tokens") or 0))
        cache_read = max(0, int(raw.get("cache_read_input_tokens") or 0))
        cache_create = max(0, int(raw.get("cache_creation_input_tokens") or 0))
        prompt = base_in + cache_create + cache_read
        completion = max(0, int(raw.get("output_tokens") or 0))
        return cls(
            prompt_tokens=prompt,
            cached_tokens=cache_read,
            cache_creation_tokens=cache_create,
            completion_tokens=completion,
        )

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]
    raw_arguments: str = ""


@dataclass(frozen=True)
class LLMChunk:
    kind: Literal["text_delta", "usage", "done"]
    text: str = ""
    usage: LLMUsage | None = None
    finish_reason: str = ""


@dataclass(frozen=True)
class LLMResponse:
    text: str
    tool_calls: tuple[ToolCall, ...] = ()
    usage: LLMUsage = field(default_factory=LLMUsage)
    finish_reason: str = "stop"
    provider: str = ""
    model: str = ""
    prefix_hash: str = ""
    latency_ms: float = 0.0
    cost_usd: float | None = None
    pricing_known: bool = False


__all__ = [
    "LLMChunk",
    "LLMError",
    "LLMResponse",
    "LLMUsage",
    "ProviderNotConfiguredError",
    "ToolCall",
]
