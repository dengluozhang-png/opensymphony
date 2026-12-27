"""Heterogeneous role-based ModelRouter with concurrency semaphores and telemetry."""

from __future__ import annotations

import asyncio
import os
import sqlite3
import time
from typing import Any

import httpx

from ..config import RoleConfig, SymphonyConfig
from ..storage.db import StorageEngine
from .providers import BaseLLMProvider, OnTextDelta, build_provider
from .types import LLMError, LLMResponse, LLMUsage, ProviderNotConfiguredError


class ModelRouter:
    """Routes role invocations to configured providers with lazy readiness and dual semaphores."""

    def __init__(
        self,
        config: SymphonyConfig,
        storage: StorageEngine,
        *,
        strict_startup: bool = False,
        transports: dict[str, httpx.AsyncBaseTransport] | None = None,
    ) -> None:
        self.config = config
        self.storage = storage
        self._providers: dict[str, BaseLLMProvider] = {}
        self._provider_sems: dict[str, asyncio.Semaphore] = {}
        self._role_sems: dict[str, asyncio.Semaphore] = {}
        transports = transports or {}

        for pname, pcfg in config.providers.items():
            api_key = os.environ.get(pcfg.api_key_env, "") if pcfg.api_key_env else ""
            if api_key:
                self.storage.redactor.register(api_key)
            adapter = build_provider(
                pname, pcfg, api_key=api_key, transport=transports.get(pname)
            )
            self._providers[pname] = adapter
            self._provider_sems[pname] = asyncio.Semaphore(pcfg.max_concurrency)

        for rname, rcfg in config.roles.items():
            self._role_sems[rname] = asyncio.Semaphore(rcfg.max_concurrency)

        if strict_startup:
            for rname, rcfg in config.roles.items():
                self._ensure_role_configured(rname, rcfg)

    def _ensure_role_configured(self, role_name: str, role_cfg: RoleConfig) -> BaseLLMProvider:
        adapter = self._providers.get(role_cfg.provider)
        if adapter is None:
            raise ProviderNotConfiguredError(role_cfg.provider, "")
        if not adapter.configured:
            raise ProviderNotConfiguredError(role_cfg.provider, adapter.config.api_key_env)
        return adapter

    def provider_status(self) -> dict[str, dict[str, Any]]:
        return {
            name: {
                "type": adapter.config.type,
                "origin": adapter.config.canonical_origin(),
                "allow_local": adapter.config.allow_local,
                "configured": adapter.configured,
                "max_concurrency": adapter.config.max_concurrency,
            }
            for name, adapter in self._providers.items()
        }

    def compute_cost(self, provider_name: str, model: str, usage: LLMUsage) -> tuple[float | None, bool]:
        pcfg = self.config.providers.get(provider_name)
        if pcfg is None:
            return None, False
        pricing = pcfg.models.get(model)
        if pricing is None:
            return None, False
        uncached_in = max(0, usage.prompt_tokens - usage.cached_tokens - usage.cache_creation_tokens)
        cost = (
            (uncached_in / 1_000_000.0) * pricing.price_per_1m_in
            + (usage.cached_tokens / 1_000_000.0) * pricing.price_per_1m_cached
            + (usage.cache_creation_tokens / 1_000_000.0) * pricing.price_per_1m_cache_write
            + (usage.completion_tokens / 1_000_000.0) * pricing.price_per_1m_out
        )
        return cost, True

    async def _record_llm_call(
        self,
        *,
        run_id: str,
        worker_id: str,
        role: str,
        provider: str,
        model: str,
        prefix_hash: str,
        usage: LLMUsage,
        cost_usd: float | None,
        pricing_known: bool,
        latency_ms: float,
        success: bool,
        error_type: str = "",
    ) -> None:
        now = time.time()

        def _insert(conn: sqlite3.Connection) -> None:
            conn.execute(
                "INSERT INTO llm_calls "
                "(run_id, worker_id, role, provider, model, prefix_hash, prompt_tokens, "
                "cached_tokens, cache_creation_tokens, completion_tokens, cost_usd, "
                "pricing_known, latency_ms, success, error_type, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    run_id,
                    worker_id,
                    role,
                    provider,
                    model,
                    prefix_hash,
                    usage.prompt_tokens,
                    usage.cached_tokens,
                    usage.cache_creation_tokens,
                    usage.completion_tokens,
                    cost_usd,
                    int(pricing_known),
                    latency_ms,
                    int(success),
                    error_type,
                    now,
                ),
            )

        await self.storage.write_tx(_insert)

    async def generate(
        self,
        *,
        run_id: str,
        worker_id: str,
        role: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        prefix_hash: str = "",
        on_delta: OnTextDelta | None = None,
        max_tokens: int = 4096,
    ) -> LLMResponse:
        role_cfg = self.config.roles.get(role)
        if role_cfg is None:
            raise LLMError(f"Unknown role: {role!r}", status_code=400, error_type="unknown_role")
        adapter = self._ensure_role_configured(role, role_cfg)
        p_sem = self._provider_sems[role_cfg.provider]
        r_sem = self._role_sems[role]

        t0 = time.monotonic()
        try:
            async with r_sem, p_sem:
                resp = await adapter.complete_stream(
                    model=role_cfg.model,
                    messages=messages,
                    tools=tools,
                    on_delta=on_delta,
                    max_tokens=max_tokens,
                )
        except LLMError as exc:
            await self._record_llm_call(
                run_id=run_id,
                worker_id=worker_id,
                role=role,
                provider=role_cfg.provider,
                model=role_cfg.model,
                prefix_hash=prefix_hash,
                usage=LLMUsage(),
                cost_usd=None,
                pricing_known=False,
                latency_ms=(time.monotonic() - t0) * 1000.0,
                success=False,
                error_type=exc.error_type,
            )
            raise

        cost_usd, pricing_known = self.compute_cost(role_cfg.provider, role_cfg.model, resp.usage)
        await self._record_llm_call(
            run_id=run_id,
            worker_id=worker_id,
            role=role,
            provider=role_cfg.provider,
            model=role_cfg.model,
            prefix_hash=prefix_hash,
            usage=resp.usage,
            cost_usd=cost_usd,
            pricing_known=pricing_known,
            latency_ms=resp.latency_ms,
            success=True,
        )
        return LLMResponse(
            text=resp.text,
            tool_calls=resp.tool_calls,
            usage=resp.usage,
            finish_reason=resp.finish_reason,
            provider=role_cfg.provider,
            model=role_cfg.model,
            prefix_hash=prefix_hash,
            latency_ms=resp.latency_ms,
            cost_usd=cost_usd,
            pricing_known=pricing_known,
        )

    async def aclose(self) -> None:
        for adapter in self._providers.values():
            await adapter.aclose()


__all__ = ["ModelRouter"]
