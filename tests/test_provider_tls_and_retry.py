"""Unit tests for TLS CA bundle inheritance and Retry-After backoff in LLM providers."""

from __future__ import annotations

import email.utils
import math
import ssl
from pathlib import Path
from typing import Any

import certifi
import httpx
import pytest

import opensymphony.llm.providers as providers_mod
from opensymphony.config import ProviderConfig
from opensymphony.llm.providers import (
    AnthropicProvider,
    OpenAICompatProvider,
    _build_tls_verify,
    _compute_retry_delay,
    _parse_retry_after,
)
from opensymphony.llm.types import LLMError


def _make_openai_cfg(*, max_retries: int = 2) -> ProviderConfig:
    return ProviderConfig(
        type="openai_compat",
        base_url="https://api.example.com/v1",
        api_key_env="EVAL_TEST_KEY",
        max_retries=max_retries,
    )


def _make_anthropic_cfg(*, max_retries: int = 2) -> ProviderConfig:
    return ProviderConfig(
        type="anthropic",
        base_url="https://api.anthropic.com",
        api_key_env="EVAL_TEST_KEY",
        max_retries=max_retries,
    )


# ── TLS CA bundle inheritance ─────────────────────────────────────────


def test_build_tls_verify_defaults_to_true_when_no_ca_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("LLM_INSECURE_SKIP_TLS_VERIFY", raising=False)
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)
    assert _build_tls_verify() is True

    monkeypatch.setenv("SSL_CERT_FILE", "   ")
    monkeypatch.setenv("SSL_CERT_DIR", "")
    assert _build_tls_verify() is True


def test_build_tls_verify_opt_out_takes_precedence(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_INSECURE_SKIP_TLS_VERIFY", "1")
    monkeypatch.setenv("SSL_CERT_FILE", "/does/not/exist/ca.pem")
    assert _build_tls_verify() is False


def test_build_tls_verify_honors_ssl_cert_file_and_keeps_strict_flags(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("LLM_INSECURE_SKIP_TLS_VERIFY", raising=False)
    monkeypatch.setenv("SSL_CERT_FILE", certifi.where())
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)

    verify = _build_tls_verify()
    assert isinstance(verify, ssl.SSLContext)
    assert verify.check_hostname is True
    assert verify.verify_mode == ssl.CERT_REQUIRED


def test_build_tls_verify_honors_ssl_cert_dir(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("LLM_INSECURE_SKIP_TLS_VERIFY", raising=False)
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.setenv("SSL_CERT_DIR", str(tmp_path))

    verify = _build_tls_verify()
    assert isinstance(verify, ssl.SSLContext)
    assert verify.check_hostname is True
    assert verify.verify_mode == ssl.CERT_REQUIRED


def test_build_tls_verify_fails_closed_on_invalid_paths_or_corrupt_pem(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("LLM_INSECURE_SKIP_TLS_VERIFY", raising=False)
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)

    # Missing file
    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "missing.pem"))
    with pytest.raises(LLMError) as exc_info:
        _build_tls_verify()
    assert exc_info.value.error_type == "tls_config_error"
    assert exc_info.value.retryable is False

    # Directory passed as SSL_CERT_FILE
    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path))
    with pytest.raises(LLMError) as exc_info2:
        _build_tls_verify()
    assert exc_info2.value.error_type == "tls_config_error"

    # Corrupt non-PEM file
    bad_pem = tmp_path / "bad.pem"
    bad_pem.write_text("not a valid certificate", encoding="utf-8")
    monkeypatch.setenv("SSL_CERT_FILE", str(bad_pem))
    with pytest.raises(LLMError) as exc_info3:
        _build_tls_verify()
    assert exc_info3.value.error_type == "tls_config_error"

    # Missing SSL_CERT_DIR
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.setenv("SSL_CERT_DIR", str(tmp_path / "no_such_dir"))
    with pytest.raises(LLMError) as exc_info4:
        _build_tls_verify()
    assert exc_info4.value.error_type == "tls_config_error"


@pytest.mark.asyncio
async def test_get_client_keeps_trust_env_false_and_passes_tls_verify(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}
    sentinel_ctx = ssl.create_default_context(cafile=certifi.where())

    orig_async_client = httpx.AsyncClient

    class _RecordingClient(orig_async_client):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            captured["trust_env"] = kwargs.get("trust_env")
            captured["verify"] = kwargs.get("verify")
            captured["follow_redirects"] = kwargs.get("follow_redirects")
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(providers_mod, "_build_tls_verify", lambda: sentinel_ctx)
    monkeypatch.setattr(providers_mod.httpx, "AsyncClient", _RecordingClient)

    prov = OpenAICompatProvider("test", _make_openai_cfg(), api_key="k")
    try:
        client = prov._get_client()
        assert client is not None
        assert captured["trust_env"] is False
        assert captured["follow_redirects"] is False
        assert captured["verify"] is sentinel_ctx
    finally:
        await prov.aclose()


# ── Retry-After parsing and backoff calculation ───────────────────────


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, None),
        ("", None),
        ("   ", None),
        ("invalid", None),
        ("-1", None),
        ("-0.5", None),
        ("-0.0", None),
        ("+5", None),
        ("1_0", None),
        ("1e2", None),
        ("nan", None),
        ("inf", None),
        ("-inf", None),
        ("0", 0.0),
        ("12", 12.0),
        (" 1.5 ", 1.5),
        ("60", 60.0),
        ("99999", 60.0),
    ],
)
def test_parse_retry_after_delta_seconds_and_invalid(raw: str | None, expected: float | None) -> None:
    assert _parse_retry_after(raw) == expected


def test_parse_retry_after_http_date() -> None:
    now = 1_700_000_000.0
    future_hdr = email.utils.formatdate(now + 18.0, usegmt=True)
    far_future_hdr = email.utils.formatdate(now + 600.0, usegmt=True)
    past_hdr = email.utils.formatdate(now - 25.0, usegmt=True)

    assert _parse_retry_after(future_hdr, now=now) == pytest.approx(18.0, abs=1.0)
    assert _parse_retry_after(far_future_hdr, now=now) == 60.0
    assert _parse_retry_after(past_hdr, now=now) == 0.0


def test_compute_retry_delay_bounds_and_precedence() -> None:
    assert _compute_retry_delay(1, status_code=429, retry_after_s=7.5) == 7.5
    assert _compute_retry_delay(1, status_code=429, retry_after_s=9999.0) == 60.0
    assert _compute_retry_delay(1, status_code=429, retry_after_s=0.0) == 0.0

    # Invalid retry_after_s falls back to exponential backoff.
    d_nan = _compute_retry_delay(1, status_code=429, retry_after_s=math.nan)
    assert 2.0 <= d_nan <= 2.5
    d_neg = _compute_retry_delay(1, status_code=503, retry_after_s=-3.0)
    assert 0.5 <= d_neg <= 0.625

    assert 2.0 <= _compute_retry_delay(1, status_code=429) <= 2.5
    assert 4.0 <= _compute_retry_delay(2, status_code=429) <= 5.0
    assert 22.5 <= _compute_retry_delay(10, status_code=429) <= 30.0

    assert 0.5 <= _compute_retry_delay(1, status_code=503) <= 0.625
    assert 1.0 <= _compute_retry_delay(2, status_code=503) <= 1.25
    assert 22.5 <= _compute_retry_delay(10, status_code=None) <= 30.0


# ── End-to-end provider retry tests (OpenAI-compat & Anthropic) ───────


@pytest.mark.asyncio
async def test_openai_429_honors_retry_after_and_succeeds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sleeps: list[float] = []
    calls = 0

    async def _fake_sleep(secs: float) -> None:
        sleeps.append(secs)

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(429, headers={"Retry-After": "7"}, content=b"rate limited")
        sse = (
            'data: {"choices":[{"delta":{"content":"ok"},"finish_reason":null}]}\n\n'
            'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n'
            "data: [DONE]\n\n"
        )
        return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, text=sse)

    monkeypatch.setattr(providers_mod.asyncio, "sleep", _fake_sleep)
    prov = OpenAICompatProvider(
        "oai", _make_openai_cfg(max_retries=2), api_key="k", transport=httpx.MockTransport(_handler)
    )
    try:
        resp = await prov.complete_stream(
            model="m", messages=[{"role": "user", "content": "hi"}]
        )
    finally:
        await prov.aclose()

    assert resp.text == "ok"
    assert calls == 2
    assert sleeps == [7.0]


@pytest.mark.asyncio
async def test_openai_429_without_header_uses_longer_backoff_and_clamps_huge_retry_after(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sleeps: list[float] = []

    async def _fake_sleep(secs: float) -> None:
        sleeps.append(secs)

    def _handler_no_hdr(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, content=b"rate limited")

    monkeypatch.setattr(providers_mod.asyncio, "sleep", _fake_sleep)
    prov = OpenAICompatProvider(
        "oai",
        _make_openai_cfg(max_retries=2),
        api_key="k",
        transport=httpx.MockTransport(_handler_no_hdr),
    )
    try:
        with pytest.raises(LLMError) as exc_info:
            await prov.complete_stream(model="m", messages=[{"role": "user", "content": "hi"}])
    finally:
        await prov.aclose()

    assert exc_info.value.status_code == 429
    assert exc_info.value.retry_after_s is None
    assert len(sleeps) == 2
    assert 2.0 <= sleeps[0] <= 2.5
    assert 4.0 <= sleeps[1] <= 5.0

    # Huge Retry-After is clamped to 60s.
    sleeps.clear()

    def _handler_huge_hdr(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, headers={"Retry-After": "9999"}, content=b"slow down")

    prov2 = OpenAICompatProvider(
        "oai",
        _make_openai_cfg(max_retries=1),
        api_key="k",
        transport=httpx.MockTransport(_handler_huge_hdr),
    )
    try:
        with pytest.raises(LLMError) as exc_info2:
            await prov2.complete_stream(model="m", messages=[{"role": "user", "content": "hi"}])
    finally:
        await prov2.aclose()

    assert sleeps == [60.0]
    assert exc_info2.value.retry_after_s == 60.0


@pytest.mark.asyncio
async def test_anthropic_429_retry_after_and_non_retryable_400(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sleeps: list[float] = []
    calls = 0

    async def _fake_sleep(secs: float) -> None:
        sleeps.append(secs)

    def _handler_retry(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(429, headers={"Retry-After": "11"}, content=b"overloaded")
        sse = (
            'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}\n\n'
            'data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1}}\n\n'
        )
        return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, text=sse)

    monkeypatch.setattr(providers_mod.asyncio, "sleep", _fake_sleep)
    prov = AnthropicProvider(
        "anth",
        _make_anthropic_cfg(max_retries=2),
        api_key="k",
        transport=httpx.MockTransport(_handler_retry),
    )
    try:
        resp = await prov.complete_stream(
            model="claude", messages=[{"role": "user", "content": "hi"}]
        )
    finally:
        await prov.aclose()

    assert resp.text == "hi"
    assert calls == 2
    assert sleeps == [11.0]

    # Non-retryable 400 with Retry-After must not retry or expose retry_after_s.
    sleeps.clear()
    calls_400 = 0

    def _handler_400(request: httpx.Request) -> httpx.Response:
        nonlocal calls_400
        calls_400 += 1
        return httpx.Response(400, headers={"Retry-After": "10"}, content=b"bad request")

    prov_400 = AnthropicProvider(
        "anth",
        _make_anthropic_cfg(max_retries=2),
        api_key="k",
        transport=httpx.MockTransport(_handler_400),
    )
    try:
        with pytest.raises(LLMError) as exc_info:
            await prov_400.complete_stream(
                model="claude", messages=[{"role": "user", "content": "hi"}]
            )
    finally:
        await prov_400.aclose()

    assert calls_400 == 1
    assert sleeps == []
    assert exc_info.value.retry_after_s is None


@pytest.mark.asyncio
async def test_stream_error_after_emitted_token_never_retries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sleeps: list[float] = []
    calls = 0

    async def _fake_sleep(secs: float) -> None:
        sleeps.append(secs)

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        sse = (
            'data: {"choices":[{"delta":{"content":"partial"}}]}\n\n'
            'data: {"error":"boom"}\n\n'
        )
        return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, text=sse)

    monkeypatch.setattr(providers_mod.asyncio, "sleep", _fake_sleep)
    prov = OpenAICompatProvider(
        "oai",
        _make_openai_cfg(max_retries=3),
        api_key="k",
        transport=httpx.MockTransport(_handler),
    )
    try:
        with pytest.raises(LLMError) as exc_info:
            await prov.complete_stream(model="m", messages=[{"role": "user", "content": "hi"}])
    finally:
        await prov.aclose()

    assert exc_info.value.error_type == "stream_error"
    assert exc_info.value.retryable is False
    assert calls == 1
    assert sleeps == []
