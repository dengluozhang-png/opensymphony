"""Secret redaction and JSON-safe pre-serialization truncation."""

from __future__ import annotations

import base64
import re
import threading
from typing import Any
from urllib.parse import quote

REDACTED = "[REDACTED]"
DEFAULT_FIELD_MAX_BYTES = 16 * 1024
MESSAGE_CONTENT_MAX_BYTES = 256 * 1024

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"sk-ant-[A-Za-z0-9_-]{12,}"),
    re.compile(r"sk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.DOTALL),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{16,}"),
    re.compile(r"(?i)(https?://[^/\s:@]+:)([^@\s/]+)(@)"),
    re.compile(r"(?i)([A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD)\s*[=:]\s*['\"]?)([^\s'\",;]{8,})"),
)


class SecretRegistry:
    """Tracks exact runtime secrets (raw, URL-encoded, Base64) plus regex patterns."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._exact: list[str] = []

    def register(self, secret: str | None) -> None:
        if not secret or len(secret) < 8:
            return
        variants = {
            secret,
            quote(secret, safe=""),
            base64.b64encode(secret.encode("utf-8")).decode("ascii"),
            base64.urlsafe_b64encode(secret.encode("utf-8")).decode("ascii"),
        }
        with self._lock:
            existing = set(self._exact)
            for v in variants:
                if len(v) >= 8 and v not in existing:
                    self._exact.append(v)
                    existing.add(v)
            # Match longest secrets first to avoid partial residue.
            self._exact.sort(key=len, reverse=True)

    def redact_text(self, text: str) -> str:
        if not text:
            return text
        out = text
        with self._lock:
            exact = list(self._exact)
        for secret in exact:
            if secret in out:
                out = out.replace(secret, REDACTED)
        for pattern in _SECRET_PATTERNS:
            if pattern.groups == 0:
                out = pattern.sub(REDACTED, out)
            elif pattern.groups == 1:
                out = pattern.sub(rf"\1{REDACTED}", out)
            elif pattern.groups == 2:
                out = pattern.sub(rf"\1{REDACTED}", out)
            elif pattern.groups >= 3:
                out = pattern.sub(rf"\1{REDACTED}\3", out)
        return out

    def truncate_text(self, text: str, max_bytes: int = DEFAULT_FIELD_MAX_BYTES) -> tuple[str, bool]:
        redacted = self.redact_text(text)
        raw = redacted.encode("utf-8")
        if len(raw) <= max_bytes:
            return redacted, False
        clipped = raw[:max_bytes].decode("utf-8", errors="ignore")
        return clipped, True

    def sanitize_value(self, value: Any, max_bytes: int = DEFAULT_FIELD_MAX_BYTES) -> Any:
        """Recursively redact and truncate strings BEFORE json.dumps()."""
        if isinstance(value, str):
            text, truncated = self.truncate_text(value, max_bytes=max_bytes)
            if truncated:
                return f"{text}…[truncated]"
            return text
        if isinstance(value, dict):
            return {k: self.sanitize_value(v, max_bytes=max_bytes) for k, v in value.items()}
        if isinstance(value, list):
            return [self.sanitize_value(v, max_bytes=max_bytes) for v in value]
        if isinstance(value, tuple):
            return [self.sanitize_value(v, max_bytes=max_bytes) for v in value]
        return value


class StreamingRedactor:
    """Sliding-window redactor that catches secrets split across streaming chunks."""

    def __init__(self, registry: SecretRegistry, overlap_chars: int = 128) -> None:
        self._registry = registry
        self._overlap = max(32, overlap_chars)
        self._buf = ""

    def feed(self, chunk: str) -> str:
        if not chunk:
            return ""
        self._buf += chunk
        # Redact the entire accumulated window first so split secrets collapse before flushing.
        redacted = self._registry.redact_text(self._buf)
        if len(redacted) <= self._overlap:
            self._buf = redacted
            return ""
        emit_len = len(redacted) - self._overlap
        emitted = redacted[:emit_len]
        self._buf = redacted[emit_len:]
        return emitted

    def flush(self) -> str:
        if not self._buf:
            return ""
        emitted = self._registry.redact_text(self._buf)
        self._buf = ""
        return emitted


__all__ = [
    "DEFAULT_FIELD_MAX_BYTES",
    "MESSAGE_CONTENT_MAX_BYTES",
    "REDACTED",
    "SecretRegistry",
    "StreamingRedactor",
]
