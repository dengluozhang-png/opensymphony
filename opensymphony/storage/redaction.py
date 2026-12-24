"""Secret redaction and JSON-safe pre-serialization truncation."""

from __future__ import annotations

import base64
import json
import re
import threading
from typing import Any
from urllib.parse import quote

REDACTED = "[REDACTED]"
DEFAULT_FIELD_MAX_BYTES = 16 * 1024
MESSAGE_CONTENT_MAX_BYTES = 256 * 1024
MAX_SANITIZE_DEPTH = 32
_MAX_STREAM_SUPPRESS_CHARS = 16 * 1024
_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")
_CONTINUATION_CHAR_RE = re.compile(r"[A-Za-z0-9._~+/=-]")

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"sk-ant-[A-Za-z0-9_-]{12,}"),
    re.compile(r"sk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{16,}"),
    re.compile(r"(?i)(https?://[^/\s:@]+:)([^@\s/]+)(@)"),
    re.compile(
        r"(?i)(?<![A-Z0-9_])([\"']?[A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD)[\"']?\s*[=:]\s*[\"']?)([^\s\"',;}{]{8,})"
    ),
)

_PARTIAL_SENSITIVE_TAIL_RE = re.compile(
    r"(?i)(?:Bearer\s+[A-Za-z0-9._~+/=-]*|sk-ant-[A-Za-z0-9_-]*|sk-[A-Za-z0-9_-]*|"
    r"eyJ[A-Za-z0-9_.-]*|(?<![A-Z0-9_])[\"']?[A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD)[\"']?\s*[=:]\s*[\"']?[^\s\"',;}{]*)$"
)


def _redact_pem_linear(text: str) -> str:
    """Linear-time PEM private key redactor handling both closed and truncated blocks."""
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m_begin = _PEM_BEGIN_RE.search(text, pos)
        if not m_begin:
            out.append(text[pos:])
            break
        out.append(text[pos : m_begin.start()])
        out.append(REDACTED)
        m_end = _PEM_END_RE.search(text, m_begin.end())
        if m_end:
            pos = m_end.end()
        else:
            # Truncated / unclosed private key block: redact through end of text.
            break
    return "".join(out)


class SecretRegistry:
    """Tracks exact runtime secrets (raw, URL/JSON-escaped, Base64) plus regex patterns."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._exact: list[str] = []
        self._max_len = 0

    def max_secret_len(self) -> int:
        with self._lock:
            return self._max_len

    def register(self, secret: str | None) -> None:
        if not secret or len(secret) < 8:
            return
        json_escaped = json.dumps(secret)[1:-1]
        json_escaped_utf8 = json.dumps(secret, ensure_ascii=False)[1:-1]
        variants = {
            secret,
            quote(secret, safe=""),
            json_escaped,
            json_escaped_utf8,
            base64.b64encode(secret.encode("utf-8")).decode("ascii"),
            base64.urlsafe_b64encode(secret.encode("utf-8")).decode("ascii"),
        }
        with self._lock:
            existing = set(self._exact)
            for v in variants:
                if len(v) >= 8 and v not in existing:
                    self._exact.append(v)
                    existing.add(v)
                    self._max_len = max(self._max_len, len(v))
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
        out = _redact_pem_linear(out)
        for pattern in _SECRET_PATTERNS:
            if pattern.groups == 0:
                out = pattern.sub(REDACTED, out)
            elif pattern.groups in (1, 2):
                out = pattern.sub(rf"\1{REDACTED}", out)
            elif pattern.groups >= 3:
                out = pattern.sub(rf"\1{REDACTED}\3", out)
        return out

    def truncate_text(
        self, text: str, max_bytes: int = DEFAULT_FIELD_MAX_BYTES
    ) -> tuple[str, bool]:
        redacted = self.redact_text(text)
        raw = redacted.encode("utf-8")
        if len(raw) <= max_bytes:
            return redacted, False
        clipped = raw[:max_bytes].decode("utf-8", errors="ignore")
        return clipped, True

    def sanitize_value(
        self,
        value: Any,
        max_bytes: int = DEFAULT_FIELD_MAX_BYTES,
        *,
        _depth: int = 0,
        _seen: set[int] | None = None,
    ) -> Any:
        """Recursively redact dict keys/values and truncate strings BEFORE json.dumps()."""
        if _depth > MAX_SANITIZE_DEPTH:
            return "[truncated:max_depth]"
        if isinstance(value, str):
            text, truncated = self.truncate_text(value, max_bytes=max_bytes)
            if truncated:
                return f"{text}…[truncated]"
            return text
        if isinstance(value, (dict, list, tuple)):
            seen = _seen if _seen is not None else set()
            obj_id = id(value)
            if obj_id in seen:
                return "[truncated:cycle]"
            seen.add(obj_id)
            try:
                if isinstance(value, dict):
                    out: dict[str, Any] = {}
                    any_truncated = False
                    for k, v in value.items():
                        key_str = str(k)
                        clean_k, k_trunc = self.truncate_text(key_str, max_bytes=min(max_bytes, 1024))
                        if k_trunc:
                            any_truncated = True
                        if isinstance(v, str):
                            clean_v, v_trunc = self.truncate_text(v, max_bytes=max_bytes)
                            if v_trunc:
                                any_truncated = True
                            out[clean_k] = clean_v
                        else:
                            clean_v = self.sanitize_value(
                                v, max_bytes=max_bytes, _depth=_depth + 1, _seen=seen
                            )
                            if isinstance(clean_v, dict) and clean_v.get("truncated") is True:
                                any_truncated = True
                            out[clean_k] = clean_v
                    if any_truncated:
                        out["truncated"] = True
                    return out
                return [
                    self.sanitize_value(item, max_bytes=max_bytes, _depth=_depth + 1, _seen=seen)
                    for item in value
                ]
            finally:
                seen.discard(obj_id)
        return value


class StreamingRedactor:
    """Sliding-window redactor handling split secrets, long exact keys, Bearer/JWT, and PEM."""

    def __init__(self, registry: SecretRegistry, overlap_chars: int = 128) -> None:
        self._registry = registry
        self._base_overlap = max(32, overlap_chars)
        self._buf = ""
        self._in_pem = False
        self._in_redaction_tail = False

    def _effective_overlap(self) -> int:
        return max(self._base_overlap, self._registry.max_secret_len() + 16)

    def feed(self, chunk: str) -> str:
        if not chunk:
            return ""
        emitted_parts: list[str] = []

        idx = 0
        while idx < len(chunk):
            if self._in_redaction_tail:
                ch = chunk[idx]
                if _CONTINUATION_CHAR_RE.match(ch):
                    idx += 1
                    continue
                self._in_redaction_tail = False
            break

        remainder = chunk[idx:]
        if not remainder:
            return ""

        self._buf += remainder

        # Suppress everything inside an unclosed PEM private key block.
        if self._in_pem:
            m_end = _PEM_END_RE.search(self._buf)
            if m_end:
                self._in_pem = False
                self._buf = self._buf[m_end.end() :]
            else:
                if len(self._buf) > _MAX_STREAM_SUPPRESS_CHARS:
                    self._buf = self._buf[-64:]
                return ""

        # Check for start of a PEM block before redacting.
        m_begin = _PEM_BEGIN_RE.search(self._buf)
        if m_begin:
            prefix = self._buf[: m_begin.start()]
            if prefix:
                emitted_parts.append(self._registry.redact_text(prefix))
            emitted_parts.append(REDACTED)
            rest = self._buf[m_begin.end() :]
            m_end = _PEM_END_RE.search(rest)
            if m_end:
                self._buf = rest[m_end.end() :]
            else:
                self._in_pem = True
                self._buf = rest[-64:] if len(rest) > _MAX_STREAM_SUPPRESS_CHARS else rest
                return "".join(emitted_parts)

        # If buffer ends with an incomplete sensitive token, hold back (up to cap).
        m_partial = _PARTIAL_SENSITIVE_TAIL_RE.search(self._buf)
        if m_partial and len(self._buf) < _MAX_STREAM_SUPPRESS_CHARS:
            safe_head = self._buf[: m_partial.start()]
            tail = self._buf[m_partial.start() :]
            # Flush only safe head past the effective overlap if head itself is large.
            overlap = self._effective_overlap()
            redacted_head = self._registry.redact_text(safe_head)
            if len(redacted_head) > overlap:
                emit_len = len(redacted_head) - overlap
                emitted_parts.append(redacted_head[:emit_len])
                self._buf = redacted_head[emit_len:] + tail
            else:
                self._buf = redacted_head + tail
            return "".join(emitted_parts)

        # Check if buffer exceeds suppress cap while holding a partial sensitive token.
        redacted = self._registry.redact_text(self._buf)
        if redacted.endswith(REDACTED):
            self._buf = ""
            self._in_redaction_tail = True
            emitted_parts.append(redacted)
            return "".join(emitted_parts)

        overlap = self._effective_overlap()
        if len(redacted) <= overlap:
            self._buf = redacted
            return "".join(emitted_parts)

        emit_len = len(redacted) - overlap
        emitted_parts.append(redacted[:emit_len])
        self._buf = redacted[emit_len:]
        return "".join(emitted_parts)

    def flush(self) -> str:
        if self._in_pem:
            self._in_pem = False
            self._buf = ""
            return ""
        if not self._buf:
            self._in_redaction_tail = False
            return ""
        emitted = self._registry.redact_text(self._buf)
        self._buf = ""
        self._in_redaction_tail = False
        return emitted


__all__ = [
    "DEFAULT_FIELD_MAX_BYTES",
    "MAX_SANITIZE_DEPTH",
    "MESSAGE_CONTENT_MAX_BYTES",
    "REDACTED",
    "SecretRegistry",
    "StreamingRedactor",
]
