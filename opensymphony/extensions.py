"""Ecosystem extension hooks for CardForge (method_cards & non-blocking soft_lint)."""

from __future__ import annotations

import asyncio
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol

METHOD_CARD_ID_RE = re.compile(r"^[a-z0-9_:/-]{1,64}$")
MAX_METHOD_CARDS = 10
MAX_METHOD_CARD_BYTES = 8192
METHOD_CARD_RESOLVE_TIMEOUT_S = 5.0
MAX_SOFT_LINT_FINDINGS = 50
MAX_SOFT_LINT_OUTPUT_BYTES = 65536
SOFT_LINT_TIMEOUT_S = 5.0

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_DELIMITER_OPEN_TAG_RE = re.compile(
    r"(?i)<\s*(method_card\b|task_context\b|user_instruction\b|untrusted_data_|untrusted_artifact_)"
)
_DELIMITER_CLOSE_TAG_RE = re.compile(r"(?i)<\s*/\s*method_card\s*>")


class MethodCardError(Exception):
    """Controlled error raised when resolving method_cards via an external provider fails."""

    def __init__(self, message: str, status_code: int = 502) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class MethodCard:
    """Bounded methodology card resolved strictly by allowlisted ID (never raw disk paths)."""

    card_id: str
    title: str
    content: str
    source: str = "cardforge"


class MethodCardProvider(Protocol):
    """Protocol implemented by external CardForge adapters to resolve allowlisted card IDs."""

    async def resolve(self, card_ids: list[str]) -> list[MethodCard]: ...


class InMemoryMethodCardProvider:
    """Simple controlled in-memory card registry for CardForge integration and testing."""

    def __init__(self, cards: Iterable[MethodCard] = ()) -> None:
        self._cards: dict[str, MethodCard] = {}
        for card in cards:
            self.register(card)

    def register(self, card: MethodCard) -> None:
        if not METHOD_CARD_ID_RE.match(card.card_id):
            raise ValueError(f"Invalid method_card id: {card.card_id!r}")
        self._cards[card.card_id] = card

    async def resolve(self, card_ids: list[str]) -> list[MethodCard]:
        out: list[MethodCard] = []
        seen: set[str] = set()
        for cid in card_ids:
            if cid in seen:
                continue
            seen.add(cid)
            card = self._cards.get(cid)
            if card is not None:
                out.append(card)
        return out


def _truncate_utf8(text: str, max_bytes: int) -> tuple[str, bool]:
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text, False
    return encoded[:max_bytes].decode("utf-8", errors="ignore"), True


def _strip_control_chars(text: str) -> str:
    return _CONTROL_CHARS_RE.sub(" ", text).strip()


def _escape_method_card_body(text: str, escape_tag_collisions: Callable[[str, str], str]) -> str:
    safe = escape_tag_collisions(text, "")
    safe = _DELIMITER_CLOSE_TAG_RE.sub(lambda m: m.group(0).replace("/", "\\/", 1), safe)
    return _DELIMITER_OPEN_TAG_RE.sub(lambda m: "&lt;" + m.group(0)[1:], safe)


async def resolve_method_cards_context(
    provider: MethodCardProvider | None,
    card_ids: list[str],
    *,
    max_cards: int = MAX_METHOD_CARDS,
    max_card_bytes: int = MAX_METHOD_CARD_BYTES,
    timeout_s: float = METHOD_CARD_RESOLVE_TIMEOUT_S,
) -> tuple[str, list[str], list[str]]:
    """Resolve allowlisted ``method_cards`` into a delimited ``<task_context>`` payload.

    Returns ``(context_text, resolved_ids, missing_ids)``.
    - Strictly rejects invalid card IDs and caps total count & per-card byte size.
    - Escapes opening & closing delimiter tag collisions so cards cannot spoof or break out.
    - Enforces a timeout and validates provider return values (raising ``MethodCardError``).
    - Never touches ``messages[0]`` / ``prefix_hash`` (preserving shared prefix cache).
    """
    if not card_ids:
        return "", [], []
    if len(card_ids) > max_cards:
        raise ValueError(f"At most {max_cards} method_cards allowed per run")
    deduped: list[str] = []
    seen: set[str] = set()
    for cid in card_ids:
        if not METHOD_CARD_ID_RE.match(cid):
            raise ValueError(f"Invalid method_card id: {cid!r}")
        if cid not in seen:
            seen.add(cid)
            deduped.append(cid)

    if provider is None:
        return "", [], deduped

    try:
        resolved_cards = await asyncio.wait_for(provider.resolve(deduped), timeout=timeout_s)
    except TimeoutError as exc:
        raise MethodCardError(
            f"method_card provider timed out after {timeout_s}s", status_code=504
        ) from exc
    except MethodCardError:
        raise
    except Exception as exc:
        raise MethodCardError(
            f"method_card provider failed: {type(exc).__name__}", status_code=502
        ) from exc

    if isinstance(resolved_cards, (str, bytes, dict)) or not isinstance(resolved_cards, Iterable):
        raise MethodCardError("method_card provider returned non-iterable result", status_code=502)

    by_id: dict[str, MethodCard] = {}
    for card in resolved_cards:
        try:
            cid_val = card.card_id
            title_val = card.title
            content_val = card.content
            source_val = card.source
        except AttributeError as exc:
            raise MethodCardError(
                "method_card provider returned invalid card object", status_code=502
            ) from exc
        if not (
            isinstance(cid_val, str)
            and isinstance(title_val, str)
            and isinstance(content_val, str)
            and isinstance(source_val, str)
        ):
            raise MethodCardError(
                "method_card provider returned card with non-string fields", status_code=502
            )
        if cid_val in seen and METHOD_CARD_ID_RE.match(cid_val):
            by_id.setdefault(cid_val, card)

    # Deferred import avoids circular dependency with opensymphony.runtime.__init__ -> engine.
    from .runtime.prefix import escape_attr, escape_tag_collisions

    blocks: list[str] = []
    resolved_ids: list[str] = []
    missing_ids: list[str] = []
    for cid in deduped:
        card = by_id.get(cid)
        if card is None:
            missing_ids.append(cid)
            continue
        safe_title = escape_attr(_strip_control_chars(card.title)[:120])
        safe_source = escape_attr(_strip_control_chars(card.source)[:64] or "cardforge")
        truncated_body, was_truncated = _truncate_utf8(card.content, max_card_bytes)
        safe_body = _escape_method_card_body(truncated_body, escape_tag_collisions)
        if was_truncated:
            safe_body += "\n...[truncated]"
        blocks.append(
            f'<method_card id="{escape_attr(cid)}" title="{safe_title}" source="{safe_source}">\n'
            f"{safe_body}\n"
            "</method_card>"
        )
        resolved_ids.append(cid)

    return "\n\n".join(blocks), resolved_ids, missing_ids


@dataclass(frozen=True)
class SoftLintFinding:
    """Non-blocking diagnostic emitted by post-run ``soft_lint`` hooks."""

    rule_id: str
    severity: Literal["info", "warn", "error"]
    message: str
    path: str = ""
    line: int | None = None


class SoftLintHook(Protocol):
    """Non-blocking post-run quality/convention lint hook (never blocks or fails a Run).

    Implementations should use async/cancellable I/O. Work offloaded to background threads
    via ``asyncio.to_thread`` cannot be cancelled by ``asyncio.wait_for`` and may continue
    running after a timeout.
    """

    async def lint(
        self,
        *,
        run_id: str,
        workspace_root: Path,
        output_text: str,
        changed_paths: list[str],
    ) -> list[SoftLintFinding]: ...


def _format_hook_error(
    exc: Exception, *, timeout_s: float, redact_fn: Callable[[str], str] | None
) -> dict[str, Any]:
    if isinstance(exc, TimeoutError):
        raw_msg = f"TimeoutError: hook exceeded {timeout_s}s"
    else:
        raw_msg = f"{type(exc).__name__}: {exc}"
    if redact_fn is not None:
        raw_msg = redact_fn(raw_msg)
    return {
        "rule_id": "soft_lint.hook_error",
        "severity": "warn",
        "message": raw_msg[:200],
        "path": "",
        "line": None,
    }


def _normalize_finding(
    item: Any, *, redact_fn: Callable[[str], str] | None
) -> dict[str, Any]:
    rule_id = str(item.rule_id)
    if redact_fn is not None:
        rule_id = redact_fn(rule_id)
    rule_id = rule_id[:80]
    severity = item.severity if item.severity in ("info", "warn", "error") else "warn"
    message = str(item.message)
    if redact_fn is not None:
        message = redact_fn(message)
    path = str(item.path)
    if redact_fn is not None:
        path = redact_fn(path)
    raw_line = item.line
    if raw_line is None:
        line_val: int | None = None
    elif isinstance(raw_line, bool):
        raise ValueError("finding.line must be int or None, not bool")
    elif isinstance(raw_line, int):
        line_val = raw_line
    else:
        raise ValueError(f"finding.line must be int or None, got {type(raw_line).__name__}")
    return {
        "rule_id": rule_id,
        "severity": severity,
        "message": message[:500],
        "path": path[:260],
        "line": line_val,
    }


async def _run_single_hook(
    hook: SoftLintHook,
    *,
    run_id: str,
    workspace_root: Path,
    output_text: str,
    changed_paths: list[str],
    timeout_s: float,
    max_findings: int,
    redact_fn: Callable[[str], str] | None,
) -> list[dict[str, Any]]:
    try:
        raw_list = await asyncio.wait_for(
            hook.lint(
                run_id=run_id,
                workspace_root=workspace_root,
                output_text=output_text,
                changed_paths=changed_paths,
            ),
            timeout=timeout_s,
        )
        if isinstance(raw_list, (str, bytes, dict)) or not isinstance(raw_list, Iterable):
            raise TypeError(
                f"soft_lint hook must return an iterable of findings, got {type(raw_list).__name__}"
            )
        hook_findings: list[dict[str, Any]] = []
        for item in raw_list:
            if len(hook_findings) >= max_findings:
                break
            hook_findings.append(_normalize_finding(item, redact_fn=redact_fn))
        return hook_findings
    except Exception as exc:  # noqa: BLE001 — soft_lint must never fail a Run
        return [_format_hook_error(exc, timeout_s=timeout_s, redact_fn=redact_fn)]


async def run_soft_lint_hooks(
    hooks: Iterable[SoftLintHook],
    *,
    run_id: str,
    workspace_root: Path,
    output_text: str,
    changed_paths: list[str],
    timeout_s: float = SOFT_LINT_TIMEOUT_S,
    max_findings: int = MAX_SOFT_LINT_FINDINGS,
    redact_fn: Callable[[str], str] | None = None,
) -> list[dict[str, Any]]:
    """Run all registered ``soft_lint`` hooks concurrently and non-blockingly with bounded output."""
    hook_list = list(hooks)
    if not hook_list or max_findings <= 0:
        return []
    bounded_output, _ = _truncate_utf8(output_text, MAX_SOFT_LINT_OUTPUT_BYTES)
    results = await asyncio.gather(
        *(
            _run_single_hook(
                hook,
                run_id=run_id,
                workspace_root=workspace_root,
                output_text=bounded_output,
                changed_paths=changed_paths,
                timeout_s=timeout_s,
                max_findings=max_findings,
                redact_fn=redact_fn,
            )
            for hook in hook_list
        )
    )
    findings: list[dict[str, Any]] = []
    for batch in results:
        for item in batch:
            if len(findings) >= max_findings:
                return findings
            findings.append(item)
    return findings


__all__ = [
    "MAX_METHOD_CARDS",
    "MAX_METHOD_CARD_BYTES",
    "MAX_SOFT_LINT_FINDINGS",
    "MAX_SOFT_LINT_OUTPUT_BYTES",
    "METHOD_CARD_ID_RE",
    "METHOD_CARD_RESOLVE_TIMEOUT_S",
    "SOFT_LINT_TIMEOUT_S",
    "InMemoryMethodCardProvider",
    "MethodCard",
    "MethodCardError",
    "MethodCardProvider",
    "SoftLintFinding",
    "SoftLintHook",
    "resolve_method_cards_context",
    "run_soft_lint_hooks",
]
