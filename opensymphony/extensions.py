"""Ecosystem extension hooks for CardForge (method_cards & non-blocking soft_lint)."""

from __future__ import annotations

import asyncio
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol

from .runtime.prefix import escape_attr, escape_tag_collisions

METHOD_CARD_ID_RE = re.compile(r"^[a-z0-9_:/-]{1,64}$")
MAX_METHOD_CARDS = 10
MAX_METHOD_CARD_BYTES = 8192
MAX_SOFT_LINT_FINDINGS = 50
SOFT_LINT_TIMEOUT_S = 5.0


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


async def resolve_method_cards_context(
    provider: MethodCardProvider | None,
    card_ids: list[str],
    *,
    max_cards: int = MAX_METHOD_CARDS,
    max_card_bytes: int = MAX_METHOD_CARD_BYTES,
) -> tuple[str, list[str], list[str]]:
    """Resolve allowlisted ``method_cards`` into a delimited ``<task_context>`` payload.

    Returns ``(context_text, resolved_ids, missing_ids)``.
    - Strictly rejects invalid card IDs and caps total count & per-card byte size.
    - Escapes closing tag collisions so cards cannot break out of ``<task_context>``.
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

    resolved_cards = await provider.resolve(deduped)
    by_id: dict[str, MethodCard] = {}
    for card in resolved_cards:
        if card.card_id in seen and METHOD_CARD_ID_RE.match(card.card_id):
            by_id.setdefault(card.card_id, card)

    blocks: list[str] = []
    resolved_ids: list[str] = []
    missing_ids: list[str] = []
    for cid in deduped:
        card = by_id.get(cid)
        if card is None:
            missing_ids.append(cid)
            continue
        safe_title = escape_attr(card.title.strip()[:120])
        safe_source = escape_attr(card.source.strip()[:64] or "cardforge")
        truncated_body, was_truncated = _truncate_utf8(card.content, max_card_bytes)
        # Escape delimiter tag collisions and any literal closing </method_card>.
        safe_body = escape_tag_collisions(truncated_body, "")
        safe_body = re.sub(r"(?i)<\s*/\s*method_card\s*>", r"<\/method_card>", safe_body)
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
    """Non-blocking post-run quality/convention lint hook (never blocks or fails a Run)."""

    async def lint(
        self,
        *,
        run_id: str,
        workspace_root: Path,
        output_text: str,
        changed_paths: list[str],
    ) -> list[SoftLintFinding]: ...


async def run_soft_lint_hooks(
    hooks: Iterable[SoftLintHook],
    *,
    run_id: str,
    workspace_root: Path,
    output_text: str,
    changed_paths: list[str],
    timeout_s: float = SOFT_LINT_TIMEOUT_S,
    max_findings: int = MAX_SOFT_LINT_FINDINGS,
) -> list[dict[str, Any]]:
    """Run all registered ``soft_lint`` hooks strictly non-blockingly with bounded output."""
    findings: list[dict[str, Any]] = []
    for hook in hooks:
        if len(findings) >= max_findings:
            break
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
        except Exception as exc:  # noqa: BLE001 — soft_lint must never fail a Run
            findings.append(
                {
                    "rule_id": "soft_lint.hook_error",
                    "severity": "warn",
                    "message": f"{type(exc).__name__}: {str(exc)[:200]}",
                    "path": "",
                    "line": None,
                }
            )
            continue
        for item in raw_list:
            if len(findings) >= max_findings:
                break
            findings.append(
                {
                    "rule_id": str(item.rule_id)[:80],
                    "severity": item.severity if item.severity in ("info", "warn", "error") else "warn",
                    "message": str(item.message)[:500],
                    "path": str(item.path)[:260],
                    "line": int(item.line) if item.line is not None else None,
                }
            )
    return findings


__all__ = [
    "MAX_METHOD_CARDS",
    "MAX_METHOD_CARD_BYTES",
    "MAX_SOFT_LINT_FINDINGS",
    "METHOD_CARD_ID_RE",
    "SOFT_LINT_TIMEOUT_S",
    "InMemoryMethodCardProvider",
    "MethodCard",
    "MethodCardProvider",
    "SoftLintFinding",
    "SoftLintHook",
    "resolve_method_cards_context",
    "run_soft_lint_hooks",
]
