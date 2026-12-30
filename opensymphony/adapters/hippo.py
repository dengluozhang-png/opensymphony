"""Optional lazy adapter connecting ``opensymphony`` to ``hippo``.

Install extra: ``pip install opensymphony[hippo]``

Security invariants:
- Write path accepts **only** audited, taint-free summaries from ``handoff_clean``.
- Read path returns bounded advisory ``MemoryRecallItem`` entries only —
  NEVER grants ``ALLOW`` decisions and NEVER enters ``decide_policy()``.
- Callers must wrap recalled text via ``format_advisory_recall_block()`` using
  randomized-nonce ``<untrusted_data_*>`` tags before showing to models/judges.
"""

from __future__ import annotations

import asyncio
import math
from pathlib import Path
from typing import Any

from ..extensions import MAX_ADVISORY_RECALL_BYTES, MemoryRecallItem

MAX_CLEAN_SUMMARY_BYTES = 16 * 1024


class HippoMemoryRecallProvider:
    """Async ``MemoryRecallProvider`` adapter backed by ``hippo.embedding.VectorStore``."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        mode: str = "sparse",
        embedding_engine: Any = None,
    ) -> None:
        try:
            from hippo.embedding import VectorStore
            from hippo.embedding.memory_safety import add_with_source, search_with_confidence
        except ImportError as exc:
            raise ImportError(
                "hippo-llm is required for HippoMemoryRecallProvider; "
                "install with: pip install opensymphony[hippo]"
            ) from exc

        if mode not in ("sparse", "hybrid"):
            raise ValueError(f"Unsupported hippo mode: {mode!r} (expected 'sparse' or 'hybrid')")
        if mode == "hybrid" and embedding_engine is None:
            raise ValueError("embedding_engine is required when mode='hybrid'")

        self._add_with_source = add_with_source
        self._search_with_confidence = search_with_confidence
        self._store = VectorStore(str(db_path), mode=mode, embedding_engine=embedding_engine)
        self._lock = asyncio.Lock()
        self._closed = False

    async def store_clean_summary(
        self,
        *,
        session_id: str,
        text: str,
        principal_id: str,
        parent_session_id: str | None = None,
    ) -> str | None:
        """Persist a human-declassified ``handoff_clean`` summary (never raw tainted output)."""
        cleaned = text.strip()
        if not cleaned:
            return None
        encoded = cleaned.encode("utf-8")
        if len(encoded) > MAX_CLEAN_SUMMARY_BYTES:
            raise ValueError("clean summary exceeds 16 KiB limit")

        def _insert() -> str:
            if self._closed:
                raise RuntimeError("HippoMemoryRecallProvider is closed")
            meta: dict[str, Any] = {
                "kind": "clean_summary",
                "session_id": session_id,
                "principal_id": principal_id,
                "parent_version": parent_session_id,
                "overruled": False,
                "declassified_clean": True,
            }
            doc_id = self._add_with_source(
                self._store,
                cleaned,
                source="verified",
                confidence=0.9,
                metadata=meta,
            )
            return str(doc_id)

        async with self._lock:
            return await asyncio.to_thread(_insert)

    async def recall_advisory(
        self,
        query: str,
        *,
        top_k: int = 5,
        min_confidence: float = 0.0,
    ) -> list[MemoryRecallItem]:
        """Return bounded advisory-only recall items (never policy authority)."""
        if not isinstance(query, str):
            return []
        q = query.strip()
        if not q or isinstance(top_k, bool) or not isinstance(top_k, int) or top_k < 1:
            return []
        if (
            isinstance(min_confidence, bool)
            or not isinstance(min_confidence, (int, float))
            or not math.isfinite(min_confidence)
        ):
            return []
        capped_k = min(top_k, 20)

        def _search() -> list[MemoryRecallItem]:
            if self._closed:
                return []
            docs = self._search_with_confidence(
                self._store,
                q,
                top_k=capped_k,
                min_confidence=max(0.0, min(1.0, float(min_confidence))),
            )
            items: list[MemoryRecallItem] = []
            for doc in docs:
                meta = doc.metadata or {}
                raw_conf = meta.get("confidence", 0.5)
                conf = (
                    max(0.0, min(1.0, float(raw_conf)))
                    if isinstance(raw_conf, (int, float))
                    and not isinstance(raw_conf, bool)
                    and math.isfinite(raw_conf)
                    else 0.0
                )
                raw_kind = meta.get("kind", "citation")
                kind = (
                    raw_kind
                    if raw_kind in ("clean_summary", "precedent_ref", "citation")
                    else "citation"
                )
                body = str(doc.text)
                if len(body.encode("utf-8")) > MAX_ADVISORY_RECALL_BYTES:
                    body = body.encode("utf-8")[:MAX_ADVISORY_RECALL_BYTES].decode(
                        "utf-8", errors="ignore"
                    )
                parent_ver = meta.get("parent_version")
                items.append(
                    MemoryRecallItem(
                        memory_id=str(doc.id),
                        kind=kind,
                        text=body,
                        confidence=conf,
                        parent_version=str(parent_ver) if parent_ver is not None else None,
                        overruled=bool(meta.get("overruled", False)),
                    )
                )
            return items

        async with self._lock:
            return await asyncio.to_thread(_search)

    async def close(self) -> None:
        def _close() -> None:
            if not self._closed:
                self._closed = True
                self._store.close()

        async with self._lock:
            await asyncio.to_thread(_close)


__all__ = ["HippoMemoryRecallProvider"]
