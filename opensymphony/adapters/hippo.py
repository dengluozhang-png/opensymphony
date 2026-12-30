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
from ..models import normalize_key

MAX_CLEAN_SUMMARY_BYTES = 16 * 1024
MAX_FILTERED_FETCH_WINDOW = 100


def _normalize_ws(workspace_root: str) -> str:
    return normalize_key(str(Path(workspace_root).resolve()))


class HippoMemoryRecallProvider:
    """Async ``MemoryRecallProvider`` adapter backed by ``hippo.embedding.VectorStore``."""

    supports_workspace_scope: bool = True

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
        workspace_root: str | None = None,
    ) -> str | None:
        """Persist a human-declassified ``handoff_clean`` summary (never raw tainted output)."""
        cleaned = text.strip()
        if not cleaned:
            return None
        encoded = cleaned.encode("utf-8")
        if len(encoded) > MAX_CLEAN_SUMMARY_BYTES:
            raise ValueError("clean summary exceeds 16 KiB limit")
        ws_norm: str | None = None
        if workspace_root is not None:
            if not isinstance(workspace_root, str) or not workspace_root.strip():
                raise ValueError("workspace_root must be a non-empty string when provided")
            ws_norm = _normalize_ws(workspace_root)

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
            if ws_norm is not None:
                meta["workspace_root"] = ws_norm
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
        workspace_root: str | None = None,
    ) -> list[MemoryRecallItem]:
        """Return bounded advisory-only recall items (strictly filtered by workspace_root when set)."""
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
        ws_norm: str | None = None
        if workspace_root is not None:
            if not isinstance(workspace_root, str) or not workspace_root.strip():
                return []
            try:
                ws_norm = _normalize_ws(workspace_root)
            except (OSError, ValueError):
                return []
        capped_k = min(top_k, 20)
        # Note: post-filters over a bounded window until hippo supports SQL metadata pre-filtering.
        fetch_k = min(max(capped_k * 4, 20), MAX_FILTERED_FETCH_WINDOW) if ws_norm else capped_k

        def _search() -> list[MemoryRecallItem]:
            if self._closed:
                return []
            docs = self._search_with_confidence(
                self._store,
                q,
                top_k=fetch_k,
                min_confidence=max(0.0, min(1.0, float(min_confidence))),
            )
            items: list[MemoryRecallItem] = []
            for doc in docs:
                meta = doc.metadata or {}
                if ws_norm is not None:
                    raw_ws = meta.get("workspace_root")
                    if not isinstance(raw_ws, str) or not raw_ws:
                        # Fail closed: never expose unscoped/legacy memories to a scoped query.
                        continue
                    try:
                        doc_ws_norm = _normalize_ws(raw_ws)
                    except (OSError, ValueError):
                        continue
                    if doc_ws_norm != ws_norm:
                        continue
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
                if len(items) >= capped_k:
                    break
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
