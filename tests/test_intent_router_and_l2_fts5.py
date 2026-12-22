"""Offline tests for IntentBridge LLMRouter/LRU upgrades and L2Memory FTS5 search."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from opensymphony.intent_bridge import IntentBridge
from opensymphony.kernel import SymphonyKernel
from opensymphony.llm.router import LLMResponse
from opensymphony.memory.l2 import Experience, L2Memory, _to_fts5_query


def _make_router(content: str):
    router = MagicMock()
    router._providers = {"mock": object()}
    router.set_telemetry = MagicMock()
    router.complete = MagicMock(return_value=LLMResponse(
        content=content,
        model="mock-model",
        provider="mock",
        usage={"total_tokens": 12},
        latency_ms=1.0,
    ))
    return router


class TestIntentBridgeRouterAndCache:
    def test_uses_injected_router_and_strips_fences(self):
        payload = json.dumps({
            "intent": "search",
            "content": {"query": "security"},
            "confidence": 0.9,
            "clarification": None,
        })
        router = _make_router(f"```json\n{payload}\n```")
        bridge = IntentBridge(router=router)

        result = bridge.parse("find security docs")
        assert result.intent == "search"
        assert result.content == {"query": "security"}
        assert result.confidence == pytest.approx(0.9)
        router.complete.assert_called_once()
        assert router.complete.call_args.kwargs["task_type"] == "intent_parsing"

    def test_lru_cache_evicts_least_recently_used(self):
        payload = json.dumps({"intent": "greeting", "content": {}, "confidence": 0.95})
        router = _make_router(payload)
        bridge = IntentBridge(router=router, max_cache_size=2)

        bridge.parse("a")
        bridge.parse("b")
        bridge.parse("a")  # touch "a" -> "b" is now LRU
        bridge.parse("c")  # should evict "b"

        assert "a:balanced" in bridge._cache
        assert "c:balanced" in bridge._cache
        assert "b:balanced" not in bridge._cache
        assert router.complete.call_count == 3

    def test_zero_max_cache_size_disables_caching(self):
        payload = json.dumps({"intent": "question", "content": {}, "confidence": 0.8})
        router = _make_router(payload)
        bridge = IntentBridge(router=router, max_cache_size=0)

        bridge.parse("same")
        bridge.parse("same")
        assert router.complete.call_count == 2
        assert len(bridge._cache) == 0

    def test_validate_parsed_rejects_bool_nan_and_inf_confidence(self):
        bridge = IntentBridge(router=_make_router("{}"))
        for bad in (True, False, float("nan"), float("inf"), float("-inf"), 1.5, -0.1):
            res = bridge._validate_parsed({"intent": "search", "content": {}, "confidence": bad}, "q")
            assert res.confidence == 0.5
        res = bridge._validate_parsed(
            {"intent": "other", "content": {}, "confidence": 0.2, "clarification": {"nested": "bad"}},
            "q",
        )
        assert res.clarification is None

    def test_kernel_wires_router_into_intent_bridge(self, tmp_path: Path):
        payload = json.dumps({"intent": "question", "content": {"q": "hi"}, "confidence": 0.9})
        router = _make_router(payload)
        kernel = SymphonyKernel(router=router, data_dir=tmp_path / "data")
        kernel.start()
        assert kernel._intent_bridge is None

        # Trigger lazy initialization via handle_human_message
        import asyncio
        asyncio.run(kernel.handle_human_message("user1", "hello"))
        assert kernel._intent_bridge is not None
        assert kernel._intent_bridge.router is router
        kernel.stop()


class TestL2MemoryFTS5:
    def test_fts5_query_escaping(self):
        assert _to_fts5_query('foo OR (bar') == '"foo" AND "OR" AND "(bar"'
        assert _to_fts5_query('say "hi"') == '"say" AND """hi"""'
        assert _to_fts5_query("   ") == ""

    def test_multi_word_non_contiguous_search(self, tmp_path: Path):
        l2 = L2Memory(tmp_path / "exp.db")
        l2.store(Experience(id="e1", agent_id="a1", category="lesson", content="Always run security audit before code review"))
        l2.store(Experience(id="e2", agent_id="a1", category="lesson", content="Drink more water today"))

        results = l2.search(query="security review")
        assert [r.id for r in results] == ["e1"]
        l2.close()

    def test_bm25_relevance_ranking(self, tmp_path: Path):
        l2 = L2Memory(tmp_path / "exp.db")
        l2.store(Experience(
            id="high",
            agent_id="a1",
            category="lesson",
            content="python python python sandbox isolation for python tools",
            created_at=100.0,
        ))
        l2.store(Experience(
            id="low",
            agent_id="a1",
            category="lesson",
            content="general note mentioning python once",
            created_at=200.0,
        ))

        results = l2.search(query="python")
        assert [r.id for r in results] == ["high", "low"]
        l2.close()

    def test_replace_updates_fts_without_stale_hits(self, tmp_path: Path):
        l2 = L2Memory(tmp_path / "exp.db")
        l2.store(Experience(id="e1", agent_id="a1", category="lesson", content="old alpha topic"))
        l2.store(Experience(id="e1", agent_id="a1", category="lesson", content="new beta topic"))

        assert l2.search(query="alpha") == []
        assert [r.id for r in l2.search(query="beta")] == ["e1"]
        l2.close()

    def test_special_characters_do_not_error(self, tmp_path: Path):
        l2 = L2Memory(tmp_path / "exp.db")
        l2.store(Experience(id="e1", agent_id="a1", category="lesson", content="Handled C++ error: code 42"))

        for q in ['"OR (', "C++", "error:code", "a*b", "foo-bar"]:
            # Must never raise sqlite3.OperationalError
            l2.search(query=q)
        l2.close()

    def test_cjk_substring_falls_back_to_like(self, tmp_path: Path):
        l2 = L2Memory(tmp_path / "exp.db")
        l2.store(Experience(id="c1", agent_id="a1", category="conversation", content="用户询问了架构治理方案"))
        results = l2.search(query="架构治理")
        assert [r.id for r in results] == ["c1"]
        l2.close()

    def test_backfills_legacy_database_without_fts_table(self, tmp_path: Path):
        db_path = tmp_path / "legacy.db"
        conn = sqlite3.connect(str(db_path))
        conn.execute(
            "CREATE TABLE experiences ("
            "id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, category TEXT NOT NULL, "
            "content TEXT NOT NULL, metadata TEXT, created_at REAL NOT NULL)"
        )
        conn.execute(
            "INSERT INTO experiences VALUES (?, ?, ?, ?, ?, ?)",
            ("old1", "a1", "lesson", "legacy migration checkpoint data", None, 1.0),
        )
        conn.commit()
        conn.close()

        l2 = L2Memory(db_path)
        assert [r.id for r in l2.search(query="legacy checkpoint")] == ["old1"]
        l2.close()

    def test_backfills_partial_unsynced_fts_table(self, tmp_path: Path):
        db_path = tmp_path / "partial.db"
        l2 = L2Memory(db_path)
        l2.store(Experience(id="synced", agent_id="a1", category="lesson", content="already indexed item"))
        # Insert a row directly into experiences bypassing FTS sync
        l2._conn.execute(
            "INSERT INTO experiences VALUES (?, ?, ?, ?, ?, ?)",
            ("unsynced", "a1", "lesson", "missing backfill target", None, 2.0),
        )
        l2._conn.commit()
        l2.close()

        reopened = L2Memory(db_path)
        assert [r.id for r in reopened.search(query="missing backfill")] == ["unsynced"]
        reopened.close()

    def test_like_fallback_escapes_wildcards(self, tmp_path: Path):
        l2 = L2Memory(tmp_path / "exp.db")
        l2._fts_enabled = False
        l2.store(Experience(id="e1", agent_id="a1", category="lesson", content="100% pass rate"))
        l2.store(Experience(id="e2", agent_id="a1", category="lesson", content="ordinary note"))
        assert [r.id for r in l2.search(query="100%")] == ["e1"]
        assert l2.search(query="%") == [l2.search(query="100%")[0]]
        l2.close()

    def test_like_fallback_when_fts_disabled(self, tmp_path: Path):
        l2 = L2Memory(tmp_path / "exp.db")
        l2._fts_enabled = False
        l2.store(Experience(id="e1", agent_id="a1", category="lesson", content="fallback works cleanly"))
        assert [r.id for r in l2.search(query="fallback")] == ["e1"]
        l2.close()
