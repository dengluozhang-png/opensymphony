"""Regression tests for ambiguity_strategy propagation and Quick Start APIs."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import pytest

from opensymphony.agents.agent import Agent, AgentConfig
from opensymphony.agents.soul import Soul, _parse_yaml_minimal
from opensymphony.agents.soul_compiler import compile_and_check, compile_soul
from opensymphony.agents.soul_spec import soul_to_yaml_dict, validate_soul_yaml
from opensymphony.event_bus import EventBus
from opensymphony.gateway.human_adapter import HumanAdapter
from opensymphony.kernel import SymphonyKernel
from opensymphony.llm.router import LLMResponse

SOULS_DIR = Path(__file__).parent.parent / "souls"


class TestSoulFromYamlAndMinimalParser:
    def test_from_yaml_loads_builtin_themis(self):
        soul = Soul.from_yaml(SOULS_DIR / "themis.yaml")
        assert soul.id == "themis"
        assert soul.ambiguity_strategy == "conservative"
        assert "Risk before opportunity" in soul.thinking_framework
        assert soul.values
        assert soul.veto_conditions

    def test_minimal_parser_preserves_block_literal_and_strategy(self):
        soul = _parse_yaml_minimal(SOULS_DIR / "themis.yaml")
        assert soul.id == "themis"
        assert soul.name == "Themis"
        assert soul.ambiguity_strategy == "conservative"
        assert "Risk before opportunity" in soul.thinking_framework
        assert "Three questions before decisions" in soul.thinking_framework
        assert "Verifiability first" in soul.values
        assert "No unconfirmed delete operations" in soul.veto_conditions

    def test_minimal_parser_handles_folded_block_scalar(self, tmp_path: Path):
        p = tmp_path / "folded.yaml"
        p.write_text(
            "id: folded\n"
            "name: Folded\n"
            "thinking_framework: >\n"
            "  First line\n"
            "  second line\n"
            "ambiguity_strategy: aggressive\n",
            encoding="utf-8",
        )
        soul = _parse_yaml_minimal(p)
        assert soul.thinking_framework == "First line second line"
        assert soul.ambiguity_strategy == "aggressive"

    def test_minimal_parser_respects_strip_chomp(self, tmp_path: Path):
        p = tmp_path / "strip.yaml"
        p.write_text(
            "id: strip\n"
            "name: Strip\n"
            "thinking_framework: |-\n"
            "  Line one\n"
            "  Line two\n",
            encoding="utf-8",
        )
        soul = _parse_yaml_minimal(p)
        assert soul.thinking_framework == "Line one\nLine two"
        assert not soul.thinking_framework.endswith("\n")

    def test_from_yaml_rejects_empty_or_non_mapping(self, tmp_path: Path):
        p = tmp_path / "empty.yaml"
        p.write_text("# comment only\n", encoding="utf-8")
        with pytest.raises(ValueError, match="mapping"):
            Soul.from_yaml(p)

    def test_from_yaml_null_strategy_defaults_to_balanced(self, tmp_path: Path):
        p = tmp_path / "null_strat.yaml"
        p.write_text(
            "id: null_strat\n"
            "name: NullStrat\n"
            "thinking_framework: test\n"
            "ambiguity_strategy: null\n",
            encoding="utf-8",
        )
        soul = Soul.from_yaml(p)
        assert soul.ambiguity_strategy == "balanced"

    def test_resolve_ambiguity_strategy_allowlists_values(self):
        from opensymphony.agents.soul import resolve_ambiguity_strategy

        bad_soul = Soul(id="x", name="X", ambiguity_strategy="disable_safety")
        assert resolve_ambiguity_strategy(bad_soul) == "balanced"

        bad_extra = Soul(id="x", name="X", extra={"ambiguity_strategy": "injected"})
        assert resolve_ambiguity_strategy(bad_extra) == "balanced"

    def test_from_yaml_builtin_strategies(self):
        assert Soul.from_yaml(SOULS_DIR / "themis.yaml").ambiguity_strategy == "conservative"
        assert Soul.from_yaml(SOULS_DIR / "crit.yaml").ambiguity_strategy == "conservative"
        assert Soul.from_yaml(SOULS_DIR / "shield.yaml").ambiguity_strategy == "conservative"
        assert Soul.from_yaml(SOULS_DIR / "legal_writer.yaml").ambiguity_strategy == "conservative"
        assert Soul.from_yaml(SOULS_DIR / "athena.yaml").ambiguity_strategy == "balanced"
        assert Soul.from_yaml(SOULS_DIR / "novelist.yaml").ambiguity_strategy == "aggressive"


class TestCompileSoulAmbiguityStrategy:
    def test_reads_top_level_conservative(self):
        soul = Soul(id="t", name="T", ambiguity_strategy="conservative")
        prompt = compile_soul(soul, output_mode="human")
        assert "always ask for clarification before acting" in prompt

    def test_reads_top_level_aggressive(self):
        soul = Soul(id="t", name="T", ambiguity_strategy="aggressive")
        prompt = compile_soul(soul, output_mode="human")
        assert "make your best guess and propose a solution" in prompt

    def test_reads_top_level_balanced(self):
        soul = Soul(id="t", name="T", ambiguity_strategy="balanced")
        prompt = compile_soul(soul, output_mode="human")
        assert "make a reasonable guess but mention your assumption" in prompt

    def test_agent_mode_excludes_ambiguity_instructions(self):
        soul = Soul(id="t", name="T", ambiguity_strategy="conservative")
        prompt = compile_soul(soul, output_mode="agent")
        assert "always ask for clarification before acting" not in prompt

    def test_legacy_extra_fallback_still_works(self):
        soul = Soul(id="t", name="T", extra={"ambiguity_strategy": "conservative"})
        prompt = compile_soul(soul, output_mode="human")
        assert "always ask for clarification before acting" in prompt

    def test_compile_and_check_preserves_strategy_on_truncation(self):
        soul = Soul(
            id="t",
            name="T",
            thinking_framework="x" * 12000,
            ambiguity_strategy="conservative",
        )
        prompt, tokens = compile_and_check(soul, max_tokens=800, output_mode="human")
        assert "[truncated for token budget]" in prompt
        assert "always ask for clarification before acting" in prompt
        assert tokens > 0


class TestSoulSpecAmbiguityStrategy:
    def test_valid_strategy_passes(self):
        errors, _ = validate_soul_yaml({
            "id": "s",
            "name": "S",
            "thinking_framework": "A" * 60,
            "ambiguity_strategy": "conservative",
        })
        assert errors == []

    def test_invalid_strategy_rejected(self):
        errors, _ = validate_soul_yaml({
            "id": "s",
            "name": "S",
            "thinking_framework": "A" * 60,
            "ambiguity_strategy": "reckless",
        })
        assert any("ambiguity_strategy" in e for e in errors)

    def test_soul_to_yaml_dict_includes_strategy(self):
        soul = Soul(id="s", name="S", ambiguity_strategy="aggressive")
        d = soul_to_yaml_dict(soul)
        assert d["ambiguity_strategy"] == "aggressive"


class TestHumanAdapterAmbiguityPropagation:
    def _make_kernel(self, soul: Soul):
        kernel = MagicMock()
        kernel._event_bus = EventBus()
        kernel._souls = {soul.id: soul}
        agent = Agent(soul=soul, config=AgentConfig())
        agent._system_prompt = compile_soul(soul)
        kernel._agents = {agent.id: agent}
        kernel.get_agent = MagicMock(side_effect=lambda aid: kernel._agents.get(aid))

        async def handler(msg):
            return "ok"

        kernel._event_bus.subscribe(agent.id, handler)
        return kernel, agent

    @pytest.mark.asyncio
    async def test_forwards_conservative_strategy_to_parse(self):
        soul = Soul(id="themis", name="Themis", ambiguity_strategy="conservative")
        kernel, agent = self._make_kernel(soul)
        bridge = MagicMock()
        bridge.parse.return_value = MagicMock(
            intent="question", confidence=0.9, content={"q": "hi"}, clarification=None,
        )
        adapter = HumanAdapter(kernel, intent_bridge=bridge)

        result = await adapter.handle_message("user1", "do the thing", target_agent=agent.id)
        assert result["status"] == "completed"
        bridge.parse.assert_called_once_with("do the thing", ambiguity_strategy="conservative")

    @pytest.mark.asyncio
    async def test_forwards_strategy_to_parse_async(self):
        soul = Soul(id="crit", name="Crit", ambiguity_strategy="conservative")
        kernel, agent = self._make_kernel(soul)
        captured: dict[str, str] = {}

        class AsyncBridge:
            async def parse_async(self, raw_input: str, ambiguity_strategy: str = "balanced"):
                captured["raw_input"] = raw_input
                captured["strategy"] = ambiguity_strategy
                return MagicMock(intent="question", confidence=0.9, content={}, clarification=None)

        adapter = HumanAdapter(kernel, intent_bridge=AsyncBridge())
        result = await adapter.handle_message("user1", "review this", target_agent=agent.id)
        assert result["status"] == "completed"
        assert captured == {"raw_input": "review this", "strategy": "conservative"}

    @pytest.mark.asyncio
    async def test_routes_by_soul_id_matching_strategy(self):
        from opensymphony.agents.agent import AgentStatus

        default_soul = Soul(id="default", name="Default", ambiguity_strategy="balanced")
        novelist_soul = Soul(id="novelist", name="Novelist", ambiguity_strategy="aggressive")
        kernel = MagicMock()
        kernel._event_bus = EventBus()
        kernel._souls = {"default": default_soul, "novelist": novelist_soul}
        default_agent = Agent(soul=default_soul, config=AgentConfig(), status=AgentStatus.INIT)
        novelist_agent = Agent(soul=novelist_soul, config=AgentConfig(), status=AgentStatus.INIT)
        kernel._agents = {default_agent.id: default_agent, novelist_agent.id: novelist_agent}
        kernel.get_agent = MagicMock(side_effect=lambda aid: kernel._agents.get(aid))

        async def novelist_handler(msg):
            return "from novelist"

        kernel._event_bus.subscribe(novelist_agent.id, novelist_handler)

        bridge = MagicMock()
        bridge.parse.return_value = MagicMock(
            intent="create", confidence=0.9, content={}, clarification=None,
        )
        adapter = HumanAdapter(kernel, intent_bridge=bridge)

        result = await adapter.handle_message("user1", "write", target_agent="novelist")
        assert result["status"] == "completed"
        assert result["agent_id"] == novelist_agent.id
        assert result["response"] == "from novelist"
        bridge.parse.assert_called_once_with("write", ambiguity_strategy="aggressive")

    @pytest.mark.asyncio
    async def test_skips_suspended_agent_when_routing_by_soul_id(self):
        from opensymphony.agents.agent import AgentStatus

        soul = Soul(id="themis", name="Themis", ambiguity_strategy="conservative")
        suspended_agent = Agent(soul=soul, config=AgentConfig(), status=AgentStatus.SUSPENDED)
        fresh_agent = Agent(soul=soul, config=AgentConfig(), status=AgentStatus.INIT)

        kernel = MagicMock()
        kernel._event_bus = EventBus()
        kernel._souls = {"themis": soul}
        kernel._agents = {suspended_agent.id: suspended_agent}
        kernel.get_agent = MagicMock(side_effect=lambda aid: kernel._agents.get(aid))

        def _create(soul_id=None, **kw):
            kernel._agents[fresh_agent.id] = fresh_agent
            return fresh_agent

        kernel.create_agent = MagicMock(side_effect=_create)

        async def fresh_handler(msg):
            return "from fresh"

        kernel._event_bus.subscribe(fresh_agent.id, fresh_handler)

        adapter = HumanAdapter(kernel)
        result = await adapter.handle_message("user1", "check", target_agent="themis")
        assert result["status"] == "completed"
        assert result["agent_id"] == fresh_agent.id
        assert result["response"] == "from fresh"

    @pytest.mark.asyncio
    async def test_forwards_strategy_from_soul_id_before_agent_created(self):
        soul = Soul(id="novelist", name="Novelist", ambiguity_strategy="aggressive")
        kernel = MagicMock()
        kernel._event_bus = EventBus()
        kernel._souls = {"novelist": soul}
        kernel._agents = {}
        kernel.get_agent = MagicMock(return_value=None)
        bridge = MagicMock()
        bridge.parse.return_value = MagicMock(
            intent="other", confidence=0.2, content={}, clarification="Which chapter?",
        )
        adapter = HumanAdapter(kernel, intent_bridge=bridge)

        result = await adapter.handle_message("user1", "write", target_agent="novelist")
        assert result["status"] == "clarification_needed"
        bridge.parse.assert_called_once_with("write", ambiguity_strategy="aggressive")

    @pytest.mark.asyncio
    async def test_omits_kwarg_for_balanced_default(self):
        soul = Soul(id="default", name="Default", ambiguity_strategy="balanced")
        kernel, agent = self._make_kernel(soul)
        bridge = MagicMock()
        bridge.parse.return_value = MagicMock(
            intent="question", confidence=0.9, content={}, clarification=None,
        )
        adapter = HumanAdapter(kernel, intent_bridge=bridge)

        await adapter.handle_message("user1", "hello", target_agent=agent.id)
        bridge.parse.assert_called_once_with("hello")


class TestKernelQuickStartAPI:
    def _mock_router(self, reply: str = "Review complete."):
        router = MagicMock()
        router._providers = {"mock": object()}
        router.set_telemetry = MagicMock()
        router.complete = MagicMock(return_value=LLMResponse(
            content=reply, model="mock-model", provider="mock",
            usage={"total_tokens": 10}, latency_ms=1.0,
        ))
        return router

    def test_load_souls_and_chat_by_soul_id(self, tmp_path: Path):
        router = self._mock_router("Found 0 issues.")
        kernel = SymphonyKernel(router=router, data_dir=tmp_path / "data")
        loaded = kernel.load_souls(SOULS_DIR)
        assert "themis" in loaded
        assert kernel.souls_dir == SOULS_DIR

        reply = kernel.chat("themis", "Check this code")
        assert reply == "Found 0 issues."
        assert len(kernel._agents) == 1

        # Second call reuses the same agent for the same soul ID
        reply2 = kernel.chat("themis", "Check another file")
        assert reply2 == "Found 0 issues."
        assert len(kernel._agents) == 1

        # Calling by explicit agent_id also works
        agent_id = next(iter(kernel._agents))
        assert kernel.chat(agent_id, "Follow up") == "Found 0 issues."

    def test_chat_skips_terminated_agent_and_creates_fresh_one(self, tmp_path: Path):
        from opensymphony.agents.agent import AgentStatus

        router = self._mock_router("Fresh reply.")
        kernel = SymphonyKernel(router=router, data_dir=tmp_path / "data")
        kernel.load_souls(SOULS_DIR)

        first = kernel.create_agent(soul_id="themis")
        first.status = AgentStatus.TERMINATED

        reply = kernel.chat("themis", "Still works?")
        assert reply == "Fresh reply."
        assert len(kernel._agents) == 2

    def test_chat_unknown_target_raises_key_error(self, tmp_path: Path):
        kernel = SymphonyKernel(router=self._mock_router(), data_dir=tmp_path / "data")
        with pytest.raises(KeyError, match="nonexistent"):
            kernel.chat("nonexistent", "hello")
