"""Tests for onion governance/sandbox enforcement and L3 SHA-256 hash chain."""

from __future__ import annotations

import json
import time
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from opensymphony.agents.agent import Agent, AgentStatus
from opensymphony.agents.soul import Soul
from opensymphony.event_bus import EventBus
from opensymphony.gateway.human_adapter import HumanAdapter
from opensymphony.governance.defense import Action, ActionDecision, DefenseLayer, RiskLevel
from opensymphony.governance.middleware import GovernanceMiddleware
from opensymphony.kernel import SymphonyKernel
from opensymphony.llm.router import LLMResponse
from opensymphony.memory.l3 import GENESIS_HASH, L3Memory
from opensymphony.runtime.sandbox import AgentSandbox, ResourceLimits


class TestL3HashChain:
    def test_empty_log_verifies_valid(self, tmp_path: Path):
        l3 = L3Memory(tmp_path / "audit")
        ok, err = l3.verify_chain()
        assert ok is True
        assert err is None

    def test_append_chains_from_genesis_and_resumes_across_instances(self, tmp_path: Path):
        audit_dir = tmp_path / "audit"
        l3 = L3Memory(audit_dir)
        e1 = l3.append("chat", {"msg": "one"}, agent_id="a1")
        e2 = l3.append("tool", {"name": "search"}, agent_id="a1")
        assert e1["prev_hash"] == GENESIS_HASH
        assert e2["prev_hash"] == e1["entry_hash"]

        # Re-open in a new instance and continue chaining
        l3_reopened = L3Memory(audit_dir)
        e3 = l3_reopened.append("chat", {"msg": "two"}, agent_id="a2")
        assert e3["prev_hash"] == e2["entry_hash"]

        ok, err = l3_reopened.verify_chain()
        assert ok is True
        assert err is None
        assert l3_reopened.count() == 3

    def test_detects_modified_entry(self, tmp_path: Path):
        l3 = L3Memory(tmp_path / "audit")
        l3.append("chat", {"msg": "original"}, agent_id="a1")
        l3.append("chat", {"msg": "second"}, agent_id="a1")

        date_str = time.strftime("%Y-%m-%d", time.localtime())
        path = l3.log_dir / f"{date_str}.jsonl"
        lines = path.read_text(encoding="utf-8").splitlines()
        first = json.loads(lines[0])
        first["data"]["msg"] = "tampered"
        lines[0] = json.dumps(first)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")

        ok, err = l3.verify_chain(date_str)
        assert ok is False
        assert "entry_hash mismatch" in (err or "")

    def test_detects_deleted_middle_entry(self, tmp_path: Path):
        l3 = L3Memory(tmp_path / "audit")
        l3.append("e1", {"n": 1})
        l3.append("e2", {"n": 2})
        l3.append("e3", {"n": 3})

        date_str = time.strftime("%Y-%m-%d", time.localtime())
        path = l3.log_dir / f"{date_str}.jsonl"
        lines = path.read_text(encoding="utf-8").splitlines()
        path.write_text("\n".join([lines[0], lines[2]]) + "\n", encoding="utf-8")

        ok, err = l3.verify_chain(date_str)
        assert ok is False
        assert "prev_hash mismatch" in (err or "")

    def test_detects_missing_hash_on_legacy_line_and_still_appends(self, tmp_path: Path):
        audit_dir = tmp_path / "audit"
        audit_dir.mkdir(parents=True)
        date_str = time.strftime("%Y-%m-%d", time.localtime())
        path = audit_dir / f"{date_str}.jsonl"
        path.write_text(json.dumps({"ts": 1.0, "type": "legacy", "agent_id": None, "data": {}}) + "\n", encoding="utf-8")

        l3 = L3Memory(audit_dir)
        ok, err = l3.verify_chain(date_str)
        assert ok is False
        assert "missing hash" in (err or "")

        # Appending after a legacy line must not crash
        appended = l3.append("new", {"ok": True})
        assert len(appended["prev_hash"]) == 64
        assert len(appended["entry_hash"]) == 64


class TestKernelAndAgentGovernanceWiring:
    def _mock_router(self, reply: str = "ok", total_tokens: int = 50):
        router = MagicMock()
        router._providers = {"mock": object()}
        router.set_telemetry = MagicMock()
        router.complete = MagicMock(return_value=LLMResponse(
            content=reply, model="mock-model", provider="mock",
            usage={"total_tokens": total_tokens}, latency_ms=1.0,
        ))
        return router

    def test_kernel_attaches_governance_and_sandbox(self, tmp_path: Path):
        kernel = SymphonyKernel(router=self._mock_router(), data_dir=tmp_path / "data")
        kernel.start()
        agent = kernel.create_agent()
        assert agent._governance is kernel._governance
        assert agent._sandbox is kernel._sandbox
        kernel.stop()

    def test_chat_blocked_by_governance_rule(self, tmp_path: Path):
        router = self._mock_router()
        kernel = SymphonyKernel(router=router, data_dir=tmp_path / "data")
        kernel.start()
        agent = kernel.create_agent()
        kernel._governance.defense.add_rule("chat:*", RiskLevel.P0, ActionDecision.DENY)

        with pytest.raises(PermissionError, match="deny"):
            agent.chat("hello")
        router.complete.assert_not_called()
        kernel.stop()

    def test_chat_suspends_agent_on_token_limit_and_blocks_next_call(self, tmp_path: Path):
        router = self._mock_router(total_tokens=100)
        kernel = SymphonyKernel(router=router, data_dir=tmp_path / "data")
        kernel.start()
        kernel._sandbox = AgentSandbox(ResourceLimits(max_tokens_per_hour=50))
        agent = kernel.create_agent()

        # First call returns 100 tokens > limit 50 -> suspends agent
        agent.chat("first")
        assert agent.status == AgentStatus.SUSPENDED

        # Second call cannot proceed
        with pytest.raises(RuntimeError, match="(?i)suspended"):
            agent.chat("second")
        kernel.stop()

    def test_chat_with_fc_governance_blocks_denied_tool(self, tmp_path: Path):
        router = MagicMock()
        router._providers = {"mock": object()}
        router.set_telemetry = MagicMock()
        tc_resp = LLMResponse(
            content="", model="mock", provider="mock",
            usage={"total_tokens": 10}, latency_ms=1.0,
            tool_calls=[{"id": "tc1", "function": {"name": "search_corpus", "arguments": '{"query": "hi"}'}}],
        )
        final_resp = LLMResponse(
            content="done", model="mock", provider="mock",
            usage={"total_tokens": 10}, latency_ms=1.0,
        )
        router.complete = MagicMock(side_effect=[tc_resp, final_resp])

        defense = DefenseLayer()
        defense.add_rule("tool_call:search_corpus", RiskLevel.P0, ActionDecision.DENY)
        gov = GovernanceMiddleware(defense=defense)

        agent = Agent(soul=Soul(id="s", name="S"))
        agent.init(router=router)
        agent._governance = gov

        result = agent.chat_with_fc("find hi", tool_names=["search_corpus"])
        assert result["answer"] == "done"
        assert result["tool_calls"] == 1
        assert "deny" in result["steps"][0]["result_preview"]

    def test_chat_with_fc_sandbox_tool_call_limit_suspends_agent(self, tmp_path: Path):
        router = MagicMock()
        router._providers = {"mock": object()}
        router.set_telemetry = MagicMock()
        tc_resp = LLMResponse(
            content="", model="mock", provider="mock",
            usage={"total_tokens": 10}, latency_ms=1.0,
            tool_calls=[{"id": "tc1", "function": {"name": "search_corpus", "arguments": "{}"}}],
        )
        router.complete = MagicMock(return_value=tc_resp)

        agent = Agent(soul=Soul(id="s", name="S"))
        agent.init(router=router)
        agent._sandbox = AgentSandbox(ResourceLimits(max_tool_calls_per_hour=0))

        result = agent.chat_with_fc("find hi", tool_names=["search_corpus"])
        assert result.get("suspended") is True
        assert result["iterations"] == 1
        assert agent.status == AgentStatus.SUSPENDED

    def test_chat_with_fc_rejects_suspended_agent_and_governance_deny(self, tmp_path: Path):
        router = MagicMock()
        router._providers = {"mock": object()}
        router.set_telemetry = MagicMock()

        agent = Agent(soul=Soul(id="s", name="S"))
        agent.init(router=router)
        agent.status = AgentStatus.SUSPENDED
        with pytest.raises(RuntimeError, match="(?i)suspended"):
            agent.chat_with_fc("blocked")
        router.complete.assert_not_called()

        agent.status = AgentStatus.INIT
        defense = DefenseLayer()
        defense.add_rule("chat:*", RiskLevel.P0, ActionDecision.DENY)
        agent._governance = GovernanceMiddleware(defense=defense)
        with pytest.raises(PermissionError, match="deny"):
            agent.chat_with_fc("blocked by gov")
        router.complete.assert_not_called()

    def test_l3_concurrent_appends_preserve_valid_chain(self, tmp_path: Path):
        from concurrent.futures import ThreadPoolExecutor

        l3 = L3Memory(tmp_path / "audit")

        def _write(idx: int):
            for j in range(10):
                l3.append("event", {"thread": idx, "seq": j}, agent_id=f"a{idx}")

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(_write, range(4)))

        assert l3.count() == 40
        ok, err = l3.verify_chain()
        assert ok is True, f"Concurrent append broke hash chain: {err}"


class TestHumanAdapterGovernanceIntegration:
    def _make_kernel_with_gov(self, gov: GovernanceMiddleware):
        soul = Soul(id="default", name="Default")
        kernel = MagicMock()
        kernel._event_bus = EventBus()
        kernel._souls = {"default": soul}
        kernel._governance = gov
        agent = Agent(soul=soul, status=AgentStatus.INIT)
        kernel._agents = {agent.id: agent}
        kernel.get_agent = MagicMock(side_effect=lambda aid: kernel._agents.get(aid))

        called = []

        async def handler(msg):
            called.append(msg)
            return "hello human"

        kernel._event_bus.subscribe(agent.id, handler)
        return kernel, agent, called

    @pytest.mark.asyncio
    async def test_human_message_denied_by_governance(self):
        defense = DefenseLayer()
        defense.add_rule("chat:*", RiskLevel.P0, ActionDecision.DENY)
        gov = GovernanceMiddleware(defense=defense)
        kernel, _agent, called = self._make_kernel_with_gov(gov)

        adapter = HumanAdapter(kernel)
        result = await adapter.handle_message("user1", "hi")
        assert result["status"] == "denied"
        assert called == []

    @pytest.mark.asyncio
    async def test_human_message_allowed_passes_sender_type_human(self):
        seen_sender_types: list[str] = []

        class RecordingGov(GovernanceMiddleware):
            def before_action(self, action: Action):
                seen_sender_types.append(action.sender_type)
                return super().before_action(action)

        gov = RecordingGov()
        kernel, _agent, called = self._make_kernel_with_gov(gov)

        adapter = HumanAdapter(kernel)
        result = await adapter.handle_message("user1", "hi")
        assert result["status"] == "completed"
        assert result["response"] == "hello human"
        assert seen_sender_types == ["human"]
        assert len(called) == 1
