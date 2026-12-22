"""Offline tests for the zero-dependency OpenSymphony stdio MCP server."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from opensymphony.mcp_server import PROTOCOL_VERSION, OpenSymphonyMCPServer


def _tool_payload(resp: dict) -> tuple[dict, bool]:
    res = resp["result"]
    return json.loads(res["content"][0]["text"]), bool(res["isError"])


class TestMCPProtocol:
    def test_initialize_ping_and_notification(self, tmp_path: Path):
        server = OpenSymphonyMCPServer(data_dir=tmp_path / "data")
        try:
            init = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            assert init is not None
            assert init["result"]["protocolVersion"] == PROTOCOL_VERSION
            assert "tools" in init["result"]["capabilities"]

            # Notification has no id -> no response
            assert server.handle_request({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None

            ping = server.handle_request({"jsonrpc": "2.0", "id": 2, "method": "ping"})
            assert ping == {"jsonrpc": "2.0", "id": 2, "result": {}}

            unknown = server.handle_request({"jsonrpc": "2.0", "id": 3, "method": "nope/missing"})
            assert unknown is not None
            assert unknown["error"]["code"] == -32601
        finally:
            server.close()

    def test_tools_list_exposes_expected_tools(self, tmp_path: Path):
        server = OpenSymphonyMCPServer(data_dir=tmp_path / "data")
        try:
            resp = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            names = {t["name"] for t in resp["result"]["tools"]}
            assert names == {
                "workshop_create_and_test",
                "workshop_list",
                "workshop_run",
                "memory_store",
                "memory_search",
                "audit_append",
                "audit_verify",
                "governance_check",
            }
        finally:
            server.close()


class TestMCPToolCalls:
    def test_workshop_lifecycle_and_safety_rejection(self, tmp_path: Path):
        server = OpenSymphonyMCPServer(data_dir=tmp_path / "data")
        try:
            safe_code = (
                "def run(**kwargs):\n"
                "    return {'doubled': kwargs.get('x', 0) * 2}\n"
                "def test():\n"
                "    return {'passed': run(x=3)['doubled'] == 6}\n"
            )
            create_resp = server.handle_request({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "workshop_create_and_test", "arguments": {"name": "dbl", "code": safe_code}},
            })
            data, is_err = _tool_payload(create_resp)
            assert is_err is False
            assert data["status"] == "tested"

            run_resp = server.handle_request({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "workshop_run", "arguments": {"name_or_id": "dbl", "params": {"x": 21}}},
            })
            run_data, is_err = _tool_payload(run_resp)
            assert is_err is False
            assert run_data == {"ok": True, "result": {"doubled": 42}}

            list_resp = server.handle_request({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "workshop_list", "arguments": {}},
            })
            list_data, is_err = _tool_payload(list_resp)
            assert is_err is False
            assert any(t["name"] == "dbl" for t in list_data["tools"])

            evil_code = "import os\ndef run(): return os.listdir('.')\ndef test(): return {'passed': True}\n"
            evil_resp = server.handle_request({
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {"name": "workshop_create_and_test", "arguments": {"name": "evil", "code": evil_code}},
            })
            evil_data, is_err = _tool_payload(evil_resp)
            assert is_err is True
            assert evil_data["status"] == "failed"
            assert "Blocked pattern" in evil_data["test_result"]["error"]
        finally:
            server.close()

    def test_memory_store_and_search(self, tmp_path: Path):
        server = OpenSymphonyMCPServer(data_dir=tmp_path / "data")
        try:
            s_resp = server.handle_request({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "memory_store", "arguments": {"content": "always verify hash chain after append"}},
            })
            s_data, is_err = _tool_payload(s_resp)
            assert is_err is False
            assert s_data["stored"] is True

            q_resp = server.handle_request({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "memory_search", "arguments": {"query": "hash chain"}},
            })
            q_data, is_err = _tool_payload(q_resp)
            assert is_err is False
            assert q_data["count"] == 1
            assert q_data["experiences"][0]["id"] == s_data["id"]
        finally:
            server.close()

    def test_audit_append_and_verify(self, tmp_path: Path):
        server = OpenSymphonyMCPServer(data_dir=tmp_path / "data")
        try:
            a_resp = server.handle_request({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "audit_append", "arguments": {"event_type": "decision", "data": {"ok": True}}},
            })
            a_data, is_err = _tool_payload(a_resp)
            assert is_err is False
            assert len(a_data["entry_hash"]) == 64

            v_resp = server.handle_request({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "audit_verify", "arguments": {}},
            })
            v_data, is_err = _tool_payload(v_resp)
            assert is_err is False
            assert v_data == {"valid": True, "reason": None}
        finally:
            server.close()

    def test_governance_check_ai_and_human(self, tmp_path: Path):
        server = OpenSymphonyMCPServer(data_dir=tmp_path / "data")
        try:
            r1 = server.handle_request({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "governance_check", "arguments": {"action_type": "read", "sender_type": "ai"}},
            })
            d1, is_err = _tool_payload(r1)
            assert is_err is False
            assert d1["decision"] == "allow"
            assert d1["risk_level"] == "p2"

            r2 = server.handle_request({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "governance_check", "arguments": {"action_type": "delete", "sender_type": "human"}},
            })
            d2, is_err = _tool_payload(r2)
            assert is_err is False
            assert d2["decision"] == "escalate"
            assert d2["risk_level"] == "p0"
            assert d2["human_safety"]["decision_type"] == "double_confirm"
        finally:
            server.close()

    def test_stdio_subprocess_roundtrip(self, tmp_path: Path):
        lines = [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            "not-json",
        ]
        proc = subprocess.run(
            [sys.executable, "-m", "opensymphony.mcp_server", "--data-dir", str(tmp_path / "mcp_data")],
            input="\n".join(lines) + "\n",
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        out_lines = [line for line in proc.stdout.splitlines() if line.strip()]
        assert len(out_lines) == 3  # initialize, tools/list, parse error
        assert json.loads(out_lines[0])["id"] == 1
        assert len(json.loads(out_lines[1])["result"]["tools"]) == 8
        assert json.loads(out_lines[2])["error"]["code"] == -32700
