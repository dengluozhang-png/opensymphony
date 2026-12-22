"""Zero-dependency MCP (Model Context Protocol) server for OpenSymphony.

Speaks JSON-RPC 2.0 over stdio so Antigravity (or any MCP client) can directly
invoke OpenSymphony's hardened ToolWorkshop sandbox, L2 FTS5 memory, L3
SHA-256 tamper-evident audit log, and Governance risk checks.

Usage:
    python3 -m opensymphony.mcp_server --data-dir ./data
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any

from .governance.defense import Action, DefenseLayer
from .governance.human_safety import HumanSafetyPolicy
from .memory.l2 import Experience, L2Memory
from .memory.l3 import L3Memory
from .tools.workshop import ToolWorkshop

logger = logging.getLogger("opensymphony.mcp")

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "opensymphony-mcp"
SERVER_VERSION = "0.2.2"

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "workshop_create_and_test",
        "description": (
            "Create a Python tool draft (checked by AST allowlist) and run its "
            "self-test inside an isolated subprocess sandbox. Tools must define "
            "top-level run(**kwargs) and test() returning {'passed': bool}."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Tool name."},
                "code": {"type": "string", "description": "Python source defining run() and test()."},
                "description": {"type": "string", "description": "Optional tool description."},
                "author_agent_id": {"type": "string", "description": "Author identifier.", "default": "antigravity"},
            },
            "required": ["name", "code"],
        },
    },
    {
        "name": "workshop_list",
        "description": "List tools in OpenSymphony ToolWorkshop (optionally filtered by status).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "status": {
                    "type": "string",
                    "description": "Optional filter: draft, tested, active, or failed.",
                },
            },
        },
    },
    {
        "name": "workshop_run",
        "description": "Execute an active ToolWorkshop tool by name or ID in the isolated subprocess sandbox.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name_or_id": {"type": "string", "description": "Active tool name or draft ID."},
                "params": {"type": "object", "description": "Keyword arguments passed to run()."},
            },
            "required": ["name_or_id"],
        },
    },
    {
        "name": "memory_store",
        "description": "Store an experience in OpenSymphony L2Memory (SQLite + FTS5).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string", "description": "Experience content."},
                "agent_id": {"type": "string", "default": "antigravity"},
                "category": {"type": "string", "default": "lesson"},
                "metadata": {"type": "object"},
            },
            "required": ["content"],
        },
    },
    {
        "name": "memory_search",
        "description": "Search OpenSymphony L2Memory using FTS5 BM25 relevance with LIKE fallback.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search query."},
                "agent_id": {"type": "string"},
                "category": {"type": "string"},
                "limit": {"type": "integer", "default": 10},
            },
        },
    },
    {
        "name": "audit_append",
        "description": "Append an event to the OpenSymphony L3 SHA-256 hash-chained audit log.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "event_type": {"type": "string"},
                "data": {"type": "object"},
                "agent_id": {"type": "string", "default": "antigravity"},
            },
            "required": ["event_type", "data"],
        },
    },
    {
        "name": "audit_verify",
        "description": "Verify the SHA-256 hash chain integrity of an L3 audit log file.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "date_str": {"type": "string", "description": "Optional YYYY-MM-DD date (defaults to today)."},
            },
        },
    },
    {
        "name": "governance_check",
        "description": "Evaluate an action through OpenSymphony DefenseLayer and HumanSafetyPolicy.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action_type": {"type": "string", "description": "e.g. read, write, exec, delete, tool_call, chat."},
                "target": {"type": "string", "default": ""},
                "agent_id": {"type": "string", "default": "antigravity"},
                "sender_type": {"type": "string", "enum": ["ai", "human"], "default": "ai"},
            },
            "required": ["action_type"],
        },
    },
]


class OpenSymphonyMCPServer:
    """Handles MCP JSON-RPC 2.0 requests backed by OpenSymphony core modules."""

    def __init__(self, data_dir: Path | str = "data"):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.workshop = ToolWorkshop(self.data_dir / "tool_workshop")
        self.l2 = L2Memory(self.data_dir / "experiences.db")
        self.l3 = L3Memory(self.data_dir / "audit")
        self.defense = DefenseLayer()
        self.human_safety = HumanSafetyPolicy()

    def close(self) -> None:
        self.l2.close()

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 request and return response dict (or None for notifications)."""
        if not isinstance(req, dict) or req.get("jsonrpc") != "2.0":
            return {
                "jsonrpc": "2.0",
                "id": req.get("id") if isinstance(req, dict) else None,
                "error": {"code": -32600, "message": "Invalid Request"},
            }

        method = req.get("method")
        req_id = req.get("id")
        params = req.get("params") or {}

        # Notifications have no id and expect no response
        if req_id is None:
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_DEFINITIONS}}

        if method == "tools/call":
            if not isinstance(params, dict):
                return self._error(req_id, -32602, "params must be an object")
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            if not isinstance(tool_name, str):
                return self._error(req_id, -32602, "tool name must be a string")
            if not isinstance(arguments, dict):
                return self._error(req_id, -32602, "tool arguments must be an object")
            result_data, is_error = self._call_tool(tool_name, arguments)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(result_data, ensure_ascii=False)}],
                    "isError": is_error,
                },
            }

        return self._error(req_id, -32601, f"Method not found: {method}")

    def _call_tool(self, name: str, args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        try:
            if name == "workshop_create_and_test":
                tool_name = str(args.get("name", ""))
                code = str(args.get("code", ""))
                description = str(args.get("description", ""))
                author = str(args.get("author_agent_id", "antigravity"))
                draft = self.workshop.create_draft(tool_name, code, author_agent_id=author, description=description)
                if draft.status != "draft":
                    return {
                        "id": draft.id,
                        "name": draft.name,
                        "status": draft.status,
                        "test_result": draft.test_result,
                    }, True
                tested = self.workshop.test_draft(draft.id)
                if tested is None:
                    return {"error": f"Draft disappeared: {draft.id}"}, True
                return {
                    "id": tested.id,
                    "name": tested.name,
                    "status": tested.status,
                    "test_result": tested.test_result,
                }, tested.status != "tested"

            if name == "workshop_list":
                status = args.get("status")
                return {"tools": self.workshop.list_tools(status=status)}, False

            if name == "workshop_run":
                target = str(args.get("name_or_id", ""))
                params = args.get("params") or {}
                if not isinstance(params, dict):
                    return {"error": "params must be an object"}, True
                outcome = self.workshop.run_active_tool(target, params)
                return outcome, not bool(outcome.get("ok"))

            if name == "memory_store":
                exp = Experience(
                    id="",
                    agent_id=str(args.get("agent_id", "antigravity")),
                    category=str(args.get("category", "lesson")),
                    content=str(args.get("content", "")),
                    metadata=args.get("metadata") if isinstance(args.get("metadata"), dict) else None,
                )
                exp_id = self.l2.store(exp)
                return {"id": exp_id, "stored": True}, False

            if name == "memory_search":
                limit_raw = args.get("limit", 10)
                limit = max(1, min(int(limit_raw), 100))
                hits = self.l2.search(
                    agent_id=args.get("agent_id"),
                    category=args.get("category"),
                    query=args.get("query"),
                    limit=limit,
                )
                return {
                    "count": len(hits),
                    "experiences": [
                        {
                            "id": h.id,
                            "agent_id": h.agent_id,
                            "category": h.category,
                            "content": h.content,
                            "metadata": h.metadata,
                            "created_at": h.created_at,
                        }
                        for h in hits
                    ],
                }, False

            if name == "audit_append":
                event_type = str(args.get("event_type", ""))
                data = args.get("data")
                if not isinstance(data, dict):
                    return {"error": "data must be an object"}, True
                entry = self.l3.append(event_type, data, agent_id=args.get("agent_id", "antigravity"))
                return entry, False

            if name == "audit_verify":
                ok, reason = self.l3.verify_chain(args.get("date_str"))
                return {"valid": ok, "reason": reason}, not ok

            if name == "governance_check":
                action = Action(
                    agent_id=str(args.get("agent_id", "antigravity")),
                    action_type=str(args.get("action_type", "")),
                    target=str(args.get("target", "")),
                    sender_type=str(args.get("sender_type", "ai")),
                )
                defense_res = self.defense.evaluate(action)
                risk_map = {"p0": "critical", "p1": "high", "p2": "low"}
                safety_res = self.human_safety.check_action(
                    sender_type=action.sender_type,
                    action_risk_level=risk_map.get(defense_res.risk_level.value, "low"),
                    action_description=f"{action.action_type} on {action.target}",
                )
                return {
                    "decision": defense_res.decision.value,
                    "risk_level": defense_res.risk_level.value,
                    "reason": defense_res.reason,
                    "human_safety": {
                        "allowed": safety_res.allowed,
                        "decision_type": safety_res.decision_type.value,
                        "reason": safety_res.reason,
                    },
                }, False

            return {"error": f"Unknown tool: {name}"}, True
        except Exception as exc:
            logger.exception("Tool execution failed for %s", name)
            return {"error": f"{type(exc).__name__}: {exc}"}, True

    @staticmethod
    def _error(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def serve_stdio(data_dir: Path | str = "data") -> None:
    """Run the MCP server loop over stdin/stdout (line-delimited JSON-RPC 2.0)."""
    server = OpenSymphonyMCPServer(data_dir=data_dir)
    try:
        for line in sys.stdin:
            raw = line.strip()
            if not raw:
                continue
            try:
                req = json.loads(raw)
            except json.JSONDecodeError as exc:
                resp: dict[str, Any] | None = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
            else:
                resp = server.handle_request(req)
            if resp is not None:
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()
    finally:
        server.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="OpenSymphony stdio MCP server")
    parser.add_argument(
        "--data-dir",
        default=os.environ.get("OPENSYMPHONY_DATA_DIR", "data"),
        help="Directory for ToolWorkshop, L2 SQLite DB, and L3 audit logs",
    )
    args = parser.parse_args()
    logging.basicConfig(stream=sys.stderr, level=logging.INFO)
    serve_stdio(data_dir=args.data_dir)


if __name__ == "__main__":
    main()
