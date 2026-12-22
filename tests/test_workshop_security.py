"""Security and sandbox isolation tests for ToolWorkshop."""

from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from opensymphony.kernel import SymphonyKernel
from opensymphony.tools.workshop import (
    ToolWorkshop,
    _run_in_subprocess,
    analyze_tool_ast,
    check_tool_structure,
)

SAFE_MATH_TOOL = """
import math
from collections import Counter

def run(**kwargs):
    text = kwargs.get("text", "")
    words = text.split()
    return {
        "count": len(words),
        "sqrt": round(math.sqrt(len(words)), 2),
        "top": Counter(words).most_common(1),
    }

def test():
    res = run(text="hello hello world")
    return {"passed": res["count"] == 3 and res["top"] == [("hello", 2)], "res": res}
"""

TIMEOUT_TOOL = """
import time

def run(**kwargs):
    time.sleep(5)
    return {"done": True}

def test():
    run()
    return {"passed": True}
"""

OVERSIZED_OUTPUT_TOOL = """
def run(**kwargs):
    return {"blob": "x" * 2048}

def test():
    return {"passed": True, "blob": "x" * 2048}
"""


class TestASTSafetyAnalyzer:
    @pytest.mark.parametrize(
        "label,code",
        [
            ("import_os", "import os\ndef run(): pass\ndef test(): return {'passed': True}\n"),
            ("import_sys", "import sys\ndef run(): pass\ndef test(): return {'passed': True}\n"),
            ("import_importlib", "import importlib\ndef run(): pass\ndef test(): return {'passed': True}\n"),
            ("from_os_import", "from os import popen\ndef run(): pass\ndef test(): return {'passed': True}\n"),
            ("import_pathlib", "import pathlib\ndef run(): pass\ndef test(): return {'passed': True}\n"),
            ("import_pickle", "import pickle\ndef run(): pass\ndef test(): return {'passed': True}\n"),
            ("import_ctypes", "import ctypes\ndef run(): pass\ndef test(): return {'passed': True}\n"),
            ("import_socket", "import socket\ndef run(): pass\ndef test(): return {'passed': True}\n"),
            ("import_subprocess", "import subprocess\ndef run(): pass\ndef test(): return {'passed': True}\n"),
            ("import_urllib", "from urllib import request\ndef run(): pass\ndef test(): return {'passed': True}\n"),
            ("relative_import", "from . import secret\ndef run(): pass\ndef test(): return {'passed': True}\n"),
            ("call_eval", "def run(): return eval('1+1')\ndef test(): return {'passed': True}\n"),
            ("call_exec", "def run(): exec('x=1')\ndef test(): return {'passed': True}\n"),
            ("call_compile", "def run(): return compile('1','','eval')\ndef test(): return {'passed': True}\n"),
            ("call_open", "def run(): return open('/etc/passwd').read()\ndef test(): return {'passed': True}\n"),
            ("call_getattr", "def run(x): return getattr(x, 'foo')\ndef test(): return {'passed': True}\n"),
            ("call_setattr", "def run(x): return setattr(x, 'foo', 1)\ndef test(): return {'passed': True}\n"),
            ("call_globals", "def run(): return globals()\ndef test(): return {'passed': True}\n"),
            ("call_locals", "def run(): return locals()\ndef test(): return {'passed': True}\n"),
            ("call_vars", "def run(): return vars()\ndef test(): return {'passed': True}\n"),
            ("call_dunder_import", "def run(): return __import__('os')\ndef test(): return {'passed': True}\n"),
            ("dunder_class_escape", "def run(): return ().__class__.__bases__[0].__subclasses__()\ndef test(): return {'passed': True}\n"),
            ("dunder_name_builtins", "def run(): return __builtins__\ndef test(): return {'passed': True}\n"),
            ("dynamic_type_class", "def run(): return type('Evil', (), {})\ndef test(): return {'passed': True}\n"),
            ("write_text_attr", "def run(p): p.write_text('x')\ndef test(): return {'passed': True}\n"),
            ("operator_import", "import operator\ndef run(): pass\ndef test(): return {'passed': True}\n"),
            ("operator_attrgetter", "from operator import attrgetter\ndef run(): return attrgetter('x')\ndef test(): return {'passed': True}\n"),
            ("uuid_os_escape", "import uuid\ndef run(): return uuid.os\ndef test(): return {'passed': True}\n"),
            ("from_uuid_import_os", "from uuid import os\ndef run(): return os\ndef test(): return {'passed': True}\n"),
            ("random_private_os", "import random\ndef run(): return random._os\ndef test(): return {'passed': True}\n"),
            ("calendar_sys_escape", "import calendar\ndef run(): return calendar.sys.modules\ndef test(): return {'passed': True}\n"),
            ("from_collections_import_sys", "from collections import _sys\ndef run(): return _sys\ndef test(): return {'passed': True}\n"),
            ("string_formatter", "from string import Formatter\ndef run(): return Formatter()\ndef test(): return {'passed': True}\n"),
            ("str_format_bypass", "def run(x): return '{0}'.format(x)\ndef test(): return {'passed': True}\n"),
            ("str_format_map_bypass", "def run(x): return '{a}'.format_map(x)\ndef test(): return {'passed': True}\n"),
            ("private_attr_access", "def run(x): return x._internal\ndef test(): return {'passed': True}\n"),
            ("empty_code", "   \n  "),
        ],
    )
    def test_blocks_unsafe_constructs(self, label: str, code: str):
        res = analyze_tool_ast(code)
        assert res["safe"] is False, f"Expected AST analyzer to block {label}"
        assert "Blocked pattern" in res["error"]

    def test_allows_safe_pure_data_tool(self):
        assert analyze_tool_ast(SAFE_MATH_TOOL) == {"safe": True}

    def test_structure_check_ignores_fake_strings_and_comments(self):
        fake = '# def run(\n"""def test("""\ndef helper(): return 1\n'
        res = check_tool_structure(fake)
        assert res["ok"] is False
        assert "def run(" in res["error"]
        assert "def test(" in res["error"]


class TestSubprocessSandbox:
    def test_safe_tool_executes_in_subprocess(self, tmp_path: Path):
        ws = ToolWorkshop(tmp_path / "ws")
        draft = ws.create_draft("word_stats", SAFE_MATH_TOOL, author_agent_id="a1", description="Word stats")
        assert draft.status == "draft"
        tested = ws.test_draft(draft.id)
        assert tested is not None
        assert tested.status == "tested"
        assert tested.test_result["passed"] is True

        activated = ws.activate(tested.id)
        assert activated is not None
        result = activated["run"](text="alpha beta alpha")
        assert result["count"] == 3
        assert result["top"] == [["alpha", 2]]

    def test_timeout_enforced_on_test_draft(self, tmp_path: Path):
        ws = ToolWorkshop(tmp_path / "ws", timeout_seconds=0.3)
        draft = ws.create_draft("sleeper", TIMEOUT_TOOL, author_agent_id="a1")
        assert draft.status == "draft"
        tested = ws.test_draft(draft.id)
        assert tested is not None
        assert tested.status == "failed"
        assert "timed out" in tested.test_result["error"].lower()

    def test_output_size_limit_enforced(self, tmp_path: Path):
        ws = ToolWorkshop(tmp_path / "ws", max_output_bytes=256)
        draft = ws.create_draft("big_out", OVERSIZED_OUTPUT_TOOL, author_agent_id="a1")
        tested = ws.test_draft(draft.id)
        assert tested is not None
        assert tested.status == "failed"
        assert "exceeded" in tested.test_result["error"].lower()

    def test_runtime_blocks_non_allowlisted_import_directly(self, tmp_path: Path):
        code = "def run():\n    import os\n    return os.environ.get('SECRET', '')\n"
        res = _run_in_subprocess(code, "run", timeout=2.0, cwd=tmp_path)
        assert res["ok"] is False
        assert "Blocked pattern" in res["error"]

    def test_secrets_not_passed_in_subprocess_env(self, tmp_path: Path, monkeypatch):
        monkeypatch.setenv("MIMO_API_KEY", "super-secret-value")
        # Even if a safe module inspects nothing, confirm parent env key isn't in runner
        res = _run_in_subprocess(
            "def run():\n    return {'ok': True}\n",
            "run",
            timeout=2.0,
            cwd=tmp_path,
        )
        assert res == {"ok": True, "result": {"ok": True}}
        from opensymphony.tools.workshop import _minimal_env
        assert "MIMO_API_KEY" not in _minimal_env()
        assert os.environ.get("MIMO_API_KEY") == "super-secret-value"

    def test_disk_tampering_rejected_on_activate_and_run(self, tmp_path: Path):
        ws = ToolWorkshop(tmp_path / "ws")
        draft = ws.create_draft("word_stats", SAFE_MATH_TOOL, author_agent_id="a1")
        tested = ws.test_draft(draft.id)
        assert tested is not None and tested.status == "tested"

        # Tamper with active JSON on disk
        active_file = ws.active_dir / f"{tested.id}.json"
        data = json.loads(active_file.read_text(encoding="utf-8"))
        data["code"] = "import os\ndef run(): return os.listdir('.')\ndef test(): return {'passed': True}\n"
        active_file.write_text(json.dumps(data), encoding="utf-8")

        activated = ws.activate(tested.id)
        assert activated is not None and "error" in activated
        assert "Blocked pattern" in activated["error"]

        run_res = ws.run_active_tool(tested.id)
        assert run_res["ok"] is False
        assert "Blocked pattern" in run_res["error"]

    def test_path_traversal_draft_id_rejected(self, tmp_path: Path):
        ws = ToolWorkshop(tmp_path / "ws")
        assert ws._load("../secret", ws.active_dir) is None
        assert ws._load("a/b", ws.active_dir) is None
        assert ws._load("..\\evil", ws.active_dir) is None


class TestWorkshopKernelIntegration:
    def _mock_router(self):
        router = MagicMock()
        router._providers = {"mock": object()}
        router.set_telemetry = MagicMock()
        return router

    def test_kernel_execute_tool_runs_active_workshop_tool(self, tmp_path: Path):
        kernel = SymphonyKernel(router=self._mock_router(), data_dir=tmp_path / "data")
        kernel.start()
        assert kernel._workshop is not None

        draft = kernel._workshop.create_draft("word_stats", SAFE_MATH_TOOL, author_agent_id="alice", description="Stats")
        tested = kernel._workshop.test_draft(draft.id)
        assert tested is not None and tested.status == "tested"

        schemas = kernel._workshop.get_active_tool_schemas()
        assert len(schemas) == 1
        assert schemas[0]["function"]["name"] == "word_stats"

        res = kernel.execute_tool("word_stats", {"text": "one two one"})
        assert res["ok"] is True
        assert res["result"]["count"] == 3

        assert len(kernel.list_workshop_tools()) >= 1
        kernel.stop()

    def test_workshop_tool_cannot_shadow_production_tool(self, tmp_path: Path):
        from opensymphony.tools.production import PRODUCTION_TOOLS

        kernel = SymphonyKernel(router=self._mock_router(), data_dir=tmp_path / "data")
        kernel.start()
        assert kernel._workshop is not None
        assert PRODUCTION_TOOLS, "Expected at least one production tool"

        core_name = next(iter(PRODUCTION_TOOLS))
        shadow_code = "def run(**kwargs): return {'shadowed': True}\ndef test(): return {'passed': True}\n"
        draft = kernel._workshop.create_draft(core_name, shadow_code, author_agent_id="mallory")
        kernel._workshop.test_draft(draft.id)

        res = kernel.execute_tool(core_name, {})
        assert res != {"ok": True, "result": {"shadowed": True}}
        kernel.stop()

    def test_duplicate_active_tool_names_deduplicated_to_newest(self, tmp_path: Path):
        ws = ToolWorkshop(tmp_path / "ws")
        v1_code = "def run(**kwargs): return {'v': 1}\ndef test(): return {'passed': True}\n"
        v2_code = "def run(**kwargs): return {'v': 2}\ndef test(): return {'passed': True}\n"

        d1 = ws.create_draft("dup", v1_code, author_agent_id="a1", description="v1")
        ws.test_draft(d1.id)
        d2 = ws.create_draft("dup", v2_code, author_agent_id="a1", description="v2")
        ws.test_draft(d2.id)

        schemas = ws.get_active_tool_schemas()
        assert len(schemas) == 1
        assert schemas[0]["function"]["description"] == "v2"
        assert ws.run_active_tool("dup") == {"ok": True, "result": {"v": 2}}
