"""Regression tests for issue #3 (raw backslashes in tool-call JSON).

These complement the cases added in PR #7: PR #7 used *double* backslashes
(``C:\\\\Users\\\\foo``), which is already valid JSON and therefore never
exercises the repair path. The cases below use *single* backslashes — the
real shape of an LLM-emitted Windows path — and assert the path survives
byte-for-byte.
"""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from opensymphony.agents.agent import Agent  # noqa: E402

BS = chr(92)


def _call_with_raw_path(path: str):
    """Build a TOOL_CALL block whose JSON contains a raw (single-backslash) path."""
    text = 'TOOL_CALL: {"name": "file_read", "params": {"path": "' + path + '"}}'
    return Agent._parse_tool_call(text)


class TestRawBackslashPaths:
    @pytest.mark.parametrize("segment", ["foo", "bar", "baz", "name", "data", "temp"])
    def test_path_segment_round_trips(self, segment):
        """A directory segment starting with f/b/n/t must not become a control char."""
        raw = "C:" + BS + "Users" + BS + segment + BS + "file.txt"
        parsed = _call_with_raw_path(raw)
        assert parsed is not None, "tool call must not be dropped"
        assert parsed["params"]["path"] == raw
        assert not any(ord(c) < 0x20 for c in parsed["params"]["path"])

    def test_regex_escapes_survive(self):
        raw = "pattern" + BS + "d+" + BS + "w"
        parsed = _call_with_raw_path(raw)
        assert parsed is not None
        assert parsed["params"]["path"] == raw

    def test_latex_escapes_survive(self):
        raw = BS + "alpha" + BS + "beta"
        parsed = _call_with_raw_path(raw)
        assert parsed is not None
        assert parsed["params"]["path"] == raw

    def test_valid_json_escapes_are_preserved(self):
        """Genuine JSON escapes must round-trip unchanged (no double-escaping)."""
        text = 'TOOL_CALL: {"name": "echo", "params": {"msg": "line1\\nline2\\ttab"}}'
        parsed = Agent._parse_tool_call(text)
        assert parsed == {"name": "echo", "params": {"msg": "line1\nline2\ttab"}}

    def test_unicode_escape_preserved(self):
        text = 'TOOL_CALL: {"name": "echo", "params": {"q": "caf\\u00e9"}}'
        parsed = Agent._parse_tool_call(text)
        assert parsed == {"name": "echo", "params": {"q": "café"}}

    def test_total_garbage_returns_none(self):
        assert Agent._parse_tool_call("TOOL_CALL: {not even close") is None

    def test_double_backslash_path_still_works(self):
        """PR #7's original shape (double backslash) must keep working."""
        text = r'TOOL_CALL: {"name": "file_read", "params": {"path": "C:\\Users\\foo\\bar.txt"}}'
        parsed = Agent._parse_tool_call(text)
        assert parsed is not None
        assert parsed["params"]["path"] == "C:" + BS + "Users" + BS + "foo" + BS + "bar.txt"
