"""Tests for the search_corpus tool (issue #8)."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from opensymphony.tools.production import SearchCorpusTool, register_all  # noqa: E402


def _tree(tmp_path: Path) -> Path:
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "a.py").write_text(
        "import os\n\ndef todo_item():\n    # TODO: fix this\n    return 1\n",
        encoding="utf-8",
    )
    (tmp_path / "pkg" / "b.txt").write_text("nothing to see here\n", encoding="utf-8")
    (tmp_path / "pkg" / "sub").mkdir()
    (tmp_path / "pkg" / "sub" / "c.py").write_text("x = 1  # todo_item usage\n", encoding="utf-8")
    return tmp_path


def test_literal_search_finds_nested_matches(tmp_path):
    root = _tree(tmp_path)
    res = SearchCorpusTool().execute({"path": str(root), "pattern": "todo_item"})
    assert res["success"], res
    assert res["result"]["count"] >= 2
    paths = {m["path"] for m in res["result"]["matches"]}
    assert any(p.endswith("a.py") for p in paths)
    assert any(p.endswith("c.py") for p in paths)


def test_context_lines_included(tmp_path):
    root = _tree(tmp_path)
    res = SearchCorpusTool().execute({"path": str(root), "pattern": "TODO", "context": 1})
    assert res["success"]
    first = res["result"]["matches"][0]
    assert first["context"], "context lines must be returned"
    assert len(first["context"]) <= 3


def test_regex_search(tmp_path):
    root = _tree(tmp_path)
    res = SearchCorpusTool().execute({"path": str(root), "pattern": r"def \w+_item", "regex": True})
    assert res["success"], res
    assert res["result"]["count"] >= 1


def test_glob_filter(tmp_path):
    root = _tree(tmp_path)
    # 'b.txt' contains no 'todo'; a .md file does — so the glob must actually
    # exclude matches, not merely happen to find .py files anyway.
    (root / "pkg" / "notes.md").write_text("todo_item appears here too\n", encoding="utf-8")
    res = SearchCorpusTool().execute({"path": str(root), "pattern": "todo_item", "glob": "*.py"})
    assert res["success"], res
    matched = res["result"]["matches"]
    assert matched, "expected .py matches"
    assert all(m["path"].endswith(".py") for m in matched)
    assert not any(m["path"].endswith(".md") for m in matched)


def test_case_sensitivity(tmp_path):
    root = _tree(tmp_path)
    sensitive = SearchCorpusTool().execute({"path": str(root), "pattern": "TODO"})
    insensitive = SearchCorpusTool().execute({"path": str(root), "pattern": "todo"})
    assert sensitive["result"]["count"] == 1
    assert insensitive["result"]["count"] > sensitive["result"]["count"]


def test_max_results_truncation(tmp_path):
    root = _tree(tmp_path)
    res = SearchCorpusTool().execute({"path": str(root), "pattern": "e", "max_results": 2})
    assert res["success"]
    assert res["result"]["count"] <= 2
    assert res["result"]["truncated"] is True


def test_missing_path_returns_error(tmp_path):
    res = SearchCorpusTool().execute({"path": str(tmp_path / "nope"), "pattern": "x"})
    assert res["success"] is False
    assert "not found" in res["error"].lower()


def test_invalid_regex_returns_error(tmp_path):
    root = _tree(tmp_path)
    res = SearchCorpusTool().execute({"path": str(root), "pattern": "[unclosed", "regex": True})
    assert res["success"] is False
    assert "regex" in res["error"].lower()


def test_registered_in_production_tools():
    names = register_all()
    assert "search_corpus" in names
