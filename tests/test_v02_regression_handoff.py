"""Regression tests ported from v0.2 hardening suite for v0.4 equivalents."""

from __future__ import annotations

from pathlib import Path

import pytest

from opensymphony.llm.providers import _parse_json_args, _resolve_tls_verify
from opensymphony.tools.path_guard import PathGuardError, WorkspacePathGuard


def test_tls_verification_is_on_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("LLM_INSECURE_SKIP_TLS_VERIFY", raising=False)
    assert _resolve_tls_verify() is True

    monkeypatch.setenv("LLM_INSECURE_SKIP_TLS_VERIFY", "0")
    assert _resolve_tls_verify() is True


def test_tls_verification_opt_out_requires_explicit_one(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_INSECURE_SKIP_TLS_VERIFY", "1")
    assert _resolve_tls_verify() is False


@pytest.mark.parametrize("segment", ["foo", "bar", "baz", "name", "data", "temp"])
def test_tool_call_args_never_silently_corrupt_raw_windows_paths(segment: str) -> None:
    """Invalid single-backslash JSON must fail closed to _raw_invalid_json, never control chars."""
    bs = chr(92)
    raw_path = f"C:{bs}Users{bs}{segment}{bs}file.txt"
    raw_json = '{"path": "' + raw_path + '"}'
    parsed = _parse_json_args(raw_json)
    assert "_raw_invalid_json" in parsed
    assert parsed["_raw_invalid_json"] == raw_json
    assert "path" not in parsed


def test_tool_call_args_preserve_valid_double_backslash_and_json_escapes() -> None:
    bs = chr(92)
    win_json = r'{"path": "C:\\Users\\foo\\bar.txt"}'
    assert _parse_json_args(win_json) == {"path": f"C:{bs}Users{bs}foo{bs}bar.txt"}

    msg_json = r'{"msg": "line1\nline2\ttab", "q": "caf\u00e9"}'
    assert _parse_json_args(msg_json) == {"msg": "line1\nline2\ttab", "q": "café"}


@pytest.mark.parametrize("reserved", ["CON", "PRN", "AUX", "NUL", "COM1.txt", "LPT1.log"])
def test_path_guard_blocks_windows_reserved_device_names(tmp_path: Path, reserved: str) -> None:
    guard = WorkspacePathGuard(tmp_path)
    with pytest.raises(PathGuardError):
        guard.check_path(reserved)
