"""Regression tests for the portability / safety hardening.

Covers:
- external CLI resolution without hardcoded machine-specific paths,
- the output-root default (no Windows-only drive letter),
- the hardened download helper (scheme allow-list, size cap, no partial file),
- TLS certificate verification being on by default.
"""

import os
import ssl
from pathlib import Path

import pytest

from opensymphony.utils import cli_path, http_download
from opensymphony.utils.cli_path import resolve_cli, resolve_dreamina_cli


# ── CLI resolution ────────────────────────────────────────────────────────

def test_explicit_env_var_wins(tmp_path, monkeypatch):
    """DREAMINA_CLI overrides every other lookup."""
    fake = tmp_path / "dreamina.exe"
    fake.write_text("x", encoding="utf-8")
    monkeypatch.setenv("DREAMINA_CLI", str(fake))
    monkeypatch.setattr(cli_path, "_which", lambda _name: "/usr/bin/dreamina")

    assert resolve_dreamina_cli() == str(fake)


def test_path_lookup_used_when_env_absent(tmp_path, monkeypatch):
    """Without the env var, PATH is consulted."""
    monkeypatch.delenv("DREAMINA_CLI", raising=False)
    monkeypatch.setattr(cli_path, "_which", lambda name: "/usr/local/bin/dreamina" if name == "dreamina" else None)

    assert resolve_dreamina_cli() == "/usr/local/bin/dreamina"


def test_home_install_dir_is_the_last_resort(tmp_path, monkeypatch):
    """The default install location under $HOME is probed last."""
    monkeypatch.delenv("DREAMINA_CLI", raising=False)
    monkeypatch.setattr(cli_path, "_which", lambda _name: None)
    home = tmp_path / "home"
    bin_dir = home / ".dreamina_cli" / "bin"
    bin_dir.mkdir(parents=True)
    exe = bin_dir / "dreamina.exe"
    exe.write_text("x", encoding="utf-8")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))

    assert resolve_dreamina_cli() == str(exe)


def test_returns_none_when_cli_is_absent(monkeypatch):
    """No CLI anywhere → None (not a bogus machine-specific path)."""
    monkeypatch.delenv("DREAMINA_CLI", raising=False)
    monkeypatch.setattr(cli_path, "_which", lambda _name: None)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: Path("/nonexistent-home")))

    assert resolve_dreamina_cli() is None


def test_resolve_cli_never_returns_a_hardcoded_path(monkeypatch):
    """The resolver must not fall back to any bundled absolute path."""
    monkeypatch.delenv("DREAMINA_CLI", raising=False)
    monkeypatch.setattr(cli_path, "_which", lambda _name: None)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: Path("/nonexistent-home")))

    result = resolve_dreamina_cli()
    assert result is None or not str(result).startswith(("C:\\", "E:\\", "/Users/"))


# ── Task id used as a path component ──────────────────────────────────────

@pytest.mark.parametrize("evil_id", [
    "../../../etc",
    "..\\..\\windows",
    "/absolute/path",
    "C:/absolute",
    "..",
    "a/b/c",
])
def test_task_id_cannot_escape_the_media_root(evil_id):
    """A task id from a queue file must never become a path outside the root."""
    from opensymphony.apps.factory.content_factory import _safe_path_component

    safe = _safe_path_component(evil_id)

    assert "/" not in safe
    assert "\\" not in safe
    assert safe not in ("", ".", "..")
    assert Path(safe).name == safe


def test_task_id_sanitiser_keeps_ordinary_ids():
    from opensymphony.apps.factory.content_factory import _safe_path_component

    assert _safe_path_component("general_1760000000_1234") == "general_1760000000_1234"


# ── Health reporting ──────────────────────────────────────────────────────
def test_healthcheck_reports_found_cli_without_not_found_hint(monkeypatch, tmp_path):
    """A located CLI must not be reported together with the 'not found' hint."""
    from opensymphony.tools.production import JimengImageTool

    fake = tmp_path / "dreamina.exe"
    fake.write_text("x", encoding="utf-8")
    monkeypatch.setenv("DREAMINA_CLI", str(fake))

    result = JimengImageTool().healthcheck()

    assert result["healthy"] is True
    assert "not found" not in result["details"]
    assert str(fake) in result["details"]


def test_healthcheck_reports_missing_cli_with_hint(monkeypatch, tmp_path):
    """A missing CLI is reported as unhealthy, with the hint on how to fix it."""
    from opensymphony.tools.production import JimengImageTool

    monkeypatch.setenv("DREAMINA_CLI", str(tmp_path / "missing.exe"))

    result = JimengImageTool().healthcheck()

    assert result["healthy"] is False
    assert "not found" in result["details"]
    assert "DREAMINA_CLI" in result["details"]


# ── Output root default ───────────────────────────────────────────────────
def test_output_root_prefers_env(monkeypatch, tmp_path):
    from opensymphony.apps.factory.content_factory import default_output_root

    monkeypatch.setenv("NOVEL_OUTPUT_DIR", str(tmp_path))
    assert default_output_root() == str(tmp_path)


def test_output_root_default_is_platform_neutral(monkeypatch):
    """Without the env var the default must not be a Windows drive letter."""
    from opensymphony.apps.factory.content_factory import default_output_root

    monkeypatch.delenv("NOVEL_OUTPUT_DIR", raising=False)
    root = default_output_root()
    assert root
    if not Path(root).exists():
        assert "E:" not in root


def test_output_root_falls_back_when_legacy_drive_absent(monkeypatch, tmp_path):
    """Without the legacy drive the root is the user's home directory."""
    from opensymphony.apps.factory import content_factory

    monkeypatch.delenv("NOVEL_OUTPUT_DIR", raising=False)
    monkeypatch.setattr(content_factory, "_LEGACY_DRIVE", tmp_path / "no-such-drive")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "home"))

    root = content_factory.default_output_root()

    assert root == str(tmp_path / "home" / "novel_output")
    assert "E:" not in root


def test_output_root_keeps_legacy_location_when_drive_present(monkeypatch, tmp_path):
    """With the legacy drive present the historical location is kept."""
    from opensymphony.apps.factory import content_factory

    monkeypatch.delenv("NOVEL_OUTPUT_DIR", raising=False)
    monkeypatch.setattr(content_factory, "_LEGACY_DRIVE", tmp_path)
    monkeypatch.setattr(content_factory, "_LEGACY_OUTPUT_ROOT", tmp_path / "novel_output")

    root = content_factory.default_output_root()

    assert root == str(tmp_path / "novel_output")


# ── Hardened download ─────────────────────────────────────────────────────

class _FakeResponse:
    def __init__(self, body: bytes, url: str = "https://example.invalid/x.jpg",
                 headers: dict | None = None):
        self._body = body
        self._pos = 0
        self.url = url
        self.headers = headers

    def read(self, n: int) -> bytes:
        chunk = self._body[self._pos:self._pos + n]
        self._pos += len(chunk)
        return chunk

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


@pytest.mark.parametrize("bad_url", [
    "file:///etc/passwd",
    "ftp://example.invalid/x.jpg",
    "C:/Windows/System32/drivers/etc/hosts",
])
def test_download_refuses_non_http_schemes(bad_url, tmp_path):
    """A file:// or ftp:// URL must never be fetched onto disk."""
    dest = tmp_path / "out.jpg"
    with pytest.raises(ValueError):
        http_download.download_to(bad_url, dest)
    assert not dest.exists()


def test_download_writes_body(tmp_path, monkeypatch):
    monkeypatch.setattr(http_download, "_open",
                        lambda req, timeout=None: _FakeResponse(b"PNGDATA"))
    dest = tmp_path / "nested" / "out.jpg"

    http_download.download_to("https://example.invalid/x.jpg", dest)

    assert dest.read_bytes() == b"PNGDATA"
    assert not (tmp_path / "nested" / "out.jpg.part").exists()


def test_download_enforces_size_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(http_download, "_open",
                        lambda req, timeout=None: _FakeResponse(b"x" * 4096))
    dest = tmp_path / "big.jpg"

    with pytest.raises(ValueError):
        http_download.download_to("https://example.invalid/x.jpg", dest, max_bytes=1024)

    assert not dest.exists()
    assert not dest.with_name(dest.name + ".part").exists()


def test_download_refuses_redirect_to_non_http(tmp_path, monkeypatch):
    """A redirect that leaves http(s) is rejected."""
    monkeypatch.setattr(http_download, "_open",
                        lambda req, timeout=None: _FakeResponse(b"data", url="file:///etc/passwd"))
    dest = tmp_path / "out.jpg"

    with pytest.raises(ValueError):
        http_download.download_to("https://example.invalid/x.jpg", dest)
    assert not dest.exists()


def test_download_does_not_follow_a_planted_symlink(tmp_path, monkeypatch):
    """A symlink planted at the destination must not redirect the write."""
    monkeypatch.setattr(http_download, "_open",
                        lambda req, timeout=None: _FakeResponse(b"PAYLOAD"))
    secret = tmp_path / "secret.txt"
    secret.write_text("original", encoding="utf-8")

    dest = tmp_path / "img.jpg"
    try:
        dest.symlink_to(secret)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not supported here")

    http_download.download_to("https://example.invalid/x.jpg", dest)

    assert secret.read_text(encoding="utf-8") == "original"


def test_download_leaves_no_temporary_files_behind(tmp_path, monkeypatch):
    monkeypatch.setattr(http_download, "_open",
                        lambda req, timeout=None: _FakeResponse(b"DATA"))
    dest = tmp_path / "out.jpg"

    http_download.download_to("https://example.invalid/x.jpg", dest)

    leftovers = [p.name for p in tmp_path.iterdir() if p.name != "out.jpg"]
    assert leftovers == []


# ── TLS verification ──────────────────────────────────────────────────────

def test_tls_verification_is_on_by_default(monkeypatch):
    """Provider calls must verify certificates unless explicitly opted out."""
    from opensymphony.llm.router import _ssl_ctx

    monkeypatch.delenv("LLM_INSECURE_SKIP_TLS_VERIFY", raising=False)
    ctx = _ssl_ctx()

    assert ctx.check_hostname is True
    assert ctx.verify_mode == ssl.CERT_REQUIRED


def test_tls_verification_can_be_disabled_explicitly(monkeypatch):
    """The escape hatch exists for TLS-intercepting networks, but only on request."""
    from opensymphony.llm.router import _ssl_ctx

    monkeypatch.setenv("LLM_INSECURE_SKIP_TLS_VERIFY", "1")
    ctx = _ssl_ctx()

    assert ctx.check_hostname is False
    assert ctx.verify_mode == ssl.CERT_NONE


def _mask_docstrings(text: str) -> str:
    """Blank out docstrings so documentation examples are not flagged."""
    import ast

    try:
        tree = ast.parse(text)
    except SyntaxError:
        return text
    lines = text.splitlines(keepends=True)
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            if (body and isinstance(body[0], ast.Expr)
                    and isinstance(body[0].value, ast.Constant)
                    and isinstance(body[0].value.value, str)):
                start, end = body[0].lineno - 1, body[0].end_lineno
                lines[start:end] = ["\n"] * (end - start)
    return "".join(lines)


def _find_hardcoded_paths(text: str) -> list[str]:
    """Scan Python source text for author-home paths.

    Both source spellings must match: raw strings/comments carry single
    backslashes, ordinary string literals carry doubled ones — so the text
    is normalised (``\\\\`` → ``\\``) before matching. Docstrings are masked
    first: a path quoted in an explanatory example is not a hardcoded path.
    """
    needles = ("C:\\Users\\", "/Users/", "/home/runner")
    normalised = _mask_docstrings(text).replace(chr(92) * 2, chr(92))
    return [n for n in needles if n in normalised]


def test_path_scanner_catches_double_backslash_literals():
    """The scanner must see a path written as an ordinary (doubled-backslash)
    string literal, not only raw strings — a blind spot found by review."""
    source = 'HARDCODED = "C:' + chr(92) * 2 + 'Users' + chr(92) * 2 + 'Administrator' + chr(92) * 2 + 'dreamina.exe"'
    assert _find_hardcoded_paths(source) == ["C:\\Users\\"]


def test_path_scanner_flags_raw_strings_and_posix_homes():
    assert _find_hardcoded_paths('P = r"C:\\Users\\admin"') == ["C:\\Users\\"]
    assert _find_hardcoded_paths("p = '/Users/alice/x'") == ["/Users/"]


def test_path_scanner_passes_on_clean_code():
    assert _find_hardcoded_paths('p = Path.home() / "novel_output"') == []


def test_path_scanner_masks_docstring_examples():
    """A path quoted inside a docstring is documentation, not a hardcoded path."""
    BS = chr(92)
    source = (
        'def f():\n'
        '    r"""Example: the path C:' + BS + 'Users' + BS + 'foo is illustrative."""\n'
        '    return Path.home()\n'
    )
    assert _find_hardcoded_paths(source) == []
    # the same path as real code is still flagged (ordinary literal spelling)
    code = (
        'def f():\n'
        '    return Path("C:' + BS + BS + 'Users' + BS + BS + 'foo")\n'
    )
    assert _find_hardcoded_paths(code) == ["C:\\Users\\"]


def test_no_hardcoded_username_paths_in_package():
    """The package must not carry an author's home directory."""
    import opensymphony

    pkg_root = Path(opensymphony.__file__).parent
    offenders = []
    for path in pkg_root.rglob("*.py"):
        text = path.read_text(encoding="utf-8", errors="replace")
        for needle in _find_hardcoded_paths(text):
            offenders.append(f"{path.relative_to(pkg_root)}: {needle}")
    assert offenders == []


# ── Regressions from the independent security review ──────────────────────

def test_download_rejects_truncated_body(tmp_path, monkeypatch):
    """A body shorter than Content-Length is not accepted as complete."""
    monkeypatch.setattr(
        http_download, "_open",
        lambda req, timeout=None: _FakeResponse(b"short", headers={"Content-Length": "100"}))
    dest = tmp_path / "trunc.jpg"

    with pytest.raises(ValueError):
        http_download.download_to("https://example.invalid/x.jpg", dest)

    assert not dest.exists()


def test_redirect_handler_refuses_non_http_target_before_following():
    """A redirect to ftp:// is rejected inside the handler (before any connection)."""
    handler = http_download._SchemeCheckingRedirectHandler()

    with pytest.raises(ValueError):
        handler.redirect_request(None, None, 302, "Found", {}, "ftp://example.invalid/x")


def test_download_uses_the_scheme_checking_opener(monkeypatch):
    """The module-level opener must carry the scheme-checking redirect handler."""
    assert any(isinstance(h, http_download._SchemeCheckingRedirectHandler)
               for h in http_download._OPENER.handlers)


def test_character_card_does_not_use_urlretrieve():
    """character_card must go through the hardened helper, not urlretrieve."""
    import inspect

    import opensymphony.tools.character_card as cc

    assert "urlretrieve" not in inspect.getsource(cc)
    assert "download_to" in inspect.getsource(cc)


@pytest.mark.parametrize("evil_scene", ["../../../evil", "a/b", r"..\..\x", ".."])
def test_scene_id_cannot_escape_the_task_dir(evil_scene, tmp_path, monkeypatch):
    """generate_image must keep the file it writes inside the media root."""
    import json as _json
    import subprocess as _subprocess
    import unittest.mock as _mock

    from opensymphony.apps.factory import content_factory as cf

    captured = {}

    def fake_download(url, dest, **kw):
        captured["dest"] = Path(dest)
        captured["resolved"] = Path(dest).resolve()

    fake_cli = tmp_path / "dreamina.exe"
    fake_cli.write_text("x", encoding="utf-8")
    monkeypatch.setattr(cf, "resolve_dreamina_cli", lambda: str(fake_cli))
    monkeypatch.setattr(cf, "download_to", fake_download)

    class FakeRes:
        stdout = _json.dumps({"result_json": {"images": [{"image_url": "https://example.invalid/x.jpg"}]}})
        stderr = ""
        returncode = 0

    media_root = tmp_path / "media"
    mg = cf.MediaGenerator(media_root=str(media_root))
    with _mock.patch.object(_subprocess, "run", lambda *a, **k: FakeRes()):
        mg.generate_image("hello", task_id="goodtask", scene_id=evil_scene)

    assert "resolved" in captured, "download was not reached"
    assert media_root.resolve() in captured["resolved"].parents
    assert captured["resolved"].parent.name == "goodtask"
    safe = cf._safe_path_component(evil_scene, fallback="01")
    assert "/" not in safe and "\\" not in safe
    assert safe not in ("", ".", "..")
    assert Path(safe).name == safe


@pytest.mark.parametrize("reserved", ["CON", "NUL", "com1", "AUX", "LPT9", "con.txt"])
def test_windows_reserved_device_names_are_prefixed(reserved):
    from opensymphony.apps.factory.content_factory import _safe_path_component

    safe = _safe_path_component(reserved)

    assert safe != reserved
    assert safe.startswith("_")


def test_windows_batch_cli_is_refused(tmp_path, monkeypatch):
    if os.name != "nt":
        pytest.skip("Windows-only behaviour")
    bat = tmp_path / "dreamina.bat"
    bat.write_text("@echo off\n", encoding="utf-8")
    monkeypatch.setenv("DREAMINA_CLI", str(bat))

    assert resolve_dreamina_cli() is None


def test_windows_path_lookup_ignores_current_directory(tmp_path, monkeypatch):
    if os.name != "nt":
        pytest.skip("Windows-only behaviour")
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    (cwd / "dreamina.exe").write_text("x", encoding="utf-8")
    monkeypatch.delenv("DREAMINA_CLI", raising=False)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "nohome"))
    monkeypatch.setenv("PATH", str(cwd))
    old = os.getcwd()
    os.chdir(cwd)
    try:
        assert resolve_dreamina_cli() is None
    finally:
        os.chdir(old)


def test_cli_directory_does_not_pass_the_call_site_guard(tmp_path, monkeypatch):
    from opensymphony.tools.production import JimengImageTool

    d = tmp_path / "somedir"
    d.mkdir()
    monkeypatch.setenv("DREAMINA_CLI", str(d))

    assert JimengImageTool().healthcheck()["healthy"] is False


# ── Tool-call parser: valid escapes that decode into path-hostile chars ───

class _BS:
    """chr(92) shorthand for building single-backslash inputs."""
    def __truediv__(self, other):
        return str(self) + other
    def __str__(self):
        return chr(92)


def _tool_call_path(raw: str) -> str:
    return 'TOOL_CALL: {"name": "file_read", "params": {"path": "' + raw + '"}}'


@pytest.mark.parametrize("segment", ["new", "temp", "notes", "records", "tabbed"])
def test_parser_keeps_paths_whose_only_escapes_are_valid_ones(segment):
    """E:\new → \n is a VALID escape: strict parse succeeds but yields a
    newline inside the path. The literal reading must win for Windows paths."""
    from opensymphony.agents.agent import Agent

    BS = chr(92)
    raw = "E:" + BS + segment + BS + "report.txt"
    got = Agent._parse_tool_call(_tool_call_path(raw))["params"]["path"]
    assert got == raw, f"path corrupted: {got!r}"


def test_parser_keeps_unc_path_with_valid_escapes():
    from opensymphony.agents.agent import Agent

    BS = chr(92)
    raw = BS + BS + "server" + BS + "share" + BS + "new" + BS + "file.txt"
    got = Agent._parse_tool_call(_tool_call_path(raw))["params"]["path"]
    assert got == raw


def test_parser_preserves_real_newlines_in_plain_messages():
    """A message (not a path) keeps its genuine \n / \t escapes — PR #7
    semantics must survive the path fix."""
    from opensymphony.agents.agent import Agent

    BS = chr(92)
    text = 'TOOL_CALL: {"name": "echo", "params": {"msg": "line1' + BS + 'nline2' + BS + 'ttab"}}'
    got = Agent._parse_tool_call(text)["params"]["msg"]
    assert got == "line1\nline2\ttab"
