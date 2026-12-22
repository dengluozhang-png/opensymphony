"""Tool Workshop — agents can create, test, and register tools at runtime.

Security model (defense in depth):
1. Static AST analysis at draft creation and activation time:
   - Strict import allowlist (safe pure-data stdlib modules only; no os/sys/
     subprocess/socket/pathlib/io/importlib/operator/pickle/ctypes/etc.).
   - Blocked dangerous builtins and gadget names (eval, exec, compile,
     __import__, open, getattr, setattr, delattr, globals, locals, vars,
     dir, input, attrgetter, methodcaller, Formatter, ...).
   - Blocked private/dunder attribute access (``_foo``, ``__class__``, ...)
     and dangerous module/attr names (``os``, ``sys``, ``modules``,
     ``environ``, ``format``, ``format_map``, ...) to close stdlib gadget
     escapes such as ``uuid.os`` or ``random._os``.
   - Structural check via AST for top-level ``def run(...)`` and ``def test(...)``.
2. Isolated subprocess execution for both ``test_draft()`` and activated ``run()``:
   - Launched with ``python -I`` (isolated mode) and a stripped environment
     so API keys and tokens never leak into tool code.
   - Restricted runtime builtins with an allowlisted ``__import__`` hook.
   - JSON-only stdin/stdout transport (no pickle), output size cap, and
     configurable timeout.
3. Path safety:
   - ``draft_id`` is sanitized via ``safe_path_component`` and checked with
     ``is_within`` before reading or writing workshop JSON files.

Note: This sandbox protects against accidental and common LLM-authored
escapes and prevents secret leakage via env stripping. It is not a
kernel-level OS container / seccomp boundary for fully adversarial code.
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..utils.pathsafe import is_within, safe_path_component

DEFAULT_TIMEOUT_SECONDS = 5.0
MAX_OUTPUT_BYTES = 1_048_576  # 1 MiB

# Strict allowlist of pure/safe stdlib modules that workshop tools may import.
# Note: ``operator`` is deliberately excluded (attrgetter/methodcaller bypass).
ALLOWED_IMPORTS = frozenset({
    "base64",
    "bisect",
    "calendar",
    "cmath",
    "collections",
    "copy",
    "csv",
    "dataclasses",
    "datetime",
    "decimal",
    "difflib",
    "enum",
    "fractions",
    "functools",
    "hashlib",
    "heapq",
    "hmac",
    "itertools",
    "json",
    "math",
    "random",
    "re",
    "statistics",
    "string",
    "textwrap",
    "time",
    "typing",
    "unicodedata",
    "uuid",
})

# Builtin / gadget calls that are never allowed in generated tools.
BLOCKED_CALLS = frozenset({
    "Formatter",
    "__import__",
    "attrgetter",
    "breakpoint",
    "compile",
    "delattr",
    "dir",
    "eval",
    "exec",
    "getattr",
    "globals",
    "input",
    "locals",
    "memoryview",
    "methodcaller",
    "open",
    "setattr",
    "vars",
})

# Dunder names forbidden anywhere in tool code.
BLOCKED_DUNDER_NAMES = frozenset({
    "__builtins__",
    "__code__",
    "__dict__",
    "__file__",
    "__globals__",
    "__import__",
    "__loader__",
    "__package__",
    "__spec__",
    "__subclasses__",
})

# Attribute names blocked anywhere (closes stdlib module gadget chains like
# ``uuid.os``, ``calendar.sys.modules``, ``string.Formatter``, etc.).
BLOCKED_ATTR_NAMES = frozenset({
    "Formatter",
    "attrgetter",
    "builtins",
    "ctypes",
    "environ",
    "http",
    "importlib",
    "io",
    "methodcaller",
    "modules",
    "os",
    "pathlib",
    "pickle",
    "popen",
    "requests",
    "shutil",
    "socket",
    "subprocess",
    "sys",
    "system",
    "urllib",
})

# Defense-in-depth blocklist for dangerous method names on objects.
BLOCKED_ATTR_CALLS = frozenset({
    "chmod",
    "chown",
    "format",
    "format_map",
    "popen",
    "remove",
    "rename",
    "replace",
    "rmdir",
    "rmtree",
    "system",
    "unlink",
    "write_bytes",
    "write_text",
})

# Keep backward-compatible symbol name for any callers inspecting it.
BLOCKED_PATTERNS = [
    r"\bos\.system\b",
    r"\bsubprocess\b",
    r"\beval\s*\(",
    r"\bexec\s*\(",
    r"\b__import__\b",
    r"\bopen\s*\(",
    r"\brm\s+-rf",
    r"\bshutil\.rmtree\b",
    r"\bsocket\b",
    r"\burllib\b",
    r"\brequests\b",
]

# Minimal isolated runner executed via ``sys.executable -I -c``.
_SUBPROCESS_RUNNER = r"""
import builtins as _builtins
import json as _json
import sys as _sys

_ALLOWED = frozenset(_json.loads(_sys.argv[1]))
_SAFE_BUILTIN_NAMES = (
    "abs", "all", "any", "bool", "bytes", "callable", "chr", "complex",
    "dict", "divmod", "enumerate", "filter", "float", "frozenset", "hash",
    "hex", "id", "int", "isinstance", "issubclass", "iter", "len", "list",
    "map", "max", "min", "next", "oct", "ord", "pow", "range", "repr",
    "reversed", "round", "set", "slice", "sorted", "str", "sum", "tuple",
    "zip",
    "ArithmeticError", "AssertionError", "AttributeError", "Exception",
    "IndexError", "KeyError", "LookupError", "NameError", "RuntimeError",
    "StopIteration", "TypeError", "ValueError", "ZeroDivisionError",
)

def _safe_import(name, globals=None, locals=None, fromlist=(), level=0):
    if level != 0:
        raise ImportError("Relative imports are not allowed in tool sandbox")
    top = name.split(".", 1)[0]
    if top not in _ALLOWED:
        raise ImportError(f"Blocked pattern: import {name}")
    return _builtins.__import__(name, globals, locals, fromlist, level)

_safe_builtins = {k: getattr(_builtins, k) for k in _SAFE_BUILTIN_NAMES if hasattr(_builtins, k)}
_safe_builtins["__import__"] = _safe_import

try:
    _req = _json.loads(_sys.stdin.read())
    _code = _req["code"]
    _func_name = _req["func"]
    _kwargs = _req.get("kwargs") or {}
    _ns = {"__builtins__": _safe_builtins, "__name__": "__workshop_tool__"}
    exec(compile(_code, "<workshop_tool>", "exec"), _ns, _ns)
    if _func_name not in _ns or not callable(_ns[_func_name]):
        _sys.stdout.write(_json.dumps({"ok": False, "error": f"No callable '{_func_name}()' found"}))
        _sys.exit(0)
    _res = _ns[_func_name](**_kwargs)
    _sys.stdout.write(_json.dumps({"ok": True, "result": _res}, ensure_ascii=False))
except Exception as _exc:
    _sys.stdout.write(_json.dumps({"ok": False, "error": f"{type(_exc).__name__}: {_exc}"}, ensure_ascii=False))
"""


@dataclass
class DraftTool:
    """A tool generated by an agent."""
    id: str = ""
    name: str = ""
    description: str = ""
    code: str = ""
    author_agent_id: str = ""
    status: str = "draft"  # draft → tested → active | failed
    test_result: dict[str, Any] = field(default_factory=dict)
    created_at: float = 0.0
    activated_at: float = 0.0

    def __post_init__(self):
        if not self.id:
            self.id = uuid.uuid4().hex[:12]
        if not self.created_at:
            self.created_at = time.time()


def analyze_tool_ast(code: str) -> dict[str, Any]:
    """Statically analyze tool source code with Python's AST module."""
    if not isinstance(code, str) or not code.strip():
        return {"safe": False, "error": "Blocked pattern: empty tool code"}

    try:
        tree = ast.parse(code, filename="<tool>")
    except SyntaxError as exc:
        return {"safe": False, "error": f"SyntaxError: {exc}"}

    for node in ast.walk(tree):
        # 1. Strict import allowlist (reject relative imports and dangerous imported names)
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                if top not in ALLOWED_IMPORTS:
                    return {"safe": False, "error": f"Blocked pattern: import {alias.name}"}
        elif isinstance(node, ast.ImportFrom):
            if node.level and node.level > 0:
                return {"safe": False, "error": "Blocked pattern: relative import"}
            module = node.module or ""
            top = module.split(".", 1)[0]
            if not top or top not in ALLOWED_IMPORTS:
                return {"safe": False, "error": f"Blocked pattern: from {module or '.'} import"}
            for alias in node.names:
                if alias.name.startswith("_") or alias.name in BLOCKED_ATTR_NAMES:
                    return {"safe": False, "error": f"Blocked pattern: import {alias.name} from {module}"}

        # 2. Block dangerous builtin/gadget calls
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in BLOCKED_CALLS:
                return {"safe": False, "error": f"Blocked pattern: call to {node.func.id}()"}
            if isinstance(node.func, ast.Name) and node.func.id == "type" and len(node.args) >= 3:
                return {"safe": False, "error": "Blocked pattern: dynamic class creation via type()"}
            if isinstance(node.func, ast.Attribute) and node.func.attr in BLOCKED_ATTR_CALLS:
                return {"safe": False, "error": f"Blocked pattern: call to .{node.func.attr}()"}

        # 3. Block private/dunder and dangerous attribute access (blocks stdlib gadgets too)
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("_"):
                return {"safe": False, "error": f"Blocked pattern: private attribute {node.attr}"}
            if node.attr in BLOCKED_ATTR_NAMES:
                return {"safe": False, "error": f"Blocked pattern: attribute {node.attr}"}

        # 4. Block dangerous dunder names
        elif isinstance(node, ast.Name):
            if node.id in BLOCKED_DUNDER_NAMES:
                return {"safe": False, "error": f"Blocked pattern: name {node.id}"}

    return {"safe": True}


def check_tool_structure(code: str) -> dict[str, Any]:
    """Verify via AST that top-level ``run()`` and ``test()`` functions exist."""
    try:
        tree = ast.parse(code, filename="<tool>")
    except SyntaxError as exc:
        return {"ok": False, "error": f"SyntaxError: {exc}"}

    top_level_funcs = {
        node.name
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
    }
    missing = [f"def {fn}(" for fn in ("run", "test") if fn not in top_level_funcs]
    if missing:
        return {"ok": False, "error": f"Missing: {', '.join(missing)}"}
    return {"ok": True}


def _minimal_env() -> dict[str, str]:
    """Return a minimal subprocess environment with no secrets/API keys."""
    env: dict[str, str] = {}
    for key in ("SystemRoot", "WINDIR", "TEMP", "TMP", "PATHEXT"):
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    env["PYTHONUTF8"] = "1"
    return env


def _run_in_subprocess(
    code: str,
    func_name: str,
    kwargs: dict[str, Any] | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    cwd: Path | None = None,
    max_output_bytes: int = MAX_OUTPUT_BYTES,
) -> dict[str, Any]:
    """Execute a tool function in an isolated Python subprocess with timeout."""
    allowed_json = json.dumps(sorted(ALLOWED_IMPORTS))
    try:
        payload = json.dumps({"code": code, "func": func_name, "kwargs": kwargs or {}})
    except TypeError as exc:
        return {"ok": False, "error": f"Invalid arguments (not JSON-serializable): {exc}"}

    try:
        proc = subprocess.run(
            [sys.executable, "-I", "-c", _SUBPROCESS_RUNNER, allowed_json],
            input=payload.encode("utf-8"),
            capture_output=True,
            timeout=timeout,
            cwd=str(cwd) if cwd else None,
            env=_minimal_env(),
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"Execution timed out after {timeout}s"}
    except OSError as exc:
        return {"ok": False, "error": f"Subprocess failed to start: {exc}"}

    if len(proc.stdout) > max_output_bytes:
        return {"ok": False, "error": f"Tool output exceeded {max_output_bytes} bytes limit"}

    stdout_text = proc.stdout.decode("utf-8", errors="replace").strip()
    if not stdout_text:
        stderr_preview = proc.stderr.decode("utf-8", errors="replace").strip()[:300]
        return {
            "ok": False,
            "error": stderr_preview or f"Tool exited with code {proc.returncode} and no output",
        }

    try:
        parsed = json.loads(stdout_text)
    except json.JSONDecodeError:
        return {"ok": False, "error": f"Tool returned invalid JSON: {stdout_text[:200]}"}

    if not isinstance(parsed, dict):
        return {"ok": False, "error": "Tool runner returned non-object response"}
    return parsed


class ToolWorkshop:
    """Agent-driven tool creation with AST analysis and subprocess sandboxing."""

    def __init__(
        self,
        workshop_dir: Path | str = "data/tool_workshop",
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_output_bytes: int = MAX_OUTPUT_BYTES,
    ):
        self.workshop_dir = Path(workshop_dir)
        self.drafts_dir = self.workshop_dir / "drafts"
        self.active_dir = self.workshop_dir / "active"
        self.failed_dir = self.workshop_dir / "failed"
        self.sandbox_dir = self.workshop_dir / "sandbox"
        self.audit_log = self.workshop_dir / "audit_log.jsonl"
        self.timeout_seconds = timeout_seconds
        self.max_output_bytes = max_output_bytes

        for d in [self.drafts_dir, self.active_dir, self.failed_dir, self.sandbox_dir]:
            d.mkdir(parents=True, exist_ok=True)

    def create_draft(self, name: str, code: str, author_agent_id: str, description: str = "") -> DraftTool:
        """Create a tool draft after AST safety, syntax, and structure checks."""
        draft = DraftTool(
            name=name,
            code=code,
            author_agent_id=author_agent_id,
            description=description,
        )

        # Syntax check first so syntax errors report clearly
        syntax_result = self._syntax_check(code)
        if not syntax_result["ok"]:
            draft.status = "failed"
            draft.test_result = syntax_result
            self._save(draft, self.failed_dir)
            self._audit("syntax_failed", draft)
            return draft

        # AST safety check (strict import allowlist + blocked calls/dunders)
        safety_result = self._safety_check(code)
        if not safety_result["safe"]:
            draft.status = "failed"
            draft.test_result = safety_result
            self._save(draft, self.failed_dir)
            self._audit("safety_failed", draft)
            return draft

        # AST structure check
        struct_result = self._structure_check(code)
        if not struct_result["ok"]:
            draft.status = "failed"
            draft.test_result = struct_result
            self._save(draft, self.failed_dir)
            self._audit("structure_failed", draft)
            return draft

        self._save(draft, self.drafts_dir)
        self._audit("draft_created", draft)
        return draft

    def test_draft(self, draft_id: str) -> DraftTool | None:
        """Run the tool's self-test inside an isolated subprocess with timeout."""
        draft = self._load(draft_id, self.drafts_dir)
        if not draft:
            return None

        # Re-verify AST before execution (defense in depth against disk tampering)
        safety_result = self._safety_check(draft.code)
        if not safety_result["safe"]:
            draft.status = "failed"
            draft.test_result = {"passed": False, **safety_result}
            self._save(draft, self.failed_dir)
            self._audit("safety_failed", draft)
            return draft

        runner_result = _run_in_subprocess(
            draft.code,
            "test",
            timeout=self.timeout_seconds,
            cwd=self.sandbox_dir,
            max_output_bytes=self.max_output_bytes,
        )
        if not runner_result.get("ok"):
            draft.status = "failed"
            draft.test_result = {"passed": False, "error": runner_result.get("error", "Unknown error")}
            self._save(draft, self.failed_dir)
            self._audit("test_exception", draft)
            return draft

        result = runner_result.get("result")
        if isinstance(result, dict) and result.get("passed"):
            draft.status = "tested"
            draft.activated_at = time.time()
            draft.test_result = result
            self._save(draft, self.active_dir)  # auto-promote tested → active
            self._audit("test_passed", draft)
        else:
            draft.status = "failed"
            draft.test_result = result if isinstance(result, dict) else {"passed": False, "error": str(result)}
            self._save(draft, self.failed_dir)
            self._audit("test_failed", draft)

        return draft

    def activate(self, draft_id: str) -> dict[str, Any] | None:
        """Return a sandboxed subprocess wrapper for an active tool's run() function."""
        draft = self._load(draft_id, self.active_dir)
        if not draft:
            return None

        safety_result = self._safety_check(draft.code)
        if not safety_result["safe"]:
            return {"error": safety_result["error"]}

        code = draft.code
        timeout = self.timeout_seconds
        sandbox_dir = self.sandbox_dir
        max_output_bytes = self.max_output_bytes

        def _sandboxed_run(**kwargs: Any) -> Any:
            # Re-verify AST on every invocation? No, already verified at activate();
            # subprocess runtime enforces restricted builtins + import allowlist too.
            outcome = _run_in_subprocess(
                code,
                "run",
                kwargs=kwargs,
                timeout=timeout,
                cwd=sandbox_dir,
                max_output_bytes=max_output_bytes,
            )
            if not outcome.get("ok"):
                raise RuntimeError(outcome.get("error", "Workshop tool execution failed"))
            return outcome.get("result")

        return {
            "run": _sandboxed_run,
            "meta": {
                "name": draft.name,
                "id": draft.id,
                "description": draft.description,
            },
        }

    def get_active_tool(self, name_or_id: str) -> DraftTool | None:
        """Find an active tool by ID first, then newest activated match by exact name."""
        direct = self._load(name_or_id, self.active_dir)
        if direct:
            return direct
        matches: list[DraftTool] = []
        for f in sorted(self.active_dir.glob("*.json")):
            draft = self._load(f.stem, self.active_dir)
            if draft and draft.name == name_or_id:
                matches.append(draft)
        if not matches:
            return None
        return max(matches, key=lambda d: (d.activated_at, d.created_at))

    def get_active_tool_schemas(self) -> list[dict[str, Any]]:
        """Return deduplicated OpenAI function-calling schemas for active workshop tools."""
        latest_by_name: dict[str, DraftTool] = {}
        for f in sorted(self.active_dir.glob("*.json")):
            draft = self._load(f.stem, self.active_dir)
            if not draft:
                continue
            prev = latest_by_name.get(draft.name)
            if prev is None or (draft.activated_at, draft.created_at) >= (prev.activated_at, prev.created_at):
                latest_by_name[draft.name] = draft
        schemas: list[dict[str, Any]] = []
        for draft in latest_by_name.values():
            schemas.append({
                "type": "function",
                "function": {
                    "name": draft.name,
                    "description": draft.description or f"Workshop tool {draft.name}",
                    "parameters": {
                        "type": "object",
                        "properties": {},
                        "additionalProperties": True,
                    },
                },
            })
        return schemas

    def run_active_tool(self, name_or_id: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Execute an active workshop tool by name or ID inside the subprocess sandbox."""
        draft = self.get_active_tool(name_or_id)
        if not draft:
            return {"ok": False, "error": f"Active workshop tool not found: {name_or_id}"}
        safety_result = self._safety_check(draft.code)
        if not safety_result["safe"]:
            self._audit("safety_failed", draft)
            return {"ok": False, "error": safety_result["error"]}
        outcome = _run_in_subprocess(
            draft.code,
            "run",
            kwargs=params or {},
            timeout=self.timeout_seconds,
            cwd=self.sandbox_dir,
            max_output_bytes=self.max_output_bytes,
        )
        self._audit("tool_executed" if outcome.get("ok") else "tool_failed", draft)
        return outcome

    def list_tools(self, status: str | None = None) -> list[dict]:
        tools = []
        for d in [self.drafts_dir, self.active_dir, self.failed_dir]:
            for f in d.glob("*.json"):
                draft = self._load(f.stem, d)
                if draft and (status is None or draft.status == status):
                    tools.append({
                        "id": draft.id, "name": draft.name, "status": draft.status,
                        "author": draft.author_agent_id, "description": draft.description,
                    })
        return tools

    def _safety_check(self, code: str) -> dict[str, Any]:
        return analyze_tool_ast(code)

    def _syntax_check(self, code: str) -> dict[str, Any]:
        try:
            compile(code, "<tool>", "exec")
            return {"ok": True}
        except SyntaxError as e:
            return {"ok": False, "error": f"SyntaxError: {e}"}

    def _structure_check(self, code: str) -> dict[str, Any]:
        return check_tool_structure(code)

    def _safe_tool_path(self, draft_id: str, directory: Path) -> Path | None:
        safe_id = safe_path_component(draft_id, fallback="")
        if not safe_id or safe_id != draft_id:
            return None
        path = directory / f"{safe_id}.json"
        if not is_within(path, directory):
            return None
        return path

    def _save(self, draft: DraftTool, directory: Path) -> None:
        path = self._safe_tool_path(draft.id, directory)
        if path is None:
            raise ValueError(f"Invalid draft_id: {draft.id!r}")
        path.write_text(json.dumps({
            "id": draft.id, "name": draft.name, "description": draft.description,
            "code": draft.code, "author_agent_id": draft.author_agent_id,
            "status": draft.status, "test_result": draft.test_result,
            "created_at": draft.created_at, "activated_at": draft.activated_at,
        }, ensure_ascii=False, indent=2), encoding="utf-8")

    def _load(self, draft_id: str, directory: Path) -> DraftTool | None:
        path = self._safe_tool_path(draft_id, directory)
        if path is None or not path.exists():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        return DraftTool(**{k: v for k, v in data.items() if k in DraftTool.__dataclass_fields__})

    def _audit(self, event: str, draft: DraftTool) -> None:
        entry = {"ts": time.time(), "event": event, "tool_id": draft.id, "tool_name": draft.name,
                 "author": draft.author_agent_id}
        with open(self.audit_log, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
