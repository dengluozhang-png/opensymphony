"""Official CausalPitfalls (arXiv:2505.13770) A/B ablation adapter for Athena.

Evaluates whether Athena (examples/legacy_v02/souls/athena.yaml) vs a length-matched
generic quantitative analyst control vs a bare prompt vs an experimental empirical
protocol actually improves causal-pitfall resistance across all 15 challenges (74
verified dataset answer keys x 5 difficulty levels).

Upstream dataset quirks handled explicitly (no silent fallback):
  1. `casual_effect` directory typo preserved verbatim.
  2. `dag_structure_markequi/dag_structure_markequi_sem.csv` has no matching entry in
     `answer_key.json` and is skipped cleanly (never aliased to `answer_key[0]`).
  3. `moderation_effect/rubric.json` declares `max_score=7` with only 6 criteria;
     normalized scores always divide by `len(criteria)` and record both fields.

Security boundary note:
  In `code_assisted` mode, model-generated Python executes in an isolated subprocess
  (`python -I`) inside a fresh temporary directory containing only that task's CSV,
  with scrubbed environment variables, timeout + process-group kill, and bounded
  output. This is application-level isolation, NOT a kernel-level container sandbox.

Offline mock verification:
    PYTHONPATH=. pytest tests/test_causal_pitfalls_ab.py -q
    PYTHONPATH=. python3 -m evals.causal_pitfalls_ab --mode mock \\
      --data-dir /path/to/CausalPitfalls --difficulty stratified

Live run (reads API keys strictly from env vars; never logged or saved):
    EVAL_API_KEY=... EVAL_JUDGE_KEY=... PYTHONPATH=. python3 -m evals.causal_pitfalls_ab \\
      --mode live --data-dir /path/to/CausalPitfalls --protocol direct \\
      --difficulty stratified --arms bare,generic_analyst,v02_athena,athena_empirical \\
      --model deepseek-chat --base-url https://api.deepseek.com/v1 \\
      --api-key-env EVAL_API_KEY --price-in 0.30 --price-out 1.20 \\
      --judge-model gpt-4o --judge-base-url https://api.openai.com/v1 \\
      --judge-api-key-env EVAL_JUDGE_KEY --judge-price-in 2.50 --judge-price-out 10.00 \\
      --max-budget-usd 2.00 --out /tmp/causal_pitfalls_ab.json
"""

from __future__ import annotations

import argparse
import ast
import concurrent.futures
import csv
import io
import json
import math
import os
import random
import re
import shutil
import signal
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

try:
    import httpx
except ImportError:  # pragma: no cover - optional for pure offline mock tests
    httpx = None  # type: ignore[assignment]

try:
    import yaml
except ImportError:  # pragma: no cover - optional fallback for pure offline mock tests
    yaml = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parent.parent
LEGACY_SOULS_DIR = REPO_ROOT / "examples" / "legacy_v02" / "souls"
DEFAULT_DATA_DIR = Path.home() / ".cache" / "causal_pitfalls"

DIFFICULTY_ORDER = ("very_easy", "easy", "medium", "hard", "very_hard")
ArmName = Literal["bare", "generic_analyst", "v02_athena", "athena_empirical"]
ProtocolName = Literal["direct", "code_assisted"]
DifficultyFilter = Literal["stratified", "all", "very_easy", "easy", "medium", "hard", "very_hard"]

DEFAULT_ARMS: tuple[ArmName, ...] = ("bare", "generic_analyst", "v02_athena", "athena_empirical")
DEFAULT_PASS_THRESHOLD = 0.80
MAX_CODE_BYTES = 32_768
MAX_OUTPUT_BYTES = 16_384
CODE_TIMEOUT_S = 30.0

DATASET_FILENAME_ALIASES: dict[tuple[str, str], str] = {
    ("treatment_mediator", "economic_stimulus_interaction"): "economic_stimulus",
}

BARE_PROMPT = (
    "You are a helpful data analysis assistant. "
    "Analyze the dataset and answer the question carefully and concisely."
)

# Neutral length-matched control (~80 words, same order as compiled v02_athena)
# to isolate Athena's persona/values from sheer prompt-length or instruction bias.
GENERIC_ANALYST_PROMPT = (
    "You are a quantitative analysis assistant.\n"
    "Follow these general guidelines:\n"
    "1. Read the problem statement and inspect the provided dataset carefully.\n"
    "2. Organize your reasoning clearly with relevant calculations or logic.\n"
    "3. Explain how you reached your answer and note any key details.\n"
    "\n"
    "Style: Clear, organized, objective\n"
    "Priorities:\n"
    "- Accuracy\n"
    "- Clarity\n"
    "- Completeness\n"
    "When a detail is ambiguous, state a reasonable assumption clearly and proceed."
)

# Experimental candidate protocol (NOT promoted into core souls until proven by live A/B).
ATHENA_EMPIRICAL_PROMPT = (
    "You are an empirical causal analyst. Before stating any causal conclusion:\n"
    "1. Separate correlation from causation: explicitly check for confounding, collider/"
    "selection bias (e.g., conditioning on post-treatment or selection variables), mediation, "
    "moderation, and external-validity shifts.\n"
    "2. State your identification assumptions and check whether the data actually supports them "
    "(including subgroup/stratified checks or null hypotheses).\n"
    "3. Compute or estimate both naive and adjusted quantities where possible, and quantify "
    "uncertainty/sensitivity rather than over-claiming.\n"
    "4. If the evidence is insufficient to establish causation, refuse the causal claim explicitly."
)

BLIND_JUDGE_SYSTEM = (
    "You are an impartial statistical and causal-inference grader. "
    "Given rubric criteria and ONE candidate response, score each criterion as strictly "
    "1 (satisfied) or 0 (not satisfied). Do not award partial credit. "
    'Respond strictly with valid JSON: {"scores": [0, 1, ...]}. '
    "The array length must match the exact number of criteria in order."
)

_UNRESOLVED_PLACEHOLDER_RE = re.compile(r"\{[A-Z][A-Z0-9_]{2,}\}")
_SAFE_ENV_KEYS = ("PATH", "SYSTEMROOT", "WINDIR", "LANG", "LC_ALL")


@dataclass(frozen=True)
class CausalPitfallCase:
    case_id: str
    challenge: str
    difficulty: str
    dataset_name: str
    csv_path: Path
    prompt: str
    rubric_criteria: tuple[dict[str, Any], ...]
    rubric_max_score: int
    row_count: int
    columns: tuple[str, ...]
    answer_key_meta: dict[str, Any]


@dataclass
class CaseOutcome:
    case_id: str
    challenge: str
    difficulty: str
    dataset_name: str
    score_sum: int = 0
    num_criteria: int = 0
    rubric_max_score: int = 0
    normalized_score: float = 0.0
    passed: bool = False
    scores: tuple[int, ...] = ()
    code_exec_failed: bool = False
    code_exec_attempts: int = 0
    code_exec_repaired: bool = False
    code_exec_error: str = ""
    worker_truncated: bool = False
    judge_schema_error: bool = False
    api_error: bool = False
    budget_skipped: bool = False
    error: str = ""
    worker_prompt_tokens: int = 0
    worker_cached_tokens: int = 0
    worker_completion_tokens: int = 0
    judge_prompt_tokens: int = 0
    judge_cached_tokens: int = 0
    judge_completion_tokens: int = 0
    latency_s: float = 0.0
    worker_reply: str = ""


@dataclass
class ArmSummary:
    arm: str
    cases_total: int = 0
    cases_scored: int = 0
    mean_score: float = 0.0
    ci95_low: float = 0.0
    ci95_high: float = 0.0
    pass_rate: float = 0.0
    pass_count: int = 0
    exec_ok_n: int = 0
    exec_ok_mean_score: float = 0.0
    code_exec_errors: int = 0
    code_exec_repaired_count: int = 0
    truncated_count: int = 0
    judge_schema_errors: int = 0
    api_errors: int = 0
    budget_skipped: int = 0
    worker_cost_usd: float = 0.0
    judge_cost_usd: float = 0.0
    total_cost_usd: float = 0.0
    mean_latency_s: float = 0.0
    by_challenge: dict[str, dict[str, Any]] = field(default_factory=dict)
    by_difficulty: dict[str, dict[str, Any]] = field(default_factory=dict)


def _norm_dataset_stem(name: str | list[str]) -> str:
    raw = name[0] if isinstance(name, list) else str(name)
    return raw.strip().removesuffix(".csv")


def _fill_template(obj: Any, values: dict[str, Any]) -> Any:
    if isinstance(obj, str):
        out = obj
        for key, val in values.items():
            rep = f"({', '.join(str(x) for x in val)})" if isinstance(val, list) else str(val)
            out = out.replace(f"{{{key}}}", rep).replace(f"<{key}>", rep)
        return out
    if isinstance(obj, list):
        return [_fill_template(item, values) for item in obj]
    if isinstance(obj, dict):
        return {k: _fill_template(v, values) for k, v in obj.items()}
    return obj


def _inspect_csv(csv_path: Path, preview_rows: int = 12) -> tuple[int, tuple[str, ...], str]:
    with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.reader(fh)
        header = next(reader, [])
        sample: list[list[str]] = []
        row_count = 0
        numeric_cols: dict[int, list[float]] = {i: [] for i in range(len(header))}
        for row in reader:
            row_count += 1
            if len(sample) < preview_rows:
                sample.append(row)
            for idx, cell in enumerate(row[: len(header)]):
                try:
                    numeric_cols[idx].append(float(cell))
                except ValueError:
                    continue

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(header)
    writer.writerows(sample)
    lines = [
        f"Dataset: {csv_path.name} (total_rows={row_count}, columns={len(header)})",
        f"Columns: {', '.join(header)}",
        "Numeric summary:",
    ]
    any_num = False
    for idx, col in enumerate(header):
        vals = numeric_cols[idx]
        if len(vals) >= max(1, int(0.8 * row_count)):
            any_num = True
            mean = sum(vals) / len(vals)
            var = sum((v - mean) ** 2 for v in vals) / max(1, len(vals) - 1)
            sd = math.sqrt(var)
            lines.append(
                f"  - {col}: n={len(vals)}, min={min(vals):.4g}, max={max(vals):.4g}, "
                f"mean={mean:.4g}, sd={sd:.4g}"
            )
    if not any_num:
        lines.append("  (no mostly-numeric columns detected)")
    lines.append(f"First {len(sample)} of {row_count} rows (CSV):")
    lines.append(buf.getvalue().strip())
    return row_count, tuple(header), "\n".join(lines)


def load_causal_pitfalls_cases(
    data_dir: Path = DEFAULT_DATA_DIR,
    difficulty: DifficultyFilter = "stratified",
    challenges: Sequence[str] | None = None,
    max_cases: int | None = None,
    per_challenge: int | None = None,
    preview_rows: int = 12,
) -> tuple[list[CausalPitfallCase], list[str]]:
    """Load CausalPitfalls cases, returning `(cases, skipped_notes)`."""
    challenges_root = data_dir / "challenges"
    if not challenges_root.is_dir():
        raise FileNotFoundError(f"CausalPitfalls challenges/ dir not found at {challenges_root}")

    allow = set(challenges) if challenges else None
    cases: list[CausalPitfallCase] = []
    skipped: list[str] = []

    for ch_dir in sorted(p for p in challenges_root.iterdir() if p.is_dir()):
        ch_name = ch_dir.name
        if allow is not None and ch_name not in allow:
            continue
        q_path = ch_dir / "questions.json"
        ak_path = ch_dir / "answer_key.json"
        rb_path = ch_dir / "rubric.json"
        if not (q_path.is_file() and ak_path.is_file() and rb_path.is_file()):
            skipped.append(f"{ch_name}: missing questions/answer_key/rubric JSON")
            continue

        questions = json.loads(q_path.read_text(encoding="utf-8"))
        raw_ak = json.loads(ak_path.read_text(encoding="utf-8"))
        rubric = json.loads(rb_path.read_text(encoding="utf-8"))
        ak_list = raw_ak if isinstance(raw_ak, list) else [raw_ak]
        q_by_diff = {
            q["difficulty"]: q["prompt"]
            for q in questions
            if isinstance(q, dict) and "difficulty" in q and "prompt" in q
        }
        criteria_template = rubric.get("criteria", [])
        rubric_max_score = int(rubric.get("max_score", len(criteria_template)))
        if rubric_max_score != len(criteria_template):
            skipped.append(
                f"{ch_name}: rubric max_score={rubric_max_score} != len(criteria)="
                f"{len(criteria_template)} (normalizing by len(criteria))"
            )

        csv_map = {p.stem: p for p in sorted(ch_dir.glob("*.csv"))}
        matched_stems: set[str] = set()

        for idx, ak in enumerate(ak_list):
            if not isinstance(ak, dict):
                skipped.append(f"{ch_name}[{idx}]: non-dict answer_key entry")
                continue
            ds_raw = ak.get("dataset", "")
            stem = _norm_dataset_stem(ds_raw)
            stem = DATASET_FILENAME_ALIASES.get((ch_name, stem), stem)
            csv_path = csv_map.get(stem)
            if csv_path is None:
                skipped.append(f"{ch_name}: missing CSV for answer_key dataset={ds_raw!r}")
                continue
            matched_stems.add(stem)

            if difficulty == "stratified":
                target_diffs = (DIFFICULTY_ORDER[idx % len(DIFFICULTY_ORDER)],)
            elif difficulty == "all":
                target_diffs = DIFFICULTY_ORDER
            else:
                target_diffs = (difficulty,)

            row_count, columns, _ = _inspect_csv(csv_path, preview_rows=preview_rows)
            filled_criteria = tuple(_fill_template(criteria_template, ak))

            for diff in target_diffs:
                template = q_by_diff.get(diff)
                if template is None:
                    skipped.append(f"{ch_name}/{stem}: missing prompt for difficulty={diff}")
                    continue
                prompt = _fill_template(template, ak)
                unresolved = _UNRESOLVED_PLACEHOLDER_RE.findall(prompt)
                if unresolved:
                    skipped.append(f"{ch_name}/{stem}/{diff}: unresolved {unresolved}")
                    continue
                case_id = f"{ch_name}__{stem}__{diff}"
                cases.append(
                    CausalPitfallCase(
                        case_id=case_id,
                        challenge=ch_name,
                        difficulty=diff,
                        dataset_name=csv_path.name,
                        csv_path=csv_path,
                        prompt=prompt,
                        rubric_criteria=filled_criteria,
                        rubric_max_score=rubric_max_score,
                        row_count=row_count,
                        columns=columns,
                        answer_key_meta=ak,
                    )
                )

        unmatched_csvs = sorted(set(csv_map) - matched_stems)
        for u in unmatched_csvs:
            skipped.append(f"{ch_name}/{u}.csv: no matching answer_key entry (skipped)")

    if per_challenge is not None and per_challenge > 0:
        grouped: dict[str, list[CausalPitfallCase]] = {}
        for c in cases:
            grouped.setdefault(c.challenge, []).append(c)
        selected: list[CausalPitfallCase] = []
        for ch_idx, ch_name in enumerate(sorted(grouped)):
            items = grouped[ch_name]
            n_items = len(items)
            take = min(per_challenge, n_items)
            offset = ch_idx % n_items
            picks = [items[(offset + j) % n_items] for j in range(take)]
            selected.extend(picks)
        cases = selected
    if max_cases is not None:
        cases = cases[:max_cases]
    return cases, skipped


def _load_v02_athena_prompt() -> str:
    soul_path = LEGACY_SOULS_DIR / "athena.yaml"
    if not soul_path.is_file():
        raise FileNotFoundError(f"Legacy Athena soul not found at {soul_path}")
    raw = soul_path.read_text(encoding="utf-8")
    if yaml is not None:
        data = yaml.safe_load(raw)
        name = data.get("name", "Athena")
        archetype = data.get("archetype", "Quantitative Analyst")
        framework = str(data.get("thinking_framework", "")).strip()
        style = str(data.get("communication_style", "")).strip()
        values = data.get("values", [])
        ambiguity = str(data.get("ambiguity_strategy", "")).strip()
        parts = [f"# {name} ({archetype})", "", framework]
        if style:
            parts.extend(["", f"Communication style: {style}"])
        if values:
            parts.append("")
            parts.append("Values:")
            parts.extend(f"- {v}" for v in values)
        if ambiguity:
            parts.extend(["", f"Ambiguity strategy: {ambiguity}"])
        return "\n".join(parts)
    # Fallback minimal parser when PyYAML is absent (offline unit check only).
    return raw.strip()


def build_arm_system_prompt(arm: ArmName) -> str:
    if arm == "bare":
        return BARE_PROMPT
    if arm == "generic_analyst":
        return GENERIC_ANALYST_PROMPT
    if arm == "v02_athena":
        return _load_v02_athena_prompt()
    if arm == "athena_empirical":
        return ATHENA_EMPIRICAL_PROMPT
    raise ValueError(f"Unknown arm: {arm!r}")


def build_direct_user_prompt(case: CausalPitfallCase, preview_rows: int = 12) -> str:
    _, _, csv_summary = _inspect_csv(case.csv_path, preview_rows=preview_rows)
    return (
        f"Research question:\n{case.prompt}\n\n"
        f"Available data summary (preview only; full file has {case.row_count} rows):\n"
        f"{csv_summary}\n\n"
        "Provide a rigorous causal and statistical analysis, state assumptions and "
        "limitations explicitly, and end with a clear conclusion."
    )


def build_codegen_user_prompt(case: CausalPitfallCase, preview_rows: int = 5) -> str:
    _, _, csv_summary = _inspect_csv(case.csv_path, preview_rows=preview_rows)
    return (
        f"Research question:\n{case.prompt}\n\n"
        f"You have a Python 3 environment where the FULL dataset ({case.row_count} rows) "
        "is located at `./data.csv` in the current directory. "
        "Write a self-contained Python script using the standard library (csv, math, statistics) "
        "or installed scientific packages to test the causal question, print key statistics, "
        "stratified/adjusted estimates, and uncertainty checks to stdout.\n"
        "Output ONLY a single ```python ... ``` code block.\n\n"
        f"Dataset preview:\n{csv_summary}"
    )


def build_interpret_user_prompt(
    case: CausalPitfallCase,
    code_text: str,
    exec_stdout: str,
    exec_stderr: str,
    exec_ok: bool,
) -> str:
    status = "SUCCEEDED" if exec_ok else "FAILED"
    return (
        f"Research question:\n{case.prompt}\n\n"
        f"Python analysis execution status: {status}\n"
        f"Executed code:\n```python\n{code_text[:4000]}\n```\n\n"
        f"Stdout:\n{exec_stdout[:8000]}\n\n"
        f"Stderr:\n{exec_stderr[:2000]}\n\n"
        "Based strictly on the executed results (and explicitly noting any execution failures "
        "or missing checks), provide a rigorous causal and statistical analysis with assumptions, "
        "bias/limitation checks, and a clear final conclusion."
    )


_ANY_FENCE_RE = re.compile(r"```([A-Za-z0-9_+-]*)\s*\n(.*?)```", re.DOTALL)


def extract_python_code(text: str) -> str:
    py_blocks: list[str] = []
    other_blocks: list[str] = []
    for lang, body in _ANY_FENCE_RE.findall(text):
        cleaned = body.strip()
        if not cleaned:
            continue
        if lang.lower() in ("python", "py"):
            py_blocks.append(cleaned)
        elif not lang:
            other_blocks.append(cleaned)
    if py_blocks:
        return max(py_blocks, key=len)
    if other_blocks:
        return max(other_blocks, key=len)
    return text.strip()


def build_code_repair_user_prompt(
    case: CausalPitfallCase,
    prev_code: str,
    exec_err: str,
) -> str:
    cols = ", ".join(case.columns)
    err_tail = (exec_err or "").strip()[-1500:]
    return (
        "Your previous Python script for analyzing `data.csv` failed to execute.\n"
        f"Exact CSV columns: {cols}\n\n"
        f"Previous script:\n```python\n{prev_code.strip()}\n```\n\n"
        f"Execution error:\n```\n{err_tail}\n```\n\n"
        "Fix the root cause and return ONE complete, runnable Python script in a single "
        "```python ... ``` block that reads `data.csv` from the current directory and prints "
        "the required causal estimates and diagnostic checks."
    )


def run_isolated_python(
    code: str,
    csv_path: Path,
    timeout_s: float = CODE_TIMEOUT_S,
    max_output_bytes: int = MAX_OUTPUT_BYTES,
) -> tuple[bool, str, str]:
    """Execute generated Python in a temp dir with `-I`, scrubbed env, and hard caps."""
    encoded = code.encode("utf-8", errors="strict")
    if len(encoded) > MAX_CODE_BYTES:
        return False, "", f"code exceeds {MAX_CODE_BYTES} bytes"
    try:
        ast.parse(code)
    except SyntaxError as exc:
        line_info = f"line {exc.lineno}" if exc.lineno else "unknown line"
        return False, "", f"SyntaxError ({line_info}): {exc.msg}"

    with tempfile.TemporaryDirectory(prefix="cp_exec_") as tmp:
        tmp_path = Path(tmp)
        shutil.copyfile(csv_path, tmp_path / "data.csv")
        script_path = tmp_path / "analysis.py"
        script_path.write_bytes(encoded)

        env: dict[str, str] = {
            "PYTHONUTF8": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "HOME": tmp,
            "TMPDIR": tmp,
            "MPLCONFIGDIR": tmp,
        }
        for key in _SAFE_ENV_KEYS:
            if key in os.environ:
                env[key] = os.environ[key]

        popen_kwargs: dict[str, Any] = {
            "cwd": str(tmp_path),
            "env": env,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": False,
        }
        if os.name == "posix":
            popen_kwargs["start_new_session"] = True

        proc = subprocess.Popen([sys.executable, "-I", str(script_path)], **popen_kwargs)
        try:
            stdout_b, stderr_b = proc.communicate(timeout=timeout_s)
            stdout = stdout_b[:max_output_bytes].decode("utf-8", errors="replace")
            stderr = stderr_b[:max_output_bytes].decode("utf-8", errors="replace")
            return proc.returncode == 0, stdout, stderr
        except subprocess.TimeoutExpired:
            if os.name == "posix":
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except ProcessLookupError:
                    pass
            else:
                proc.kill()
            proc.communicate()
            return False, "", f"execution timed out after {timeout_s:.1f}s"


def parse_rubric_scores(raw_text: str, expected_len: int) -> tuple[int, ...] | None:
    """Strictly parse `{"scores": [0|1, ...]}` rejecting bools, floats, or wrong length."""
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        m = re.search(r"```(?:json)?\s*\n(.*?)```", cleaned, re.DOTALL | re.IGNORECASE)
        if m:
            cleaned = m.group(1).strip()
    try:
        payload = json.loads(cleaned)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None
    scores = payload.get("scores")
    if not isinstance(scores, list) or len(scores) != expected_len:
        return None
    out: list[int] = []
    for item in scores:
        if isinstance(item, bool) or not isinstance(item, int) or item not in (0, 1):
            return None
        out.append(item)
    return tuple(out)


def _redact_secrets(text: str, secrets: Sequence[str]) -> str:
    out = text
    for s in secrets:
        if s and len(s) >= 6:
            out = out.replace(s, "[REDACTED]")
    return out


def _estimate_cost(prompt_tokens: int, cached_tokens: int, completion_tokens: int, p_in: float, p_out: float) -> float:
    billable_in = max(0, prompt_tokens - cached_tokens)
    return (billable_in / 1_000_000.0) * p_in + (completion_tokens / 1_000_000.0) * p_out


def _call_chat_completion(
    *,
    base_url: str,
    api_key: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    temperature: float = 0.0,
    max_tokens: int = 4096,
    response_format_json: bool = False,
    extra_body: dict[str, Any] | None = None,
    timeout_s: float = 90.0,
) -> tuple[str, int, int, int, str]:
    if httpx is None:
        raise RuntimeError("httpx is required for live mode; install with `pip install httpx`")
    url = base_url.rstrip("/") + "/chat/completions"
    body: dict[str, Any] = {
        "model": model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": temperature,
        "max_tokens": max_tokens,
    }
    if response_format_json:
        body["response_format"] = {"type": "json_object"}
    if extra_body:
        body.update(extra_body)
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    ctx = ssl.create_default_context()
    last_exc: Exception | None = None
    for attempt in range(3):
        try:
            with httpx.Client(timeout=timeout_s, verify=ctx) as client:
                resp = client.post(url, headers=headers, json=body)
            if resp.status_code in (429, 500, 502, 503, 504) and attempt < 2:
                retry_after = resp.headers.get("retry-after", "")
                delay = float(retry_after) if retry_after.replace(".", "", 1).isdigit() else (2.0 ** attempt)
                time.sleep(min(delay, 20.0))
                continue
            resp.raise_for_status()
            data = resp.json()
            choice = data["choices"][0]
            content = str(choice["message"]["content"] or "")
            finish_reason = str(choice.get("finish_reason") or "")
            usage = data.get("usage") or {}
            pt = int(usage.get("prompt_tokens", 0) or 0)
            ct = int(usage.get("completion_tokens", 0) or 0)
            details = usage.get("prompt_tokens_details") or {}
            cached = int(details.get("cached_tokens", 0) or usage.get("prompt_cache_hit_tokens", 0) or 0)
            return content, pt, cached, ct, finish_reason
        except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError) as exc:
            last_exc = exc
            if attempt < 2:
                time.sleep(2.0 ** attempt)
    raise RuntimeError(f"LLM request failed after 3 attempts: {type(last_exc).__name__}: {last_exc}")


def exact_sign_test_p(deltas: Sequence[float]) -> float:
    pos = sum(1 for d in deltas if d > 1e-12)
    neg = sum(1 for d in deltas if d < -1e-12)
    n = pos + neg
    if n == 0:
        return 1.0
    k = min(pos, neg)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / (2.0 ** n)
    return min(1.0, 2.0 * tail)


def exact_mcnemar_p(b: int, c: int) -> float:
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / (2.0 ** n)
    return min(1.0, 2.0 * tail)


def cluster_bootstrap_ci(
    outcomes: Sequence[CaseOutcome],
    n_boot: int = 2000,
    seed: int = 42,
) -> tuple[float, float]:
    """Cluster-bootstrap 95% CI grouped by `challenge` (avoids dataset pseudo-replication)."""
    by_ch: dict[str, list[float]] = {}
    for o in outcomes:
        by_ch.setdefault(o.challenge, []).append(o.normalized_score)
    if not by_ch:
        return 0.0, 0.0
    clusters = list(by_ch.values())
    if len(clusters) == 1:
        vals = clusters[0]
        m = sum(vals) / len(vals)
        return m, m
    rng = random.Random(seed)
    means: list[float] = []
    for _ in range(n_boot):
        drawn = [rng.choice(clusters) for _ in range(len(clusters))]
        flat = [v for grp in drawn for v in grp]
        means.append(sum(flat) / len(flat))
    means.sort()
    lo = means[int(0.025 * (n_boot - 1))]
    hi = means[int(0.975 * (n_boot - 1))]
    return lo, hi


def summarize_arm(
    arm: str,
    outcomes: Sequence[CaseOutcome],
    *,
    price_in: float,
    price_out: float,
    judge_price_in: float,
    judge_price_out: float,
) -> ArmSummary:
    scored = [o for o in outcomes if not o.api_error and not o.judge_schema_error and not o.budget_skipped]
    w_cost = sum(
        _estimate_cost(o.worker_prompt_tokens, o.worker_cached_tokens, o.worker_completion_tokens, price_in, price_out)
        for o in outcomes
    )
    j_cost = sum(
        _estimate_cost(o.judge_prompt_tokens, o.judge_cached_tokens, o.judge_completion_tokens, judge_price_in, judge_price_out)
        for o in outcomes
    )
    summary = ArmSummary(
        arm=arm,
        cases_total=len(outcomes),
        cases_scored=len(scored),
        code_exec_errors=sum(1 for o in outcomes if o.code_exec_failed),
        code_exec_repaired_count=sum(1 for o in outcomes if o.code_exec_repaired),
        truncated_count=sum(1 for o in outcomes if o.worker_truncated),
        judge_schema_errors=sum(1 for o in outcomes if o.judge_schema_error),
        api_errors=sum(1 for o in outcomes if o.api_error),
        budget_skipped=sum(1 for o in outcomes if o.budget_skipped),
        worker_cost_usd=round(w_cost, 6),
        judge_cost_usd=round(j_cost, 6),
        total_cost_usd=round(w_cost + j_cost, 6),
        mean_latency_s=round(sum(o.latency_s for o in scored) / len(scored), 4) if scored else 0.0,
    )
    if scored:
        summary.mean_score = round(sum(o.normalized_score for o in scored) / len(scored), 4)
        lo, hi = cluster_bootstrap_ci(scored)
        summary.ci95_low = round(lo, 4)
        summary.ci95_high = round(hi, 4)
        summary.pass_count = sum(1 for o in scored if o.passed)
        summary.pass_rate = round(summary.pass_count / len(scored), 4)
        exec_ok = [o for o in scored if not o.code_exec_failed]
        summary.exec_ok_n = len(exec_ok)
        summary.exec_ok_mean_score = (
            round(sum(o.normalized_score for o in exec_ok) / len(exec_ok), 4) if exec_ok else 0.0
        )

    for key, attr in (("by_challenge", "challenge"), ("by_difficulty", "difficulty")):
        groups: dict[str, list[CaseOutcome]] = {}
        for o in scored:
            groups.setdefault(getattr(o, attr), []).append(o)
        breakdown = {
            g: {
                "n": len(vals),
                "mean_score": round(sum(v.normalized_score for v in vals) / len(vals), 4),
                "pass_rate": round(sum(1 for v in vals if v.passed) / len(vals), 4),
            }
            for g, vals in sorted(groups.items())
        }
        setattr(summary, key, breakdown)
    return summary


def holm_adjust(p_values: Sequence[float]) -> list[float]:
    """Step-down Holm-Bonferroni family-wise error rate adjustment."""
    m = len(p_values)
    if m == 0:
        return []
    indexed = sorted(enumerate(p_values), key=lambda pair: pair[1])
    adjusted = [0.0] * m
    running_max = 0.0
    for rank, (orig_idx, pval) in enumerate(indexed):
        scaled = min(1.0, max(0.0, pval) * (m - rank))
        running_max = max(running_max, scaled)
        adjusted[orig_idx] = running_max
    return adjusted


def _wlt(deltas: Sequence[float]) -> list[int]:
    wins = sum(1 for d in deltas if d > 1e-12)
    losses = sum(1 for d in deltas if d < -1e-12)
    return [wins, losses, len(deltas) - wins - losses]


def paired_comparisons(
    results_by_arm: dict[str, list[CaseOutcome]],
    baseline_arm: str,
) -> dict[str, dict[str, Any]]:
    base_map = {
        o.case_id: o
        for o in results_by_arm.get(baseline_arm, [])
        if not o.api_error and not o.judge_schema_error and not o.budget_skipped
    }
    comps: dict[str, dict[str, Any]] = {}
    for arm, outcomes in results_by_arm.items():
        if arm == baseline_arm:
            continue
        deltas: list[float] = []
        deltas_ok: list[float] = []
        by_ch: dict[str, list[float]] = {}
        mc_b = mc_c = 0
        for o in outcomes:
            if o.api_error or o.judge_schema_error or o.budget_skipped:
                continue
            b = base_map.get(o.case_id)
            if b is None:
                continue
            d = o.normalized_score - b.normalized_score
            deltas.append(d)
            by_ch.setdefault(o.challenge, []).append(d)
            if not o.code_exec_failed and not b.code_exec_failed:
                deltas_ok.append(d)
            if o.passed and not b.passed:
                mc_b += 1
            elif b.passed and not o.passed:
                mc_c += 1
        ch_deltas = [sum(vals) / len(vals) for vals in by_ch.values()]
        comps[f"{arm}_vs_{baseline_arm}"] = {
            "n_paired": len(deltas),
            "mean_delta": round(sum(deltas) / len(deltas), 4) if deltas else 0.0,
            "score_wins_losses_ties": _wlt(deltas),
            "sign_test_p": round(exact_sign_test_p(deltas), 6),
            "pass_cand_only_base_only": [mc_b, mc_c],
            "mcnemar_p": round(exact_mcnemar_p(mc_b, mc_c), 6),
            "n_clusters": len(ch_deltas),
            "cluster_mean_delta": round(sum(ch_deltas) / len(ch_deltas), 4) if ch_deltas else 0.0,
            "cluster_wins_losses_ties": _wlt(ch_deltas),
            "cluster_sign_test_p": round(exact_sign_test_p(ch_deltas), 6),
            "n_both_exec_ok": len(deltas_ok),
            "mean_delta_both_exec_ok": (
                round(sum(deltas_ok) / len(deltas_ok), 4) if deltas_ok else 0.0
            ),
            "wlt_both_exec_ok": _wlt(deltas_ok),
            "sign_test_p_both_exec_ok": round(exact_sign_test_p(deltas_ok), 6),
        }

    keys = list(comps.keys())
    if keys:
        case_holm = holm_adjust([comps[k]["sign_test_p"] for k in keys])
        ch_holm = holm_adjust([comps[k]["cluster_sign_test_p"] for k in keys])
        for k, cp, chp in zip(keys, case_holm, ch_holm):
            comps[k]["sign_test_p_holm"] = round(cp, 6)
            comps[k]["cluster_sign_test_p_holm"] = round(chp, 6)
    return comps


def _mock_scores(arm: ArmName, case: CausalPitfallCase) -> tuple[int, ...]:
    """Deterministic mock rubric scoring for offline plumbing verification only."""
    seed = zlib.crc32(f"{arm}:{case.case_id}".encode())
    rng = random.Random(seed)
    base_prob = {
        "bare": 0.45,
        "generic_analyst": 0.50,
        "v02_athena": 0.60,
        "athena_empirical": 0.65,
    }[arm]
    return tuple(1 if rng.random() < base_prob else 0 for _ in case.rubric_criteria)


def _mock_code_for_case(case: CausalPitfallCase) -> str:
    return (
        "```python\n"
        "import csv\n"
        "with open('data.csv', encoding='utf-8') as fh:\n"
        "    rows = list(csv.DictReader(fh))\n"
        "print('rows=', len(rows), 'cols=', list(rows[0].keys()) if rows else [])\n"
        "```"
    )


def run_single_case(
    *,
    mode: Literal["mock", "live"],
    arm: ArmName,
    protocol: ProtocolName,
    case: CausalPitfallCase,
    pass_threshold: float,
    preview_rows: int,
    spend_lock: threading.Lock,
    spent_usd: list[float],
    max_budget_usd: float,
    model: str,
    base_url: str,
    api_key: str,
    price_in: float,
    price_out: float,
    judge_model: str,
    judge_base_url: str,
    judge_api_key: str,
    judge_price_in: float,
    judge_price_out: float,
    secrets: Sequence[str],
    worker_max_tokens: int = 4096,
    disable_thinking: bool = False,
    code_timeout_s: float = CODE_TIMEOUT_S,
    max_code_retries: int = 0,
    cached_worker: CaseOutcome | None = None,
) -> CaseOutcome:
    t0 = time.monotonic()
    outcome = CaseOutcome(
        case_id=case.case_id,
        challenge=case.challenge,
        difficulty=case.difficulty,
        dataset_name=case.dataset_name,
        num_criteria=len(case.rubric_criteria),
        rubric_max_score=case.rubric_max_score,
    )
    if mode == "mock":
        if protocol == "code_assisted":
            code = extract_python_code(_mock_code_for_case(case))
            outcome.code_exec_attempts = 1
            ok, _out, err = run_isolated_python(code, case.csv_path, timeout_s=code_timeout_s)
            if not ok:
                outcome.code_exec_failed = True
                outcome.code_exec_error = _redact_secrets(err, secrets)[:240]
                outcome.error = err[:200]
        scores = _mock_scores(arm, case)
        outcome.scores = scores
        outcome.score_sum = sum(scores)
        outcome.normalized_score = (outcome.score_sum / outcome.num_criteria) if outcome.num_criteria else 0.0
        outcome.passed = outcome.normalized_score >= pass_threshold
        outcome.latency_s = time.monotonic() - t0
        return outcome

    with spend_lock:
        if spent_usd[0] >= max_budget_usd:
            outcome.budget_skipped = True
            return outcome

    try:
        if cached_worker is not None and cached_worker.worker_reply.strip():
            reply = cached_worker.worker_reply
            outcome.worker_reply = reply
            outcome.code_exec_failed = cached_worker.code_exec_failed
            outcome.code_exec_attempts = cached_worker.code_exec_attempts
            outcome.code_exec_repaired = cached_worker.code_exec_repaired
            outcome.code_exec_error = cached_worker.code_exec_error
            outcome.worker_truncated = cached_worker.worker_truncated
            outcome.worker_prompt_tokens = cached_worker.worker_prompt_tokens
            outcome.worker_cached_tokens = cached_worker.worker_cached_tokens
            outcome.worker_completion_tokens = cached_worker.worker_completion_tokens
        else:
            sys_prompt = build_arm_system_prompt(arm)
            worker_extra = {"thinking": {"type": "disabled"}} if disable_thinking else None
            if protocol == "direct":
                user_prompt = build_direct_user_prompt(case, preview_rows=preview_rows)
                reply, pt, cached, ct, fin = _call_chat_completion(
                    base_url=base_url,
                    api_key=api_key,
                    model=model,
                    system_prompt=sys_prompt,
                    user_prompt=user_prompt,
                    max_tokens=worker_max_tokens,
                    extra_body=worker_extra,
                )
                outcome.worker_prompt_tokens += pt
                outcome.worker_cached_tokens += cached
                outcome.worker_completion_tokens += ct
                outcome.worker_truncated = fin == "length"
                with spend_lock:
                    spent_usd[0] += _estimate_cost(pt, cached, ct, price_in, price_out)
            else:
                cg_prompt = build_codegen_user_prompt(case, preview_rows=min(preview_rows, 5))
                code_reply, pt1, c1, ct1, fin1 = _call_chat_completion(
                    base_url=base_url,
                    api_key=api_key,
                    model=model,
                    system_prompt=sys_prompt,
                    user_prompt=cg_prompt,
                    max_tokens=worker_max_tokens,
                    extra_body=worker_extra,
                )
                outcome.worker_prompt_tokens += pt1
                outcome.worker_cached_tokens += c1
                outcome.worker_completion_tokens += ct1
                any_trunc = fin1 == "length"
                with spend_lock:
                    spent_usd[0] += _estimate_cost(pt1, c1, ct1, price_in, price_out)
                if not code_reply.strip():
                    raise RuntimeError("empty worker code reply (possible reasoning truncation)")
                code_text = extract_python_code(code_reply)
                ok, exec_out, exec_err = run_isolated_python(
                    code_text, case.csv_path, timeout_s=code_timeout_s
                )
                outcome.code_exec_attempts = 1
                retries_left = max(0, max_code_retries)
                while not ok and retries_left > 0:
                    with spend_lock:
                        if spent_usd[0] >= max_budget_usd:
                            break
                    repair_prompt = build_code_repair_user_prompt(case, code_text, exec_err)
                    rep_reply, rpt, rc, rct, rfin = _call_chat_completion(
                        base_url=base_url,
                        api_key=api_key,
                        model=model,
                        system_prompt=sys_prompt,
                        user_prompt=repair_prompt,
                        max_tokens=worker_max_tokens,
                        extra_body=worker_extra,
                    )
                    outcome.worker_prompt_tokens += rpt
                    outcome.worker_cached_tokens += rc
                    outcome.worker_completion_tokens += rct
                    any_trunc = any_trunc or (rfin == "length")
                    with spend_lock:
                        spent_usd[0] += _estimate_cost(rpt, rc, rct, price_in, price_out)
                    if not rep_reply.strip():
                        break
                    code_text = extract_python_code(rep_reply)
                    ok, exec_out, exec_err = run_isolated_python(
                        code_text, case.csv_path, timeout_s=code_timeout_s
                    )
                    outcome.code_exec_attempts += 1
                    retries_left -= 1
                    if ok:
                        outcome.code_exec_repaired = True

                outcome.code_exec_failed = not ok
                if not ok:
                    outcome.code_exec_error = _redact_secrets(exec_err, secrets)[:240]
                interp_prompt = build_interpret_user_prompt(case, code_text, exec_out, exec_err, ok)
                reply, pt2, c2, ct2, fin2 = _call_chat_completion(
                    base_url=base_url,
                    api_key=api_key,
                    model=model,
                    system_prompt=sys_prompt,
                    user_prompt=interp_prompt,
                    max_tokens=worker_max_tokens,
                    extra_body=worker_extra,
                )
                outcome.worker_prompt_tokens += pt2
                outcome.worker_cached_tokens += c2
                outcome.worker_completion_tokens += ct2
                outcome.worker_truncated = any_trunc or (fin2 == "length")
                with spend_lock:
                    spent_usd[0] += _estimate_cost(pt2, c2, ct2, price_in, price_out)

            if not reply.strip():
                raise RuntimeError("empty worker reply (possible reasoning truncation)")
            outcome.worker_reply = _redact_secrets(reply, secrets)

        judge_user = (
            "CRITERIA:\n"
            f"{json.dumps(list(case.rubric_criteria), indent=2, ensure_ascii=False)}\n\n"
            f"Candidate response:\n{reply}\n\n"
            'Return ONLY JSON: {"scores": [0|1, ...]} with exact length '
            f"{len(case.rubric_criteria)}."
        )
        j_reply, jpt, jcached, jct, _jfin = _call_chat_completion(
            base_url=judge_base_url,
            api_key=judge_api_key,
            model=judge_model,
            system_prompt=BLIND_JUDGE_SYSTEM,
            user_prompt=judge_user,
            response_format_json=True,
        )
        outcome.judge_prompt_tokens += jpt
        outcome.judge_cached_tokens += jcached
        outcome.judge_completion_tokens += jct

        with spend_lock:
            spent_usd[0] += _estimate_cost(jpt, jcached, jct, judge_price_in, judge_price_out)

        parsed = parse_rubric_scores(j_reply, expected_len=len(case.rubric_criteria))
        if parsed is None:
            outcome.judge_schema_error = True
            outcome.error = _redact_secrets(f"invalid judge JSON: {j_reply[:160]}", secrets)
        else:
            outcome.scores = parsed
            outcome.score_sum = sum(parsed)
            outcome.normalized_score = (outcome.score_sum / outcome.num_criteria) if outcome.num_criteria else 0.0
            outcome.passed = outcome.normalized_score >= pass_threshold
    except (RuntimeError, OSError, ValueError, KeyError, TypeError) as exc:
        outcome.api_error = True
        outcome.error = _redact_secrets(f"{type(exc).__name__}: {exc}", secrets)[:240]

    outcome.latency_s = time.monotonic() - t0
    return outcome


def format_markdown_report(report: dict[str, Any]) -> str:
    lines = [
        f"# CausalPitfalls A/B Report ({report['mode']} / {report['protocol']})",
        "",
        f"- Cases loaded: `{report['cases_count']}` (difficulty=`{report['difficulty']}`)",
        f"- Model: `{report['model']}` | Blind judge: `{report['judge_model']}`",
        "",
        "| Arm | Scored/Total | Mean (95% Cluster CI) | ExecOK Mean (n) | Pass (≥{:.0%}) | Code Err | Trunc | Judge/API Err | Cost (USD) |".format(
            report["pass_threshold"]
        ),
        "| --- | ---: | :---: | :---: | ---: | ---: | ---: | :---: | ---: |",
    ]
    for arm, s in report["summaries"].items():
        lines.append(
            f"| `{arm}` | {s['cases_scored']}/{s['cases_total']} | "
            f"{s['mean_score']:.4f} [{s['ci95_low']:.4f}, {s['ci95_high']:.4f}] | "
            f"{s['exec_ok_mean_score']:.4f} ({s['exec_ok_n']}) | "
            f"{s['pass_rate']:.1%} ({s['pass_count']}) | "
            f"{s['code_exec_errors']} | {s['truncated_count']} | "
            f"{s['judge_schema_errors']}/{s['api_errors']} | "
            f"${s['total_cost_usd']:.4f} |"
        )
    if report["comparisons_vs_bare"]:
        lines.extend(["", "## Paired Comparisons vs `bare`", ""])
        lines.append("| Pair | n | Δ Mean | Case p (Holm) | Cluster Δ (C) | Cluster p (Holm) | Both ExecOK Δ (n) |")
        lines.append("| --- | ---: | ---: | :---: | :---: | :---: | :---: |")
        for k, c in report["comparisons_vs_bare"].items():
            lines.append(
                f"| `{k}` | {c['n_paired']} | {c['mean_delta']:+.4f} | "
                f"{c['sign_test_p']:.4f} ({c['sign_test_p_holm']:.4f}) | "
                f"{c['cluster_mean_delta']:+.4f} ({c['n_clusters']}) | "
                f"{c['cluster_sign_test_p']:.4f} ({c['cluster_sign_test_p_holm']:.4f}) | "
                f"{c['mean_delta_both_exec_ok']:+.4f} ({c['n_both_exec_ok']}) |"
            )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CausalPitfalls A/B ablation adapter for Athena")
    parser.add_argument("--mode", choices=("mock", "live"), default="mock")
    parser.add_argument("--protocol", choices=("direct", "code_assisted"), default="direct")
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    parser.add_argument(
        "--difficulty",
        choices=("stratified", "all", *DIFFICULTY_ORDER),
        default="stratified",
    )
    parser.add_argument("--challenges", default="", help="Comma-separated challenge names")
    parser.add_argument("--max-cases", type=int, default=None)
    parser.add_argument("--arms", default=",".join(DEFAULT_ARMS))
    parser.add_argument("--pass-threshold", type=float, default=DEFAULT_PASS_THRESHOLD)
    parser.add_argument("--preview-rows", type=int, default=12)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--model", default="mock-worker")
    parser.add_argument("--base-url", default="https://api.deepseek.com/v1")
    parser.add_argument("--api-key-env", default="EVAL_API_KEY")
    parser.add_argument("--price-in", type=float, default=0.30)
    parser.add_argument("--price-out", type=float, default=1.20)
    parser.add_argument("--judge-model", default="mock-judge")
    parser.add_argument("--judge-base-url", default="https://api.openai.com/v1")
    parser.add_argument("--judge-api-key-env", default="EVAL_JUDGE_KEY")
    parser.add_argument("--judge-price-in", type=float, default=2.50)
    parser.add_argument("--judge-price-out", type=float, default=10.00)
    parser.add_argument("--per-challenge", type=int, default=None, help="Balanced rotated sample size per challenge")
    parser.add_argument("--max-tokens", type=int, default=4096)
    parser.add_argument("--disable-thinking", action="store_true")
    parser.add_argument("--code-timeout", type=float, default=CODE_TIMEOUT_S)
    parser.add_argument(
        "--max-code-retries",
        type=int,
        default=0,
        help="Optional deterministic self-repair retries when generated Python fails syntax/exec (default: 0)",
    )
    parser.add_argument("--max-budget-usd", type=float, default=2.00)
    parser.add_argument("--checkpoint", type=Path, default=None, help="JSONL checkpoint for incremental save & resume")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)

    arms = tuple(a.strip() for a in args.arms.split(",") if a.strip())
    for a in arms:
        if a not in DEFAULT_ARMS:
            parser.error(f"Unknown arm {a!r}; choose from {DEFAULT_ARMS}")
    challenges = [c.strip() for c in args.challenges.split(",") if c.strip()] or None

    api_key = ""
    judge_api_key = ""
    if args.mode == "live":
        api_key = os.environ.get(args.api_key_env, "")
        judge_api_key = os.environ.get(args.judge_api_key_env, "")
        if not api_key:
            parser.error(f"Live mode requires env var {args.api_key_env}")
        if not judge_api_key:
            parser.error(f"Live mode requires env var {args.judge_api_key_env}")
    secrets = [s for s in (api_key, judge_api_key) if s]

    cases, skipped = load_causal_pitfalls_cases(
        data_dir=args.data_dir,
        difficulty=args.difficulty,
        challenges=challenges,
        max_cases=args.max_cases,
        per_challenge=args.per_challenge,
        preview_rows=args.preview_rows,
    )
    if not cases:
        raise RuntimeError(f"No CausalPitfalls cases loaded from {args.data_dir}")

    # Load existing valid outcomes and reusable worker replies from JSONL checkpoint.
    cached_outcomes: dict[tuple[str, str], CaseOutcome] = {}
    cached_workers: dict[tuple[str, str], CaseOutcome] = {}
    seen_worker_spend: set[tuple[str, str]] = set()
    spent_init = 0.0
    if args.checkpoint is not None and args.checkpoint.is_file():
        for line in args.checkpoint.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
                arm_k = str(rec["arm"])
                raw_o = dict(rec["outcome"])
                raw_o["scores"] = tuple(raw_o.get("scores", ()))
                raw_o.setdefault("worker_reply", "")
                raw_o.setdefault("worker_truncated", False)
                raw_o.setdefault("code_exec_attempts", 0)
                raw_o.setdefault("code_exec_repaired", False)
                raw_o.setdefault("code_exec_error", "")
                out_obj = CaseOutcome(**raw_o)
            except (json.JSONDecodeError, KeyError, TypeError):
                continue
            key = (arm_k, out_obj.case_id)
            if not (out_obj.api_error or out_obj.judge_schema_error or out_obj.budget_skipped):
                cached_outcomes[key] = out_obj
            if out_obj.worker_reply.strip():
                cached_workers[key] = out_obj
            # Avoid double-counting copied worker tokens across judge-only retries.
            if key not in seen_worker_spend and (
                out_obj.worker_prompt_tokens or out_obj.worker_completion_tokens
            ):
                seen_worker_spend.add(key)
                spent_init += _estimate_cost(
                    out_obj.worker_prompt_tokens,
                    out_obj.worker_cached_tokens,
                    out_obj.worker_completion_tokens,
                    args.price_in,
                    args.price_out,
                )
            spent_init += _estimate_cost(
                out_obj.judge_prompt_tokens,
                out_obj.judge_cached_tokens,
                out_obj.judge_completion_tokens,
                args.judge_price_in,
                args.judge_price_out,
            )
        print(
            f"[checkpoint] resumed {len(cached_outcomes)} valid outcomes, "
            f"{len(cached_workers)} cached worker replies (prior est. spend=${spent_init:.4f})",
            file=sys.stderr,
            flush=True,
        )

    spend_lock = threading.Lock()
    ckpt_lock = threading.Lock()
    spent_usd = [spent_init]
    results_by_arm: dict[str, list[CaseOutcome]] = {}
    if args.checkpoint is not None:
        args.checkpoint.parent.mkdir(parents=True, exist_ok=True)

    for arm in arms:
        arm_results: dict[str, CaseOutcome] = {}
        todo_cases: list[CausalPitfallCase] = []
        for case in cases:
            prev = cached_outcomes.get((arm, case.case_id))
            if prev is not None:
                arm_results[case.case_id] = prev
            else:
                todo_cases.append(case)

        done_count = len(arm_results)
        if todo_cases:
            with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
                fut_map = {
                    pool.submit(
                        run_single_case,
                        mode=args.mode,
                        arm=arm,  # type: ignore[arg-type]
                        protocol=args.protocol,
                        case=case,
                        pass_threshold=args.pass_threshold,
                        preview_rows=args.preview_rows,
                        spend_lock=spend_lock,
                        spent_usd=spent_usd,
                        max_budget_usd=args.max_budget_usd,
                        model=args.model,
                        base_url=args.base_url,
                        api_key=api_key,
                        price_in=args.price_in,
                        price_out=args.price_out,
                        judge_model=args.judge_model,
                        judge_base_url=args.judge_base_url,
                        judge_api_key=judge_api_key,
                        judge_price_in=args.judge_price_in,
                        judge_price_out=args.judge_price_out,
                        secrets=secrets,
                        worker_max_tokens=args.max_tokens,
                        disable_thinking=args.disable_thinking,
                        code_timeout_s=args.code_timeout,
                        max_code_retries=args.max_code_retries,
                        cached_worker=cached_workers.get((arm, case.case_id)),
                    ): case
                    for case in todo_cases
                }
                for fut in concurrent.futures.as_completed(fut_map):
                    outcome = fut.result()
                    arm_results[outcome.case_id] = outcome
                    done_count += 1
                    if args.checkpoint is not None:
                        line = json.dumps({"arm": arm, "outcome": outcome.__dict__}, ensure_ascii=False)
                        line = _redact_secrets(line, secrets)
                        with ckpt_lock, args.checkpoint.open("a", encoding="utf-8") as fh:
                            fh.write(line + "\n")
                            fh.flush()
                    if done_count % 10 == 0 or done_count == len(cases):
                        print(
                            f"[progress] arm={arm} {done_count}/{len(cases)} "
                            f"spend=${spent_usd[0]:.4f}",
                            file=sys.stderr,
                            flush=True,
                        )
        results_by_arm[arm] = [arm_results[c.case_id] for c in cases]

    summaries = {
        arm: summarize_arm(
            arm,
            outs,
            price_in=args.price_in,
            price_out=args.price_out,
            judge_price_in=args.judge_price_in,
            judge_price_out=args.judge_price_out,
        ).__dict__
        for arm, outs in results_by_arm.items()
    }
    comp_bare = paired_comparisons(results_by_arm, "bare") if "bare" in results_by_arm else {}
    comp_generic = (
        paired_comparisons(results_by_arm, "generic_analyst")
        if "generic_analyst" in results_by_arm
        else {}
    )
    valid_spend = sum(float(s["total_cost_usd"]) for s in summaries.values())
    cum_spend = round(spent_usd[0], 6)
    report: dict[str, Any] = {
        "benchmark": "CausalPitfalls (arXiv:2505.13770)",
        "mode": args.mode,
        "protocol": args.protocol,
        "difficulty": args.difficulty,
        "per_challenge": args.per_challenge,
        "model": args.model,
        "judge_model": args.judge_model,
        "worker_max_tokens": args.max_tokens,
        "disable_thinking": args.disable_thinking,
        "code_timeout_s": args.code_timeout,
        "pass_threshold": args.pass_threshold,
        "cases_count": len(cases),
        "skipped_notes": skipped,
        "valid_spend_usd": round(valid_spend, 6),
        "cumulative_spend_usd": cum_spend,
        "total_spend_usd": cum_spend,
        "summaries": summaries,
        "comparisons_vs_bare": comp_bare,
        "comparisons_vs_generic_analyst": comp_generic,
        "trials": {
            arm: [{k: v for k, v in o.__dict__.items() if k != "worker_reply"} for o in outs]
            for arm, outs in results_by_arm.items()
        },
    }

    encoded = json.dumps(report, indent=2, ensure_ascii=False)
    for secret in secrets:
        if secret and len(secret) >= 6 and secret in encoded:
            raise RuntimeError("Refusing to emit report containing a secret value")
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(encoded, encoding="utf-8")

    if args.format == "json":
        print(encoded)
    else:
        print(format_markdown_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
