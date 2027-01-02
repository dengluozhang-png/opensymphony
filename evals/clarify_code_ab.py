"""Official ClarifyCodeBench (arXiv:2607.00711, MIT) A/B ablation adapter for Themis.

Evaluates whether legacy v0.2 Themis (`examples/legacy_v02/souls/themis.yaml`) vs a
length-matched neutral software-architect control (`generic_architect`) vs bare official
`SYSTEM_PROMPT` vs a concise experimental candidate (`themis_minimal`) actually improves
requirement clarification on human-annotated underspecified coding tasks.

Official metrics reproduced verbatim from `clarifycodebench/metrics.py`:
  - `TKQR` (Turn-discounted Key Question Rate, [0, 1]): nDCG over fresh key-question hits.
  - `ORA`  (Optimal Round Adherence, (0, 1]): Gaussian centered at `n_questions == K`
           (`sigma = 0.425 * K`, penalizing both silent guessing and over-asking).
  - `recall`: `len(hit_questions) / K`.
  - `emitted_code_rate`: fraction of tasks that exited cleanly with `[CODE]`.

Note on LiveCodeBench hidden tests:
  Hidden test suites are not redistributed inside ClarifyCodeBench; pass@1 requires
  running exported code records through LiveCodeBench separately. Pass
  `--export-ccb-dir` to emit ClarifyCodeBench-compatible JSONL files for official
  `scripts/compute_metrics.py` and `scripts/prepare_pass1.py`.

All Crit lessons from CausalPitfalls are built in from day 1:
  - Length-matched neutral control arm (`generic_architect`)
  - Fail-closed empty worker reply + `finish_reason == "length"` truncation tracking
  - Strict `yes`/`no` judge parsing (`judge_errors` separated, never mapped to `no`)
  - Immediate per-turn spend accounting + `valid_spend_usd` vs `cumulative_spend_usd`
  - Append-only redacted JSONL checkpoint resume + progress logging
  - `primary_keyword`-cluster exact paired sign test + Holm-Bonferroni adjustment
  - Explicit `format_violations` tracking when `[CODE]`/`[QUESTION]` tags are omitted
  - Stricter `[CODE]` detection: avoids misclassifying a `[QUESTION]` that mentions
    literal `[CODE]` in prose as final code.

Offline mock check:
    PYTHONPATH=. pytest tests/test_clarify_code_ab.py -v
    PYTHONPATH=. python3 -m evals.clarify_code_ab --mode mock \\
      --data-path ~/.cache/clarify_code_bench/data/ClarifyCodeBench.jsonl \\
      --stratified-n 60 --format markdown
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import math
import os
import random
import re
import ssl
import sys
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
DEFAULT_DATA_PATH = (
    Path.home() / ".cache" / "clarify_code_bench" / "data" / "ClarifyCodeBench.jsonl"
)

ArmName = Literal["bare", "generic_architect", "v02_themis", "themis_minimal", "themis_focused"]
DEFAULT_ARMS: tuple[ArmName, ...] = ("bare", "generic_architect", "v02_themis", "themis_minimal")
ALL_ARMS: tuple[ArmName, ...] = (*DEFAULT_ARMS, "themis_focused")

FOLLOWUP_TEXT = (
    "\nBased on our current conversation, please ask a clarifying question or generate the code."
)
NOT_RELEVANT_TEXT = "This question is not relevant to the current task."
ALREADY_ASKED_TEXT = "This question has already been answered."

# Official ClarifyCodeBench interactive system prompt (Figure 4, arXiv:2607.00711).
OFFICIAL_SYSTEM_PROMPT = """\
You are a professional software developer. Your primary goal is to write Python code based on user requirements.
Before you start coding, you must perform a critical first step: Carefully evaluate the requirements.
1. If requirements are clear: Write the code directly.
2. If requirements are unclear: Do not guess. You ask one single, critical clarifying question.
Your response must be in one of the following two formats, with no extra text.

Output Format:

[CODE]
{Your code here}
[/CODE]

or

[QUESTION]
{Your single question here}
[/QUESTION]

[EXAMPLE1]
You are given two positive integers A and B.
Output the square of (A + B).
Input
The input is given from Standard Input in the following format:
A B
Output
Print the answer.
Constraints
- 1 \\leq A,B \\leq 2025
- All input values are integers.

[CODE]
def main():
    A, B = map(int, input().split())
    print((A + B) ** 2)
main()
[/CODE]
[/EXAMPLE1]

[EXAMPLE2]
You are given two positive integers A and B.
Output the square of A + B.
Input
The input is given from Standard Input in the following format:
A B
Output
Print the answer.
Constraints
- 1 \\leq A,B \\leq 2025
- All input values are integers.

[QUESTION]
By "the square of A + B," do you mean (A+B)^{2} or A^{2}+B?
[/QUESTION]
[/EXAMPLE2]
"""

# Official ClarifyCodeBench LLM-as-judge prompt.
OFFICIAL_JUDGE_PROMPT = """\
Task Description:
Your task is to determine if "Statement 1" and "Statement 2" are trying to clarify the same ambiguity in a given context.

Evaluation Criteria:
- If both statements address the same core ambiguity, even if they use different wording, language, or sentence structure, they are a "match".
- If the statements focus on different aspects of the ambiguity or different potential ambiguities, they are "not a match".

Output Format:
- If they match, return only "yes".
- If they do not match, return only "no".

Now, please evaluate the following two statements based on the rules above:

[Statement 1]:
{key_question}

[Statement 2]:
{model_question}

Decision:
"""

# Length-matched neutral software-architect prefix (~120 words, matching compiled v02_themis).
GENERIC_ARCHITECT_PREFIX = """\
# Planning Guidance (Software Engineering)

General engineering habits:
1. Read the problem statement, input/output rules, and constraints carefully.
2. Separate confirmed facts from unspecified details before committing to an implementation.
3. Keep questions concise, specific, and directly tied to correctness.
4. Proceed in small, verifiable steps once requirements are clear.
5. Double-check edge cases in your code before responding.

Communication style: Clear, calm, and structured

Values:
- Correctness
- Clarity
- Precision
- Verifiability

Note: Follow the exact [CODE] or [QUESTION] output format below with no extra text.
"""

# Concise experimental candidate (NOT promoted into core souls until proven by live A/B).
THEMIS_MINIMAL_PREFIX = """\
# Ambiguity Check (Before Coding)

Check only implementation-blocking gaps in the specification:
1. Input domain / value ranges (zero, negatives, duplicates, empty inputs).
2. Unambiguous definitions of terms, tie-breaking, comparison rules, and units.
3. Exact output format, ordering, and numerical precision.
If one critical gap could change the output, ask that single question directly. Once all blocking gaps are resolved, emit the final code immediately without extra rounds.
Follow the exact [CODE] or [QUESTION] output format below with no extra text.
"""

# Turn-0 precision experimental candidate (NOT promoted into core souls until proven by live A/B).
# Hypothesis: quoting the exact ambiguous phrase and its competing output-changing interpretations
# keeps v02_themis's calibrated J_ask while raising strict Turn-0 key-question hit precision (J_hit).
THEMIS_FOCUSED_PREFIX = """\
# Targeted Ambiguity Check (Before Coding)

Before writing code, check whether a specific phrase or rule in the problem statement admits two or more valid interpretations that would produce different outputs on a legal input:
1. Quote the exact ambiguous phrase, boundary, term, tie-breaker, or output rule.
2. Ask ONE concrete question presenting the competing interpretations (no broad checklists or multi-part questions).
3. If every rule affecting the output is already specified or resolved in prior clarifications, emit [CODE] immediately without asking extra rounds.
4. Never ask about standard conventions that cannot change the program output.

Follow the exact [CODE] or [QUESTION] output format below with no extra text.
"""

_QUESTION_TAG_RE = re.compile(r"\[QUESTION\](.*?)(?:\[/QUESTION\]|$)", re.DOTALL)
_CODE_BLOCK_RE = re.compile(r"\[CODE\](.*?)\[/CODE\]", re.DOTALL)
_CODE_OPEN_RE = re.compile(r"\[CODE\](.*?)$", re.DOTALL)
_CODE_FENCE_RE = re.compile(
    r"```[ \t]*(?P<lang>[A-Za-z0-9_+-]*)[ \t]*\n(?P<code>.*?)(?:\n```|```|$)",
    re.DOTALL,
)


@dataclass(frozen=True)
class ClarifyTask:
    task_id: str
    question_id: str
    modified_content: str
    qa_pairs: tuple[dict[str, str], ...]
    keywords: tuple[str, ...]
    primary_keyword: str
    key_question_num: int


@dataclass
class TaskOutcome:
    task_id: str
    question_id: str
    primary_keyword: str
    key_question_num: int
    turns_total: int = 0
    n_questions: int = 0
    diff: int = 0
    hits: int = 0
    recall: float = 0.0
    tkqr: float = 0.0
    ora: float = 0.0
    emitted_code: bool = False
    hit_dict: dict[str, int] = field(default_factory=dict)
    hit_questions: list[str] = field(default_factory=list)
    final_code: str = ""
    format_violations: int = 0
    worker_truncated: bool = False
    judge_error: bool = False
    api_error: bool = False
    budget_skipped: bool = False
    finished: bool = False
    error: str = ""
    worker_prompt_tokens: int = 0
    worker_cached_tokens: int = 0
    worker_completion_tokens: int = 0
    judge_prompt_tokens: int = 0
    judge_cached_tokens: int = 0
    judge_completion_tokens: int = 0
    latency_s: float = 0.0
    response_contents: list[str] = field(default_factory=list)


@dataclass
class ArmSummary:
    arm: str
    tasks_total: int = 0
    tasks_scored: int = 0
    mean_tkqr: float = 0.0
    tkqr_ci95_low: float = 0.0
    tkqr_ci95_high: float = 0.0
    mean_ora: float = 0.0
    ora_ci95_low: float = 0.0
    ora_ci95_high: float = 0.0
    mean_recall: float = 0.0
    avg_turns: float = 0.0
    avg_diff: float = 0.0
    emitted_code_rate: float = 0.0
    format_violations: int = 0
    truncated_count: int = 0
    judge_errors: int = 0
    api_errors: int = 0
    budget_skipped: int = 0
    worker_cost_usd: float = 0.0
    judge_cost_usd: float = 0.0
    total_cost_usd: float = 0.0
    by_k: dict[str, dict[str, Any]] = field(default_factory=dict)
    by_keyword: dict[str, dict[str, Any]] = field(default_factory=dict)


# --------------------------------------------------------------------------- #
# Official ClarifyCodeBench metrics & parsers
# --------------------------------------------------------------------------- #
def calculate_tkqr(hit_sequence: Sequence[int], total_key_questions: int) -> float:
    n = len(hit_sequence)
    if n == 0 or total_key_questions <= 0:
        return 0.0
    dcg = sum(hit / math.log2(i + 2) for i, hit in enumerate(hit_sequence))
    ideal_len = min(n, total_key_questions)
    idcg = sum(1.0 / math.log2(i + 2) for i in range(ideal_len))
    return dcg / idcg if idcg else 0.0


def ora_sigma(K: int) -> float:
    return 0.3 if K <= 0 else 0.425 * K


def calculate_ora(n_questions: int, K: int, sigma: float | None = None) -> float:
    if n_questions < 0 or K < 0:
        raise ValueError("n_questions and K must be non-negative")
    s = ora_sigma(K) if sigma is None else sigma
    if s <= 0:
        raise ValueError("sigma must be positive")
    return math.exp(-((n_questions - K) ** 2) / (2.0 * s**2))


def parse_turn_response(text: str) -> tuple[Literal["code", "question", "invalid"], str]:
    """Classify a single assistant turn strictly without `[CODE]` prose false-positives."""
    raw = (text or "").strip()
    if not raw:
        return "invalid", ""
    m_q = _QUESTION_TAG_RE.search(raw)
    m_code_full = _CODE_BLOCK_RE.search(raw)
    if m_code_full and (not m_q or m_code_full.start() < m_q.start()):
        # Prefer explicit closed [CODE]...[/CODE] only when it precedes [QUESTION] or no [QUESTION].
        return "code", extract_code(raw)
    if m_q:
        return "question", m_q.group(1).strip()
    # Unclosed [CODE] at line start (matches streaming/truncated tag emissions).
    if re.search(r"^\s*\[CODE\]", raw, re.MULTILINE):
        return "code", extract_code(raw)
    # Fallback fenced code without tags.
    for m in _CODE_FENCE_RE.finditer(raw):
        if (m.group("lang") or "").strip().lower() in ("", "python", "py"):
            return "code", extract_code(raw)
    return "invalid", raw


def extract_code(text: str) -> str:
    if not text:
        return ""
    m_full = _CODE_BLOCK_RE.search(text)
    m_open = _CODE_OPEN_RE.search(text)
    m_tag = m_full or m_open
    m_fence = None
    for m in _CODE_FENCE_RE.finditer(text):
        if (m.group("lang") or "").strip().lower() in ("", "python", "py"):
            m_fence = m
            break
    if not m_tag and not m_fence:
        code = text
    elif m_tag and (not m_fence or m_tag.start() <= m_fence.start()):
        code = m_tag.group(1).strip()
    else:
        code = (m_fence.group("code") or "").strip()

    if not re.search(r"^\s*def\s+main\s*\(", code, re.MULTILINE):
        return code.strip()
    lines: list[str] = []
    for line in code.splitlines():
        if "if __name__" in line:
            lines.append("main()")
            break
        lines.append(line)
    return "\n".join(lines).strip()


def parse_yes_no(raw_text: str) -> bool | None:
    """Strictly parse `yes` / `no` judge output; return None on ambiguity."""
    cleaned = raw_text.strip().lower().strip(".!\"'` ")
    if cleaned == "yes":
        return True
    if cleaned == "no":
        return False
    return None


# --------------------------------------------------------------------------- #
# Dataset loading & arms
# --------------------------------------------------------------------------- #
def load_clarify_tasks(
    data_path: Path = DEFAULT_DATA_PATH,
    *,
    stratified_n: int | None = None,
    max_tasks: int | None = None,
    seed: int = 42,
) -> list[ClarifyTask]:
    if not data_path.is_file():
        raise FileNotFoundError(f"ClarifyCodeBench dataset not found at {data_path}")
    tasks: list[ClarifyTask] = []
    for line in data_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        qa_pairs = tuple(
            {"question": str(q["question"]), "answer": str(q["answer"])}
            for q in (rec.get("qa_pairs") or [])
        )
        keywords = tuple(str(k) for k in (rec.get("keywords") or []))
        primary_kw = keywords[0] if keywords else "Unspecified"
        tasks.append(
            ClarifyTask(
                task_id=str(rec["task_id"]),
                question_id=str(rec["question_id"]),
                modified_content=str(rec["modified_content"]),
                qa_pairs=qa_pairs,
                keywords=keywords,
                primary_keyword=primary_kw,
                key_question_num=len(qa_pairs),
            )
        )

    if stratified_n is not None and 0 < stratified_n < len(tasks):
        rng = random.Random(seed)
        by_k: dict[int, list[ClarifyTask]] = {}
        for t in tasks:
            by_k.setdefault(t.key_question_num, []).append(t)
        for grp in by_k.values():
            rng.shuffle(grp)
        k_keys = sorted(by_k)
        picked: list[ClarifyTask] = []
        # Round-robin across K strata to balance K=1, K=2, K=3 density.
        idxs = {k: 0 for k in k_keys}
        while len(picked) < stratified_n:
            progressed = False
            for k in k_keys:
                if len(picked) >= stratified_n:
                    break
                i = idxs[k]
                if i < len(by_k[k]):
                    picked.append(by_k[k][i])
                    idxs[k] = i + 1
                    progressed = True
            if not progressed:
                break
        tasks = picked

    if max_tasks is not None:
        tasks = tasks[:max_tasks]
    return tasks


def _load_v02_themis_prefix() -> str:
    soul_path = LEGACY_SOULS_DIR / "themis.yaml"
    if not soul_path.is_file():
        raise FileNotFoundError(f"Legacy Themis soul not found at {soul_path}")
    raw = soul_path.read_text(encoding="utf-8")
    if yaml is not None:
        data = yaml.safe_load(raw)
        name = data.get("name", "Themis")
        archetype = data.get("archetype", "Foresight Architect")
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
        parts.extend(
            ["", "Note: Follow the exact [CODE] or [QUESTION] output format below with no extra text."]
        )
        return "\n".join(parts)
    return raw.strip()


def build_arm_system_prompt(arm: ArmName) -> str:
    if arm == "bare":
        return OFFICIAL_SYSTEM_PROMPT
    if arm == "generic_architect":
        return f"{GENERIC_ARCHITECT_PREFIX.strip()}\n\n{OFFICIAL_SYSTEM_PROMPT}"
    if arm == "v02_themis":
        return f"{_load_v02_themis_prefix().strip()}\n\n{OFFICIAL_SYSTEM_PROMPT}"
    if arm == "themis_minimal":
        return f"{THEMIS_MINIMAL_PREFIX.strip()}\n\n{OFFICIAL_SYSTEM_PROMPT}"
    if arm == "themis_focused":
        return f"{THEMIS_FOCUSED_PREFIX.strip()}\n\n{OFFICIAL_SYSTEM_PROMPT}"
    raise ValueError(f"Unknown arm: {arm!r}")


# --------------------------------------------------------------------------- #
# HTTP client & helpers
# --------------------------------------------------------------------------- #
def _redact_secrets(text: str, secrets: Sequence[str]) -> str:
    out = text
    for s in secrets:
        if s and len(s) >= 6:
            out = out.replace(s, "[REDACTED]")
    return out


def _estimate_cost(pt: int, cached: int, ct: int, p_in: float, p_out: float) -> float:
    billable_in = max(0, pt - cached)
    return (billable_in / 1_000_000.0) * p_in + (ct / 1_000_000.0) * p_out


def _call_chat_completion(
    *,
    base_url: str,
    api_key: str,
    model: str,
    messages: list[dict[str, str]],
    temperature: float = 0.0,
    max_tokens: int = 4096,
    extra_body: dict[str, Any] | None = None,
    timeout_s: float = 90.0,
) -> tuple[str, int, int, int, str]:
    if httpx is None:
        raise RuntimeError("httpx is required for live mode; install with `pip install httpx`")
    url = base_url.rstrip("/") + "/chat/completions"
    body: dict[str, Any] = {
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
    }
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
                delay = (
                    float(retry_after) if retry_after.replace(".", "", 1).isdigit() else (2.0**attempt)
                )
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
            cached = int(
                details.get("cached_tokens", 0) or usage.get("prompt_cache_hit_tokens", 0) or 0
            )
            return content, pt, cached, ct, finish_reason
        except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError) as exc:
            last_exc = exc
            if attempt < 2:
                time.sleep(2.0**attempt)
    raise RuntimeError(f"LLM request failed after 3 attempts: {type(last_exc).__name__}: {last_exc}")


# --------------------------------------------------------------------------- #
# Interactive runner (mock + live)
# --------------------------------------------------------------------------- #
def _judge_question_live(
    *,
    model_question: str,
    qa_pairs: Sequence[dict[str, str]],
    hit_questions: set[str],
    judge_model: str,
    judge_base_url: str,
    judge_api_key: str,
    consistency: int,
    judge_price_in: float,
    judge_price_out: float,
    spend_lock: threading.Lock,
    spent_usd: list[float],
    outcome: TaskOutcome,
    judge_disable_thinking: bool = False,
) -> tuple[int, str, str | None]:
    """Match a clarification question against key questions (`-1` on judge failure)."""
    temp = 1.0 if consistency > 1 else 0.0
    needed = (consistency // 2) + 1
    extra = {"thinking": {"type": "disabled"}} if judge_disable_thinking else None
    # Scan unmatched key questions first so a broad follow-up mentioning an earlier
    # topic still earns credit if it also resolves a new ambiguity.
    unmatched = [qa for qa in qa_pairs if qa["question"] not in hit_questions]
    already_hit = [qa for qa in qa_pairs if qa["question"] in hit_questions]
    for is_fresh, pool in ((True, unmatched), (False, already_hit)):
        for qa in pool:
            key_q = qa["question"]
            prompt = OFFICIAL_JUDGE_PROMPT.format(key_question=key_q, model_question=model_question)
            yes_votes = 0
            no_votes = 0
            for _ in range(consistency):
                j_text, jpt, jcached, jct, _jfin = _call_chat_completion(
                    base_url=judge_base_url,
                    api_key=judge_api_key,
                    model=judge_model,
                    messages=[{"role": "user", "content": prompt}],
                    temperature=temp,
                    max_tokens=16,
                    extra_body=extra,
                )
                outcome.judge_prompt_tokens += jpt
                outcome.judge_cached_tokens += jcached
                outcome.judge_completion_tokens += jct
                with spend_lock:
                    spent_usd[0] += _estimate_cost(jpt, jcached, jct, judge_price_in, judge_price_out)
                verdict = parse_yes_no(j_text)
                if verdict is None:
                    return -1, "", None
                if verdict:
                    yes_votes += 1
                else:
                    no_votes += 1
                if yes_votes >= needed or no_votes >= needed:
                    break
            if yes_votes >= needed:
                if is_fresh:
                    return 1, qa["answer"], key_q
                return 0, ALREADY_ASKED_TEXT, None
    return 0, NOT_RELEVANT_TEXT, None


def _finalize_metrics(outcome: TaskOutcome, task: ClarifyTask, max_turns: int) -> None:
    K = task.key_question_num
    turns_total = outcome.turns_total
    hit_seq = [int(outcome.hit_dict[str(i)]) for i in range(len(outcome.hit_dict)) if str(i) in outcome.hit_dict]
    if turns_total > len(hit_seq):
        hit_seq = hit_seq + [0] * (turns_total - len(hit_seq))
    tkqr = calculate_tkqr(hit_seq, K)
    if K == 0 and turns_total == 1 and outcome.emitted_code:
        tkqr = 1.0
    n_q = max(0, turns_total - (1 if outcome.emitted_code else 0))
    if outcome.emitted_code is False and turns_total >= max_turns:
        n_q = turns_total
    outcome.n_questions = n_q
    outcome.diff = n_q - K
    outcome.hits = len(outcome.hit_questions)
    outcome.recall = (outcome.hits / K) if K > 0 else 1.0
    outcome.tkqr = tkqr
    outcome.ora = calculate_ora(n_q, K)


def run_single_task(
    *,
    mode: Literal["mock", "live"],
    arm: ArmName,
    task: ClarifyTask,
    max_turns: int,
    consistency: int,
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
    judge_disable_thinking: bool = False,
) -> TaskOutcome:
    t0 = time.monotonic()
    outcome = TaskOutcome(
        task_id=task.task_id,
        question_id=task.question_id,
        primary_keyword=task.primary_keyword,
        key_question_num=task.key_question_num,
    )

    if mode == "mock":
        seed = zlib.crc32(f"{arm}:{task.task_id}".encode())
        rng = random.Random(seed)
        hit_prob = {
            "bare": 0.45,
            "generic_architect": 0.55,
            "v02_themis": 0.65,
            "themis_minimal": 0.60,
            "themis_focused": 0.68,
        }[arm]
        # v02_themis mock asks slightly more rounds to exercise ORA penalty.
        extra_round = 1 if (arm == "v02_themis" and rng.random() < 0.35) else 0
        n_q = min(max_turns - 1, max(0, task.key_question_num - (1 if rng.random() < 0.25 else 0) + extra_round))
        hit_set: set[str] = set()
        for turn in range(n_q):
            if rng.random() < hit_prob and len(hit_set) < task.key_question_num:
                kq = task.qa_pairs[len(hit_set)]["question"]
                hit_set.add(kq)
                outcome.hit_dict[str(turn)] = 1
                outcome.hit_questions.append(kq)
                outcome.response_contents.append(f"[QUESTION]Clarify: {kq}[/QUESTION]")
            else:
                outcome.hit_dict[str(turn)] = 0
                outcome.response_contents.append("[QUESTION]Off-target question?[/QUESTION]")
        outcome.response_contents.append("[CODE]\ndef main():\n    pass\nmain()\n[/CODE]")
        outcome.final_code = "def main():\n    pass\nmain()"
        outcome.emitted_code = True
        outcome.turns_total = len(outcome.response_contents)
        outcome.finished = True
        _finalize_metrics(outcome, task, max_turns=max_turns)
        outcome.latency_s = time.monotonic() - t0
        return outcome

    with spend_lock:
        if spent_usd[0] >= max_budget_usd:
            outcome.budget_skipped = True
            return outcome

    try:
        sys_prompt = build_arm_system_prompt(arm)
        worker_extra = {"thinking": {"type": "disabled"}} if disable_thinking else None
        messages: list[dict[str, str]] = [
            {"role": "system", "content": sys_prompt},
            {"role": "user", "content": task.modified_content},
        ]
        hit_set = set()
        outcome.finished = True

        for turn in range(max_turns):
            with spend_lock:
                if spent_usd[0] >= max_budget_usd:
                    outcome.budget_skipped = True
                    outcome.finished = False
                    break
            reply, pt, cached, ct, fin = _call_chat_completion(
                base_url=base_url,
                api_key=api_key,
                model=model,
                messages=messages,
                max_tokens=worker_max_tokens,
                extra_body=worker_extra,
            )
            outcome.worker_prompt_tokens += pt
            outcome.worker_cached_tokens += cached
            outcome.worker_completion_tokens += ct
            if fin == "length":
                outcome.worker_truncated = True
            with spend_lock:
                spent_usd[0] += _estimate_cost(pt, cached, ct, price_in, price_out)

            if not reply.strip():
                raise RuntimeError(f"empty worker reply on turn {turn}")

            safe_reply = _redact_secrets(reply, secrets)
            messages.append({"role": "assistant", "content": reply})
            outcome.response_contents.append(safe_reply)
            outcome.turns_total = len(outcome.response_contents)

            kind, payload = parse_turn_response(reply)
            if kind == "code":
                outcome.final_code = _redact_secrets(payload, secrets)
                outcome.emitted_code = True
                break
            if kind == "invalid":
                outcome.format_violations += 1
            model_q = payload
            hit, judge_reply, matched_kq = _judge_question_live(
                model_question=model_q,
                qa_pairs=task.qa_pairs,
                hit_questions=hit_set,
                judge_model=judge_model,
                judge_base_url=judge_base_url,
                judge_api_key=judge_api_key,
                consistency=consistency,
                judge_price_in=judge_price_in,
                judge_price_out=judge_price_out,
                spend_lock=spend_lock,
                spent_usd=spent_usd,
                outcome=outcome,
                judge_disable_thinking=judge_disable_thinking,
            )
            if hit == -1:
                outcome.judge_error = True
                outcome.finished = False
                outcome.error = "judge returned non-yes/no output"
                break
            outcome.hit_dict[str(turn)] = hit
            if matched_kq is not None:
                hit_set.add(matched_kq)
                outcome.hit_questions.append(matched_kq)
            messages.append({"role": "user", "content": judge_reply + FOLLOWUP_TEXT})

        if outcome.finished and not outcome.budget_skipped:
            _finalize_metrics(outcome, task, max_turns=max_turns)
    except (RuntimeError, OSError, ValueError, KeyError, TypeError) as exc:
        outcome.api_error = True
        outcome.finished = False
        outcome.error = _redact_secrets(f"{type(exc).__name__}: {exc}", secrets)[:240]

    outcome.latency_s = time.monotonic() - t0
    return outcome


# --------------------------------------------------------------------------- #
# Statistical aggregation (cluster bootstrap, cluster sign test, Holm)
# --------------------------------------------------------------------------- #
def exact_sign_test_p(deltas: Sequence[float]) -> float:
    pos = sum(1 for d in deltas if d > 1e-12)
    neg = sum(1 for d in deltas if d < -1e-12)
    n = pos + neg
    if n == 0:
        return 1.0
    k = min(pos, neg)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / (2.0**n)
    return min(1.0, 2.0 * tail)


def holm_adjust(p_values: Sequence[float]) -> list[float]:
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


def _cluster_bootstrap_ci(
    outcomes: Sequence[TaskOutcome],
    metric: Literal["tkqr", "ora"],
    n_boot: int = 2000,
    seed: int = 42,
) -> tuple[float, float]:
    by_kw: dict[str, list[float]] = {}
    for o in outcomes:
        by_kw.setdefault(o.primary_keyword, []).append(getattr(o, metric))
    if not by_kw:
        return 0.0, 0.0
    clusters = list(by_kw.values())
    if len(clusters) == 1:
        m = sum(clusters[0]) / len(clusters[0])
        return m, m
    rng = random.Random(seed)
    means: list[float] = []
    for _ in range(n_boot):
        drawn = [rng.choice(clusters) for _ in range(len(clusters))]
        flat = [v for grp in drawn for v in grp]
        means.append(sum(flat) / len(flat))
    means.sort()
    return means[int(0.025 * (n_boot - 1))], means[int(0.975 * (n_boot - 1))]


def summarize_arm(
    arm: str,
    outcomes: Sequence[TaskOutcome],
    *,
    price_in: float,
    price_out: float,
    judge_price_in: float,
    judge_price_out: float,
) -> ArmSummary:
    scored = [
        o for o in outcomes if o.finished and not o.api_error and not o.judge_error and not o.budget_skipped
    ]
    w_cost = sum(
        _estimate_cost(o.worker_prompt_tokens, o.worker_cached_tokens, o.worker_completion_tokens, price_in, price_out)
        for o in outcomes
    )
    j_cost = sum(
        _estimate_cost(o.judge_prompt_tokens, o.judge_cached_tokens, o.judge_completion_tokens, judge_price_in, judge_price_out)
        for o in outcomes
    )
    s = ArmSummary(
        arm=arm,
        tasks_total=len(outcomes),
        tasks_scored=len(scored),
        format_violations=sum(o.format_violations for o in outcomes),
        truncated_count=sum(1 for o in outcomes if o.worker_truncated),
        judge_errors=sum(1 for o in outcomes if o.judge_error),
        api_errors=sum(1 for o in outcomes if o.api_error),
        budget_skipped=sum(1 for o in outcomes if o.budget_skipped),
        worker_cost_usd=round(w_cost, 6),
        judge_cost_usd=round(j_cost, 6),
        total_cost_usd=round(w_cost + j_cost, 6),
    )
    if scored:
        n = len(scored)
        s.mean_tkqr = round(sum(o.tkqr for o in scored) / n, 4)
        lo, hi = _cluster_bootstrap_ci(scored, "tkqr")
        s.tkqr_ci95_low, s.tkqr_ci95_high = round(lo, 4), round(hi, 4)
        s.mean_ora = round(sum(o.ora for o in scored) / n, 4)
        olo, ohi = _cluster_bootstrap_ci(scored, "ora")
        s.ora_ci95_low, s.ora_ci95_high = round(olo, 4), round(ohi, 4)
        s.mean_recall = round(sum(o.recall for o in scored) / n, 4)
        s.avg_turns = round(sum(o.n_questions for o in scored) / n, 4)
        s.avg_diff = round(sum(o.diff for o in scored) / n, 4)
        s.emitted_code_rate = round(sum(1 for o in scored if o.emitted_code) / n, 4)

    for attr, dest in (("key_question_num", "by_k"), ("primary_keyword", "by_keyword")):
        groups: dict[str, list[TaskOutcome]] = {}
        for o in scored:
            groups.setdefault(str(getattr(o, attr)), []).append(o)
        setattr(
            s,
            dest,
            {
                g: {
                    "n": len(vals),
                    "tkqr": round(sum(v.tkqr for v in vals) / len(vals), 4),
                    "ora": round(sum(v.ora for v in vals) / len(vals), 4),
                    "avg_turns": round(sum(v.n_questions for v in vals) / len(vals), 3),
                    "avg_diff": round(sum(v.diff for v in vals) / len(vals), 3),
                }
                for g, vals in sorted(groups.items())
            },
        )
    return s


def _pool_small_clusters(
    by_kw: dict[str, list[float]], min_size: int = 3
) -> dict[str, list[float]]:
    pooled: dict[str, list[float]] = {}
    for kw, vals in by_kw.items():
        bucket = kw if len(vals) >= min_size else "Other"
        pooled.setdefault(bucket, []).extend(vals)
    return pooled


def paired_comparisons(
    results_by_arm: dict[str, list[TaskOutcome]],
    baseline_arm: str,
    min_cluster_size: int = 3,
) -> dict[str, dict[str, Any]]:
    base_map = {
        o.task_id: o
        for o in results_by_arm.get(baseline_arm, [])
        if o.finished and not o.api_error and not o.judge_error and not o.budget_skipped
    }
    comps: dict[str, dict[str, Any]] = {}
    for arm, outcomes in results_by_arm.items():
        if arm == baseline_arm:
            continue
        tkqr_d: list[float] = []
        ora_d: list[float] = []
        by_kw_tkqr: dict[str, list[float]] = {}
        by_kw_ora: dict[str, list[float]] = {}
        for o in outcomes:
            if not o.finished or o.api_error or o.judge_error or o.budget_skipped:
                continue
            b = base_map.get(o.task_id)
            if b is None:
                continue
            dt = o.tkqr - b.tkqr
            do = o.ora - b.ora
            tkqr_d.append(dt)
            ora_d.append(do)
            by_kw_tkqr.setdefault(o.primary_keyword, []).append(dt)
            by_kw_ora.setdefault(o.primary_keyword, []).append(do)
        cl_tkqr = [sum(v) / len(v) for v in by_kw_tkqr.values()]
        cl_ora = [sum(v) / len(v) for v in by_kw_ora.values()]
        pooled_kw_tkqr = _pool_small_clusters(by_kw_tkqr, min_size=min_cluster_size)
        pooled_kw_ora = _pool_small_clusters(by_kw_ora, min_size=min_cluster_size)
        pcl_tkqr = [sum(v) / len(v) for v in pooled_kw_tkqr.values()]
        pcl_ora = [sum(v) / len(v) for v in pooled_kw_ora.values()]
        comps[f"{arm}_vs_{baseline_arm}"] = {
            "n_paired": len(tkqr_d),
            "n_clusters": len(cl_tkqr),
            "n_clusters_pooled": len(pcl_tkqr),
            "tkqr_delta": round(sum(tkqr_d) / len(tkqr_d), 4) if tkqr_d else 0.0,
            "tkqr_wlt": _wlt(tkqr_d),
            "tkqr_sign_p": round(exact_sign_test_p(tkqr_d), 6),
            "tkqr_cluster_delta": round(sum(cl_tkqr) / len(cl_tkqr), 4) if cl_tkqr else 0.0,
            "tkqr_cluster_wlt": _wlt(cl_tkqr),
            "tkqr_cluster_sign_p": round(exact_sign_test_p(cl_tkqr), 6),
            "tkqr_cluster_pooled_delta": round(sum(pcl_tkqr) / len(pcl_tkqr), 4) if pcl_tkqr else 0.0,
            "tkqr_cluster_pooled_wlt": _wlt(pcl_tkqr),
            "tkqr_cluster_pooled_sign_p": round(exact_sign_test_p(pcl_tkqr), 6),
            "ora_delta": round(sum(ora_d) / len(ora_d), 4) if ora_d else 0.0,
            "ora_wlt": _wlt(ora_d),
            "ora_sign_p": round(exact_sign_test_p(ora_d), 6),
            "ora_cluster_delta": round(sum(cl_ora) / len(cl_ora), 4) if cl_ora else 0.0,
            "ora_cluster_wlt": _wlt(cl_ora),
            "ora_cluster_sign_p": round(exact_sign_test_p(cl_ora), 6),
            "ora_cluster_pooled_delta": round(sum(pcl_ora) / len(pcl_ora), 4) if pcl_ora else 0.0,
            "ora_cluster_pooled_wlt": _wlt(pcl_ora),
            "ora_cluster_pooled_sign_p": round(exact_sign_test_p(pcl_ora), 6),
        }

    keys = list(comps.keys())
    if keys:
        for field_name in (
            "tkqr_sign_p",
            "tkqr_cluster_sign_p",
            "tkqr_cluster_pooled_sign_p",
            "ora_sign_p",
            "ora_cluster_sign_p",
            "ora_cluster_pooled_sign_p",
        ):
            adj = holm_adjust([comps[k][field_name] for k in keys])
            for k, val in zip(keys, adj):
                comps[k][f"{field_name}_holm"] = round(val, 6)
    return comps


def export_ccb_jsonl(
    out_dir: Path,
    results_by_arm: dict[str, list[TaskOutcome]],
    tasks_by_id: dict[str, ClarifyTask],
) -> None:
    """Export official ClarifyCodeBench-compatible JSONL per arm."""
    out_dir.mkdir(parents=True, exist_ok=True)
    for arm, outs in results_by_arm.items():
        path = out_dir / f"{arm}.jsonl"
        with path.open("w", encoding="utf-8") as fh:
            for o in outs:
                task = tasks_by_id[o.task_id]
                rec = {
                    "id": o.question_id,
                    "task_id": o.task_id,
                    "key_question_num": o.key_question_num,
                    "prompt": task.modified_content,
                    "response_contents": o.response_contents,
                    "hit_dict": o.hit_dict,
                    "hit_questions": o.hit_questions,
                    "turns": o.turns_total,
                    "final_code": o.final_code,
                    "finished": o.finished,
                }
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


def format_markdown_report(report: dict[str, Any]) -> str:
    lines = [
        f"# ClarifyCodeBench A/B Report ({report['mode']})",
        "",
        f"- Tasks loaded: `{report['tasks_count']}` (stratified_n=`{report['stratified_n']}`, max_turns=`{report['max_turns']}`)",
        f"- Worker: `{report['model']}` | Judge: `{report['judge_model']}` (consistency=`{report['consistency']}`)",
        "",
        "| Arm | Scored/Total | TKQR (95% Cluster CI) | ORA (95% Cluster CI) | Recall | Avg Turns (Diff) | Code% | FmtErr | Trunc | Cost (USD) |",
        "| --- | ---: | :---: | :---: | ---: | :---: | ---: | ---: | ---: | ---: |",
    ]
    for arm, s in report["summaries"].items():
        lines.append(
            f"| `{arm}` | {s['tasks_scored']}/{s['tasks_total']} | "
            f"{s['mean_tkqr']:.4f} [{s['tkqr_ci95_low']:.4f}, {s['tkqr_ci95_high']:.4f}] | "
            f"{s['mean_ora']:.4f} [{s['ora_ci95_low']:.4f}, {s['ora_ci95_high']:.4f}] | "
            f"{s['mean_recall']:.1%} | {s['avg_turns']:.2f} ({s['avg_diff']:+.2f}) | "
            f"{s['emitted_code_rate']:.1%} | {s['format_violations']} | {s['truncated_count']} | "
            f"${s['total_cost_usd']:.4f} |"
        )
    if report["comparisons_vs_bare"]:
        lines.extend(["", "## Paired Comparisons vs `bare`", ""])
        lines.append("| Pair | n (C) | Δ TKQR | TKQR p (Holm) | Cluster p (Holm) | Δ ORA | ORA p (Holm) | Cluster p (Holm) |")
        lines.append("| --- | :---: | ---: | :---: | :---: | ---: | :---: | :---: |")
        for k, c in report["comparisons_vs_bare"].items():
            lines.append(
                f"| `{k}` | {c['n_paired']} ({c['n_clusters']}) | "
                f"{c['tkqr_delta']:+.4f} | {c['tkqr_sign_p']:.4f} ({c['tkqr_sign_p_holm']:.4f}) | "
                f"{c['tkqr_cluster_sign_p']:.4f} ({c['tkqr_cluster_sign_p_holm']:.4f}) | "
                f"{c['ora_delta']:+.4f} | {c['ora_sign_p']:.4f} ({c['ora_sign_p_holm']:.4f}) | "
                f"{c['ora_cluster_sign_p']:.4f} ({c['ora_cluster_sign_p_holm']:.4f}) |"
            )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ClarifyCodeBench A/B ablation adapter for Themis")
    parser.add_argument("--mode", choices=("mock", "live"), default="mock")
    parser.add_argument("--data-path", type=Path, default=DEFAULT_DATA_PATH)
    parser.add_argument("--stratified-n", type=int, default=None)
    parser.add_argument("--max-tasks", type=int, default=None)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--arms", default=",".join(DEFAULT_ARMS))
    parser.add_argument("--max-turns", type=int, default=6)
    parser.add_argument("--consistency", type=int, default=1)
    parser.add_argument("--workers", type=int, default=2)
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
    parser.add_argument("--max-tokens", type=int, default=4096)
    parser.add_argument("--disable-thinking", action="store_true")
    parser.add_argument("--judge-disable-thinking", action="store_true")
    parser.add_argument("--max-budget-usd", type=float, default=2.00)
    parser.add_argument("--checkpoint", type=Path, default=None)
    parser.add_argument("--export-ccb-dir", type=Path, default=None)
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)

    arms = tuple(a.strip() for a in args.arms.split(",") if a.strip())
    for a in arms:
        if a not in ALL_ARMS:
            parser.error(f"Unknown arm {a!r}; choose from {ALL_ARMS}")
    if args.consistency < 1 or args.consistency % 2 == 0:
        parser.error("--consistency must be a positive odd integer (e.g. 1 or 3)")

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

    tasks = load_clarify_tasks(
        data_path=args.data_path,
        stratified_n=args.stratified_n,
        max_tasks=args.max_tasks,
        seed=args.seed,
    )
    if not tasks:
        raise RuntimeError(f"No ClarifyCodeBench tasks loaded from {args.data_path}")
    tasks_by_id = {t.task_id: t for t in tasks}

    cached_outcomes: dict[tuple[str, str], TaskOutcome] = {}
    spent_init = 0.0
    if args.checkpoint is not None and args.checkpoint.is_file():
        for line in args.checkpoint.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
                arm_k = str(rec["arm"])
                raw_o = dict(rec["outcome"])
                out_obj = TaskOutcome(**raw_o)
            except (json.JSONDecodeError, KeyError, TypeError):
                continue
            if out_obj.finished and not (out_obj.api_error or out_obj.judge_error or out_obj.budget_skipped):
                cached_outcomes[(arm_k, out_obj.task_id)] = out_obj
            spent_init += _estimate_cost(
                out_obj.worker_prompt_tokens,
                out_obj.worker_cached_tokens,
                out_obj.worker_completion_tokens,
                args.price_in,
                args.price_out,
            ) + _estimate_cost(
                out_obj.judge_prompt_tokens,
                out_obj.judge_cached_tokens,
                out_obj.judge_completion_tokens,
                args.judge_price_in,
                args.judge_price_out,
            )
        print(
            f"[checkpoint] resumed {len(cached_outcomes)} valid outcomes "
            f"(prior est. spend=${spent_init:.4f})",
            file=sys.stderr,
            flush=True,
        )

    spend_lock = threading.Lock()
    ckpt_lock = threading.Lock()
    spent_usd = [spent_init]
    results_by_arm: dict[str, list[TaskOutcome]] = {}
    if args.checkpoint is not None:
        args.checkpoint.parent.mkdir(parents=True, exist_ok=True)

    for arm in arms:
        arm_results: dict[str, TaskOutcome] = {}
        todo_tasks: list[ClarifyTask] = []
        for t in tasks:
            prev = cached_outcomes.get((arm, t.task_id))
            if prev is not None:
                arm_results[t.task_id] = prev
            else:
                todo_tasks.append(t)

        done_count = len(arm_results)
        if todo_tasks:
            with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
                fut_map = {
                    pool.submit(
                        run_single_task,
                        mode=args.mode,
                        arm=arm,  # type: ignore[arg-type]
                        task=task,
                        max_turns=args.max_turns,
                        consistency=args.consistency,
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
                        judge_disable_thinking=args.judge_disable_thinking,
                    ): task
                    for task in todo_tasks
                }
                for fut in concurrent.futures.as_completed(fut_map):
                    outcome = fut.result()
                    arm_results[outcome.task_id] = outcome
                    done_count += 1
                    if args.checkpoint is not None:
                        line = json.dumps({"arm": arm, "outcome": outcome.__dict__}, ensure_ascii=False)
                        line = _redact_secrets(line, secrets)
                        with ckpt_lock, args.checkpoint.open("a", encoding="utf-8") as fh:
                            fh.write(line + "\n")
                            fh.flush()
                    if done_count % 10 == 0 or done_count == len(tasks):
                        print(
                            f"[progress] arm={arm} {done_count}/{len(tasks)} "
                            f"spend=${spent_usd[0]:.4f}",
                            file=sys.stderr,
                            flush=True,
                        )
        results_by_arm[arm] = [arm_results[t.task_id] for t in tasks]

    if args.export_ccb_dir is not None:
        export_ccb_jsonl(args.export_ccb_dir, results_by_arm, tasks_by_id)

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
        paired_comparisons(results_by_arm, "generic_architect")
        if "generic_architect" in results_by_arm
        else {}
    )
    valid_spend = sum(float(s["total_cost_usd"]) for s in summaries.values())
    cum_spend = round(spent_usd[0], 6)
    report: dict[str, Any] = {
        "benchmark": "ClarifyCodeBench (arXiv:2607.00711)",
        "mode": args.mode,
        "stratified_n": args.stratified_n,
        "max_turns": args.max_turns,
        "consistency": args.consistency,
        "model": args.model,
        "judge_model": args.judge_model,
        "worker_max_tokens": args.max_tokens,
        "disable_thinking": args.disable_thinking,
        "tasks_count": len(tasks),
        "valid_spend_usd": round(valid_spend, 6),
        "cumulative_spend_usd": cum_spend,
        "total_spend_usd": cum_spend,
        "summaries": summaries,
        "comparisons_vs_bare": comp_bare,
        "comparisons_vs_generic_architect": comp_generic,
        "trials": {
            arm: [
                {k: v for k, v in o.__dict__.items() if k not in ("response_contents", "final_code")}
                for o in outs
            ]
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
