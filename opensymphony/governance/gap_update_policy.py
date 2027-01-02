from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass
from enum import Enum


class PolicyVerdict(str, Enum):
    READY_FOR_HITL = "READY_FOR_HITL"
    REJECT_INSUFFICIENT_RECURRENCE = "REJECT_INSUFFICIENT_RECURRENCE"
    REJECT_BURST_OVERFIT = "REJECT_BURST_OVERFIT"
    REJECT_PRECISION_REGRESSION = "REJECT_PRECISION_REGRESSION"
    REJECT_DEFINITION_BLOAT = "REJECT_DEFINITION_BLOAT"
    REJECT_IMMUTABLE_SECTION_TAMPERED = "REJECT_IMMUTABLE_SECTION_TAMPERED"


@dataclass(frozen=True)
class GapEvidence:
    trace_id: str
    task_id: str
    root_commit: str
    timestamp_epoch: int
    exit_code: int | None


@dataclass(frozen=True)
class BacktestMetrics:
    """在冻结的历史标注集上，对比旧/新 Gap Definition 的实测指标。"""
    baseline_recall: float
    candidate_recall: float
    baseline_fp_rate: float
    candidate_fp_rate: float
    negative_sample_count: int
    corpus_hash: str  # 冻结回测语料集的 SHA-256（64 位十六进制）


@dataclass(frozen=True)
class GapRevisionProposal:
    current_text: str
    proposed_text: str
    evidences: tuple[GapEvidence, ...]
    metrics: BacktestMetrics


@dataclass(frozen=True)
class PolicyResult:
    verdict: PolicyVerdict
    reason: str
    state_hash: str


IMMUTABLE_MARKER = "## 2. 硬排除红线（IMMUTABLE_EXCLUSIONS — 禁止删改）"
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
MIN_DISTINCT_TASKS = 3
MIN_DISTINCT_COMMITS = 2
MIN_SPAN_SECONDS = 24 * 3600
MAX_DEFINITION_LINES = 80
MAX_DEFINITION_CHARS = 8000
MIN_NEGATIVE_SAMPLES = 20
MAX_FP_RATE_DELTA = 0.02
MIN_RECALL_GAIN = 0.01


def _extract_immutable_block(text: str) -> str:
    if not isinstance(text, str) or IMMUTABLE_MARKER not in text:
        return ""
    return text.split(IMMUTABLE_MARKER, maxsplit=1)[1].strip()


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_valid_probability(value: float) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and 0.0 <= value <= 1.0


def _canonical_json_scalar(value: object) -> object:
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if math.isfinite(value):
            return value + 0.0  # 归一 -0.0 -> 0.0
        return {"__nonfinite__": str(value)}
    return {"__repr__": repr(value)}


def _canonical_metric(value: object) -> object:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        f = float(value)
        if math.isfinite(f):
            return f + 0.0  # 归一 0 / 0.0 / -0.0
        return {"__nonfinite__": str(f)}
    return _canonical_json_scalar(value)


def _compute_state_hash(proposal: GapRevisionProposal) -> str:
    canonical_items: dict[str, list[object]] = {}
    for e in proposal.evidences:
        item: list[object] = [
            e.trace_id.strip() if isinstance(e.trace_id, str) else _canonical_json_scalar(e.trace_id),
            e.task_id.strip() if isinstance(e.task_id, str) else _canonical_json_scalar(e.task_id),
            e.root_commit.strip() if isinstance(e.root_commit, str) else _canonical_json_scalar(e.root_commit),
            _canonical_json_scalar(e.timestamp_epoch),
            _canonical_json_scalar(e.exit_code),
        ]
        key = json.dumps(item, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        canonical_items[key] = item
    canonical_evidences = [canonical_items[k] for k in sorted(canonical_items)]

    m = proposal.metrics
    payload = {
        "current_text": _canonical_json_scalar(proposal.current_text),
        "proposed_text": _canonical_json_scalar(proposal.proposed_text),
        "metrics": {
            "baseline_recall": _canonical_metric(m.baseline_recall),
            "candidate_recall": _canonical_metric(m.candidate_recall),
            "baseline_fp_rate": _canonical_metric(m.baseline_fp_rate),
            "candidate_fp_rate": _canonical_metric(m.candidate_fp_rate),
            "negative_sample_count": _canonical_json_scalar(m.negative_sample_count),
            "corpus_hash": _canonical_json_scalar(m.corpus_hash),
        },
        "evidences": canonical_evidences,
    }
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def evaluate_gap_update(proposal: GapRevisionProposal) -> PolicyResult:
    """确定性 Update Policy：全部门禁通过后才允许进入 HITL 审批，永不自动合入。"""
    state_hash = _compute_state_hash(proposal)

    # Gate 1: 不可变排除红线防篡改
    old_immutable = _extract_immutable_block(proposal.current_text)
    new_immutable = _extract_immutable_block(proposal.proposed_text)
    if not old_immutable or old_immutable != new_immutable:
        return PolicyResult(
            PolicyVerdict.REJECT_IMMUTABLE_SECTION_TAMPERED,
            "IMMUTABLE_EXCLUSIONS 区块被修改或缺失，触发硬阻断。",
            state_hash,
        )

    # Gate 2: 篇幅上限（防纯文本定义越写越宽或超长单行导致规则漂移）
    proposed_lines = [ln for ln in proposal.proposed_text.splitlines() if ln.strip()]
    if len(proposed_lines) > MAX_DEFINITION_LINES or len(proposal.proposed_text) > MAX_DEFINITION_CHARS:
        return PolicyResult(
            PolicyVerdict.REJECT_DEFINITION_BLOAT,
            f"修订后篇幅超限（行数 {len(proposed_lines)}/{MAX_DEFINITION_LINES}，字符数 {len(proposal.proposed_text)}/{MAX_DEFINITION_CHARS}），拒绝规则膨胀。",
            state_hash,
        )

    # Gate 3: 跨任务、跨提交、去重 trace 复现门禁
    if any(
        not isinstance(e.trace_id, str)
        or not isinstance(e.task_id, str)
        or not isinstance(e.root_commit, str)
        or not e.trace_id.strip()
        or not e.task_id.strip()
        or not e.root_commit.strip()
        for e in proposal.evidences
    ):
        return PolicyResult(
            PolicyVerdict.REJECT_INSUFFICIENT_RECURRENCE,
            "存在空的或非字符串类型的 trace_id / task_id / root_commit，触发 Fail-Closed 拒止。",
            state_hash,
        )

    if any(not _is_strict_int(e.timestamp_epoch) or e.timestamp_epoch <= 0 for e in proposal.evidences):
        return PolicyResult(
            PolicyVerdict.REJECT_INSUFFICIENT_RECURRENCE,
            "存在非正整数类型的 timestamp_epoch（含 0 哨兵值），触发 Fail-Closed 拒止。",
            state_hash,
        )

    if any(e.exit_code is not None and not _is_strict_int(e.exit_code) for e in proposal.evidences):
        return PolicyResult(
            PolicyVerdict.REJECT_INSUFFICIENT_RECURRENCE,
            "存在非法类型的 exit_code，触发 Fail-Closed 拒止。",
            state_hash,
        )

    distinct_traces = {e.trace_id.strip() for e in proposal.evidences}
    distinct_tasks = {e.task_id.strip() for e in proposal.evidences}
    distinct_commits = {e.root_commit.strip() for e in proposal.evidences}
    if (
        len(distinct_traces) < MIN_DISTINCT_TASKS
        or len(distinct_tasks) < MIN_DISTINCT_TASKS
        or len(distinct_commits) < MIN_DISTINCT_COMMITS
    ):
        return PolicyResult(
            PolicyVerdict.REJECT_INSUFFICIENT_RECURRENCE,
            f"独立证据不足：traces={len(distinct_traces)}, tasks={len(distinct_tasks)}, commits={len(distinct_commits)}。",
            state_hash,
        )

    timestamps = [e.timestamp_epoch for e in proposal.evidences]
    if (max(timestamps) - min(timestamps)) < MIN_SPAN_SECONDS:
        return PolicyResult(
            PolicyVerdict.REJECT_BURST_OVERFIT,
            "所有证据集中在 24 小时内，疑似单次集中试错噪音，拒绝写入长期标准。",
            state_hash,
        )

    # Gate 4: 语料哈希校验 + 数值合法性（防 NaN/越界绕过）+ 精确率/召回率回测门禁
    m = proposal.metrics
    if not isinstance(m.corpus_hash, str) or not SHA256_HEX_RE.match(m.corpus_hash):
        return PolicyResult(
            PolicyVerdict.REJECT_PRECISION_REGRESSION,
            "回测语料 corpus_hash 缺失或非合法 64 位 SHA-256，拒绝无溯源放行。",
            state_hash,
        )

    if not all(
        _is_valid_probability(v)
        for v in (m.baseline_recall, m.candidate_recall, m.baseline_fp_rate, m.candidate_fp_rate)
    ):
        return PolicyResult(
            PolicyVerdict.REJECT_PRECISION_REGRESSION,
            "回测指标包含 NaN、Inf 或超出 [0.0, 1.0] 的非法数值，触发 Fail-Closed 拒止。",
            state_hash,
        )

    if not _is_strict_int(m.negative_sample_count):
        return PolicyResult(
            PolicyVerdict.REJECT_PRECISION_REGRESSION,
            "黄金负样本数必须为非 bool 整数，触发 Fail-Closed 拒止。",
            state_hash,
        )

    if m.negative_sample_count < MIN_NEGATIVE_SAMPLES:
        return PolicyResult(
            PolicyVerdict.REJECT_PRECISION_REGRESSION,
            f"黄金负样本数不足 ({m.negative_sample_count} < {MIN_NEGATIVE_SAMPLES})，拒绝无回测放行。",
            state_hash,
        )

    fp_delta = round(m.candidate_fp_rate - m.baseline_fp_rate, 6)
    recall_gain = round(m.candidate_recall - m.baseline_recall, 6)
    if fp_delta > MAX_FP_RATE_DELTA or recall_gain < MIN_RECALL_GAIN:
        return PolicyResult(
            PolicyVerdict.REJECT_PRECISION_REGRESSION,
            f"回测未达标：recall_gain={recall_gain:+.6f}, fp_delta={fp_delta:+.6f}。",
            state_hash,
        )

    return PolicyResult(
        PolicyVerdict.READY_FOR_HITL,
        f"通过全部机械门禁 (recall_gain={recall_gain:+.6f}, fp_delta={fp_delta:+.6f})，已绑定语料与证据哈希待人类终审。",
        state_hash,
    )
