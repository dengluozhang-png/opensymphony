from __future__ import annotations

import math

import pytest

from opensymphony.governance.gap_update_policy import (
    IMMUTABLE_MARKER,
    MAX_DEFINITION_LINES,
    MIN_NEGATIVE_SAMPLES,
    MIN_SPAN_SECONDS,
    BacktestMetrics,
    GapEvidence,
    GapRevisionProposal,
    PolicyVerdict,
    evaluate_gap_update,
)

VALID_CORPUS_HASH = "a" * 64
ALT_CORPUS_HASH = "b" * 64

BASE_DEFINITION = f"""# OpenSymphony Gap Definition (v1.0)

## 1. 纳入标准
1. 重复审计打回
2. 静默人工接管

{IMMUTABLE_MARKER}
- 禁止单次偶发噪音写入
- 禁止性能拐杖诉求
- 禁止越权与降级安全
"""

VALID_PROPOSED = f"""# OpenSymphony Gap Definition (v1.1)

## 1. 纳入标准
1. 重复审计打回
2. 静默人工接管
3. 跨任务工具路由错配

{IMMUTABLE_MARKER}
- 禁止单次偶发噪音写入
- 禁止性能拐杖诉求
- 禁止越权与降级安全
"""


def make_evidences(
    *,
    distinct_tasks: int = 3,
    distinct_commits: int = 2,
    span_seconds: int = MIN_SPAN_SECONDS,
    duplicate_trace_id: bool = False,
) -> tuple[GapEvidence, ...]:
    base_ts = 1_767_225_600
    count = max(distinct_tasks, distinct_commits, 2)
    items: list[GapEvidence] = []
    for i in range(count):
        ts = base_ts + (span_seconds if i == count - 1 else i * 60)
        items.append(
            GapEvidence(
                trace_id="trace-dup" if duplicate_trace_id else f"trace-{i}",
                task_id=f"task-{i % distinct_tasks}",
                root_commit=f"commit-{i % distinct_commits}",
                timestamp_epoch=ts,
                exit_code=1,
            )
        )
    return tuple(items)


def make_metrics(
    *,
    baseline_recall: float = 0.60,
    candidate_recall: float = 0.72,
    baseline_fp_rate: float = 0.05,
    candidate_fp_rate: float = 0.06,
    negative_sample_count: int = MIN_NEGATIVE_SAMPLES,
    corpus_hash: str = VALID_CORPUS_HASH,
) -> BacktestMetrics:
    return BacktestMetrics(
        baseline_recall=baseline_recall,
        candidate_recall=candidate_recall,
        baseline_fp_rate=baseline_fp_rate,
        candidate_fp_rate=candidate_fp_rate,
        negative_sample_count=negative_sample_count,
        corpus_hash=corpus_hash,
    )


def test_ready_for_hitl_and_state_hash_binding() -> None:
    p1 = GapRevisionProposal(BASE_DEFINITION, VALID_PROPOSED, make_evidences(), make_metrics())
    p2 = GapRevisionProposal(BASE_DEFINITION, VALID_PROPOSED, tuple(reversed(make_evidences())), make_metrics())
    p_diff_corpus = GapRevisionProposal(
        BASE_DEFINITION, VALID_PROPOSED, make_evidences(), make_metrics(corpus_hash=ALT_CORPUS_HASH)
    )

    r1 = evaluate_gap_update(p1)
    r2 = evaluate_gap_update(p2)
    r_diff = evaluate_gap_update(p_diff_corpus)

    assert r1.verdict == PolicyVerdict.READY_FOR_HITL
    assert len(r1.state_hash) == 64
    assert r1.state_hash == r2.state_hash  # 证据顺序无关，确定性哈希
    assert r1.state_hash != r_diff.state_hash  # corpus_hash 变化必须改变 state_hash


def test_exact_ieee754_float_boundary_passes() -> None:
    # 0.07 - 0.05 在 IEEE-754 中为 0.020000000000000004，不能误杀合法边界提案
    metrics = make_metrics(
        baseline_recall=0.60,
        candidate_recall=0.61,
        baseline_fp_rate=0.05,
        candidate_fp_rate=0.07,
    )
    res = evaluate_gap_update(GapRevisionProposal(BASE_DEFINITION, VALID_PROPOSED, make_evidences(), metrics))
    assert res.verdict == PolicyVerdict.READY_FOR_HITL


@pytest.mark.parametrize(
    "bad_proposed",
    [
        f"# v1.1\n\n{IMMUTABLE_MARKER}\n- 禁止单次偶发噪音写入\n",
        "# v1.1\n\n## 1. 纳入标准\n- 所有问题都算缺口\n",
        BASE_DEFINITION.replace("禁止性能拐杖诉求", "允许临时性能拐杖"),
    ],
)
def test_reject_immutable_section_tampered(bad_proposed: str) -> None:
    res = evaluate_gap_update(GapRevisionProposal(BASE_DEFINITION, bad_proposed, make_evidences(), make_metrics()))
    assert res.verdict == PolicyVerdict.REJECT_IMMUTABLE_SECTION_TAMPERED


def test_reject_definition_bloat() -> None:
    filler = "\n".join(f"- 扩展规则 {i}" for i in range(MAX_DEFINITION_LINES))
    bloated = f"# v1.1\n{filler}\n\n{IMMUTABLE_MARKER}\n" + BASE_DEFINITION.split(IMMUTABLE_MARKER, 1)[1]
    res = evaluate_gap_update(GapRevisionProposal(BASE_DEFINITION, bloated, make_evidences(), make_metrics()))
    assert res.verdict == PolicyVerdict.REJECT_DEFINITION_BLOAT


@pytest.mark.parametrize(
    ("distinct_tasks", "distinct_commits", "duplicate_trace_id"),
    [
        (2, 2, False),
        (3, 1, False),
        (3, 2, True),  # 伪造多任务但复用同一 trace_id
    ],
)
def test_reject_insufficient_recurrence(
    distinct_tasks: int, distinct_commits: int, duplicate_trace_id: bool
) -> None:
    ev = make_evidences(
        distinct_tasks=distinct_tasks,
        distinct_commits=distinct_commits,
        duplicate_trace_id=duplicate_trace_id,
    )
    res = evaluate_gap_update(GapRevisionProposal(BASE_DEFINITION, VALID_PROPOSED, ev, make_metrics()))
    assert res.verdict == PolicyVerdict.REJECT_INSUFFICIENT_RECURRENCE


def test_reject_burst_overfit() -> None:
    ev = make_evidences(span_seconds=MIN_SPAN_SECONDS - 1)
    res = evaluate_gap_update(GapRevisionProposal(BASE_DEFINITION, VALID_PROPOSED, ev, make_metrics()))
    assert res.verdict == PolicyVerdict.REJECT_BURST_OVERFIT


@pytest.mark.parametrize(
    "metrics",
    [
        make_metrics(negative_sample_count=MIN_NEGATIVE_SAMPLES - 1),
        make_metrics(baseline_recall=0.50, candidate_recall=0.90, baseline_fp_rate=0.05, candidate_fp_rate=0.08),
        make_metrics(baseline_recall=0.70, candidate_recall=0.705, baseline_fp_rate=0.05, candidate_fp_rate=0.05),
        make_metrics(candidate_fp_rate=math.nan),
        make_metrics(candidate_recall=math.nan),
        make_metrics(baseline_fp_rate=math.inf),
        make_metrics(candidate_fp_rate=-0.01),
        make_metrics(candidate_recall=1.05),
        make_metrics(corpus_hash=""),
        make_metrics(corpus_hash="not-a-sha256"),
    ],
)
def test_reject_precision_regression_and_invalid_metrics(metrics: BacktestMetrics) -> None:
    res = evaluate_gap_update(GapRevisionProposal(BASE_DEFINITION, VALID_PROPOSED, make_evidences(), metrics))
    assert res.verdict == PolicyVerdict.REJECT_PRECISION_REGRESSION


def test_state_hash_binds_metrics_and_deduplicates_evidences() -> None:
    ev = make_evidences()
    p1 = GapRevisionProposal(
        BASE_DEFINITION,
        VALID_PROPOSED,
        ev,
        make_metrics(baseline_recall=0.50, candidate_recall=0.90, baseline_fp_rate=0.05, candidate_fp_rate=0.06, negative_sample_count=50),
    )
    p2 = GapRevisionProposal(
        BASE_DEFINITION,
        VALID_PROPOSED,
        ev,
        make_metrics(baseline_recall=0.50, candidate_recall=0.52, baseline_fp_rate=0.05, candidate_fp_rate=0.07, negative_sample_count=20),
    )
    p_dup_ev = GapRevisionProposal(
        BASE_DEFINITION,
        VALID_PROPOSED,
        ev + (ev[0],),
        make_metrics(baseline_recall=0.50, candidate_recall=0.90, baseline_fp_rate=0.05, candidate_fp_rate=0.06, negative_sample_count=50),
    )
    p_int_float_equiv = GapRevisionProposal(
        BASE_DEFINITION,
        VALID_PROPOSED,
        ev,
        make_metrics(baseline_recall=0, candidate_recall=1, baseline_fp_rate=0, candidate_fp_rate=0),  # type: ignore[arg-type]
    )
    p_float_equiv = GapRevisionProposal(
        BASE_DEFINITION,
        VALID_PROPOSED,
        ev,
        make_metrics(baseline_recall=0.0, candidate_recall=1.0, baseline_fp_rate=0.0, candidate_fp_rate=0.0),
    )

    r1 = evaluate_gap_update(p1)
    r2 = evaluate_gap_update(p2)
    r_dup = evaluate_gap_update(p_dup_ev)
    assert r1.verdict == PolicyVerdict.READY_FOR_HITL
    assert r2.verdict == PolicyVerdict.READY_FOR_HITL
    assert r1.state_hash != r2.state_hash
    assert r1.state_hash == r_dup.state_hash
    assert evaluate_gap_update(p_int_float_equiv).state_hash == evaluate_gap_update(p_float_equiv).state_hash


@pytest.mark.parametrize("bad_count", [math.inf, 25.5, True, False])
def test_reject_non_strict_int_negative_sample_count(bad_count: object) -> None:
    metrics = make_metrics(negative_sample_count=bad_count)  # type: ignore[arg-type]
    res = evaluate_gap_update(GapRevisionProposal(BASE_DEFINITION, VALID_PROPOSED, make_evidences(), metrics))
    assert res.verdict == PolicyVerdict.REJECT_PRECISION_REGRESSION


@pytest.mark.parametrize("bad_ts", [False, True, 1_767_225_600.5])
def test_reject_non_strict_int_timestamp_epoch(bad_ts: object) -> None:
    ev = list(make_evidences())
    ev[0] = GapEvidence(
        trace_id=ev[0].trace_id,
        task_id=ev[0].task_id,
        root_commit=ev[0].root_commit,
        timestamp_epoch=bad_ts,  # type: ignore[arg-type]
        exit_code=ev[0].exit_code,
    )
    res = evaluate_gap_update(GapRevisionProposal(BASE_DEFINITION, VALID_PROPOSED, tuple(ev), make_metrics()))
    assert res.verdict == PolicyVerdict.REJECT_INSUFFICIENT_RECURRENCE
