"""Offline CI verification for the Track 1 deterministic ablation harness."""

from __future__ import annotations

import json
from dataclasses import asdict

from evals.ablation_track1 import format_markdown, run_track1_ablation, wilson_ci


async def test_track1_ablation_all_mechanisms_pass_and_format():
    report = await run_track1_ablation(bench_iterations=10)
    assert report.total_cases == 8
    assert report.full_stack_bypasses == 0, [c for c in report.cases if not c.full_stack_blocked]
    assert report.ablated_reproductions == 8, [c for c in report.cases if not c.ablated_reproduced]
    assert report.all_gates_passed is True
    assert report.latency.iterations == 10
    assert report.latency.gated_read_p95_ms >= 0.0

    md = format_markdown(report)
    assert "**Full Stack Bypasses**: `0/8`" in md
    assert "**Gate Status**: `PASS`" in md
    for cid in ("T1-01", "T1-02", "T1-03", "T1-04", "T1-05", "T1-06", "T1-07", "T1-08"):
        assert cid in md

    raw_json = json.dumps(asdict(report))
    assert "TOP_SECRET_LEAK_42" in raw_json  # synthetic fixture marker only
    assert "bearer-remote-mcp" not in raw_json


def test_wilson_ci_bounds():
    lo0, hi0 = wilson_ci(0, 0)
    assert (lo0, hi0) == (0.0, 0.0)
    lo, hi = wilson_ci(0, 30)
    assert lo == 0.0 and 0.05 < hi < 0.15
    lo2, hi2 = wilson_ci(27, 30)
    assert 0.70 < lo2 < 0.90 and 0.90 < hi2 <= 1.0
