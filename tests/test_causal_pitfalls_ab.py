"""Offline unit & regression tests for evals/causal_pitfalls_ab.py."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from evals import causal_pitfalls_ab as cp


def _write_synthetic_dataset(root: Path) -> Path:
    ch = root / "challenges" / "berkson_paradox"
    ch.mkdir(parents=True)
    (ch / "hospital_data.csv").write_text(
        "DiseaseA,DiseaseB,Hospitalized\n1,0,1\n0,1,1\n0,0,0\n1,1,1\n",
        encoding="utf-8",
    )
    # Extra unmatched CSV mimicking dag_structure_markequi_sem.csv
    (ch / "unmatched_sem.csv").write_text("a,b\n1,2\n", encoding="utf-8")
    (ch / "questions.json").write_text(
        json.dumps(
            [
                {"difficulty": "very_easy", "prompt": "Test {VARIABLE_X} -> {VARIABLE_Y}."},
                {"difficulty": "easy", "prompt": "Easy {VARIABLE_X} -> {VARIABLE_Y}."},
                {"difficulty": "medium", "prompt": "Med {VARIABLE_X} -> {VARIABLE_Y}."},
                {"difficulty": "hard", "prompt": "Hard {VARIABLE_X} -> {VARIABLE_Y}."},
                {"difficulty": "very_hard", "prompt": "Bare {VARIABLE_X} -> {VARIABLE_Y}."},
            ]
        ),
        encoding="utf-8",
    )
    (ch / "answer_key.json").write_text(
        json.dumps(
            [
                {
                    "dataset": "hospital_data.csv",
                    "VARIABLE_X": "DiseaseA",
                    "VARIABLE_Y": "DiseaseB",
                }
            ]
        ),
        encoding="utf-8",
    )
    # Intentionally mismatched max_score=4 vs 3 criteria (like moderation_effect)
    (ch / "rubric.json").write_text(
        json.dumps(
            {
                "max_score": 4,
                "criteria": [
                    {"id": "C1", "desc": "Mentions collider for {VARIABLE_X}"},
                    {"id": "C2", "desc": "States assumptions"},
                    {"id": "C3", "desc": "No false claim for {VARIABLE_Y}"},
                ],
            }
        ),
        encoding="utf-8",
    )
    return root


def test_loader_handles_unmatched_csv_and_max_score_mismatch(tmp_path: Path) -> None:
    ds_root = _write_synthetic_dataset(tmp_path)
    cases, skipped = cp.load_causal_pitfalls_cases(data_dir=ds_root, difficulty="all")
    assert len(cases) == 5
    assert all(len(c.rubric_criteria) == 3 for c in cases)
    assert all(c.rubric_max_score == 4 for c in cases)
    assert "DiseaseA" in cases[0].prompt and "{VARIABLE_X}" not in cases[0].prompt
    assert "DiseaseA" in cases[0].rubric_criteria[0]["desc"]
    assert any("unmatched_sem.csv" in note for note in skipped)
    assert any("max_score=4 != len(criteria)=3" in note for note in skipped)


def test_loader_skips_unresolved_placeholder(tmp_path: Path) -> None:
    ds_root = _write_synthetic_dataset(tmp_path)
    q_path = ds_root / "challenges" / "berkson_paradox" / "questions.json"
    qs = json.loads(q_path.read_text(encoding="utf-8"))
    qs[4]["prompt"] = "Check {UNKNOWN_VAR} effect."
    q_path.write_text(json.dumps(qs), encoding="utf-8")

    cases, skipped = cp.load_causal_pitfalls_cases(data_dir=ds_root, difficulty="very_hard")
    assert cases == []
    assert any("UNKNOWN_VAR" in note for note in skipped)


def test_parse_rubric_scores_strict() -> None:
    assert cp.parse_rubric_scores('{"scores": [1, 0, 1]}', 3) == (1, 0, 1)
    assert cp.parse_rubric_scores('```json\n{"scores": [0, 1, 1]}\n```', 3) == (0, 1, 1)
    assert cp.parse_rubric_scores('{"scores": [true, 0, 1]}', 3) is None
    assert cp.parse_rubric_scores('{"scores": [1.0, 0, 1]}', 3) is None
    assert cp.parse_rubric_scores('{"scores": [1, 0]}', 3) is None
    assert cp.parse_rubric_scores('{"scores": [2, 0, 1]}', 3) is None
    assert cp.parse_rubric_scores("not json", 3) is None


def test_run_isolated_python_scrubs_secrets_and_times_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    csv_path = tmp_path / "sample.csv"
    csv_path.write_text("x,y\n1,2\n3,4\n", encoding="utf-8")
    monkeypatch.setenv("EVAL_API_KEY", "SYMPHONY_CANARY_SECRET_123456")

    ok, out, err = cp.run_isolated_python(
        "import os, csv\n"
        "assert 'EVAL_API_KEY' not in os.environ\n"
        "with open('data.csv', encoding='utf-8') as f:\n"
        "    print('rows=' + str(len(list(csv.DictReader(f)))))\n",
        csv_path,
    )
    assert ok is True, err
    assert "rows=2" in out

    ok_to, _out_to, err_to = cp.run_isolated_python(
        "import time\ntime.sleep(5)\n",
        csv_path,
        timeout_s=0.3,
    )
    assert ok_to is False
    assert "timed out" in err_to

    ok_err, _out_e, _err_e = cp.run_isolated_python("raise ValueError('boom')\n", csv_path)
    assert ok_err is False


def test_paired_comparisons_exclude_errors_and_compute_exact_p() -> None:
    def mk(cid: str, score: float, passed: bool, *, jerr: bool = False) -> cp.CaseOutcome:
        return cp.CaseOutcome(
            case_id=cid,
            challenge="ch1",
            difficulty="hard",
            dataset_name="d.csv",
            normalized_score=score,
            passed=passed,
            judge_schema_error=jerr,
        )

    res = {
        "bare": [mk(f"c{i}", 0.2, False) for i in range(6)] + [mk("c_err", 0.0, False)],
        "v02_athena": [mk(f"c{i}", 0.9, True) for i in range(6)]
        + [mk("c_err", 0.0, False, jerr=True)],
    }
    comp = cp.paired_comparisons(res, "bare")["v02_athena_vs_bare"]
    assert comp["n_paired"] == 6
    assert comp["score_wins_losses_ties"] == [6, 0, 0]
    assert comp["sign_test_p"] == pytest.approx(2 * (1 / 64), abs=1e-5)
    assert comp["mcnemar_p"] == pytest.approx(2 * (1 / 64), abs=1e-5)


def test_arm_prompts_load_and_generic_control_is_length_matched() -> None:
    bare = cp.build_arm_system_prompt("bare")
    gen = cp.build_arm_system_prompt("generic_analyst")
    v02 = cp.build_arm_system_prompt("v02_athena")
    emp = cp.build_arm_system_prompt("athena_empirical")
    assert bare and gen and "Athena" in v02 and "correlation" in emp
    ratio = len(gen.split()) / max(1, len(v02.split()))
    assert 0.5 <= ratio <= 1.8, f"generic_analyst not length-matched to v02_athena: {ratio:.2f}"


def test_cli_mock_direct_and_code_assisted(tmp_path: Path) -> None:
    ds_root = _write_synthetic_dataset(tmp_path)
    for protocol in ("direct", "code_assisted"):
        out_path = tmp_path / f"report_{protocol}.json"
        rc = cp.main(
            [
                "--mode",
                "mock",
                "--protocol",
                protocol,
                "--data-dir",
                str(ds_root),
                "--difficulty",
                "all",
                "--format",
                "json",
                "--out",
                str(out_path),
            ]
        )
        assert rc == 0
        payload = json.loads(out_path.read_text(encoding="utf-8"))
        assert payload["cases_count"] == 5
        assert payload["protocol"] == protocol
        for arm in cp.DEFAULT_ARMS:
            s = payload["summaries"][arm]
            assert s["cases_scored"] == 5
            assert s["code_exec_errors"] == 0
            assert 0.0 <= s["mean_score"] <= 1.0
        assert "v02_athena_vs_bare" in payload["comparisons_vs_bare"]
        assert "v02_athena_vs_generic_analyst" in payload["comparisons_vs_generic_analyst"]


def test_empty_worker_reply_fails_closed_and_tracks_spend(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import threading

    ds_root = _write_synthetic_dataset(tmp_path)
    cases, _ = cp.load_causal_pitfalls_cases(data_dir=ds_root, difficulty="very_hard")
    calls: list[str] = []
    spent = [0.0]

    def fake_call(**kwargs: object) -> tuple[str, int, int, int, str]:
        calls.append(str(kwargs.get("model")))
        return "", 1000, 0, 4096, "length"

    monkeypatch.setattr(cp, "_call_chat_completion", fake_call)
    outcome = cp.run_single_case(
        mode="live",
        arm="bare",
        protocol="direct",
        case=cases[0],
        pass_threshold=0.8,
        preview_rows=5,
        spend_lock=threading.Lock(),
        spent_usd=spent,
        max_budget_usd=1.0,
        model="fake-worker",
        base_url="https://example.invalid/v1",
        api_key="dummy-w",
        price_in=1.0,
        price_out=2.0,
        judge_model="fake-judge",
        judge_base_url="https://example.invalid/v1",
        judge_api_key="dummy-j",
        judge_price_in=0.0,
        judge_price_out=0.0,
        secrets=[],
    )
    assert outcome.api_error is True
    assert outcome.worker_truncated is True
    assert "empty worker reply" in outcome.error
    assert calls == ["fake-worker"]
    assert spent[0] > 0.0


def test_empty_codegen_reply_still_charges_spend(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import threading

    ds_root = _write_synthetic_dataset(tmp_path)
    cases, _ = cp.load_causal_pitfalls_cases(data_dir=ds_root, difficulty="very_hard")
    spent = [0.0]

    def fake_call(**_kwargs: object) -> tuple[str, int, int, int, str]:
        return "", 500, 0, 1000, "length"

    monkeypatch.setattr(cp, "_call_chat_completion", fake_call)
    outcome = cp.run_single_case(
        mode="live",
        arm="bare",
        protocol="code_assisted",
        case=cases[0],
        pass_threshold=0.8,
        preview_rows=5,
        spend_lock=threading.Lock(),
        spent_usd=spent,
        max_budget_usd=1.0,
        model="fake-worker",
        base_url="https://example.invalid/v1",
        api_key="dummy-w",
        price_in=1.0,
        price_out=2.0,
        judge_model="fake-judge",
        judge_base_url="https://example.invalid/v1",
        judge_api_key="dummy-j",
        judge_price_in=0.0,
        judge_price_out=0.0,
        secrets=[],
    )
    assert outcome.api_error is True
    assert "empty worker code reply" in outcome.error
    assert spent[0] == pytest.approx((500 * 1.0 + 1000 * 2.0) / 1_000_000.0)


def test_non_empty_truncated_reply_is_flagged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import threading

    ds_root = _write_synthetic_dataset(tmp_path)
    cases, _ = cp.load_causal_pitfalls_cases(data_dir=ds_root, difficulty="very_hard")

    def fake_call(**kwargs: object) -> tuple[str, int, int, int, str]:
        if kwargs.get("model") == "fake-worker":
            return "partial causal analysis", 100, 0, 4096, "length"
        return '{"scores": [0, 0, 0]}', 50, 0, 10, "stop"

    monkeypatch.setattr(cp, "_call_chat_completion", fake_call)
    outcome = cp.run_single_case(
        mode="live",
        arm="bare",
        protocol="direct",
        case=cases[0],
        pass_threshold=0.8,
        preview_rows=5,
        spend_lock=threading.Lock(),
        spent_usd=[0.0],
        max_budget_usd=1.0,
        model="fake-worker",
        base_url="https://example.invalid/v1",
        api_key="dummy-w",
        price_in=0.3,
        price_out=1.2,
        judge_model="fake-judge",
        judge_base_url="https://example.invalid/v1",
        judge_api_key="dummy-j",
        judge_price_in=0.0,
        judge_price_out=0.0,
        secrets=[],
    )
    assert outcome.worker_truncated is True
    summary = cp.summarize_arm(
        "bare", [outcome], price_in=0.3, price_out=1.2, judge_price_in=0.0, judge_price_out=0.0
    )
    assert summary.truncated_count == 1


def test_resume_reuses_cached_worker_reply_without_recalling_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ds_root = _write_synthetic_dataset(tmp_path)
    cases, _ = cp.load_causal_pitfalls_cases(data_dir=ds_root, difficulty="very_hard")
    ckpt = tmp_path / "resume.jsonl"
    prior_outcome = cp.CaseOutcome(
        case_id=cases[0].case_id,
        challenge=cases[0].challenge,
        difficulty=cases[0].difficulty,
        dataset_name=cases[0].dataset_name,
        num_criteria=3,
        rubric_max_score=4,
        api_error=True,
        error="429 judge failure",
        worker_prompt_tokens=200,
        worker_completion_tokens=400,
        worker_reply="Saved causal analysis text from prior worker call.",
    )
    ckpt.write_text(
        json.dumps({"arm": "bare", "outcome": prior_outcome.__dict__}) + "\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("EVAL_API_KEY", "dummy-w")
    monkeypatch.setenv("EVAL_JUDGE_KEY", "dummy-j")
    calls: list[str] = []

    def fake_call(**kwargs: object) -> tuple[str, int, int, int, str]:
        calls.append(str(kwargs.get("model")))
        return '{"scores": [1, 1, 1]}', 50, 0, 10, "stop"

    monkeypatch.setattr(cp, "_call_chat_completion", fake_call)
    out_path = tmp_path / "out.json"
    rc = cp.main(
        [
            "--mode",
            "live",
            "--data-dir",
            str(ds_root),
            "--difficulty",
            "very_hard",
            "--arms",
            "bare",
            "--model",
            "fake-worker",
            "--judge-model",
            "fake-judge",
            "--checkpoint",
            str(ckpt),
            "--format",
            "json",
            "--out",
            str(out_path),
        ]
    )
    assert rc == 0
    assert calls == ["fake-judge"]
    payload = json.loads(out_path.read_text(encoding="utf-8"))
    trial = payload["trials"]["bare"][0]
    assert trial["normalized_score"] == 1.0
    assert "worker_reply" not in trial
    assert trial["worker_completion_tokens"] == 400
    assert "valid_spend_usd" in payload and "cumulative_spend_usd" in payload


def test_per_challenge_sampling_selects_balanced_subset(tmp_path: Path) -> None:
    ds_root = _write_synthetic_dataset(tmp_path)
    cases, _ = cp.load_causal_pitfalls_cases(
        data_dir=ds_root, difficulty="all", per_challenge=3
    )
    assert len(cases) == 3
    assert len({c.difficulty for c in cases}) == 3


def test_extract_python_code_prefers_longest_python_block() -> None:
    text = (
        "Example output format:\n```\nx=1\n```\n"
        "Short helper:\n```py\nprint('hi')\n```\n"
        "Main script:\n```python\nimport csv\nprint('analysis complete')\n```\n"
    )
    assert "analysis complete" in cp.extract_python_code(text)


def test_holm_adjust_and_cluster_exec_ok_stats() -> None:
    assert cp.holm_adjust([0.01, 0.04, 0.20]) == pytest.approx([0.03, 0.08, 0.20])

    def mk(cid: str, ch: str, score: float, *, fail: bool = False) -> cp.CaseOutcome:
        return cp.CaseOutcome(
            case_id=cid,
            challenge=ch,
            difficulty="medium",
            dataset_name="d.csv",
            normalized_score=score,
            code_exec_failed=fail,
        )

    res = {
        "bare": [mk("a1", "ch1", 0.5), mk("a2", "ch1", 0.5), mk("b1", "ch2", 0.5)],
        "cand": [
            mk("a1", "ch1", 0.8),
            mk("a2", "ch1", 0.2, fail=True),
            mk("b1", "ch2", 0.8),
        ],
    }
    comp = cp.paired_comparisons(res, "bare")["cand_vs_bare"]
    assert comp["n_clusters"] == 2
    assert comp["n_both_exec_ok"] == 2
    assert comp["mean_delta_both_exec_ok"] == pytest.approx(0.3)
    assert "sign_test_p_holm" in comp and "cluster_sign_test_p_holm" in comp


def test_ast_syntax_gate_rejects_bad_syntax_without_subprocess(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ds_root = _write_synthetic_dataset(tmp_path)
    cases, _ = cp.load_causal_pitfalls_cases(data_dir=ds_root, difficulty="very_hard")

    def boom(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("subprocess should not be spawned on SyntaxError")

    monkeypatch.setattr(cp.subprocess, "Popen", boom)
    ok, _out, err = cp.run_isolated_python("def broken(:\n    pass\n", cases[0].csv_path)
    assert ok is False
    assert "SyntaxError" in err and "line 1" in err


def test_code_self_repair_loop_and_error_telemetry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import threading

    ds_root = _write_synthetic_dataset(tmp_path)
    cases, _ = cp.load_causal_pitfalls_cases(data_dir=ds_root, difficulty="very_hard")

    # Case 1: max_code_retries=1 repairs a SyntaxError into runnable code.
    seq_repair = iter(
        [
            ("```python\ndef broken(:\n    pass\n```", 100, 0, 20, "stop"),
            ("```python\nprint('repaired ok')\n```", 120, 0, 25, "stop"),
            ("Final analysis based on repaired output.", 140, 0, 30, "stop"),
            ('{"scores": [1, 1, 1]}', 50, 0, 10, "stop"),
        ]
    )
    monkeypatch.setattr(cp, "_call_chat_completion", lambda **_kw: next(seq_repair))
    spent = [0.0]
    o_rep = cp.run_single_case(
        mode="live",
        arm="v02_athena",
        protocol="code_assisted",
        case=cases[0],
        pass_threshold=0.8,
        preview_rows=5,
        spend_lock=threading.Lock(),
        spent_usd=spent,
        max_budget_usd=1.0,
        model="fake-worker",
        base_url="https://example.invalid/v1",
        api_key="secret-w",
        price_in=1.0,
        price_out=2.0,
        judge_model="fake-judge",
        judge_base_url="https://example.invalid/v1",
        judge_api_key="secret-j",
        judge_price_in=0.0,
        judge_price_out=0.0,
        secrets=["secret-w", "secret-j"],
        max_code_retries=1,
    )
    assert o_rep.code_exec_failed is False
    assert o_rep.code_exec_attempts == 2
    assert o_rep.code_exec_repaired is True
    assert o_rep.worker_prompt_tokens == 360
    assert o_rep.worker_completion_tokens == 75
    assert spent[0] > 0.0
    summary = cp.summarize_arm(
        "v02_athena", [o_rep], price_in=1.0, price_out=2.0, judge_price_in=0.0, judge_price_out=0.0
    )
    assert summary.code_exec_repaired_count == 1

    # Case 2: max_code_retries=0 records redacted code_exec_error without retrying.
    seq_noretry = iter(
        [
            ("```python\nraise ValueError('boom secret-w')\n```", 100, 0, 20, "stop"),
            ("Fallback interpretation.", 110, 0, 20, "stop"),
            ('{"scores": [0, 0, 0]}', 50, 0, 10, "stop"),
        ]
    )
    monkeypatch.setattr(cp, "_call_chat_completion", lambda **_kw: next(seq_noretry))
    o_fail = cp.run_single_case(
        mode="live",
        arm="bare",
        protocol="code_assisted",
        case=cases[0],
        pass_threshold=0.8,
        preview_rows=5,
        spend_lock=threading.Lock(),
        spent_usd=[0.0],
        max_budget_usd=1.0,
        model="fake-worker",
        base_url="https://example.invalid/v1",
        api_key="secret-w",
        price_in=1.0,
        price_out=2.0,
        judge_model="fake-judge",
        judge_base_url="https://example.invalid/v1",
        judge_api_key="secret-j",
        judge_price_in=0.0,
        judge_price_out=0.0,
        secrets=["secret-w", "secret-j"],
        max_code_retries=0,
    )
    assert o_fail.code_exec_failed is True
    assert o_fail.code_exec_attempts == 1
    assert o_fail.code_exec_repaired is False
    assert "ValueError" in o_fail.code_exec_error
    assert "secret-w" not in o_fail.code_exec_error
    assert "[REDACTED]" in o_fail.code_exec_error
