"""Offline unit & regression tests for evals/clarify_code_ab.py."""

from __future__ import annotations

import json
import math
import threading
from pathlib import Path

import pytest

from evals import clarify_code_ab as ccb


def _write_synthetic_ccb(tmp_path: Path) -> Path:
    data = tmp_path / "ClarifyCodeBench.jsonl"
    rows = []
    for k in (1, 2, 3):
        for j in range(3):
            rows.append(
                {
                    "task_id": f"t_{k}_{j}",
                    "question_id": f"q_{k}_{j}",
                    "keywords": [["Output Format", "Terminology", "Edge Cases"][j]],
                    "modified_content": f"Solve problem {k}_{j}.",
                    "qa_pairs": [
                        {"question": f"Key Q{i} for {k}_{j}?", "answer": f"Ans {i}"}
                        for i in range(k)
                    ],
                }
            )
    data.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return data


def test_official_tkqr_and_ora_formulas() -> None:
    assert ccb.calculate_tkqr([1, 0], 1) == pytest.approx(1.0)
    assert ccb.calculate_tkqr([0, 1, 0], 1) == pytest.approx((1 / math.log2(3)) / 1.0)
    assert ccb.calculate_tkqr([0, 0], 2) == 0.0
    assert ccb.calculate_ora(2, 2) == pytest.approx(1.0)
    # By design: sigma = 0.425 * K gives ~0.5 when |n - K| = 0.5 * K
    assert 0.45 <= ccb.calculate_ora(3, 2) <= 0.55
    assert ccb.calculate_ora(5, 2) < ccb.calculate_ora(3, 2)


def test_parse_turn_response_avoids_code_tag_prose_false_positive() -> None:
    q_with_prose = (
        "[QUESTION]Should the output follow the [CODE] block format or plain text?[/QUESTION]"
    )
    kind, payload = ccb.parse_turn_response(q_with_prose)
    assert kind == "question"
    assert "[CODE]" in payload

    kind_c, code = ccb.parse_turn_response("[CODE]\ndef main():\n    print(1)\nif __name__ == '__main__':\n    main()\n[/CODE]")
    assert kind_c == "code"
    assert "main()" in code and "if __name__" not in code

    kind_open, code_open = ccb.parse_turn_response("[CODE]\nprint(42)")
    assert kind_open == "code"
    assert "print(42)" in code_open

    kind_fence, code_fence = ccb.parse_turn_response("Here is it:\n```python\nprint(7)\n```")
    assert kind_fence == "code"
    assert "print(7)" in code_fence

    kind_inv, _ = ccb.parse_turn_response("I think we should check the inputs first.")
    assert kind_inv == "invalid"


def test_parse_yes_no_strict() -> None:
    assert ccb.parse_yes_no("yes") is True
    assert ccb.parse_yes_no("  YES. ") is True
    assert ccb.parse_yes_no("no") is False
    assert ccb.parse_yes_no("maybe") is None
    assert ccb.parse_yes_no("yes, they match") is None


def test_stratified_loader_balances_k_strata(tmp_path: Path) -> None:
    data = _write_synthetic_ccb(tmp_path)
    tasks = ccb.load_clarify_tasks(data_path=data, stratified_n=6, seed=7)
    assert len(tasks) == 6
    assert sorted(t.key_question_num for t in tasks) == [1, 1, 2, 2, 3, 3]


def test_arm_prompts_and_length_matched_control() -> None:
    bare = ccb.build_arm_system_prompt("bare")
    gen = ccb.build_arm_system_prompt("generic_architect")
    th = ccb.build_arm_system_prompt("v02_themis")
    tm = ccb.build_arm_system_prompt("themis_minimal")
    assert bare and gen and "Themis" in th and "conservative" in th and "Ambiguity Check" in tm
    gen_prefix = ccb.GENERIC_ARCHITECT_PREFIX.split()
    th_prefix = ccb._load_v02_themis_prefix().split()
    ratio = len(gen_prefix) / max(1, len(th_prefix))
    assert 0.6 <= ratio <= 1.6, f"generic_architect not length-matched to v02_themis: {ratio:.2f}"


def test_interactive_live_flow_exact_hit_and_truncation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = _write_synthetic_ccb(tmp_path)
    task = next(t for t in ccb.load_clarify_tasks(data) if t.key_question_num == 1)
    scripted = iter(
        [
            ("[QUESTION]What are the allowed input values?[/QUESTION]", 100, 0, 20, "stop"),
            ("yes", 50, 0, 2, "stop"),
            ("[CODE]\ndef main():\n    print(1)\nmain()\n[/CODE]", 150, 0, 30, "length"),
        ]
    )

    def fake_call(**_kwargs: object) -> tuple[str, int, int, int, str]:
        return next(scripted)

    monkeypatch.setattr(ccb, "_call_chat_completion", fake_call)
    spent = [0.0]
    out = ccb.run_single_task(
        mode="live",
        arm="v02_themis",
        task=task,
        max_turns=6,
        consistency=1,
        spend_lock=threading.Lock(),
        spent_usd=spent,
        max_budget_usd=1.0,
        model="fake-w",
        base_url="https://example.invalid/v1",
        api_key="dummy-w",
        price_in=1.0,
        price_out=2.0,
        judge_model="fake-j",
        judge_base_url="https://example.invalid/v1",
        judge_api_key="dummy-j",
        judge_price_in=1.0,
        judge_price_out=2.0,
        secrets=[],
    )
    assert out.finished is True and out.emitted_code is True
    assert out.worker_truncated is True
    assert out.n_questions == 1 and out.diff == 0
    assert out.tkqr == pytest.approx(1.0)
    assert out.ora == pytest.approx(1.0)
    assert out.recall == pytest.approx(1.0)
    assert spent[0] > 0.0


def test_empty_reply_and_bad_judge_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = _write_synthetic_ccb(tmp_path)
    task = ccb.load_clarify_tasks(data)[0]
    spent = [0.0]

    def fake_empty(**_kwargs: object) -> tuple[str, int, int, int, str]:
        return "", 100, 0, 500, "length"

    monkeypatch.setattr(ccb, "_call_chat_completion", fake_empty)
    o_empty = ccb.run_single_task(
        mode="live",
        arm="bare",
        task=task,
        max_turns=4,
        consistency=1,
        spend_lock=threading.Lock(),
        spent_usd=spent,
        max_budget_usd=1.0,
        model="w",
        base_url="https://example.invalid/v1",
        api_key="k",
        price_in=1.0,
        price_out=2.0,
        judge_model="j",
        judge_base_url="https://example.invalid/v1",
        judge_api_key="jk",
        judge_price_in=0.0,
        judge_price_out=0.0,
        secrets=[],
    )
    assert o_empty.api_error is True and o_empty.finished is False
    assert spent[0] > 0.0

    seq = iter(
        [
            ("[QUESTION]Any ambiguity?[/QUESTION]", 50, 0, 10, "stop"),
            ("maybe", 20, 0, 2, "stop"),
        ]
    )
    monkeypatch.setattr(ccb, "_call_chat_completion", lambda **_kw: next(seq))
    o_bad_j = ccb.run_single_task(
        mode="live",
        arm="bare",
        task=task,
        max_turns=4,
        consistency=1,
        spend_lock=threading.Lock(),
        spent_usd=[0.0],
        max_budget_usd=1.0,
        model="w",
        base_url="https://example.invalid/v1",
        api_key="k",
        price_in=1.0,
        price_out=2.0,
        judge_model="j",
        judge_base_url="https://example.invalid/v1",
        judge_api_key="jk",
        judge_price_in=0.0,
        judge_price_out=0.0,
        secrets=[],
    )
    assert o_bad_j.judge_error is True and o_bad_j.finished is False


def test_cli_mock_and_ccb_export(tmp_path: Path) -> None:
    data = _write_synthetic_ccb(tmp_path)
    out_json = tmp_path / "report.json"
    export_dir = tmp_path / "ccb_export"
    rc = ccb.main(
        [
            "--mode",
            "mock",
            "--data-path",
            str(data),
            "--stratified-n",
            "6",
            "--export-ccb-dir",
            str(export_dir),
            "--format",
            "json",
            "--out",
            str(out_json),
        ]
    )
    assert rc == 0
    payload = json.loads(out_json.read_text(encoding="utf-8"))
    assert payload["tasks_count"] == 6
    assert "valid_spend_usd" in payload and "cumulative_spend_usd" in payload
    assert "v02_themis_vs_bare" in payload["comparisons_vs_bare"]
    assert "tkqr_cluster_sign_p_holm" in payload["comparisons_vs_bare"]["v02_themis_vs_bare"]
    assert "v02_themis_vs_generic_architect" in payload["comparisons_vs_generic_architect"]
    exported = (export_dir / "v02_themis.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(exported) == 6
    rec = json.loads(exported[0])
    assert {"id", "task_id", "key_question_num", "hit_dict", "turns", "final_code", "finished"} <= set(rec)


def test_extract_code_preserves_non_main_entrypoint() -> None:
    src = '[CODE]\ndef solve():\n    print(123)\n\nif __name__ == "__main__":\n    solve()\n[/CODE]'
    kind, code = ccb.parse_turn_response(src)
    assert kind == "code"
    assert "if __name__ == \"__main__\":" in code
    assert "solve()" in code
    assert "main()" not in code


def test_judge_question_live_scans_unmatched_before_already_hit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    qa_pairs = [
        {"question": "Q0 old?", "answer": "A0"},
        {"question": "Q1 new?", "answer": "A1"},
    ]
    seen_prompts: list[str] = []

    def fake_call(**kwargs: object) -> tuple[str, int, int, int, str]:
        msgs = kwargs["messages"]
        assert isinstance(msgs, list)
        prompt = str(msgs[0]["content"])
        seen_prompts.append(prompt)
        # Match every question (simulating a broad follow-up covering both Q0 and Q1).
        return "yes", 10, 0, 1, "stop"

    monkeypatch.setattr(ccb, "_call_chat_completion", fake_call)
    outcome = ccb.TaskOutcome(
        task_id="t1", question_id="q1", primary_keyword="Behavior", key_question_num=2
    )
    hit, reply, matched = ccb._judge_question_live(
        model_question="Could you clarify both Q0 and Q1?",
        qa_pairs=qa_pairs,
        hit_questions={"Q0 old?"},
        judge_model="j",
        judge_base_url="https://example.invalid/v1",
        judge_api_key="k",
        consistency=1,
        judge_price_in=0.0,
        judge_price_out=0.0,
        spend_lock=threading.Lock(),
        spent_usd=[0.0],
        outcome=outcome,
    )
    assert hit == 1
    assert reply == "A1"
    assert matched == "Q1 new?"
    assert len(seen_prompts) == 1
    assert "Q1 new?" in seen_prompts[0]


def test_small_cluster_pooling_in_paired_comparisons() -> None:
    def _mk(tid: str, kw: str, tkqr: float, ora: float) -> ccb.TaskOutcome:
        return ccb.TaskOutcome(
            task_id=tid,
            question_id=tid,
            primary_keyword=kw,
            key_question_num=1,
            tkqr=tkqr,
            ora=ora,
            finished=True,
        )

    base = [
        _mk("a1", "Big", 0.0, 0.2),
        _mk("a2", "Big", 0.0, 0.2),
        _mk("a3", "Big", 0.0, 0.2),
        _mk("s1", "TinyA", 0.0, 0.5),
        _mk("s2", "TinyB", 0.0, 0.5),
    ]
    cand = [
        _mk("a1", "Big", 1.0, 0.8),
        _mk("a2", "Big", 1.0, 0.8),
        _mk("a3", "Big", 1.0, 0.8),
        _mk("s1", "TinyA", 0.0, 0.2),
        _mk("s2", "TinyB", 0.0, 0.9),
    ]
    comps = ccb.paired_comparisons({"bare": base, "v02_themis": cand}, "bare", min_cluster_size=3)
    c = comps["v02_themis_vs_bare"]
    assert c["n_clusters"] == 3
    assert c["n_clusters_pooled"] == 2
    assert "tkqr_cluster_pooled_sign_p_holm" in c
    assert "ora_cluster_pooled_sign_p_holm" in c


def test_themis_focused_opt_in_arm(tmp_path: Path) -> None:
    assert "themis_focused" not in ccb.DEFAULT_ARMS
    assert "themis_focused" in ccb.ALL_ARMS
    prompt = ccb.build_arm_system_prompt("themis_focused")
    assert "Targeted Ambiguity Check" in prompt
    ratio = len(ccb.THEMIS_FOCUSED_PREFIX.split()) / max(1, len(ccb.GENERIC_ARCHITECT_PREFIX.split()))
    assert 0.6 <= ratio <= 1.6, f"themis_focused not length-matched to generic_architect: {ratio:.2f}"

    data = _write_synthetic_ccb(tmp_path)
    out_json = tmp_path / "focused.json"
    rc = ccb.main(
        [
            "--mode",
            "mock",
            "--data-path",
            str(data),
            "--stratified-n",
            "6",
            "--arms",
            "bare,v02_themis,themis_focused",
            "--format",
            "json",
            "--out",
            str(out_json),
        ]
    )
    assert rc == 0
    payload = json.loads(out_json.read_text(encoding="utf-8"))
    assert "themis_focused" in payload["summaries"]
    assert "themis_focused_vs_bare" in payload["comparisons_vs_bare"]


