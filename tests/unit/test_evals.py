"""Fast isolated unit tests for eval ledger math, graders, caching, and scorecards."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest

from raildeck.kernel.evals import (
    ERROR_TYPE_CAPABILITY,
    ERROR_TYPE_INFRA,
    EvalCaseTrial,
    EvalLedger,
    EvalRunRecord,
    HistoryFilter,
    compute_pass_at_k,
    compute_pass_pow_k,
    compute_percentile,
)
from raildeck.runtime.evals.graders import (
    EvalOutput,
    ExpectedToolCall,
    JudgeInput,
    LlmJudgeGrader,
    PairwiseInput,
    RubricConfig,
    ToolCallTrace,
    TrajectorySpec,
    evaluate_grader,
    grade_contains,
    grade_exact_match,
    grade_regex,
    grade_trajectory,
    judge_pairwise_swap,
)
from raildeck.runtime.evals.runner import (
    EvalCaseSpec,
    EvalDataset,
    EvalRunConfig,
    TargetResult,
    run_eval,
)
from raildeck.runtime.evals.scorecard import (
    GateThresholds,
    evaluate_gates,
    render_scorecard_json,
    render_scorecard_markdown,
)
from raildeck.runtime.executors._http_transport import LlmRequest, LlmResponse

pytestmark = pytest.mark.unit


def _make_run(
    run_id: str, *, offset_s: int = 0, model: str = "gpt-4o", prompt: str = "v1"
) -> EvalRunRecord:
    base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC) + timedelta(seconds=offset_s)
    return EvalRunRecord(
        eval_run_id=run_id,
        dataset_name="math-suite",
        dataset_sha256="a" * 64,
        model=model,
        prompt_version=prompt,
        started_at=base,
        finished_at=base + timedelta(seconds=2),
        config={"trials": 1},
    )


def test_pass_at_k_and_pass_pow_k_exact() -> None:
    assert compute_pass_at_k(3, 0, 3) == pytest.approx(0.0)
    assert compute_pass_pow_k(3, 0, 3) == pytest.approx(0.0)
    assert compute_pass_at_k(3, 3, 3) == pytest.approx(1.0)
    assert compute_pass_pow_k(3, 3, 3) == pytest.approx(1.0)
    # n=4, c=2, k=2: pass@2 = 1 - C(2,2)/C(4,2) = 5/6; pass^2 = C(2,2)/C(4,2) = 1/6
    assert compute_pass_at_k(4, 2, 2) == pytest.approx(5.0 / 6.0)
    assert compute_pass_pow_k(4, 2, 2) == pytest.approx(1.0 / 6.0)
    # k=1 reduces both estimators to c/n
    assert compute_pass_at_k(4, 1, 1) == pytest.approx(0.25)
    assert compute_pass_pow_k(4, 1, 1) == pytest.approx(0.25)


def test_percentiles_linear_interpolation() -> None:
    assert compute_percentile([], 50.0) == 0.0
    assert compute_percentile([42], 95.0) == 42.0
    vals = [10, 20, 30, 40, 50]
    assert compute_percentile(vals, 50.0) == pytest.approx(30.0)
    assert compute_percentile(vals, 95.0) == pytest.approx(48.0)
    assert compute_percentile(vals, 99.0) == pytest.approx(49.6)


def test_ledger_immutability_triggers_and_honest_unpriced_cppt(tmp_path: Path) -> None:
    db = tmp_path / "evals.db"
    with EvalLedger(db) as ledger:
        run_unpriced = _make_run("run-unpriced")
        ledger.record_run(
            run_unpriced,
            [
                EvalCaseTrial("run-unpriced", "c1", 0, True, 1.0, "pass", 100, 10, 5, None),
                EvalCaseTrial(
                    "run-unpriced", "c2", 0, False, 0.0, "error", 200, 10, 0, None,
                    error_type=f"{ERROR_TYPE_INFRA}:timeout",
                ),
                EvalCaseTrial(
                    "run-unpriced", "c3", 0, False, 0.0, "fail", 300, 15, 5, None,
                    error_type=ERROR_TYPE_CAPABILITY,
                ),
            ],
        )
        s = ledger.summarize_run("run-unpriced")
        assert s.total_cases == 3
        assert s.passed_trials == 1
        assert s.infra_error_trials == 1
        assert s.capability_error_trials == 1
        assert s.unpriced_trials == 3
        assert s.priced_trials == 0
        assert s.total_cost_usd is None
        assert s.cost_per_passed_task_usd is None

        # Fully priced run computes exact CPPT
        run_priced = _make_run("run-priced", offset_s=10)
        ledger.record_run(
            run_priced,
            [
                EvalCaseTrial(
                    "run-priced", "c1", 0, True, 1.0, "pass", 50, 20, 10, Decimal("0.10")
                ),
                EvalCaseTrial(
                    "run-priced", "c2", 0, True, 1.0, "pass", 150, 20, 10, Decimal("0.20")
                ),
                EvalCaseTrial(
                    "run-priced", "c3", 0, False, 0.0, "fail", 250, 20, 10, Decimal("0.10")
                ),
            ],
        )
        sp = ledger.summarize_run("run-priced")
        assert sp.total_cost_usd == Decimal("0.40")
        assert sp.cost_per_passed_task_usd == Decimal("0.20")

        # Partial pricing keeps total_cost_usd for priced subset but refuses dishonest CPPT
        run_partial = _make_run("run-partial", offset_s=20)
        ledger.record_run(
            run_partial,
            [
                EvalCaseTrial(
                    "run-partial", "c1", 0, True, 1.0, "pass", 50, 10, 5, Decimal("0.10")
                ),
                EvalCaseTrial("run-partial", "c2", 0, True, 1.0, "pass", 60, 10, 5, None),
            ],
        )
        spart = ledger.summarize_run("run-partial")
        assert spart.priced_trials == 1
        assert spart.unpriced_trials == 1
        assert spart.total_cost_usd == Decimal("0.10")
        assert spart.cost_per_passed_task_usd is None

    # Verify SQLite immutability triggers block UPDATE and DELETE on both tables
    conn = sqlite3.connect(str(db))
    try:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("UPDATE eval_runs SET model = 'tampered' WHERE eval_run_id = 'run-priced'")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("DELETE FROM eval_runs WHERE eval_run_id = 'run-priced'")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("UPDATE eval_cases SET passed = 1 WHERE eval_run_id = 'run-priced'")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("DELETE FROM eval_cases WHERE eval_run_id = 'run-priced'")
    finally:
        conn.close()


def test_deterministic_text_graders() -> None:
    assert grade_exact_match("  Hello  ", "hello", case_sensitive=False).passed is True
    assert grade_exact_match("Hello", "hello", case_sensitive=True).passed is False

    res = grade_contains("alpha beta gamma", ["alpha", "gamma", "delta"])
    assert res.passed is False
    assert res.score == pytest.approx(2.0 / 3.0)
    assert res.details["missing"] == ["delta"]

    assert grade_regex("order #4821 confirmed", r"#\d{4}").passed is True
    assert grade_regex("order confirmed", r"#\d{4}").passed is False


def test_trajectory_graders_all_modes_and_arg_assertions() -> None:
    actual = (
        ToolCallTrace("search", {"query": "raildeck", "limit": 5}),
        ToolCallTrace("read_file", {"path": "README.md", "mode": "r"}),
        ToolCallTrace("write_file", {"path": "out.txt"}),
    )
    # exact with subset argument assertions
    exact_ok = grade_trajectory(
        actual,
        TrajectorySpec(
            expected=(
                ExpectedToolCall("search", {"query": "raildeck"}),
                ExpectedToolCall("read_file", {"path": "README.md"}),
                ExpectedToolCall("write_file", {"path": "out.txt"}),
            ),
            mode="exact",
        ),
    )
    assert exact_ok.passed is True
    assert exact_ok.score == 1.0

    # exact_arguments=True fails when extra keys exist
    exact_args_fail = grade_trajectory(
        actual,
        TrajectorySpec(
            expected=(ExpectedToolCall("search", {"query": "raildeck"}, exact_arguments=True),),
            mode="subset",
        ),
    )
    assert exact_args_fail.passed is False

    # in_order passes for non-contiguous subsequence, fails if reversed
    in_order_ok = grade_trajectory(
        actual,
        TrajectorySpec(
            expected=(
                ExpectedToolCall("search", {"query": "raildeck"}),
                ExpectedToolCall("write_file", {"path": "out.txt"}),
            ),
            mode="in_order",
        ),
    )
    assert in_order_ok.passed is True

    in_order_fail = grade_trajectory(
        actual,
        TrajectorySpec(
            expected=(
                ExpectedToolCall("write_file", {"path": "out.txt"}),
                ExpectedToolCall("search", {"query": "raildeck"}),
            ),
            mode="in_order",
        ),
    )
    assert in_order_fail.passed is False

    # any_order requires exact cardinality and bijection
    any_order_ok = grade_trajectory(
        actual,
        TrajectorySpec(
            expected=(
                ExpectedToolCall("write_file", {"path": "out.txt"}),
                ExpectedToolCall("search", {"limit": 5}),
                ExpectedToolCall("read_file", {"path": "README.md"}),
            ),
            mode="any_order",
        ),
    )
    assert any_order_ok.passed is True

    any_order_extra = grade_trajectory(
        actual,
        TrajectorySpec(
            expected=(ExpectedToolCall("write_file", {"path": "out.txt"}),),
            mode="any_order",
        ),
    )
    assert any_order_extra.passed is False

    # subset allows extra actual calls in any order
    subset_ok = grade_trajectory(
        actual,
        TrajectorySpec(
            expected=(
                ExpectedToolCall("write_file", {"path": "out.txt"}),
                ExpectedToolCall("search", {"query": "raildeck"}),
            ),
            mode="subset",
        ),
    )
    assert subset_ok.passed is True


async def test_llm_judge_rubric_and_ab_ba_swap() -> None:
    def stub_pointwise(req: LlmRequest) -> LlmResponse:
        assert "rationale" in req.messages[0].content
        return LlmResponse(
            content=(
                '```json\n{"rationale": "Accurate and concise.", '
                '"score": 4, "passed": true}\n```'
            ),
            input_tokens=40,
            output_tokens=15,
        )

    judge = LlmJudgeGrader(
        stub_pointwise,
        RubricConfig(rubric="Grade accuracy 0-5", scale="pointwise", max_score=5.0),
    )
    res = await judge.grade(JudgeInput(prompt="2+2?", response="4", reference="4"))
    assert res.passed is True
    assert res.score == pytest.approx(0.8)
    assert res.rationale == "Accurate and concise."

    # Malformed judge response fails closed
    bad_judge = LlmJudgeGrader(
        lambda _req: LlmResponse(content="not json at all"),
        RubricConfig(rubric="Grade"),
    )
    bad_res = await bad_judge.grade(JudgeInput(prompt="x", response="y"))
    assert bad_res.passed is False
    assert bad_res.score == 0.0

    # Consistent pairwise AB/BA swap (always picks response containing "CORRECT")
    def content_aware_judge(req: LlmRequest) -> LlmResponse:
        user_text = req.messages[1].content
        a_block, b_block = user_text.split("Response B:")
        winner = "A" if "CORRECT" in a_block else "B"
        return LlmResponse(content=json.dumps({"rationale": "checked", "winner": winner}))

    pair = PairwiseInput(prompt="Solve", candidate_a="CORRECT answer", candidate_b="wrong")
    consistent = await judge_pairwise_swap(content_aware_judge, RubricConfig(rubric="best"), pair)
    assert consistent.consistent is True
    assert consistent.winner == "A"

    # Position-biased judge always picks "A" -> detected as inconsistent
    biased = await judge_pairwise_swap(
        lambda _req: LlmResponse(content='{"rationale": "first is better", "winner": "A"}'),
        RubricConfig(rubric="best"),
        pair,
    )
    assert biased.consistent is False
    assert biased.winner == "inconsistent"


async def test_runner_caching_concurrency_and_regression_scorecard(tmp_path: Path) -> None:
    calls = 0
    in_flight = 0
    peak_in_flight = 0

    async def target_fn(case: EvalCaseSpec, trial_idx: int) -> TargetResult:
        nonlocal calls, in_flight, peak_in_flight
        calls += 1
        in_flight += 1
        peak_in_flight = max(peak_in_flight, in_flight)
        await asyncio.sleep(0.01)
        in_flight -= 1
        return TargetResult(
            output=EvalOutput(text=str(case.expected)),
            duration_ms=25 + trial_idx * 10,
            input_tokens=10,
            output_tokens=5,
            cost_usd=Decimal("0.01"),
        )

    dataset = EvalDataset(
        name="cache-suite",
        sha256="b" * 64,
        cases=(
            EvalCaseSpec("c1", "q1", "a1"),
            EvalCaseSpec("c2", "q2", "a2"),
            EvalCaseSpec("c3", "q3", "a3"),
        ),
    )
    cache_dir = tmp_path / "cache"
    with EvalLedger(tmp_path / "evals.db") as ledger:
        s1 = await run_eval(
            dataset,
            target_fn,
            ledger,
            EvalRunConfig(
                model="m1", prompt_version="v1", trials=2, concurrency=2,
                eval_run_id="base-1", cache_dir=cache_dir,
            ),
        )
        assert calls == 6
        assert peak_in_flight <= 2
        assert s1.pass_rate == 1.0
        assert s1.pass_at_k == 1.0
        assert s1.pass_pow_k == 1.0

        # Second run with identical model/prompt_version hits cache (0 new target invocations)
        await run_eval(
            dataset,
            target_fn,
            ledger,
            EvalRunConfig(
                model="m1", prompt_version="v1", trials=2, concurrency=2,
                eval_run_id="cached-2", cache_dir=cache_dir,
            ),
        )
        assert calls == 6

        # Candidate run with regression on c2
        async def candidate_fn(case: EvalCaseSpec, trial_idx: int) -> TargetResult:
            del trial_idx
            text = "WRONG" if case.case_id == "c2" else str(case.expected)
            return TargetResult(
                output=EvalOutput(text=text),
                duration_ms=100,
                input_tokens=10,
                output_tokens=5,
                cost_usd=Decimal("0.02"),
            )

        await run_eval(
            dataset,
            candidate_fn,
            ledger,
            EvalRunConfig(model="m1", prompt_version="v2", trials=2, eval_run_id="cand-3"),
        )
        comp = ledger.compare_runs("base-1", "cand-3")
        assert [r.case_id for r in comp.regressions] == ["c2"]
        assert comp.improvements == ()
        assert comp.pass_rate_delta == pytest.approx(-1.0 / 3.0)

        history = ledger.list_history(HistoryFilter(prompt_version="v2"))
        assert [h.eval_run_id for h in history] == ["cand-3"]

        gate_fail = evaluate_gates(
            comp, GateThresholds(max_regressions=0, min_pass_rate=0.9, max_p95_ms=50.0)
        )
        assert gate_fail.passed is False
        assert len(gate_fail.failures) == 3

        md = render_scorecard_markdown(comp, gate=gate_fail)
        assert "PASS->FAIL" in md
        assert "`c2`" in md
        assert "CI Gate: FAIL" in md

        js = json.loads(render_scorecard_json(comp, gate=gate_fail))
        assert js["gate"]["passed"] is False
        assert js["regressions"][0]["case_id"] == "c2"


async def test_evaluate_grader_dispatch() -> None:
    out = EvalOutput(text="ok 42", tool_calls=(ToolCallTrace("ping", {"host": "local"}),))
    assert (await evaluate_grader(out, {"type": "regex", "pattern": r"\d+"})).passed is True
    traj_spec = {
        "type": "trajectory",
        "mode": "exact",
        "expected": [{"tool_name": "ping", "arguments": {"host": "local"}}],
    }
    assert (await evaluate_grader(out, traj_spec)).passed is True


def test_eval_cmd_top_level_imports_are_stdlib_only() -> None:
    import ast

    src = Path("src/raildeck/surfaces/cli/eval_cmd.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    top_imports: set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            top_imports.update(a.name.split(".")[0] for a in stmt.names)
        elif isinstance(stmt, ast.ImportFrom) and stmt.module:
            top_imports.add(stmt.module.split(".")[0])
    assert "raildeck" not in top_imports
    assert "pydantic" not in top_imports
    assert "sqlite3" not in top_imports
