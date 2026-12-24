"""Markdown & JSON regression scorecards and CI gate evaluation (Layer 4)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

from raildeck.kernel.evals import EvalRunSummary, RunComparison


@dataclass(frozen=True)
class GateThresholds:
    """CI regression gate thresholds applied to a `RunComparison`."""

    max_regressions: int | None = None
    min_pass_rate: float | None = None
    max_p95_ms: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_regressions": self.max_regressions,
            "min_pass_rate": self.min_pass_rate,
            "max_p95_ms": self.max_p95_ms,
        }


@dataclass(frozen=True)
class GateCheckResult:
    """Deterministic CI gate outcome with explicit failure diagnostics."""

    passed: bool
    failures: tuple[str, ...]
    thresholds: GateThresholds

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "failures": list(self.failures),
            "thresholds": self.thresholds.to_dict(),
        }


def evaluate_gates(comparison: RunComparison, thresholds: GateThresholds) -> GateCheckResult:
    """Evaluate configured CI gate thresholds against `comparison`."""
    failures: list[str] = []
    reg_count = len(comparison.regressions)
    if thresholds.max_regressions is not None and reg_count > thresholds.max_regressions:
        failures.append(
            f"regressions={reg_count} exceeded max_regressions={thresholds.max_regressions}"
        )
    cand = comparison.candidate
    if thresholds.min_pass_rate is not None and cand.pass_rate < thresholds.min_pass_rate:
        failures.append(
            f"pass_rate={cand.pass_rate:.4f} below min_pass_rate={thresholds.min_pass_rate:.4f}"
        )
    if thresholds.max_p95_ms is not None and cand.p95_ms > thresholds.max_p95_ms:
        failures.append(
            f"p95_ms={cand.p95_ms:.1f} exceeded max_p95_ms={thresholds.max_p95_ms:.1f}"
        )
    return GateCheckResult(passed=not failures, failures=tuple(failures), thresholds=thresholds)


def render_scorecard_json(
    comparison: RunComparison,
    *,
    gate: GateCheckResult | None = None,
) -> str:
    """Render a machine-readable JSON regression scorecard."""
    payload: dict[str, Any] = comparison.to_dict()
    if gate is not None:
        payload["gate"] = gate.to_dict()
    return json.dumps(payload, indent=2, sort_keys=True)


def _fmt_pct(value: float) -> str:
    return f"{value * 100:.1f}%"


def _fmt_pct_delta(value: float) -> str:
    return f"{value * 100:+.1f}pp"


def _fmt_cost(summary: EvalRunSummary) -> str:
    if summary.total_cost_usd is None:
        return "unpriced"
    val = f"${summary.total_cost_usd:.6f}".rstrip("0").rstrip(".")
    if summary.unpriced_trials > 0:
        return f"{val} (+{summary.unpriced_trials} unpriced)"
    return val


def _fmt_decimal_opt(value: Decimal | None, *, signed: bool = False) -> str:
    if value is None:
        return "unpriced"
    prefix = "+" if signed and value > 0 else ""
    body = f"{value:.6f}".rstrip("0").rstrip(".")
    return f"{prefix}${body}" if not body.startswith("-") else f"-${body[1:]}"


def render_scorecard_markdown(
    comparison: RunComparison,
    *,
    gate: GateCheckResult | None = None,
) -> str:
    """Render a human-readable Markdown regression scorecard."""
    b, c = comparison.baseline, comparison.candidate
    lines = [
        f"# Eval Scorecard: `{b.eval_run_id}` -> `{c.eval_run_id}`",
        "",
        f"- **Dataset:** `{c.dataset_name}` (`{c.dataset_sha256[:12]}`)",
        f"- **Baseline:** model=`{b.model}` prompt=`{b.prompt_version}`",
        f"- **Candidate:** model=`{c.model}` prompt=`{c.prompt_version}`",
        "",
        "| Metric | Baseline | Candidate | Delta |",
        "| :--- | ---: | ---: | ---: |",
        f"| Pass Rate | {_fmt_pct(b.pass_rate)} | {_fmt_pct(c.pass_rate)} | "
        f"{_fmt_pct_delta(comparison.pass_rate_delta)} |",
        f"| pass@{c.k} | {_fmt_pct(b.pass_at_k)} | {_fmt_pct(c.pass_at_k)} | "
        f"{_fmt_pct_delta(comparison.pass_at_k_delta)} |",
        f"| pass^{c.k} | {_fmt_pct(b.pass_pow_k)} | {_fmt_pct(c.pass_pow_k)} | "
        f"{_fmt_pct_delta(comparison.pass_pow_k_delta)} |",
        f"| Mean Score | {b.mean_score:.4f} | {c.mean_score:.4f} | "
        f"{comparison.mean_score_delta:+.4f} |",
        f"| p50 Latency | {b.p50_ms:.1f} ms | {c.p50_ms:.1f} ms | "
        f"{comparison.p50_ms_delta:+.1f} ms |",
        f"| p95 Latency | {b.p95_ms:.1f} ms | {c.p95_ms:.1f} ms | "
        f"{comparison.p95_ms_delta:+.1f} ms |",
        f"| p99 Latency | {b.p99_ms:.1f} ms | {c.p99_ms:.1f} ms | "
        f"{comparison.p99_ms_delta:+.1f} ms |",
        f"| Total Cost | {_fmt_cost(b)} | {_fmt_cost(c)} | "
        f"{_fmt_decimal_opt(comparison.cost_delta_usd, signed=True)} |",
        f"| CPPT | {_fmt_decimal_opt(b.cost_per_passed_task_usd)} | "
        f"{_fmt_decimal_opt(c.cost_per_passed_task_usd)} | "
        f"{_fmt_decimal_opt(comparison.cppt_delta_usd, signed=True)} |",
        f"| Infra Errors | {b.infra_error_trials} | {c.infra_error_trials} | "
        f"{c.infra_error_trials - b.infra_error_trials:+d} |",
        "",
        f"## Regressions (`PASS->FAIL`: {len(comparison.regressions)})",
    ]
    if comparison.regressions:
        for diff in comparison.regressions:
            lines.append(
                f"- `{diff.case_id}`: score {diff.baseline_score:.2f} -> {diff.candidate_score:.2f}"
            )
    else:
        lines.append("- None")
    lines.extend(["", f"## Improvements (`FAIL->PASS`: {len(comparison.improvements)})"])
    if comparison.improvements:
        for diff in comparison.improvements:
            lines.append(
                f"- `{diff.case_id}`: score {diff.baseline_score:.2f} -> {diff.candidate_score:.2f}"
            )
    else:
        lines.append("- None")
    if gate is not None:
        status = "PASS" if gate.passed else "FAIL"
        lines.extend(["", f"## CI Gate: {status}"])
        if gate.failures:
            lines.extend(f"- {reason}" for reason in gate.failures)
        else:
            lines.append("- All configured thresholds satisfied.")
    return "\n".join(lines)
