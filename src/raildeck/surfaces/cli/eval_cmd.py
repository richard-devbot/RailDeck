"""`rdk eval` subcommand (stdlib-only top-level; lazy kernel/runtime imports)."""

from __future__ import annotations

import argparse
import asyncio
import json
import shlex
import sys
from pathlib import Path
from typing import Any


def _build_cli_target(args: argparse.Namespace) -> Any:
    from raildeck.contracts import (
        AgentRole,
        AutonomyLevel,
        BudgetCeiling,
        PolicyContext,
        ToolEffect,
    )
    from raildeck.runtime.evals.runner import (
        LlmHttpTarget,
        LlmHttpTargetConfig,
        SubprocessTarget,
        SubprocessTargetConfig,
    )
    from raildeck.runtime.executors._http_transport import (
        OpenAICompatibleTransport,
        OpenAIConfig,
    )

    if args.cmd:
        argv = tuple(shlex.split(args.cmd))
        cwd = Path.cwd() if args.cwd is None else Path(args.cwd).resolve()
        autonomy = (
            AutonomyLevel.READ_ONLY_RECON if args.read_only else AutonomyLevel.AUTO_PILOT
        )
        effects = (
            frozenset({ToolEffect.READ})
            if args.read_only
            else frozenset({ToolEffect.READ, ToolEffect.EXEC})
        )
        ctx = PolicyContext(
            run_id=args.run_id or "cli_eval",
            stage="eval",
            actor_id="rdk-eval-cli",
            role=AgentRole.BUILDER,
            autonomy_level=autonomy,
            budget_ceiling=BudgetCeiling(
                allowed_effects=effects,
                allowed_paths=(str(cwd),),
            ),
            workspace_root=str(cwd),
            registered_tools=frozenset({"eval.subprocess"}),
        )
        return SubprocessTarget(
            SubprocessTargetConfig(
                argv=argv,
                policy_ctx=ctx,
                cwd=cwd,
                timeout_seconds=args.timeout,
            )
        )
    if args.base_url:
        transport = OpenAICompatibleTransport(
            OpenAIConfig(
                base_url=args.base_url,
                api_key=args.api_key or "",
                timeout_seconds=args.timeout,
            )
        )
        return LlmHttpTarget(
            transport,
            LlmHttpTargetConfig(
                model=args.model,
                system_prompt=args.system_prompt,
            ),
        )
    raise ValueError("Specify either --cmd or --base-url as the evaluation target.")


def _handle_run(args: argparse.Namespace) -> int:
    from raildeck.kernel.evals import EvalLedger
    from raildeck.runtime.evals.runner import EvalRunConfig, load_dataset, run_eval

    dataset_path: Path = args.dataset
    if not dataset_path.exists():
        print(f"error: dataset file not found: {dataset_path}", file=sys.stderr)
        return 1
    try:
        dataset = load_dataset(dataset_path, name=args.dataset_name)
        target = _build_cli_target(args)
        cfg = EvalRunConfig(
            model=args.model,
            prompt_version=args.prompt_version,
            trials=args.trials,
            concurrency=args.concurrency,
            eval_run_id=args.run_id,
            cache_dir=args.cache_dir,
        )
        with EvalLedger(args.db) as ledger:
            summary = asyncio.run(run_eval(dataset, target, ledger, cfg))
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(summary.to_dict(), indent=2, sort_keys=True))
    else:
        cost = "unpriced" if summary.total_cost_usd is None else f"${summary.total_cost_usd}"
        print(
            f"run_id={summary.eval_run_id} dataset={summary.dataset_name} "
            f"cases={summary.total_cases} pass_rate={summary.pass_rate:.4f} "
            f"pass@{summary.k}={summary.pass_at_k:.4f} pass^{summary.k}={summary.pass_pow_k:.4f} "
            f"p50={summary.p50_ms:.1f}ms p95={summary.p95_ms:.1f}ms cost={cost}"
        )
    return 0


def _handle_compare(args: argparse.Namespace) -> int:
    from raildeck.kernel.evals import EvalLedger
    from raildeck.runtime.evals.scorecard import (
        GateThresholds,
        evaluate_gates,
        render_scorecard_json,
        render_scorecard_markdown,
    )

    db_path: Path = args.db
    if not db_path.exists():
        print(f"error: eval database not found: {db_path}", file=sys.stderr)
        return 1
    try:
        with EvalLedger(db_path) as ledger:
            comparison = ledger.compare_runs(args.baseline, args.candidate)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    thresholds = GateThresholds(
        max_regressions=args.max_regressions,
        min_pass_rate=args.min_pass_rate,
        max_p95_ms=args.max_p95_ms,
    )
    has_gates = any(
        val is not None
        for val in (args.max_regressions, args.min_pass_rate, args.max_p95_ms)
    )
    gate = evaluate_gates(comparison, thresholds) if has_gates else None
    if args.fmt == "json":
        print(render_scorecard_json(comparison, gate=gate))
    else:
        print(render_scorecard_markdown(comparison, gate=gate))
    return 0 if (gate is None or gate.passed) else 1


def _handle_history(args: argparse.Namespace) -> int:
    from raildeck.kernel.evals import EvalLedger, HistoryFilter

    db_path: Path = args.db
    if not db_path.exists():
        print(f"error: eval database not found: {db_path}", file=sys.stderr)
        return 1
    try:
        flt = HistoryFilter(
            dataset_name=args.dataset,
            model=args.model,
            prompt_version=args.prompt_version,
            limit=args.limit,
        )
        with EvalLedger(db_path) as ledger:
            runs = ledger.list_history(flt)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps([r.to_dict() for r in runs], indent=2, sort_keys=True))
    elif not runs:
        print("No eval runs recorded.")
    else:
        for r in runs:
            cost = "unpriced" if r.total_cost_usd is None else f"${r.total_cost_usd}"
            print(
                f"{r.eval_run_id} dataset={r.dataset_name} model={r.model} "
                f"prompt={r.prompt_version} pass_rate={r.pass_rate:.4f} "
                f"p95={r.p95_ms:.1f}ms cost={cost}"
            )
    return 0


def _handle_eval_help(args: argparse.Namespace) -> int:
    parser: argparse.ArgumentParser = args._eval_parser
    parser.print_help()
    return 0


def _register_run(subparsers: Any) -> None:
    p: argparse.ArgumentParser = subparsers.add_parser(
        "run",
        help="Execute an evaluation dataset and persist results to an eval ledger.",
    )
    p.add_argument("--dataset", required=True, type=Path, help="Path to JSON or JSONL dataset.")
    p.add_argument("--db", required=True, type=Path, help="Path to SQLite eval ledger DB.")
    p.add_argument("--dataset-name", default=None, help="Override dataset name.")
    p.add_argument("--model", default="unknown", help="Model identifier recorded for the run.")
    p.add_argument("--prompt-version", default="v1", help="Prompt version tag.")
    p.add_argument("--trials", type=int, default=1, help="Trials per case (k).")
    p.add_argument("--concurrency", type=int, default=4, help="Bounded async concurrency.")
    p.add_argument("--run-id", default=None, help="Explicit eval_run_id.")
    p.add_argument("--cache-dir", type=Path, default=None, help="Content-addressed cache dir.")
    p.add_argument("--cmd", default=None, help="Subprocess target command (supports {input}).")
    p.add_argument("--cwd", type=Path, default=None, help="Working directory for --cmd.")
    p.add_argument("--read-only", action="store_true", help="Run broker in read_only_recon mode.")
    p.add_argument("--base-url", default=None, help="OpenAI-compatible LLM HTTP base URL.")
    p.add_argument("--api-key", default="", help="Bearer API key for --base-url.")
    p.add_argument("--system-prompt", default=None, help="Optional system prompt for --base-url.")
    p.add_argument("--timeout", type=float, default=30.0, help="Per-trial timeout seconds.")
    p.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON summary.")
    p.set_defaults(handler=_handle_run)


def _register_compare(subparsers: Any) -> None:
    p: argparse.ArgumentParser = subparsers.add_parser(
        "compare",
        help="Compare baseline and candidate eval runs and enforce optional CI gates.",
    )
    p.add_argument("--db", required=True, type=Path, help="Path to SQLite eval ledger DB.")
    p.add_argument("--baseline", required=True, help="Baseline eval_run_id.")
    p.add_argument("--candidate", required=True, help="Candidate eval_run_id.")
    p.add_argument("--max-regressions", type=int, default=None, help="Fail if PASS->FAIL > N.")
    p.add_argument("--min-pass-rate", type=float, default=None, help="Fail if pass_rate < F.")
    p.add_argument("--max-p95-ms", type=float, default=None, help="Fail if p95_ms > F.")
    p.add_argument(
        "--format",
        choices=("md", "json"),
        default="md",
        dest="fmt",
        help="Scorecard output format (default: md).",
    )
    p.set_defaults(handler=_handle_compare)


def _register_history(subparsers: Any) -> None:
    p: argparse.ArgumentParser = subparsers.add_parser(
        "history",
        help="List cross-run eval history filterable by dataset, model, or prompt version.",
    )
    p.add_argument("--db", required=True, type=Path, help="Path to SQLite eval ledger DB.")
    p.add_argument("--dataset", default=None, help="Filter by dataset_name.")
    p.add_argument("--model", default=None, help="Filter by model.")
    p.add_argument("--prompt-version", default=None, help="Filter by prompt_version.")
    p.add_argument("--limit", type=int, default=50, help="Maximum runs to display.")
    p.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON array.")
    p.set_defaults(handler=_handle_history)


def register(subparsers: Any) -> None:
    """Register the `eval` subcommand tree on the `rdk` CLI parser."""
    parser: argparse.ArgumentParser = subparsers.add_parser(
        "eval",
        help="Run evaluations, track cross-run experiment history, and diff regressions.",
    )
    eval_sub = parser.add_subparsers(dest="eval_action", metavar="<action>")
    _register_run(eval_sub)
    _register_compare(eval_sub)
    _register_history(eval_sub)
    parser.set_defaults(handler=_handle_eval_help, _eval_parser=parser)
