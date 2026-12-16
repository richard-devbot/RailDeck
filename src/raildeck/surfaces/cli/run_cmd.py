"""`rdk run` and `rdk goal` subcommands (stdlib-only top-level; lazy driver imports)."""

from __future__ import annotations

import argparse
import asyncio
import importlib
import json
import os
import shlex
import sys
from pathlib import Path
from typing import Any

_PROFILES = ("lean-mvp", "business-flex", "enterprise-webapp")
_MODES = ("external", "llm", "dry-run")


def _resolve_db_path(args: argparse.Namespace) -> Path:
    explicit: Path | None = getattr(args, "db", None)
    if explicit is not None:
        return explicit.resolve()
    ws: Path | None = getattr(args, "workspace", None)
    base = ws.resolve() if ws is not None else Path.cwd().resolve()
    return base / ".raildeck" / "kernel.sqlite3"


def _emit_error(message: str, as_json: bool, code: int = 1) -> int:
    if as_json:
        print(json.dumps({"ok": False, "error": message}, indent=2, sort_keys=True))
    else:
        print(f"error: {message}", file=sys.stderr)
    return code


def _emit_result(payload: dict[str, Any], *, as_json: bool, lines: list[str]) -> int:
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        for line in lines:
            print(line)
    return 0


def _print_outcome_lines(data: dict[str, Any]) -> list[str]:
    usage = data.get("usage") or {}
    lines = [
        f"run_id={data['run_id']} state={data['state']} mode={data['mode']} "
        f"tasks={data['task_count']} metering_events={data['metering_event_count']}",
        f"usage: events={usage.get('total_events', 0)} priced={usage.get('priced_events', 0)} "
        f"unpriced={usage.get('unpriced_events', 0)} cost_usd={usage.get('total_cost_usd', '0')}",
    ]
    if data.get("tool_scope"):
        lines.append(f"tool_scope: {data['tool_scope']}")
    if data.get("suspended_tasks"):
        lines.append(f"suspended: {', '.join(data['suspended_tasks'])}")
    if data.get("next_action"):
        lines.append(f"next: {data['next_action']}")
    if data.get("release_receipt"):
        rel = data["release_receipt"]
        lines.append(
            f"release: id={rel['release_id']} target={rel['target']} ref={rel['ref_name']}"
        )
    if data.get("self_hardening"):
        sh = data["self_hardening"]
        lines.append(
            f"self_hardening: lessons={len(sh.get('lessons_recorded', []))} "
            f"proposals={len(sh.get('policy_proposals', []))} "
            f"auto_enforced={sh.get('auto_enforced')}"
        )
    return lines


def _build_docker_config(docker_image: str | None) -> Any:
    if not docker_image or not docker_image.strip():
        return None
    val_mod = importlib.import_module("raildeck.runtime.validator")
    return val_mod.DockerValidatorConfig(image=docker_image.strip())


def _handle_run_start(args: argparse.Namespace) -> int:
    drv_mod = importlib.import_module("raildeck.runtime.loop.pipeline_driver")
    ws = (args.workspace or Path.cwd()).resolve()
    db_path = _resolve_db_path(args)
    spec = drv_mod.PipelineRunSpec(
        objective=str(args.objective),
        workspace_root=ws,
        run_id=args.run_id,
        profile=str(args.profile),
        express=bool(args.express),
        mode=args.mode,
        run_self_harden=bool(args.self_harden),
        allow_host_test_commands=bool(getattr(args, "allow_host_tests", False)),
        docker_validator_config=_build_docker_config(getattr(args, "docker_image", None)),
    )
    try:
        with drv_mod.PipelineDriver(db_path) as driver:
            outcome = asyncio.run(driver.start_run(spec))
    except Exception as exc:  # noqa: BLE001
        return _emit_error(str(exc), bool(args.as_json), code=1)
    data = outcome.to_dict()
    _emit_result(data, as_json=bool(args.as_json), lines=_print_outcome_lines(data))
    return 0 if data["ok"] else 1


def _handle_run_resume(args: argparse.Namespace) -> int:
    drv_mod = importlib.import_module("raildeck.runtime.loop.pipeline_driver")
    db_path = _resolve_db_path(args)
    if not db_path.exists():
        return _emit_error(f"Kernel database not found: {db_path}", bool(args.as_json), code=1)
    opts = drv_mod.ResumeRunOptions(
        mode=args.mode,
        workspace_root=args.workspace.resolve() if args.workspace is not None else None,
        run_self_harden=bool(args.self_harden),
        allow_host_test_commands=bool(getattr(args, "allow_host_tests", False)),
        docker_validator_config=_build_docker_config(getattr(args, "docker_image", None)),
    )
    try:
        with drv_mod.PipelineDriver(db_path) as driver:
            outcome = asyncio.run(driver.resume_run(str(args.run_id), opts))
    except Exception as exc:  # noqa: BLE001
        return _emit_error(str(exc), bool(args.as_json), code=1)
    data = outcome.to_dict()
    _emit_result(data, as_json=bool(args.as_json), lines=_print_outcome_lines(data))
    return 0 if data["ok"] else 1


def _handle_run_status(args: argparse.Namespace) -> int:
    drv_mod = importlib.import_module("raildeck.runtime.loop.pipeline_driver")
    db_path = _resolve_db_path(args)
    if not db_path.exists():
        return _emit_error(f"Kernel database not found: {db_path}", bool(args.as_json), code=1)
    try:
        with drv_mod.PipelineDriver(db_path) as driver:
            data = driver.get_status(args.run_id)
    except Exception as exc:  # noqa: BLE001
        return _emit_error(str(exc), bool(args.as_json), code=1)
    lines: list[str] = []
    if data["run"] is not None:
        r = data["run"]
        lines.append(f"run_id={r['run_id']} state={r['state']} stage={r['stage']}")
        lines.extend(f"  {t['task_id']:<32} {t['stage']:<24} {t['state']}" for t in data["tasks"])
        if data["open_decisions"]:
            lines.append(f"open_decisions={len(data['open_decisions'])}")
    else:
        lines.extend(
            f"{r['run_id']:<20} {r['state']:<16} {r['stage']}" for r in data["runs"]
        )
        if not lines:
            lines.append("No runs recorded.")
    return _emit_result(data, as_json=bool(args.as_json), lines=lines)


def _split_check_cmd(raw: str) -> tuple[str, ...]:
    tokens = shlex.split(raw, posix=os.name != "nt")
    if os.name != "nt":
        return tuple(tokens)
    return tuple(
        t[1:-1] if len(t) >= 2 and t[0] == t[-1] and t[0] in ("'", '"') else t
        for t in tokens
    )


def _handle_goal_verify(args: argparse.Namespace) -> int:
    drv_mod = importlib.import_module("raildeck.runtime.loop.pipeline_driver")
    db_path = _resolve_db_path(args)
    if not db_path.exists():
        return _emit_error(f"Kernel database not found: {db_path}", bool(args.as_json), code=1)
    try:
        cmds = tuple(
            _split_check_cmd(c) for c in (args.check_cmd or ()) if c.strip()
        )
    except ValueError as exc:
        return _emit_error(f"Invalid --check-cmd: {exc}", bool(args.as_json), code=2)
    opts = drv_mod.GoalVerifyOptions(
        goal_id=args.goal_id,
        check_commands=cmds,
        max_iterations=int(args.max_iter),
        workspace_dir=args.workspace.resolve() if args.workspace is not None else None,
        allow_simulated=bool(args.allow_simulated),
    )
    try:
        with drv_mod.PipelineDriver(db_path) as driver:
            receipt = asyncio.run(driver.verify_goal(str(args.run_id), opts))
    except Exception as exc:  # noqa: BLE001
        return _emit_error(str(exc), bool(args.as_json), code=1)
    data = {"ok": receipt.met, **receipt.to_dict()}
    tag = "MET" if receipt.met else "UNMET"
    lines = [
        f"[{tag}] goal={receipt.goal_id} run={receipt.run_id} "
        f"iterations={receipt.iterations_used} sha256={receipt.receipt_sha256[:16]}",
        *(
            f"  [{'PASS' if p.passed else 'FAIL'}] {p.predicate}: {p.detail}"
            for p in receipt.predicate_results
        ),
    ]
    _emit_result(data, as_json=bool(args.as_json), lines=lines)
    return 0 if receipt.met else 1


def _handle_help(args: argparse.Namespace) -> int:
    args._help_parser.print_help()
    return 0


def _add_db_json_flags(parser: argparse.ArgumentParser, *, with_workspace: bool = True) -> None:
    if with_workspace:
        parser.add_argument("--workspace", type=Path, default=None, help="Workspace directory.")
    parser.add_argument("--db", type=Path, default=None, help="SQLite kernel database path.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")


def _register_run_subcommands(run_sub: Any) -> None:
    st: argparse.ArgumentParser = run_sub.add_parser(
        "start", help="Start a new governed 15-stage or express SDLC pipeline run."
    )
    st.add_argument("--objective", required=True, help="Operator objective for the run.")
    st.add_argument("--profile", choices=_PROFILES, default="business-flex", help="Profile name.")
    st.add_argument("--express", action="store_true", help="Run 7-task express DAG.")
    st.add_argument(
        "--mode",
        choices=_MODES,
        default="external",
        help=(
            "Execution mode: external (host harness execution), "
            "llm (read-only analysis with fs.read), dry-run (local deterministic simulation)."
        ),
    )
    st.add_argument("--run-id", default=None, help="Optional explicit run ID.")
    st.add_argument("--self-harden", action="store_true", help="Run SelfHardeningLoop after run.")
    st.add_argument(
        "--docker-image",
        default=None,
        help="Run stage validator command checks inside a Tier-2 Docker container image.",
    )
    st.add_argument(
        "--allow-host-tests",
        action="store_true",
        help="Allow detected host test commands in --mode llm (requires trusted workspace).",
    )
    _add_db_json_flags(st)
    st.set_defaults(handler=_handle_run_start)

    res: argparse.ArgumentParser = run_sub.add_parser(
        "resume", help="Resume an existing run, skipping SUCCEEDED tasks and reclaiming leases."
    )
    res.add_argument("run_id", help="Persisted run ID to resume.")
    res.add_argument(
        "--mode",
        choices=_MODES,
        default=None,
        help=(
            "Execution mode (defaults to persisted mode or external): external (host harness "
            "execution), llm (read-only analysis with fs.read), dry-run (local simulation)."
        ),
    )
    res.add_argument("--self-harden", action="store_true", help="Run SelfHardeningLoop after run.")
    res.add_argument(
        "--docker-image",
        default=None,
        help="Run stage validator command checks inside a Tier-2 Docker container image.",
    )
    res.add_argument(
        "--allow-host-tests",
        action="store_true",
        help="Allow detected host test commands in --mode llm (requires trusted workspace).",
    )
    _add_db_json_flags(res)
    res.set_defaults(handler=_handle_run_resume)

    stat: argparse.ArgumentParser = run_sub.add_parser(
        "status", help="Inspect persisted run status, tasks, decisions, and metering."
    )
    stat.add_argument("run_id", nargs="?", default=None, help="Optional run ID to inspect.")
    _add_db_json_flags(stat)
    stat.set_defaults(handler=_handle_run_status)


def _register_goal_subcommands(goal_sub: Any) -> None:
    ver: argparse.ArgumentParser = goal_sub.add_parser(
        "verify", help="Verify deterministic `/goal` predicates and emit a sealed receipt."
    )
    ver.add_argument("run_id", help="Persisted run ID to verify.")
    ver.add_argument(
        "--check-cmd", action="append", default=[],
        help="Optional command check that must exit 0 (repeatable).",
    )
    ver.add_argument("--max-iter", type=int, default=3, help="Max verification iterations.")
    ver.add_argument("--goal-id", default=None, help="Optional explicit goal identifier.")
    ver.add_argument(
        "--allow-simulated",
        action="store_true",
        help="Allow simulated dry-run approvals (dryrun-*) to satisfy sod_clean.",
    )
    _add_db_json_flags(ver)
    ver.set_defaults(handler=_handle_goal_verify)


def register(subparsers: Any) -> None:
    """Register `rdk run` and `rdk goal` subcommands on the lazy `rdk` CLI parser."""
    run_p: argparse.ArgumentParser = subparsers.add_parser(
        "run", help="Start, resume, and inspect governed Raildeck SDLC pipeline runs."
    )
    run_sub = run_p.add_subparsers(dest="run_action", metavar="<action>")
    _register_run_subcommands(run_sub)
    run_p.set_defaults(handler=_handle_help, _help_parser=run_p)

    goal_p: argparse.ArgumentParser = subparsers.add_parser(
        "goal", help="Evaluate verifiable `/goal` outer-loop predicates on a Raildeck run."
    )
    goal_sub = goal_p.add_subparsers(dest="goal_action", metavar="<action>")
    _register_goal_subcommands(goal_sub)
    goal_p.set_defaults(handler=_handle_help, _help_parser=goal_p)
