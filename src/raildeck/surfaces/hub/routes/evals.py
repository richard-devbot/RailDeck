"""Auto-discovered read-only Hub JSON API routes for Evals & Experiment Tracking (Layer 5)."""

from __future__ import annotations

import contextlib
import json
import sqlite3
from collections import defaultdict
from collections.abc import Mapping, Sequence
from decimal import Decimal
from pathlib import Path
from typing import Any

from raildeck.governance.secrets import SecretRedactor
from raildeck.kernel.db import KernelDatabase, db_to_decimal, decimal_to_db, iso_to_dt
from raildeck.kernel.evals import (
    CaseRegressionDiff,
    EvalCaseTrial,
    EvalRunRecord,
    EvalRunSummary,
    RunComparison,
    compute_pass_at_k,
    compute_pass_pow_k,
    compute_percentile,
    is_infra_error,
)
from raildeck.kernel.os_compat import SecurityPathError, reject_symlink_or_foreign_owner
from raildeck.runtime.evals.scorecard import GateThresholds, evaluate_gates
from raildeck.surfaces.hub.routes import HttpRequest, HttpResponse, RouteTable, json_response

_NO_STORE = {"Cache-Control": "no-store"}
_MAX_DETAIL_CHARS = 4096
_EMPTY_HINT = "Run `rdk eval run --dataset <path> --db .raildeck/evals.sqlite3` to record eval experiments."  # noqa: E501


def _state_dir(hub: Any) -> Path:
    db_path = getattr(getattr(hub, "db", None), "path", None)
    return db_path.parent if isinstance(db_path, Path) else Path(hub.workspace_root) / ".raildeck"


def format_eval_cost(total_cost_usd: Decimal | None, unpriced_trials: int) -> str:
    """Format honest eval cost string: 'unpriced' when None, '$X.XXXX (+N unpriced)' if partial."""
    if total_cost_usd is None:
        return "unpriced"
    if unpriced_trials > 0:
        return f"${total_cost_usd:.4f} (+{unpriced_trials} unpriced)"
    return f"${total_cost_usd:.4f}"


def format_cppt_display(cppt: Decimal | None, passed_trials: int) -> str:
    """Format honest cost-per-passed-task display string."""
    if passed_trials <= 0:
        return "n/a (0 passed)"
    return "unpriced" if cppt is None else f"${cppt:.4f}"


def _format_decimal_delta(value: Decimal | None) -> str:
    if value is None:
        return "unpriced"
    sign = "+" if value > 0 else ("-" if value < 0 else "")
    return f"{sign}${abs(value):.4f}"


def _has_eval_tables(conn: sqlite3.Connection) -> bool:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('eval_runs', 'eval_cases')"
    ).fetchall()
    return {str(r[0]) for r in rows} == {"eval_runs", "eval_cases"}


def _kernel_has_eval_tables(db: KernelDatabase) -> bool:
    try:
        rows = db.query_all(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name IN ('eval_runs', 'eval_cases')"
        )
    except sqlite3.Error:
        return False
    return {str(r[0]) for r in rows} == {"eval_runs", "eval_cases"}


def _open_readonly_eval_db(path: Path) -> sqlite3.Connection | None:
    if not path.is_file() or path.is_symlink():
        return None
    try:
        reject_symlink_or_foreign_owner(path)
    except (SecurityPathError, OSError):
        return None
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=2.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON")
        if not _has_eval_tables(conn):
            conn.close()
            return None
        return conn
    except sqlite3.Error:
        return None


def _row_to_run(row: sqlite3.Row) -> EvalRunRecord:
    cfg: dict[str, Any] = {}
    with contextlib.suppress(ValueError, TypeError):
        loaded = json.loads(str(row["config_json"]))
        if isinstance(loaded, dict):
            cfg = loaded
    return EvalRunRecord(
        str(row["eval_run_id"]), str(row["dataset_name"]), str(row["dataset_sha256"]),
        str(row["model"]), str(row["prompt_version"]), iso_to_dt(str(row["started_at"])),
        iso_to_dt(str(row["finished_at"])), cfg,
    )


def _row_to_trial(row: sqlite3.Row) -> EvalCaseTrial:
    details: dict[str, Any] = {}
    with contextlib.suppress(ValueError, TypeError):
        loaded = json.loads(str(row["details_json"]))
        if isinstance(loaded, dict):
            details = loaded
    raw_cost, raw_err = row["cost_usd"], row["error_type"]
    return EvalCaseTrial(
        str(row["eval_run_id"]), str(row["case_id"]), int(row["trial_idx"]),
        bool(int(row["passed"])), float(row["score"]), str(row["verdict"]),
        int(row["duration_ms"]), int(row["input_tokens"]), int(row["output_tokens"]),
        db_to_decimal(None if raw_cost is None else str(raw_cost)),
        None if raw_err is None else str(raw_err), details,
    )


def _build_run_summary(
    run: EvalRunRecord, trials: Sequence[EvalCaseTrial], k: int | None = None
) -> EvalRunSummary:
    grouped: dict[str, list[EvalCaseTrial]] = defaultdict(list)
    for t in trials:
        grouped[t.case_id].append(t)
    total = len(trials)
    passed = sum(1 for t in trials if t.passed)
    infra_err = sum(1 for t in trials if is_infra_error(t.error_type))
    cap_err = sum(1 for t in trials if not t.passed and not is_infra_error(t.error_type))
    durs = sorted(t.duration_ms for t in trials)
    k_val = k if k is not None else (min(len(v) for v in grouped.values()) if grouped else 1)
    counts = [(len(v), sum(1 for t in v if t.passed)) for v in grouped.values()]
    p_at_k = sum(compute_pass_at_k(n, c, k_val) for n, c in counts) / len(counts) if counts else 0.0
    p_pw_k = sum(compute_pass_pow_k(n, c, k_val) for n, c in counts) / len(counts) if counts else 0.0  # noqa: E501
    priced = [t.cost_usd for t in trials if t.cost_usd is not None]
    unpriced = total - len(priced)
    cost: Decimal | None = sum(priced, Decimal("0")) if priced else None
    cppt = cost / Decimal(passed) if cost is not None and unpriced == 0 and passed > 0 else None
    return EvalRunSummary(
        run.eval_run_id, run.dataset_name, run.dataset_sha256, run.model, run.prompt_version,
        run.started_at, run.finished_at, len(grouped), total, passed, total - passed,
        infra_err, cap_err, (passed / total) if total else 0.0,
        (sum(t.score for t in trials) / total) if total else 0.0,
        k_val, p_at_k, p_pw_k, compute_percentile(durs, 50.0),
        compute_percentile(durs, 95.0), compute_percentile(durs, 99.0),
        sum(t.input_tokens for t in trials), sum(t.output_tokens for t in trials),
        len(priced), unpriced, cost, cppt,
    )


def _summary_to_api_dict(summary: EvalRunSummary, source_db: str) -> dict[str, Any]:
    return {
        **summary.to_dict(),
        "cost_display": format_eval_cost(summary.total_cost_usd, summary.unpriced_trials),
        "cppt_display": format_cppt_display(
            summary.cost_per_passed_task_usd, summary.passed_trials
        ),
        "source_db": source_db,
    }


def _bound_redacted(value: Any, redactor: SecretRedactor) -> Any:
    cleaned, _ = redactor.redact_data(value)
    return _clip_tree(cleaned)


def _clip_tree(value: Any) -> Any:
    if isinstance(value, str):
        return value if len(value) <= _MAX_DETAIL_CHARS else value[:_MAX_DETAIL_CHARS] + "...[truncated]"  # noqa: E501
    if isinstance(value, list):
        return [_clip_tree(v) for v in value[:100]]
    if isinstance(value, Mapping):
        return {str(k): _clip_tree(v) for k, v in value.items()}
    return value


def _query_db_runs(
    conn_or_db: sqlite3.Connection | KernelDatabase,
    filters: Mapping[str, str | None],
    limit: int,
) -> list[tuple[EvalRunRecord, list[EvalCaseTrial]]]:
    clauses: list[str] = []
    params: list[Any] = []
    for col, key in (("dataset_name", "dataset"), ("model", "model"), ("prompt_version", "prompt_version")):  # noqa: E501
        val = filters.get(key)
        if val:
            clauses.append(f"{col} = ?")
            params.append(val)
    where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"SELECT * FROM eval_runs{where} ORDER BY started_at DESC, seq DESC LIMIT ?"
    case_sql = "SELECT * FROM eval_cases WHERE eval_run_id = ? ORDER BY case_id ASC, trial_idx ASC"
    if isinstance(conn_or_db, KernelDatabase):
        run_rows = conn_or_db.query_all(sql, (*params, limit))
        return [
            (_row_to_run(r), [_row_to_trial(c) for c in conn_or_db.query_all(case_sql, (str(r["eval_run_id"]),))])  # noqa: E501
            for r in run_rows
        ]
    run_rows = conn_or_db.execute(sql, (*params, limit)).fetchall()
    return [
        (_row_to_run(r), [_row_to_trial(c) for c in conn_or_db.execute(case_sql, (str(r["eval_run_id"]),)).fetchall()])  # noqa: E501
        for r in run_rows
    ]


def _load_all_eval_runs(
    hub: Any, filters: Mapping[str, str | None], limit: int
) -> tuple[bool, Path | None, list[str], list[tuple[EvalRunRecord, list[EvalCaseTrial], str]]]:
    state_dir = _state_dir(hub)
    ext_path = state_dir / "evals.sqlite3"
    sources: list[str] = []
    primary_path: Path | None = None
    merged: dict[str, tuple[EvalRunRecord, list[EvalCaseTrial], str]] = {}

    conn = _open_readonly_eval_db(ext_path)
    if conn is not None:
        try:
            sources.append(ext_path.name)
            primary_path = ext_path
            for run, cases in _query_db_runs(conn, filters, limit):
                merged[run.eval_run_id] = (run, cases, ext_path.name)
        finally:
            conn.close()

    if _kernel_has_eval_tables(hub.db):
        k_name = getattr(getattr(hub.db, "path", None), "name", "kernel.sqlite3")
        sources.append(str(k_name))
        if primary_path is None:
            primary_path = getattr(hub.db, "path", None)
        with contextlib.suppress(sqlite3.Error):
            for run, cases in _query_db_runs(hub.db, filters, limit):
                merged.setdefault(run.eval_run_id, (run, cases, str(k_name)))

    ordered = sorted(merged.values(), key=lambda item: item[0].started_at, reverse=True)[:limit]
    return bool(sources), primary_path, sources, ordered


def _find_eval_run(hub: Any, eval_run_id: str) -> tuple[EvalRunRecord, list[EvalCaseTrial], str] | None:  # noqa: E501
    ext_path = _state_dir(hub) / "evals.sqlite3"
    conn = _open_readonly_eval_db(ext_path)
    if conn is not None:
        try:
            row = conn.execute("SELECT * FROM eval_runs WHERE eval_run_id = ?", (eval_run_id,)).fetchone()  # noqa: E501
            if row is not None:
                c_rows = conn.execute(
                    "SELECT * FROM eval_cases WHERE eval_run_id = ? ORDER BY case_id ASC, trial_idx ASC",  # noqa: E501
                    (eval_run_id,),
                ).fetchall()
                return _row_to_run(row), [_row_to_trial(c) for c in c_rows], ext_path.name
        finally:
            conn.close()

    if _kernel_has_eval_tables(hub.db):
        with contextlib.suppress(sqlite3.Error):
            row = hub.db.query_one("SELECT * FROM eval_runs WHERE eval_run_id = ?", (eval_run_id,))
            if row is not None:
                c_rows = hub.db.query_all(
                    "SELECT * FROM eval_cases WHERE eval_run_id = ? ORDER BY case_id ASC, trial_idx ASC",  # noqa: E501
                    (eval_run_id,),
                )
                k_name = str(getattr(getattr(hub.db, "path", None), "name", "kernel.sqlite3"))
                return _row_to_run(row), [_row_to_trial(c) for c in c_rows], k_name
    return None


def _compare_eval_runs(
    base: tuple[EvalRunRecord, list[EvalCaseTrial]],
    cand: tuple[EvalRunRecord, list[EvalCaseTrial]],
    k: int | None,
) -> RunComparison:
    base_s = _build_run_summary(base[0], base[1], k)
    cand_s = _build_run_summary(cand[0], cand[1], k)
    base_g: dict[str, list[EvalCaseTrial]] = defaultdict(list)
    cand_g: dict[str, list[EvalCaseTrial]] = defaultdict(list)
    for t in base[1]:
        base_g[t.case_id].append(t)
    for t in cand[1]:
        cand_g[t.case_id].append(t)

    diffs: list[CaseRegressionDiff] = []
    for cid in sorted(set(base_g) | set(cand_g)):
        bt, ct = base_g.get(cid), cand_g.get(cid)
        bp = (all(t.passed for t in bt) if bt else None)
        cp = (all(t.passed for t in ct) if ct else None)
        br = (sum(1 for t in bt if t.passed) / len(bt)) if bt else None
        cr = (sum(1 for t in ct if t.passed) / len(ct)) if ct else None
        bs = (sum(t.score for t in bt) / len(bt)) if bt else None
        cs = (sum(t.score for t in ct) / len(ct)) if ct else None
        trans = (
            "ADDED" if bp is None else "REMOVED" if cp is None
            else "PASS->FAIL" if bp and not cp else "FAIL->PASS" if not bp and cp
            else "PASS->PASS" if bp else "FAIL->FAIL"
        )
        diffs.append(CaseRegressionDiff(cid, trans, bp, cp, br, cr, bs, cs))

    cost_ok = base_s.unpriced_trials == 0 and cand_s.unpriced_trials == 0
    cost_d = (
        cand_s.total_cost_usd - base_s.total_cost_usd
        if cost_ok and cand_s.total_cost_usd is not None and base_s.total_cost_usd is not None
        else None
    )
    cppt_d = (
        cand_s.cost_per_passed_task_usd - base_s.cost_per_passed_task_usd
        if cand_s.cost_per_passed_task_usd is not None and base_s.cost_per_passed_task_usd is not None  # noqa: E501
        else None
    )
    return RunComparison(
        base_s, cand_s, cand_s.pass_rate - base_s.pass_rate,
        cand_s.pass_at_k - base_s.pass_at_k, cand_s.pass_pow_k - base_s.pass_pow_k,
        cand_s.mean_score - base_s.mean_score, cand_s.p50_ms - base_s.p50_ms,
        cand_s.p95_ms - base_s.p95_ms, cand_s.p99_ms - base_s.p99_ms, cost_d, cppt_d,
        tuple(d for d in diffs if d.transition == "PASS->FAIL"),
        tuple(d for d in diffs if d.transition == "FAIL->PASS"),
        tuple(diffs),
    )


def _parse_opt_int(raw: str | None, name: str, lo: int) -> int | None:
    if raw is None or not raw.strip():
        return None
    try:
        val = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"Query parameter '{name}' must be an integer") from exc
    if val < lo:
        raise ValueError(f"Query parameter '{name}' must be >= {lo}")
    return val


def _parse_opt_float(raw: str | None, name: str, lo: float) -> float | None:
    if raw is None or not raw.strip():
        return None
    try:
        val = float(raw.strip())
    except ValueError as exc:
        raise ValueError(f"Query parameter '{name}' must be a number") from exc
    if val < lo:
        raise ValueError(f"Query parameter '{name}' must be >= {lo}")
    return val


def summarize_evals_for_hub(hub: Any) -> dict[str, Any]:
    """Build compact read-only eval summary for `/api/metrics/overview` & `/api/os/summary`."""
    available, _, _, rows = _load_all_eval_runs(hub, {}, 200)
    if not available or not rows:
        return {
            "available": False, "run_count": 0, "latest_run_id": None,
            "dataset_name": None, "model": None, "prompt_version": None,
            "pass_rate": None, "pass_at_k": None, "pass_pow_k": None, "p95_ms": None,
            "infra_error_trials": 0, "capability_error_trials": 0,
            "cost_display": "unpriced", "unpriced_trials": 0,
        }
    latest_run, latest_cases, _ = rows[0]
    s = _build_run_summary(latest_run, latest_cases)
    return {
        "available": True, "run_count": len(rows), "latest_run_id": s.eval_run_id,
        "dataset_name": s.dataset_name, "model": s.model, "prompt_version": s.prompt_version,
        "pass_rate": s.pass_rate, "pass_at_k": s.pass_at_k, "pass_pow_k": s.pass_pow_k,
        "p95_ms": s.p95_ms, "infra_error_trials": s.infra_error_trials,
        "capability_error_trials": s.capability_error_trials,
        "cost_display": format_eval_cost(s.total_cost_usd, s.unpriced_trials),
        "unpriced_trials": s.unpriced_trials,
    }


def _route_evals_runs(hub: Any, req: HttpRequest) -> HttpResponse:
    raw_lim = req.query_one("limit")
    limit = 50
    if raw_lim is not None and raw_lim.strip():
        try:
            limit = max(1, min(int(raw_lim.strip()), 200))
        except ValueError:
            return json_response({"error": "limit must be an integer"}, status=400, headers=_NO_STORE)  # noqa: E501
    ds_q = req.query_one("dataset") or req.query_one("dataset_name") or ""
    filters = {
        "dataset": ds_q.strip() or None,
        "model": (req.query_one("model") or "").strip() or None,
        "prompt_version": (req.query_one("prompt_version") or "").strip() or None,
    }
    available, db_path, sources, rows = _load_all_eval_runs(hub, filters, limit)
    _, _, _, all_rows = _load_all_eval_runs(hub, {}, 200) if any(filters.values()) else (available, db_path, sources, rows)  # noqa: E501
    runs = [_summary_to_api_dict(_build_run_summary(r, c), src) for r, c, src in rows]
    return json_response(
        {
            "available": available and bool(all_rows),
            "db_path": None if db_path is None else str(db_path),
            "sources": sources,
            "count": len(runs),
            "filters": {**filters, "limit": limit},
            "datasets": sorted({r.dataset_name for r, _, _ in all_rows}),
            "models": sorted({r.model for r, _, _ in all_rows}),
            "prompt_versions": sorted({r.prompt_version for r, _, _ in all_rows}),
            "runs": runs,
            "empty_hint": _EMPTY_HINT,
        },
        headers=_NO_STORE,
    )


def _route_evals_run_detail(hub: Any, req: HttpRequest) -> HttpResponse:
    eval_run_id = (req.path_params.get("eval_run_id") or "").strip()
    if not eval_run_id:
        return json_response({"error": "eval_run_id is required"}, status=400, headers=_NO_STORE)
    found = _find_eval_run(hub, eval_run_id)
    if found is None:
        return json_response(
            {"error": f"Eval run not found: {eval_run_id}"}, status=404, headers=_NO_STORE
        )
    run, cases, src = found
    redactor = SecretRedactor()
    summary = _summary_to_api_dict(_build_run_summary(run, cases), src)
    case_items = [
        {
            "eval_run_id": t.eval_run_id, "case_id": t.case_id, "trial_idx": t.trial_idx,
            "passed": t.passed, "score": t.score, "verdict": t.verdict,
            "duration_ms": t.duration_ms, "input_tokens": t.input_tokens,
            "output_tokens": t.output_tokens, "cost_usd": decimal_to_db(t.cost_usd),
            "cost_display": "unpriced" if t.cost_usd is None else f"${t.cost_usd:.4f}",
            "error_type": t.error_type, "is_infra_error": is_infra_error(t.error_type),
            "details": _bound_redacted(t.details, redactor),
        }
        for t in cases
    ]
    return json_response(
        {
            "available": True,
            "run": summary,
            "config": _bound_redacted(run.config, redactor),
            "case_count": len(case_items),
            "cases": case_items,
        },
        headers=_NO_STORE,
    )


def _route_evals_compare(hub: Any, req: HttpRequest) -> HttpResponse:
    base_id = (req.query_one("baseline") or "").strip()
    cand_id = (req.query_one("candidate") or "").strip()
    if not base_id or not cand_id:
        return json_response(
            {"error": "Query parameters 'baseline' and 'candidate' are required"},
            status=400, headers=_NO_STORE,
        )
    try:
        k_val = _parse_opt_int(req.query_one("k"), "k", 1)
        max_reg = _parse_opt_int(req.query_one("max_regressions"), "max_regressions", 0)
        min_pr = _parse_opt_float(req.query_one("min_pass_rate"), "min_pass_rate", 0.0)
        max_p95 = _parse_opt_float(req.query_one("max_p95_ms"), "max_p95_ms", 0.0)
    except ValueError as exc:
        return json_response({"error": str(exc)}, status=400, headers=_NO_STORE)
    if min_pr is not None and min_pr > 1.0:
        return json_response(
            {"error": "min_pass_rate must be <= 1.0"}, status=400, headers=_NO_STORE
        )

    base = _find_eval_run(hub, base_id)
    if base is None:
        return json_response({"error": f"Baseline eval run not found: {base_id}"}, status=404, headers=_NO_STORE)  # noqa: E501
    cand = _find_eval_run(hub, cand_id)
    if cand is None:
        return json_response({"error": f"Candidate eval run not found: {cand_id}"}, status=404, headers=_NO_STORE)  # noqa: E501

    comp = _compare_eval_runs((base[0], base[1]), (cand[0], cand[1]), k_val)
    payload = comp.to_dict()
    payload["baseline"] = _summary_to_api_dict(comp.baseline, base[2])
    payload["candidate"] = _summary_to_api_dict(comp.candidate, cand[2])
    payload["deltas"]["cost_display"] = _format_decimal_delta(comp.cost_delta_usd)
    payload["deltas"]["cppt_display"] = _format_decimal_delta(comp.cppt_delta_usd)
    if any(v is not None for v in (max_reg, min_pr, max_p95)):
        gate = evaluate_gates(comp, GateThresholds(max_reg, min_pr, max_p95))
        payload["gate"] = gate.to_dict()
    else:
        payload["gate"] = None
    return json_response(payload, headers=_NO_STORE)


def register_routes(router: RouteTable) -> None:
    """Register strictly read-only `/api/evals/*` JSON routes on the Hub RouteTable."""
    router.add("GET", "/api/evals/runs", _route_evals_runs, auth_tier="read")
    router.add("GET", "/api/evals/runs/{eval_run_id}", _route_evals_run_detail, auth_tier="read")
    router.add("GET", "/api/evals/compare", _route_evals_compare, auth_tier="read")


__all__ = ["format_eval_cost", "register_routes", "summarize_evals_for_hub"]
