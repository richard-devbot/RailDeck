"""Append-only trigger-immutable SQLite STRICT WAL eval tracking ledger (Layer 3)."""

from __future__ import annotations

import math
import sqlite3
import threading
from collections import defaultdict
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime
from decimal import Decimal
from pathlib import Path
from types import TracebackType
from typing import Any

from raildeck.contracts import DEFAULT_LIMIT_REGISTRY
from raildeck.kernel.db import (
    KernelDatabase,
    db_to_decimal,
    decimal_to_db,
    ensure_utc,
    iso_to_dt,
    json_dumps_canonical,
    json_loads_dict,
)
from raildeck.kernel.os_compat import (
    reject_symlink_or_foreign_owner,
    set_private_dir,
    set_private_file,
)

ERROR_TYPE_INFRA = "infra"
ERROR_TYPE_CAPABILITY = "capability"

_EVAL_SCHEMA_STATEMENTS: tuple[str, ...] = (
    "CREATE TABLE IF NOT EXISTS eval_runs ("
    "seq INTEGER PRIMARY KEY AUTOINCREMENT, eval_run_id TEXT NOT NULL UNIQUE, "
    "dataset_name TEXT NOT NULL, dataset_sha256 TEXT NOT NULL, model TEXT NOT NULL, "
    "prompt_version TEXT NOT NULL, config_json TEXT NOT NULL, "
    "started_at TEXT NOT NULL, finished_at TEXT NOT NULL) STRICT",
    "CREATE INDEX IF NOT EXISTS idx_eval_runs_filter "
    "ON eval_runs(dataset_name, model, prompt_version, started_at)",
    "CREATE TRIGGER IF NOT EXISTS trg_eval_runs_no_update BEFORE UPDATE ON eval_runs "
    "BEGIN SELECT RAISE(ABORT, 'eval_runs is append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS trg_eval_runs_no_delete BEFORE DELETE ON eval_runs "
    "BEGIN SELECT RAISE(ABORT, 'eval_runs is append-only'); END",
    "CREATE TABLE IF NOT EXISTS eval_cases ("
    "seq INTEGER PRIMARY KEY AUTOINCREMENT, "
    "eval_run_id TEXT NOT NULL REFERENCES eval_runs(eval_run_id), "
    "case_id TEXT NOT NULL, trial_idx INTEGER NOT NULL CHECK (trial_idx >= 0), "
    "passed INTEGER NOT NULL CHECK (passed IN (0, 1)), score REAL NOT NULL, "
    "verdict TEXT NOT NULL, duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0), "
    "input_tokens INTEGER NOT NULL CHECK (input_tokens >= 0), "
    "output_tokens INTEGER NOT NULL CHECK (output_tokens >= 0), cost_usd TEXT, "
    "error_type TEXT, details_json TEXT NOT NULL, UNIQUE (eval_run_id, case_id, trial_idx)) STRICT",
    "CREATE INDEX IF NOT EXISTS idx_eval_cases_run ON eval_cases(eval_run_id, case_id, trial_idx)",
    "CREATE TRIGGER IF NOT EXISTS trg_eval_cases_no_update BEFORE UPDATE ON eval_cases "
    "BEGIN SELECT RAISE(ABORT, 'eval_cases is append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS trg_eval_cases_no_delete BEFORE DELETE ON eval_cases "
    "BEGIN SELECT RAISE(ABORT, 'eval_cases is append-only'); END",
)


@dataclass(frozen=True)
class EvalRunRecord:
    """Immutable metadata header for one evaluation experiment run."""

    eval_run_id: str
    dataset_name: str
    dataset_sha256: str
    model: str
    prompt_version: str
    started_at: datetime
    finished_at: datetime
    config: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class EvalCaseTrial:
    """Immutable single-case, single-trial outcome stored in `eval_cases`."""

    eval_run_id: str
    case_id: str
    trial_idx: int
    passed: bool
    score: float
    verdict: str
    duration_ms: int
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: Decimal | None = None
    error_type: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class HistoryFilter:
    """Optional filter parameters for cross-run history queries."""

    dataset_name: str | None = None
    model: str | None = None
    prompt_version: str | None = None
    limit: int = 50


@dataclass(frozen=True)
class EvalRunSummary:
    """Honest aggregate statistics for a single eval run."""

    eval_run_id: str
    dataset_name: str
    dataset_sha256: str
    model: str
    prompt_version: str
    started_at: datetime
    finished_at: datetime
    total_cases: int
    total_trials: int
    passed_trials: int
    failed_trials: int
    infra_error_trials: int
    capability_error_trials: int
    pass_rate: float
    mean_score: float
    k: int
    pass_at_k: float
    pass_pow_k: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    total_input_tokens: int
    total_output_tokens: int
    priced_trials: int
    unpriced_trials: int
    total_cost_usd: Decimal | None
    cost_per_passed_task_usd: Decimal | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize summary to JSON-safe dictionary preserving None as null."""
        data = asdict(self)
        data["started_at"] = ensure_utc(self.started_at).isoformat()
        data["finished_at"] = ensure_utc(self.finished_at).isoformat()
        data["total_cost_usd"] = decimal_to_db(self.total_cost_usd)
        data["cost_per_passed_task_usd"] = decimal_to_db(self.cost_per_passed_task_usd)
        return data


@dataclass(frozen=True)
class CaseRegressionDiff:
    """Per-case pass/fail and score comparison between baseline and candidate runs."""

    case_id: str
    transition: str
    baseline_passed: bool | None
    candidate_passed: bool | None
    baseline_pass_rate: float | None
    candidate_pass_rate: float | None
    baseline_score: float | None
    candidate_score: float | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RunComparison:
    """Aggregate deltas and row-level regression diff between two eval runs."""

    baseline: EvalRunSummary
    candidate: EvalRunSummary
    pass_rate_delta: float
    pass_at_k_delta: float
    pass_pow_k_delta: float
    mean_score_delta: float
    p50_ms_delta: float
    p95_ms_delta: float
    p99_ms_delta: float
    cost_delta_usd: Decimal | None
    cppt_delta_usd: Decimal | None
    regressions: tuple[CaseRegressionDiff, ...]
    improvements: tuple[CaseRegressionDiff, ...]
    case_diffs: tuple[CaseRegressionDiff, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline": self.baseline.to_dict(),
            "candidate": self.candidate.to_dict(),
            "deltas": {
                "pass_rate": self.pass_rate_delta,
                "pass_at_k": self.pass_at_k_delta,
                "pass_pow_k": self.pass_pow_k_delta,
                "mean_score": self.mean_score_delta,
                "p50_ms": self.p50_ms_delta,
                "p95_ms": self.p95_ms_delta,
                "p99_ms": self.p99_ms_delta,
                "cost_usd": decimal_to_db(self.cost_delta_usd),
                "cppt_usd": decimal_to_db(self.cppt_delta_usd),
            },
            "regressions": [d.to_dict() for d in self.regressions],
            "improvements": [d.to_dict() for d in self.improvements],
            "case_diffs": [d.to_dict() for d in self.case_diffs],
        }


def _utc_fixed(value: datetime) -> str:
    return ensure_utc(value).isoformat(timespec="microseconds")


def is_infra_error(error_type: str | None) -> bool:
    """Return True when `error_type` denotes an infrastructure/runtime failure."""
    return error_type is not None and error_type.startswith(ERROR_TYPE_INFRA)


def compute_percentile(sorted_values: Sequence[float | int], pct: float) -> float:
    """Compute exact percentile via sorted linear interpolation (R-7)."""
    count = len(sorted_values)
    if count == 0:
        return 0.0
    if count == 1:
        return float(sorted_values[0])
    rank = (pct / 100.0) * (count - 1)
    lo, hi = math.floor(rank), math.ceil(rank)
    return float(sorted_values[lo]) + (rank - lo) * (
        float(sorted_values[hi]) - float(sorted_values[lo])
    )


def compute_pass_at_k(n: int, c: int, k: int) -> float:
    """Unbiased pass@k estimator: 1 - C(n - c, k) / C(n, k)."""
    if n <= 0 or k <= 0:
        return 0.0
    k_eff = min(k, n)
    return 1.0 if n - c < k_eff else 1.0 - (math.comb(n - c, k_eff) / math.comb(n, k_eff))


def compute_pass_pow_k(n: int, c: int, k: int) -> float:
    """Unbiased pass^k consistency estimator: C(c, k) / C(n, k)."""
    if n <= 0 or k <= 0:
        return 0.0
    k_eff = min(k, n)
    return 0.0 if c < k_eff else math.comb(c, k_eff) / math.comb(n, k_eff)


def _row_to_run(row: sqlite3.Row) -> EvalRunRecord:
    return EvalRunRecord(
        str(row["eval_run_id"]), str(row["dataset_name"]), str(row["dataset_sha256"]),
        str(row["model"]), str(row["prompt_version"]), iso_to_dt(str(row["started_at"])),
        iso_to_dt(str(row["finished_at"])), json_loads_dict(str(row["config_json"])),
    )


def _row_to_trial(row: sqlite3.Row) -> EvalCaseTrial:
    raw_cost, raw_err = row["cost_usd"], row["error_type"]
    return EvalCaseTrial(
        str(row["eval_run_id"]), str(row["case_id"]), int(row["trial_idx"]),
        bool(int(row["passed"])), float(row["score"]), str(row["verdict"]),
        int(row["duration_ms"]), int(row["input_tokens"]), int(row["output_tokens"]),
        db_to_decimal(None if raw_cost is None else str(raw_cost)),
        None if raw_err is None else str(raw_err), json_loads_dict(str(row["details_json"])),
    )


def _open_eval_conn(db_path: Path, timeout_ms: int) -> sqlite3.Connection:
    set_private_dir(db_path.parent)
    reject_symlink_or_foreign_owner(db_path)
    conn = sqlite3.connect(
        str(db_path), timeout=timeout_ms / 1000.0, isolation_level=None, check_same_thread=False
    )
    conn.row_factory = sqlite3.Row
    conn.executescript(
        f"PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; "
        f"PRAGMA foreign_keys=ON; PRAGMA busy_timeout={timeout_ms};"
    )
    return conn


def _group_by_case(trials: Sequence[EvalCaseTrial]) -> dict[str, list[EvalCaseTrial]]:
    grouped: dict[str, list[EvalCaseTrial]] = defaultdict(list)
    for trial in trials:
        grouped[trial.case_id].append(trial)
    return grouped


def _case_stats(
    trials: Sequence[EvalCaseTrial] | None,
) -> tuple[bool | None, float | None, float | None]:
    if not trials:
        return None, None, None
    passed_cnt = sum(1 for t in trials if t.passed)
    total = len(trials)
    return passed_cnt == total, passed_cnt / total, sum(t.score for t in trials) / total


def _classify_transition(base_passed: bool | None, cand_passed: bool | None) -> str:
    if base_passed is None:
        return "ADDED"
    if cand_passed is None:
        return "REMOVED"
    if base_passed and not cand_passed:
        return "PASS->FAIL"
    if not base_passed and cand_passed:
        return "FAIL->PASS"
    return "PASS->PASS" if base_passed else "FAIL->FAIL"


def _build_summary(
    run: EvalRunRecord, trials: Sequence[EvalCaseTrial], k: int | None
) -> EvalRunSummary:
    grouped = _group_by_case(trials)
    total_trials = len(trials)
    passed = sum(1 for t in trials if t.passed)
    infra_err = sum(1 for t in trials if is_infra_error(t.error_type))
    cap_err = sum(1 for t in trials if not t.passed and not is_infra_error(t.error_type))
    durations = sorted(t.duration_ms for t in trials)
    k_val = k if k is not None else (min(len(v) for v in grouped.values()) if grouped else 1)
    counts = [(len(v), sum(1 for t in v if t.passed)) for v in grouped.values()]
    p_at_k = sum(compute_pass_at_k(n, c, k_val) for n, c in counts) / len(counts) if counts else 0.0
    p_pw_k = (
        sum(compute_pass_pow_k(n, c, k_val) for n, c in counts) / len(counts) if counts else 0.0
    )
    priced = [t.cost_usd for t in trials if t.cost_usd is not None]
    unpriced = total_trials - len(priced)
    cost: Decimal | None = sum(priced, Decimal("0")) if priced else None
    cppt = cost / Decimal(passed) if cost is not None and unpriced == 0 and passed > 0 else None
    return EvalRunSummary(
        run.eval_run_id, run.dataset_name, run.dataset_sha256, run.model, run.prompt_version,
        run.started_at, run.finished_at, len(grouped), total_trials, passed, total_trials - passed,
        infra_err, cap_err, (passed / total_trials) if total_trials else 0.0,
        (sum(t.score for t in trials) / total_trials) if total_trials else 0.0,
        k_val, p_at_k, p_pw_k, compute_percentile(durations, 50.0),
        compute_percentile(durations, 95.0), compute_percentile(durations, 99.0),
        sum(t.input_tokens for t in trials), sum(t.output_tokens for t in trials),
        len(priced), unpriced, cost, cppt,
    )


def _insert_case_row(conn: sqlite3.Connection, trial: EvalCaseTrial) -> None:
    if not math.isfinite(trial.score):
        raise ValueError("EvalCaseTrial.score must be finite")
    conn.execute(
        "INSERT INTO eval_cases (eval_run_id, case_id, trial_idx, passed, score, verdict, "
        "duration_ms, input_tokens, output_tokens, cost_usd, error_type, details_json) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            trial.eval_run_id, trial.case_id, trial.trial_idx, 1 if trial.passed else 0,
            float(trial.score), trial.verdict, trial.duration_ms, trial.input_tokens,
            trial.output_tokens, decimal_to_db(trial.cost_usd), trial.error_type,
            json_dumps_canonical(trial.details),
        ),
    )


class EvalLedger:
    """Self-bootstrapping, append-only SQLite STRICT WAL ledger for eval tracking."""

    def __init__(
        self, target: KernelDatabase | Path | str, *, busy_timeout_ms: int | None = None
    ) -> None:
        self._lock, self._depth = threading.RLock(), 0
        if isinstance(target, KernelDatabase):
            self._kernel_db: KernelDatabase | None = target
            self._conn: sqlite3.Connection | None = None
            self._path = target.path
        else:
            timeout = DEFAULT_LIMIT_REGISTRY.get("sqlite_busy_timeout_ms").resolve(
                call_value=busy_timeout_ms
            )
            self._kernel_db, self._path = None, Path(target)
            self._conn = _open_eval_conn(self._path, timeout)
        with self._tx() as conn:
            for stmt in _EVAL_SCHEMA_STATEMENTS:
                conn.execute(stmt)
        if self._kernel_db is None:
            set_private_file(self._path)

    @property
    def path(self) -> Path:
        return self._path

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        if self._kernel_db is not None:
            with self._kernel_db.transaction() as conn:
                yield conn
            return
        assert self._conn is not None
        with self._lock:
            outer, sp = self._depth == 0, f"rdk_eval_sp_{self._depth}"
            self._conn.execute("BEGIN IMMEDIATE" if outer else f"SAVEPOINT {sp}")
            self._depth += 1
            try:
                yield self._conn
            except BaseException:
                self._depth -= 1
                self._conn.execute("ROLLBACK" if outer else f"ROLLBACK TO SAVEPOINT {sp}")
                if not outer:
                    self._conn.execute(f"RELEASE SAVEPOINT {sp}")
                raise
            else:
                self._depth -= 1
                self._conn.execute("COMMIT" if outer else f"RELEASE SAVEPOINT {sp}")

    def _one(self, sql: str, params: tuple[object, ...] = ()) -> sqlite3.Row | None:
        if self._kernel_db is not None:
            return self._kernel_db.query_one(sql, params)
        assert self._conn is not None
        with self._lock:
            return self._conn.execute(sql, params).fetchone()  # type: ignore[no-any-return]

    def _all(self, sql: str, params: tuple[object, ...] = ()) -> list[sqlite3.Row]:
        if self._kernel_db is not None:
            return self._kernel_db.query_all(sql, params)
        assert self._conn is not None
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    def record_run(self, run: EvalRunRecord, cases: Sequence[EvalCaseTrial] = ()) -> EvalRunRecord:
        """Atomically persist an eval run header and all its case trials."""
        with self._tx() as conn:
            conn.execute(
                "INSERT INTO eval_runs (eval_run_id, dataset_name, dataset_sha256, model, "
                "prompt_version, config_json, started_at, finished_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    run.eval_run_id, run.dataset_name, run.dataset_sha256, run.model,
                    run.prompt_version, json_dumps_canonical(run.config),
                    _utc_fixed(run.started_at), _utc_fixed(run.finished_at),
                ),
            )
            for trial in cases:
                if trial.eval_run_id != run.eval_run_id:
                    raise ValueError(f"Trial run_id {trial.eval_run_id!r} != {run.eval_run_id!r}")
                _insert_case_row(conn, trial)
        return run

    def record_case(self, trial: EvalCaseTrial) -> EvalCaseTrial:
        with self._tx() as conn:
            _insert_case_row(conn, trial)
        return trial

    def get_run(self, eval_run_id: str) -> EvalRunRecord | None:
        row = self._one("SELECT * FROM eval_runs WHERE eval_run_id = ?", (eval_run_id,))
        return None if row is None else _row_to_run(row)

    def list_cases(self, eval_run_id: str) -> list[EvalCaseTrial]:
        rows = self._all(
            "SELECT * FROM eval_cases WHERE eval_run_id = ? ORDER BY case_id ASC, trial_idx ASC",
            (eval_run_id,),
        )
        return [_row_to_trial(r) for r in rows]

    def summarize_run(self, eval_run_id: str, *, k: int | None = None) -> EvalRunSummary:
        run = self.get_run(eval_run_id)
        if run is None:
            raise KeyError(f"Unknown eval_run_id: {eval_run_id!r}")
        return _build_summary(run, self.list_cases(eval_run_id), k)

    def list_history(self, query: HistoryFilter | None = None) -> list[EvalRunSummary]:
        flt = HistoryFilter() if query is None else query
        clauses, params = [], []
        for col, val in (
            ("dataset_name", flt.dataset_name),
            ("model", flt.model),
            ("prompt_version", flt.prompt_version),
        ):
            if val is not None:
                clauses.append(f"{col} = ?")
                params.append(val)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self._all(
            f"SELECT * FROM eval_runs{where} ORDER BY started_at DESC, seq DESC LIMIT ?",
            (*params, flt.limit),
        )
        return [
            _build_summary(_row_to_run(r), self.list_cases(str(r["eval_run_id"])), None)
            for r in rows
        ]

    def compare_runs(
        self, baseline_id: str, candidate_id: str, *, k: int | None = None
    ) -> RunComparison:
        base_s, cand_s = self.summarize_run(baseline_id, k=k), self.summarize_run(candidate_id, k=k)
        base_c, cand_c = _group_by_case(self.list_cases(baseline_id)), _group_by_case(
            self.list_cases(candidate_id)
        )
        diffs = [
            CaseRegressionDiff(
                cid, _classify_transition(bp, cp), bp, cp, br, cr, bs, cs
            )
            for cid in sorted(set(base_c) | set(cand_c))
            for bp, br, bs in [_case_stats(base_c.get(cid))]
            for cp, cr, cs in [_case_stats(cand_c.get(cid))]
        ]
        cost_ok = base_s.unpriced_trials == 0 and cand_s.unpriced_trials == 0
        cost_d = (
            cand_s.total_cost_usd - base_s.total_cost_usd
            if cost_ok and cand_s.total_cost_usd is not None and base_s.total_cost_usd is not None
            else None
        )
        cppt_d = (
            cand_s.cost_per_passed_task_usd - base_s.cost_per_passed_task_usd
            if cand_s.cost_per_passed_task_usd is not None
            and base_s.cost_per_passed_task_usd is not None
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

    def close(self) -> None:
        if self._conn is not None:
            with self._lock:
                self._conn.close()

    def __enter__(self) -> EvalLedger:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()
