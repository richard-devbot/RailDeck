"""Read-only `--shadow` governance auditor over imported legacy `.rstack` databases (Layer 4)."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

from raildeck.contracts import utc_now
from raildeck.kernel.db import dt_to_iso
from raildeck.runtime.legacy.importer import (
    LegacyImportConfig,
    LegacyImportResult,
    import_rstack_directory,
    is_valid_digest,
)

_PASS_STATUSES = frozenset({"PASS", "DONE", "DONE_WITH_CONCERNS", "COMPLETED", "OK"})
_FAIL_STATUSES = frozenset(
    {"FAIL", "FAILED", "ERROR", "BLOCKED", "SKIPPED", "UNRUN", "NOT_RUN", "MISSING", "PENDING", ""}
)
_PLANNING_TOKENS = (
    "g1", "g2", "gate-1", "gate-2", "plan", "planning", "architecture", "requirements",
    "02-requirements", "04-planning", "06-architecture", "07-code", "system_design",
)
_RELEASE_TOKENS = (
    "g3", "gate-3", "release", "deploy", "deployment", "09-deployment", "production",
)


@dataclass(frozen=True)
class ShadowBlocker:
    """Single Raildeck governance invariant violated by a historical legacy run."""

    rule: str
    run_id: str | None
    stage_id: str | None
    message: str
    source_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize blocker to a JSON-compatible dictionary."""
        return asdict(self)


@dataclass(frozen=True)
class StageVerdictComparison:
    """Per-stage comparison of legacy claimed verdict vs Raildeck strict verdict."""

    stage_id: str
    task_id: str
    legacy_verdict: str
    raildeck_verdict: str
    matches: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize stage verdict comparison to a JSON-compatible dictionary."""
        return asdict(self)


@dataclass(frozen=True)
class RunShadowReport:
    """Shadow governance evaluation for one imported historical run."""

    run_id: str
    legacy_status: str
    would_pass_here: bool
    blockers: tuple[ShadowBlocker, ...]
    stage_comparisons: tuple[StageVerdictComparison, ...]
    quarantined_count: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize run shadow report to a JSON-compatible dictionary."""
        return {
            "run_id": self.run_id,
            "legacy_status": self.legacy_status,
            "would_pass_here": self.would_pass_here,
            "blockers": [b.to_dict() for b in self.blockers],
            "stage_comparisons": [c.to_dict() for c in self.stage_comparisons],
            "quarantined_count": self.quarantined_count,
        }


@dataclass(frozen=True)
class ShadowAuditReport:
    """Aggregate read-only `--shadow` audit report across an imported legacy database."""

    db_path: str
    audited_at: str
    would_pass_here: bool
    run_reports: tuple[RunShadowReport, ...]
    blockers: tuple[ShadowBlocker, ...]
    quarantined_count: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize full shadow audit report to a JSON-compatible dictionary."""
        return {
            "db_path": self.db_path,
            "audited_at": self.audited_at,
            "would_pass_here": self.would_pass_here,
            "run_reports": [r.to_dict() for r in self.run_reports],
            "blockers": [b.to_dict() for b in self.blockers],
            "quarantined_count": self.quarantined_count,
        }


def _classify_gate(gate_id: str) -> str | None:
    lowered = gate_id.strip().lower()
    if any(tok in lowered for tok in _RELEASE_TOKENS):
        return "release"
    if any(tok in lowered for tok in _PLANNING_TOKENS):
        return "planning"
    return None


def _has_non_passing_check(checks_json: str) -> str | None:
    try:
        checks = json.loads(checks_json)
    except json.JSONDecodeError:
        return "corrupt_checks_json"
    if not isinstance(checks, list):
        return None
    for check in checks:
        if not isinstance(check, dict):
            continue
        status = str(check.get("status") or "").strip().upper()
        if status not in _PASS_STATUSES:
            name = str(check.get("name") or "unnamed_check")
            return f"check '{name}' status={status or 'EMPTY'}"
    return None


def _compare_one_stage(
    run_id: str,
    stage_info: tuple[str, str, str, str],
    audit_ctx: tuple[bool, str | None, str],
) -> tuple[StageVerdictComparison, list[ShadowBlocker]]:
    stage_id, task_id, claimed, val_status = stage_info
    env_failed, bad_check, source = audit_ctx
    blockers: list[ShadowBlocker] = []
    claimed_pass = claimed in _PASS_STATUSES

    if env_failed and stage_id != "00-environment" and claimed_pass:
        msg = f"Downstream stage '{stage_id}' claimed {claimed} after 00-environment failed."
        blockers.append(ShadowBlocker("environment_readiness", run_id, stage_id, msg, source))
        return StageVerdictComparison(stage_id, task_id, claimed, "BLOCKED", False, msg), blockers

    if claimed_pass and (val_status not in _PASS_STATUSES or bad_check is not None):
        detail = bad_check or f"validation_status={val_status or 'UNRUN'}"
        msg = f"Stage '{stage_id}' claimed {claimed} despite non-passing validation ({detail})."
        blockers.append(ShadowBlocker("fail_dominant_validation", run_id, stage_id, msg, source))
        return StageVerdictComparison(stage_id, task_id, claimed, "FAIL", False, msg), blockers

    verdict = "PASS" if claimed_pass else "FAIL"
    reason = "Validation invariants satisfied." if claimed_pass else f"Legacy stage {claimed}."
    return StageVerdictComparison(stage_id, task_id, claimed, verdict, True, reason), blockers


def _evaluate_stages(
    run_id: str,
    stage_rows: list[sqlite3.Row],
) -> tuple[list[ShadowBlocker], list[StageVerdictComparison]]:
    blockers: list[ShadowBlocker] = []
    comparisons: list[StageVerdictComparison] = []
    env_failed = any(
        str(r["stage_id"]) == "00-environment"
        and (
            str(r["claimed_status"]).upper() in _FAIL_STATUSES
            or str(r["validation_status"]).upper() in _FAIL_STATUSES
        )
        for r in stage_rows
    )
    for row in stage_rows:
        stage_info = (
            str(row["stage_id"]),
            str(row["task_id"]),
            str(row["claimed_status"]).upper(),
            str(row["validation_status"]).upper(),
        )
        bad_check = _has_non_passing_check(str(row["checks_json"]))
        comp, stage_blockers = _compare_one_stage(
            run_id, stage_info, (env_failed, bad_check, str(row["source_path"]))
        )
        comparisons.append(comp)
        blockers.extend(stage_blockers)
    return blockers, comparisons


def _evaluate_approvals(run_id: str, approval_rows: list[sqlite3.Row]) -> list[ShadowBlocker]:
    blockers: list[ShadowBlocker] = []
    planning_principals: set[str] = set()
    release_principals: set[str] = set()
    for row in approval_rows:
        if str(row["decision"]).upper() != "APPROVED":
            continue
        gate_id = str(row["gate_id"])
        principal = str(row["principal_id"]).strip()
        source = str(row["source_path"])
        if not is_valid_digest(str(row["artifact_digest"])):
            msg = f"Approval for gate '{gate_id}' by '{principal}' lacks a bound artifact digest."
            blockers.append(ShadowBlocker("digest_bound_approval", run_id, None, msg, source))
        bucket = _classify_gate(gate_id)
        if bucket == "planning":
            planning_principals.add(principal.lower())
        elif bucket == "release":
            release_principals.add(principal.lower())
    for overlap in sorted(planning_principals & release_principals):
        msg = (
            f"Separation of duties violated: principal '{overlap}' approved both "
            "planning/G1/G2 and release/G3 gates."
        )
        blockers.append(ShadowBlocker("separation_of_duties", run_id, "09-deployment", msg))
    return blockers


def _evaluate_run(conn: sqlite3.Connection, run_row: sqlite3.Row) -> RunShadowReport:
    run_id = str(run_row["run_id"])
    stages = conn.execute(
        "SELECT * FROM legacy_stages WHERE run_id = ? ORDER BY stage_id, task_id", (run_id,)
    ).fetchall()
    approvals = conn.execute(
        "SELECT * FROM legacy_approvals WHERE run_id = ? ORDER BY approved_at, approval_id",
        (run_id,),
    ).fetchall()
    quarantined = conn.execute(
        "SELECT * FROM legacy_quarantine WHERE run_id = ? ORDER BY quarantined_at, quarantine_id",
        (run_id,),
    ).fetchall()

    stage_blockers, comparisons = _evaluate_stages(run_id, stages)
    approval_blockers = _evaluate_approvals(run_id, approvals)
    q_blockers = [
        ShadowBlocker(
            rule="quarantined_records",
            run_id=run_id,
            stage_id=None,
            message=f"Quarantined {row['record_kind']} record: {row['reason']}.",
            source_path=str(row["source_path"]),
        )
        for row in quarantined
    ]
    all_blockers = tuple([*stage_blockers, *approval_blockers, *q_blockers])
    return RunShadowReport(
        run_id=run_id,
        legacy_status=str(run_row["status"]),
        would_pass_here=len(all_blockers) == 0,
        blockers=all_blockers,
        stage_comparisons=tuple(comparisons),
        quarantined_count=len(quarantined),
    )


def audit_legacy_db(db_path: Path | str) -> ShadowAuditReport:
    """Audit an isolated `legacy/rstack.db` read-only against Raildeck governance invariants."""
    resolved = Path(db_path).resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"Legacy database not found: {resolved}")
    encoded_path = quote(resolved.as_posix(), safe="/:")
    conn = sqlite3.connect(f"file:{encoded_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        live_row = conn.execute("SELECT COUNT(*) AS c FROM legacy_runs WHERE live != 0").fetchone()
        if live_row is not None and int(live_row["c"]) > 0:
            raise RuntimeError("Invariant breach: legacy_runs contains live != 0 rows")
        run_rows = conn.execute("SELECT * FROM legacy_runs ORDER BY run_id").fetchall()
        global_q = conn.execute(
            "SELECT * FROM legacy_quarantine WHERE run_id IS NULL ORDER BY quarantined_at"
        ).fetchall()
        total_q_row = conn.execute("SELECT COUNT(*) AS c FROM legacy_quarantine").fetchone()
        total_q = int(total_q_row["c"]) if total_q_row else 0
        run_reports = tuple(_evaluate_run(conn, row) for row in run_rows)
    finally:
        conn.close()

    all_blockers: list[ShadowBlocker] = [b for rep in run_reports for b in rep.blockers]
    for qrow in global_q:
        all_blockers.append(
            ShadowBlocker(
                rule="quarantined_records",
                run_id=None,
                stage_id=None,
                message=f"Quarantined {qrow['record_kind']} record: {qrow['reason']}.",
                source_path=str(qrow["source_path"]),
            )
        )
    if not run_reports and not all_blockers:
        all_blockers.append(
            ShadowBlocker(
                rule="empty_import",
                run_id=None,
                stage_id=None,
                message="No valid historical runs were imported from the legacy .rstack directory.",
            )
        )
    return ShadowAuditReport(
        db_path=str(resolved),
        audited_at=dt_to_iso(utc_now()),
        would_pass_here=len(all_blockers) == 0 and total_q == 0 and len(run_reports) > 0,
        run_reports=run_reports,
        blockers=tuple(all_blockers),
        quarantined_count=total_q,
    )


def import_and_shadow_audit(
    source_dir: Path | str,
    db_path: Path | str | None = None,
    *,
    config: LegacyImportConfig | None = None,
) -> tuple[LegacyImportResult, ShadowAuditReport]:
    """Import a quiescent `.rstack/` directory and immediately run a read-only shadow audit."""
    import_result = import_rstack_directory(source_dir, db_path, config=config)
    shadow_report = audit_legacy_db(import_result.db_path)
    return import_result, shadow_report
