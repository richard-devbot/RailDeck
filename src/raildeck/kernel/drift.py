"""Traceability drift scanner for evidence, DoR decisions, approvals, and tasks (Layer 3)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

from raildeck.contracts import (
    Approval,
    Task,
    TaskState,
    ValidationVerdict,
    sha256_hex,
    utc_now,
)
from raildeck.kernel.approvals import ApprovalStore
from raildeck.kernel.db import KernelDatabase, dt_to_iso, ensure_utc
from raildeck.kernel.decisions import DecisionQueueStore
from raildeck.kernel.evidence import EvidenceNotFoundError, EvidenceStore, EvidenceTamperError
from raildeck.kernel.os_compat import SecurityPathError
from raildeck.kernel.outbox import OutboxStore
from raildeck.kernel.tasks import TaskStore

DriftSeverity = Literal["critical", "high", "medium", "low"]

_SEVERITY_RANK: dict[DriftSeverity, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_SEVERITY_WEIGHTS: dict[DriftSeverity, float] = {
    "critical": 40.0, "high": 25.0, "medium": 12.0, "low": 5.0,
}
_ACTIVE_OR_PAST_STATES = frozenset({
    TaskState.LEASED, TaskState.RUNNING, TaskState.VALIDATING,
    TaskState.SUCCEEDED, TaskState.FAILED,
})
_FAIL_VERDICTS = frozenset({ValidationVerdict.FAIL, ValidationVerdict.UNAVAILABLE})
_SOD_GATE_GROUPS: tuple[tuple[frozenset[str], frozenset[str]], ...] = (
    (frozenset({"G2", "G2_REVIEW"}), frozenset({"G3", "G3_RELEASE"})),
)


@dataclass(frozen=True)
class DriftFinding:
    """Single deterministic traceability or integrity drift finding for a run."""

    finding_id: str
    severity: DriftSeverity
    category: str
    task_id: str | None
    message: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this finding into a JSON-safe dictionary."""
        return {
            "finding_id": self.finding_id,
            "severity": self.severity,
            "category": self.category,
            "task_id": self.task_id,
            "message": self.message,
            "remediation": self.remediation,
        }


@dataclass(frozen=True)
class DriftReport:
    """Deterministic traceability drift scan report for a persisted run."""

    run_id: str
    clean: bool
    drift_score: float
    findings: tuple[DriftFinding, ...]
    scanned_at: datetime

    def to_dict(self) -> dict[str, Any]:
        """Serialize this report into a JSON-safe dictionary."""
        return {
            "run_id": self.run_id,
            "clean": self.clean,
            "drift_score": self.drift_score,
            "finding_count": len(self.findings),
            "findings": [item.to_dict() for item in self.findings],
            "scanned_at": dt_to_iso(self.scanned_at),
        }


def _make_finding_id(run_id: str, category: str, discriminator: str) -> str:
    raw = f"{run_id}:{category}:{discriminator}".encode()
    return f"drf_{sha256_hex(raw)[:12]}"


def _latest_approvals_by_gate(approvals: list[Approval]) -> dict[str, Approval]:
    latest: dict[str, Approval] = {}
    for item in approvals:
        latest[item.gate_id] = item
    return latest


def _check_sod_conflicts(run_id: str, approvals: list[Approval]) -> list[DriftFinding]:
    approved_by_principal: dict[str, set[str]] = {}
    for item in approvals:
        if item.decision == "approved":
            approved_by_principal.setdefault(item.principal_id, set()).add(item.gate_id)
    findings: list[DriftFinding] = []
    for principal_id, gates in sorted(approved_by_principal.items()):
        for group_a, group_b in _SOD_GATE_GROUPS:
            hit_a = sorted(gates & group_a)
            hit_b = sorted(gates & group_b)
            if hit_a and hit_b:
                pair = f"{hit_a[0]}/{hit_b[0]}"
                findings.append(
                    DriftFinding(
                        finding_id=_make_finding_id(
                            run_id, "approval_integrity", f"sod:{principal_id}:{pair}"
                        ),
                        severity="critical",
                        category="approval_integrity",
                        task_id=None,
                        message=(
                            f"Separation-of-Duties violation: principal '{principal_id}' "
                            f"approved both {hit_a[0]} and {hit_b[0]}."
                        ),
                        remediation=(
                            "Revoke conflicting gate approval and obtain sign-off from "
                            "an independent principal."
                        ),
                    )
                )
    return findings


class TraceabilityDriftScanner:
    """Inspects persisted run state, 0400 evidence blobs, DoR decisions, and approvals."""

    def __init__(
        self,
        db: KernelDatabase,
        evidence: EvidenceStore,
        decisions: DecisionQueueStore | None = None,
        *,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self._db = db
        self._evidence = evidence
        self._decisions = decisions if decisions is not None else DecisionQueueStore(db)
        self._clock = clock

    def scan(self, run_id: str, *, now: datetime | None = None) -> DriftReport:
        """Scan `run_id` and return a deterministic, honest `DriftReport`."""
        check_now = ensure_utc(self._clock() if now is None else now)
        task_store = TaskStore(self._db)
        run = task_store.get_run(run_id)
        tasks = task_store.list_tasks(run_id)

        findings: list[DriftFinding] = []
        findings.extend(self._scan_evidence(run_id))
        findings.extend(self._scan_decisions(run_id, run.stage, run.state, tasks))
        findings.extend(self._scan_approvals(run_id, check_now))
        findings.extend(self._scan_tasks_and_breakers(run_id, task_store, tasks))

        ordered = tuple(
            sorted(findings, key=lambda f: (_SEVERITY_RANK[f.severity], f.category, f.finding_id))
        )
        score = 0.0
        if ordered:
            score = min(100.0, round(sum(_SEVERITY_WEIGHTS[f.severity] for f in ordered), 2))
        return DriftReport(
            run_id=run_id,
            clean=len(ordered) == 0,
            drift_score=score,
            findings=ordered,
            scanned_at=check_now,
        )

    def _scan_evidence(self, run_id: str) -> list[DriftFinding]:
        rows = self._db.query_all(
            "SELECT evidence_id, sha256_hex, byte_length FROM evidence_index "
            "WHERE run_id = ? ORDER BY created_at ASC, evidence_id ASC",
            (run_id,),
        )
        findings: list[DriftFinding] = []
        for row in rows:
            ev_id = str(row["evidence_id"])
            try:
                data = self._evidence.get_bytes(ev_id)
            except ValueError as exc:
                findings.append(
                    DriftFinding(
                        finding_id=_make_finding_id(run_id, "invalid_evidence_id", ev_id),
                        severity="high",
                        category="invalid_evidence_id",
                        task_id=None,
                        message=(
                            f"Evidence index row has non-canonical evidence_id '{ev_id}': {exc}"
                        ),
                        remediation=(
                            "Re-seal affected artifact via EvidenceStore to obtain a canonical "
                            "ev_<sha256> identifier."
                        ),
                    )
                )
                continue
            except (EvidenceTamperError, EvidenceNotFoundError, SecurityPathError, OSError) as exc:
                findings.append(
                    DriftFinding(
                        finding_id=_make_finding_id(run_id, "evidence_integrity", ev_id),
                        severity="critical",
                        category="evidence_integrity",
                        task_id=None,
                        message=f"Evidence blob '{ev_id}' failed integrity check: {exc}",
                        remediation=(
                            "Quarantine run outputs, re-run affected stage to regenerate "
                            "verified 0400 evidence, and investigate tampering."
                        ),
                    )
                )
                continue
            actual_hex = sha256_hex(data)
            if actual_hex != str(row["sha256_hex"]) or len(data) != int(row["byte_length"]):
                findings.append(
                    DriftFinding(
                        finding_id=_make_finding_id(run_id, "evidence_integrity", f"idx:{ev_id}"),
                        severity="critical",
                        category="evidence_integrity",
                        task_id=None,
                        message=f"Evidence index metadata mismatch for '{ev_id}'.",
                        remediation="Rebuild evidence index or regenerate stage artifact.",
                    )
                )
        return findings

    def _scan_decisions(
        self,
        run_id: str,
        run_stage: str,
        run_state: TaskState,
        tasks: list[Task],
    ) -> list[DriftFinding]:
        open_questions = self._decisions.list_questions(run_id, only_open=True)
        findings: list[DriftFinding] = []
        for q in open_questions:
            if not q.blocking:
                continue
            stage_tasks = [t for t in tasks if t.stage == q.stage]
            stage_active_or_past = any(t.state in _ACTIVE_OR_PAST_STATES for t in stage_tasks)
            if run_stage == q.stage and run_state in _ACTIVE_OR_PAST_STATES:
                stage_active_or_past = True
            severity: DriftSeverity = "high" if stage_active_or_past else "medium"
            task_ref = stage_tasks[0].task_id if stage_tasks else None
            detail = (
                f"Blocking DoR question '{q.question_id}' for stage '{q.stage}' is unanswered "
                f"while stage is active/past: {q.question}"
                if stage_active_or_past
                else f"Blocking DoR question '{q.question_id}' for stage '{q.stage}' remains "
                f"unresolved: {q.question}"
            )
            findings.append(
                DriftFinding(
                    finding_id=_make_finding_id(run_id, "dor_drift", q.question_id),
                    severity=severity,
                    category="dor_drift",
                    task_id=task_ref,
                    message=detail,
                    remediation=(
                        f"Answer blocking decision question '{q.question_id}' via "
                        "POST /api/decisions/answer before advancing the stage."
                    ),
                )
            )
        return findings

    def _scan_approvals(self, run_id: str, check_now: datetime) -> list[DriftFinding]:
        approvals = ApprovalStore(self._db).list_approvals(run_id)
        if not approvals:
            return []
        findings: list[DriftFinding] = _check_sod_conflicts(run_id, approvals)
        for gate_id, latest in sorted(_latest_approvals_by_gate(approvals).items()):
            if latest.decision == "rejected":
                findings.append(
                    DriftFinding(
                        finding_id=_make_finding_id(run_id, "approval_integrity", f"rej:{gate_id}"),
                        severity="high",
                        category="approval_integrity",
                        task_id=None,
                        message=(
                            f"Gate '{gate_id}' was rejected by '{latest.principal_id}': "
                            f"{latest.reason or 'no reason given'}"
                        ),
                        remediation=(
                            f"Address rejection feedback for gate '{gate_id}' and submit "
                            "a fresh digest-bound approval."
                        ),
                    )
                )
            elif latest.expires_at <= check_now:
                findings.append(
                    DriftFinding(
                        finding_id=_make_finding_id(run_id, "approval_integrity", f"exp:{gate_id}"),
                        severity="high",
                        category="approval_integrity",
                        task_id=None,
                        message=(
                            f"Approval '{latest.approval_id}' for gate '{gate_id}' expired at "
                            f"{dt_to_iso(latest.expires_at)}."
                        ),
                        remediation=f"Renew digest-bound approval for gate '{gate_id}'.",
                    )
                )
        return findings

    def _scan_tasks_and_breakers(
        self,
        run_id: str,
        task_store: TaskStore,
        tasks: list[Task],
    ) -> list[DriftFinding]:
        findings: list[DriftFinding] = []
        tripped_tasks: set[str] = set()
        for task in tasks:
            attempts = task_store.list_attempts(task.task_id)
            if task.state is TaskState.FAILED:
                findings.append(
                    DriftFinding(
                        finding_id=_make_finding_id(run_id, "task_failure", task.task_id),
                        severity="high",
                        category="task_failure",
                        task_id=task.task_id,
                        message=f"Task '{task.task_id}' (stage '{task.stage}') is in FAILED state.",
                        remediation="Inspect attempt evidence, remediate failure, and re-run task.",
                    )
                )
            elif (
                task.state is TaskState.SUCCEEDED
                and attempts
                and attempts[-1].verdict in _FAIL_VERDICTS
            ):
                findings.append(
                    DriftFinding(
                        finding_id=_make_finding_id(run_id, "traceability_mismatch", task.task_id),
                        severity="critical",
                        category="traceability_mismatch",
                        task_id=task.task_id,
                        message=(
                            f"Task '{task.task_id}' is SUCCEEDED despite latest attempt verdict "
                            f"'{attempts[-1].verdict}'."
                        ),
                        remediation="Invalidate stage output and re-run independent validation.",
                    )
                )
            elif task.state is TaskState.INPUT_REQUIRED and any(
                att.verdict in _FAIL_VERDICTS for att in attempts
            ):
                tripped_tasks.add(task.task_id)
                findings.append(
                    DriftFinding(
                        finding_id=_make_finding_id(run_id, "breaker_tripped", task.task_id),
                        severity="high",
                        category="breaker_tripped",
                        task_id=task.task_id,
                        message=(
                            f"Task '{task.task_id}' is suspended in INPUT_REQUIRED after "
                            "failing attempts (possible circuit-breaker trip)."
                        ),
                        remediation=(
                            "Review failure signature, apply human guidance or fix, and resume."
                        ),
                    )
                )
        findings.extend(self._scan_outbox_breakers(run_id, tripped_tasks))
        return findings

    def _scan_outbox_breakers(self, run_id: str, seen_tasks: set[str]) -> list[DriftFinding]:
        events = OutboxStore(self._db).list_events(run_id, after_seq=0, limit=5_000)
        findings: list[DriftFinding] = []
        reported: set[str] = set(seen_tasks)
        for evt in events:
            is_trip = evt.event_type == "breaker.tripped" or (
                evt.event_type == "task.validation_committed"
                and bool(evt.payload.get("breaker_tripped"))
            )
            if not is_trip:
                continue
            key = evt.task_id or evt.event_id
            if key in reported:
                continue
            reported.add(key)
            findings.append(
                DriftFinding(
                    finding_id=_make_finding_id(run_id, "breaker_tripped", key),
                    severity="high",
                    category="breaker_tripped",
                    task_id=evt.task_id,
                    message=f"Circuit breaker tripped on event '{evt.event_type}' (seq={evt.seq}).",
                    remediation="Investigate repeated failure signature before resuming execution.",
                )
            )
        return findings


__all__ = ["DriftFinding", "DriftReport", "DriftSeverity", "TraceabilityDriftScanner"]
