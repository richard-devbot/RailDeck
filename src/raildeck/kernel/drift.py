"""Traceability drift scanner for evidence, DoR decisions, approvals, and tasks (Layer 3)."""

from __future__ import annotations

import sqlite3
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
from raildeck.kernel._approval_queries import canonical_principal_id
from raildeck.kernel.approvals import ApprovalStore
from raildeck.kernel.db import KernelDatabase, dt_to_iso, ensure_utc, json_loads_dict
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
_G2_ALIASES = frozenset({"G2", "G2_REVIEW"})
_G3_ALIASES = frozenset({"G3", "G3_RELEASE"})
_SOD_GATE_GROUPS: tuple[tuple[frozenset[str], frozenset[str]], ...] = ((_G2_ALIASES, _G3_ALIASES),)
_EV_IO_ERRS = (EvidenceTamperError, EvidenceNotFoundError, SecurityPathError, OSError)
_OUTBOX_PAGE_SIZE = 5_000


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
            "finding_id": self.finding_id, "severity": self.severity,
            "category": self.category, "task_id": self.task_id,
            "message": self.message, "remediation": self.remediation,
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
            "run_id": self.run_id, "clean": self.clean, "drift_score": self.drift_score,
            "finding_count": len(self.findings),
            "findings": [item.to_dict() for item in self.findings],
            "scanned_at": dt_to_iso(self.scanned_at),
        }


def _make_finding_id(run_id: str, category: str, discriminator: str) -> str:
    return f"drf_{sha256_hex(f'{run_id}:{category}:{discriminator}'.encode())[:12]}"


def _finding(
    run_id: str,
    cat_sev: tuple[str, DriftSeverity],
    disc_and_task: tuple[str, str | None],
    msg_and_rem: tuple[str, str],
) -> DriftFinding:
    category, severity = cat_sev
    disc, task_id = disc_and_task
    message, remediation = msg_and_rem
    return DriftFinding(
        _make_finding_id(run_id, category, disc), severity, category, task_id, message, remediation,
    )


def _latest_approvals_by_gate(approvals: list[Approval]) -> dict[str, Approval]:
    return {item.gate_id: item for item in approvals}


def _collect_ev_refs(obj: object, target: set[str]) -> None:
    if isinstance(obj, str):
        cleaned = obj.strip()
        if cleaned.startswith("ev_") and len(cleaned) >= 10:
            target.add(cleaned)
    elif isinstance(obj, dict):
        for val in obj.values():
            _collect_ev_refs(val, target)
    elif isinstance(obj, list):
        for item in obj:
            _collect_ev_refs(item, target)


def _metadata_mentions_run(raw_meta: str, run_id: str) -> bool:
    if run_id not in raw_meta:
        return False
    parsed = json_loads_dict(raw_meta)
    if not parsed:
        return True
    stack: list[object] = [parsed]
    while stack:
        cur = stack.pop()
        if cur == run_id:
            return True
        if isinstance(cur, dict):
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
    return False


def _check_sod_conflicts(
    run_id: str, approvals: list[Approval], builders: frozenset[str]
) -> list[DriftFinding]:
    approved_by_p: dict[str, set[str]] = {}
    canon_builders = {canonical_principal_id(b) for b in builders if b.strip()}
    for item in approvals:
        if item.decision == "approved":
            approved_by_p.setdefault(canonical_principal_id(item.principal_id), set()).add(
                item.gate_id
            )
    findings: list[DriftFinding] = []
    for principal_id, gates in sorted(approved_by_p.items()):
        if principal_id in canon_builders:
            gate_list = ", ".join(sorted(gates))
            findings.append(_finding(
                run_id, ("approval_integrity", "critical"), (f"builder_sod:{principal_id}", None),
                (
                    f"Separation-of-Duties violation: builder '{principal_id}' "
                    f"self-approved gate(s): {gate_list}.",
                    "Revoke builder self-approval and obtain sign-off from an independent "
                    "non-builder principal.",
                ),
            ))
        for group_a, group_b in _SOD_GATE_GROUPS:
            hit_a, hit_b = sorted(gates & group_a), sorted(gates & group_b)
            if hit_a and hit_b:
                pair = f"{hit_a[0]}/{hit_b[0]}"
                findings.append(_finding(
                    run_id, ("approval_integrity", "critical"),
                    (f"sod:{principal_id}:{pair}", None),
                    (
                        f"Separation-of-Duties violation: principal '{principal_id}' "
                        f"approved both {hit_a[0]} and {hit_b[0]}.",
                        "Revoke conflicting gate approval and obtain sign-off from "
                        "an independent principal.",
                    ),
                ))
    return findings


def _latest_canonical_gate(approvals: list[Approval], aliases: frozenset[str]) -> Approval | None:
    latest: Approval | None = None
    for item in approvals:
        if item.gate_id.strip().upper() in aliases:
            latest = item
    return latest


def _check_digest_consistency(
    run_id: str, approvals: list[Approval], release_digests: set[str]
) -> list[DriftFinding]:
    findings: list[DriftFinding] = []
    g2 = _latest_canonical_gate(approvals, _G2_ALIASES)
    g3 = _latest_canonical_gate(approvals, _G3_ALIASES)
    g2_ok = g2 is not None and g2.decision == "approved"
    g3_ok = g3 is not None and g3.decision == "approved"

    if (
        g2_ok and g3_ok and g2 is not None and g3 is not None
        and (not g2.artifact_digest.strip() or g2.artifact_digest != g3.artifact_digest)
    ):
        findings.append(_finding(
            run_id, ("approval_integrity", "critical"), ("digest:g2_g3", None),
            (
                f"G2 ({g2.gate_id}) digest '{g2.artifact_digest}' does not match "
                f"G3 ({g3.gate_id}) digest '{g3.artifact_digest}'.",
                "Re-approve G2 and G3 against the exact same artifact digest.",
            ),
        ))
    for rel_digest in sorted(release_digests):
        for label, apr, ok in (("G2", g2, g2_ok), ("G3", g3, g3_ok)):
            if not ok or apr is None or apr.artifact_digest != rel_digest:
                got = "missing/unapproved" if (not ok or apr is None) else apr.artifact_digest
                findings.append(_finding(
                    run_id, ("approval_integrity", "critical"),
                    (f"digest:rel:{label}:{rel_digest[:12]}", None),
                    (
                        f"Release artifact digest '{rel_digest}' does not match "
                        f"{label} approved digest '{got}'.",
                        "Quarantine release and obtain matching G2/G3 approvals.",
                    ),
                ))
    return findings


def _check_deployed_gate_presence(
    run_id: str, deployed_tasks: list[Task], approvals: list[Approval]
) -> list[DriftFinding]:
    if not deployed_tasks:
        return []
    deploy_tid = deployed_tasks[0].task_id
    g2 = _latest_canonical_gate(approvals, _G2_ALIASES)
    g3 = _latest_canonical_gate(approvals, _G3_ALIASES)
    findings: list[DriftFinding] = []
    for label, apr in (("G2", g2), ("G3", g3)):
        if apr is None or apr.decision != "approved":
            findings.append(_finding(
                run_id, ("approval_integrity", "critical"),
                (f"deploy_missing:{label}", deploy_tid),
                (
                    f"09-deployment task '{deploy_tid}' succeeded without approved {label} gate.",
                    f"Quarantine deployment and obtain independent signed {label} approval.",
                ),
            ))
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
        findings.extend(self._scan_approvals(run_id, check_now, tasks))
        findings.extend(self._scan_tasks_and_breakers(run_id, task_store, tasks))

        ordered = tuple(
            sorted(findings, key=lambda f: (_SEVERITY_RANK[f.severity], f.category, f.finding_id))
        )
        score = (
            min(100.0, round(sum(_SEVERITY_WEIGHTS[f.severity] for f in ordered), 2))
            if ordered
            else 0.0
        )
        return DriftReport(run_id, len(ordered) == 0, score, ordered, check_now)

    def _verify_evidence_row(self, run_id: str, row: sqlite3.Row) -> list[DriftFinding]:
        ev_id = str(row["evidence_id"])
        try:
            data = self._evidence.get_bytes(ev_id)
        except ValueError as exc:
            return [_finding(
                run_id, ("invalid_evidence_id", "high"), (ev_id, None),
                (
                    f"Evidence index row has non-canonical evidence_id '{ev_id}': {exc}",
                    "Re-seal affected artifact via EvidenceStore to obtain a canonical "
                    "ev_<sha256> identifier.",
                ),
            )]
        except _EV_IO_ERRS as exc:
            return [_finding(
                run_id, ("evidence_integrity", "critical"), (ev_id, None),
                (
                    f"Evidence blob '{ev_id}' failed integrity check: {exc}",
                    "Quarantine run outputs, re-run affected stage to regenerate "
                    "verified 0400 evidence, and investigate tampering.",
                ),
            )]
        if sha256_hex(data) != str(row["sha256_hex"]) or len(data) != int(row["byte_length"]):
            return [_finding(
                run_id, ("evidence_integrity", "critical"), (f"idx:{ev_id}", None),
                (
                    f"Evidence index metadata mismatch for '{ev_id}'.",
                    "Rebuild evidence index or regenerate stage artifact.",
                ),
            )]
        return []

    def _collect_outbox_ev_ids(self, run_id: str) -> set[str]:
        rows = self._db.query_all("SELECT payload_json FROM outbox WHERE run_id = ?", (run_id,))
        ev_ids: set[str] = set()
        for row in rows:
            _collect_ev_refs(json_loads_dict(str(row["payload_json"])), ev_ids)
        return ev_ids

    def _scan_evidence(self, run_id: str) -> list[DriftFinding]:
        rows = self._db.query_all(
            "SELECT evidence_id, sha256_hex, byte_length FROM evidence_index "
            "WHERE run_id = ? ORDER BY created_at ASC, evidence_id ASC",
            (run_id,),
        )
        findings: list[DriftFinding] = []
        for row in rows:
            findings.extend(self._verify_evidence_row(run_id, row))

        outbox_ev_ids = self._collect_outbox_ev_ids(run_id)
        null_rows = self._db.query_all(
            "SELECT evidence_id, sha256_hex, byte_length, metadata_json FROM evidence_index "
            "WHERE run_id IS NULL ORDER BY created_at ASC, evidence_id ASC",
        )
        for row in null_rows:
            ev_id = str(row["evidence_id"])
            raw_meta = str(row["metadata_json"] or "")
            if ev_id not in outbox_ev_ids and not _metadata_mentions_run(raw_meta, run_id):
                continue
            findings.append(_finding(
                run_id, ("unscoped_evidence", "high"), (ev_id, None),
                (
                    f"Evidence '{ev_id}' referenced by run '{run_id}' has run_id IS NULL.",
                    "Pass run_id when sealing evidence via EvidenceStore so every artifact "
                    "is cryptographically bound to its run.",
                ),
            ))
            findings.extend(self._verify_evidence_row(run_id, row))
        return findings

    def _scan_decisions(
        self, run_id: str, run_stage: str, run_state: TaskState, tasks: list[Task]
    ) -> list[DriftFinding]:
        findings: list[DriftFinding] = []
        for q in self._decisions.list_questions(run_id, only_open=True):
            if not q.blocking:
                continue
            stage_tasks = [t for t in tasks if t.stage == q.stage]
            active_or_past = any(t.state in _ACTIVE_OR_PAST_STATES for t in stage_tasks) or (
                run_stage == q.stage and run_state in _ACTIVE_OR_PAST_STATES
            )
            severity: DriftSeverity = "high" if active_or_past else "medium"
            task_ref = stage_tasks[0].task_id if stage_tasks else None
            detail = (
                f"Blocking DoR question '{q.question_id}' for stage '{q.stage}' is unanswered "
                f"while stage is active/past: {q.question}"
                if active_or_past
                else f"Blocking DoR question '{q.question_id}' for stage '{q.stage}' remains "
                f"unresolved: {q.question}"
            )
            findings.append(_finding(
                run_id, ("dor_drift", severity), (q.question_id, task_ref),
                (
                    detail,
                    f"Answer blocking decision question '{q.question_id}' via "
                    "POST /api/decisions/answer before advancing the stage.",
                ),
            ))
        return findings

    def _collect_release_digests(self, run_id: str) -> set[str]:
        digests: set[str] = set()
        for row in self._db.query_all(
            "SELECT payload_json FROM outbox WHERE run_id = ? AND event_type = 'release.executed'",
            (run_id,),
        ):
            val = json_loads_dict(str(row["payload_json"])).get("artifact_digest")
            if isinstance(val, str) and val.strip():
                digests.add(val.strip())
        for row in self._db.query_all(
            "SELECT evidence_id FROM evidence_index WHERE run_id = ? AND kind = 'record'",
            (run_id,),
        ):
            try:
                rec = self._evidence.get_record(str(row["evidence_id"]))
            except (*_EV_IO_ERRS, ValueError):
                continue
            if rec.predicate_type == "raildeck.release_execution.v1":
                val = rec.normalized_result.get("artifact_digest")
                if isinstance(val, str) and val.strip():
                    digests.add(val.strip())
        return digests

    def _scan_approvals(
        self, run_id: str, check_now: datetime, tasks: list[Task] | None = None
    ) -> list[DriftFinding]:
        approval_store = ApprovalStore(self._db)
        approvals = approval_store.list_approvals(run_id)
        release_digests = self._collect_release_digests(run_id)
        deployed_tasks = [
            t for t in (tasks or ())
            if t.stage.strip().lower() == "09-deployment" and t.state is TaskState.SUCCEEDED
        ]
        if not approvals and not release_digests and not deployed_tasks:
            return []
        builders = approval_store.derive_run_builders(run_id)
        findings = _check_sod_conflicts(run_id, approvals, builders)
        findings.extend(_check_deployed_gate_presence(run_id, deployed_tasks, approvals))
        for aid, gid in approval_store.find_invalid_signatures(run_id):
            findings.append(_finding(
                run_id, ("approval_integrity", "critical"), (f"sig:{aid}", None),
                (
                    f"Approval '{aid}' for gate '{gid}' has missing or invalid Ed25519 signature.",
                    "Reject unsigned/tampered approval and re-approve via operator-signed flow.",
                ),
            ))
        findings.extend(_check_digest_consistency(run_id, approvals, release_digests))
        for gate_id, latest in sorted(_latest_approvals_by_gate(approvals).items()):
            if latest.decision == "rejected":
                findings.append(_finding(
                    run_id, ("approval_integrity", "high"), (f"rej:{gate_id}", None),
                    (
                        f"Gate '{gate_id}' was rejected by '{latest.principal_id}': "
                        f"{latest.reason or 'no reason given'}",
                        f"Address rejection feedback for gate '{gate_id}' and submit "
                        "a fresh digest-bound approval.",
                    ),
                ))
            elif latest.expires_at <= check_now:
                findings.append(_finding(
                    run_id, ("approval_integrity", "high"), (f"exp:{gate_id}", None),
                    (
                        f"Approval '{latest.approval_id}' for gate '{gate_id}' expired at "
                        f"{dt_to_iso(latest.expires_at)}.",
                        f"Renew digest-bound approval for gate '{gate_id}'.",
                    ),
                ))
        return findings

    def _scan_tasks_and_breakers(
        self, run_id: str, task_store: TaskStore, tasks: list[Task]
    ) -> list[DriftFinding]:
        findings: list[DriftFinding] = []
        tripped_tasks: set[str] = set()
        for task in tasks:
            attempts = task_store.list_attempts(task.task_id)
            if task.state is TaskState.FAILED:
                findings.append(_finding(
                    run_id, ("task_failure", "high"), (task.task_id, task.task_id),
                    (
                        f"Task '{task.task_id}' (stage '{task.stage}') is in FAILED state.",
                        "Inspect attempt evidence, remediate failure, and re-run task.",
                    ),
                ))
            elif task.state is TaskState.SUCCEEDED and not attempts:
                findings.append(_finding(
                    run_id, ("traceability_mismatch", "critical"), (task.task_id, task.task_id),
                    (
                        f"Task '{task.task_id}' is SUCCEEDED with 0 recorded validation attempts.",
                        "Invalidate stage output and run independent validation.",
                    ),
                ))
            elif task.state is TaskState.SUCCEEDED and attempts[-1].verdict in _FAIL_VERDICTS:
                findings.append(_finding(
                    run_id, ("traceability_mismatch", "critical"), (task.task_id, task.task_id),
                    (
                        f"Task '{task.task_id}' is SUCCEEDED despite latest attempt verdict "
                        f"'{attempts[-1].verdict}'.",
                        "Invalidate stage output and re-run independent validation.",
                    ),
                ))
            elif task.state is TaskState.INPUT_REQUIRED and any(
                att.verdict in _FAIL_VERDICTS for att in attempts
            ):
                tripped_tasks.add(task.task_id)
                findings.append(_finding(
                    run_id, ("breaker_tripped", "high"), (task.task_id, task.task_id),
                    (
                        f"Task '{task.task_id}' is suspended in INPUT_REQUIRED after "
                        "failing attempts (possible circuit-breaker trip).",
                        "Review failure signature, apply human guidance or fix, and resume.",
                    ),
                ))
        findings.extend(self._scan_outbox_breakers(run_id, tripped_tasks))
        return findings

    def _scan_outbox_breakers(self, run_id: str, seen_tasks: set[str]) -> list[DriftFinding]:
        outbox = OutboxStore(self._db)
        findings: list[DriftFinding] = []
        reported: set[str] = set(seen_tasks)
        after_seq = 0
        while True:
            events = outbox.list_events(run_id, after_seq=after_seq, limit=_OUTBOX_PAGE_SIZE)
            if not events:
                break
            after_seq = events[-1].seq
            self._collect_breaker_events(run_id, events, reported, findings)
            if len(events) < _OUTBOX_PAGE_SIZE:
                break
        return findings

    @staticmethod
    def _collect_breaker_events(
        run_id: str,
        events: list[Any],
        reported: set[str],
        findings: list[DriftFinding],
    ) -> None:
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
            findings.append(_finding(
                run_id, ("breaker_tripped", "high"), (key, evt.task_id),
                (
                    f"Circuit breaker tripped on event '{evt.event_type}' (seq={evt.seq}).",
                    "Investigate repeated failure signature before resuming execution.",
                ),
            ))


__all__ = ["DriftFinding", "DriftReport", "DriftSeverity", "TraceabilityDriftScanner"]
