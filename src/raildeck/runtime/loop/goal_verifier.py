"""Verifiable `/goal` outer-loop predicate evaluator and sealed receipt emitter (Layer 4)."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from raildeck.contracts import (
    Approval,
    EvidenceAuthority,
    EvidenceRecord,
    TaskState,
    ValidationVerdict,
    canonical_sha256,
    utc_now,
)
from raildeck.kernel._approval_queries import canonical_principal_id
from raildeck.kernel.approvals import ApprovalStore
from raildeck.kernel.db import KernelDatabase, dt_to_iso, ensure_utc, json_loads_dict
from raildeck.kernel.decisions import DecisionQueueStore
from raildeck.kernel.drift import TraceabilityDriftScanner
from raildeck.kernel.evidence import EvidenceNotFoundError, EvidenceStore, EvidenceTamperError
from raildeck.kernel.os_compat import SecurityPathError
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore
from raildeck.kernel.tasks import TaskStore
from raildeck.playbooks.loader import normalize_stage_id
from raildeck.runtime.process_tree import run_process_tree

_V = ValidationVerdict
_EV_ERRS = (EvidenceNotFoundError, EvidenceTamperError, SecurityPathError, ValueError, OSError)
_G2_ALIASES = frozenset({"G2", "G2_REVIEW"})
_G3_ALIASES = frozenset({"G3", "G3_RELEASE"})
_SOD_GROUPS: tuple[tuple[frozenset[str], frozenset[str]], ...] = (
    (_G2_ALIASES, _G3_ALIASES),
)


class GoalPredicateKind(StrEnum):
    """Supported deterministic `/goal` verification predicate kinds."""
    ALL_STAGES_SUCCEEDED = "all_stages_succeeded"
    ZERO_DRIFT = "zero_drift"
    ZERO_OPEN_BLOCKING_DECISIONS = "zero_open_blocking_decisions"
    EVIDENCE_PRESENT = "evidence_present"
    SOD_CLEAN = "sod_clean"
    COMMAND_EXIT_ZERO = "command_exit_zero"


_K = GoalPredicateKind


@dataclass(frozen=True)
class GoalPredicate:
    """Declarative verifiable predicate evaluated independently by `GoalVerifier`."""
    kind: GoalPredicateKind
    name: str = ""
    command: tuple[str, ...] = ()
    stage_ids: tuple[str, ...] = ()
    min_evidence_count: int = 1
    timeout_seconds: float = 60.0
    cwd: Path | str | None = None

    def __post_init__(self) -> None:
        if not self.name:
            object.__setattr__(self, "name", self.kind.value)
        if self.min_evidence_count < 0 or self.timeout_seconds <= 0:
            raise ValueError("min_evidence_count must be >= 0 and timeout_seconds > 0")

    @classmethod
    def all_stages_succeeded(cls, stage_ids: Sequence[str] = ()) -> GoalPredicate:
        return cls(_K.ALL_STAGES_SUCCEEDED, stage_ids=tuple(stage_ids))
    @classmethod
    def zero_drift(cls) -> GoalPredicate:
        return cls(_K.ZERO_DRIFT)
    @classmethod
    def zero_open_blocking_decisions(cls) -> GoalPredicate:
        return cls(_K.ZERO_OPEN_BLOCKING_DECISIONS)
    @classmethod
    def evidence_present(
        cls, *, min_count: int = 1, stage_ids: Sequence[str] = ()
    ) -> GoalPredicate:
        return cls(_K.EVIDENCE_PRESENT, "", (), tuple(stage_ids), min_count)
    @classmethod
    def sod_clean(cls) -> GoalPredicate:
        return cls(_K.SOD_CLEAN)
    @classmethod
    def command_exit_zero(
        cls, command: Sequence[str], *, name: str = "command_exit_zero",
        timeout_seconds: float = 60.0, cwd: Path | str | None = None,
    ) -> GoalPredicate:
        return cls(_K.COMMAND_EXIT_ZERO, name, tuple(command), (), 1, timeout_seconds, cwd)

@dataclass(frozen=True)
class GoalSpec:
    """Bounded `/goal` specification evaluated against a persisted Raildeck run."""
    goal_id: str
    run_id: str
    predicates: tuple[GoalPredicate, ...]
    description: str = ""
    workspace_dir: Path | str | None = None
    max_iterations: int = 3
    allow_simulated: bool = False

    def __post_init__(self) -> None:
        if not self.goal_id.strip() or not self.run_id.strip():
            raise ValueError("goal_id and run_id must be non-empty")
        if not self.predicates or self.max_iterations < 1:
            raise ValueError("predicates must be non-empty and max_iterations >= 1")

@dataclass(frozen=True)
class PredicateResult:
    """Deterministic result from evaluating a single `GoalPredicate`."""
    predicate: str
    kind: GoalPredicateKind
    passed: bool
    verdict: ValidationVerdict
    detail: str
    metrics: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "predicate": self.predicate, "kind": self.kind.value, "passed": self.passed,
            "verdict": self.verdict.value, "detail": self.detail, "metrics": dict(self.metrics),
        }

@dataclass(frozen=True)
class GoalVerificationReceipt:
    """Immutable, SHA-256-sealed receipt of a `/goal` verification loop."""
    goal_id: str
    run_id: str
    met: bool
    iterations_used: int
    predicate_results: tuple[PredicateResult, ...]
    receipt_sha256: str
    verified_at: datetime
    evidence_id: str | None = None
    outbox_event_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "goal_id": self.goal_id, "run_id": self.run_id, "met": self.met,
            "iterations_used": self.iterations_used,
            "predicate_results": [item.to_dict() for item in self.predicate_results],
            "receipt_sha256": self.receipt_sha256, "verified_at": dt_to_iso(self.verified_at),
            "evidence_id": self.evidence_id, "outbox_event_id": self.outbox_event_id,
        }

GoalStepCallback = Callable[[int, tuple[PredicateResult, ...]], Awaitable[None] | None]

def _norm_stage(stage_id: str) -> str:
    try:
        return normalize_stage_id(stage_id)
    except ValueError:
        return stage_id.strip().lower()

def _res(
    pred: GoalPredicate, passed: bool, detail: str, metrics: dict[str, Any] | None = None
) -> PredicateResult:
    return PredicateResult(
        pred.name, pred.kind, passed, _V.PASS if passed else _V.FAIL, detail, metrics or {}
    )


class GoalVerifier:
    """Deterministic independent verifier for Raildeck `/goal` outer loops."""

    def __init__(
        self, db: KernelDatabase, evidence_store: EvidenceStore, *,
        decisions: DecisionQueueStore | None = None, outbox: OutboxStore | None = None,
    ) -> None:
        self._db, self._evidence = db, evidence_store
        self._outbox = outbox if outbox is not None else OutboxStore(db)
        self._decisions = decisions or DecisionQueueStore(db, outbox=self._outbox)
        self._tasks = TaskStore(db, outbox=self._outbox)
        self._approvals = ApprovalStore(db, outbox=self._outbox)
        self._drift = TraceabilityDriftScanner(db, evidence_store, self._decisions)

    async def evaluate(self, spec: GoalSpec) -> tuple[PredicateResult, ...]:
        """Independently evaluate every predicate in `spec` without mutating state."""
        return tuple([await self._eval_one(spec, pred) for pred in spec.predicates])

    async def verify_once(self, spec: GoalSpec) -> GoalVerificationReceipt:
        """Evaluate `spec` once, seal receipt into `EvidenceStore`, and emit outbox event."""
        results = await self.evaluate(spec)
        met = all(r.passed and r.verdict is _V.PASS for r in results)
        return self._seal_and_emit(spec, met, 1, results)

    async def verify_until_met(
        self, spec: GoalSpec, *,
        step_callback: GoalStepCallback | None = None, max_iterations: int | None = None,
    ) -> GoalVerificationReceipt:
        """Run bounded independent `/goal` outer loop, invoking `step_callback` between retries."""
        limit = spec.max_iterations if max_iterations is None else max_iterations
        if limit < 1:
            raise ValueError("max_iterations must be >= 1")
        iterations_used, met = 0, False
        latest_results: tuple[PredicateResult, ...] = ()
        for iteration in range(1, limit + 1):
            iterations_used = iteration
            latest_results = await self.evaluate(spec)
            met = all(r.passed and r.verdict is _V.PASS for r in latest_results)
            if met or iteration == limit or step_callback is None:
                break
            cb_res = step_callback(iteration, latest_results)
            if inspect.isawaitable(cb_res):
                await cb_res
        return self._seal_and_emit(spec, met, iterations_used, latest_results)

    async def _eval_one(self, spec: GoalSpec, pred: GoalPredicate) -> PredicateResult:
        if pred.kind is _K.SOD_CLEAN:
            return self._eval_sod(spec.run_id, pred, allow_simulated=spec.allow_simulated)
        sync_evals: dict[GoalPredicateKind, Callable[[str, GoalPredicate], PredicateResult]] = {
            _K.ALL_STAGES_SUCCEEDED: self._eval_all_stages,
            _K.ZERO_DRIFT: self._eval_zero_drift,
            _K.ZERO_OPEN_BLOCKING_DECISIONS: self._eval_decisions,
            _K.EVIDENCE_PRESENT: self._eval_evidence,
        }
        fn = sync_evals.get(pred.kind)
        return fn(spec.run_id, pred) if fn is not None else await self._eval_command(spec, pred)

    def _eval_all_stages(self, run_id: str, pred: GoalPredicate) -> PredicateResult:
        tasks = self._tasks.list_tasks(run_id)
        req = {_norm_stage(s) for s in pred.stage_ids}
        scoped = [t for t in tasks if _norm_stage(t.stage) in req] if req else tasks
        missing = sorted(req - {_norm_stage(t.stage) for t in scoped})
        pending = [t.task_id for t in scoped if t.state is not TaskState.SUCCEEDED]
        ok = bool(scoped) and not missing and not pending
        msg = f"All {len(scoped)} succeeded" if ok else f"missing={missing} pending={pending}"
        return _res(pred, ok, msg, {"total": len(scoped), "pending": len(pending)})

    def _eval_zero_drift(self, run_id: str, pred: GoalPredicate) -> PredicateResult:
        rep = self._drift.scan(run_id)
        n = len(rep.findings)
        msg = "Zero drift" if rep.clean else f"{n} drift findings (score={rep.drift_score})"
        return _res(pred, rep.clean, msg, {"drift_score": rep.drift_score, "findings": n})
    def _eval_decisions(self, run_id: str, pred: GoalPredicate) -> PredicateResult:
        open_q = [q for q in self._decisions.list_questions(run_id, only_open=True) if q.blocking]
        msg = "Zero open blocking" if not open_q else f"Open: {[q.question_id for q in open_q]}"
        return _res(pred, not open_q, msg, {"open_blocking_count": len(open_q)})
    def _inspect_ev_row(self, ev_id: str, kind: str, covered: set[str]) -> tuple[bool, str | None]:
        try:
            self._evidence.get_bytes(ev_id)
            if kind == "record":
                rec = self._evidence.get_record(ev_id)
                if rec.predicate_type == "raildeck.goal_verification.v1":
                    return False, None
                stage = rec.subject.get("stage")
                if isinstance(stage, str) and stage.strip():
                    covered.add(_norm_stage(stage))
            return True, None
        except _EV_ERRS as exc:
            return False, f"{ev_id}:{exc}"
    def _eval_evidence(self, run_id: str, pred: GoalPredicate) -> PredicateResult:
        rows = self._db.query_all(
            "SELECT evidence_id, kind FROM evidence_index WHERE run_id = ? ORDER BY created_at",
            (run_id,),
        )
        verified, errors, covered = 0, [], set[str]()
        for row in rows:
            ok, err = self._inspect_ev_row(str(row["evidence_id"]), str(row["kind"]), covered)
            verified += int(ok)
            if err is not None:
                errors.append(err)
        missing = sorted({_norm_stage(s) for s in pred.stage_ids} - covered)
        passed = not errors and verified >= pred.min_evidence_count and not missing
        msg = (
            f"Verified {verified} sealed item(s)" if passed
            else f"verified={verified} min={pred.min_evidence_count} missing={missing}"
        )
        return _res(pred, passed, msg, {"verified_count": verified, "errors": len(errors)})
    def _collect_builder_actors(self, run_id: str) -> set[str]:
        system_actors = frozenset({
            "kernel", "validator", "orchestrator", "goal_verifier", "system",
        })
        owners = {t.lease_owner for t in self._tasks.list_tasks(run_id) if t.lease_owner}
        rows = self._db.query_all(
            "SELECT event_type, actor, payload_json FROM outbox WHERE run_id = ? "
            "AND (event_type IN ('task.leased', 'task.state_changed', 'task.input_required', "
            "'approval.recorded') OR event_type LIKE 'attempt.%')",
            (run_id,),
        )
        for row in rows:
            etype = str(row["event_type"])
            actor = str(row["actor"] or "").strip()
            payload = json_loads_dict(str(row["payload_json"]))
            if etype != "approval.recorded" and actor and actor not in system_actors:
                owners.add(actor)
            for key in ("lease_owner", "builder_principal_id"):
                val = payload.get(key)
                if isinstance(val, str) and val.strip() and val.strip() not in system_actors:
                    owners.add(val.strip())
        inbox_rows = self._db.query_all(
            "SELECT sender, payload_json FROM inbox WHERE run_id = ?",
            (run_id,),
        )
        for row in inbox_rows:
            payload = json_loads_dict(str(row["payload_json"]))
            if payload.get("kind") != "harness_submission":
                continue
            for raw_val in (
                row["sender"],
                payload.get("harness_id"),
                payload.get("actor"),
                payload.get("submitted_by"),
            ):
                if (
                    isinstance(raw_val, str)
                    and (cleaned := raw_val.strip())
                    and cleaned not in system_actors
                ):
                    owners.add(cleaned)
        return owners

    def _is_simulated_run(
        self, run_id: str, approvals: Sequence[Approval], owners: set[str]
    ) -> bool:
        if any(a.principal_id.strip().lower().startswith("dryrun-") for a in approvals):
            return True
        if any(o.strip().lower().startswith("dryrun-") for o in owners):
            return True
        mode_rows = self._db.query_all(
            "SELECT payload_json FROM outbox WHERE run_id = ? AND event_type = 'run.mode_selected'",
            (run_id,),
        )
        for row in mode_rows:
            mode_val = json_loads_dict(str(row["payload_json"])).get("mode")
            if isinstance(mode_val, str) and mode_val.strip().lower() == "dry-run":
                return True
        return False

    @staticmethod
    def _check_required_gates(
        approvals: Sequence[Approval], owners: set[str], now: datetime
    ) -> list[str]:
        latest_g2: Approval | None = None
        latest_g3: Approval | None = None
        for item in approvals:
            gate = item.gate_id.strip().upper()
            if gate in _G2_ALIASES:
                latest_g2 = item
            elif gate in _G3_ALIASES:
                latest_g3 = item
        issues: list[str] = []
        canon_owners = {canonical_principal_id(o) for o in owners if o.strip()}
        for label, apr in (("G2", latest_g2), ("G3", latest_g3)):
            if apr is None:
                issues.append(f"missing_approval:{label}")
            elif apr.decision != "approved":
                issues.append(f"unapproved_gate:{label}")
            elif ensure_utc(apr.expires_at) <= now:
                issues.append(f"expired_approval:{label}")
            elif canonical_principal_id(apr.principal_id) in canon_owners:
                issues.append(f"builder_self_approval:{apr.principal_id}")
        if latest_g2 is not None and latest_g3 is not None:
            d2, d3 = latest_g2.artifact_digest.strip(), latest_g3.artifact_digest.strip()
            if not d2 or not d3 or d2 != d3:
                issues.append("digest_mismatch:G2_G3")
            if canonical_principal_id(latest_g2.principal_id) == canonical_principal_id(
                latest_g3.principal_id
            ):
                issues.append(f"cross_gate_sod:{latest_g2.principal_id}")
        return issues

    def _eval_sod(
        self, run_id: str, pred: GoalPredicate, *, allow_simulated: bool = False
    ) -> PredicateResult:
        approvals = self._approvals.list_approvals(run_id)
        by_p: dict[str, set[str]] = {}
        for item in approvals:
            if item.decision == "approved":
                by_p.setdefault(canonical_principal_id(item.principal_id), set()).add(
                    item.gate_id.strip().upper()
                )
        bad = [
            f"cross_gate_sod:{p}" for p, g in sorted(by_p.items())
            for ga, gb in _SOD_GROUPS if (g & ga) and (g & gb)
        ]
        owners = self._collect_builder_actors(run_id)
        canon_owners = {canonical_principal_id(o) for o in owners if o.strip()}
        bad.extend(f"builder_self_approval:{p}" for p in sorted(by_p) if p in canon_owners)
        for issue in self._check_required_gates(approvals, owners, ensure_utc(utc_now())):
            if issue not in bad:
                bad.append(issue)
        for _aid, gid in self._approvals.find_invalid_signatures(run_id):
            sig_issue = f"invalid_approval_signature:{gid}"
            if sig_issue not in bad:
                bad.append(sig_issue)
        simulated = self._is_simulated_run(run_id, approvals, owners)
        metrics: dict[str, Any] = {
            "approvals": len(approvals), "violations": len(bad), "simulated": simulated,
        }
        if bad:
            return _res(pred, False, f"SoD: {bad}", metrics)
        if simulated and not allow_simulated:
            msg = (
                "Simulated dry-run approvals (dryrun-*) are not human-verified SoD; "
                "pass --allow-simulated for dry-run checks."
            )
            return _res(pred, False, msg, metrics)
        if simulated:
            return _res(pred, True, "Simulated dry-run SoD (not human-approved)", metrics)
        return _res(pred, True, "Separation of Duties clean", metrics)

    async def _eval_command(self, spec: GoalSpec, pred: GoalPredicate) -> PredicateResult:
        if not pred.command:
            return PredicateResult(pred.name, pred.kind, False, _V.UNAVAILABLE, "Empty command")
        cwd: Path | str | None = pred.cwd or spec.workspace_dir
        if cwd is None:
            row = self._db.query_one(
                "SELECT workspace_root FROM runs WHERE run_id = ?", (spec.run_id,)
            )
            cwd = str(row["workspace_root"]) if row is not None else None
        try:
            proc = await run_process_tree(
                pred.command, cwd=cwd, timeout_seconds=pred.timeout_seconds
            )
        except OSError as exc:
            return PredicateResult(pred.name, pred.kind, False, _V.UNAVAILABLE, f"Err: {exc}")
        ok = not proc.timed_out and proc.returncode == 0
        msg = f"Exited 0 ({proc.elapsed_ms}ms)" if ok else f"rc={proc.returncode}"
        return _res(pred, ok, msg, {"returncode": proc.returncode, "timed_out": proc.timed_out})

    def _seal_and_emit(
        self, spec: GoalSpec, met: bool, iterations_used: int, results: tuple[PredicateResult, ...]
    ) -> GoalVerificationReceipt:
        verified_at = utc_now()
        payload: dict[str, Any] = {
            "goal_id": spec.goal_id, "run_id": spec.run_id, "met": met,
            "iterations_used": iterations_used, "predicate_results": [r.to_dict() for r in results],
            "verified_at": dt_to_iso(verified_at),
        }
        sha = canonical_sha256(payload)
        params = {
            "goal_id": spec.goal_id,
            "allow_simulated": spec.allow_simulated,
            "predicates": [p.kind.value for p in spec.predicates],
        }
        subj = {"run_id": spec.run_id, "goal_id": spec.goal_id, "kind": "goal_verification_receipt"}
        rec = EvidenceRecord(
            subject=subj, provider="raildeck.runtime.loop.goal_verifier",
            predicate_type="raildeck.goal_verification.v1", operation="goal.verify",
            parameters=params, normalized_result={**payload, "receipt_sha256": sha},
            authority=EvidenceAuthority.CONTROLLED_REPLAY, recorded_at=verified_at,
        )
        eid = self._evidence.put_record(rec, run_id=spec.run_id).evidence_id
        evt = self._outbox.append(OutboxEventInput(
            run_id=spec.run_id, event_type="goal.verified" if met else "goal.unmet",
            actor="goal_verifier",
            payload={
                "goal_id": spec.goal_id, "met": met, "iterations_used": iterations_used,
                "receipt_sha256": sha, "evidence_id": eid,
            },
        ))
        return GoalVerificationReceipt(
            spec.goal_id, spec.run_id, met, iterations_used, results,
            sha, verified_at, eid, evt.event_id,
        )


__all__ = [
    "GoalPredicate", "GoalPredicateKind", "GoalSpec", "GoalStepCallback",
    "GoalVerificationReceipt", "GoalVerifier", "PredicateResult",
]
