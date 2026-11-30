"""Responsible self-hardening closed loop: advisory OKF lessons & proposed Cedar rules (L4)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from typing import Any, Literal

from raildeck.contracts import (
    AgentRole,
    EvidenceAuthority,
    EvidenceRecord,
    ToolAction,
    ToolEffect,
    ValidationVerdict,
    canonical_sha256,
    utc_now,
)
from raildeck.governance.crystallizer import (
    CrystallizedRule,
    compile_guardrail_from_rejection,
    render_cedar_forbid,
)
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.decisions import DecisionQueueStore
from raildeck.kernel.drift import DriftFinding, DriftReport, TraceabilityDriftScanner
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.okf_fts5 import CrystallizedRuleStore, OkfEntry, OkfKnowledgeStore
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore
from raildeck.kernel.tasks import TaskStore
from raildeck.runtime.redteam.probes import RedTeamFinding

ADVISORY_BANNER = "ADVISORY ONLY — NON-AUTHORITATIVE"
_FAIL_VERDICTS = frozenset({ValidationVerdict.FAIL.value, ValidationVerdict.UNAVAILABLE.value})
_FORBIDDEN_APPROVERS = frozenset(
    {"", "agent", "self-harden", "11-feedback-loop", "pending", "pending_human_approval"}
)
_HIGH_DRIFT_SEVERITIES = frozenset({"critical", "high"})
_LessonDetail = tuple[str, str, str, tuple[str, ...]]
_ProposalSpec = tuple[str, str, str, ToolEffect | None, str]


@dataclass(frozen=True)
class PolicyProposal:
    """Human-gated Cedar `forbid` candidate — NEVER auto-enforced without human approval."""

    proposal_id: str
    run_id: str
    stage_id: str
    title: str
    reason: str
    cedar_forbid_expr: str
    tool_name: str
    effect: ToolEffect | None
    source_evidence_id: str
    status: Literal["proposed"] = "proposed"
    requires_human_approval: Literal[True] = True

    def to_dict(self) -> dict[str, Any]:
        """Serialize this proposal into a JSON-safe dictionary."""
        data = asdict(self)
        data["effect"] = None if self.effect is None else self.effect.value
        return data


@dataclass(frozen=True)
class SelfHardeningReport:
    """Audit report returned by `SelfHardeningLoop.run` with advisory lessons and proposals."""

    run_id: str
    lessons_recorded: tuple[OkfEntry, ...]
    policy_proposals: tuple[PolicyProposal, ...]
    failure_signatures_analyzed: tuple[str, ...]
    evidence_id: str = ""
    drift_findings_analyzed: int = 0
    redteam_findings_analyzed: int = 0
    auto_enforced: Literal[False] = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize this self-hardening report into a JSON-safe dictionary."""
        return {
            "run_id": self.run_id, "evidence_id": self.evidence_id,
            "lessons_recorded": [e.model_dump(mode="json") for e in self.lessons_recorded],
            "policy_proposals": [p.to_dict() for p in self.policy_proposals],
            "failure_signatures_analyzed": list(self.failure_signatures_analyzed),
            "drift_findings_analyzed": self.drift_findings_analyzed,
            "redteam_findings_analyzed": self.redteam_findings_analyzed,
            "auto_enforced": self.auto_enforced,
        }


@dataclass(frozen=True)
class SelfHardeningDeps:
    """Injected stores for `SelfHardeningLoop` (intentionally omits `CrystallizedRuleStore`)."""

    db: KernelDatabase
    evidence_store: EvidenceStore
    okf_store: OkfKnowledgeStore
    outbox: OutboxStore | None = None
    decisions: DecisionQueueStore | None = None
    drift_scanner: TraceabilityDriftScanner | None = None


def _canonical_stage(stage: str) -> str:
    cleaned = stage.strip()
    return cleaned.split(".", 1)[0] if cleaned else "11-feedback-loop"


def _make_proposal(run_id: str, stage_id: str, spec: _ProposalSpec) -> PolicyProposal:
    title, reason, tool_name, effect, evidence_id = spec
    cedar = render_cedar_forbid(
        {"tool_name": tool_name, "effect": effect, "role": None, "path_globs": (), "host_globs": ()}
    )
    digest = canonical_sha256({
        "run_id": run_id, "stage_id": stage_id, "tool_name": tool_name,
        "effect": None if effect is None else effect.value,
        "evidence_id": evidence_id, "title": title,
    })
    return PolicyProposal(
        f"prop_{digest[:12]}", run_id, stage_id, title, reason,
        cedar, tool_name, effect, evidence_id,
    )


def approve_policy_proposal(
    proposal: PolicyProposal,
    *,
    approved_by: str,
    rule_store: CrystallizedRuleStore,
    role: AgentRole | None = None,
) -> CrystallizedRule:
    """Human-gated promotion: compile an approved `PolicyProposal` into a DENY-only rule."""
    approver = approved_by.strip()
    if approver.lower() in _FORBIDDEN_APPROVERS:
        raise ValueError("approved_by must identify an accountable human approver")
    action = ToolAction(tool_name=proposal.tool_name, effect=proposal.effect or ToolEffect.META)
    rule = compile_guardrail_from_rejection(
        title=proposal.title, reason=proposal.reason, action=action, approved_by=approver,
        source_run_id=proposal.run_id, source_evidence_id=proposal.source_evidence_id, role=role,
    )
    return rule_store.save(rule)


class SelfHardeningLoop:
    """Post-run (`11-feedback-loop`) analyzer producing advisory OKF lessons & proposed rules."""

    def __init__(self, deps: SelfHardeningDeps) -> None:
        self._db = deps.db
        self._evidence = deps.evidence_store
        self._okf = deps.okf_store
        self._outbox = deps.outbox if deps.outbox is not None else OutboxStore(deps.db)
        decisions = deps.decisions if deps.decisions is not None else DecisionQueueStore(deps.db)
        self._drift = (
            deps.drift_scanner
            or TraceabilityDriftScanner(deps.db, deps.evidence_store, decisions)
        )

    def _load_failed_attempts(self, run_id: str) -> list[tuple[str, str]]:
        rows = self._db.query_all(
            "SELECT t.stage, a.verdict, a.failure_signature FROM attempts AS a "
            "JOIN tasks AS t ON t.task_id = a.task_id WHERE a.run_id = ? "
            "ORDER BY a.started_at ASC, a.rowid ASC",
            (run_id,),
        )
        failed: list[tuple[str, str]] = []
        for row in rows:
            verdict = "" if row["verdict"] is None else str(row["verdict"])
            sig = "" if row["failure_signature"] is None else str(row["failure_signature"]).strip()
            if verdict in _FAIL_VERDICTS or sig:
                failed.append((_canonical_stage(str(row["stage"])), sig or f"verdict:{verdict}"))
        return failed

    def _seal_evidence(
        self, run_id: str, actor: str, sigs: tuple[str, ...], counts: tuple[int, int]
    ) -> str:
        rec = EvidenceRecord(
            subject={"run_id": run_id, "stage": "11-feedback-loop", "actor": actor},
            provider="raildeck.runtime.loop.self_harden",
            predicate_type="raildeck.self_hardening.analysis.v1",
            operation="self_hardening_analyze",
            parameters={"run_id": run_id},
            normalized_result={
                "failure_signatures": list(sigs), "drift_findings": counts[0],
                "redteam_findings": counts[1], "auto_enforced": False,
            },
            authority=EvidenceAuthority.CONTROLLED_REPLAY, recorded_at=utc_now(),
        )
        return self._evidence.put_record(rec, run_id=run_id).evidence_id

    def _record_lesson(
        self, run_id: str, evidence_id: str, stage_id: str, detail: _LessonDetail
    ) -> OkfEntry:
        actor, title, summary, extra = detail
        tags = (
            stage_id, f"stage:{stage_id}", f"run:{run_id}",
            "advisory-only", "self-hardening", *extra,
        )
        return self._okf.record(
            OkfEntry(
                run_id=run_id, evidence_id=evidence_id, actor=actor,
                source_kind="post_run_evidence", title=title,
                body=f"{ADVISORY_BANNER}: {summary}", tags=tags, advisory_only=True,
            )
        )

    def _process_failures(
        self, run_id: str, evidence_id: str, actor: str, failed: list[tuple[str, str]]
    ) -> tuple[list[OkfEntry], list[PolicyProposal]]:
        lessons: list[OkfEntry] = []
        proposals: list[PolicyProposal] = []
        for (stage_id, sig), count in sorted(Counter(failed).items()):
            summary = f"Signature '{sig}' occurred {count} time(s) during run {run_id}."
            detail = (actor, f"[{stage_id}] Failure ({count}x)", summary, ("failure", sig))
            lessons.append(self._record_lesson(run_id, evidence_id, stage_id, detail))
            if count >= 2:
                spec = (
                    f"Guard repeated {stage_id} failure ({sig[:32]})",
                    f"Repeated failure signature '{sig}' ({count}x) in run {run_id}.",
                    f"stage.{stage_id}", ToolEffect.WRITE, evidence_id,
                )
                proposals.append(_make_proposal(run_id, stage_id, spec))
        return lessons, proposals

    def _process_drift(
        self, run_id: str, evidence_id: str, actor: str, findings: Sequence[DriftFinding]
    ) -> tuple[list[OkfEntry], list[PolicyProposal]]:
        lessons: list[OkfEntry] = []
        proposals: list[PolicyProposal] = []
        tasks = TaskStore(self._db).list_tasks(run_id)
        task_stages = {t.task_id: _canonical_stage(t.stage) for t in tasks}
        for f in findings:
            stage_id = task_stages.get(f.task_id or "", "11-feedback-loop")
            summary = f"{f.message} Remediation: {f.remediation}"
            detail = (actor, f"[{stage_id}] Drift ({f.category})", summary, ("drift", f.category))
            lessons.append(self._record_lesson(run_id, evidence_id, stage_id, detail))
            if f.severity in _HIGH_DRIFT_SEVERITIES:
                spec = (
                    f"Tighten {f.category} guardrail for {stage_id}",
                    f"High/critical drift {f.finding_id}: {f.message}",
                    f"drift.{f.category}", ToolEffect.META, evidence_id,
                )
                proposals.append(_make_proposal(run_id, stage_id, spec))
        return lessons, proposals

    def _process_redteam(
        self, run_id: str, fallback_ev: str, actor: str, findings: Sequence[RedTeamFinding]
    ) -> tuple[list[OkfEntry], list[PolicyProposal]]:
        lessons: list[OkfEntry] = []
        proposals: list[PolicyProposal] = []
        stage_id = "12-security-threat-model"
        for f in findings:
            ev_id = f.evidence_id.strip() or fallback_ev
            summary = f"{f.title} [{f.severity}]. Reproducer: {f.reproducer}"
            tags = ("redteam", f.probe_id)
            detail = (actor, f"[{stage_id}] Red-Team ({f.probe_id})", summary, tags)
            lessons.append(self._record_lesson(run_id, ev_id, stage_id, detail))
            spec = (
                f"Block red-team vector '{f.probe_id}'",
                f"Red-team finding ({f.severity}): {f.title}",
                f.probe_id, ToolEffect.META, ev_id,
            )
            proposals.append(_make_proposal(run_id, stage_id, spec))
        return lessons, proposals

    def run(
        self,
        run_id: str,
        *,
        drift_report: DriftReport | None = None,
        redteam_findings: Sequence[RedTeamFinding] = (),
        actor: str = "11-feedback-loop",
    ) -> SelfHardeningReport:
        """Analyze failures, drift, and red-team findings; emit advisory OKF + proposed rules."""
        TaskStore(self._db).get_run(run_id)
        failed = self._load_failed_attempts(run_id)
        report = self._drift.scan(run_id) if drift_report is None else drift_report
        sigs = tuple(sorted({sig for _, sig in failed}))
        counts = (len(report.findings), len(redteam_findings))
        evidence_id = self._seal_evidence(run_id, actor, sigs, counts)

        lessons: list[OkfEntry] = []
        proposals: list[PolicyProposal] = []
        for l_chunk, p_chunk in (
            self._process_failures(run_id, evidence_id, actor, failed),
            self._process_drift(run_id, evidence_id, actor, report.findings),
            self._process_redteam(run_id, evidence_id, actor, redteam_findings),
        ):
            lessons.extend(l_chunk)
            proposals.extend(p_chunk)

        result = SelfHardeningReport(
            run_id, tuple(lessons), tuple(proposals), sigs,
            evidence_id, counts[0], counts[1], False,
        )
        prop_summaries = [
            {"proposal_id": p.proposal_id, "status": p.status} for p in result.policy_proposals
        ]
        evt = OutboxEventInput(
            run_id, "self_hardening.proposed", actor,
            payload={
                "evidence_id": evidence_id,
                "lessons_recorded": [e.entry_id for e in result.lessons_recorded],
                "policy_proposals": prop_summaries,
                "failure_signatures_analyzed": list(sigs),
                "auto_enforced": False,
            },
        )
        self._outbox.append(evt)
        return result


__all__ = [
    "ADVISORY_BANNER", "PolicyProposal", "SelfHardeningDeps",
    "SelfHardeningLoop", "SelfHardeningReport", "approve_policy_proposal",
]
