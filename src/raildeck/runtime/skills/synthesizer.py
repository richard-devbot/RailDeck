"""Governed runtime `SkillSynthesizer` with 4 gap triggers and 4-gate safety pipeline (L4)."""

from __future__ import annotations

import hmac
import os
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from raildeck.contracts import (
    DEFAULT_LIMIT_REGISTRY,
    DecisionQuestion,
    EvidenceAuthority,
    EvidenceRecord,
    SkillGapSignal,
    SkillGapTrigger,
    SkillLintReport,
    SkillPromotionReceipt,
    SkillProposal,
    SkillStatus,
    SkillTrustTier,
    WorkspaceSkillRecord,
    sha256_hex,
    utc_now,
)
from raildeck.kernel.decisions import DecisionQueueStore
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.os_compat import (
    fsync_directory,
    reject_symlink_or_foreign_owner,
    set_private_dir,
)
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore
from raildeck.kernel.workspace_skills import (
    WorkspaceSkillApprovalError,
    WorkspaceSkillNotFoundError,
    WorkspaceSkillStore,
    WorkspaceSkillTamperError,
    require_human_approver,
    resolve_workspace_skill_path,
)
from raildeck.playbooks import (
    CANONICAL_PRACTICES,
    CORE_SKILL_IDS,
    LintReport,
    extract_tier1_summary,
    lint_playbook_markdown,
    parse_frontmatter,
)
from raildeck.runtime.skills._drafter import (
    SkillDraftRequest,
    auto_repair_draft,
    draft_skill_markdown,
    rewrite_frontmatter_for_approval,
)
from raildeck.runtime.skills._gap_and_interop import (
    GapDetectionInput,
    SkillCollisionError,
    SkillLintRejectedError,
    SkillSprawlLimitError,
    SkillSynthesisError,
    evaluate_gap_signal,
    export_verified_agentskill,
    prepare_imported_skill,
    to_contract_report,
)

WORKSPACE_SKILL_ADVISORY_BANNER = "ADVISORY ONLY — PROPOSED WORKSPACE SKILL (UNAPPROVED)"
_CORE_SKILL_SET = frozenset(CORE_SKILL_IDS)


def _stage_temp_file(target: Path, data: bytes) -> Path:
    set_private_dir(target.parent)
    reject_symlink_or_foreign_owner(target)
    tmp_path = target.with_name(f".{target.name}.{secrets.token_hex(6)}.tmp")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(tmp_path, flags, 0o600)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        tmp_path.unlink(missing_ok=True)
        raise
    os.close(fd)
    return tmp_path


def _replace_and_fsync(tmp_path: Path, target: Path) -> None:
    os.replace(tmp_path, target)
    fsync_directory(target.parent)


@dataclass(frozen=True)
class SynthesizerDeps:
    """Injected stores and workspace boundaries for `SkillSynthesizer`."""

    workspace_root: Path
    store: WorkspaceSkillStore
    evidence_store: EvidenceStore | None = None
    decisions: DecisionQueueStore | None = None
    outbox: OutboxStore | None = None
    principal_verifier: Callable[[str], bool] | None = None


@dataclass(frozen=True)
class SynthesisOutcome:
    """Structured output returned by Gate 3 after proposing a workspace skill."""

    proposal: SkillProposal
    record: WorkspaceSkillRecord
    lint_report: SkillLintReport
    file_path: Path
    repair_attempts: int = 0
    advisory_banner: str = WORKSPACE_SKILL_ADVISORY_BANNER


class SkillSynthesizer:
    """Orchestrator-invoked dynamic workspace skill drafter with 4-gate safety pipeline."""

    def __init__(self, deps: SynthesizerDeps) -> None:
        self._ws_root = deps.workspace_root.resolve()
        self._store = deps.store
        self._evidence = deps.evidence_store
        self._decisions = deps.decisions
        self._outbox = deps.outbox
        self._principal_verifier = deps.principal_verifier

    def _run_exists(self, run_id: str) -> bool:
        if not run_id:
            return False
        row = self._store.db.query_one("SELECT 1 FROM runs WHERE run_id = ?", (run_id,))
        return row is not None

    def detect_gap(self, context: GapDetectionInput) -> SkillGapSignal | None:
        """Evaluate the 4 deterministic gap triggers; return `None` when no real gap exists."""
        return evaluate_gap_signal(self._ws_root, context)

    def draft_skill_markdown(self, request: SkillDraftRequest) -> str:
        """Render a compact 3-tier Markdown workspace skill draft."""
        return draft_skill_markdown(request)

    def _check_sprawl_and_collisions(self, request: SkillDraftRequest) -> None:
        if request.skill_id in _CORE_SKILL_SET:
            raise SkillCollisionError(f"Workspace skill {request.skill_id!r} shadows core skill")
        if request.practice not in CANONICAL_PRACTICES:
            raise SkillCollisionError(f"Unknown enterprise practice: {request.practice!r}")
        existing = self._store.get(request.skill_id)
        if existing is not None and existing.status in {SkillStatus.PROPOSED, SkillStatus.APPROVED}:
            raise SkillCollisionError(
                f"Active workspace skill already exists for id {request.skill_id!r}"
            )
        max_ws = DEFAULT_LIMIT_REGISTRY.get("max_workspace_skills").resolve()
        if self._store.count_active() >= max_ws:
            raise SkillSprawlLimitError(f"Workspace skill ceiling reached ({max_ws})")
        if request.source_run_id:
            max_run = DEFAULT_LIMIT_REGISTRY.get("max_synthesized_skills_per_run").resolve()
            if self._store.count_for_run(request.source_run_id) >= max_run:
                raise SkillSprawlLimitError(
                    f"Per-run synthesis ceiling reached ({max_run}) for {request.source_run_id}"
                )

    def _run_gate1(
        self, raw: str, rel_path: str, request: SkillDraftRequest
    ) -> tuple[str, LintReport, int]:
        current, repairs = raw, 0
        report = lint_playbook_markdown(current, path_label=rel_path, is_workspace_skill=True)
        while not report.ok and repairs < 2:
            fixed = auto_repair_draft(current, report.findings, request)
            if fixed is None:
                break
            repairs += 1
            current = fixed
            report = lint_playbook_markdown(current, path_label=rel_path, is_workspace_skill=True)
        if not report.ok:
            raise SkillLintRejectedError(
                f"Gate 1 lint rejected workspace skill {request.skill_id!r} "
                f"({report.error_count} errors)",
                report=to_contract_report(report),
            )
        return current, report, repairs

    def _snapshot_skill_row(self, skill_id: str) -> dict[str, object] | None:
        row = self._store.db.query_one(
            "SELECT * FROM workspace_skills WHERE skill_id = ?", (skill_id,)
        )
        return None if row is None else dict(row)

    def _rollback_skill_row(self, skill_id: str, prev: dict[str, object] | None) -> None:
        with self._store.db.transaction() as conn:
            if prev is None:
                conn.execute("DELETE FROM workspace_skills WHERE skill_id = ?", (skill_id,))
                return
            cols = tuple(c for c in prev if c != "skill_id")
            assigns = ", ".join(f"{c} = ?" for c in cols)
            conn.execute(
                f"UPDATE workspace_skills SET {assigns} WHERE skill_id = ?",
                tuple(prev[c] for c in cols) + (skill_id,),
            )

    def _commit_staged_write[T](
        self, skill_id: str, target: Path, final_bytes: bytes, db_op: Callable[[], T]
    ) -> T:
        prev_row = self._snapshot_skill_row(skill_id)
        tmp_path = _stage_temp_file(target, final_bytes)
        try:
            result = db_op()
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
        try:
            _replace_and_fsync(tmp_path, target)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            self._rollback_skill_row(skill_id, prev_row)
            raise
        return result

    def _run_gate2_policy_refs(self, policy_refs: tuple[str, ...]) -> None:
        for ref in policy_refs:
            if "\x00" in ref:
                raise SkillCollisionError(f"NUL byte in policy_ref forbidden: {ref!r}")
            raw_ref = Path(ref)
            if raw_ref.is_absolute():
                raise SkillCollisionError(f"Absolute policy_ref forbidden: {ref!r}")
            if ".." in raw_ref.parts:
                raise SkillCollisionError(
                    f"Gate 2 policy_ref missing or escapes workspace: {ref!r}"
                )
            candidate = self._ws_root / raw_ref
            cur = candidate
            while cur != self._ws_root and cur != cur.parent:
                if cur.is_symlink():
                    raise SkillCollisionError(f"Symlink policy_ref forbidden: {ref!r}")
                reject_symlink_or_foreign_owner(cur)
                cur = cur.parent
            resolved = candidate.resolve()
            if not resolved.is_relative_to(self._ws_root) or not resolved.is_file():
                raise SkillCollisionError(
                    f"Gate 2 policy_ref missing or escapes workspace: {ref!r}"
                )

    def _seal_proposal_evidence(self, record: WorkspaceSkillRecord) -> str:
        if self._evidence is None:
            return record.source_evidence_id
        ev = EvidenceRecord(
            subject={"skill_id": record.skill_id, "sha256": record.sha256},
            provider="raildeck.runtime.skills.synthesizer",
            predicate_type="raildeck.workspace_skill.proposal.v1",
            operation="propose_workspace_skill",
            parameters={"practice": record.practice, "path": record.content_path},
            normalized_result={
                "status": record.status.value, "trust_tier": record.trust_tier.value,
                "bytes_len": record.bytes_len,
            },
            authority=EvidenceAuthority.CONTROLLED_REPLAY, recorded_at=utc_now(),
        )
        return self._evidence.put_record(ev, run_id=record.source_run_id or None).evidence_id

    def _notify_proposal(self, proposal: SkillProposal, stage_id: str) -> None:
        if not self._run_exists(proposal.source_run_id):
            return
        if self._decisions is not None:
            self._decisions.ask(DecisionQuestion(
                question_id=f"dq_{proposal.proposal_id}", run_id=proposal.source_run_id,
                stage=stage_id, asked_by="orchestrator", blocking=False,
                question=f"Approve workspace skill '{proposal.skill_id}' ({proposal.sha256[:12]})?",
            ))
        if self._outbox is not None:
            self._outbox.append(OutboxEventInput(
                run_id=proposal.source_run_id, event_type="workspace_skill.proposed",
                actor="orchestrator",
                payload={"skill_id": proposal.skill_id, "sha256": proposal.sha256},
            ))

    def propose_skill(
        self,
        request: SkillDraftRequest,
        *,
        gap_signal: SkillGapSignal | None = None,
        raw_override: str | None = None,
    ) -> SynthesisOutcome:
        """Run anti-sprawl + Gates G1, G2, G3 to write & record a `proposed` (`T1`) skill."""
        self._check_sprawl_and_collisions(request)
        rel_path = f".raildeck/skills/{request.skill_id}.md"
        draft = raw_override if raw_override is not None else draft_skill_markdown(request)
        final_md, lint_rep, repairs = self._run_gate1(draft, rel_path, request)
        self._run_gate2_policy_refs(request.policy_refs)
        target = resolve_workspace_skill_path(self._ws_root, rel_path)
        meta, body = parse_frontmatter(final_md)
        tier1 = extract_tier1_summary(body) or request.title
        final_bytes = final_md.encode("utf-8")
        digest = sha256_hex(final_bytes)
        record = WorkspaceSkillRecord(
            skill_id=request.skill_id, version=meta.version or "1.0.0",
            practice=meta.practice or request.practice,
            role_class=meta.role_class or request.role_class,
            status=SkillStatus.PROPOSED, trust_tier=SkillTrustTier.T1_PROPOSED_ADVISORY,
            content_path=rel_path, sha256=digest, bytes_len=len(final_bytes),
            stage_ids=meta.stage_ids or request.stage_ids,
            stack_tags=meta.stack_tags or request.stack_tags,
            not_for=meta.not_for or request.not_for, tier1_summary=tier1,
            source_run_id=request.source_run_id, source_evidence_id=request.source_evidence_id,
        )
        def _persist_proposal() -> WorkspaceSkillRecord:
            ev_id = self._seal_proposal_evidence(record)
            rec = (
                record.model_copy(update={"source_evidence_id": ev_id})
                if ev_id != record.source_evidence_id
                else record
            )
            return self._store.upsert_proposal(
                rec, trigger=request.trigger,
                token_budget=meta.token_budget or request.token_budget,
                metadata={"policy_refs": list(request.policy_refs)},
            )

        persisted = self._commit_staged_write(
            request.skill_id, target, final_bytes, _persist_proposal
        )
        signal = gap_signal or SkillGapSignal(
            trigger=SkillGapTrigger(request.trigger),
            stage_id=(persisted.stage_ids[0] if persisted.stage_ids else "07-code"),
            practice=persisted.practice, summary=request.title,
            detected_stack_tags=persisted.stack_tags, policy_refs=request.policy_refs,
            source_run_id=persisted.source_run_id or None,
        )
        contract_report = to_contract_report(lint_rep)
        proposal = SkillProposal(
            proposal_id=f"sprop_{secrets.token_hex(8)}", skill_id=persisted.skill_id,
            practice=persisted.practice, trigger=signal.trigger, gap_signal=signal,
            content_path=rel_path, sha256=digest, tier1_summary=tier1,
            lint_report=contract_report, policy_refs=request.policy_refs,
            source_run_id=persisted.source_run_id, source_evidence_id=persisted.source_evidence_id,
        )
        self._notify_proposal(proposal, signal.stage_id)
        return SynthesisOutcome(
            proposal=proposal, record=persisted, lint_report=contract_report,
            file_path=target, repair_attempts=repairs,
        )

    def _verify_live_for_approval(
        self, record: WorkspaceSkillRecord, expected_sha256: str | None
    ) -> tuple[Path, str, str]:
        target = resolve_workspace_skill_path(self._ws_root, record.content_path)
        if not target.is_file():
            raise WorkspaceSkillTamperError(f"Workspace skill file missing on disk: {target}")
        live_bytes = target.read_bytes()
        live_sha = sha256_hex(live_bytes)
        if not hmac.compare_digest(live_sha, record.sha256):
            raise WorkspaceSkillTamperError(
                f"TOCTOU tamper detected for {record.skill_id!r}: disk SHA-256 != ledger digest"
            )
        if expected_sha256 is not None and not hmac.compare_digest(live_sha, expected_sha256):
            raise WorkspaceSkillTamperError(
                f"Digest mismatch for {record.skill_id!r}: live SHA-256 != expected_sha256"
            )
        live_text = live_bytes.decode("utf-8")
        live_lint = lint_playbook_markdown(
            live_text, path_label=record.content_path, is_workspace_skill=True
        )
        if not live_lint.ok:
            raise SkillLintRejectedError(
                f"Gate 4 re-lint failed for {record.skill_id!r}",
                report=to_contract_report(live_lint),
            )
        return target, live_text, live_sha

    def approve_workspace_skill(
        self, skill_id: str, *, approved_by: str, expected_sha256: str | None = None,
        trust_tier: SkillTrustTier = SkillTrustTier.T3_WORKSPACE_APPROVED,
    ) -> SkillPromotionReceipt:
        """Gate 4 human-only promotion with TOCTOU SHA-256 lock, re-lint, and atomic digest pin."""
        approver = require_human_approver(approved_by)
        if self._principal_verifier is not None and not self._principal_verifier(approver):
            raise WorkspaceSkillApprovalError(f"Principal verification failed for {approver!r}")
        record = self._store.get(skill_id)
        if record is None:
            raise WorkspaceSkillNotFoundError(f"Workspace skill not found: {skill_id!r}")
        if record.status is not SkillStatus.PROPOSED:
            raise WorkspaceSkillApprovalError(
                f"Skill {skill_id!r} must be 'proposed' to approve, got {record.status.value!r}"
            )
        target, live_text, live_sha = self._verify_live_for_approval(record, expected_sha256)
        updated_md = rewrite_frontmatter_for_approval(
            live_text, status=SkillStatus.APPROVED.value,
            trust_tier=trust_tier.value, approved_by=approver,
        )
        final_lint = lint_playbook_markdown(
            updated_md, path_label=record.content_path, is_workspace_skill=True
        )
        if not final_lint.ok:
            raise SkillLintRejectedError(
                f"Approved skill frontmatter exceeded lint limits for {skill_id!r}",
                report=to_contract_report(final_lint),
            )
        final_bytes = updated_md.encode("utf-8")
        final_sha = sha256_hex(final_bytes)

        def _commit_approval() -> SkillPromotionReceipt:
            self._store.workspace_root = self._ws_root
            with self._store.db.transaction():
                rcpt = self._store.approve(
                    skill_id, expected_sha256=live_sha, approved_by=approver,
                    trust_tier=trust_tier,
                )
                self._store.pin_digest(
                    skill_id, expected_sha256=live_sha, new_sha256=final_sha,
                    bytes_len=len(final_bytes),
                )
                if self._outbox is not None and self._run_exists(record.source_run_id):
                    self._outbox.append(OutboxEventInput(
                        run_id=record.source_run_id, event_type="workspace_skill.approved",
                        actor=approver,
                        payload={
                            "skill_id": skill_id, "sha256": final_sha, "tier": trust_tier.value,
                        },
                    ))
                return rcpt

        receipt = self._commit_staged_write(skill_id, target, final_bytes, _commit_approval)
        return receipt.model_copy(update={"sha256": final_sha})

    def reject_workspace_skill(
        self, skill_id: str, *, rejected_by: str, reason: str
    ) -> SkillPromotionReceipt:
        """Gate 4 human rejection of a proposed workspace skill."""
        record = self._store.get(skill_id)
        receipt = self._store.reject(skill_id, rejected_by=rejected_by, reason=reason)
        if (
            self._outbox is not None
            and record is not None
            and self._run_exists(record.source_run_id)
        ):
            self._outbox.append(OutboxEventInput(
                run_id=record.source_run_id, event_type="workspace_skill.rejected",
                actor=receipt.approved_by, payload={"skill_id": skill_id, "reason": reason},
            ))
        return receipt

    def import_skill_markdown(
        self, source_path: Path, *, skill_id: str | None = None,
        practice: str = "app-engineering", source_run_id: str = "",
    ) -> SynthesisOutcome:
        """Security-gate an external community `SKILL.md` into `.raildeck/skills/` as `proposed`."""
        req, normalized = prepare_imported_skill(
            source_path, skill_id=skill_id, practice=practice, source_run_id=source_run_id
        )
        return self.propose_skill(req, raw_override=normalized)

    def export_skill_agentskills(self, skill_id: str, output_dir: Path) -> Path:
        """Export an approved, SHA-256-verified workspace skill as `<dir>/<id>/SKILL.md`."""
        return export_verified_agentskill(self._store, self._ws_root, skill_id, output_dir)


__all__ = [
    "WORKSPACE_SKILL_ADVISORY_BANNER", "GapDetectionInput", "SkillCollisionError",
    "SkillDraftRequest", "SkillLintRejectedError", "SkillSprawlLimitError",
    "SkillSynthesisError", "SkillSynthesizer", "SynthesisOutcome", "SynthesizerDeps",
]
