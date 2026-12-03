"""Deterministic gap detection & open SKILL.md import/export helpers (Layer 4)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from raildeck.contracts import (
    SkillGapSignal,
    SkillGapTrigger,
    SkillLintFinding,
    SkillLintReport,
    SkillStatus,
    sha256_hex,
)
from raildeck.kernel.os_compat import atomic_write_bytes, reject_symlink_or_foreign_owner
from raildeck.kernel.workspace_skills import (
    WorkspaceSkillApprovalError,
    WorkspaceSkillNotFoundError,
    WorkspaceSkillStore,
    WorkspaceSkillTamperError,
    resolve_workspace_skill_path,
)
from raildeck.playbooks import LintReport, parse_frontmatter
from raildeck.playbooks._linter_rules import check_supply_chain
from raildeck.runtime.skills._drafter import (
    SkillDraftRequest,
    normalize_imported_skill,
    render_agentskills_export,
    slugify_skill_id,
)

_POLICY_BLOCK_MARKERS = ("policy_denied", "policybroker", "policy_broker", "capability_denied")
_STANDARD_POLICY_PATHS = (".raildeck/policy.yaml", "CONTRIBUTING.md", "SECURITY.md")


class SkillSynthesisError(RuntimeError):
    """Base error for dynamic workspace skill synthesis and governance failures."""


class SkillLintRejectedError(SkillSynthesisError):
    """Raised when Gate 1 static or CSO Phase-8 supply-chain linting rejects a skill."""

    def __init__(self, message: str, report: SkillLintReport) -> None:
        super().__init__(message)
        self.report = report


class SkillCollisionError(SkillSynthesisError):
    """Raised when Gate 2 detects core shadowing, duplicate skill, #483 leak, or bad policy_ref."""


class SkillSprawlLimitError(SkillSynthesisError):
    """Raised when Law 10 anti-sprawl caps (`2/run` or `30/workspace`) would be exceeded."""


@dataclass(frozen=True)
class GapDetectionInput:
    """Deterministic evidence inputs evaluated by `SkillSynthesizer.detect_gap()`."""

    stage_id: str
    practice: str = "app-engineering"
    routed_matched_tags: tuple[str, ...] = ()
    detected_stack_tags: tuple[str, ...] = ()
    failure_counts: dict[str, int] = field(default_factory=dict)
    policy_block_signatures: frozenset[str] = frozenset()
    workspace_policy_files: tuple[str, ...] = ()
    codified_policy_refs: frozenset[str] = frozenset()
    explicit_request: str | None = None
    source_run_id: str | None = None
    source_evidence_ids: tuple[str, ...] = ()


def to_contract_report(report: LintReport) -> SkillLintReport:
    """Convert pure-stdlib `LintReport` into frozen Pydantic `SkillLintReport`."""
    findings = tuple(
        SkillLintFinding(
            rule=f.rule,
            severity="ERROR" if f.severity == "ERROR" else "WARN",
            path=f.path,
            message=f.message,
        )
        for f in report.findings
    )
    return SkillLintReport(
        ok=report.ok,
        findings=findings,
        error_count=report.error_count,
        warn_count=report.warn_count,
        sha256=report.sha256,
        bytes_len=report.bytes_len,
    )


def _is_policy_block(signature: str, block_sigs: frozenset[str]) -> bool:
    low = signature.lower()
    return signature in block_sigs or any(tok in low for tok in _POLICY_BLOCK_MARKERS)


def _discover_uncodified_policies(ws_root: Path, context: GapDetectionInput) -> tuple[str, ...]:
    candidates = list(context.workspace_policy_files)
    if not candidates:
        for rel in _STANDARD_POLICY_PATHS:
            if (ws_root / rel).is_file():
                candidates.append(rel)
        adr_dir = ws_root / "docs" / "adr"
        if adr_dir.is_dir():
            candidates.extend(
                p.relative_to(ws_root).as_posix() for p in sorted(adr_dir.glob("*.md"))[:5]
            )
    return tuple(p for p in candidates if p not in context.codified_policy_refs)


def evaluate_gap_signal(ws_root: Path, context: GapDetectionInput) -> SkillGapSignal | None:
    """Evaluate the 4 deterministic gap triggers; return `None` when no real gap exists."""
    if context.explicit_request and context.explicit_request.strip():
        return SkillGapSignal(
            trigger=SkillGapTrigger.EXPLICIT_REQUEST,
            stage_id=context.stage_id,
            practice=context.practice,
            summary=context.explicit_request.strip(),
            detected_stack_tags=context.detected_stack_tags,
            source_run_id=context.source_run_id,
            source_evidence_ids=context.source_evidence_ids,
        )
    for sig, count in sorted(context.failure_counts.items()):
        if count >= 2 and not _is_policy_block(sig, context.policy_block_signatures):
            return SkillGapSignal(
                trigger=SkillGapTrigger.REPEATED_FAILURE,
                stage_id=context.stage_id,
                practice=context.practice,
                summary=f"Repeated failure signature '{sig}' ({count}x) in {context.stage_id}",
                detected_stack_tags=context.detected_stack_tags,
                failure_signature=sig,
                failure_count=count,
                source_run_id=context.source_run_id,
                source_evidence_ids=context.source_evidence_ids,
            )
    non_wild_matched = [t for t in context.routed_matched_tags if t and t != "*"]
    non_wild_detected = tuple(t for t in context.detected_stack_tags if t and t != "*")
    if not non_wild_matched and non_wild_detected:
        tags_str = list(non_wild_detected)
        return SkillGapSignal(
            trigger=SkillGapTrigger.ROUTER_MISS,
            stage_id=context.stage_id,
            practice=context.practice,
            summary=f"Router miss for stack tags {tags_str} at {context.stage_id}",
            detected_stack_tags=non_wild_detected,
            source_run_id=context.source_run_id,
            source_evidence_ids=context.source_evidence_ids,
        )
    uncodified = _discover_uncodified_policies(ws_root, context)
    if uncodified:
        return SkillGapSignal(
            trigger=SkillGapTrigger.POLICY_CODIFICATION,
            stage_id=context.stage_id,
            practice=context.practice,
            summary=f"Uncodified workspace policy docs: {', '.join(uncodified[:3])}",
            detected_stack_tags=non_wild_detected,
            policy_refs=uncodified,
            source_run_id=context.source_run_id,
            source_evidence_ids=context.source_evidence_ids,
        )
    return None


def prepare_imported_skill(
    source_path: Path,
    *,
    skill_id: str | None = None,
    practice: str = "app-engineering",
    source_run_id: str = "",
) -> tuple[SkillDraftRequest, str]:
    """Run raw CSO Phase-8 audit on an external `SKILL.md` and prepare a `proposed` draft."""
    src = Path(source_path)
    if src.is_symlink():
        raise WorkspaceSkillTamperError(f"Symlink import source rejected: {src}")
    reject_symlink_or_foreign_owner(src)
    if not src.is_file():
        raise FileNotFoundError(f"Import skill file not found: {src}")
    raw_bytes = src.read_bytes()
    if len(raw_bytes) > 65_536:
        raise SkillSynthesisError(f"Imported skill exceeds 64 KiB raw limit: {len(raw_bytes)} B")
    raw_text = raw_bytes.decode("utf-8")
    _, body = parse_frontmatter(raw_text)
    raw_supply = check_supply_chain(src.name, "workspace-skill", raw_text, body)
    if raw_supply:
        rep = SkillLintReport(
            ok=False,
            findings=tuple(
                SkillLintFinding(rule=f.rule, severity="ERROR", path=f.path, message=f.message)
                for f in raw_supply
            ),
            error_count=len(raw_supply),
            warn_count=0,
            sha256=sha256_hex(raw_bytes),
            bytes_len=len(raw_bytes),
        )
        raise SkillLintRejectedError(
            f"CSO Phase-8 supply-chain audit blocked imported skill {src.name!r}", report=rep
        )
    derived_id = slugify_skill_id(
        skill_id or (src.parent.name if src.name.lower() == "skill.md" else src.stem)
    )
    normalized = normalize_imported_skill(
        raw_text, skill_id=derived_id, practice=practice, source_label=src.name
    )
    req = SkillDraftRequest(
        skill_id=derived_id,
        title=derived_id,
        practice=practice,
        stage_ids=("07-code", "08-testing"),
        trigger=SkillGapTrigger.EXPLICIT_REQUEST.value,
        source_run_id=source_run_id,
    )
    return req, normalized


def export_verified_agentskill(
    store: WorkspaceSkillStore,
    ws_root: Path,
    skill_id: str,
    output_dir: Path,
) -> Path:
    """Verify SHA-256 integrity of an approved skill and emit `<output_dir>/<id>/SKILL.md`."""
    record = store.get(skill_id)
    if record is None:
        raise WorkspaceSkillNotFoundError(f"Workspace skill not found: {skill_id!r}")
    if record.status is not SkillStatus.APPROVED:
        raise WorkspaceSkillApprovalError(
            f"Only approved workspace skills may be exported; {skill_id!r} is "
            f"{record.status.value!r}"
        )
    if not store.verify_file_integrity(skill_id, ws_root):
        raise WorkspaceSkillTamperError(
            f"Integrity check failed exporting {skill_id!r}: live file != ledger SHA-256"
        )
    src = resolve_workspace_skill_path(ws_root, record.content_path)
    rendered = render_agentskills_export(src.read_text(encoding="utf-8"), record)
    dest = Path(output_dir).resolve() / skill_id / "SKILL.md"
    atomic_write_bytes(dest, rendered.encode("utf-8"))
    return dest
