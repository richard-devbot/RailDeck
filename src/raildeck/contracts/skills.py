"""Layer 1 frozen contracts for governed dynamic workspace skill synthesis & promotion."""

from __future__ import annotations

import re
from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import Field, field_validator, model_validator

from raildeck.contracts._base import ContractModel, canonical_sha256, utc_now

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

CANONICAL_SKILL_PRACTICES: frozenset[str] = frozenset({
    "product-delivery",
    "architecture-design",
    "app-engineering",
    "platform-infra-netsec",
    "qa-sdet-verification",
    "security-appsec-redteam",
    "grc-compliance-finops",
    "release-sre-delivery",
})

FORBIDDEN_SKILL_APPROVERS: frozenset[str] = frozenset({
    "",
    "agent",
    "orchestrator",
    "planner",
    "builder",
    "validator",
    "adjudicator",
    "redteam",
    "self-harden",
    "skill-synthesizer",
    "subagent",
    "worker",
    "pending",
    "auto",
    "system",
    "bot",
    "llm",
    "model",
})

FORBIDDEN_SKILL_APPROVER_PREFIXES: tuple[str, ...] = (
    "agent-",
    "agent_",
    "bot-",
    "bot_",
    "llm-",
    "llm_",
    "model-",
    "model_",
    "auto-",
    "auto_",
    "system-",
    "system_",
    "orchestrator-",
    "orchestrator_",
    "planner-",
    "planner_",
    "builder-",
    "builder_",
    "validator-",
    "validator_",
    "adjudicator-",
    "adjudicator_",
    "redteam-",
    "redteam_",
)


class SkillTrustTier(StrEnum):
    """4-tier trust progression for dynamically synthesized workspace skills."""

    T1_PROPOSED_ADVISORY = "T1"
    T2_READONLY_VERIFIED = "T2"
    T3_WORKSPACE_APPROVED = "T3"
    T4_ORG_CERTIFIED = "T4"


class SkillStatus(StrEnum):
    """Lifecycle status of a dynamically synthesized workspace skill."""

    PROPOSED = "proposed"
    APPROVED = "approved"
    REJECTED = "rejected"
    DEPRECATED = "deprecated"


class SkillGapTrigger(StrEnum):
    """Deterministic evidence-backed triggers for dynamic skill synthesis."""

    ROUTER_MISS = "router_miss"
    REPEATED_FAILURE = "repeated_failure"
    POLICY_CODIFICATION = "policy_codification"
    EXPLICIT_REQUEST = "explicit_request"


def _check_slug(value: str, field_name: str) -> str:
    if not _SLUG_RE.match(value):
        raise ValueError(f"{field_name} must be a lowercase slug matching ^[a-z0-9][a-z0-9_-]*$")
    return value


def _check_sha256(value: str, *, allow_empty: bool = False) -> str:
    if allow_empty and value == "":
        return value
    if not _SHA256_RE.match(value):
        raise ValueError("sha256 must be a 64-character lowercase hexadecimal digest")
    return value


def _check_practice(value: str, *, allow_empty: bool = False) -> str:
    if allow_empty and value == "":
        return value
    if value not in CANONICAL_SKILL_PRACTICES:
        raise ValueError(f"Unknown enterprise practice {value!r}")
    return value


def validate_human_approver(value: str) -> str:
    """Validate that `value` identifies an accountable human rather than an agent/bot identity."""
    cleaned = value.strip()
    lowered = cleaned.lower()
    if lowered in FORBIDDEN_SKILL_APPROVERS or lowered.startswith(
        FORBIDDEN_SKILL_APPROVER_PREFIXES
    ):
        raise ValueError(
            f"approved_by={value!r} is forbidden; skill approval requires an accountable human"
        )
    return cleaned


_check_human_approver = validate_human_approver


class SkillGapSignal(ContractModel):
    """Evidence-backed gap signal triggering Orchestrator dynamic skill synthesis."""

    trigger: SkillGapTrigger
    stage_id: str = Field(min_length=1)
    practice: str = ""
    summary: str = Field(min_length=1)
    detected_stack_tags: tuple[str, ...] = ()
    failure_signature: str | None = None
    failure_count: int = Field(default=0, ge=0)
    policy_refs: tuple[str, ...] = ()
    source_run_id: str | None = None
    source_evidence_ids: tuple[str, ...] = ()
    detected_at: datetime = Field(default_factory=utc_now)

    @field_validator("practice")
    @classmethod
    def _validate_practice(cls, value: str) -> str:
        return _check_practice(value, allow_empty=True)


class SkillLintFinding(ContractModel):
    """Serializable contract representation of one PB-001..PB-014 linter finding."""

    rule: str = Field(min_length=1)
    severity: Literal["ERROR", "WARN"]
    path: str = ""
    message: str = Field(min_length=1)


class SkillLintReport(ContractModel):
    """Fail-closed Gate 1 static and CSO Phase-8 supply-chain lint report."""

    ok: bool
    findings: tuple[SkillLintFinding, ...] = ()
    error_count: int = Field(default=0, ge=0)
    warn_count: int = Field(default=0, ge=0)
    sha256: str = ""
    bytes_len: int = Field(default=0, ge=0)

    @field_validator("sha256")
    @classmethod
    def _validate_sha256(cls, value: str) -> str:
        return _check_sha256(value, allow_empty=True)

    @model_validator(mode="after")
    def _validate_consistency(self) -> SkillLintReport:
        actual_err = sum(1 for f in self.findings if f.severity == "ERROR")
        actual_warn = sum(1 for f in self.findings if f.severity == "WARN")
        if self.findings and (self.error_count != actual_err or self.warn_count != actual_warn):
            raise ValueError("SkillLintReport error_count/warn_count must match findings")
        if self.ok and (self.error_count > 0 or actual_err > 0):
            raise ValueError("SkillLintReport cannot be ok=True when ERROR findings exist")
        if not self.ok and self.error_count == 0 and actual_err == 0:
            raise ValueError("SkillLintReport ok=False requires at least one ERROR finding")
        return self


class WorkspaceSkillRecord(ContractModel):
    """Durable kernel ledger record for a synthesized workspace skill (`.raildeck/skills/`)."""

    skill_id: str = Field(min_length=1)
    version: str = Field(default="1.0.0", min_length=1)
    practice: str = Field(min_length=1)
    role_class: str = Field(default="builder", min_length=1)
    status: SkillStatus = SkillStatus.PROPOSED
    trust_tier: SkillTrustTier = SkillTrustTier.T1_PROPOSED_ADVISORY
    content_path: str = Field(min_length=1)
    sha256: str = Field(min_length=64, max_length=64)
    bytes_len: int = Field(ge=0, le=4_096)
    stage_ids: tuple[str, ...] = ()
    stack_tags: tuple[str, ...] = ()
    not_for: tuple[str, ...] = ()
    tier1_summary: str = ""
    source_run_id: str = ""
    source_evidence_id: str = ""
    approved_by: str = ""
    approved_at: datetime | None = None
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)

    @field_validator("skill_id")
    @classmethod
    def _validate_skill_id(cls, value: str) -> str:
        return _check_slug(value, "skill_id")

    @field_validator("practice")
    @classmethod
    def _validate_practice(cls, value: str) -> str:
        return _check_practice(value, allow_empty=False)

    @field_validator("sha256")
    @classmethod
    def _validate_sha256(cls, value: str) -> str:
        return _check_sha256(value, allow_empty=False)

    @model_validator(mode="after")
    def _validate_approval_invariants(self) -> WorkspaceSkillRecord:
        if self.status is SkillStatus.APPROVED:
            _check_human_approver(self.approved_by)
            if self.trust_tier not in {
                SkillTrustTier.T3_WORKSPACE_APPROVED,
                SkillTrustTier.T4_ORG_CERTIFIED,
            }:
                raise ValueError(
                    "Approved workspace skills must have trust_tier T3 or T4"
                )
        return self


class SkillProposal(ContractModel):
    """Gate 3/4 human-review proposal card produced by `SkillSynthesizer`."""

    proposal_id: str = Field(min_length=1)
    skill_id: str = Field(min_length=1)
    practice: str = Field(min_length=1)
    trigger: SkillGapTrigger
    gap_signal: SkillGapSignal
    content_path: str = Field(min_length=1)
    sha256: str = Field(min_length=64, max_length=64)
    tier1_summary: str = Field(min_length=1)
    lint_report: SkillLintReport
    policy_refs: tuple[str, ...] = ()
    source_run_id: str = ""
    source_evidence_id: str = ""
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("skill_id")
    @classmethod
    def _validate_skill_id(cls, value: str) -> str:
        return _check_slug(value, "skill_id")

    @field_validator("practice")
    @classmethod
    def _validate_practice(cls, value: str) -> str:
        return _check_practice(value, allow_empty=False)

    @field_validator("sha256")
    @classmethod
    def _validate_sha256(cls, value: str) -> str:
        return _check_sha256(value, allow_empty=False)

    def proposal_digest(self) -> str:
        """Return deterministic SHA-256 digest of the canonicalized proposal."""
        return canonical_sha256(self)


class SkillPromotionReceipt(ContractModel):
    """Digest-bound audit receipt emitted on human approval, rejection, or deprecation."""

    receipt_id: str = Field(min_length=1)
    skill_id: str = Field(min_length=1)
    previous_status: SkillStatus
    new_status: SkillStatus
    previous_tier: SkillTrustTier
    new_tier: SkillTrustTier
    sha256: str = Field(min_length=64, max_length=64)
    approved_by: str = Field(min_length=1)
    reason: str = ""
    promoted_at: datetime = Field(default_factory=utc_now)

    @field_validator("skill_id")
    @classmethod
    def _validate_skill_id(cls, value: str) -> str:
        return _check_slug(value, "skill_id")

    @field_validator("sha256")
    @classmethod
    def _validate_sha256(cls, value: str) -> str:
        return _check_sha256(value, allow_empty=False)

    @field_validator("approved_by")
    @classmethod
    def _validate_approved_by(cls, value: str) -> str:
        return _check_human_approver(value)


__all__ = [
    "CANONICAL_SKILL_PRACTICES",
    "FORBIDDEN_SKILL_APPROVERS",
    "FORBIDDEN_SKILL_APPROVER_PREFIXES",
    "SkillGapSignal",
    "SkillGapTrigger",
    "SkillLintFinding",
    "SkillLintReport",
    "SkillPromotionReceipt",
    "SkillProposal",
    "SkillStatus",
    "SkillTrustTier",
    "WorkspaceSkillRecord",
    "validate_human_approver",
]
