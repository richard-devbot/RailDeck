"""SDLC 15-stage execution, decision queue, mission, pack, and release contracts (Layer 1)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import Field, field_validator

from raildeck.contracts._base import ContractModel, check_finite_json, utc_now
from raildeck.contracts.governance import AgentRole


class EnvironmentReport(ContractModel):
    """Host readiness and brownfield repository scan report (`00-environment`)."""

    workspace_root: str = Field(min_length=1)
    git_clean: bool
    python_version: str = Field(min_length=1)
    detected_languages: tuple[str, ...] = ()
    detected_stack_tags: tuple[str, ...] = ()
    test_commands: tuple[str, ...] = ()
    recommended_profile: str = Field(default="business-flex", min_length=1)
    capabilities: dict[str, bool] = Field(default_factory=dict)
    checked_at: datetime = Field(default_factory=utc_now)


class DecisionQuestion(ContractModel):
    """Definition-of-Ready decision queue item that may block a downstream stage."""

    question_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    stage: str = Field(min_length=1)
    asked_by: str = Field(min_length=1)
    question: str = Field(min_length=1)
    blocking: bool = True
    answer: str | None = None
    answered_by: str | None = None
    created_at: datetime = Field(default_factory=utc_now)
    answered_at: datetime | None = None


class StageArtifact(ContractModel):
    """Digest-bound artifact produced by a canonical SDLC stage task."""

    artifact_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    task_id: str = Field(min_length=1)
    stage: str = Field(min_length=1)
    kind: str = Field(min_length=1)
    content_digest: str = Field(min_length=1)
    evidence_id: str = Field(min_length=1)
    produced_by: str = Field(min_length=1)
    created_at: datetime = Field(default_factory=utc_now)


class GovernancePackSpec(ContractModel):
    """Declarative governance or compliance pack descriptor layered onto a profile."""

    pack_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    standard: str = Field(min_length=1)
    required_gates: tuple[str, ...] = ()
    extra_checks: tuple[str, ...] = ()
    policy_rules: dict[str, Any] = Field(default_factory=dict)

    @field_validator("policy_rules")
    @classmethod
    def _validate_policy_rules(cls, value: dict[str, Any]) -> dict[str, Any]:
        check_finite_json(value)
        return value


class MissionSpec(ContractModel):
    """Bounded delivery mission grouping one or more canonical SDLC stages."""

    mission_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    stages: tuple[str, ...] = Field(min_length=1)
    owner_role: AgentRole


class ReleaseReceipt(ContractModel):
    """Immutable receipt recorded after a SoD-approved release execution (`09-deployment`)."""

    release_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    target: Literal["simulated", "local-tag", "push-branch"]
    ref_name: str = Field(min_length=1)
    commit_sha: str = Field(min_length=1)
    approval_id: str = Field(min_length=1)
    attestation_digest: str = Field(min_length=1)
    executed_at: datetime = Field(default_factory=utc_now)
