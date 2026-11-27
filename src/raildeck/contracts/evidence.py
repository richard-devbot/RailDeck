"""Content-addressed evidence, delivery paging, and Studio projection contracts (Layer 1)."""

from __future__ import annotations

import re
from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import Field, field_validator, model_validator

from raildeck.contracts._base import (
    ContractModel,
    canonical_sha256,
    check_finite_json,
    utc_now,
)
from raildeck.contracts.governance import (
    AgentRole,
    AutonomyLevel,
    BlastRadius,
    EnforcementTier,
)
from raildeck.contracts.limits import RDK_AGENT_RESULT_BUDGET_BYTES
from raildeck.contracts.workflow import TaskState

_EVIDENCE_ID_RE = re.compile(r"^ev_[0-9a-f]{64}$")


class EvidenceAuthority(StrEnum):
    """Provenance authority level of an observed or inferred evidence record."""

    SHIPPED_ARTIFACT = "shipped-artifact"
    CONTROLLED_REPLAY = "controlled-replay"
    HISTORICAL_REFERENCE = "historical-reference"
    EXTERNAL_SERVICE = "external-service"
    ANALYST_INFERENCE = "analyst-inference"


class EvidenceRecord(ContractModel):
    """Content-addressed evidence separating semantic identity from local provenance."""

    evidence_id: str = ""
    evidence_format: str = Field(default="raildeck.evidence.v1", min_length=1)
    subject: dict[str, Any]
    provider: str = Field(min_length=1)
    predicate_type: str = Field(min_length=1)
    operation: str = Field(min_length=1)
    parameters: dict[str, Any] = Field(default_factory=dict)
    normalized_result: dict[str, Any]
    authority: EvidenceAuthority = EvidenceAuthority.CONTROLLED_REPLAY
    coverage: dict[str, Any] = Field(default_factory=dict)
    limitations: tuple[str, ...] = ()
    # Local provenance fields are intentionally excluded from semantic `ev_<sha256>` identity.
    caller_input_path: str | None = None
    provider_selection: dict[str, Any] | None = None
    recorded_at: datetime | None = None

    @field_validator("subject", "parameters", "normalized_result", "coverage", "provider_selection")
    @classmethod
    def _validate_json_fields(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is not None:
            check_finite_json(value)
        return value

    def semantic_payload(self) -> dict[str, Any]:
        """Return only the machine-independent semantic identity fields."""
        return {
            "evidence_format": self.evidence_format,
            "subject": self.subject,
            "provider": self.provider,
            "predicate_type": self.predicate_type,
            "operation": self.operation,
            "parameters": self.parameters,
            "normalized_result": self.normalized_result,
            "authority": self.authority.value,
            "coverage": self.coverage,
            "limitations": list(self.limitations),
        }

    def compute_evidence_id(self) -> str:
        """Compute deterministic semantic identity `ev_<sha256>`."""
        return f"ev_{canonical_sha256(self.semantic_payload())}"

    @model_validator(mode="after")
    def _stamp_or_verify_id(self) -> EvidenceRecord:
        expected = self.compute_evidence_id()
        if self.evidence_id == "":
            object.__setattr__(self, "evidence_id", expected)
            return self
        if self.evidence_id != expected:
            raise ValueError(
                f"evidence_id mismatch: expected {expected}, got {self.evidence_id}",
            )
        return self


class EvidenceRef(ContractModel):
    """Compact cross-tool reference avoiding multi-megabyte inline re-emission."""

    kind: Literal["retained-evidence", "evidence-file"]
    evidence_id: str
    path: str | None = None

    @field_validator("evidence_id")
    @classmethod
    def _validate_evidence_id(cls, value: str) -> str:
        if not _EVIDENCE_ID_RE.match(value):
            raise ValueError(f"evidence_id must match ^ev_[0-9a-f]{{64}}$: {value!r}")
        return value

    @model_validator(mode="after")
    def _validate_kind_path(self) -> EvidenceRef:
        if self.kind == "evidence-file" and (self.path is None or self.path.strip() == ""):
            raise ValueError("evidence-file ref requires a non-empty path")
        if self.kind == "retained-evidence" and self.path is not None:
            raise ValueError("retained-evidence ref must not carry a local path")
        return self


class EvidenceUnknown(ContractModel):
    """Explicit unknown entry tracked in a referentially intact bundle DAG."""

    unknown_id: str = Field(min_length=1)
    question: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    depends_on_evidence_ids: tuple[str, ...] = ()
    depends_on_unknown_ids: tuple[str, ...] = ()
    resolved: bool = False
    resolution_evidence_id: str | None = None


def _verify_unknowns_dag(unknowns: tuple[EvidenceUnknown, ...]) -> None:
    """Validate unique unknown IDs, valid parent references, and acyclicity."""
    by_id: dict[str, EvidenceUnknown] = {}
    for item in unknowns:
        if item.unknown_id in by_id:
            raise ValueError(f"Duplicate unknown_id: {item.unknown_id}")
        by_id[item.unknown_id] = item
    for item in unknowns:
        for dep in item.depends_on_unknown_ids:
            if dep == item.unknown_id:
                raise ValueError(f"Unknown cannot depend on itself: {dep}")
            if dep not in by_id:
                raise ValueError(f"Unknown {item.unknown_id} references missing unknown {dep}")
    state: dict[str, int] = {}
    for uid in by_id:
        if state.get(uid, 0) == 0:
            _dfs_check_cycle(uid, by_id, state)


def _dfs_check_cycle(
    uid: str,
    by_id: dict[str, EvidenceUnknown],
    state: dict[str, int],
) -> None:
    state[uid] = 1
    for dep in by_id[uid].depends_on_unknown_ids:
        dep_state = state.get(dep, 0)
        if dep_state == 1:
            raise ValueError(f"Cycle detected in EvidenceBundle unknowns at {dep}")
        if dep_state == 0:
            _dfs_check_cycle(dep, by_id, state)
    state[uid] = 2


class EvidenceBundle(ContractModel):
    """Canonical sorted bundle of evidence records and explicit unknowns DAG."""

    bundle_version: str = Field(default="1.0", min_length=1)
    run_id: str = Field(min_length=1)
    artifacts: tuple[str, ...] = ()
    providers: tuple[str, ...] = ()
    environments: tuple[str, ...] = ()
    records: tuple[EvidenceRecord, ...] = ()
    unknowns: tuple[EvidenceUnknown, ...] = ()

    @model_validator(mode="after")
    def _validate_bundle(self) -> EvidenceBundle:
        _verify_unknowns_dag(self.unknowns)
        return self

    def bundle_digest(self) -> str:
        """Compute deterministic SHA-256 digest of the canonical bundle contents."""
        canonical = {
            "bundle_version": self.bundle_version,
            "run_id": self.run_id,
            "artifacts": sorted(set(self.artifacts)),
            "providers": sorted(set(self.providers)),
            "environments": sorted(set(self.environments)),
            "record_ids": sorted({record.evidence_id for record in self.records}),
            "unknowns": sorted(
                (item.model_dump(mode="json") for item in self.unknowns),
                key=lambda item: item["unknown_id"],
            ),
        }
        return canonical_sha256(canonical)


class DeliveryCursor(ContractModel):
    """Exact paging continuation cursor for retained over-budget evidence."""

    tool: str = Field(default="inspect_evidence_view", min_length=1)
    args: dict[str, Any] = Field(default_factory=dict)

    @field_validator("args")
    @classmethod
    def _validate_args(cls, value: dict[str, Any]) -> dict[str, Any]:
        check_finite_json(value)
        return value


class DeliveryPage(ContractModel):
    """Budgeted agent delivery envelope (never refuses; retains full evidence)."""

    structured_content: dict[str, Any]
    evidence_id: str
    truncated: bool = False
    byte_length: int = Field(default=0, ge=0)
    budget_bytes: int = Field(default=RDK_AGENT_RESULT_BUDGET_BYTES, ge=4_096)
    next_cursor: DeliveryCursor | None = None
    resource_link: str | None = None

    @field_validator("structured_content")
    @classmethod
    def _validate_content(cls, value: dict[str, Any]) -> dict[str, Any]:
        check_finite_json(value)
        return value

    @field_validator("evidence_id")
    @classmethod
    def _validate_evidence_id(cls, value: str) -> str:
        if not _EVIDENCE_ID_RE.match(value):
            raise ValueError(f"evidence_id must match ^ev_[0-9a-f]{{64}}$: {value!r}")
        return value


class DeskProjection(ContractModel):
    """Minimal truth-bound agent workstation projection from persisted outbox events."""

    task_id: str = Field(min_length=1)
    role: AgentRole
    stage: str = Field(min_length=1)
    state: TaskState
    active_attempt: int = Field(default=0, ge=0)
    blast_radius: BlastRadius = BlastRadius.NONE
    last_event_seq: int = Field(default=0, ge=0)


class StudioProjection(ContractModel):
    """Truth-bound Visual Office projection enforcing the No-Fake-Activity Law."""

    run_id: str = Field(min_length=1)
    last_outbox_seq: int = Field(ge=0)
    run_state: TaskState
    autonomy_level: AutonomyLevel
    enforcement_tier: EnforcementTier
    connected: bool = True
    desks: tuple[DeskProjection, ...] = ()
    pending_approvals: tuple[str, ...] = ()
    projected_at: datetime = Field(default_factory=utc_now)
