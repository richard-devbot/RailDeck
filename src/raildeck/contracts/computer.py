"""Governed 5-step computer-use contracts (Layer 1, zero external internal deps)."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import Field, field_validator

from raildeck.contracts._base import ContractModel, canonical_sha256, check_finite_json, utc_now
from raildeck.contracts.governance import DecisionOutcome

_SHA256_HEX_PATTERN = r"^[0-9a-f]{64}$"


class ComputerActionKind(StrEnum):
    """Canonical governed computer-use action kinds."""

    CLICK = "click"
    TYPE_TEXT = "type_text"
    HOTKEY = "hotkey"
    SCROLL = "scroll"
    NAVIGATE = "navigate"
    SCREENSHOT = "screenshot"


class EffectJournalStatus(StrEnum):
    """Crash-safe lifecycle states for fsynced computer-use effect receipts."""

    PROPOSED = "proposed"
    DISPATCHED = "dispatched"
    VERIFIED = "verified"
    AMBIGUOUS = "ambiguous"
    RECONCILED = "reconciled"


class DesktopObservation(ContractModel):
    """Step 1 (Perceive): immutable virtual-desktop observation bound to frame SHA-256."""

    observation_id: str = Field(min_length=1)
    display_backend: str = Field(min_length=1)
    active_app: str = Field(min_length=1)
    window_title: str = ""
    signed_identity: str | None = None
    occluded: bool = False
    elements: tuple[dict[str, Any], ...] = ()
    frame_sha256: str = Field(pattern=_SHA256_HEX_PATTERN)
    observed_at: datetime = Field(default_factory=utc_now)

    @field_validator("elements")
    @classmethod
    def _validate_elements(
        cls,
        value: tuple[dict[str, Any], ...],
    ) -> tuple[dict[str, Any], ...]:
        for item in value:
            check_finite_json(item)
        return value


class ComputerProposal(ContractModel):
    """Step 2 (Propose): structured action proposal anchored to a specific observation."""

    proposal_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    task_id: str = Field(min_length=1)
    observation_id: str = Field(min_length=1)
    kind: ComputerActionKind
    target_app: str = Field(min_length=1)
    target_ref: str | None = None
    text: str | None = None
    shortcut: str | None = None
    url: str | None = None
    proposed_at: datetime = Field(default_factory=utc_now)

    def proposal_digest(self) -> str:
        """Return canonical SHA-256 digest binding authorization to this exact proposal."""
        return canonical_sha256(
            {
                "proposal_id": self.proposal_id,
                "run_id": self.run_id,
                "task_id": self.task_id,
                "observation_id": self.observation_id,
                "kind": self.kind.value,
                "target_app": self.target_app,
                "target_ref": self.target_ref,
                "text": self.text,
                "shortcut": self.shortcut,
                "url": self.url,
            }
        )


class ComputerAuthorization(ContractModel):
    """Step 3 (Authorize): explicit policy/human authorization bound to a proposal."""

    proposal_id: str = Field(min_length=1)
    decision: DecisionOutcome
    approver_id: str | None = None
    reason: str = Field(min_length=1)
    rule_id: str = Field(min_length=1)
    authorized_at: datetime = Field(default_factory=utc_now)


class EffectJournalEntry(ContractModel):
    """Steps 4-5 (Act & Verify): fsynced crash-safe effect receipt and reconciliation record."""

    entry_id: str = Field(min_length=1)
    proposal_id: str = Field(min_length=1)
    status: EffectJournalStatus
    pre_frame_sha256: str = Field(pattern=_SHA256_HEX_PATTERN)
    post_frame_sha256: str | None = Field(default=None, pattern=_SHA256_HEX_PATTERN)
    error: str | None = None
    reconciled_by: str | None = None
    updated_at: datetime = Field(default_factory=utc_now)
