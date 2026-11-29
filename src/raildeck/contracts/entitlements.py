"""Honest metering ledger and offline Ed25519 entitlement contracts (Layer 1)."""

from __future__ import annotations

from datetime import UTC, datetime
from decimal import Decimal
from typing import Literal

from pydantic import Field, field_validator, model_validator

from raildeck.contracts._base import ContractModel, check_finite_json, utc_now

type MeteringPolicyMode = Literal["observe", "warn", "enforce"]


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


class EntitlementClaims(ContractModel):
    """Signed offline entitlement claims embedded in compact Ed25519 tokens."""

    typ: Literal["rdk.entitlement.v1"] = "rdk.entitlement.v1"
    alg: Literal["EdDSA"] = "EdDSA"
    jti: str = Field(min_length=1)
    sub: str = Field(min_length=1)
    plan: str = Field(min_length=1)
    features: tuple[str, ...] = ()
    max_monthly_runs: int | None = Field(default=None, ge=0)
    nbf: datetime
    exp: datetime
    grace_seconds: int = Field(default=0, ge=0)

    @model_validator(mode="after")
    def _validate_window(self) -> EntitlementClaims:
        if _as_utc(self.exp) < _as_utc(self.nbf):
            raise ValueError("Entitlement exp must be greater than or equal to nbf")
        return self


class EntitlementDecision(ContractModel):
    """Policy admission decision emitted by offline entitlement evaluation."""

    allowed: bool
    mode: MeteringPolicyMode
    reason: str = Field(min_length=1)
    in_grace: bool = False
    claims_jti: str | None = None


class UsageEvent(ContractModel):
    """Append-only usage record (`cost_usd=None` honestly denotes unpriced usage)."""

    event_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    task_id: str | None = None
    provider: str = Field(min_length=1)
    model: str = Field(min_length=1)
    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    cost_usd: Decimal | None = Field(default=None, ge=Decimal("0"))
    recorded_at: datetime = Field(default_factory=utc_now)

    @field_validator("cost_usd")
    @classmethod
    def _validate_cost(cls, value: Decimal | None) -> Decimal | None:
        if value is not None:
            check_finite_json(value)
        return value


class UsageSummary(ContractModel):
    """Honest aggregate summary separating priced and unpriced metering events."""

    total_events: int = Field(ge=0)
    priced_events: int = Field(ge=0)
    unpriced_events: int = Field(ge=0)
    total_cost_usd: Decimal = Field(default=Decimal("0"), ge=Decimal("0"))
    total_input_tokens: int = Field(ge=0)
    total_output_tokens: int = Field(ge=0)
    high_water_utc: datetime | None = None

    @field_validator("total_cost_usd")
    @classmethod
    def _validate_total_cost(cls, value: Decimal) -> Decimal:
        check_finite_json(value)
        return value

    @model_validator(mode="after")
    def _validate_counts(self) -> UsageSummary:
        if self.priced_events + self.unpriced_events != self.total_events:
            raise ValueError("priced_events + unpriced_events must equal total_events")
        return self
