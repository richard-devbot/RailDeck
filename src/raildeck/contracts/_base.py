"""Shared frozen Pydantic contract base and canonical helpers (Layer 1)."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict

from raildeck.contracts._canonical import (
    canonical_json_bytes,
    canonical_sha256,
    check_finite_json,
    sha256_hex,
    utc_now,
)


class ContractModel(BaseModel):
    """Immutable, strict-boundary Pydantic v2 base model for Layer 1 contracts."""

    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        allow_inf_nan=False,
        validate_default=True,
    )


__all__ = [
    "ContractModel",
    "canonical_json_bytes",
    "canonical_sha256",
    "check_finite_json",
    "sha256_hex",
    "utc_now",
]
