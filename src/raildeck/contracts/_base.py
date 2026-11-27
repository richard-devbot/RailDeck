"""Shared frozen contract base and canonical hashing helpers (Layer 1)."""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from decimal import Decimal
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict


def utc_now() -> datetime:
    """Return the current UTC timestamp."""
    return datetime.now(UTC)


def check_finite_json(value: Any) -> Any:
    """Recursively reject NaN/Inf floats or Decimals inside arbitrary JSON data."""
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float value is forbidden")
        return value
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError("Non-finite Decimal value is forbidden")
        return value
    if isinstance(value, Mapping):
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError("JSON mapping keys must be strings")
            check_finite_json(v)
        return value
    if isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            check_finite_json(item)
        return value
    return value


def _normalize_value(value: Any) -> Any:
    """Convert Python/Pydantic values into canonical JSON-serializable structures."""
    check_finite_json(value)
    if isinstance(value, BaseModel):
        return _normalize_value(value.model_dump(mode="python"))
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Decimal):
        return format(value.normalize(), "f")
    if isinstance(value, datetime):
        dt = value.astimezone(UTC) if value.tzinfo is not None else value.replace(tzinfo=UTC)
        return dt.isoformat().replace("+00:00", "Z")
    if isinstance(value, Mapping):
        pairs = sorted(value.items(), key=lambda kv: str(kv[0]))
        return {str(k): _normalize_value(v) for k, v in pairs}
    if isinstance(value, (set, frozenset)):
        normalized = [_normalize_value(item) for item in value]
        return sorted(
            normalized,
            key=lambda item: json.dumps(item, sort_keys=True, separators=(",", ":")),
        )
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [_normalize_value(item) for item in value]
    return value


def canonical_json_bytes(value: Any) -> bytes:
    """Serialize any contract value to deterministic UTF-8 canonical JSON bytes."""
    normalized = _normalize_value(value)
    encoded = json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return encoded.encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def canonical_sha256(value: Any) -> str:
    """Return deterministic SHA-256 hex digest of a canonicalized contract value."""
    return sha256_hex(canonical_json_bytes(value))


class ContractModel(BaseModel):
    """Immutable, strict-boundary Pydantic v2 base model for Layer 1 contracts."""

    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        allow_inf_nan=False,
        validate_default=True,
    )
