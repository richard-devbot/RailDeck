"""Digest-pinned core stage profiles, SDLC-15 DAG, Business Flex, and governance packs."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from raildeck.profiles.loader import (
    BUSINESS_FLEX_PATH,
    BUSINESS_FLEX_SHA256,
    GOVERNANCE_PACKS_PATH,
    GOVERNANCE_PACKS_SHA256,
    SDLC15_DAG_PATH,
    SDLC15_DAG_SHA256,
    expand_dag_to_tasks,
    load_business_flex_profiles,
    load_governance_packs,
    load_sdlc15_dag,
)

DEFAULT_PROFILES_PATH = Path(__file__).resolve().parent / "default_profiles.json"
DEFAULT_PROFILES_SHA256 = "eb82ace7e59c6f5b14ddc1f385d98b29d7cbc9fd81fc48dd794497bd4b535436"


def load_default_profiles(path: Path | None = None) -> dict[str, Any]:
    """Load `default_profiles.json` after verifying its pinned SHA-256 digest."""
    target = DEFAULT_PROFILES_PATH if path is None else path
    raw = target.read_bytes()
    actual = hashlib.sha256(raw).hexdigest()
    if actual != DEFAULT_PROFILES_SHA256:
        raise ValueError(
            f"Profile digest mismatch for {target.name}: "
            f"expected {DEFAULT_PROFILES_SHA256}, got {actual}",
        )
    data: dict[str, Any] = json.loads(raw.decode("utf-8"))
    return data


__all__ = [
    "BUSINESS_FLEX_PATH",
    "BUSINESS_FLEX_SHA256",
    "DEFAULT_PROFILES_PATH",
    "DEFAULT_PROFILES_SHA256",
    "GOVERNANCE_PACKS_PATH",
    "GOVERNANCE_PACKS_SHA256",
    "SDLC15_DAG_PATH",
    "SDLC15_DAG_SHA256",
    "expand_dag_to_tasks",
    "load_business_flex_profiles",
    "load_default_profiles",
    "load_governance_packs",
    "load_sdlc15_dag",
]
