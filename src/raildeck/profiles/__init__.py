"""Digest-pinned core stage profiles for Raildeck."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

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
    "DEFAULT_PROFILES_PATH",
    "DEFAULT_PROFILES_SHA256",
    "load_default_profiles",
]
