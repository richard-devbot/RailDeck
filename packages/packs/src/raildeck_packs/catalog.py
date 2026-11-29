"""SPDX-verified compiled catalog of optional Raildeck governance packs and skills."""

from __future__ import annotations

import copy
import json
from functools import lru_cache
from importlib import resources
from typing import Any, Final

SPDX_ALLOWLIST: Final[frozenset[str]] = frozenset(
    {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "CC-BY-4.0"}
)
PERMANENTLY_EXCLUDED_SKILLS: Final[frozenset[str]] = frozenset({"docx", "pdf", "pptx", "xlsx"})
_REQUIRED_ENTRY_FIELDS: Final[tuple[str, ...]] = (
    "id",
    "name",
    "description",
    "stage_ids",
    "license",
    "source_kind",
)


@lru_cache(maxsize=1)
def _load_manifest() -> dict[str, Any]:
    raw_text = resources.files("raildeck_packs").joinpath("manifest.json").read_text(
        encoding="utf-8"
    )
    data = json.loads(raw_text)
    if not isinstance(data, dict):
        raise ValueError("raildeck_packs manifest.json must be a JSON object.")
    return data


def list_packs() -> list[dict[str, Any]]:
    """Return copies of all compiled governance pack descriptors."""
    return copy.deepcopy(list(_load_manifest().get("packs", [])))


def get_pack(pack_id: str) -> dict[str, Any]:
    """Return a single governance pack descriptor by ID."""
    target = pack_id.strip()
    for pack in _load_manifest().get("packs", []):
        if pack.get("id") == target:
            return copy.deepcopy(dict(pack))
    raise KeyError(f"Unknown governance pack: {pack_id!r}")


def list_skills(stage: str | None = None) -> list[dict[str, Any]]:
    """Return copies of all SPDX-allowlisted skills, optionally filtered by SDLC stage ID."""
    skills = _load_manifest().get("skills", [])
    if stage is None:
        return copy.deepcopy(list(skills))
    stage_key = stage.strip().lower()
    matched = [s for s in skills if stage_key in {str(st).lower() for st in s.get("stage_ids", [])}]
    return copy.deepcopy(matched)


def get_skill(skill_id: str) -> dict[str, Any]:
    """Return a single SPDX-allowlisted skill descriptor by ID."""
    target = skill_id.strip()
    for skill in _load_manifest().get("skills", []):
        if skill.get("id") == target:
            return copy.deepcopy(dict(skill))
    raise KeyError(f"Unknown or excluded skill: {skill_id!r}")


def excluded_skills() -> dict[str, dict[str, Any]]:
    """Return the deterministic exclusion audit table recorded in manifest.json."""
    raw = _load_manifest().get("EXCLUDED_SKILLS", {})
    if not isinstance(raw, dict):
        raise ValueError("manifest.json EXCLUDED_SKILLS must be an object.")
    return copy.deepcopy(raw)


def _validate_entries(
    entries: list[dict[str, Any]],
    kind_label: str,
    forbidden_ids: frozenset[str],
) -> set[str]:
    seen_ids: set[str] = set()
    licenses: set[str] = set()
    for entry in entries:
        missing = [k for k in _REQUIRED_ENTRY_FIELDS if not entry.get(k)]
        if missing:
            raise ValueError(f"{kind_label} entry missing required fields: {missing}")
        eid = str(entry["id"])
        if eid in seen_ids:
            raise ValueError(f"Duplicate {kind_label} id: {eid!r}")
        if eid in forbidden_ids:
            raise ValueError(f"Forbidden excluded skill present in {kind_label}: {eid!r}")
        spdx = str(entry["license"])
        if spdx not in SPDX_ALLOWLIST:
            raise ValueError(f"{kind_label} {eid!r} has non-allowlisted SPDX license {spdx!r}")
        seen_ids.add(eid)
        licenses.add(spdx)
    return licenses


def verify_spdx_clean() -> dict[str, Any]:
    """Assert 0 excluded skills exist in catalog and every entry has an allowlisted SPDX license."""
    manifest = _load_manifest()
    excluded = excluded_skills()
    missing_mandatory = sorted(PERMANENTLY_EXCLUDED_SKILLS - set(excluded))
    if missing_mandatory:
        raise ValueError(f"EXCLUDED_SKILLS missing mandatory exclusions: {missing_mandatory}")
    for skill_id, meta in excluded.items():
        if not isinstance(meta, dict) or not str(meta.get("reason", "")).strip():
            raise ValueError(f"EXCLUDED_SKILLS[{skill_id!r}] must record a non-empty reason.")

    forbidden_ids = PERMANENTLY_EXCLUDED_SKILLS | frozenset(excluded)
    packs = manifest.get("packs", [])
    skills = manifest.get("skills", [])
    if not isinstance(packs, list) or not isinstance(skills, list):
        raise ValueError("manifest.json packs and skills must be lists.")

    pack_licenses = _validate_entries(packs, "pack", forbidden_ids)
    skill_licenses = _validate_entries(skills, "skill", forbidden_ids)
    return {
        "ok": True,
        "pack_count": len(packs),
        "skill_count": len(skills),
        "excluded_count": len(excluded),
        "licenses": sorted(pack_licenses | skill_licenses),
    }
