"""SPDX-verified catalog & scrubbed Markdown playbooks for optional Raildeck packs."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import re
from functools import lru_cache
from importlib import resources
from typing import Any, Final

SPDX_ALLOWLIST: Final[frozenset[str]] = frozenset(
    {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "CC-BY-4.0"}
)
PERMANENTLY_EXCLUDED_SKILLS: Final[frozenset[str]] = frozenset({"docx", "pdf", "pptx", "xlsx"})
EXCLUDED_OBSOLETE_SKILLS: Final[frozenset[str]] = frozenset(
    {
        "gstack-upgrade",
        "connect-chrome",
        "browse",
        "autoplan",
        "careful",
        "freeze",
        "unfreeze",
        "guard",
        "sdlc-resume",
        "pipeline",
        "ship",
        "land-and-deploy",
        "brand-guidelines",
        "canvas-design",
        "slack-gif-creator",
        "algorithmic-art",
        "theme-factory",
        "internal-comms",
        "claude-api",
    }
)
_REQUIRED_ENTRY_FIELDS: Final[tuple[str, ...]] = (
    "id",
    "name",
    "description",
    "stage_ids",
    "license",
    "source_kind",
)
_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"[a-z0-9]+")


@lru_cache(maxsize=1)
def _load_manifest() -> dict[str, Any]:
    raw_text = resources.files("raildeck_packs").joinpath("manifest.json").read_text(
        encoding="utf-8"
    )
    data = json.loads(raw_text)
    if not isinstance(data, dict):
        raise ValueError("raildeck_packs manifest.json must be a JSON object.")
    return data


def _read_verified_content(content_path: str, expected_sha256: str) -> str:
    parts = [p for p in content_path.split("/") if p]
    if (
        not parts
        or parts[0] != "content"
        or "\\" in content_path
        or content_path.startswith("/")
        or any(p in {".", ".."} for p in parts)
    ):
        raise ValueError(f"Invalid pack content path: {content_path!r}")

    node = resources.files("raildeck_packs")
    for part in parts:
        node = node.joinpath(part)
    raw_bytes = node.read_bytes()
    if not raw_bytes.strip():
        raise ValueError(f"Pack content file is empty: {content_path!r}")
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    if not expected_sha256 or not hmac.compare_digest(actual_sha, expected_sha256):
        raise ValueError(
            f"SHA-256 integrity mismatch for {content_path!r}: "
            f"expected {expected_sha256!r}, got {actual_sha!r}"
        )
    return raw_bytes.decode("utf-8")


def _filter_by_stage(entries: list[dict[str, Any]], stage: str | None) -> list[dict[str, Any]]:
    if stage is None:
        return copy.deepcopy(list(entries))
    stage_key = stage.strip().lower()
    matched = [
        entry
        for entry in entries
        if stage_key in {str(st).lower() for st in entry.get("stage_ids", [])}
    ]
    return copy.deepcopy(matched)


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
    return _filter_by_stage(list(_load_manifest().get("skills", [])), stage)


def get_skill(skill_id: str) -> dict[str, Any]:
    """Return a single SPDX-allowlisted skill descriptor by ID."""
    target = skill_id.strip()
    for skill in _load_manifest().get("skills", []):
        if skill.get("id") == target:
            return copy.deepcopy(dict(skill))
    raise KeyError(f"Unknown or excluded skill: {skill_id!r}")


def get_skill_body(skill_id: str) -> str:
    """Read and SHA-256-verify the scrubbed Markdown body of a skill playbook."""
    entry = get_skill(skill_id)
    return _read_verified_content(str(entry.get("content_path", "")), str(entry.get("sha256", "")))


def list_specialists(stage: str | None = None) -> list[dict[str, Any]]:
    """Return copies of curated specialist descriptors, optionally filtered by SDLC stage ID."""
    return _filter_by_stage(list(_load_manifest().get("specialists", [])), stage)


def get_specialist(specialist_id: str) -> dict[str, Any]:
    """Return a single curated specialist descriptor by ID."""
    target = specialist_id.strip()
    for spec in _load_manifest().get("specialists", []):
        if spec.get("id") == target:
            return copy.deepcopy(dict(spec))
    raise KeyError(f"Unknown specialist: {specialist_id!r}")


def get_specialist_body(specialist_id: str) -> str:
    """Read and SHA-256-verify the scrubbed Markdown body of a specialist playbook."""
    entry = get_specialist(specialist_id)
    return _read_verified_content(str(entry.get("content_path", "")), str(entry.get("sha256", "")))


def get_compliance_map(pack_id: str) -> str:
    """Read and SHA-256-verify a compliance clause-mapping Markdown document by pack ID or alias."""
    target = pack_id.strip().lower()
    for cmap in _load_manifest().get("compliance_maps", []):
        cid = str(cmap.get("id", "")).lower()
        aliases = {str(a).lower() for a in cmap.get("aliases", [])}
        if target == cid or target in aliases:
            return _read_verified_content(
                str(cmap.get("content_path", "")),
                str(cmap.get("sha256", "")),
            )
    raise KeyError(f"Unknown compliance mapping pack: {pack_id!r}")


def excluded_skills() -> dict[str, dict[str, Any]]:
    """Return the deterministic exclusion audit table recorded in manifest.json."""
    manifest = _load_manifest()
    raw = manifest.get("EXCLUDED_AUDIT") or manifest.get("EXCLUDED_SKILLS") or {}
    if not isinstance(raw, dict):
        raise ValueError("manifest.json EXCLUDED_AUDIT must be an object.")
    return copy.deepcopy(raw)


def _score_entry(
    entry: dict[str, Any],
    query_norm: str,
    tokens: list[str],
    stage_key: str | None,
) -> int:
    eid = str(entry.get("id", "")).lower()
    title_blob = " ".join(
        str(entry.get(k, "")).lower()
        for k in ("name", "title", "domain", "collection", "role_class")
    )
    desc_blob = str(entry.get("description", "")).lower()
    stages = {str(st).lower() for st in entry.get("stage_ids", [])}
    tags = {str(t).lower() for t in entry.get("stack_tags", [])}

    if not query_norm:
        return 10 if (stage_key is None or stage_key in stages) else 0

    score = 0
    if eid == query_norm:
        score += 100
    elif query_norm in eid:
        score += 45
    elif query_norm in title_blob:
        score += 25

    for tok in tokens:
        if tok in eid:
            score += 20
        if tok in title_blob:
            score += 12
        if tok in tags:
            score += 10
        if tok in desc_blob:
            score += 6
        if any(tok in st for st in stages):
            score += 8
    if score > 0 and stage_key is not None and stage_key in stages:
        score += 5
    return score


def search_catalog(
    query: str,
    *,
    stage: str | None = None,
    limit: int = 10,
) -> list[dict[str, Any]]:
    """Fast keyword search ranking across skills, specialists, and governance packs."""
    if limit <= 0:
        return []
    query_norm = query.strip().lower()
    tokens = _TOKEN_RE.findall(query_norm)
    stage_key = stage.strip().lower() if stage is not None else None
    manifest = _load_manifest()
    buckets: tuple[tuple[str, list[dict[str, Any]]], ...] = (
        ("skill", list(manifest.get("skills", []))),
        ("specialist", list(manifest.get("specialists", []))),
        ("pack", list(manifest.get("packs", []))),
    )

    ranked: list[tuple[int, str, str, dict[str, Any]]] = []
    for kind, items in buckets:
        for entry in _filter_by_stage(items, stage):
            score = _score_entry(entry, query_norm, tokens, stage_key)
            if score <= 0:
                continue
            item = copy.deepcopy(entry)
            item["kind"] = kind
            item["score"] = score
            ranked.append((score, kind, str(entry.get("id", "")), item))

    ranked.sort(key=lambda row: (-row[0], row[1], row[2]))
    return [row[3] for row in ranked[:limit]]


def _validate_entries(
    entries: list[dict[str, Any]],
    kind_label: str,
    forbidden_ids: frozenset[str],
    *,
    require_content: bool,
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
            raise ValueError(f"Forbidden excluded entry present in {kind_label}: {eid!r}")
        spdx = str(entry["license"])
        if spdx not in SPDX_ALLOWLIST:
            raise ValueError(f"{kind_label} {eid!r} has non-allowlisted SPDX license {spdx!r}")
        if require_content:
            _read_verified_content(str(entry.get("content_path", "")), str(entry.get("sha256", "")))
            tier = str(entry.get("routing_tier", ""))
            if tier not in {"daily", "library"}:
                raise ValueError(f"{kind_label} {eid!r} has invalid routing_tier: {tier!r}")
            tags = entry.get("stack_tags")
            if not isinstance(tags, list) or not tags:
                raise ValueError(f"{kind_label} {eid!r} must declare non-empty stack_tags.")
        seen_ids.add(eid)
        licenses.add(spdx)
    return licenses


def verify_spdx_clean() -> dict[str, Any]:
    """Assert 0 excluded entries, allowlisted SPDX licenses, and SHA-256 content integrity."""
    manifest = _load_manifest()
    excluded = excluded_skills()
    mandatory = PERMANENTLY_EXCLUDED_SKILLS | EXCLUDED_OBSOLETE_SKILLS
    missing_mandatory = sorted(mandatory - set(excluded))
    if missing_mandatory:
        raise ValueError(f"EXCLUDED_AUDIT missing mandatory exclusions: {missing_mandatory}")
    for skill_id, meta in excluded.items():
        if not isinstance(meta, dict) or not str(meta.get("reason", "")).strip():
            raise ValueError(f"EXCLUDED_AUDIT[{skill_id!r}] must record a non-empty reason.")

    forbidden_ids = mandatory | frozenset(excluded)
    packs = manifest.get("packs", [])
    skills = manifest.get("skills", [])
    specialists = manifest.get("specialists", [])
    compliance_maps = manifest.get("compliance_maps", [])
    if not all(isinstance(x, list) for x in (packs, skills, specialists, compliance_maps)):
        raise ValueError("manifest.json catalog sections must be lists.")

    all_licenses = (
        _validate_entries(packs, "pack", forbidden_ids, require_content=False)
        | _validate_entries(skills, "skill", forbidden_ids, require_content=True)
        | _validate_entries(specialists, "specialist", forbidden_ids, require_content=True)
        | _validate_entries(compliance_maps, "compliance_map", forbidden_ids, require_content=True)
    )
    return {
        "ok": True,
        "pack_count": len(packs),
        "skill_count": len(skills),
        "specialist_count": len(specialists),
        "compliance_map_count": len(compliance_maps),
        "excluded_count": len(excluded),
        "content_verified": True,
        "licenses": sorted(all_licenses),
    }
