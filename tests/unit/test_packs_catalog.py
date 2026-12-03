"""Unit tests for Phase 16A consolidated raildeck-packs catalog & 8-practice taxonomy."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from raildeck.playbooks.frontmatter import parse_frontmatter
from raildeck.playbooks.loader import CORE_SKILL_IDS
from raildeck.runtime.context.skill_router import DomainSkillRouter, RoutingRequest

REPO_ROOT = Path(__file__).resolve().parents[2]
PACKS_SRC = REPO_ROOT / "packages/packs/src"
PACKS_ROOT = PACKS_SRC / "raildeck_packs"

EXPECTED_PRACTICES: frozenset[str] = frozenset(
    {
        "product-delivery",
        "architecture-design",
        "app-engineering",
        "platform-infra-netsec",
        "qa-sdet-verification",
        "security-appsec-redteam",
        "grc-compliance-finops",
        "release-sre-delivery",
    }
)
CORE_LENS_DUPLICATES: frozenset[str] = frozenset(
    {"office-hours", "plan-ceo-review", "plan-design-review", "canary", "retro"}
)

pytestmark = pytest.mark.unit


@pytest.fixture
def packs_mod(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Import raildeck_packs directly from packages/packs/src without editable install."""
    if str(PACKS_SRC) not in sys.path:
        monkeypatch.syspath_prepend(str(PACKS_SRC))
    import raildeck_packs

    return raildeck_packs


def test_verify_spdx_clean_and_consolidated_counts(packs_mod: Any) -> None:
    report = packs_mod.verify_spdx_clean()
    assert report["ok"] is True
    assert report["content_verified"] is True
    assert report["pack_count"] == 8
    assert report["specialist_count"] == 31
    assert report["skill_count"] == 21
    assert report["compliance_map_count"] == 2
    assert report["practice_count"] == 8
    assert sum(report["practices"].values()) == 54
    assert set(report["practices"]) == EXPECTED_PRACTICES
    assert set(report["licenses"]) <= set(packs_mod.SPDX_ALLOWLIST)

    on_disk = list((PACKS_ROOT / "content").rglob("*.md"))
    assert len(on_disk) == 54


def test_canonical_practices_metadata_and_filtering(packs_mod: Any) -> None:
    assert set(packs_mod.CANONICAL_PRACTICES) == EXPECTED_PRACTICES
    assert packs_mod.CANONICAL_PRACTICE_IDS == EXPECTED_PRACTICES

    practices = packs_mod.list_practices()
    assert len(practices) == 8
    for row in practices:
        pid = row["id"]
        assert pid in EXPECTED_PRACTICES
        assert row["display_name"]
        assert row["org_equivalent"]
        assert row["authority_posture"]
        assert row["stage_ids"]
        sk = packs_mod.list_skills(practice=pid)
        sp = packs_mod.list_specialists(practice=pid)
        cm = packs_mod.list_compliance_maps(practice=pid)
        assert row["skill_count"] == len(sk)
        assert row["specialist_count"] == len(sp)
        assert row["compliance_map_count"] == len(cm)
        assert row["playbook_count"] == len(sk) + len(sp) + len(cm)
        assert row["playbook_count"] >= 4

    sec_skills = packs_mod.list_skills(practice="security-appsec-redteam")
    sec_specs = packs_mod.list_specialists(practice="security-appsec-redteam")
    assert {s["id"] for s in sec_skills} == {
        "auth-iam-zero-trust",
        "api-security-fuzzing",
        "supply-chain-sbom-audit",
    }
    assert {s["id"] for s in sec_specs} == {"appsec-threat-modeler", "redteam-pentester"}

    grc_maps = packs_mod.list_compliance_maps(practice="grc-compliance-finops")
    assert {c["id"] for c in grc_maps} == {"compliance-iso-42001", "compliance-nist-ai-rmf"}

    # Combined practice + stage filter and search_catalog practice scoping
    qa_08 = packs_mod.list_specialists(stage="08-testing", practice="qa-sdet-verification")
    assert len(qa_08) == 4
    hits = packs_mod.search_catalog("migration", practice="architecture-design", limit=5)
    assert hits and hits[0]["id"] == "legacy-strangler-migration"
    assert all(h["practice"] == "architecture-design" for h in hits)


def test_all_entries_populate_practice_role_class_not_for_and_sha256(packs_mod: Any) -> None:
    manifest = json.loads((PACKS_ROOT / "manifest.json").read_text(encoding="utf-8"))
    all_skills = packs_mod.list_skills()
    all_specs = packs_mod.list_specialists()
    all_cmaps = packs_mod.list_compliance_maps()

    for entry in all_skills + all_specs:
        assert entry["practice"] in EXPECTED_PRACTICES
        assert entry["role_class"] in packs_mod.VALID_ROLE_CLASSES
        assert isinstance(entry["not_for"], list) and len(entry["not_for"]) >= 2
        assert isinstance(entry["stack_tags"], list) and entry["stack_tags"]

    for entry in all_skills:
        body = packs_mod.get_skill_body(entry["id"])
        raw = body.encode("utf-8")
        assert 500 <= len(raw) <= 4096
        assert hashlib.sha256(raw).hexdigest() == entry["sha256"]
        meta, _ = parse_frontmatter(body)
        assert meta.practice == entry["practice"]
        assert meta.role_class == entry["role_class"]
        assert list(meta.not_for) == entry["not_for"]
        assert meta.status == "approved"

    for entry in all_specs:
        body = packs_mod.get_specialist_body(entry["id"])
        raw = body.encode("utf-8")
        assert 500 <= len(raw) <= 4096
        assert hashlib.sha256(raw).hexdigest() == entry["sha256"]
        meta, _ = parse_frontmatter(body)
        assert meta.practice == entry["practice"]
        assert meta.role_class == entry["role_class"]
        assert list(meta.not_for) == entry["not_for"]

    for entry in all_cmaps:
        assert entry["practice"] == "grc-compliance-finops"
        body = packs_mod.get_compliance_map(entry["id"])
        raw = body.encode("utf-8")
        assert 500 <= len(raw) <= 4096
        assert hashlib.sha256(raw).hexdigest() == entry["sha256"]

    assert "ISO/IEC 42001" in packs_mod.get_compliance_map("iso-42001")
    assert "NIST AI RMF" in packs_mod.get_compliance_map("nist-ai-rmf")
    assert manifest["schema_version"] == "2.2"


def test_zero_core_shadows_zero_cc_skills_and_excluded_audit(packs_mod: Any) -> None:
    skill_ids = {s["id"] for s in packs_mod.list_skills()}
    spec_ids = {s["id"] for s in packs_mod.list_specialists()}
    active_ids = skill_ids | spec_ids

    assert skill_ids.isdisjoint(set(CORE_SKILL_IDS))
    assert active_ids.isdisjoint(CORE_LENS_DUPLICATES)
    assert not any(eid.startswith("cc-skill-") for eid in active_ids)

    # Required new enterprise migration/testing/edge playbooks are present
    required_new = {
        "legacy-strangler-migration",
        "legacy-code-archaeology",
        "holdout-contract-testing",
    }
    assert required_new <= skill_ids
    assert "netsec-edge-gateway" in spec_ids

    excluded = packs_mod.excluded_skills()
    assert active_ids.isdisjoint(set(excluded))
    for lens_dup in CORE_LENS_DUPLICATES:
        assert excluded[lens_dup]["category"] == "core_lens_duplicate"
        assert excluded[lens_dup]["superseded_by"].startswith("raildeck://playbook/lens/")

    for old_id in (
        "api-patterns",
        "api-design",
        "bash-linux",
        "jira-expert",
        "cc-skill-coding-standards",
        "cc-skill-security-review",
        "security-auditor",
        "python-pro",
        "system-architect",
    ):
        assert excluded[old_id]["category"] == "consolidated_to_practice"
        assert excluded[old_id]["practice"] in EXPECTED_PRACTICES
        assert excluded[old_id]["consolidated_into"] in active_ids


def test_real_catalog_works_with_domain_skill_router(packs_mod: Any) -> None:
    router = DomainSkillRouter(packs_loader=lambda: packs_mod)
    builder_py = router.route(
        RoutingRequest("07-code", "builder", ("python", "fastapi", "rest"), "build fastapi api")
    )
    assert builder_py.packs_installed is True
    assert builder_py.skills

    val_sec = router.route(
        RoutingRequest(
            "12-security-threat-model",
            "validator",
            ("security", "rest"),
            "threat model",
        )
    )
    assert val_sec.packs_installed is True
    assert val_sec.skills
    # Validator must never receive builder-only specialists
    for doc in val_sec.skills:
        if doc.source == "raildeck-packs" and doc.kind == "specialist":
            spec = packs_mod.get_specialist(doc.id)
            assert spec["role_class"] != "builder"
