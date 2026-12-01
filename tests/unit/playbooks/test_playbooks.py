"""Unit tests for Raildeck core playbooks, validator-only rubrics, and URI resolver."""

from __future__ import annotations

import gzip
import hashlib
import io
import tarfile
from pathlib import Path

import pytest

from raildeck.playbooks import (
    CANONICAL_STAGE_IDS,
    CORE_ROLES,
    CORE_SKILL_IDS,
    VALIDATOR_ROLES,
    PlaybookDoc,
    PlaybookNotFoundError,
    RubricAccessError,
    list_playbooks,
    load_core_role,
    load_core_skill,
    load_operating_standard,
    load_stage_playbook,
    load_stage_rubric,
    normalize_stage_id,
    resolve_playbook_uri,
)

PLAYBOOKS_DIR = Path(__file__).resolve().parents[3] / "src" / "raildeck" / "playbooks"

LEGACY_FORBIDDEN_SUBSTRINGS = (
    ".rstack/",
    "rstack memory append",
    "RSTACK_RUN_DIR",
    "rstack-agents",
    "~/.rstack",
    ".gstack/",
    "gstack-upgrade",
    "canvas-design",
)


@pytest.mark.unit
def test_load_operating_standard_and_core_roles() -> None:
    std = load_operating_standard()
    assert isinstance(std, PlaybookDoc)
    assert std.uri == "raildeck://playbook/operating-standard"
    assert std.kind == "operating-standard"
    assert std.id == "operating-standard"
    assert std.bytes_len == len(std.content.encode("utf-8"))
    assert std.sha256 == hashlib.sha256(std.content.encode("utf-8")).hexdigest()
    assert "EvidenceStore" in std.content
    assert "DecisionQueueStore" in std.content

    for role in CORE_ROLES:
        doc = load_core_role(role)
        assert doc.uri == f"raildeck://playbook/core/{role}"
        assert doc.kind == "core"
        assert doc.id == role
        assert doc.bytes_len > 500
        assert doc.title

    with pytest.raises(PlaybookNotFoundError):
        load_core_role("nonexistent-role")


@pytest.mark.unit
def test_load_all_15_stages_and_suffix_normalization() -> None:
    assert len(CANONICAL_STAGE_IDS) == 15
    for stage_id in CANONICAL_STAGE_IDS:
        doc = load_stage_playbook(stage_id)
        assert doc.uri == f"raildeck://playbook/stage/{stage_id}"
        assert doc.kind == "stage"
        assert doc.id == stage_id
        assert 1_000 <= doc.bytes_len <= 12_288
        assert stage_id in doc.content

    # Task suffixes (.initial / .final / .approve) normalize cleanly to base stage
    assert normalize_stage_id("04-planning.approve") == "04-planning"
    assert normalize_stage_id("12-security-threat-model.initial") == "12-security-threat-model"
    assert normalize_stage_id("13-compliance-checker.final") == "13-compliance-checker"
    assert normalize_stage_id("14-cost-estimation.final") == "14-cost-estimation"

    assert load_stage_playbook("04-planning.approve") == load_stage_playbook("04-planning")
    assert load_stage_playbook("12-security-threat-model.final") == load_stage_playbook(
        "12-security-threat-model"
    )

    for bad in ("99-unknown", "../operating-standard", "07-code.evil", ""):
        with pytest.raises(PlaybookNotFoundError):
            load_stage_playbook(bad)


@pytest.mark.unit
@pytest.mark.parametrize("denied_role", ["builder", "orchestrator", "user", "guest", "", "BUILDER"])
def test_rubric_anti_leak_blocks_non_validators(denied_role: str) -> None:
    for stage_id in ("00-environment", "06-architecture", "07-code", "12-security-threat-model"):
        with pytest.raises(RubricAccessError) as exc_info:
            load_stage_rubric(stage_id, caller_role=denied_role)
        assert isinstance(exc_info.value, PermissionError)

        with pytest.raises(RubricAccessError):
            resolve_playbook_uri(
                f"raildeck://playbook/rubric/{stage_id}",
                caller_role=denied_role,
            )

    with pytest.raises(RubricAccessError):
        list_playbooks(include_rubrics=True, caller_role=denied_role)


@pytest.mark.unit
@pytest.mark.parametrize("allowed_role", sorted(VALIDATOR_ROLES))
def test_rubric_allows_authorized_checker_roles(allowed_role: str) -> None:
    for stage_id in CANONICAL_STAGE_IDS:
        rubric = load_stage_rubric(stage_id, caller_role=allowed_role)
        assert rubric.uri == f"raildeck://playbook/rubric/{stage_id}"
        assert rubric.kind == "rubric"
        assert rubric.id == stage_id
        assert "VALIDATOR-ONLY" in rubric.content
        assert rubric.bytes_len > 800

    # Suffix normalization works on rubrics too
    assert load_stage_rubric(
        "12-security-threat-model.final", caller_role=allowed_role
    ) == load_stage_rubric("12-security-threat-model", caller_role=allowed_role)


@pytest.mark.unit
def test_load_all_6_core_skills() -> None:
    assert len(CORE_SKILL_IDS) == 6
    for skill_id in CORE_SKILL_IDS:
        doc = load_core_skill(skill_id)
        assert doc.uri == f"raildeck://skill/{skill_id}"
        assert doc.kind == "skill"
        assert doc.id == skill_id
        assert doc.bytes_len > 1_000
        assert doc.title

    with pytest.raises(PlaybookNotFoundError):
        load_core_skill("docx")


@pytest.mark.unit
def test_resolve_playbook_uri_all_schemes() -> None:
    assert resolve_playbook_uri("raildeck://playbook/operating-standard") == (
        load_operating_standard()
    )
    assert resolve_playbook_uri("raildeck://playbook/core/builder") == load_core_role("builder")
    assert resolve_playbook_uri("raildeck://playbook/stage/07-code") == load_stage_playbook(
        "07-code"
    )
    assert resolve_playbook_uri("raildeck://playbook/stage/04-planning.approve") == (
        load_stage_playbook("04-planning")
    )
    assert resolve_playbook_uri("raildeck://skill/investigate") == load_core_skill("investigate")
    assert resolve_playbook_uri(
        "raildeck://playbook/rubric/07-code", caller_role="validator"
    ) == load_stage_rubric("07-code", caller_role="validator")

    for bad_uri in (
        "https://example.com/playbook",
        "raildeck://playbook/stage/../operating-standard",
        "raildeck://playbook/unknown/foo",
        "raildeck://skill/gstack-upgrade",
        "",
    ):
        with pytest.raises(PlaybookNotFoundError):
            resolve_playbook_uri(bad_uri)


@pytest.mark.unit
def test_list_playbooks_metadata_without_bodies() -> None:
    public_catalog = list_playbooks()
    # 1 operating-standard + 3 core + 15 stages + 7 lenses + 6 skills = 32
    assert len(public_catalog) == 32
    assert len(list_playbooks(include_lenses=False)) == 25
    assert all("content" not in item for item in public_catalog)
    assert all(item["kind"] != "rubric" for item in public_catalog)
    assert all(len(str(item["sha256"])) == 64 for item in public_catalog)

    full_catalog = list_playbooks(include_rubrics=True, caller_role="validator")
    # 32 public + 15 validator-only rubrics = 47
    assert len(full_catalog) == 47
    rubric_items = [item for item in full_catalog if item["kind"] == "rubric"]
    assert len(rubric_items) == 15
    assert all(item["visibility"] == "validator_only" for item in rubric_items)


@pytest.mark.unit
def test_zero_legacy_boilerplate_and_size_budget() -> None:
    md_files = sorted(PLAYBOOKS_DIR.rglob("*.md"))
    # 1 operating-standard + 3 core + 15 stages + 15 rubrics + 7 lenses + 6 skills = 47 files
    assert len(md_files) == 47
    seen_digests: dict[str, str] = {}
    for md_path in md_files:
        text = md_path.read_text(encoding="utf-8")
        rel = md_path.relative_to(PLAYBOOKS_DIR).as_posix()
        for forbidden in LEGACY_FORBIDDEN_SUBSTRINGS:
            assert forbidden not in text, f"Forbidden legacy string {forbidden!r} in {rel}"
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        assert digest not in seen_digests, (
            f"Duplicate playbook content: {rel} == {seen_digests[digest]}"
        )
        seen_digests[digest] = rel

    # Total gzipped tar of src/raildeck/playbooks/ MUST stay <= 140 KiB
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for path in sorted(PLAYBOOKS_DIR.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts:
                tf.add(path, arcname=path.relative_to(PLAYBOOKS_DIR).as_posix())
    gz_bytes = len(gzip.compress(buf.getvalue(), compresslevel=9))
    assert gz_bytes <= 140 * 1024, f"Playbooks bundle too large: {gz_bytes} B gzipped"
