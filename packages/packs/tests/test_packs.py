"""Unit tests for the optional SPDX-clean raildeck-packs playbook distribution."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
from raildeck_packs import (
    EXCLUDED_OBSOLETE_SKILLS,
    PERMANENTLY_EXCLUDED_SKILLS,
    SPDX_ALLOWLIST,
    excluded_skills,
    get_compliance_map,
    get_pack,
    get_skill,
    get_skill_body,
    get_specialist,
    get_specialist_body,
    list_packs,
    list_skills,
    list_specialists,
    search_catalog,
    verify_spdx_clean,
)
from raildeck_packs.catalog import _read_verified_content

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
CONTENT_ROOT = PACKAGE_ROOT / "src" / "raildeck_packs" / "content"
REPO_ROOT = PACKAGE_ROOT.parents[1]
EXPECTED_PACK_IDS = {
    "attestations",
    "compliance-iso-42001",
    "compliance-nist-ai-rmf",
    "cross-harness-review",
    "dor-basic",
    "dor-enterprise",
    "drift-detection",
    "untrusted-pr-gate",
}
FORBIDDEN_LEGACY_PATTERNS = (
    r"\brstack\b",
    r"\.rstack",
    r"rstack memory",
    r"\bgstack\b",
    r"pi-coding-agent",
    r"\bnpx pi\b",
    r"~/\.pi/",
    r"~/\.claude",
    r"~/\.codex",
    r"CLAUDE_SKILL_DIR",
    r"AskUserQuestion",
    r"cat \[package-local path\]",
)
FORBIDDEN_BINARY_EXTS = {
    ".ttf",
    ".otf",
    ".woff",
    ".woff2",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".zip",
    ".tar",
    ".gz",
    ".glb",
    ".pdf",
    ".docx",
    ".pptx",
    ".xlsx",
}


def test_packs_catalog_completeness_isolation_and_clean_prose() -> None:
    packs = list_packs()
    assert len(packs) == 8
    assert {p["id"] for p in packs} == EXPECTED_PACK_IDS
    for pack in packs:
        assert "rstack" not in pack["description"].lower()
        assert ".rstack" not in pack["description"].lower()

    dor = get_pack("dor-enterprise")
    assert dor["enforcement"] == "blocking"
    assert dor["license"] in SPDX_ALLOWLIST
    assert dor["source_kind"] == "governance_pack"

    dor["title"] = "tampered"
    assert get_pack("dor-enterprise")["title"] != "tampered"

    with pytest.raises(KeyError):
        get_pack("nonexistent-pack")


def test_skills_catalog_excludes_arr_and_obsolete_and_serves_real_markdown() -> None:
    skills = list_skills()
    assert len(skills) >= 80
    skill_ids = {s["id"] for s in skills}

    all_forbidden = PERMANENTLY_EXCLUDED_SKILLS | EXCLUDED_OBSOLETE_SKILLS
    assert skill_ids.isdisjoint(all_forbidden)
    for forbidden in sorted(all_forbidden):
        assert forbidden not in skill_ids
        with pytest.raises(KeyError):
            get_skill(forbidden)
        with pytest.raises(KeyError):
            get_skill_body(forbidden)

    excluded = excluded_skills()
    assert all_forbidden.issubset(set(excluded))
    for arr_id in PERMANENTLY_EXCLUDED_SKILLS:
        assert excluded[arr_id]["permanent"] is True
        assert "Anthropic" in excluded[arr_id]["reason"]

    testing_skills = list_skills(stage="08-testing")
    assert len(testing_skills) >= 10
    assert all("08-testing" in s["stage_ids"] for s in testing_skills)
    assert list_skills(stage="08-TESTING") == testing_skills
    assert list_skills(stage="99-nonexistent") == []

    assert get_skill("mcp-builder")["license"] == "Apache-2.0"
    assert get_skill("code-review-pr")["license"] == "MIT"
    assert get_skill("api-security-best-practices")["collection"] == "security-compliance"

    # Every skill has a real, non-empty, SHA-256-verified Markdown body.
    for entry in skills:
        body = get_skill_body(entry["id"])
        assert len(body.strip()) >= 500
        assert hashlib.sha256(body.encode("utf-8")).hexdigest() == entry["sha256"]


def test_specialists_catalog_and_verified_markdown_bodies() -> None:
    specialists = list_specialists()
    assert 25 <= len(specialists) <= 45
    spec_ids = {s["id"] for s in specialists}
    assert {"code-reviewer", "security-auditor", "backend-architect", "kubernetes-specialist"} <= (
        spec_ids
    )

    arch_specs = list_specialists(stage="06-architecture")
    assert len(arch_specs) >= 8
    assert list_specialists(stage="06-ARCHITECTURE") == arch_specs
    assert list_specialists(stage="99-nonexistent") == []

    reviewer = get_specialist("code-reviewer")
    assert reviewer["role_class"] == "reviewer"
    reviewer["domain"] = "tampered"
    assert get_specialist("code-reviewer")["domain"] != "tampered"

    for spec in specialists:
        body = get_specialist_body(spec["id"])
        assert "## Voice" in body or "## Workflow" in body
        assert len(body.strip()) >= 500
        assert hashlib.sha256(body.encode("utf-8")).hexdigest() == spec["sha256"]

    with pytest.raises(KeyError):
        get_specialist("nonexistent-specialist")
    with pytest.raises(KeyError):
        get_specialist_body("nonexistent-specialist")


def test_compliance_maps_real_markdown_and_aliases() -> None:
    iso_full = get_compliance_map("compliance-iso-42001")
    iso_short = get_compliance_map("iso-42001")
    assert iso_full == iso_short
    assert "ISO/IEC 42001:2023" in iso_full
    assert "EvidenceStore" in iso_full
    assert "PolicyBroker" in iso_full

    nist_full = get_compliance_map("compliance-nist-ai-rmf")
    nist_short = get_compliance_map("nist-ai-rmf")
    assert nist_full == nist_short
    assert "GOVERN" in nist_full
    assert "MEASURE" in nist_full
    assert "EvidenceStore" in nist_full

    with pytest.raises(KeyError):
        get_compliance_map("compliance-nonexistent")


def test_sha256_integrity_and_path_traversal_guards() -> None:
    with pytest.raises(ValueError, match="SHA-256 integrity mismatch"):
        _read_verified_content("content/compliance/iso-42001.md", "0" * 64)
    with pytest.raises(ValueError, match="Invalid pack content path"):
        _read_verified_content("../manifest.json", "0" * 64)
    with pytest.raises(ValueError, match="Invalid pack content path"):
        _read_verified_content("content/../manifest.json", "0" * 64)
    with pytest.raises(ValueError, match="Invalid pack content path"):
        _read_verified_content("/etc/passwd", "0" * 64)


def test_content_directory_zero_legacy_leaks_and_zero_binaries() -> None:
    all_files = sorted(p for p in CONTENT_ROOT.rglob("*") if p.is_file())
    assert len(all_files) >= 120
    for path in all_files:
        assert path.suffix.lower() == ".md", f"Non-Markdown file found: {path}"
        assert path.suffix.lower() not in FORBIDDEN_BINARY_EXTS
        assert path.name != "SKILL.md", f"Unexpected SKILL.md filename: {path}"
        text = path.read_text(encoding="utf-8")
        assert len(text.strip()) >= 500, f"Stub file too small: {path}"
        for pattern in FORBIDDEN_LEGACY_PATTERNS:
            assert not re.search(pattern, text, re.I), (
                f"Legacy leak matching {pattern!r} in {path.relative_to(CONTENT_ROOT)}"
            )


def test_search_catalog_ranking_stage_filter_and_limits() -> None:
    owasp_hits = search_catalog("security-owasp", limit=5)
    assert owasp_hits
    assert owasp_hits[0]["id"] == "security-owasp"
    assert owasp_hits[0]["kind"] == "skill"
    assert owasp_hits[0]["score"] >= 100

    k8s_hits = search_catalog("kubernetes", limit=5)
    assert any(h["id"] == "kubernetes-specialist" and h["kind"] == "specialist" for h in k8s_hits)

    iso_hits = search_catalog("iso-42001", limit=5)
    assert any(h["id"] == "compliance-iso-42001" and h["kind"] == "pack" for h in iso_hits)

    staged = search_catalog("database", stage="06-architecture", limit=10)
    assert staged
    assert all("06-architecture" in h["stage_ids"] for h in staged)

    assert len(search_catalog("", stage="08-testing", limit=5)) == 5
    assert search_catalog("anything", limit=0) == []
    assert search_catalog("zzzz-nonexistent-qvzx-999", limit=5) == []


def test_verify_spdx_clean_passes_and_checks_manifest_file() -> None:
    report = verify_spdx_clean()
    assert report["ok"] is True
    assert report["pack_count"] == 8
    assert report["skill_count"] == len(list_skills())
    assert report["specialist_count"] == len(list_specialists())
    assert report["compliance_map_count"] == 2
    assert report["excluded_count"] >= len(PERMANENTLY_EXCLUDED_SKILLS | EXCLUDED_OBSOLETE_SKILLS)
    assert report["content_verified"] is True
    assert set(report["licenses"]).issubset(SPDX_ALLOWLIST)

    manifest_path = PACKAGE_ROOT / "src" / "raildeck_packs" / "manifest.json"
    raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert "EXCLUDED_AUDIT" in raw
    assert "EXCLUDED_SKILLS" in raw
    assert (PERMANENTLY_EXCLUDED_SKILLS | EXCLUDED_OBSOLETE_SKILLS).issubset(
        set(raw["EXCLUDED_AUDIT"])
    )


def test_packs_wheel_under_1500_kib_zero_deps_zero_binaries_and_zero_core_bloat(
    tmp_path: Path,
) -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "build",
            "--wheel",
            "--no-isolation",
            "--outdir",
            str(tmp_path),
            str(PACKAGE_ROOT),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    wheels = list(tmp_path.glob("raildeck_packs-*.whl"))
    assert len(wheels) == 1
    wheel_path = wheels[0]
    assert wheel_path.stat().st_size < int(1.5 * 1024 * 1024)

    with zipfile.ZipFile(wheel_path) as zf:
        names = set(zf.namelist())
        assert "raildeck_packs/__init__.py" in names
        assert "raildeck_packs/catalog.py" in names
        assert "raildeck_packs/manifest.json" in names
        assert "raildeck_packs/content/compliance/iso-42001.md" in names
        assert "raildeck_packs/content/compliance/nist-ai-rmf.md" in names
        assert any(n.startswith("raildeck_packs/content/skills/") for n in names)
        assert any(n.startswith("raildeck_packs/content/specialists/") for n in names)
        assert not any(Path(n).suffix.lower() in FORBIDDEN_BINARY_EXTS for n in names)
        assert not any(n.startswith("raildeck/") for n in names)

        meta_names = [n for n in names if n.endswith(".dist-info/METADATA")]
        assert len(meta_names) == 1
        meta_text = zf.read(meta_names[0]).decode("utf-8")
        assert "Requires-Dist:" not in meta_text

        manifest_data = json.loads(zf.read("raildeck_packs/manifest.json").decode("utf-8"))
        wheel_skill_ids = {s["id"] for s in manifest_data["skills"]}
        assert wheel_skill_ids.isdisjoint(PERMANENTLY_EXCLUDED_SKILLS | EXCLUDED_OBSOLETE_SKILLS)

    # Verify zero raildeck_packs bytes leak into core raildeck wheel.
    core_dir = tmp_path / "core"
    core_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "build",
            "--wheel",
            "--no-isolation",
            "--outdir",
            str(core_dir),
            str(REPO_ROOT),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert core_proc.returncode == 0, core_proc.stderr
    core_wheels = list(core_dir.glob("raildeck-*.whl"))
    assert len(core_wheels) == 1
    with zipfile.ZipFile(core_wheels[0]) as core_zf:
        core_names = core_zf.namelist()
        assert not any("raildeck_packs" in n for n in core_names)
        assert not any(n.lower().endswith(".glb") for n in core_names)
