"""Unit tests for the optional SPDX-clean raildeck-packs distribution."""

from __future__ import annotations

import json
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
from raildeck_packs import (
    PERMANENTLY_EXCLUDED_SKILLS,
    SPDX_ALLOWLIST,
    excluded_skills,
    get_pack,
    get_skill,
    list_packs,
    list_skills,
    verify_spdx_clean,
)

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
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


def test_packs_catalog_completeness_and_isolation() -> None:
    packs = list_packs()
    assert len(packs) == 8
    assert {p["id"] for p in packs} == EXPECTED_PACK_IDS

    dor = get_pack("dor-enterprise")
    assert dor["enforcement"] == "blocking"
    assert dor["license"] in SPDX_ALLOWLIST
    assert dor["source_kind"] == "governance_pack"

    # Mutating returned copies must not pollute cached catalog.
    dor["title"] = "tampered"
    assert get_pack("dor-enterprise")["title"] != "tampered"

    with pytest.raises(KeyError):
        get_pack("nonexistent-pack")


def test_skills_catalog_excludes_anthropic_arr_and_filters_by_stage() -> None:
    skills = list_skills()
    assert len(skills) == 65
    skill_ids = {s["id"] for s in skills}

    # Permanent exclusion of Anthropic All-Rights-Reserved skills.
    assert skill_ids.isdisjoint(PERMANENTLY_EXCLUDED_SKILLS)
    for forbidden in ("docx", "pdf", "pptx", "xlsx"):
        assert forbidden not in skill_ids
        with pytest.raises(KeyError):
            get_skill(forbidden)

    excluded = excluded_skills()
    assert PERMANENTLY_EXCLUDED_SKILLS.issubset(set(excluded))
    for forbidden in PERMANENTLY_EXCLUDED_SKILLS:
        assert excluded[forbidden]["permanent"] is True
        assert "Anthropic" in excluded[forbidden]["reason"]

    # Stage filtering works cleanly and case-insensitively.
    testing_skills = list_skills(stage="08-testing")
    assert len(testing_skills) >= 5
    assert all("08-testing" in s["stage_ids"] for s in testing_skills)
    assert list_skills(stage="08-TESTING") == testing_skills
    assert list_skills(stage="99-nonexistent") == []

    # Apache-2.0 and MIT skills both resolve cleanly.
    assert get_skill("claude-api")["license"] == "Apache-2.0"
    assert get_skill("autoplan")["license"] == "MIT"


def test_verify_spdx_clean_passes_and_checks_manifest_file() -> None:
    report = verify_spdx_clean()
    assert report["ok"] is True
    assert report["pack_count"] == 8
    assert report["skill_count"] == 65
    assert report["excluded_count"] >= 4
    assert set(report["licenses"]).issubset(SPDX_ALLOWLIST)

    manifest_path = PACKAGE_ROOT / "src" / "raildeck_packs" / "manifest.json"
    raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert "EXCLUDED_SKILLS" in raw
    assert set(raw["EXCLUDED_SKILLS"]) >= {"docx", "pdf", "pptx", "xlsx"}


def test_packs_wheel_under_250_kib_zero_glb_zero_arr_and_zero_core_bloat(tmp_path: Path) -> None:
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
    assert wheel_path.stat().st_size < 250 * 1024

    with zipfile.ZipFile(wheel_path) as zf:
        names = set(zf.namelist())
        assert "raildeck_packs/__init__.py" in names
        assert "raildeck_packs/catalog.py" in names
        assert "raildeck_packs/manifest.json" in names
        assert not any(name.lower().endswith(".glb") for name in names)
        assert not any(name.startswith("raildeck/") for name in names)
        manifest_data = json.loads(zf.read("raildeck_packs/manifest.json").decode("utf-8"))
        wheel_skill_ids = {s["id"] for s in manifest_data["skills"]}
        assert wheel_skill_ids.isdisjoint({"docx", "pdf", "pptx", "xlsx"})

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
