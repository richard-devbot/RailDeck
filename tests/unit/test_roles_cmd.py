"""Unit tests for `rdk roles` 2-second practice picker and `--practice` CLI filtering."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from raildeck.playbooks.frontmatter import CANONICAL_PRACTICES
from raildeck.surfaces.cli.app import main as cli_main

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[2]
PACKS_SRC = REPO_ROOT / "packages" / "packs" / "src"


def _run_rdk(args: list[str], *, with_packs: bool) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    if with_packs:
        existing = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{PACKS_SRC}{os.pathsep}{existing}" if existing else str(PACKS_SRC)
    else:
        env.pop("PYTHONPATH", None)
    return subprocess.run(
        [sys.executable, "-m", "raildeck.surfaces.cli.app", *args],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_roles_core_only_lists_all_eight_practices_gracefully(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with patch("raildeck.surfaces.cli.roles_cmd._load_packs_catalog", return_value=None):
        rc = cli_main(["roles", "--workspace", str(tmp_path), "--json"])
        payload = json.loads(capsys.readouterr().out)

    assert rc == 0
    assert payload["ok"] is True
    assert payload["packs_installed"] is False
    assert payload["count"] == 8
    returned_ids = {row["id"] for row in payload["practices"]}
    assert returned_ids == CANONICAL_PRACTICES
    for row in payload["practices"]:
        assert row["display_name"]
        assert row["authority_posture"]
        assert row["core_spine"]
        assert row["pack_specialists"] == []
        assert row["pack_skills"] == []


def test_roles_scans_workspace_skills_and_renders_text_matrix(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from raildeck.kernel.db import KernelDatabase
    from raildeck.kernel.workspace_skills import WorkspaceSkillStore
    from raildeck.runtime.skills import SkillDraftRequest, SkillSynthesizer, SynthesizerDeps

    with KernelDatabase(tmp_path / ".raildeck" / "kernel.sqlite3") as db:
        synth = SkillSynthesizer(SynthesizerDeps(tmp_path, WorkspaceSkillStore(db)))
        outcome = synth.propose_skill(
            SkillDraftRequest(
                skill_id="legacy-strangler",
                title="Legacy Strangler",
                practice="architecture-design",
                stage_ids=("06-architecture", "07-code"),
                stack_tags=("python",),
                not_for=("greenfield",),
            )
        )
        synth.approve_workspace_skill(
            "legacy-strangler",
            approved_by="alice.lead",
            expected_sha256=outcome.record.sha256,
        )

    skills_dir = tmp_path / ".raildeck" / "skills"
    # Untracked disk file claiming `status: approved` MUST report `untracked` (never `approved`).
    (skills_dir / "forged-disk-skill.md").write_text(
        "---\n"
        "id: forged-disk-skill\n"
        "kind: workspace-skill\n"
        "practice: architecture-design\n"
        "status: approved\n"
        "role_class: builder\n"
        "---\n\n# Forged Disk Skill\n",
        encoding="utf-8",
    )
    (skills_dir / "custom-misc.md").write_text(
        "---\nid: custom-misc\nkind: workspace-skill\nstatus: approved\n---\n# Misc\n",
        encoding="utf-8",
    )

    with patch("raildeck.surfaces.cli.roles_cmd._load_packs_catalog", return_value=None):
        rc_json = cli_main(["roles", "--workspace", str(tmp_path), "--json"])
        data = json.loads(capsys.readouterr().out)
        rc_txt = cli_main(
            ["roles", "--practice", "architecture-design", "--workspace", str(tmp_path)]
        )
        text_out = capsys.readouterr().out

    assert rc_json == 0 and rc_txt == 0
    arch_row = next(r for r in data["practices"] if r["id"] == "architecture-design")
    by_id = {s["id"]: s for s in arch_row["workspace_skills"]}
    assert by_id["legacy-strangler"]["status"] == "approved"
    assert by_id["legacy-strangler"]["integrity_ok"] is True
    assert by_id["forged-disk-skill"]["status"] == "untracked"
    assert by_id["forged-disk-skill"]["integrity_ok"] is False
    assert [u["id"] for u in data["unassigned_workspace_skills"]] == ["custom-misc"]
    assert data["unassigned_workspace_skills"][0]["status"] == "untracked"
    assert "[architecture-design]" in text_out
    assert "legacy-strangler (approved)" in text_out
    assert "forged-disk-skill (untracked)" in text_out


def test_roles_with_raildeck_packs_populates_specialists_and_skills() -> None:
    proc = _run_rdk(
        ["roles", "--practice", "security-appsec-redteam", "--json"],
        with_packs=True,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["ok"] is True
    assert payload["packs_installed"] is True
    assert payload["count"] == 1
    sec = payload["practices"][0]
    assert sec["id"] == "security-appsec-redteam"
    assert "appsec-threat-modeler" in sec["pack_specialists"]
    assert "redteam-pentester" in sec["pack_specialists"]
    assert len(sec["pack_skills"]) >= 2


def test_roles_rejects_unknown_practice_and_missing_workspace(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rc_bad = cli_main(["roles", "--practice", "unknown-practice", "--json"])
    err_bad = json.loads(capsys.readouterr().out)
    assert rc_bad == 2
    assert err_bad["ok"] is False

    rc_ws = cli_main(["roles", "--workspace", str(tmp_path / "missing"), "--json"])
    err_ws = json.loads(capsys.readouterr().out)
    assert rc_ws == 2
    assert err_ws["ok"] is False


def test_packs_list_and_search_filter_by_practice() -> None:
    proc_list = _run_rdk(
        ["packs", "list", "--practice", "security-appsec-redteam", "--json"],
        with_packs=True,
    )
    assert proc_list.returncode == 0, proc_list.stderr
    listed = json.loads(proc_list.stdout)
    assert listed["ok"] is True
    assert listed["practice"] == "security-appsec-redteam"
    assert listed["counts"]["specialists"] >= 2
    assert listed["counts"]["skills"] >= 2
    assert all(s["practice"] == "security-appsec-redteam" for s in listed["skills"])
    assert all(s["practice"] == "security-appsec-redteam" for s in listed["specialists"])

    proc_text = _run_rdk(
        ["packs", "list", "--practice", "security-appsec-redteam"],
        with_packs=True,
    )
    assert proc_text.returncode == 0, proc_text.stderr
    assert "[security-appsec-redteam]" in proc_text.stdout
    assert "appsec-threat-modeler" in proc_text.stdout

    proc_search = _run_rdk(
        ["packs", "search", "api", "--practice", "architecture-design", "--json"],
        with_packs=True,
    )
    assert proc_search.returncode == 0, proc_search.stderr
    searched = json.loads(proc_search.stdout)
    assert searched["ok"] is True
    assert searched["practice"] == "architecture-design"
    assert all(hit["practice"] == "architecture-design" for hit in searched["hits"])


def test_playbook_list_filters_by_practice_and_rejects_invalid(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = cli_main(["playbook", "list", "--practice", "security-appsec-redteam", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["practice"] == "security-appsec-redteam"
    ids = {item["id"] for item in payload["playbooks"]}
    assert "security-owasp" in ids
    assert "cso-security-audit" in ids
    assert "12-security-threat-model" in ids
    assert "01-transcript" not in ids

    rc_bad = cli_main(["playbook", "list", "--practice", "not-a-practice", "--json"])
    assert rc_bad == 2
    assert json.loads(capsys.readouterr().out)["ok"] is False

    rc_bad_packs = cli_main(["packs", "list", "--practice", "not-a-practice", "--json"])
    assert rc_bad_packs == 2
    assert json.loads(capsys.readouterr().out)["ok"] is False


def test_roles_cmd_preserves_lazy_startup_isolation() -> None:
    roles_path = REPO_ROOT / "src" / "raildeck" / "surfaces" / "cli" / "roles_cmd.py"
    tree = ast.parse(roles_path.read_text(encoding="utf-8"))
    top_imports: set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            top_imports.update(alias.name.split(".")[0] for alias in stmt.names)
        elif isinstance(stmt, ast.ImportFrom) and stmt.module:
            top_imports.add(stmt.module.split(".")[0])

    assert top_imports.isdisjoint({"raildeck", "raildeck_packs", "pydantic", "sqlite3"})
    proc = _run_rdk(["--help"], with_packs=False)
    assert proc.returncode == 0
    assert "roles" in proc.stdout
