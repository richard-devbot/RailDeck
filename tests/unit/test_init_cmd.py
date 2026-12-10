"""Unit tests for `rdk init` golden entrypoint and the 3 runnable 3-minute examples."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from raildeck.playbooks.frontmatter import (
    estimate_markdown_tokens,
    extract_tier1_summary,
    parse_frontmatter,
)
from raildeck.surfaces.cli.app import main as cli_main
from raildeck.surfaces.setup.clients import get_client
from raildeck.surfaces.setup.installer import ClientActionResult, SetupReport

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[2]
EXAMPLES_ROOT = REPO_ROOT / "examples"


def _fake_setup_report(client_name: str, *, dry_run: bool) -> SetupReport:
    spec = get_client(client_name)
    item = ClientActionResult(
        client=spec.name,
        display_name=spec.display_name,
        config_path=f"/tmp/fake-{spec.name}.json",
        config_format=spec.config_format,
        server_key=spec.server_key,
        action="create",
        applied=not dry_run,
        ok=True,
        reason="planned" if dry_run else "applied",
        catalog_profile=spec.default_catalog_profile,
        enforcement_tier=spec.enforcement_tier,
    )
    return SetupReport(ok=True, dry_run=dry_run, results=(item,))


# ---------------------------------------------------------------------------
# 1. Mode Auto-Detection & Explicit Modes
# ---------------------------------------------------------------------------


def test_init_auto_detects_greenfield_and_is_idempotent(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "SPEC.md").write_text("# API Spec\n", encoding="utf-8")
    fake_clients = [get_client("claude-code")]

    detect_target = "raildeck.surfaces.setup.clients.detect_installed_clients"
    with patch(detect_target, return_value=fake_clients):
        rc1 = cli_main(["init", str(tmp_path), "--skip-setup", "--json"])
        first = json.loads(capsys.readouterr().out)
        rc2 = cli_main(["init", str(tmp_path), "--skip-setup", "--json"])
        second = json.loads(capsys.readouterr().out)

    assert rc1 == 0 and rc2 == 0
    assert first["ok"] is True
    assert first["mode"] == "greenfield"
    assert first["autonomy_profile"] == "supervised_writes"
    assert first["detected_harnesses"] == ["claude-code"]
    assert first["config_action"] == "created"
    assert first["skills_action"] == "created"
    assert first["archaeology"] is None
    assert first["setup"]["status"] == "skipped"
    assert first["next_commands"][:3] == [
        "rdk setup --all-detected --with-hooks",
        "rdk doctor --deep",
        "rdk deck",
    ]
    assert len(first["next_commands"]) == 4

    cfg_path = tmp_path / ".raildeck" / "config.yaml"
    assert cfg_path.is_file()
    assert (tmp_path / ".raildeck" / "skills").is_dir()
    cfg_text = cfg_path.read_text(encoding="utf-8")
    assert "mode: greenfield" in cfg_text
    assert "autonomy_profile: supervised_writes" in cfg_text
    assert "  - claude-code" in cfg_text

    # Second run is strictly idempotent and preserves created_at.
    assert second["config_action"] == "unchanged"
    assert second["skills_action"] == "unchanged"
    assert second["created_at"] == first["created_at"]


def test_init_auto_detects_brownfield_from_manifest_and_runs_archaeology(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "demo"\n', encoding="utf-8")
    (tmp_path / "app.py").write_text("print('hi')\n", encoding="utf-8")

    with patch("raildeck.surfaces.setup.clients.detect_installed_clients", return_value=[]):
        rc = cli_main(["init", str(tmp_path), "--skip-setup", "--json"])
        payload = json.loads(capsys.readouterr().out)

    assert rc == 0
    assert payload["mode"] == "brownfield"
    assert payload["next_commands"][:3] == [
        "rdk setup --all-detected --with-hooks",
        "rdk doctor --deep",
        "rdk deck",
    ]
    assert payload["detection"]["has_manifest"] is True
    assert payload["detection"]["has_source"] is True
    arch = payload["archaeology"]
    assert isinstance(arch, dict)
    assert "python" in arch["languages"]
    assert arch["indexed_entries"] >= 2


def test_init_auto_detects_brownfield_from_git_commit_history(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "--allow-empty",
            "-m",
            "init",
            "-q",
        ],
        cwd=tmp_path,
        check=True,
    )

    with patch("raildeck.surfaces.setup.clients.detect_installed_clients", return_value=[]):
        rc = cli_main(["init", str(tmp_path), "--skip-setup", "--json"])
        payload = json.loads(capsys.readouterr().out)

    assert rc == 0
    assert payload["detection"]["git_commits"] == 1
    assert payload["mode"] == "brownfield"


def test_init_explicit_legacy_mode_and_mode_update_preserves_created_at(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "legacy.py").write_text("x = 1\n", encoding="utf-8")

    with patch("raildeck.surfaces.setup.clients.detect_installed_clients", return_value=[]):
        rc1 = cli_main(["init", str(tmp_path), "--mode", "brownfield", "--skip-setup", "--json"])
        assert rc1 == 0
        first = json.loads(capsys.readouterr().out)
        rc2 = cli_main(["init", str(tmp_path), "--mode", "legacy", "--skip-setup", "--json"])
        assert rc2 == 0
        second = json.loads(capsys.readouterr().out)

    assert second["mode"] == "legacy"
    assert second["next_commands"] == [
        "rdk setup --all-detected --with-hooks",
        "rdk doctor --deep",
        "rdk deck",
        "rdk adopt . --json",
    ]
    assert second["config_action"] == "updated"
    assert second["created_at"] == first["created_at"]
    assert isinstance(second["archaeology"], dict)


# ---------------------------------------------------------------------------
# 2. Dry-Run, Harness Setup Safety, Text Output, and Error Handling
# ---------------------------------------------------------------------------


def test_init_dry_run_makes_zero_writes_inside_or_outside_workspace(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake_clients = [get_client("cursor")]
    plan_mock = MagicMock(return_value=_fake_setup_report("cursor", dry_run=True))
    apply_mock = MagicMock()

    detect_target = "raildeck.surfaces.setup.clients.detect_installed_clients"
    with (
        patch(detect_target, return_value=fake_clients),
        patch("raildeck.surfaces.setup.installer.plan_setup", plan_mock),
        patch("raildeck.surfaces.setup.installer.apply_setup", apply_mock),
    ):
        rc = cli_main(["init", str(tmp_path), "--dry-run", "--json"])
        payload = json.loads(capsys.readouterr().out)

    assert rc == 0
    assert payload["dry_run"] is True
    assert payload["config_action"] == "would_create"
    assert payload["skills_action"] == "would_create"
    assert payload["setup"]["status"] == "planned"
    assert not (tmp_path / ".raildeck").exists()
    plan_mock.assert_called_once()
    apply_mock.assert_not_called()


def test_init_skip_setup_never_calls_apply_or_plan_setup(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    apply_mock = MagicMock()
    plan_mock = MagicMock()
    with (
        patch(
            "raildeck.surfaces.setup.clients.detect_installed_clients",
            return_value=[get_client("codex")],
        ),
        patch("raildeck.surfaces.setup.installer.apply_setup", apply_mock),
        patch("raildeck.surfaces.setup.installer.plan_setup", plan_mock),
    ):
        rc = cli_main(["init", str(tmp_path), "--harness", "claude-code", "--skip-setup"])
        out = capsys.readouterr().out

    assert rc == 0
    assert "[OK] Raildeck initialized" in out
    assert "rdk doctor --deep" in out
    assert "rdk deck" in out
    apply_mock.assert_not_called()
    plan_mock.assert_not_called()


def test_init_explicit_harness_runs_apply_setup_when_not_skipped(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    apply_mock = MagicMock(return_value=_fake_setup_report("claude-code", dry_run=False))
    with (
        patch("raildeck.surfaces.setup.clients.detect_installed_clients", return_value=[]),
        patch("raildeck.surfaces.setup.installer.apply_setup", apply_mock),
    ):
        rc = cli_main(["init", str(tmp_path), "--harness", "claude-code", "--json"])
        payload = json.loads(capsys.readouterr().out)

    assert rc == 0
    assert payload["setup"]["status"] == "applied"
    assert payload["detected_harnesses"] == ["claude-code"]
    assert payload["next_commands"][:2] == ["rdk doctor --deep", "rdk deck"]
    apply_mock.assert_called_once()


def test_init_rejects_missing_workspace_and_unknown_harness(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rc_missing = cli_main(["init", str(tmp_path / "does-not-exist"), "--json"])
    err_missing = json.loads(capsys.readouterr().out)
    assert rc_missing == 2
    assert err_missing["ok"] is False

    with patch("raildeck.surfaces.setup.clients.detect_installed_clients", return_value=[]):
        rc_bad = cli_main(["init", str(tmp_path), "--harness", "unknown-ide", "--json"])
        err_bad = json.loads(capsys.readouterr().out)
    assert rc_bad == 2
    assert err_bad["ok"] is False


# ---------------------------------------------------------------------------
# 3. CLI Cold-Start & Lazy-Import Safety
# ---------------------------------------------------------------------------


def test_init_cmd_has_no_heavy_top_level_imports_and_fast_help() -> None:
    init_path = REPO_ROOT / "src" / "raildeck" / "surfaces" / "cli" / "init_cmd.py"
    tree = ast.parse(init_path.read_text(encoding="utf-8"))
    top_imports: set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            top_imports.update(alias.name.split(".")[0] for alias in stmt.names)
        elif isinstance(stmt, ast.ImportFrom) and stmt.module:
            top_imports.add(stmt.module.split(".")[0])

    forbidden = {"raildeck", "pydantic", "sqlite3", "filelock"}
    assert top_imports.isdisjoint(forbidden), f"Heavy top-level imports found: {top_imports}"

    t0 = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, "-m", "raildeck.surfaces.cli.app", "--help"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert proc.returncode == 0
    assert "init" in proc.stdout
    assert elapsed_ms < 1000.0, f"rdk --help unexpectedly slow: {elapsed_ms:.1f} ms"


# ---------------------------------------------------------------------------
# 4. Runnable 3-Minute Examples Structure & Characterization Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "example_name",
    [
        "greenfield-fastapi-api",
        "brownfield-feature-pr",
        "legacy-migration-strangler",
    ],
)
def test_example_structure_and_characterization_tests_pass(example_name: str) -> None:
    ex_dir = EXAMPLES_ROOT / example_name
    assert ex_dir.is_dir(), f"Missing example directory: {ex_dir}"
    for required in ("README.md", "run_example.sh", "verify_example.py"):
        assert (ex_dir / required).is_file(), f"Missing {required} in {example_name}"
    assert (ex_dir / "tests").is_dir()

    proc = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests"],
        cwd=ex_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Tests failed for {example_name}:\n{proc.stderr}\n{proc.stdout}"


def test_legacy_example_workspace_skill_template_is_valid() -> None:
    skill = (
        EXAMPLES_ROOT
        / "legacy-migration-strangler"
        / ".raildeck"
        / "skills"
        / "legacy-monolith-strangler.md"
    )
    assert skill.is_file()
    raw = skill.read_text(encoding="utf-8")
    assert len(raw.encode("utf-8")) <= 4096
    meta, body = parse_frontmatter(raw)
    assert meta.id == "legacy-monolith-strangler"
    assert meta.kind == "workspace-skill"
    assert "08-testing" in meta.stage_ids
    assert "## Stop & Escalation Conditions" in body
    tier1 = extract_tier1_summary(body)
    assert 0 < estimate_markdown_tokens(tier1) <= 250
