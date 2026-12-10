#!/usr/bin/env python3
"""Runnable 3-minute verification for Example 3: Legacy Strangler-Fig Migration."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from raildeck.playbooks.frontmatter import (
    estimate_markdown_tokens,
    extract_tier1_summary,
    parse_frontmatter,
)

EXAMPLE_DIR = Path(__file__).resolve().parent


def _run_json(cmd: list[str], cwd: Path) -> dict[str, object]:
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        msg = f"Command failed ({proc.returncode}): {cmd}\n{proc.stderr}\n{proc.stdout}"
        raise RuntimeError(msg)
    return json.loads(proc.stdout)


def _copy_legacy_project(dest: Path) -> None:
    shutil.copytree(EXAMPLE_DIR / "legacy", dest / "legacy")
    shutil.copytree(EXAMPLE_DIR / "modern", dest / "modern")
    shutil.copytree(EXAMPLE_DIR / "tests", dest / "tests")
    shutil.copytree(EXAMPLE_DIR / ".raildeck", dest / ".raildeck")


def _verify_workspace_skill(skill_path: Path) -> None:
    raw = skill_path.read_text(encoding="utf-8")
    assert len(raw.encode("utf-8")) <= 4096, "Workspace skill must stay <= 4096 bytes"
    meta, body = parse_frontmatter(raw)
    assert meta.id == "legacy-monolith-strangler"
    assert meta.kind == "workspace-skill"
    assert "08-testing" in meta.stage_ids
    assert "## Stop & Escalation Conditions" in body
    tier1 = extract_tier1_summary(body)
    assert 0 < estimate_markdown_tokens(tier1) <= 250


def main() -> int:
    py = sys.executable
    rdk = [py, "-m", "raildeck.surfaces.cli.app"]

    with tempfile.TemporaryDirectory(prefix="rdk-ex-legacy-") as tmp_str:
        ws = Path(tmp_str)
        _copy_legacy_project(ws)

        # 1. Read-only archaeology + legacy onboarding config (preserves .raildeck/skills/)
        init_cmd = [*rdk, "init", str(ws), "--mode", "legacy", "--skip-setup", "--json"]
        init_data = _run_json(init_cmd, ws)
        assert init_data["ok"] is True
        assert init_data["mode"] == "legacy"
        assert isinstance(init_data["archaeology"], dict)
        assert "python" in init_data["archaeology"]["languages"]
        print(
            f"[PASS] 1/3 rdk init --mode legacy: languages={init_data['archaeology']['languages']} "
            f"entries={init_data['archaeology']['indexed_entries']}"
        )

        # 2. Validate, lint, import, and list workspace skill template
        skill_path = ws / ".raildeck" / "skills" / "legacy-monolith-strangler.md"
        assert skill_path.is_file()
        _verify_workspace_skill(skill_path)

        lint_data = _run_json(
            [*rdk, "skill", "lint", str(skill_path), "--workspace-skill", "--json"], ws
        )
        assert lint_data["ok"] is True
        assert lint_data["error_count"] == 0

        import_data = _run_json(
            [
                *rdk,
                "skill",
                "import",
                str(skill_path),
                "--workspace",
                str(ws),
                "--practice",
                "architecture-design",
                "--skill-id",
                "legacy-monolith-strangler",
                "--json",
            ],
            ws,
        )
        assert import_data["ok"] is True
        imported_skill = import_data["skill"]
        assert isinstance(imported_skill, dict)
        assert imported_skill["skill_id"] == "legacy-monolith-strangler"
        assert imported_skill["status"] == "proposed"

        list_data = _run_json([*rdk, "skill", "list", "--workspace", str(ws), "--json"], ws)
        assert list_data["ok"] is True
        listed = list_data["skills"]
        assert isinstance(listed, list)
        matched = [
            s
            for s in listed
            if isinstance(s, dict) and s.get("skill_id") == "legacy-monolith-strangler"
        ]
        assert len(matched) == 1
        assert matched[0]["status"] == "proposed"
        print("[PASS] 2/3 Workspace skill linted, imported (proposed/T1), and listed")

        # 3. Run characterization test lock & legacy-vs-modern parity suite
        parity = subprocess.run(
            [py, "-m", "unittest", "discover", "-s", "tests", "-v"],
            cwd=ws, capture_output=True, text=True, check=False,
        )
        if parity.returncode != 0:
            raise RuntimeError(f"Characterization parity failed:\n{parity.stderr}\n{parity.stdout}")
        print("[PASS] 3/3 Characterization lock & strangler parity tests green")

    print("Legacy Migration Strangler-Fig example completed successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
