"""Unit tests verifying Raildeck multi-harness packaging, version parity, and registry gates."""

from __future__ import annotations

import base64
import csv
import hashlib
import json
import shutil
import stat
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import generate_skills  # noqa: E402
import verify_registry  # noqa: E402


def _stage_repo(tmp_path: Path) -> Path:
    """Copy packaging artifacts into an isolated temp workspace for mutation tests."""
    for rel in (
        "pyproject.toml",
        "server.json",
        ".release-please-manifest.json",
        "release-please-config.json",
        "install.sh",
        ".agents/skills/raildeck/SKILL.md",
    ):
        src = REPO_ROOT / rel
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    generate_skills.sync_plugins(tmp_path)
    return tmp_path


@pytest.mark.unit
def test_repo_packaging_and_registry_pass() -> None:
    assert generate_skills.check_plugins(REPO_ROOT) == []
    assert verify_registry.verify_all(REPO_ROOT) == []
    cursor_mcp = json.loads((REPO_ROOT / "plugins/cursor-plugin/mcp.json").read_text("utf-8"))
    cursor_env = cursor_mcp["mcpServers"]["raildeck"]["env"]
    assert cursor_env["RDK_MCP_TOOL_CATALOG_PROFILE"] == "full"
    assert cursor_env["RDK_MCP_TOOL_FAMILIES"] == "core,workflow,evidence,verification"
    gemini_ext = json.loads(
        (REPO_ROOT / "plugins/gemini-cli/gemini-extension.json").read_text("utf-8")
    )
    gemini_env = gemini_ext["mcpServers"]["raildeck"]["env"]
    assert gemini_env["RDK_MCP_TOOL_CATALOG_PROFILE"] == "full"
    assert gemini_env["RDK_MCP_TOOL_FAMILIES"] == "core,workflow,evidence,verification"


@pytest.mark.unit
def test_install_sh_dry_run_and_syntax() -> None:
    installer = REPO_ROOT / "install.sh"
    shell_bin = "/bin/sh" if Path("/bin/sh").is_file() else "sh"
    syntax = subprocess.run(
        [shell_bin, "-n", str(installer)], capture_output=True, text=True, check=False
    )
    assert syntax.returncode == 0, syntax.stderr

    dry = subprocess.run(
        [shell_bin, str(installer), "--dry-run", "--version", "0.1.0"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert dry.returncode == 0, dry.stderr
    assert "raildeck==0.1.0" in dry.stdout
    assert "rdk setup --all-detected --dry-run" in dry.stdout
    assert "Dry run complete" in dry.stdout


@pytest.mark.unit
def test_verify_registry_catches_version_drift(tmp_path: Path) -> None:
    root = _stage_repo(tmp_path)
    assert verify_registry.verify_all(root) == []

    server_path = root / "server.json"
    server_data = json.loads(server_path.read_text(encoding="utf-8"))
    server_data["version"] = "9.9.9"
    server_path.write_text(json.dumps(server_data, indent=2) + "\n", encoding="utf-8")

    errors = verify_registry.verify_all(root)
    assert any("server.json version" in err for err in errors)

    # Restore server.json and drift a plugin manifest version instead.
    shutil.copy2(REPO_ROOT / "server.json", server_path)
    ag_path = root / "plugins/antigravity/plugin.json"
    ag_data = json.loads(ag_path.read_text(encoding="utf-8"))
    ag_data["version"] = "0.2.0"
    ag_path.write_text(json.dumps(ag_data, indent=2) + "\n", encoding="utf-8")

    errors = verify_registry.verify_all(root)
    assert any("plugins/antigravity/plugin.json version" in err for err in errors)


@pytest.mark.unit
def test_verify_registry_catches_unknown_antigravity_keys_and_layout(tmp_path: Path) -> None:
    root = _stage_repo(tmp_path)

    ag_path = root / "plugins/antigravity/plugin.json"
    ag_data = json.loads(ag_path.read_text(encoding="utf-8"))
    ag_data["unknownField"] = True
    ag_path.write_text(json.dumps(ag_data, indent=2) + "\n", encoding="utf-8")

    nested_hooks = root / "plugins/antigravity/hooks/hooks.json"
    nested_hooks.parent.mkdir(parents=True, exist_ok=True)
    nested_hooks.write_text("{}\n", encoding="utf-8")

    mcp_path = root / "plugins/antigravity/mcp_config.json"
    bad_mcp = json.dumps({"mcpServers": {"generic": {"command": "rdk"}}})
    mcp_path.write_text(bad_mcp, encoding="utf-8")

    rules_path = root / "plugins/antigravity/rules/AGENTS.md"
    rules_path.write_text("---\nname: bad\n---\n# Rules\n", encoding="utf-8")

    errors = verify_registry.verify_all(root)
    assert any("disallowed top-level keys" in err and "unknownField" in err for err in errors)
    assert any("hooks.json must be at root" in err for err in errors)
    assert any("must start with 'raildeck-'" in err for err in errors)
    assert any("must NOT contain YAML frontmatter" in err for err in errors)


@pytest.mark.unit
def test_verify_registry_catches_oversized_skill_and_missing_frontmatter(tmp_path: Path) -> None:
    root = _stage_repo(tmp_path)
    skill_path = root / ".agents/skills/raildeck/SKILL.md"

    # Oversized SKILL.md (> 12 KB)
    bloated = "---\nname: raildeck\ndescription: ok\n---\n" + ("x" * 13_000)
    skill_path.write_text(bloated, encoding="utf-8")
    generate_skills.sync_plugins(root)

    errors = verify_registry.verify_all(root)
    assert any("hard cap 12288 B" in err for err in errors)

    # Missing YAML frontmatter
    skill_path.write_text("# No frontmatter\n", encoding="utf-8")
    generate_skills.sync_plugins(root)
    errors = verify_registry.verify_all(root)
    assert any("missing YAML frontmatter" in err for err in errors)


@pytest.mark.unit
def test_verify_registry_catches_install_sh_guard_and_drift(tmp_path: Path) -> None:
    root = _stage_repo(tmp_path)
    installer = root / "install.sh"
    installer.write_text("#!/bin/sh\necho unguarded\n", encoding="utf-8")
    installer.chmod(installer.stat().st_mode | stat.S_IXUSR)

    errors = verify_registry.verify_all(root)
    assert any("truncation guard" in err for err in errors)

    # Drift detection when a generated plugin file is modified directly.
    shutil.copy2(REPO_ROOT / "install.sh", installer)
    cursor_mcp = root / "plugins/cursor-plugin/mcp.json"
    cursor_mcp.write_text("{}\n", encoding="utf-8")
    drift = generate_skills.check_plugins(root)
    assert any("Drifted generated plugin file: plugins/cursor-plugin/mcp.json" in d for d in drift)


@pytest.mark.unit
def test_core_wheel_under_1100kib_record_sha256_and_readme_metadata(tmp_path: Path) -> None:
    cmd = [
        sys.executable, "-m", "build", "--wheel", "--no-isolation", "--outdir", str(tmp_path), "."
    ]
    proc = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    wheels = sorted(tmp_path.glob("raildeck-*.whl"))
    assert len(wheels) == 1, f"Expected 1 core wheel, got {wheels}"
    core = wheels[0]
    size_bytes = core.stat().st_size
    assert size_bytes < 1100 * 1024, f"Core wheel {size_bytes} B exceeds 1100 KiB budget"

    with zipfile.ZipFile(core) as zf:
        assert zf.testzip() is None
        names = set(zf.namelist())
        meta_names = [n for n in names if n.endswith(".dist-info/METADATA")]
        record_names = [n for n in names if n.endswith(".dist-info/RECORD")]
        assert len(meta_names) == 1
        assert len(record_names) == 1

        meta = zf.read(meta_names[0]).decode("utf-8")
        assert "Description-Content-Type: text/markdown" in meta
        assert "# Raildeck (`rdk`)" in meta
        assert "Responsible Harness Agent-OS for Agentic Auto-SDLC" in meta
        assert "AGENTS.md" not in meta.splitlines()[:20]

        rows = list(csv.reader(zf.read(record_names[0]).decode("utf-8").splitlines()))
        recorded = {r[0]: (r[1], r[2]) for r in rows}
        assert set(recorded) == names
        for name in names:
            digest_col, size_col = recorded[name]
            if name == record_names[0]:
                assert (digest_col, size_col) == ("", "")
                continue
            data = zf.read(name)
            expected = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
            assert digest_col == f"sha256={expected}", f"RECORD SHA-256 mismatch for {name}"
            assert size_col == str(len(data)), f"RECORD size mismatch for {name}"
