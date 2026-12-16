"""Unit tests for Raildeck multi-client setup, comment-preserving formats, doctor, and lazy CLI."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from raildeck.surfaces.cli.app import build_parser
from raildeck.surfaces.cli.app import main as cli_main
from raildeck.surfaces.setup.clients import (
    SUPPORTED_CLIENTS,
    detect_installed_clients,
    get_client,
    list_clients,
    resolve_config_path,
    resolve_skill_dir,
)
from raildeck.surfaces.setup.doctor import run_doctor
from raildeck.surfaces.setup.formats import (
    ConfigFormatError,
    ServerPatch,
    parse_config,
    patch_config,
)
from raildeck.surfaces.setup.installer import (
    SetupOptions,
    apply_setup,
    is_raildeck_owned,
    plan_setup,
    rollback_setup,
)

pytestmark = pytest.mark.unit
_PY_RDK_ARGS = ("-m", "raildeck.surfaces.cli.app", "mcp")


# ---------------------------------------------------------------------------
# 1. Declarative Client Table
# ---------------------------------------------------------------------------


def test_supported_clients_covers_all_eight_harnesses_and_profiles() -> None:
    expected = {
        "antigravity",
        "claude-code",
        "codex",
        "cursor",
        "gemini-cli",
        "vscode",
        "windsurf",
        "opencode",
    }
    assert set(SUPPORTED_CLIENTS) == expected
    assert len(list_clients()) == 8

    formats = {c.config_format for c in SUPPORTED_CLIENTS.values()}
    assert formats == {"json", "jsonc", "toml"}

    server_keys = {c.server_key for c in SUPPORTED_CLIENTS.values()}
    assert server_keys == {"mcpServers", "mcp_servers", "mcp", "servers"}

    for refresh_host in ("antigravity", "claude-code", "codex", "vscode"):
        assert get_client(refresh_host).default_catalog_profile == "hot-cold"

    for static_host in ("cursor", "gemini-cli", "windsurf", "opencode"):
        spec = get_client(static_host)
        assert spec.default_catalog_profile == "full"
        assert len(spec.default_families) >= 3

    with pytest.raises(KeyError):
        get_client("nonexistent-client")


def test_client_path_expansion_and_detection(tmp_path: Path) -> None:
    ag = get_client("antigravity")
    assert resolve_config_path(ag, home=tmp_path) == (
        tmp_path / ".gemini" / "antigravity" / "mcp_config.json"
    )
    assert resolve_skill_dir(ag, home=tmp_path) == (
        tmp_path / ".gemini" / "config" / "skills" / "raildeck"
    )
    assert detect_installed_clients(home=tmp_path) == []

    (tmp_path / ".codex").mkdir()
    detected_names = [c.name for c in detect_installed_clients(home=tmp_path)]
    assert detected_names == ["codex"]


# ---------------------------------------------------------------------------
# 2. Comment-Preserving Formats (JSON, JSONC, TOML, YAML)
# ---------------------------------------------------------------------------


def test_json_format_preserves_unrelated_servers_and_rejects_corrupt() -> None:
    original = json.dumps(
        {
            "theme": "dark",
            "mcpServers": {
                "other": {"command": "/usr/bin/other", "args": ["serve"]},
            },
        },
        indent=2,
    )
    entry = {
        "command": "/bin/rdk",
        "args": ["mcp"],
        "env": {"RDK_MCP_TOOL_CATALOG_PROFILE": "full"},
    }
    updated = patch_config(original, "json", ServerPatch("mcpServers", entry))
    parsed = parse_config(updated, "json")
    assert parsed["theme"] == "dark"
    assert parsed["mcpServers"]["other"]["command"] == "/usr/bin/other"
    assert parsed["mcpServers"]["raildeck"] == entry

    with pytest.raises(ConfigFormatError):
        parse_config("{not valid json", "json")
    with pytest.raises(ConfigFormatError):
        parse_config("[1, 2, 3]", "json")


def test_jsonc_preserves_line_and_block_comments_on_insert_and_update() -> None:
    original = (
        "// Top-level user settings comment\n"
        "{\n"
        "  /* Block comment explaining existing MCP servers */\n"
        '  "servers": {\n'
        "    // Keep this unrelated server\n"
        '    "filesystem": {\n'
        '      "command": "/usr/bin/fs-mcp",\n'
        '      "args": ["--ro"],\n'
        "    },\n"
        "  },\n"
        '  "editor.tabSize": 2,\n'
        "}\n"
    )
    entry1 = {"command": "/bin/rdk", "args": ["mcp", "--transport", "stdio"]}
    inserted = patch_config(original, "jsonc", ServerPatch("servers", entry1))
    assert "// Top-level user settings comment" in inserted
    assert "/* Block comment explaining existing MCP servers */" in inserted
    assert "// Keep this unrelated server" in inserted
    parsed1 = parse_config(inserted, "jsonc")
    assert parsed1["servers"]["filesystem"]["command"] == "/usr/bin/fs-mcp"
    assert parsed1["servers"]["raildeck"] == entry1
    assert parsed1["editor.tabSize"] == 2

    entry2 = {
        "command": "/opt/rdk",
        "args": ["mcp"],
        "env": {"RDK_MCP_TOOL_CATALOG_PROFILE": "hot-cold"},
    }
    updated = patch_config(inserted, "jsonc", ServerPatch("servers", entry2))
    assert "// Top-level user settings comment" in updated
    assert "/* Block comment explaining existing MCP servers */" in updated
    assert "// Keep this unrelated server" in updated
    assert parse_config(updated, "jsonc")["servers"]["raildeck"] == entry2

    with pytest.raises(ConfigFormatError):
        parse_config('{"servers": /* unclosed comment', "jsonc")

    # Empty JSONC objects with interior comments must preserve those comments on insert.
    empty_inline = '{\n  "servers": { /* keep inline */ }\n}\n'
    patched_inline = patch_config(empty_inline, "jsonc", ServerPatch("servers", entry1))
    assert "/* keep inline */" in patched_inline
    assert parse_config(patched_inline, "jsonc")["servers"]["raildeck"] == entry1

    empty_multiline = '{\n  "servers": {\n    // keep empty line comment\n  }\n}\n'
    patched_multi = patch_config(empty_multiline, "jsonc", ServerPatch("servers", entry1))
    assert "// keep empty line comment" in patched_multi
    assert parse_config(patched_multi, "jsonc")["servers"]["raildeck"] == entry1


def test_toml_preserves_comments_and_unrelated_tables_on_insert_and_update() -> None:
    original = (
        "# Global Codex configuration\n"
        'model = "gpt-5"\n\n'
        "# Keep existing unrelated MCP server\n"
        "[mcp_servers.docs]\n"
        'command = "/usr/bin/docs-mcp"\n'
        'args = ["serve"]\n'
    )
    entry1 = {
        "command": "/bin/rdk",
        "args": ["mcp", "--transport", "stdio"],
        "env": {"RDK_MCP_TOOL_CATALOG_PROFILE": "hot-cold"},
    }
    inserted = patch_config(original, "toml", ServerPatch("mcp_servers", entry1))
    assert "# Global Codex configuration" in inserted
    assert "# Keep existing unrelated MCP server" in inserted
    parsed1 = parse_config(inserted, "toml")
    assert parsed1["model"] == "gpt-5"
    assert parsed1["mcp_servers"]["docs"]["command"] == "/usr/bin/docs-mcp"
    assert parsed1["mcp_servers"]["raildeck"] == entry1

    # Add trailing comment + [[array_of_tables]] + another table after raildeck, then update.
    with_trailing = (
        inserted
        + '\n# Keep array-of-tables profiles\n[[profiles]]\nname = "builder"\n'
        + '\n# Security policy table\n[approval]\nmode = "strict"\n'
    )
    entry2 = {
        "command": "/opt/rdk",
        "args": ["mcp"],
        "env": {"RDK_MCP_TOOL_CATALOG_PROFILE": "full", "RDK_MCP_TOOL_FAMILIES": "core,workflow"},
    }
    updated = patch_config(with_trailing, "toml", ServerPatch("mcp_servers", entry2))
    assert "# Global Codex configuration" in updated
    assert "# Keep array-of-tables profiles" in updated
    assert "# Security policy table" in updated
    parsed2 = parse_config(updated, "toml")
    assert parsed2["profiles"] == [{"name": "builder"}]
    assert parsed2["approval"]["mode"] == "strict"
    assert parsed2["mcp_servers"]["raildeck"] == entry2

    with pytest.raises(ConfigFormatError):
        parse_config("[mcp_servers.broken\ncommand = ", "toml")


def test_yaml_preserves_comments_and_unrelated_entries_on_insert_and_update() -> None:
    original = (
        "# Windsurf MCP configuration\n"
        "version: 1\n"
        "mcpServers:\n"
        "  # Existing unrelated server\n"
        "  github:\n"
        '    command: "/usr/bin/github-mcp"\n'
        "    args:\n"
        '      - "stdio"\n'
        "# Footer comment stays\n"
        "telemetry: false\n"
    )
    entry1 = {
        "command": "/bin/rdk",
        "args": ["mcp", "--transport", "stdio"],
        "env": {"RDK_MCP_TOOL_CATALOG_PROFILE": "full"},
    }
    inserted = patch_config(original, "yaml", ServerPatch("mcpServers", entry1))
    assert "# Windsurf MCP configuration" in inserted
    assert "# Existing unrelated server" in inserted
    assert "# Footer comment stays" in inserted
    parsed1 = parse_config(inserted, "yaml")
    assert parsed1["version"] == 1
    assert parsed1["telemetry"] is False
    assert parsed1["mcpServers"]["github"]["command"] == "/usr/bin/github-mcp"
    assert parsed1["mcpServers"]["raildeck"] == entry1

    entry2 = {
        "command": "/opt/rdk",
        "args": ["mcp"],
        "env": {"RDK_MCP_TOOL_CATALOG_PROFILE": "hot-cold"},
    }
    updated = patch_config(inserted, "yaml", ServerPatch("mcpServers", entry2))
    assert "# Windsurf MCP configuration" in updated
    assert "# Existing unrelated server" in updated
    assert "# Footer comment stays" in updated
    assert parse_config(updated, "yaml")["mcpServers"]["raildeck"] == entry2

    # Empty inline map handling
    empty_yaml = "# Empty map\nmcpServers: {}  # inline note\n"
    patched_empty = patch_config(empty_yaml, "yaml", ServerPatch("mcpServers", entry1))
    assert "# Empty map" in patched_empty
    assert "# inline note" in patched_empty
    assert parse_config(patched_empty, "yaml")["mcpServers"]["raildeck"] == entry1

    with pytest.raises(ConfigFormatError):
        parse_config("mcpServers:\n\tbad_tab: true\n", "yaml")


# ---------------------------------------------------------------------------
# 3. Transactional Installer: Dry-Run, Ownership, Conflicts, Backups/Rollback
# ---------------------------------------------------------------------------


def test_plan_setup_dry_run_performs_zero_filesystem_writes(tmp_path: Path) -> None:
    nested_target = tmp_path / "does_not_exist" / "mcp_config.json"
    report = plan_setup(
        ["antigravity"],
        config_overrides={"antigravity": nested_target},
    )
    assert report.ok is True
    assert report.dry_run is True
    assert report.results[0].action == "create"
    assert report.results[0].applied is False
    assert not nested_target.exists()
    assert not nested_target.parent.exists()


def test_ownership_proof_refuses_foreign_entry_unless_forced(tmp_path: Path) -> None:
    cfg = tmp_path / "mcp_config.json"
    foreign = {
        "mcpServers": {
            "raildeck": {"command": "/usr/local/bin/node", "args": ["unrelated.js"]},
        }
    }
    cfg.write_text(json.dumps(foreign, indent=2), encoding="utf-8")
    assert not is_raildeck_owned(foreign["mcpServers"]["raildeck"])

    # Substring lookalikes MUST NOT pass ownership proof!
    lookalikes = [
        {"command": "/usr/bin/python3", "args": ["not_raildeck.py"]},
        {"command": "/Users/dev/raildeck/foreign_server", "args": ["serve"]},
        {"command": "/usr/bin/python3", "args": ["/Users/dev/raildeck/evil.py", "mcp"]},
        {"command": "uvx", "args": ["other-tool", "--workspace", "raildeck"]},
    ]
    for entry in lookalikes:
        assert not is_raildeck_owned(entry), f"Lookalike falsely matched: {entry}"

    # Legitimate exact launchers MUST pass ownership proof.
    legitimate = [
        {"command": "/venv/bin/rdk", "args": ["mcp"]},
        {"command": "raildeck", "args": ["mcp"]},
        {"command": "/usr/bin/python3", "args": ["-m", "raildeck.surfaces.cli.app", "mcp"]},
        {"command": "uvx", "args": ["raildeck", "mcp"]},
        {"command": "uvx", "args": ["raildeck==0.1.0", "mcp"]},
        {"command": "uvx", "args": ["--from", "raildeck==0.1.0", "rdk", "mcp"]},
        {"command": "pipx", "args": ["run", "raildeck", "mcp"]},
    ]
    for entry in legitimate:
        assert is_raildeck_owned(entry), f"Legitimate launcher rejected: {entry}"

    # Verify apply_setup rejects `not_raildeck.py` lookalike with ownership_mismatch.
    lookalike_cfg = tmp_path / "lookalike.json"
    lookalike_payload = {
        "mcpServers": {
            "raildeck": {"command": "/usr/bin/python3", "args": ["not_raildeck.py"]},
        }
    }
    lookalike_cfg.write_text(json.dumps(lookalike_payload, indent=2), encoding="utf-8")
    blocked_lookalike = apply_setup(
        ["antigravity"],
        config_overrides={"antigravity": lookalike_cfg},
    )
    assert blocked_lookalike.ok is False
    assert blocked_lookalike.results[0].reason == "ownership_mismatch"
    assert json.loads(lookalike_cfg.read_text(encoding="utf-8")) == lookalike_payload

    blocked = apply_setup(["antigravity"], config_overrides={"antigravity": cfg})
    assert blocked.ok is False
    assert blocked.results[0].action == "blocked"
    assert blocked.results[0].reason == "ownership_mismatch"
    assert blocked.results[0].applied is False
    assert json.loads(cfg.read_text(encoding="utf-8")) == foreign

    forced = apply_setup(
        ["antigravity"],
        options=SetupOptions(force=True, command=sys.executable, args=_PY_RDK_ARGS),
        config_overrides={"antigravity": cfg},
    )
    assert forced.ok is True
    assert forced.results[0].applied is True
    assert forced.results[0].action == "update"


def test_apply_preserves_valid_rdk_env_overrides_and_drops_blanks(tmp_path: Path) -> None:
    cfg = tmp_path / "mcp_config.json"
    existing = {
        "mcpServers": {
            "raildeck": {
                "command": "/usr/local/bin/rdk",
                "args": ["mcp"],
                "env": {
                    "RDK_MCP_TOOL_CATALOG_PROFILE": "full",
                    "RDK_CUSTOM_FLAG": "enabled",
                    "RDK_BLANK_SHOULD_DROP": "   ",
                    "UNRELATED_SECRET": "do-not-copy",
                },
            }
        }
    }
    cfg.write_text(json.dumps(existing, indent=2), encoding="utf-8")

    report = apply_setup(
        ["antigravity"],
        options=SetupOptions(command=sys.executable, args=_PY_RDK_ARGS),
        config_overrides={"antigravity": cfg},
    )
    assert report.ok is True
    written = json.loads(cfg.read_text(encoding="utf-8"))["mcpServers"]["raildeck"]
    assert written["env"]["RDK_MCP_TOOL_CATALOG_PROFILE"] == "full"
    assert written["env"]["RDK_CUSTOM_FLAG"] == "enabled"
    assert "RDK_BLANK_SHOULD_DROP" not in written["env"]
    assert "UNRELATED_SECRET" not in written["env"]


def test_concurrent_edit_conflict_detection_and_dual_backup_rollback(tmp_path: Path) -> None:
    cfg = tmp_path / "config.toml"
    original_text = '# Original Codex config\n[mcp_servers.other]\ncommand = "/bin/other"\n'
    cfg.write_text(original_text, encoding="utf-8")

    plan = plan_setup(["codex"], config_overrides={"codex": cfg})
    assert plan.ok is True
    stale_hash = plan.results[0].pre_read_sha256

    # Simulate a concurrent mid-flight edit after plan_setup read the file.
    concurrent_text = original_text + 'model = "o3"\n'
    cfg.write_text(concurrent_text, encoding="utf-8")

    conflict = apply_setup(
        ["codex"],
        config_overrides={"codex": cfg},
        expected_hashes={"codex": stale_hash},
    )
    assert conflict.ok is False
    assert conflict.results[0].action == "conflict"
    assert conflict.results[0].reason == "conflict"
    assert conflict.results[0].applied is False
    assert cfg.read_text(encoding="utf-8") == concurrent_text

    # Now apply cleanly against the updated file, verify dual backups, and rollback.
    applied = apply_setup(
        ["codex"],
        options=SetupOptions(command=sys.executable, args=_PY_RDK_ARGS),
        config_overrides={"codex": cfg},
    )
    assert applied.ok is True
    res = applied.results[0]
    assert res.applied is True
    assert res.backup_path is not None and Path(res.backup_path).is_file()
    assert res.recovery_path is not None and Path(res.recovery_path).is_file()
    assert Path(res.backup_path).name == "config.toml.backup"
    assert ".backup." in Path(res.recovery_path).name
    assert Path(res.recovery_path).name.endswith(".recovery")
    assert Path(res.backup_path).read_text(encoding="utf-8") == concurrent_text
    assert Path(res.recovery_path).read_text(encoding="utf-8") == concurrent_text

    restored = rollback_setup(Path(res.recovery_path), cfg)
    assert restored["ok"] is True
    assert cfg.read_text(encoding="utf-8") == concurrent_text


# ---------------------------------------------------------------------------
# 4. Strictly Read-Only Doctor & Deep Live Canary (#597 Kill)
# ---------------------------------------------------------------------------


def test_doctor_fails_loudly_on_missing_invalid_disabled_and_broken_binary(tmp_path: Path) -> None:
    missing = tmp_path / "missing.json"
    rep_missing = run_doctor(["antigravity"], config_overrides={"antigravity": missing})
    assert rep_missing.ok is False
    assert rep_missing.clients[0].status == "missing"
    assert not missing.exists()  # Strictly read-only

    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{broken", encoding="utf-8")
    rep_corrupt = run_doctor(["antigravity"], config_overrides={"antigravity": corrupt})
    assert rep_corrupt.ok is False
    assert rep_corrupt.clients[0].status == "invalid"

    empty_cfg = tmp_path / "empty.json"
    empty_cfg.write_text('{"mcpServers": {}}', encoding="utf-8")
    rep_unreg = run_doctor(["antigravity"], config_overrides={"antigravity": empty_cfg})
    assert rep_unreg.ok is False
    assert rep_unreg.clients[0].status == "unregistered"

    disabled_cfg = tmp_path / "disabled.json"
    disabled_cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "raildeck": {
                        "command": sys.executable,
                        "args": list(_PY_RDK_ARGS),
                        "disabled": True,
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    rep_disabled = run_doctor(["antigravity"], config_overrides={"antigravity": disabled_cfg})
    assert rep_disabled.ok is False
    assert rep_disabled.clients[0].status == "disabled"

    broken_bin = tmp_path / "broken_bin.json"
    broken_bin.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "raildeck": {
                        "command": "/nonexistent/path/to/rdk",
                        "args": ["mcp"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    rep_bin = run_doctor(["antigravity"], config_overrides={"antigravity": broken_bin})
    assert rep_bin.ok is False
    assert rep_bin.clients[0].status == "broken_binary"

    # Existing regular file without executable bit must fail as broken_binary on POSIX.
    if os.name == "posix":
        non_exec = tmp_path / "rdk"
        non_exec.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
        non_exec.chmod(0o644)
        non_exec_cfg = tmp_path / "non_exec.json"
        non_exec_cfg.write_text(
            json.dumps({"mcpServers": {"raildeck": {"command": str(non_exec), "args": ["mcp"]}}}),
            encoding="utf-8",
        )
        rep_non_exec = run_doctor(["antigravity"], config_overrides={"antigravity": non_exec_cfg})
        assert rep_non_exec.ok is False
        assert rep_non_exec.clients[0].status == "broken_binary"


def test_doctor_deep_executes_real_live_canary_and_fails_on_broken_config_or_canary(
    tmp_path: Path,
) -> None:
    cfg = tmp_path / "mcp_config.json"
    applied = apply_setup(
        ["antigravity"],
        options=SetupOptions(command=sys.executable, args=_PY_RDK_ARGS),
        config_overrides={"antigravity": cfg},
    )
    assert applied.ok is True

    # Real live broker/hook canary execution (zero mocks!).
    live_report = run_doctor(
        ["antigravity"],
        deep=True,
        workspace_root=tmp_path,
        config_overrides={"antigravity": cfg},
    )
    assert live_report.ok is True
    assert live_report.deep is True
    assert live_report.clients[0].enforcement_tier == "tier_2_host_hook"
    assert live_report.clients[0].catalog_profile == "hot-cold"
    assert live_report.canary is not None
    assert live_report.canary["ok"] is True
    assert live_report.canary["unknown_tool_denied"] is True
    assert live_report.canary["host_protected_denied"] is True

    # Failing canary MUST fail doctor --deep loudly even if config is valid!
    failing_canary: dict[str, Any] = {
        "ok": False,
        "unknown_tool_denied": False,
        "host_protected_denied": True,
        "enforcement_tier": "tier_2_host_hook",
        "details": ["unknown tool was allowed!"],
    }
    with patch(
        "raildeck.surfaces.setup.doctor._execute_live_canary",
        return_value=(failing_canary, ["live_canary_failed", "canary_unknown_tool_not_denied"]),
    ):
        bad_report = run_doctor(
            ["antigravity"],
            deep=True,
            workspace_root=tmp_path,
            config_overrides={"antigravity": cfg},
        )
    assert bad_report.ok is False
    assert "live_canary_failed" in bad_report.issues

    # Unwired host MUST fail doctor --deep loudly even when live canary passes (#597)!
    unwired = tmp_path / "unwired.json"
    unwired_report = run_doctor(
        ["antigravity"],
        deep=True,
        workspace_root=tmp_path,
        config_overrides={"antigravity": unwired},
    )
    assert unwired_report.ok is False
    assert unwired_report.clients[0].status == "missing"


# ---------------------------------------------------------------------------
# 5. Lazy CLI, Auto-Discovery & Cold-Start Budget (<150 ms)
# ---------------------------------------------------------------------------


def test_cli_auto_discovery_loads_builtin_and_future_cmd_modules(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    parser = build_parser()
    subparsers_actions = [a for a in parser._actions if hasattr(a, "choices") and a.choices]
    discovered = set(subparsers_actions[0].choices.keys())
    assert {"setup", "doctor", "mcp", "hook"}.issubset(discovered)

    # Drop a brand-new `deck_cmd.py` in a synthetic package without editing app.py!
    pkg_dir = tmp_path / "fake_cli_pkg"
    pkg_dir.mkdir()
    (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
    (pkg_dir / "deck_cmd.py").write_text(
        "def register(subparsers):\n"
        "    p = subparsers.add_parser('deck')\n"
        "    p.set_defaults(handler=lambda args: 42)\n",
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    custom_parser = build_parser(package_dir=pkg_dir, package_name="fake_cli_pkg")
    ns = custom_parser.parse_args(["deck"])
    assert ns.handler(ns) == 42


def test_cli_setup_and_doctor_json_end_to_end(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg = tmp_path / "mcp.jsonc"
    cfg.write_text('// VS Code comment\n{\n  "servers": {}\n}\n', encoding="utf-8")

    rc_dry = cli_main(
        [
            "setup",
            "--client",
            "vscode",
            "--dry-run",
            "--json",
            "--config-override",
            f"vscode={cfg}",
        ]
    )
    assert rc_dry == 0
    dry_out = json.loads(capsys.readouterr().out)
    assert dry_out["dry_run"] is True
    assert dry_out["results"][0]["action"] == "update"
    assert "raildeck" not in cfg.read_text(encoding="utf-8")

    rc_apply = cli_main(
        [
            "setup",
            "--client",
            "vscode",
            "--json",
            "--config-override",
            f"vscode={cfg}",
        ]
    )
    assert rc_apply == 0
    apply_out = json.loads(capsys.readouterr().out)
    assert apply_out["ok"] is True
    assert "// VS Code comment" in cfg.read_text(encoding="utf-8")

    rc_doc = cli_main(
        [
            "doctor",
            "--client",
            "vscode",
            "--deep",
            "--json",
            "--workspace",
            str(tmp_path),
            "--config-override",
            f"vscode={cfg}",
        ]
    )
    assert rc_doc == 0
    doc_out = json.loads(capsys.readouterr().out)
    assert doc_out["ok"] is True
    assert doc_out["clients"][0]["enforcement_tier"] == "tier_3_advisory"
    assert doc_out["clients"][0]["catalog_profile"] == "hot-cold"
    assert doc_out["canary"]["ok"] is True


def test_cli_cold_start_latency_and_no_eager_heavy_imports() -> None:
    cmd = [sys.executable, "-m", "raildeck.surfaces.cli.app", "--version"]
    warm = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert warm.returncode == 0
    assert "raildeck " in warm.stdout

    samples: list[float] = []
    for _ in range(3):
        t0 = time.perf_counter()
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        samples.append((time.perf_counter() - t0) * 1000.0)
        assert proc.returncode == 0
    elapsed_ms = min(samples)
    budget_ms = 250.0 if os.environ.get("CI") else 150.0
    assert elapsed_ms < budget_ms, (
        f"CLI cold start took {elapsed_ms:.1f} ms (budget <{budget_ms:.0f} ms)"
    )

    probe = (
        "import sys; "
        "from raildeck.surfaces.cli.app import build_parser; "
        "build_parser().format_help(); "
        "heavy = ['pydantic', 'sqlite3', 'filelock', 'raildeck.kernel', "
        "'raildeck.runtime', 'raildeck.surfaces.mcp', 'raildeck.surfaces.hub']; "
        "loaded = [m for m in heavy if m in sys.modules]; "
        "assert not loaded, f'Eager heavy imports detected: {loaded}'"
    )
    iso = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, check=False)
    assert iso.returncode == 0, iso.stderr


def test_cli_mcp_and_hook_subcommands_delegate_lazily(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: dict[str, Any] = {}

    class FakeMcpServer:
        @staticmethod
        def run_stdio_server(
            workspace_root: Path,
            *,
            db_path: Path | None = None,
            profile: str | None = None,
            families: str | None = None,
            session_role: str | None = None,
            default_autonomy: str | None = None,
        ) -> int:
            calls["stdio"] = (
                workspace_root,
                db_path,
                profile,
                families,
                session_role,
                default_autonomy,
            )
            return 0

        @staticmethod
        def run_http_server(
            workspace_root: Path,
            *,
            host: str = "127.0.0.1",
            port: int = 8765,
            db_path: Path | None = None,
            profile: str | None = None,
            families: str | None = None,
            session_role: str | None = None,
            default_autonomy: str | None = None,
        ) -> int:
            calls["http"] = (
                workspace_root,
                host,
                port,
                db_path,
                profile,
                families,
                session_role,
                default_autonomy,
            )
            return 0

    monkeypatch.setitem(sys.modules, "raildeck.surfaces.mcp.server", FakeMcpServer)  # type: ignore[arg-type]
    rc_stdio = cli_main(
        ["mcp", "--transport", "stdio", "--workspace", str(tmp_path), "--profile", "hot-cold"]
    )
    rc_http = cli_main(
        [
            "mcp",
            "--transport",
            "http",
            "--host",
            "127.0.0.1",
            "--port",
            "8799",
            "--workspace",
            str(tmp_path),
            "--families",
            "core,workflow",
        ]
    )
    assert rc_stdio == 0
    assert calls["stdio"][0] == tmp_path.resolve()
    assert calls["stdio"][2] == "hot-cold"
    assert rc_http == 0
    assert calls["http"][1:3] == ("127.0.0.1", 8799)
    assert calls["http"][5] == "core,workflow"

    with patch("raildeck.surfaces.hooks.cli.main", return_value=0) as mock_hook:
        rc_hook = cli_main(["hook", "--harness", "antigravity", "--workspace", str(tmp_path)])
    assert rc_hook == 0
    mock_hook.assert_called_once_with(["--harness", "antigravity", "--workspace", str(tmp_path)])

