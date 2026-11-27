"""Integration E2E tests for transactional `rdk setup` and live-canary `rdk doctor --deep`."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from raildeck.surfaces.setup import (
    SetupOptions,
    apply_setup,
    parse_config,
    plan_setup,
    rollback_setup,
)

pytestmark = pytest.mark.integration


def _rdk_cmd(*args: str) -> list[str]:
    rdk_bin = Path(sys.executable).parent / "rdk"
    if rdk_bin.is_file():
        return [str(rdk_bin), *args]
    return [sys.executable, "-m", "raildeck.surfaces.cli.app", *args]


def _run_rdk(*args: str) -> tuple[int, dict[str, Any]]:
    proc = subprocess.run(_rdk_cmd(*args), capture_output=True, text=True, check=False)
    assert proc.stdout.strip(), f"Empty stdout from rdk {args}: stderr={proc.stderr!r}"
    return proc.returncode, json.loads(proc.stdout)


def test_rdk_setup_round_trip_across_json_jsonc_toml_and_yaml_with_comments(
    tmp_path: Path,
) -> None:
    json_cfg = tmp_path / "antigravity.json"
    jsonc_cfg = tmp_path / "vscode.jsonc"
    toml_cfg = tmp_path / "codex.toml"
    yaml_cfg = tmp_path / "windsurf.yaml"

    json_cfg.write_text(
        json.dumps({"mcpServers": {"keep": {"command": "/bin/echo", "args": ["ok"]}}}, indent=2)
        + "\n",
        encoding="utf-8",
    )
    jsonc_orig = (
        "// Top JSONC comment\n"
        "{\n"
        "  /* Preserve servers block comment */\n"
        '  "servers": {\n'
        "    // Unrelated server comment\n"
        '    "docs": { "command": "/bin/echo", "args": ["docs"], },\n'
        "  },\n"
        "}\n"
    )
    jsonc_cfg.write_text(jsonc_orig, encoding="utf-8")

    toml_orig = (
        "# Top Codex TOML comment\n"
        'model = "o3"\n\n'
        "# Keep existing server\n"
        "[mcp_servers.docs]\n"
        'command = "/bin/echo"\n'
        'args = ["docs"]\n'
    )
    toml_cfg.write_text(toml_orig, encoding="utf-8")

    yaml_orig = (
        "# Top Windsurf YAML comment\n"
        "mcpServers:\n"
        "  # Keep existing YAML server\n"
        "  docs:\n"
        '    command: "/bin/echo"\n'
        "    args:\n"
        '      - "docs"\n'
        "# Trailing YAML comment\n"
        "telemetry: false\n"
    )
    yaml_cfg.write_text(yaml_orig, encoding="utf-8")

    overrides = [
        "--config-override",
        f"antigravity={json_cfg}",
        "--config-override",
        f"vscode={jsonc_cfg}",
        "--config-override",
        f"codex={toml_cfg}",
        "--config-override",
        f"windsurf={yaml_cfg}",
    ]

    # 1. Dry-run MUST perform zero writes.
    before = {p: p.read_bytes() for p in (json_cfg, jsonc_cfg, toml_cfg, yaml_cfg)}
    rc_dry, dry_out = _run_rdk(
        "setup",
        "--client",
        "antigravity",
        "--client",
        "vscode",
        "--client",
        "codex",
        "--client",
        "windsurf",
        "--dry-run",
        "--json",
        *overrides,
    )
    assert rc_dry == 0
    assert dry_out["dry_run"] is True
    assert all(p.read_bytes() == raw for p, raw in before.items())

    # 2. Apply across all 4 formats preserving comments and unrelated servers.
    rc_apply, apply_out = _run_rdk(
        "setup",
        "--client",
        "antigravity",
        "--client",
        "vscode",
        "--client",
        "codex",
        "--client",
        "windsurf",
        "--json",
        *overrides,
    )
    assert rc_apply == 0
    assert apply_out["ok"] is True

    # Verify comments and parsed structures across all 4 formats.
    assert parse_config(json_cfg.read_text(encoding="utf-8"), "json")["mcpServers"]["keep"]
    jsonc_after = jsonc_cfg.read_text(encoding="utf-8")
    assert "// Top JSONC comment" in jsonc_after
    assert "/* Preserve servers block comment */" in jsonc_after
    assert "// Unrelated server comment" in jsonc_after
    assert "raildeck" in parse_config(jsonc_after, "jsonc")["servers"]

    toml_after = toml_cfg.read_text(encoding="utf-8")
    assert "# Top Codex TOML comment" in toml_after
    assert "# Keep existing server" in toml_after
    assert "raildeck" in parse_config(toml_after, "toml")["mcp_servers"]

    yaml_after = yaml_cfg.read_text(encoding="utf-8")
    assert "# Top Windsurf YAML comment" in yaml_after
    assert "# Keep existing YAML server" in yaml_after
    assert "# Trailing YAML comment" in yaml_after
    assert "raildeck" in parse_config(yaml_after, "yaml")["mcpServers"]

    # 3. Verify dual .backup + .recovery snapshots exist and rollback restores exact bytes.
    by_client = {r["client"]: r for r in apply_out["results"]}
    codex_res = by_client["codex"]
    assert Path(codex_res["backup_path"]).is_file()
    assert Path(codex_res["recovery_path"]).is_file()
    restored = rollback_setup(Path(codex_res["recovery_path"]), toml_cfg)
    assert restored["ok"] is True
    assert toml_cfg.read_bytes() == before[toml_cfg]


def test_rdk_setup_ownership_refusal_and_concurrent_conflict_detection(tmp_path: Path) -> None:
    foreign_cfg = tmp_path / "foreign.json"
    foreign_payload = {
        "mcpServers": {
            "raildeck": {"command": "/usr/bin/python3", "args": ["not_raildeck.py"]},
        }
    }
    foreign_cfg.write_text(json.dumps(foreign_payload, indent=2) + "\n", encoding="utf-8")

    # Foreign entry refused without --force.
    rc_refused, refused = _run_rdk(
        "setup",
        "--client",
        "antigravity",
        "--json",
        "--config-override",
        f"antigravity={foreign_cfg}",
    )
    assert rc_refused == 1
    assert refused["ok"] is False
    assert refused["results"][0]["action"] == "blocked"
    assert refused["results"][0]["reason"] == "ownership_mismatch"
    assert json.loads(foreign_cfg.read_text(encoding="utf-8")) == foreign_payload

    # Concurrent edit between plan and apply detected as conflict without clobbering.
    toml_cfg = tmp_path / "concurrent.toml"
    toml_cfg.write_text('# Base\nmodel = "o3"\n', encoding="utf-8")
    plan = plan_setup(["codex"], config_overrides={"codex": toml_cfg})
    stale_sha = plan.results[0].pre_read_sha256

    mutated_text = '# Base\nmodel = "o4-mini"\n'
    toml_cfg.write_text(mutated_text, encoding="utf-8")
    conflict = apply_setup(
        ["codex"],
        options=SetupOptions(profile="hot-cold"),
        config_overrides={"codex": toml_cfg},
        expected_hashes={"codex": stale_sha},
    )
    assert conflict.ok is False
    assert conflict.results[0].action == "conflict"
    assert conflict.results[0].reason == "conflict"
    assert toml_cfg.read_text(encoding="utf-8") == mutated_text


def test_rdk_doctor_deep_passes_on_wired_host_and_fails_loudly_on_unwired_host(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "workspace"
    ws.mkdir()
    wired_cfg = tmp_path / "wired_ag.json"

    rc_setup, setup_out = _run_rdk(
        "setup",
        "--client",
        "antigravity",
        "--json",
        "--config-override",
        f"antigravity={wired_cfg}",
    )
    assert rc_setup == 0 and setup_out["ok"] is True

    # 1. `rdk doctor --deep` PASSES on wired host + real live broker deny-canary (read-only).
    rc_pass, doc_pass = _run_rdk(
        "doctor",
        "--client",
        "antigravity",
        "--deep",
        "--json",
        "--workspace",
        str(ws),
        "--config-override",
        f"antigravity={wired_cfg}",
    )
    assert rc_pass == 0
    assert doc_pass["ok"] is True
    assert doc_pass["clients"][0]["status"] == "ok"
    assert doc_pass["clients"][0]["enforcement_tier"] == "tier_2_host_hook"
    assert doc_pass["canary"]["ok"] is True
    assert doc_pass["canary"]["unknown_tool_denied"] is True
    assert doc_pass["canary"]["host_protected_denied"] is True
    assert list(ws.iterdir()) == []

    # 2. `rdk doctor --deep` FAILS LOUDLY on missing/unwired host (#597).
    unwired_cfg = tmp_path / "does_not_exist.json"
    rc_fail, doc_fail = _run_rdk(
        "doctor",
        "--client",
        "antigravity",
        "--deep",
        "--json",
        "--workspace",
        str(ws),
        "--config-override",
        f"antigravity={unwired_cfg}",
    )
    assert rc_fail == 1
    assert doc_fail["ok"] is False
    assert doc_fail["clients"][0]["status"] == "missing"

    # 3. `rdk doctor --deep` FAILS LOUDLY on non-executable binary path.
    non_exec = tmp_path / "rdk"
    non_exec.write_text("#!/bin/sh\n", encoding="utf-8")
    if os.name == "posix":
        non_exec.chmod(stat.S_IRUSR | stat.S_IWUSR)
        broken_cfg = tmp_path / "broken_exec.json"
        broken_cfg.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "raildeck": {"command": str(non_exec), "args": ["mcp"]},
                    }
                }
            ),
            encoding="utf-8",
        )
        rc_broken, doc_broken = _run_rdk(
            "doctor",
            "--client",
            "antigravity",
            "--deep",
            "--json",
            "--workspace",
            str(ws),
            "--config-override",
            f"antigravity={broken_cfg}",
        )
        assert rc_broken == 1
        assert doc_broken["ok"] is False
        assert doc_broken["clients"][0]["status"] == "broken_binary"
