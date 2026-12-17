"""Integration tests for transactional `rdk setup --with-hooks` & `rdk doctor` hook diagnostics."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from raildeck.surfaces.hooks.manifests import list_harness_hook_events
from raildeck.surfaces.setup import (
    SetupOptions,
    apply_hook_setup,
    apply_setup,
    get_client,
    inspect_client_hooks,
    plan_hook_setup,
    resolve_hooks_path,
)

pytestmark = pytest.mark.integration

HOOK_CLIENTS: tuple[str, ...] = (
    "antigravity",
    "claude-code",
    "cursor",
    "gemini-cli",
    "codex",
)
UNSUPPORTED_CLIENTS: tuple[str, ...] = ("vscode", "windsurf", "opencode")

EXPECTED_REL_PATHS: dict[str, str] = {
    "antigravity": ".gemini/config/plugins/raildeck/hooks.json",
    "claude-code": ".claude/settings.json",
    "cursor": ".cursor/hooks.json",
    "gemini-cli": ".gemini/settings.json",
    "codex": ".codex/hooks.json",
}

EXPECTED_EVENT_COUNTS: dict[str, int] = {
    "antigravity": 6,
    "claude-code": 12,
    "cursor": 12,
    "gemini-cli": 8,
    "codex": 10,
}


def _rdk_cmd(*args: str) -> list[str]:
    rdk_bin = Path(sys.executable).parent / "rdk"
    if rdk_bin.is_file():
        return [str(rdk_bin), *args]
    return [sys.executable, "-m", "raildeck.surfaces.cli.app", *args]


def _run_rdk(home: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["HOME"] = str(home)
    env["USERPROFILE"] = str(home)
    if home.drive:
        env["HOMEDRIVE"] = home.drive
        env["HOMEPATH"] = str(home)[len(home.drive) :]
    return subprocess.run(_rdk_cmd(*args), capture_output=True, text=True, check=False, env=env)


def _client_flags(clients: tuple[str, ...]) -> list[str]:
    flags: list[str] = []
    for name in clients:
        flags.extend(["--client", name])
    return flags


def _count_rdk_commands(obj: Any) -> int:
    if isinstance(obj, str):
        return int("rdk-hook" in obj)
    if isinstance(obj, list):
        return sum(_count_rdk_commands(item) for item in obj)
    if isinstance(obj, dict):
        return sum(_count_rdk_commands(val) for val in obj.values())
    return 0


def _collect_rdk_commands(node: Any) -> list[str]:
    if isinstance(node, dict):
        out: list[str] = []
        cmd = node.get("command")
        if isinstance(cmd, str) and "rdk-hook" in cmd:
            out.append(cmd)
        for val in node.values():
            out.extend(_collect_rdk_commands(val))
        return out
    if isinstance(node, list):
        out = []
        for item in node:
            out.extend(_collect_rdk_commands(item))
        return out
    return []


def _assert_all_five_hook_files(home: Path, out: dict[str, Any]) -> None:
    hooks_by_client = {h["client"]: h for h in out["hook_results"]}
    assert set(hooks_by_client) == set(HOOK_CLIENTS)
    for name in HOOK_CLIENTS:
        hook_res = hooks_by_client[name]
        assert hook_res["ok"] is True
        assert hook_res["applied"] is True
        assert hook_res["harness"] == name
        assert hook_res["events_count"] == EXPECTED_EVENT_COUNTS[name]
        expected_action = "update" if name == "gemini-cli" else "create"
        assert hook_res["action"] == expected_action

        target = home / EXPECTED_REL_PATHS[name]
        assert target.is_file()
        parsed = json.loads(target.read_text(encoding="utf-8"))
        assert _count_rdk_commands(parsed) == EXPECTED_EVENT_COUNTS[name]
        if name == "cursor":
            assert parsed["version"] == 1
        if name == "gemini-cli":
            assert "raildeck" in parsed["mcpServers"]
            assert "hooks" in parsed


def test_setup_with_hooks_all_five_harnesses_idempotent_and_doctor_verified(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()

    # Before setup, doctor reports hooks supported=True, configured=False with all events missing.
    for name in HOOK_CLIENTS:
        info = inspect_client_hooks(get_client(name), home=home)
        assert info["supported"] is True
        assert info["configured"] is False
        assert info["events_configured"] == 0
        assert info["events_expected"] == EXPECTED_EVENT_COUNTS[name]
        assert info["missing_events"] == list(list_harness_hook_events(name))

    # First run creates MCP configs + native global hooks for all 5 harnesses.
    proc1 = _run_rdk(home, "setup", *_client_flags(HOOK_CLIENTS), "--with-hooks", "--json")
    assert proc1.returncode == 0, proc1.stderr
    out1 = json.loads(proc1.stdout)
    assert out1["ok"] is True
    assert out1["dry_run"] is False
    _assert_all_five_hook_files(home, out1)

    # Second run MUST be 100% idempotent (unchanged, zero duplicate entries).
    proc2 = _run_rdk(home, "setup", *_client_flags(HOOK_CLIENTS), "--with-hooks", "--json")
    assert proc2.returncode == 0, proc2.stderr
    out2 = json.loads(proc2.stdout)
    assert out2["ok"] is True
    assert all(r["action"] == "unchanged" and not r["applied"] for r in out2["results"])
    for hook_res in out2["hook_results"]:
        assert hook_res["action"] == "unchanged"
        assert hook_res["applied"] is False
        parsed = json.loads(Path(hook_res["hooks_path"]).read_text(encoding="utf-8"))
        assert _count_rdk_commands(parsed) == EXPECTED_EVENT_COUNTS[hook_res["client"]]

    # `rdk doctor --json` MUST report hooks.configured == True and exact event counts!
    doc_proc = _run_rdk(home, "doctor", *_client_flags(HOOK_CLIENTS), "--json")
    assert doc_proc.returncode == 0, doc_proc.stderr
    doc_out = json.loads(doc_proc.stdout)
    assert doc_out["ok"] is True
    doc_by_client = {c["client"]: c for c in doc_out["clients"]}
    for name in HOOK_CLIENTS:
        hooks_diag = doc_by_client[name]["hooks"]
        assert hooks_diag["supported"] is True
        assert hooks_diag["configured"] is True
        assert hooks_diag["hooks_path"] == str(home / EXPECTED_REL_PATHS[name])
        assert hooks_diag["events_configured"] == EXPECTED_EVENT_COUNTS[name]
        assert hooks_diag["events_expected"] == EXPECTED_EVENT_COUNTS[name]
        assert hooks_diag["missing_events"] == []


def test_setup_with_hooks_preserves_existing_user_hooks_and_unrelated_settings(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    home.mkdir()

    # Seed pre-existing configs across all 5 hook files with user hooks & unrelated keys.
    seeds: dict[str, dict[str, Any]] = {
        "antigravity": {
            "user-custom-gate": {
                "PreToolUse": [
                    {
                        "matcher": "Bash",
                        "hooks": [{"type": "command", "command": "/usr/local/bin/my-ag-hook"}],
                    }
                ]
            }
        },
        "claude-code": {
            "theme": "dark",
            "permissions": {"allow": ["Read"]},
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Bash",
                        "hooks": [{"type": "command", "command": "/usr/local/bin/my-claude-guard"}],
                    },
                    {
                        "matcher": "*",
                        "hooks": [
                            {"type": "command", "command": "/usr/local/bin/shared-user-hook"},
                            {"type": "command", "command": "rdk-hook --harness claude-code"},
                        ],
                    },
                ],
                "UserCustomEvent": [{"hooks": [{"type": "command", "command": "echo hi"}]}],
            },
        },
        "cursor": {
            "version": 1,
            "customFlag": True,
            "hooks": {
                "beforeShellExecution": [{"command": "/usr/local/bin/my-cursor-audit"}],
                "customCursorHook": [{"command": "/usr/local/bin/custom-cursor"}],
            },
        },
        "gemini-cli": {
            "selectedAuthType": "oauth",
            "mcpServers": {"other": {"command": "/bin/echo", "args": ["ok"]}},
            "hooks": {
                "BeforeTool": [
                    {
                        "matcher": "shell",
                        "hooks": [{"type": "command", "command": "/usr/local/bin/my-gemini-hook"}],
                    }
                ]
            },
        },
        "codex": {
            "profile": "strict",
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "shell",
                        "hooks": [{"type": "command", "command": "/usr/local/bin/my-codex-hook"}],
                    }
                ]
            },
        },
    }

    for name, content in seeds.items():
        target = home / EXPECTED_REL_PATHS[name]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(content, indent=2) + "\n", encoding="utf-8")

    # Apply setup with hooks twice to verify preservation + idempotency.
    report1 = apply_setup(
        HOOK_CLIENTS,
        options=SetupOptions(home=home, with_hooks=True, hook_binary="rdk-hook"),
    )
    assert report1.ok is True
    for hr in report1.hook_results:
        assert hr.action == "update"
        assert hr.applied is True
        assert hr.backup_path is not None and Path(hr.backup_path).is_file()

    # Check exact preservation of every unrelated key and user hook.
    ag = json.loads((home / EXPECTED_REL_PATHS["antigravity"]).read_text(encoding="utf-8"))
    assert ag["user-custom-gate"] == seeds["antigravity"]["user-custom-gate"]
    assert "raildeck-policy-gate" in ag

    claude = json.loads((home / EXPECTED_REL_PATHS["claude-code"]).read_text(encoding="utf-8"))
    assert claude["theme"] == "dark"
    assert claude["permissions"] == {"allow": ["Read"]}
    assert claude["hooks"]["UserCustomEvent"] == seeds["claude-code"]["hooks"]["UserCustomEvent"]
    claude_pre_cmds = json.dumps(claude["hooks"]["PreToolUse"])
    assert "/usr/local/bin/my-claude-guard" in claude_pre_cmds
    assert "/usr/local/bin/shared-user-hook" in claude_pre_cmds
    assert _count_rdk_commands(claude["hooks"]["PreToolUse"]) == 1

    cursor = json.loads((home / EXPECTED_REL_PATHS["cursor"]).read_text(encoding="utf-8"))
    assert cursor["version"] == 1
    assert cursor["customFlag"] is True
    assert cursor["hooks"]["customCursorHook"] == [{"command": "/usr/local/bin/custom-cursor"}]
    assert {"command": "/usr/local/bin/my-cursor-audit"} in cursor["hooks"]["beforeShellExecution"]
    assert _count_rdk_commands(cursor["hooks"]["beforeShellExecution"]) == 1

    gemini = json.loads((home / EXPECTED_REL_PATHS["gemini-cli"]).read_text(encoding="utf-8"))
    assert gemini["selectedAuthType"] == "oauth"
    assert gemini["mcpServers"]["other"] == {"command": "/bin/echo", "args": ["ok"]}
    assert "raildeck" in gemini["mcpServers"]
    assert "/usr/local/bin/my-gemini-hook" in json.dumps(gemini["hooks"]["BeforeTool"])
    assert _count_rdk_commands(gemini["hooks"]["BeforeTool"]) == 1

    codex = json.loads((home / EXPECTED_REL_PATHS["codex"]).read_text(encoding="utf-8"))
    assert codex["profile"] == "strict"
    assert "/usr/local/bin/my-codex-hook" in json.dumps(codex["hooks"]["PreToolUse"])
    assert _count_rdk_commands(codex["hooks"]["PreToolUse"]) == 1

    # Second run is 100% unchanged and creates zero duplicates.
    report2 = apply_setup(
        HOOK_CLIENTS,
        options=SetupOptions(home=home, with_hooks=True, hook_binary="rdk-hook"),
    )
    assert report2.ok is True
    assert all(hr.action == "unchanged" and not hr.applied for hr in report2.hook_results)


def test_hook_binary_with_spaces_and_commas_is_quoted_across_all_harnesses(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    spaced_binary = "/Users/x/OneDrive-F5,Inc./My Workspace/.venv/bin/rdk-hook"

    report = apply_setup(
        HOOK_CLIENTS,
        options=SetupOptions(home=home, with_hooks=True, hook_binary=spaced_binary),
    )
    assert report.ok is True

    for name in HOOK_CLIENTS:
        target = home / EXPECTED_REL_PATHS[name]
        expected_cmd = f'"{spaced_binary}" --harness {name}'
        parsed = json.loads(target.read_text(encoding="utf-8"))
        commands = _collect_rdk_commands(parsed)
        assert len(commands) == EXPECTED_EVENT_COUNTS[name]
        assert all(cmd == expected_cmd for cmd in commands)


def test_dry_run_makes_zero_filesystem_writes(tmp_path: Path) -> None:
    home = tmp_path / "empty_home"
    home.mkdir()

    proc = _run_rdk(
        home, "setup", *_client_flags(HOOK_CLIENTS), "--with-hooks", "--dry-run", "--json"
    )
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    assert out["ok"] is True
    assert out["dry_run"] is True
    assert len(out["hook_results"]) == len(HOOK_CLIENTS)
    assert all(h["action"] == "create" and h["applied"] is False for h in out["hook_results"])
    assert list(home.iterdir()) == []


def test_unsupported_clients_symlink_refusal_corrupt_json_and_codex_reminder(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    home.mkdir()

    # Unsupported clients handle --with-hooks & doctor cleanly without crashing.
    for name in UNSUPPORTED_CLIENTS:
        spec = get_client(name)
        assert resolve_hooks_path(spec, home=home) is None
        planned = plan_hook_setup(spec, home=home)
        applied = apply_hook_setup(spec, home=home)
        assert planned.action == "unsupported" and planned.ok is True and planned.events_count == 0
        assert applied.action == "unsupported" and applied.ok is True and applied.applied is False
        diag = inspect_client_hooks(spec, home=home)
        assert diag == {
            "supported": False,
            "configured": False,
            "hooks_path": None,
            "events_configured": 0,
            "events_expected": 0,
            "missing_events": [],
        }

    # Symlink refusal: must fail closed and never write through symlink.
    secret_target = tmp_path / "outside_secret.json"
    secret_target.write_text('{"secret": "untouched"}\n', encoding="utf-8")
    claude_hooks = home / EXPECTED_REL_PATHS["claude-code"]
    claude_hooks.parent.mkdir(parents=True, exist_ok=True)
    claude_hooks.symlink_to(secret_target)

    sym_plan = plan_hook_setup(get_client("claude-code"), home=home)
    sym_apply = apply_hook_setup(get_client("claude-code"), home=home)
    assert (sym_plan.action, sym_plan.ok, sym_plan.reason) == ("error", False, "symlink_refused")
    assert (sym_apply.action, sym_apply.ok, sym_apply.reason) == ("error", False, "symlink_refused")
    assert secret_target.read_text(encoding="utf-8") == '{"secret": "untouched"}\n'

    # Corrupt JSON refusal: must fail closed without clobbering existing file.
    cursor_hooks = home / EXPECTED_REL_PATHS["cursor"]
    cursor_hooks.parent.mkdir(parents=True, exist_ok=True)
    cursor_hooks.write_text("{corrupt json", encoding="utf-8")
    corrupt_res = apply_hook_setup(get_client("cursor"), home=home)
    assert corrupt_res.action == "error" and corrupt_res.ok is False
    assert cursor_hooks.read_text(encoding="utf-8") == "{corrupt json"

    # Codex text output prints the 1-line /hooks reminder when created, not on unchanged rerun.
    codex_proc1 = _run_rdk(home, "setup", "--client", "codex", "--with-hooks")
    assert codex_proc1.returncode == 0, codex_proc1.stderr
    assert "Run /hooks in Codex CLI to approve newly registered hooks." in codex_proc1.stdout

    codex_proc2 = _run_rdk(home, "setup", "--client", "codex", "--with-hooks")
    assert codex_proc2.returncode == 0, codex_proc2.stderr
    assert "Run /hooks in Codex CLI to approve newly registered hooks." not in codex_proc2.stdout


def test_rdk_setup_help_cold_start_stays_under_150ms() -> None:
    cmd = _rdk_cmd("setup", "--help")
    warm = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert warm.returncode == 0
    assert "--with-hooks" in warm.stdout

    samples: list[float] = []
    for _ in range(3):
        t0 = time.perf_counter()
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        samples.append((time.perf_counter() - t0) * 1000.0)
        assert proc.returncode == 0
    elapsed_ms = min(samples)
    budget_ms = 250.0 if os.environ.get("CI") else 150.0
    assert elapsed_ms < budget_ms, (
        f"rdk setup --help took {elapsed_ms:.1f} ms (budget <{budget_ms:.0f} ms)"
    )
