"""Phase 18 Wave 3A tests: pure-stdlib rdk-hook fast-path, doctor/init DX, and Docker mount."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import types
from contextlib import closing
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from raildeck.contracts import AutonomyLevel, BudgetCeiling, Run, ToolAction, ToolEffect
from raildeck.governance.crystallizer import compile_guardrail_from_rejection
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.okf_fts5 import CrystallizedRuleStore
from raildeck.kernel.outbox import OutboxStore
from raildeck.kernel.tasks import TaskStore
from raildeck.runtime.validator import _build_workspace_mount_args, _resolve_windows_short_path
from raildeck.surfaces.hooks.fast_path import fast_fail_closed, try_fast_evaluate
from raildeck.surfaces.setup.clients import (
    detect_installed_clients,
    get_client,
    resolve_plugin_config_path,
)

pytestmark = pytest.mark.integration


def _rdk_cmd(*args: str) -> list[str]:
    rdk_bin = Path(sys.executable).parent / "rdk"
    if rdk_bin.is_file():
        return [str(rdk_bin), *args]
    return [sys.executable, "-m", "raildeck.surfaces.cli.app", *args]


def _rdk_hook_cmd(harness: str, workspace: Path) -> list[str]:
    hook_bin = Path(sys.executable).parent / "rdk-hook"
    base = (
        [str(hook_bin)]
        if hook_bin.is_file()
        else [sys.executable, "-m", "raildeck.surfaces.hooks.cli"]
    )
    return [*base, "--harness", harness, "--workspace", str(workspace)]


def _run_hook(
    harness: str,
    payload: dict[str, Any] | str,
    workspace: Path,
    *,
    env: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    proc = subprocess.run(
        _rdk_hook_cmd(harness, workspace),
        input=raw,
        text=True,
        capture_output=True,
        check=False,
        env=env,
    )
    assert proc.stdout.strip(), f"Empty stdout from rdk-hook: stderr={proc.stderr!r}"
    return proc.returncode, json.loads(proc.stdout)


# ---------------------------------------------------------------------------
# 1. Zero-Pydantic `rdk-hook` Cold-Start Latency (<50ms CI / <35ms local) & Zero Pydantic/Filelock
# ---------------------------------------------------------------------------


def test_rdk_hook_fast_path_cold_start_under_80ms_and_zero_pydantic(tmp_path: Path) -> None:
    import time

    # Seed BOTH kernel.sqlite3 AND okf.sqlite3 so latency & zero-pydantic are proven WITH DBs!
    with KernelDatabase(tmp_path / ".raildeck" / "kernel.sqlite3") as db:
        TaskStore(db, outbox=OutboxStore(db)).create_run(
            Run(
                run_id="perf-1",
                workspace_root=str(tmp_path),
                spec_digest="a" * 64,
                stage="07-code",
                autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
                budget_ceiling=BudgetCeiling(),
            )
        )
    with CrystallizedRuleStore(tmp_path / ".raildeck" / "okf.sqlite3") as okf:
        okf.save(
            compile_guardrail_from_rejection(
                title="Block secrets write",
                reason="no",
                action=ToolAction(
                    tool_name="write", effect=ToolEffect.WRITE, target_paths=("secrets/*",)
                ),
                approved_by="op",
                source_run_id="perf-1",
                source_evidence_id="ev-perf-1",
            )
        )

    cases: list[tuple[str, dict[str, Any], dict[str, Any]]] = [
        (
            "read_file_with_kernel_and_okf",
            {
                "hookEventName": "PreToolUse",
                "conversationId": "perf-1",
                "cwd": str(tmp_path),
                "toolCall": {"id": "tc-rf", "name": "read_file", "args": {"Path": "README.md"}},
            },
            {
                "decision": "allow",
                "reason": "Read/non-mutating action 'read' permitted. [tier_2_host_hook]",
            },
        ),
        (
            "read_board_with_kernel_and_okf",
            {
                "hookEventName": "PreToolUse",
                "conversationId": "perf-1",
                "cwd": str(tmp_path),
                "toolCall": {"id": "tc-rb", "name": "read_board", "args": {"since": 1}},
            },
            {
                "decision": "allow",
                "reason": "Read/non-mutating action 'read' permitted. [tier_2_host_hook]",
            },
        ),
    ]

    cmd = _rdk_hook_cmd("antigravity", tmp_path)
    for label, payload, expected in cases:
        raw = json.dumps(payload)
        times_ms: list[float] = []
        for _ in range(7):
            t0 = time.perf_counter()
            proc = subprocess.run(cmd, input=raw, text=True, capture_output=True, check=False)
            elapsed = (time.perf_counter() - t0) * 1000.0
            assert proc.returncode == 0, f"{label} failed: {proc.stderr}"
            assert json.loads(proc.stdout) == expected, label
            times_ms.append(elapsed)
        times_ms.sort()
        median_ms = times_ms[3]
        budget_ms = 80.0 if os.name == "nt" else 50.0
        assert median_ms < budget_ms, (
            f"rdk-hook {label} median {median_ms:.1f} ms exceeded {budget_ms:.0f} ms CI safety "
            f"budget (runs={times_ms})"
        )

    # Assert ZERO pydantic & filelock imports across ALL hook invocations WITH kernel + okf DBs!
    probe = (
        "import io, json, sys; "
        "from raildeck.surfaces.hooks import cli; "
        f"ws = {str(tmp_path)!r}; "
        f"st = {str(tmp_path / 'probe_state')!r}; "
        "payloads = ["
        "  ('antigravity', json.dumps({'hookEventName': 'PreToolUse', 'conversationId': 'p', "
        "    'cwd': ws, 'toolCall': {'id': '1', 'name': 'read_file', "
        "    'args': {'Path': 'README.md'}}}), 0), "
        "  ('antigravity', json.dumps({'hookEventName': 'PreToolUse', 'conversationId': 'p', "
        "    'cwd': ws, 'toolCall': {'id': '2', 'name': 'write_file', "
        "    'args': {'Path': 'secrets/k.txt'}}}), 2), "
        "  ('antigravity', json.dumps({'hookEventName': 'PreInvocation', 'conversationId': 'p', "
        "    'invocationNum': 3, 'lastUserInput': 'clean prompt'}), 0), "
        "  ('antigravity', json.dumps({'hookEventName': 'PostInvocation', "
        "    'invocationNum': 1}), 0), "
        "  ('antigravity', json.dumps({'hookEventName': 'SessionStart'}), 0), "
        "  ('antigravity', json.dumps({'hookEventName': 'Stop'}), 0), "
        "  ('claude-code', json.dumps({'hook_event_name': 'PostToolUse', "
        "    'tool_name': 'Read'}), 0), "
        "  ('antigravity', '{malformed-json', 2), "
        "  ('antigravity', '', 2), "
        "]\n"
        "for h, raw, want_rc in payloads:\n"
        "  sys.stdin = io.StringIO(raw)\n"
        "  rc = cli.main(['--harness', h, '--workspace', ws, '--state-dir', st])\n"
        "  assert rc == want_rc, (h, raw, rc, want_rc)\n"
        "forbidden = ['pydantic', 'filelock', 'dataclasses']; "
        "loaded = [m for m in forbidden if m in sys.modules]; "
        "assert not loaded, f'Heavy modules loaded in hook engine: {loaded}'"
    )
    iso = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, check=False)
    assert iso.returncode == 0, iso.stderr + iso.stdout


def test_fast_path_passive_and_fail_closed_harness_parity(tmp_path: Path) -> None:
    assert try_fast_evaluate("antigravity", {"hookEventName": "Stop"}, workspace_root=tmp_path) == (
        0,
        {"decision": "allow"},
    )
    assert try_fast_evaluate(
        "claude-code", {"hook_event_name": "SessionStart"}, workspace_root=tmp_path
    ) == (0, {"continue": True})
    assert try_fast_evaluate(
        "claude-code",
        {"hook_event_name": "PostToolUse", "tool_name": "Read"},
        workspace_root=tmp_path,
    ) == (0, {"continue": True})
    assert try_fast_evaluate(
        "cursor", {"hook_event_name": "afterFileEdit", "file_path": "a.py"}, workspace_root=tmp_path
    ) == (0, {})
    assert try_fast_evaluate(
        "gemini-cli", {"hook_event_name": "AfterTool", "tool_name": "read_file"},
        workspace_root=tmp_path,
    ) == (0, {})
    assert try_fast_evaluate(
        "opencode", {"event": "tool.execute.after", "tool": "grep"}, workspace_root=tmp_path
    ) == (0, {"allow": True})

    # PostToolUse with error MUST NOT fast-path (must fall through as post_tool_failure).
    assert (
        try_fast_evaluate(
            "antigravity",
            {"hookEventName": "PostToolUse", "isError": True, "error": "boom"},
            workspace_root=tmp_path,
        )
        is None
    )
    # Malformed / empty stdin fails closed cleanly.
    code, body = fast_fail_closed("claude-code", "Fail-closed: empty stdin")
    assert code == 2
    assert body["continue"] is False
    assert "empty stdin" in body["stopReason"]


# ---------------------------------------------------------------------------
# 2. Security Parity: OKF Cedar, Kernel DB, .env, invoke_subagent, computer, Secrets
# ---------------------------------------------------------------------------


def test_fast_path_security_parity_never_bypasses_okf_protected_or_secrets(tmp_path: Path) -> None:
    # 1. `.env` read (via read_file OR sneaked into read_board args) MUST fall through and DENY.
    rc_env, out_env = _run_hook(
        "antigravity",
        {
            "hookEventName": "PreToolUse",
            "conversationId": "sec-1",
            "cwd": str(tmp_path),
            "toolCall": {"id": "c-env", "name": "read_file", "args": {"Path": ".env"}},
        },
        tmp_path,
    )
    assert rc_env == 2
    assert out_env["decision"] == "deny"
    assert "HOST_PROTECTED" in out_env["reason"]

    rc_sneak, out_sneak = _run_hook(
        "antigravity",
        {
            "hookEventName": "PreToolUse",
            "conversationId": "sec-1",
            "cwd": str(tmp_path),
            "toolCall": {"id": "c-sneak", "name": "read_board", "args": {"path": ".env"}},
        },
        tmp_path,
    )
    assert rc_sneak == 2
    assert out_sneak["decision"] == "deny"
    assert "HOST_PROTECTED" in out_sneak["reason"]

    # 2. `invoke_subagent` MUST fall through to bridge (ASK under default supervised_writes).
    rc_sub, out_sub = _run_hook(
        "antigravity",
        {
            "hookEventName": "PreToolUse",
            "conversationId": "sec-1",
            "cwd": str(tmp_path),
            "toolCall": {"id": "c-sub", "name": "invoke_subagent", "args": {"name": "helper"}},
        },
        tmp_path,
    )
    assert rc_sub == 0
    assert out_sub["decision"] == "ask"
    assert (
        try_fast_evaluate(
            "antigravity",
            {
                "hookEventName": "PostToolUse",
                "toolCall": {"id": "c-sub", "name": "invoke_subagent", "args": {"name": "helper"}},
            },
            workspace_root=tmp_path,
        )
        is None
    )

    # 3. `computer` MUST fall through and DENY via R6_UNREGISTERED_TOOL.
    rc_gui, out_gui = _run_hook(
        "antigravity",
        {
            "hookEventName": "PreToolUse",
            "conversationId": "sec-1",
            "cwd": str(tmp_path),
            "toolCall": {"id": "c-gui", "name": "computer", "args": {"action": "screenshot"}},
        },
        tmp_path,
    )
    assert rc_gui == 2
    assert out_gui["decision"] == "deny"
    assert "R6" in out_gui["reason"] or "registered_tools" in out_gui["reason"]

    # 4. Prompt secret `sk-proj-...` in PreInvocation(1) MUST fall through and terminate!
    fake_openai = "sk-proj-" + "A" * 36
    rc_sec, out_sec = _run_hook(
        "antigravity",
        {
            "hookEventName": "PreInvocation",
            "conversationId": "sec-1",
            "cwd": str(tmp_path),
            "invocationNum": 1,
            "lastUserInput": f"Use key {fake_openai}",
        },
        tmp_path,
    )
    assert rc_sec == 0
    assert out_sec.get("terminationBehavior") == "terminate"

    # 5. `.raildeck/okf.sqlite3` present -> MUST fall through and enforce Cedar DENY on read_board!
    ws_okf = tmp_path / "ws_okf"
    (ws_okf / ".raildeck").mkdir(parents=True)
    okf_db = ws_okf / ".raildeck" / "okf.sqlite3"
    rule = compile_guardrail_from_rejection(
        title="Block read_board in test",
        reason="Test Cedar rule must run even for fast-read tools.",
        action=ToolAction(tool_name="read_board", effect=ToolEffect.READ),
        approved_by="alice",
        source_run_id="run-test-1",
        source_evidence_id="ev-test-1",
    )
    with CrystallizedRuleStore(okf_db) as store:
        store.save(rule)
    rb_payload = {
        "hookEventName": "PreToolUse",
        "conversationId": "sec-okf",
        "cwd": str(ws_okf),
        "toolCall": {"id": "c-rb-okf", "name": "read_board", "args": {"since": 1}},
    }
    assert try_fast_evaluate("antigravity", rb_payload, workspace_root=ws_okf) is None
    rc_okf, out_okf = _run_hook("antigravity", rb_payload, ws_okf)
    assert rc_okf == 2
    assert out_okf["decision"] == "deny"
    assert rule.rule_id in out_okf["reason"]

    # 6. `.raildeck/kernel.sqlite3` present -> passive SessionStart delegates to stdlib bridge,
    #    and PreInvocation(invocationNum=3) is NEVER blindly skipped (blocks new secrets!).
    ws_kern = tmp_path / "ws_kern"
    (ws_kern / ".raildeck").mkdir(parents=True)
    kern_db = ws_kern / ".raildeck" / "kernel.sqlite3"
    with closing(sqlite3.connect(kern_db)) as conn:
        conn.execute("CREATE TABLE runs (run_id TEXT, stage TEXT, state TEXT, updated_at TEXT)")
        conn.execute(
            "CREATE TABLE outbox (event_id TEXT, run_id TEXT, task_id TEXT, "
            "event_type TEXT, actor TEXT, payload_json TEXT, occurred_at TEXT)"
        )
        conn.commit()
    assert try_fast_evaluate(
        "antigravity", {"hookEventName": "SessionStart"}, workspace_root=ws_kern
    ) is None
    assert try_fast_evaluate(
        "antigravity",
        {"hookEventName": "PreInvocation", "invocationNum": 3, "lastUserInput": f"k={fake_openai}"},
        workspace_root=ws_kern,
    ) is None
    rc_inv3, out_inv3 = _run_hook(
        "antigravity",
        {
            "hookEventName": "PreInvocation",
            "conversationId": "sec-inv3",
            "cwd": str(ws_kern),
            "invocationNum": 3,
            "lastUserInput": f"Turn 3 secret {fake_openai}",
        },
        ws_kern,
    )
    assert rc_inv3 == 0
    assert out_inv3.get("terminationBehavior") == "terminate"


# ---------------------------------------------------------------------------
# 3. `rdk doctor` Antigravity Plugin Detection & No False-Positive `gemini-cli`
# ---------------------------------------------------------------------------


def test_doctor_deep_passes_with_antigravity_global_plugin_and_no_false_positive_gemini_cli(
    tmp_path: Path,
) -> None:
    fake_home = tmp_path / "home"
    ws = tmp_path / "ws"
    ws.mkdir()
    # Antigravity user has ~/.gemini/antigravity + global plugin mcp_config.json (NO gemini-cli!).
    (fake_home / ".gemini" / "antigravity").mkdir(parents=True)
    plugin_cfg = resolve_plugin_config_path(get_client("antigravity"), home=fake_home)
    expected_plugin_cfg = (
        fake_home / ".gemini" / "config" / "plugins" / "raildeck" / "mcp_config.json"
    )
    assert plugin_cfg == expected_plugin_cfg
    plugin_cfg.parent.mkdir(parents=True, exist_ok=True)
    plugin_cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "raildeck-mcp": {
                        "command": sys.executable,
                        "args": ["-m", "raildeck.surfaces.cli.app", "mcp", "--transport", "stdio"],
                        "env": {"RDK_MCP_TOOL_CATALOG_PROFILE": "hot-cold"},
                    }
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    from raildeck.surfaces.setup.hook_installer import apply_hook_setup

    apply_hook_setup(get_client("antigravity"), home=fake_home, hook_binary="rdk-hook")

    detected_names = [c.name for c in detect_installed_clients(home=fake_home)]
    assert detected_names == ["antigravity"]
    assert "gemini-cli" not in detected_names

    env = {**os.environ, "HOME": str(fake_home), "USERPROFILE": str(fake_home)}
    proc = subprocess.run(
        _rdk_cmd("doctor", "--deep", "--workspace", str(ws), "--json"),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    report = json.loads(proc.stdout)
    assert report["ok"] is True
    assert [c["client"] for c in report["clients"]] == ["antigravity"]
    assert report["clients"][0]["status"] == "ok"
    assert report["clients"][0]["config_path"] == str(plugin_cfg)
    assert report["canary"]["ok"] is True

    # Even if primary ~/.gemini/antigravity/mcp_config.json exists without Raildeck, plugin passes.
    primary_cfg = fake_home / ".gemini" / "antigravity" / "mcp_config.json"
    primary_cfg.write_text(json.dumps({"mcpServers": {"other": {"command": "/bin/echo"}}}), "utf-8")
    proc2 = subprocess.run(
        _rdk_cmd("doctor", "--deep", "--workspace", str(ws), "--json"),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc2.returncode == 0, proc2.stdout + proc2.stderr
    report2 = json.loads(proc2.stdout)
    assert report2["ok"] is True
    assert report2["clients"][0]["config_path"] == str(plugin_cfg)

    # Once ~/.gemini/settings.json exists, gemini-cli IS legitimately detected.
    (fake_home / ".gemini" / "settings.json").write_text("{}", encoding="utf-8")
    assert "gemini-cli" in [c.name for c in detect_installed_clients(home=fake_home)]


# ---------------------------------------------------------------------------
# 4. Honest `opencode` Tier & `rdk init --dry-run` Onboarding Guidance
# ---------------------------------------------------------------------------


def test_opencode_reports_tier_3_advisory_and_init_dry_run_guides_setup_before_doctor(
    tmp_path: Path,
) -> None:
    assert get_client("opencode").enforcement_tier == "tier_3_advisory"

    fake_home = tmp_path / "empty_home"
    fake_home.mkdir()
    empty_ws = tmp_path / "empty_ws"
    empty_ws.mkdir()
    env = {**os.environ, "HOME": str(fake_home), "USERPROFILE": str(fake_home)}

    proc_text = subprocess.run(
        _rdk_cmd("init", str(empty_ws), "--dry-run"),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_text.returncode == 0, proc_text.stderr
    idx_setup = proc_text.stdout.find("rdk setup --all-detected --with-hooks")
    idx_doctor = proc_text.stdout.find("rdk doctor --deep")
    assert idx_setup != -1 and idx_doctor != -1
    assert idx_setup < idx_doctor, f"Expected setup before doctor in:\n{proc_text.stdout}"

    proc_json = subprocess.run(
        _rdk_cmd("init", str(empty_ws), "--dry-run", "--json"),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_json.returncode == 0, proc_json.stderr
    data = json.loads(proc_json.stdout)
    assert data["setup"]["reason"] == "no_harnesses_detected"
    assert data["next_commands"][0] == "rdk setup --all-detected --with-hooks"
    assert data["next_commands"][1] == "rdk doctor --deep"


# ---------------------------------------------------------------------------
# 5. Windows Docker `,` + `:` Mount Handling
# ---------------------------------------------------------------------------


def test_docker_workspace_mount_windows_short_path_fallback_and_actionable_error() -> None:
    win_ws = r"C:\Users\dev\OneDrive-F5,Inc.\sh-sdlc"
    short_ws = r"C:\Users\dev\ONEDRI~1\sh-sdlc"

    # 1. Mocked short-path helper returns valid comma-free 8.3 path -> --mount bind readonly.
    with patch(
        "raildeck.runtime.validator._resolve_windows_short_path",
        return_value=short_ws,
    ):
        flag, spec = _build_workspace_mount_args(win_ws, "/workspace")
    assert flag == "--mount"
    assert spec == f"type=bind,src={short_ws},dst=/workspace,readonly"

    # 2. When fallback fails (None or still has comma), raise actionable ValueError.
    with (
        patch("raildeck.runtime.validator._resolve_windows_short_path", return_value=None),
        pytest.raises(ValueError, match="junction/symlink"),
    ):
        _build_workspace_mount_args(win_ws, "/workspace")

    with (
        patch(
            "raildeck.runtime.validator._resolve_windows_short_path",
            return_value=r"C:\still,comma\repo",
        ),
        pytest.raises(ValueError, match="junction/symlink"),
    ):
        _build_workspace_mount_args(win_ws, "/workspace")

    # 3. Direct `_resolve_windows_short_path` test with simulated nt + ctypes.windll.kernel32.
    def _fake_get_short(_path: str, buf: Any, size: int) -> int:
        if buf is None or size == 0:
            return len(short_ws) + 1
        buf.value = short_ws
        return len(short_ws)

    fake_windll = types.SimpleNamespace(
        kernel32=types.SimpleNamespace(GetShortPathNameW=_fake_get_short)
    )
    with (
        patch("raildeck.runtime.validator.os.name", "nt"),
        patch("raildeck.runtime.validator.ctypes.WinDLL", None, create=True),
        patch("raildeck.runtime.validator.ctypes.windll", fake_windll, create=True),
    ):
        assert _resolve_windows_short_path(win_ws) == short_ws

    if os.name != "nt":
        assert _resolve_windows_short_path(win_ws) is None
