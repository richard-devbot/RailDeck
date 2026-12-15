"""Integration E2E tests spawning real `rdk-hook` subprocesses across all 6 harnesses."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

pytestmark = pytest.mark.integration


def _hook_cmd(harness: str, workspace: Path, state_dir: Path) -> list[str]:
    hook_bin = Path(sys.executable).parent / "rdk-hook"
    base = [str(hook_bin)] if hook_bin.is_file() else [
        sys.executable,
        "-m",
        "raildeck.surfaces.hooks.cli",
    ]
    return [
        *base,
        "--harness",
        harness,
        "--workspace",
        str(workspace),
        "--state-dir",
        str(state_dir),
    ]


def _run_hook(
    harness: str,
    payload: dict[str, Any] | str,
    workspace: Path,
    state_dir: Path,
) -> tuple[int, dict[str, Any]]:
    raw_in = payload if isinstance(payload, str) else json.dumps(payload)
    proc = subprocess.run(
        _hook_cmd(harness, workspace, state_dir),
        input=raw_in,
        text=True,
        capture_output=True,
        check=False,
    )
    assert proc.stdout.strip(), f"Empty stdout from rdk-hook ({harness}): stderr={proc.stderr!r}"
    return proc.returncode, json.loads(proc.stdout)


def _harness_payload(
    harness: str,
    *,
    tool_name: str,
    args: dict[str, Any],
    call_id: str,
    workspace: Path,
) -> dict[str, Any]:
    if harness == "antigravity":
        return {
            "hookEventName": "PreToolUse",
            "conversationId": "e2e-sess",
            "cwd": str(workspace),
            "toolCall": {"id": call_id, "name": tool_name, "args": args},
        }
    if harness == "claude-code":
        return {
            "hook_event_name": "PreToolUse",
            "session_id": "e2e-sess",
            "tool_use_id": call_id,
            "tool_name": tool_name,
            "tool_input": args,
            "cwd": str(workspace),
        }
    if harness == "gemini-cli":
        return {
            "hook_event_name": "BeforeTool",
            "session_id": "e2e-sess",
            "tool_use_id": call_id,
            "tool_name": tool_name,
            "tool_input": args,
            "cwd": str(workspace),
        }
    if harness == "codex":
        return {
            "hook_event_name": "PreToolUse",
            "thread_id": "e2e-sess",
            "call_id": call_id,
            "tool_name": tool_name,
            "tool_input": args,
            "cwd": str(workspace),
        }
    if harness == "cursor":
        return {
            "hook_event_name": "beforeMCPExecution",
            "conversation_id": "e2e-sess",
            "call_id": call_id,
            "tool_name": tool_name,
            "tool_input": args,
            "workspace_roots": [str(workspace)],
        }
    if harness == "opencode":
        return {
            "event": "tool.execute.before",
            "sessionID": "e2e-sess",
            "callID": call_id,
            "tool": tool_name,
            "args": args,
            "directory": str(workspace),
        }
    raise AssertionError(f"Unexpected harness: {harness}")


def _assert_denied(harness: str, rc: int, out: dict[str, Any]) -> str:
    if harness == "claude-code":
        assert rc == 2
        assert out["continue"] is False
        return str(out["stopReason"])
    if harness == "codex":
        assert rc == 2
        assert out["decision"] == "deny"
        return str(out["reason"])
    if harness == "cursor":
        assert out["permission"] == "deny"
        assert out["decision"] == "deny"
        return str(out["reason"])
    if harness == "opencode":
        assert out["allow"] is False
        assert out["decision"] == "deny"
        return str(out["reason"])
    assert out["decision"] == "deny"
    return str(out["reason"])


def _assert_allowed(harness: str, rc: int, out: dict[str, Any]) -> str:
    assert rc == 0
    if harness == "claude-code":
        assert out["continue"] is True
        return str(out.get("stopReason", ""))
    if harness == "cursor":
        assert out["permission"] == "allow"
        return str(out["reason"])
    if harness == "opencode":
        assert out["allow"] is True
        return str(out["reason"])
    assert out["decision"] == "allow"
    return str(out["reason"])


@pytest.mark.parametrize(
    "harness",
    ["antigravity", "claude-code", "gemini-cli", "codex", "cursor", "opencode"],
)
def test_real_rdk_hook_subprocess_all_six_harnesses(tmp_path: Path, harness: str) -> None:
    state_dir = tmp_path / f"state-{harness}"

    # 1. Safe workspace read allowed with explicit Tier 2 reporting.
    allow_payload = _harness_payload(
        harness,
        tool_name="read_file",
        args={"path": "src/app.py"},
        call_id=f"allow-{harness}",
        workspace=tmp_path,
    )
    rc_ok, out_ok = _run_hook(harness, allow_payload, tmp_path, state_dir)
    reason_ok = _assert_allowed(harness, rc_ok, out_ok)
    assert "tier_2_host_hook" in reason_ok

    # 2. Unknown `computer` tool (#628) hard-denied under R6 closed-world.
    comp_payload = _harness_payload(
        harness,
        tool_name="computer",
        args={"action": "screenshot"},
        call_id=f"comp-{harness}",
        workspace=tmp_path,
    )
    rc_comp, out_comp = _run_hook(harness, comp_payload, tmp_path, state_dir)
    reason_comp = _assert_denied(harness, rc_comp, out_comp)
    assert "tier_2_host_hook" in reason_comp

    # 3. Write to `.git/config` hard-denied under HOST_PROTECTED.
    prot_payload = _harness_payload(
        harness,
        tool_name="write_file",
        args={"file_path": ".git/config", "content": "[core]\n"},
        call_id=f"prot-{harness}",
        workspace=tmp_path,
    )
    rc_prot, out_prot = _run_hook(harness, prot_payload, tmp_path, state_dir)
    reason_prot = _assert_denied(harness, rc_prot, out_prot)
    assert "HOST_PROTECTED" in reason_prot
    assert "tier_2_host_hook" in reason_prot


def test_duplicate_tool_call_id_triggers_exactly_one_broker_evaluation_across_processes(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state-dedup"
    count_log = tmp_path / "broker_eval_count.log"

    # Run two separate Python subprocesses invoking the real hook CLI with a spy counter
    # around PolicyBroker.decide() to prove #627 cross-process call-ID deduplication.
    wrapper = (
        "import sys\n"
        "from pathlib import Path\n"
        "from raildeck.governance import policy_core as pc\n"
        "from raildeck.surfaces.hooks.cli import main\n"
        "orig = pc.decide_core\n"
        "log = Path(sys.argv.pop(1))\n"
        "def counted(a, c, **kw):\n"
        "    with log.open('a', encoding='utf-8') as f:\n"
        "        f.write('1\\n')\n"
        "    return orig(a, c, **kw)\n"
        "pc.decide_core = counted\n"
        "raise SystemExit(main(sys.argv[1:]))\n"
    )
    payload = json.dumps(
        _harness_payload(
            "antigravity",
            tool_name="write_file",
            args={"Path": "src/feature.py", "content": "x = 1"},
            call_id="dup-id-627",
            workspace=tmp_path,
        )
    )
    cmd = [
        sys.executable,
        "-c",
        wrapper,
        str(count_log),
        "--harness",
        "antigravity",
        "--workspace",
        str(tmp_path),
        "--state-dir",
        str(state_dir),
    ]
    env = {**os.environ, "RDK_AUTONOMY_LEVEL": "auto_pilot"}
    p1 = subprocess.run(cmd, input=payload, text=True, capture_output=True, check=False, env=env)
    p2 = subprocess.run(cmd, input=payload, text=True, capture_output=True, check=False, env=env)
    assert p1.returncode == 0 and p2.returncode == 0
    out1 = json.loads(p1.stdout)
    out2 = json.loads(p2.stdout)
    assert out1 == out2
    assert out1["decision"] == "allow"
    assert "tier_2_host_hook" in out1["reason"]

    # Broker MUST have been evaluated strictly ONCE across both separate subprocesses (#627).
    eval_lines = count_log.read_text(encoding="utf-8").splitlines()
    assert len(eval_lines) == 1

    with closing(sqlite3.connect(state_dir / "hook_dedup.sqlite3")) as conn:
        row_count = conn.execute(
            "SELECT COUNT(*) FROM hook_dedup WHERE call_id = 'dup-id-627'"
        ).fetchone()
    assert row_count == (1,)


def test_malformed_stdin_and_antigravity_arguments_key_fail_closed(tmp_path: Path) -> None:
    state_dir = tmp_path / "state-fail-closed"
    rc_bad, out_bad = _run_hook("claude-code", "{broken-json", tmp_path, state_dir)
    assert rc_bad == 2
    assert out_bad["continue"] is False

    # Antigravity payload using `toolCall.arguments` for `.git/config` must be denied.
    ag_arguments_payload = {
        "hookEventName": "PreToolUse",
        "conversationId": "e2e-ag-args",
        "cwd": str(tmp_path),
        "toolCall": {
            "id": "ag-arg-bypass-check",
            "name": "write_file",
            "arguments": {"Path": ".git/config", "Content": "[core]\n"},
        },
    }
    rc_ag, out_ag = _run_hook("antigravity", ag_arguments_payload, tmp_path, state_dir)
    assert rc_ag == 2
    assert out_ag["decision"] == "deny"
    assert "HOST_PROTECTED" in out_ag["reason"]
