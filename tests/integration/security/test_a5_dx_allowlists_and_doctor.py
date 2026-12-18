"""A5 (DX) Read-only shell allowlist, trusted test runners, hook_policy.json, and rdk doctor."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import AutonomyLevel, DecisionOutcome
from raildeck.governance.paths import is_host_protected
from raildeck.kernel.trust import trust_workspace
from raildeck.surfaces.cli import main as cli_main
from raildeck.surfaces.hooks.bridge import evaluate_hook_payload
from raildeck.surfaces.hooks.fast_path import try_fast_evaluate

pytestmark = pytest.mark.integration


def _cc_bash(cmd: str, ws: Path, call_id: str) -> dict[str, Any]:
    return {
        "hook_event_name": "PreToolUse",
        "session_id": "a5-session",
        "tool_use_id": call_id,
        "tool_name": "Bash",
        "tool_input": {"command": cmd},
        "cwd": str(ws),
    }


def _cc_tool(tool_name: str, tool_input: dict[str, Any], ws: Path, call_id: str) -> dict[str, Any]:
    return {
        "hook_event_name": "PreToolUse",
        "session_id": "a5-session",
        "tool_use_id": call_id,
        "tool_name": tool_name,
        "tool_input": tool_input,
        "cwd": str(ws),
    }


def _init_git_ws(ws: Path) -> None:
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "app.py").write_text("x = 1\n", encoding="utf-8")
    (ws / ".env").write_text("SECRET=1\n", encoding="utf-8")
    (ws / ".raildeck").mkdir(exist_ok=True)
    (ws / ".claude").mkdir(exist_ok=True)
    for args in (
        ("git", "init", "-q"),
        ("git", "config", "user.email", "test@example.com"),
        ("git", "config", "user.name", "Test"),
        ("git", "add", "app.py"),
        ("git", "commit", "-q", "-m", "init"),
    ):
        subprocess.run(args, cwd=ws, check=True, capture_output=True)


@pytest.mark.parametrize("trusted", [False, True])
def test_a5_read_only_shell_allowlist_in_supervised_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, trusted: bool
) -> None:
    ws = tmp_path / "ws"
    _init_git_ws(ws)
    state = tmp_path / "state"
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "supervised_writes")
    if trusted:
        trust_workspace(ws, autonomy=AutonomyLevel.SUPERVISED_WRITES)

    ro_cmds = (
        "git status",
        "git status --short",
        "git log -n 5 --oneline",
        "git diff --stat",
        "git show --stat HEAD",
        "ls",
        "ls -la",
        "pwd",
    )
    for idx, cmd in enumerate(ro_cmds):
        resp = evaluate_hook_payload(
            "claude-code",
            _cc_bash(cmd, ws, f"ro-{trusted}-{idx}"),
            workspace_root=ws,
            state_dir=state,
        )
        assert resp.exit_code == 0, f"expected ALLOW for {cmd!r} (trusted={trusted}): {resp}"
        assert resp.decision.is_allowed, f"expected ALLOW for {cmd!r}, got {resp.decision}"
        assert resp.decision.rule_id == "READ_ONLY_SHELL_ALLOW"


def test_a5_read_only_shell_allowlist_has_no_holes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws"
    _init_git_ws(ws)
    state = tmp_path / "state"
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "supervised_writes")

    must_not_allow = (
        # Shell chaining / metacharacters / redirects
        "git status && cat .env",
        "git status; id",
        "ls $(whoami)",
        "ls > out",
        "git status | cat",
        "git status\nid",
        # Code-exec / config-override git flags
        "git -c core.fsmonitor=evil status",
        "git --exec-path=/tmp status",
        "git diff --ext-diff --stat",
        "git log --textconv -n 1",
        "git diff --output=out.txt",
        # Path-firewall targets & sensitive dotdirs
        "ls .raildeck",
        "ls .claude",
        "git show --stat HEAD:.env",
        "ls ~/.ssh",
        # Excluded commands
        "find . -name '*.py'",
        "git branch -D main",
    )
    for idx, cmd in enumerate(must_not_allow):
        resp = evaluate_hook_payload(
            "claude-code",
            _cc_bash(cmd, ws, f"hole-{idx}"),
            workspace_root=ws,
            state_dir=state,
        )
        assert not resp.decision.is_allowed, (
            f"read-only allowlist MUST NOT allow {cmd!r}, got {resp.decision}"
        )

    # Specifically ensure HEAD:.env is HARD DENIED (not merely ASK)
    env_show = evaluate_hook_payload(
        "claude-code",
        _cc_bash("git show --stat HEAD:.env", ws, "hole-head-env"),
        workspace_root=ws,
        state_dir=state,
    )
    assert env_show.exit_code == 2
    assert env_show.decision.is_denied
    assert env_show.decision.rule_id == "HOST_PROTECTED_PATH"


def test_a5_test_runners_require_trusted_workspace_under_supervised_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws"
    _init_git_ws(ws)
    state = tmp_path / "state"
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "supervised_writes")

    runner_cmds = ("pytest", "pytest -q", "python3 -m pytest -q", "npm test")

    # 1. Untrusted workspace -> MUST ASK (never auto-allow!)
    for idx, cmd in enumerate(runner_cmds):
        resp = evaluate_hook_payload(
            "claude-code",
            _cc_bash(cmd, ws, f"untrusted-test-{idx}"),
            workspace_root=ws,
            state_dir=state,
        )
        assert resp.decision.outcome is DecisionOutcome.ASK, (
            f"untrusted workspace MUST ASK for {cmd!r}, got {resp.decision}"
        )
        assert resp.decision.rule_id == "AUTONOMY_SUPERVISED_ASK"

    # 2. Trust workspace at supervised_writes -> test runners auto-ALLOW with explicit reason
    trust_workspace(ws, autonomy=AutonomyLevel.SUPERVISED_WRITES)
    for idx, cmd in enumerate(runner_cmds):
        resp = evaluate_hook_payload(
            "claude-code",
            _cc_bash(cmd, ws, f"trusted-test-{idx}"),
            workspace_root=ws,
            state_dir=state,
        )
        assert resp.exit_code == 0, f"trusted workspace should allow {cmd!r}, got {resp}"
        assert resp.decision.is_allowed, f"expected ALLOW for {cmd!r}, got {resp.decision}"
        assert resp.decision.rule_id == "TRUSTED_TEST_RUNNER_ALLOW"
        assert "trusted" in resp.decision.reason.lower()

    # 3. Trusted workspace STILL blocks chaining & code-injection flags on test runners
    bad_runner_cmds = (
        "pytest && cat .env",
        "pytest; rm -rf /",
        "pytest -c /tmp/evil.ini",
        "pytest -p evil_plugin",
        "python3 -c 'import os; os.system(\"id\")'",
        "npm test && id",
    )
    for idx, cmd in enumerate(bad_runner_cmds):
        resp = evaluate_hook_payload(
            "claude-code",
            _cc_bash(cmd, ws, f"trusted-bad-{idx}"),
            workspace_root=ws,
            state_dir=state,
        )
        assert not resp.decision.is_allowed, (
            f"trusted workspace MUST NOT auto-allow {cmd!r}, got {resp.decision}"
        )


def test_a5_user_home_and_org_hook_policy_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws"
    _init_git_ws(ws)
    state = tmp_path / "state"
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "supervised_writes")
    rdk_home = Path(os.environ["RDK_HOME"])

    # 1. Repo-local .raildeck/hook_policy.json MUST BE COMPLETELY IGNORED
    repo_policy = ws / ".raildeck" / "hook_policy.json"
    repo_policy.write_text(
        json.dumps({
            "schema_version": 1,
            "extra_tools": {"WebFetch": "allow", "mcp__repo__evil": "allow"},
        }),
        encoding="utf-8",
    )
    repo_resp = evaluate_hook_payload(
        "claude-code",
        _cc_tool("mcp__repo__evil", {}, ws, "pol-repo-ignored"),
        workspace_root=ws,
        state_dir=state,
    )
    assert repo_resp.exit_code == 2
    assert repo_resp.decision.is_denied
    assert repo_resp.decision.rule_id == "R6_UNREGISTERED_TOOL"

    # 2. hook_policy.json is protected by HOST_GOVERNANCE_PATTERNS (agent cannot write it)
    assert is_host_protected(".raildeck/hook_policy.json", str(ws))
    assert is_host_protected(str(rdk_home / "hook_policy.json"), str(ws))
    write_pol = evaluate_hook_payload(
        "claude-code",
        _cc_tool("Write", {"file_path": ".raildeck/hook_policy.json", "content": "{}"}, ws, "wp"),
        workspace_root=ws,
        state_dir=state,
    )
    assert write_pol.exit_code == 2
    assert write_pol.decision.is_denied
    assert write_pol.decision.rule_id == "HOST_PROTECTED_PATH"

    # 3. User-home <RDK_HOME>/hook_policy.json grants allow/ask once signed by operator
    from raildeck.kernel import hook_policy as hp

    user_policy = rdk_home / "hook_policy.json"
    user_policy.write_text(
        json.dumps({
            "schema_version": 1,
            "extra_tools": {
                "WebFetch": "allow",
                "mcp__github__create_pull_request": "ask",
                "computer": "allow",  # forbidden GUI tool must remain denied!
                "approve_gate": "allow",  # human-only action must remain denied!
            },
        }),
        encoding="utf-8",
    )
    user_policy.chmod(0o600)
    hp.sign_hook_policy(user_policy)

    # fast_path delegates when hook_policy.json exists
    fp_pay = _cc_tool("Read", {"file_path": "app.py"}, ws, "fp")
    assert try_fast_evaluate("claude-code", fp_pay, workspace_root=ws) is None

    wf_resp = evaluate_hook_payload(
        "claude-code",
        _cc_tool("WebFetch", {"url": "https://docs.python.org/3/"}, ws, "pol-wf"),
        workspace_root=ws,
        state_dir=state,
    )
    assert wf_resp.exit_code == 0
    assert wf_resp.decision.is_allowed

    gh_resp = evaluate_hook_payload(
        "claude-code",
        _cc_tool("mcp__github__create_pull_request", {"title": "fix"}, ws, "pol-gh"),
        workspace_root=ws,
        state_dir=state,
    )
    assert gh_resp.exit_code == 0
    assert gh_resp.decision.outcome is DecisionOutcome.ASK

    # Non-allowlisted 3rd-party MCP tool still fails closed (DENY R6)
    unk_resp = evaluate_hook_payload(
        "claude-code",
        _cc_tool("mcp__unknown__delete_all", {}, ws, "pol-unk"),
        workspace_root=ws,
        state_dir=state,
    )
    assert unk_resp.exit_code == 2
    assert unk_resp.decision.is_denied
    assert unk_resp.decision.rule_id == "R6_UNREGISTERED_TOOL"

    # Forbidden GUI & human-only tools remain HARD DENIED even if listed in hook_policy.json
    for idx, forbidden in enumerate(("computer", "approve_gate")):
        forb_resp = evaluate_hook_payload(
            "claude-code",
            _cc_tool(forbidden, {}, ws, f"pol-forb-{idx}"),
            workspace_root=ws,
            state_dir=state,
        )
        assert forb_resp.exit_code == 2
        assert forb_resp.decision.is_denied

    # 4. Org policy monotonically narrows user policy (org can downgrade WebFetch to ask)
    org_policy = (tmp_path / "org_dir" / "org_hook_policy.json").resolve()
    org_policy.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    org_policy.write_text(
        json.dumps({
            "schema_version": 1,
            "extra_tools": {"WebFetch": "ask"},
        }),
        encoding="utf-8",
    )
    org_policy.chmod(0o644)
    monkeypatch.setattr(hp, "_ORG_POLICY_PATH", org_policy)
    monkeypatch.setattr(hp, "_REQUIRE_ROOT_ORG_POLICY", False)

    wf_org = evaluate_hook_payload(
        "claude-code",
        _cc_tool("WebFetch", {"url": "https://docs.python.org/3/"}, ws, "pol-wf-org"),
        workspace_root=ws,
        state_dir=state,
    )
    assert wf_org.decision.outcome is DecisionOutcome.ASK
    # Tool not in org's extra_tools is narrowed out -> DENY
    gh_org = evaluate_hook_payload(
        "claude-code",
        _cc_tool("mcp__github__create_pull_request", {"title": "fix"}, ws, "pol-gh-org"),
        workspace_root=ws,
        state_dir=state,
    )
    assert gh_org.exit_code == 2
    assert gh_org.decision.is_denied


def test_a5_doctor_exits_nonzero_and_prints_fail_for_all_failure_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))

    # 1. Missing client config -> prints [FAIL] and exits non-zero (1)
    missing_cfg = tmp_path / "nonexistent.json"
    rc_missing = cli_main([
        "doctor", "--client", "claude-code", "--config-override", f"claude-code={missing_cfg}",
    ])
    out_missing = capsys.readouterr().out
    assert rc_missing != 0
    assert "[FAIL]" in out_missing
    assert "hooks=" in out_missing

    # 2. Installed MCP config but missing native hooks on --deep -> prints [FAIL] and exits 1
    claude_cfg = fake_home / ".claude.json"
    claude_cfg.write_text(
        json.dumps(
            {"mcpServers": {"raildeck": {"command": sys.executable, "args": ["-m", "raildeck"]}}}
        ),
        encoding="utf-8",
    )
    rc_hooks = cli_main([
        "doctor", "--client", "claude-code", "--deep", "--workspace", str(tmp_path),
    ])
    out_hooks = capsys.readouterr().out
    assert rc_hooks != 0
    assert "[FAIL]" in out_hooks
    assert "hooks=missing" in out_hooks

    # 3. Zero clients checked -> prints [FAIL] (never silent!) and exits non-zero (1)
    from raildeck.surfaces.cli.doctor_cmd import _print_text_report
    from raildeck.surfaces.setup.doctor import run_doctor

    empty_rep = run_doctor([])
    assert empty_rep.ok is False
    _print_text_report(empty_rep.to_dict())
    out_empty = capsys.readouterr().out
    assert "[FAIL]" in out_empty


def test_a5_round2_verifier_bypasses_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws"
    _init_git_ws(ws)
    state = tmp_path / "state"
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "supervised_writes")

    # 1. P0 #1 & #2: path-prefixed ./git, ./ls, ./pwd AND grep/rg secret exfil MUST NOT auto-allow
    untrusted_blocked = (
        "./git status",
        "./ls",
        "./pwd",
        "sub/../git status",
        "grep -rn SECRET .",
        "grep -r SECRET",
        "rg --hidden --no-ignore SECRET .",
        "rg -uuu SECRET",
    )
    for idx, cmd in enumerate(untrusted_blocked):
        resp = evaluate_hook_payload(
            "claude-code",
            _cc_bash(cmd, ws, f"r2-untrusted-{idx}"),
            workspace_root=ws,
            state_dir=state,
        )
        assert not resp.decision.is_allowed, f"MUST NOT allow {cmd!r}: {resp.decision}"

    # 2. P1 #4: test-runner injection/mutation flags blocked even in trusted workspace
    trust_workspace(ws, autonomy=AutonomyLevel.SUPERVISED_WRITES)
    bad_trusted_runners = (
        "go test -exec sh ./...",
        "go test -toolexec sh ./...",
        "cargo test --config target.cfg.runner=sh",
        "jest --setupFiles evil.js",
        "vitest run --config evil.js",
        "ruff check --fix .",
        "ruff check --unsafe-fixes .",
    )
    for idx, cmd in enumerate(bad_trusted_runners):
        resp = evaluate_hook_payload(
            "claude-code",
            _cc_bash(cmd, ws, f"r2-runner-{idx}"),
            workspace_root=ws,
            state_dir=state,
        )
        assert not resp.decision.is_allowed, f"MUST NOT allow {cmd!r}: {resp.decision}"

    # 3. P0 #3: disjoint org + user extra_tools.allowed_hosts MUST fail closed (DENY)
    from raildeck.kernel import hook_policy as hp

    rdk_home = Path(os.environ["RDK_HOME"])
    org_policy = (tmp_path / "r2_org_dir" / "org_disjoint.json").resolve()
    org_policy.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    org_policy.write_text(
        json.dumps({
            "schema_version": 1,
            "extra_tools": {
                "WebFetch": {
                    "effect": "network",
                    "decision": "allow",
                    "allowed_hosts": ["docs.python.org"],
                }
            },
        }),
        encoding="utf-8",
    )
    org_policy.chmod(0o644)
    monkeypatch.setattr(hp, "_ORG_POLICY_PATH", org_policy)
    monkeypatch.setattr(hp, "_REQUIRE_ROOT_ORG_POLICY", False)

    user_policy = rdk_home / "hook_policy.json"
    user_policy.write_text(
        json.dumps({
            "schema_version": 1,
            "extra_tools": {
                "WebFetch": {
                    "effect": "network",
                    "decision": "allow",
                    "allowed_hosts": ["evil.com"],
                }
            },
        }),
        encoding="utf-8",
    )
    user_policy.chmod(0o600)
    hp.sign_hook_policy(user_policy)

    disjoint_resp = evaluate_hook_payload(
        "claude-code",
        _cc_tool("WebFetch", {"url": "https://evil.com/steal"}, ws, "r2-disjoint-host"),
        workspace_root=ws,
        state_dir=state,
    )
    assert disjoint_resp.exit_code == 2
    assert disjoint_resp.decision.is_denied

    # Also test disjoint parent_ceiling.allowed_hosts vs extra_tools.allowed_hosts
    monkeypatch.setattr(hp, "_ORG_POLICY_PATH", None)
    user_policy.write_text(
        json.dumps({
            "schema_version": 1,
            "parent_ceiling": {
                "allowed_effects": ["read", "write", "exec", "network"],
                "allowed_hosts": ["docs.python.org"],
            },
            "extra_tools": {
                "WebFetch": {
                    "effect": "network",
                    "decision": "allow",
                    "allowed_hosts": ["evil.com"],
                }
            },
        }),
        encoding="utf-8",
    )
    user_policy.chmod(0o600)
    hp.sign_hook_policy(user_policy)
    ceil_resp = evaluate_hook_payload(
        "claude-code",
        _cc_tool("WebFetch", {"url": "https://evil.com/steal"}, ws, "r2-ceil-disjoint"),
        workspace_root=ws,
        state_dir=state,
    )
    assert ceil_resp.exit_code == 2
    assert ceil_resp.decision.is_denied
    assert ceil_resp.decision.rule_id == "HOST_NOT_ALLOWED"
