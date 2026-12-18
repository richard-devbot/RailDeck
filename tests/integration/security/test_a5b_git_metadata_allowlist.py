"""A5b (P2) Metadata-only git read-only shell allowlist regression tests."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import DecisionOutcome
from raildeck.surfaces.hooks.bridge import evaluate_hook_payload

pytestmark = pytest.mark.integration


def _cc_bash(cmd: str, ws: Path, call_id: str) -> dict[str, Any]:
    return {
        "hook_event_name": "PreToolUse",
        "session_id": "a5b-session",
        "tool_use_id": call_id,
        "tool_name": "Bash",
        "tool_input": {"command": cmd},
        "cwd": str(ws),
    }


def _init_repo_with_committed_env(ws: Path) -> str:
    """Create a git repo with a committed `.env` secret and return its blob SHA."""
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "app.py").write_text("x = 1\n", encoding="utf-8")
    (ws / ".env").write_text("TOP_SECRET_TOKEN=xyz123\n", encoding="utf-8")
    for args in (
        ("git", "init", "-q"),
        ("git", "config", "user.email", "a5b@raildeck.local"),
        ("git", "config", "user.name", "Raildeck A5b"),
        ("git", "add", "app.py", ".env"),
        ("git", "commit", "-q", "-m", "initial commit with secret"),
    ):
        subprocess.run(args, cwd=ws, check=True, capture_output=True)
    (ws / ".env").write_text("TOP_SECRET_TOKEN=xyz999\n", encoding="utf-8")
    blob_sha = subprocess.run(
        ("git", "rev-parse", "HEAD:.env"),
        cwd=ws,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    subprocess.run(("git", "tag", "secret-tag", blob_sha), cwd=ws, check=True, capture_output=True)
    return blob_sha


def test_a5b_git_content_and_patch_forms_are_never_auto_allowed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws"
    blob_sha = _init_repo_with_committed_env(ws)
    state = tmp_path / "state"
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "supervised_writes")

    must_ask_cmds = (
        # Exact Round-5 repro + git log content/patch/pickaxe/merge-diff flags
        "git log -p",
        "git log --patch",
        "git log -u",
        "git log -U0",
        "git log -U3",
        "git log --unified=3",
        "git log -L 1,10:app.py",
        "git log --raw",
        "git log -W",
        "git log --function-context",
        "git log --patch-with-stat",
        "git log --patch-with-raw",
        "git log --stat -p",
        "git log -c",
        "git log --cc",
        "git log --dd",
        "git log -m",
        "git log --remerge-diff",
        "git log --diff-merges=p",
        "git log --diff-merges=separate",
        "git log -S TOP_SECRET_TOKEN --oneline",
        "git log -G TOP_SECRET --oneline",
        "git log --pickaxe-all --oneline",
        "git log --pickaxe-regex --oneline",
        "git log --word-diff",
        "git log --color-words",
        # git status verbose content leaks (including parse-options prefix --verb!)
        "git status -v",
        "git status -vv",
        "git status --verbose",
        "git status --verb",
        # git diff content forms & post-`--` metadata-flag spoofing
        "git diff",
        "git diff HEAD~1",
        "git diff --cached",
        "git diff -p --stat",
        "git diff --stat -u",
        "git diff --stat -U3",
        "git diff --stat --unified=3",
        "git diff --name-only --patch",
        "git diff --stat --no-no-patch",
        "git diff --cached --stat --no-no-patch",
        "git diff -- --stat",
        # git show content forms, double-negation, tag-to-blob, blob-SHA, and rev:path reads
        "git show",
        "git show HEAD",
        "git show --format=%H HEAD",
        "git show -p --stat HEAD",
        "git show -s -p HEAD",
        "git show --stat --unified=3 HEAD",
        "git show --stat --no-no-patch HEAD",
        "git show -s --no-no-patch HEAD",
        "git show --no-patch --no-no-patch HEAD",
        "git show --stat secret-tag",
        "git show -s secret-tag",
        "git show --no-patch secret-tag",
        "git show --stat refs/tags/secret-tag",
        "git show --stat HEAD..secret-tag",
        "git show --stat HEAD:app.py",
        "git show -s :0:app.py",
        f"git show --stat {blob_sha}",
        f"git show -s {blob_sha}",
        f"git show --no-patch {blob_sha}",
        f"git show --name-only {blob_sha}",
        f"git show --stat {blob_sha[:8]}",
    )
    for idx, cmd in enumerate(must_ask_cmds):
        resp = evaluate_hook_payload(
            "claude-code",
            _cc_bash(cmd, ws, f"a5b-ask-{idx}"),
            workspace_root=ws,
            state_dir=state,
        )
        assert not resp.decision.is_allowed, (
            f"Content/patch git command MUST NOT auto-allow: {cmd!r} -> {resp.decision}"
        )
        assert resp.decision.outcome is DecisionOutcome.ASK, (
            f"Expected ASK for {cmd!r}, got {resp.decision}"
        )
        assert resp.decision.rule_id == "AUTONOMY_SUPERVISED_ASK"


def test_a5b_git_protected_path_targets_remain_hard_denied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws"
    _init_repo_with_committed_env(ws)
    state = tmp_path / "state"
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "supervised_writes")

    must_deny_cmds = (
        "git show --stat HEAD:.env",
        "git show HEAD:.env",
        "git log -p .env",
        "git log -L 1,1:.env",
        "git diff --stat -- .env",
        "git status .env",
    )
    for idx, cmd in enumerate(must_deny_cmds):
        resp = evaluate_hook_payload(
            "claude-code",
            _cc_bash(cmd, ws, f"a5b-deny-{idx}"),
            workspace_root=ws,
            state_dir=state,
        )
        assert resp.exit_code == 2, f"Expected exit_code=2 for {cmd!r}, got {resp}"
        assert resp.decision.is_denied, f"Expected DENY for {cmd!r}, got {resp.decision}"
        assert resp.decision.rule_id == "HOST_PROTECTED_PATH"


def test_a5b_git_metadata_only_forms_remain_auto_allowed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws"
    _init_repo_with_committed_env(ws)
    state = tmp_path / "state"
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "supervised_writes")

    metadata_only_cmds = (
        "git status",
        "git status -s",
        "git status -sb",
        "git status --short",
        "git status --porcelain",
        "git status --porcelain=v1",
        "git status -uno",
        "git log",
        "git log -n 5 --oneline",
        "git log --stat -n 5",
        "git log --name-only -n 3",
        "git log --format=%H -n 5",
        "git log --graph --oneline --all",
        "git diff --stat",
        "git diff --stat=80",
        "git diff --name-only",
        "git diff --name-status",
        "git diff --numstat",
        "git diff --shortstat",
        "git diff --summary",
        "git diff --cached --stat",
        "git diff HEAD~1 --name-only",
        "git show --stat HEAD",
        "git show --name-only HEAD",
        "git show --name-status HEAD",
        "git show --numstat HEAD",
        "git show --shortstat HEAD",
        "git show --summary HEAD",
        "git show --no-patch HEAD",
        "git show -s HEAD",
        "git show -s --oneline HEAD",
        "git show -s --format=%H HEAD~1",
        "git show --stat refs/heads/main",
        "git show --stat",
    )
    for idx, cmd in enumerate(metadata_only_cmds):
        resp = evaluate_hook_payload(
            "claude-code",
            _cc_bash(cmd, ws, f"a5b-meta-{idx}"),
            workspace_root=ws,
            state_dir=state,
        )
        assert resp.exit_code == 0, f"Expected exit_code=0 for {cmd!r}, got {resp}"
        assert resp.decision.is_allowed, f"Expected ALLOW for {cmd!r}, got {resp.decision}"
        assert resp.decision.rule_id == "READ_ONLY_SHELL_ALLOW"
