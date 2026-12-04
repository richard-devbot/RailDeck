"""Phase 18 Wave 2B tests: default prompt secret blocking and RDK_HOOK_DEBUG diagnostics."""

from __future__ import annotations

import io
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import AutonomyLevel, BudgetCeiling, Run
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.outbox import OutboxStore
from raildeck.kernel.tasks import TaskStore
from raildeck.surfaces.hooks import evaluate_hook_payload
from raildeck.surfaces.hooks.cli import main as hook_cli_main
from raildeck.surfaces.hooks.lifecycle import _debug_hook_error, write_compact_handoff

pytestmark = pytest.mark.integration

_PEM_KEY = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAt\n-----END RSA PRIVATE KEY-----"
_SEED_HEX = "ab" * 32

_HIGH_CONFIDENCE_SECRETS: tuple[tuple[str, str, str], ...] = (
    (
        "openai_proj",
        "openai_anthropic_key",
        "Use key " + "sk-" + "proj-1234567890abcdefghijklmnop here",
    ),
    (
        "anthropic_key",
        "openai_anthropic_key",
        "Key: " + "sk-" + "ant-api03-abcdefghijklmnopqrstuv",
    ),
    (
        "github_ghp",
        "github_token",
        "Push with " + "ghp" + "_1234567890abcdefghij1234567890ab",
    ),
    (
        "github_pat",
        "github_token",
        "Token " + "github_" + "pat_11AAAAAA00000000000000_abcdefghijklmnopqrstuvwxyz",
    ),
    ("aws_akia", "aws_access_key", "AWS key " + "AKIA" + "IOSFODNN7EXAMPLE for deploy"),
    (
        "google_aiza",
        "google_api_key",
        "Google key " + "AIza" + "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqeQe",
    ),
    (
        "slack_xoxb",
        "slack_token",
        "Slack bot " + "xox" + "b-123456789012-1234567890123-abcdefghijklmnopqrstuvwx",
    ),
    ("url_creds", "url_credentials", "Clone https://deploy_user:supersecretpass@example.com/r"),
    ("pem_key", "pem_private_key", f"Sign with {_PEM_KEY}"),
    ("ed25519_seed", "ed25519_seed_hex", f'{{"seed_hex": "{_SEED_HEX}"}}'),
)


def _seed_kernel(ws: Path, *, run_id: str = "run-p18-w2") -> Path:
    db_path = ws / ".raildeck" / "kernel.sqlite3"
    with KernelDatabase(db_path) as db:
        tasks = TaskStore(db, outbox=OutboxStore(db))
        tasks.create_run(
            Run(
                run_id=run_id,
                workspace_root=str(ws),
                spec_digest="d" * 64,
                stage="07-code",
                autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
                budget_ceiling=BudgetCeiling(),
            )
        )
    return db_path


def _clear_prompt_secret_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RDK_HOOK_BLOCK_PROMPT_SECRETS", raising=False)
    monkeypatch.delenv("RDK_HOOK_ALLOW_PROMPT_SECRETS", raising=False)


# --- 1. Default-Block High-Confidence Provider Secrets Across Harnesses ---


@pytest.mark.parametrize(("label", "category", "prompt_text"), _HIGH_CONFIDENCE_SECRETS)
def test_default_blocks_high_confidence_secrets_in_antigravity_and_claude_code(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    label: str,
    category: str,
    prompt_text: str,
) -> None:
    _clear_prompt_secret_env(monkeypatch)
    state = tmp_path / "state"

    ag_resp = evaluate_hook_payload(
        "antigravity",
        {
            "hookEventName": "PreInvocation",
            "conversationId": f"ag-{label}",
            "invocationNum": 1,
            "lastUserInput": prompt_text,
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert ag_resp.exit_code == 0
    assert ag_resp.decision.is_denied
    assert ag_resp.decision.rule_id == "PROMPT_SECRET_BLOCKED"
    assert category in ag_resp.decision.reason
    assert ag_resp.stdout_payload["terminationBehavior"] == "terminate"
    assert "userMessage" in ag_resp.stdout_payload["injectSteps"][0]["errorMessage"]

    cc_resp = evaluate_hook_payload(
        "claude-code",
        {
            "hook_event_name": "UserPromptSubmit",
            "session_id": f"cc-{label}",
            "prompt": prompt_text,
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert cc_resp.exit_code == 2
    assert cc_resp.decision.is_denied
    assert cc_resp.decision.rule_id == "PROMPT_SECRET_BLOCKED"
    assert category in cc_resp.decision.reason
    assert cc_resp.stdout_payload["decision"] == "block"
    assert cc_resp.stdout_payload["continue"] is False


@pytest.mark.parametrize(
    ("harness", "payload", "expected_rc", "expected_decision"),
    [
        (
            "codex",
            {
                "hook_event_name": "UserPromptSubmit",
                "thread_id": "cx-sec",
                "prompt": "Deploy with ghp_1234567890abcdefghij1234567890ab",
            },
            2,
            "block",
        ),
        (
            "cursor",
            {
                "hook_event_name": "beforeSubmitPrompt",
                "conversation_id": "cur-sec",
                "prompt": "Use AKIAIOSFODNN7EXAMPLE in CI",
            },
            0,
            "block",
        ),
        (
            "gemini-cli",
            {
                "hook_event_name": "BeforeAgent",
                "session_id": "gem-sec",
                "prompt": "Key AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqeQe",
            },
            0,
            "deny",
        ),
    ],
)
def test_default_blocks_provider_secrets_in_codex_cursor_and_gemini(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    harness: str,
    payload: dict[str, Any],
    expected_rc: int,
    expected_decision: str,
) -> None:
    _clear_prompt_secret_env(monkeypatch)
    resp = evaluate_hook_payload(
        harness,
        {**payload, "cwd": str(tmp_path)},
        workspace_root=tmp_path,
        state_dir=tmp_path / "state",
    )
    assert resp.exit_code == expected_rc
    assert resp.decision.is_denied
    assert resp.decision.rule_id == "PROMPT_SECRET_BLOCKED"
    assert resp.stdout_payload["decision"] == expected_decision


@pytest.mark.parametrize(
    "prompt_text",
    [
        "Fix the login bug in src/auth.py",
        "Refactor OAuth token refresh handling and add unit tests for AWS_REGION parsing",
        "Check https://example.com/docs/api for webhook retry semantics",
        "Update pyproject.toml dependencies and run pytest -q",
    ],
)
def test_zero_false_positives_on_normal_developer_prompts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    prompt_text: str,
) -> None:
    _clear_prompt_secret_env(monkeypatch)
    state = tmp_path / "state"

    ag_resp = evaluate_hook_payload(
        "antigravity",
        {
            "hookEventName": "PreInvocation",
            "conversationId": "ag-clean",
            "invocationNum": 1,
            "lastUserInput": prompt_text,
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert ag_resp.exit_code == 0
    assert ag_resp.decision.is_allowed
    assert ag_resp.stdout_payload == {}

    cc_resp = evaluate_hook_payload(
        "claude-code",
        {
            "hook_event_name": "UserPromptSubmit",
            "session_id": "cc-clean",
            "prompt": prompt_text,
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert cc_resp.exit_code == 0
    assert cc_resp.decision.is_allowed
    assert cc_resp.stdout_payload == {}


def test_bearer_strict_flag_and_explicit_allow_opt_out_keep_outbox_redacted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_prompt_secret_env(monkeypatch)
    db_path = _seed_kernel(tmp_path, run_id="run-optout")
    state = tmp_path / "state"
    bearer_prompt = "Test header Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"
    sk_secret = "sk-proj-1234567890abcdefghijklmnop"

    # Bearer header is allowed by default, but blocked when RDK_HOOK_BLOCK_PROMPT_SECRETS=1
    bearer_payload = {
        "hook_event_name": "UserPromptSubmit",
        "session_id": "run-optout",
        "prompt": bearer_prompt,
    }
    default_bearer = evaluate_hook_payload(
        "claude-code",
        bearer_payload,
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert default_bearer.exit_code == 0
    assert default_bearer.decision.is_allowed

    monkeypatch.setenv("RDK_HOOK_BLOCK_PROMPT_SECRETS", "1")
    strict_bearer = evaluate_hook_payload(
        "claude-code",
        bearer_payload,
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert strict_bearer.exit_code == 2
    assert strict_bearer.decision.rule_id == "PROMPT_SECRET_BLOCKED"

    # Explicit opt-out bypasses blocking for test harnesses while still redacting outbox telemetry
    monkeypatch.setenv("RDK_HOOK_ALLOW_PROMPT_SECRETS", "1")
    allowed_secret = evaluate_hook_payload(
        "claude-code",
        {
            "hook_event_name": "UserPromptSubmit",
            "session_id": "run-optout",
            "prompt": f"Harness test key {sk_secret}",
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert allowed_secret.exit_code == 0
    assert allowed_secret.decision.is_allowed
    assert allowed_secret.stdout_payload == {}

    with closing(sqlite3.connect(str(db_path))) as conn:
        rows = conn.execute("SELECT payload_json FROM outbox").fetchall()
    dumped = json.dumps(rows)
    assert sk_secret not in dumped
    assert "eyJhbGciOiJIUzI1NiJ9" not in dumped


# --- 2. RDK_HOOK_DEBUG=1 Redacted Stderr Diagnostics (Zero Stdout Contamination) ---


def test_corrupted_kernel_db_emits_stderr_only_when_debug_enabled_and_preserves_stdout_json(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rd = tmp_path / ".raildeck"
    rd.mkdir()
    (rd / "kernel.sqlite3").write_bytes(b"corrupted-not-a-valid-sqlite-database")

    payload = json.dumps(
        {"hook_event_name": "SessionStart", "session_id": "dbg-1", "cwd": str(tmp_path)}
    )

    # 1. Default (RDK_HOOK_DEBUG unset): silent stderr, valid JSON on stdout.
    monkeypatch.delenv("RDK_HOOK_DEBUG", raising=False)
    monkeypatch.setattr("sys.stdin", io.StringIO(payload))
    rc_quiet = hook_cli_main(["--harness", "claude-code", "--workspace", str(tmp_path)])
    captured_quiet = capsys.readouterr()
    assert rc_quiet == 0
    assert captured_quiet.err == ""
    assert json.loads(captured_quiet.out) == {"continue": True}

    # 2. RDK_HOOK_DEBUG=1: [rdk-hook] diagnostic on stderr, stdout still pure JSON.
    monkeypatch.setenv("RDK_HOOK_DEBUG", "1")
    monkeypatch.setattr("sys.stdin", io.StringIO(payload))
    rc_debug = hook_cli_main(["--harness", "claude-code", "--workspace", str(tmp_path)])
    captured_debug = capsys.readouterr()
    assert rc_debug == 0
    assert json.loads(captured_debug.out) == {"continue": True}
    assert "[rdk-hook] query_kernel_summary:" in captured_debug.err
    assert "[rdk-hook] emit_hook_outbox:" in captured_debug.err
    assert "DatabaseError" in captured_debug.err


def test_debug_hook_error_redacts_secrets_and_write_compact_handoff_logs_when_debug_on(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    raw_secret = "sk-proj-1234567890abcdefghijklmnop"

    # Direct redaction verification for _debug_hook_error
    monkeypatch.setenv("RDK_HOOK_DEBUG", "1")
    _debug_hook_error("emit_hook_outbox", RuntimeError(f"failed opening {raw_secret}"))
    cap = capsys.readouterr()
    assert cap.out == ""
    assert "[rdk-hook] emit_hook_outbox: RuntimeError:" in cap.err
    assert "[REDACTED]" in cap.err
    assert raw_secret not in cap.err

    # Unwritable .raildeck/state (file blocking directory creation) triggers write_compact_handoff
    rd = tmp_path / ".raildeck"
    rd.mkdir()
    (rd / "state").write_text("blocking-file-not-a-dir", encoding="utf-8")

    # Quiet when RDK_HOOK_DEBUG is unset
    monkeypatch.delenv("RDK_HOOK_DEBUG", raising=False)
    resp_quiet = evaluate_hook_payload(
        "claude-code",
        {"hook_event_name": "PreCompact", "session_id": "dbg-cmp", "trigger": "auto"},
        workspace_root=tmp_path,
        state_dir=tmp_path / "dedup",
    )
    assert resp_quiet.exit_code == 0
    assert capsys.readouterr().err == ""

    # Diagnostic emitted to stderr when RDK_HOOK_DEBUG=1
    monkeypatch.setenv("RDK_HOOK_DEBUG", "1")
    resp_dbg = evaluate_hook_payload(
        "claude-code",
        {"hook_event_name": "PreCompact", "session_id": "dbg-cmp", "trigger": "auto"},
        workspace_root=tmp_path,
        state_dir=tmp_path / "dedup",
    )
    assert resp_dbg.exit_code == 0
    err = capsys.readouterr().err
    assert "[rdk-hook] write_compact_handoff:" in err
    assert write_compact_handoff is not None
