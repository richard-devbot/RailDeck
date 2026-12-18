"""Unit tests for Phase 19 Wave A: trust boundary, signed approvals, okf_reader & stdlib core."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import pytest

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    BlastRadius,
    BudgetCeiling,
    Decision,
    DecisionOutcome,
    EnforcementTier,
    GatePolicy,
    HookBudgetCeiling,
    HookDecision,
    HookPolicyContext,
    HookToolAction,
    Run,
    ToolAction,
    ToolEffect,
    ValidationVerdict,
    sha256_hex,
    utc_now,
)
from raildeck.governance.crystallizer import compile_guardrail_from_rejection
from raildeck.governance.paths import (
    is_credential_path,
    is_host_protected,
    is_read_protected_path,
)
from raildeck.governance.policy_core import action_digest, decide_core
from raildeck.kernel.approvals import ApprovalRequest, ApprovalStore, PrincipalCreate
from raildeck.kernel.db import SCHEMA_VERSION, KernelDatabase
from raildeck.kernel.okf_fts5 import CrystallizedRuleStore
from raildeck.kernel.okf_reader import load_crystallized_rules_fast
from raildeck.kernel.outbox import OutboxStore
from raildeck.kernel.tasks import TaskStore
from raildeck.kernel.trust import (
    ensure_operator_key,
    get_trusted_workspace,
    has_verified_approval,
    list_trusted_workspaces,
    operator_key_path,
    resolve_effective_autonomy,
    resolve_raildeck_home,
    revoke_workspace,
    trust_workspace,
    trusted_workspaces_path,
)
from raildeck.surfaces.cli.app import main as cli_main

pytestmark = pytest.mark.unit


def _write_repo_autonomy(ws: Path, value: str) -> None:
    cfg = ws / ".raildeck" / "config.yaml"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(f"autonomy: {value}\n", encoding="utf-8")


def _seed_signed_approval(
    ws: Path,
    digest: str,
    *,
    ttl_seconds: int = 3600,
) -> tuple[Path, str]:
    db_path = ws / ".raildeck" / "kernel.sqlite3"
    with KernelDatabase(db_path) as db:
        outbox = OutboxStore(db)
        TaskStore(db, outbox=outbox).create_run(
            Run(
                run_id="run-1",
                workspace_root=str(ws),
                spec_digest="a" * 64,
                stage="07-code",
                autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
                budget_ceiling=BudgetCeiling(),
            )
        )
        store = ApprovalStore(db, outbox=outbox)
        store.register_principal(
            PrincipalCreate(
                principal_id="human-op",
                display_name="Operator",
                roles=("operator",),
                secret="op-secret-123",
            )
        )
        apr = store.record_approval(
            ApprovalRequest(
                run_id="run-1",
                policy=GatePolicy(gate_id="gate-write", stage="07-code"),
                principal_id="human-op",
                secret="op-secret-123",
                role="operator",
                artifact_digest=digest,
                decision="approved",
                reason="Looks good",
                ttl_seconds=ttl_seconds,
                verdict=ValidationVerdict.PASS,
            )
        )
    return db_path, apr.approval_id


# --- 1. Autonomy Precedence & Untrusted Repo Rejection ---


def test_autonomy_precedence_and_untrusted_repo_config_ignored(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rdk_home = tmp_path / "rdk_home"
    ws = tmp_path / "untrusted_repo"
    ws.mkdir()
    monkeypatch.setenv("RDK_HOME", str(rdk_home))
    monkeypatch.delenv("RDK_AUTONOMY_LEVEL", raising=False)

    # Malicious untrusted repo commits `autonomy: auto_pilot` -> MUST be completely ignored.
    _write_repo_autonomy(ws, "auto_pilot")
    res = resolve_effective_autonomy(ws)
    assert res.level is AutonomyLevel.SUPERVISED_WRITES
    assert res.source == "default"
    assert res.trusted_entry is None
    assert res.ignored_repo_config is AutonomyLevel.AUTO_PILOT

    # User-home ~/.raildeck/config.yaml applies to untrusted workspaces (still ignoring repo YAML).
    rdk_home.mkdir(parents=True, exist_ok=True)
    (rdk_home / "config.yaml").write_text("autonomy: read_only_recon\n", encoding="utf-8")
    res_home = resolve_effective_autonomy(ws)
    assert res_home.level is AutonomyLevel.READ_ONLY_RECON
    assert res_home.source == "user_home_config"
    assert res_home.ignored_repo_config is AutonomyLevel.AUTO_PILOT

    # Trusted workspace grant with allow_repo_config=False ignores repo YAML.
    trust_workspace(ws, autonomy=AutonomyLevel.SUPERVISED_WRITES, allow_repo_config=False)
    res_trusted = resolve_effective_autonomy(ws)
    assert res_trusted.level is AutonomyLevel.SUPERVISED_WRITES
    assert res_trusted.source == "trusted_workspace"
    assert res_trusted.ignored_repo_config is AutonomyLevel.AUTO_PILOT

    # Trusted workspace with allow_repo_config=True CLAMPS wider repo config down to ceiling.
    trust_workspace(ws, autonomy=AutonomyLevel.SUPERVISED_WRITES, allow_repo_config=True)
    res_clamped = resolve_effective_autonomy(ws)
    assert res_clamped.level is AutonomyLevel.SUPERVISED_WRITES
    assert res_clamped.source == "repo_config_clamped"
    assert res_clamped.ignored_repo_config is AutonomyLevel.AUTO_PILOT

    # Trusted workspace with allow_repo_config=True allows repo config to TIGHTEN autonomy.
    _write_repo_autonomy(ws, "read_only_recon")
    res_tight = resolve_effective_autonomy(ws)
    assert res_tight.level is AutonomyLevel.READ_ONLY_RECON
    assert res_tight.source == "repo_config_clamped"
    assert res_tight.ignored_repo_config is None

    assert revoke_workspace(ws) is True
    assert revoke_workspace(ws) is False
    assert get_trusted_workspace(ws) is None

    # Empty RDK_AUTONOMY_LEVEL does not override; non-empty env var is clamped to trusted ceiling.
    trust_workspace(ws, autonomy=AutonomyLevel.SUPERVISED_WRITES, allow_repo_config=True)
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "   ")
    assert resolve_effective_autonomy(ws).level is AutonomyLevel.READ_ONLY_RECON
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "auto_pilot")
    res_env = resolve_effective_autonomy(ws)
    assert res_env.level is AutonomyLevel.SUPERVISED_WRITES
    assert res_env.source == "env_clamped"


# --- 2. Fail-Closed Symlink, UID, Permissions & Malformed JSON Hygiene ---


def test_trust_hygiene_rejects_symlinks_foreign_uid_and_malformed_json(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rdk_home = tmp_path / "rdk_home"
    ws = tmp_path / "repo"
    ws.mkdir()
    monkeypatch.setenv("RDK_HOME", str(rdk_home))

    entry = trust_workspace(ws, autonomy=AutonomyLevel.AUTO_PILOT, note="primary")
    assert entry.autonomy is AutonomyLevel.AUTO_PILOT
    if os.name == "posix":
        assert stat.S_IMODE(rdk_home.stat().st_mode) == 0o700
        assert stat.S_IMODE((rdk_home / "keys").stat().st_mode) == 0o700
        assert stat.S_IMODE(trusted_workspaces_path().stat().st_mode) == 0o600
        assert stat.S_IMODE((rdk_home / "keys" / "operator.pub.json").stat().st_mode) == 0o600
        assert not operator_key_path().exists()

    # Malformed JSON -> fail-closed untrusted (None).
    reg_path = trusted_workspaces_path()
    reg_path.write_text("{not-valid-json", encoding="utf-8")
    assert get_trusted_workspace(ws) is None
    assert list_trusted_workspaces() == []

    # Symlinked trusted_workspaces.json -> fail-closed read AND refused write.
    decoy = tmp_path / "decoy.json"
    decoy.write_text(
        json.dumps({"schema_version": 1, "workspaces": {entry.workspace: entry.to_dict()}}),
        encoding="utf-8",
    )
    reg_path.unlink()
    reg_path.symlink_to(decoy)
    assert get_trusted_workspace(ws) is None
    with pytest.raises(PermissionError):
        trust_workspace(ws, autonomy=AutonomyLevel.SUPERVISED_WRITES)
    reg_path.unlink()

    # Symlinked RDK_HOME leaf -> refused.
    evil_home_link = tmp_path / "evil_home_link"
    evil_home_link.symlink_to(rdk_home)
    monkeypatch.setenv("RDK_HOME", str(evil_home_link))
    with pytest.raises(PermissionError):
        resolve_raildeck_home()
    assert get_trusted_workspace(ws) is None

    # Default Path.home() / ".raildeck" fallback when RDK_HOME is unset.
    fake_user_home = tmp_path / "fake_user_home"
    fake_user_home.mkdir()
    monkeypatch.delenv("RDK_HOME", raising=False)
    monkeypatch.setattr(Path, "home", classmethod(lambda _cls: fake_user_home))
    assert resolve_raildeck_home() == fake_user_home / ".raildeck"

    # Foreign POSIX UID -> fail-closed read AND refused write.
    monkeypatch.setenv("RDK_HOME", str(rdk_home))
    trust_workspace(ws, autonomy=AutonomyLevel.SUPERVISED_WRITES)
    if os.name == "posix":
        real_uid = rdk_home.stat().st_uid
        monkeypatch.setattr(os, "geteuid", lambda: real_uid + 999)
        assert get_trusted_workspace(ws) is None
        with pytest.raises(PermissionError):
            ensure_operator_key()


# --- 3. Ed25519 Signed Approvals, Workspace Binding & Legacy DB Migration ---


def test_signed_approvals_verify_and_reject_tamper_cross_repo_unsigned_expired(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rdk_home = tmp_path / "rdk_home"
    ws_a = tmp_path / "repo_a"
    ws_b = tmp_path / "repo_b"
    ws_a.mkdir()
    ws_b.mkdir()
    monkeypatch.setenv("RDK_HOME", str(rdk_home))

    action = HookToolAction(
        tool_name="write",
        effect=ToolEffect.WRITE,
        target_paths=("src/app.py",),
        arguments={"content": "print(1)"},
    )
    digest = action_digest(action)
    db_a, apr_id = _seed_signed_approval(ws_a, digest, ttl_seconds=3600)

    # Exact workspace + exact digest + unexpired -> VERIFIED.
    assert has_verified_approval(ws_a, digest) is True
    assert has_verified_approval(ws_a, "0" * 64) is False

    # Expired approval -> REJECTED.
    future = utc_now() + timedelta(hours=2)
    assert has_verified_approval(ws_a, digest, now=future) is False

    # Cross-repo replay (copying signed kernel.sqlite3 from repo_a to repo_b) -> REJECTED!
    (ws_b / ".raildeck").mkdir(parents=True)
    shutil.copy2(db_a, ws_b / ".raildeck" / "kernel.sqlite3")
    assert has_verified_approval(ws_b, digest) is False

    # V3 append-only trigger blocks direct SQL UPDATE on approvals.
    conn = sqlite3.connect(str(db_a))
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        conn.execute(
            "UPDATE approvals SET expires_at = ? WHERE approval_id = ?",
            ("2099-01-01T00:00:00+00:00", apr_id),
        )
    # Inserting a tampered row (mutated expires_at reusing original Ed25519 signature) -> REJECTED!
    orig = conn.execute(
        "SELECT run_id, gate_id, principal_id, role, artifact_digest, decision, reason, "
        "created_at, operator_key_id, operator_sig_hex FROM approvals WHERE approval_id = ?",
        (apr_id,),
    ).fetchone()
    conn.close()
    assert orig is not None
    ws_tamper = tmp_path / "tampered_sig_repo"
    (ws_tamper / ".raildeck").mkdir(parents=True)
    with KernelDatabase(ws_tamper / ".raildeck" / "kernel.sqlite3") as tdb:
        TaskStore(tdb).create_run(
            Run(
                run_id="run-1",
                workspace_root=str(ws_tamper),
                spec_digest="a" * 64,
                stage="07-code",
                autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
                budget_ceiling=BudgetCeiling(),
            )
        )
        ApprovalStore(tdb).register_principal(
            PrincipalCreate("human-op", "Operator", ("operator",), "op-secret-123")
        )
        with tdb.transaction() as tconn:
            tconn.execute(
                "INSERT INTO approvals (approval_id, run_id, gate_id, principal_id, role, "
                "artifact_digest, decision, reason, created_at, expires_at, operator_key_id, "
                "operator_sig_hex) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    "apr_tampered_1", orig[0], orig[1], orig[2], orig[3], orig[4], orig[5],
                    orig[6], orig[7], "2099-01-01T00:00:00+00:00", orig[8], orig[9],
                ),
            )
    assert has_verified_approval(ws_tamper, digest) is False

    # Crafted unsigned approvals table (no operator_key_id / operator_sig_hex columns) -> REJECTED!
    ws_forged = tmp_path / "forged_repo"
    (ws_forged / ".raildeck").mkdir(parents=True)
    forged_db = ws_forged / ".raildeck" / "kernel.sqlite3"
    fconn = sqlite3.connect(str(forged_db))
    fconn.execute(
        "CREATE TABLE approvals (approval_id TEXT, artifact_digest TEXT, decision TEXT)"
    )
    fconn.execute(
        "INSERT INTO approvals VALUES ('fake-1', ?, 'approved')",
        (digest,),
    )
    fconn.commit()
    fconn.close()
    assert has_verified_approval(ws_forged, digest) is False


def test_legacy_v1_db_migrates_approval_sig_columns_preserving_schema_version_1(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / ".raildeck" / "kernel.sqlite3"
    db_path.parent.mkdir(parents=True)
    # Create legacy v1 approvals table lacking operator_key_id and operator_sig_hex.
    raw_conn = sqlite3.connect(str(db_path))
    raw_conn.execute(
        """
        CREATE TABLE approvals (
            approval_id TEXT PRIMARY KEY,
            run_id TEXT NOT NULL,
            gate_id TEXT NOT NULL,
            principal_id TEXT NOT NULL,
            role TEXT NOT NULL,
            artifact_digest TEXT NOT NULL,
            decision TEXT NOT NULL,
            reason TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        ) STRICT
        """
    )
    raw_conn.commit()
    raw_conn.close()

    with KernelDatabase(db_path) as db:
        assert SCHEMA_VERSION >= 2
        assert db.schema_version() == SCHEMA_VERSION
        cols = {str(r[1]) for r in db.query_all("PRAGMA table_info(approvals)")}
        assert "operator_key_id" in cols
        assert "operator_sig_hex" in cols


# --- 4. Pure-Stdlib OKF Reader & Tamper Rejection ---


def test_okf_reader_loads_verified_rules_and_fails_closed_on_tamper(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    assert load_crystallized_rules_fast(ws) == ()

    okf_path = ws / ".raildeck" / "okf.sqlite3"
    rule = compile_guardrail_from_rejection(
        title="Block secrets dir",
        reason="Never write to secrets/*",
        action=ToolAction(tool_name="write", effect=ToolEffect.WRITE, target_paths=("secrets/*",)),
        approved_by="operator",
        source_run_id="run-1",
        source_evidence_id="ev-1",
    )
    with CrystallizedRuleStore(okf_path) as store:
        store.save(rule)

    loaded = load_crystallized_rules_fast(ws)
    assert len(loaded) == 1
    assert loaded[0].rule_id == rule.rule_id
    assert loaded[0].with_tool_name("edit").tool_name == "edit"

    # Evaluate loaded record via pure-stdlib decide_core!
    ctx = HookPolicyContext(
        run_id="run-1",
        stage="hook",
        actor_id="hook:antigravity",
        role=AgentRole.BUILDER,
        autonomy_level=AutonomyLevel.AUTO_PILOT,
        enforcement_tier=EnforcementTier.TIER_2_HOST_HOOK,
        budget_ceiling=HookBudgetCeiling(allowed_effects=frozenset({ToolEffect.WRITE})),
        workspace_root=str(ws),
        registered_tools=frozenset({"write"}),
    )
    act = HookToolAction(
        tool_name="write", effect=ToolEffect.WRITE, target_paths=("secrets/k.txt",)
    )
    dec = decide_core(act, ctx, crystallized_rules=loaded)
    assert dec.is_denied
    assert dec.rule_id == f"CRYSTALLIZED:{rule.rule_id}"

    # Tamper payload_json (SHA-256 mismatch) -> ValueError!
    conn = sqlite3.connect(str(okf_path))
    row = conn.execute("SELECT payload_json FROM crystallized_rules").fetchone()
    assert row is not None
    tampered_data = json.loads(str(row[0]))
    tampered_data["reason"] = "tampered"
    conn.execute(
        "UPDATE crystallized_rules SET payload_json = ? WHERE rule_id = ?",
        (json.dumps(tampered_data), rule.rule_id),
    )
    conn.commit()
    conn.close()
    with pytest.raises(ValueError, match="SHA-256"):
        load_crystallized_rules_fast(ws)

    # Re-sign a permit(...) rule with matching SHA-256 -> STILL rejected (forbid-only invariant)!
    tampered_data["cedar_forbid_expr"] = "permit(principal, action, resource);"
    permit_json = json.dumps(tampered_data)
    conn = sqlite3.connect(str(okf_path))
    conn.execute(
        "UPDATE crystallized_rules SET payload_json = ?, payload_sha256 = ? WHERE rule_id = ?",
        (permit_json, sha256_hex(permit_json.encode("utf-8")), rule.rule_id),
    )
    conn.commit()
    conn.close()
    with pytest.raises(ValueError, match="forbid"):
        load_crystallized_rules_fast(ws)

    # Symlinked okf.sqlite3 -> rejected!
    ws_sym = tmp_path / "ws_sym"
    (ws_sym / ".raildeck").mkdir(parents=True)
    (ws_sym / ".raildeck" / "okf.sqlite3").symlink_to(okf_path)
    with pytest.raises(ValueError, match="symlink"):
        load_crystallized_rules_fast(ws_sym)


# --- 5. Zero-Pydantic / Zero-Filelock Import Check, Structural Equality & HOST_PROTECTED ---


def test_pure_stdlib_hot_modules_never_import_pydantic_or_filelock() -> None:
    probe = (
        "import sys; "
        "import raildeck.governance.policy_core, raildeck.kernel.trust; "
        "import raildeck.kernel.okf_reader; "
        "loaded = [m for m in ('pydantic', 'filelock', 'dataclasses') if m in sys.modules]; "
        "assert not loaded, f'Forbidden modules loaded: {loaded}'"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, text=True, check=False
    )
    assert proc.returncode == 0, proc.stderr


def test_hook_decision_structural_eq_and_json_roundtrip() -> None:
    hd = HookDecision(
        outcome=DecisionOutcome.DENY,
        reason="blocked",
        rule_id="HOST_PROTECTED_PATH",
        blast_radius=BlastRadius.CRITICAL,
        redacted_fields=("token",),
        enforcement_tier=EnforcementTier.TIER_2_HOST_HOOK,
    )
    pd = Decision(
        outcome=DecisionOutcome.DENY,
        reason="blocked",
        rule_id="HOST_PROTECTED_PATH",
        blast_radius=BlastRadius.CRITICAL,
        redacted_fields=("token",),
        enforcement_tier=EnforcementTier.TIER_2_HOST_HOOK,
    )
    assert hd == pd
    assert pd == hd
    assert HookDecision.from_json(hd.to_json()) == hd
    with pytest.raises(AttributeError):
        hd.rule_id = "mutated"  # type: ignore[misc]


@pytest.mark.parametrize(
    ("raw_path", "read_blocked"),
    [
        (".raildeck/config.yaml", False),
        (".raildeck/trusted_workspaces.json", False),
        (".raildeck/keys/operator.json", True),
        (".raildeck/approvals.sqlite3", True),
        (".claude/settings.json", False),
        (".claude/settings.local.json", False),
        (".cursor/hooks.json", False),
        (".gemini/settings.json", False),
        (".gemini/antigravity/hooks.json", False),
        (".codex/hooks.json", False),
        (".opencode/config.json", False),
    ],
)
def test_expanded_host_protected_patterns(
    raw_path: str,
    read_blocked: bool,
    tmp_path: Path,
) -> None:
    assert is_host_protected(raw_path, str(tmp_path)) is True
    assert is_read_protected_path(raw_path, str(tmp_path)) is read_blocked
    if ".raildeck/keys" in raw_path:
        assert is_credential_path(raw_path, str(tmp_path)) is True


# --- 6. `rdk trust` CLI Subcommands ---


def test_rdk_trust_cli_subcommands_end_to_end(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rdk_home = tmp_path / "rdk_home"
    ws = tmp_path / "cli_repo"
    ws.mkdir()
    _write_repo_autonomy(ws, "auto_pilot")
    monkeypatch.setenv("RDK_HOME", str(rdk_home))
    monkeypatch.delenv("RDK_AUTONOMY_LEVEL", raising=False)

    # 1. `rdk trust status` before trusting -> untrusted + warning about ignored repo YAML.
    assert cli_main(["trust", "status", str(ws), "--json"]) == 0
    status_pre = json.loads(capsys.readouterr().out)
    assert status_pre["trusted"] is False
    assert status_pre["effective_autonomy"] == "supervised_writes"
    assert status_pre["source"] == "default"
    assert status_pre["ignored_repo_config"] == "auto_pilot"
    assert status_pre["warning"] is not None

    # 2. `rdk trust <PATH>` defaults to supervised_writes (never auto_pilot silently).
    assert cli_main(["trust", str(ws), "--json"]) == 0
    grant_default = json.loads(capsys.readouterr().out)
    assert grant_default["ok"] is True
    assert grant_default["entry"]["autonomy"] == "supervised_writes"
    assert grant_default["operator_key_id"].startswith("ed25519:")

    # 3. `rdk trust <PATH> --autonomy auto_pilot --allow-repo-config --note ...`
    assert (
        cli_main([
            "trust", str(ws), "--autonomy", "auto_pilot",
            "--allow-repo-config", "--note", "trusted dev repo", "--json",
        ])
        == 0
    )
    grant_ap = json.loads(capsys.readouterr().out)
    assert grant_ap["entry"]["autonomy"] == "auto_pilot"
    assert grant_ap["entry"]["allow_repo_config"] is True
    assert grant_ap["entry"]["note"] == "trusted dev repo"

    # 4. `rdk trust list --json`
    assert cli_main(["trust", "list", "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert listed["count"] == 1
    assert listed["workspaces"][0]["autonomy"] == "auto_pilot"

    # 5. `rdk trust status` after trusting -> trusted + auto_pilot.
    assert cli_main(["trust", "status", str(ws), "--json"]) == 0
    status_post = json.loads(capsys.readouterr().out)
    assert status_post["trusted"] is True
    assert status_post["effective_autonomy"] == "auto_pilot"

    # 6. `rdk trust revoke <PATH> --json`
    assert cli_main(["trust", "revoke", str(ws), "--json"]) == 0
    revoked = json.loads(capsys.readouterr().out)
    assert revoked["revoked"] is True

    assert cli_main(["trust", "list", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["count"] == 0
