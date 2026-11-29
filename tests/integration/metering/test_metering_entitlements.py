"""Integration tests for honest metering ledger and offline Ed25519 entitlements."""

from __future__ import annotations

import ast
import base64
import json
import sqlite3
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest
from pydantic import ValidationError

from raildeck.contracts import (
    EntitlementClaims,
    UsageEvent,
    UsageSummary,
    canonical_json_bytes,
)
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.ed25519 import Ed25519KeyPair
from raildeck.kernel.entitlements import (
    AdmissionRequest,
    EntitlementVerifyOptions,
    evaluate_admission,
    issue_entitlement_token,
    load_public_key_bytes,
    verify_entitlement_token,
)
from raildeck.kernel.metering import ClockRollbackError, MeteringLedger
from raildeck.surfaces.cli.app import main as cli_main

pytestmark = pytest.mark.integration

REPO_ROOT = Path(__file__).resolve().parents[3]
BASE_TIME = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)


def _sample_claims(
    *,
    jti: str = "ent-jti-001",
    features: tuple[str, ...] = ("core", "studio"),
    max_monthly_runs: int | None = 100,
    grace_seconds: int = 3600,
) -> EntitlementClaims:
    return EntitlementClaims(
        jti=jti,
        sub="org:acme",
        plan="pro",
        features=features,
        max_monthly_runs=max_monthly_runs,
        nbf=BASE_TIME,
        exp=BASE_TIME + timedelta(days=30),
        grace_seconds=grace_seconds,
    )


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def test_contracts_strict_validation_and_unpriced_honesty() -> None:
    unpriced = UsageEvent(
        event_id="evt-unpriced",
        run_id="run-1",
        provider="local-vllm",
        model="qwen-32b",
        input_tokens=1200,
        output_tokens=300,
        cost_usd=None,
        recorded_at=BASE_TIME,
    )
    assert unpriced.cost_usd is None

    with pytest.raises(ValidationError):
        UsageEvent(
            event_id="evt-bad",
            run_id="run-1",
            provider="openai",
            model="gpt-5",
            cost_usd=Decimal("-0.01"),
        )

    with pytest.raises(ValidationError):
        UsageEvent(
            event_id="evt-nan",
            run_id="run-1",
            provider="openai",
            model="gpt-5",
            cost_usd=Decimal("NaN"),
        )

    with pytest.raises(ValidationError):
        EntitlementClaims(
            jti="jti-bad-window",
            sub="org:acme",
            plan="pro",
            nbf=BASE_TIME + timedelta(hours=1),
            exp=BASE_TIME,
        )

    with pytest.raises(ValidationError):
        UsageSummary(
            total_events=5,
            priced_events=2,
            unpriced_events=1,
            total_input_tokens=10,
            total_output_tokens=10,
        )


def test_ledger_immutability_triggers_and_honest_unpriced_summary(tmp_path: Path) -> None:
    db_path = tmp_path / "metering.sqlite3"
    t1 = BASE_TIME
    t2 = BASE_TIME + timedelta(seconds=10)
    t3 = BASE_TIME + timedelta(seconds=20)

    with MeteringLedger(db_path) as ledger:
        ledger.record(
            UsageEvent(
                event_id="evt-1",
                run_id="run-a",
                task_id="task-1",
                provider="anthropic",
                model="claude-sonnet",
                input_tokens=1000,
                output_tokens=250,
                cost_usd=Decimal("0.0125"),
                recorded_at=t1,
            )
        )
        ledger.record(
            UsageEvent(
                event_id="evt-2",
                run_id="run-a",
                task_id="task-2",
                provider="ollama",
                model="llama-3.3",
                input_tokens=500,
                output_tokens=400,
                cost_usd=None,
                recorded_at=t2,
            )
        )
        ledger.record(
            UsageEvent(
                event_id="evt-3",
                run_id="run-b",
                provider="google",
                model="gemini-2.5-pro",
                input_tokens=2000,
                output_tokens=600,
                cost_usd=Decimal("0.0075"),
                recorded_at=t3,
            )
        )

        summary = ledger.summarize()
        assert summary.total_events == 3
        assert summary.priced_events == 2
        assert summary.unpriced_events == 1
        assert summary.total_cost_usd == Decimal("0.0200")
        assert summary.total_input_tokens == 3500
        assert summary.total_output_tokens == 1250
        assert summary.high_water_utc == t3
        assert ledger.count_distinct_runs() == 2

        run_a_summary = ledger.summarize(run_id="run-a")
        assert run_a_summary.total_events == 2
        assert run_a_summary.priced_events == 1
        assert run_a_summary.unpriced_events == 1
        assert run_a_summary.total_cost_usd == Decimal("0.0125")

        # Monotonic clock rejects rollback attempts on record() and advance_clock().
        with pytest.raises(ClockRollbackError):
            ledger.record(
                UsageEvent(
                    event_id="evt-backdated",
                    run_id="run-b",
                    provider="google",
                    model="gemini-2.5-pro",
                    cost_usd=None,
                    recorded_at=t2,
                )
            )
        with pytest.raises(ClockRollbackError):
            ledger.advance_clock(t1)
        assert ledger.high_water_utc() == t3

    # Direct SQL verification: NULL preserved and UPDATE/DELETE triggers abort mutations.
    conn = sqlite3.connect(str(db_path))
    try:
        raw_cost = conn.execute(
            "SELECT cost_usd FROM metering_events WHERE event_id = 'evt-2'"
        ).fetchone()
        assert raw_cost == (None,)

        with pytest.raises(sqlite3.IntegrityError, match="metering_events is append-only"):
            conn.execute("UPDATE metering_events SET cost_usd = '0' WHERE event_id = 'evt-2'")

        with pytest.raises(sqlite3.IntegrityError, match="metering_events is append-only"):
            conn.execute("DELETE FROM metering_events WHERE event_id = 'evt-1'")

        with pytest.raises(sqlite3.IntegrityError, match="metering_clock is monotonic"):
            conn.execute(
                "UPDATE metering_clock SET high_water_utc = '2020-01-01T00:00:00.000000+00:00' "
                "WHERE clock_id = 1"
            )

        with pytest.raises(sqlite3.IntegrityError, match="metering_clock cannot be deleted"):
            conn.execute("DELETE FROM metering_clock WHERE clock_id = 1")
    finally:
        conn.close()


def test_ledger_shares_kernel_database_cleanly(tmp_path: Path) -> None:
    db_path = tmp_path / "kernel.sqlite3"
    with KernelDatabase(db_path) as kdb:
        ledger = MeteringLedger(kdb)
        ledger.record(
            UsageEvent(
                event_id="evt-shared-1",
                run_id="run-shared",
                provider="local",
                model="unknown",
                input_tokens=42,
                output_tokens=18,
                cost_usd=None,
                recorded_at=BASE_TIME,
            )
        )
        summary = ledger.summarize()
        assert summary.total_events == 1
        assert summary.unpriced_events == 1
        assert summary.priced_events == 0
        assert summary.total_cost_usd == Decimal("0")


def test_ed25519_entitlement_crypto_pinning_revocation_grace_and_rollback() -> None:
    kp = Ed25519KeyPair.generate()
    other_kp = Ed25519KeyPair.generate()
    pub_bytes = bytes.fromhex(kp.public_key_hex)
    claims = _sample_claims()
    token = issue_entitlement_token(claims, kp)

    # Valid inside active window.
    ok_res = verify_entitlement_token(
        token,
        pub_bytes,
        EntitlementVerifyOptions(now_utc=BASE_TIME + timedelta(days=5)),
    )
    assert ok_res.valid is True
    assert ok_res.in_grace is False
    assert ok_res.reason == "ok"
    assert ok_res.claims == claims

    # Tampered payload or wrong key rejected.
    h_b64, p_b64, s_b64 = token.split(".")
    tampered_claims = claims.model_copy(update={"plan": "enterprise"})
    tampered_token = f"{h_b64}.{_b64url(canonical_json_bytes(tampered_claims))}.{s_b64}"
    assert verify_entitlement_token(tampered_token, pub_bytes).reason == "invalid_signature"
    wrong_pub = bytes.fromhex(other_kp.public_key_hex)
    assert verify_entitlement_token(token, wrong_pub).reason == "invalid_signature"

    # Algorithm / type header pinning (even if cryptographically signed by trusted key!).
    for bad_alg in ("none", "HS256", "RS256"):
        bad_h = _b64url(canonical_json_bytes({"alg": bad_alg, "typ": "rdk.entitlement.v1"}))
        bad_sig = _b64url(kp.sign(f"{bad_h}.{p_b64}".encode("ascii")))
        res = verify_entitlement_token(f"{bad_h}.{p_b64}.{bad_sig}", pub_bytes)
        assert res.valid is False
        assert res.reason == "invalid_header_alg"

    bad_typ_h = _b64url(canonical_json_bytes({"alg": "EdDSA", "typ": "JWT"}))
    bad_typ_sig = _b64url(kp.sign(f"{bad_typ_h}.{p_b64}".encode("ascii")))
    res_typ = verify_entitlement_token(f"{bad_typ_h}.{p_b64}.{bad_typ_sig}", pub_bytes)
    assert res_typ.valid is False
    assert res_typ.reason == "invalid_header_typ"

    # Temporal checks: nbf, grace window, post-grace expiration.
    before_nbf = verify_entitlement_token(
        token,
        pub_bytes,
        EntitlementVerifyOptions(now_utc=BASE_TIME - timedelta(seconds=1)),
    )
    assert before_nbf.valid is False
    assert before_nbf.reason == "token_not_yet_valid"

    in_grace = verify_entitlement_token(
        token,
        pub_bytes,
        EntitlementVerifyOptions(now_utc=claims.exp + timedelta(seconds=1800)),
    )
    assert in_grace.valid is True
    assert in_grace.in_grace is True
    assert in_grace.reason == "ok_in_grace"

    after_grace = verify_entitlement_token(
        token,
        pub_bytes,
        EntitlementVerifyOptions(now_utc=claims.exp + timedelta(seconds=3601)),
    )
    assert after_grace.valid is False
    assert after_grace.reason == "token_expired"

    # Revocation via jti set.
    revoked = verify_entitlement_token(
        token,
        pub_bytes,
        EntitlementVerifyOptions(
            now_utc=BASE_TIME + timedelta(days=1),
            revoked_jtis=frozenset({claims.jti}),
        ),
    )
    assert revoked.valid is False
    assert revoked.reason == "token_revoked"

    # Clock-rollback protection: now_utc < ledger high-water rejects even unexpired token.
    rollback = verify_entitlement_token(
        token,
        pub_bytes,
        EntitlementVerifyOptions(
            now_utc=BASE_TIME + timedelta(days=2),
            ledger_high_water_utc=BASE_TIME + timedelta(days=40),
        ),
    )
    assert rollback.valid is False
    assert rollback.reason == "clock_rollback_detected"


def test_admission_modes_observe_warn_enforce() -> None:
    kp = Ed25519KeyPair.generate()
    pub_bytes = bytes.fromhex(kp.public_key_hex)
    claims = _sample_claims(max_monthly_runs=10)
    token = issue_entitlement_token(claims, kp)

    expired_opts = EntitlementVerifyOptions(now_utc=claims.exp + timedelta(days=2))
    obs = evaluate_admission(
        token,
        pub_bytes,
        AdmissionRequest(mode="observe", options=expired_opts),
    )
    warn = evaluate_admission(
        token,
        pub_bytes,
        AdmissionRequest(mode="warn", options=expired_opts),
    )
    enf = evaluate_admission(
        token,
        pub_bytes,
        AdmissionRequest(mode="enforce", options=expired_opts),
    )
    assert obs.allowed is True and obs.reason == "observe:token_expired"
    assert warn.allowed is True and warn.reason == "warn:token_expired"
    assert enf.allowed is False and enf.reason == "token_expired"

    # Quota and feature gating in enforce mode.
    active_opts = EntitlementVerifyOptions(now_utc=BASE_TIME + timedelta(days=1))
    over_quota = evaluate_admission(
        token,
        pub_bytes,
        AdmissionRequest(mode="enforce", monthly_runs_used=10, options=active_opts),
    )
    assert over_quota.allowed is False
    assert over_quota.reason == "monthly_run_quota_exceeded"

    missing_feat = evaluate_admission(
        token,
        pub_bytes,
        AdmissionRequest(mode="enforce", required_feature="enterprise-sso", options=active_opts),
    )
    assert missing_feat.allowed is False
    assert missing_feat.reason == "feature_not_entitled"

    ok_decision = evaluate_admission(
        token,
        pub_bytes,
        AdmissionRequest(
            mode="enforce",
            required_feature="studio",
            monthly_runs_used=9,
            options=active_opts,
        ),
    )
    assert ok_decision.allowed is True
    assert ok_decision.reason == "ok"
    assert ok_decision.claims_jti == claims.jti


def test_rdk_meter_cli_summary_verify_and_lazy_imports(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Verify meter_cmd.py keeps top-level imports stdlib-only for <150ms cold start.
    meter_cmd_path = REPO_ROOT / "src" / "raildeck" / "surfaces" / "cli" / "meter_cmd.py"
    tree = ast.parse(meter_cmd_path.read_text(encoding="utf-8"))
    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                assert not alias.name.startswith("raildeck")
                assert alias.name not in {"pydantic", "sqlite3"}
        elif isinstance(stmt, ast.ImportFrom) and stmt.module:
            assert not stmt.module.startswith("raildeck")
            assert stmt.module not in {"pydantic", "sqlite3"}

    db_path = tmp_path / "cli_meter.sqlite3"
    now = datetime.now(UTC)
    with MeteringLedger(db_path) as ledger:
        ledger.record(
            UsageEvent(
                event_id="cli-evt-1",
                run_id="run-cli",
                provider="anthropic",
                model="claude-sonnet",
                input_tokens=100,
                output_tokens=50,
                cost_usd=Decimal("0.005"),
                recorded_at=now - timedelta(minutes=5),
            )
        )
        ledger.record(
            UsageEvent(
                event_id="cli-evt-2",
                run_id="run-cli",
                provider="local",
                model="custom",
                input_tokens=200,
                output_tokens=100,
                cost_usd=None,
                recorded_at=now - timedelta(minutes=1),
            )
        )

    rc = cli_main(["meter", "summary", "--db", str(db_path), "--json"])
    assert rc == 0
    summary_payload = json.loads(capsys.readouterr().out)
    assert summary_payload["total_events"] == 2
    assert summary_payload["priced_events"] == 1
    assert summary_payload["unpriced_events"] == 1
    assert Decimal(summary_payload["total_cost_usd"]) == Decimal("0.005")

    kp = Ed25519KeyPair.generate()
    pubkey_file = tmp_path / "trusted.pub"
    pubkey_file.write_bytes(bytes.fromhex(kp.public_key_hex))
    assert load_public_key_bytes(pubkey_file) == bytes.fromhex(kp.public_key_hex)

    valid_claims = EntitlementClaims(
        jti="cli-jti-valid",
        sub="org:cli",
        plan="pro",
        features=("core",),
        nbf=now - timedelta(hours=1),
        exp=now + timedelta(hours=24),
        grace_seconds=600,
    )
    token_file = tmp_path / "entitlement.tok"
    token_file.write_text(issue_entitlement_token(valid_claims, kp) + "\n", encoding="utf-8")

    rc_ok = cli_main(
        [
            "meter",
            "verify",
            str(token_file),
            "--pubkey",
            str(pubkey_file),
            "--db",
            str(db_path),
            "--mode",
            "enforce",
            "--json",
        ]
    )
    assert rc_ok == 0
    ok_payload = json.loads(capsys.readouterr().out)
    assert ok_payload["allowed"] is True
    assert ok_payload["reason"] == "ok"

    # Expired token denied in enforce mode, allowed with warning in warn mode.
    expired_claims = EntitlementClaims(
        jti="cli-jti-exp",
        sub="org:cli",
        plan="pro",
        nbf=now - timedelta(days=5),
        exp=now - timedelta(days=1),
        grace_seconds=0,
    )
    exp_file = tmp_path / "expired.tok"
    exp_file.write_text(issue_entitlement_token(expired_claims, kp), encoding="utf-8")

    rc_deny = cli_main(
        [
            "meter",
            "verify",
            str(exp_file),
            "--pubkey",
            str(pubkey_file),
            "--mode",
            "enforce",
            "--json",
        ]
    )
    assert rc_deny == 1
    deny_payload = json.loads(capsys.readouterr().out)
    assert deny_payload["allowed"] is False
    assert deny_payload["reason"] == "token_expired"

    rc_warn = cli_main(
        [
            "meter",
            "verify",
            str(exp_file),
            "--pubkey",
            str(pubkey_file),
            "--mode",
            "warn",
            "--json",
        ]
    )
    assert rc_warn == 0
    warn_payload = json.loads(capsys.readouterr().out)
    assert warn_payload["allowed"] is True
    assert warn_payload["reason"] == "warn:token_expired"

    # Verify schema generation script passes with new L1 entitlement/metering contracts.
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "generate_schemas.py"), "--check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_rdk_meter_cli_clock_rollback_and_missing_db(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    now = datetime.now(UTC)
    kp = Ed25519KeyPair.generate()
    pubkey_file = tmp_path / "trusted.pub.json"
    kp.save_private_key(pubkey_file)
    assert load_public_key_bytes(pubkey_file) == bytes.fromhex(kp.public_key_hex)

    valid_claims = EntitlementClaims(
        jti="cli-jti-rollback",
        sub="org:cli",
        plan="pro",
        nbf=now - timedelta(hours=1),
        exp=now + timedelta(hours=24),
    )
    token_file = tmp_path / "entitlement.tok"
    token_file.write_text(issue_entitlement_token(valid_claims, kp), encoding="utf-8")

    # CLI clock-rollback enforcement when metering ledger high-water is ahead of wall clock.
    future_db = tmp_path / "future_meter.sqlite3"
    with MeteringLedger(future_db) as future_ledger:
        future_ledger.advance_clock(now + timedelta(days=2))
    rc_rb = cli_main(
        [
            "meter",
            "verify",
            str(token_file),
            "--pubkey",
            str(pubkey_file),
            "--db",
            str(future_db),
            "--mode",
            "enforce",
            "--json",
        ]
    )
    assert rc_rb == 1
    rb_payload = json.loads(capsys.readouterr().out)
    assert rb_payload["allowed"] is False
    assert rb_payload["reason"] == "clock_rollback_detected"

    # Missing --db fails closed instead of silently creating an empty ledger.
    missing_db = tmp_path / "does_not_exist.sqlite3"
    rc_missing = cli_main(
        [
            "meter",
            "verify",
            str(token_file),
            "--pubkey",
            str(pubkey_file),
            "--db",
            str(missing_db),
            "--mode",
            "enforce",
        ]
    )
    assert rc_missing == 1
    assert not missing_db.exists()
