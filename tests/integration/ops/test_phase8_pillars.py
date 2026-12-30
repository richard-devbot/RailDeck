"""Phase 8 live E2E integration tests certifying all 4 v1.0.0 pillars together."""

from __future__ import annotations

import base64
import json
import sqlite3
import struct
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

import raildeck
from raildeck.contracts import (
    EntitlementClaims,
    Run,
    UsageEvent,
)
from raildeck.kernel import KernelDatabase, OutboxEventInput, OutboxStore, TaskStore
from raildeck.kernel.ed25519 import Ed25519KeyPair
from raildeck.kernel.entitlements import (
    AdmissionRequest,
    EntitlementVerifyOptions,
    evaluate_admission,
    issue_entitlement_token,
    verify_entitlement_token,
)
from raildeck.kernel.metering import MeteringLedger
from raildeck.runtime.legacy import (
    ActiveRstackLockError,
    import_and_shadow_audit,
)
from raildeck.runtime.telemetry import (
    SPAN_FIELDS,
    OtelEndpointError,
    OtelExporterConfig,
    OutboxOtelExporter,
    validate_otlp_endpoint,
)
from raildeck.surfaces.cli import app as cli_app

REPO_ROOT = Path(__file__).resolve().parents[3]

pytestmark = pytest.mark.integration


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _make_glb_v2(size: int = 64) -> bytes:
    json_raw = b'{"asset":{"version":"2.0"}}'
    json_chunk = json_raw + b" " * ((-len(json_raw)) % 4)
    base = 12 + 8 + len(json_chunk)
    bin_chunk = b""
    if size > base + 8:
        bin_len = size - base - 8
        bin_chunk = struct.pack("<I4s", bin_len, b"BIN\x00") + b"\x00" * bin_len
    total_len = base + len(bin_chunk)
    return (
        b"glTF"
        + struct.pack("<II", 2, total_len)
        + struct.pack("<I4s", len(json_chunk), b"JSON")
        + json_chunk
        + bin_chunk
    )


def test_phase8_pillar1_otel_filtered_export_and_idempotency(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Outbox events export as scalar-only OTLP spans with zero secret/body leakage."""
    assert raildeck.__version__ == "2.3.0a1"
    db_path = tmp_path / "state" / "kernel.sqlite3"
    db = KernelDatabase(db_path)
    try:
        TaskStore(db).create_run(
            Run(run_id="run-p8-otel", workspace_root=str(tmp_path), spec_digest="a" * 64)
        )
        outbox = OutboxStore(db)
        outbox.append(
            OutboxEventInput(
                run_id="run-p8-otel",
                task_id="task-1",
                event_type="stage.validated",
                actor="validator-1",
                payload={
                    "stage": "08-testing",
                    "verdict": "pass",
                    "duration_ms": 142,
                    "input_tokens": 1200,
                    "output_tokens": 350,
                    "cost_usd": 0.015,
                    "prompt": "TOP_SECRET_PROMPT_DO_NOT_EXPORT",
                    "raw_code": "def secret_algo(): return 42",
                    "diff_body": "--- a/secret.py\n+++ b/secret.py",
                    "message_body": {"nested": "PRIVATE_BODY"},
                    "status": "ok token=sk-ant-api03-1234567890abcdef1234567890abcdef",
                },
            )
        )
    finally:
        db.close()

    sent_payloads: list[dict[str, Any]] = []

    def _sender(
        url: str, body: bytes, headers: dict[str, str], timeout: float
    ) -> tuple[int, str]:
        assert url == "http://127.0.0.1:4318/v1/traces"
        assert headers["User-Agent"] == "rdk/2.3.0a1"
        assert timeout > 0
        sent_payloads.append(json.loads(body.decode("utf-8")))
        return 200, "{}"

    cursor_path = tmp_path / "state" / "otel_cursor.json"
    exporter = OutboxOtelExporter(
        db_path,
        OtelExporterConfig(cursor_path=cursor_path),
        sender=_sender,
    )
    first = exporter.export_once()
    assert first.ok is True
    assert first.spans_exported >= 1
    assert cursor_path.is_file()
    serialized = json.dumps(sent_payloads[0])
    for forbidden in (
        "TOP_SECRET_PROMPT_DO_NOT_EXPORT",
        "secret_algo",
        "diff_body",
        "PRIVATE_BODY",
        "sk-ant-api03-1234567890abcdef",
    ):
        assert forbidden not in serialized

    spans = sent_payloads[0]["resourceSpans"][0]["scopeSpans"][0]["spans"]
    for span in spans:
        for attr in span["attributes"]:
            assert attr["key"].startswith("raildeck.")
            assert attr["key"].removeprefix("raildeck.") in SPAN_FIELDS

    # Strictly idempotent re-run: cursor prevents duplicate export.
    second = exporter.export_once()
    assert second.ok is True
    assert second.spans_exported == 0
    assert len(sent_payloads) == 1

    # SSRF guards reject cloud metadata and non-HTTP schemes.
    with pytest.raises(OtelEndpointError):
        validate_otlp_endpoint("http://169.254.169.254/latest/meta-data")
    with pytest.raises(OtelEndpointError):
        validate_otlp_endpoint("http://127.0.0.1:4318/v1/traces", allow_loopback=False)

    assert cli_app.main(["otel", "status", "--db", str(db_path), "--json"]) == 0
    status_json = json.loads(capsys.readouterr().out)
    assert status_json["pending_events"] == 0
    assert status_json["spans_exported_total"] == first.spans_exported


def test_phase8_pillar2_legacy_rstack_import_shadow_and_lock_refusal(tmp_path: Path) -> None:
    """Legacy `.rstack/` imports strictly `live=0`, audits violations, and refuses active locks."""
    clean_rstack = tmp_path / "clean" / ".rstack"
    clean_run = clean_rstack / "runs" / "run-clean-1"
    _write_json(
        clean_run / "manifest.json",
        {
            "run_id": "run-clean-1",
            "status": "DONE",
            "goal": "Ship feature cleanly",
            "created_at": "2026-11-28T10:00:00Z",
            "updated_at": "2026-11-28T10:15:00Z",
            "stages": [
                {
                    "stage_id": "00-environment",
                    "claimed_status": "PASS",
                    "validation_status": "PASS",
                    "checks": [{"name": "env", "status": "PASS"}],
                },
                {
                    "stage_id": "07-code",
                    "claimed_status": "PASS",
                    "validation_status": "PASS",
                    "checks": [{"name": "pytest", "status": "PASS"}],
                },
            ],
            "approvals": [
                {
                    "approval_id": "ap-g1",
                    "gate_id": "G1_PLAN",
                    "principal_id": "alice",
                    "decision": "APPROVED",
                    "artifact_digest": "sha256:" + "1" * 64,
                },
                {
                    "approval_id": "ap-g3",
                    "gate_id": "G3_RELEASE",
                    "principal_id": "bob",
                    "decision": "APPROVED",
                    "artifact_digest": "sha256:" + "2" * 64,
                },
            ],
        },
    )
    clean_db = tmp_path / "clean" / "legacy" / "rstack.db"
    imp_ok, shadow_ok = import_and_shadow_audit(clean_rstack, clean_db)
    assert imp_ok.runs_imported == 1
    assert imp_ok.quarantined_count == 0
    assert shadow_ok.would_pass_here is True

    # SQLite STRICT CHECK(live=0) aborts any attempt to promote legacy_runs to live=1.
    conn = sqlite3.connect(str(clean_db))
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE legacy_runs SET live = 1 WHERE run_id = 'run-clean-1'")
    finally:
        conn.close()

    # Non-compliant .rstack triggers SoD, unrun validation, missing digest, and quarantine blockers.
    bad_rstack = tmp_path / "bad" / ".rstack"
    bad_run = bad_rstack / "runs" / "run-bad-1"
    _write_json(
        bad_run / "manifest.json",
        {
            "run_id": "run-bad-1",
            "status": "DONE",
            "created_at": "2026-11-28T10:00:00Z",
            "updated_at": "2026-11-28T10:15:00Z",
            "stages": [
                {"stage_id": "07-code", "claimed_status": "PASS", "validation_ran": False},
            ],
            "approvals": [
                {
                    "approval_id": "ap-1",
                    "gate_id": "G1_PLAN",
                    "principal_id": "carol",
                    "decision": "APPROVED",
                    "artifact_digest": "",
                },
                {
                    "approval_id": "ap-2",
                    "gate_id": "G3_RELEASE",
                    "principal_id": "carol",
                    "decision": "APPROVED",
                    "artifact_digest": "sha256:" + "3" * 64,
                },
            ],
        },
    )
    (bad_rstack / "runs" / "run-empty-list" / "manifest.json").parent.mkdir(parents=True)
    (bad_rstack / "runs" / "run-empty-list" / "manifest.json").write_text("[]\n", encoding="utf-8")

    bad_imp, bad_shadow = import_and_shadow_audit(bad_rstack, tmp_path / "bad/legacy/rstack.db")
    assert bad_imp.quarantined_count >= 2
    assert bad_shadow.would_pass_here is False
    rules = {b.rule for b in bad_shadow.blockers}
    assert {
        "fail_dominant_validation",
        "digest_bound_approval",
        "separation_of_duties",
        "quarantined_records",
    }.issubset(rules)

    # Active lockfile refuses import fail-closed.
    (clean_rstack / ".lock").write_text("pid=99999\n", encoding="utf-8")
    with pytest.raises(ActiveRstackLockError):
        import_and_shadow_audit(clean_rstack, tmp_path / "locked/legacy/rstack.db")
    assert cli_app.main(["import", "rstack", str(clean_rstack)]) == 2


def test_phase8_pillar3_metering_triggers_and_ed25519_entitlements(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Trigger-immutable metering preserves unpriced NULL and enforces Ed25519 entitlements."""
    db_path = tmp_path / "metering" / "kernel.sqlite3"
    t0 = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)
    t1 = t0 + timedelta(minutes=10)
    with KernelDatabase(db_path) as kdb:
        ledger = MeteringLedger(kdb)
        ledger.record(
            UsageEvent(
                event_id="u-priced",
                run_id="run-m1",
                provider="anthropic",
                model="claude-sonnet",
                input_tokens=500,
                output_tokens=200,
                cost_usd=Decimal("0.0425"),
                recorded_at=t0,
            )
        )
        ledger.record(
            UsageEvent(
                event_id="u-unpriced",
                run_id="run-m1",
                provider="ollama",
                model="qwen3-coder",
                input_tokens=800,
                output_tokens=300,
                cost_usd=None,
                recorded_at=t1,
            )
        )
        summary = ledger.summarize()
        assert summary.total_events == 2
        assert summary.priced_events == 1
        assert summary.unpriced_events == 1
        assert summary.total_cost_usd == Decimal("0.0425")
        high_water = ledger.high_water_utc()
        assert high_water == t1

    # Raw SQL UPDATE and DELETE must be aborted by SQLite BEFORE triggers.
    raw = sqlite3.connect(str(db_path))
    try:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            raw.execute("UPDATE metering_events SET cost_usd = '0' WHERE event_id = 'u-priced'")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            raw.execute("DELETE FROM metering_events WHERE event_id = 'u-unpriced'")
    finally:
        raw.close()

    # Zero-dep offline Ed25519 entitlement issue, verify, grace, revoke, rollback, tamper.
    keypair = Ed25519KeyPair.generate()
    claims = EntitlementClaims(
        jti="jti-phase8-001",
        sub="org-raildeck",
        plan="enterprise",
        features=("otel", "studio3d"),
        max_monthly_runs=100,
        nbf=t0,
        exp=t1 + timedelta(hours=1),
        grace_seconds=600,
    )
    token = issue_entitlement_token(claims, keypair)
    pub = bytes.fromhex(keypair.public_key_hex)

    ok_dec = evaluate_admission(
        token,
        pub,
        AdmissionRequest(
            mode="enforce",
            required_feature="otel",
            options=EntitlementVerifyOptions(now_utc=t1, ledger_high_water_utc=high_water),
        ),
    )
    assert ok_dec.allowed is True and ok_dec.in_grace is False

    grace_res = verify_entitlement_token(
        token,
        pub,
        EntitlementVerifyOptions(
            now_utc=claims.exp + timedelta(seconds=120),
            ledger_high_water_utc=high_water,
        ),
    )
    assert grace_res.valid is True and grace_res.in_grace is True

    revoked_dec = evaluate_admission(
        token,
        pub,
        AdmissionRequest(
            mode="enforce",
            options=EntitlementVerifyOptions(
                now_utc=t1,
                revoked_jtis=frozenset({"jti-phase8-001"}),
                ledger_high_water_utc=high_water,
            ),
        ),
    )
    assert revoked_dec.allowed is False and revoked_dec.reason == "token_revoked"

    rollback_dec = evaluate_admission(
        token,
        pub,
        AdmissionRequest(
            mode="enforce",
            options=EntitlementVerifyOptions(
                now_utc=t0,
                ledger_high_water_utc=high_water,
            ),
        ),
    )
    assert rollback_dec.allowed is False and rollback_dec.reason == "clock_rollback_detected"

    # Header algorithm pinning rejects alg=none forgery.
    bad_hdr = base64.urlsafe_b64encode(b'{"alg":"none","typ":"rdk.entitlement.v1"}').rstrip(b"=")
    _, payload_seg, sig_seg = token.split(".")
    forged = f"{bad_hdr.decode('ascii')}.{payload_seg}.{sig_seg}"
    assert verify_entitlement_token(forged, pub).reason == "invalid_header_alg"

    assert cli_app.main(["meter", "summary", "--db", str(db_path), "--json"]) == 0
    cli_sum = json.loads(capsys.readouterr().out)
    assert cli_sum["unpriced_events"] == 1 and cli_sum["priced_events"] == 1


def test_phase8_pillar4_packs_spdx_clean_and_studio3d_option_a_glb(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`raildeck-packs` is SPDX-clean (0 Anthropic ARR) & Studio3D Option A GLB fallback works."""
    import importlib
    import sys

    monkeypatch.syspath_prepend(str(REPO_ROOT / "packages/packs/src"))
    monkeypatch.syspath_prepend(str(REPO_ROOT / "packages/studio3d/src"))
    try:
        import raildeck_packs
        import raildeck_studio3d

        report = raildeck_packs.verify_spdx_clean()
        assert report["ok"] is True
        assert report["pack_count"] == 8
        assert report["skill_count"] == 21
        assert report["specialist_count"] == 31
        assert report["practice_count"] == 8
        skill_ids = {s["id"] for s in raildeck_packs.list_skills()}
        assert skill_ids.isdisjoint(
            {"docx", "pdf", "pptx", "xlsx", "gstack-upgrade", "canvas-design"}
        )
        assert {"docx", "pdf", "pptx", "xlsx"}.issubset(set(raildeck_packs.excluded_skills()))

        asset_cache = tmp_path / "studio3d-cache"
        assert raildeck_studio3d.load_glb_manifest(asset_cache) == {
            "mode": "procedural",
            "assets": {},
        }
        proc_scene = raildeck_studio3d.build_scene_graph(
            {"run_id": "run-3d"}, asset_dir=asset_cache
        )
        assert proc_scene["glb_manifest"]["mode"] == "procedural"

        src_dir = tmp_path / "glb-dropin"
        src_dir.mkdir()
        (src_dir / "manager.glb").write_bytes(_make_glb_v2(64))
        imported = raildeck_studio3d.import_glb_assets(src_dir, target_dir=asset_cache)
        assert imported["mode"] == "local_glb"
        assert imported["imported_count"] == 1
        assert imported["assets"]["manager"]["license"] == "CC-BY-4.0"

        glb_scene = raildeck_studio3d.build_scene_graph({"run_id": "run-3d"}, asset_dir=asset_cache)
        assert glb_scene["glb_manifest"]["mode"] == "local_glb"
        assert glb_scene["glb_manifest"]["bundle_status"] == "local_drop_in"

        # Corrupting cached GLB causes clean procedural fallback.
        (asset_cache / "manager.glb").write_bytes(b"NOPE" + b"\x00" * 32)
        assert raildeck_studio3d.load_glb_manifest(asset_cache) == {
            "mode": "procedural",
            "assets": {},
        }

        raildeck_studio3d.clear_glb_assets(asset_cache)
        assert raildeck_studio3d.load_glb_manifest(asset_cache) == {
            "mode": "procedural",
            "assets": {},
        }
    finally:
        for mod_name in [
            k
            for k in list(sys.modules)
            if k == "raildeck_studio3d"
            or k.startswith("raildeck_studio3d.")
            or k == "raildeck_packs"
            or k.startswith("raildeck_packs.")
        ]:
            sys.modules.pop(mod_name, None)
        importlib.invalidate_caches()
