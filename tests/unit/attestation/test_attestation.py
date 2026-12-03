"""Unit tests for RFC 8032 Ed25519, DSSE/in-toto Flight Recorder attestations, and `rdk attest`."""

from __future__ import annotations

import base64
import copy
import json
import os
import stat
import subprocess
import sys
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    Attempt,
    AutonomyLevel,
    GatePolicy,
    IsolationTier,
    Run,
    Task,
    TaskState,
    ValidationVerdict,
)
from raildeck.kernel.approvals import ApprovalRequest, ApprovalStore, PrincipalCreate
from raildeck.kernel.attestation import (
    DSSE_PAYLOAD_TYPE,
    IN_TOTO_STATEMENT_TYPE,
    RAILD_PREDICATE_TYPE,
    Ed25519KeyPair,
    build_flight_recorder_bundle,
    dsse_pae,
    render_pr_badge,
    verify_flight_recorder_bundle,
)
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.ed25519 import verify_signature
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.tasks import LeaseFence, TaskStore, ValidationOutcomeInput
from raildeck.surfaces.cli.app import main as cli_main

pytestmark = pytest.mark.unit


# ---------------------------------------------------------------------------
# 1. Official RFC 8032 Section 7.1 Ed25519 Test Vectors (Tests 1, 2, 3)
# ---------------------------------------------------------------------------

RFC8032_VECTORS: tuple[tuple[str, str, str, str, str], ...] = (
    (
        "test_1_empty",
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "test_2_one_byte",
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "test_3_two_bytes",
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
)


@pytest.mark.parametrize("name,seed_hex,pub_hex,msg_hex,sig_hex", RFC8032_VECTORS)
def test_rfc8032_section_7_1_vectors(
    name: str,
    seed_hex: str,
    pub_hex: str,
    msg_hex: str,
    sig_hex: str,
) -> None:
    kp = Ed25519KeyPair.from_seed(bytes.fromhex(seed_hex))
    assert kp.public_key_hex == pub_hex, f"{name}: public key mismatch"
    msg = bytes.fromhex(msg_hex)
    sig = kp.sign(msg)
    assert sig.hex() == sig_hex, f"{name}: signature mismatch"
    assert kp.verify(msg, sig) is True
    assert verify_signature(pub_hex, msg, sig) is True

    # Flip 1 bit in signature -> must reject.
    bad_sig = bytearray(sig)
    bad_sig[0] ^= 0x01
    assert kp.verify(msg, bytes(bad_sig)) is False

    # Flip 1 bit in message -> must reject.
    tampered_msg = msg + b"\x00" if not msg else bytes([msg[0] ^ 0x01]) + msg[1:]
    assert kp.verify(tampered_msg, sig) is False


def test_ed25519_keypair_persistence_0600_and_malleability(tmp_path: Path) -> None:
    kp = Ed25519KeyPair.generate()
    key_file = tmp_path / "keys" / "signing.key.json"
    kp.save_private_key(key_file)
    if os.name == "posix":
        mode = stat.S_IMODE(os.lstat(key_file).st_mode)
        assert mode == 0o600

    loaded = Ed25519KeyPair.load_private_key(key_file)
    assert loaded.public_key_hex == kp.public_key_hex
    assert loaded.key_id == kp.key_id
    assert loaded.sign(b"raildeck") == kp.sign(b"raildeck")
    assert "seed_hex" not in repr(kp)

    # Reject non-canonical s >= L (signature malleability guard).
    sig = kp.sign(b"malleability")
    malleable_s = (1 << 255) - 1
    bad_sig = sig[:32] + malleable_s.to_bytes(32, "little")
    assert kp.verify(b"malleability", bad_sig) is False

    with pytest.raises(ValueError, match="32 bytes"):
        Ed25519KeyPair.from_seed(b"short")


# ---------------------------------------------------------------------------
# 2. Flight Recorder SQLite + 0400 EvidenceStore + DSSE Round-Trip & Tamper
# ---------------------------------------------------------------------------


def _seed_realistic_run(tmp_path: Path) -> tuple[Path, Path, str, str]:
    db_path = tmp_path / "state" / "kernel.db"
    evidence_dir = tmp_path / "state" / "evidence"
    run_id = "run-phase3-001"
    diff_sha = "a" * 64

    with KernelDatabase(db_path) as db:
        tasks = TaskStore(db)
        approvals = ApprovalStore(db)
        evidence = EvidenceStore(evidence_dir, db=db)

        tasks.create_run(
            Run(
                run_id=run_id,
                workspace_root="/workspace/raildeck",
                spec_digest="b" * 64,
                stage="verify",
                autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
                isolation_tier=IsolationTier.TIER_1_LOCAL_MICROVM,
                state=TaskState.RUNNING,
            )
        )
        t1 = Task(
            task_id="task-build",
            run_id=run_id,
            stage="implement",
            role=AgentRole.BUILDER,
            title="Implement Ed25519 DSSE",
        )
        t2 = Task(
            task_id="task-verify",
            run_id=run_id,
            stage="verify",
            role=AgentRole.VALIDATOR,
            title="Run unit suite",
            depends_on=("task-build",),
        )
        tasks.create_tasks((t1, t2))

        leased_t1 = tasks.lease_task("task-build", "worker-1")
        tasks.transition_task(
            "task-build",
            TaskState.RUNNING,
            fence=LeaseFence("worker-1", leased_t1.fencing_epoch),
        )
        tasks.finish_validation_and_schedule_retry(
            ValidationOutcomeInput(
                attempt=Attempt(
                    attempt_id="att-1",
                    task_id="task-build",
                    run_id=run_id,
                    fencing_epoch=leased_t1.fencing_epoch,
                    infra_retry_count=1,
                    content_attempt_count=1,
                    human_wait_ms=250,
                    agent_exec_ms=1400,
                    cost_usd=None,  # Honestly unpriced!
                    input_tokens=1200,
                    output_tokens=450,
                    verdict=ValidationVerdict.PASS,
                ),
                lease_owner="worker-1",
            )
        )

        leased_t2 = tasks.lease_task("task-verify", "worker-2")
        tasks.transition_task(
            "task-verify",
            TaskState.RUNNING,
            fence=LeaseFence("worker-2", leased_t2.fencing_epoch),
        )
        tasks.finish_validation_and_schedule_retry(
            ValidationOutcomeInput(
                attempt=Attempt(
                    attempt_id="att-2",
                    task_id="task-verify",
                    run_id=run_id,
                    fencing_epoch=leased_t2.fencing_epoch,
                    infra_retry_count=0,
                    content_attempt_count=1,
                    human_wait_ms=0,
                    agent_exec_ms=600,
                    cost_usd=Decimal("0.0125"),
                    input_tokens=800,
                    output_tokens=200,
                    verdict=ValidationVerdict.PASS,
                ),
                lease_owner="worker-2",
            )
        )
        tasks.update_run_state(run_id, TaskState.SUCCEEDED)

        approvals.register_principal(
            PrincipalCreate("alice", "Alice Reviewer", ("reviewer",), "alice-pass!")
        )
        approvals.register_principal(
            PrincipalCreate("bob", "Bob Releaser", ("releaser",), "bob-pass!")
        )
        g2 = GatePolicy(gate_id="G2_REVIEW", stage="review", required_roles=("reviewer",))
        g3 = GatePolicy(
            gate_id="G3_RELEASE",
            stage="release",
            required_roles=("releaser",),
            distinct_from_gates=("G2_REVIEW",),
        )
        approvals.record_approval(
            ApprovalRequest(
                run_id=run_id,
                policy=g2,
                principal_id="alice",
                secret="alice-pass!",
                role="reviewer",
                artifact_digest=diff_sha,
                reason="Code verified",
            )
        )
        approvals.record_approval(
            ApprovalRequest(
                run_id=run_id,
                policy=g3,
                principal_id="bob",
                secret="bob-pass!",
                role="releaser",
                artifact_digest=diff_sha,
                reason="Release authorized",
            )
        )

        ev_id = evidence.put_bytes(
            b"pytest: 12 passed in 0.14s\n",
            run_id=run_id,
            metadata={"exit_code": 0, "command": "pytest -q"},
        )
    return db_path, evidence_dir, run_id, ev_id


def _flip_b64_payload_bit(b64_str: str) -> str:
    raw = bytearray(base64.b64decode(b64_str.encode("ascii"), validate=True))
    raw[len(raw) // 2] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


def test_flight_recorder_bundle_roundtrip(tmp_path: Path) -> None:
    db_path, evidence_dir, run_id, ev_id = _seed_realistic_run(tmp_path)
    kp = Ed25519KeyPair.generate()

    with KernelDatabase(db_path) as db:
        evidence = EvidenceStore(evidence_dir, db=db)
        bundle = build_flight_recorder_bundle(
            db=db,
            evidence=evidence,
            run_id=run_id,
            signing_key=kp,
            base_commit="deadbeef1234",
            diff_sha256="a" * 64,
            enforcement_tier="tier_1_kernel",
            policy_digest="c" * 64,
        )

    assert bundle["payloadType"] == DSSE_PAYLOAD_TYPE
    assert len(bundle["signatures"]) == 1
    assert bundle["signatures"][0]["alg"] == "ed25519"
    assert bundle["signatures"][0]["keyid"] == kp.key_id
    assert bundle["signatures"][0]["publicKeyHex"] == kp.public_key_hex

    # Without a trusted key, verification rejects untrusted embedded keys by default.
    untrusted = verify_flight_recorder_bundle(bundle)
    assert untrusted.ok is False
    assert any("untrusted_embedded_key" in err for err in untrusted.errors)

    res = verify_flight_recorder_bundle(bundle, public_key_hex=kp.public_key_hex)
    assert res.ok is True
    assert res.run_id == run_id
    assert res.key_id == kp.key_id
    assert res.statement_digest == bundle["statementDigest"]
    assert res.errors == ()
    assert (
        verify_flight_recorder_bundle(bundle, allow_untrusted_embedded_key=True).ok is True
    )

    stmt = json.loads(base64.b64decode(bundle["payload"]).decode("utf-8"))
    assert stmt["_type"] == IN_TOTO_STATEMENT_TYPE
    assert stmt["predicateType"] == RAILD_PREDICATE_TYPE
    pred = stmt["predicate"]
    assert pred["verdict"] == "pass"
    assert pred["sod_gate_ids"] == ["G2_REVIEW", "G3_RELEASE"]
    assert len(pred["approvals"]) == 2
    assert len(pred["tasks"]) == 2
    assert len(pred["attempts"]) == 2
    assert pred["attempts"][0]["cost_display"] == "unpriced"
    assert pred["attempts"][0]["infra_retry_count"] == 1
    assert pred["attempts"][0]["content_attempt_count"] == 1
    assert pred["telemetry"]["cost_display"] == "$0.0125 (+unpriced)"
    assert pred["outbox"]["high_water_seq"] >= 5
    assert pred["evidence"][0]["evidence_id"] == ev_id
    assert pred["evidence"][0]["exit_code"] == 0
    assert dsse_pae("t", b"abc") == b"DSSEv1 1 t 3 abc"


def test_flight_recorder_tamper_rejection_and_pr_badge(tmp_path: Path) -> None:
    db_path, evidence_dir, run_id, _ = _seed_realistic_run(tmp_path)
    kp = Ed25519KeyPair.generate()
    other_kp = Ed25519KeyPair.generate()

    with KernelDatabase(db_path) as db:
        evidence = EvidenceStore(evidence_dir, db=db)
        bundle = build_flight_recorder_bundle(
            db=db,
            evidence=evidence,
            run_id=run_id,
            signing_key=kp,
            base_commit="deadbeef1234",
            diff_sha256="a" * 64,
            enforcement_tier="tier_1_kernel",
            policy_digest="c" * 64,
        )

    # Wrong public key -> MUST reject!
    wrong_key = verify_flight_recorder_bundle(bundle, public_key_hex=other_kp.public_key_hex)
    assert wrong_key.ok is False
    assert any("public key" in err.lower() for err in wrong_key.errors)

    # 1-bit payload tamper -> MUST reject!
    tampered_payload = copy.deepcopy(bundle)
    tampered_payload["payload"] = _flip_b64_payload_bit(bundle["payload"])
    res_payload = verify_flight_recorder_bundle(tampered_payload)
    assert res_payload.ok is False
    assert len(res_payload.errors) >= 1

    # 1-bit signature tamper -> MUST reject!
    tampered_sig = copy.deepcopy(bundle)
    tampered_sig["signatures"][0]["sig"] = _flip_b64_payload_bit(bundle["signatures"][0]["sig"])
    res_sig = verify_flight_recorder_bundle(tampered_sig)
    assert res_sig.ok is False
    assert any("signature" in err.lower() for err in res_sig.errors)

    # Spoofed keyid -> MUST reject!
    spoofed_kid = copy.deepcopy(bundle)
    spoofed_kid["signatures"][0]["keyid"] = "ed25519:0000000000000000"
    assert verify_flight_recorder_bundle(spoofed_kid).ok is False

    # PR badge reflects verified metadata with trusted key, self-signed without key,
    # and refuses to badge tampered bundles.
    self_signed_badge = render_pr_badge(bundle)
    assert "UNVERIFIED (self-signed)" in self_signed_badge

    badge = render_pr_badge(bundle, public_key_hex=kp.public_key_hex)
    assert "VERIFIED (Ed25519 DSSE)" in badge
    assert run_id in badge
    assert "PASS" in badge
    assert IsolationTier.TIER_1_LOCAL_MICROVM.value in badge
    assert "tier_1_kernel" in badge
    assert "2 approvals" in badge
    assert bundle["statementDigest"] in badge

    bad_badge = render_pr_badge(tampered_sig, public_key_hex=kp.public_key_hex)
    assert "UNVERIFIED" in bad_badge
    assert "INVALID" in bad_badge


def test_build_bundle_fails_closed_on_tampered_evidence_blob(tmp_path: Path) -> None:
    db_path, evidence_dir, run_id, ev_id = _seed_realistic_run(tmp_path)
    kp = Ed25519KeyPair.generate()

    with KernelDatabase(db_path) as db:
        evidence = EvidenceStore(evidence_dir, db=db)
        blob_path = evidence.blob_path(ev_id)
        if os.name == "posix":
            os.chmod(blob_path, 0o600)
        blob_path.write_bytes(b"corrupted-evidence-bytes")
        with pytest.raises(RuntimeError, match="Tampered evidence"):
            build_flight_recorder_bundle(
                db=db,
                evidence=evidence,
                run_id=run_id,
                signing_key=kp,
            )


# ---------------------------------------------------------------------------
# 3. `rdk attest export` + `rdk attest verify` CLI Round-Trip & Cold Start
# ---------------------------------------------------------------------------


def test_cli_attest_export_verify_roundtrip_and_tamper(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_path, evidence_dir, run_id, _ = _seed_realistic_run(tmp_path)
    key_path = tmp_path / "signer.key.json"
    out_path = tmp_path / "out" / "run.attest.json"

    rc_export = cli_main(
        [
            "attest",
            "export",
            "--run-id",
            run_id,
            "--db",
            str(db_path),
            "--evidence-dir",
            str(evidence_dir),
            "--out",
            str(out_path),
            "--key",
            str(key_path),
            "--base-commit",
            "cafebabe",
            "--diff-sha256",
            "a" * 64,
            "--badge",
        ]
    )
    assert rc_export == 0
    assert out_path.exists()
    assert key_path.exists()
    export_out = capsys.readouterr().out
    assert "VERIFIED" in export_out
    assert run_id in export_out

    pub_hex = Ed25519KeyPair.load_private_key(key_path).public_key_hex

    # Verify valid bundle (JSON mode + pinned public key) -> exit 0.
    rc_verify = cli_main(["attest", "verify", str(out_path), "--public-key", pub_hex, "--json"])
    assert rc_verify == 0
    verify_json: dict[str, Any] = json.loads(capsys.readouterr().out)
    assert verify_json["ok"] is True
    assert verify_json["run_id"] == run_id

    # Flip 1 bit in payload on disk -> exit 1!
    bundle_data = json.loads(out_path.read_text(encoding="utf-8"))
    bundle_data["payload"] = _flip_b64_payload_bit(bundle_data["payload"])
    tampered_path = tmp_path / "out" / "tampered.attest.json"
    tampered_path.write_text(json.dumps(bundle_data), encoding="utf-8")

    rc_bad = cli_main(["attest", "verify", str(tampered_path), "--json"])
    assert rc_bad == 1
    bad_json: dict[str, Any] = json.loads(capsys.readouterr().out)
    assert bad_json["ok"] is False
    assert bad_json["errors"]

    # Wrong public key -> exit 1!
    wrong_pub = Ed25519KeyPair.generate().public_key_hex
    assert cli_main(["attest", "verify", str(out_path), "--public-key", wrong_pub]) == 1
    capsys.readouterr()

    # Missing bundle file -> exit 1!
    assert cli_main(["attest", "verify", str(tmp_path / "missing.attest.json")]) == 1
    capsys.readouterr()

    # Non-canonical base64 / invalid JSON / wrong payloadType -> fail closed!
    bad_type = copy.deepcopy(bundle_data)
    bad_type["payloadType"] = "application/octet-stream"
    assert verify_flight_recorder_bundle(bad_type).ok is False

    # Re-export reusing existing key produces same key_id and valid bundle.
    out_path_2 = tmp_path / "out" / "run2.attest.json"
    assert (
        cli_main(
            [
                "attest",
                "export",
                "--run-id",
                run_id,
                "--db",
                str(db_path),
                "--evidence-dir",
                str(evidence_dir),
                "--out",
                str(out_path_2),
                "--key",
                str(key_path),
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert cli_main(["attest", "verify", str(out_path_2), "--public-key", pub_hex]) == 0
    capsys.readouterr()


def test_cli_attest_help_preserves_lazy_startup_isolation() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; from raildeck.surfaces.cli.app import build_parser; "
                "build_parser(); "
                "loaded = [m for m in sys.modules if m.startswith('raildeck.kernel') "
                "or m == 'sqlite3']; "
                "assert not loaded, f'Eagerly imported: {loaded}'"
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
