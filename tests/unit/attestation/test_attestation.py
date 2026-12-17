"""Unit tests for RFC 8032 Ed25519, DSSE/in-toto Flight Recorder attestations, and `rdk attest`."""

from __future__ import annotations

import base64
import copy
import json
import os
import sqlite3
import stat
import subprocess
import sys
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    Attempt,
    AutonomyLevel,
    BudgetCeiling,
    DecisionOutcome,
    EvidenceRecord,
    GatePolicy,
    InboxMessage,
    IsolationTier,
    PolicyContext,
    Run,
    Task,
    TaskState,
    ToolAction,
    ToolEffect,
    ValidationVerdict,
)
from raildeck.governance.broker import decide as broker_decide
from raildeck.governance.policy import action_digest, compute_policy_digest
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
from raildeck.kernel.inbox import InboxStore
from raildeck.kernel.outbox import OUTBOX_CHAIN_VERSION, OutboxEventInput, OutboxStore
from raildeck.kernel.tasks import LeaseFence, TaskStore, ValidationOutcomeInput
from raildeck.runtime.checkpoints import CheckpointGraph
from raildeck.runtime.replay_verifier import replay_verify_bundle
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
        from raildeck.kernel.os_compat import set_writable_for_replace

        set_writable_for_replace(blob_path)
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


# ---------------------------------------------------------------------------
# 4. Wave C: Verdict Rules, Determinism, Outbox v2 Chain & 6-Pillar Replay
# ---------------------------------------------------------------------------


def _commit_task_attempt(
    tasks: TaskStore,
    run_id: str,
    task_id: str,
    owner: str,
    attempt_id: str,
    verdict: ValidationVerdict = ValidationVerdict.PASS,
    failure_signature: str | None = None,
) -> None:
    leased = tasks.lease_task(task_id, owner)
    tasks.transition_task(
        task_id, TaskState.RUNNING, fence=LeaseFence(owner, leased.fencing_epoch)
    )
    tasks.finish_validation_and_schedule_retry(
        ValidationOutcomeInput(
            attempt=Attempt(
                attempt_id=attempt_id,
                task_id=task_id,
                run_id=run_id,
                fencing_epoch=leased.fencing_epoch,
                verdict=verdict,
                failure_signature=failure_signature,
            ),
            lease_owner=owner,
        )
    )


def _seed_tool_call_evidence(
    evidence: EvidenceStore,
    run_id: str,
    ws_dir: Path,
    *,
    tamper_policy_decision: bool,
    legacy_tool_record: bool,
) -> tuple[str, str]:
    ctx = PolicyContext(
        run_id=run_id,
        task_id="t-code",
        stage="07-code",
        actor_id="builder-agent",
        role=AgentRole.BUILDER,
        autonomy_level=AutonomyLevel.AUTO_PILOT,
        workspace_root=str(ws_dir),
        registered_tools=frozenset({"fs.read", "fs.write"}),
        budget_ceiling=BudgetCeiling(
            allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE})
        ),
    )
    read_act = ToolAction(tool_name="fs.read", effect=ToolEffect.READ, target_paths=("app.py",))
    read_dec = broker_decide(read_act, ctx)
    if tamper_policy_decision:
        read_dec = read_dec.model_copy(update={"outcome": DecisionOutcome.DENY})
    if legacy_tool_record:
        tool_rec = EvidenceRecord(
            subject={"run_id": run_id, "task_id": "t-code", "stage": "07-code"},
            provider="raildeck.runtime.worker",
            predicate_type="raildeck.tool_call.v1",
            operation="fs.read",
            parameters={"effect": "read", "arguments": {}},
            normalized_result={"outcome": "allow", "rule_id": "ALLOW_READ"},
        )
    else:
        tool_rec = EvidenceRecord(
            subject={"run_id": run_id, "task_id": "t-code", "stage": "07-code"},
            provider="raildeck.runtime.worker",
            predicate_type="raildeck.tool_call.v1",
            operation="fs.read",
            parameters={
                "effect": "read",
                "arguments": {},
                "tool_action": read_act.model_dump(mode="json"),
                "policy_context": ctx.model_dump(mode="json"),
                "policy_digest": compute_policy_digest(ctx),
                "crystallized_rules": [],
                "raw_action_digest": action_digest(read_act),
                "redacted_action_digest": action_digest(read_act),
                "arguments_redacted": False,
            },
            normalized_result={
                "outcome": read_dec.outcome.value,
                "rule_id": read_dec.rule_id,
                "decision": read_dec.model_dump(mode="json"),
            },
        )
    first_id = evidence.put_record(tool_rec, run_id=run_id).evidence_id

    raw_write = ToolAction(
        tool_name="fs.write",
        effect=ToolEffect.WRITE,
        arguments={"path": "app.py", "token": "super-secret-value"},
        target_paths=("app.py",),
    )
    redacted_write = raw_write.model_copy(
        update={"arguments": {"path": "app.py", "token": "[REDACTED]"}}
    )
    raw_dig = action_digest(raw_write)
    sup_ctx = ctx.model_copy(
        update={
            "autonomy_level": AutonomyLevel.SUPERVISED_WRITES,
            "approved_digests": frozenset({raw_dig}),
        }
    )
    write_dec = broker_decide(raw_write, sup_ctx)
    assert write_dec.outcome is DecisionOutcome.ALLOW
    redacted_rec = EvidenceRecord(
        subject={"run_id": run_id, "task_id": "t-code", "stage": "07-code"},
        provider="raildeck.runtime.worker",
        predicate_type="raildeck.tool_call.v1",
        operation="fs.write",
        parameters={
            "effect": "write",
            "arguments": redacted_write.arguments,
            "tool_action": redacted_write.model_dump(mode="json"),
            "policy_context": sup_ctx.model_dump(mode="json"),
            "policy_digest": compute_policy_digest(sup_ctx),
            "crystallized_rules": [],
            "raw_action_digest": raw_dig,
            "redacted_action_digest": action_digest(redacted_write),
            "arguments_redacted": True,
        },
        normalized_result={
            "outcome": write_dec.outcome.value,
            "rule_id": write_dec.rule_id,
            "decision": write_dec.model_dump(mode="json"),
        },
    )
    evidence.put_record(redacted_rec, run_id=run_id)
    return first_id, raw_dig


def test_attestation_verdict_rules_and_deterministic_digest(tmp_path: Path) -> None:
    """Verify 0-attempt FAILED/SUCCEEDED verdicts, latest-attempt wins, and determinism."""
    db_path = tmp_path / "state" / "kernel.sqlite3"
    evidence_dir = tmp_path / "state" / "evidence"
    kp = Ed25519KeyPair.generate()

    with KernelDatabase(db_path) as db:
        tasks = TaskStore(db)
        evidence = EvidenceStore(evidence_dir, db=db)

        tasks.create_run(
            Run(
                run_id="run-zero-fail",
                workspace_root="/ws",
                spec_digest="1" * 64,
                stage="07-code",
                state=TaskState.FAILED,
            )
        )
        tasks.create_tasks((
            Task(
                task_id="t-zero-fail",
                run_id="run-zero-fail",
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Failed before attempt",
                state=TaskState.FAILED,
            ),
        ))
        b_fail = build_flight_recorder_bundle(
            db=db, evidence=evidence, run_id="run-zero-fail", signing_key=kp
        )
        assert json.loads(base64.b64decode(b_fail["payload"]))["predicate"]["verdict"] == "fail"

        tasks.create_run(
            Run(
                run_id="run-zero-ok",
                workspace_root="/ws",
                spec_digest="2" * 64,
                stage="07-code",
                state=TaskState.SUCCEEDED,
            )
        )
        tasks.create_tasks((
            Task(
                task_id="t-zero-ok",
                run_id="run-zero-ok",
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Succeeded with zero attempts",
                state=TaskState.SUCCEEDED,
            ),
        ))
        b_unavail = build_flight_recorder_bundle(
            db=db, evidence=evidence, run_id="run-zero-ok", signing_key=kp
        )
        pred_unavail = json.loads(base64.b64decode(b_unavail["payload"]))["predicate"]
        assert pred_unavail["verdict"] == "unavailable"

        tasks.create_run(
            Run(
                run_id="run-retry-pass",
                workspace_root="/ws",
                spec_digest="3" * 64,
                stage="07-code",
                state=TaskState.RUNNING,
            )
        )
        tasks.create_tasks((
            Task(
                task_id="t-retry",
                run_id="run-retry-pass",
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Retry then succeed",
            ),
        ))
        _commit_task_attempt(
            tasks, "run-retry-pass", "t-retry", "builder-1", "att-r1",
            ValidationVerdict.FAIL, "lint_err",
        )
        _commit_task_attempt(
            tasks, "run-retry-pass", "t-retry", "builder-1", "att-r2", ValidationVerdict.PASS
        )
        tasks.update_run_state("run-retry-pass", TaskState.SUCCEEDED)

        b1 = build_flight_recorder_bundle(
            db=db, evidence=evidence, run_id="run-retry-pass", signing_key=kp
        )
        b2 = build_flight_recorder_bundle(
            db=db, evidence=evidence, run_id="run-retry-pass", signing_key=kp
        )
        assert b1["statementDigest"] == b2["statementDigest"]
        assert b1["payload"] == b2["payload"]
        pred_retry = json.loads(base64.b64decode(b1["payload"]))["predicate"]
        assert pred_retry["verdict"] == "pass"
        assert pred_retry["outbox"]["chain_version"] == OUTBOX_CHAIN_VERSION
        head = OutboxStore(db).verify_chain("run-retry-pass").head_hash
        assert pred_retry["outbox"]["chain_sha256"] == head

        explicit_dt = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
        b3 = build_flight_recorder_bundle(
            db=db,
            evidence=evidence,
            run_id="run-retry-pass",
            signing_key=kp,
            generated_at=explicit_dt,
        )
        assert b3["statementDigest"] != b1["statementDigest"]
        pred_b3 = json.loads(base64.b64decode(b3["payload"]))["predicate"]
        assert pred_b3["generated_at"].startswith("2026-01-02T03:04:05")


def _seed_full_replayable_run(
    tmp_path: Path,
    *,
    tamper_policy_decision: bool = False,
    legacy_tool_record: bool = False,
    inbox_self_approver: str | None = None,
    skip_g3: bool = False,
) -> tuple[Path, Path, Path, str, str, str]:
    state_dir = tmp_path / "state"
    db_path, evidence_dir = state_dir / "kernel.sqlite3", state_dir / "evidence"
    ws_dir = tmp_path / "workspace"
    ws_dir.mkdir(parents=True, exist_ok=True)
    (ws_dir / "app.py").write_text("VALUE = 42\n", encoding="utf-8")
    run_id, diff_sha = "run-replay-6p", "d" * 64

    with KernelDatabase(db_path) as db, CheckpointGraph(state_dir) as graph:
        tasks, outbox = TaskStore(db), OutboxStore(db)
        approvals, evidence = ApprovalStore(db), EvidenceStore(evidence_dir, db=db)

        tasks.create_run(
            Run(
                run_id=run_id,
                workspace_root=str(ws_dir),
                spec_digest="e" * 64,
                stage="09-deployment",
                autonomy_level=AutonomyLevel.AUTO_PILOT,
                isolation_tier=IsolationTier.TIER_0_WORKTREE,
                state=TaskState.RUNNING,
            )
        )
        tasks.create_tasks((
            Task(
                task_id="t-code", run_id=run_id, stage="07-code",
                role=AgentRole.BUILDER, title="Code",
            ),
            Task(
                task_id="t-test", run_id=run_id, stage="08-testing",
                role=AgentRole.VALIDATOR, title="Test", depends_on=("t-code",),
            ),
            Task(
                task_id="t-deploy", run_id=run_id, stage="09-deployment",
                role=AgentRole.ADJUDICATOR, title="Deploy", depends_on=("t-test",),
            ),
        ))
        _commit_task_attempt(tasks, run_id, "t-code", "builder-agent", "att-code")
        cp = graph.record_checkpoint(
            run_id, outbox.latest_seq(run_id), ws_dir, label="stage:07-code"
        )
        outbox.append(
            OutboxEventInput(
                run_id=run_id,
                task_id="t-code",
                event_type="checkpoint.recorded",
                actor="orchestrator",
                payload={
                    "checkpoint_id": cp.checkpoint_id,
                    "step_seq": cp.step_seq,
                    "tree_digest": cp.tree_digest,
                    "file_count": cp.file_count,
                    "strategy": cp.strategy,
                    "stage": "07-code",
                    "label": cp.label,
                },
            )
        )
        first_ev_id, write_dig = _seed_tool_call_evidence(
            evidence,
            run_id,
            ws_dir,
            tamper_policy_decision=tamper_policy_decision,
            legacy_tool_record=legacy_tool_record,
        )
        _commit_task_attempt(tasks, run_id, "t-test", "validator-agent", "att-test")

        approvals.register_principal(PrincipalCreate("alice", "Alice", ("reviewer",), "alice-pw!"))
        approvals.register_principal(PrincipalCreate("bob", "Bob", ("releaser",), "bob-pw!"))
        g1 = GatePolicy(gate_id="G1_WRITE", stage="07-code", required_roles=("reviewer",))
        approvals.record_approval(
            ApprovalRequest(
                run_id=run_id, policy=g1, principal_id="alice", secret="alice-pw!",
                role="reviewer", artifact_digest=write_dig, verdict=ValidationVerdict.PASS,
            )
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
                run_id=run_id, policy=g2, principal_id="alice", secret="alice-pw!",
                role="reviewer", artifact_digest=diff_sha, verdict=ValidationVerdict.PASS,
            )
        )
        if not skip_g3:
            approvals.record_approval(
                ApprovalRequest(
                    run_id=run_id, policy=g3, principal_id="bob", secret="bob-pw!",
                    role="releaser", artifact_digest=diff_sha, verdict=ValidationVerdict.PASS,
                )
            )
        if inbox_self_approver is not None:
            InboxStore(db, outbox=outbox).send(
                InboxMessage(
                    message_id="msg-harness-sub",
                    run_id=run_id,
                    sender=inbox_self_approver,
                    recipient="orchestrator",
                    direction="agent_to_manager",
                    kind="status",
                    body="Submitted harness patch",
                    payload={"kind": "harness_submission", "submitted_by": inbox_self_approver},
                )
            )
        _commit_task_attempt(tasks, run_id, "t-deploy", "releaser-agent", "att-deploy")
        tasks.update_run_state(run_id, TaskState.SUCCEEDED)
    return state_dir, db_path, evidence_dir, run_id, cp.checkpoint_id, first_ev_id


def test_six_pillar_replay_verify_and_cli_operator_key_default(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify full 6-pillar offline replay pass + default persisted operator key in CLI."""
    op_key_path = tmp_path / "op_keys" / "operator.json"
    monkeypatch.setenv("RDK_OPERATOR_KEY_PATH", str(op_key_path))
    state_dir, db_path, evidence_dir, run_id, cp_id, _ = _seed_full_replayable_run(tmp_path)
    out_bundle = tmp_path / "bundle.attest.json"

    rc_exp = cli_main([
        "attest", "export",
        "--run-id", run_id,
        "--db", str(db_path),
        "--evidence-dir", str(evidence_dir),
        "--out", str(out_bundle),
    ])
    assert rc_exp == 0
    assert op_key_path.exists()
    capsys.readouterr()

    bundle = json.loads(out_bundle.read_text(encoding="utf-8"))
    stmt = json.loads(base64.b64decode(bundle["payload"]))
    assert any(s["name"] == f"raildeck:checkpoint/{cp_id}" for s in stmt["subject"])
    assert len(stmt["predicate"]["checkpoints"]) == 1

    rc_rv = cli_main([
        "attest", "replay-verify", str(out_bundle),
        "--db", str(db_path),
        "--evidence-dir", str(evidence_dir),
        "--state-dir", str(state_dir),
        "--json",
    ])
    assert rc_rv == 0
    rv_data = json.loads(capsys.readouterr().out)
    assert rv_data["ok"] is True
    assert all(rv_data["checks"].values())
    assert rv_data["tool_calls_replayed"] == 2
    assert rv_data["evidence_blobs_verified"] == 2
    assert rv_data["checkpoints_verified"] == 1
    assert rv_data["outbox_events_verified"] >= 5

    monkeypatch.setenv("RDK_OPERATOR_KEY_PATH", str(tmp_path / "nonexistent" / "operator.json"))
    rc_missing = cli_main([
        "attest", "replay-verify", str(out_bundle),
        "--db", str(db_path),
        "--evidence-dir", str(evidence_dir),
        "--json",
    ])
    assert rc_missing == 1
    missing_data = json.loads(capsys.readouterr().out)
    assert missing_data["ok"] is False
    assert missing_data["checks"]["dsse_signature"] is False


def _export_and_replay(
    state_dir: Path, db_path: Path, ev_dir: Path, run_id: str, kp: Ed25519KeyPair
) -> Any:
    with KernelDatabase(db_path) as db:
        bundle = build_flight_recorder_bundle(
            db=db, evidence=EvidenceStore(ev_dir, db=db), run_id=run_id, signing_key=kp
        )
    return replay_verify_bundle(
        bundle,
        db_path=db_path,
        evidence_dir=ev_dir,
        state_dir=state_dir,
        public_key_hex=kp.public_key_hex,
    )


def test_six_pillar_replay_verify_detects_all_tamper_modes(tmp_path: Path) -> None:
    """Verify each replay pillar fails closed on outbox, evidence, CoW, policy, and SoD tamper."""
    kp = Ed25519KeyPair.generate()

    # 1. Policy replay divergence (recorded DENY vs replayed ALLOW) -> Pillar 5 fails!
    s1, db1, ev1, rid1, _, _ = _seed_full_replayable_run(
        tmp_path / "c1", tamper_policy_decision=True
    )
    r1 = _export_and_replay(s1, db1, ev1, rid1, kp)
    assert r1.ok is False and r1.checks["policy_replay"] is False

    # 2. Legacy tool_call.v1 missing replay fields -> Pillar 5 fails closed!
    s2, db2, ev2, rid2, _, _ = _seed_full_replayable_run(tmp_path / "c2", legacy_tool_record=True)
    r2 = _export_and_replay(s2, db2, ev2, rid2, kp)
    assert r2.ok is False and r2.checks["policy_replay"] is False

    # 3. Inbox harness_submission builder self-approval -> Pillar 6 fails!
    s3, db3, ev3, rid3, _, _ = _seed_full_replayable_run(
        tmp_path / "c3", inbox_self_approver="alice"
    )
    r3 = _export_and_replay(s3, db3, ev3, rid3, kp)
    assert r3.ok is False and r3.checks["dag_verdict_sod"] is False

    # 4. 09-deployment SUCCEEDED without G3 -> Pillar 6 fails!
    s4, db4, ev4, rid4, _, _ = _seed_full_replayable_run(tmp_path / "c4", skip_g3=True)
    r4 = _export_and_replay(s4, db4, ev4, rid4, kp)
    assert r4.ok is False and r4.checks["dag_verdict_sod"] is False

    # 5. CoW chmod tamper, 0400 evidence tamper, & outbox v2 chain tamper -> Pillars 2, 3, 4 fail!
    s5, db5, ev5, rid5, cp5, ev_id5 = _seed_full_replayable_run(tmp_path / "c5")
    with KernelDatabase(db5) as db:
        ev_store5 = EvidenceStore(ev5, db=db)
        b5 = build_flight_recorder_bundle(db=db, evidence=ev_store5, run_id=rid5, signing_key=kp)
        blob_path = ev_store5.blob_path(ev_id5)

    conn = sqlite3.connect(str(db5))
    try:
        conn.execute("DROP TRIGGER IF EXISTS trg_outbox_no_update")
        conn.execute("UPDATE outbox SET chain_sha256 = ? WHERE run_id = ?", ("f" * 64, rid5))
        conn.commit()
    finally:
        conn.close()

    with (
        KernelDatabase(db5) as db,
        pytest.raises(RuntimeError, match="Outbox hash chain verification failed"),
    ):
        build_flight_recorder_bundle(
            db=db, evidence=EvidenceStore(ev5, db=db), run_id=rid5, signing_key=kp
        )

    from raildeck.kernel.os_compat import set_writable_for_replace

    if os.name == "posix":
        with CheckpointGraph(s5) as g:
            os.chmod(Path(g.get_checkpoint(cp5).snapshot_path) / "app.py", 0o644)
    set_writable_for_replace(blob_path)
    blob_path.write_bytes(b"tampered-evidence-bytes")

    r5 = replay_verify_bundle(
        b5, db_path=db5, evidence_dir=ev5, state_dir=s5, public_key_hex=kp.public_key_hex
    )
    assert r5.ok is False
    assert r5.checks["outbox_chain"] is False
    assert r5.checks["evidence_integrity"] is False
    if os.name == "posix":
        assert r5.checks["checkpoints"] is False
