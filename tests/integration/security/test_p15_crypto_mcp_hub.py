"""Phase 15 W2 adversarial security tests: Ed25519/DSSE, MCP, `rdk principal`, SoD, and Hub."""

from __future__ import annotations

import asyncio
import copy
import json
import os
import socket
import subprocess
import sys
import time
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
    ToolAction,
    ToolEffect,
    ValidationVerdict,
)
from raildeck.governance.crystallizer import compile_guardrail_from_rejection
from raildeck.kernel.approvals import (
    ApprovalInvalidError,
    ApprovalRequest,
    ApprovalStore,
    PrincipalCreate,
    SeparationOfDutiesError,
)
from raildeck.kernel.attestation import (
    MAX_DSSE_SIGNATURES,
    build_flight_recorder_bundle,
    render_pr_badge,
    verify_flight_recorder_bundle,
)
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.ed25519 import Ed25519KeyPair, verify_signature
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.okf_fts5 import CrystallizedRuleStore
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore
from raildeck.kernel.tasks import LeaseFence, TaskStore, ValidationOutcomeInput
from raildeck.surfaces.cli import main as cli_main
from raildeck.surfaces.hub.auth import (
    APPROVE_TOKEN_HEADER,
    CSRF_TOKEN_HEADER,
    is_loopback_origin,
)
from raildeck.surfaces.hub.routes import HttpRequest
from raildeck.surfaces.hub.server import HubServer
from raildeck.surfaces.mcp.server import RaildeckMcpServer, StreamableHttpApp, start_http_server


def _rpc(method: str, params: dict[str, Any] | None = None, req_id: int = 1) -> dict[str, Any]:
    out: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        out["params"] = params
    return out


def _seed_signed_run(
    root: Path,
) -> tuple[Path, Path, str, Ed25519KeyPair, dict[str, Any]]:
    db_path = root / ".raildeck" / "kernel.sqlite3"
    ev_dir = root / ".raildeck" / "evidence"
    kp = Ed25519KeyPair.generate()
    with KernelDatabase(db_path) as db:
        tasks = TaskStore(db)
        ev = EvidenceStore(ev_dir, db=db)
        tasks.create_run(
            Run(
                run_id="run-sec-1",
                workspace_root=str(root),
                spec_digest="a" * 64,
                stage="09-deployment",
                isolation_tier=IsolationTier.TIER_1_LOCAL_MICROVM,
                state=TaskState.SUCCEEDED,
            )
        )
        ev.put_bytes(b'{"tests":"pass"}', run_id="run-sec-1")
        bundle = build_flight_recorder_bundle(
            db=db,
            evidence=ev,
            run_id="run-sec-1",
            signing_key=kp,
            base_commit="deadbeef",
            diff_sha256="b" * 64,
        )
    return db_path, ev_dir, "run-sec-1", kp, bundle


# ---------------------------------------------------------------------------
# 1. P0-SEC-05: Ed25519 Small-Order Points, DSSE Trust & `rdk attest` CLI
# ---------------------------------------------------------------------------


def test_ed25519_rejects_small_order_identity_and_torsion_points() -> None:
    msg = b"raildeck-security-payload"
    # Canonical Ed25519 small-order torsion points (orders 1, 2, 4, 8).
    small_order_hexes = (
        "01" + "00" * 31,  # order 1 (neutral / identity)
        "ec" + "ff" * 30 + "7f",  # order 2
        "00" * 32,  # order 4
        "00" * 31 + "80",  # order 4
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",  # order 8
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",  # order 8
    )
    zero_s = b"\x00" * 32
    kp = Ed25519KeyPair.generate()
    valid_sig = kp.sign(msg)
    assert verify_signature(kp.public_key_hex, msg, valid_sig) is True

    for pt_hex in small_order_hexes:
        pt_bytes = bytes.fromhex(pt_hex)
        # Forgery attempt: A = small-order, R = small-order, s = 0 (passes naive sB == R + kA!).
        assert verify_signature(pt_hex, msg, pt_bytes + zero_s) is False
        # Small-order public key with valid signature R/s.
        assert verify_signature(pt_hex, msg, valid_sig) is False
        # Valid public key with small-order R.
        assert verify_signature(kp.public_key_hex, msg, pt_bytes + valid_sig[32:]) is False


def test_dsse_rejects_untrusted_embedded_key_oversized_sigs_and_fake_badge(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _, _, run_id, kp, bundle = _seed_signed_run(tmp_path)
    attacker_kp = Ed25519KeyPair.generate()

    # Default verification MUST reject untrusted embedded publicKeyHex.
    no_key = verify_flight_recorder_bundle(bundle)
    assert no_key.ok is False
    assert any("untrusted_embedded_key" in err for err in no_key.errors)

    # Pinned trusted key succeeds; attacker key fails.
    assert verify_flight_recorder_bundle(bundle, public_key_hex=kp.public_key_hex).ok is True
    assert (
        verify_flight_recorder_bundle(bundle, public_key_hex=attacker_kp.public_key_hex).ok is False
    )
    # Explicit opt-in for self-signed inspection works.
    assert verify_flight_recorder_bundle(bundle, allow_untrusted_embedded_key=True).ok is True

    # Oversized signatures list (> 16) rejected immediately against pure-Python CPU DoS.
    dos_bundle = copy.deepcopy(bundle)
    dos_bundle["signatures"] = [bundle["signatures"][0]] * (MAX_DSSE_SIGNATURES + 1)
    dos_res = verify_flight_recorder_bundle(dos_bundle, public_key_hex=kp.public_key_hex)
    assert dos_res.ok is False
    assert any("max signatures" in err.lower() for err in dos_res.errors)

    # PR badge without trusted key MUST render UNVERIFIED (self-signed), NEVER fake VERIFIED.
    untrusted_badge = render_pr_badge(bundle)
    assert "UNVERIFIED (self-signed)" in untrusted_badge
    assert "VERIFIED (Ed25519 DSSE)" not in untrusted_badge

    trusted_badge = render_pr_badge(bundle, public_key_hex=kp.public_key_hex)
    assert "VERIFIED (Ed25519 DSSE)" in trusted_badge

    # CLI `rdk attest export` defaults --db/--evidence-dir to ./.raildeck/...
    monkeypatch.chdir(tmp_path)
    key_file = tmp_path / "trusted.key.json"
    out_bundle = tmp_path / "exported.attest.json"
    rc_exp = cli_main(
        ["attest", "export", "--run-id", run_id, "--key", str(key_file), "--out", str(out_bundle)]
    )
    assert rc_exp == 0
    capsys.readouterr()

    # CLI `rdk attest verify` without --pubkey / --pubkey-file / --allow-self-signed fails closed.
    rc_no_key = cli_main(["attest", "verify", str(out_bundle), "--json"])
    assert rc_no_key == 1
    out_no_key = json.loads(capsys.readouterr().out)
    assert out_no_key["ok"] is False
    assert any("untrusted_embedded_key" in err for err in out_no_key["errors"])

    # CLI `rdk attest verify` with --pubkey-file (JSON) and --pubkey (hex) succeeds.
    assert cli_main(["attest", "verify", str(out_bundle), "--pubkey-file", str(key_file)]) == 0
    capsys.readouterr()
    pub_hex = json.loads(key_file.read_text(encoding="utf-8"))["public_key_hex"]
    assert cli_main(["attest", "verify", str(out_bundle), "--pubkey", pub_hex]) == 0
    capsys.readouterr()
    # Explicit --allow-self-signed succeeds with clear self-signed marker.
    assert cli_main(["attest", "verify", str(out_bundle), "--allow-self-signed"]) == 0
    assert "self-signed" in capsys.readouterr().out.lower()


# ---------------------------------------------------------------------------
# 2. P0-SEC-04 & P0-SEC-07: MCP #483 Rubric, Spoofing, Breaker, Cedar & HTTP Auth
# ---------------------------------------------------------------------------


def test_mcp_rubric_isolation_inbox_spoof_breaker_and_cedar(tmp_path: Path) -> None:
    server = RaildeckMcpServer(tmp_path, profile="full")
    try:
        tr = server.new_transport()

        # 1. #483 rubric isolation: builder session spoofing role="validator" CANNOT get rubric.
        spoof_resp, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {
                    "name": "get_stage_playbook",
                    "arguments": {"stage_id": "07-code", "role": "validator"},
                },
                req_id=1,
            )
        )
        assert spoof_resp is not None
        spoof_data = spoof_resp["result"]["structuredContent"]["structured_content"]
        assert spoof_data["role"] == "builder"
        assert spoof_data["rubric_included"] is False
        assert "rubric" not in spoof_data

        # Server-pinned validator session receives the rubric.
        val_srv = RaildeckMcpServer(tmp_path, profile="full", session_role="validator")
        try:
            v_tr = val_srv.new_transport()
            v_resp, _ = v_tr.handle_message(
                _rpc(
                    "tools/call",
                    {"name": "get_stage_playbook", "arguments": {"stage_id": "07-code"}},
                    req_id=2,
                )
            )
            assert v_resp is not None
            v_data = v_resp["result"]["structuredContent"]["structured_content"]
            assert v_data["rubric_included"] is True
            assert "rubric" in v_data
        finally:
            val_srv.close()

        # Seed a run + task for inbox & breaker tests.
        server.runtime.ensure()
        tasks: TaskStore = server.runtime._tasks
        tasks.create_run(
            Run(
                run_id="run-mcp-1",
                workspace_root=str(tmp_path),
                spec_digest="c" * 64,
                autonomy_level=AutonomyLevel.AUTO_PILOT,
            )
        )
        tasks.create_task(
            Task(
                task_id="t-1",
                run_id="run-mcp-1",
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Code",
            )
        )

        # 2. inbox_send rejects manager_to_agent AND reserved senders.
        for bad_args in (
            {
                "run_id": "run-mcp-1",
                "sender": "builder-1",
                "recipient": "t-1",
                "direction": "manager_to_agent",
                "kind": "whisper",
                "body": "forged command",
            },
            *[
                {
                    "run_id": "run-mcp-1",
                    "sender": reserved,
                    "recipient": "manager",
                    "direction": "agent_to_manager",
                    "kind": "question",
                    "body": "spoofed sender",
                }
                for reserved in (
                    "manager",
                    "Human",
                    "approver",
                    "kernel",
                    "system",
                    "manager:alice",
                )
            ],
        ):
            bad_resp, _ = tr.handle_message(
                _rpc("tools/call", {"name": "inbox_send", "arguments": bad_args}, req_id=3)
            )
            assert bad_resp is not None and "error" in bad_resp
            assert bad_resp["error"]["data"]["permission_denied"] is True

        # Legitimate agent_to_manager from builder-1 succeeds.
        ok_resp, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {
                    "name": "inbox_send",
                    "arguments": {
                        "run_id": "run-mcp-1",
                        "sender": "builder-1",
                        "recipient": "manager",
                        "direction": "agent_to_manager",
                        "kind": "question",
                        "body": "Need API decision",
                    },
                },
                req_id=4,
            )
        )
        assert ok_resp is not None and ok_resp["result"]["isError"] is False

        # 3. breaker_status queries real kernel failure/breaker state (not hardcoded False).
        clean_brk, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {"name": "breaker_status", "arguments": {"run_id": "run-mcp-1"}},
                req_id=5,
            )
        )
        assert clean_brk is not None
        assert clean_brk["result"]["structuredContent"]["structured_content"]["tripped"] is False

        OutboxStore(server.runtime._db).append(
            OutboxEventInput(
                run_id="run-mcp-1",
                task_id="t-1",
                event_type="breaker.tripped",
                actor="worker",
                payload={"failure_signature": "sig-loop"},
            )
        )
        tripped_brk, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {"name": "breaker_status", "arguments": {"run_id": "run-mcp-1"}},
                req_id=6,
            )
        )
        assert tripped_brk is not None
        brk_data = tripped_brk["result"]["structuredContent"]["structured_content"]
        assert brk_data["tripped"] is True
        assert brk_data["breaker_events"] == 1

        # 4. Compiled Cedar rule in .raildeck/okf.sqlite3 is enforced in MCP runtime!
        okf_path = tmp_path / ".raildeck" / "okf.sqlite3"
        rule = compile_guardrail_from_rejection(
            title="Block deploy writes",
            reason="Manager banned editing deploy scripts",
            action=ToolAction(
                tool_name="write", effect=ToolEffect.WRITE, target_paths=("deploy/*",)
            ),
            approved_by="alice",
            source_run_id="run-mcp-1",
            source_evidence_id="ev_" + "d" * 64,
        )
        with CrystallizedRuleStore(okf_path) as rstore:
            rstore.save(rule)

        cedar_resp, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {
                    "name": "propose_action",
                    "arguments": {
                        "tool_name": "write",
                        "effect": "write",
                        "target_paths": ["deploy/prod.sh"],
                    },
                },
                req_id=7,
            )
        )
        assert cedar_resp is not None
        dec = cedar_resp["result"]["structuredContent"]["structured_content"]
        assert dec["outcome"] == "deny"
        assert dec["rule_id"] == f"CRYSTALLIZED:{rule.rule_id}"
    finally:
        server.close()


async def test_mcp_streamable_http_requires_bearer_and_exact_origin_port(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server = RaildeckMcpServer(tmp_path, profile="hot-cold")
    try:
        app = StreamableHttpApp(server)
        assert len(app.auth_token) >= 32
        ping = json.dumps(_rpc("ping", req_id=1)).encode("utf-8")

        # Missing or wrong Bearer token -> 401 Unauthorized.
        r_no_auth = app.handle_request("POST", "/mcp", {"Host": "127.0.0.1:8765"}, ping)
        assert r_no_auth.status_code == 401
        assert r_no_auth.headers.get("WWW-Authenticate") == "Bearer"

        r_wrong = app.handle_request(
            "POST",
            "/mcp",
            {"Host": "127.0.0.1:8765", "Authorization": "Bearer wrong-token"},
            ping,
        )
        assert r_wrong.status_code == 401

        # Cross-port loopback Origin -> 403 Forbidden even with valid Bearer!
        r_cross_port = app.handle_request(
            "POST",
            "/mcp",
            {
                "Host": "127.0.0.1:8765",
                "Origin": "http://127.0.0.1:3000",
                "Authorization": f"Bearer {app.auth_token}",
            },
            ping,
        )
        assert r_cross_port.status_code == 403

        # Mismatched loopback hostname -> 403 Forbidden.
        r_diff_host = app.handle_request(
            "POST",
            "/mcp",
            {
                "Host": "127.0.0.1:8765",
                "Origin": "http://localhost:8765",
                "Authorization": f"Bearer {app.auth_token}",
            },
            ping,
        )
        assert r_diff_host.status_code == 403

        # Exact matching Host+port Origin + valid Bearer -> 200 OK.
        r_ok = app.handle_request(
            "POST",
            "/mcp",
            {
                "Host": "127.0.0.1:8765",
                "Origin": "http://127.0.0.1:8765",
                "Authorization": f"Bearer {app.auth_token}",
            },
            ping,
        )
        assert r_ok.status_code == 200
    finally:
        server.close()

    # RDK_MCP_HTTP_TOKEN env var is honored by start_http_server.
    monkeypatch.setenv("RDK_MCP_HTTP_TOKEN", "env-pinned-secret-token-123456")
    async with await start_http_server(tmp_path, host="127.0.0.1", port=0) as running:
        assert running.auth_token == "env-pinned-secret-token-123456"


# ---------------------------------------------------------------------------
# 3. `rdk principal` CLI, Server-Side SoD, Hub CSRF, Slowloris & Outbox Pump
# ---------------------------------------------------------------------------


def test_rdk_principal_cli_lifecycle_never_leaks_secrets_and_fast_cold_start(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_path = tmp_path / ".raildeck" / "kernel.sqlite3"
    secret_val = "SuperSecretPrincipalPassphrase!987"
    monkeypatch.setenv("RDK_TEST_PRINCIPAL_SECRET", secret_val)

    rc_add = cli_main(
        [
            "principal",
            "add",
            "alice",
            "--display-name",
            "Alice Reviewer",
            "--roles",
            "reviewer,release_manager",
            "--secret-env",
            "RDK_TEST_PRINCIPAL_SECRET",
            "--db",
            str(db_path),
            "--json",
        ]
    )
    assert rc_add == 0
    add_raw = capsys.readouterr().out
    assert secret_val not in add_raw
    assert "secret_hash" not in add_raw and "secret_salt" not in add_raw
    add_json = json.loads(add_raw)
    assert add_json["principal_id"] == "alice"
    assert add_json["roles"] == ["reviewer", "release_manager"]
    assert add_json["active"] is True

    rc_list = cli_main(["principal", "list", "--db", str(db_path), "--json"])
    assert rc_list == 0
    list_raw = capsys.readouterr().out
    assert secret_val not in list_raw
    assert "secret_hash" not in list_raw and "secret_salt" not in list_raw
    assert json.loads(list_raw)["count"] == 1

    with KernelDatabase(db_path) as db:
        assert ApprovalStore(db).authenticate("alice", secret_val) is not None

    rc_deact = cli_main(["principal", "deactivate", "alice", "--db", str(db_path), "--json"])
    assert rc_deact == 0
    deact_json = json.loads(capsys.readouterr().out)
    assert deact_json["active"] is False

    with KernelDatabase(db_path) as db:
        assert ApprovalStore(db).authenticate("alice", secret_val) is None

    # Cold-start check: `rdk principal --help` < 150ms (using generous CI budget check).
    t0 = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, "-m", "raildeck.surfaces.cli.app", "principal", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert proc.returncode == 0
    assert "deactivate" in proc.stdout
    assert elapsed_ms < 1000.0


def test_server_side_sod_bidirectional_gates_reject_allowed_and_min_verdict(tmp_path: Path) -> None:
    db_path = tmp_path / ".raildeck" / "kernel.sqlite3"
    with KernelDatabase(db_path) as db:
        tasks = TaskStore(db)
        store = ApprovalStore(db)
        tasks.create_run(
            Run(run_id="run-sod-1", workspace_root=str(tmp_path), spec_digest="e" * 64)
        )
        t = tasks.create_task(
            Task(
                task_id="t-build",
                run_id="run-sod-1",
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Build",
                max_content_attempts=5,
            )
        )
        # Carol leases & completes t-build -> lease_owner is cleared to NULL on completion!
        leased = tasks.lease_task(t.task_id, "carol")
        fence = LeaseFence(owner="carol", fencing_epoch=leased.fencing_epoch)
        tasks.transition_task(t.task_id, TaskState.RUNNING, fence=fence)
        tasks.transition_task(t.task_id, TaskState.VALIDATING, fence=fence)
        tasks.finish_validation_and_schedule_retry(
            ValidationOutcomeInput(
                attempt=Attempt(
                    attempt_id="att-1",
                    task_id=t.task_id,
                    run_id="run-sod-1",
                    fencing_epoch=leased.fencing_epoch,
                    verdict=ValidationVerdict.FAIL,
                ),
                lease_owner="carol",
                actor="validator",
            )
        )
        assert tasks.get_task(t.task_id).lease_owner is None

        store.register_principal(
            PrincipalCreate("carol", "Carol Builder", ("reviewer",), "carol-sec")
        )
        store.register_principal(
            PrincipalCreate("alice", "Alice", ("reviewer", "releaser"), "alice-sec")
        )
        store.register_principal(PrincipalCreate("bob", "Bob", ("reviewer", "releaser"), "bob-sec"))

        g2 = GatePolicy(gate_id="G2_REVIEW", stage="review", required_roles=("reviewer",))
        g3 = GatePolicy(
            gate_id="G3_RELEASE",
            stage="release",
            required_roles=("releaser",),
            distinct_from_gates=("G2_REVIEW",),
        )

        # 1. Server-derived FAIL verdict blocks approval even when request.verdict is None!
        with pytest.raises(ApprovalInvalidError, match="fails gate minimum"):
            store.record_approval(
                ApprovalRequest("run-sod-1", g2, "alice", "alice-sec", "reviewer", "sha256:d1")
            )

        # Record a passing retry attempt so verdict becomes PASS.
        leased2 = tasks.lease_task(t.task_id, "carol")
        fence2 = LeaseFence(owner="carol", fencing_epoch=leased2.fencing_epoch)
        tasks.transition_task(t.task_id, TaskState.RUNNING, fence=fence2)
        tasks.transition_task(t.task_id, TaskState.VALIDATING, fence=fence2)
        tasks.finish_validation_and_schedule_retry(
            ValidationOutcomeInput(
                attempt=Attempt(
                    attempt_id="att-2",
                    task_id=t.task_id,
                    run_id="run-sod-1",
                    fencing_epoch=leased2.fencing_epoch,
                    verdict=ValidationVerdict.PASS,
                ),
                lease_owner="carol",
                actor="validator",
            )
        )

        # 2. Builder Carol CANNOT self-approve even when builder_principal_id=None (or spoofed)!
        with pytest.raises(SeparationOfDutiesError, match="cannot self-approve"):
            store.record_approval(
                ApprovalRequest(
                    "run-sod-1",
                    g2,
                    "carol",
                    "carol-sec",
                    "reviewer",
                    "sha256:d1",
                    builder_principal_id=None,
                )
            )

        # 3. Alice approves G2_REVIEW -> Alice CANNOT approve G3_RELEASE, but CAN REJECT G3_RELEASE!
        store.record_approval(
            ApprovalRequest("run-sod-1", g2, "alice", "alice-sec", "reviewer", "sha256:d1")
        )
        with pytest.raises(SeparationOfDutiesError):
            store.record_approval(
                ApprovalRequest("run-sod-1", g3, "alice", "alice-sec", "releaser", "sha256:d1")
            )
        rej = store.record_approval(
            ApprovalRequest(
                "run-sod-1",
                g3,
                "alice",
                "alice-sec",
                "releaser",
                "sha256:d1",
                decision="rejected",
                reason="Missing rollback plan",
            )
        )
        assert rej.decision == "rejected"

        # 4. Bidirectional SoD: Bob approves G3 on a fresh run FIRST -> Bob CANNOT then approve G2!
        tasks.create_run(
            Run(run_id="run-sod-rev", workspace_root=str(tmp_path), spec_digest="f" * 64)
        )
        store.record_approval(
            ApprovalRequest(
                "run-sod-rev",
                g3,
                "bob",
                "bob-sec",
                "releaser",
                "sha256:d2",
                verdict=ValidationVerdict.PASS,
            )
        )
        with pytest.raises(SeparationOfDutiesError):
            store.record_approval(
                ApprovalRequest(
                    "run-sod-rev",
                    g2,
                    "bob",
                    "bob-sec",
                    "reviewer",
                    "sha256:d2",
                    verdict=ValidationVerdict.PASS,
                )
            )

        # 5. require_verdict=True fails closed when no verdict was recorded.
        with pytest.raises(ApprovalInvalidError, match="none was recorded"):
            store.record_approval(
                ApprovalRequest(
                    "run-sod-rev",
                    g2,
                    "alice",
                    "alice-sec",
                    "reviewer",
                    "sha256:d2",
                    require_verdict=True,
                )
            )


async def test_hub_csrf_exact_origin_and_server_side_sod(tmp_path: Path) -> None:
    # Exact-port Origin checks.
    assert (
        is_loopback_origin("http://127.0.0.1:8770", expected_host_header="127.0.0.1:8770") is True
    )
    assert (
        is_loopback_origin("http://127.0.0.1:3000", expected_host_header="127.0.0.1:8770") is False
    )
    assert (
        is_loopback_origin("http://localhost:8770", expected_host_header="127.0.0.1:8770") is False
    )

    hub = HubServer(tmp_path)
    try:
        tasks = hub.stores.tasks
        tasks.create_run(
            Run(run_id="run-hub-sec", workspace_root=str(tmp_path), spec_digest="1" * 64)
        )
        t = tasks.create_task(
            Task(
                task_id="t-hub",
                run_id="run-hub-sec",
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Work",
                max_content_attempts=5,
            )
        )
        leased = tasks.lease_task(t.task_id, "carol")
        fence = LeaseFence(owner="carol", fencing_epoch=leased.fencing_epoch)
        tasks.transition_task(t.task_id, TaskState.RUNNING, fence=fence)
        tasks.transition_task(t.task_id, TaskState.VALIDATING, fence=fence)
        tasks.finish_validation_and_schedule_retry(
            ValidationOutcomeInput(
                attempt=Attempt(
                    attempt_id="att-h1",
                    task_id=t.task_id,
                    run_id="run-hub-sec",
                    fencing_epoch=leased.fencing_epoch,
                    verdict=ValidationVerdict.FAIL,
                ),
                lease_owner="carol",
                actor="validator",
            )
        )
        hub.stores.approvals.register_principal(
            PrincipalCreate("carol", "Carol", ("reviewer",), "carol-pw")
        )
        hub.stores.approvals.register_principal(
            PrincipalCreate("alice", "Alice", ("reviewer",), "alice-pw")
        )

        code = hub.issue_launch_code()
        login = await hub.handle_http_request(
            HttpRequest("GET", "/auth/launch", {"host": "127.0.0.1:8770"}, query={"code": [code]})
        )
        assert login.status_code == 302
        cookie = login.headers["Set-Cookie"].split(";", maxsplit=1)[0]
        session = hub.auth.verify_request_session({"cookie": cookie})
        assert session is not None

        # Cross-port Origin rejected with 403!
        cross_port = await hub.handle_http_request(
            HttpRequest(
                "GET",
                "/api/projection",
                {"host": "127.0.0.1:8770", "origin": "http://127.0.0.1:3000", "cookie": cookie},
            )
        )
        assert cross_port.status_code == 403

        # Browser-context POST without X-Raildeck-CSRF or wrong CSRF rejected with 403!
        body_unlock = json.dumps({"principal_id": "alice", "secret": "alice-pw"}).encode("utf-8")
        no_csrf = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/approver-session",
                {"host": "127.0.0.1:8770", "origin": "http://127.0.0.1:8770", "cookie": cookie},
                body=body_unlock,
            )
        )
        assert no_csrf.status_code == 403

        bad_csrf = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/approver-session",
                {
                    "host": "127.0.0.1:8770",
                    "cookie": cookie,
                    CSRF_TOKEN_HEADER: "forged-csrf-token",
                },
                body=body_unlock,
            )
        )
        assert bad_csrf.status_code == 403

        # Valid X-Raildeck-CSRF succeeds!
        csrf_hdrs = {
            "host": "127.0.0.1:8770",
            "origin": "http://127.0.0.1:8770",
            "cookie": cookie,
            CSRF_TOKEN_HEADER: session.csrf_token,
        }
        ok_unlock = await hub.handle_http_request(
            HttpRequest("POST", "/api/approver-session", csrf_hdrs, body=body_unlock)
        )
        assert ok_unlock.status_code == 200
        alice_tok = json.loads(ok_unlock.body)["token"]

        # Hub server-side verdict check rejects approving FAIL-verdict run (403)!
        decide_base = {
            "run_id": "run-hub-sec",
            "gate_id": "G2_REVIEW",
            "role": "reviewer",
            "artifact_digest": "sha256:d1",
            "decision": "approved",
        }
        fail_approve = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/approvals/decide",
                {**csrf_hdrs, APPROVE_TOKEN_HEADER: alice_tok},
                body=json.dumps({**decide_base, "secret": "alice-pw"}).encode("utf-8"),
            )
        )
        assert fail_approve.status_code == 403

        # Hub server-side builder SoD blocks builder carol even when builder_principal_id omitted!
        carol_unlock = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/approver-session",
                csrf_hdrs,
                body=json.dumps({"principal_id": "carol", "secret": "carol-pw"}).encode("utf-8"),
            )
        )
        carol_tok = json.loads(carol_unlock.body)["token"]
        carol_self = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/approvals/decide",
                {**csrf_hdrs, APPROVE_TOKEN_HEADER: carol_tok},
                body=json.dumps({**decide_base, "secret": "carol-pw"}).encode("utf-8"),
            )
        )
        assert carol_self.status_code == 409
    finally:
        hub.close()


async def test_hub_slowloris_timeout_and_outbox_pump_lifecycle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RDK_SLACK_WEBHOOK", "https://hooks.slack.com/services/T00/B00/XXX")
    hub = HubServer(tmp_path)
    try:
        assert hub.notification_pump is not None
        assert hub.notification_pump.status()["channel_count"] == 1

        # Slowloris wire timeout returns 408 Request Timeout cleanly!
        hub._read_timeout_seconds = 0.08
        s_cli, s_srv = socket.socketpair()
        s_cli.setblocking(False)
        s_srv.setblocking(False)
        c_r, c_w = await asyncio.open_connection(sock=s_cli)
        srv_r, srv_w = await asyncio.open_connection(sock=s_srv)
        task = asyncio.create_task(hub.handle_client(srv_r, srv_w))
        try:
            c_w.write(b"GET / HTTP/1.1\r\nHost: 127.0.0.1:8770\r\n")
            await c_w.drain()
            raw_resp = await asyncio.wait_for(c_r.read(256), timeout=2.0)
            assert raw_resp.startswith(b"HTTP/1.1 408 ")
        finally:
            c_w.close()
            await c_w.wait_closed()
            await task

        # RunningHubServer spawns and cleanly cancels notification pump background task!
        sock_path = Path(f"/tmp/rdk_p15_hub_{os.getpid()}.sock")
        running = await hub.start_unix_server(sock_path)
        assert running._notification_pump_task is not None
        assert not running._notification_pump_task.done()
        await running.close()
        assert running._notification_pump_task is None
    finally:
        hub.close()
