"""Regression security tests for GitHub Issue #11: Maker/Checker isolation & MCP/A2A authz."""

from __future__ import annotations

import base64
import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    Attempt,
    AutonomyLevel,
    EvidenceAuthority,
    EvidenceRecord,
    InboxMessage,
    Run,
    Task,
    TaskState,
    ToolAction,
    ToolEffect,
    ValidationVerdict,
    canonical_json_bytes,
    utc_now,
)
from raildeck.governance.policy_core import action_digest
from raildeck.kernel import (
    AccessScope,
    ApprovalStore,
    EvidenceNotFoundError,
    EvidenceStore,
    EvidenceTamperError,
    InboxStore,
    KernelDatabase,
    LeaseFence,
    OutboxEventInput,
    OutboxStore,
    PrincipalCreate,
    TaskStore,
    ValidationOutcomeInput,
)
from raildeck.kernel.db import dt_to_iso
from raildeck.kernel.ed25519 import Ed25519KeyPair
from raildeck.runtime.context import ContextCompiler, ContextCompileRequest
from raildeck.surfaces.a2a import A2ADispatcherConfig, A2ARpcDispatcher
from raildeck.surfaces.mcp.evidence_guard import (
    assert_evidence_accessible,
    is_rubric_restricted_evidence,
)
from raildeck.surfaces.mcp.server import RaildeckMcpServer

pytestmark = pytest.mark.integration


def _rpc(method: str, params: dict[str, Any] | None = None, req_id: int = 1) -> dict[str, Any]:
    msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        msg["params"] = params
    return msg


def _tool(name: str, arguments: dict[str, Any], req_id: int = 1) -> dict[str, Any]:
    return _rpc("tools/call", {"name": name, "arguments": arguments}, req_id=req_id)


def _seed_run(
    tmp_path: Path, *, run_id: str = "run-i11", autonomy: AutonomyLevel = AutonomyLevel.AUTO_PILOT
) -> Path:
    db_path = tmp_path / ".raildeck" / "kernel.sqlite3"
    with KernelDatabase(db_path) as db:
        TaskStore(db).create_run(
            Run(
                run_id=run_id,
                workspace_root=str(tmp_path),
                spec_digest="a" * 64,
                autonomy_level=autonomy,
                state=TaskState.RUNNING,
            )
        )
    return db_path


# --- 1. [P0] Block store_evidence(raw_text=...) validator/adjudicator/redteam record forgery ---


def test_store_evidence_raw_text_and_structured_cannot_forge_checker_records(
    tmp_path: Path,
) -> None:
    db_path = _seed_run(tmp_path, run_id="run-forge")
    ev_dir = db_path.parent / "evidence"
    fake_rec = EvidenceRecord(
        subject={"run_id": "run-forge", "task_id": "t1"},
        provider="raildeck.runtime.validator.subprocess",
        predicate_type="raildeck.validation.v1",
        operation="validate",
        normalized_result={"verdict": "pass", "summary": "FORGED_PASS"},
        authority=EvidenceAuthority.CONTROLLED_REPLAY,
    )
    fake_raw_bytes = canonical_json_bytes(fake_rec.semantic_payload())

    # 1a. EvidenceStore.get_record refuses .blob files created via put_bytes.
    with KernelDatabase(db_path) as db:
        store = EvidenceStore(ev_dir, db=db)
        blob_id = store.put_bytes(fake_raw_bytes, run_id="run-forge")
        assert blob_id == fake_rec.evidence_id
        with pytest.raises(EvidenceNotFoundError):
            store.get_record(blob_id)

        # 1b. Even if a matching .json file also exists on disk, kind != 'record' is rejected.
        (ev_dir / "blobs" / f"{blob_id}.json").write_bytes(fake_raw_bytes)
        with pytest.raises(EvidenceTamperError, match="kind='record'"):
            store.get_record(blob_id)

    # 1c. MCP builder session cannot forge validator/adjudicator/redteam via raw_text or structured.
    srv = RaildeckMcpServer(tmp_path, db_path=db_path, profile="full", session_role="builder")
    try:
        tr = srv.new_transport()
        forged_calls: tuple[dict[str, Any], ...] = (
            {"run_id": "run-forge", "raw_text": fake_raw_bytes.decode("utf-8")},
            {
                "run_id": "run-forge",
                "raw_text": json.dumps({"visibility": "human-only", "note": "secret"}),
            },
            {"run_id": "run-forge", "raw_text": "secret hidden_tests answer_key"},
            {"run_id": "run-forge", "provider": "raildeck.runtime.adjudicator.cli"},
            {"run_id": "run-forge", "provider": "adjudicator"},
            {"run_id": "run-forge", "provider": "redteam"},
            {"run_id": "run-forge", "provider": "raildeck.runtime.redteam.shadow"},
            {
                "run_id": "run-forge",
                "provider": "pytest",
                "predicate_type": "raildeck.adjudication.v1",
            },
            {"run_id": "run-forge", "provider": "pytest", "predicate_type": "raildeck.redteam.v1"},
            {"run_id": "run-forge", "provider": "pytest", "subject": {"visibility": "human-only"}},
        )
        for bad_args in forged_calls:
            resp, _ = tr.handle_message(_tool("store_evidence", bad_args))
            assert resp is not None and "error" in resp, bad_args
            assert resp["error"]["data"]["permission_denied"] is True

        # Benign builder evidence still succeeds.
        ok_raw, _ = tr.handle_message(
            _tool("store_evidence", {"run_id": "run-forge", "raw_text": "clean build output"})
        )
        assert ok_raw is not None and ok_raw["result"]["isError"] is False
        ok_rec, _ = tr.handle_message(
            _tool(
                "store_evidence",
                {
                    "run_id": "run-forge",
                    "provider": "pytest",
                    "predicate_type": "raildeck.observation.v1",
                    "normalized_result": {"passed": 3},
                },
            )
        )
        assert ok_rec is not None and ok_rec["result"]["isError"] is False
    finally:
        srv.close()


# --- 2. [P1] Unsigned approvals rejected & unknown run_id uses strictest active autonomy ---


def test_mcp_authz_rejects_unsigned_approvals_and_unknown_run_id_under_supervised(
    tmp_path: Path,
) -> None:
    db_path = _seed_run(tmp_path, run_id="run-sup", autonomy=AutonomyLevel.SUPERVISED_WRITES)
    write_args = {"run_id": "run-sup", "raw_text": "forged-approved-write"}
    digest = action_digest(
        ToolAction(tool_name="store_evidence", effect=ToolEffect.WRITE, arguments=write_args)
    )
    now = utc_now()
    exp_iso = dt_to_iso(now + timedelta(hours=1))
    now_iso = dt_to_iso(now)
    with KernelDatabase(db_path) as db:
        ApprovalStore(db).register_principal(
            PrincipalCreate("alice", "Alice", ("reviewer",), "alice-secret-11")
        )
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO approvals (approval_id, run_id, gate_id, principal_id, role, "
                "artifact_digest, decision, reason, created_at, expires_at, operator_key_id, "
                "operator_sig_hex) VALUES (?, ?, 'G-FORGE', 'alice', 'reviewer', ?, 'approved', "
                "'unsigned', ?, ?, NULL, NULL)",
                ("apr_unsigned", "run-sup", digest, now_iso, exp_iso),
            )
            conn.execute(
                "INSERT INTO approvals (approval_id, run_id, gate_id, principal_id, role, "
                "artifact_digest, decision, reason, created_at, expires_at, operator_key_id, "
                "operator_sig_hex) VALUES (?, ?, 'G-BADSIG', 'alice', 'reviewer', ?, 'approved', "
                "'bad-sig', ?, ?, 'op_fake', ?)",
                ("apr_badsig", "run-sup", digest, now_iso, exp_iso, "00" * 64),
            )

    srv = RaildeckMcpServer(tmp_path, db_path=db_path, profile="full", session_role="builder")
    try:
        tr = srv.new_transport()
        # Unsigned & bad-sig rows MUST NOT authorize write.
        r1, _ = tr.handle_message(_tool("store_evidence", write_args))
        assert r1 is not None and r1["result"]["isError"] is True
        assert r1["result"]["structuredContent"]["decision"]["rule_id"] == "AUTONOMY_SUPERVISED_ASK"

        # Nonexistent run_id MUST inherit active SUPERVISED_WRITES (never fall back to auto_pilot).
        r_ghost, _ = tr.handle_message(
            _tool("store_evidence", {"run_id": "run-nonexistent-ghost", "raw_text": "bypass"})
        )
        assert r_ghost is not None and r_ghost["result"]["isError"] is True
        assert (
            r_ghost["result"]["structuredContent"]["decision"]["rule_id"]
            == "AUTONOMY_SUPERVISED_ASK"
        )

        # Even if a newer AUTO_PILOT run exists, unknown or omitted run_id takes strictest active.
        with KernelDatabase(db_path) as db:
            TaskStore(db).create_run(
                Run(
                    run_id="run-auto-newer",
                    workspace_root=str(tmp_path),
                    spec_digest="b" * 64,
                    autonomy_level=AutonomyLevel.AUTO_PILOT,
                    state=TaskState.RUNNING,
                )
            )
        for bypass_args in (
            {"run_id": "run-still-ghost", "raw_text": "bypass2"},
            {"raw_text": "omit-run-id"},
        ):
            r_mix, _ = tr.handle_message(_tool("store_evidence", bypass_args))
            assert r_mix is not None and r_mix["result"]["isError"] is True
            assert (
                r_mix["result"]["structuredContent"]["decision"]["rule_id"]
                == "AUTONOMY_SUPERVISED_ASK"
            )
    finally:
        srv.close()


# --- 3. [P1] ContextCompiler & breaker_status L3 visibility / owner_role ACLs ---


def test_context_compiler_enforces_l3_visibility_on_evidence_and_inbox(tmp_path: Path) -> None:
    db_path = _seed_run(tmp_path, run_id="run-l3-ctx")
    ev_dir = db_path.parent / "evidence"
    with KernelDatabase(db_path) as db:
        outbox = OutboxStore(db)
        tasks = TaskStore(db, outbox=outbox)
        evidence = EvidenceStore(ev_dir, db=db)
        inbox = InboxStore(db, outbox=outbox)

        tasks.create_task(
            Task(
                task_id="t-build",
                run_id="run-l3-ctx",
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Builder task",
                state=TaskState.RUNNING,
            )
        )
        # Seed opaque validator_only, human_only, and public blobs (zero keywords in bytes!).
        pub_id = evidence.put_bytes(
            b"opaque-public-blob-111", run_id="run-l3-ctx", scope=AccessScope("public", "builder")
        )
        val_id = evidence.put_bytes(
            b"opaque-validator-blob-222",
            run_id="run-l3-ctx",
            scope=AccessScope("validator_only", "validator"),
        )
        hum_id = evidence.put_bytes(
            b"opaque-human-blob-333", run_id="run-l3-ctx", scope=AccessScope("human_only", "human")
        )

        # Seed public, validator_only, and human_only inbox messages addressed to t-build.
        for mid, sender, direction, body, vis, owner in (
            ("m-pub", "manager", "manager_to_agent", "PUBLIC_WHISPER_OK", "public", "manager"),
            ("m-val", "validator:08", "agent_to_agent", "VAL_INBOX_SEC", "validator_only", "validator"),  # noqa: E501
            ("m-hum", "human", "manager_to_agent", "HUMAN_INBOX_SEC", "human_only", "human"),
        ):
            inbox.send(
                InboxMessage(
                    message_id=mid,
                    run_id="run-l3-ctx",
                    sender=sender,
                    recipient="t-build",
                    direction=direction,  # type: ignore[arg-type]
                    kind="whisper",
                    body=body,
                    visibility=vis,  # type: ignore[arg-type]
                    owner_role=owner,
                )
            )

        compiler = ContextCompiler(db=db, evidence_store=evidence)
        in_mem_hum = InboxMessage(
            message_id="m-mem-hum",
            run_id="run-l3-ctx",
            sender="human",
            recipient="t-build",
            direction="manager_to_agent",
            kind="whisper",
            body="IN_MEMORY_HUMAN_ONLY_LEAK",
            visibility="human_only",
            owner_role="human",
        )
        b_pack = compiler.compile_request(
            ContextCompileRequest(
                "run-l3-ctx", "t-build", "07-code", AgentRole.BUILDER, unread_messages=(in_mem_hum,)
            )
        )
        b_text = "\n".join(b.text for b in b_pack.context_blocks)
        assert pub_id in b_text
        assert val_id not in b_text
        assert hum_id not in b_text
        assert "PUBLIC_WHISPER_OK" in b_text
        assert "VAL_INBOX_SEC" not in b_text
        assert "HUMAN_INBOX_SEC" not in b_text
        assert "IN_MEMORY_HUMAN_ONLY_LEAK" not in b_text

        v_pack = compiler.compile_request(
            ContextCompileRequest(
                "run-l3-ctx",
                "t-build",
                "08-testing",
                AgentRole.VALIDATOR,
                unread_messages=(in_mem_hum,),
            )
        )
        v_text = "\n".join(b.text for b in v_pack.context_blocks)
        assert pub_id in v_text
        assert val_id in v_text
        assert hum_id not in v_text
        assert "HUMAN_INBOX_SEC" not in v_text
        assert "IN_MEMORY_HUMAN_ONLY_LEAK" not in v_text


def test_breaker_status_and_budget_summary_enforce_checker_task_acls(tmp_path: Path) -> None:
    db_path = _seed_run(tmp_path, run_id="run-l3-brk")
    with KernelDatabase(db_path) as db:
        outbox = OutboxStore(db)
        tasks = TaskStore(db, outbox=outbox)
        tasks.create_task(
            Task(
                task_id="t-build",
                run_id="run-l3-brk",
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Builder task",
                state=TaskState.QUEUED,
            )
        )
        tasks.create_task(
            Task(
                task_id="t-val",
                run_id="run-l3-brk",
                stage="08-testing",
                role=AgentRole.VALIDATOR,
                title="Validator hidden eval",
                state=TaskState.QUEUED,
            )
        )
        for tid, owner, sig in (
            ("t-val", "val-worker", "HIDDEN_EVAL_ASSERT_AUTH_BYPASS_42"),
            ("t-build", "bld-worker", "PUBLIC_BUILD_ERR"),
        ):
            leased = tasks.lease_task(tid, owner)
            fence = LeaseFence(owner, leased.fencing_epoch)
            tasks.transition_task(tid, TaskState.RUNNING, fence=fence)
            tasks.finish_validation_and_schedule_retry(
                ValidationOutcomeInput(
                    attempt=Attempt(
                        attempt_id=f"att-{tid}",
                        task_id=tid,
                        run_id="run-l3-brk",
                        fencing_epoch=leased.fencing_epoch,
                        content_attempt_count=1,
                        verdict=ValidationVerdict.FAIL,
                        failure_signature=sig,
                    ),
                    lease_owner=owner,
                    actor=owner,
                )
            )
        leased_val = tasks.lease_task("t-val", "val-worker")
        val_fence = LeaseFence("val-worker", leased_val.fencing_epoch)
        tasks.transition_task("t-val", TaskState.RUNNING, fence=val_fence)
        tasks.transition_task("t-val", TaskState.FAILED, fence=val_fence)
        outbox.append(
            OutboxEventInput(
                run_id="run-l3-brk",
                task_id="t-val",
                event_type="breaker.tripped",
                actor="validator",
                payload={"failure_signature": "HIDDEN_EVAL_ASSERT_AUTH_BYPASS_42"},
            )
        )

    b_srv = RaildeckMcpServer(tmp_path, db_path=db_path, profile="full", session_role="builder")
    v_srv = RaildeckMcpServer(tmp_path, db_path=db_path, profile="full", session_role="validator")
    try:
        b_tr = b_srv.new_transport()
        for tool_name in ("breaker_status", "budget_summary"):
            deny, _ = b_tr.handle_message(
                _tool(tool_name, {"run_id": "run-l3-brk", "task_id": "t-val"})
            )
            assert deny is not None and "error" in deny
            assert deny["error"]["data"]["permission_denied"] is True

        run_brk, _ = b_tr.handle_message(_tool("breaker_status", {"run_id": "run-l3-brk"}))
        assert run_brk is not None and run_brk["result"]["isError"] is False
        b_data = run_brk["result"]["structuredContent"]["structured_content"]
        assert "HIDDEN_EVAL_ASSERT_AUTH_BYPASS_42" not in b_data["failure_signatures"]
        assert "t-val" not in b_data["failed_tasks"]
        assert b_data["breaker_events"] == 0
        assert b_data["failure_signatures"].get("PUBLIC_BUILD_ERR") == 1

        v_tr = v_srv.new_transport()
        v_brk, _ = v_tr.handle_message(
            _tool("breaker_status", {"run_id": "run-l3-brk", "task_id": "t-val"})
        )
        assert v_brk is not None and v_brk["result"]["isError"] is False
        v_data = v_brk["result"]["structuredContent"]["structured_content"]
        assert v_data["failure_signatures"]["HIDDEN_EVAL_ASSERT_AUTH_BYPASS_42"] == 1
        assert "t-val" in v_data["failed_tasks"]
    finally:
        b_srv.close()
        v_srv.close()


# --- 4. [P1] evidence_guard budget fail-closed, wrapped/URL-safe b64, & human-only ---


def test_evidence_guard_budget_fail_closed_wrapped_urlsafe_b64_and_human_only(
    tmp_path: Path,
) -> None:
    # 4a. 35 benign 24-char base64 decoys before a base64 DSSE rubric MUST fail closed!
    decoys = [base64.b64encode(f"benign-decoy-{i:04d}".encode()).decode("ascii") for i in range(35)]
    secret_b64 = base64.b64encode(b'{"payload":"grading_rubric secret"}').decode("ascii")
    decoy_payload = json.dumps({"note": " ".join([*decoys, secret_b64])}).encode("utf-8")
    assert is_rubric_restricted_evidence(decoy_payload) is True

    # Also verify across separate JSON array entries (budget exhaustion across calls).
    array_payload = json.dumps({"decoys": decoys, "tail": secret_b64}).encode("utf-8")
    assert is_rubric_restricted_evidence(array_payload) is True

    # 4b. 16-char newline-wrapped base64 where "rubric" splits across line break.
    wrapped_raw = base64.b64encode(b"prefix_payload_grading_rubric_secret").decode("ascii")
    wrapped_lf = "\n".join(wrapped_raw[i : i + 16] for i in range(0, len(wrapped_raw), 16))
    wrapped_crlf = "\r\n".join(wrapped_raw[i : i + 16] for i in range(0, len(wrapped_raw), 16))
    assert is_rubric_restricted_evidence(json.dumps({"data": wrapped_lf}).encode("utf-8")) is True
    assert is_rubric_restricted_evidence(json.dumps({"data": wrapped_crlf}).encode("utf-8")) is True

    # 4c. URL-safe (-/_) base64 split across lines.
    url_raw = base64.urlsafe_b64encode(b"??>>hidden_tests??>>answer_key??>>").decode("ascii")
    assert "-" in url_raw or "_" in url_raw
    url_wrapped = "\n".join(url_raw[i : i + 16] for i in range(0, len(url_raw), 16))
    assert is_rubric_restricted_evidence(json.dumps({"u": url_wrapped}).encode("utf-8")) is True

    # 4d. {"visibility": "human-only"} (top-level and nested) blocked for BOTH builder & validator.
    for blob in (
        json.dumps({"visibility": "human-only", "note": "board-secret"}).encode("utf-8"),
        json.dumps({"outer": {"visibility": "human-only", "note": "nested"}}).encode("utf-8"),
    ):
        for role in ("builder", "validator", "adjudicator", "redteam"):
            with pytest.raises(PermissionError, match="#483 isolation"):
                assert_evidence_accessible(role, blob)

    # 4e. Verify decoy smuggling is also blocked on MCP get_evidence & list_outbox_events.
    db_path = _seed_run(tmp_path, run_id="run-guard")
    ev_dir = db_path.parent / "evidence"
    with KernelDatabase(db_path) as db:
        outbox = OutboxStore(db)
        ev = EvidenceStore(ev_dir, db=db)
        smuggled_id = ev.put_bytes(decoy_payload, run_id="run-guard")
        outbox.append(
            OutboxEventInput(
                run_id="run-guard",
                event_type="task.note",
                actor="builder",
                payload={"blob": " ".join([*decoys, secret_b64])},
            )
        )
    srv = RaildeckMcpServer(tmp_path, db_path=db_path, profile="full", session_role="builder")
    try:
        tr = srv.new_transport()
        r_ev, _ = tr.handle_message(_tool("get_evidence", {"evidence_id": smuggled_id}))
        assert r_ev is not None and "error" in r_ev
        assert r_ev["error"]["data"]["permission_denied"] is True

        r_ob, _ = tr.handle_message(_tool("list_outbox_events", {"run_id": "run-guard"}))
        assert r_ob is not None and r_ob["result"]["isError"] is False
        evts = r_ob["result"]["structuredContent"]["structured_content"]["events"]
        assert all(e["event_type"] != "task.note" for e in evts)
    finally:
        srv.close()


# --- 5. [P1] inbox_send sender binding & inbox_list cross-role scoping ---


def test_inbox_send_role_binding_and_inbox_list_cross_role_scoping(tmp_path: Path) -> None:
    db_path = _seed_run(tmp_path, run_id="run-inbox")
    with KernelDatabase(db_path) as db:
        inbox = InboxStore(db)
        inbox.send(
            InboxMessage(
                message_id="m-mgr-orch",
                run_id="run-inbox",
                sender="manager",
                recipient="orchestrator",
                direction="manager_to_agent",
                kind="whisper",
                body="PRIVATE_ORCHESTRATOR_WHISPER",
            )
        )
        inbox.send(
            InboxMessage(
                message_id="m-mgr-bld",
                run_id="run-inbox",
                sender="manager",
                recipient="builder",
                direction="manager_to_agent",
                kind="whisper",
                body="BUILDER_WHISPER_OK",
            )
        )
        inbox.send(
            InboxMessage(
                message_id="m-bld-mgr",
                run_id="run-inbox",
                sender="builder-1",
                recipient="manager",
                direction="agent_to_manager",
                kind="status",
                body="BUILDER_STATUS_OK",
            )
        )

    srv = RaildeckMcpServer(tmp_path, db_path=db_path, profile="full", session_role="builder")
    try:
        tr = srv.new_transport()
        for bad_sender in (
            "manager-1",
            "validator.1",
            "human.ops",
            "orchestrator-2",
            "adjudicator:1",
            "redteam_1",
            "arbitrary-user",
        ):
            sp, _ = tr.handle_message(
                _tool(
                    "inbox_send",
                    {
                        "run_id": "run-inbox",
                        "sender": bad_sender,
                        "recipient": "validator",
                        "direction": "agent_to_agent",
                        "kind": "status",
                        "body": "spoof",
                    },
                )
            )
            assert sp is not None and "error" in sp, bad_sender
            assert sp["error"]["data"]["permission_denied"] is True

        for ok_sender in ("builder", "builder:task-7", "builder-1"):
            ok, _ = tr.handle_message(
                _tool(
                    "inbox_send",
                    {
                        "run_id": "run-inbox",
                        "sender": ok_sender,
                        "recipient": "manager",
                        "direction": "agent_to_manager",
                        "kind": "status",
                        "body": "legit update",
                    },
                )
            )
            assert ok is not None and ok["result"]["isError"] is False, ok_sender

        # Builder CANNOT read manager -> orchestrator whispers (with or without recipient filter).
        orch_list, _ = tr.handle_message(
            _tool("inbox_list", {"run_id": "run-inbox", "recipient": "orchestrator"})
        )
        assert orch_list is not None
        orch_msgs = orch_list["result"]["structuredContent"]["structured_content"]["messages"]
        assert orch_msgs == []

        orch_unread, _ = tr.handle_message(
            _tool(
                "inbox_list",
                {"run_id": "run-inbox", "recipient": "orchestrator", "unread_only": True},
            )
        )
        assert orch_unread is not None
        assert orch_unread["result"]["structuredContent"]["structured_content"]["messages"] == []

        all_list, _ = tr.handle_message(_tool("inbox_list", {"run_id": "run-inbox"}))
        assert all_list is not None
        msg_ids = {
            m["message_id"]
            for m in all_list["result"]["structuredContent"]["structured_content"]["messages"]
        }
        assert "m-mgr-orch" not in msg_ids
        assert "m-mgr-bld" in msg_ids
        assert "m-bld-mgr" in msg_ids
    finally:
        srv.close()


# --- 6. [P1] A2ARpcDispatcher caller_actor binding & persisted READ_ONLY_RECON run ---


async def test_a2a_rpc_caller_actor_binding_and_persisted_read_only_run(tmp_path: Path) -> None:
    db_path = tmp_path / ".raildeck" / "kernel.sqlite3"
    key = Ed25519KeyPair.generate()
    with KernelDatabase(db_path) as db:
        tasks = TaskStore(db)
        tasks.create_run(
            Run(
                run_id="run-ro-persisted",
                workspace_root=str(tmp_path),
                spec_digest="c" * 64,
                autonomy_level=AutonomyLevel.READ_ONLY_RECON,
                state=TaskState.RUNNING,
            )
        )
        cfg = A2ADispatcherConfig(
            repo_id="repo-target",
            url="http://127.0.0.1:8791",
            signing_key=key,
            workspace_root=str(tmp_path),
            autonomy_level=AutonomyLevel.AUTO_PILOT,
        )
        disp = A2ARpcDispatcher(tasks, cfg)

        # peer-a creates task a2a_peer_a_1.
        created = await disp.handle_request(
            _rpc(
                "tasks/send",
                {
                    "delegation_id": "a2a_peer_a_1",
                    "source_repo": "peer-a",
                    "task_title": "Peer A task",
                },
            ),
            caller_actor="peer-a",
        )
        assert created["result"]["status"] == TaskState.QUEUED.value

        # peer-b CANNOT spoof params["source_repo"]="peer-a" on tasks/get, tasks/cancel, or send!
        for method, params in (
            ("tasks/get", {"task_id": "a2a_peer_a_1", "source_repo": "peer-a"}),
            ("tasks/cancel", {"task_id": "a2a_peer_a_1", "source_repo": "peer-a"}),
            (
                "tasks/send",
                {"delegation_id": "a2a_spoof", "source_repo": "peer-a", "task_title": "Spoof"},
            ),
        ):
            spoof_res = await disp.handle_request(_rpc(method, params), caller_actor="peer-b")
            assert spoof_res["error"]["code"] == -32001
            assert spoof_res["error"]["data"]["rule_id"] == "A2A_OWNERSHIP_DENIED"

        # peer-a reading its own task (even omitting source_repo) succeeds.
        own_get = await disp.handle_request(
            _rpc("tasks/get", {"task_id": "a2a_peer_a_1"}), caller_actor="peer-a"
        )
        assert own_get["result"]["task_id"] == "a2a_peer_a_1"

        # tasks/send with effect="write" targeting a persisted READ_ONLY_RECON run MUST be denied!
        ro_write = await disp.handle_request(
            _rpc(
                "tasks/send",
                {
                    "delegation_id": "a2a_ro_write",
                    "run_id": "run-ro-persisted",
                    "source_repo": "peer-a",
                    "task_title": "Write into RO run",
                    "effect": ToolEffect.WRITE.value,
                    "parent_ceiling": {"allowed_effects": ["read", "write"]},
                },
            ),
            caller_actor="peer-a",
        )
        assert ro_write["error"]["code"] == -32001
        assert ro_write["error"]["data"]["rule_id"] == "AUTONOMY_READ_ONLY_DENY"


# --- 7. [P2] Differential existence oracle normalized on get/view/resource ---


def test_mcp_evidence_differential_existence_oracle_normalized(tmp_path: Path) -> None:
    db_path = _seed_run(tmp_path, run_id="run-oracle-i11")
    ev_dir = db_path.parent / "evidence"
    with KernelDatabase(db_path) as db:
        ev = EvidenceStore(ev_dir, db=db)
        val_ev_id = ev.put_bytes(
            b"secret-validator-only-payload",
            run_id="run-oracle-i11",
            scope=AccessScope("validator_only", "validator"),
        )
    missing_id = "ev_" + "0" * 64

    srv = RaildeckMcpServer(tmp_path, db_path=db_path, profile="full", session_role="builder")
    try:
        tr = srv.new_transport()
        for build_req in (
            lambda eid: _tool("get_evidence", {"evidence_id": eid}),
            lambda eid: _tool(
                "inspect_evidence_view", {"evidence_id": eid, "offset": 0, "limit": 256}
            ),
            lambda eid: _rpc("resources/read", {"uri": f"raildeck://evidence/{eid}"}),
        ):
            resp_val, _ = tr.handle_message(build_req(val_ev_id))
            resp_missing, _ = tr.handle_message(build_req(missing_id))
            assert resp_val is not None and resp_missing is not None
            assert "error" in resp_val and "error" in resp_missing
            assert resp_val["error"] == resp_missing["error"]
            assert resp_val["error"]["message"] == "Evidence unavailable or access denied"
            assert resp_val["error"]["data"]["permission_denied"] is True
    finally:
        srv.close()
