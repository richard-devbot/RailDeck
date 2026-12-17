"""Phase 19 Wave B2 adversarial tests: MCP role/autonomy, HTTP tokens, & A2A gating."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    EvidenceAuthority,
    EvidenceRecord,
    GatePolicy,
    InboxMessage,
    Run,
    Task,
    TaskState,
    ToolAction,
    ToolEffect,
    ValidationVerdict,
)
from raildeck.governance.policy_core import HUMAN_ONLY_ACTIONS, action_digest
from raildeck.kernel import (
    AccessScope,
    ApprovalRequest,
    ApprovalStore,
    EvidenceStore,
    InboxStore,
    KernelDatabase,
    OutboxStore,
    PrincipalCreate,
    TaskStore,
)
from raildeck.kernel.ed25519 import Ed25519KeyPair
from raildeck.kernel.workspace_skills import WorkspaceSkillStore
from raildeck.runtime.skills import SkillDraftRequest, SkillSynthesizer, SynthesizerDeps
from raildeck.surfaces.a2a import A2ADispatcherConfig, A2ARpcDispatcher
from raildeck.surfaces.cli import app as cli_app
from raildeck.surfaces.mcp import server as mcp_server_mod
from raildeck.surfaces.mcp._skills_tool import query_ws_skill_rows
from raildeck.surfaces.mcp.registry import HUMAN_ONLY_FORBIDDEN_TOOLS
from raildeck.surfaces.mcp.server import RaildeckMcpServer, StreamableHttpApp, start_http_server
from raildeck.surfaces.mcp.transport import JSONRPC_INVALID_PARAMS

pytestmark = pytest.mark.integration


def _rpc(method: str, params: dict[str, Any] | None = None, req_id: int = 1) -> dict[str, Any]:
    out: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        out["params"] = params
    return out


def _tool_call(name: str, arguments: dict[str, Any], req_id: int = 1) -> dict[str, Any]:
    return _rpc("tools/call", {"name": name, "arguments": arguments}, req_id=req_id)


def _seed_db(
    tmp_path: Path, *, run_id: str = "run-b2", autonomy: AutonomyLevel = AutonomyLevel.AUTO_PILOT
) -> Path:
    db_path = tmp_path / ".raildeck" / "kernel.sqlite3"
    with KernelDatabase(db_path) as db:
        outbox = OutboxStore(db)
        tasks = TaskStore(db, outbox=outbox)
        tasks.create_run(
            Run(
                run_id=run_id,
                workspace_root=str(tmp_path),
                spec_digest="a" * 64,
                autonomy_level=autonomy,
                state=TaskState.RUNNING,
            )
        )
    return db_path


def test_human_only_skill_ops_banned_in_policy_and_mcp_registry(tmp_path: Path) -> None:
    expected = {"approve_skill", "reject_skill", "deprecate_skill", "approve_workspace_skill"}
    assert expected.issubset(HUMAN_ONLY_ACTIONS)
    assert expected.issubset(HUMAN_ONLY_FORBIDDEN_TOOLS)

    srv = RaildeckMcpServer(tmp_path, profile="full")
    try:
        tr = srv.new_transport()
        for name in sorted(expected):
            resp, _ = tr.handle_message(_tool_call(name, {"skill_id": "x"}))
            assert resp is not None and "error" in resp
            assert resp["error"]["code"] == JSONRPC_INVALID_PARAMS
            assert resp["error"]["data"]["human_only"] is True
    finally:
        srv.close()


def test_validator_mcp_session_denied_mutating_tools_and_task_writes(tmp_path: Path) -> None:
    db_path = _seed_db(tmp_path, run_id="run-val", autonomy=AutonomyLevel.AUTO_PILOT)
    with KernelDatabase(db_path) as db:
        tasks = TaskStore(db)
        tasks.create_task(
            Task(
                task_id="t-build-1",
                run_id="run-val",
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Implement feature",
            )
        )

    srv = RaildeckMcpServer(tmp_path, db_path=db_path, profile="full", session_role="validator")
    try:
        tr = srv.new_transport()
        mutating_calls = (
            ("store_evidence", {"run_id": "run-val", "raw_text": "forged"}),
            (
                "inbox_send",
                {
                    "run_id": "run-val",
                    "sender": "validator-1",
                    "recipient": "manager",
                    "direction": "agent_to_manager",
                    "kind": "status",
                    "body": "hello",
                },
            ),
            (
                "propose_skill",
                {"skill_id": "val-skill", "title": "Val Skill", "practice": "app-engineering"},
            ),
            ("task_cancel", {"task_id": "t-build-1", "reason": "nope"}),
        )
        for name, args in mutating_calls:
            resp, _ = tr.handle_message(_tool_call(name, args))
            assert resp is not None and resp["result"]["isError"] is True
            dec = resp["result"]["structuredContent"]["decision"]
            assert dec["outcome"] == "deny"
            assert dec["rule_id"] == "ROLE_EFFECT_FORBIDDEN"

        for rpc_method, params in (
            ("tasks/create", {"runId": "run-val", "title": "Nope", "role": "builder"}),
            ("tasks/cancel", {"taskId": "t-build-1"}),
        ):
            rpc_resp, _ = tr.handle_message(_rpc(rpc_method, params))
            assert rpc_resp is not None and "error" in rpc_resp
            assert rpc_resp["error"]["data"]["rule_id"] == "ROLE_EFFECT_FORBIDDEN"

        # Validator session CAN still call read tools.
        ok_list, _ = tr.handle_message(_tool_call("list_tasks", {"run_id": "run-val"}))
        assert ok_list is not None and ok_list["result"]["isError"] is False
    finally:
        srv.close()


def test_builder_autonomy_read_only_recon_omitted_run_id_and_supervised_approvals(
    tmp_path: Path,
) -> None:
    db_path = _seed_db(tmp_path, run_id="run-ro", autonomy=AutonomyLevel.READ_ONLY_RECON)
    srv = RaildeckMcpServer(tmp_path, db_path=db_path, profile="full", session_role="builder")
    try:
        tr = srv.new_transport()
        # Direct READ_ONLY_RECON run denies mutating tool.
        r1, _ = tr.handle_message(
            _tool_call("store_evidence", {"run_id": "run-ro", "raw_text": "blocked"})
        )
        assert r1 is not None and r1["result"]["isError"] is True
        assert r1["result"]["structuredContent"]["decision"]["rule_id"] == "AUTONOMY_READ_ONLY_DENY"

        # Omitting run_id OR supplying an unknown run_id CANNOT bypass active READ_ONLY_RECON run!
        for bypass_args in ({"raw_text": "omit-run-id"}, {"run_id": "run-ghost", "raw_text": "x"}):
            r_bypass, _ = tr.handle_message(_tool_call("store_evidence", bypass_args))
            assert r_bypass is not None and r_bypass["result"]["isError"] is True
            assert (
                r_bypass["result"]["structuredContent"]["decision"]["rule_id"]
                == "AUTONOMY_READ_ONLY_DENY"
            )
    finally:
        srv.close()

    # SUPERVISED_WRITES requires exact unexpired approval digest.
    sup_dir = tmp_path / "supervised"
    sup_db = _seed_db(sup_dir, run_id="run-sup", autonomy=AutonomyLevel.SUPERVISED_WRITES)
    write_args = {"run_id": "run-sup", "raw_text": "approved-artifact-body"}
    expected_digest = action_digest(
        ToolAction(tool_name="store_evidence", effect=ToolEffect.WRITE, arguments=write_args)
    )

    sup_srv = RaildeckMcpServer(sup_dir, db_path=sup_db, profile="full", session_role="builder")
    try:
        tr = sup_srv.new_transport()
        r_ask, _ = tr.handle_message(_tool_call("store_evidence", write_args))
        assert r_ask is not None and r_ask["result"]["isError"] is True
        dec = r_ask["result"]["structuredContent"]["decision"]
        assert dec["outcome"] == "ask"
        assert dec["rule_id"] == "AUTONOMY_SUPERVISED_ASK"

        # Record an EXPIRED approval -> must STILL fail with AUTONOMY_SUPERVISED_ASK.
        with KernelDatabase(sup_db) as db:
            approvals = ApprovalStore(db)
            approvals.register_principal(
                PrincipalCreate("alice", "Alice", ("reviewer",), "alice-pass-1")
            )
            past = datetime.now(UTC) - timedelta(hours=2)
            approvals.record_approval(
                ApprovalRequest(
                    run_id="run-sup",
                    policy=GatePolicy(gate_id="G-EXP", stage="mcp", required_roles=("reviewer",)),
                    principal_id="alice",
                    secret="alice-pass-1",
                    role="reviewer",
                    artifact_digest=expected_digest,
                    ttl_seconds=60,
                    now=past,
                    verdict=ValidationVerdict.PASS,
                )
            )
        r_exp, _ = tr.handle_message(_tool_call("store_evidence", write_args))
        assert r_exp is not None and r_exp["result"]["isError"] is True
        assert r_exp["result"]["structuredContent"]["decision"]["rule_id"] == (
            "AUTONOMY_SUPERVISED_ASK"
        )

        # Record an UNEXPIRED approval for exact action digest -> ALLOW!
        with KernelDatabase(sup_db) as db:
            ApprovalStore(db).record_approval(
                ApprovalRequest(
                    run_id="run-sup",
                    policy=GatePolicy(gate_id="G-OK", stage="mcp", required_roles=("reviewer",)),
                    principal_id="alice",
                    secret="alice-pass-1",
                    role="reviewer",
                    artifact_digest=expected_digest,
                    ttl_seconds=3600,
                    verdict=ValidationVerdict.PASS,
                )
            )
        r_ok, _ = tr.handle_message(_tool_call("store_evidence", write_args))
        assert r_ok is not None and r_ok["result"]["isError"] is False
    finally:
        sup_srv.close()


def test_builder_provenance_and_task_acl_redaction(tmp_path: Path) -> None:
    db_path = _seed_db(tmp_path, run_id="run-acl", autonomy=AutonomyLevel.AUTO_PILOT)
    ev_dir = db_path.parent / "evidence"
    with KernelDatabase(db_path) as db:
        tasks = TaskStore(db)
        tasks.create_task(
            Task(
                task_id="t-val-secret",
                run_id="run-acl",
                stage="08-testing",
                role=AgentRole.VALIDATOR,
                title="SECRET_RUBRIC_TASK_TITLE_8841",
            )
        )
        tasks.create_task(
            Task(
                task_id="t-build-ok",
                run_id="run-acl",
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Normal builder task",
            )
        )

    srv = RaildeckMcpServer(tmp_path, db_path=db_path, profile="full", session_role="builder")
    try:
        tr = srv.new_transport()
        forged_records = (
            {"run_id": "run-acl", "provider": "validator", "predicate_type": "raildeck.obs.v1"},
            {"run_id": "run-acl", "provider": "raildeck.runtime.validator.subprocess"},
            {"run_id": "run-acl", "provider": "pytest", "predicate_type": "raildeck.validation.v1"},
            {"run_id": "run-acl", "provider": "pytest", "subject": {"role": "validator"}},
            {
                "run_id": "run-acl",
                "provider": "pytest",
                "subject": {"visibility": "validator_only"},
            },
        )
        for forged in forged_records:
            resp, _ = tr.handle_message(_tool_call("store_evidence", forged))
            assert resp is not None and "error" in resp
            assert resp["error"]["data"]["permission_denied"] is True

        ok_ev, _ = tr.handle_message(
            _tool_call("store_evidence", {"run_id": "run-acl", "raw_text": "clean-output"})
        )
        assert ok_ev is not None and ok_ev["result"]["isError"] is False
        saved_id = ok_ev["result"]["structuredContent"]["structured_content"]["evidence_id"]
        with KernelDatabase(db_path) as db:
            assert EvidenceStore(ev_dir, db=db).get_index_acl(saved_id) == ("public", "builder")

        for rpc_msg in (
            _rpc("tasks/create", {"runId": "run-acl", "role": "validator", "title": "Forge"}),
            _rpc("tasks/get", {"taskId": "t-val-secret"}),
            _rpc("tasks/cancel", {"taskId": "t-val-secret"}),
            _tool_call("task_detail", {"task_id": "t-val-secret"}),
            _tool_call("task_status", {"task_id": "t-val-secret"}),
            _tool_call("task_cancel", {"task_id": "t-val-secret"}),
            _tool_call("list_attempts", {"task_id": "t-val-secret"}),
        ):
            r_deny, _ = tr.handle_message(rpc_msg)
            assert r_deny is not None and "error" in r_deny
            assert r_deny["error"]["data"]["permission_denied"] is True

        lt_resp, _ = tr.handle_message(_tool_call("list_tasks", {"run_id": "run-acl"}))
        assert lt_resp is not None
        by_id = {
            t["task_id"]: t
            for t in lt_resp["result"]["structuredContent"]["structured_content"]["tasks"]
        }
        assert by_id["t-val-secret"]["title"] == "[REDACTED:validator]"
        assert by_id["t-build-ok"]["title"] == "Normal builder task"
        assert "SECRET_RUBRIC_TASK_TITLE_8841" not in json.dumps(lt_resp)

        tl_resp, _ = tr.handle_message(_rpc("tasks/list", {"runId": "run-acl"}))
        assert tl_resp is not None
        tl_by_id = {t["taskId"]: t for t in tl_resp["result"]["tasks"]}
        assert tl_by_id["t-val-secret"]["title"] == "[REDACTED:validator]"
    finally:
        srv.close()


def test_verify_evidence_zero_oracle_and_inbox_impersonation(tmp_path: Path) -> None:
    db_path = _seed_db(tmp_path, run_id="run-oracle", autonomy=AutonomyLevel.AUTO_PILOT)
    ev_dir = db_path.parent / "evidence"
    with KernelDatabase(db_path) as db:
        outbox = OutboxStore(db)
        evidence = EvidenceStore(ev_dir, db=db)
        inbox = InboxStore(db, outbox=outbox)
        val_ev_id = evidence.put_record(
            EvidenceRecord(
                subject={"kind": "stage_validation", "role": "validator"},
                provider="raildeck.runtime.validator.subprocess",
                predicate_type="raildeck.validation.v1",
                operation="validate",
                normalized_result={"verdict": "pass"},
                authority=EvidenceAuthority.CONTROLLED_REPLAY,
            ),
            run_id="run-oracle",
            scope=AccessScope(visibility="validator_only", owner_role="validator"),
        ).evidence_id
        pub_ev_id = evidence.put_bytes(b"public-build-log", run_id="run-oracle")
        inbox.send(
            InboxMessage(
                message_id="msg-val-hidden",
                run_id="run-oracle",
                sender="validator:08-testing",
                recipient="adjudicator",
                direction="agent_to_agent",
                kind="status",
                body="Hidden validator note",
            )
        )
        inbox.send(
            InboxMessage(
                message_id="msg-pub-ok",
                run_id="run-oracle",
                sender="builder-1",
                recipient="manager",
                direction="agent_to_manager",
                kind="status",
                body="Public build update",
            )
        )

    srv = RaildeckMcpServer(tmp_path, db_path=db_path, profile="full", session_role="builder")
    try:
        tr = srv.new_transport()
        missing_id = "ev_" + "0" * 64
        ver_resp, _ = tr.handle_message(
            _tool_call("verify_evidence", {"evidence_ids": [missing_id, val_ev_id, pub_ev_id]})
        )
        assert ver_resp is not None
        ver_data = ver_resp["result"]["structuredContent"]["structured_content"]
        assert ver_data["verified"] is False
        res_by_id = {r["evidence_id"]: r for r in ver_data["results"]}
        expected_err = "Evidence unavailable or access denied"
        assert res_by_id[missing_id] == {
            "evidence_id": missing_id,
            "ok": False,
            "error": expected_err,
        }
        assert res_by_id[val_ev_id] == {
            "evidence_id": val_ev_id,
            "ok": False,
            "error": expected_err,
        }
        assert res_by_id[pub_ev_id]["ok"] is True

        ib_resp, _ = tr.handle_message(_tool_call("inbox_list", {"run_id": "run-oracle"}))
        assert ib_resp is not None
        ib_msgs = ib_resp["result"]["structuredContent"]["structured_content"]["messages"]
        assert [m["message_id"] for m in ib_msgs] == ["msg-pub-ok"]

        for spoof_sender in ("validator", "validator:08-testing", "adjudicator", "orchestrator"):
            sp_resp, _ = tr.handle_message(
                _tool_call(
                    "inbox_send",
                    {
                        "run_id": "run-oracle",
                        "sender": spoof_sender,
                        "recipient": "manager",
                        "direction": "agent_to_manager",
                        "kind": "status",
                        "body": "spoofed",
                    },
                )
            )
            assert sp_resp is not None and "error" in sp_resp
            assert sp_resp["error"]["data"]["permission_denied"] is True
    finally:
        srv.close()


async def test_streamable_http_role_tokens_session_hijack_403_and_env_tokens(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    b_tok = "builder-role-bearer-alpha-01"
    v_tok = "validator-role-bearer-beta-02"
    srv = RaildeckMcpServer(tmp_path, profile="full")
    try:
        # Duplicate token across roles MUST raise ValueError.
        with pytest.raises(ValueError, match="Duplicate"):
            StreamableHttpApp(srv, role_tokens={"builder": b_tok, "validator": b_tok})

        app = StreamableHttpApp(srv, role_tokens={"builder": b_tok, "validator": v_tok})
        assert app.role_tokens["builder"] == b_tok
        assert app.role_tokens["validator"] == v_tok

        # Validator Bearer token creates a validator-pinned session receiving rubrics.
        stage_body = json.dumps(
            _tool_call("get_stage_playbook", {"stage_id": "07-code"}, req_id=1)
        ).encode("utf-8")
        v_resp = app.handle_request(
            "POST",
            "/mcp",
            {"Host": "127.0.0.1:8765", "Authorization": f"Bearer {v_tok}"},
            stage_body,
        )
        assert v_resp.status_code == 200
        v_sid = v_resp.headers["Mcp-Session-Id"]
        v_data = json.loads(v_resp.body)["result"]["structuredContent"]["structured_content"]
        assert v_data["role"] == "validator"
        assert v_data["rubric_included"] is True

        # Builder Bearer token creates a builder-pinned session WITHOUT rubrics.
        b_resp = app.handle_request(
            "POST",
            "/mcp",
            {"Host": "127.0.0.1:8765", "Authorization": f"Bearer {b_tok}"},
            stage_body,
        )
        assert b_resp.status_code == 200
        b_data = json.loads(b_resp.body)["result"]["structuredContent"]["structured_content"]
        assert b_data["role"] == "builder"
        assert b_data["rubric_included"] is False

        # Cross-role Mcp-Session-Id hijacking on POST AND DELETE MUST return 403 Forbidden!
        hijack_post = app.handle_request(
            "POST",
            "/mcp",
            {
                "Host": "127.0.0.1:8765",
                "Authorization": f"Bearer {b_tok}",
                "Mcp-Session-Id": v_sid,
            },
            stage_body,
        )
        assert hijack_post.status_code == 403

        hijack_del = app.handle_request(
            "DELETE",
            "/mcp",
            {
                "Host": "127.0.0.1:8765",
                "Authorization": f"Bearer {b_tok}",
                "Mcp-Session-Id": v_sid,
            },
            b"",
        )
        assert hijack_del.status_code == 403
        assert app.session_count == 2
    finally:
        srv.close()

    # RDK_MCP_HTTP_TOKEN_<ROLE> env vars honored by start_http_server.
    monkeypatch.setenv("RDK_MCP_HTTP_TOKEN_BUILDER", "env-builder-token-99")
    monkeypatch.setenv("RDK_MCP_HTTP_TOKEN_VALIDATOR", "env-validator-token-88")
    async with await start_http_server(tmp_path, host="127.0.0.1", port=0) as running:
        assert running.role_tokens["builder"] == "env-builder-token-99"
        assert running.role_tokens["validator"] == "env-validator-token-88"


def test_rdk_mcp_cli_session_role_and_autonomy_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, Any] = {}

    def _fake_stdio(ws: Path, **opts: Any) -> int:
        captured["ws"] = ws
        captured["opts"] = opts
        return 0

    monkeypatch.setattr(mcp_server_mod, "run_stdio_server", _fake_stdio)
    rc = cli_app.main(
        [
            "mcp",
            "--workspace",
            str(tmp_path),
            "--session-role",
            "validator",
            "--autonomy",
            "read_only_recon",
        ]
    )
    assert rc == 0
    assert captured["ws"] == tmp_path.resolve()
    assert captured["opts"]["session_role"] == "validator"
    assert captured["opts"]["default_autonomy"] == "read_only_recon"


async def test_a2a_durable_ownership_survives_restart_and_r6_denial(tmp_path: Path) -> None:
    db_path = tmp_path / ".raildeck" / "kernel.sqlite3"
    key = Ed25519KeyPair.generate()
    with KernelDatabase(db_path) as db:
        tasks = TaskStore(db)
        cfg = A2ADispatcherConfig(
            repo_id="repo-target",
            url="http://127.0.0.1:8790",
            signing_key=key,
            workspace_root=str(tmp_path),
        )
        disp1 = A2ARpcDispatcher(tasks, cfg)
        send_res = await disp1.handle_request(
            _rpc(
                "tasks/send",
                {
                    "delegation_id": "del-durable-1",
                    "source_repo": "repo-origin",
                    "task_title": "Durable delegation",
                },
            )
        )
        assert send_res["result"]["status"] == TaskState.QUEUED.value

        # Simulate restart with a brand-new dispatcher (empty in-memory _owners)!
        disp2 = A2ARpcDispatcher(tasks, cfg)
        assert disp2._owners == {}
        ok_get = await disp2.handle_request(
            _rpc("tasks/get", {"task_id": "del-durable-1", "source_repo": "repo-origin"})
        )
        assert ok_get["result"]["task_id"] == "del-durable-1"

        wrong_get = await disp2.handle_request(
            _rpc("tasks/get", {"task_id": "del-durable-1", "source_repo": "repo-other"})
        )
        assert wrong_get["error"]["code"] == -32001
        assert wrong_get["error"]["data"]["rule_id"] == "A2A_OWNERSHIP_DENIED"

        # Removing a2a.tasks.get from registered_tools denies via R6_UNREGISTERED_TOOL!
        restricted_cfg = A2ADispatcherConfig(
            repo_id="repo-target",
            url="http://127.0.0.1:8790",
            signing_key=key,
            workspace_root=str(tmp_path),
            registered_tools=frozenset(),
        )
        disp3 = A2ARpcDispatcher(tasks, restricted_cfg)
        r6_get = await disp3.handle_request(
            _rpc("tasks/get", {"task_id": "del-durable-1", "source_repo": "repo-origin"})
        )
        assert r6_get["error"]["code"] == -32001
        assert r6_get["error"]["data"]["rule_id"] == "R6_UNREGISTERED_TOOL"


def test_skills_tool_handles_hash_character_in_workspace_path(tmp_path: Path) -> None:
    ws = tmp_path / ("repo#1_percent%20dir" if os.name == "nt" else "repo#1?percent%20dir")
    ws.mkdir(parents=True)
    db_path = ws / ".raildeck" / "kernel.sqlite3"
    with KernelDatabase(db_path) as db:
        store = WorkspaceSkillStore(db)
        synth = SkillSynthesizer(SynthesizerDeps(ws, store))
        synth.propose_skill(
            SkillDraftRequest(
                skill_id="hash-path-skill",
                title="Hash Path Skill",
                practice="app-engineering",
                stage_ids=("07-code",),
                stack_tags=("python",),
            )
        )
        approved = synth.approve_workspace_skill("hash-path-skill", approved_by="alice")

    rows = query_ws_skill_rows(ws, ("approved",))
    assert len(rows) == 1
    assert rows[0]["skill_id"] == "hash-path-skill"

    srv = RaildeckMcpServer(ws, profile="full")
    try:
        tr = srv.new_transport()
        resp, _ = tr.handle_message(
            _tool_call(
                "get_skill_playbook",
                {"skill_id": "hash-path-skill", "kind": "workspace-skill"},
            )
        )
        assert resp is not None and resp["result"]["isError"] is False
        data = resp["result"]["structuredContent"]["structured_content"]
        assert data["sha256"] == approved.sha256
    finally:
        srv.close()
