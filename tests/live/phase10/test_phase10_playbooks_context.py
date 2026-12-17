"""Phase 10 Live E2E verification: Playbooks, Context Management, Real Packs & JIT MCP."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    Attempt,
    AutonomyLevel,
    BudgetCeiling,
    DecisionQuestion,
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
    sha256_hex,
    utc_now,
)
from raildeck.governance import PolicyBroker, SecretRedactor
from raildeck.kernel import (
    ApprovalRequest,
    ApprovalStore,
    EvidenceStore,
    InboxStore,
    KernelDatabase,
    LeaseFence,
    OutboxStore,
    PrincipalCreate,
    TaskStore,
    ValidationOutcomeInput,
)
from raildeck.kernel.decisions import DecisionQueueStore
from raildeck.kernel.okf_fts5 import OkfEntry, OkfKnowledgeStore
from raildeck.playbooks.loader import (
    RubricAccessError,
    load_stage_rubric,
    resolve_playbook_uri,
)
from raildeck.runtime.context import (
    ContextBudgetConfig,
    ContextBudgeter,
    ContextCompiler,
    ContextCompileRequest,
    ContextItem,
)
from raildeck.runtime.executors import (
    LlmExecutorConfig,
    LlmRequest,
    LlmResponse,
    LlmStepExecutor,
    LlmToolCall,
    LlmToolSpec,
)
from raildeck.runtime.worker import TaskWorker, WorkerDeps
from raildeck.surfaces.mcp.server import RaildeckMcpServer

REPO_ROOT = Path(__file__).resolve().parents[3]
PACKS_SRC = REPO_ROOT / "packages" / "packs" / "src"

pytestmark = pytest.mark.live


def _rpc(
    transport: Any,
    req_id: int,
    method: str,
    params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        msg["params"] = params
    resp, _ = transport.handle_message(msg)
    assert resp is not None
    return resp


def _tool_payload(transport: Any, req_id: int, name: str, args: dict[str, Any]) -> dict[str, Any]:
    resp = _rpc(transport, req_id, "tools/call", {"name": name, "arguments": args})
    payload: dict[str, Any] = resp["result"]["structuredContent"]["structured_content"]
    return payload


def _seed_run_and_task(
    db_path: Path,
    workspace: Path,
) -> tuple[KernelDatabase, TaskStore, Run, Task]:
    workspace.mkdir(parents=True, exist_ok=True)
    db = KernelDatabase(db_path)
    outbox = OutboxStore(db)
    tasks = TaskStore(db, outbox=outbox)
    ceiling = BudgetCeiling(
        allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE}),
        allowed_paths=(str(workspace),),
    )
    run = tasks.create_run(
        Run(
            run_id="run-phase10-e2e",
            workspace_root=str(workspace),
            spec_digest="sha256:phase10-spec",
            stage="07-code",
            autonomy_level=AutonomyLevel.AUTO_PILOT,
            budget_ceiling=ceiling,
        )
    )
    task = tasks.create_task(
        Task(
            task_id="07-code.initial",
            run_id=run.run_id,
            stage="07-code.initial",
            role=AgentRole.BUILDER,
            title="Implement Phase 10 governed playbook pipeline",
            budget_ceiling=ceiling,
        )
    )
    return db, tasks, run, task


def _assert_hot_catalog_and_resources(server: RaildeckMcpServer, transport: Any) -> None:
    init = _rpc(transport, 1, "initialize", {"protocolVersion": "2025-03-26"})
    assert init["result"]["capabilities"]["resources"] == {
        "subscribe": False,
        "listChanged": False,
    }
    hot_list = _rpc(transport, 2, "tools/list")["result"]["tools"]
    assert len(hot_list) == 5
    hot_bytes = len(json.dumps(hot_list, separators=(",", ":")).encode("utf-8"))
    full_tools = [
        {"name": t.name, "description": t.description, "inputSchema": t.input_schema}
        for t in server.deferred_catalog.all_tools()
    ]
    full_bytes = len(json.dumps(full_tools, separators=(",", ":")).encode("utf-8"))
    assert (1.0 - hot_bytes / full_bytes) >= 0.95

    resources = _rpc(transport, 4, "resources/list")["result"]["resources"]
    uris = {r["uri"] for r in resources}
    assert "raildeck://playbook/operating-standard" in uris
    assert "raildeck://playbook/stage/07-code" in uris
    assert "raildeck://skill/security-owasp" in uris
    assert "raildeck://playbook/compliance/compliance-iso-42001" in uris
    assert not any("/rubric/" in u for u in uris)


def _assert_rubric_denials(transport: Any) -> None:
    with pytest.raises(RubricAccessError):
        load_stage_rubric("07-code", caller_role="builder")
    with pytest.raises(RubricAccessError):
        resolve_playbook_uri("raildeck://playbook/rubric/07-code", caller_role="builder")
    denied_rpc = _rpc(
        transport, 7, "resources/read", {"uri": "raildeck://playbook/rubric/07-code"}
    )
    assert denied_rpc["error"]["code"] == -32602
    assert denied_rpc["error"]["data"]["permission_denied"] is True
    assert denied_rpc["error"]["data"]["rule_id"] == "RUBRIC_ISOLATION"


def test_phase10_e2e_mcp_playbooks_resources_and_rubric_isolation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Prove MCP resources/read, cold playbook tools, playbook_uri, and #483 rubric denial."""
    monkeypatch.syspath_prepend(str(PACKS_SRC))
    ws = tmp_path / "workspace"
    db_path = ws / ".raildeck" / "kernel.sqlite3"
    db, _tasks, run, task = _seed_run_and_task(db_path, ws)
    db.close()

    server = RaildeckMcpServer(ws, db_path=db_path)
    try:
        transport = server.new_transport()
        _assert_hot_catalog_and_resources(server, transport)

        status = _tool_payload(transport, 3, "run_status", {"run_id": run.run_id})
        assert status["playbook_uri"] == "raildeck://playbook/stage/07-code"

        stage_res = _rpc(
            transport, 5, "resources/read", {"uri": "raildeck://playbook/stage/07-code"}
        )["result"]["contents"][0]
        assert stage_res["mimeType"] == "text/markdown"
        assert "Stage 07" in stage_res["text"]

        iso_res = _rpc(
            transport,
            6,
            "resources/read",
            {"uri": "raildeck://playbook/compliance/compliance-iso-42001"},
        )["result"]["contents"][0]
        assert "ISO/IEC 42001" in iso_res["text"]

        _assert_rubric_denials(transport)

        _rpc(
            transport,
            8,
            "tools/call",
            {
                "name": "discover_tools",
                "arguments": {
                    "names": [
                        "task_detail",
                        "get_stage_playbook",
                        "discover_skills",
                        "get_skill_playbook",
                    ]
                },
            },
        )
        td = _tool_payload(transport, 9, "task_detail", {"task_id": task.task_id})
        assert td["playbook_uri"] == "raildeck://playbook/stage/07-code"

        pb_builder = _tool_payload(
            transport, 10, "get_stage_playbook", {"stage_id": "07-code.initial", "role": "builder"}
        )
        assert pb_builder["rubric_included"] is False
        assert "rubric" not in pb_builder

        # Builder session spoofing role="validator" stays #483-isolated.
        pb_spoof = _tool_payload(
            transport, 11, "get_stage_playbook", {"stage_id": "07-code", "role": "validator"}
        )
        assert pb_spoof["rubric_included"] is False
        assert "rubric" not in pb_spoof

        val_server = RaildeckMcpServer(ws, db_path=db_path, session_role="validator")
        try:
            v_tr = val_server.new_transport()
            _rpc(
                v_tr,
                110,
                "tools/call",
                {"name": "discover_tools", "arguments": {"names": ["get_stage_playbook"]}},
            )
            pb_val = _tool_payload(
                v_tr, 111, "get_stage_playbook", {"stage_id": "07-code", "role": "validator"}
            )
            assert pb_val["rubric_included"] is True
            assert "VALIDATOR-ONLY" in pb_val["rubric"]["content"]
        finally:
            val_server.close()

        disc = _tool_payload(
            transport, 12, "discover_skills", {"query": "", "stage": "08-testing", "limit": 5}
        )
        assert disc["packs_installed"] is True
        assert any(s["source"] == "raildeck-packs" for s in disc["skills"])

        spec_body = _tool_payload(
            transport,
            13,
            "get_skill_playbook",
            {"skill_id": "appsec-threat-modeler", "kind": "specialist"},
        )
        assert spec_body["source"] == "raildeck-packs"
        assert len(spec_body["content"]) > 100
    finally:
        server.close()


class _ScriptedTwoTurnTransport:
    """Deterministic LlmTransport that executes one bulky tool call then finishes."""

    def __init__(self) -> None:
        self.requests: list[LlmRequest] = []

    async def complete(self, request: LlmRequest) -> LlmResponse:
        self.requests.append(request)
        if len(self.requests) == 1:
            return LlmResponse(
                content="Reading logs for verification.",
                tool_calls=(LlmToolCall("call_big_log", "read_build_log", {"path": "build.log"}),),
                input_tokens=150,
                output_tokens=40,
            )
        return LlmResponse(
            content="DONE: verified stage 07 build and sealed evidence.",
            input_tokens=120,
            output_tokens=30,
        )


def _seed_recovery_state(
    db: KernelDatabase,
    ev_store: EvidenceStore,
    okf: OkfKnowledgeStore,
    run: Run,
) -> tuple[str, str, str]:
    outbox = OutboxStore(db)
    tasks = TaskStore(db, outbox=outbox)
    decisions = DecisionQueueStore(db, outbox=outbox)
    approvals = ApprovalStore(db, outbox=outbox)
    inbox = InboxStore(db, outbox=outbox)
    task_id = "07-code.initial"

    leased = tasks.lease_task(task_id, "crashed-worker")
    tasks.transition_task(
        task_id, TaskState.RUNNING, fence=LeaseFence("crashed-worker", leased.fencing_epoch)
    )
    tasks.finish_validation_and_schedule_retry(
        ValidationOutcomeInput(
            attempt=Attempt(
                attempt_id="att_prev_fail_1",
                task_id=task_id,
                run_id=run.run_id,
                fencing_epoch=leased.fencing_epoch,
                verdict=ValidationVerdict.FAIL,
                failure_signature="sig_deadbeef1234",
                content_attempt_count=1,
            ),
            lease_owner="crashed-worker",
        )
    )
    normal_ev = ev_store.put_record(
        EvidenceRecord(
            subject={"run_id": run.run_id, "stage": "06-architecture", "kind": "design"},
            provider="architect",
            predicate_type="raildeck.design.v1",
            operation="seal_design",
            normalized_result={"status": "approved"},
            authority=EvidenceAuthority.SHIPPED_ARTIFACT,
            recorded_at=utc_now(),
        ),
        run_id=run.run_id,
    )
    rubric_ev = ev_store.put_record(
        EvidenceRecord(
            subject={
                "run_id": run.run_id,
                "stage": "07-code",
                "kind": "validator_rubric",
                "visibility": "validator_only",
                "role": "validator",
            },
            provider="validator",
            predicate_type="raildeck.rubric.v1",
            operation="grade",
            normalized_result={"secret_rubric_score": 100},
            authority=EvidenceAuthority.CONTROLLED_REPLAY,
            recorded_at=utc_now(),
        ),
        run_id=run.run_id,
    )
    decisions.ask(
        DecisionQuestion(
            question_id="dq_auth_mode",
            run_id=run.run_id,
            stage="07-code",
            asked_by="builder",
            question="Use Ed25519 for attestation signing?",
            blocking=True,
        )
    )
    approvals.register_principal(
        PrincipalCreate("human-tech-lead", "Tech Lead", ("reviewer",), "top-secret-passphrase")
    )
    g2_digest = sha256_hex(b"phase10-design-bundle")
    g2_policy = GatePolicy(gate_id="G2", stage="06-architecture", required_roles=("reviewer",))
    approvals.record_approval(
        ApprovalRequest(
            run_id=run.run_id,
            policy=g2_policy,
            principal_id="human-tech-lead",
            secret="top-secret-passphrase",
            role="reviewer",
            artifact_digest=g2_digest,
            verdict=ValidationVerdict.PASS,
        )
    )
    inbox.send(
        InboxMessage(
            message_id="msg_whisper_1",
            run_id=run.run_id,
            sender="orchestrator",
            recipient=task_id,
            direction="manager_to_agent",
            kind="whisper",
            body="Keep hot MCP catalog strictly at 5 tools.",
        )
    )
    okf.record(
        OkfEntry(
            entry_id="okf_stage07_1",
            run_id=run.run_id,
            actor="validator",
            title="Stage 07 evidence discipline",
            body="Always seal pytest output before closing 07-code.",
            source_kind="post_run_evidence",
            evidence_id=normal_ev.evidence_id,
            tags=("07-code",),
        )
    )
    return normal_ev.evidence_id, rubric_ev.evidence_id, g2_digest


def _assert_budgeter_compaction(ev_store: EvidenceStore, run_id: str) -> None:
    budgeter = ContextBudgeter(
        ContextBudgetConfig(max_window_tokens=600, warn_ratio=0.70, compact_ratio=0.85),
        evidence_store=ev_store,
        run_id=run_id,
    )
    raw_log = "BUILD_LOG_LINE " * 300
    items = [
        ContextItem("gov", "operating_standard", "Pinned governance rules.", pinned=True),
        ContextItem("dor", "dor_decisions", "Pinned DoR decision dq_auth_mode.", pinned=True),
        ContextItem("gate", "gate_digest", "Pinned G2 digest sha256:design.", pinned=True),
        ContextItem("stale_log", "log", raw_log, pinned=False),
    ]
    comp = budgeter.compact_items(items)
    assert comp.pressure == "compacted"
    assert len(comp.compacted_refs) == 1
    by_key = {i.key: i for i in comp.items}
    assert by_key["gov"].text == "Pinned governance rules."
    assert by_key["dor"].text == "Pinned DoR decision dq_auth_mode."
    assert by_key["gate"].text == "Pinned G2 digest sha256:design."
    expected_prefix = f"[COMPACTED -> sha256:{sha256_hex(raw_log.encode())}"
    assert by_key["stale_log"].text.startswith(expected_prefix)
    restored = ev_store.get_bytes(comp.compacted_refs[0].evidence_id).decode("utf-8")
    assert restored == raw_log


def _assert_llm_executor_run(
    tasks: TaskStore,
    ev_store: EvidenceStore,
    compiler: ContextCompiler,
    run_and_task: tuple[Run, Task, int],
) -> None:
    run, task, base_tokens = run_and_task
    transport = _ScriptedTwoTurnTransport()
    big_payload = "VERIFICATION_TRACE_" * 260

    def _read_log_handler(_action: ToolAction) -> dict[str, Any]:
        return {"log": big_payload}

    tight_budget = ContextBudgetConfig(
        max_window_tokens=max(base_tokens + 400, 3_500),
        warn_ratio=0.70,
        compact_ratio=0.85,
    )
    executor = LlmStepExecutor(
        transport,
        LlmExecutorConfig(
            model="test-phase10-model",
            budget_config=tight_budget,
            context_compiler=compiler,
        ),
        tools=(
            LlmToolSpec(
                tool_name="read_build_log",
                description="Read build log",
                effect=ToolEffect.READ,
                handler=_read_log_handler,
            ),
        ),
    )
    inbox = InboxStore(tasks._db, outbox=OutboxStore(tasks._db))
    deps = WorkerDeps(
        task_store=tasks,
        evidence_store=ev_store,
        broker=PolicyBroker(),
        inbox_store=inbox,
        redactor=SecretRedactor(),
        registered_tools=frozenset({"read_build_log"}),
    )
    worker = TaskWorker(deps, worker_id="phase10-worker")
    leased_retry = tasks.lease_task(task.task_id, "phase10-worker")
    outcome = asyncio.run(worker.execute_task(run, leased_retry, executor))
    assert outcome.succeeded is True
    assert len(transport.requests) == 2
    sys_msg = transport.requests[0].messages[0]
    assert "Raildeck Agent Operating Standard" in sys_msg.content
    assert "Stage 07: Implementation & Code Report" in sys_msg.content
    assert "VALIDATOR-ONLY" not in sys_msg.content

    turn2_tools = [m for m in transport.requests[1].messages if m.role == "tool"]
    assert len(turn2_tools) == 1
    assert turn2_tools[0].tool_call_id == "call_big_log"
    assert turn2_tools[0].content.startswith("[COMPACTED -> sha256:")
    assert outcome.output["playbook_uris"]
    assert outcome.output["context_pack_sha256"]
    assert len(outcome.output["compacted_refs"]) >= 1
    sealed_bytes = ev_store.get_bytes(outcome.output["compacted_refs"][0])
    assert "VERIFICATION_TRACE_" in sealed_bytes.decode("utf-8")


def test_phase10_e2e_context_recovery_compaction_and_llm_executor(tmp_path: Path) -> None:
    """Prove ContextCompiler crash recovery, 85% EvidenceRef compaction, and LlmStepExecutor."""
    ws = tmp_path / "repo"
    db_path = ws / ".raildeck" / "kernel.sqlite3"
    db, tasks, run, task = _seed_run_and_task(db_path, ws)
    ev_store = EvidenceStore(ws / ".raildeck" / "evidence", db=db)
    okf = OkfKnowledgeStore(ws / ".raildeck" / "okf.sqlite3")

    try:
        normal_ev_id, rubric_ev_id, g2_digest = _seed_recovery_state(db, ev_store, okf, run)
        compiler = ContextCompiler(db=db, evidence_store=ev_store, okf_store=okf)
        b_pack = compiler.compile_request(
            ContextCompileRequest(
                run_id=run.run_id,
                task_id=task.task_id,
                stage_id=task.stage,
                role=AgentRole.BUILDER,
                task_objective=task.title,
                constraints=("No network access",),
            )
        )
        assert "raildeck://playbook/stage/07-code" in b_pack.playbook_uris
        assert not any("/rubric/" in u for u in b_pack.playbook_uris)
        blocks = {b.key: b for b in b_pack.context_blocks}
        assert "sig_deadbeef1234" in blocks["crash_recovery_attempts"].text
        assert "dq_auth_mode" in blocks["dor_decisions"].text
        assert g2_digest in blocks["gate_digests"].text
        assert "Keep hot MCP catalog" in blocks["inbox_whispers"].text
        assert "ADVISORY ONLY" in blocks["okf_advisory"].text
        assert normal_ev_id in blocks["evidence_pointers"].text
        assert rubric_ev_id not in blocks["evidence_pointers"].text

        v_pack = compiler.compile(run.run_id, task.task_id, task.stage, AgentRole.VALIDATOR)
        assert "raildeck://playbook/rubric/07-code" in v_pack.playbook_uris
        assert "VALIDATOR-ONLY" in v_pack.system_prompt

        _assert_budgeter_compaction(ev_store, run.run_id)
        _assert_llm_executor_run(tasks, ev_store, compiler, (run, task, b_pack.total_tokens))
    finally:
        okf.close()
        db.close()


def test_phase10_e2e_real_packs_and_cli_playbook_surfaces(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Prove raildeck-packs real scrubbed Markdown bodies and rdk playbook/packs CLI."""
    monkeypatch.syspath_prepend(str(PACKS_SRC))
    import raildeck_packs

    report = raildeck_packs.verify_spdx_clean()
    assert report["ok"] is True
    assert report["content_verified"] is True
    assert report["skill_count"] == 21
    assert report["specialist_count"] == 31
    assert report["practice_count"] == 8
    assert report["compliance_map_count"] == 2

    iso_md = raildeck_packs.get_compliance_map("iso-42001")
    nist_md = raildeck_packs.get_compliance_map("nist-ai-rmf")
    spec_md = raildeck_packs.get_specialist_body("appsec-threat-modeler")
    first_skill_id = raildeck_packs.list_skills()[0]["id"]
    skill_md = raildeck_packs.get_skill_body(first_skill_id)
    for body in (iso_md, nist_md, spec_md, skill_md):
        assert len(body.strip()) > 100
        low = body.lower()
        assert ".rstack/" not in low
        assert "rstack memory" not in low
        assert "gstack" not in low

    env = dict(os.environ)
    env["PYTHONPATH"] = f"{PACKS_SRC}{os.pathsep}{env.get('PYTHONPATH', '')}".rstrip(os.pathsep)
    cli_bin = str(Path(sys.executable).parent / "rdk")

    p_builder = subprocess.run(
        [cli_bin, "playbook", "show", "07-code", "--role", "builder", "--json"],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    b_json = json.loads(p_builder.stdout)
    assert b_json["ok"] is True
    assert b_json["rubric_included"] is False

    rubric_uri = "raildeck://playbook/rubric/07-code"
    p_denied = subprocess.run(
        [cli_bin, "playbook", "show", rubric_uri, "--role", "builder", "--json"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert p_denied.returncode == 1
    assert json.loads(p_denied.stdout)["ok"] is False

    p_packs = subprocess.run(
        [cli_bin, "packs", "search", "security", "--limit", "5", "--json"],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    packs_json = json.loads(p_packs.stdout)
    assert packs_json["ok"] is True
    assert packs_json["count"] >= 1
