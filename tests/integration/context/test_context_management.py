"""Integration tests for Phase 10 W2 context budgeting, compilation, recovery, and LLM injection."""

from __future__ import annotations

import json
from collections.abc import Callable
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
    DeliveryBudgeter,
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
from raildeck.runtime.context import (
    ContextBudgetConfig,
    ContextBudgeter,
    ContextCompiler,
    ContextCompileRequest,
    ContextItem,
    compact_items,
    estimate_tokens,
)
from raildeck.runtime.executors import (
    LlmExecutorConfig,
    LlmMessage,
    LlmRequest,
    LlmResponse,
    LlmStepExecutor,
    LlmToolCall,
    LlmToolSpec,
)
from raildeck.runtime.stages import StageContextPacker
from raildeck.runtime.worker import TaskWorker, WorkerDeps

pytestmark = pytest.mark.integration


class _ScriptedTransport:
    """Zero-network deterministic LlmTransport capturing every request."""

    def __init__(
        self, steps: list[LlmResponse | Callable[[LlmRequest], LlmResponse]]
    ) -> None:
        self._steps = list(steps)
        self.requests: list[LlmRequest] = []

    async def complete(self, request: LlmRequest) -> LlmResponse:
        self.requests.append(request)
        step = self._steps.pop(0)
        return step(request) if callable(step) else step


def _make_run_and_task(
    task_store: TaskStore,
    ws: Path,
    *,
    run_id: str = "run-ctx-10",
    task_id: str = "07-code",
    stage: str = "07-code",
    role: AgentRole = AgentRole.BUILDER,
    title: str = "Implement context budgeting cleanly",
) -> tuple[Run, Task]:
    ws.mkdir(parents=True, exist_ok=True)
    ceiling = BudgetCeiling(
        allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE}),
        allowed_paths=(str(ws),),
    )
    run = task_store.create_run(
        Run(
            run_id=run_id,
            workspace_root=str(ws),
            spec_digest="sha256:spec-phase10",
            stage=stage,
            autonomy_level=AutonomyLevel.AUTO_PILOT,
            budget_ceiling=ceiling,
        )
    )
    task = task_store.create_task(
        Task(
            task_id=task_id,
            run_id=run.run_id,
            stage=stage,
            role=role,
            title=title,
            budget_ceiling=ceiling,
        )
    )
    return run, task


def test_budgeter_pressure_tiers_pinned_invariants_and_evidence_persistence(
    tmp_path: Path,
) -> None:
    assert estimate_tokens("") == 0
    assert estimate_tokens("hello world") >= 2
    assert estimate_tokens("x" * 400) == 100

    with pytest.raises(ValueError, match="max_window_tokens"):
        ContextBudgetConfig(max_window_tokens=0)
    with pytest.raises(ValueError, match="warn_ratio"):
        ContextBudgetConfig(max_window_tokens=1000, warn_ratio=0.90, compact_ratio=0.80)

    db = KernelDatabase(tmp_path / "budget.db")
    try:
        evidence = EvidenceStore(tmp_path / "ev", db=db)
        cfg = ContextBudgetConfig(
            max_window_tokens=1000, warn_ratio=0.70, compact_ratio=0.85, max_item_tokens=300
        )

        # 1. Below warn_ratio (<70%) -> normal, untouched.
        small_items = [
            ContextItem("std", "operating_standard", "S" * 800, pinned=True),  # 200 tok
            ContextItem("out1", "tool_output", "T" * 800, pinned=False),  # 200 tok
        ]
        normal = compact_items(small_items, cfg, evidence_store=evidence, run_id="run-b")
        assert normal.pressure == "normal"
        assert normal.compacted_refs == ()
        assert normal.items[1].text == "T" * 800

        # 2. Between warn_ratio and compact_ratio (70%..85%) with items <= max_item_tokens -> warn.
        warn_items = [
            ContextItem("std", "operating_standard", "S" * 1200, pinned=True),  # 300 tok
            ContextItem("out1", "tool_output", "W" * 900, pinned=False),  # 225 tok
            ContextItem("out2", "tool_output", "V" * 900, pinned=False),  # 225 tok -> 750 total
        ]
        warned = compact_items(warn_items, cfg, evidence_store=evidence, run_id="run-b")
        assert warned.pressure == "warn"
        assert warned.warnings
        assert warned.compacted_refs == ()
        assert warned.items[1].text == "W" * 900
        assert warned.items[2].text == "V" * 900

        # 3. Above compact_ratio (>=85%) -> compacted; pinned invariants untouched; oldest evicted.
        old_payload = "OLD_TOOL_OUTPUT_" + ("A" * 1600)
        log_payload = "OLD_BUILD_LOG_" + ("B" * 1200)
        recent_payload = "RECENT_TURN_NOTE_" + ("C" * 200)
        heavy_items = [
            ContextItem("std", "operating_standard", "PINNED_STANDARD_" + ("P" * 400), pinned=True),
            ContextItem("dor", "dor_decisions", "PINNED_DOR_DECISION", pinned=True),
            ContextItem("gate", "gate_digest", "PINNED_GATE_G2_SHA", pinned=True),
            ContextItem("tool_1", "tool_output", old_payload, pinned=False),
            ContextItem("log_1", "log", log_payload, pinned=False),
            ContextItem("turn_2", "prior_turn", recent_payload, pinned=False),
        ]
        comp = compact_items(heavy_items, cfg, evidence_store=evidence, run_id="run-b")
        assert comp.pressure == "compacted"
        assert comp.total_tokens < cfg.compact_threshold
        assert comp.items[0].text.startswith("PINNED_STANDARD_")
        assert comp.items[1].text == "PINNED_DOR_DECISION"
        assert comp.items[2].text == "PINNED_GATE_G2_SHA"
        assert "tool_1" in comp.compacted_keys
        assert comp.items[3].kind == "compacted_stub"
        assert comp.items[3].text.startswith("[COMPACTED -> sha256:")
        assert "| use get_evidence/inspect_evidence_view]" in comp.items[3].text
        assert comp.items[3].evidence_ref is not None
        assert len(comp.compacted_refs) >= 1

        # Verify ZERO evidence loss: full bytes persisted in EvidenceStore with matching SHA-256!
        restored = evidence.get_bytes(comp.items[3].evidence_ref.evidence_id).decode("utf-8")
        assert restored == old_payload
        assert sha256_hex(old_payload.encode("utf-8")) in comp.items[3].text

        # Re-running compaction on already-compacted stubs is idempotent.
        again = compact_items(comp.items, cfg, evidence_store=evidence, run_id="run-b")
        assert again.pressure == "normal"
        assert again.compacted_refs == ()
    finally:
        db.close()


def test_budgeter_compacts_single_oversized_item_below_compact_ratio(tmp_path: Path) -> None:
    db = KernelDatabase(tmp_path / "budget-oversize.db")
    try:
        evidence = EvidenceStore(tmp_path / "ev", db=db)
        cfg = ContextBudgetConfig(
            max_window_tokens=1000, warn_ratio=0.70, compact_ratio=0.85, max_item_tokens=300
        )
        items = [
            ContextItem("std", "operating_standard", "S" * 1200, pinned=True),  # 300 tok
            ContextItem("big1", "tool_output", "W" * 1800, pinned=False),  # 450 tok -> 750 total
        ]
        res = compact_items(items, cfg, evidence_store=evidence, run_id="run-over")
        assert res.pressure == "compacted"
        assert res.compacted_keys == ("big1",)
        assert res.items[1].kind == "compacted_stub"
        assert res.total_tokens < res.original_tokens
    finally:
        db.close()


def test_context_compiler_jit_playbooks_rubric_isolation_and_okf_advisory(
    tmp_path: Path,
) -> None:
    db = KernelDatabase(tmp_path / "compiler.db")
    okf = OkfKnowledgeStore(tmp_path / "okf.db")
    try:
        evidence = EvidenceStore(tmp_path / "ev", db=db)
        tasks = TaskStore(db)
        ws = tmp_path / "checkout-service"
        run, _task = _make_run_and_task(tasks, ws, run_id="run-jit", task_id="07-code")

        # Seed 4 OKF entries -> compiler must return top-3 marked ADVISORY ONLY.
        for idx in range(4):
            okf.record(
                OkfEntry(
                    run_id=run.run_id,
                    evidence_id=f"ev_{sha256_hex(f'okf-{idx}'.encode())}",
                    actor="manager",
                    source_kind="post_run_evidence",
                    title=f"Code stage lesson {idx}",
                    body=f"Always run type checks during 07-code iteration {idx}.",
                    tags=("07-code", "checkout-service"),
                )
            )

        # Seed a validator-only rubric evidence record -> MUST NOT appear in builder pointers!
        rubric_ev = evidence.put_record(
            EvidenceRecord(
                subject={
                    "run_id": run.run_id,
                    "task_id": "07-code",
                    "stage": "07-code",
                    "role": "validator",
                    "visibility": "validator_only",
                },
                provider="raildeck.validator.rubric",
                predicate_type="raildeck.validator_rubric.v1",
                operation="rubric:grade",
                normalized_result={"hidden_tests": ["secret_grader_assertion"]},
                authority=EvidenceAuthority.CONTROLLED_REPLAY,
                recorded_at=utc_now(),
            ),
            run_id=run.run_id,
        )

        compiler = ContextCompiler(db=db, evidence_store=evidence, okf_store=okf)

        # Builder compilation: operating-standard + core/builder + stage/07-code, ZERO rubric!
        builder_pack = compiler.compile(run.run_id, "07-code", "07-code", AgentRole.BUILDER)
        assert "raildeck://playbook/operating-standard" in builder_pack.playbook_uris
        assert "raildeck://playbook/core/builder" in builder_pack.playbook_uris
        assert "raildeck://playbook/stage/07-code" in builder_pack.playbook_uris
        assert not any("rubric" in uri for uri in builder_pack.playbook_uris)
        assert all(b.kind != "validator_rubric" for b in builder_pack.context_blocks)
        all_builder_text = "\n".join(b.text for b in builder_pack.context_blocks)
        assert rubric_ev.evidence_id not in all_builder_text
        assert "ADVISORY ONLY — NON-AUTHORITATIVE" in all_builder_text
        okf_block = next(b for b in builder_pack.context_blocks if b.kind == "advisory_okf")
        assert okf_block.pinned is False
        assert okf_block.text.count("Code stage lesson") == 3

        # Determinism check: identical inputs -> identical SHA-256 fingerprint!
        builder_pack_2 = compiler.compile(run.run_id, "07-code", "07-code", "builder")
        assert builder_pack.pack_sha256 == builder_pack_2.pack_sha256

        # Validator, adjudicator, and redteam roles DO receive independent grading rubric!
        # Also verify suffixed stage_id ("07-code.initial") recalls OKF lessons tagged "07-code".
        for privileged in ("validator", "adjudicator", "redteam"):
            val_pack = compiler.compile(run.run_id, "07-code", "07-code.initial", privileged)
            assert "raildeck://playbook/rubric/07-code" in val_pack.playbook_uris
            assert any(b.kind == "validator_rubric" for b in val_pack.context_blocks)
            assert "raildeck://playbook/rubric/07-code" in val_pack.system_prompt
            val_okf = next(b for b in val_pack.context_blocks if b.kind == "advisory_okf")
            assert val_okf.text.count("Code stage lesson") == 3
    finally:
        okf.close()
        db.close()


def test_context_compiler_deterministic_crash_recovery_from_sqlite(tmp_path: Path) -> None:
    db = KernelDatabase(tmp_path / "recovery.db")
    try:
        outbox = OutboxStore(db)
        tasks = TaskStore(db, outbox)
        decisions = DecisionQueueStore(db, outbox)
        approvals = ApprovalStore(db, outbox=outbox)
        inbox = InboxStore(db, outbox)
        evidence = EvidenceStore(tmp_path / "ev", db=db)

        run, task = _make_run_and_task(
            tasks, tmp_path / "ws", run_id="run-crash", task_id="07-code", stage="07-code"
        )
        leased = tasks.lease_task(task.task_id, "worker-crashed")
        tasks.transition_task(
            task.task_id,
            TaskState.RUNNING,
            fence=LeaseFence("worker-crashed", leased.fencing_epoch),
        )
        tasks.finish_validation_and_schedule_retry(
            ValidationOutcomeInput(
                attempt=Attempt(
                    attempt_id="att_prior_fail_1",
                    task_id=task.task_id,
                    run_id=run.run_id,
                    fencing_epoch=leased.fencing_epoch,
                    content_attempt_count=1,
                    verdict=ValidationVerdict.FAIL,
                    failure_signature="AssertionError: token_refresh_expired",
                ),
                lease_owner="worker-crashed",
            )
        )

        # Seal builder evidence pointer, open+answered DoR decisions, G2 approval, and inbox.
        ev_rec = evidence.put_record(
            EvidenceRecord(
                subject={
                    "run_id": run.run_id,
                    "task_id": "06-architecture",
                    "stage": "06-architecture",
                },
                provider="raildeck.runtime.stages",
                predicate_type="raildeck.stage_output.v1",
                operation="stage:06-architecture",
                normalized_result={"summary": "Architecture approved"},
                authority=EvidenceAuthority.CONTROLLED_REPLAY,
                recorded_at=utc_now(),
            ),
            run_id=run.run_id,
        )
        decisions.ask(
            DecisionQuestion(
                question_id="q-open-1",
                run_id=run.run_id,
                stage="07-code",
                asked_by="builder",
                question="Use PostgreSQL or SQLite for session cache?",
                blocking=True,
            )
        )
        decisions.ask(
            DecisionQuestion(
                question_id="q-ans-2",
                run_id=run.run_id,
                stage="04-planning",
                asked_by="planner",
                question="Enable webhook retries?",
                blocking=False,
            )
        )
        decisions.answer("q-ans-2", answer="Yes, max 3 exponential", answered_by="pm-1")

        approvals.register_principal(PrincipalCreate("rev-1", "Reviewer", ("reviewer",), "sec1"))
        gate_digest = sha256_hex(b"arch-spec-v1")
        gate_policy = GatePolicy(
            gate_id="G1_ARCH", stage="06-architecture", required_roles=("reviewer",)
        )
        approvals.record_approval(
            ApprovalRequest(
                run_id=run.run_id,
                policy=gate_policy,
                principal_id="rev-1",
                secret="sec1",
                role="reviewer",
                artifact_digest=gate_digest,
                verdict=ValidationVerdict.PASS,
            )
        )
        inbox.send(
            InboxMessage(
                message_id="msg_unacked_1",
                run_id=run.run_id,
                sender="manager",
                recipient=task.task_id,
                direction="manager_to_agent",
                kind="whisper",
                body="Focus on idempotent retry handling first.",
            )
        )
        acked = inbox.send(
            InboxMessage(
                message_id="msg_acked_2",
                run_id=run.run_id,
                sender="manager",
                recipient=task.task_id,
                direction="manager_to_agent",
                kind="whisper",
                body="Already handled whisper.",
            )
        )
        inbox.ack(acked.message_id)

        # Simulate cold restart after crash with fresh ContextCompiler + tight compaction window!
        tight_cfg = ContextBudgetConfig(
            max_window_tokens=9_000, warn_ratio=0.70, compact_ratio=0.85, max_item_tokens=1_500
        )
        compiler = ContextCompiler(db=db, evidence_store=evidence, budget_config=tight_cfg)
        bloated_log = "NOISY_STACK_TRACE_" + ("Z" * 16_000)
        pack = compiler.compile_request(
            ContextCompileRequest(
                run_id=run.run_id,
                task_id=task.task_id,
                stage_id="07-code",
                role=AgentRole.BUILDER,
                extra_items=(ContextItem("stale_log", "log", bloated_log, pinned=False),),
            )
        )
        assert pack.pressure == "compacted"
        assert len(pack.compacted_refs) >= 1
        by_key = {b.key: b for b in pack.context_blocks}
        # Pinned governance + DoR + gate digests MUST survive compaction intact!
        assert by_key["dor_decisions"].pinned is True
        assert "q-open-1" in by_key["dor_decisions"].text
        assert "Yes, max 3 exponential" in by_key["dor_decisions"].text
        assert gate_digest in by_key["gate_digests"].text
        assert "AssertionError: token_refresh_expired" in by_key["crash_recovery_attempts"].text
        assert ev_rec.evidence_id in by_key["evidence_pointers"].text
        assert "Focus on idempotent retry handling first." in by_key["inbox_whispers"].text
        assert "Already handled whisper." not in by_key["inbox_whispers"].text
        # Bloated log evicted to sealed EvidenceRef and recoverable byte-for-byte!
        assert by_key["stale_log"].kind == "compacted_stub"
        assert by_key["stale_log"].evidence_ref is not None
        restored_log = evidence.get_bytes(by_key["stale_log"].evidence_ref.evidence_id).decode()
        assert restored_log == bloated_log
    finally:
        db.close()


def test_stage_context_packer_backward_compat_and_compiler_integration(tmp_path: Path) -> None:
    db = KernelDatabase(tmp_path / "packer.db")
    try:
        evidence = EvidenceStore(tmp_path / "ev", db=db)
        delivery = DeliveryBudgeter(evidence)
        tasks = TaskStore(db)
        run, builder_task = _make_run_and_task(
            tasks, tmp_path / "ws", run_id="run-pack", task_id="07-code", stage="07-code"
        )
        val_task = tasks.create_task(
            Task(
                task_id="08-testing",
                run_id=run.run_id,
                stage="08-testing",
                role=AgentRole.VALIDATOR,
                title="Validate implementation",
                budget_ceiling=run.budget_ceiling,
            )
        )
        art = evidence.put_record(
            EvidenceRecord(
                subject={"run_id": run.run_id, "task_id": "04-planning", "stage": "04-planning"},
                provider="raildeck.runtime.stages",
                predicate_type="raildeck.stage_output.v1",
                operation="stage:04-planning",
                normalized_result={"plan": "Ship feature", "validator_rubric": "STRIP_ME"},
                authority=EvidenceAuthority.CONTROLLED_REPLAY,
                recorded_at=utc_now(),
            ),
            run_id=run.run_id,
        )

        # 1. Legacy StageContextPacker without compiler remains 100% backward compatible.
        legacy_packer = StageContextPacker(evidence, delivery)
        legacy_ctx = legacy_packer.pack(builder_task, [art.evidence_id])
        assert legacy_ctx.compiled_pack is None
        assert art.evidence_id in legacy_ctx.allowed_evidence_ids

        # 2. Integrated StageContextPacker attaches CompiledContextPack with #483 enforcement.
        compiler = ContextCompiler(db=db, evidence_store=evidence)
        modern_packer = StageContextPacker(evidence, delivery, compiler=compiler)
        b_ctx = modern_packer.pack(
            builder_task, [art.evidence_id], ancestor_stages=("04-planning",)
        )
        assert b_ctx.compiled_pack is not None
        assert "raildeck://playbook/stage/07-code" in b_ctx.compiled_pack.playbook_uris
        assert not any("rubric" in u for u in b_ctx.compiled_pack.playbook_uris)
        assert "STRIP_ME" not in "\n".join(b.text for b in b_ctx.compiled_pack.context_blocks)

        v_ctx = legacy_packer.pack_compiled(val_task, [art.evidence_id], compiler=compiler)
        assert v_ctx.compiled_pack is not None
        assert "raildeck://playbook/rubric/08-testing" in v_ctx.compiled_pack.playbook_uris
    finally:
        db.close()


async def test_llm_step_executor_jit_playbook_injection_and_between_turn_compaction(
    tmp_path: Path,
) -> None:
    db = KernelDatabase(tmp_path / "llm.db")
    okf = OkfKnowledgeStore(tmp_path / "okf.db")
    try:
        tasks = TaskStore(db)
        inbox = InboxStore(db)
        evidence = EvidenceStore(tmp_path / "ev", db=db)
        ws = tmp_path / "ws"
        run, task = _make_run_and_task(
            tasks, ws, run_id="run-llm-ctx", task_id="07-code", stage="07-code"
        )
        leased = tasks.lease_task(task.task_id, "worker-llm")
        okf.record(
            OkfEntry(
                run_id=run.run_id,
                evidence_id=f"ev_{sha256_hex(b'okf-llm')}",
                actor="manager",
                source_kind="manager_whisper",
                title="Prefer atomic writes",
                body="During 07-code always use atomic writes for config updates.",
                tags=("07-code",),
            )
        )

        # Large tool outputs force ContextBudgeter.compact_messages between turns!
        huge_body_1 = "TOOL_OUTPUT_ONE_" + ("D" * 10_000)
        huge_body_2 = "TOOL_OUTPUT_TWO_" + ("E" * 10_000)

        def _fs_read(action: ToolAction) -> dict[str, Any]:
            target = str(action.arguments.get("path", ""))
            return {"content": huge_body_1 if target.endswith("one.py") else huge_body_2}

        ws_one = str(ws / "one.py")
        ws_two = str(ws / "two.py")
        transport = _ScriptedTransport([
            LlmResponse(
                content="Reading one.py",
                tool_calls=(LlmToolCall("call_1", "fs.read", {"path": ws_one}),),
                input_tokens=100,
                output_tokens=20,
            ),
            LlmResponse(
                content="Reading two.py",
                tool_calls=(LlmToolCall("call_2", "fs.read", {"path": ws_two}),),
                input_tokens=100,
                output_tokens=20,
            ),
            LlmResponse(
                content="Implemented safely with sealed evidence.",
                input_tokens=90,
                output_tokens=15,
            ),
        ])

        tight_budget = ContextBudgetConfig(
            max_window_tokens=6_500, warn_ratio=0.70, compact_ratio=0.85, max_item_tokens=1_500
        )
        compiler = ContextCompiler(
            db=db, evidence_store=evidence, okf_store=okf, budget_config=ContextBudgetConfig()
        )
        executor = LlmStepExecutor(
            transport,
            LlmExecutorConfig(
                model="gpt-context-test",
                budget_config=tight_budget,
                context_compiler=compiler,
            ),
            tools=(LlmToolSpec("fs.read", "Read file", ToolEffect.READ, handler=_fs_read),),
        )
        worker = TaskWorker(
            WorkerDeps(
                task_store=tasks,
                broker=PolicyBroker(),
                evidence_store=evidence,
                inbox_store=inbox,
                redactor=SecretRedactor(),
                registered_tools=frozenset({"fs.read"}),
            ),
            worker_id="worker-llm",
        )
        res = await worker.execute_task(run, leased, executor)
        assert res.succeeded is True
        assert res.output["compactions"] >= 1
        assert len(res.output["compacted_refs"]) >= 1
        assert "raildeck://playbook/stage/07-code" in res.output["playbook_uris"]
        assert not any("rubric" in u for u in res.output["playbook_uris"])
        assert len(res.output["context_pack_sha256"]) == 64

        first_sys = transport.requests[0].messages[0].content
        assert "raildeck://playbook/operating-standard" in first_sys
        assert "raildeck://playbook/stage/07-code" in first_sys
        assert "ADVISORY ONLY — NON-AUTHORITATIVE" in transport.requests[0].messages[1].content

        final_msgs = transport.requests[-1].messages
        assert final_msgs[0].role == "system"
        tool_msgs = [m for m in final_msgs if m.role == "tool"]
        assert len(tool_msgs) == 2
        assert tool_msgs[0].tool_call_id == "call_1"
        assert tool_msgs[0].content.startswith("[COMPACTED -> sha256:")
        assert "| use get_evidence/inspect_evidence_view]" in tool_msgs[0].content

        compacted_eid = res.output["compacted_refs"][0]
        sealed_json = json.loads(evidence.get_bytes(compacted_eid).decode("utf-8"))
        assert sealed_json["output"]["content"] == huge_body_1
    finally:
        okf.close()
        db.close()


def test_budgeter_compact_messages_preserves_pinned_and_tool_pairing(tmp_path: Path) -> None:
    db = KernelDatabase(tmp_path / "msgs.db")
    try:
        evidence = EvidenceStore(tmp_path / "ev", db=db)
        budgeter = ContextBudgeter(
            ContextBudgetConfig(max_window_tokens=300, warn_ratio=0.70, compact_ratio=0.85),
            evidence_store=evidence,
            run_id="run-msg-compact",
        )
        big_out = "BIG_TOOL_" + ("X" * 2_000)
        res = budgeter.compact_messages([
            LlmMessage(role="system", content="Pinned system rules"),
            LlmMessage(role="user", content="Pinned task objective"),
            LlmMessage(
                role="assistant",
                content="Running tool",
                tool_calls=(LlmToolCall("c1", "fs.read", {}),),
            ),
            LlmMessage(role="tool", tool_call_id="c1", name="fs.read", content=big_out),
            LlmMessage(role="user", content="Continue"),
        ])
        assert res.pressure == "compacted"
        assert res.messages[0].content == "Pinned system rules"
        assert res.messages[1].content == "Pinned task objective"
        assert res.messages[3].tool_call_id == "c1"
        assert res.messages[3].content.startswith("[COMPACTED -> sha256:")
        assert len(res.compacted_refs) == 1
        assert evidence.get_bytes(res.compacted_refs[0].evidence_id).decode("utf-8") == big_out
    finally:
        db.close()


async def test_llm_step_executor_validator_rubric_and_no_db_fixture_fallback(
    tmp_path: Path,
) -> None:
    from types import SimpleNamespace

    from raildeck.contracts import PolicyContext
    from raildeck.governance import CircuitBreaker
    from raildeck.runtime.worker import WorkerStepContext

    # 1. Validator task receives independent stage rubric; no SQLite DB wired -> graceful fallback!
    ws = tmp_path / "ws-minimal"
    ws.mkdir()
    run = Run(
        run_id="run-min", workspace_root=str(ws), spec_digest="sha256:min", stage="08-testing"
    )
    task = Task(
        task_id="08-testing",
        run_id=run.run_id,
        stage="08-testing",
        role=AgentRole.VALIDATOR,
        title="Verify test evidence",
    )
    fake_deps: Any = SimpleNamespace(task_store=SimpleNamespace(), evidence_store=None)
    step_ctx = WorkerStepContext(
        run=run,
        task=task,
        attempt_id="att_min",
        policy_ctx=PolicyContext(
            run_id=run.run_id,
            task_id=task.task_id,
            stage=task.stage,
            actor_id="val-1",
            role=AgentRole.VALIDATOR,
            workspace_root=str(ws),
        ),
        breaker=CircuitBreaker(task.budget_ceiling),
        deps=fake_deps,
        redactor=SecretRedactor(),
    )
    transport = _ScriptedTransport([LlmResponse(content="PASS with evidence", input_tokens=40)])
    executor = LlmStepExecutor(transport, LlmExecutorConfig(model="gpt-val"))
    step = await executor.execute(step_ctx)
    assert step.succeeded is True
    assert "raildeck://playbook/rubric/08-testing" in step.output["playbook_uris"]
    assert "raildeck://playbook/rubric/08-testing" in transport.requests[0].messages[0].content

    # 2. ContextCompiler(db=None) MUST preserve both pinned task_objective and pinned constraints!
    no_db_pack = ContextCompiler().compile_request(
        ContextCompileRequest(
            "r1",
            "t1",
            "07-code",
            "builder",
            task_objective="Ship patch cleanly",
            constraints=("No network", "Read only"),
        )
    )
    by_key = {b.key: b for b in no_db_pack.context_blocks}
    assert by_key["task_objective"].pinned is True
    assert "Ship patch cleanly" in by_key["task_objective"].text
    assert by_key["active_constraints"].pinned is True
    assert "No network" in by_key["active_constraints"].text
    assert "Read only" in by_key["active_constraints"].text
