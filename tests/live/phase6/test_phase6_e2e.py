"""Live Phase 6 Hard Mechanical Exit Gate E2E suite proving all 5 pillars end-to-end."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import socket
import stat
import subprocess
import sys
import time
from collections.abc import Callable
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    RDK_AGENT_RESULT_BUDGET_BYTES,
    AgentRole,
    AutonomyLevel,
    BudgetCeiling,
    ComputerActionKind,
    ComputerProposal,
    DecisionQuestion,
    EvidenceAuthority,
    EvidenceRecord,
    GatePolicy,
    IsolationTier,
    PolicyContext,
    Run,
    Task,
    TaskState,
    ToolEffect,
    ValidationVerdict,
    sha256_hex,
    utc_now,
)
from raildeck.governance import PolicyBroker, SecretRedactor
from raildeck.kernel import (
    ApprovalInvalidError,
    ApprovalRequest,
    ApprovalStore,
    DeliveryBudgeter,
    EvidenceStore,
    InboxStore,
    KernelDatabase,
    OutboxStore,
    PrincipalCreate,
    SeparationOfDutiesError,
    TaskStore,
)
from raildeck.kernel.attestation import verify_flight_recorder_bundle
from raildeck.kernel.decisions import DecisionQueueStore
from raildeck.kernel.ed25519 import Ed25519KeyPair
from raildeck.profiles import (
    BUSINESS_FLEX_PATH,
    GOVERNANCE_PACKS_PATH,
    SDLC15_DAG_PATH,
    expand_dag_to_tasks,
    load_business_flex_profiles,
    load_governance_packs,
    load_sdlc15_dag,
)
from raildeck.runtime import (
    DagScheduler,
    SchedulerDeps,
    StepResult,
    SubprocessValidatorBackend,
    TaskWorker,
    ValidationRunner,
    WorkerDeps,
    WorkerStepContext,
)
from raildeck.runtime.computer_use import (
    BrowserDesktopConfig,
    CdpNavigationError,
    CdpWebSocketClient,
    ComputerUseConfig,
    EffectJournal,
    GovernedComputerUseRunner,
    HeadlessBrowserDesktop,
    PipFrameStore,
    validate_navigation_url,
)
from raildeck.runtime.daemons import (
    DaemonManager,
    DaemonPolicyError,
    DaemonSpec,
    UnsafePatternError,
)
from raildeck.runtime.executors import (
    ErrorClass,
    ExternalHarnessConfig,
    ExternalHarnessStepExecutor,
    ExternalHarnessSubmission,
    HarnessAction,
    HumanSlotScheduler,
    LlmExecutorConfig,
    LlmRequest,
    LlmResponse,
    LlmStepExecutor,
    LlmToolCall,
    LlmToolSpec,
    LlmTransportError,
    PeerAntiLoopGuard,
    StallWatchdog,
    classify_error,
)
from raildeck.runtime.stages import (
    CeilingWideningError,
    EvidenceScopeError,
    OrchestratorDeps,
    ReleaseExecutionError,
    ReleaseExecutor,
    ReleaseRequest,
    RunLaunchSpec,
    SdlcStageOrchestrator,
    StageContext,
    StageContextPacker,
    SubtaskSpec,
    decompose_code_task,
    fold_change_three_way,
)
from raildeck.surfaces.hub.ws import build_handshake_response, encode_frame, read_frame

pytestmark = pytest.mark.live

_REPO_ROOT = Path(__file__).resolve().parents[3]
_RDK_BIN = Path(sys.executable).parent / "rdk"


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


async def _wait_until(predicate: Callable[[], bool], *, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() >= deadline:
            raise AssertionError("Timed out waiting for live Phase 6 async condition")
        await asyncio.sleep(0.02)


def _init_git_repo(repo_dir: Path) -> str:
    subprocess.run(["git", "init", "-q"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.email", "p6@raildeck.test"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.name", "Raildeck P6"], cwd=repo_dir, check=True)
    (repo_dir / "README.md").write_text("# Phase 6 Live Repo\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo_dir, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo_dir, check=True)
    res = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


class _RecordingExecutor:
    def __init__(self) -> None:
        self.stages: list[str] = []
        self.contexts: dict[str, StageContext] = {}

    def on_stage_context(self, task_id: str, ctx: StageContext) -> None:
        self.contexts[task_id] = ctx

    async def execute(self, ctx: WorkerStepContext) -> StepResult:
        self.stages.append(ctx.task.stage)
        return StepResult(
            summary=f"Executed {ctx.task.task_id}",
            succeeded=True,
            output={"task_id": ctx.task.task_id, "stage": ctx.task.stage},
        )


class _ScriptedTransport:
    def __init__(self, steps: list[LlmResponse | Exception]) -> None:
        self._steps = list(steps)
        self.requests: list[LlmRequest] = []

    async def complete(self, request: LlmRequest) -> LlmResponse:
        self.requests.append(request)
        step = self._steps.pop(0)
        if isinstance(step, Exception):
            raise step
        return step


class _SocketPairCdpServer:
    """Real RFC 6455 WebSocket CDP responder over an OS socketpair."""

    def __init__(self, page_url: str, page_title: str) -> None:
        self.page_url = page_url
        self.page_title = page_title
        self.commands: list[tuple[str, dict[str, Any]]] = []
        self._seq = 0
        self._ax_nodes: list[dict[str, Any]] = [
            {
                "nodeId": "1",
                "ignored": False,
                "role": {"type": "role", "value": "RootWebArea"},
                "name": {"type": "computedString", "value": "Release Console"},
                "childIds": ["2", "3", "4"],
            },
            {
                "nodeId": "2",
                "ignored": False,
                "role": {"type": "role", "value": "button"},
                "name": {"type": "computedString", "value": "Deploy Release"},
                "backendDOMNodeId": 501,
            },
            {
                "nodeId": "3",
                "ignored": False,
                "role": {"type": "role", "value": "textbox"},
                "name": {"type": "computedString", "value": "Deploy Token"},
                "backendDOMNodeId": 502,
            },
            {
                "nodeId": "4",
                "ignored": False,
                "role": {"type": "role", "value": "button"},
                "name": {"type": "computedString", "value": "Hidden Button"},
                "properties": [{"name": "hidden", "value": {"type": "boolean", "value": True}}],
                "backendDOMNodeId": 503,
            },
        ]
        # r1 center = (360, 225); r2 center = (190, 95) — deliberately NOT (100, 100).
        self._boxes: dict[int, list[float]] = {
            501: [300.0, 200.0, 420.0, 200.0, 420.0, 250.0, 300.0, 250.0],
            502: [70.0, 75.0, 310.0, 75.0, 310.0, 115.0, 70.0, 115.0],
        }

    def _reply(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        if method == "Runtime.evaluate":
            payload = json.dumps({"title": self.page_title, "url": self.page_url})
            return {"result": {"type": "string", "value": payload}}
        if method == "Accessibility.getFullAXTree":
            return {"nodes": self._ax_nodes}
        if method == "DOM.getBoxModel":
            quad = self._boxes.get(int(params.get("backendNodeId", -1)))
            return {"model": {"content": quad}} if quad is not None else {}
        if method == "Page.captureScreenshot":
            self._seq += 1
            return {"data": base64.b64encode(f"png-{self._seq}".encode()).decode("ascii")}
        if method == "Page.navigate":
            self.page_url = str(params.get("url", self.page_url))
            return {"frameId": "main"}
        return {}

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = (await reader.readuntil(b"\r\n\r\n")).decode("iso-8859-1")
            ws_key = next(
                line.split(":", maxsplit=1)[1].strip()
                for line in head.split("\r\n")
                if line.lower().startswith("sec-websocket-key:")
            )
            writer.write(build_handshake_response(ws_key))
            await writer.drain()
            while True:
                frame = await read_frame(reader, require_masked=True)
                if frame is None or frame.opcode == 0x8:
                    break
                req = json.loads(frame.text())
                method = str(req["method"])
                params = dict(req.get("params") or {})
                self.commands.append((method, params))
                wire = json.dumps(
                    {"id": req["id"], "result": self._reply(method, params)}
                ).encode("utf-8")
                writer.write(encode_frame(wire, opcode=0x1))
                await writer.drain()
        finally:
            writer.close()


def test_p6_pillar1_canonical_15_stage_dag_missions_profiles_and_8_packs(tmp_path: Path) -> None:
    """Pillar 1: 19-task/15-stage DAG, 7-task express, 8 missions, 3 profiles, 8 packs."""
    full_dag = load_sdlc15_dag(express=False)
    express_dag = load_sdlc15_dag(express=True)
    profiles = load_business_flex_profiles()["profiles"]
    packs = load_governance_packs()["packs"]

    assert len(full_dag["stages"]) == 15
    assert len(full_dag["tasks"]) == 19
    assert len(full_dag["missions"]) == 8
    assert len(express_dag["tasks"]) == 7
    assert set(profiles) == {"lean-mvp", "business-flex", "enterprise-webapp"}
    assert len(packs) == 8

    # Digest tamper fails closed on every catalog JSON.
    for path, loader in (
        (SDLC15_DAG_PATH, lambda p: load_sdlc15_dag(path=p)),
        (BUSINESS_FLEX_PATH, lambda p: load_business_flex_profiles(path=p)),
        (GOVERNANCE_PACKS_PATH, lambda p: load_governance_packs(path=p)),
    ):
        tampered = tmp_path / path.name
        tampered.write_bytes(path.read_bytes() + b"\n")
        with pytest.raises(ValueError, match="Catalog digest mismatch"):
            loader(tampered)

    # Expanding every profile + all 8 packs yields topologically valid Tasks with R8 ceilings.
    for profile_id in ("lean-mvp", "business-flex", "enterprise-webapp"):
        base_tasks = expand_dag_to_tasks("run-p6-p1", express=False, profile=profile_id)
        assert len(base_tasks) == 19
        seen: set[str] = set()
        for t in base_tasks:
            assert set(t.depends_on).issubset(seen)
            seen.add(t.task_id)

        all_packs_tasks = expand_dag_to_tasks(
            "run-p6-p1",
            express=False,
            profile=profile_id,
            packs=tuple(sorted(packs)),
        )
        base_by_id = {t.task_id: t for t in base_tasks}
        for t in all_packs_tasks:
            assert t.budget_ceiling.fits_within(base_by_id[t.task_id].budget_ceiling)
            assert ToolEffect.NETWORK not in t.budget_ceiling.allowed_effects

    express_tasks = expand_dag_to_tasks("run-p6-exp", express=True, profile="lean-mvp")
    assert len(express_tasks) == 7
    seen_exp: set[str] = set()
    for t in express_tasks:
        assert set(t.depends_on).issubset(seen_exp)
        seen_exp.add(t.task_id)


def _setup_brownfield_repo(tmp_path: Path) -> tuple[Path, str, str]:
    repo = tmp_path / "brownfield"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "pyproject.toml").write_text('[project]\nname="demo"\n[tool.pytest]\n', "utf-8")
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "ci.yml").write_text("name: ci\n", "utf-8")
    (repo / ".env.example").write_text("SECRET_KEY=\n", "utf-8")
    canary = "ENV_CANARY_DO_NOT_READ_881122"
    (repo / ".env").write_text(f"SECRET_KEY={canary}\n", "utf-8")
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "brownfield files"], cwd=repo, check=True)
    head_sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, check=True
    ).stdout.strip()
    return repo, head_sha, canary


def _seed_rejected_then_approved_g2_and_g3(
    approvals: ApprovalStore,
    release_exec: ReleaseExecutor,
    release_req: ReleaseRequest,
) -> None:
    run_id = release_req.run_id
    digest = release_req.artifact_digest
    approvals.register_principal(PrincipalCreate("builder-1", "Builder", ("builder",), "b-pw"))
    approvals.register_principal(
        PrincipalCreate("reviewer-1", "Reviewer", ("reviewer",), "r-pw")
    )
    approvals.register_principal(
        PrincipalCreate("releaser-1", "Releaser", ("release_manager",), "rel-pw")
    )
    g2_pol = GatePolicy(gate_id="G2_REVIEW", stage="08-testing", required_roles=("reviewer",))
    g3_pol = GatePolicy(
        gate_id="G3_RELEASE",
        stage="09-deployment",
        required_roles=("release_manager",),
        distinct_from_gates=("G2_REVIEW",),
    )
    # First approve G2, then reject G2, then approve G3 -> ReleaseExecutor MUST refuse!
    for decision, reason in (("approved", ""), ("rejected", "Found regression")):
        approvals.record_approval(
            ApprovalRequest(
                run_id=run_id,
                policy=g2_pol,
                principal_id="reviewer-1",
                secret="r-pw",
                role="reviewer",
                artifact_digest=digest,
                decision=decision,
                reason=reason,
                builder_principal_id="builder-1",
                verdict=ValidationVerdict.PASS,
            )
        )
    approvals.record_approval(
        ApprovalRequest(
            run_id=run_id,
            policy=g3_pol,
            principal_id="releaser-1",
            secret="rel-pw",
            role="release_manager",
            artifact_digest=digest,
            builder_principal_id="builder-1",
            verdict=ValidationVerdict.PASS,
        )
    )
    with pytest.raises((ApprovalInvalidError, SeparationOfDutiesError)):
        release_exec.execute(release_req)

    # Re-approve G2_REVIEW for the exact artifact_digest so release can proceed.
    approvals.record_approval(
        ApprovalRequest(
            run_id=run_id,
            policy=g2_pol,
            principal_id="reviewer-1",
            secret="r-pw",
            role="reviewer",
            artifact_digest=digest,
            decision="approved",
            builder_principal_id="builder-1",
            verdict=ValidationVerdict.PASS,
        )
    )


def _assert_adopt_cli_ok(repo: Path, canary: str) -> None:
    proc = subprocess.run(
        [str(_RDK_BIN), "adopt", "--workspace", str(repo), "--json"],
        cwd=_REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert canary not in proc.stdout
    adopt_json = json.loads(proc.stdout)
    assert adopt_json["git_clean"] is True
    assert "python" in adopt_json["detected_languages"]
    assert "pytest" in adopt_json["test_commands"]
    assert adopt_json["recommended_profile"] in {"business-flex", "enterprise-webapp"}
    assert len(adopt_json["recommended_packs"]) >= 1


async def test_p6_pillar2a_adopt_dor_context_and_release_sod(tmp_path: Path) -> None:
    """Pillar 2a: `rdk adopt --json`, DoR queue, scoped read_evidence, G3 SoD + DSSE."""
    repo, head_sha, canary = _setup_brownfield_repo(tmp_path)
    _assert_adopt_cli_ok(repo, canary)

    db = KernelDatabase(tmp_path / "kernel.db")
    try:
        outbox = OutboxStore(db)
        task_store, decisions = TaskStore(db, outbox), DecisionQueueStore(db, outbox)
        approvals = ApprovalStore(db, outbox=outbox)
        evidence = EvidenceStore(tmp_path / "evidence", db=db)
        packer = StageContextPacker(evidence, DeliveryBudgeter(evidence))
        broker = PolicyBroker()
        worker = TaskWorker(
            WorkerDeps(task_store=task_store, broker=broker, evidence_store=evidence)
        )
        validator = ValidationRunner(
            (SubprocessValidatorBackend(broker=broker, evidence_store=evidence),)
        )
        scheduler = DagScheduler(SchedulerDeps(task_store, worker, validator), max_concurrent=4)
        release_exec = ReleaseExecutor(db, approvals, evidence)
        orch = SdlcStageOrchestrator(
            OrchestratorDeps(
                db=db,
                task_store=task_store,
                decisions=decisions,
                evidence_store=evidence,
                context_packer=packer,
                scheduler=scheduler,
                release_executor=release_exec,
            )
        )

        run_id = "run-p6-stage-e2e"
        orch.create_run(
            RunLaunchSpec(
                run_id=run_id,
                workspace_root=repo,
                spec_digest="sha256:p6-spec",
                express=True,
                profile="business-flex",
            )
        )
        decisions.ask(
            DecisionQuestion(
                question_id="q-p6-dor",
                run_id=run_id,
                stage="04-planning",
                asked_by="02-requirements",
                question="Confirm PostgreSQL vs SQLite for production?",
                blocking=True,
            )
        )
        assert decisions.is_stage_blocked(run_id, "04-planning") is True

        key = Ed25519KeyPair.generate()
        release_req = ReleaseRequest(
            run_id=run_id,
            target="local-tag",
            ref_name="v0.6.0-live",
            artifact_digest=sha256_hex(b"p6-release-artifact"),
            workspace_root=repo,
            builder_principal_id="builder-1",
            signing_key=key,
        )
        _seed_rejected_then_approved_g2_and_g3(approvals, release_exec, release_req)

        rec_exec = _RecordingExecutor()
        pass1 = await orch.run(run_id, rec_exec, release_request=release_req)
        assert pass1.scheduler_result.run.state is TaskState.INPUT_REQUIRED
        assert task_store.get_task("04-planning").state is TaskState.INPUT_REQUIRED

        decisions.answer("q-p6-dor", answer="Use SQLite WAL locally", answered_by="tech-lead")
        assert decisions.is_stage_blocked(run_id, "04-planning") is False

        pass2 = await orch.run(run_id, rec_exec, release_request=release_req)
        assert pass2.scheduler_result.run.state is TaskState.SUCCEEDED
        assert pass2.release_receipt is not None
        assert pass2.release_receipt.commit_sha == head_sha
        assert pass2.release_attestation is not None
        ver = verify_flight_recorder_bundle(
            pass2.release_attestation, public_key_hex=key.public_key_hex
        )
        assert ver.ok is True
        assert ver.statement_digest == pass2.release_receipt.attestation_digest

        with pytest.raises(ReleaseExecutionError, match="already exists"):
            release_exec.execute(release_req)

        out_of_scope = evidence.put_record(
            EvidenceRecord(
                subject={"run_id": run_id, "task_id": "99-unrelated", "stage": "99-unrelated"},
                provider="test",
                predicate_type="raildeck.stage_output.v1",
                operation="stage:other",
                normalized_result={"secret": "forbidden"},
                authority=EvidenceAuthority.CONTROLLED_REPLAY,
                recorded_at=utc_now(),
            ),
            run_id=run_id,
        )
        code_ctx = pass2.stage_contexts["07-code"]
        assert code_ctx.total_bytes <= RDK_AGENT_RESULT_BUDGET_BYTES
        allowed_eid = next(iter(code_ctx.allowed_evidence_ids))
        assert packer.read_evidence(
            allowed_eid, allowed_ids=code_ctx.allowed_evidence_ids
        ).evidence_id == allowed_eid
        with pytest.raises(EvidenceScopeError):
            packer.read_evidence(
                out_of_scope.evidence_id, allowed_ids=code_ctx.allowed_evidence_ids
            )
    finally:
        db.close()


def test_p6_pillar2b_parallel_07_code_decompose_and_three_way_merge() -> None:
    """Pillar 2b: Parallel 07-code decomposition (R8 ceiling) + clean & conflict 3-way merge."""
    parent = Task(
        task_id="07-code",
        run_id="run-merge",
        stage="07-code",
        role=AgentRole.BUILDER,
        title="Parallel code",
        budget_ceiling=BudgetCeiling(
            max_cost_usd=Decimal("4.00"),
            allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE}),
            allowed_paths=("src/a.py", "src/b.py"),
        ),
    )
    children = decompose_code_task(
        parent,
        [
            SubtaskSpec("b1", "Branch 1", allowed_paths=("src/a.py",)),
            SubtaskSpec("b2", "Branch 2", allowed_paths=("src/b.py",)),
        ],
    )
    assert len(children) == 2
    assert all(c.budget_ceiling.fits_within(parent.budget_ceiling) for c in children)
    with pytest.raises(CeilingWideningError):
        decompose_code_task(
            parent,
            [
                SubtaskSpec(
                    "bad",
                    "Widens",
                    budget_ceiling=BudgetCeiling(
                        allowed_effects=frozenset({ToolEffect.READ, ToolEffect.NETWORK})
                    ),
                )
            ],
        )

    base = {"src/app.py": "a = 1\nb = 2\nc = 3\nd = 4\n"}
    clean = fold_change_three_way(
        base,
        {
            "b1": {"src/app.py": "a = 10\nb = 2\nc = 3\nd = 4\n", "src/x.py": "x = 1\n"},
            "b2": {"src/app.py": "a = 1\nb = 2\nc = 3\nd = 40\n", "src/y.py": "y = 2\n"},
        },
    )
    assert clean.ok is True
    assert clean.merged_files["src/app.py"] == "a = 10\nb = 2\nc = 3\nd = 40\n"
    assert clean.merged_files["src/x.py"] == "x = 1\n"
    assert clean.merged_files["src/y.py"] == "y = 2\n"

    conflict = fold_change_three_way(
        base,
        {
            "b1": {"src/app.py": "a = 1\nb = 200\nc = 3\nd = 4\n"},
            "b2": {"src/app.py": "a = 1\nb = 300\nc = 3\nd = 4\n"},
        },
    )
    assert conflict.ok is False
    assert len(conflict.conflicts) == 1
    assert conflict.conflicts[0].path == "src/app.py"
    assert conflict.merged_files["src/app.py"] == base["src/app.py"]


def test_p6_pillar3a_error_classifier_and_anti_loop_guards() -> None:
    """Pillar 3a: Billing-before-429, CONTEXT_OVERFLOW, PeerAntiLoopGuard, slots, watchdog."""
    billing = classify_error(429, '{"error":{"message":"insufficient_quota: credits exhausted"}}')
    assert billing.error_class is ErrorClass.BILLING_QUOTA
    assert billing.retryable_infra is False
    zhipu = classify_error(429, '{"code":"1308","message":"quota"}')
    assert zhipu.error_class is ErrorClass.BILLING_QUOTA
    overflow = classify_error(400, "context_length_exceeded: prompt is too long")
    assert overflow.error_class is ErrorClass.CONTEXT_OVERFLOW
    assert overflow.requires_compaction is True

    loop_guard = PeerAntiLoopGuard(max_duplicates=2, window_seconds=60.0)
    assert loop_guard.record_call("agent-1", "agent-2", {"t": 1}, now=1.0).allowed is True
    assert loop_guard.record_call("agent-2", "agent-1", {"t": 2}, now=2.0).allowed is True
    assert loop_guard.record_call("agent-1", "agent-2", {"t": 3}, now=3.0).allowed is False

    slots = HumanSlotScheduler(max_workers=3, reserved_human_slots=1)
    assert slots.try_acquire_worker("w1") is True
    assert slots.try_acquire_worker("w2") is True
    assert slots.try_acquire_worker("w3") is False
    assert slots.try_acquire_human("human-1") is True

    wd = StallWatchdog(idle_timeout_seconds=10.0)
    wd.heartbeat("t1", now=100.0)
    assert wd.is_stalled("t1", now=111.0) is True


async def test_p6_pillar3b_mode_a_and_mode_b_through_task_worker(tmp_path: Path) -> None:
    """Pillar 3b: Mode A + Mode B via real TaskWorker with compaction & tool_call.id dedup."""

    ws = tmp_path / "ws"
    ws.mkdir()
    db = KernelDatabase(tmp_path / "exec.db")
    try:
        store = TaskStore(db)
        inbox = InboxStore(db)
        evidence = EvidenceStore(tmp_path / "ev", db=db)
        ceiling = BudgetCeiling(
            allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE}),
            allowed_paths=(str(ws),),
        )
        run = store.create_run(
            Run(
                run_id="run-p6-exec",
                workspace_root=str(ws),
                spec_digest="sha256:exec",
                autonomy_level=AutonomyLevel.AUTO_PILOT,
                budget_ceiling=ceiling,
            )
        )
        deps = WorkerDeps(
            task_store=store,
            broker=PolicyBroker(),
            evidence_store=evidence,
            inbox_store=inbox,
            redactor=SecretRedactor(known_secrets=("p6-secret-token-77",)),
            registered_tools=frozenset({"fs.read"}),
        )
        worker = TaskWorker(deps, worker_id="p6-worker")

        # Mode A: ExternalHarnessStepExecutor through real TaskWorker.
        t_a = store.create_task(
            Task(
                task_id="task-mode-a",
                run_id=run.run_id,
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Mode A stage",
                budget_ceiling=ceiling,
            )
        )
        leased_a = store.lease_task(t_a.task_id, "p6-worker")
        mode_a = ExternalHarnessStepExecutor(
            config=ExternalHarnessConfig(harness_id="antigravity"),
            tool_handlers={"fs.read": lambda _a: {"data": "ok p6-secret-token-77"}},
            submission_provider=lambda assignment: ExternalHarnessSubmission(
                assignment_id=str(assignment["assignment_id"]),
                harness_id="antigravity",
                summary="Mode A finished p6-secret-token-77",
                actions=(
                    HarnessAction(
                        tool_name="fs.read",
                        effect=ToolEffect.READ,
                        target_paths=(str(ws / "demo.py"),),
                    ),
                ),
            ),
        )
        res_a = await worker.execute_task(run, leased_a, mode_a)
        assert res_a.succeeded is True
        assert "p6-secret-token-77" not in res_a.summary
        assert len(res_a.tool_calls) == 1
        assert res_a.tool_calls[0].executed is True
        # Confirm stage_assignment message landed in InboxStore per #138.
        dispatched = inbox.receive_unread(run.run_id, "harness:antigravity")
        assert len(dispatched) == 1
        assert dispatched[0].direction == "manager_to_agent"
        assert dispatched[0].kind == "status"
        assert dispatched[0].payload["event"] == "stage_assignment"

        # Mode B: LlmStepExecutor with CONTEXT_OVERFLOW compaction + duplicate tool_call.id dedup.
        t_b = store.create_task(
            Task(
                task_id="task-mode-b",
                run_id=run.run_id,
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Mode B stage",
                budget_ceiling=ceiling,
            )
        )
        leased_b = store.lease_task(t_b.task_id, "p6-worker")
        read_hits: list[str] = []
        transport = _ScriptedTransport(
            [
                LlmTransportError("context_length_exceeded: prompt is too long", status_code=400),
                LlmResponse(
                    content="Reading once",
                    tool_calls=(
                        LlmToolCall("dup_1", "fs.read", {"path": str(ws / "demo.py")}),
                        LlmToolCall("dup_1", "fs.read", {"path": str(ws / "demo.py")}),
                    ),
                    input_tokens=50,
                    output_tokens=15,
                    cost_usd=Decimal("0.0010"),
                ),
                LlmResponse(
                    content="Mode B complete",
                    input_tokens=40,
                    output_tokens=10,
                    cost_usd=Decimal("0.0010"),
                ),
            ]
        )
        mode_b = LlmStepExecutor(
            transport,
            LlmExecutorConfig(model="p6-model", compaction_max_chars=400, max_compactions=2),
            tools=(
                LlmToolSpec(
                    "fs.read",
                    "Read file",
                    ToolEffect.READ,
                    handler=lambda a: (read_hits.append(str(a.arguments["path"])), {"ok": True})[1],
                ),
            ),
        )
        res_b = await worker.execute_task(run, leased_b, mode_b)
        assert res_b.succeeded is True
        assert read_hits == [str(ws / "demo.py")]
        assert res_b.output["compactions"] == 1
        assert res_b.output["deduped_call_ids"] == ["dup_1"]
    finally:
        db.close()


async def test_p6_pillar4_daemon_manager_logs_stdin_exit_steering_and_reap(tmp_path: Path) -> None:
    """Pillar 4: Real Python daemon, secret scrub, stdin, exit steering, tree reap."""
    planted = "rdk-live-daemon-secret-445566"
    redactor = SecretRedactor(known_secrets=(planted,))
    run_id = "run-p6-daemon"

    with KernelDatabase(tmp_path / "daemon.db") as db:
        outbox = OutboxStore(db)
        inbox = InboxStore(db, outbox=outbox)
        TaskStore(db, outbox=outbox).create_run(
            Run(run_id=run_id, workspace_root=str(tmp_path), spec_digest="sha256:dmn")
        )
        allow_ctx = PolicyContext(
            run_id=run_id,
            stage="08-testing",
            actor_id="builder-1",
            role=AgentRole.BUILDER,
            autonomy_level=AutonomyLevel.AUTO_PILOT,
            budget_ceiling=BudgetCeiling(
                allowed_effects=frozenset({ToolEffect.READ, ToolEffect.EXEC}),
                allowed_paths=(str(tmp_path),),
            ),
            workspace_root=str(tmp_path),
            registered_tools=frozenset({"daemon.start"}),
        )

        async with DaemonManager(
            PolicyBroker(),
            inbox=inbox,
            outbox=outbox,
            redactor=redactor,
            log_root=tmp_path / "logs",
        ) as manager:
            # Fail-closed R6 check.
            with pytest.raises(DaemonPolicyError):
                await manager.start(
                    DaemonSpec(argv=[sys.executable, "-c", "print(1)"], cwd=tmp_path),
                    allow_ctx.model_copy(update={"registered_tools": frozenset()}),
                )

            # 1. Interactive daemon with planted secret + stdin echo + SIGTERM-ignoring grandchild.
            pid_file = tmp_path / "pids.txt"
            gc_cmd = (
                "import signal, time; "
                "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                "time.sleep(60)"
            )
            script = (
                "import os, subprocess, sys, time; "
                f"gc = subprocess.Popen([sys.executable, '-c', {gc_cmd!r}]); "
                f"open({str(pid_file)!r}, 'w').write(f'{{os.getpid()}},{{gc.pid}}'); "
                f"print('STARTED secret={planted}', flush=True); "
                "msg = sys.stdin.readline().strip(); "
                "print(f'RECV:{msg}', flush=True); "
                "time.sleep(60)"
            )
            handle = await manager.start(
                DaemonSpec(
                    argv=[sys.executable, "-u", "-c", script],
                    name="live-echo",
                    cwd=tmp_path,
                    stdin_enabled=True,
                ),
                allow_ctx,
            )
            await _wait_until(
                lambda: "STARTED" in manager.read_logs(handle.daemon_id).text
                and pid_file.exists()
                and "," in pid_file.read_text(encoding="utf-8")
            )
            child_pid, grand_pid = (int(p) for p in pid_file.read_text("utf-8").strip().split(","))
            assert _pid_alive(child_pid) and _pid_alive(grand_pid)

            raw_disk = handle.log_path.read_text(encoding="utf-8")
            assert planted not in raw_disk
            assert "[REDACTED]" in raw_disk
            if os.name == "posix":
                assert stat.S_IMODE(handle.log_path.stat().st_mode) == 0o600

            await manager.write_stdin(handle.daemon_id, "ping-p6\n")
            await _wait_until(lambda: "RECV:ping-p6" in manager.tail_logs(handle.daemon_id).text)

            # ReDoS guard blocks both direct and nested alternation patterns.
            for evil in (r"(a+)+$", r"((a|aa))+$"):
                with pytest.raises(UnsafePatternError):
                    manager.search_logs(handle.daemon_id, evil)

            # Clean kill() reaps both child and grandchild with zero orphans.
            killed = await manager.kill(handle.daemon_id)
            assert killed.running is False
            assert killed.stopped_by_manager is True
            await asyncio.sleep(0.05)
            assert not _pid_alive(child_pid)
            assert not _pid_alive(grand_pid)

            # 2. Unexpected crash posts `daemon_exit` escalation to InboxStore.
            crash_cmd = "import sys; print('fatal', flush=True); sys.exit(7)"
            crash = await manager.start(
                DaemonSpec(
                    argv=[sys.executable, "-c", crash_cmd],
                    name="crash-daemon",
                    cwd=tmp_path,
                    recipient="manager",
                ),
                allow_ctx,
            )
            await _wait_until(lambda: len(inbox.receive_unread(run_id, "manager")) == 1)
            msgs = inbox.receive_unread(run_id, "manager")
            assert msgs[0].direction == "agent_to_manager"
            assert msgs[0].kind == "escalation"
            assert msgs[0].payload["event"] == "daemon_exit"
            assert msgs[0].payload["daemon_id"] == crash.daemon_id
            assert msgs[0].payload["returncode"] == 7


async def test_p6_pillar5_cdp_semantic_ax_tree_ssrf_and_wire_only_secret(tmp_path: Path) -> None:
    """Pillar 5: socketpair CDP AX-tree r1 coords, SSRF blocks, URL masking, wire secret."""
    secret_val = "sk-live-p6-wire-only-998877"
    server = _SocketPairCdpServer(
        page_url="https://admin:pw@console.raildeck.dev/deploy?token=urlsec&api_key=k1#jwt=f1",
        page_title="Deploy https://console.raildeck.dev/?secret=titlesec",
    )
    srv_sock, cli_sock = socket.socketpair()
    srv_sock.setblocking(False)
    cli_sock.setblocking(False)
    srv_r, srv_w = await asyncio.open_connection(sock=srv_sock)
    cli_r, cli_w = await asyncio.open_connection(sock=cli_sock)
    server_task = asyncio.create_task(server.serve(srv_r, srv_w))
    client = await CdpWebSocketClient.handshake(cli_r, cli_w, target="/devtools/page/p6")
    desktop = HeadlessBrowserDesktop(
        client,
        config=BrowserDesktopConfig(
            allowed_hosts=("console.raildeck.dev",),
            secret_resolver=lambda k: {"DEPLOY_TOKEN": secret_val}.get(k),
        ),
    )
    try:
        snap = await desktop.aobserve()
        for leaked in ("admin", "pw", "urlsec", "k1", "f1", "titlesec"):
            assert leaked not in snap.current_url
            assert leaked not in snap.observation.window_title

        elems = {el["ref"]: el for el in snap.observation.elements}
        assert set(elems) == {"r1", "r2"}
        assert elems["r1"]["name"] == "Deploy Release"

        # Click r1 -> exact DOM.getBoxModel center (360.0, 225.0), NOT hardcoded (100, 100).
        await desktop.aexecute(
            ComputerProposal(
                proposal_id="p6-click",
                run_id="run-p6-cdp",
                task_id="task-p6-cdp",
                observation_id=snap.observation.observation_id,
                kind=ComputerActionKind.CLICK,
                target_app="chromium-headless",
                target_ref="r1",
            )
        )
        mouse_events = [p for m, p in server.commands if m == "Input.dispatchMouseEvent"]
        assert (mouse_events[0]["x"], mouse_events[0]["y"]) == (360.0, 225.0)
        assert (mouse_events[0]["x"], mouse_events[0]["y"]) != (100, 100)

        # SSRF & dangerous schemes blocked before Page.navigate.
        for bad_url in (
            "http://169.254.169.254/latest/meta-data/",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "http://[::ffff:169.254.169.254]/",
            "http://2852039166/",
        ):
            with pytest.raises(CdpNavigationError):
                validate_navigation_url(bad_url)
            with pytest.raises(CdpNavigationError):
                await desktop.aexecute(
                    ComputerProposal(
                        proposal_id="p6-ssrf",
                        run_id="run-p6-cdp",
                        task_id="task-p6-cdp",
                        observation_id=snap.observation.observation_id,
                        kind=ComputerActionKind.NAVIGATE,
                        target_app="chromium-headless",
                        url=bad_url,
                    )
                )
        assert not any(m == "Page.navigate" for m, _ in server.commands)

        # Governed 5-step TYPE_TEXT with <secret:DEPLOY_TOKEN> expands wire-only.
        journal = EffectJournal(tmp_path / "effects.jsonl")
        evidence = EvidenceStore(tmp_path / "ev")
        pip = PipFrameStore(tmp_path / "pip.json")
        runner = GovernedComputerUseRunner(
            desktop,
            journal,
            config=ComputerUseConfig(desk_id="desk-p6", evidence_store=evidence, pip_store=pip),
        )
        ctx = PolicyContext(
            run_id="run-p6-cdp",
            task_id="task-p6-cdp",
            stage="09-deployment",
            actor_id="qa-agent",
            role=AgentRole.BUILDER,
            autonomy_level=AutonomyLevel.AUTO_PILOT,
            isolation_tier=IsolationTier.TIER_4_VIRTUAL_DESKTOP,
            budget_ceiling=BudgetCeiling(
                allowed_effects=frozenset({ToolEffect.READ, ToolEffect.GUI}),
                allowed_hosts=("console.raildeck.dev",),
            ),
            registered_tools=frozenset({"computer_act", "computer_observe"}),
        )
        step = await runner.run_step(
            lambda obs: ComputerProposal(
                proposal_id="p6-type",
                run_id="run-p6-cdp",
                task_id="task-p6-cdp",
                observation_id=obs.observation_id,
                kind=ComputerActionKind.TYPE_TEXT,
                target_app="chromium-headless",
                target_ref="r2",
                text="Bearer <secret:DEPLOY_TOKEN>",
            ),
            ctx,
        )
        assert step.receipt_evidence_id is not None
        inserted = [p["text"] for m, p in server.commands if m == "Input.insertText"]
        assert inserted == [f"Bearer {secret_val}"]
        assert secret_val not in str(step.proposal.model_dump())
        assert secret_val not in str(step.observation.model_dump())
        assert secret_val not in (tmp_path / "effects.jsonl").read_text("utf-8")
        assert secret_val not in (tmp_path / "pip.json").read_text("utf-8")
        assert secret_val not in evidence.get_bytes(step.receipt_evidence_id).decode("utf-8")
    finally:
        await desktop.close()
        await server_task
