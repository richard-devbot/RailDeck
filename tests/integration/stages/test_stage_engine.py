"""Integration tests for Phase 6 stage engine: DoR, adopt, context, 3-way merge, release."""

from __future__ import annotations

import json
import subprocess
import sys
from decimal import Decimal
from pathlib import Path

import pytest

from raildeck.contracts import (
    RDK_AGENT_RESULT_BUDGET_BYTES,
    AgentRole,
    BudgetCeiling,
    DecisionQuestion,
    EvidenceAuthority,
    EvidenceRecord,
    GatePolicy,
    Run,
    Task,
    TaskState,
    ToolEffect,
    ValidationVerdict,
    sha256_hex,
    utc_now,
)
from raildeck.governance import PolicyBroker
from raildeck.kernel import (
    ApprovalInvalidError,
    ApprovalRequest,
    ApprovalStore,
    DeliveryBudgeter,
    EvidenceStore,
    KernelDatabase,
    OutboxStore,
    PrincipalCreate,
    SeparationOfDutiesError,
    TaskStore,
)
from raildeck.kernel.attestation import verify_flight_recorder_bundle
from raildeck.kernel.decisions import DecisionQueueStore
from raildeck.kernel.ed25519 import Ed25519KeyPair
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
    probe_environment,
)
from raildeck.surfaces.cli.app import main as cli_main


class _RecordingStepExecutor:
    """Deterministic test StepExecutor recording executed stages and received contexts."""

    def __init__(self) -> None:
        self.executed_stages: list[str] = []
        self.received_contexts: dict[str, StageContext] = {}

    def on_stage_context(self, task_id: str, stage_ctx: StageContext) -> None:
        self.received_contexts[task_id] = stage_ctx

    async def execute(self, ctx: WorkerStepContext) -> StepResult:
        self.executed_stages.append(ctx.task.stage)
        return StepResult(
            summary=f"Completed {ctx.task.task_id}",
            succeeded=True,
            output={"stage": ctx.task.stage, "task_id": ctx.task.task_id},
        )


def _init_git_repo(repo_dir: Path) -> str:
    subprocess.run(["git", "init", "-q"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.email", "rdk@example.com"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.name", "Raildeck Test"], cwd=repo_dir, check=True)
    (repo_dir / "README.md").write_text("# Test Repo\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo_dir, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "initial"], cwd=repo_dir, check=True)
    proc = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _make_orchestrator(
    tmp_path: Path,
) -> tuple[
    KernelDatabase,
    TaskStore,
    DecisionQueueStore,
    ApprovalStore,
    EvidenceStore,
    SdlcStageOrchestrator,
]:
    db = KernelDatabase(tmp_path / "kernel.db")
    outbox = OutboxStore(db)
    task_store = TaskStore(db, outbox)
    decisions = DecisionQueueStore(db, outbox)
    approvals = ApprovalStore(db, outbox=outbox)
    evidence = EvidenceStore(tmp_path / "evidence", db=db)
    delivery = DeliveryBudgeter(evidence)
    packer = StageContextPacker(evidence, delivery)
    broker = PolicyBroker()
    worker = TaskWorker(WorkerDeps(task_store=task_store, broker=broker, evidence_store=evidence))
    validator = ValidationRunner(
        (SubprocessValidatorBackend(broker=broker, evidence_store=evidence),),
    )
    scheduler = DagScheduler(
        SchedulerDeps(task_store=task_store, worker=worker, validator=validator),
        max_concurrent=4,
    )
    release_exec = ReleaseExecutor(db, approvals, evidence)
    orchestrator = SdlcStageOrchestrator(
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
    return db, task_store, decisions, approvals, evidence, orchestrator


def _seed_sod_approvals(
    approvals: ApprovalStore,
    run_id: str,
    artifact_digest: str,
) -> None:
    approvals.register_principal(
        PrincipalCreate("builder-1", "Builder", ("builder",), "b-secret"),
    )
    approvals.register_principal(
        PrincipalCreate("reviewer-1", "Reviewer", ("reviewer",), "r-secret"),
    )
    approvals.register_principal(
        PrincipalCreate("releaser-1", "Releaser", ("release_manager",), "rel-secret"),
    )
    g2_policy = GatePolicy(
        gate_id="G2_REVIEW",
        stage="08-testing",
        required_roles=("reviewer",),
    )
    g3_policy = GatePolicy(
        gate_id="G3_RELEASE",
        stage="09-deployment",
        required_roles=("release_manager",),
        distinct_from_gates=("G2_REVIEW",),
    )
    approvals.record_approval(
        ApprovalRequest(
            run_id=run_id,
            policy=g2_policy,
            principal_id="reviewer-1",
            secret="r-secret",
            role="reviewer",
            artifact_digest=artifact_digest,
            builder_principal_id="builder-1",
            verdict=ValidationVerdict.PASS,
        )
    )
    approvals.record_approval(
        ApprovalRequest(
            run_id=run_id,
            policy=g3_policy,
            principal_id="releaser-1",
            secret="rel-secret",
            role="release_manager",
            artifact_digest=artifact_digest,
            builder_principal_id="builder-1",
            verdict=ValidationVerdict.PASS,
        )
    )


@pytest.mark.integration
def test_expand_full_15_stage_and_express_runs(tmp_path: Path) -> None:
    ws = tmp_path / "workspace"
    ws.mkdir()

    db_full, _, _, _, _, orch_full = _make_orchestrator(tmp_path / "full")
    try:
        run_full, full_tasks = orch_full.create_run(
            RunLaunchSpec(
                run_id="run-full-15",
                workspace_root=ws,
                spec_digest="sha256:spec-full",
                express=False,
                profile="business-flex",
                packs=("dor-basic",),
            )
        )
        assert run_full.run_id == "run-full-15"
        assert len(full_tasks) == 19
        assert len({t.stage for t in full_tasks}) == 15
    finally:
        db_full.close()

    db_exp, _, _, _, _, orch_exp = _make_orchestrator(tmp_path / "express")
    try:
        run_exp, exp_tasks = orch_exp.create_run(
            RunLaunchSpec(
                run_id="run-express-7",
                workspace_root=ws,
                spec_digest="sha256:spec-exp",
                express=True,
                profile="lean-mvp",
            )
        )
        assert run_exp.run_id == "run-express-7"
        assert len(exp_tasks) == 7
        assert exp_tasks[0].stage == "00-environment"
    finally:
        db_exp.close()


@pytest.mark.integration
def test_brownfield_adopt_and_env_scan_cli(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = tmp_path / "brownfield-app"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "pyproject.toml").write_text('[project]\nname = "app"\n[tool.pytest]\n', "utf-8")
    (repo / "package.json").write_text(
        json.dumps({"devDependencies": {"vitest": "^2.0.0"}, "scripts": {"test": "vitest"}}),
        "utf-8",
    )
    (repo / "tsconfig.json").write_text("{}", "utf-8")
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", "utf-8")
    (repo / ".env.example").write_text("API_KEY=\n", "utf-8")
    secret_sentinel = "SUPER_SECRET_SHOULD_NEVER_BE_READ_99999"
    (repo / ".env").write_text(f"API_KEY={secret_sentinel}\n", "utf-8")
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "add project"], cwd=repo, check=True)

    direct = probe_environment(repo)
    assert direct.git_clean is True
    assert "python" in direct.detected_languages
    assert "typescript" in direct.detected_languages
    assert "pytest" in direct.test_commands
    assert "vitest" in direct.test_commands
    assert direct.capabilities["ci"] is True
    assert direct.capabilities["env_example"] is True
    assert direct.recommended_profile == "enterprise-webapp"

    # Dirty the working tree and exercise `rdk adopt --json` + `rdk env-scan --json`.
    (repo / "untracked.py").write_text("x = 1\n", "utf-8")
    rc = cli_main(["adopt", "--workspace", str(repo), "--json"])
    assert rc == 0
    adopt_out = capsys.readouterr().out
    assert secret_sentinel not in adopt_out
    adopt_data = json.loads(adopt_out)
    assert adopt_data["git_clean"] is False
    assert adopt_data["recommended_profile"] == "enterprise-webapp"
    assert "dor-enterprise" in adopt_data["recommended_packs"]
    assert "untrusted-pr-gate" in adopt_data["recommended_packs"]

    rc_scan = cli_main(["env-scan", "--workspace", str(repo), "--json"])
    assert rc_scan == 0
    scan_data = json.loads(capsys.readouterr().out)
    assert "recommended_packs" not in scan_data
    assert scan_data["workspace_root"] == str(repo.resolve())


@pytest.mark.integration
async def test_dor_decision_queue_blocks_planning_until_answered(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    db, task_store, decisions, approvals, _, orchestrator = _make_orchestrator(tmp_path / "run")
    try:
        run_id = "run-dor-gate"
        orchestrator.create_run(
            RunLaunchSpec(
                run_id=run_id,
                workspace_root=ws,
                spec_digest="sha256:dor",
                express=True,
                profile="business-flex",
            )
        )
        q = decisions.ask(
            DecisionQuestion(
                question_id="q-dor-001",
                run_id=run_id,
                stage="04-planning",
                asked_by="02-requirements",
                question="Should billing use Stripe or invoice-only?",
                blocking=True,
            )
        )
        assert q.answer is None
        assert decisions.is_stage_blocked(run_id, "04-planning") is True
        assert len(decisions.list_questions(run_id, only_open=True, stage="04-planning")) == 1

        # Seed valid G2/G3 approvals so once planning unblocks, 09-deployment also completes.
        artifact_digest = sha256_hex(b"release-bundle-dor")
        _seed_sod_approvals(approvals, run_id, artifact_digest)
        release_key = Ed25519KeyPair.generate()
        release_req = ReleaseRequest(
            run_id=run_id,
            target="simulated",
            ref_name="v1.0.0-dor",
            artifact_digest=artifact_digest,
            builder_principal_id="builder-1",
            signing_key=release_key,
        )

        executor = _RecordingStepExecutor()
        first_pass = await orchestrator.run(run_id, executor, release_request=release_req)
        assert first_pass.scheduler_result.run.state is TaskState.INPUT_REQUIRED
        planning_task = task_store.get_task("04-planning")
        assert planning_task.state is TaskState.INPUT_REQUIRED
        assert "04-planning" in first_pass.scheduler_result.suspended_tasks
        assert task_store.get_task("00-environment").state is TaskState.SUCCEEDED
        assert task_store.get_task("07-code").state is TaskState.QUEUED

        # Answer DoR question: unblocks 04-planning without touching approvals.
        before_approvals = len(approvals.list_approvals(run_id))
        answered = decisions.answer(
            "q-dor-001",
            answer="Use Stripe Checkout with webhook verification",
            answered_by="product-owner",
        )
        assert answered.answered_by == "product-owner"
        assert answered.answered_at is not None
        assert decisions.is_stage_blocked(run_id, "04-planning") is False
        assert len(decisions.list_questions(run_id, only_open=True)) == 0
        assert len(approvals.list_approvals(run_id)) == before_approvals

        events = [e.event_type for e in OutboxStore(db).list_events(run_id, limit=200)]
        assert "decision.asked" in events
        assert "decision.answered" in events

        second_pass = await orchestrator.run(run_id, executor, release_request=release_req)
        assert second_pass.scheduler_result.run.state is TaskState.SUCCEEDED
        assert task_store.get_task("04-planning").state is TaskState.SUCCEEDED
        assert task_store.get_task("09-deployment").state is TaskState.SUCCEEDED
        assert second_pass.release_receipt is not None
        assert second_pass.release_attestation is not None
        verify = verify_flight_recorder_bundle(
            second_pass.release_attestation,
            public_key_hex=release_key.public_key_hex,
        )
        assert verify.ok is True
    finally:
        db.close()


@pytest.mark.integration
def test_stage_context_packer_bounds_rubric_isolation_and_scoped_read(tmp_path: Path) -> None:
    db = KernelDatabase(tmp_path / "ctx.db")
    try:
        evidence = EvidenceStore(tmp_path / "ev", db=db)
        delivery = DeliveryBudgeter(evidence)
        packer = StageContextPacker(evidence, delivery)

        allowed_rec = evidence.put_record(
            EvidenceRecord(
                subject={"run_id": "run-ctx", "task_id": "04-planning", "stage": "04-planning"},
                provider="raildeck.runtime.stages",
                predicate_type="raildeck.stage_output.v1",
                operation="stage:04-planning",
                normalized_result={
                    "plan": "A" * 40_000,
                    "validator_rubric": "SECRET_RUBRIC_MUST_BE_STRIPPED",
                },
                authority=EvidenceAuthority.CONTROLLED_REPLAY,
                recorded_at=utc_now(),
            ),
            run_id="run-ctx",
        )
        rubric_rec = evidence.put_record(
            EvidenceRecord(
                subject={
                    "run_id": "run-ctx",
                    "task_id": "08-testing",
                    "stage": "08-testing",
                    "role": "validator",
                    "visibility": "validator_only",
                },
                provider="raildeck.validator.rubric",
                predicate_type="raildeck.validator_rubric.v1",
                operation="rubric:load",
                normalized_result={"hidden_tests": ["secret_assertion_1"]},
                authority=EvidenceAuthority.CONTROLLED_REPLAY,
                recorded_at=utc_now(),
            ),
            run_id="run-ctx",
        )
        out_of_scope_rec = evidence.put_record(
            EvidenceRecord(
                subject={"run_id": "run-ctx", "task_id": "99-other", "stage": "99-other"},
                provider="raildeck.runtime.stages",
                predicate_type="raildeck.stage_output.v1",
                operation="stage:other",
                normalized_result={"secret": "not-an-ancestor"},
                authority=EvidenceAuthority.CONTROLLED_REPLAY,
                recorded_at=utc_now(),
            ),
            run_id="run-ctx",
        )

        builder_task = Task(
            task_id="07-code",
            run_id="run-ctx",
            stage="07-code",
            role=AgentRole.BUILDER,
            title="Implement feature",
            depends_on=("04-planning",),
        )
        ctx = packer.pack(
            builder_task,
            [allowed_rec.evidence_id, rubric_rec.evidence_id],
            ancestor_stages=("04-planning",),
        )
        assert ctx.total_bytes <= RDK_AGENT_RESULT_BUDGET_BYTES
        assert ctx.truncated is True
        assert allowed_rec.evidence_id in ctx.allowed_evidence_ids
        assert rubric_rec.evidence_id not in ctx.allowed_evidence_ids
        serialized_artifacts = json.dumps(list(ctx.artifacts))
        assert "SECRET_RUBRIC_MUST_BE_STRIPPED" not in serialized_artifacts
        assert "secret_assertion_1" not in serialized_artifacts

        page1 = packer.read_evidence(
            allowed_rec.evidence_id,
            allowed_ids=ctx.allowed_evidence_ids,
            offset=0,
            limit=4_096,
        )
        assert page1.truncated is True
        assert page1.byte_length <= 4_096
        assert page1.next_cursor is not None

        with pytest.raises(EvidenceScopeError):
            packer.read_evidence(
                out_of_scope_rec.evidence_id,
                allowed_ids=ctx.allowed_evidence_ids,
            )
        with pytest.raises(EvidenceScopeError):
            packer.read_evidence(
                rubric_rec.evidence_id,
                allowed_ids=ctx.allowed_evidence_ids,
            )
    finally:
        db.close()


@pytest.mark.integration
def test_code_decompose_cap_r8_and_three_way_merge() -> None:
    parent = Task(
        task_id="07-code",
        run_id="run-code",
        stage="07-code",
        role=AgentRole.BUILDER,
        title="Code implementation",
        depends_on=("06-architecture",),
        budget_ceiling=BudgetCeiling(
            max_cost_usd=Decimal("5.00"),
            max_tokens=100_000,
            allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE, ToolEffect.EXEC}),
            allowed_paths=("src/app.py", "src/util.py"),
        ),
    )
    specs = [
        SubtaskSpec(
            subtask_id=f"part{i}",
            title=f"Part {i}",
            allowed_paths=("src/app.py",),
            budget_ceiling=BudgetCeiling(
                max_cost_usd=Decimal("1.00"),
                max_tokens=20_000,
                allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE}),
                allowed_paths=("src/app.py",),
            ),
        )
        for i in range(1, 9)
    ]
    children = decompose_code_task(parent, specs)
    assert len(children) == 8
    assert children[0].task_id == "07-code.part1"
    assert all(c.budget_ceiling.fits_within(parent.budget_ceiling) for c in children)

    with pytest.raises(ValueError, match="hard cap 8"):
        decompose_code_task(parent, [*specs, SubtaskSpec(subtask_id="part9", title="Overflow")])

    with pytest.raises(CeilingWideningError):
        decompose_code_task(
            parent,
            [
                SubtaskSpec(
                    subtask_id="bad",
                    title="Tries network widening",
                    budget_ceiling=BudgetCeiling(
                        max_cost_usd=Decimal("1.00"),
                        allowed_effects=frozenset({ToolEffect.READ, ToolEffect.NETWORK}),
                        allowed_paths=("src/app.py",),
                    ),
                )
            ],
        )

    base = {"src/app.py": "line1\nline2\nline3\nline4\nline5\n"}
    clean = fold_change_three_way(
        base,
        {
            "branch-a": {
                "src/app.py": "LINE1_A\nline2\nline3\nline4\nline5\n",
                "src/new_a.py": "a = 1\n",
            },
            "branch-b": {
                "src/app.py": "line1\nline2\nline3\nline4\nLINE5_B\n",
                "src/new_b.py": "b = 2\n",
            },
        },
    )
    assert clean.ok is True
    assert clean.conflicts == ()
    assert clean.merged_files["src/app.py"] == "LINE1_A\nline2\nline3\nline4\nLINE5_B\n"
    assert clean.merged_files["src/new_a.py"] == "a = 1\n"
    assert clean.merged_files["src/new_b.py"] == "b = 2\n"

    collision = fold_change_three_way(
        base,
        {
            "branch-a": {"src/app.py": "line1\nALPHA\nline3\nline4\nline5\n"},
            "branch-b": {"src/app.py": "line1\nBETA\nline3\nline4\nline5\n"},
        },
    )
    assert collision.ok is False
    assert len(collision.conflicts) == 1
    assert collision.conflicts[0].path == "src/app.py"
    assert set(collision.conflicts[0].branches) == {"branch-a", "branch-b"}
    assert collision.conflicts[0].base_span == (1, 2)
    assert collision.merged_files["src/app.py"] == base["src/app.py"]


@pytest.mark.integration
def test_release_executor_sod_enforcement_local_tag_and_dsse_attestation(tmp_path: Path) -> None:
    repo = tmp_path / "release-repo"
    repo.mkdir()
    head_sha = _init_git_repo(repo)

    db = KernelDatabase(tmp_path / "rel.db")
    try:
        outbox = OutboxStore(db)
        tasks = TaskStore(db, outbox)
        approvals = ApprovalStore(db, outbox=outbox)
        evidence = EvidenceStore(tmp_path / "ev", db=db)
        executor = ReleaseExecutor(db, approvals, evidence)

        run_id = "run-release-sod"
        tasks.create_run(
            Run(
                run_id=run_id,
                workspace_root=str(repo),
                spec_digest="sha256:rel-spec",
                stage="09-deployment",
            )
        )
        digest = sha256_hex(b"verified-artifact-v1")
        key = Ed25519KeyPair.generate()

        # 1. Missing G3_RELEASE approval -> rejected.
        with pytest.raises(ApprovalInvalidError):
            executor.execute(
                ReleaseRequest(
                    run_id=run_id,
                    target="local-tag",
                    ref_name="v0.1.0",
                    artifact_digest=digest,
                    workspace_root=repo,
                    builder_principal_id="builder-1",
                    signing_key=key,
                )
            )

        # 2. Register principals; record G3_RELEASE WITHOUT G2_REVIEW -> SoD error.
        approvals.register_principal(PrincipalCreate("builder-1", "B", ("builder",), "b-sec"))
        approvals.register_principal(
            PrincipalCreate("reviewer-1", "R", ("reviewer", "release_manager"), "r-sec"),
        )
        approvals.register_principal(
            PrincipalCreate("releaser-1", "Rel", ("release_manager",), "rel-sec"),
        )
        g3_no_distinct = GatePolicy(
            gate_id="G3_RELEASE",
            stage="09-deployment",
            required_roles=("release_manager",),
        )
        approvals.record_approval(
            ApprovalRequest(
                run_id=run_id,
                policy=g3_no_distinct,
                principal_id="reviewer-1",
                secret="r-sec",
                role="release_manager",
                artifact_digest=digest,
                verdict=ValidationVerdict.PASS,
            )
        )
        with pytest.raises(SeparationOfDutiesError, match="G2_REVIEW"):
            executor.execute(
                ReleaseRequest(
                    run_id=run_id,
                    target="local-tag",
                    ref_name="v0.1.0",
                    artifact_digest=digest,
                    workspace_root=repo,
                    builder_principal_id="builder-1",
                    signing_key=key,
                )
            )

        # 3. Record G2_REVIEW by the SAME principal as G3_RELEASE -> SoD error!
        approvals.record_approval(
            ApprovalRequest(
                run_id=run_id,
                policy=GatePolicy(gate_id="G2_REVIEW", stage="08-testing"),
                principal_id="reviewer-1",
                secret="r-sec",
                role="reviewer",
                artifact_digest=digest,
                verdict=ValidationVerdict.PASS,
            )
        )
        with pytest.raises(SeparationOfDutiesError, match="must differ from G2_REVIEW"):
            executor.execute(
                ReleaseRequest(
                    run_id=run_id,
                    target="local-tag",
                    ref_name="v0.1.0",
                    artifact_digest=digest,
                    workspace_root=repo,
                    builder_principal_id="builder-1",
                    signing_key=key,
                )
            )

        # 4. Record distinct G3_RELEASE by releaser-1 -> succeeds, creates git tag + verified DSSE!
        approvals.record_approval(
            ApprovalRequest(
                run_id=run_id,
                policy=GatePolicy(
                    gate_id="G3_RELEASE",
                    stage="09-deployment",
                    required_roles=("release_manager",),
                    distinct_from_gates=("G2_REVIEW",),
                ),
                principal_id="releaser-1",
                secret="rel-sec",
                role="release_manager",
                artifact_digest=digest,
                builder_principal_id="builder-1",
                verdict=ValidationVerdict.PASS,
            )
        )
        # Digest mismatch still refused!
        with pytest.raises(ApprovalInvalidError):
            executor.execute(
                ReleaseRequest(
                    run_id=run_id,
                    target="local-tag",
                    ref_name="v0.1.0",
                    artifact_digest="sha256:tampered",
                    workspace_root=repo,
                    builder_principal_id="builder-1",
                    signing_key=key,
                )
            )

        receipt, bundle = executor.execute_with_attestation(
            ReleaseRequest(
                run_id=run_id,
                target="local-tag",
                ref_name="v0.1.0",
                artifact_digest=digest,
                workspace_root=repo,
                builder_principal_id="builder-1",
                signing_key=key,
            )
        )
        assert receipt.target == "local-tag"
        assert receipt.ref_name == "v0.1.0"
        assert receipt.commit_sha == head_sha
        verify = verify_flight_recorder_bundle(bundle, public_key_hex=key.public_key_hex)
        assert verify.ok is True
        assert verify.statement_digest == receipt.attestation_digest

        tag_check = subprocess.run(
            ["git", "rev-parse", "refs/tags/v0.1.0"],
            cwd=repo,
            capture_output=True,
            text=True,
            check=True,
        )
        assert tag_check.stdout.strip() == head_sha

        # Create-only tag protection: re-running same tag refuses to overwrite.
        with pytest.raises(ReleaseExecutionError, match="already exists"):
            executor.execute(
                ReleaseRequest(
                    run_id=run_id,
                    target="local-tag",
                    ref_name="v0.1.0",
                    artifact_digest=digest,
                    workspace_root=repo,
                    builder_principal_id="builder-1",
                    signing_key=key,
                )
            )

        # 5. Digest-mismatched G2_REVIEW blocks release even if G3_RELEASE matches new digest.
        new_digest = sha256_hex(b"verified-artifact-v2")
        approvals.record_approval(
            ApprovalRequest(
                run_id=run_id,
                policy=GatePolicy(
                    gate_id="G3_RELEASE",
                    stage="09-deployment",
                    required_roles=("release_manager",),
                    distinct_from_gates=("G2_REVIEW",),
                ),
                principal_id="releaser-1",
                secret="rel-sec",
                role="release_manager",
                artifact_digest=new_digest,
                builder_principal_id="builder-1",
                verdict=ValidationVerdict.PASS,
            )
        )
        with pytest.raises(ApprovalInvalidError, match="G2_REVIEW"):
            executor.execute(
                ReleaseRequest(
                    run_id=run_id,
                    target="simulated",
                    ref_name="v0.2.0",
                    artifact_digest=new_digest,
                    workspace_root=repo,
                    builder_principal_id="builder-1",
                    signing_key=key,
                )
            )

        # 6. Later G2_REVIEW rejection overrides earlier approval and blocks release.
        approvals.record_approval(
            ApprovalRequest(
                run_id=run_id,
                policy=GatePolicy(gate_id="G2_REVIEW", stage="08-testing"),
                principal_id="reviewer-1",
                secret="r-sec",
                role="reviewer",
                artifact_digest=new_digest,
                decision="rejected",
                reason="Critical regression found",
            )
        )
        with pytest.raises(ApprovalInvalidError, match="rejected"):
            executor.execute(
                ReleaseRequest(
                    run_id=run_id,
                    target="simulated",
                    ref_name="v0.2.0",
                    artifact_digest=new_digest,
                    workspace_root=repo,
                    builder_principal_id="builder-1",
                    signing_key=key,
                )
            )
    finally:
        db.close()


@pytest.mark.integration
def test_release_executor_wave_c2_server_builders_aliases_verify_gates_and_operator_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from raildeck.contracts import InboxMessage
    from raildeck.kernel.ed25519 import load_or_create_operator_key
    from raildeck.kernel.inbox import InboxStore

    op_key_path = tmp_path / "keys" / "operator.json"
    monkeypatch.setenv("RDK_OPERATOR_KEY_PATH", str(op_key_path))

    db, tasks, _, approvals, evidence, _ = _make_orchestrator(tmp_path / "state")
    try:
        run_id = "run-rel-c2"
        digest = sha256_hex(b"release-artifact-c2")
        tasks.create_run(
            Run(
                run_id=run_id,
                workspace_root=str(tmp_path),
                spec_digest=digest,
                stage="09-deployment",
            )
        )
        inbox = InboxStore(db)
        approvals.register_principal(PrincipalCreate("ext-coder", "Ext", ("reviewer",), "p1"))
        approvals.register_principal(PrincipalCreate("rev-2", "Rev2", ("reviewer",), "p2"))
        approvals.register_principal(PrincipalCreate("rel-2", "Rel2", ("releaser",), "p3"))

        # Record G2 alias with ext-coder, then reveal ext-coder as inbox builder -> blocked!
        approvals.record_approval(
            ApprovalRequest(
                run_id=run_id,
                policy=GatePolicy(
                    gate_id="G2",
                    stage="review",
                    required_roles=("reviewer",),
                    forbid_builder_self_approval=False,
                ),
                principal_id="ext-coder",
                secret="p1",
                role="reviewer",
                artifact_digest=digest,
                verdict=ValidationVerdict.PASS,
            )
        )
        approvals.record_approval(
            ApprovalRequest(
                run_id=run_id,
                policy=GatePolicy(
                    gate_id="G3",
                    stage="release",
                    required_roles=("releaser",),
                    distinct_from_gates=("G2",),
                ),
                principal_id="rel-2",
                secret="p3",
                role="releaser",
                artifact_digest=digest,
                verdict=ValidationVerdict.PASS,
            )
        )
        inbox.send(
            InboxMessage(
                message_id="msg-rel-sub",
                run_id=run_id,
                sender="ext-coder",
                recipient="orchestrator",
                direction="agent_to_manager",
                kind="status",
                body="Submitted code",
                payload={"kind": "harness_submission"},
            )
        )
        executor = ReleaseExecutor(db, approvals, evidence)
        with pytest.raises(SeparationOfDutiesError, match="Builder ext-coder"):
            executor.verify_deployment_gates(run_id)

        # Clean run with canonical G2 + G3 aliases verifies and signs with persisted operator key.
        run_ok = "run-rel-c2-ok"
        tasks.create_run(
            Run(
                run_id=run_ok,
                workspace_root=str(tmp_path),
                spec_digest=digest,
                stage="09-deployment",
            )
        )
        approvals.record_approval(
            ApprovalRequest(
                run_id=run_ok,
                policy=GatePolicy(gate_id="G2", stage="review", required_roles=("reviewer",)),
                principal_id="rev-2",
                secret="p2",
                role="reviewer",
                artifact_digest=digest,
                verdict=ValidationVerdict.PASS,
            )
        )
        approvals.record_approval(
            ApprovalRequest(
                run_id=run_ok,
                policy=GatePolicy(
                    gate_id="G3",
                    stage="release",
                    required_roles=("releaser",),
                    distinct_from_gates=("G2",),
                ),
                principal_id="rel-2",
                secret="p3",
                role="releaser",
                artifact_digest=digest,
                verdict=ValidationVerdict.PASS,
            )
        )
        g2_ok, g3_ok = executor.verify_deployment_gates(run_ok)
        assert g2_ok.principal_id == "rev-2" and g3_ok.principal_id == "rel-2"

        receipt, bundle = executor.execute_with_attestation(
            ReleaseRequest(
                run_id=run_ok,
                target="simulated",
                ref_name="v0.9.0",
                artifact_digest=digest,
            )
        )
        assert receipt.approval_id == g3_ok.approval_id
        assert op_key_path.is_file()
        persisted_key = load_or_create_operator_key(op_key_path)
        assert verify_flight_recorder_bundle(
            bundle, public_key_hex=persisted_key.public_key_hex
        ).ok is True
    finally:
        db.close()


@pytest.mark.integration
def test_adopt_cmd_keeps_cli_cold_start_fast() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, time; t0 = time.perf_counter(); "
                "from raildeck.surfaces.cli.app import build_parser; "
                "build_parser(); "
                "ms = (time.perf_counter() - t0) * 1000; "
                "loaded = [m for m in ('raildeck.runtime', 'raildeck.kernel', 'pydantic') "
                "if m in sys.modules]; "
                "print(f'{ms:.1f}|{loaded}')"
            ),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    ms_str, loaded_str = proc.stdout.strip().split("|", 1)
    assert loaded_str == "[]"
    assert float(ms_str) < 150.0
