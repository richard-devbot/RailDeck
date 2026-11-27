"""Phase 1 live end-to-end & security exit-gate verification across all 4 layers."""

from __future__ import annotations

import asyncio
import os
import shutil
import signal
import stat
import subprocess
import sys
from decimal import Decimal
from pathlib import Path

import pytest

from raildeck.contracts import (
    AgentRole,
    Attempt,
    AutonomyLevel,
    BudgetCeiling,
    GatePolicy,
    IsolationTier,
    PolicyContext,
    Run,
    Task,
    TaskState,
    ToolAction,
    ToolEffect,
    ValidationVerdict,
    canonical_json_bytes,
    reduce_verdicts,
)
from raildeck.governance import (
    ExtensionIsolationError,
    IsolatedExtensionRequest,
    PolicyBroker,
    SecretRedactor,
    refuse_in_process_extension,
    run_isolated_extension,
)
from raildeck.kernel import (
    ApprovalInvalidError,
    ApprovalRequest,
    ApprovalStore,
    BudgetLedger,
    DeliveryBudgeter,
    EvidenceStore,
    EvidenceTamperError,
    InboxStore,
    KernelDatabase,
    LeaseFence,
    OutboxStore,
    PrincipalCreate,
    SeparationOfDutiesError,
    TaskStore,
    ValidationOutcomeInput,
)
from raildeck.runtime import (
    DagScheduler,
    DockerValidatorBackend,
    DockerValidatorConfig,
    SchedulerDeps,
    StepResult,
    SubprocessValidatorBackend,
    TaskWorker,
    ValidationRequest,
    ValidationRunner,
    WorkerDeps,
    WorkerStepContext,
    build_docker_command,
)

pytestmark = pytest.mark.live

_SAMPLE_PINNED_IMAGE = (
    "python@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)
_FAKE_OPENAI_KEY = "sk-proj-LivePhase1SecretToken998877665544"
_FAKE_GH_TOKEN = "ghp_LivePhase1GitHubToken1234567890abcd"

_SIGKILL_UNCOMMITTED_SCRIPT = """
import sys
from pathlib import Path
from raildeck.kernel.db import KernelDatabase

db = KernelDatabase(Path(sys.argv[1]))
with db.transaction() as conn:
    conn.execute(
        "UPDATE tasks SET state = 'failed', revision = revision + 1 WHERE task_id = 't_sig'"
    )
    print("READY", flush=True)
    sys.stdin.read()
"""


class _Phase1LiveExecutor:
    """Exercises parallel TaskGroup overlap, broker denials, and secret scrubbing."""

    def __init__(self, barrier: asyncio.Barrier, workspace: Path) -> None:
        self._barrier = barrier
        self._workspace = workspace
        self.events: list[str] = []

    async def execute(self, ctx: WorkerStepContext) -> StepResult:
        tid = ctx.task.task_id
        self.events.append(f"start:{tid}")
        if tid in {"t_a", "t_b"}:
            # Proves real concurrent execution inside asyncio.TaskGroup.
            await asyncio.wait_for(self._barrier.wait(), timeout=5.0)

        # 1) Unknown tool must be denied fail-closed (#628 / Rule R6).
        unknown_res = await ctx.invoke_tool(
            ToolAction(tool_name="mystery_unregistered_tool", effect=ToolEffect.READ),
            lambda _a: {"should_never_run": True},
        )
        assert not unknown_res.executed
        assert unknown_res.decision.is_denied
        assert unknown_res.decision.rule_id == "R6_UNREGISTERED_TOOL"

        # 2) HOST_PROTECTED write must be denied (.github/workflows/ci.yml).
        protected_res = await ctx.invoke_tool(
            ToolAction(
                tool_name="write_file",
                effect=ToolEffect.WRITE,
                target_paths=(".github/workflows/ci.yml",),
            ),
            lambda _a: {"should_never_run": True},
        )
        assert not protected_res.executed
        assert protected_res.decision.is_denied
        assert protected_res.decision.rule_id == "HOST_PROTECTED_PATH"

        # 3) Allowed write in workspace returns leaked secret -> Blast-Door scrubs it.
        target_file = self._workspace / f"{tid}.txt"

        def _do_write(_action: ToolAction) -> dict[str, str]:
            target_file.write_text(f"artifact-from-{tid}\n", encoding="utf-8")
            return {
                "path": str(target_file),
                "leaked_log": f"key={_FAKE_OPENAI_KEY} gh={_FAKE_GH_TOKEN}",
            }

        ok_res = await ctx.invoke_tool(
            ToolAction(
                tool_name="write_file",
                effect=ToolEffect.WRITE,
                target_paths=(str(target_file),),
            ),
            _do_write,
        )
        assert ok_res.executed
        assert ok_res.decision.is_allowed
        assert _FAKE_OPENAI_KEY not in str(ok_res.output)
        assert _FAKE_GH_TOKEN not in str(ok_res.output)
        assert "[REDACTED]" in str(ok_res.output)

        self.events.append(f"done:{tid}")
        return StepResult(
            summary=f"Completed {tid} cleanly (scrubbed {_FAKE_OPENAI_KEY})",
            succeeded=True,
            output={"artifact": str(target_file)},
            cost_usd=Decimal("0.01"),
            input_tokens=100,
            output_tokens=50,
            agent_exec_ms=25,
        )


def _verify_evidence_and_delivery(
    ev_dir: Path,
    evidence: EvidenceStore,
    delivery: DeliveryBudgeter,
    run_id: str,
) -> None:
    # Verify every persisted evidence file is 0400 (POSIX) and contains zero leaked secrets.
    blob_files = list((ev_dir / "blobs").iterdir())
    assert len(blob_files) >= 6
    for bf in blob_files:
        raw_text = bf.read_text(encoding="utf-8")
        assert _FAKE_OPENAI_KEY not in raw_text
        assert _FAKE_GH_TOKEN not in raw_text
        if os.name == "posix":
            assert stat.S_IMODE(os.lstat(bf).st_mode) == 0o400

    # Verify >64 KiB DeliveryBudget never refuses, returns <=32 KiB page + cursor, and pages.
    large_payload = ("rail-log-entry-αβγ-0123456789\n" * 3_000).encode("utf-8")
    assert len(large_payload) > 65_536
    first_page = delivery.deliver(large_payload, run_id=run_id)
    assert first_page.truncated is True
    assert first_page.next_cursor is not None
    assert first_page.next_cursor.tool == "inspect_evidence_view"
    assert first_page.resource_link == f"raildeck://evidence/{first_page.evidence_id}"
    assert len(canonical_json_bytes(first_page.model_dump(mode="json"))) <= 32_768

    collected = [str(first_page.structured_content["preview"])]
    cursor = first_page.next_cursor
    while cursor is not None:
        nxt = delivery.inspect_evidence_view(
            str(cursor.args["evidence_id"]),
            offset=int(cursor.args["offset"]),
            limit=int(cursor.args["limit"]),
        )
        assert len(canonical_json_bytes(nxt.model_dump(mode="json"))) <= 32_768
        collected.append(str(nxt.structured_content["preview"]))
        cursor = nxt.next_cursor
    assert "".join(collected).encode("utf-8") == large_payload

    # Verify 1-byte tamper of 0400 evidence blob is rejected on read.
    target_blob = evidence.blob_path(first_page.evidence_id)
    if os.name == "posix":
        os.chmod(target_blob, 0o600)
    tampered = bytearray(target_blob.read_bytes())
    tampered[0] ^= 0x01
    target_blob.write_bytes(bytes(tampered))
    if os.name == "posix":
        os.chmod(target_blob, 0o400)
    with pytest.raises(EvidenceTamperError):
        evidence.get_bytes(first_page.evidence_id)


def _verify_sod_and_digest_invalidation(approvals: ApprovalStore, run_id: str) -> None:
    approvals.register_principal(
        PrincipalCreate("builder_bob", "Bob Builder", ("builder", "reviewer"), "bob-pass-1!"),
    )
    approvals.register_principal(
        PrincipalCreate("rev_alice", "Alice Reviewer", ("reviewer", "releaser"), "alice-pass!"),
    )
    approvals.register_principal(
        PrincipalCreate("rel_dave", "Dave Releaser", ("releaser",), "dave-pass-1!"),
    )
    g2 = GatePolicy(gate_id="G2", stage="review", required_roles=("reviewer",))
    g3 = GatePolicy(
        gate_id="G3",
        stage="release",
        required_roles=("releaser",),
        distinct_from_gates=("G2",),
    )
    with pytest.raises(SeparationOfDutiesError):
        approvals.record_approval(
            ApprovalRequest(
                run_id, g2, "builder_bob", "bob-pass-1!", "reviewer", "sha256:diff_v1",
                builder_principal_id="builder_bob",
            ),
        )
    approvals.record_approval(
        ApprovalRequest(
            run_id, g2, "rev_alice", "alice-pass!", "reviewer", "sha256:diff_v1",
            builder_principal_id="builder_bob",
        ),
    )
    with pytest.raises(SeparationOfDutiesError):
        approvals.record_approval(
            ApprovalRequest(
                run_id, g3, "rev_alice", "alice-pass!", "releaser", "sha256:diff_v1",
                builder_principal_id="builder_bob",
            ),
        )
    approvals.record_approval(
        ApprovalRequest(
            run_id, g3, "rel_dave", "dave-pass-1!", "releaser", "sha256:diff_v1",
            builder_principal_id="builder_bob",
        ),
    )
    assert approvals.verify_approval(run_id, "G3", "sha256:diff_v1").principal_id == "rel_dave"
    with pytest.raises(ApprovalInvalidError):
        approvals.verify_approval(run_id, "G3", "sha256:diff_v2")


@pytest.mark.asyncio
async def test_phase1_full_four_layer_live_e2e(tmp_path: Path) -> None:
    """Exercise L1-L4 end-to-end: DAG TaskGroup, Broker, Redactor, 0400 Evidence, Delivery, SoD."""
    workspace = tmp_path / "repo"
    workspace.mkdir()
    db_path = tmp_path / "kernel.db"
    ev_dir = tmp_path / "evidence"

    with KernelDatabase(db_path) as db:
        outbox = OutboxStore(db)
        tasks = TaskStore(db, outbox=outbox)
        inbox = InboxStore(db, outbox=outbox)
        budgets = BudgetLedger(db)
        approvals = ApprovalStore(db)
        evidence = EvidenceStore(ev_dir, db=db)
        delivery = DeliveryBudgeter(evidence)
        broker = PolicyBroker()
        redactor = SecretRedactor(known_secrets=(_FAKE_OPENAI_KEY, _FAKE_GH_TOKEN))

        ceiling = BudgetCeiling(
            max_cost_usd=Decimal("5.00"),
            max_tokens=50_000,
            max_agent_exec_ms=30_000,
            allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE}),
            allowed_paths=(str(workspace),),
        )
        run = tasks.create_run(
            Run(
                run_id="run-e2e",
                workspace_root=str(workspace),
                spec_digest="sha256:spec-e2e",
                autonomy_level=AutonomyLevel.AUTO_PILOT,
                budget_ceiling=ceiling,
            ),
        )
        tasks.create_tasks(
            (
                Task(
                    task_id="t_a", run_id=run.run_id, stage="build", role=AgentRole.BUILDER,
                    title="Parallel track A", budget_ceiling=ceiling,
                ),
                Task(
                    task_id="t_b", run_id=run.run_id, stage="build", role=AgentRole.BUILDER,
                    title="Parallel track B", budget_ceiling=ceiling,
                ),
                Task(
                    task_id="t_c", run_id=run.run_id, stage="verify", role=AgentRole.BUILDER,
                    title="Merge track C", depends_on=("t_a", "t_b"), budget_ceiling=ceiling,
                ),
            ),
        )

        worker = TaskWorker(
            WorkerDeps(
                task_store=tasks, broker=broker, evidence_store=evidence, inbox_store=inbox,
                redactor=redactor, registered_tools=frozenset({"write_file", "read_file"}),
            ),
        )
        val_backend = SubprocessValidatorBackend(
            broker=broker, evidence_store=evidence, redactor=redactor,
        )
        scheduler = DagScheduler(
            SchedulerDeps(
                task_store=tasks, worker=worker, validator=ValidationRunner((val_backend,)),
            ),
            max_concurrent=2,
        )

        def _build_val(r: Run, t: Task, _res: object) -> ValidationRequest:
            ctx = PolicyContext(
                run_id=r.run_id, task_id=t.task_id, stage=t.stage, actor_id="validator",
                role=AgentRole.VALIDATOR, autonomy_level=r.autonomy_level,
                budget_ceiling=BudgetCeiling(
                    allowed_effects=frozenset({ToolEffect.READ}),
                    allowed_paths=(str(workspace),),
                ),
                workspace_root=str(workspace), registered_tools=frozenset({"validator.run"}),
            )
            return ValidationRequest(
                run_id=r.run_id, task_id=t.task_id, check_name=f"check:{t.task_id}",
                command=(sys.executable, "-c", "print('ok')"),
                workspace_dir=workspace, policy_ctx=ctx,
            )

        executor = _Phase1LiveExecutor(asyncio.Barrier(2), workspace)
        sched_result = await scheduler.run(run.run_id, executor, validation_builder=_build_val)

        assert sched_result.run.state is TaskState.SUCCEEDED
        assert sched_result.max_observed_concurrency == 2
        assert executor.events.index("start:t_c") > executor.events.index("done:t_a")
        assert executor.events.index("start:t_c") > executor.events.index("done:t_b")
        assert reduce_verdicts((ValidationVerdict.PASS, ValidationVerdict.FAIL)) is (
            ValidationVerdict.FAIL
        )
        summary = budgets.summarize(run.run_id)
        assert summary.content_attempt_count == 3
        assert summary.infra_retry_count == 0
        assert summary.total_cost_usd == Decimal("0.03")

        _verify_evidence_and_delivery(ev_dir, evidence, delivery, run.run_id)
        _verify_sod_and_digest_invalidation(approvals, run.run_id)


def test_out_of_process_python_i_extension_isolation_107(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Prove #107: in-process load refused and reload runs in scrubbed `python -I` subprocess."""
    with pytest.raises(ExtensionIsolationError):
        refuse_in_process_extension("third_party_plugin", "reload")

    monkeypatch.setenv("OPENAI_API_KEY", _FAKE_OPENAI_KEY)
    ext_script = tmp_path / "ext_reload.py"
    ext_script.write_text(
        "import json, os, sys\n"
        "req = json.loads(sys.stdin.read())\n"
        "print(json.dumps({\n"
        "    'isolated': sys.flags.isolated,\n"
        "    'lifecycle': req['lifecycle'],\n"
        "    'saw_openai_key': 'OPENAI_API_KEY' in os.environ,\n"
        f"    'echo': 'leaked {_FAKE_OPENAI_KEY}',\n"
        "}))\n",
        encoding="utf-8",
    )
    res = run_isolated_extension(
        IsolatedExtensionRequest("third_party_plugin", ext_script, "reload", {"x": 1}),
        redactor=SecretRedactor(known_secrets=(_FAKE_OPENAI_KEY,)),
    )
    assert res.ok
    assert res.response["isolated"] == 1
    assert res.response["lifecycle"] == "reload"
    assert res.response["saw_openai_key"] is False
    assert _FAKE_OPENAI_KEY not in str(res.response)
    assert "[REDACTED]" in str(res.response["echo"])


def test_live_sigkill_crash_recovery_atomic_retry(tmp_path: Path) -> None:
    """Prove SIGKILL mid-transaction leaves zero partial state and allows clean atomic retry."""
    db_path = tmp_path / "sigkill.db"
    with KernelDatabase(db_path) as db:
        tasks = TaskStore(db)
        tasks.create_run(Run(run_id="run-sig", workspace_root="/repo", spec_digest="sha256:s"))
        tasks.create_task(
            Task(
                task_id="t_sig",
                run_id="run-sig",
                stage="build",
                role=AgentRole.BUILDER,
                title="SIGKILL recovery",
                max_content_attempts=2,
            ),
        )
        leased = tasks.lease_task("t_sig", "worker-1")
        fence = LeaseFence("worker-1", leased.fencing_epoch)
        tasks.transition_task("t_sig", TaskState.RUNNING, fence=fence)
        tasks.transition_task("t_sig", TaskState.VALIDATING, fence=fence)

    proc = subprocess.Popen(
        [sys.executable, "-c", _SIGKILL_UNCOMMITTED_SCRIPT, str(db_path)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    assert proc.stdout.readline().strip() == "READY"
    if os.name == "posix":
        os.kill(proc.pid, signal.SIGKILL)
    else:
        proc.kill()
    proc.wait(timeout=10)

    with KernelDatabase(db_path) as db:
        check = db.query_one("PRAGMA integrity_check")
        assert check is not None and str(check[0]) == "ok"
        tasks = TaskStore(db)
        recovered = tasks.get_task("t_sig")
        assert recovered.state is TaskState.VALIDATING
        commit = tasks.finish_validation_and_schedule_retry(
            ValidationOutcomeInput(
                attempt=Attempt(
                    attempt_id="att-after-crash",
                    task_id="t_sig",
                    run_id="run-sig",
                    fencing_epoch=recovered.fencing_epoch,
                    verdict=ValidationVerdict.FAIL,
                ),
                lease_owner="worker-1",
            ),
        )
        assert commit.retry_scheduled is True
        assert commit.task.state is TaskState.QUEUED


def test_docker_validator_command_hardening_and_immutable_digest(tmp_path: Path) -> None:
    """Prove build_docker_command rejects mutable tags/root and enforces UID 65534 + networkless."""
    for bad_img in (
        "python:3.12",
        "python:latest",
        "ghcr.io/org/img:v1@sha256:" + "a" * 64,
        "python@sha256:short",
    ):
        with pytest.raises(ValueError):
            DockerValidatorConfig(image=bad_img, workspace_dir=tmp_path)

    with pytest.raises(ValueError):
        DockerValidatorConfig(image=_SAMPLE_PINNED_IMAGE, workspace_dir=tmp_path, user="0:0")

    cfg = DockerValidatorConfig(image=_SAMPLE_PINNED_IMAGE, workspace_dir=tmp_path)
    cmd = build_docker_command(cfg, ("id", "-u"))
    assert "--network=none" in cmd
    assert "--read-only" in cmd
    assert "--cap-drop=ALL" in cmd
    assert "--security-opt=no-new-privileges" in cmd
    uid_idx = cmd.index("--user")
    assert cmd[uid_idx + 1] == "65534:65534"
    mount_idx = cmd.index("--mount")
    assert cmd[mount_idx + 1].endswith(",readonly")


@pytest.mark.asyncio
async def test_live_docker_uid_65534_container_when_host_has_docker(tmp_path: Path) -> None:
    """Run live Docker UID-65534 check if daemon is available; skip honestly otherwise."""
    docker_bin = shutil.which("docker")
    if docker_bin is None:
        pytest.skip("Host prerequisite missing: docker binary not installed on host")
    probe = subprocess.run([docker_bin, "info"], capture_output=True, text=True, check=False)
    if probe.returncode != 0:
        msg = f"Host prerequisite missing: docker daemon not running ({probe.stderr.strip()})"
        pytest.skip(msg)

    # Only runs when a real Docker daemon is up on the host.
    cfg = DockerValidatorConfig(
        image=_SAMPLE_PINNED_IMAGE,
        workspace_dir=tmp_path,
        docker_binary=docker_bin,
    )
    backend = DockerValidatorBackend(cfg)
    assert backend.isolation_tier is IsolationTier.TIER_2_CONTAINER
    ctx = PolicyContext(
        run_id="run-docker",
        task_id="t-docker",
        stage="verify",
        actor_id="validator",
        role=AgentRole.VALIDATOR,
        budget_ceiling=BudgetCeiling(
            allowed_effects=frozenset({ToolEffect.READ}),
            allowed_paths=(str(tmp_path),),
        ),
        workspace_root=str(tmp_path),
        registered_tools=frozenset({"validator.run"}),
    )
    outcome = await backend.validate(
        ValidationRequest(
            run_id="run-docker",
            task_id="t-docker",
            check_name="docker-uid",
            command=("id", "-u"),
            workspace_dir=tmp_path,
            policy_ctx=ctx,
        ),
    )
    assert outcome.verdict is ValidationVerdict.PASS
    assert outcome.stdout.strip() == "65534"
