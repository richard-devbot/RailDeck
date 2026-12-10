"""Canonical 15-stage SDLC orchestrator with DoR decision gating and bounded context (L4)."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from raildeck.contracts import (
    Approval,
    AutonomyLevel,
    BudgetCeiling,
    EvidenceAuthority,
    EvidenceRecord,
    IsolationTier,
    Run,
    Task,
    TaskState,
    ToolEffect,
    utc_now,
)
from raildeck.contracts.stages import ReleaseReceipt
from raildeck.kernel.approvals import ApprovalError
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.decisions import DecisionQueueStore
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore
from raildeck.kernel.tasks import TaskStore
from raildeck.profiles.loader import expand_dag_to_tasks
from raildeck.runtime.checkpoints.graph import CheckpointGraph
from raildeck.runtime.dag_scheduler import DagScheduler, SchedulerRunResult, ValidationBuilder
from raildeck.runtime.stages.context_packer import StageContext, StageContextPacker
from raildeck.runtime.stages.release import (
    ReleaseExecutionError,
    ReleaseExecutor,
    ReleaseRequest,
)
from raildeck.runtime.worker import StepExecutor, StepResult, WorkerStepContext

ReleaseRequestFactory = Callable[[str], ReleaseRequest]


@dataclass(frozen=True)
class OrchestratorDeps:
    """Injected stores, scheduler, context packer, and release executor."""

    db: KernelDatabase
    task_store: TaskStore
    decisions: DecisionQueueStore
    evidence_store: EvidenceStore
    context_packer: StageContextPacker
    scheduler: DagScheduler
    release_executor: ReleaseExecutor
    checkpoint_graph: CheckpointGraph | None = None
    release_request_factory: ReleaseRequestFactory | None = None


@dataclass(frozen=True)
class RunLaunchSpec:
    """Launch specification for creating a full 15-stage or express SDLC run."""

    run_id: str
    workspace_root: Path
    spec_digest: str
    express: bool = False
    profile: str = "business-flex"
    packs: tuple[str, ...] = ()
    autonomy_level: AutonomyLevel = AutonomyLevel.SUPERVISED_WRITES
    isolation_tier: IsolationTier = IsolationTier.TIER_0_WORKTREE


@dataclass(frozen=True)
class OrchestratorRunResult:
    """Combined result from driving an SDLC DAG run through `SdlcStageOrchestrator`."""

    scheduler_result: SchedulerRunResult
    stage_contexts: dict[str, StageContext]
    release_receipt: ReleaseReceipt | None = None
    release_attestation: dict[str, Any] | None = None


def _compute_run_ceiling(tasks: Sequence[Task]) -> BudgetCeiling:
    """Derive a run ceiling broad enough to encompass all expanded stage task ceilings (R8)."""
    effects: set[ToolEffect] = {ToolEffect.READ}
    for task in tasks:
        effects.update(task.budget_ceiling.allowed_effects)
    return BudgetCeiling(allowed_effects=frozenset(effects))


def _collect_ancestors(tasks: Sequence[Task], target_task_id: str) -> tuple[set[str], list[str]]:
    by_id = {t.task_id: t for t in tasks}
    visited: set[str] = set()
    stages: list[str] = []
    stack = list(by_id[target_task_id].depends_on) if target_task_id in by_id else []
    while stack:
        dep_id = stack.pop()
        if dep_id in visited:
            continue
        visited.add(dep_id)
        dep_task = by_id.get(dep_id)
        if dep_task is not None:
            stages.append(dep_task.stage)
            stack.extend(dep_task.depends_on)
    return visited, sorted(set(stages))


class _StageGatedExecutor:
    """Internal StepExecutor wrapper enforcing DoR gating, context packing, and G3 release."""

    def __init__(
        self,
        orchestrator: SdlcStageOrchestrator,
        inner: StepExecutor,
        release_request: ReleaseRequest | None,
    ) -> None:
        self._orchestrator = orchestrator
        self._inner = inner
        self._release_request = release_request
        self.stage_contexts: dict[str, StageContext] = {}
        self.release_receipt: ReleaseReceipt | None = None
        self.release_attestation: dict[str, Any] | None = None

    async def execute(self, ctx: WorkerStepContext) -> StepResult:
        run_id = ctx.run.run_id
        task = ctx.task
        if self._orchestrator.is_stage_blocked(run_id, task.stage):
            return StepResult(
                summary=f"Stage {task.stage} suspended: open blocking DoR decision question(s)",
                succeeded=False,
                requires_input=True,
                suspension_kind="dor_blocked",
            )

        stage_ctx = self._orchestrator.pack_stage_context(run_id, task)
        self.stage_contexts[task.task_id] = stage_ctx
        hook = getattr(self._inner, "on_stage_context", None)
        if callable(hook):
            hook(task.task_id, stage_ctx)

        if task.stage == "09-deployment":
            req = self._release_request or self._orchestrator.build_release_request(run_id)
            if req is not None:
                result = self._execute_release(req)
                if result.succeeded:
                    self._orchestrator.record_stage_checkpoint(ctx)
                return result
            try:
                self._orchestrator.verify_deployment_gates(run_id)
            except ApprovalError as exc:
                return StepResult(
                    summary=f"Stage 09-deployment blocked: {exc}",
                    succeeded=False,
                    error=str(exc),
                    requires_input=True,
                    suspension_kind="approval_gate",
                )

        result = await self._inner.execute(ctx)
        if result.succeeded:
            self._seal_stage_output(run_id, task, result)
            self._orchestrator.record_stage_checkpoint(ctx)
        return result

    def _execute_release(self, request: ReleaseRequest) -> StepResult:
        try:
            receipt, bundle = self._orchestrator.execute_release(request)
        except (ApprovalError, ReleaseExecutionError) as exc:
            return StepResult(summary=str(exc), succeeded=False, error=str(exc))
        self.release_receipt = receipt
        self.release_attestation = bundle
        return StepResult(
            summary=f"Release {receipt.ref_name} executed ({receipt.target})",
            succeeded=True,
            output=receipt.model_dump(mode="json"),
        )

    def _seal_stage_output(self, run_id: str, task: Task, result: StepResult) -> None:
        self._orchestrator.record_stage_evidence(run_id, task, result)


class SdlcStageOrchestrator:
    """Drives 15-stage or express DAG runs with DoR decision queue, context packing, and release."""

    def __init__(self, deps: OrchestratorDeps) -> None:
        self._deps = deps

    def create_run(self, spec: RunLaunchSpec) -> tuple[Run, list[Task]]:
        """Expand the canonical DAG and persist a new governed SDLC run and tasks."""
        tasks = expand_dag_to_tasks(
            spec.run_id,
            express=spec.express,
            profile=spec.profile,
            packs=spec.packs,
        )
        initial_stage = tasks[0].stage if tasks else "00-environment"
        run = Run(
            run_id=spec.run_id,
            workspace_root=str(spec.workspace_root.resolve()),
            spec_digest=spec.spec_digest,
            stage=initial_stage,
            autonomy_level=spec.autonomy_level,
            isolation_tier=spec.isolation_tier,
            budget_ceiling=_compute_run_ceiling(tasks),
        )
        created_run = self._deps.task_store.create_run(run)
        created_tasks = self._deps.task_store.create_tasks(tasks)
        return created_run, created_tasks

    def is_stage_blocked(self, run_id: str, stage: str) -> bool:
        """Return True when an unanswered blocking decision question holds `stage`."""
        return self._deps.decisions.is_stage_blocked(run_id, stage)

    def resume_unblocked_stages(self, run_id: str, actor: str = "orchestrator") -> list[Task]:
        """Resume `dor_blocked` `INPUT_REQUIRED` tasks whose blocking questions are now answered."""
        suspended = self._deps.task_store.list_tasks(run_id, state=TaskState.INPUT_REQUIRED)
        resumed: list[Task] = []
        for task in suspended:
            if task.suspension_kind != "dor_blocked":
                continue
            if not self._deps.decisions.is_stage_blocked(run_id, task.stage):
                resumed.append(
                    self._deps.task_store.resume_from_input(
                        task.task_id,
                        actor,
                        reason="Blocking DoR decision questions answered",
                    )
                )
        return resumed

    def build_release_request(self, run_id: str) -> ReleaseRequest | None:
        """Lazily build a `ReleaseRequest` for `09-deployment` when a factory is configured."""
        factory = self._deps.release_request_factory
        return None if factory is None else factory(run_id)

    def verify_deployment_gates(self, run_id: str) -> tuple[Approval, Approval]:
        """Fail-closed verification of G2+G3 deployment approvals via `ReleaseExecutor`."""
        return self._deps.release_executor.verify_deployment_gates(run_id)

    def record_stage_checkpoint(self, ctx: WorkerStepContext) -> None:
        """Capture an immutable stage-boundary CoW checkpoint and emit `checkpoint.recorded`."""
        graph = self._deps.checkpoint_graph
        if graph is None:
            return
        ws_dir = Path(ctx.run.workspace_root)
        if not ws_dir.is_dir():
            return
        outbox = OutboxStore(self._deps.db)
        run_id, task = ctx.run.run_id, ctx.task
        node = graph.record_checkpoint(
            run_id,
            step_seq=outbox.latest_seq(run_id),
            workspace_dir=ws_dir,
            label=f"stage:{task.stage}",
            metadata={"task_id": task.task_id, "stage": task.stage, "attempt_id": ctx.attempt_id},
        )
        outbox.append(
            OutboxEventInput(
                run_id=run_id,
                event_type="checkpoint.recorded",
                actor="orchestrator",
                task_id=task.task_id,
                payload={
                    "checkpoint_id": node.checkpoint_id,
                    "step_seq": node.step_seq,
                    "tree_digest": node.tree_digest,
                    "file_count": node.file_count,
                    "strategy": node.strategy,
                    "stage": task.stage,
                    "label": node.label,
                },
            )
        )

    def pack_stage_context(
        self,
        run_id: str,
        task: Task,
        *,
        budget_bytes: int | None = None,
    ) -> StageContext:
        """Pack bounded `StageContext` strictly from sealed ancestor `EvidenceRecord`s."""
        all_tasks = self._deps.task_store.list_tasks(run_id)
        ancestor_task_ids, ancestor_stages = _collect_ancestors(all_tasks, task.task_id)
        ancestor_stage_set = set(ancestor_stages)
        rows = self._deps.db.query_all(
            "SELECT evidence_id FROM evidence_index WHERE run_id = ? AND kind = 'record' "
            "ORDER BY created_at ASC, evidence_id ASC",
            (run_id,),
        )
        ancestor_eids: list[str] = []
        for row in rows:
            eid = str(row["evidence_id"])
            rec = self._deps.evidence_store.get_record(eid)
            rec_task = rec.subject.get("task_id")
            rec_stage = rec.subject.get("stage")
            if (isinstance(rec_task, str) and rec_task in ancestor_task_ids) or (
                isinstance(rec_stage, str) and rec_stage in ancestor_stage_set
            ):
                ancestor_eids.append(eid)
        return self._deps.context_packer.pack(
            task,
            ancestor_eids,
            ancestor_stages=ancestor_stages,
            budget_bytes=budget_bytes,
        )

    def execute_release(
        self,
        request: ReleaseRequest,
    ) -> tuple[ReleaseReceipt, dict[str, Any]]:
        """Delegate `09-deployment` execution to the injected `ReleaseExecutor`."""
        return self._deps.release_executor.execute_with_attestation(request)

    def record_stage_evidence(self, run_id: str, task: Task, result: StepResult) -> str:
        """Seal stage output into `EvidenceStore` so downstream stages can pack it."""
        record = EvidenceRecord(
            subject={
                "run_id": run_id,
                "task_id": task.task_id,
                "stage": task.stage,
                "role": task.role.value,
            },
            provider="raildeck.runtime.stages.orchestrator",
            predicate_type="raildeck.stage_output.v1",
            operation=f"stage:{task.stage}",
            parameters={"task_id": task.task_id},
            normalized_result={"summary": result.summary, "output": result.output},
            authority=EvidenceAuthority.CONTROLLED_REPLAY,
            recorded_at=utc_now(),
        )
        return self._deps.evidence_store.put_record(record, run_id=run_id).evidence_id

    async def run(
        self,
        run_id: str,
        executor: StepExecutor,
        *,
        release_request: ReleaseRequest | None = None,
        validation_builder: ValidationBuilder | None = None,
    ) -> OrchestratorRunResult:
        """Resume unblocked stages, pack contexts, drive `DagScheduler`, and run release."""
        self.resume_unblocked_stages(run_id)
        gated = _StageGatedExecutor(self, executor, release_request)
        sched_result = await self._deps.scheduler.run(
            run_id,
            gated,
            validation_builder=validation_builder,
        )
        return OrchestratorRunResult(
            scheduler_result=sched_result,
            stage_contexts=gated.stage_contexts,
            release_receipt=gated.release_receipt,
            release_attestation=gated.release_attestation,
        )
