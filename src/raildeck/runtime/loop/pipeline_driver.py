"""End-to-end governed SDLC PipelineDriver wiring DAG, validators, recovery, and metering (L4)."""

from __future__ import annotations

import os
import secrets
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Literal

import raildeck.contracts as rc
import raildeck.kernel as rk
import raildeck.runtime as rr
import raildeck.runtime.executors as rx
import raildeck.runtime.loop as rl
import raildeck.runtime.sandbox as rsb
import raildeck.runtime.stages as rs
from raildeck.governance import PolicyBroker
from raildeck.kernel.decisions import DecisionQueueStore
from raildeck.kernel.metering import MeteringLedger
from raildeck.kernel.okf_fts5 import OkfKnowledgeStore
from raildeck.runtime.checkpoints.graph import CheckpointGraph
from raildeck.runtime.loop import retry_scheduler as rrs
from raildeck.runtime.loop import self_harden as rsh
from raildeck.runtime.loop._pipeline_helpers import (
    CommandCheckOptions,
    _detect_skipped_test_reason,
    _detect_stage_command_checks,
    _DryRunStepExecutor,
    _MeteredRetryExecutor,
    _snapshot_test_files,
    _stage_val_req,
    _StageValidatorBackend,
    _workspace_read_tool,
    create_run_safe,
    load_persisted_baseline,
    make_context_compiler,
    record_git_baseline,
)
from raildeck.runtime.stages import env_adopt as rea

ExecutionMode = Literal["external", "llm", "dry-run"]
VALID_MODES: frozenset[str] = frozenset({"external", "llm", "dry-run"})
VALID_PROFILES: frozenset[str] = frozenset({"lean-mvp", "business-flex", "enterprise-webapp"})
_LEGACY_DRYRUN_IDS: tuple[str, ...] = ("dryrun-builder", "dryrun-reviewer", "dryrun-releaser")


def _external_read_handler(ws: Path) -> rr.ToolHandler:
    base = _workspace_read_tool(ws).handler
    if base is None:
        raise RuntimeError("Workspace read tool handler missing")

    def _handle(action: rc.ToolAction) -> Any:
        if not action.arguments.get("path") and action.target_paths:
            action = action.model_copy(
                update={"arguments": {**action.arguments, "path": action.target_paths[0]}}
            )
        return base(action)

    return _handle


@dataclass(frozen=True)
class ResumeRunOptions:
    """Execution options shared by `resume_run` and `PipelineRunSpec`."""

    mode: ExecutionMode | None = None
    workspace_root: Path | None = None
    run_self_harden: bool = False
    max_concurrent: int = 4
    release_request: rs.ReleaseRequest | None = None
    step_executor: rr.StepExecutor | None = None
    stage_checker: rl.StageCheckerFn | None = None
    retry_policy: rrs.RetryPolicy | None = None
    llm_config: rx.LlmExecutorConfig | None = None
    llm_transport: rx.LlmTransport | None = None
    harness_config: rx.ExternalHarnessConfig | None = None
    submission_provider: rx.SubmissionProvider | None = None
    command_checks: Mapping[str, Mapping[str, tuple[str, ...]]] | None = None
    allow_host_test_commands: bool = False
    docker_validator_config: rr.DockerValidatorConfig | None = None
    isolation_tier: rc.IsolationTier | None = None
    docker_image: str | None = None
    sandbox_policy: rsb.SandboxExecutionPolicy | None = None
    sandbox_router: rsb.SandboxRouter | None = None


@dataclass(frozen=True)
class PipelineRunSpec(ResumeRunOptions):
    """Launch specification for driving an autonomous or hybrid Raildeck SDLC run."""

    objective: str = ""
    workspace_root: Path = Path(".")
    run_id: str | None = None
    profile: str = "business-flex"
    express: bool = False
    mode: ExecutionMode = "external"
    packs: tuple[str, ...] = ()
    env: Mapping[str, str] | None = None


@dataclass(frozen=True)
class GoalVerifyOptions:
    """Options controlling `PipelineDriver.verify_goal` outer-loop evaluation."""

    goal_id: str | None = None
    check_commands: tuple[tuple[str, ...], ...] = ()
    predicates: tuple[rl.GoalPredicate, ...] = ()
    max_iterations: int = 3
    workspace_dir: Path | None = None
    step_callback: rl.GoalStepCallback | None = None
    allow_simulated: bool = False


@dataclass(frozen=True)
class PipelineRunOutcome:
    """Complete auditable outcome emitted after starting or resuming a Raildeck run."""

    run_id: str
    mode: ExecutionMode
    state: rc.TaskState
    profile: str
    express: bool
    tasks: tuple[rc.Task, ...]
    commits: tuple[rk.ValidationCommitResult, ...]
    suspended_tasks: tuple[str, ...]
    setup_needs: tuple[rea.SetupNeed, ...]
    metering_events: tuple[rc.UsageEvent, ...]
    usage_summary: rc.UsageSummary
    release_receipt: rc.ReleaseReceipt | None = None
    self_hardening: rsh.SelfHardeningReport | None = None
    recovery_plan: rrs.RecoveryPlan | None = None
    stage_contexts: dict[str, rs.StageContext] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        sh, rp, rel = self.self_hardening, self.recovery_plan, self.release_receipt
        out: dict[str, Any] = {
            "ok": self.state is not rc.TaskState.FAILED, "run_id": self.run_id, "mode": self.mode,
            "state": self.state.value, "profile": self.profile, "express": self.express,
            "task_count": len(self.tasks), "suspended_tasks": list(self.suspended_tasks),
            "tasks": [{"task_id": t.task_id, "stage": t.stage, "role": t.role.value,
                       "state": t.state.value} for t in self.tasks],
            "setup_needs": [n.to_dict() for n in self.setup_needs],
            "metering_event_count": len(self.metering_events),
            "usage": self.usage_summary.model_dump(mode="json"),
            "release_receipt": rel.model_dump(mode="json") if rel else None,
            "self_hardening": sh.to_dict() if sh else None,
            "recovery_plan": rp.to_dict() if rp else None,
        }
        if self.mode == "llm":
            out["tool_scope"] = "read_only (fs.read)"
        if self.state is rc.TaskState.INPUT_REQUIRED and self.mode == "external":
            out["next_action"] = (
                "external harness handoff pending — submit work via MCP inbox_send "
                "(kind='status', payload={'kind': 'harness_submission', 'assignment_id': '<id>', "
                "'summary': '...'}) or 'rdk deck', then run "
                f"'rdk run resume {self.run_id}' (or use '--mode dry-run' for local simulation)."
            )
        return out


class PipelineDriver:
    """Autonomous/hybrid Raildeck pipeline driver wiring DAG, validators, metering, and /goal."""

    def __init__(
        self, db_or_path: rk.KernelDatabase | Path | str, *, evidence_dir: Path | None = None,
        okf_db_path: Path | None = None, broker: PolicyBroker | None = None,
    ) -> None:
        if isinstance(db_or_path, rk.KernelDatabase):
            self.db, self._owns_db = db_or_path, False
        else:
            self.db, self._owns_db = rk.KernelDatabase(Path(db_or_path)), True
        db, sd = self.db, self.db.path.parent
        self.outbox, self.inbox = rk.OutboxStore(db), rk.InboxStore(db)
        self.task_store = rk.TaskStore(db, self.outbox)
        self.decisions = DecisionQueueStore(db, self.outbox)
        self.approvals, self.metering = rk.ApprovalStore(db, outbox=self.outbox), MeteringLedger(db)
        self.evidence_store = rk.EvidenceStore(evidence_dir or (sd / "evidence"), db=db)
        self._okf_db_path = okf_db_path or (sd / "okf.sqlite3")
        self.okf_store = OkfKnowledgeStore(self._okf_db_path)
        self.recovery = rrs.PipelineRecoveryManager(db, self.task_store, self.outbox)
        self._broker = broker or PolicyBroker()
        self._checkpoint_graph: CheckpointGraph | None = None

    def close(self) -> None:
        if self._checkpoint_graph is not None:
            self._checkpoint_graph.close()
            self._checkpoint_graph = None
        self.okf_store.close()
        if self._owns_db:
            self.db.close()

    def __enter__(self) -> PipelineDriver:
        return self

    def __exit__(self, *_a: Any) -> None:
        self.close()

    def _get_checkpoint_graph(self) -> CheckpointGraph:
        if self._checkpoint_graph is None:
            self._checkpoint_graph = CheckpointGraph(self.db.path.parent)
        return self._checkpoint_graph

    def _build_orch(
        self, ws: Path, cfg: ResumeRunOptions, baseline: Any = None
    ) -> rs.SdlcStageOrchestrator:
        ev, ts, db, dc = self.evidence_store, self.task_store, self.db, self.decisions
        comp = make_context_compiler(db, ev, self.okf_store)
        pkr = rs.StageContextPacker(ev, rk.DeliveryBudgeter(ev), compiler=comp)
        reg_tools = frozenset({"fs.read"}) if cfg.mode in {"llm", "external"} else frozenset()
        wrk = rr.TaskWorker(rr.WorkerDeps(
            ts, self._broker, ev, inbox_store=self.inbox,
            registered_tools=reg_tools, okf_db_path=self._okf_db_path,
        ))
        svr = rl.StageValidatorRunner(
            rl.ValidatorRegistry.from_workspace(ws), evidence_store=ev, checker=cfg.stage_checker,
        ).configure_policy(self._broker, self._okf_db_path)
        sandbox_be = rsb.build_sandbox_validator_backend(
            rsb.SandboxWiringConfig(
                policy=cfg.sandbox_policy,
                router=cfg.sandbox_router,
                isolation_tier=cfg.isolation_tier,
                docker_image=cfg.docker_image,
                docker_config=cfg.docker_validator_config,
            ),
            broker=self._broker,
            evidence_store=ev,
        )
        isolated_tier = sandbox_be is not None and sandbox_be.isolation_tier in {
            rc.IsolationTier.TIER_1_LOCAL_MICROVM,
            rc.IsolationTier.TIER_2_CONTAINER,
        }
        cmd_opts = CommandCheckOptions(
            mode=cfg.mode or "external", command_checks=cfg.command_checks,
            allow_host_test_commands=cfg.allow_host_test_commands,
            docker_configured=isolated_tier,
        )
        cmd_checks = _detect_stage_command_checks(ws, cmd_opts)
        skipped_reason = _detect_skipped_test_reason(ws, cmd_opts)
        test_baseline = _snapshot_test_files(ws)
        val_be = _StageValidatorBackend(
            svr, {} if sandbox_be is not None else cmd_checks,
            test_guard=(skipped_reason, test_baseline, baseline, cfg.mode or "external"),
        )
        backends: tuple[rr.ValidatorBackend, ...] = (
            (val_be, rsb.StageSandboxValidatorBackend(sandbox_be, cmd_checks))
            if sandbox_be is not None else (val_be,)
        )
        sch = rr.DagScheduler(
            rr.SchedulerDeps(ts, wrk, rr.ValidationRunner(backends)),
            max_concurrent=cfg.max_concurrent,
        )
        rel = rs.ReleaseExecutor(db, self.approvals, ev)
        factory = (
            (lambda rid: self._ensure_dryrun_release(rid, ws))
            if (cfg.mode == "dry-run" and cfg.release_request is None) else None
        )
        return rs.SdlcStageOrchestrator(rs.OrchestratorDeps(
            db, ts, dc, ev, pkr, sch, rel,
            checkpoint_graph=self._get_checkpoint_graph(), release_request_factory=factory,
        ))

    def _deactivate_principals(self, principal_ids: tuple[str, ...]) -> None:
        all_ids = tuple(dict.fromkeys((*principal_ids, *_LEGACY_DRYRUN_IDS)))
        placeholders = ",".join("?" for _ in all_ids)
        with self.db.transaction() as conn:
            conn.execute(
                f"UPDATE principals SET active = 0 WHERE principal_id IN ({placeholders})", all_ids
            )

    def _ensure_dryrun_release(self, run_id: str, ws: Path) -> rs.ReleaseRequest:
        dig, tok = rc.sha256_hex(f"dryrun:{run_id}".encode()), secrets.token_hex(6)
        b_id, r_id, rel_id = (
            f"dryrun-builder-{tok}", f"dryrun-reviewer-{tok}", f"dryrun-releaser-{tok}"
        )
        b_sec, r_sec, rel_sec = (
            secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        )
        ephemeral = (
            (b_id, ("builder",), b_sec), (r_id, ("reviewer",), r_sec),
            (rel_id, ("release_manager",), rel_sec),
        )
        gates_spec = (
            ("G2_REVIEW", "08-testing", "reviewer", r_id, r_sec, ()),
            ("G3_RELEASE", "09-deployment", "release_manager", rel_id, rel_sec, ("G2_REVIEW",)),
        )
        try:
            for pid, roles, sec in ephemeral:
                self.approvals.register_principal(rk.PrincipalCreate(pid, pid, roles, sec))
            gates = {a.gate_id for a in self.approvals.list_approvals(run_id)}
            for gid, stg, role, pid, sec, dist in gates_spec:
                if gid not in gates:
                    pol = rc.GatePolicy(
                        gate_id=gid, stage=stg, required_roles=(role,), distinct_from_gates=dist
                    )
                    self.approvals.record_approval(rk.ApprovalRequest(
                        run_id, pol, pid, sec, role, dig, builder_principal_id=b_id
                    ))
        finally:
            self._deactivate_principals((b_id, r_id, rel_id))
        return rs.ReleaseRequest(run_id, "simulated", f"dryrun/{run_id}", dig, ws, b_id)

    def _select_executor(
        self, cfg: ResumeRunOptions, ws: Path, needs: tuple[rea.SetupNeed, ...]
    ) -> _MeteredRetryExecutor:
        mode: ExecutionMode = cfg.mode or "external"
        pol, env = cfg.retry_policy or rrs.RetryPolicy(), os.environ.get
        if cfg.step_executor is not None:
            return _MeteredRetryExecutor(cfg.step_executor, (f"raildeck.{mode}", mode), pol)
        if mode == "dry-run":
            obj = cfg.objective if isinstance(cfg, PipelineRunSpec) else f"resume:{ws.name}"
            return _MeteredRetryExecutor(
                _DryRunStepExecutor(obj, ws, needs),
                ("raildeck.dry_run", "dry-run-deterministic"), pol,
            )
        if mode == "external":
            hc = cfg.harness_config or rx.ExternalHarnessConfig(
                wait_timeout_seconds=0.05, poll_interval_seconds=0.01, suspend_on_timeout=True
            )
            handlers = {"fs.read": _external_read_handler(ws)} if ws.is_dir() else {}
            ex = rx.ExternalHarnessStepExecutor(
                hc, tool_handlers=handlers, submission_provider=cfg.submission_provider
            )
            return _MeteredRetryExecutor(ex, ("raildeck.external_harness", hc.harness_id), pol)
        tr = cfg.llm_transport
        if tr is None:
            api_key = env("RDK_LLM_API_KEY") or env("OPENAI_API_KEY") or ""
            url = env("RDK_LLM_BASE_URL") or env("OPENAI_BASE_URL")
            if not url:
                raise ValueError(
                    "Mode 'llm' requires llm_transport, RDK_LLM_BASE_URL, or OPENAI_BASE_URL"
                )
            tr = rx.OpenAICompatibleTransport(rx.OpenAIConfig(base_url=url, api_key=api_key))
        base = cfg.llm_config or rx.LlmExecutorConfig(model=env("RDK_LLM_MODEL") or "gpt-4o-mini")
        comp = make_context_compiler(self.db, self.evidence_store, self.okf_store)
        lc = replace(
            base,
            context_compiler=base.context_compiler or comp,
            max_infra_retries=0,
        )
        tools = (_workspace_read_tool(ws),) if ws.is_dir() else ()
        return _MeteredRetryExecutor(
            rx.LlmStepExecutor(tr, lc, tools=tools), ("raildeck.llm", lc.model), pol
        )

    def _record_metering(
        self, run_id: str, sched: rr.SchedulerRunResult, meta: Mapping[str, tuple[str, str]],
    ) -> tuple[rc.UsageEvent, ...]:
        out: list[rc.UsageEvent] = []
        seen = {e.event_id for e in self.metering.list_events(run_id=run_id, limit=10_000)}
        entries: list[tuple[rc.Attempt, tuple[str, str]]] = [
            (c.attempt, ("raildeck.release", "release-executor")
             if c.task.stage == "09-deployment" else ("raildeck.runtime", "unknown"))
            for c in sched.commits
        ]
        for att in sched.suspended_attempts:
            if att.cost_usd is not None or att.input_tokens > 0 or att.output_tokens > 0:
                entries.append((att, ("raildeck.runtime", "unknown")))
        for att, fb in entries:
            if (eid := f"evt_{att.attempt_id}") in seen:
                continue
            prov, mod = meta.get(att.attempt_id, fb)
            out.append(self.metering.record(rc.UsageEvent(
                event_id=eid, run_id=run_id, task_id=att.task_id, provider=prov, model=mod,
                input_tokens=att.input_tokens, output_tokens=att.output_tokens,
                cost_usd=att.cost_usd, recorded_at=rc.utc_now(),
            )))
            seen.add(eid)
        return tuple(out)

    def _resolve_persisted_mode(self, run_id: str) -> ExecutionMode:
        for evt in reversed(self.outbox.list_events(run_id, after_seq=0)):
            if evt.event_type == "run.mode_selected":
                raw = evt.payload.get("mode")
                if raw == "external":
                    return "external"
                if raw == "llm":
                    return "llm"
                if raw == "dry-run":
                    return "dry-run"
        return "external"

    def _has_matching_harness_submission(self, run_id: str, task: rc.Task) -> bool:
        accepted = rx.ExternalHarnessStepExecutor.accepted_assignment_ids(
            run_id, task.task_id, task.fencing_epoch
        )
        for msg in self.inbox.receive_unread(run_id, task.task_id):
            if msg.payload.get("kind") != "harness_submission":
                continue
            raw_aid = msg.payload.get("assignment_id")
            if isinstance(raw_aid, str) and raw_aid in accepted:
                return True
        return False

    def _resume_eligible_inputs(
        self, run_id: str, opts: ResumeRunOptions, orch: rs.SdlcStageOrchestrator
    ) -> None:
        for task in self.task_store.list_tasks(run_id, state=rc.TaskState.INPUT_REQUIRED):
            if task.suspension_kind == "external_harness":
                has_sub = (
                    opts.submission_provider is not None or opts.step_executor is not None
                    or self._has_matching_harness_submission(run_id, task)
                )
                if has_sub:
                    self.task_store.resume_from_input(
                        task.task_id, "pipeline-driver", reason="External harness submission ready"
                    )
            elif task.suspension_kind == "approval_gate" and task.stage == "09-deployment":
                if opts.release_request is not None:
                    self.task_store.resume_from_input(
                        task.task_id, "pipeline-driver", reason="Release request supplied"
                    )
                    continue
                try:
                    orch.verify_deployment_gates(run_id)
                except rk.ApprovalError:
                    continue
                self.task_store.resume_from_input(
                    task.task_id, "pipeline-driver", reason="Deployment G2+G3 approvals verified"
                )

    async def _drive_run(
        self, orch: rs.SdlcStageOrchestrator, run_id: str, cfg: ResumeRunOptions,
        extras: tuple[Path, tuple[rea.SetupNeed, ...], rrs.RecoveryPlan | None, str, bool],
    ) -> PipelineRunOutcome:
        ws, needs, plan, profile, express = extras
        mode: ExecutionMode = cfg.mode or "external"
        exe = self._select_executor(cfg, ws, needs)
        res = await orch.run(
            run_id, exe, release_request=cfg.release_request, validation_builder=_stage_val_req
        )
        sc = res.scheduler_result
        evts = self._record_metering(run_id, sc, exe.attempt_meta)
        fb = any(
            t.stage == "11-feedback-loop" and t.state is rc.TaskState.SUCCEEDED for t in sc.tasks
        )
        sh = (
            rsh.SelfHardeningLoop(rsh.SelfHardeningDeps(
                self.db, self.evidence_store, self.okf_store, self.outbox, self.decisions
            )).run(run_id)
            if (cfg.run_self_harden or fb) else None
        )
        return PipelineRunOutcome(
            run_id, mode, sc.run.state, profile, express, sc.tasks, sc.commits,
            sc.suspended_tasks, needs, evts, self.metering.summarize(run_id=run_id),
            res.release_receipt, sh, plan, res.stage_contexts,
        )

    async def start_run(self, spec: PipelineRunSpec) -> PipelineRunOutcome:
        """Create a governed DAG run, intake setup needs, execute ready stages, and meter usage."""
        bad = spec.mode not in VALID_MODES or spec.profile not in VALID_PROFILES
        if bad or not spec.objective.strip():
            raise ValueError("Invalid mode, profile, or empty objective")
        ws, run_id = spec.workspace_root.resolve(), spec.run_id or f"run_{secrets.token_hex(6)}"
        needs = rea.scan_setup_needs(ws, env=spec.env)
        dig = f"sha256:{rc.sha256_hex(spec.objective.encode('utf-8'))}"
        tmp_orch = self._build_orch(ws, spec)
        create_run_safe(self.db, self.task_store, tmp_orch, rs.RunLaunchSpec(
            run_id, spec.workspace_root, dig, spec.express, spec.profile, spec.packs
        ))
        baseline = record_git_baseline(self.outbox, self.evidence_store, run_id, ws)
        orch = self._build_orch(ws, spec, baseline=baseline)
        self.outbox.append(rk.OutboxEventInput(
            run_id, "run.mode_selected", "pipeline-driver", payload={"mode": spec.mode},
        ))
        rea.enqueue_setup_decisions(needs, run_id, self.decisions, asked_by="00-environment")
        return await self._drive_run(
            orch, run_id, spec, (ws, needs, None, spec.profile, spec.express)
        )

    async def resume_run(
        self, run_id: str, options: ResumeRunOptions | None = None
    ) -> PipelineRunOutcome:
        """Skip SUCCEEDED tasks, reclaim expired leases, and continue executing `run_id`."""
        opts = options or ResumeRunOptions()
        resolved_mode: ExecutionMode = (
            self._resolve_persisted_mode(run_id) if opts.mode is None else opts.mode
        )
        if resolved_mode not in VALID_MODES:
            raise ValueError(f"Unsupported execution mode: {resolved_mode!r}")
        opts = replace(opts, mode=resolved_mode)
        ws = (opts.workspace_root or Path(self.task_store.get_run(run_id).workspace_root)).resolve()
        self.outbox.append(rk.OutboxEventInput(
            run_id, "run.mode_selected", "pipeline-driver",
            payload={"mode": resolved_mode, "resumed": True},
        ))
        plan = self.recovery.plan_recovery(run_id, reclaim_leases=True)
        baseline = load_persisted_baseline(self.outbox, self.evidence_store, run_id, ws)
        orch = self._build_orch(ws, opts, baseline=baseline)
        self._resume_eligible_inputs(run_id, opts, orch)
        exp = len(self.task_store.list_tasks(run_id)) <= 7
        return await self._drive_run(orch, run_id, opts, (ws, (), plan, "resumed", exp))

    async def verify_goal(
        self, run_id: str, options: GoalVerifyOptions | None = None
    ) -> rl.GoalVerificationReceipt:
        """Evaluate verifiable `/goal` predicates via `GoalVerifier` and return sealed receipt."""
        opts, gp, ev = options or GoalVerifyOptions(), rl.GoalPredicate, self.evidence_store
        run = self.task_store.get_run(run_id)
        preds = list(opts.predicates) or [
            gp.all_stages_succeeded(), gp.zero_drift(), gp.zero_open_blocking_decisions(),
            gp.evidence_present(min_count=1), gp.sod_clean(),
        ]
        preds.extend(
            gp.command_exit_zero(c, name=f"check_cmd_{i}")
            for i, c in enumerate(opts.check_commands, 1)
        )
        spec = rl.GoalSpec(
            opts.goal_id or f"goal_{run_id}", run_id, tuple(preds),
            workspace_dir=opts.workspace_dir or Path(run.workspace_root),
            max_iterations=opts.max_iterations, allow_simulated=opts.allow_simulated,
        )
        gv = rl.GoalVerifier(self.db, ev, decisions=self.decisions, outbox=self.outbox)
        return await gv.verify_until_met(
            spec, step_callback=opts.step_callback, max_iterations=opts.max_iterations
        )

    def get_status(self, run_id: str | None = None) -> dict[str, Any]:
        """Inspect persisted run status, task counts, open decisions, and honest metering."""
        runs = [dict(r) for r in self.db.query_all(
            "SELECT run_id, stage, state, workspace_root, revision, updated_at "
            "FROM runs ORDER BY created_at DESC, run_id DESC"
        )]
        if run_id is None:
            return {
                "ok": True, "runs": runs, "run": None, "tasks": [], "open_decisions": [],
                "usage": self.metering.summarize().model_dump(mode="json"),
            }
        run, u = self.task_store.get_run(run_id), self.metering.summarize(run_id=run_id)
        tasks = [
            {"task_id": t.task_id, "stage": t.stage, "role": t.role.value, "state": t.state.value}
            for t in self.task_store.list_tasks(run_id)
        ]
        qs = self.decisions.list_questions(run_id, only_open=True)
        decs = [
            {"question_id": q.question_id, "stage": q.stage, "blocking": q.blocking,
             "question": q.question} for q in qs
        ]
        return {
            "ok": True, "runs": runs, "run": run.model_dump(mode="json"), "tasks": tasks,
            "open_decisions": decs, "usage": u.model_dump(mode="json"),
        }


__all__ = [
    "VALID_MODES", "VALID_PROFILES", "ExecutionMode", "GoalVerifyOptions",
    "PipelineDriver", "PipelineRunOutcome", "PipelineRunSpec", "ResumeRunOptions",
]
