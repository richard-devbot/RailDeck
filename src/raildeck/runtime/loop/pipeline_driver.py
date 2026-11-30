"""End-to-end governed SDLC PipelineDriver wiring DAG, validators, recovery, and metering (L4)."""

from __future__ import annotations

import asyncio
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
import raildeck.runtime.loop.retry_scheduler as rrs
import raildeck.runtime.loop.self_harden as rsh
import raildeck.runtime.stages as rs
import raildeck.runtime.stages.env_adopt as rea
from raildeck.governance import PolicyBroker
from raildeck.kernel.decisions import DecisionQueueStore
from raildeck.kernel.metering import MeteringLedger
from raildeck.kernel.okf_fts5 import OkfKnowledgeStore
from raildeck.profiles.loader import expand_dag_to_tasks
from raildeck.runtime.context.compiler import ContextCompiler

ExecutionMode = Literal["external", "llm", "dry-run"]
VALID_MODES: frozenset[str] = frozenset({"external", "llm", "dry-run"})
VALID_PROFILES: frozenset[str] = frozenset({"lean-mvp", "business-flex", "enterprise-webapp"})
_DR_P = (("dryrun-builder", ("builder",), "dr-b"), ("dryrun-reviewer", ("reviewer",), "dr-r"),
         ("dryrun-releaser", ("release_manager",), "dr-rel"))
_DR_G = (("G2_REVIEW", "08-testing", "reviewer", "dryrun-reviewer", "dr-r", ()),
         ("G3_RELEASE", "09-deployment", "release_manager", "dryrun-releaser", "dr-rel",
          ("G2_REVIEW",)))

@dataclass(frozen=True)
class ResumeRunOptions:
    """Execution options shared by `resume_run` and `PipelineRunSpec`."""
    mode: ExecutionMode = "dry-run"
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
        return {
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

class _StageValidatorBackend:
    name: str = "raildeck.runtime.loop.stage_validator"
    isolation_tier: rc.IsolationTier = rc.IsolationTier.TIER_0_WORKTREE
    def __init__(self, runner: rl.StageValidatorRunner) -> None:
        self._runner = runner
    async def validate(self, req: rr.ValidationRequest) -> rr.ValidationOutcome:
        args = req.action.arguments if req.action else {}
        omap = dict(args["output"]) if isinstance(args.get("output"), Mapping) else {}
        r1, r2 = args.get("evidence_refs", ()), omap.get("evidence_refs") or ()
        refs = list(dict.fromkeys([*(str(r) for r in r1 if r), *(str(r) for r in r2 if r)]))
        body = {**omap, "summary": str(args.get("summary") or omap.get("summary") or ""),
                "evidence_refs": refs}
        stg = str(args.get("stage_id") or req.policy_ctx.stage)
        res = await self._runner.validate(rl.StageValidationInput(
            req.run_id, req.task_id, stg, body, req.workspace_dir, {}, req.timeout_seconds))
        msg = f"{res.profile.validator_id}: {res.verdict.value} ({len(res.checks)} checks)"
        return rr.ValidationOutcome(
            req.check_name, res.verdict, self.isolation_tier, msg, stderr="; ".join(res.issues),
            elapsed_ms=sum(c.elapsed_ms for c in res.checks), evidence_id=res.evidence_id,
            is_infra_failure=res.is_infra_failure)
class _DryRunStepExecutor:
    def __init__(self, obj: str, ws: Path, needs: tuple[rea.SetupNeed, ...]) -> None:
        self._obj, self._ws, self._needs = obj, ws, needs
    async def execute(self, ctx: rr.WorkerStepContext) -> rr.StepResult:
        out: dict[str, Any] = {"stage": ctx.task.stage, "task_id": ctx.task.task_id,
                               "mode": "dry-run", "objective": self._obj}
        if ctx.task.stage == "00-environment" and self._ws.is_dir():
            out["environment"] = rea.probe_environment(self._ws).model_dump(mode="json")
            out["setup_needs"] = [n.to_dict() for n in self._needs]
        return rr.StepResult(f"[dry-run] {ctx.task.stage}: {ctx.task.title}", True, out)
class _MeteredRetryExecutor:
    def __init__(self, inner: rr.StepExecutor, pm: tuple[str, str], pol: rrs.RetryPolicy) -> None:
        self._inner, self._pol, (self._prov, self._mod) = inner, pol, pm
        self._ctx: dict[str, rs.StageContext] = {}
        self.attempt_meta: dict[str, tuple[str, str]] = {}
    def on_stage_context(self, task_id: str, stage_ctx: rs.StageContext) -> None:
        self._ctx[task_id] = stage_ctx
        if callable(hook := getattr(self._inner, "on_stage_context", None)):
            hook(task_id, stage_ctx)
    async def execute(self, ctx: rr.WorkerStepContext) -> rr.StepResult:
        self.attempt_meta[ctx.attempt_id], attempt = (self._prov, self._mod), 1
        while True:
            try:
                res, err = await self._inner.execute(ctx), None
            except Exception as exc:  # noqa: BLE001
                res, err = rr.StepResult(str(exc), False, error=str(exc)), exc
            mod = str(res.output.get("model") or self._mod)
            self.attempt_meta[ctx.attempt_id] = (self._prov, mod)
            if (sc := self._ctx.get(ctx.task.task_id)) and sc.compiled_pack:
                res.output.setdefault("playbook_uris", list(sc.compiled_pack.playbook_uris))
            if res.succeeded or res.requires_input:
                return res
            dec = self._pol.decide(
                err or res.error or res.summary, attempt=attempt, jitter_seed=ctx.attempt_id)
            if not (dec.should_retry and dec.action is rrs.RetryAction.RETRY):
                esc = dec.action is rrs.RetryAction.ESCALATE_HUMAN
                return replace(res, succeeded=False, requires_input=esc)
            await asyncio.sleep(dec.delay_seconds)
            attempt = dec.attempt_next
def _stage_val_req(run: rc.Run, task: rc.Task, res: rr.WorkerResult) -> rr.ValidationRequest:
    ceil = rc.BudgetCeiling(allowed_effects=frozenset({rc.ToolEffect.READ}))
    ctx = rc.PolicyContext(
        run_id=run.run_id, task_id=task.task_id, stage=task.stage, actor_id="validator",
        role=rc.AgentRole.VALIDATOR, autonomy_level=run.autonomy_level,
        isolation_tier=run.isolation_tier, workspace_root=run.workspace_root,
        budget_ceiling=ceil, registered_tools=frozenset({"validator.stage"}))
    act = rc.ToolAction(
        tool_name="validator.stage", effect=rc.ToolEffect.READ, target_paths=(run.workspace_root,),
        arguments={"stage_id": task.stage, "summary": res.summary,
                   "evidence_refs": list(res.evidence_ids), "output": dict(res.output)})
    return rr.ValidationRequest(
        run.run_id, task.task_id, f"stage:{task.stage}", (), Path(run.workspace_root), ctx, act)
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
        self.okf_store = OkfKnowledgeStore(okf_db_path or (sd / "okf.sqlite3"))
        self.recovery = rrs.PipelineRecoveryManager(db, self.task_store, self.outbox)
        self._broker = broker or PolicyBroker()
    def close(self) -> None:
        self.okf_store.close()
        if self._owns_db:
            self.db.close()
    def __enter__(self) -> PipelineDriver:
        return self
    def __exit__(self, *_a: Any) -> None:
        self.close()
    def _compiler(self) -> ContextCompiler:
        return ContextCompiler(db=self.db, evidence_store=self.evidence_store,
                               okf_store=self.okf_store)
    def _build_orch(
        self, ws: Path, conc: int, chk: rl.StageCheckerFn | None
    ) -> rs.SdlcStageOrchestrator:
        ev, ts, db, dc = self.evidence_store, self.task_store, self.db, self.decisions
        pkr = rs.StageContextPacker(ev, rk.DeliveryBudgeter(ev), compiler=self._compiler())
        wrk = rr.TaskWorker(rr.WorkerDeps(ts, self._broker, ev, inbox_store=self.inbox))
        svr = rl.StageValidatorRunner(
            rl.ValidatorRegistry.from_workspace(ws), evidence_store=ev, checker=chk)
        sch = rr.DagScheduler(rr.SchedulerDeps(
            ts, wrk, rr.ValidationRunner((_StageValidatorBackend(svr),))), max_concurrent=conc)
        rel = rs.ReleaseExecutor(db, self.approvals, ev)
        return rs.SdlcStageOrchestrator(rs.OrchestratorDeps(db, ts, dc, ev, pkr, sch, rel))
    def _ensure_dryrun_release(self, run_id: str, ws: Path) -> rs.ReleaseRequest:
        dig = rc.sha256_hex(f"dryrun:{run_id}".encode())
        for pid, roles, sec in _DR_P:
            try:
                self.approvals.get_principal(pid)
            except KeyError:
                self.approvals.register_principal(rk.PrincipalCreate(pid, pid, roles, sec))
        gates = {a.gate_id for a in self.approvals.list_approvals(run_id)}
        for gid, stg, role, pid, sec, dist in _DR_G:
            if gid not in gates:
                pol = rc.GatePolicy(gate_id=gid, stage=stg, required_roles=(role,),
                                    distinct_from_gates=dist)
                self.approvals.record_approval(rk.ApprovalRequest(
                    run_id, pol, pid, sec, role, dig, builder_principal_id="dryrun-builder"))
        return rs.ReleaseRequest(run_id, "simulated", f"dryrun/{run_id}", dig, ws, "dryrun-builder")
    def _select_executor(
        self, cfg: ResumeRunOptions, ws: Path, needs: tuple[rea.SetupNeed, ...]
    ) -> _MeteredRetryExecutor:
        mode, pol, env = cfg.mode, cfg.retry_policy or rrs.RetryPolicy(3, 0.02, 0.5), os.environ.get
        if cfg.step_executor is not None:
            return _MeteredRetryExecutor(cfg.step_executor, (f"raildeck.{mode}", mode), pol)
        if mode == "dry-run":
            obj = cfg.objective if isinstance(cfg, PipelineRunSpec) else f"resume:{ws.name}"
            return _MeteredRetryExecutor(_DryRunStepExecutor(obj, ws, needs),
                                         ("raildeck.dry_run", "dry-run-deterministic"), pol)
        if mode == "external":
            hc = cfg.harness_config or rx.ExternalHarnessConfig(
                wait_timeout_seconds=0.05, poll_interval_seconds=0.01, suspend_on_timeout=True)
            ex = rx.ExternalHarnessStepExecutor(hc, submission_provider=cfg.submission_provider)
            return _MeteredRetryExecutor(ex, ("raildeck.external_harness", hc.harness_id), pol)
        tr = cfg.llm_transport
        if tr is None:
            url = env("RDK_LLM_BASE_URL") or env("OPENAI_BASE_URL")
            if not url:
                raise ValueError("Mode 'llm' requires llm_transport or RDK_LLM_BASE_URL")
            tr = rx.OpenAICompatibleTransport(rx.OpenAIConfig(
                base_url=url, api_key=env("RDK_LLM_API_KEY") or env("OPENAI_API_KEY") or ""))
        base = cfg.llm_config or rx.LlmExecutorConfig(model=env("RDK_LLM_MODEL") or "gpt-4o-mini")
        lc = base if base.context_compiler else replace(base, context_compiler=self._compiler())
        return _MeteredRetryExecutor(rx.LlmStepExecutor(tr, lc), ("raildeck.llm", lc.model), pol)
    def _record_metering(
        self, run_id: str, commits: tuple[rk.ValidationCommitResult, ...],
        meta: Mapping[str, tuple[str, str]],
    ) -> tuple[rc.UsageEvent, ...]:
        out, seen = [], {e.event_id for e in self.metering.list_events(run_id=run_id, limit=10_000)}
        for c in commits:
            att, eid = c.attempt, f"evt_{c.attempt.attempt_id}"
            if eid in seen:
                continue
            fb = (("raildeck.release", "release-executor") if c.task.stage == "09-deployment"
                  else ("raildeck.runtime", "unknown"))
            prov, mod = meta.get(att.attempt_id, fb)
            now, hw = rc.utc_now(), self.metering.high_water_utc()
            out.append(self.metering.record(rc.UsageEvent(
                event_id=eid, run_id=run_id, task_id=att.task_id, provider=prov, model=mod,
                input_tokens=att.input_tokens, output_tokens=att.output_tokens,
                cost_usd=att.cost_usd, recorded_at=hw if (hw is not None and now < hw) else now)))
            seen.add(eid)
        return tuple(out)
    def _create_run_safe(
        self, orch: rs.SdlcStageOrchestrator, spec: PipelineRunSpec, run_id: str
    ) -> None:
        dig = f"sha256:{rc.sha256_hex(spec.objective.encode('utf-8'))}"
        raw = expand_dag_to_tasks(
            run_id, express=spec.express, profile=spec.profile, packs=spec.packs)
        sql = "SELECT 1 FROM tasks WHERE task_id=?"
        if not raw or not self.db.query_one(sql, (raw[0].task_id,)):
            orch.create_run(rs.RunLaunchSpec(
                run_id, spec.workspace_root, dig, spec.express, spec.profile, spec.packs))
            return
        m = {t.task_id: f"{run_id}:{t.task_id}" for t in raw}
        tasks = [t.model_copy(update={"task_id": m[t.task_id], "depends_on": tuple(
            m.get(d, d) for d in t.depends_on)}) for t in raw]
        eff = {rc.ToolEffect.READ} | {e for t in tasks for e in t.budget_ceiling.allowed_effects}
        self.task_store.create_run(rc.Run(
            run_id=run_id, workspace_root=str(spec.workspace_root.resolve()), spec_digest=dig,
            stage=tasks[0].stage, budget_ceiling=rc.BudgetCeiling(allowed_effects=frozenset(eff))))
        self.task_store.create_tasks(tasks)
    async def _drive_run(
        self, orch: rs.SdlcStageOrchestrator, run_id: str, cfg: ResumeRunOptions,
        extras: tuple[Path, tuple[rea.SetupNeed, ...], rrs.RecoveryPlan | None, str, bool],
    ) -> PipelineRunOutcome:
        ws, needs, plan, profile, express = extras
        need_rel = any(t.stage == "09-deployment" and t.state is not rc.TaskState.SUCCEEDED
                       for t in self.task_store.list_tasks(run_id))
        use_dr = cfg.mode == "dry-run" and need_rel
        rel = cfg.release_request or (self._ensure_dryrun_release(run_id, ws) if use_dr else None)
        exe = self._select_executor(cfg, ws, needs)
        res = await orch.run(run_id, exe, release_request=rel, validation_builder=_stage_val_req)
        sc = res.scheduler_result
        evts = self._record_metering(run_id, sc.commits, exe.attempt_meta)
        fb = any(t.stage == "11-feedback-loop" and t.state is rc.TaskState.SUCCEEDED
                 for t in sc.tasks)
        sh = (rsh.SelfHardeningLoop(rsh.SelfHardeningDeps(
            self.db, self.evidence_store, self.okf_store, self.outbox, self.decisions
        )).run(run_id) if (cfg.run_self_harden or fb) else None)
        return PipelineRunOutcome(
            run_id, cfg.mode, sc.run.state, profile, express, sc.tasks, sc.commits,
            sc.suspended_tasks, needs, evts, self.metering.summarize(run_id=run_id),
            res.release_receipt, sh, plan, res.stage_contexts)
    async def start_run(self, spec: PipelineRunSpec) -> PipelineRunOutcome:
        """Create a governed DAG run, intake setup needs, execute ready stages, and meter usage."""
        bad = spec.mode not in VALID_MODES or spec.profile not in VALID_PROFILES
        if bad or not spec.objective.strip():
            raise ValueError("Invalid mode, profile, or empty objective")
        ws, run_id = spec.workspace_root.resolve(), spec.run_id or f"run_{secrets.token_hex(6)}"
        needs = rea.scan_setup_needs(ws, env=spec.env)
        orch = self._build_orch(ws, spec.max_concurrent, spec.stage_checker)
        self._create_run_safe(orch, spec, run_id)
        rea.enqueue_setup_decisions(needs, run_id, self.decisions, asked_by="00-environment")
        return await self._drive_run(
            orch, run_id, spec, (ws, needs, None, spec.profile, spec.express))
    async def resume_run(
        self, run_id: str, options: ResumeRunOptions | None = None
    ) -> PipelineRunOutcome:
        """Skip SUCCEEDED tasks, reclaim expired leases, and continue executing `run_id`."""
        opts = options or ResumeRunOptions()
        if opts.mode not in VALID_MODES:
            raise ValueError(f"Unsupported execution mode: {opts.mode!r}")
        ws = (opts.workspace_root or Path(self.task_store.get_run(run_id).workspace_root)).resolve()
        plan = self.recovery.plan_recovery(run_id, reclaim_leases=True)
        orch = self._build_orch(ws, opts.max_concurrent, opts.stage_checker)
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
            gp.evidence_present(min_count=1), gp.sod_clean()]
        preds.extend(gp.command_exit_zero(c, name=f"check_cmd_{i}")
                     for i, c in enumerate(opts.check_commands, 1))
        spec = rl.GoalSpec(opts.goal_id or f"goal_{run_id}", run_id, tuple(preds),
                           workspace_dir=opts.workspace_dir or Path(run.workspace_root),
                           max_iterations=opts.max_iterations)
        gv = rl.GoalVerifier(self.db, ev, decisions=self.decisions, outbox=self.outbox)
        return await gv.verify_until_met(spec, step_callback=opts.step_callback,
                                         max_iterations=opts.max_iterations)
    def get_status(self, run_id: str | None = None) -> dict[str, Any]:
        """Inspect persisted run status, task counts, open decisions, and honest metering."""
        runs = [dict(r) for r in self.db.query_all(
            "SELECT run_id, stage, state, workspace_root, revision, updated_at "
            "FROM runs ORDER BY created_at DESC, run_id DESC")]
        if run_id is None:
            return {"ok": True, "runs": runs, "run": None, "tasks": [], "open_decisions": [],
                    "usage": self.metering.summarize().model_dump(mode="json")}
        run, u = self.task_store.get_run(run_id), self.metering.summarize(run_id=run_id)
        tasks = [{"task_id": t.task_id, "stage": t.stage, "role": t.role.value,
                  "state": t.state.value} for t in self.task_store.list_tasks(run_id)]
        qs = self.decisions.list_questions(run_id, only_open=True)
        decs = [{"question_id": q.question_id, "stage": q.stage, "blocking": q.blocking,
                 "question": q.question} for q in qs]
        return {"ok": True, "runs": runs, "run": run.model_dump(mode="json"), "tasks": tasks,
                "open_decisions": decs, "usage": u.model_dump(mode="json")}
__all__ = ["VALID_MODES", "VALID_PROFILES", "ExecutionMode", "GoalVerifyOptions",
           "PipelineDriver", "PipelineRunOutcome", "PipelineRunSpec", "ResumeRunOptions"]
