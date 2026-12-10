"""End-to-end governed SDLC PipelineDriver wiring DAG, validators, recovery, and metering (L4)."""

from __future__ import annotations

import asyncio
import os
import secrets
import shlex
import shutil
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
from raildeck.governance import PolicyBroker, is_read_protected_path
from raildeck.kernel.decisions import DecisionQueueStore
from raildeck.kernel.metering import MeteringLedger
from raildeck.kernel.okf_fts5 import OkfKnowledgeStore
from raildeck.profiles.loader import expand_dag_to_tasks
from raildeck.runtime.context.compiler import ContextCompiler

ExecutionMode = Literal["external", "llm", "dry-run"]
VALID_MODES: frozenset[str] = frozenset({"external", "llm", "dry-run"})
VALID_PROFILES: frozenset[str] = frozenset({"lean-mvp", "business-flex", "enterprise-webapp"})
_LEGACY_DRYRUN_IDS: tuple[str, ...] = ("dryrun-builder", "dryrun-reviewer", "dryrun-releaser")
_MAX_READ_TOOL_BYTES = 65_536
_LLM_READ_BLOCKED_PREFIXES: tuple[str, ...] = (
    ".raildeck/evidence",
    ".raildeck/validators",
    ".raildeck/policy",
    ".raildeck/state",
    ".raildeck/kernel.sqlite3",
    ".raildeck/okf.sqlite3",
    ".raildeck/a2a_node_key.json",
)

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
                "(kind='harness_submission') or 'rdk hub', then run "
                f"'rdk run resume {self.run_id}' (or use '--mode dry-run' for local simulation)."
            )
        return out

def _detect_stage_command_checks(
    ws: Path, cfg: ResumeRunOptions
) -> dict[str, dict[str, tuple[str, ...]]]:
    if cfg.command_checks is not None:
        return {
            stg: {name: tuple(argv) for name, argv in checks.items()}
            for stg, checks in cfg.command_checks.items()
        }
    if cfg.mode == "dry-run" or not ws.is_dir():
        return {}
    profile = rea.probe_environment(ws)
    detected: dict[str, tuple[str, ...]] = {}
    for idx, raw_cmd in enumerate(profile.test_commands, 1):
        argv = tuple(shlex.split(raw_cmd, posix=os.name != "nt"))
        if argv and shutil.which(argv[0]) is not None:
            detected[f"detected_test_{idx}"] = argv
    return {"08-testing": detected} if detected else {}


def _reject_symlink_ancestors(candidate: Path, stop_root: Path) -> None:
    cur = candidate
    while cur != stop_root:
        if cur.is_symlink():
            raise PermissionError(f"Symlink read rejected: {cur.name!r}")
        parent = cur.parent
        if parent == cur:
            break
        cur = parent


def _is_llm_read_blocked(rel_posix: str) -> bool:
    return any(
        rel_posix == prefix or rel_posix.startswith(f"{prefix}/")
        for prefix in _LLM_READ_BLOCKED_PREFIXES
    )


def _workspace_read_tool(ws: Path) -> rx.LlmToolSpec:
    resolved_ws = ws.resolve()

    def _read_handler(action: rc.ToolAction) -> dict[str, Any]:
        raw = str(action.arguments.get("path") or "")
        if not raw or "\x00" in raw:
            raise PermissionError(f"Invalid read path rejected: {raw!r}")
        p = Path(raw)
        if p.is_absolute():
            raw_cand = resolved_ws / p.relative_to(ws) if p.is_relative_to(ws) else p
        else:
            raw_cand = resolved_ws / p
        if raw_cand.is_relative_to(resolved_ws):
            _reject_symlink_ancestors(raw_cand, resolved_ws)
        target = raw_cand.resolve()
        if resolved_ws != target and resolved_ws not in target.parents:
            raise ValueError(f"Path outside workspace root: {raw!r}")
        rel = target.relative_to(resolved_ws).as_posix().lower()
        if is_read_protected_path(str(target), str(resolved_ws)) or _is_llm_read_blocked(rel):
            raise PermissionError(f"Protected path read rejected: {raw!r}")
        if not target.is_file():
            raise FileNotFoundError(f"File not found: {raw!r}")
        data = target.read_bytes()[:_MAX_READ_TOOL_BYTES]
        return {"path": str(target), "content": data.decode("utf-8", errors="replace")}

    return rx.LlmToolSpec(
        tool_name="fs.read",
        description="Read a UTF-8 file inside the workspace root (bounded to 64 KiB).",
        effect=rc.ToolEffect.READ,
        parameters_schema={
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
        handler=_read_handler,
    )


class _StageValidatorBackend:
    name: str = "raildeck.runtime.loop.stage_validator"
    isolation_tier: rc.IsolationTier = rc.IsolationTier.TIER_0_WORKTREE
    def __init__(
        self,
        runner: rl.StageValidatorRunner,
        command_checks: Mapping[str, Mapping[str, tuple[str, ...]]] | None = None,
    ) -> None:
        self._runner = runner
        self._command_checks = command_checks or {}
    async def validate(self, req: rr.ValidationRequest) -> rr.ValidationOutcome:
        args = req.action.arguments if req.action else {}
        omap = dict(args["output"]) if isinstance(args.get("output"), Mapping) else {}
        r1, r2 = args.get("evidence_refs", ()), omap.get("evidence_refs") or ()
        refs = list(dict.fromkeys([*(str(r) for r in r1 if r), *(str(r) for r in r2 if r)]))
        body = {**omap, "summary": str(args.get("summary") or omap.get("summary") or ""),
                "evidence_refs": refs}
        stg = str(args.get("stage_id") or req.policy_ctx.stage)
        stage_cmds = dict(self._command_checks.get(stg, {}))
        res = await self._runner.validate(rl.StageValidationInput(
            req.run_id, req.task_id, stg, body, req.workspace_dir, stage_cmds, req.timeout_seconds))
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
        self.attempt_meta[ctx.attempt_id], attempt, compactions = (self._prov, self._mod), 1, 0
        max_compactions = max(1, self._pol.max_infra_retries)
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
            if dec.action is rrs.RetryAction.COMPACT_AND_RETRY:
                if compactions >= max_compactions:
                    return replace(res, succeeded=False, requires_input=True)
                compactions += 1
                if len(ctx.unread_messages) > 2:
                    ctx.unread_messages = ctx.unread_messages[-2:]
                if callable(hook := getattr(self._inner, "compact", None)):
                    hook()
                attempt += 1
                continue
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
        self._okf_db_path = okf_db_path or (sd / "okf.sqlite3")
        self.okf_store = OkfKnowledgeStore(self._okf_db_path)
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
        self, ws: Path, cfg: ResumeRunOptions
    ) -> rs.SdlcStageOrchestrator:
        ev, ts, db, dc = self.evidence_store, self.task_store, self.db, self.decisions
        pkr = rs.StageContextPacker(ev, rk.DeliveryBudgeter(ev), compiler=self._compiler())
        reg_tools = frozenset({"fs.read"}) if cfg.mode == "llm" else frozenset()
        wrk = rr.TaskWorker(rr.WorkerDeps(
            ts, self._broker, ev, inbox_store=self.inbox,
            registered_tools=reg_tools, okf_db_path=self._okf_db_path,
        ))
        svr = rl.StageValidatorRunner(
            rl.ValidatorRegistry.from_workspace(ws), evidence_store=ev, checker=cfg.stage_checker)
        cmd_checks = _detect_stage_command_checks(ws, cfg)
        sch = rr.DagScheduler(rr.SchedulerDeps(
            ts, wrk, rr.ValidationRunner((_StageValidatorBackend(svr, cmd_checks),)),
        ), max_concurrent=cfg.max_concurrent)
        rel = rs.ReleaseExecutor(db, self.approvals, ev)
        return rs.SdlcStageOrchestrator(rs.OrchestratorDeps(db, ts, dc, ev, pkr, sch, rel))

    def _deactivate_principals(self, principal_ids: tuple[str, ...]) -> None:
        all_ids = tuple(dict.fromkeys((*principal_ids, *_LEGACY_DRYRUN_IDS)))
        placeholders = ",".join("?" for _ in all_ids)
        with self.db.transaction() as conn:
            conn.execute(
                f"UPDATE principals SET active = 0 WHERE principal_id IN ({placeholders})",
                all_ids,
            )

    def _ensure_dryrun_release(self, run_id: str, ws: Path) -> rs.ReleaseRequest:
        dig = rc.sha256_hex(f"dryrun:{run_id}".encode())
        tok = secrets.token_hex(6)
        b_id, r_id, rel_id = (
            f"dryrun-builder-{tok}", f"dryrun-reviewer-{tok}", f"dryrun-releaser-{tok}"
        )
        b_sec, r_sec, rel_sec = (
            secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        )
        ephemeral = (
            (b_id, ("builder",), b_sec),
            (r_id, ("reviewer",), r_sec),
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
                    pol = rc.GatePolicy(gate_id=gid, stage=stg, required_roles=(role,),
                                        distinct_from_gates=dist)
                    self.approvals.record_approval(rk.ApprovalRequest(
                        run_id, pol, pid, sec, role, dig, builder_principal_id=b_id))
        finally:
            self._deactivate_principals((b_id, r_id, rel_id))
        return rs.ReleaseRequest(run_id, "simulated", f"dryrun/{run_id}", dig, ws, b_id)

    def _select_executor(
        self, cfg: ResumeRunOptions, ws: Path, needs: tuple[rea.SetupNeed, ...]
    ) -> _MeteredRetryExecutor:
        mode: ExecutionMode = cfg.mode or "external"
        pol, env = cfg.retry_policy or rrs.RetryPolicy(3, 0.02, 0.5), os.environ.get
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
            api_key = env("RDK_LLM_API_KEY") or env("OPENAI_API_KEY") or ""
            url = env("RDK_LLM_BASE_URL") or env("OPENAI_BASE_URL")
            if not url and env("OPENAI_API_KEY"):
                url = "https://api.openai.com/v1"
            if not url:
                raise ValueError(
                    "Mode 'llm' requires llm_transport, RDK_LLM_BASE_URL, or OPENAI_API_KEY"
                )
            tr = rx.OpenAICompatibleTransport(rx.OpenAIConfig(base_url=url, api_key=api_key))
        base = cfg.llm_config or rx.LlmExecutorConfig(model=env("RDK_LLM_MODEL") or "gpt-4o-mini")
        lc = base if base.context_compiler else replace(base, context_compiler=self._compiler())
        tools = (_workspace_read_tool(ws),) if ws.is_dir() else ()
        return _MeteredRetryExecutor(
            rx.LlmStepExecutor(tr, lc, tools=tools), ("raildeck.llm", lc.model), pol
        )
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
    def _resolve_persisted_mode(self, run_id: str) -> ExecutionMode:
        events = self.outbox.list_events(run_id, after_seq=0)
        for evt in reversed(events):
            if evt.event_type == "run.mode_selected":
                raw = evt.payload.get("mode")
                if raw == "external":
                    return "external"
                if raw == "llm":
                    return "llm"
                if raw == "dry-run":
                    return "dry-run"
        return "external"

    async def _drive_run(
        self, orch: rs.SdlcStageOrchestrator, run_id: str, cfg: ResumeRunOptions,
        extras: tuple[Path, tuple[rea.SetupNeed, ...], rrs.RecoveryPlan | None, str, bool],
    ) -> PipelineRunOutcome:
        ws, needs, plan, profile, express = extras
        mode: ExecutionMode = cfg.mode or "external"
        need_rel = any(t.stage == "09-deployment" and t.state is not rc.TaskState.SUCCEEDED
                       for t in self.task_store.list_tasks(run_id))
        use_dr = mode == "dry-run" and need_rel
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
            run_id, mode, sc.run.state, profile, express, sc.tasks, sc.commits,
            sc.suspended_tasks, needs, evts, self.metering.summarize(run_id=run_id),
            res.release_receipt, sh, plan, res.stage_contexts)
    async def start_run(self, spec: PipelineRunSpec) -> PipelineRunOutcome:
        """Create a governed DAG run, intake setup needs, execute ready stages, and meter usage."""
        bad = spec.mode not in VALID_MODES or spec.profile not in VALID_PROFILES
        if bad or not spec.objective.strip():
            raise ValueError("Invalid mode, profile, or empty objective")
        ws, run_id = spec.workspace_root.resolve(), spec.run_id or f"run_{secrets.token_hex(6)}"
        needs = rea.scan_setup_needs(ws, env=spec.env)
        orch = self._build_orch(ws, spec)
        self._create_run_safe(orch, spec, run_id)
        self.outbox.append(rk.OutboxEventInput(
            run_id, "run.mode_selected", "pipeline-driver", payload={"mode": spec.mode},
        ))
        rea.enqueue_setup_decisions(needs, run_id, self.decisions, asked_by="00-environment")
        return await self._drive_run(
            orch, run_id, spec, (ws, needs, None, spec.profile, spec.express))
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
        plan = self.recovery.plan_recovery(run_id, reclaim_leases=True)
        orch = self._build_orch(ws, opts)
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
        spec = rl.GoalSpec(
            opts.goal_id or f"goal_{run_id}", run_id, tuple(preds),
            workspace_dir=opts.workspace_dir or Path(run.workspace_root),
            max_iterations=opts.max_iterations, allow_simulated=opts.allow_simulated,
        )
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
