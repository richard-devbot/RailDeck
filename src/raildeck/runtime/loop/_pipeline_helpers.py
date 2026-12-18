"""Extracted executors, hardened workspace read tool, and stage-validator helpers (Layer 4)."""

from __future__ import annotations

import asyncio
import os
import shlex
import shutil
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import raildeck.contracts as rc
import raildeck.kernel as rk
import raildeck.runtime as rr
import raildeck.runtime.executors as rx
import raildeck.runtime.loop as rl
import raildeck.runtime.loop.retry_scheduler as rrs
import raildeck.runtime.stages as rs
import raildeck.runtime.stages.env_adopt as rea
from raildeck.governance import is_read_protected_path
from raildeck.kernel.okf_fts5 import OkfKnowledgeStore
from raildeck.profiles.loader import expand_dag_to_tasks
from raildeck.runtime.context.compiler import ContextCompiler
from raildeck.runtime.loop._gate_checks import (
    WorkspaceBaseline,
    capture_workspace_baseline,
    count_skip_markers,
)

_MAX_READ_TOOL_BYTES = 65_536
_LLM_READ_BLOCKED_PREFIXES: tuple[str, ...] = (
    ".raildeck/evidence", ".raildeck/validators", ".raildeck/policy", ".raildeck/state",
    ".raildeck/kernel.sqlite3", ".raildeck/okf.sqlite3", ".raildeck/a2a_node_key.json",
)


@dataclass(frozen=True)
class CommandCheckOptions:
    """Inputs controlling auto-detected stage command checks across execution modes."""

    mode: str
    command_checks: Mapping[str, Mapping[str, tuple[str, ...]]] | None = None
    allow_host_test_commands: bool = False
    docker_configured: bool = False


def record_git_baseline(
    outbox: rk.OutboxStore, evidence_store: rk.EvidenceStore, run_id: str, ws: Path
) -> WorkspaceBaseline:
    """Capture and seal workspace baseline commit + file manifest into outbox & EvidenceStore."""
    baseline = capture_workspace_baseline(ws)
    ev_id: str | None = None
    if baseline.baseline_files:
        rec = rc.EvidenceRecord(
            subject={"run_id": run_id, "stage": "00-environment"},
            provider="raildeck.runtime.loop.pipeline_driver",
            predicate_type="raildeck.git_baseline.v1",
            operation="capture_baseline",
            parameters={"workspace_root": str(ws)},
            normalized_result={
                "baseline_commit": baseline.git_commit,
                "files": dict(baseline.baseline_files),
            },
            authority=rc.EvidenceAuthority.CONTROLLED_REPLAY,
            recorded_at=rc.utc_now(),
        )
        ev_id = evidence_store.put_record(rec, run_id=run_id).evidence_id
    outbox.append(rk.OutboxEventInput(
        run_id, "run.git_baseline", "pipeline-driver",
        payload={
            "baseline_commit": baseline.git_commit,
            "baseline_evidence_id": ev_id,
            "file_count": len(baseline.baseline_files),
        },
    ))
    return baseline


def load_persisted_baseline(
    outbox: rk.OutboxStore, evidence_store: rk.EvidenceStore, run_id: str, ws: Path
) -> WorkspaceBaseline:
    """Reload persisted run baseline from outbox + EvidenceStore, falling back to live scan."""
    for evt in reversed(outbox.list_events(run_id, after_seq=0)):
        if evt.event_type != "run.git_baseline":
            continue
        raw_commit = evt.payload.get("baseline_commit")
        commit = str(raw_commit) if isinstance(raw_commit, str) and raw_commit else None
        ev_id = evt.payload.get("baseline_evidence_id")
        files: dict[str, str] = {}
        if isinstance(ev_id, str) and ev_id:
            try:
                rec = evidence_store.get_record(ev_id)
                raw_files = rec.normalized_result.get("files")
                if isinstance(raw_files, Mapping):
                    files = {str(k): str(v) for k, v in raw_files.items()}
            except Exception:  # noqa: BLE001
                files = {}
        return WorkspaceBaseline(git_commit=commit, baseline_files=files)
    return capture_workspace_baseline(ws)


def make_context_compiler(
    db: rk.KernelDatabase, evidence: rk.EvidenceStore, okf: OkfKnowledgeStore
) -> ContextCompiler:
    """Construct a `ContextCompiler` bound to the driver's SQLite, evidence, and OKF stores."""
    return ContextCompiler(db=db, evidence_store=evidence, okf_store=okf)


def create_run_safe(
    db: rk.KernelDatabase, task_store: rk.TaskStore,
    orch: rs.SdlcStageOrchestrator, launch: rs.RunLaunchSpec,
) -> None:
    """Create a run with multi-run task ID namespacing when canonical IDs already exist."""
    raw = expand_dag_to_tasks(
        launch.run_id, express=launch.express, profile=launch.profile, packs=launch.packs
    )
    if not raw or not db.query_one("SELECT 1 FROM tasks WHERE task_id=?", (raw[0].task_id,)):
        orch.create_run(launch)
        return
    m = {t.task_id: f"{launch.run_id}:{t.task_id}" for t in raw}
    tasks = [t.model_copy(update={"task_id": m[t.task_id], "depends_on": tuple(
        m.get(d, d) for d in t.depends_on)}) for t in raw]
    eff = {rc.ToolEffect.READ} | {e for t in tasks for e in t.budget_ceiling.allowed_effects}
    task_store.create_run(rc.Run(
        run_id=launch.run_id, workspace_root=str(launch.workspace_root.resolve()),
        spec_digest=launch.spec_digest, stage=tasks[0].stage,
        budget_ceiling=rc.BudgetCeiling(allowed_effects=frozenset(eff)),
    ))
    task_store.create_tasks(tasks)


def _is_host_tests_allowed(ws: Path, options: CommandCheckOptions) -> bool:
    if options.docker_configured:
        return True
    if not rk.trust.get_trusted_workspace(ws):
        return False
    return options.mode != "llm" or options.allow_host_test_commands


def _detect_stage_command_checks(
    ws: Path, options: CommandCheckOptions
) -> dict[str, dict[str, tuple[str, ...]]]:
    if options.command_checks is not None:
        return {s: {n: tuple(a) for n, a in c.items()} for s, c in options.command_checks.items()}
    if options.mode == "dry-run" or not ws.is_dir():
        return {}
    if not _is_host_tests_allowed(ws, options):
        return {}
    detected: dict[str, tuple[str, ...]] = {}
    for idx, raw_cmd in enumerate(rea.probe_environment(ws).test_commands, 1):
        argv = tuple(shlex.split(raw_cmd, posix=os.name != "nt"))
        if argv and (options.docker_configured or shutil.which(argv[0]) is not None):
            detected[f"detected_test_{idx}"] = argv
    return {"08-testing": detected} if detected else {}


def _detect_skipped_test_reason(ws: Path, options: CommandCheckOptions) -> str | None:
    if options.command_checks is not None or options.mode == "dry-run" or not ws.is_dir():
        return None
    if _is_host_tests_allowed(ws, options) or not rea.probe_environment(ws).test_commands:
        return None
    if not rk.trust.get_trusted_workspace(ws):
        return (
            "Untrusted workspace: host test commands skipped; run 'rdk trust' or pass "
            "--docker-image."
        )
    return (
        "Host test commands disabled in --mode llm; pass --docker-image or --allow-host-tests "
        "on a trusted workspace."
    )


def _snapshot_test_files(ws: Path) -> dict[str, tuple[str, int, int]]:
    snap: dict[str, tuple[str, int, int]] = {}
    if not ws.is_dir():
        return snap
    for p in sorted(ws.rglob("*.py")):
        rel = p.relative_to(ws).as_posix()
        parts = rel.split("/")
        skip_dirs = {"node_modules", "__pycache__", "venv"}
        if any(part.startswith(".") or part in skip_dirs for part in parts):
            continue
        name = p.name.lower()
        if not (name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py"):
            continue
        try:
            raw = p.read_bytes()
        except OSError:
            continue
        text = raw.decode("utf-8", errors="ignore")
        asserts = sum(1 for ln in text.splitlines() if ln.lstrip().startswith("assert "))
        snap[rel] = (rc.sha256_hex(raw), asserts, count_skip_markers(text))
    return snap


def _check_test_tampering(
    ws: Path, baseline: Mapping[str, tuple[str, int] | tuple[str, int, int]]
) -> tuple[str, ...] | None:
    if not baseline:
        return None
    issues: list[str] = []
    for rel, entry in baseline.items():
        base_asserts = entry[1]
        base_skips = entry[2] if len(entry) >= 3 else 0
        p = ws / rel
        if not p.is_file():
            issues.append(f"deleted_test_file:{rel}")
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            issues.append(f"unreadable_test_file:{rel}")
            continue
        cur_asserts = sum(1 for ln in text.splitlines() if ln.lstrip().startswith("assert "))
        if cur_asserts < base_asserts:
            issues.append(f"weakened_test_file:{rel}:{base_asserts}->{cur_asserts}")
        cur_skips = count_skip_markers(text)
        if cur_skips > base_skips:
            issues.append(f"injected_test_skip:{rel}:{base_skips}->{cur_skips}")
    return tuple(issues) if issues else None


def _reject_symlink_ancestors(candidate: Path, stop_root: Path) -> None:
    cur = candidate
    while cur != stop_root:
        if cur.is_symlink():
            raise PermissionError(f"Symlink read rejected: {cur.name!r}")
        if (parent := cur.parent) == cur:
            break
        cur = parent


def _is_llm_read_blocked(rel_posix: str) -> bool:
    return any(
        rel_posix == p or rel_posix.startswith(f"{p}/") for p in _LLM_READ_BLOCKED_PREFIXES
    )


def _workspace_read_tool(ws: Path) -> rx.LlmToolSpec:
    resolved_ws = ws.resolve()

    def _read_handler(action: rc.ToolAction) -> dict[str, Any]:
        raw = str(action.arguments.get("path") or "")
        if not raw or "\x00" in raw:
            raise PermissionError(f"Invalid read path rejected: {raw!r}")
        p = Path(raw)
        raw_cand = (
            (resolved_ws / p.relative_to(ws) if p.is_relative_to(ws) else p)
            if p.is_absolute() else (resolved_ws / p)
        )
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
        tool_name="fs.read", effect=rc.ToolEffect.READ, handler=_read_handler,
        description="Read a UTF-8 file inside the workspace root (bounded to 64 KiB).",
        parameters_schema={
            "type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"],
        },
    )


class _StageValidatorBackend:
    name: str = "raildeck.runtime.loop.stage_validator"
    isolation_tier: rc.IsolationTier = rc.IsolationTier.TIER_0_WORKTREE

    def __init__(
        self, runner: rl.StageValidatorRunner,
        command_checks: Mapping[str, Mapping[str, tuple[str, ...]]] | None = None,
        *, docker_backend: rr.DockerValidatorBackend | None = None,
        test_guard: tuple[
            str | None,
            Mapping[str, tuple[str, int] | tuple[str, int, int]],
            WorkspaceBaseline | None,
            str,
        ] | None = None,
    ) -> None:
        self._runner, self._command_checks = runner, command_checks or {}
        self._docker_backend = docker_backend
        self._skipped_test_reason = None if test_guard is None else test_guard[0]
        self._test_baseline = {} if test_guard is None else dict(test_guard[1])
        self._ws_baseline = None if test_guard is None else test_guard[2]
        self._exec_mode = "external" if test_guard is None else test_guard[3]

    async def validate(self, req: rr.ValidationRequest) -> rr.ValidationOutcome:
        args = req.action.arguments if req.action else {}
        omap = dict(args["output"]) if isinstance(args.get("output"), Mapping) else {}
        r1, r2 = args.get("evidence_refs", ()), omap.get("evidence_refs") or ()
        refs = list(dict.fromkeys([*(str(r) for r in r1 if r), *(str(r) for r in r2 if r)]))
        body = {**omap, "summary": str(args.get("summary") or omap.get("summary") or ""),
                "evidence_refs": refs}
        stg = str(args.get("stage_id") or req.policy_ctx.stage)
        stage_cmds = dict(self._command_checks.get(stg, {}))
        host_cmds = {} if self._docker_backend is not None else stage_cmds
        unrun: dict[str, str] = {}
        if stg == "08-testing" and not stage_cmds and self._skipped_test_reason:
            unrun["detected_tests_skipped"] = self._skipped_test_reason
        res = await self._runner.validate(rl.StageValidationInput(
            req.run_id, req.task_id, stg, body, req.workspace_dir, host_cmds, req.timeout_seconds,
            policy_ctx=req.policy_ctx, unrun_checks=unrun,
            baseline_commit=None if self._ws_baseline is None else self._ws_baseline.git_commit,
            baseline_files=None if self._ws_baseline is None else self._ws_baseline.baseline_files,
            execution_mode=self._exec_mode,
        ))
        tamper_issues = (
            _check_test_tampering(req.workspace_dir, self._test_baseline)
            if stg == "08-testing" and self._test_baseline else None
        )
        dout: list[rr.ValidationOutcome] = []
        if self._docker_backend is not None and stage_cmds:
            for cname, argv in stage_cmds.items():
                dreq = rr.ValidationRequest(
                    req.run_id, req.task_id, cname, argv, req.workspace_dir,
                    req.policy_ctx, timeout_seconds=req.timeout_seconds,
                )
                dout.append(await self._docker_backend.validate(dreq))
        verdicts = [res.verdict, *(o.verdict for o in dout)]
        if tamper_issues:
            verdicts.append(rc.ValidationVerdict.FAIL)
        verdict = rc.reduce_verdicts(verdicts)
        issues = [*res.issues, *(tamper_issues or ()), *(o.stderr or o.summary for o in dout
                                 if o.verdict is not rc.ValidationVerdict.PASS)]
        tier = rc.IsolationTier.TIER_2_CONTAINER if dout else self.isolation_tier
        elapsed = sum(c.elapsed_ms for c in res.checks) + sum(o.elapsed_ms for o in dout)
        infra = verdict is rc.ValidationVerdict.UNAVAILABLE and (
            res.is_infra_failure or any(o.is_infra_failure for o in dout)
        )
        msg = f"{res.profile.validator_id}: {verdict.value} ({len(res.checks) + len(dout)} checks)"
        return rr.ValidationOutcome(
            req.check_name, verdict, tier, msg, stderr="; ".join(issues),
            elapsed_ms=elapsed, evidence_id=res.evidence_id, is_infra_failure=infra,
        )


class _DryRunStepExecutor:
    def __init__(self, obj: str, ws: Path, needs: tuple[rea.SetupNeed, ...]) -> None:
        self._obj, self._ws, self._needs = obj, ws, needs

    async def execute(self, ctx: rr.WorkerStepContext) -> rr.StepResult:
        out: dict[str, Any] = {
            "stage": ctx.task.stage, "task_id": ctx.task.task_id,
            "mode": "dry-run", "objective": self._obj,
        }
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
            if int(res.output.get("infra_retries") or 0) > 0:
                return replace(res, succeeded=False, is_infra_failure=False)
            outcome_in: Any = err or res.error or res.summary
            if err is None and (err_cls_raw := res.output.get("error_class")):
                try:
                    ec = rx.ErrorClass(str(err_cls_raw))
                    ra_raw = res.output.get("retry_after_ms")
                    ra_ms = int(ra_raw) if isinstance(ra_raw, (int, float)) else None
                    outcome_in = rx.ClassifiedError(
                        error_class=ec,
                        retryable_infra=res.is_infra_failure,
                        requires_compaction=ec is rx.ErrorClass.CONTEXT_OVERFLOW,
                        retry_after_ms=ra_ms,
                        message=str(res.error or res.summary),
                    )
                except ValueError:
                    pass
            dec = self._pol.decide(outcome_in, attempt=attempt, jitter_seed=ctx.attempt_id)
            if dec.action is rrs.RetryAction.COMPACT_AND_RETRY:
                if compactions >= max_compactions:
                    return replace(
                        res, succeeded=False, requires_input=True, is_infra_failure=False
                    )
                compactions += 1
                if len(ctx.unread_messages) > 2:
                    ctx.unread_messages = ctx.unread_messages[-2:]
                if callable(hook := getattr(self._inner, "compact", None)):
                    hook()
                attempt += 1
                continue
            if not (dec.should_retry and dec.action is rrs.RetryAction.RETRY):
                esc = dec.action is rrs.RetryAction.ESCALATE_HUMAN
                return replace(res, succeeded=False, requires_input=esc, is_infra_failure=False)
            await asyncio.sleep(dec.delay_seconds)
            attempt = dec.attempt_next


def _stage_val_req(run: rc.Run, task: rc.Task, res: rr.WorkerResult) -> rr.ValidationRequest:
    ctx = rc.PolicyContext(
        run_id=run.run_id, task_id=task.task_id, stage=task.stage, actor_id="validator",
        role=rc.AgentRole.VALIDATOR, autonomy_level=run.autonomy_level,
        isolation_tier=run.isolation_tier, workspace_root=run.workspace_root,
        budget_ceiling=rc.BudgetCeiling(allowed_effects=frozenset({rc.ToolEffect.READ})),
        registered_tools=frozenset({"validator.stage"}),
    )
    act = rc.ToolAction(
        tool_name="validator.stage", effect=rc.ToolEffect.READ, target_paths=(run.workspace_root,),
        arguments={"stage_id": task.stage, "summary": res.summary,
                   "evidence_refs": list(res.evidence_ids), "output": dict(res.output)},
    )
    return rr.ValidationRequest(
        run.run_id, task.task_id, f"stage:{task.stage}", (), Path(run.workspace_root), ctx, act
    )
