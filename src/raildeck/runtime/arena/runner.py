"""Async Speculative Parallel Arena runner with TaskGroup, mutation oracle & DSSE receipts."""

from __future__ import annotations

import asyncio
import inspect
import json
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Literal

from raildeck.contracts import (
    AgentRole,
    Attempt,
    AutonomyLevel,
    BudgetCeiling,
    EnforcementTier,
    EvidenceAuthority,
    EvidenceRecord,
    IsolationTier,
    PolicyContext,
    Run,
    Task,
    TaskState,
    ToolAction,
    ToolEffect,
    ValidationVerdict,
    sha256_hex,
    utc_now,
)
from raildeck.governance import PolicyBroker
from raildeck.kernel import (
    EvidenceStore,
    KernelDatabase,
    LeaseFence,
    TaskStore,
    ValidationOutcomeInput,
)
from raildeck.kernel.attestation import (
    Ed25519KeyPair,
    build_flight_recorder_bundle,
    verify_flight_recorder_bundle,
)
from raildeck.kernel.db import dt_to_iso
from raildeck.kernel.ed25519 import load_or_create_attestation_key
from raildeck.kernel.os_compat import atomic_write_bytes
from raildeck.runtime.arena.worktree import ArenaPatch, ArenaWorkspaceManager, ArenaWorktree
from raildeck.runtime.mutation_oracle import (
    MutationOracleConfig,
    MutationScore,
    parse_unified_diff_lines,
    run_diff_mutation_oracle,
)
from raildeck.runtime.process_tree import ProcessEnvSpec
from raildeck.runtime.sandbox import (
    SandboxRouter,
    SandboxWiringConfig,
    build_sandbox_validator_backend,
)
from raildeck.runtime.validator import (
    SubprocessValidatorBackend,
    ValidationRequest,
    ValidationRunner,
    ValidatorBackend,
)

ContenderBuilder = Callable[[Path], Awaitable[str | None] | str | None]
ContenderStatus = Literal[
    "promoted", "passed_unpromoted", "rejected_mutation",
    "rejected_tests", "rejected_policy", "failed",
]
_ARENA_TOOLS = frozenset({"arena.contender.build", "validator.run"})


@dataclass(frozen=True)
class ContenderSpec:
    """Declarative specification for one speculative arena contender."""

    contender_id: str
    label: str
    builder: ContenderBuilder
    model: str = "default"


@dataclass(frozen=True)
class ArenaConfig:
    """Execution parameters for `SpeculativeArenaRunner.run_race`."""

    arena_id: str
    run_id: str
    test_command: tuple[str, ...]
    mutation_threshold: float = 0.8
    mutant_count: int = 24
    timeout_seconds: float = 30.0
    base_ref: str = "HEAD"
    state_dir: Path | None = None
    cleanup_worktrees: bool = True
    apply_winner: bool = False
    env: Mapping[str, str] | ProcessEnvSpec | None = None
    isolation_tier: IsolationTier | None = None
    docker_image: str | None = None
    fail_closed: bool = True


@dataclass(frozen=True)
class ArenaDeps:
    """Optional injected kernel/governance dependencies for `SpeculativeArenaRunner`."""

    broker: PolicyBroker | None = None
    db: KernelDatabase | None = None
    evidence_store: EvidenceStore | None = None
    signing_key: Ed25519KeyPair | None = None
    policy_ctx: PolicyContext | None = None
    validator_backends: tuple[ValidatorBackend, ...] | None = None
    sandbox_router: SandboxRouter | None = None


@dataclass(frozen=True)
class ContenderResult:
    """Full verification & mutation outcome for a single contender."""

    contender_id: str
    label: str
    model: str
    status: ContenderStatus
    test_verdict: ValidationVerdict
    mutation: MutationScore
    diff_loc: int
    diff_sha256: str
    changed_files: tuple[str, ...]
    patch_diff: str
    evidence_ids: tuple[str, ...]
    elapsed_ms: int
    summary: str
    rejection_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize contender result for persisted race summaries & Hub API."""
        return {
            "contender_id": self.contender_id, "label": self.label, "model": self.model,
            "status": self.status, "test_verdict": self.test_verdict.value,
            "mutation": self.mutation.to_dict(), "diff_loc": self.diff_loc,
            "diff_sha256": self.diff_sha256, "changed_files": list(self.changed_files),
            "evidence_ids": list(self.evidence_ids), "elapsed_ms": self.elapsed_ms,
            "summary": self.summary, "rejection_reason": self.rejection_reason,
        }


@dataclass(frozen=True)
class ArenaRaceResult:
    """Persisted result of a concurrent speculative arena race."""

    arena_id: str
    run_id: str
    base_commit: str
    mutation_threshold: float
    winner_id: str | None
    contenders: tuple[ContenderResult, ...]
    attestation_path: str | None
    attestation_digest: str | None
    attestation_verified: bool
    recorded_at: str
    promoted_by: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize race summary to JSON-safe dict for Hub & CLI projection."""
        return {
            "arena_id": self.arena_id, "run_id": self.run_id,
            "base_commit": self.base_commit, "mutation_threshold": self.mutation_threshold,
            "winner_id": self.winner_id, "contenders": [c.to_dict() for c in self.contenders],
            "attestation_path": self.attestation_path,
            "attestation_digest": self.attestation_digest,
            "attestation_verified": self.attestation_verified,
            "recorded_at": self.recorded_at, "promoted_by": self.promoted_by,
        }


@dataclass(frozen=True)
class _RuntimeHandles:
    state_dir: Path
    db: KernelDatabase
    owns_db: bool
    evidence: EvidenceStore
    broker: PolicyBroker
    validator: ValidationRunner
    base_ctx: PolicyContext
    signing_key: Ed25519KeyPair | None
    created_worktrees: list[ArenaWorktree]


@dataclass(frozen=True)
class _ContenderRunData:
    result: ContenderResult
    worktree: ArenaWorktree
    patch: ArenaPatch


def arenas_dir(state_dir: Path) -> Path:
    """Return `<state_dir>/arenas` storage directory."""
    return state_dir / "arenas"


def _validate_arena_id(arena_id: str) -> str:
    cleaned = arena_id.strip()
    if not cleaned or "/" in cleaned or "\\" in cleaned or ".." in cleaned:
        raise ValueError(f"Unsafe arena_id: {arena_id!r}")
    return cleaned


def save_arena_race(state_dir: Path, summary: Mapping[str, Any]) -> Path:
    """Atomically persist an arena race summary JSON under `<state_dir>/arenas/`."""
    arena_id = _validate_arena_id(str(summary.get("arena_id") or ""))
    out_dir = arenas_dir(state_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / f"{arena_id}.json"
    raw = (json.dumps(dict(summary), indent=2, sort_keys=True) + "\n").encode("utf-8")
    atomic_write_bytes(target, raw, readonly=False)
    return target


def load_arena_races(state_dir: Path) -> list[dict[str, Any]]:
    """Load persisted arena race summaries sorted newest-first."""
    out_dir = arenas_dir(state_dir)
    if not out_dir.is_dir():
        return []
    races: list[dict[str, Any]] = []
    for path in sorted(out_dir.glob("*.json")):
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(loaded, dict) and isinstance(loaded.get("arena_id"), str):
            races.append(loaded)
    races.sort(key=lambda r: str(r.get("recorded_at", "")), reverse=True)
    return races


def load_arena_race(state_dir: Path, arena_id: str) -> dict[str, Any] | None:
    """Load one persisted arena race summary by `arena_id`, or None if missing."""
    try:
        safe_id = _validate_arena_id(arena_id)
    except ValueError:
        return None
    target = arenas_dir(state_dir) / f"{safe_id}.json"
    if not target.is_file():
        return None
    try:
        loaded = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return loaded if isinstance(loaded, dict) else None


def promote_arena_contender(
    state_dir: Path, arena_id: str, contender_id: str, actor: str,
) -> dict[str, Any]:
    """Fail-dominantly promote an eligible contender on a persisted arena race."""
    race = load_arena_race(state_dir, arena_id)
    if race is None:
        raise KeyError(f"Arena race not found: {arena_id}")
    contenders = race.get("contenders")
    if not isinstance(contenders, list):
        raise ValueError("Corrupt arena race summary: missing contenders list")
    target = next((c for c in contenders if c.get("contender_id") == contender_id), None)
    if target is None:
        raise KeyError(f"Contender {contender_id!r} not found in arena {arena_id!r}")
    mut = target.get("mutation") if isinstance(target.get("mutation"), dict) else {}
    if target.get("test_verdict") != ValidationVerdict.PASS.value or not bool(mut.get("passed")):
        raise PermissionError(
            f"Cannot promote contender {contender_id!r}: failed fail-dominant test/mutation gate."
        )
    for item in contenders:
        if item.get("contender_id") == contender_id:
            item["status"] = "promoted"
        elif item.get("status") == "promoted":
            item["status"] = "passed_unpromoted"
    race["winner_id"], race["promoted_by"] = contender_id, actor
    save_arena_race(state_dir, race)
    return race


def _default_policy_ctx(run_id: str, workspace_root: Path) -> PolicyContext:
    effects = frozenset({ToolEffect.READ, ToolEffect.WRITE, ToolEffect.EXEC})
    return PolicyContext(
        run_id=run_id, stage="arena", actor_id="arena-runner", role=AgentRole.BUILDER,
        autonomy_level=AutonomyLevel.AUTO_PILOT, isolation_tier=IsolationTier.TIER_0_WORKTREE,
        enforcement_tier=EnforcementTier.TIER_1_KERNEL,
        budget_ceiling=BudgetCeiling(allowed_effects=effects),
        workspace_root=str(workspace_root), registered_tools=_ARENA_TOOLS,
    )


def _narrow_ctx_for_worktree(base_ctx: PolicyContext, worktree: ArenaWorktree) -> PolicyContext:
    wt_root = str(worktree.path)
    narrowed = base_ctx.budget_ceiling.model_copy(update={"allowed_paths": (wt_root,)})
    parent = (
        base_ctx.parent_ceiling.model_copy(update={"allowed_paths": (wt_root,)})
        if base_ctx.parent_ceiling is not None
        else narrowed
    )
    return base_ctx.model_copy(
        update={
            "task_id": f"arena:{worktree.contender_id}", "actor_id": worktree.contender_id,
            "workspace_root": wt_root, "budget_ceiling": narrowed,
            "parent_ceiling": parent,
            "registered_tools": base_ctx.registered_tools | _ARENA_TOOLS,
        }
    )


def _empty_mutation_score(threshold: float, reason: str) -> MutationScore:
    return MutationScore(0, 0, 0, 0.0, threshold, False, (), reason)


def _classify_contender(
    verdict: ValidationVerdict, mutation: MutationScore,
) -> tuple[ContenderStatus, str | None]:
    if verdict is not ValidationVerdict.PASS:
        return "rejected_tests", f"Validation verdict={verdict.value}"
    if not mutation.passed:
        pct = round(mutation.score_ratio * 100.0, 1)
        req = round(mutation.threshold * 100.0, 1)
        return "rejected_mutation", f"Mutation kill score {pct}% below {req}% (hollow tests)"
    return "passed_unpromoted", None


def _select_winner(
    results: Sequence[ContenderResult],
) -> tuple[str | None, tuple[ContenderResult, ...]]:
    eligible = [
        r for r in results if r.test_verdict is ValidationVerdict.PASS and r.mutation.passed
    ]
    winner_id: str | None = None
    if eligible:
        # Highest mutation kill score -> smallest diff LOC (Ponytail) -> deterministic ID.
        best = min(eligible, key=lambda r: (-r.mutation.score_ratio, r.diff_loc, r.contender_id))
        winner_id = best.contender_id
    updated = [
        replace(item, status="promoted")
        if winner_id is not None and item.contender_id == winner_id
        else replace(item, status="passed_unpromoted")
        if item.test_verdict is ValidationVerdict.PASS and item.mutation.passed
        else item
        for item in results
    ]
    return winner_id, tuple(updated)


def _record_kernel_promotion(
    handles: _RuntimeHandles, config: ArenaConfig, winner: ContenderResult, base_commit: str,
) -> tuple[str, str, bool]:
    tasks = TaskStore(handles.db)
    if not handles.db.query_one("SELECT 1 FROM runs WHERE run_id = ?", (config.run_id,)):
        tasks.create_run(
            Run(
                run_id=config.run_id, workspace_root=str(handles.state_dir.parent),
                spec_digest=f"sha256:{sha256_hex(config.arena_id.encode('utf-8'))}",
                stage="arena", autonomy_level=AutonomyLevel.AUTO_PILOT, state=TaskState.SUCCEEDED,
            )
        )
    task_id = f"{config.arena_id}:{winner.contender_id}"
    if not handles.db.query_one("SELECT 1 FROM tasks WHERE task_id = ?", (task_id,)):
        tasks.create_task(
            Task(
                task_id=task_id, run_id=config.run_id, stage="arena",
                role=AgentRole.BUILDER, title=f"Arena winner {winner.label}",
                state=TaskState.QUEUED,
            )
        )
        leased = tasks.lease_task(task_id, winner.contender_id)
        fence = LeaseFence(winner.contender_id, leased.fencing_epoch)
        tasks.transition_task(task_id, TaskState.RUNNING, fence=fence)
        tasks.finish_validation_and_schedule_retry(
            ValidationOutcomeInput(
                attempt=Attempt(
                    attempt_id=f"att-{task_id}", task_id=task_id, run_id=config.run_id,
                    fencing_epoch=leased.fencing_epoch, agent_exec_ms=winner.elapsed_ms,
                    verdict=ValidationVerdict.PASS, finished_at=utc_now(),
                ),
                lease_owner=winner.contender_id, actor="arena-oracle",
            )
        )
    key = (
        handles.signing_key
        if handles.signing_key is not None
        else load_or_create_attestation_key()
    )
    bundle = build_flight_recorder_bundle(
        db=handles.db, evidence=handles.evidence, run_id=config.run_id, signing_key=key,
        base_commit=base_commit, diff_sha256=winner.diff_sha256,
        enforcement_tier=EnforcementTier.TIER_1_KERNEL.value,
    )
    att_dir = handles.state_dir / "attestations"
    att_dir.mkdir(parents=True, exist_ok=True)
    att_path = att_dir / f"{config.arena_id}.attest.json"
    atomic_write_bytes(
        att_path, (json.dumps(bundle, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        readonly=False,
    )
    verified = verify_flight_recorder_bundle(bundle, public_key_hex=key.public_key_hex).ok
    return str(att_path), str(bundle["statementDigest"]), verified


class SpeculativeArenaRunner:
    """Runs concurrent isolated contenders via `asyncio.TaskGroup` with fail-dominant scoring."""

    def __init__(self, repo_root: Path | str, *, deps: ArenaDeps | None = None) -> None:
        self._repo_root = Path(repo_root).resolve()
        self._deps = deps if deps is not None else ArenaDeps()

    def _open_handles(self, config: ArenaConfig) -> _RuntimeHandles:
        state_dir = (
            config.state_dir.resolve()
            if config.state_dir is not None
            else self._repo_root / ".raildeck"
        )
        state_dir.mkdir(parents=True, exist_ok=True)
        owns_db = self._deps.db is None
        db = self._deps.db or KernelDatabase(state_dir / "kernel.sqlite3")
        evidence = self._deps.evidence_store or EvidenceStore(state_dir / "evidence", db=db)
        broker = self._deps.broker or PolicyBroker()
        sandbox_be = build_sandbox_validator_backend(
            SandboxWiringConfig(
                router=self._deps.sandbox_router, isolation_tier=config.isolation_tier,
                docker_image=config.docker_image, fail_closed=config.fail_closed,
            ),
            broker=broker, evidence_store=evidence,
        )
        default_be: ValidatorBackend = (
            sandbox_be if sandbox_be is not None
            else SubprocessValidatorBackend(broker=broker, evidence_store=evidence)
        )
        backends = self._deps.validator_backends or (default_be,)
        ctx = self._deps.policy_ctx or _default_policy_ctx(config.run_id, self._repo_root)
        return _RuntimeHandles(
            state_dir, db, owns_db, evidence, broker, ValidationRunner(backends), ctx,
            self._deps.signing_key, [],
        )

    async def _evaluate_patch(
        self, handles: _RuntimeHandles, config: ArenaConfig, worktree: ArenaWorktree,
        patch: ArenaPatch,
    ) -> tuple[ValidationVerdict, MutationScore, tuple[str, ...]]:
        ctx = _narrow_ctx_for_worktree(handles.base_ctx, worktree)
        val_req = ValidationRequest(
            run_id=config.run_id, task_id=f"{config.arena_id}:{worktree.contender_id}",
            check_name=f"arena_tests:{worktree.contender_id}", command=config.test_command,
            workspace_dir=worktree.path, policy_ctx=ctx,
            timeout_seconds=config.timeout_seconds, env=config.env,
        )
        val_res = await handles.validator.run_all(val_req)
        if val_res.verdict is not ValidationVerdict.PASS:
            return (
                val_res.verdict,
                _empty_mutation_score(config.mutation_threshold, "tests_failed"),
                val_res.evidence_ids,
            )
        oracle_cfg = MutationOracleConfig(
            test_command=config.test_command, threshold=config.mutation_threshold,
            mutant_count=config.mutant_count, timeout_seconds=config.timeout_seconds,
            base_ref=config.base_ref, env=config.env,
        )
        mutation = await run_diff_mutation_oracle(
            worktree.path, oracle_cfg, changed_lines=parse_unified_diff_lines(patch.diff_text),
        )
        return val_res.verdict, mutation, val_res.evidence_ids

    async def _run_contender(
        self, manager: ArenaWorkspaceManager, handles: _RuntimeHandles,
        config: ArenaConfig, spec: ContenderSpec,
    ) -> _ContenderRunData:
        started = time.monotonic()
        worktree = await manager.create_worktree(spec.contender_id, base_ref=config.base_ref)
        handles.created_worktrees.append(worktree)
        ctx = _narrow_ctx_for_worktree(handles.base_ctx, worktree)
        decision = handles.broker.decide(
            ToolAction(
                tool_name="arena.contender.build", effect=ToolEffect.WRITE,
                arguments={"contender_id": spec.contender_id, "model": spec.model},
                target_paths=(str(worktree.path),),
            ),
            ctx,
        )
        if not decision.is_allowed:
            empty = ArenaPatch("", sha256_hex(b""), 0, 0, ())
            res = ContenderResult(
                spec.contender_id, spec.label, spec.model, "rejected_policy",
                ValidationVerdict.FAIL,
                _empty_mutation_score(config.mutation_threshold, "broker_denied"),
                0, empty.diff_sha256, (), "", (),
                max(0, int((time.monotonic() - started) * 1000)),
                f"Denied by PolicyBroker: {decision.reason}", decision.rule_id,
            )
            return _ContenderRunData(res, worktree, empty)

        built = spec.builder(worktree.path)
        resolved = await built if inspect.isawaitable(built) else built
        summary_msg = resolved or f"Built {spec.label}"
        try:
            patch = await manager.extract_patch(worktree)
        except (ValueError, PermissionError) as exc:
            empty = ArenaPatch("", sha256_hex(b""), 0, 0, ())
            res = ContenderResult(
                spec.contender_id, spec.label, spec.model, "rejected_policy",
                ValidationVerdict.FAIL,
                _empty_mutation_score(config.mutation_threshold, "unsafe_patch"),
                0, empty.diff_sha256, (), "", (),
                max(0, int((time.monotonic() - started) * 1000)),
                f"Rejected unsafe contender workspace: {exc}", "UNSAFE_CONTENDER_PATH",
            )
            return _ContenderRunData(res, worktree, empty)
        verdict, mutation, val_eids = await self._evaluate_patch(handles, config, worktree, patch)
        status, rejection = _classify_contender(verdict, mutation)
        ev_rec = EvidenceRecord(
            subject={"run_id": config.run_id, "arena_id": config.arena_id, "c": spec.contender_id},
            provider="raildeck.runtime.arena", predicate_type="raildeck.arena.contender.v1",
            operation="evaluate_contender",
            parameters={"model": spec.model, "threshold": config.mutation_threshold},
            normalized_result={
                "status": status, "test_verdict": verdict.value,
                "mutation_score": round(mutation.score_ratio, 4),
                "mutation_killed": mutation.killed, "mutation_total": mutation.total_mutants,
                "mutation_passed": mutation.passed, "diff_loc": patch.diff_loc,
                "diff_sha256": patch.diff_sha256,
            },
            authority=EvidenceAuthority.CONTROLLED_REPLAY, recorded_at=utc_now(),
        )
        ev_id = handles.evidence.put_record(ev_rec, run_id=config.run_id).evidence_id
        res = ContenderResult(
            spec.contender_id, spec.label, spec.model, status, verdict, mutation,
            patch.diff_loc, patch.diff_sha256, patch.changed_files, patch.diff_text,
            (*val_eids, ev_id), max(0, int((time.monotonic() - started) * 1000)),
            str(summary_msg), rejection,
        )
        return _ContenderRunData(res, worktree, patch)

    async def run_race(
        self, config: ArenaConfig, contenders: Sequence[ContenderSpec],
    ) -> ArenaRaceResult:
        """Fork isolated contender workspaces concurrently, verify, score mutations, and promote."""
        if not contenders:
            raise ValueError("Speculative arena requires at least one contender")
        if len({c.contender_id for c in contenders}) != len(contenders):
            raise ValueError("Contender IDs must be unique within an arena race")

        handles = self._open_handles(config)
        manager = ArenaWorkspaceManager(self._repo_root)
        run_data: dict[str, _ContenderRunData] = {}
        try:
            base_commit = await manager.resolve_base_commit(config.base_ref)
            async with asyncio.TaskGroup() as tg:
                tasks = {
                    spec.contender_id: tg.create_task(
                        self._run_contender(manager, handles, config, spec)
                    )
                    for spec in contenders
                }
            for cid, task in tasks.items():
                run_data[cid] = task.result()
            winner_id, final_results = _select_winner(
                [run_data[s.contender_id].result for s in contenders]
            )
            att_path, att_digest, att_verified = None, None, False
            if winner_id is not None:
                winner_res = next(r for r in final_results if r.contender_id == winner_id)
                if config.apply_winner:
                    win_data = run_data[winner_id]
                    await manager.apply_worktree(win_data.worktree, win_data.patch)
                att_path, att_digest, att_verified = _record_kernel_promotion(
                    handles, config, winner_res, base_commit
                )
            race = ArenaRaceResult(
                config.arena_id, config.run_id, base_commit, config.mutation_threshold,
                winner_id, final_results, att_path, att_digest, att_verified,
                dt_to_iso(utc_now()), "arena-oracle" if winner_id is not None else None,
            )
            save_arena_race(handles.state_dir, race.to_dict())
            return race
        finally:
            if config.cleanup_worktrees:
                for wt in handles.created_worktrees:
                    await manager.remove_worktree(wt)
                await manager.cleanup_root()
            if handles.owns_db:
                handles.db.close()


__all__ = [
    "ArenaConfig", "ArenaDeps", "ArenaRaceResult", "ContenderBuilder",
    "ContenderResult", "ContenderSpec", "SpeculativeArenaRunner",
    "arenas_dir", "load_arena_race", "load_arena_races",
    "promote_arena_contender", "save_arena_race",
]
