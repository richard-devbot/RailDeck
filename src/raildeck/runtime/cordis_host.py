"""Multi-runtime Raildeck host mounted on Cordis with #107 python -I reload containment."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import NoReturn

from raildeck.contracts import (
    AutonomyLevel,
    BudgetCeiling,
    IsolationTier,
    Run,
    TaskState,
    sha256_hex,
)
from raildeck.governance.broker import PolicyBroker
from raildeck.governance.isolation import (
    ExtensionLifecycle,
    IsolatedExtensionRequest,
    IsolatedExtensionResult,
    refuse_in_process_extension,
    run_isolated_extension,
)
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.inbox import InboxStore
from raildeck.kernel.os_compat import ExclusiveFileLock
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore
from raildeck.kernel.tasks import RunNotFoundError, TaskStore
from raildeck.runtime.cordis import Context, DiagnosisReport, diagnose_context
from raildeck.runtime.dag_scheduler import DagScheduler, SchedulerDeps
from raildeck.runtime.validator import SubprocessValidatorBackend, ValidationRunner
from raildeck.runtime.worker import TaskWorker, WorkerDeps


def _is_db_open(db: KernelDatabase) -> bool:
    """Return True iff the underlying SQLite connection still accepts queries."""
    try:
        db.query_one("SELECT 1")
    except sqlite3.ProgrammingError:
        return False
    return True


def _mount_runtime_plugins(
    ctx: Context,
    runtime_id: str,
    state_dir: Path,
) -> tuple[KernelDatabase, ExclusiveFileLock]:
    """Mount one isolated Raildeck runtime's services and reversible disposers onto `ctx`."""
    lock = ExclusiveFileLock(state_dir / "runtime.lock")
    lock_state = {"held": False}
    lock.acquire()
    lock_state["held"] = True

    def _release_lock() -> None:
        if lock_state["held"]:
            lock.release()
            lock_state["held"] = False

    ctx.effect(_release_lock, label=f"unlock:{runtime_id}")
    ctx.track_resource(f"lock:{runtime_id}", lambda: lock_state["held"])

    db_holder: list[KernelDatabase] = []

    def _database_plugin(plugin_ctx: Context) -> None:
        opened_db = KernelDatabase(state_dir / "kernel.sqlite3")
        plugin_ctx.effect(opened_db.close, label=f"close:{runtime_id}:db")
        plugin_ctx.provide("db", opened_db)
        plugin_ctx.track_resource(f"sqlite:{runtime_id}", lambda: _is_db_open(opened_db))
        db_holder.append(opened_db)

    def _governance_plugin(plugin_ctx: Context) -> None:
        plugin_ctx.provide("policy_broker", PolicyBroker())

    def _stores_plugin(plugin_ctx: Context) -> None:
        kernel_db: KernelDatabase = plugin_ctx.inject("db")
        outbox = OutboxStore(kernel_db)
        plugin_ctx.provide("outbox_store", outbox)
        plugin_ctx.provide("inbox_store", InboxStore(kernel_db, outbox=outbox))
        plugin_ctx.provide("task_store", TaskStore(kernel_db, outbox=outbox))
        plugin_ctx.provide("evidence_store", EvidenceStore(state_dir / "evidence", db=kernel_db))

    def _scheduler_plugin(plugin_ctx: Context) -> None:
        task_store: TaskStore = plugin_ctx.inject("task_store")
        broker: PolicyBroker = plugin_ctx.inject("policy_broker")
        evidence_store: EvidenceStore = plugin_ctx.inject("evidence_store")
        inbox_store: InboxStore = plugin_ctx.inject("inbox_store")
        worker = TaskWorker(
            WorkerDeps(
                task_store=task_store,
                broker=broker,
                evidence_store=evidence_store,
                inbox_store=inbox_store,
            ),
            worker_id=f"{runtime_id}-worker",
        )
        validator = ValidationRunner(
            backends=(SubprocessValidatorBackend(broker=broker, evidence_store=evidence_store),)
        )
        deps = SchedulerDeps(
            task_store=task_store,
            worker=worker,
            validator=validator,
            scheduler_id=f"{runtime_id}-scheduler",
        )
        plugin_ctx.provide("dag_scheduler", DagScheduler(deps))

    ctx.plugin(_database_plugin, name=f"{runtime_id}:database", provide=("db",))
    ctx.plugin(_governance_plugin, name=f"{runtime_id}:governance", provide=("policy_broker",))
    ctx.plugin(
        _stores_plugin,
        name=f"{runtime_id}:stores",
        inject=("db",),
        provide=("outbox_store", "inbox_store", "task_store", "evidence_store"),
    )
    ctx.plugin(
        _scheduler_plugin,
        name=f"{runtime_id}:scheduler",
        inject=("task_store", "policy_broker", "evidence_store", "inbox_store"),
        provide=("dag_scheduler",),
    )
    return db_holder[0], lock


class RaildeckRuntimeInstance:
    """One isolated Raildeck runtime hosted inside its own Cordis microkernel `Context`."""

    def __init__(
        self,
        runtime_id: str,
        workspace_root: Path | str,
        state_dir: Path | str,
    ) -> None:
        if not runtime_id.strip():
            raise ValueError("runtime_id must be a non-empty string.")
        self.runtime_id = runtime_id
        self.workspace_root = Path(workspace_root).resolve()
        self.state_dir = Path(state_dir).resolve()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.context = Context(name=f"runtime:{runtime_id}")
        try:
            self._db, self._lock = _mount_runtime_plugins(
                self.context, runtime_id, self.state_dir
            )
        except Exception:
            self.context.dispose()
            raise

    @property
    def is_active(self) -> bool:
        """Return True while this runtime's Cordis context has not been disposed."""
        return not self.context.is_disposed

    @property
    def audit_run_id(self) -> str:
        """Return the dedicated run_id used for runtime-scoped outbox audit events."""
        return f"runtime:{self.runtime_id}"

    @property
    def db(self) -> KernelDatabase:
        """Return this runtime's isolated SQLite `KernelDatabase`."""
        return self._db

    @property
    def evidence_store(self) -> EvidenceStore:
        """Return this runtime's isolated `EvidenceStore`."""
        store: EvidenceStore = self.context.inject("evidence_store")
        return store

    @property
    def policy_broker(self) -> PolicyBroker:
        """Return this runtime's isolated `PolicyBroker`."""
        broker: PolicyBroker = self.context.inject("policy_broker")
        return broker

    @property
    def task_store(self) -> TaskStore:
        """Return this runtime's isolated `TaskStore`."""
        store: TaskStore = self.context.inject("task_store")
        return store

    @property
    def outbox_store(self) -> OutboxStore:
        """Return this runtime's isolated `OutboxStore`."""
        store: OutboxStore = self.context.inject("outbox_store")
        return store

    @property
    def inbox_store(self) -> InboxStore:
        """Return this runtime's isolated `InboxStore`."""
        store: InboxStore = self.context.inject("inbox_store")
        return store

    @property
    def dag_scheduler(self) -> DagScheduler:
        """Return this runtime's isolated `DagScheduler`."""
        scheduler: DagScheduler = self.context.inject("dag_scheduler")
        return scheduler

    def ensure_audit_run(self) -> str:
        """Ensure the runtime-scoped audit run exists so outbox foreign keys stay valid."""
        run_id = self.audit_run_id
        try:
            self.task_store.get_run(run_id)
        except RunNotFoundError:
            self.task_store.create_run(
                Run(
                    run_id=run_id,
                    workspace_root=str(self.workspace_root),
                    spec_digest=sha256_hex(f"raildeck-runtime:{self.runtime_id}".encode()),
                    stage="runtime-host",
                    autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
                    isolation_tier=IsolationTier.TIER_0_WORKTREE,
                    state=TaskState.RUNNING,
                    budget_ceiling=BudgetCeiling(),
                )
            )
        return run_id

    def diagnose(self) -> DiagnosisReport:
        """Run `diagnose_context` against this runtime's Cordis context."""
        return diagnose_context(self.context)

    async def unload(self) -> DiagnosisReport:
        """Dispose this runtime's Cordis context cleanly and return its post-unload report."""
        await self.context.dispose_async()
        return diagnose_context(self.context)


class RaildeckCordisHost:
    """Hosts N concurrent isolated `RaildeckRuntimeInstance`s inside one Python process."""

    def __init__(self) -> None:
        self._runtimes: dict[str, RaildeckRuntimeInstance] = {}
        self._disposed: dict[str, Context] = {}

    def boot_runtime(
        self,
        runtime_id: str,
        workspace_root: Path | str,
        state_dir: Path | str,
    ) -> RaildeckRuntimeInstance:
        """Boot and register a new isolated Raildeck runtime under its own Cordis context."""
        if runtime_id in self._runtimes:
            raise ValueError(f"Runtime '{runtime_id}' is already active.")
        resolved_state = Path(state_dir).resolve()
        for active in self._runtimes.values():
            if active.state_dir == resolved_state:
                raise ValueError(
                    f"state_dir '{resolved_state}' is already owned by runtime "
                    f"'{active.runtime_id}'."
                )
        instance = RaildeckRuntimeInstance(runtime_id, workspace_root, resolved_state)
        self._runtimes[runtime_id] = instance
        self._disposed.pop(runtime_id, None)
        return instance

    def get_runtime(self, runtime_id: str) -> RaildeckRuntimeInstance:
        """Return an active runtime by ID or raise `KeyError`."""
        if runtime_id not in self._runtimes:
            raise KeyError(f"Runtime '{runtime_id}' is not active.")
        return self._runtimes[runtime_id]

    def active_runtime_ids(self) -> tuple[str, ...]:
        """Return IDs of all currently active runtimes."""
        return tuple(self._runtimes.keys())

    async def unload_runtime(self, runtime_id: str) -> DiagnosisReport:
        """Unload one runtime cleanly without disturbing any other active runtimes."""
        instance = self.get_runtime(runtime_id)
        report = await instance.unload()
        self._runtimes.pop(runtime_id, None)
        self._disposed[runtime_id] = instance.context
        return report

    async def unload_all(self) -> dict[str, DiagnosisReport]:
        """Unload every active runtime cleanly and return per-runtime diagnosis reports."""
        reports: dict[str, DiagnosisReport] = {}
        for runtime_id in list(self._runtimes.keys()):
            reports[runtime_id] = await self.unload_runtime(runtime_id)
        return reports

    def diagnose(self, runtime_id: str) -> DiagnosisReport:
        """Inspect either an active runtime or a previously unloaded runtime context."""
        if runtime_id in self._runtimes:
            return self._runtimes[runtime_id].diagnose()
        if runtime_id in self._disposed:
            return diagnose_context(self._disposed[runtime_id])
        raise KeyError(f"Unknown runtime '{runtime_id}'.")

    def forbid_in_process_extension(
        self,
        extension_id: str,
        lifecycle: ExtensionLifecycle = "reload",
    ) -> NoReturn:
        """Unconditionally refuse in-process third-party extension execution (#107)."""
        refuse_in_process_extension(extension_id, lifecycle)

    def reload_third_party_extension(
        self,
        runtime_id: str,
        request: IsolatedExtensionRequest,
        *,
        run_id: str | None = None,
        timeout_seconds: float = 30.0,
    ) -> IsolatedExtensionResult:
        """Execute a third-party extension strictly out-of-process (`python -I`) and audit it."""
        runtime = self.get_runtime(runtime_id)
        if not isinstance(request, IsolatedExtensionRequest):
            refuse_in_process_extension(str(request), "reload")
        if request.payload.get("in_process"):
            refuse_in_process_extension(request.extension_id, request.lifecycle)

        result = run_isolated_extension(request, timeout_seconds=timeout_seconds)
        target_run_id = run_id if run_id is not None else runtime.ensure_audit_run()
        runtime.outbox_store.append(
            OutboxEventInput(
                run_id=target_run_id,
                event_type=f"extension.{request.lifecycle}",
                actor=f"cordis-host:{runtime_id}",
                payload={
                    "extension_id": request.extension_id,
                    "lifecycle": request.lifecycle,
                    "entrypoint": request.entrypoint.name,
                    "isolation_mode": "python-I",
                    "ok": result.ok,
                    "exit_code": result.exit_code,
                    "timed_out": result.timed_out,
                    "redacted_fields": list(result.redacted_fields),
                },
            )
        )
        return result
