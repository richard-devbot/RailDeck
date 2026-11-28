"""Unit tests for the Cordis microkernel, multi-runtime host, diagnostics, and #107 isolation."""

from __future__ import annotations

import asyncio
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    BudgetCeiling,
    IsolationTier,
    Run,
    Task,
    TaskState,
    sha256_hex,
)
from raildeck.governance.isolation import ExtensionIsolationError, IsolatedExtensionRequest
from raildeck.kernel.os_compat import ExclusiveFileLock
from raildeck.runtime.cordis import (
    Context,
    Fiber,
    FiberState,
    Layers,
    ServiceAccessDeniedError,
    ServiceNotFoundError,
    diagnose_context,
)
from raildeck.runtime.cordis_host import RaildeckCordisHost, RaildeckRuntimeInstance
from raildeck.runtime.worker import StepResult, WorkerStepContext


class _RecordingExecutor:
    """Minimal async StepExecutor recording executed task IDs per runtime."""

    def __init__(self, runtime_tag: str) -> None:
        self.runtime_tag = runtime_tag
        self.executed: list[str] = []

    async def execute(self, ctx: WorkerStepContext) -> StepResult:
        await asyncio.sleep(0.01)
        self.executed.append(ctx.task.task_id)
        return StepResult(
            summary=f"{self.runtime_tag}:{ctx.task.task_id}:ok",
            succeeded=True,
            output={"runtime": self.runtime_tag, "task_id": ctx.task.task_id},
        )


def _seed_single_task_run(
    rt: RaildeckRuntimeInstance,
    run_id: str,
    task_id: str,
) -> None:
    rt.task_store.create_run(
        Run(
            run_id=run_id,
            workspace_root=str(rt.workspace_root),
            spec_digest=sha256_hex(f"spec:{run_id}".encode()),
            stage="build",
            autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
            isolation_tier=IsolationTier.TIER_0_WORKTREE,
            state=TaskState.QUEUED,
            budget_ceiling=BudgetCeiling(),
        )
    )
    rt.task_store.create_task(
        Task(
            task_id=task_id,
            run_id=run_id,
            stage="build",
            role=AgentRole.BUILDER,
            title=f"Execute {task_id}",
            budget_ceiling=BudgetCeiling(),
        )
    )


@pytest.mark.unit
async def test_fiber_lifo_reversible_effects_survive_disposer_errors() -> None:
    events: list[str] = []
    root = Fiber("root")
    root.state = FiberState.ACTIVE

    root.effect(lambda: events.append("first"), label="first")

    child = Fiber("child", parent=root)
    child.state = FiberState.ACTIVE
    root.add_child(child)
    child.effect(lambda: events.append("child-1"), label="child-1")

    def _boom() -> None:
        events.append("child-boom")
        raise RuntimeError("cleanup failure")

    child.effect(_boom, label="child-boom")
    child.effect(lambda: events.append("child-2"), label="child-2")

    async def _async_last() -> None:
        await asyncio.sleep(0)
        events.append("last-async")

    root.effect(_async_last, label="last-async")

    errors = await root.dispose_async()
    assert events == ["last-async", "child-2", "child-boom", "child-1", "first"]
    assert root.state is FiberState.DISPOSED
    assert child.state is FiberState.DISPOSED
    assert len(errors) == 1
    assert errors[0][0] == "child-boom"
    assert isinstance(errors[0][1], RuntimeError)

    # Idempotent repeat disposal does not re-run any disposer.
    await root.dispose_async()
    assert events == ["last-async", "child-2", "child-boom", "child-1", "first"]


@pytest.mark.unit
def test_scope_isolation_shadowing_interception_and_layers_attenuation() -> None:
    ctx_a = Context("runtime-a")
    ctx_b = Context("runtime-b")
    ctx_a.provide("db", "db-a")
    ctx_a.provide("broker", "broker-a")
    ctx_a.provide("secret", "secret-a")
    ctx_b.provide("db", "db-b")

    # Separate roots have completely isolated ScopeRegistries and event buses.
    seen_a: list[Any] = []
    seen_b: list[Any] = []
    ctx_a.on("ping", seen_a.append)
    ctx_b.on("ping", seen_b.append)
    ctx_a.emit("ping", "only-a")
    assert seen_a == ["only-a"]
    assert seen_b == []
    assert ctx_a.inject("db") == "db-a"
    assert ctx_b.inject("db") == "db-b"

    # Lexical shadowing replaces binding below without mutating parent.
    shadowed = ctx_a.shadow(["db"])
    shadowed.provide("db", "db-shadow")
    assert shadowed.inject("db") == "db-shadow"
    assert ctx_a.inject("db") == "db-a"

    # Isolation blocks parent fallthrough until locally provided.
    isolated = ctx_a.isolate("secret")
    with pytest.raises(ServiceNotFoundError):
        isolated.inject("secret")
    isolated.provide("secret", "local-secret")
    assert isolated.inject("secret") == "local-secret"
    assert ctx_a.inject("secret") == "secret-a"

    # Layers.restrict & Layers.hide attenuate monotonically (never widen).
    restricted = ctx_a.with_layers(Layers.restrict(["db", "broker"]))
    assert restricted.inject("db") == "db-a"
    assert restricted.inject("broker") == "broker-a"
    with pytest.raises(ServiceAccessDeniedError):
        restricted.inject("secret")

    narrowed = restricted.restrict(["db", "secret"]).hide(["broker"])
    assert narrowed.inject("db") == "db-a"
    with pytest.raises(ServiceAccessDeniedError):
        narrowed.inject("secret")
    with pytest.raises(ServiceAccessDeniedError):
        narrowed.inject("broker")

    # Interception stacks outermost-to-innermost.
    intercepted = ctx_a.intercept("db", {"timeout": 5}).intercept("db", {"readonly": True})
    assert intercepted.intercept_configs("db") == ({"timeout": 5}, {"readonly": True})

    ctx_a.dispose()
    ctx_b.dispose()


@pytest.mark.unit
async def test_diagnose_context_detects_cycles_leaks_and_dangling_services() -> None:
    # 1. Dependency cycle detection across pending plugins.
    cycle_ctx = Context("cycle-root")
    cycle_ctx.plugin(
        lambda c: c.provide("svc_a", "a"),
        name="plugin-a",
        inject=("svc_b",),
        provide=("svc_a",),
    )
    cycle_ctx.plugin(
        lambda c: c.provide("svc_b", "b"),
        name="plugin-b",
        inject=("svc_a",),
        provide=("svc_b",),
    )
    cycle_report = diagnose_context(cycle_ctx)
    assert cycle_report.ok is False
    assert cycle_report.cycles
    ring = cycle_report.cycles[0]
    assert "plugin-a" in ring and "plugin-b" in ring
    assert set(cycle_report.pending_fibers) == {"plugin-a", "plugin-b"}
    await cycle_ctx.dispose_async()

    # 2. Leaked open resource & dangling service detection after disposal.
    leak_ctx = Context("leak-root")
    handle_open = True
    leak_ctx.track_resource("socket:leaked", lambda: handle_open)

    async def _async_only() -> None:
        await asyncio.sleep(0)

    leak_ctx.effect(_async_only, label="async-closer")
    leak_ctx.dispose()  # Sync dispose skips async disposer and leaves resource open.
    # Simulate a dangling registry entry left behind after fiber disposal.
    leak_ctx.registry.register(leak_ctx.scope, "ghost", object(), leak_ctx.fiber.fiber_id)

    leak_report = leak_ctx.diagnose()
    assert leak_report.ok is False
    assert leak_report.active_fibers == 0
    assert "socket:leaked" in leak_report.leaked_resources
    assert any("ghost" in item for item in leak_report.dangling_services)
    assert any("async-closer" in item for item in leak_report.leaked_disposers)
    assert leak_report.warnings


@pytest.mark.unit
async def test_two_independent_raildeck_runtimes_coexist_and_unload_cleanly(
    tmp_path: Path,
) -> None:
    host = RaildeckCordisHost()
    ws_a, state_a = tmp_path / "ws_a", tmp_path / "state_a"
    ws_b, state_b = tmp_path / "ws_b", tmp_path / "state_b"
    ws_a.mkdir()
    ws_b.mkdir()

    rt_a = host.boot_runtime("rt-a", ws_a, state_a)
    rt_b = host.boot_runtime("rt-b", ws_b, state_b)
    assert host.active_runtime_ids() == ("rt-a", "rt-b")
    assert host.diagnose("rt-a").ok is True
    assert host.diagnose("rt-b").ok is True

    _seed_single_task_run(rt_a, "run-a1", "task-a1")
    _seed_single_task_run(rt_b, "run-b1", "task-b1")

    exec_a = _RecordingExecutor("rt-a")
    exec_b = _RecordingExecutor("rt-b")
    res_a, res_b = await asyncio.gather(
        rt_a.dag_scheduler.run("run-a1", exec_a),
        rt_b.dag_scheduler.run("run-b1", exec_b),
    )
    assert res_a.run.state is TaskState.SUCCEEDED
    assert res_b.run.state is TaskState.SUCCEEDED
    assert exec_a.executed == ["task-a1"]
    assert exec_b.executed == ["task-b1"]
    assert rt_a.outbox_store.list_events("run-b1") == []
    assert rt_b.outbox_store.list_events("run-a1") == []

    # Unload Runtime A and prove zero leaked fibers, services, DB connections, or locks.
    report_a = await host.unload_runtime("rt-a")
    assert report_a.ok is True
    assert report_a.active_fibers == 0
    assert report_a.leaked_resources == ()
    assert report_a.dangling_services == ()
    assert report_a.leaked_disposers == ()
    assert host.diagnose("rt-a") == report_a
    with pytest.raises(sqlite3.ProgrammingError):
        rt_a.db.query_one("SELECT 1")
    # Lock file must be released and immediately re-acquirable.
    with ExclusiveFileLock(state_a / "runtime.lock", timeout_seconds=0.1):
        pass

    # Runtime B remains completely operational after Runtime A unloads.
    _seed_single_task_run(rt_b, "run-b2", "task-b2")
    res_b2 = await rt_b.dag_scheduler.run("run-b2", exec_b)
    assert res_b2.run.state is TaskState.SUCCEEDED
    assert exec_b.executed == ["task-b1", "task-b2"]
    assert host.diagnose("rt-b").ok is True

    all_reports = await host.unload_all()
    assert all_reports["rt-b"].ok is True
    assert all_reports["rt-b"].active_fibers == 0
    assert host.active_runtime_ids() == ()


@pytest.mark.unit
async def test_reload_third_party_extension_enforces_python_i_containment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ext_mod_name = "third_party_cordis_reload_probe_mod"
    ext_script = tmp_path / f"{ext_mod_name}.py"
    ext_script.write_text(
        "\n".join(
            [
                "import json, os, sys",
                "req = json.loads(sys.stdin.read())",
                "out = {",
                "    'pid': os.getpid(),",
                "    'isolated_flag': sys.flags.isolated,",
                "    'lifecycle': req['lifecycle'],",
                "    'extension_id': req['extension_id'],",
                "    'secret_env': os.environ.get('OPENAI_API_KEY'),",
                "    'echo': req['payload'],",
                "}",
                "print(json.dumps(out))",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("OPENAI_API_KEY", "sk-canary-must-not-leak-12345")
    host = RaildeckCordisHost()
    ws_dir, state_dir = tmp_path / "ws", tmp_path / "state"
    ws_dir.mkdir()
    rt = host.boot_runtime("rt-ext", ws_dir, state_dir)

    try:
        # Direct in-process load attempt is unconditionally refused (#107).
        with pytest.raises(ExtensionIsolationError):
            host.forbid_in_process_extension("ext-demo", "reload")

        # Payload flagging in_process=True is also refused before execution.
        with pytest.raises(ExtensionIsolationError):
            host.reload_third_party_extension(
                "rt-ext",
                IsolatedExtensionRequest(
                    extension_id="ext-demo",
                    entrypoint=ext_script,
                    lifecycle="reload",
                    payload={"in_process": True},
                ),
            )

        # Valid /reload executes strictly in a scrubbed python -I child process.
        result = host.reload_third_party_extension(
            "rt-ext",
            IsolatedExtensionRequest(
                extension_id="ext-demo",
                entrypoint=ext_script,
                lifecycle="reload",
                payload={"version": 2},
            ),
        )
        assert result.ok is True
        assert result.exit_code == 0
        assert result.response["pid"] != os.getpid()
        assert result.response["isolated_flag"] == 1
        assert result.response["lifecycle"] == "reload"
        assert result.response["secret_env"] is None
        assert result.response["echo"] == {"version": 2}
        assert ext_mod_name not in sys.modules

        # Audit event is persisted in the runtime's OutboxStore.
        events = rt.outbox_store.list_events(rt.audit_run_id)
        reload_events = [e for e in events if e.event_type == "extension.reload"]
        assert len(reload_events) == 1
        assert reload_events[0].payload["extension_id"] == "ext-demo"
        assert reload_events[0].payload["isolation_mode"] == "python-I"
        assert reload_events[0].payload["ok"] is True
    finally:
        reports = await host.unload_all()
        assert reports["rt-ext"].ok is True
        assert reports["rt-ext"].active_fibers == 0


@pytest.mark.unit
def test_chained_pending_plugins_activate_once_without_reentrant_duplicate() -> None:
    ctx = Context("chain-root")
    activations: list[str] = []

    def _plugin_b(c: Context) -> None:
        activations.append("b")
        val_a = c.inject("a")
        c.provide("b", f"{val_a}->b")

    def _plugin_c(c: Context) -> None:
        activations.append("c")
        val_b = c.inject("b")
        c.provide("c", f"{val_b}->c")

    fiber_b = ctx.plugin(_plugin_b, name="plugin-b", inject=("a",), provide=("b",))
    fiber_c = ctx.plugin(_plugin_c, name="plugin-c", inject=("b",), provide=("c",))
    assert fiber_b.state is FiberState.PENDING
    assert fiber_c.state is FiberState.PENDING

    ctx.provide("a", "root-a")

    assert activations == ["b", "c"]
    assert fiber_b.state is FiberState.ACTIVE
    assert fiber_c.state is FiberState.ACTIVE
    assert ctx.inject("c") == "root-a->b->c"
    assert ctx.diagnose().ok is True
    ctx.dispose()


@pytest.mark.unit
def test_failed_runtime_boot_releases_lock_and_db_cleanly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import raildeck.runtime.cordis_host as host_mod

    ws_dir, state_dir = tmp_path / "ws_fail", tmp_path / "state_fail"
    ws_dir.mkdir()
    host = RaildeckCordisHost()

    # 1. Failure while opening KernelDatabase must still release runtime.lock.
    def _fail_db(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("simulated db init failure")

    monkeypatch.setattr(host_mod, "KernelDatabase", _fail_db)
    with pytest.raises(RuntimeError, match="simulated db init failure"):
        host.boot_runtime("rt-fail-db", ws_dir, state_dir)

    with ExclusiveFileLock(state_dir / "runtime.lock", timeout_seconds=0.1):
        pass
    assert host.active_runtime_ids() == ()

    # 2. Failure after DB opens (during stores mount) must close DB and release lock.
    monkeypatch.undo()
    opened_dbs: list[Any] = []
    real_db_cls = host_mod.KernelDatabase

    def _tracking_db(*args: Any, **kwargs: Any) -> Any:
        inst = real_db_cls(*args, **kwargs)
        opened_dbs.append(inst)
        return inst

    def _fail_store(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("simulated store init failure")

    monkeypatch.setattr(host_mod, "KernelDatabase", _tracking_db)
    monkeypatch.setattr(host_mod, "EvidenceStore", _fail_store)
    with pytest.raises(RuntimeError, match="simulated store init failure"):
        host.boot_runtime("rt-fail-store", ws_dir, state_dir)

    assert len(opened_dbs) == 1
    with pytest.raises(sqlite3.ProgrammingError):
        opened_dbs[0].query_one("SELECT 1")
    with ExclusiveFileLock(state_dir / "runtime.lock", timeout_seconds=0.1):
        pass
    assert host.active_runtime_ids() == ()

