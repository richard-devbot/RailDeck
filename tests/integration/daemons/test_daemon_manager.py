"""Real async subprocess integration tests for Layer 4 DaemonManager and RotatingLogBuffer."""

from __future__ import annotations

import asyncio
import os
import stat
import sys
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    BudgetCeiling,
    DecisionOutcome,
    PolicyContext,
    Run,
    ToolEffect,
)
from raildeck.governance.broker import PolicyBroker
from raildeck.governance.secrets import SecretRedactor
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.inbox import InboxStore
from raildeck.kernel.outbox import OutboxStore
from raildeck.kernel.tasks import TaskStore
from raildeck.runtime.daemons import (
    DaemonManager,
    DaemonPolicyError,
    DaemonSpec,
    RotatingLogBuffer,
    UnsafePatternError,
)

pytestmark = pytest.mark.integration


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


async def _wait_until(predicate: Callable[[], bool], *, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() >= deadline:
            raise AssertionError("Timed out waiting for async daemon condition")
        await asyncio.sleep(0.02)


def _allow_ctx(workspace: Path, *, run_id: str = "run-daemons") -> PolicyContext:
    return PolicyContext(
        run_id=run_id,
        stage="08-testing",
        actor_id="builder-1",
        role=AgentRole.BUILDER,
        autonomy_level=AutonomyLevel.AUTO_PILOT,
        budget_ceiling=BudgetCeiling(
            allowed_effects=frozenset({ToolEffect.READ, ToolEffect.EXEC}),
            allowed_paths=(str(workspace),),
        ),
        workspace_root=str(workspace),
        registered_tools=frozenset({"daemon.start"}),
    )


async def test_daemon_start_blocked_by_broker_r6_and_missing_exec_effect(tmp_path: Path) -> None:
    broker = PolicyBroker()
    async with DaemonManager(broker, log_root=tmp_path / "logs") as manager:
        # Rule R6: unregistered tool name must fail closed before spawning anything.
        unregistered_ctx = _allow_ctx(tmp_path).model_copy(
            update={"registered_tools": frozenset()}
        )
        with pytest.raises(DaemonPolicyError) as exc_r6:
            await manager.start(
                DaemonSpec(argv=[sys.executable, "-c", "print('should-not-run')"], cwd=tmp_path),
                unregistered_ctx,
            )
        assert exc_r6.value.decision.outcome is DecisionOutcome.DENY
        assert exc_r6.value.decision.rule_id == "R6_UNREGISTERED_TOOL"

        # Missing ToolEffect.EXEC must also be denied.
        no_exec_ctx = _allow_ctx(tmp_path).model_copy(
            update={"budget_ceiling": BudgetCeiling(allowed_effects=frozenset({ToolEffect.READ}))}
        )
        with pytest.raises(DaemonPolicyError) as exc_exec:
            await manager.start(
                DaemonSpec(argv=[sys.executable, "-c", "print('should-not-run')"], cwd=tmp_path),
                no_exec_ctx,
            )
        assert exc_exec.value.decision.outcome is DecisionOutcome.DENY
        assert exc_exec.value.decision.rule_id == "EFFECT_NOT_GRANTED"
        assert manager.list_daemons() == []


async def test_daemon_live_logs_secret_redaction_and_write_stdin(tmp_path: Path) -> None:
    planted_literal = "rdk-super-secret-canary-987654321"
    planted_openai = "sk-proj-canarysecretvalue1234567890"
    redactor = SecretRedactor(known_secrets=(planted_literal,))
    broker = PolicyBroker()
    ctx = _allow_ctx(tmp_path)

    script = (
        "import os, sys; "
        f"print('BOOT literal={planted_literal} key={planted_openai} ' "
        "'env_leak=' + str('OPENAI_API_KEY' in os.environ), flush=True); "
        "line = sys.stdin.readline().strip(); "
        "print(f'ECHO:{line}', flush=True); "
        "import time; time.sleep(30)"
    )

    async with DaemonManager(broker, redactor=redactor, log_root=tmp_path / "logs") as manager:
        handle = await manager.start(
            DaemonSpec(
                argv=[sys.executable, "-u", "-c", script],
                name="echo-daemon",
                cwd=tmp_path,
                env={
                    "PATH": os.environ.get("PATH", ""),
                    "OPENAI_API_KEY": planted_openai,
                },
                stdin_enabled=True,
            ),
            ctx,
        )

        # Wait for boot line to stream into the RotatingLogBuffer.
        await _wait_until(lambda: "BOOT" in manager.read_logs(handle.daemon_id).text)
        first_slice = manager.read_logs(handle.daemon_id, offset=0)
        assert "BOOT" in first_slice.text
        assert "env_leak=False" in first_slice.text
        assert planted_literal not in first_slice.text
        assert planted_openai not in first_slice.text
        assert "[REDACTED]" in first_slice.text

        # Verify on-disk log file itself has 0600 perms (POSIX) and zero raw secret bytes.
        on_disk = handle.log_path.read_text(encoding="utf-8")
        assert planted_literal not in on_disk
        assert planted_openai not in on_disk
        if os.name == "posix":
            assert stat.S_IMODE(handle.log_path.stat().st_mode) == 0o600

        # Send interactive stdin input and read incrementally from next_offset.
        written = await manager.write_stdin(handle.daemon_id, "hello-raildeck\n")
        assert written == len(b"hello-raildeck\n")
        await _wait_until(
            lambda: "ECHO:hello-raildeck"
            in manager.read_logs(handle.daemon_id, offset=first_slice.next_offset).text
        )
        second_slice = manager.read_logs(handle.daemon_id, offset=first_slice.next_offset)
        assert "ECHO:hello-raildeck" in second_slice.text
        assert "BOOT" not in second_slice.text

        matches = manager.search_logs(handle.daemon_id, r"ECHO:[a-z-]+")
        assert len(matches) == 1
        assert "ECHO:hello-raildeck" in matches[0].line

        status = await manager.kill(handle.daemon_id)
        assert not status.running
        assert status.stopped_by_manager is True


async def test_daemon_kill_reaps_child_and_grandchild_zero_orphans(tmp_path: Path) -> None:
    pid_file = tmp_path / "daemon_pids.txt"
    # Spawn a grandchild that ignores SIGTERM to prove process-group SIGKILL reaping.
    script = (
        "import os, signal, subprocess, sys, time; "
        "gc = subprocess.Popen([sys.executable, '-c', "
        "'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)']); "
        f"open({str(pid_file)!r}, 'w', encoding='utf-8').write(f'{{os.getpid()}},{{gc.pid}}'); "
        "print('READY', flush=True); "
        "time.sleep(60)"
    )

    async with DaemonManager(PolicyBroker(), log_root=tmp_path / "logs") as manager:
        handle = await manager.start(
            DaemonSpec(
                argv=[sys.executable, "-u", "-c", script],
                name="tree-daemon",
                cwd=tmp_path,
            ),
            _allow_ctx(tmp_path),
        )
        await _wait_until(lambda: pid_file.exists() and "," in pid_file.read_text(encoding="utf-8"))
        child_pid_s, grand_pid_s = pid_file.read_text(encoding="utf-8").strip().split(",")
        child_pid, grand_pid = int(child_pid_s), int(grand_pid_s)
        assert _pid_alive(child_pid)
        assert _pid_alive(grand_pid)

        status = await manager.kill(handle.daemon_id)
        assert not status.running
        assert status.stopped_by_manager is True

        await asyncio.sleep(0.05)
        assert not _pid_alive(child_pid), f"Daemon child PID {child_pid} survived kill()"
        assert not _pid_alive(grand_pid), f"Daemon grandchild PID {grand_pid} survived kill()"


async def test_unexpected_daemon_exit_steers_inbox_and_outbox(tmp_path: Path) -> None:
    run_id = "run-exit-steer"
    with KernelDatabase(tmp_path / "kernel.db") as db:
        outbox = OutboxStore(db)
        inbox = InboxStore(db, outbox=outbox)
        TaskStore(db, outbox=outbox).create_run(
            Run(run_id=run_id, workspace_root=str(tmp_path), spec_digest="sha256:daemon-test")
        )
        ctx = _allow_ctx(tmp_path, run_id=run_id)

        async with DaemonManager(
            PolicyBroker(),
            inbox=inbox,
            outbox=outbox,
            log_root=tmp_path / "logs",
        ) as manager:
            handle = await manager.start(
                DaemonSpec(
                    argv=[
                        sys.executable,
                        "-c",
                        "import sys; print('boom', flush=True); sys.exit(42)",
                    ],
                    name="crashy-server",
                    cwd=tmp_path,
                    recipient="manager",
                ),
                ctx,
            )

            await _wait_until(
                lambda: len(inbox.receive_unread(run_id, "manager")) == 1
                and any(e.event_type == "daemon.exited" for e in outbox.list_events(run_id))
            )

            status = manager.get_status(handle.daemon_id)
            assert not status.running
            assert status.returncode == 42
            assert status.stopped_by_manager is False

            msgs = inbox.receive_unread(run_id, "manager")
            assert len(msgs) == 1
            msg = msgs[0]
            assert msg.direction == "agent_to_manager"
            assert msg.kind == "escalation"
            assert msg.payload["event"] == "daemon_exit"
            assert msg.payload["daemon_id"] == handle.daemon_id
            assert msg.payload["returncode"] == 42
            assert msg.payload["unexpected"] is True

            exit_events = [
                ev for ev in outbox.list_events(run_id) if ev.event_type == "daemon.exited"
            ]
            assert len(exit_events) == 1
            assert exit_events[0].payload["daemon_id"] == handle.daemon_id
            assert exit_events[0].payload["returncode"] == 42

            # Explicit kill() must NOT post an unexpected-exit escalation into InboxStore.
            sleeper = await manager.start(
                DaemonSpec(
                    argv=[sys.executable, "-c", "import time; time.sleep(60)"],
                    name="managed-sleeper",
                    cwd=tmp_path,
                    recipient="manager",
                ),
                ctx,
            )
            with pytest.raises(ValueError, match="stdin_enabled"):
                await manager.write_stdin(sleeper.daemon_id, "nope\n")
            killed = await manager.kill(sleeper.daemon_id)
            assert killed.stopped_by_manager is True
            assert len(inbox.receive_unread(run_id, "manager")) == 1
            all_exits = [
                ev for ev in outbox.list_events(run_id) if ev.event_type == "daemon.exited"
            ]
            assert len(all_exits) == 2
            assert all_exits[-1].payload["unexpected"] is False


async def test_shutdown_all_concurrently_reaps_multiple_daemons(tmp_path: Path) -> None:
    manager = DaemonManager(PolicyBroker(), log_root=tmp_path / "logs")
    ctx = _allow_ctx(tmp_path)
    h1 = await manager.start(
        DaemonSpec(argv=[sys.executable, "-c", "import time; time.sleep(60)"], cwd=tmp_path),
        ctx,
    )
    h2 = await manager.start(
        DaemonSpec(argv=[sys.executable, "-c", "import time; time.sleep(60)"], cwd=tmp_path),
        ctx,
    )
    assert len(manager.list_daemons()) == 2
    stopped_count = await manager.shutdown_all()
    assert stopped_count == 2
    await asyncio.sleep(0.05)
    assert not _pid_alive(h1.pid)
    assert not _pid_alive(h2.pid)
    assert all(not st.running for st in manager.list_daemons())


def test_rotating_log_buffer_caps_max_bytes_utf8_and_rejects_redos(tmp_path: Path) -> None:
    log_file = tmp_path / "ring.log"
    redactor = SecretRedactor(known_secrets=("TOP_SECRET_TOKEN_XYZ",))
    ring = RotatingLogBuffer(log_file, max_bytes=256, redactor=redactor)

    # Incremental multi-byte UTF-8 split across chunks ("🚀" = 4 bytes: f0 9f 9a 80).
    emoji = "🚀".encode()
    ring.append(b"start-" + emoji[:2])
    ring.append(emoji[2:] + b"-secret=TOP_SECRET_TOKEN_XYZ\n")
    first = ring.read(offset=0)
    assert "start-🚀-secret=[REDACTED]" in first.text
    assert "TOP_SECRET_TOKEN_XYZ" not in first.text

    # Write well past max_bytes=256 and confirm on-disk file NEVER exceeds 256 bytes.
    for idx in range(30):
        ring.append(f"line-{idx:02d}: payload-0123456789\n".encode())
        assert log_file.stat().st_size <= 256
        assert ring.current_bytes <= 256

    # Reading from offset=0 after rotation reports lost=True and starts at retained tail.
    stale_read = ring.read(offset=0)
    assert stale_read.lost is True
    assert "line-29: payload-0123456789" in stale_read.text
    assert "line-00:" not in stale_read.text

    # Tail returns the newest lines cleanly.
    tail_slice = ring.tail(lines=3)
    tail_lines = tail_slice.text.splitlines()
    assert len(tail_lines) == 3
    assert tail_lines[-1] == "line-29: payload-0123456789"

    # Safe regex search works and respects max_matches.
    matches = ring.search(r"line-\d{2}:", max_matches=2)
    assert len(matches) == 2

    # ReDoS patterns and overlong patterns MUST be rejected cleanly.
    for evil in (
        r"(a+)+$",
        r"(a?)+$",
        r"(a|aa)+$",
        r"((a|aa))+$",
        r"((a|b|ab))+$",
        r"([a-z]+)*$",
        r"(a{1,5}){1,5}",
        r"(foo)\1+",
        r"(?=foo)bar",
        r".*.*foo",
        "a" * 300,
    ):
        with pytest.raises(UnsafePatternError):
            ring.search(evil)

    ring.close()
