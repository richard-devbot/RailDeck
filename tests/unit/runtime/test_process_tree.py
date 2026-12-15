"""Unit tests for Layer 4 cross-platform async process_tree execution and reaping."""

from __future__ import annotations

import asyncio
import os
import sys
import time
from pathlib import Path

import pytest

from raildeck.runtime.process_tree import ProcessEnvSpec, run_process_tree

pytestmark = pytest.mark.unit


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError as exc:
        # Windows raises WinError 87 (ERROR_INVALID_PARAMETER) for exited PIDs.
        if os.name == "nt" and getattr(exc, "winerror", None) == 87:
            return False
        raise
    return True


async def test_run_process_tree_scrubs_secrets_and_supports_allowlist() -> None:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "OPENAI_API_KEY": "sk-proj-supersecretvalue1234567890",
        "GITHUB_TOKEN": "ghp_123456789012345678901234567890",
        "RDK_CUSTOM_SAFE": "allowed-value",
        "RDK_CUSTOM_SECRET": "still-blocked-by-key",
    }
    code = (
        "import json, os; "
        "print(json.dumps({"
        "'openai': 'OPENAI_API_KEY' in os.environ, "
        "'github': 'GITHUB_TOKEN' in os.environ, "
        "'custom': os.environ.get('RDK_CUSTOM_SAFE'), "
        "'secret': 'RDK_CUSTOM_SECRET' in os.environ}))"
    )
    default_res = await run_process_tree([sys.executable, "-c", code], env=env, timeout_seconds=5.0)
    assert default_res.returncode == 0
    assert not default_res.timed_out
    assert '"openai": false' in default_res.stdout
    assert '"github": false' in default_res.stdout
    assert '"custom": null' in default_res.stdout

    spec_env = ProcessEnvSpec(
        env=env,
        allowlist=("PATH", "RDK_CUSTOM_SAFE", "RDK_CUSTOM_SECRET"),
    )
    allow_res = await run_process_tree(
        [sys.executable, "-c", code],
        env=spec_env,
        timeout_seconds=5.0,
    )
    assert allow_res.returncode == 0
    assert '"custom": "allowed-value"' in allow_res.stdout
    assert '"secret": false' in allow_res.stdout


async def test_run_process_tree_reaps_child_and_grandchild_zero_orphans(tmp_path: Path) -> None:
    pid_file = tmp_path / "pids.txt"
    # Spawn a grandchild that ignores SIGTERM to prove SIGKILL reaps the full process group.
    script = (
        "import os, signal, subprocess, sys, time; "
        "gc = subprocess.Popen([sys.executable, '-c', "
        "'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)']); "
        f"open({str(pid_file)!r}, 'w', encoding='utf-8').write(f'{{os.getpid()}},{{gc.pid}}'); "
        "time.sleep(60)"
    )
    result = await run_process_tree(
        [sys.executable, "-c", script],
        cwd=tmp_path,
        timeout_seconds=0.6,
    )
    assert result.timed_out is True
    assert result.elapsed_ms >= 500
    assert pid_file.exists()

    child_pid_str, grand_pid_str = pid_file.read_text(encoding="utf-8").strip().split(",")
    child_pid, grand_pid = int(child_pid_str), int(grand_pid_str)
    # Brief async yield so the OS finishes reaping zombie table entries.
    await asyncio.sleep(0.05)
    assert not _pid_alive(child_pid), f"Child PID {child_pid} survived timeout reap"
    assert not _pid_alive(grand_pid), f"Grandchild PID {grand_pid} survived timeout reap"


async def test_run_process_tree_keeps_event_loop_lag_under_20ms() -> None:
    max_lag_ms = 0.0
    stop = asyncio.Event()

    async def measure_lag() -> None:
        nonlocal max_lag_ms
        interval = 0.01
        while not stop.is_set():
            t0 = time.perf_counter()
            await asyncio.sleep(interval)
            lag_ms = max(0.0, (time.perf_counter() - t0 - interval) * 1000.0)
            max_lag_ms = max(max_lag_ms, lag_ms)

    probe = asyncio.create_task(measure_lag())
    try:
        res = await run_process_tree(
            [sys.executable, "-c", "import time; time.sleep(0.25); print('ok')"],
            timeout_seconds=5.0,
        )
    finally:
        stop.set()
        await probe

    assert res.returncode == 0
    assert res.stdout.strip() == "ok"
    assert max_lag_ms < 20.0, f"Observed event-loop lag {max_lag_ms:.2f}ms >= 20ms"


async def test_run_process_tree_reaps_on_task_cancel(tmp_path: Path) -> None:
    pid_file = tmp_path / "cancel_pids.txt"
    script = (
        "import os, subprocess, sys, time; "
        "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
        f"open({str(pid_file)!r}, 'w', encoding='utf-8').write(f'{{os.getpid()}},{{gc.pid}}'); "
        "time.sleep(60)"
    )
    task = asyncio.create_task(
        run_process_tree([sys.executable, "-c", script], cwd=tmp_path, timeout_seconds=10.0)
    )
    deadline = time.monotonic() + 3.0
    while not pid_file.exists() and time.monotonic() < deadline:
        await asyncio.sleep(0.02)
    assert pid_file.exists()

    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    child_pid_str, grand_pid_str = pid_file.read_text(encoding="utf-8").strip().split(",")
    await asyncio.sleep(0.05)
    assert not _pid_alive(int(child_pid_str))
    assert not _pid_alive(int(grand_pid_str))


async def test_run_process_tree_validates_inputs() -> None:
    with pytest.raises(ValueError, match="argv"):
        await run_process_tree([])
    with pytest.raises(ValueError, match="timeout_seconds"):
        await run_process_tree([sys.executable, "-V"], timeout_seconds=0)
