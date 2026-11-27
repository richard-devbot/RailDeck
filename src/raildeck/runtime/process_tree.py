"""Cross-platform async subprocess execution and deterministic process-tree reaping (Layer 4)."""

from __future__ import annotations

import asyncio
import contextlib
import os
import signal
import subprocess
import time
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from raildeck.governance.secrets import scrub_env

_DEFAULT_GRACE_SECONDS = 0.25
_DRAIN_TIMEOUT_SECONDS = 1.0


@dataclass(frozen=True)
class ProcessEnvSpec:
    """Environment mapping paired with an explicit `scrub_env` allowlist."""

    env: Mapping[str, str] | None = None
    allowlist: Collection[str] | None = None


@dataclass(frozen=True)
class ProcessTreeSpec:
    """Full execution specification for `run_process_tree_spec`."""

    argv: tuple[str, ...]
    cwd: Path | str | None = None
    env: Mapping[str, str] | ProcessEnvSpec | None = None
    timeout_seconds: float | None = None
    grace_seconds: float = _DEFAULT_GRACE_SECONDS


@dataclass(frozen=True)
class ProcessTreeResult:
    """Deterministic result from running a governed child process tree."""

    argv: tuple[str, ...]
    stdout: str
    stderr: str
    returncode: int | None
    timed_out: bool
    elapsed_ms: int


def _resolve_scrubbed_env(
    env: Mapping[str, str] | ProcessEnvSpec | None,
) -> dict[str, str]:
    if isinstance(env, ProcessEnvSpec):
        return scrub_env(env.env, allowlist=env.allowlist)
    return scrub_env(env)


def _signal_pgid(pid: int, sig: int) -> bool:
    """Send a signal to POSIX process group `pid`; return True if the group existed."""
    killpg = getattr(os, "killpg", None)
    if killpg is None:
        return False
    try:
        killpg(pid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        return False
    return True


async def _wait_exit(proc: asyncio.subprocess.Process, timeout: float) -> bool:
    try:
        await asyncio.wait_for(proc.wait(), timeout=timeout)
    except TimeoutError:
        return False
    return True


async def _reap_posix(proc: asyncio.subprocess.Process, grace_seconds: float) -> None:
    pid = proc.pid
    if pid <= 0:
        return
    _signal_pgid(pid, signal.SIGTERM)
    if proc.returncode is None:
        await _wait_exit(proc, grace_seconds)
    # Probe pgid=pid with signal 0 so grandchildren ignoring SIGTERM are also reaped.
    if _signal_pgid(pid, 0):
        await asyncio.sleep(min(grace_seconds, 0.05))
        sigkill = getattr(signal, "SIGKILL", signal.SIGTERM)
        _signal_pgid(pid, sigkill)
    if proc.returncode is None:
        await _wait_exit(proc, _DRAIN_TIMEOUT_SECONDS)


async def _reap_windows(proc: asyncio.subprocess.Process, grace_seconds: float) -> None:
    if proc.returncode is None:
        with contextlib.suppress(ProcessLookupError):
            proc.terminate()
        await _wait_exit(proc, grace_seconds)
    if proc.pid > 0:
        try:
            killer = await asyncio.create_subprocess_exec(
                "taskkill",
                "/T",
                "/F",
                "/PID",
                str(proc.pid),
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(killer.wait(), timeout=max(grace_seconds, 2.0))
        except (FileNotFoundError, OSError, TimeoutError):
            if proc.returncode is None:
                proc.kill()
    if proc.returncode is None:
        await _wait_exit(proc, _DRAIN_TIMEOUT_SECONDS)


async def reap_process_tree(
    proc: asyncio.subprocess.Process,
    *,
    grace_seconds: float = _DEFAULT_GRACE_SECONDS,
) -> None:
    """Deterministically terminate a subprocess and all descendants across POSIX and Windows."""
    safe_grace = max(0.01, grace_seconds)
    if os.name == "posix":
        await _reap_posix(proc, safe_grace)
    else:
        await _reap_windows(proc, safe_grace)


async def _read_stream(stream: asyncio.StreamReader | None) -> bytes:
    if stream is None:
        return b""
    return await stream.read()


async def _collect_stream_task(task: asyncio.Task[bytes]) -> bytes:
    try:
        return await asyncio.wait_for(task, timeout=_DRAIN_TIMEOUT_SECONDS)
    except (TimeoutError, asyncio.CancelledError):
        task.cancel()
        try:
            return await task
        except (asyncio.CancelledError, OSError):
            return b""


async def _spawn_process(
    argv: tuple[str, ...],
    cwd: Path | str | None,
    scrubbed_env: dict[str, str],
) -> asyncio.subprocess.Process:
    cwd_str = None if cwd is None else str(cwd)
    if os.name == "posix":
        return await asyncio.create_subprocess_exec(
            *argv,
            cwd=cwd_str,
            env=scrubbed_env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
    creationflags = int(getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
    return await asyncio.create_subprocess_exec(
        *argv,
        cwd=cwd_str,
        env=scrubbed_env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        creationflags=creationflags,
    )


async def _finish_wait_task(task: asyncio.Task[int]) -> None:
    if task.done():
        return
    try:
        await asyncio.wait_for(task, timeout=_DRAIN_TIMEOUT_SECONDS)
    except (TimeoutError, asyncio.CancelledError):
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task


async def run_process_tree_spec(spec: ProcessTreeSpec) -> ProcessTreeResult:
    """Execute a subprocess tree from `ProcessTreeSpec` with env scrubbing and tree reaping."""
    if not spec.argv:
        raise ValueError("argv must not be empty")
    if spec.timeout_seconds is not None and spec.timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be > 0")

    scrubbed_env = _resolve_scrubbed_env(spec.env)
    started = time.monotonic()
    proc = await _spawn_process(spec.argv, spec.cwd, scrubbed_env)
    wait_task = asyncio.create_task(proc.wait())
    out_task = asyncio.create_task(_read_stream(proc.stdout))
    err_task = asyncio.create_task(_read_stream(proc.stderr))
    all_tasks: tuple[asyncio.Task[object], ...] = (wait_task, out_task, err_task)
    timed_out = False

    try:
        _, pending = await asyncio.wait(all_tasks, timeout=spec.timeout_seconds)
        if pending:
            timed_out = True
            await reap_process_tree(proc, grace_seconds=spec.grace_seconds)
            await _finish_wait_task(wait_task)
    except asyncio.CancelledError:
        await reap_process_tree(proc, grace_seconds=spec.grace_seconds)
        for task in all_tasks:
            task.cancel()
        await asyncio.gather(*all_tasks, return_exceptions=True)
        raise

    raw_out = await _collect_stream_task(out_task)
    raw_err = await _collect_stream_task(err_task)
    elapsed_ms = max(0, int((time.monotonic() - started) * 1000))
    return ProcessTreeResult(
        argv=spec.argv,
        stdout=raw_out.decode("utf-8", errors="replace"),
        stderr=raw_err.decode("utf-8", errors="replace"),
        returncode=proc.returncode,
        timed_out=timed_out,
        elapsed_ms=elapsed_ms,
    )


async def run_process_tree(
    argv: Sequence[str],
    *,
    cwd: Path | str | None = None,
    env: Mapping[str, str] | ProcessEnvSpec | None = None,
    timeout_seconds: float | None = None,
) -> ProcessTreeResult:
    """Run an async subprocess tree with env scrubbing and deterministic timeout reaping."""
    spec = ProcessTreeSpec(
        argv=tuple(argv),
        cwd=cwd,
        env=env,
        timeout_seconds=timeout_seconds,
    )
    return await run_process_tree_spec(spec)
