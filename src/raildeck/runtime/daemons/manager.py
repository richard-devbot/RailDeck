"""Governed async background daemon manager with log rings and exit steering (Layer 4)."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import secrets
import subprocess
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from types import TracebackType
from typing import Literal, TypedDict, Unpack

from raildeck.contracts import (
    Decision,
    InboxMessage,
    PolicyContext,
    ToolAction,
    ToolEffect,
    utc_now,
)
from raildeck.governance.broker import PolicyBroker
from raildeck.governance.secrets import SecretRedactor, scrub_env
from raildeck.kernel.inbox import InboxStore
from raildeck.kernel.os_compat import set_private_dir
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore
from raildeck.runtime.daemons.log_ring import (
    DEFAULT_LOG_RING_BYTES,
    DEFAULT_READ_BYTES,
    DEFAULT_SEARCH_MATCHES,
    DEFAULT_TAIL_LINES,
    LogMatch,
    LogSlice,
    RotatingLogBuffer,
)
from raildeck.runtime.process_tree import ProcessEnvSpec, reap_process_tree

NotifyMode = Literal["unexpected", "exit", "failure", "never"]
_READ_CHUNK_BYTES = 8_192
_DRAIN_TIMEOUT_SECONDS = 1.0
_STDIN_WRITE_TIMEOUT_SECONDS = 5.0
_DEFAULT_GRACE_SECONDS = 0.25
_log = logging.getLogger(__name__)


class DaemonPolicyError(PermissionError):
    """Raised when `PolicyBroker.decide()` denies or requires approval to start a daemon."""

    def __init__(self, decision: Decision) -> None:
        super().__init__(
            f"Daemon start blocked ({decision.outcome.value}, {decision.rule_id}): "
            f"{decision.reason}"
        )
        self.decision = decision


@dataclass(frozen=True)
class DaemonSpec:
    """Specification for spawning a governed long-lived background daemon."""

    argv: Sequence[str]
    name: str = ""
    cwd: Path | str | None = None
    env: Mapping[str, str] | ProcessEnvSpec | None = None
    stdin_enabled: bool = False
    notify_on_exit: NotifyMode = "unexpected"
    tool_name: str = "daemon.start"
    recipient: str = "manager"
    max_log_bytes: int | None = None


@dataclass(frozen=True)
class DaemonHandle:
    """Immutable handle returned when a background daemon starts."""

    daemon_id: str
    name: str
    pid: int
    argv: tuple[str, ...]
    log_path: Path
    run_id: str
    stdin_enabled: bool
    started_at: datetime


@dataclass(frozen=True)
class DaemonStatus:
    """Point-in-time status snapshot for a managed background daemon."""

    daemon_id: str
    name: str
    pid: int
    argv: tuple[str, ...]
    running: bool
    returncode: int | None
    stopped_by_manager: bool
    log_path: Path
    log_bytes: int
    started_at: datetime
    exited_at: datetime | None = None


class DaemonManagerOptions(TypedDict, total=False):
    """Optional dependencies and tuning parameters for `DaemonManager`."""

    inbox: InboxStore | None
    outbox: OutboxStore | None
    redactor: SecretRedactor | None
    log_root: Path | str | None
    max_log_bytes: int
    grace_seconds: float


@dataclass
class _ManagedDaemon:
    daemon_id: str
    name: str
    argv: tuple[str, ...]
    run_id: str
    task_id: str | None
    recipient: str
    stdin_enabled: bool
    notify_on_exit: NotifyMode
    proc: asyncio.subprocess.Process
    log_buffer: RotatingLogBuffer
    started_at: datetime
    exited_at: datetime | None = None
    stopped_by_manager: bool = False
    drain_task: asyncio.Task[None] | None = None
    watch_task: asyncio.Task[None] | None = None

    def status(self) -> DaemonStatus:
        return DaemonStatus(
            self.daemon_id, self.name, self.proc.pid, self.argv,
            self.proc.returncode is None, self.proc.returncode, self.stopped_by_manager,
            self.log_buffer.path, self.log_buffer.total_bytes, self.started_at, self.exited_at,
        )


def _resolve_env(env: Mapping[str, str] | ProcessEnvSpec | None) -> dict[str, str]:
    if isinstance(env, ProcessEnvSpec):
        return scrub_env(env.env, allowlist=env.allowlist)
    return scrub_env(env)


async def _spawn_daemon_process(
    argv: tuple[str, ...],
    cwd: Path | str | None,
    scrubbed_env: dict[str, str],
    *,
    stdin_enabled: bool,
) -> asyncio.subprocess.Process:
    cwd_str = None if cwd is None else str(cwd)
    stdin_opt = asyncio.subprocess.PIPE if stdin_enabled else asyncio.subprocess.DEVNULL
    if os.name == "posix":
        return await asyncio.create_subprocess_exec(
            *argv, cwd=cwd_str, env=scrubbed_env, stdin=stdin_opt,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
            start_new_session=True,
        )
    flags = int(getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
    return await asyncio.create_subprocess_exec(
        *argv, cwd=cwd_str, env=scrubbed_env, stdin=stdin_opt,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
        creationflags=flags,
    )


async def _settle_task(task: asyncio.Task[None] | None, timeout: float) -> None:
    if task is None or task.done():
        return
    try:
        await asyncio.wait_for(asyncio.shield(task), timeout=timeout)
    except (TimeoutError, asyncio.CancelledError):
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task


def _should_notify_inbox(entry: _ManagedDaemon) -> bool:
    if entry.stopped_by_manager or entry.notify_on_exit == "never":
        return False
    return entry.proc.returncode != 0 if entry.notify_on_exit == "failure" else True


class DaemonManager:
    """Async manager for broker-gated background daemons with log rings and exit steering."""

    def __init__(self, broker: PolicyBroker, **options: Unpack[DaemonManagerOptions]) -> None:
        self._broker = broker
        self._inbox = options.get("inbox")
        self._outbox = options.get("outbox")
        redactor = options.get("redactor")
        self._redactor = redactor if redactor is not None else SecretRedactor()
        log_root = options.get("log_root")
        self._log_root: Path | None = None if log_root is None else Path(log_root)
        self._max_log_bytes = options.get("max_log_bytes", DEFAULT_LOG_RING_BYTES)
        self._grace_seconds = max(0.01, options.get("grace_seconds", _DEFAULT_GRACE_SECONDS))
        self._daemons: dict[str, _ManagedDaemon] = {}

    def _ensure_log_root(self) -> Path:
        if self._log_root is None:
            self._log_root = Path(tempfile.mkdtemp(prefix="rdk-daemons-"))
        set_private_dir(self._log_root)
        return self._log_root

    def _next_id(self) -> str:
        while True:
            candidate = f"dmn-{secrets.token_hex(4)}"
            if candidate not in self._daemons:
                return candidate

    def _require_entry(self, daemon_id: str) -> _ManagedDaemon:
        if (entry := self._daemons.get(daemon_id)) is None:
            raise KeyError(f"Unknown daemon_id: {daemon_id}")
        return entry

    def _gate_start(self, spec: DaemonSpec, argv: tuple[str, ...], ctx: PolicyContext) -> None:
        action = ToolAction(
            tool_name=spec.tool_name,
            effect=ToolEffect.EXEC,
            arguments={"argv": list(argv), "name": spec.name, "stdin_enabled": spec.stdin_enabled},
            target_paths=(str(spec.cwd),) if spec.cwd is not None else (),
        )
        decision = self._broker.decide(action, ctx)
        if not decision.is_allowed:
            raise DaemonPolicyError(decision)

    async def start(self, spec: DaemonSpec, ctx: PolicyContext) -> DaemonHandle:
        """Gate via `PolicyBroker`, scrub env, spawn in a new session, and stream logs."""
        argv = tuple(spec.argv)
        if not argv:
            raise ValueError("DaemonSpec.argv must not be empty")
        self._gate_start(spec, argv, ctx)

        daemon_id = self._next_id()
        log_path = self._ensure_log_root() / f"{daemon_id}.log"
        ring_bytes = self._max_log_bytes if spec.max_log_bytes is None else spec.max_log_bytes
        log_buffer = RotatingLogBuffer(log_path, max_bytes=ring_bytes, redactor=self._redactor)
        try:
            proc = await _spawn_daemon_process(
                argv, spec.cwd, _resolve_env(spec.env), stdin_enabled=spec.stdin_enabled
            )
        except OSError:
            log_buffer.close()
            log_path.unlink(missing_ok=True)
            raise

        started_at = utc_now()
        entry = _ManagedDaemon(
            daemon_id, spec.name or argv[0], argv, ctx.run_id, ctx.task_id, spec.recipient,
            spec.stdin_enabled, spec.notify_on_exit, proc, log_buffer, started_at,
        )
        self._daemons[daemon_id] = entry
        entry.drain_task = asyncio.create_task(self._drain_output(entry), name=f"drain:{daemon_id}")
        entry.watch_task = asyncio.create_task(self._watch_exit(entry), name=f"watch:{daemon_id}")
        return DaemonHandle(
            daemon_id, entry.name, proc.pid, argv, log_path, ctx.run_id,
            spec.stdin_enabled, started_at,
        )

    async def _drain_output(self, entry: _ManagedDaemon) -> None:
        stream = entry.proc.stdout
        if stream is None:
            return
        try:
            while chunk := await stream.read(_READ_CHUNK_BYTES):
                entry.log_buffer.append(chunk)
        finally:
            entry.log_buffer.flush()

    async def _watch_exit(self, entry: _ManagedDaemon) -> None:
        await entry.proc.wait()
        entry.exited_at = utc_now()
        if entry.drain_task is not None and not entry.drain_task.done():
            await asyncio.wait({entry.drain_task}, timeout=_DRAIN_TIMEOUT_SECONDS)
        self._emit_exit_events(entry)

    def _emit_exit_events(self, entry: _ManagedDaemon) -> None:
        payload = {
            "event": "daemon_exit", "daemon_id": entry.daemon_id, "name": entry.name,
            "pid": entry.proc.pid, "returncode": entry.proc.returncode,
            "unexpected": not entry.stopped_by_manager, "log_path": str(entry.log_buffer.path),
        }
        actor = f"daemon:{entry.daemon_id}"
        if self._outbox is not None:
            try:
                self._outbox.append(
                    OutboxEventInput(
                        run_id=entry.run_id, task_id=entry.task_id,
                        event_type="daemon.exited", actor=actor, payload=payload,
                    )
                )
            except Exception:  # noqa: BLE001
                _log.exception("Failed to emit daemon.exited for %s", entry.daemon_id)

        if self._inbox is not None and _should_notify_inbox(entry):
            body = (
                f"Background daemon '{entry.name}' ({entry.daemon_id}) exited unexpectedly "
                f"with returncode={entry.proc.returncode}."
            )
            try:
                self._inbox.send(
                    InboxMessage(
                        message_id=f"msg_dmn_{secrets.token_hex(6)}", run_id=entry.run_id,
                        sender=actor, recipient=entry.recipient,
                        direction="agent_to_manager", kind="escalation",
                        body=body, payload=payload,
                    )
                )
            except Exception:  # noqa: BLE001
                _log.exception("Failed to post daemon_exit inbox notice for %s", entry.daemon_id)

    def list_daemons(self) -> list[DaemonStatus]:
        """Return point-in-time status snapshots for all tracked daemons."""
        return [entry.status() for entry in self._daemons.values()]

    def get_status(self, daemon_id: str) -> DaemonStatus:
        """Return the current status snapshot for one tracked daemon."""
        return self._require_entry(daemon_id).status()

    def read_logs(
        self, daemon_id: str, *, offset: int = 0, limit: int = DEFAULT_READ_BYTES
    ) -> LogSlice:
        """Read a bounded UTF-8 slice from a daemon's rotating log buffer."""
        return self._require_entry(daemon_id).log_buffer.read(offset=offset, limit=limit)

    def tail_logs(self, daemon_id: str, *, lines: int = DEFAULT_TAIL_LINES) -> LogSlice:
        """Return the last `lines` lines from a daemon's rotating log buffer."""
        return self._require_entry(daemon_id).log_buffer.tail(lines=lines)

    def search_logs(
        self, daemon_id: str, pattern: str, *, max_matches: int = DEFAULT_SEARCH_MATCHES
    ) -> list[LogMatch]:
        """Run a ReDoS-safe regex search against a daemon's retained log."""
        return self._require_entry(daemon_id).log_buffer.search(pattern, max_matches=max_matches)

    async def write_stdin(self, daemon_id: str, data: str, *, close: bool = False) -> int:
        """Write UTF-8 text to an interactive daemon's stdin pipe and return bytes sent."""
        entry = self._require_entry(daemon_id)
        if not entry.stdin_enabled or entry.proc.stdin is None:
            raise ValueError(f"Daemon {daemon_id!r} was not started with stdin_enabled=True")
        if entry.proc.returncode is not None:
            raise RuntimeError(f"Daemon {daemon_id!r} is no longer running")
        stdin = entry.proc.stdin
        if stdin.is_closing():
            raise RuntimeError(f"Daemon {daemon_id!r} stdin is already closed")
        encoded = data.encode("utf-8")
        try:
            if encoded:
                stdin.write(encoded)
                await asyncio.wait_for(stdin.drain(), timeout=_STDIN_WRITE_TIMEOUT_SECONDS)
            if close:
                stdin.close()
        except (BrokenPipeError, ConnectionResetError) as exc:
            raise RuntimeError(f"Daemon {daemon_id!r} closed its stdin pipe") from exc
        except TimeoutError as exc:
            raise RuntimeError(f"Daemon {daemon_id!r} timed out draining stdin") from exc
        return len(encoded)

    async def kill(self, daemon_id: str) -> DaemonStatus:
        """Deterministically reap a daemon's process tree (child + descendants) and settle tasks."""
        entry = self._require_entry(daemon_id)
        if entry.proc.returncode is None:
            entry.stopped_by_manager = True
        await reap_process_tree(entry.proc, grace_seconds=self._grace_seconds)
        await _settle_task(entry.drain_task, _DRAIN_TIMEOUT_SECONDS)
        await _settle_task(entry.watch_task, _DRAIN_TIMEOUT_SECONDS)
        if entry.exited_at is None:
            entry.exited_at = utc_now()
        entry.log_buffer.close()
        return entry.status()

    async def shutdown_all(self) -> int:
        """Concurrently reap every running daemon and settle all background tasks (Cordis safe)."""
        running_ids = [d for d, e in self._daemons.items() if e.proc.returncode is None]
        if running_ids:
            await asyncio.gather(*(self.kill(d) for d in running_ids), return_exceptions=True)
        for entry in self._daemons.values():
            await _settle_task(entry.drain_task, _DRAIN_TIMEOUT_SECONDS)
            await _settle_task(entry.watch_task, _DRAIN_TIMEOUT_SECONDS)
            entry.log_buffer.close()
        return len(running_ids)

    async def __aenter__(self) -> DaemonManager:
        return self

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.shutdown_all()
