"""Out-of-process third-party extension isolation via `python -I` (Layer 2, closes #107)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Collection
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, NoReturn

from raildeck.governance.paths import is_host_protected
from raildeck.governance.secrets import SecretRedactor, scrub_env

ExtensionLifecycle = Literal["boot", "reload", "enable", "subagent_spawn"]
VALID_LIFECYCLES: frozenset[str] = frozenset({"boot", "reload", "enable", "subagent_spawn"})


class ExtensionIsolationError(RuntimeError):
    """Raised when an operation violates out-of-process third-party isolation."""


@dataclass(frozen=True)
class IsolatedExtensionRequest:
    """Explicit JSON IPC request sent to a third-party extension child process."""

    extension_id: str
    entrypoint: Path
    lifecycle: ExtensionLifecycle
    payload: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class IsolatedExtensionResult:
    """Fail-closed result returned from an isolated `python -I` extension invocation."""

    ok: bool
    exit_code: int
    response: dict[str, Any]
    stderr: str
    timed_out: bool = False
    redacted_fields: tuple[str, ...] = ()


def refuse_in_process_extension(extension_id: str, lifecycle: ExtensionLifecycle) -> NoReturn:
    """Unconditionally refuse loading third-party code in-process under governance (#107)."""
    raise ExtensionIsolationError(
        f"In-process loading of third-party extension '{extension_id}' during '{lifecycle}' "
        "is forbidden; execute via run_isolated_extension() using python -I."
    )


def build_isolated_command(entrypoint: Path) -> tuple[str, ...]:
    """Return the `python -I <entrypoint>` argv enforcing isolated mode across all lifecycles."""
    return (sys.executable, "-I", str(entrypoint.resolve()))


def _validate_request(request: IsolatedExtensionRequest, timeout_seconds: float) -> Path:
    if not request.extension_id.strip():
        raise ExtensionIsolationError("extension_id must be non-empty")
    if request.lifecycle not in VALID_LIFECYCLES:
        raise ExtensionIsolationError(f"Unsupported extension lifecycle: {request.lifecycle!r}")
    if timeout_seconds <= 0:
        raise ExtensionIsolationError("timeout_seconds must be positive")
    entrypoint = request.entrypoint.resolve()
    if not entrypoint.is_file():
        raise ExtensionIsolationError(f"Extension entrypoint does not exist: {entrypoint}")
    if is_host_protected(str(request.entrypoint)):
        raise ExtensionIsolationError(
            f"Extension entrypoint resides in a HOST_PROTECTED location: {request.entrypoint}"
        )
    return entrypoint


def _parse_stdout_json(raw_stdout: str, redactor: SecretRedactor) -> tuple[dict[str, Any], bool]:
    text = raw_stdout.strip()
    if not text:
        return {}, False
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return {}, False
    if not isinstance(parsed, dict):
        return {}, False
    cleaned, _ = redactor.redact_data(parsed)
    return cleaned, True


def run_isolated_extension(
    request: IsolatedExtensionRequest,
    *,
    timeout_seconds: float = 30.0,
    env_allowlist: Collection[str] | None = None,
    redactor: SecretRedactor | None = None,
) -> IsolatedExtensionResult:
    """Execute a third-party extension in a scrubbed `python -I` subprocess with JSON stdio IPC."""
    entrypoint = _validate_request(request, timeout_seconds)
    active_redactor = SecretRedactor() if redactor is None else redactor
    cmd = build_isolated_command(entrypoint)
    child_env = scrub_env(os.environ, allowlist=env_allowlist)
    envelope = {
        "extension_id": request.extension_id,
        "lifecycle": request.lifecycle,
        "payload": request.payload,
    }
    stdin_text = json.dumps(envelope, sort_keys=True, allow_nan=False)

    try:
        proc = subprocess.run(
            cmd,
            input=stdin_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=child_env,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        if isinstance(exc.stderr, bytes):
            err_raw = exc.stderr.decode("utf-8", errors="replace")
        else:
            err_raw = exc.stderr or ""
        red_err, hits = active_redactor.redact_with_matches(err_raw)
        return IsolatedExtensionResult(
            ok=False,
            exit_code=-1,
            response={},
            stderr=red_err or f"Extension '{request.extension_id}' timed out.",
            timed_out=True,
            redacted_fields=hits,
        )

    red_stderr, err_hits = active_redactor.redact_with_matches(proc.stderr)
    red_stdout, out_hits = active_redactor.redact_with_matches(proc.stdout)
    parsed, valid_json = _parse_stdout_json(red_stdout, active_redactor)
    all_hits = tuple(dict.fromkeys((*out_hits, *err_hits)))
    return IsolatedExtensionResult(
        ok=(proc.returncode == 0 and valid_json),
        exit_code=proc.returncode,
        response=parsed,
        stderr=red_stderr,
        timed_out=False,
        redacted_fields=all_hits,
    )
