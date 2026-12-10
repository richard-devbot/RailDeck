"""Independent fail-dominant validator backends and runner (Layer 4)."""

from __future__ import annotations

import ctypes
import os
import re
from collections.abc import Mapping, Sequence
from ctypes import wintypes
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Protocol

from raildeck.contracts import (
    AgentRole,
    Decision,
    EvidenceAuthority,
    EvidenceRecord,
    IsolationTier,
    PolicyContext,
    ToolAction,
    ToolEffect,
    ValidationVerdict,
    reduce_verdicts,
    utc_now,
)
from raildeck.governance import PolicyBroker, SecretRedactor, normalize_failure_signature
from raildeck.kernel import AccessScope, EvidenceStore
from raildeck.runtime.process_tree import ProcessEnvSpec, ProcessTreeResult, run_process_tree

_SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_ROOT_USERS = frozenset({"0", "0:0", "root", "root:root"})
_FORBIDDEN_MOUNT_CHARS = ("\x00", "\r", "\n", '"')


def _is_root_or_invalid_user(user: str) -> bool:
    cleaned = user.strip()
    if not cleaned or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        return True
    uid_part = cleaned.split(":", maxsplit=1)[0].strip().lower()
    if not uid_part or uid_part in {"0", "root"} or cleaned.lower() in _ROOT_USERS:
        return True
    try:
        if int(uid_part, 10) == 0:
            return True
    except ValueError:
        pass
    return False


def validate_immutable_image(image: str) -> str:
    """Fail closed unless `image` pins an immutable `@sha256:<64-hex>` digest without a tag."""
    cleaned = image.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError(f"Docker image must not be empty or contain whitespace: {image!r}")
    if "@" not in cleaned:
        raise ValueError(f"Docker image must pin an immutable @sha256: digest: {image!r}")
    name_part, digest_part = cleaned.split("@", 1)
    if not name_part or not _SHA256_DIGEST_RE.match(digest_part):
        raise ValueError(f"Docker image digest must match @sha256:<64-hex>: {image!r}")
    # Reject mutable tags (e.g. `:latest`) on the final image path component.
    if ":" in name_part.rsplit("/", maxsplit=1)[-1]:
        raise ValueError(f"Mutable image tags are forbidden; use digest-only ref: {image!r}")
    return cleaned


@dataclass(frozen=True)
class DockerValidatorConfig:
    """Hardened container configuration for Tier 2 isolated validation."""

    image: str
    workspace_dir: Path | str
    container_workdir: str = "/workspace"
    docker_binary: str = "docker"
    user: str = "65534:65534"

    def __post_init__(self) -> None:
        validate_immutable_image(self.image)
        if not self.container_workdir.startswith("/") or any(
            ch in self.container_workdir for ch in (",", ":", '"', "\x00", "\r", "\n")
        ):
            raise ValueError(
                "container_workdir must be a safe absolute POSIX path without "
                "',', ':', '\"', or control chars"
            )
        if _is_root_or_invalid_user(self.user):
            raise ValueError(f"Refusing root/empty container user: {self.user!r}")


def _normalize_windows_extended_path(resolved: str) -> str | None:
    cleaned = resolved.strip()
    if not cleaned:
        return None
    if cleaned[:8].lower() == "\\\\?\\unc\\":
        cleaned = "\\\\" + cleaned[8:]
    elif cleaned.startswith("\\\\?\\"):
        cleaned = cleaned[4:]
    if "\\\\?\\" in cleaned:
        return None
    return cleaned or None


def _resolve_windows_short_path(path_str: str) -> str | None:
    if os.name != "nt":
        return None
    win_dll_cls = getattr(ctypes, "WinDLL", None)
    try:
        if win_dll_cls is not None:
            kernel32 = win_dll_cls("kernel32", use_last_error=True)
        else:
            windll = getattr(ctypes, "windll", None)
            kernel32 = getattr(windll, "kernel32", None) if windll is not None else None
        if kernel32 is None:
            return None
        get_short = kernel32.GetShortPathNameW
        get_short.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
        get_short.restype = wintypes.DWORD
        buf_len = int(get_short(path_str, None, 0))
        if buf_len <= 0:
            return None
        buf = ctypes.create_unicode_buffer(buf_len)
        written = int(get_short(path_str, buf, buf_len))
        if written <= 0 or written >= buf_len:
            return None
        return _normalize_windows_extended_path(buf.value)
    except (AttributeError, OSError, TypeError, ValueError):
        return None


def _build_workspace_mount_args(workspace: str, container_workdir: str) -> tuple[str, str]:
    if any(ch in workspace for ch in _FORBIDDEN_MOUNT_CHARS):
        raise ValueError("Workspace path contains forbidden control or quote characters")
    if "," not in workspace:
        return ("--mount", f"type=bind,src={workspace},dst={container_workdir},readonly")
    if ":" in workspace:
        short = _resolve_windows_short_path(workspace)
        if short and "," not in short and not any(ch in short for ch in _FORBIDDEN_MOUNT_CHARS):
            return ("--mount", f"type=bind,src={short},dst={container_workdir},readonly")
        raise ValueError(
            "Workspace path containing both ',' and ':' cannot be safely bind-mounted into "
            "Docker: mount via a comma-free junction/symlink or pass a workspace path without "
            "both ',' and ':'."
        )
    return ("--volume", f"{workspace}:{container_workdir}:ro")


def build_docker_command(
    config: DockerValidatorConfig,
    command: Sequence[str],
) -> tuple[str, ...]:
    """Build a fail-closed, read-only, networkless Docker validation command."""
    pinned_image = validate_immutable_image(config.image)
    cmd_tuple = tuple(command)
    if not cmd_tuple:
        raise ValueError("Validator command must not be empty")
    workspace = str(Path(config.workspace_dir).resolve())
    mount_flag, mount_spec = _build_workspace_mount_args(workspace, config.container_workdir)
    return (
        config.docker_binary,
        "run",
        "--rm",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--user",
        config.user,
        mount_flag,
        mount_spec,
        "--workdir",
        config.container_workdir,
        pinned_image,
        *cmd_tuple,
    )


@dataclass(frozen=True)
class ValidationRequest:
    """Single validation check submitted to a `ValidatorBackend`."""

    run_id: str
    task_id: str
    check_name: str
    command: tuple[str, ...]
    workspace_dir: Path
    policy_ctx: PolicyContext
    action: ToolAction | None = None
    timeout_seconds: float = 60.0
    env: Mapping[str, str] | ProcessEnvSpec | None = None


@dataclass(frozen=True)
class ValidationOutcome:
    """Normalized result emitted by one validator backend check."""

    check_name: str
    verdict: ValidationVerdict
    isolation_tier: IsolationTier
    summary: str
    stdout: str = ""
    stderr: str = ""
    returncode: int | None = None
    timed_out: bool = False
    elapsed_ms: int = 0
    evidence_id: str | None = None
    decision: Decision | None = None
    is_infra_failure: bool = False


@dataclass(frozen=True)
class AggregateValidationResult:
    """Fail-dominant multi-validator reduction over one or more `ValidationOutcome`s."""

    verdict: ValidationVerdict
    outcomes: tuple[ValidationOutcome, ...]
    evidence_ids: tuple[str, ...]
    is_infra_failure: bool
    failure_signature: str | None = None


class ValidatorBackend(Protocol):
    """Protocol implemented by all independent validation execution backends."""

    @property
    def name(self) -> str:
        """Stable backend identifier."""

    @property
    def isolation_tier(self) -> IsolationTier:
        """Honest sandbox isolation tier for attestation records."""

    async def validate(self, request: ValidationRequest) -> ValidationOutcome:
        """Execute a single read-only validation check."""


@dataclass(frozen=True)
class _BackendRuntime:
    provider: str
    tier: IsolationTier
    broker: PolicyBroker
    evidence: EvidenceStore | None
    redactor: SecretRedactor


def _enforce_validator_policy(broker: PolicyBroker, request: ValidationRequest) -> Decision:
    """Always pin role to `AgentRole.VALIDATOR` (`READ`-only) before querying the broker."""
    action = request.action or ToolAction(
        tool_name="validator.run",
        effect=ToolEffect.READ,
        arguments={"check_name": request.check_name, "command": list(request.command)},
        target_paths=(str(request.workspace_dir),),
    )
    base_ctx = request.policy_ctx
    narrowed_effects = base_ctx.budget_ceiling.allowed_effects & frozenset({ToolEffect.READ})
    narrowed_ceiling = base_ctx.budget_ceiling.model_copy(
        update={"allowed_effects": narrowed_effects},
    )
    enforced_ctx = base_ctx.model_copy(
        update={"role": AgentRole.VALIDATOR, "budget_ceiling": narrowed_ceiling},
    )
    return broker.decide(action, enforced_ctx)


def _store_evidence(
    rt: _BackendRuntime,
    request: ValidationRequest,
    outcome: ValidationOutcome,
) -> ValidationOutcome:
    if rt.evidence is None:
        return outcome
    limitations: tuple[str, ...] = (
        ("tier_0_worktree_subprocess_not_container",)
        if outcome.isolation_tier is IsolationTier.TIER_0_WORKTREE
        else ()
    )
    record = EvidenceRecord(
        subject={
            "run_id": request.run_id,
            "task_id": request.task_id,
            "role": "validator",
            "visibility": "validator_only",
        },
        provider=rt.provider,
        predicate_type="raildeck.validation.v1",
        operation=request.check_name,
        parameters={"command": list(request.command)},
        normalized_result={
            "verdict": outcome.verdict.value,
            "isolation_tier": outcome.isolation_tier.value,
            "returncode": outcome.returncode,
            "timed_out": outcome.timed_out,
            "elapsed_ms": outcome.elapsed_ms,
            "summary": outcome.summary,
            "stdout": outcome.stdout,
            "stderr": outcome.stderr,
            "is_infra_failure": outcome.is_infra_failure,
        },
        authority=EvidenceAuthority.CONTROLLED_REPLAY,
        limitations=limitations,
        recorded_at=utc_now(),
    )
    stored = rt.evidence.put_record(
        record,
        run_id=request.run_id,
        scope=AccessScope(visibility="validator_only", owner_role="validator"),
    )
    return replace(outcome, evidence_id=stored.evidence_id)


def _outcome_from_process(
    request: ValidationRequest,
    proc: ProcessTreeResult,
    rt: _BackendRuntime,
    decision: Decision,
) -> ValidationOutcome:
    if proc.timed_out:
        verdict = ValidationVerdict.FAIL
        summary = f"Validator '{request.check_name}' timed out after {proc.elapsed_ms}ms."
    elif proc.returncode == 0:
        verdict = ValidationVerdict.PASS
        summary = f"Validator '{request.check_name}' passed (rc=0)."
    else:
        verdict = ValidationVerdict.FAIL
        summary = f"Validator '{request.check_name}' failed (rc={proc.returncode})."
    return ValidationOutcome(
        check_name=request.check_name,
        verdict=verdict,
        isolation_tier=rt.tier,
        summary=rt.redactor.redact(summary),
        stdout=rt.redactor.redact(proc.stdout),
        stderr=rt.redactor.redact(proc.stderr),
        returncode=proc.returncode,
        timed_out=proc.timed_out,
        elapsed_ms=proc.elapsed_ms,
        decision=decision,
    )


async def _execute_validated_command(
    rt: _BackendRuntime,
    request: ValidationRequest,
    argv: Sequence[str],
) -> ValidationOutcome:
    decision = _enforce_validator_policy(rt.broker, request)
    if not decision.is_allowed:
        denied = ValidationOutcome(
            check_name=request.check_name,
            verdict=ValidationVerdict.FAIL,
            isolation_tier=rt.tier,
            summary=rt.redactor.redact(f"Broker denied validator: {decision.reason}"),
            decision=decision,
        )
        return _store_evidence(rt, request, denied)
    try:
        proc = await run_process_tree(
            argv,
            cwd=request.workspace_dir,
            env=request.env,
            timeout_seconds=request.timeout_seconds,
        )
    except OSError as exc:
        unavail = ValidationOutcome(
            check_name=request.check_name,
            verdict=ValidationVerdict.UNAVAILABLE,
            isolation_tier=rt.tier,
            summary=rt.redactor.redact(f"Validator backend unavailable: {exc}"),
            decision=decision,
            is_infra_failure=True,
        )
        return _store_evidence(rt, request, unavail)
    return _store_evidence(rt, request, _outcome_from_process(request, proc, rt, decision))


class SubprocessValidatorBackend:
    """Host-subprocess validator explicitly labeled as `IsolationTier.TIER_0_WORKTREE`."""

    def __init__(
        self,
        *,
        broker: PolicyBroker | None = None,
        evidence_store: EvidenceStore | None = None,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self._rt = _BackendRuntime(
            provider="raildeck.runtime.validator.subprocess",
            tier=IsolationTier.TIER_0_WORKTREE,
            broker=broker if broker is not None else PolicyBroker(),
            evidence=evidence_store,
            redactor=redactor if redactor is not None else SecretRedactor(),
        )

    @property
    def name(self) -> str:
        return self._rt.provider

    @property
    def isolation_tier(self) -> IsolationTier:
        # Honest tier reporting: subprocess validation is never labeled as a container.
        return self._rt.tier

    async def validate(self, request: ValidationRequest) -> ValidationOutcome:
        """Enforce validator read-only broker check, run subprocess tree, redact, and store."""
        return await _execute_validated_command(self._rt, request, request.command)


class DockerValidatorBackend:
    """Digest-pinned, networkless, read-only container validator (`TIER_2_CONTAINER`)."""

    def __init__(
        self,
        config: DockerValidatorConfig,
        *,
        broker: PolicyBroker | None = None,
        evidence_store: EvidenceStore | None = None,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self._config = config
        self._rt = _BackendRuntime(
            provider="raildeck.runtime.validator.docker",
            tier=IsolationTier.TIER_2_CONTAINER,
            broker=broker if broker is not None else PolicyBroker(),
            evidence=evidence_store,
            redactor=redactor if redactor is not None else SecretRedactor(),
        )

    @property
    def name(self) -> str:
        return self._rt.provider

    @property
    def isolation_tier(self) -> IsolationTier:
        return self._rt.tier

    async def validate(self, request: ValidationRequest) -> ValidationOutcome:
        """Enforce read-only policy and execute inside the hardened digest-pinned container."""
        try:
            effective_cfg = replace(self._config, workspace_dir=request.workspace_dir)
            docker_argv = build_docker_command(effective_cfg, request.command)
        except ValueError as exc:
            unavail = ValidationOutcome(
                check_name=request.check_name,
                verdict=ValidationVerdict.UNAVAILABLE,
                isolation_tier=self._rt.tier,
                summary=self._rt.redactor.redact(f"Docker validator unavailable: {exc}"),
                is_infra_failure=True,
            )
            return _store_evidence(self._rt, request, unavail)
        return await _execute_validated_command(self._rt, request, docker_argv)


def _aggregate_outcomes(outcomes: Sequence[ValidationOutcome]) -> AggregateValidationResult:
    verdict = reduce_verdicts(item.verdict for item in outcomes)
    evidence_ids = tuple(item.evidence_id for item in outcomes if item.evidence_id is not None)
    infra = verdict is ValidationVerdict.UNAVAILABLE and any(o.is_infra_failure for o in outcomes)
    failure_sig: str | None = None
    if verdict in {ValidationVerdict.FAIL, ValidationVerdict.UNAVAILABLE}:
        reasons = [
            f"{o.check_name}:{o.summary}:{o.stderr}"
            for o in outcomes
            if o.verdict in {ValidationVerdict.FAIL, ValidationVerdict.UNAVAILABLE}
        ]
        failure_sig = normalize_failure_signature(" | ".join(reasons) or "empty_validator_set")
    return AggregateValidationResult(
        verdict=verdict,
        outcomes=tuple(outcomes),
        evidence_ids=evidence_ids,
        is_infra_failure=infra,
        failure_signature=failure_sig,
    )


class ValidationRunner:
    """Runs independent validator backends and reduces votes fail-dominantly."""

    def __init__(self, backends: Sequence[ValidatorBackend] = ()) -> None:
        self._backends = tuple(backends)

    @property
    def backends(self) -> tuple[ValidatorBackend, ...]:
        """Return configured independent validator backends."""
        return self._backends

    async def run_all(self, request: ValidationRequest) -> AggregateValidationResult:
        """Run every configured backend on `request` and fail-dominantly reduce verdicts."""
        if not self._backends:
            return _aggregate_outcomes(())
        return _aggregate_outcomes([await backend.validate(request) for backend in self._backends])

    async def run_checks(
        self,
        checks: Sequence[tuple[ValidatorBackend, ValidationRequest]],
    ) -> AggregateValidationResult:
        """Run explicit `(backend, request)` pairs and fail-dominantly reduce verdicts."""
        if not checks:
            return _aggregate_outcomes(())
        return _aggregate_outcomes([await b.validate(req) for b, req in checks])
