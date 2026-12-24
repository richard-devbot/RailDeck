"""Fail-closed sandbox execution adapter and `ValidatorBackend` wiring (Layer 4)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path

from raildeck.contracts import (
    AgentRole,
    Decision,
    EvidenceAuthority,
    EvidenceRecord,
    IsolationTier,
    ToolAction,
    ToolEffect,
    ValidationVerdict,
    reduce_verdicts,
    utc_now,
)
from raildeck.governance import PolicyBroker, SecretRedactor, scrub_env
from raildeck.kernel import AccessScope, EvidenceStore
from raildeck.runtime.process_tree import ProcessEnvSpec
from raildeck.runtime.sandbox.docker_driver import DockerSandboxDriver
from raildeck.runtime.sandbox.microvm.apple import AppleContainerConfig, AppleContainerDriver
from raildeck.runtime.sandbox.microvm.detect import (
    HostSandboxCapabilities,
    SandboxRequest,
    SandboxResult,
    SandboxUnavailableError,
)
from raildeck.runtime.sandbox.microvm.driver import (
    LocalWorktreeSandboxDriver,
    SandboxDriver,
    SandboxRouter,
)
from raildeck.runtime.sandbox.microvm.linux_vm import LinuxMicroVmConfig, LinuxMicroVmDriver
from raildeck.runtime.validator import (
    DockerValidatorConfig,
    ValidationOutcome,
    ValidationRequest,
    validate_immutable_image,
)

_DEFAULT_TIMEOUT_SECONDS = 60.0
_TIER_RANK: dict[IsolationTier, int] = {
    IsolationTier.TIER_0_WORKTREE: 0,
    IsolationTier.TIER_1_LOCAL_MICROVM: 1,
    IsolationTier.TIER_2_CONTAINER: 2,
    IsolationTier.TIER_3_WASI: 3,
    IsolationTier.TIER_4_VIRTUAL_DESKTOP: 4,
}


@dataclass(frozen=True)
class SandboxExecutionPolicy:
    """Fail-closed policy specifying isolation tier, container image, and downgrade rule."""

    isolation_tier: IsolationTier = IsolationTier.TIER_0_WORKTREE
    fail_closed: bool = True
    docker_image: str | None = None
    docker_config: DockerValidatorConfig | None = None
    read_only_workspace: bool = True
    network_enabled: bool = False
    timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        if self.docker_image is not None:
            validate_immutable_image(self.docker_image)
        if self.timeout_seconds <= 0:
            raise ValueError("SandboxExecutionPolicy.timeout_seconds must be > 0")

    def effective_docker_config(self, workspace_dir: Path) -> DockerValidatorConfig | None:
        """Return a digest-pinned `DockerValidatorConfig` bound to `workspace_dir`, if set."""
        if self.docker_config is not None:
            return replace(self.docker_config, workspace_dir=workspace_dir)
        if self.docker_image is not None:
            return DockerValidatorConfig(image=self.docker_image, workspace_dir=workspace_dir)
        return None


@dataclass(frozen=True)
class SandboxExecutionSpec:
    """Governed sandbox execution specification pairing request, policy, broker, and evidence."""

    request: ValidationRequest
    policy: SandboxExecutionPolicy = field(default_factory=SandboxExecutionPolicy)
    broker: PolicyBroker | None = None
    evidence_store: EvidenceStore | None = None
    redactor: SecretRedactor | None = None


@dataclass(frozen=True)
class SandboxWiringConfig:
    """Normalized caller inputs for constructing an optional `SandboxValidatorBackend`."""

    policy: SandboxExecutionPolicy | None = None
    router: SandboxRouter | None = None
    isolation_tier: IsolationTier | None = None
    docker_image: str | None = None
    docker_config: DockerValidatorConfig | None = None
    fail_closed: bool = True


def build_sandbox_router(
    policy: SandboxExecutionPolicy,
    *,
    capabilities: HostSandboxCapabilities | None = None,
    redactor: SecretRedactor | None = None,
) -> SandboxRouter:
    """Construct a fail-closed `SandboxRouter` populated with drivers matching `policy`."""
    drivers: list[SandboxDriver] = []
    docker_cfg = policy.effective_docker_config(Path("."))
    if docker_cfg is not None:
        drivers.append(
            DockerSandboxDriver(docker_cfg, capabilities=capabilities, redactor=redactor)
        )
    if docker_cfg is not None and policy.isolation_tier is IsolationTier.TIER_1_LOCAL_MICROVM:
        drivers.append(
            AppleContainerDriver(
                AppleContainerConfig(
                    image=docker_cfg.image,
                    read_only_workspace=policy.read_only_workspace,
                    network_enabled=policy.network_enabled,
                ),
                capabilities=capabilities,
                redactor=redactor,
            )
        )
        drivers.append(
            LinuxMicroVmDriver(
                LinuxMicroVmConfig(
                    image=docker_cfg.image,
                    read_only_rootfs=policy.read_only_workspace,
                    network_enabled=policy.network_enabled,
                ),
                capabilities=capabilities,
                redactor=redactor,
            )
        )
    drivers.append(
        LocalWorktreeSandboxDriver(
            capabilities=capabilities, redactor=redactor, allow_unsandboxed_fallback=False,
        )
    )
    return SandboxRouter(drivers=drivers, capabilities=capabilities, redactor=redactor)


def _scrub_request_env(
    env: Mapping[str, str] | ProcessEnvSpec | None,
) -> dict[str, str] | None:
    if env is None:
        return None
    if isinstance(env, ProcessEnvSpec):
        return scrub_env(env.env, allowlist=env.allowlist)
    return scrub_env(env)


def _enforce_sandbox_policy(
    broker: PolicyBroker, request: ValidationRequest, policy: SandboxExecutionPolicy,
) -> Decision:
    action = request.action or ToolAction(
        tool_name="validator.run",
        effect=ToolEffect.READ,
        arguments={"check_name": request.check_name, "command": list(request.command)},
        target_paths=(str(request.workspace_dir),),
    )
    base_ctx = request.policy_ctx
    narrowed_effects = base_ctx.budget_ceiling.allowed_effects & frozenset({ToolEffect.READ})
    enforced_ctx = base_ctx.model_copy(
        update={
            "role": AgentRole.VALIDATOR,
            "isolation_tier": policy.isolation_tier,
            "budget_ceiling": base_ctx.budget_ceiling.model_copy(
                update={"allowed_effects": narrowed_effects},
            ),
        },
    )
    return broker.decide(action, enforced_ctx)


def _store_sandbox_evidence(
    spec: SandboxExecutionSpec, outcome: ValidationOutcome, sb_res: SandboxResult | None,
) -> ValidationOutcome:
    if spec.evidence_store is None:
        return outcome
    req = spec.request
    limitations = sb_res.limitations if sb_res is not None else ()
    if outcome.isolation_tier is IsolationTier.TIER_0_WORKTREE and not limitations:
        limitations = ("tier_0_worktree_sandbox_not_container",)
    normalized: dict[str, object] = {
        "verdict": outcome.verdict.value,
        "isolation_tier": outcome.isolation_tier.value,
        "requested_tier": spec.policy.isolation_tier.value,
        "effective_tier": outcome.isolation_tier.value,
        "driver_name": sb_res.driver_name if sb_res is not None else "unavailable",
        "downgraded": sb_res.downgraded if sb_res is not None else False,
        "os_sandbox_applied": sb_res.os_sandbox_applied if sb_res is not None else False,
        "returncode": outcome.returncode,
        "timed_out": outcome.timed_out,
        "elapsed_ms": outcome.elapsed_ms,
        "summary": outcome.summary,
        "stdout": outcome.stdout,
        "stderr": outcome.stderr,
        "is_infra_failure": outcome.is_infra_failure,
    }
    record = EvidenceRecord(
        subject={
            "run_id": req.run_id, "task_id": req.task_id,
            "role": "validator", "visibility": "validator_only",
        },
        provider=f"raildeck.runtime.sandbox.{outcome.isolation_tier.value}",
        predicate_type="raildeck.validation.v1",
        operation=req.check_name,
        parameters={"command": list(req.command), "fail_closed": spec.policy.fail_closed},
        normalized_result=normalized,
        authority=EvidenceAuthority.CONTROLLED_REPLAY,
        limitations=limitations,
        recorded_at=utc_now(),
    )
    stored = spec.evidence_store.put_record(
        record,
        run_id=req.run_id,
        scope=AccessScope(visibility="validator_only", owner_role="validator"),
    )
    return replace(outcome, evidence_id=stored.evidence_id)


def _outcome_from_sandbox_result(
    request: ValidationRequest, sb_res: SandboxResult, redactor: SecretRedactor, decision: Decision,
) -> ValidationOutcome:
    if sb_res.timed_out:
        verdict = ValidationVerdict.FAIL
        summary = f"Sandbox validator '{request.check_name}' timed out after {sb_res.elapsed_ms}ms."
    elif sb_res.returncode == 0:
        verdict = ValidationVerdict.PASS
        summary = (
            f"Sandbox validator '{request.check_name}' passed "
            f"({sb_res.driver_name}, tier={sb_res.effective_tier.value})."
        )
    else:
        verdict = ValidationVerdict.FAIL
        summary = (
            f"Sandbox validator '{request.check_name}' failed "
            f"(rc={sb_res.returncode}, tier={sb_res.effective_tier.value})."
        )
    return ValidationOutcome(
        check_name=request.check_name, verdict=verdict, isolation_tier=sb_res.effective_tier,
        summary=redactor.redact(summary), stdout=redactor.redact(sb_res.stdout),
        stderr=redactor.redact(sb_res.stderr), returncode=sb_res.returncode,
        timed_out=sb_res.timed_out, elapsed_ms=sb_res.elapsed_ms, decision=decision,
    )


async def run_in_sandbox(router: SandboxRouter, spec: SandboxExecutionSpec) -> ValidationOutcome:
    """Enforce broker policy, scrub env, route through `SandboxRouter`, and fail closed."""
    req, policy = spec.request, spec.policy
    broker = spec.broker if spec.broker is not None else PolicyBroker()
    redactor = spec.redactor if spec.redactor is not None else SecretRedactor()

    decision = _enforce_sandbox_policy(broker, req, policy)
    if not decision.is_allowed:
        denied = ValidationOutcome(
            check_name=req.check_name, verdict=ValidationVerdict.FAIL,
            isolation_tier=policy.isolation_tier,
            summary=redactor.redact(f"Broker denied sandbox execution: {decision.reason}"),
            decision=decision,
        )
        return _store_sandbox_evidence(spec, denied, None)

    try:
        sb_req = SandboxRequest(
            command=req.command, workspace_dir=req.workspace_dir,
            timeout_seconds=min(req.timeout_seconds, policy.timeout_seconds),
            env=_scrub_request_env(req.env),
            read_only_workspace=policy.read_only_workspace,
            network_enabled=policy.network_enabled, allow_unsandboxed_fallback=False,
        )
        sb_res = await router.execute(
            policy.isolation_tier, sb_req, allow_downgrade=not policy.fail_closed,
        )
    except (SandboxUnavailableError, OSError, ValueError) as exc:
        unavail = ValidationOutcome(
            check_name=req.check_name, verdict=ValidationVerdict.UNAVAILABLE,
            isolation_tier=policy.isolation_tier,
            summary=redactor.redact(f"Sandbox unavailable: {exc}"),
            decision=decision, is_infra_failure=True,
        )
        return _store_sandbox_evidence(spec, unavail, None)

    if policy.fail_closed and sb_res.effective_tier is not policy.isolation_tier:
        mismatch = ValidationOutcome(
            check_name=req.check_name, verdict=ValidationVerdict.UNAVAILABLE,
            isolation_tier=policy.isolation_tier,
            summary=redactor.redact(
                f"Sandbox tier mismatch: requested {policy.isolation_tier.value}, "
                f"got {sb_res.effective_tier.value}."
            ),
            decision=decision, is_infra_failure=True,
        )
        return _store_sandbox_evidence(spec, mismatch, sb_res)

    outcome = _outcome_from_sandbox_result(req, sb_res, redactor, decision)
    return _store_sandbox_evidence(spec, outcome, sb_res)


class SandboxValidatorBackend:
    """Fail-closed `ValidatorBackend` routing checks through `SandboxRouter`."""

    def __init__(
        self, policy: SandboxExecutionPolicy, *, router: SandboxRouter | None = None,
        broker: PolicyBroker | None = None, evidence_store: EvidenceStore | None = None,
    ) -> None:
        self._policy = policy
        self._redactor = SecretRedactor()
        self._router = (
            router if router is not None else build_sandbox_router(policy, redactor=self._redactor)
        )
        self._broker = broker if broker is not None else PolicyBroker()
        self._evidence = evidence_store

    @property
    def name(self) -> str:
        """Stable backend identifier."""
        return f"raildeck.runtime.sandbox.{self._policy.isolation_tier.value}"

    @property
    def isolation_tier(self) -> IsolationTier:
        """Requested isolation tier enforced by this backend."""
        return self._policy.isolation_tier

    @property
    def router(self) -> SandboxRouter:
        """Underlying `SandboxRouter` used for execution."""
        return self._router

    @property
    def policy(self) -> SandboxExecutionPolicy:
        """Active fail-closed `SandboxExecutionPolicy`."""
        return self._policy

    async def validate(self, request: ValidationRequest) -> ValidationOutcome:
        """Validate `request` through `run_in_sandbox` with honest tier & evidence recording."""
        spec = SandboxExecutionSpec(
            request=request, policy=self._policy, broker=self._broker,
            evidence_store=self._evidence, redactor=self._redactor,
        )
        return await run_in_sandbox(self._router, spec)


def _reduce_stage_outcomes(
    check_name: str, stage_id: str, outcomes: Sequence[ValidationOutcome],
) -> ValidationOutcome:
    verdict = reduce_verdicts(o.verdict for o in outcomes)
    # Report weakest effective isolation tier across stage checks so tier is never overclaimed.
    tier = min((o.isolation_tier for o in outcomes), key=lambda t: _TIER_RANK.get(t, 0))
    issues = [o.stderr or o.summary for o in outcomes if o.verdict is not ValidationVerdict.PASS]
    elapsed = sum(o.elapsed_ms for o in outcomes)
    infra = verdict is ValidationVerdict.UNAVAILABLE and any(o.is_infra_failure for o in outcomes)
    first_ev = next((o.evidence_id for o in outcomes if o.evidence_id is not None), None)
    summary = (
        f"stage_sandbox:{stage_id}: {verdict.value} ({len(outcomes)} checks, tier={tier.value})"
    )
    return ValidationOutcome(
        check_name=check_name, verdict=verdict, isolation_tier=tier, summary=summary,
        stderr="; ".join(issues), elapsed_ms=elapsed, evidence_id=first_ev, is_infra_failure=infra,
    )


class StageSandboxValidatorBackend:
    """Routes stage-mapped command checks through `SandboxValidatorBackend` for `PipelineDriver`."""

    def __init__(
        self,
        sandbox_backend: SandboxValidatorBackend,
        command_checks: Mapping[str, Mapping[str, tuple[str, ...]]],
    ) -> None:
        self._backend = sandbox_backend
        self._command_checks = {
            stage: {name: tuple(argv) for name, argv in checks.items()}
            for stage, checks in command_checks.items()
        }

    @property
    def name(self) -> str:
        """Stable stage-sandbox backend identifier."""
        return f"raildeck.runtime.sandbox.stage.{self._backend.isolation_tier.value}"

    @property
    def isolation_tier(self) -> IsolationTier:
        """Requested isolation tier for stage command execution."""
        return self._backend.isolation_tier

    async def validate(self, request: ValidationRequest) -> ValidationOutcome:
        """Execute every command check for the current stage through `SandboxValidatorBackend`."""
        args = request.action.arguments if request.action is not None else {}
        stage_id = str(args.get("stage_id") or request.policy_ctx.stage)
        stage_cmds = self._command_checks.get(stage_id)
        if not stage_cmds:
            return ValidationOutcome(
                check_name=request.check_name, verdict=ValidationVerdict.PASS,
                isolation_tier=self.isolation_tier,
                summary=f"No sandbox command checks configured for stage {stage_id}.",
            )
        tool_name = request.action.tool_name if request.action is not None else "validator.run"
        outcomes: list[ValidationOutcome] = []
        for cname, argv in stage_cmds.items():
            cmd_action = ToolAction(
                tool_name=tool_name, effect=ToolEffect.READ,
                arguments={"check_name": cname, "command": list(argv)},
                target_paths=(str(request.workspace_dir),),
            )
            cmd_req = ValidationRequest(
                run_id=request.run_id, task_id=request.task_id, check_name=cname,
                command=argv, workspace_dir=request.workspace_dir, policy_ctx=request.policy_ctx,
                action=cmd_action, timeout_seconds=request.timeout_seconds, env=request.env,
            )
            outcomes.append(await self._backend.validate(cmd_req))
        return _reduce_stage_outcomes(request.check_name, stage_id, outcomes)


def build_sandbox_validator_backend(
    wiring: SandboxWiringConfig,
    *,
    broker: PolicyBroker | None = None,
    evidence_store: EvidenceStore | None = None,
) -> SandboxValidatorBackend | None:
    """Resolve optional sandbox config/router inputs into a `SandboxValidatorBackend` or None."""
    has_config = any(
        item is not None
        for item in (
            wiring.policy, wiring.router, wiring.isolation_tier,
            wiring.docker_image, wiring.docker_config,
        )
    )
    if not has_config:
        return None
    if wiring.policy is not None:
        policy = wiring.policy
        if wiring.docker_config is not None and policy.docker_config is None:
            policy = replace(policy, docker_config=wiring.docker_config)
        if wiring.docker_image is not None and policy.docker_image is None:
            policy = replace(policy, docker_image=wiring.docker_image)
    else:
        if wiring.isolation_tier is not None:
            tier = wiring.isolation_tier
        elif wiring.docker_config is not None or wiring.docker_image is not None:
            tier = IsolationTier.TIER_2_CONTAINER
        elif wiring.router is not None and wiring.router.drivers:
            tier = wiring.router.drivers[0].isolation_tier
        else:
            tier = IsolationTier.TIER_0_WORKTREE
        policy = SandboxExecutionPolicy(
            isolation_tier=tier, fail_closed=wiring.fail_closed,
            docker_image=wiring.docker_image, docker_config=wiring.docker_config,
        )
    return SandboxValidatorBackend(
        policy, router=wiring.router, broker=broker, evidence_store=evidence_store,
    )
