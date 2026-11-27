"""Unit tests for Layer 4 independent fail-dominant validator backends and runner."""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    BudgetCeiling,
    IsolationTier,
    PolicyContext,
    ToolAction,
    ToolEffect,
    ValidationVerdict,
)
from raildeck.governance import PolicyBroker, SecretRedactor
from raildeck.kernel import EvidenceStore
from raildeck.runtime.validator import (
    DockerValidatorBackend,
    DockerValidatorConfig,
    SubprocessValidatorBackend,
    ValidationOutcome,
    ValidationRequest,
    ValidationRunner,
    build_docker_command,
    validate_immutable_image,
)

pytestmark = pytest.mark.unit

VALID_DIGEST_IMAGE = (
    "ghcr.io/raildeck/validator@sha256:"
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)


def _policy_ctx(
    workspace: Path,
    *,
    role: AgentRole = AgentRole.VALIDATOR,
    effects: frozenset[ToolEffect] = frozenset({ToolEffect.READ}),
    registered: frozenset[str] = frozenset({"validator.run"}),
) -> PolicyContext:
    return PolicyContext(
        run_id="run_val",
        task_id="task_val",
        stage="verify",
        actor_id="validator-1",
        role=role,
        autonomy_level=AutonomyLevel.AUTO_PILOT,
        budget_ceiling=BudgetCeiling(allowed_effects=effects),
        workspace_root=str(workspace),
        registered_tools=registered,
    )


def test_build_docker_command_enforces_immutable_digest_and_hardened_flags(tmp_path: Path) -> None:
    cfg = DockerValidatorConfig(image=VALID_DIGEST_IMAGE, workspace_dir=tmp_path)
    cmd = build_docker_command(cfg, ["pytest", "-q"])

    assert cmd[0] == "docker"
    assert "--network=none" in cmd
    assert "--read-only" in cmd
    assert "--cap-drop=ALL" in cmd
    assert "--security-opt=no-new-privileges" in cmd
    user_idx = cmd.index("--user")
    assert cmd[user_idx + 1] == "65534:65534"
    mount_idx = cmd.index("--mount")
    assert cmd[mount_idx + 1].endswith(",readonly")
    assert str(tmp_path.resolve()) in cmd[mount_idx + 1]
    assert VALID_DIGEST_IMAGE in cmd
    assert cmd[-2:] == ("pytest", "-q")


@pytest.mark.parametrize(
    "bad_image",
    [
        "python:3.12-slim",
        "alpine:latest",
        "ghcr.io/raildeck/validator:latest@sha256:" + "a" * 64,
        "ghcr.io/raildeck/validator@sha256:short",
        "ghcr.io/raildeck/validator@md5:" + "a" * 32,
        "",
        "ghcr.io/raildeck/validator @sha256:" + "a" * 64,
    ],
)
def test_immutable_image_check_fails_closed(bad_image: str, tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        validate_immutable_image(bad_image)
    with pytest.raises(ValueError):
        DockerValidatorConfig(image=bad_image, workspace_dir=tmp_path)


def test_docker_validator_rejects_root_user(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="root"):
        DockerValidatorConfig(image=VALID_DIGEST_IMAGE, workspace_dir=tmp_path, user="0:0")


async def test_subprocess_validator_enforces_readonly_role_and_redacts_evidence(
    tmp_path: Path,
) -> None:
    evidence = EvidenceStore(tmp_path / "evidence")
    redactor = SecretRedactor(known_secrets=("my-super-secret-val",))
    backend = SubprocessValidatorBackend(
        broker=PolicyBroker(),
        evidence_store=evidence,
        redactor=redactor,
    )
    assert backend.isolation_tier is IsolationTier.TIER_0_WORKTREE

    # Even if caller passes BUILDER role + WRITE ceiling, validator pins AgentRole.VALIDATOR.
    write_action = ToolAction(
        tool_name="validator.write",
        effect=ToolEffect.WRITE,
        target_paths=(str(tmp_path / "out.txt"),),
    )
    denied_req = ValidationRequest(
        run_id="run_val",
        task_id="task_val",
        check_name="attempt_write",
        command=(sys.executable, "-c", "print('should never run')"),
        workspace_dir=tmp_path,
        policy_ctx=_policy_ctx(
            tmp_path,
            role=AgentRole.BUILDER,
            effects=frozenset({ToolEffect.READ, ToolEffect.WRITE}),
            registered=frozenset({"validator.write"}),
        ),
        action=write_action,
    )
    denied_out = await backend.validate(denied_req)
    assert denied_out.verdict is ValidationVerdict.FAIL
    assert denied_out.decision is not None
    assert denied_out.decision.is_denied
    assert denied_out.decision.rule_id == "ROLE_EFFECT_FORBIDDEN"
    assert denied_out.stdout == ""

    # Valid READ validation runs under TIER_0_WORKTREE, redacts output, and writes evidence.
    pass_req = ValidationRequest(
        run_id="run_val",
        task_id="task_val",
        check_name="unit_check",
        command=(sys.executable, "-c", "print('ok token=my-super-secret-val')"),
        workspace_dir=tmp_path,
        policy_ctx=_policy_ctx(tmp_path),
    )
    pass_out = await backend.validate(pass_req)
    assert pass_out.verdict is ValidationVerdict.PASS
    assert pass_out.isolation_tier is IsolationTier.TIER_0_WORKTREE
    assert "my-super-secret-val" not in pass_out.stdout
    assert "[REDACTED]" in pass_out.stdout
    assert pass_out.evidence_id is not None

    stored = evidence.get_record(pass_out.evidence_id)
    assert stored.normalized_result["isolation_tier"] == IsolationTier.TIER_0_WORKTREE.value
    assert "my-super-secret-val" not in stored.normalized_result["stdout"]


async def test_docker_validator_fails_closed_when_binary_unavailable(tmp_path: Path) -> None:
    cfg = DockerValidatorConfig(
        image=VALID_DIGEST_IMAGE,
        workspace_dir=tmp_path,
        docker_binary="definitely-missing-docker-binary-rdk",
    )
    backend = DockerValidatorBackend(cfg)
    req = ValidationRequest(
        run_id="run_val",
        task_id="task_val",
        check_name="container_check",
        command=("true",),
        workspace_dir=tmp_path,
        policy_ctx=_policy_ctx(tmp_path),
    )
    outcome = await backend.validate(req)
    assert outcome.verdict is ValidationVerdict.UNAVAILABLE
    assert outcome.isolation_tier is IsolationTier.TIER_2_CONTAINER
    assert outcome.is_infra_failure is True


@dataclass(frozen=True)
class _StaticBackend:
    name: str
    verdict: ValidationVerdict
    isolation_tier: IsolationTier = IsolationTier.TIER_0_WORKTREE
    is_infra_failure: bool = False

    async def validate(self, request: ValidationRequest) -> ValidationOutcome:
        return ValidationOutcome(
            check_name=request.check_name,
            verdict=self.verdict,
            isolation_tier=self.isolation_tier,
            summary=f"{self.name}:{self.verdict.value}",
            is_infra_failure=self.is_infra_failure,
        )


async def test_validation_runner_fail_dominant_reduction(tmp_path: Path) -> None:
    req = ValidationRequest(
        run_id="run_val",
        task_id="task_val",
        check_name="multi",
        command=("true",),
        workspace_dir=tmp_path,
        policy_ctx=_policy_ctx(tmp_path),
    )

    empty = await ValidationRunner(()).run_all(req)
    assert empty.verdict is ValidationVerdict.UNAVAILABLE

    warn_win = await ValidationRunner(
        (_StaticBackend("a", ValidationVerdict.PASS), _StaticBackend("b", ValidationVerdict.WARN))
    ).run_all(req)
    assert warn_win.verdict is ValidationVerdict.WARN

    unavail_win = await ValidationRunner(
        (
            _StaticBackend("a", ValidationVerdict.PASS),
            _StaticBackend("b", ValidationVerdict.WARN),
            _StaticBackend("c", ValidationVerdict.UNAVAILABLE, is_infra_failure=True),
        )
    ).run_all(req)
    assert unavail_win.verdict is ValidationVerdict.UNAVAILABLE
    assert unavail_win.is_infra_failure is True

    fail_win = await ValidationRunner(
        (
            _StaticBackend("a", ValidationVerdict.PASS),
            _StaticBackend("b", ValidationVerdict.WARN),
            _StaticBackend("c", ValidationVerdict.UNAVAILABLE),
            _StaticBackend("d", ValidationVerdict.FAIL),
        )
    ).run_all(req)
    assert fail_win.verdict is ValidationVerdict.FAIL
    assert fail_win.failure_signature is not None
