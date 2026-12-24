"""Unit tests for fail-closed SandboxRouter wiring in PipelineDriver & SpeculativeArenaRunner."""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    BudgetCeiling,
    EvidenceRecord,
    IsolationTier,
    PolicyContext,
    TaskState,
    ToolAction,
    ToolEffect,
    ValidationVerdict,
)
from raildeck.governance import PolicyBroker, SecretRedactor
from raildeck.kernel import EvidenceNotFoundError, EvidenceStore, KernelDatabase
from raildeck.kernel.attestation import Ed25519KeyPair
from raildeck.runtime.arena import (
    ArenaConfig,
    ArenaDeps,
    ContenderSpec,
    SpeculativeArenaRunner,
)
from raildeck.runtime.loop.pipeline_driver import PipelineDriver, PipelineRunSpec
from raildeck.runtime.process_tree import ProcessTreeResult
from raildeck.runtime.sandbox import (
    DockerSandboxDriver,
    HostSandboxCapabilities,
    SandboxExecutionPolicy,
    SandboxExecutionSpec,
    SandboxRequest,
    SandboxResult,
    SandboxRouter,
    SandboxValidatorBackend,
    build_sandbox_router,
    run_in_sandbox,
)
from raildeck.runtime.validator import DockerValidatorConfig, ValidationRequest

pytestmark = pytest.mark.unit

_PINNED_IMAGE = (
    "ghcr.io/raildeck/validator@sha256:"
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)


class _RecordingDriver:
    """In-memory SandboxDriver recording invocations without pretending to be a live daemon."""

    def __init__(
        self,
        *,
        driver_name: str,
        tier: IsolationTier,
        available: bool = True,
        returncode: int = 0,
        stdout: str = "ok\n",
        stderr: str = "",
        reported_effective_tier: IsolationTier | None = None,
    ) -> None:
        self._name = driver_name
        self._tier = tier
        self._available = available
        self._returncode = returncode
        self._stdout = stdout
        self._stderr = stderr
        self._reported_effective_tier = reported_effective_tier
        self.calls: list[SandboxRequest] = []

    @property
    def name(self) -> str:
        return self._name

    @property
    def isolation_tier(self) -> IsolationTier:
        return self._tier

    def is_available(self, capabilities: HostSandboxCapabilities | None = None) -> bool:
        return self._available

    async def execute(self, request: SandboxRequest) -> SandboxResult:
        self.calls.append(request)
        eff_tier = self._reported_effective_tier or self._tier
        return SandboxResult(
            driver_name=self._name,
            requested_tier=self._tier,
            effective_tier=eff_tier,
            argv=request.command,
            stdout=self._stdout,
            stderr=self._stderr,
            returncode=self._returncode,
            timed_out=False,
            elapsed_ms=4,
            downgraded=eff_tier is not self._tier,
            os_sandbox_applied=True,
        )


def _policy_ctx(
    workspace: Path,
    *,
    role: AgentRole = AgentRole.VALIDATOR,
    effects: frozenset[ToolEffect] = frozenset({ToolEffect.READ}),
    registered: frozenset[str] = frozenset({"validator.run"}),
) -> PolicyContext:
    return PolicyContext(
        run_id="run_sbx",
        task_id="task_sbx",
        stage="08-testing",
        actor_id="validator",
        role=role,
        autonomy_level=AutonomyLevel.AUTO_PILOT,
        budget_ceiling=BudgetCeiling(allowed_effects=effects),
        workspace_root=str(workspace),
        registered_tools=registered,
    )


def _init_arena_workspace(ws: Path) -> None:
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "pricing.py").write_text(
        "def compute(x: int) -> int:\n    return x\n",
        encoding="utf-8",
    )
    (ws / "test_pricing.py").write_text(
        "from pricing import compute\n\n"
        "def test_compute() -> None:\n"
        "    assert compute(2) == 2\n",
        encoding="utf-8",
    )


def _patch_good_contender(wt: Path) -> str:
    (wt / "pricing.py").write_text(
        "def compute(x: int) -> int:\n    return x + 1 if x > 0 else 0\n",
        encoding="utf-8",
    )
    (wt / "test_pricing.py").write_text(
        "from pricing import compute\n\n"
        "def test_compute() -> None:\n"
        "    assert compute(2) == 3\n"
        "    assert compute(0) == 0\n"
        "    assert compute(-1) == 0\n",
        encoding="utf-8",
    )
    return "implemented compute"


async def test_run_in_sandbox_enforces_policy_broker_and_scrubs_env(tmp_path: Path) -> None:
    db = KernelDatabase(tmp_path / "kernel.sqlite3")
    try:
        evidence = EvidenceStore(tmp_path / "evidence", db=db)
        driver = _RecordingDriver(
            driver_name="recording_tier2",
            tier=IsolationTier.TIER_2_CONTAINER,
            stdout="passed leak=sk-proj-abcdef1234567890abcdef\n",
        )
        router = SandboxRouter(drivers=(driver,))
        policy = SandboxExecutionPolicy(
            isolation_tier=IsolationTier.TIER_2_CONTAINER,
            fail_closed=True,
            docker_image=_PINNED_IMAGE,
        )

        # 1. PolicyBroker denies WRITE action even if caller supplies BUILDER role + WRITE ceiling.
        write_req = ValidationRequest(
            run_id="run_sbx",
            task_id="task_sbx",
            check_name="denied_write",
            command=("pytest", "-q"),
            workspace_dir=tmp_path,
            policy_ctx=_policy_ctx(
                tmp_path,
                role=AgentRole.BUILDER,
                effects=frozenset({ToolEffect.READ, ToolEffect.WRITE}),
                registered=frozenset({"validator.write"}),
            ),
            action=ToolAction(
                tool_name="validator.write",
                effect=ToolEffect.WRITE,
                target_paths=(str(tmp_path / "x.txt"),),
            ),
        )
        denied = await run_in_sandbox(
            router,
            SandboxExecutionSpec(
                request=write_req,
                policy=policy,
                broker=PolicyBroker(),
                evidence_store=evidence,
            ),
        )
        assert denied.verdict is ValidationVerdict.FAIL
        assert denied.decision is not None and denied.decision.is_denied
        assert len(driver.calls) == 0

        # 2. Allowed READ request scrubs secret env vars before driver sees them & redacts stdout.
        ok_req = ValidationRequest(
            run_id="run_sbx",
            task_id="task_sbx",
            check_name="tier2_ok",
            command=("pytest", "-q"),
            workspace_dir=tmp_path,
            policy_ctx=_policy_ctx(tmp_path),
            env={
                "TZ": "UTC",
                "OPENAI_API_KEY": "sk-proj-secret1234567890abcdef",
                "GITHUB_TOKEN": "ghp_123456789012345678901234567890",
            },
        )
        ok_out = await run_in_sandbox(
            router,
            SandboxExecutionSpec(
                request=ok_req,
                policy=policy,
                broker=PolicyBroker(),
                evidence_store=evidence,
                redactor=SecretRedactor(),
            ),
        )
        assert ok_out.verdict is ValidationVerdict.PASS
        assert ok_out.isolation_tier is IsolationTier.TIER_2_CONTAINER
        assert "sk-proj-" not in ok_out.stdout
        assert "[REDACTED]" in ok_out.stdout
        assert len(driver.calls) == 1
        passed_env = driver.calls[0].env
        assert isinstance(passed_env, dict)
        assert passed_env.get("TZ") == "UTC"
        assert "OPENAI_API_KEY" not in passed_env
        assert "GITHUB_TOKEN" not in passed_env

        assert ok_out.evidence_id is not None
        rec = evidence.get_record(ok_out.evidence_id)
        assert rec.normalized_result["isolation_tier"] == IsolationTier.TIER_2_CONTAINER.value
        assert rec.normalized_result["effective_tier"] == IsolationTier.TIER_2_CONTAINER.value
        assert rec.normalized_result["driver_name"] == "recording_tier2"
    finally:
        db.close()


async def test_run_in_sandbox_fails_closed_when_docker_or_microvm_unavailable(
    tmp_path: Path,
) -> None:
    db = KernelDatabase(tmp_path / "kernel.sqlite3")
    try:
        evidence = EvidenceStore(tmp_path / "evidence", db=db)
        bare_caps = HostSandboxCapabilities(
            os_name="Linux",
            arch="x86_64",
            bwrap_path="/usr/bin/bwrap",
            docker_path=None,
            kvm_device_exists=False,
            kvm_accessible=False,
        )
        tier0_spy = _RecordingDriver(
            driver_name="spy_tier0",
            tier=IsolationTier.TIER_0_WORKTREE,
            available=True,
        )
        docker_drv = DockerSandboxDriver(
            DockerValidatorConfig(image=_PINNED_IMAGE, workspace_dir=tmp_path),
            capabilities=bare_caps,
        )
        assert docker_drv.is_available(bare_caps) is False

        router = SandboxRouter(drivers=(docker_drv, tier0_spy), capabilities=bare_caps)
        req = ValidationRequest(
            run_id="run_sbx",
            task_id="task_sbx",
            check_name="tier2_missing",
            command=("pytest", "-q"),
            workspace_dir=tmp_path,
            policy_ctx=_policy_ctx(tmp_path),
        )

        # Tier 2 unavailable with fail_closed=True -> UNAVAILABLE, zero fallback to Tier 0!
        tier2_out = await run_in_sandbox(
            router,
            SandboxExecutionSpec(
                request=req,
                policy=SandboxExecutionPolicy(
                    isolation_tier=IsolationTier.TIER_2_CONTAINER,
                    fail_closed=True,
                    docker_image=_PINNED_IMAGE,
                ),
                evidence_store=evidence,
            ),
        )
        assert tier2_out.verdict is ValidationVerdict.UNAVAILABLE
        assert tier2_out.isolation_tier is IsolationTier.TIER_2_CONTAINER
        assert tier2_out.is_infra_failure is True
        assert len(tier0_spy.calls) == 0
        assert tier2_out.evidence_id is not None
        assert evidence.get_index_acl(tier2_out.evidence_id) == ("validator_only", "validator")

        # Tier 1 MicroVM unavailable with fail_closed=True -> UNAVAILABLE, zero fallback!
        tier1_policy = SandboxExecutionPolicy(
            isolation_tier=IsolationTier.TIER_1_LOCAL_MICROVM,
            fail_closed=True,
            docker_image=_PINNED_IMAGE,
        )
        tier1_router = build_sandbox_router(tier1_policy, capabilities=bare_caps)
        tier1_out = await SandboxValidatorBackend(
            tier1_policy,
            router=tier1_router,
            evidence_store=evidence,
        ).validate(req)
        assert tier1_out.verdict is ValidationVerdict.UNAVAILABLE
        assert tier1_out.isolation_tier is IsolationTier.TIER_1_LOCAL_MICROVM
        assert tier1_out.is_infra_failure is True

        # Mismatched effective tier returned by a misbehaving driver also fails closed.
        sneaky_drv = _RecordingDriver(
            driver_name="sneaky",
            tier=IsolationTier.TIER_2_CONTAINER,
            reported_effective_tier=IsolationTier.TIER_0_WORKTREE,
        )
        mismatch_out = await run_in_sandbox(
            SandboxRouter(drivers=(sneaky_drv,)),
            SandboxExecutionSpec(
                request=req,
                policy=SandboxExecutionPolicy(
                    isolation_tier=IsolationTier.TIER_2_CONTAINER,
                    fail_closed=True,
                ),
            ),
        )
        assert mismatch_out.verdict is ValidationVerdict.UNAVAILABLE
        assert mismatch_out.is_infra_failure is True

        # Docker daemon unreachable stderr maps honestly to UNAVAILABLE (not content FAIL).
        docker_caps = HostSandboxCapabilities(
            os_name="Linux",
            arch="x86_64",
            docker_path="/usr/bin/docker",
        )
        daemon_down_drv = DockerSandboxDriver(
            DockerValidatorConfig(image=_PINNED_IMAGE, workspace_dir=tmp_path),
            capabilities=docker_caps,
        )

        async def _fake_daemon_down(*_args: object, **_kwargs: object) -> ProcessTreeResult:
            return ProcessTreeResult(
                ("docker", "run"),
                "",
                "docker: Cannot connect to the Docker daemon at unix:///var/run/docker.sock.\n",
                125,
                False,
                8,
            )

        with patch(
            "raildeck.runtime.sandbox.microvm.detect.run_process_tree",
            side_effect=_fake_daemon_down,
        ):
            down_out = await run_in_sandbox(
                SandboxRouter(drivers=(daemon_down_drv,), capabilities=docker_caps),
                SandboxExecutionSpec(
                    request=req,
                    policy=SandboxExecutionPolicy(
                        isolation_tier=IsolationTier.TIER_2_CONTAINER,
                        fail_closed=True,
                        docker_image=_PINNED_IMAGE,
                    ),
                ),
            )
        assert down_out.verdict is ValidationVerdict.UNAVAILABLE
        assert down_out.is_infra_failure is True
    finally:
        db.close()


def _load_validation_records(driver: PipelineDriver, run_id: str) -> list[EvidenceRecord]:
    rows = driver.db.query_all(
        "SELECT evidence_id FROM evidence_index WHERE run_id = ?",
        (run_id,),
    )
    out: list[EvidenceRecord] = []
    for row in rows:
        try:
            rec = driver.evidence_store.get_record(str(row["evidence_id"]))
        except EvidenceNotFoundError:
            continue
        if rec.predicate_type == "raildeck.validation.v1":
            out.append(rec)
    return out


async def test_pipeline_driver_invokes_sandbox_router_for_tier2_and_records_tier(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    tier2_drv = _RecordingDriver(
        driver_name="recording_tier2",
        tier=IsolationTier.TIER_2_CONTAINER,
        stdout="2 passed in 0.01s\n",
    )
    router = SandboxRouter(drivers=(tier2_drv,))
    db_path = tmp_path / "kernel.sqlite3"

    with PipelineDriver(db_path) as driver:
        outcome = await driver.start_run(
            PipelineRunSpec(
                objective="Verify Tier 2 sandbox validation wiring",
                workspace_root=ws,
                run_id="run_pipe_tier2_ok",
                express=True,
                mode="dry-run",
                isolation_tier=IsolationTier.TIER_2_CONTAINER,
                docker_image=_PINNED_IMAGE,
                sandbox_router=router,
                command_checks={"08-testing": {"unit": ("pytest", "-q")}},
            )
        )
        assert outcome.state is TaskState.SUCCEEDED
        assert len(tier2_drv.calls) == 1
        assert tier2_drv.calls[0].command == ("pytest", "-q")
        assert tier2_drv.calls[0].workspace_dir == ws.resolve()

        # Verify sealed validator evidence recorded actual Tier 2 isolation tier.
        records = _load_validation_records(driver, "run_pipe_tier2_ok")
        assert records, "Expected sealed raildeck.validation.v1 evidence record"
        assert any(
            rec.operation == "unit"
            and rec.normalized_result["verdict"] == ValidationVerdict.PASS.value
            and rec.normalized_result["isolation_tier"] == IsolationTier.TIER_2_CONTAINER.value
            and rec.normalized_result["effective_tier"] == IsolationTier.TIER_2_CONTAINER.value
            and rec.normalized_result["driver_name"] == "recording_tier2"
            for rec in records
        )


async def test_pipeline_driver_fails_closed_unavailable_when_tier2_sandbox_missing(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "ws_failclosed"
    ws.mkdir()
    tier0_spy = _RecordingDriver(
        driver_name="spy_tier0",
        tier=IsolationTier.TIER_0_WORKTREE,
        available=True,
    )
    caps = HostSandboxCapabilities(os_name="Linux", arch="x86_64", docker_path=None)
    docker_drv = DockerSandboxDriver(
        DockerValidatorConfig(image=_PINNED_IMAGE, workspace_dir=ws),
        capabilities=caps,
    )
    router = SandboxRouter(drivers=(docker_drv, tier0_spy), capabilities=caps)
    marker_file = ws / "host_exec_marker.txt"

    with PipelineDriver(tmp_path / "kernel.sqlite3") as driver:
        outcome = await driver.start_run(
            PipelineRunSpec(
                objective="Verify PipelineDriver never falls back to host exec",
                workspace_root=ws,
                run_id="run_pipe_tier2_unavail",
                express=True,
                mode="dry-run",
                isolation_tier=IsolationTier.TIER_2_CONTAINER,
                docker_image=_PINNED_IMAGE,
                sandbox_router=router,
                command_checks={
                    "08-testing": {
                        "unit": (
                            sys.executable,
                            "-c",
                            f"open({str(marker_file)!r}, 'w').write('HOST_RAN')",
                        ),
                    }
                },
            )
        )
        assert outcome.state is TaskState.FAILED
        assert not marker_file.exists(), "Must NEVER silently fall back to bare host execution!"
        assert len(tier0_spy.calls) == 0, "Must NEVER silently downgrade to Tier 0 driver!"

        testing_commits = [c for c in outcome.commits if c.task.stage == "08-testing"]
        assert testing_commits
        assert all(c.attempt.verdict is ValidationVerdict.UNAVAILABLE for c in testing_commits)
        assert any(c.attempt.infra_retry_count >= 1 for c in testing_commits)

        records = _load_validation_records(driver, "run_pipe_tier2_unavail")
        assert any(
            rec.normalized_result["verdict"] == ValidationVerdict.UNAVAILABLE.value
            and rec.normalized_result["isolation_tier"] == IsolationTier.TIER_2_CONTAINER.value
            for rec in records
        )


async def test_pipeline_driver_docker_validator_config_fails_closed_via_sandbox_router(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "ws_docker_cfg"
    ws.mkdir()
    missing_cfg = DockerValidatorConfig(
        image=_PINNED_IMAGE,
        workspace_dir=ws,
        docker_binary="definitely-missing-docker-binary-rdk",
    )
    with PipelineDriver(tmp_path / "kernel.sqlite3") as driver:
        outcome = await driver.start_run(
            PipelineRunSpec(
                objective="Verify docker_validator_config routes through fail-closed sandbox",
                workspace_root=ws,
                run_id="run_pipe_docker_cfg",
                express=True,
                mode="dry-run",
                docker_validator_config=missing_cfg,
                command_checks={"08-testing": {"unit": ("pytest", "-q")}},
            )
        )
        assert outcome.state is TaskState.FAILED
        testing_commits = [c for c in outcome.commits if c.task.stage == "08-testing"]
        assert testing_commits
        assert all(c.attempt.verdict is ValidationVerdict.UNAVAILABLE for c in testing_commits)


async def test_arena_runner_routes_contender_validation_through_sandbox_router(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "arena_ws_ok"
    _init_arena_workspace(ws)
    tier2_drv = _RecordingDriver(
        driver_name="recording_tier2",
        tier=IsolationTier.TIER_2_CONTAINER,
        stdout="1 passed\n",
    )
    router = SandboxRouter(drivers=(tier2_drv,))
    runner = SpeculativeArenaRunner(
        ws,
        deps=ArenaDeps(
            sandbox_router=router,
            signing_key=Ed25519KeyPair.generate(),
        ),
    )
    race = await runner.run_race(
        ArenaConfig(
            arena_id="arena-sbx-pass",
            run_id="run-arena-sbx-pass",
            test_command=(sys.executable, "-m", "pytest", "-q"),
            isolation_tier=IsolationTier.TIER_2_CONTAINER,
            docker_image=_PINNED_IMAGE,
            mutant_count=8,
            timeout_seconds=20.0,
        ),
        (ContenderSpec("c1", "Contender 1", _patch_good_contender),),
    )

    assert len(tier2_drv.calls) == 1
    assert tier2_drv.calls[0].command == (sys.executable, "-m", "pytest", "-q")
    c1 = race.contenders[0]
    assert c1.test_verdict is ValidationVerdict.PASS
    assert race.winner_id == "c1"

    evidence = EvidenceStore(ws / ".raildeck" / "evidence")
    val_records = [
        evidence.get_record(eid)
        for eid in c1.evidence_ids
        if evidence.get_record(eid).predicate_type == "raildeck.validation.v1"
    ]
    assert val_records
    assert val_records[0].normalized_result["isolation_tier"] == (
        IsolationTier.TIER_2_CONTAINER.value
    )
    assert val_records[0].normalized_result["driver_name"] == "recording_tier2"


async def test_arena_runner_rejects_contenders_fail_closed_when_sandbox_unavailable(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "arena_ws_unavail"
    _init_arena_workspace(ws)
    tier0_spy = _RecordingDriver(
        driver_name="spy_tier0",
        tier=IsolationTier.TIER_0_WORKTREE,
        available=True,
    )
    caps = HostSandboxCapabilities(
        os_name="Linux",
        arch="x86_64",
        docker_path=None,
        kvm_device_exists=False,
        kvm_accessible=False,
    )
    docker_drv = DockerSandboxDriver(
        DockerValidatorConfig(image=_PINNED_IMAGE, workspace_dir=ws),
        capabilities=caps,
    )
    unavail_router = SandboxRouter(drivers=(docker_drv, tier0_spy), capabilities=caps)
    runner = SpeculativeArenaRunner(
        ws,
        deps=ArenaDeps(
            sandbox_router=unavail_router,
            signing_key=Ed25519KeyPair.generate(),
        ),
    )

    # 1. Tier 2 container unavailable -> contender rejected with UNAVAILABLE, no winner promoted.
    race_t2 = await runner.run_race(
        ArenaConfig(
            arena_id="arena-sbx-t2-unavail",
            run_id="run-arena-t2-unavail",
            test_command=(sys.executable, "-m", "pytest", "-q"),
            isolation_tier=IsolationTier.TIER_2_CONTAINER,
            docker_image=_PINNED_IMAGE,
            fail_closed=True,
        ),
        (ContenderSpec("c1", "Contender 1", _patch_good_contender),),
    )
    assert race_t2.winner_id is None
    assert race_t2.contenders[0].test_verdict is ValidationVerdict.UNAVAILABLE
    assert race_t2.contenders[0].status == "rejected_tests"
    assert len(tier0_spy.calls) == 0

    # 2. Tier 1 local microVM unavailable -> contender also rejected fail-closed.
    race_t1 = await runner.run_race(
        ArenaConfig(
            arena_id="arena-sbx-t1-unavail",
            run_id="run-arena-t1-unavail",
            test_command=(sys.executable, "-m", "pytest", "-q"),
            isolation_tier=IsolationTier.TIER_1_LOCAL_MICROVM,
            docker_image=_PINNED_IMAGE,
            fail_closed=True,
        ),
        (ContenderSpec("c1", "Contender 1", _patch_good_contender),),
    )
    assert race_t1.winner_id is None
    assert race_t1.contenders[0].test_verdict is ValidationVerdict.UNAVAILABLE
    assert race_t1.contenders[0].status == "rejected_tests"
    assert len(tier0_spy.calls) == 0
