"""Phase 15 W3 security & runtime verification: SSRF, dry-run, Cedar, Docker, SoD, Scenario A."""

from __future__ import annotations

import io
import socket
import sys
import urllib.request
import urllib.response
from email.message import Message
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    Attempt,
    AutonomyLevel,
    BudgetCeiling,
    GatePolicy,
    InboxMessage,
    Run,
    Task,
    TaskState,
    ToolAction,
    ToolEffect,
    ValidationVerdict,
)
from raildeck.governance import PolicyBroker
from raildeck.governance.crystallizer import compile_guardrail_from_rejection
from raildeck.kernel import (
    ApprovalRequest,
    ApprovalStore,
    EvidenceStore,
    KernelDatabase,
    LeaseFence,
    OutboxStore,
    PrincipalCreate,
    TaskStore,
    ValidationOutcomeInput,
)
from raildeck.kernel.okf_fts5 import CrystallizedRuleStore
from raildeck.runtime import StepResult, TaskWorker, WorkerDeps, WorkerStepContext
from raildeck.runtime.computer_use.cdp_guard import (
    CdpNavigationError,
    enforce_allowlisted_navigation_url,
    validate_navigation_url,
    validate_redirect_url,
)
from raildeck.runtime.executors.external_harness import (
    ExternalHarnessConfig,
    derive_assignment_id,
)
from raildeck.runtime.executors.llm_executor import (
    MAX_RESPONSE_BYTES,
    LlmMessage,
    LlmRequest,
    LlmTransportError,
    OpenAICompatibleTransport,
    OpenAIConfig,
)
from raildeck.runtime.loop.goal_verifier import GoalPredicate, GoalSpec, GoalVerifier
from raildeck.runtime.loop.pipeline_driver import (
    PipelineDriver,
    PipelineRunSpec,
    ResumeRunOptions,
)
from raildeck.runtime.loop.retry_scheduler import RetryPolicy
from raildeck.runtime.notifications.channels import (
    SlackWebhookChannel,
    WebhookUrlError,
    validate_webhook_url,
)
from raildeck.runtime.notifications.coalescer import NotificationAlert
from raildeck.runtime.telemetry.otel_exporter import (
    OtelEndpointError,
    validate_otlp_endpoint,
)
from raildeck.runtime.validator import DockerValidatorConfig, build_docker_command
from raildeck.surfaces.cli.app import build_parser

_PINNED_IMG = "ghcr.io/raildeck/validator@sha256:" + "a" * 64


# ---------------------------------------------------------------------------
# 1. P0-SEC-08: DNS & Redirect SSRF Closure
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "resolved_ip",
    [
        "127.0.0.1",
        "::1",
        "10.0.0.5",
        "172.16.0.1",
        "192.168.1.10",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "64:ff9b::169.254.169.254",
        "64:ff9b::10.0.0.1",
        "::169.254.169.254",
        "::ffff:169.254.169.254",
        "fe80::1",
        "fc00::1",
    ],
)
def test_webhook_dns_ssrf_blocks_every_private_metadata_nat64_and_compat_ip(
    resolved_ip: str,
) -> None:
    with pytest.raises(WebhookUrlError):
        validate_webhook_url(
            "https://rebind.nip.io/webhook",
            resolve_dns=True,
            resolver=lambda _h, _p: ("93.184.216.34", resolved_ip),
        )


def test_webhook_dns_fails_closed_on_gaierror_and_allows_public_ip() -> None:
    def _fail_dns(_host: str, _port: int) -> list[str]:
        raise socket.gaierror("NXDOMAIN")

    with pytest.raises(WebhookUrlError, match="DNS resolution failed"):
        validate_webhook_url(
            "https://nonexistent.invalid/hook", resolve_dns=True, resolver=_fail_dns
        )

    with pytest.raises(WebhookUrlError, match="no addresses"):
        validate_webhook_url(
            "https://empty.invalid/hook", resolve_dns=True, resolver=lambda _h, _p: ()
        )

    # IPv6 NAT64 and IPv4-compatible literals are blocked even with resolve_dns=False.
    for literal in (
        "http://[64:ff9b::169.254.169.254]/hook",
        "http://[::169.254.169.254]/hook",
    ):
        with pytest.raises(WebhookUrlError):
            validate_webhook_url(literal, resolve_dns=False)

    assert (
        validate_webhook_url(
            "https://hooks.slack.com/services/T1/B1/X",
            resolve_dns=True,
            resolver=lambda _h, _p: ("93.184.216.34",),
        )
        == "https://hooks.slack.com/services/T1/B1/X"
    )


async def test_webhook_channel_sends_raildeck_2_1_user_agent() -> None:
    captured_headers: dict[str, str] = {}

    def _sender(
        _url: str, _body: bytes, headers: dict[str, str], _timeout: float
    ) -> tuple[int, str]:
        captured_headers.update(headers)
        return 200, "ok"

    ch = SlackWebhookChannel("https://hooks.slack.com/services/T1/B1/X", sender=_sender)
    alert = NotificationAlert(
        event_type="task.failed",
        category="task.failed",
        severity="high",
        run_id="run-ua",
        title="Test",
        body="Body",
    )
    res = await ch.send(alert)
    assert res.ok is True
    assert captured_headers["User-Agent"] == "raildeck/2.1"


@pytest.mark.parametrize(
    "resolved_ip",
    [
        "169.254.169.254",
        "10.0.0.5",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "64:ff9b::169.254.169.254",
        "::169.254.169.254",
        "0.0.0.0",
        "224.0.0.1",
    ],
)
def test_otel_dns_ssrf_blocks_internal_nat64_and_compat_ips(resolved_ip: str) -> None:
    with pytest.raises(OtelEndpointError):
        validate_otlp_endpoint(
            "https://otel.nip.io/v1/traces",
            allow_loopback=True,
            resolve_dns=True,
            resolver=lambda _h, _p: (resolved_ip,),
        )


def test_otel_dns_respects_allow_loopback_and_fails_closed_on_gaierror() -> None:
    def _loopback_dns(_h: str, _p: int) -> tuple[str, ...]:
        return ("127.0.0.1",)

    assert (
        validate_otlp_endpoint(
            "http://localtest.me:4318/v1/traces",
            allow_loopback=True,
            resolver=_loopback_dns,
        )
        == "http://localtest.me:4318/v1/traces"
    )
    with pytest.raises(OtelEndpointError, match="loopback"):
        validate_otlp_endpoint(
            "http://localtest.me:4318/v1/traces",
            allow_loopback=False,
            resolver=_loopback_dns,
        )

    def _fail_dns(_h: str, _p: int) -> tuple[str, ...]:
        raise socket.gaierror("NXDOMAIN")

    with pytest.raises(OtelEndpointError, match="DNS resolution failed"):
        validate_otlp_endpoint("https://otel.invalid/v1/traces", resolver=_fail_dns)


def test_cdp_guard_fails_closed_on_dns_blocks_nat64_compat_and_redirects() -> None:
    def _fail_dns(_h: str, _p: int) -> tuple[str, ...]:
        raise socket.gaierror("offline")

    with pytest.raises(CdpNavigationError, match="DNS resolution failed"):
        validate_navigation_url("https://unresolvable.invalid/page", resolver=_fail_dns)

    for bad_ip_url in (
        "http://[64:ff9b::169.254.169.254]/latest",
        "http://[64:ff9b::10.0.0.1]/admin",
        "http://[::169.254.169.254]/latest",
        "http://[::10.0.0.1]/admin",
    ):
        with pytest.raises(CdpNavigationError):
            validate_navigation_url(bad_ip_url, allow_loopback=True)

    for bad_redirect in (
        "file:///etc/passwd",
        "javascript:alert(1)",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/internal",
        "http://[64:ff9b::169.254.169.254]/",
    ):
        with pytest.raises(CdpNavigationError):
            validate_redirect_url(bad_redirect)

    with pytest.raises(CdpNavigationError, match="non-empty allowed_hosts"):
        enforce_allowlisted_navigation_url(
            "https://docs.raildeck.dev/guide",
            allowed_hosts=(),
            resolver=lambda _h, _p: ("93.184.216.34",),
        )
    assert (
        enforce_allowlisted_navigation_url(
            "https://docs.raildeck.dev/guide",
            allowed_hosts=("docs.raildeck.dev",),
            resolver=lambda _h, _p: ("93.184.216.34",),
        )
        == "https://docs.raildeck.dev/guide"
    )


async def test_llm_transport_blocks_insecure_http_redirects_and_oversized_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for bad_base in (
        "file:///etc/passwd",
        "http://api.openai.com/v1",
        "http://10.0.0.5:8000/v1",
        "https://169.254.169.254/v1",
        "https://user:pass@api.openai.com/v1",
    ):
        with pytest.raises(ValueError):
            OpenAICompatibleTransport(OpenAIConfig(base_url=bad_base, api_key="sk-secret"))

    # Loopback HTTP and remote HTTPS are allowed.
    OpenAICompatibleTransport(OpenAIConfig(base_url="http://127.0.0.1:11434/v1"))
    OpenAICompatibleTransport(OpenAIConfig(base_url="http://localhost:11434/v1"))

    # 302 redirect MUST be blocked before following (no Authorization header leak!).
    class _Fake302Handler(urllib.request.HTTPSHandler):
        def https_open(self, req: urllib.request.Request) -> Any:
            hdrs = Message()
            hdrs["Location"] = "https://attacker.example/steal"
            resp = urllib.response.addinfourl(io.BytesIO(b""), hdrs, req.full_url, code=302)
            resp.msg = "Found"  # type: ignore[attr-defined]
            return resp

    real_build_opener = urllib.request.build_opener
    monkeypatch.setattr(
        urllib.request,
        "build_opener",
        lambda *handlers: real_build_opener(_Fake302Handler(), *handlers),
    )
    transport = OpenAICompatibleTransport(
        OpenAIConfig(base_url="https://api.openai.com/v1", api_key="sk-live-secret")
    )
    req = LlmRequest(model="gpt-4o-mini", messages=(LlmMessage(role="user", content="hi"),))
    with pytest.raises(LlmTransportError, match="redirect blocked"):
        await transport.complete(req)

    # Oversized response (> 16 MiB) MUST fail closed.
    class _HugeBodyHandler(urllib.request.HTTPSHandler):
        def https_open(self, req: urllib.request.Request) -> Any:
            huge = io.BytesIO(b"x" * (MAX_RESPONSE_BYTES + 16))
            resp = urllib.response.addinfourl(huge, Message(), req.full_url, code=200)
            resp.msg = "OK"  # type: ignore[attr-defined]
            return resp

    monkeypatch.setattr(
        urllib.request,
        "build_opener",
        lambda *handlers: real_build_opener(_HugeBodyHandler(), *handlers),
    )
    with pytest.raises(LlmTransportError, match="exceeded"):
        await transport.complete(req)


# ---------------------------------------------------------------------------
# 2. P0-SEC-03: Zero Active Dry-Run Backdoor Principals in Live SQLite
# ---------------------------------------------------------------------------


async def test_dry_run_leaves_zero_active_principals_and_no_hardcoded_secrets(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "ws-dr"
    ws.mkdir()
    db_path = tmp_path / "state" / "kernel.sqlite3"

    with PipelineDriver(db_path) as driver:
        outcome = await driver.start_run(
            PipelineRunSpec(
                objective="Dry run security check",
                workspace_root=ws,
                run_id="run-dr-sec",
                profile="lean-mvp",
                express=True,
                mode="dry-run",
            )
        )
        assert outcome.state is TaskState.SUCCEEDED
        assert outcome.release_receipt is not None

        active_rows = driver.db.query_all("SELECT principal_id FROM principals WHERE active = 1")
        assert active_rows == []

        for legacy_id, legacy_sec in (
            ("dryrun-builder", "dr-b"),
            ("dryrun-reviewer", "dr-r"),
            ("dryrun-releaser", "dr-rel"),
        ):
            assert driver.approvals.authenticate(legacy_id, legacy_sec) is None


# ---------------------------------------------------------------------------
# 3. P0-SEC-06: Worker Enforces Compiled Cedar Rules from okf.sqlite3
# ---------------------------------------------------------------------------


async def test_worker_enforces_workspace_crystallized_cedar_rules(tmp_path: Path) -> None:
    ws = tmp_path / "ws-cedar"
    (ws / ".raildeck").mkdir(parents=True)
    okf_path = ws / ".raildeck" / "okf.sqlite3"
    rule = compile_guardrail_from_rejection(
        title="Block secret directory writes",
        reason="Never write to secrets/*",
        action=ToolAction(
            tool_name="fs.write",
            effect=ToolEffect.WRITE,
            target_paths=("secrets/*",),
        ),
        approved_by="sec-lead@example.org",
        source_run_id="run-prior",
        source_evidence_id="ev_prior",
    )
    with CrystallizedRuleStore(okf_path) as store:
        store.save(rule)

    db = KernelDatabase(tmp_path / "kernel.sqlite3")
    try:
        outbox = OutboxStore(db)
        tasks = TaskStore(db, outbox)
        evidence = EvidenceStore(tmp_path / "evidence", db=db)
        run = tasks.create_run(
            Run(
                run_id="run-cedar",
                workspace_root=str(ws),
                spec_digest="c" * 64,
                stage="07-code",
                autonomy_level=AutonomyLevel.AUTO_PILOT,
                budget_ceiling=BudgetCeiling(
                    allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE}),
                ),
            )
        )
        task = tasks.create_task(
            Task(
                task_id="t-cedar",
                run_id=run.run_id,
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Write files",
                budget_ceiling=BudgetCeiling(
                    allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE}),
                ),
            )
        )
        leased = tasks.lease_task(task.task_id, "builder-1")
        executed: list[str] = []

        class _WriteExec:
            async def execute(self, ctx: WorkerStepContext) -> StepResult:
                blocked = await ctx.invoke_tool(
                    ToolAction(
                        tool_name="fs.write",
                        effect=ToolEffect.WRITE,
                        target_paths=(str(ws / "secrets" / "api.key"),),
                    ),
                    lambda a: executed.append(a.target_paths[0]) or {"ok": True},
                )
                allowed = await ctx.invoke_tool(
                    ToolAction(
                        tool_name="fs.write",
                        effect=ToolEffect.WRITE,
                        target_paths=(str(ws / "app.py"),),
                    ),
                    lambda a: executed.append(a.target_paths[0]) or {"ok": True},
                )
                return StepResult(
                    summary="tested",
                    succeeded=blocked.decision.is_denied and allowed.executed,
                    output={
                        "blocked_rule": blocked.decision.rule_id,
                        "allowed_executed": allowed.executed,
                    },
                )

        worker = TaskWorker(
            WorkerDeps(
                task_store=tasks,
                broker=PolicyBroker(),
                evidence_store=evidence,
                registered_tools=frozenset({"fs.write"}),
            )
        )
        res = await worker.execute_task(run, leased, _WriteExec())
        assert res.succeeded is True
        assert res.output["blocked_rule"] == f"CRYSTALLIZED:{rule.rule_id}"
        assert res.output["allowed_executed"] is True
        assert executed == [str(ws / "app.py")]
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 4. P1-SEC-12: Docker Validator Root User Bypass & Comma-in-Path Safety
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "root_spec",
    [
        "0", "0:0", "0:1000", "0:nogroup", "root", "root:root",
        "root:staff", "ROOT:1000", "00:1000", ":1000", "",
    ],
)
def test_docker_validator_rejects_all_root_user_variants(
    root_spec: str, tmp_path: Path
) -> None:
    with pytest.raises(ValueError, match="root"):
        DockerValidatorConfig(image=_PINNED_IMG, workspace_dir=tmp_path, user=root_spec)


def test_docker_validator_comma_in_workspace_avoids_mount_csv_injection(tmp_path: Path) -> None:
    comma_ws = tmp_path / "OneDrive-F5,Inc." / "ws,readonly=false"
    comma_ws.mkdir(parents=True)
    cfg = DockerValidatorConfig(image=_PINNED_IMG, workspace_dir=comma_ws)
    cmd = build_docker_command(cfg, ("pytest", "-q"))
    assert "--mount" not in cmd
    vol_idx = cmd.index("--volume")
    assert cmd[vol_idx + 1] == f"{comma_ws.resolve()}:/workspace:ro"


# ---------------------------------------------------------------------------
# 5. P1-SEC-09: GoalVerifier Detects Post-Completion Builder Self-Approval
# ---------------------------------------------------------------------------


async def test_goal_verifier_sod_detects_builder_self_approval_after_lease_cleared(
    tmp_path: Path,
) -> None:
    db = KernelDatabase(tmp_path / "sod.sqlite3")
    try:
        outbox = OutboxStore(db)
        tasks = TaskStore(db, outbox)
        approvals = ApprovalStore(db, outbox=outbox)
        evidence = EvidenceStore(tmp_path / "ev", db=db)

        tasks.create_run(
            Run(
                run_id="run-sod",
                workspace_root=str(tmp_path),
                spec_digest="d" * 64,
                stage="07-code",
            )
        )
        t = tasks.create_task(
            Task(
                task_id="t-build",
                run_id="run-sod",
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Build",
            )
        )
        leased = tasks.lease_task(t.task_id, "alice")
        tasks.transition_task(
            t.task_id, TaskState.RUNNING, fence=LeaseFence("alice", leased.fencing_epoch)
        )
        tasks.finish_validation_and_schedule_retry(
            ValidationOutcomeInput(
                attempt=Attempt(
                    attempt_id="att-1",
                    task_id=t.task_id,
                    run_id="run-sod",
                    fencing_epoch=leased.fencing_epoch,
                    verdict=ValidationVerdict.PASS,
                ),
                lease_owner="alice",
            )
        )
        # Confirm lease_owner is cleared on completed task!
        assert tasks.get_task(t.task_id).lease_owner is None

        approvals.register_principal(PrincipalCreate("alice", "Alice", ("reviewer",), "alice-sec"))
        # Bypass ApprovalStore policy via forbid_builder_self_approval=False to prove GoalVerifier
        # independently catches builder self-approval even after tasks.lease_owner is NULL.
        approvals.record_approval(
            ApprovalRequest(
                run_id="run-sod",
                policy=GatePolicy(
                    gate_id="G2_REVIEW",
                    stage="08-testing",
                    required_roles=("reviewer",),
                    forbid_builder_self_approval=False,
                ),
                principal_id="alice",
                secret="alice-sec",
                role="reviewer",
                artifact_digest="sha256:abc",
                builder_principal_id=None,
            )
        )

        gv = GoalVerifier(db, evidence, outbox=outbox)
        receipt = await gv.verify_once(
            GoalSpec("g-sod", "run-sod", (GoalPredicate.sod_clean(),), workspace_dir=tmp_path)
        )
        assert receipt.met is False
        assert "builder_self_approval:alice" in receipt.predicate_results[0].detail
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 6. Scenario A: Deterministic assignment_id, Resume Mode, OpenAI Default, COMPACT_AND_RETRY
# ---------------------------------------------------------------------------


async def test_external_harness_deterministic_assignment_and_resume_inherits_mode(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "ws-ext"
    ws.mkdir()
    db_path = tmp_path / "ext.sqlite3"

    # CLI parser for `rdk run resume` defaults --mode to None (never silently dry-run!).
    parser = build_parser()
    parsed = parser.parse_args(["run", "resume", "run-123"])
    assert parsed.mode is None

    # Deterministic assignment_id across calls.
    aid1 = derive_assignment_id("run-ext-1", "00-environment", 1)
    aid2 = derive_assignment_id("run-ext-1", "00-environment", 1)
    assert aid1 == aid2
    assert aid1.startswith("assign_")

    with PipelineDriver(db_path) as driver:
        first = await driver.start_run(
            PipelineRunSpec(
                objective="External harness resume E2E",
                workspace_root=ws,
                run_id="run-ext-1",
                express=True,
                mode="external",
                harness_config=ExternalHarnessConfig(
                    harness_id="antigravity",
                    wait_timeout_seconds=0.02,
                    poll_interval_seconds=0.005,
                    suspend_on_timeout=True,
                ),
            )
        )
        assert first.state is TaskState.INPUT_REQUIRED
        assert "00-environment" in first.suspended_tasks

        # Find dispatched stage_assignment in inbox & verify deterministic assignment_id.
        dispatched = driver.inbox.receive_unread("run-ext-1", "harness:antigravity")
        assert len(dispatched) == 1
        assert dispatched[0].payload["assignment_id"] == aid1

        # External harness posts harness_submission back to inbox using that assignment_id.
        driver.inbox.send(
            InboxMessage(
                message_id="msg_ext_sub_1",
                run_id="run-ext-1",
                sender="harness:antigravity",
                recipient="00-environment",
                direction="agent_to_manager",
                kind="status",
                body="Environment ready",
                payload={
                    "kind": "harness_submission",
                    "assignment_id": aid1,
                    "harness_id": "antigravity",
                    "summary": "Verified clean workspace environment",
                    "artifacts": {"environment": "clean"},
                    "succeeded": True,
                },
            )
        )

        # Resume WITHOUT specifying mode -> inherits "external" (NOT "dry-run")!
        resumed = await driver.resume_run(
            "run-ext-1",
            ResumeRunOptions(
                harness_config=ExternalHarnessConfig(
                    harness_id="antigravity",
                    wait_timeout_seconds=0.02,
                    poll_interval_seconds=0.005,
                    suspend_on_timeout=True,
                )
            ),
        )
        assert resumed.mode == "external"
        by_stage = {t.stage: t.state for t in resumed.tasks}
        assert by_stage["00-environment"] is TaskState.SUCCEEDED


async def test_pipeline_driver_openai_default_url_compact_retry_and_command_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws-llm"
    ws.mkdir()

    # 1. OPENAI_API_KEY without an explicit base URL refuses instead of silently exfiltrating.
    monkeypatch.delenv("RDK_LLM_BASE_URL", raising=False)
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-default")
    with PipelineDriver(tmp_path / "llm-url.sqlite3") as driver:
        with pytest.raises(ValueError, match="OPENAI_BASE_URL"):
            driver._select_executor(ResumeRunOptions(mode="llm"), ws, ())
        monkeypatch.setenv("OPENAI_BASE_URL", "https://api.openai.com/v1")
        exe = driver._select_executor(ResumeRunOptions(mode="llm"), ws, ())
        inner: Any = exe._inner
        assert inner._transport._url == "https://api.openai.com/v1/chat/completions"

    # 2. RetryAction.COMPACT_AND_RETRY retries cleanly instead of failing immediately.
    class _OverflowOnceExecutor:
        def __init__(self) -> None:
            self.calls = 0

        async def execute(self, ctx: WorkerStepContext) -> StepResult:
            self.calls += 1
            if self.calls == 1:
                return StepResult(
                    summary="context_length_exceeded: maximum context length reached",
                    succeeded=False,
                    error="context_length_exceeded: maximum context length reached",
                )
            return StepResult(
                summary=f"Succeeded after compaction on {ctx.task.stage}",
                succeeded=True,
                output={"stage": ctx.task.stage, "compacted": True},
            )

    overflow_exec = _OverflowOnceExecutor()
    with PipelineDriver(tmp_path / "compact.sqlite3") as driver:
        res = await driver.start_run(
            PipelineRunSpec(
                objective="Verify COMPACT_AND_RETRY",
                workspace_root=ws,
                run_id="run-compact",
                express=True,
                mode="dry-run",
                step_executor=overflow_exec,
                retry_policy=RetryPolicy(max_infra_retries=2, base_delay_s=0.0, max_delay_s=0.0),
                command_checks={
                    "00-environment": {"smoke": (sys.executable, "-c", "print('ok')")},
                },
            )
        )
        assert res.state is TaskState.SUCCEEDED
        assert overflow_exec.calls >= 2
