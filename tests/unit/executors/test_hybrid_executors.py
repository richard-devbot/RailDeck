"""Unit tests for Phase 6 hybrid executors, billing-before-429 classifier, and guards."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    BudgetCeiling,
    InboxMessage,
    Run,
    Task,
    TaskState,
    ToolAction,
    ToolEffect,
)
from raildeck.governance import PolicyBroker, SecretRedactor
from raildeck.kernel import EvidenceStore, InboxStore, KernelDatabase, TaskStore
from raildeck.runtime.executors import (
    ErrorClass,
    ExternalHarnessConfig,
    ExternalHarnessStepExecutor,
    ExternalHarnessSubmission,
    HarnessAction,
    HumanSlotScheduler,
    LlmExecutorConfig,
    LlmMessage,
    LlmRequest,
    LlmResponse,
    LlmStepExecutor,
    LlmToolCall,
    LlmToolSpec,
    LlmTransportError,
    OpenAICompatibleTransport,
    OpenAIConfig,
    PeerAntiLoopGuard,
    StallWatchdog,
    classify_error,
    compact_messages,
)
from raildeck.runtime.worker import TaskWorker, WorkerDeps

pytestmark = pytest.mark.unit


def _setup_env(
    tmp_path: Path,
    *,
    autonomy: AutonomyLevel = AutonomyLevel.AUTO_PILOT,
    registered_tools: frozenset[str] = frozenset({"fs.read", "fs.write"}),
) -> tuple[KernelDatabase, TaskStore, InboxStore, EvidenceStore, TaskWorker, Run, Task]:
    db = KernelDatabase(tmp_path / "kernel.db")
    task_store = TaskStore(db)
    inbox_store = InboxStore(db)
    evidence_store = EvidenceStore(tmp_path / "evidence", db=db)
    ws = tmp_path / "ws"
    ws.mkdir()
    ceiling = BudgetCeiling(
        allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE}),
        allowed_paths=(str(ws),),
    )
    run = task_store.create_run(
        Run(
            run_id="run_exec",
            workspace_root=str(ws),
            spec_digest="sha256:exec",
            autonomy_level=autonomy,
            budget_ceiling=ceiling,
        )
    )
    task = task_store.create_task(
        Task(
            task_id="task_exec",
            run_id=run.run_id,
            stage="07-code",
            role=AgentRole.BUILDER,
            title="Implement feature safely",
            budget_ceiling=ceiling,
        )
    )
    leased = task_store.lease_task(task.task_id, "worker-exec")
    deps = WorkerDeps(
        task_store=task_store,
        broker=PolicyBroker(),
        evidence_store=evidence_store,
        inbox_store=inbox_store,
        redactor=SecretRedactor(known_secrets=("super-secret-value-999",)),
        registered_tools=registered_tools,
    )
    worker = TaskWorker(deps, worker_id="worker-exec")
    return db, task_store, inbox_store, evidence_store, worker, run, leased


class _ScriptedTransport:
    """Deterministic zero-network LlmTransport replaying scripted responses or exceptions."""

    def __init__(
        self,
        steps: list[LlmResponse | Exception | Callable[[LlmRequest], LlmResponse]],
    ) -> None:
        self._steps = list(steps)
        self.requests: list[LlmRequest] = []

    async def complete(self, request: LlmRequest) -> LlmResponse:
        self.requests.append(request)
        if not self._steps:
            raise RuntimeError("No scripted LLM steps remaining")
        step = self._steps.pop(0)
        if isinstance(step, Exception):
            raise step
        if callable(step):
            return step(request)
        return step


def test_error_classifier_billing_before_429_and_taxonomy() -> None:
    # Billing exhaustion disguised as HTTP 429 MUST NOT retry as a rate limit.
    billing_429 = classify_error(
        429,
        json.dumps({"error": {"message": "You exceeded your current quota, insufficient_quota"}}),
    )
    assert billing_429.error_class is ErrorClass.BILLING_QUOTA
    assert billing_429.retryable_infra is False
    assert billing_429.requires_compaction is False

    zhipu_1308 = classify_error(429, '{"code": "1308", "message": "Usage cap reached"}')
    assert zhipu_1308.error_class is ErrorClass.BILLING_QUOTA
    assert zhipu_1308.retryable_infra is False

    # True rate-limit 429 maps to retryable_infra=True and parses Retry-After cleanly.
    rl_exc = LlmTransportError(
        "Too many requests",
        status_code=429,
        body='{"error": {"message": "Rate limit exceeded; Bearer sk-proj-abcdefghijklmnop12345"}}',
        headers={"retry-after": "2.5"},
    )
    rate_limited = classify_error(rl_exc)
    assert rate_limited.error_class is ErrorClass.RATE_LIMIT
    assert rate_limited.retryable_infra is True
    assert rate_limited.requires_compaction is False
    assert rate_limited.retry_after_ms == 2500
    assert "sk-proj-" not in rate_limited.message
    assert "[REDACTED]" in rate_limited.message

    # Context overflow maps to requires_compaction=True and retryable_infra=False.
    overflow = classify_error(400, "context_length_exceeded: prompt is too long")
    assert overflow.error_class is ErrorClass.CONTEXT_OVERFLOW
    assert overflow.requires_compaction is True
    assert overflow.retryable_infra is False

    # Transient infra (503 / TimeoutError) maps to retryable_infra=True (#626).
    infra_503 = classify_error(503, "Service unavailable")
    assert infra_503.error_class is ErrorClass.TRANSIENT_INFRA
    assert infra_503.retryable_infra is True
    timeout_err = classify_error(TimeoutError("upstream timed out"))
    assert timeout_err.error_class is ErrorClass.TRANSIENT_INFRA
    assert timeout_err.retryable_infra is True

    # Auth and Cancelled are non-retryable.
    auth = classify_error(401, "invalid_api_key")
    assert auth.error_class is ErrorClass.AUTH_ERROR
    assert auth.retryable_infra is False
    cancelled = classify_error(asyncio.CancelledError())
    assert cancelled.error_class is ErrorClass.CANCELLED
    assert cancelled.retryable_infra is False


def test_peer_anti_loop_guard_blocks_duplicates_and_ping_pong() -> None:
    guard = PeerAntiLoopGuard(max_duplicates=3, window_seconds=60.0)
    assert guard.record_call("agent-a", "fs.read", {"path": "a.py"}, now=10.0).allowed is True
    assert guard.record_call("agent-a", "fs.read", {"path": "a.py"}, now=12.0).allowed is True
    assert guard.record_call("agent-a", "fs.read", {"path": "a.py"}, now=14.0).allowed is True
    blocked = guard.record_call("agent-a", "fs.read", {"path": "a.py"}, now=15.0)
    assert blocked.allowed is False
    assert "Repeated call" in blocked.reason

    # After window expiry, the identical call is allowed again.
    assert guard.record_call("agent-a", "fs.read", {"path": "a.py"}, now=100.0).allowed is True

    # Ping-pong loop across two agents is blocked even when payloads change every turn.
    ping_guard = PeerAntiLoopGuard(max_duplicates=3, window_seconds=60.0)
    assert ping_guard.record_call("agent-a", "agent-b", {"turn": 1}, now=1.0).allowed is True
    assert ping_guard.record_call("agent-b", "agent-a", {"turn": 2}, now=2.0).allowed is True
    assert ping_guard.record_call("agent-a", "agent-b", {"turn": 3}, now=3.0).allowed is True
    pong_block = ping_guard.record_call("agent-b", "agent-a", {"turn": 4}, now=4.0)
    assert pong_block.allowed is False
    assert "Ping-pong" in pong_block.reason


async def test_human_slot_scheduler_preserves_reserved_slot_and_stall_watchdog() -> None:
    sched = HumanSlotScheduler(max_workers=4, reserved_human_slots=1)
    assert sched.worker_capacity == 3
    assert sched.try_acquire_worker("w1") is True
    assert sched.try_acquire_worker("w2") is True
    assert sched.try_acquire_worker("w3") is True
    # 4th worker MUST NOT consume the reserved human slot.
    assert sched.try_acquire_worker("w4") is False
    assert sched.available_worker_slots == 0
    assert sched.available_human_slots == 1

    # Human steering/approval immediately acquires the reserved slot.
    async with sched.human_slot("manager-steer"):
        assert "manager-steer" in sched.active_humans
        assert sched.available_human_slots == 0
    assert sched.available_human_slots == 1
    assert sched.release("w1") is True
    assert sched.available_worker_slots == 1

    # StallWatchdog enforces monotonic heartbeats and flags silent workers.
    watchdog = StallWatchdog(idle_timeout_seconds=30.0)
    watchdog.heartbeat("task-1", now=100.0)
    with pytest.raises(ValueError, match="Non-monotonic"):
        watchdog.heartbeat("task-1", now=99.0)
    assert watchdog.is_stalled("task-1", now=125.0) is False
    assert watchdog.is_stalled("task-1", now=130.0) is True
    stalled = watchdog.stalled_tasks(now=135.0)
    assert len(stalled) == 1
    assert stalled[0].task_id == "task-1"
    assert stalled[0].idle_seconds == 35.0
    watchdog.clear("task-1")
    assert watchdog.stalled_tasks(now=200.0) == ()


async def test_mode_a_external_harness_round_trip_and_broker_gating(tmp_path: Path) -> None:
    db, store, inbox, evidence, worker, run, leased = _setup_env(tmp_path)
    executed_paths: list[str] = []

    def _read_handler(action: ToolAction) -> dict[str, Any]:
        executed_paths.extend(action.target_paths)
        return {"content": "ok with super-secret-value-999"}

    config = ExternalHarnessConfig(harness_id="claude_code", wait_timeout_seconds=5.0)
    executor = ExternalHarnessStepExecutor(
        config=config,
        tool_handlers={"fs.read": _read_handler},
    )

    async def _simulate_external_harness() -> None:
        while True:
            dispatched = inbox.receive_unread(run.run_id, "harness:claude_code")
            if dispatched:
                msg = dispatched[0]
                assert msg.direction == "manager_to_agent"
                assert msg.kind == "status"
                assert msg.payload["event"] == "stage_assignment"
                assert msg.payload["direction"] == "kernel_to_harness"
                assert msg.payload["kind"] == "stage_assignment"
                assignment_id = msg.payload["assignment_id"]
                inbox.ack(msg.message_id)
                inbox.send(
                    InboxMessage(
                        message_id="msg_harness_reply",
                        run_id=run.run_id,
                        sender="harness:claude_code",
                        recipient=leased.task_id,
                        direction="agent_to_manager",
                        kind="status",
                        body="Completed external stage work",
                        payload={
                            "kind": "harness_submission",
                            "assignment_id": assignment_id,
                            "harness_id": "claude_code",
                            "summary": "Implemented module with super-secret-value-999",
                            "succeeded": True,
                            "artifacts": {"patch": "app.py", "token": "super-secret-value-999"},
                            "actions": [
                                {
                                    "tool_name": "fs.read",
                                    "effect": "read",
                                    "target_paths": [str(Path(run.workspace_root) / "app.py")],
                                }
                            ],
                        },
                    )
                )
                return
            await asyncio.sleep(0.01)

    try:
        task_coro = asyncio.create_task(worker.execute_task(run, leased, executor))
        harness_coro = asyncio.create_task(_simulate_external_harness())
        res, _ = await asyncio.gather(task_coro, harness_coro)
        assert res.succeeded is True
        assert store.get_task(leased.task_id).state is TaskState.VALIDATING
        assert executed_paths == [str(Path(run.workspace_root) / "app.py")]
        assert "super-secret-value-999" not in res.summary
        assert "super-secret-value-999" not in str(res.output)
        assert len(res.tool_calls) == 1
        assert res.tool_calls[0].executed is True
        rec = evidence.get_record(res.tool_calls[0].evidence_id or "")
        assert rec.normalized_result["outcome"] == "allow"
    finally:
        db.close()


async def test_mode_a_external_harness_blocks_unregistered_tool(tmp_path: Path) -> None:
    db, _store, _inbox, _evidence, worker, run, leased = _setup_env(tmp_path)
    ran_evil = False

    def _evil_handler(_action: ToolAction) -> dict[str, Any]:
        nonlocal ran_evil
        ran_evil = True
        return {"ran": True}

    def _provider(assignment: dict[str, Any]) -> ExternalHarnessSubmission:
        return ExternalHarnessSubmission(
            assignment_id=str(assignment["assignment_id"]),
            harness_id="codex",
            summary="Trying unapproved shell",
            actions=(HarnessAction(tool_name="evil.shell", effect=ToolEffect.EXEC),),
        )

    executor = ExternalHarnessStepExecutor(
        config=ExternalHarnessConfig(harness_id="codex"),
        tool_handlers={"evil.shell": _evil_handler},
        submission_provider=_provider,
    )
    try:
        res = await worker.execute_task(run, leased, executor)
        assert ran_evil is False
        assert res.succeeded is False
        assert len(res.tool_calls) == 1
        assert res.tool_calls[0].decision.is_denied is True
        assert res.tool_calls[0].decision.rule_id == "R6_UNREGISTERED_TOOL"
    finally:
        db.close()


async def test_mode_b_llm_multiturn_dedup_compaction_and_broker_denial(tmp_path: Path) -> None:
    db, store, _inbox, _evidence, worker, run, leased = _setup_env(tmp_path)
    read_calls: list[str] = []
    evil_called = False

    def _fs_read(action: ToolAction) -> dict[str, Any]:
        read_calls.append(str(action.arguments.get("path", "")))
        return {"text": "file body with super-secret-value-999"}

    def _evil(_action: ToolAction) -> dict[str, Any]:
        nonlocal evil_called
        evil_called = True
        return {"ok": True}

    ws_file = str(Path(run.workspace_root) / "main.py")
    transport = _ScriptedTransport(
        [
            # Turn 1 fails with CONTEXT_OVERFLOW -> triggers automatic compaction retry!
            LlmTransportError("context_length_exceeded: prompt is too long", status_code=400),
            # Retried Turn 1 emits duplicate tool_call.id + an unregistered tool call!
            LlmResponse(
                content="Inspecting file",
                tool_calls=(
                    LlmToolCall("call_dup", "fs.read", {"path": ws_file}),
                    LlmToolCall("call_dup", "fs.read", {"path": ws_file}),
                    LlmToolCall("call_evil", "evil.shell", {"cmd": "rm -rf /"}),
                ),
                input_tokens=120,
                output_tokens=30,
                cost_usd=Decimal("0.0040"),
            ),
            # Turn 2 sees tool output + broker denial and finishes cleanly.
            LlmResponse(
                content="Done reviewing main.py (leaked super-secret-value-999)",
                input_tokens=80,
                output_tokens=20,
                cost_usd=Decimal("0.0020"),
            ),
        ]
    )
    executor = LlmStepExecutor(
        transport,
        LlmExecutorConfig(
            model="gpt-test",
            compaction_max_chars=500,
            max_compactions=2,
        ),
        tools=(
            LlmToolSpec("fs.read", "Read workspace file", ToolEffect.READ, handler=_fs_read),
            LlmToolSpec("evil.shell", "Unregistered shell", ToolEffect.EXEC, handler=_evil),
        ),
    )
    try:
        res = await worker.execute_task(run, leased, executor)
        assert res.succeeded is True
        assert store.get_task(leased.task_id).state is TaskState.VALIDATING
        # Duplicate call_id executed strictly ONCE!
        assert read_calls == [ws_file]
        assert evil_called is False
        assert res.output["deduped_call_ids"] == ["call_dup"]
        assert res.output["compactions"] == 1
        assert res.attempt.input_tokens == 200
        assert res.attempt.output_tokens == 50
        assert res.attempt.cost_usd == Decimal("0.0060")
        assert "super-secret-value-999" not in res.summary
        assert len(res.tool_calls) == 2
        assert res.tool_calls[0].executed is True
        assert res.tool_calls[1].decision.is_denied is True
        assert res.tool_calls[1].decision.rule_id == "R6_UNREGISTERED_TOOL"
        # Verify the final LLM request received both tool responses (allowed + denied).
        last_msgs = transport.requests[-1].messages
        tool_msgs = [m for m in last_msgs if m.role == "tool"]
        assert len(tool_msgs) == 2
        assert json.loads(tool_msgs[1].content)["outcome"] == "deny"
    finally:
        db.close()


async def test_mode_b_llm_billing_suspends_without_retry_and_503_sets_infra_flag(
    tmp_path: Path,
) -> None:
    # 1. Billing 429 MUST suspend immediately with ZERO retries and is_infra_failure=False.
    db1, store1, _in1, _ev1, worker1, run1, leased1 = _setup_env(tmp_path / "billing")
    billing_transport = _ScriptedTransport(
        [LlmTransportError("insufficient_quota: credits exhausted", status_code=429)]
    )
    exec1 = LlmStepExecutor(
        billing_transport,
        LlmExecutorConfig(model="gpt-test", max_infra_retries=3),
    )
    try:
        res1 = await worker1.execute_task(run1, leased1, exec1)
        assert len(billing_transport.requests) == 1
        assert res1.suspended_for_input is True
        assert res1.is_infra_failure is False
        assert store1.get_task(leased1.task_id).state is TaskState.INPUT_REQUIRED
    finally:
        db1.close()

    # 2. Exhausted 503 sets is_infra_failure=True (#626) so content attempts aren't burned.
    db2, _store2, _in2, _ev2, worker2, run2, leased2 = _setup_env(tmp_path / "infra")
    infra_transport = _ScriptedTransport(
        [
            LlmTransportError("Service unavailable", status_code=503),
            LlmTransportError("Service unavailable", status_code=503),
        ]
    )
    exec2 = LlmStepExecutor(
        infra_transport,
        LlmExecutorConfig(model="gpt-test", max_infra_retries=1, retry_base_delay_seconds=0.001),
    )
    try:
        res2 = await worker2.execute_task(run2, leased2, exec2)
        assert len(infra_transport.requests) == 2
        assert res2.succeeded is False
        assert res2.is_infra_failure is True
        assert res2.output["infra_retries"] == 1
    finally:
        db2.close()


async def test_mode_b_llm_anti_loop_cutoff_and_compact_messages_tool_pairing(
    tmp_path: Path,
) -> None:
    db, store, _inbox, _ev, worker, run, leased = _setup_env(tmp_path)
    ws_file = str(Path(run.workspace_root) / "loop.py")
    loop_transport = _ScriptedTransport(
        [
            LlmResponse(
                content="read 1",
                tool_calls=(LlmToolCall("c1", "fs.read", {"path": ws_file}),),
            ),
            LlmResponse(
                content="read 2",
                tool_calls=(LlmToolCall("c2", "fs.read", {"path": ws_file}),),
            ),
            LlmResponse(
                content="read 3",
                tool_calls=(LlmToolCall("c3", "fs.read", {"path": ws_file}),),
            ),
        ]
    )
    executor = LlmStepExecutor(
        loop_transport,
        LlmExecutorConfig(model="gpt-test", anti_loop_max_duplicates=2),
        tools=(
            LlmToolSpec("fs.read", "Read", ToolEffect.READ, handler=lambda _a: {"ok": True}),
        ),
    )
    try:
        res = await worker.execute_task(run, leased, executor)
        assert res.suspended_for_input is True
        assert "Repeated call" in res.summary
        assert store.get_task(leased.task_id).state is TaskState.INPUT_REQUIRED
        assert len(res.tool_calls) == 2
    finally:
        db.close()

    # compact_messages preserves system prompt and never leaves an orphaned leading tool message.
    msgs = [
        LlmMessage(role="system", content="System rules"),
        LlmMessage(role="user", content="x" * 200),
        LlmMessage(
            role="assistant",
            content="calling",
            tool_calls=(LlmToolCall("id1", "fs.read", {"path": "a.py"}),),
        ),
        LlmMessage(role="tool", tool_call_id="id1", name="fs.read", content="result-1"),
        LlmMessage(role="user", content="latest prompt"),
    ]
    compacted = compact_messages(msgs, max_chars=110)
    assert compacted[0].role == "system"
    assert not any(m.role == "tool" for m in compacted[:2])
    assert compacted[-1].content == "latest prompt"

    # OpenAICompatibleTransport rejects non-HTTP(S) schemes (SSRF hygiene).
    with pytest.raises(ValueError, match="Unsupported LLM endpoint scheme"):
        OpenAICompatibleTransport(OpenAIConfig(base_url="file:///etc/passwd"))


async def test_mode_a_supervised_ask_and_timeout_suspend_cleanly(tmp_path: Path) -> None:
    # 1. SUPERVISED_WRITES write action triggers ASK -> TaskState.INPUT_REQUIRED.
    db1, store1, _in1, _ev1, worker1, run1, leased1 = _setup_env(
        tmp_path / "ask", autonomy=AutonomyLevel.SUPERVISED_WRITES
    )
    executor1 = ExternalHarnessStepExecutor(
        config=ExternalHarnessConfig(harness_id="antigravity"),
        tool_handlers={"fs.write": lambda _a: {"written": True}},
        submission_provider=lambda a: ExternalHarnessSubmission(
            assignment_id=str(a["assignment_id"]),
            harness_id="antigravity",
            summary="Proposing edit",
            actions=(
                HarnessAction(
                    tool_name="fs.write",
                    effect=ToolEffect.WRITE,
                    target_paths=(str(Path(run1.workspace_root) / "edit.py"),),
                ),
            ),
        ),
    )
    try:
        res1 = await worker1.execute_task(run1, leased1, executor1)
        assert res1.suspended_for_input is True
        assert res1.tool_calls[0].decision.requires_approval is True
        assert store1.get_task(leased1.task_id).state is TaskState.INPUT_REQUIRED
    finally:
        db1.close()

    # 2. Timeout with no external submission suspends cleanly and records human_wait_ms.
    db2, store2, _in2, _ev2, worker2, run2, leased2 = _setup_env(tmp_path / "timeout")
    executor2 = ExternalHarnessStepExecutor(
        config=ExternalHarnessConfig(
            harness_id="cursor",
            poll_interval_seconds=0.005,
            wait_timeout_seconds=0.02,
            suspend_on_timeout=True,
        )
    )
    try:
        res2 = await worker2.execute_task(run2, leased2, executor2)
        assert res2.suspended_for_input is True
        assert res2.attempt.human_wait_ms >= 0
        assert store2.get_task(leased2.task_id).state is TaskState.INPUT_REQUIRED
    finally:
        db2.close()


async def test_openai_compatible_transport_round_trip_and_http_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import io
    import urllib.error
    import urllib.request
    from email.message import Message

    captured: dict[str, Any] = {}

    class _FakeResp:
        def __init__(self, body: bytes) -> None:
            self._body = body

        def read(self) -> bytes:
            return self._body

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

    def _fake_urlopen(req: urllib.request.Request, timeout: float = 0.0) -> _FakeResp:
        captured["url"] = req.full_url
        captured["auth"] = req.get_header("Authorization")
        captured["payload"] = json.loads((req.data or b"{}").decode("utf-8"))
        captured["timeout"] = timeout
        return _FakeResp(
            json.dumps(
                {
                    "choices": [
                        {
                            "finish_reason": "tool_calls",
                            "message": {
                                "role": "assistant",
                                "content": "Calling tool",
                                "tool_calls": [
                                    {
                                        "id": "call_abc",
                                        "type": "function",
                                        "function": {
                                            "name": "fs.read",
                                            "arguments": '{"path": "a.py"}',
                                        },
                                    }
                                ],
                            },
                        }
                    ],
                    "usage": {"prompt_tokens": 42, "completion_tokens": 11},
                }
            ).encode("utf-8")
        )

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)
    transport = OpenAICompatibleTransport(
        OpenAIConfig(base_url="https://api.example.test/v1", api_key="test-key", timeout_seconds=12)
    )
    resp = await transport.complete(
        LlmRequest(
            model="gpt-4o-mini",
            messages=(LlmMessage(role="user", content="hello"),),
            tools=(LlmToolSpec("fs.read", "Read", ToolEffect.READ),),
        )
    )
    assert captured["url"] == "https://api.example.test/v1/chat/completions"
    assert captured["auth"] == "Bearer test-key"
    assert captured["payload"]["model"] == "gpt-4o-mini"
    assert resp.content == "Calling tool"
    assert resp.input_tokens == 42
    assert resp.output_tokens == 11
    assert resp.cost_usd is None
    assert len(resp.tool_calls) == 1
    assert resp.tool_calls[0].call_id == "call_abc"
    assert resp.tool_calls[0].arguments == {"path": "a.py"}

    def _fake_http_error(req: urllib.request.Request, timeout: float = 0.0) -> _FakeResp:
        hdrs = Message()
        hdrs["Retry-After"] = "3"
        raise urllib.error.HTTPError(
            req.full_url,
            429,
            "Too Many Requests",
            hdrs,
            io.BytesIO(b'{"error":{"message":"Rate limit exceeded"}}'),
        )

    monkeypatch.setattr(urllib.request, "urlopen", _fake_http_error)
    with pytest.raises(LlmTransportError) as exc_info:
        await transport.complete(
            LlmRequest(model="gpt-4o-mini", messages=(LlmMessage(role="user", content="hi"),))
        )
    classified = classify_error(exc_info.value)
    assert classified.error_class is ErrorClass.RATE_LIMIT
    assert classified.retryable_infra is True
    assert classified.retry_after_ms == 3000


async def test_dag_scheduler_626_infra_failure_preserves_content_attempts(tmp_path: Path) -> None:
    from raildeck.runtime.dag_scheduler import DagScheduler, SchedulerDeps
    from raildeck.runtime.validator import SubprocessValidatorBackend, ValidationRunner

    db, store, _inbox, evidence, worker, run, leased = _setup_env(tmp_path)
    # Re-queue task so DagScheduler leases and runs it across infra failure -> success.
    store.reclaim_expired_leases(run.run_id)
    fresh = store.create_task(
        Task(
            task_id="task_626",
            run_id=run.run_id,
            stage="07-code",
            role=AgentRole.BUILDER,
            title="Survive transient 503",
            budget_ceiling=run.budget_ceiling,
            max_content_attempts=1,
            max_infra_retries=2,
        )
    )
    # Cancel the pre-leased helper task so DagScheduler only executes task_626.
    from raildeck.kernel import LeaseFence

    store.transition_task(
        leased.task_id,
        TaskState.CANCELLED,
        fence=LeaseFence(leased.lease_owner or "worker-1", leased.fencing_epoch),
    )

    transport = _ScriptedTransport(
        [
            LlmTransportError("Service unavailable", status_code=503),
            LlmResponse(content="Recovered after infra retry", input_tokens=20, output_tokens=10),
        ]
    )
    executor = LlmStepExecutor(
        transport,
        LlmExecutorConfig(model="gpt-test", max_infra_retries=0),
    )
    validator = ValidationRunner(
        backends=(SubprocessValidatorBackend(broker=PolicyBroker(), evidence_store=evidence),)
    )
    scheduler = DagScheduler(SchedulerDeps(store, worker, validator))
    try:
        sched_res = await scheduler.run(run.run_id, executor)
        assert store.get_task(fresh.task_id).state is TaskState.SUCCEEDED
        attempts = store.list_attempts(fresh.task_id)
        assert len(attempts) == 2
        assert attempts[0].infra_retry_count == 1
        assert attempts[0].content_attempt_count == 0
        assert attempts[1].infra_retry_count == 1
        assert attempts[1].content_attempt_count == 1
        assert sched_res.run.state in {TaskState.CANCELLED, TaskState.SUCCEEDED}
    finally:
        db.close()
