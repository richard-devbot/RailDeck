"""JSON-RPC 2.0 A2A dispatcher backed by TaskStore, PolicyBroker (Law 4), & Federation."""

from __future__ import annotations

import inspect
import secrets
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError

from raildeck import __version__
from raildeck.contracts import (
    AgentRole,
    Attempt,
    AutonomyLevel,
    BudgetCeiling,
    Decision,
    EnforcementTier,
    PolicyContext,
    Run,
    Task,
    TaskState,
    ToolAction,
    ToolEffect,
    ValidationVerdict,
    canonical_sha256,
)
from raildeck.governance import PolicyBroker
from raildeck.kernel import (
    InvalidTransitionError,
    RunNotFoundError,
    TaskNotFoundError,
    TaskStore,
    ValidationOutcomeInput,
)
from raildeck.kernel.ed25519 import Ed25519KeyPair
from raildeck.runtime.federation import (
    A2A_DELEGATE_TOOL,
    FederatedTaskRequest,
    FederatedTaskResult,
    FederationCoordinator,
    FederationPeerNotFoundError,
    FederationPolicyError,
    propagate_enforcement_tier,
)
from raildeck.surfaces.a2a.card import AgentCardOptions, build_agent_card

LocalA2AExecutor = Callable[
    [FederatedTaskRequest, Task],
    Awaitable[FederatedTaskResult] | FederatedTaskResult,
]

_ERR_INVALID_REQUEST = -32600
_ERR_METHOD_NOT_FOUND = -32601
_ERR_INVALID_PARAMS = -32602
_ERR_INTERNAL = -32603
_ERR_POLICY_DENIED = -32001
_ERR_TASK_NOT_FOUND = -32004
_ERR_STATE_CONFLICT = -32009


@dataclass(frozen=True)
class A2ADispatcherConfig:
    """Configuration for an A2A JSON-RPC 2.0 Raildeck node."""

    repo_id: str
    url: str
    signing_key: Ed25519KeyPair
    workspace_root: str = "."
    enforcement_tier: EnforcementTier = EnforcementTier.TIER_1_KERNEL
    autonomy_level: AutonomyLevel = AutonomyLevel.AUTO_PILOT
    node_ceiling: BudgetCeiling | None = None
    registered_tools: frozenset[str] = frozenset({A2A_DELEGATE_TOOL})
    agent_name: str = ""
    description: str = "Raildeck governed autonomous SDLC agent node"
    version: str = __version__


def _rpc_ok(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _rpc_err(
    req_id: Any, code: int, message: str, data: dict[str, Any] | None = None
) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _parse_ceiling(raw: Any, default: BudgetCeiling) -> BudgetCeiling:
    if raw is None:
        return default
    if isinstance(raw, BudgetCeiling):
        return raw
    if isinstance(raw, Mapping):
        return BudgetCeiling.model_validate(dict(raw))
    raise ValueError("Budget ceiling must be a JSON object")


def _parse_send_request(
    params: Mapping[str, Any], default_repo_id: str
) -> tuple[FederatedTaskRequest, str | None, str]:
    source_repo = str(params.get("source_repo") or "").strip()
    title = str(params.get("task_title") or params.get("title") or "").strip()
    if not source_repo or not title:
        raise ValueError("tasks/send requires non-empty 'source_repo' and 'task_title'")
    delegation_id = str(
        params.get("delegation_id") or params.get("task_id") or params.get("id")
        or f"a2a_{secrets.token_hex(8)}"
    ).strip()
    target_repo = str(params.get("target_repo") or default_repo_id).strip()
    raw_payload = params.get("payload")
    payload = dict(raw_payload) if isinstance(raw_payload, Mapping) else {}
    digest = str(params.get("contract_digest") or canonical_sha256(payload)).strip()
    parent_ceiling = _parse_ceiling(params.get("parent_ceiling"), BudgetCeiling())
    raw_req_ceil = params.get("requested_ceiling", params.get("budget_ceiling"))
    requested_ceiling = (
        None if raw_req_ceil is None else _parse_ceiling(raw_req_ceil, parent_ceiling)
    )
    effect = ToolEffect(str(params.get("effect") or ToolEffect.READ.value))
    tool_name = str(params.get("tool_name") or A2A_DELEGATE_TOOL).strip()
    raw_tier = str(params.get("enforcement_tier") or EnforcementTier.TIER_1_KERNEL.value)
    req = FederatedTaskRequest(
        delegation_id=delegation_id,
        source_repo=source_repo,
        target_repo=target_repo,
        task_title=title,
        contract_digest=digest,
        parent_ceiling=parent_ceiling,
        payload=payload,
        requested_ceiling=requested_ceiling,
        effect=effect,
        tool_name=tool_name,
        enforcement_tier=EnforcementTier(raw_tier),
    )
    raw_run = params.get("run_id")
    run_id = None if raw_run is None or not str(raw_run).strip() else str(raw_run).strip()
    stage = str(params.get("stage") or "federated").strip() or "federated"
    return req, run_id, stage


def _decision_data(decision: Decision) -> dict[str, Any]:
    return {
        "rule_id": decision.rule_id,
        "outcome": decision.outcome.value,
        "reason": decision.reason,
        "blast_radius": decision.blast_radius.value,
        "enforcement_tier": decision.enforcement_tier.value,
    }


def _extract_task_id(params: Mapping[str, Any]) -> str:
    raw = params.get("task_id") or params.get("delegation_id") or params.get("id") or ""
    return str(raw).strip()


class A2ARpcDispatcher:
    """JSON-RPC 2.0 A2A server enforcing Law 4 PolicyBroker on every `tasks/send`."""

    def __init__(
        self,
        task_store: TaskStore,
        config: A2ADispatcherConfig,
        *,
        broker: PolicyBroker | None = None,
        coordinator: FederationCoordinator | None = None,
    ) -> None:
        self._tasks = task_store
        self._config = config
        self._broker = PolicyBroker() if broker is None else broker
        self._coordinator = coordinator
        self._executor: LocalA2AExecutor | None = None
        self._results: dict[str, FederatedTaskResult] = {}
        self._tiers: dict[str, EnforcementTier] = {}

    @property
    def config(self) -> A2ADispatcherConfig:
        return self._config

    @property
    def coordinator(self) -> FederationCoordinator | None:
        return self._coordinator

    def set_executor(self, executor: LocalA2AExecutor | None) -> None:
        """Attach an optional local task executor for immediate `tasks/send` execution."""
        self._executor = executor

    def agent_card(self, *, url: str | None = None) -> dict[str, Any]:
        """Build this node's standard A2A `/.well-known/agent.json` Agent Card."""
        name = self._config.agent_name or f"raildeck-{self._config.repo_id}"
        opts = AgentCardOptions(
            description=self._config.description,
            version=self._config.version,
            repo_id=self._config.repo_id,
            enforcement_tier=self._config.enforcement_tier,
        )
        return build_agent_card(
            name=name,
            url=self._config.url if url is None else url,
            public_key_hex=self._config.signing_key.public_key_hex,
            options=opts,
        )

    def _authorize_send(
        self, req: FederatedTaskRequest, run_id: str, stage: str
    ) -> tuple[Decision, EnforcementTier]:
        tier = propagate_enforcement_tier(req.enforcement_tier, self._config.enforcement_tier)
        action = ToolAction(
            tool_name=req.tool_name,
            effect=req.effect,
            arguments={
                "delegation_id": req.delegation_id,
                "source_repo": req.source_repo,
                "target_repo": req.target_repo,
                "contract_digest": req.contract_digest,
            },
            call_id=req.delegation_id,
        )
        ctx = PolicyContext(
            run_id=run_id,
            task_id=req.delegation_id,
            stage=stage,
            actor_id=f"a2a:{req.source_repo}",
            role=AgentRole.ORCHESTRATOR,
            autonomy_level=self._config.autonomy_level,
            enforcement_tier=tier,
            budget_ceiling=req.effective_ceiling(),
            parent_ceiling=req.parent_ceiling,
            workspace_root=self._config.workspace_root,
            registered_tools=self._config.registered_tools,
        )
        decision = self._broker.decide(action, ctx)
        if not decision.is_allowed:
            return decision, tier
        if self._config.node_ceiling is not None:
            node_dec = self._broker.decide(
                action, ctx.model_copy(update={"parent_ceiling": self._config.node_ceiling})
            )
            if not node_dec.is_allowed:
                return node_dec, tier
        return decision, tier

    def _ensure_run_and_task(self, req: FederatedTaskRequest, run_id: str, stage: str) -> Task:
        try:
            self._tasks.get_run(run_id)
        except RunNotFoundError:
            self._tasks.create_run(Run(
                run_id=run_id, workspace_root=self._config.workspace_root,
                spec_digest=req.contract_digest, stage=stage,
                autonomy_level=self._config.autonomy_level, state=TaskState.RUNNING,
                budget_ceiling=req.effective_ceiling(),
            ))
        return self._tasks.create_task(Task(
            task_id=req.delegation_id, run_id=run_id, stage=stage, role=AgentRole.BUILDER,
            title=req.task_title, state=TaskState.QUEUED, budget_ceiling=req.effective_ceiling(),
        ))

    async def _run_local_executor(
        self, req: FederatedTaskRequest, task: Task, tier: EnforcementTier
    ) -> FederatedTaskResult:
        assert self._executor is not None
        owner = f"a2a:{self._config.repo_id}"
        leased = self._tasks.lease_task(task.task_id, owner)
        self._tasks.transition_task(leased.task_id, TaskState.RUNNING)
        raw_res = self._executor(req, leased)
        result = await raw_res if inspect.isawaitable(raw_res) else raw_res
        attempt = Attempt(
            attempt_id=f"att_{secrets.token_hex(6)}", task_id=leased.task_id,
            run_id=leased.run_id, fencing_epoch=leased.fencing_epoch, verdict=result.verdict,
        )
        committed = self._tasks.finish_validation_and_schedule_retry(
            ValidationOutcomeInput(attempt=attempt, lease_owner=owner, actor=owner)
        )
        final_tier = propagate_enforcement_tier(tier, result.enforcement_tier)
        return result.model_copy(
            update={"status": committed.task.state, "enforcement_tier": final_tier}
        )

    async def _forward_to_peer(self, req_id: Any, req: FederatedTaskRequest) -> dict[str, Any]:
        assert self._coordinator is not None
        try:
            fed_res = await self._coordinator.dispatch(req)
        except FederationPolicyError as exc:
            return _rpc_err(req_id, _ERR_POLICY_DENIED, str(exc), _decision_data(exc.decision))
        except FederationPeerNotFoundError as exc:
            return _rpc_err(req_id, _ERR_TASK_NOT_FOUND, str(exc))
        self._results[req.delegation_id] = fed_res
        self._tiers[req.delegation_id] = fed_res.enforcement_tier
        return _rpc_ok(req_id, fed_res.model_dump(mode="json"))

    async def _handle_tasks_send(self, req_id: Any, params: Mapping[str, Any]) -> dict[str, Any]:
        try:
            fed_req, opt_run_id, stage = _parse_send_request(params, self._config.repo_id)
        except (ValueError, ValidationError) as exc:
            return _rpc_err(req_id, _ERR_INVALID_PARAMS, str(exc))
        run_id = opt_run_id or f"run_a2a_{fed_req.delegation_id}"
        decision, tier = self._authorize_send(fed_req, run_id, stage)
        if not decision.is_allowed:
            return _rpc_err(req_id, _ERR_POLICY_DENIED, decision.reason, _decision_data(decision))
        scoped_req = fed_req.model_copy(update={"enforcement_tier": tier})
        if scoped_req.target_repo != self._config.repo_id:
            if self._coordinator is None:
                return _rpc_err(
                    req_id,
                    _ERR_TASK_NOT_FOUND,
                    f"Unknown federation target repo: '{scoped_req.target_repo}'",
                )
            return await self._forward_to_peer(req_id, scoped_req)
        task = self._ensure_run_and_task(scoped_req, run_id, stage)
        self._tiers[task.task_id] = tier
        if self._executor is not None:
            executed = await self._run_local_executor(scoped_req, task, tier)
            self._results[task.task_id] = executed
            self._tiers[task.task_id] = executed.enforcement_tier
            return _rpc_ok(req_id, executed.model_dump(mode="json"))
        return _rpc_ok(req_id, {
            "delegation_id": task.task_id, "task_id": task.task_id, "run_id": task.run_id,
            "target_repo": self._config.repo_id, "status": task.state.value,
            "verdict": ValidationVerdict.UNAVAILABLE.value,
            "enforcement_tier": tier.value, "decision": _decision_data(decision),
        })

    def _handle_tasks_get(self, req_id: Any, params: Mapping[str, Any]) -> dict[str, Any]:
        task_id = _extract_task_id(params)
        if not task_id:
            return _rpc_err(req_id, _ERR_INVALID_PARAMS, "tasks/get requires 'task_id'")
        fed_res = self._results.get(task_id)
        try:
            task = self._tasks.get_task(task_id)
        except TaskNotFoundError:
            if fed_res is not None:
                return _rpc_ok(req_id, fed_res.model_dump(mode="json"))
            return _rpc_err(req_id, _ERR_TASK_NOT_FOUND, f"Task not found: {task_id}")
        body: dict[str, Any] = {
            "task_id": task.task_id, "run_id": task.run_id, "title": task.title,
            "stage": task.stage, "status": task.state.value,
            "enforcement_tier": self._tiers.get(task_id, self._config.enforcement_tier).value,
            "attempts": [a.model_dump(mode="json") for a in self._tasks.list_attempts(task_id)],
        }
        if fed_res is not None:
            body["federated_result"] = fed_res.model_dump(mode="json")
        return _rpc_ok(req_id, body)

    def _handle_tasks_cancel(self, req_id: Any, params: Mapping[str, Any]) -> dict[str, Any]:
        task_id = _extract_task_id(params)
        if not task_id:
            return _rpc_err(req_id, _ERR_INVALID_PARAMS, "tasks/cancel requires 'task_id'")
        try:
            updated = self._tasks.transition_task(task_id, TaskState.CANCELLED)
        except TaskNotFoundError:
            return _rpc_err(req_id, _ERR_TASK_NOT_FOUND, f"Task not found: {task_id}")
        except InvalidTransitionError as exc:
            return _rpc_err(req_id, _ERR_STATE_CONFLICT, str(exc))
        tier = self._tiers.get(task_id, self._config.enforcement_tier)
        return _rpc_ok(req_id, {
            "task_id": updated.task_id, "run_id": updated.run_id,
            "status": updated.state.value, "enforcement_tier": tier.value,
        })

    async def handle_request(self, message: Mapping[str, Any]) -> dict[str, Any]:
        """Dispatch one JSON-RPC 2.0 A2A request (`tasks/send|get|cancel`, `agent/card`)."""
        req_id = message.get("id") if isinstance(message, Mapping) else None
        if not isinstance(message, Mapping) or message.get("jsonrpc") != "2.0":
            return _rpc_err(req_id, _ERR_INVALID_REQUEST, "Invalid JSON-RPC 2.0 envelope")
        method = message.get("method")
        if not isinstance(method, str) or not method:
            return _rpc_err(req_id, _ERR_INVALID_REQUEST, "Missing JSON-RPC 'method'")
        raw_params = message.get("params", {})
        if not isinstance(raw_params, Mapping):
            return _rpc_err(req_id, _ERR_INVALID_PARAMS, "'params' must be a JSON object")
        try:
            if method == "agent/card":
                return _rpc_ok(req_id, self.agent_card())
            if method == "tasks/send":
                return await self._handle_tasks_send(req_id, raw_params)
            if method == "tasks/get":
                return self._handle_tasks_get(req_id, raw_params)
            if method == "tasks/cancel":
                return self._handle_tasks_cancel(req_id, raw_params)
            return _rpc_err(req_id, _ERR_METHOD_NOT_FOUND, f"Unknown A2A method: {method}")
        except Exception as exc:  # noqa: BLE001
            return _rpc_err(req_id, _ERR_INTERNAL, f"Fail-closed A2A error: {type(exc).__name__}")
