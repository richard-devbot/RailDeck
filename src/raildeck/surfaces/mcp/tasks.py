"""Lightweight durable MCP Tasks manager (io.modelcontextprotocol/tasks -> TaskStore)."""

from __future__ import annotations

import secrets
from typing import Any

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    Run,
    Task,
    TaskState,
    sha256_hex,
)
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.tasks import (
    InvalidTransitionError,
    RunNotFoundError,
    TaskStore,
)
from raildeck.surfaces.mcp._authz import (
    assert_task_accessible,
    check_builder_task_cancel,
    check_builder_task_create,
    redact_task_dict_for_role,
)

_STATE_TO_MCP_STATUS: dict[TaskState, str] = {
    TaskState.QUEUED: "working",
    TaskState.LEASED: "working",
    TaskState.RUNNING: "working",
    TaskState.VALIDATING: "working",
    TaskState.INPUT_REQUIRED: "inputRequired",
    TaskState.SUCCEEDED: "completed",
    TaskState.FAILED: "failed",
    TaskState.CANCELLED: "cancelled",
}

_STATE_PROGRESS: dict[TaskState, float] = {
    TaskState.QUEUED: 0.0,
    TaskState.LEASED: 0.2,
    TaskState.RUNNING: 0.5,
    TaskState.VALIDATING: 0.8,
    TaskState.INPUT_REQUIRED: 0.6,
    TaskState.SUCCEEDED: 1.0,
    TaskState.FAILED: 1.0,
    TaskState.CANCELLED: 1.0,
}

_TERMINAL_STATES = frozenset({TaskState.SUCCEEDED, TaskState.FAILED, TaskState.CANCELLED})


def map_task_state_to_mcp(state: TaskState) -> str:
    """Map kernel TaskState to io.modelcontextprotocol/tasks status string."""
    return _STATE_TO_MCP_STATUS[state]


def serialize_mcp_task(task: Task, *, status_message: str | None = None) -> dict[str, Any]:
    """Render a durable kernel Task as an io.modelcontextprotocol/tasks handle."""
    mcp_status = map_task_state_to_mcp(task.state)
    message = status_message or f"Task {task.task_id} is {task.state.value} (stage={task.stage})."
    return {
        "taskId": task.task_id,
        "runId": task.run_id,
        "stage": task.stage,
        "role": task.role.value,
        "title": task.title,
        "status": mcp_status,
        "kernelState": task.state.value,
        "progress": _STATE_PROGRESS[task.state],
        "statusMessage": message,
        "revision": task.revision,
        "createdAt": task.created_at.isoformat(),
        "lastUpdatedAt": task.updated_at.isoformat(),
    }


class McpTaskManager:
    """Durable MCP Tasks lifecycle manager backed directly by SQLite TaskStore."""

    def __init__(
        self,
        db: KernelDatabase,
        task_store: TaskStore,
        workspace_root: str,
        *,
        default_autonomy: AutonomyLevel | str = AutonomyLevel.AUTO_PILOT,
    ) -> None:
        self._db = db
        self._tasks = task_store
        self._workspace_root = workspace_root
        self._default_autonomy = (
            default_autonomy
            if isinstance(default_autonomy, AutonomyLevel)
            else AutonomyLevel(str(default_autonomy).strip().lower())
        )

    def _ensure_run(self, run_id: str, stage: str) -> Run:
        try:
            return self._tasks.get_run(run_id)
        except RunNotFoundError:
            run = Run(
                run_id=run_id,
                workspace_root=self._workspace_root,
                spec_digest=sha256_hex(f"{run_id}:{self._workspace_root}".encode()),
                stage=stage,
                autonomy_level=self._default_autonomy,
            )
            return self._tasks.create_run(run)

    def create_task(
        self,
        params: dict[str, Any],
        *,
        session_role: str = "builder",
    ) -> dict[str, Any]:
        """Handle tasks/create by creating a role-checked durable TaskStore task."""
        run_id = str(params.get("runId") or params.get("run_id") or f"run_{secrets.token_hex(6)}")
        stage = str(params.get("stage") or "build")
        title = str(params.get("title") or "MCP durable task")
        role_raw = str(params.get("role") or AgentRole.BUILDER.value)
        role = AgentRole(role_raw)
        check_builder_task_create(session_role, role.value)
        task_id = str(
            params.get("taskId") or params.get("task_id") or f"tsk_{secrets.token_hex(8)}"
        )
        raw_deps = params.get("dependsOn") or params.get("depends_on") or []
        depends_on = tuple(str(dep) for dep in raw_deps) if isinstance(raw_deps, list) else ()

        self._ensure_run(run_id, stage)
        created = self._tasks.create_task(
            Task(
                task_id=task_id,
                run_id=run_id,
                stage=stage,
                role=role,
                title=title,
                depends_on=depends_on,
            )
        )
        return serialize_mcp_task(created)

    def get_task(self, task_id: str, *, session_role: str = "builder") -> dict[str, Any]:
        """Handle tasks/get enforcing role isolation on validator/adjudicator/redteam tasks."""
        task = self._tasks.get_task(task_id)
        assert_task_accessible(session_role, task.role.value)
        return serialize_mcp_task(task)

    def list_tasks(
        self,
        run_id: str | None = None,
        *,
        state: str | None = None,
        session_role: str = "builder",
    ) -> dict[str, Any]:
        """Handle tasks/list redacting restricted role titles for non-privileged callers."""
        parsed_state = TaskState(state) if state else None
        if run_id is not None:
            tasks = self._tasks.list_tasks(run_id, state=parsed_state)
        else:
            if parsed_state is None:
                rows = self._db.query_all(
                    "SELECT task_id FROM tasks ORDER BY created_at ASC, task_id ASC"
                )
            else:
                rows = self._db.query_all(
                    "SELECT task_id FROM tasks WHERE state = ? "
                    "ORDER BY created_at ASC, task_id ASC",
                    (parsed_state.value,),
                )
            tasks = [self._tasks.get_task(str(row["task_id"])) for row in rows]
        return {
            "tasks": [
                redact_task_dict_for_role(session_role, serialize_mcp_task(task))
                for task in tasks
            ]
        }

    def cancel_task(
        self,
        task_id: str,
        *,
        reason: str = "cancelled via MCP",
        session_role: str = "builder",
    ) -> dict[str, Any]:
        """Handle tasks/cancel with builder cross-role protection."""
        task = self._tasks.get_task(task_id)
        check_builder_task_cancel(session_role, task.role.value)
        if task.state is TaskState.CANCELLED:
            return serialize_mcp_task(task, status_message=reason)
        if task.state in _TERMINAL_STATES:
            raise InvalidTransitionError(
                f"Cannot cancel terminal task {task_id} in state {task.state.value}"
            )
        cancelled = self._tasks.transition_task(
            task_id, TaskState.CANCELLED, allow_admin_override=True
        )
        return serialize_mcp_task(cancelled, status_message=reason)

    def suspend_for_input(self, task_id: str, reason: str) -> dict[str, Any]:
        """Suspend an active task into inputRequired status (mapping TaskState.INPUT_REQUIRED)."""
        suspended = self._tasks.suspend_for_input(
            task_id, reason, suspension_kind="manual", allow_admin_override=True
        )
        return serialize_mcp_task(suspended, status_message=reason)
