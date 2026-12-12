"""Lazy governance, SQLite kernel, evidence delivery, and MCP tool runtime (Layer 5)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import raildeck.surfaces.mcp.catalog as mcp_catalog
from raildeck.surfaces.mcp._authz import (
    McpAuthzRequest,
    assert_task_accessible,
    authorize_mcp_tool,
    redact_task_dict_for_role,
)
from raildeck.surfaces.mcp._skills_tool import execute_propose_skill
from raildeck.surfaces.mcp._tool_handlers import (
    execute_evidence_tool,
    execute_governance_tool,
    execute_inbox_tool,
    execute_verification_tool,
)
from raildeck.surfaces.mcp.apps_ui import build_gate_review_resource
from raildeck.surfaces.mcp.evidence_guard import assert_evidence_accessible
from raildeck.surfaces.mcp.playbook_resources import (
    handle_playbook_tool,
    read_playbook_resource,
    recommend_for_stage,
    stage_playbook_uri,
)

GATE_REVIEW_UI_URI = "ui://raildeck/gate-review"
_MCP_ENVELOPE_RESERVE, _MIN_DELIVERY_BUDGET = 1024, 4096


def _delivery_result(page: dict[str, Any]) -> dict[str, Any]:
    ev_id = str(page["evidence_id"])
    res_link = str(page.get("resource_link") or f"raildeck://evidence/{ev_id}")
    summary = (
        f"Retained evidence {ev_id} (truncated={bool(page.get('truncated'))}, "
        f"delivered_bytes={int(page.get('byte_length', 0))}). Resource: {res_link}"
    )
    link = {"type": "resource_link", "uri": res_link, "name": ev_id, "mimeType": "application/json"}
    return {
        "content": [{"type": "text", "text": summary}, link],
        "structuredContent": page,
        "isError": False,
    }


class LazyMcpRuntime:
    """Lazily materializes governance, SQLite kernel, evidence, and MCP task stores."""

    def __init__(
        self,
        workspace_root: Path,
        *,
        db_path: Path | None = None,
        session_role: str = "builder",
        default_autonomy: str | None = None,
    ) -> None:
        self.workspace_root = workspace_root.resolve()
        default_db = self.workspace_root / ".raildeck" / "kernel.sqlite3"
        self._db_path = db_path.resolve() if db_path is not None else default_db
        self._session_role = (session_role or "builder").strip().lower() or "builder"
        self._default_autonomy = (default_autonomy or "auto_pilot").strip().lower() or "auto_pilot"
        self.is_initialized = False
        self._broker: Any = None
        self._db: Any = None
        self._evidence: Any = None
        self._delivery: Any = None
        self._outbox: Any = None
        self._tasks: Any = None
        self._approvals: Any = None
        self._budgets: Any = None
        self._inbox: Any = None
        self._mcp_tasks: Any = None

    @property
    def session_role(self) -> str:
        """Return server-pinned session role (never caller-mutable)."""
        return self._session_role

    @property
    def default_autonomy(self) -> str:
        """Return default autonomy level applied when no persisted Run exists."""
        return self._default_autonomy

    def _decide_policy(self, action: Any, ctx: Any) -> Any:
        broker = self.ensure_broker()
        okf_path = self._db_path.parent / "okf.sqlite3"
        if not okf_path.exists():
            return broker.decide(action, ctx)
        from raildeck.contracts import BlastRadius, Decision, DecisionOutcome
        from raildeck.governance.crystallizer import decide_with_crystallized
        from raildeck.kernel.okf_fts5 import CrystallizedRuleStore

        try:
            with CrystallizedRuleStore(okf_path) as store:
                rules = store.list_rules()
        except Exception as exc:  # noqa: BLE001
            return Decision(
                outcome=DecisionOutcome.DENY,
                reason=f"Fail-closed crystallized rule store error: {exc}",
                rule_id="CRYSTALLIZED:FAIL_CLOSED_ERROR",
                blast_radius=BlastRadius.CRITICAL,
                enforcement_tier=ctx.enforcement_tier,
            )
        return decide_with_crystallized(action, ctx, rules, broker=broker)

    def ensure_broker(self) -> Any:
        if self._broker is None:
            from raildeck.governance import PolicyBroker

            self._broker = PolicyBroker()
        return self._broker

    def ensure(self) -> LazyMcpRuntime:
        if self.is_initialized:
            return self
        import raildeck.kernel as rk
        from raildeck.surfaces.mcp.tasks import McpTaskManager

        self.ensure_broker()
        self._db = rk.KernelDatabase(self._db_path)
        self._evidence = rk.EvidenceStore(self._db_path.parent / "evidence", db=self._db)
        self._delivery = rk.DeliveryBudgeter(self._evidence)
        self._outbox = rk.OutboxStore(self._db)
        self._tasks = rk.TaskStore(self._db, outbox=self._outbox)
        self._approvals = rk.ApprovalStore(self._db, outbox=self._outbox)
        self._budgets = rk.BudgetLedger(self._db)
        self._inbox = rk.InboxStore(self._db, outbox=self._outbox)
        self._mcp_tasks = McpTaskManager(
            self._db,
            self._tasks,
            str(self.workspace_root),
            default_autonomy=self._default_autonomy,
        )
        self.is_initialized = True
        return self

    def close(self) -> None:
        if self._db is not None:
            self._db.close()
            self._db = None
            self.is_initialized = False

    def authorize_tool(
        self,
        tool_name: str,
        effect_str: str,
        arguments: dict[str, Any],
        registered_tools: frozenset[str],
    ) -> Any:
        req = McpAuthzRequest(tool_name, effect_str, arguments, registered_tools)
        return authorize_mcp_tool(self, req)

    def _read_checked_evidence(self, ev_id: str) -> bytes:
        from raildeck.kernel.evidence import EvidenceNotFoundError
        from raildeck.surfaces.mcp.evidence_guard import RUBRIC_ALLOWED_ROLES

        try:
            raw = self._evidence.get_bytes(ev_id)
            assert_evidence_accessible(self._session_role, raw, db=self._db, evidence_id=ev_id)
            return bytes(raw)
        except (EvidenceNotFoundError, PermissionError) as exc:
            if self._session_role not in RUBRIC_ALLOWED_ROLES:
                raise PermissionError("Evidence unavailable or access denied") from exc
            raise

    def execute_tool(self, name: str, args: dict[str, Any], budget_bytes: int) -> dict[str, Any]:
        self.ensure()
        inner_budget = max(_MIN_DELIVERY_BUDGET, budget_bytes - _MCP_ENVELOPE_RESERVE)
        if name in {"get_evidence", "inspect_evidence_view"}:
            ev_id = str(args["evidence_id"])
            raw = self._read_checked_evidence(ev_id)
            if name == "get_evidence":
                page = self._delivery.deliver(raw, budget_bytes=inner_budget)
            else:
                raw_lim, cap = args.get("limit"), inner_budget - 512
                limit = cap if raw_lim is None else max(1, min(int(raw_lim), cap))
                page = self._delivery.inspect_evidence_view(
                    ev_id, offset=int(args.get("offset", 0)), limit=limit
                )
            return _delivery_result(page.model_dump(mode="json"))
        payload = self._dispatch_tool(name, args)
        run_id = args.get("run_id")
        page = self._delivery.deliver(
            payload,
            budget_bytes=inner_budget,
            run_id=str(run_id) if isinstance(run_id, str) and run_id else None,
        )
        return _delivery_result(page.model_dump(mode="json"))

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name in {"run_status", "run_summary", "list_tasks", "task_detail", "list_attempts"}:
            return self._workflow_tool(name, args)
        if name in {"get_stage_playbook", "discover_skills", "get_skill_playbook"}:
            return handle_playbook_tool(
                name, args, self.workspace_root,
                packs_loader=lambda: mcp_catalog.load_optional_packs_catalog(),
                session_role=self._session_role,
            )
        if name == "propose_skill":
            return execute_propose_skill(self, args)
        if name in {"dag_readiness", "arena_readiness", "task_status", "task_cancel"}:
            return self._dag_or_task_tool(name, args)
        if name in {"propose_action", "check_policy", "breaker_status", "budget_summary"}:
            return execute_governance_tool(self, name, args)
        if name in {"store_evidence", "verify_evidence", "list_outbox_events"}:
            return execute_evidence_tool(self, name, args)
        if name in {"validate_profile", "list_gates", "list_approvals", "attestation_preview"}:
            return execute_verification_tool(self, name, args)
        if name in {"inbox_list", "inbox_send"}:
            return execute_inbox_tool(self, name, args)
        raise KeyError(f"No handler registered for tool {name}")

    def _workflow_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        from raildeck.contracts import TaskState

        if name in {"task_detail", "list_attempts"}:
            task = self._tasks.get_task(str(args["task_id"]))
            assert_task_accessible(self._session_role, task.role.value)
            if name == "list_attempts":
                items = self._tasks.list_attempts(task.task_id)
                return {
                    "task_id": task.task_id, "count": len(items),
                    "attempts": [a.model_dump(mode="json") for a in items],
                }
            recs = recommend_for_stage(
                self.workspace_root, task.stage, self._session_role, objective=task.title
            )
            out: dict[str, Any] = {
                "task": task.model_dump(mode="json"),
                "playbook_uri": stage_playbook_uri(task.stage), **recs,
            }
            if args.get("include_attempts"):
                out["attempts"] = [
                    a.model_dump(mode="json") for a in self._tasks.list_attempts(task.task_id)
                ]
            return out
        run_id = self._resolve_run_id(args.get("run_id"))
        if run_id is None:
            return {"run_id": None, "state": "idle", "task_counts": {}, "tasks": []}
        run = self._tasks.get_run(run_id)
        st = TaskState(str(args["state"])) if args.get("state") else None
        tasks = self._tasks.list_tasks(run_id, state=st)
        if name == "list_tasks":
            redacted = [
                redact_task_dict_for_role(self._session_role, t.model_dump(mode="json"))
                for t in tasks
            ]
            return {"run_id": run_id, "count": len(redacted), "tasks": redacted}
        counts: dict[str, int] = {}
        for t in tasks:
            counts[t.state.value] = counts.get(t.state.value, 0) + 1
        recs = recommend_for_stage(self.workspace_root, run.stage, self._session_role)
        base: dict[str, Any] = {
            "run_id": run.run_id, "state": run.state.value, "stage": run.stage,
            "playbook_uri": stage_playbook_uri(run.stage), **recs, "revision": run.revision,
            "autonomy_level": run.autonomy_level.value, "task_counts": counts,
        }
        if name == "run_summary":
            bud = self._budgets.summarize(run_id)
            base["budget"] = {"cost_display": bud.cost_display, "total_tokens": bud.total_tokens}
            base["latest_outbox_seq"] = self._outbox.latest_seq(run_id)
        return base

    def _dag_or_task_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "task_status":
            return dict(
                self._mcp_tasks.get_task(str(args["task_id"]), session_role=self._session_role)
            )
        if name == "task_cancel":
            reason = str(args.get("reason") or "cancelled via MCP")
            return dict(
                self._mcp_tasks.cancel_task(
                    str(args["task_id"]), reason=reason, session_role=self._session_role
                )
            )
        run_id = str(args["run_id"])
        run = self._tasks.get_run(run_id)
        ready = self._tasks.list_ready_tasks(run_id)
        all_tasks = self._tasks.list_tasks(run_id)
        if name == "arena_readiness":
            return {
                "run_id": run_id, "ready": bool(ready),
                "isolation_tier": str(args.get("isolation_tier") or run.isolation_tier.value),
                "contender_count": int(args.get("contender_count", 2)),
            }
        done = {t.task_id for t in all_tasks if t.state.value == "succeeded"}
        blocked = [
            {"task_id": t.task_id, "waiting_on": [d for d in t.depends_on if d not in done]}
            for t in all_tasks
            if t.state.value == "queued" and any(d not in done for d in t.depends_on)
        ]
        return {"run_id": run_id, "ready_task_ids": [t.task_id for t in ready], "blocked": blocked}

    def _resolve_run_id(self, requested: Any) -> str | None:
        if isinstance(requested, str) and requested.strip():
            return requested.strip()
        row = self._db.query_one("SELECT run_id FROM runs ORDER BY updated_at DESC LIMIT 1")
        return None if row is None else str(row["run_id"])

    def read_resource(self, uri: str) -> dict[str, Any]:
        if uri == GATE_REVIEW_UI_URI or uri.startswith(f"{GATE_REVIEW_UI_URI}?"):
            return build_gate_review_resource(self, uri=uri)
        if uri.startswith(("raildeck://playbook/", "raildeck://skill/")):
            return read_playbook_resource(
                uri, packs_loader=lambda: mcp_catalog.load_optional_packs_catalog(),
                session_role=self._session_role, workspace_root=self.workspace_root,
            )
        self.ensure()
        if uri.startswith("raildeck://evidence/"):
            ev_id = uri.removeprefix("raildeck://evidence/")
            raw = self._read_checked_evidence(ev_id)
            body = raw.decode("utf-8", "replace")
            return {"contents": [{"uri": uri, "mimeType": "application/json", "text": body}]}
        if uri.startswith("raildeck://run/") and uri.endswith("/status"):
            run_id = uri.removeprefix("raildeck://run/").removesuffix("/status")
            st = self._workflow_tool("run_status", {"run_id": run_id})
            text = json.dumps(st, separators=(",", ":"))
            return {"contents": [{"uri": uri, "mimeType": "application/json", "text": text}]}
        raise KeyError(f"Unknown MCP resource URI: {uri}")

    def handle_task_rpc(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self.ensure()
        if method == "tasks/create":
            return dict(self._mcp_tasks.create_task(params, session_role=self._session_role))
        if method == "tasks/get":
            return dict(
                self._mcp_tasks.get_task(str(params["taskId"]), session_role=self._session_role)
            )
        if method == "tasks/list":
            raw_run, raw_st = params.get("runId") or params.get("run_id"), params.get("state")
            run_id = str(raw_run) if isinstance(raw_run, str) and raw_run else None
            state = str(raw_st) if isinstance(raw_st, str) and raw_st else None
            return dict(
                self._mcp_tasks.list_tasks(run_id, state=state, session_role=self._session_role)
            )
        if method == "tasks/cancel":
            reason = str(params.get("reason") or "cancelled via MCP")
            return dict(
                self._mcp_tasks.cancel_task(
                    str(params["taskId"]), reason=reason, session_role=self._session_role
                )
            )
        raise KeyError(f"Unsupported task RPC method: {method}")
