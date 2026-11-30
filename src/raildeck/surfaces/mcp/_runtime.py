"""Lazy governance, SQLite kernel, evidence delivery, and MCP tool runtime (Layer 5)."""

from __future__ import annotations

import hashlib
import json
import secrets
from pathlib import Path
from typing import Any

from raildeck.surfaces.mcp.catalog import (
    load_optional_packs_catalog,
    search_skills_and_packs,
)
from raildeck.surfaces.mcp.registry import HUMAN_ONLY_FORBIDDEN_TOOLS, TOOL_REGISTRY

GATE_REVIEW_UI_URI = "ui://raildeck/gate-review"
_CANONICAL_POLICY_TOOLS: frozenset[str] = frozenset({"read", "write", "exec"}) | frozenset(
    TOOL_REGISTRY
)
_MCP_ENVELOPE_RESERVE = 1024
_MIN_DELIVERY_BUDGET = 4096


def _stage_playbook_uri(stage: str | None) -> str | None:
    if not isinstance(stage, str) or not stage.strip():
        return None
    from raildeck.playbooks.loader import PlaybookNotFoundError, normalize_stage_id

    try:
        canonical = normalize_stage_id(stage)
    except PlaybookNotFoundError:
        canonical = stage.strip().lower()
    return f"raildeck://playbook/stage/{canonical}"


def _fetch_pack_markdown(entry_id: str, kind: str) -> dict[str, Any]:
    packs_mod = load_optional_packs_catalog()
    if packs_mod is None:
        raise ValueError(
            f"Optional package raildeck-packs is required for {kind} {entry_id!r} "
            "(install with: pip install raildeck[packs])."
        )
    if kind == "skill":
        meta = packs_mod.get_skill(entry_id)
        eid, title = str(meta["id"]), str(meta.get("name") or meta["id"])
        body, uri = str(packs_mod.get_skill_body(entry_id)), f"raildeck://skill/{eid}"
    elif kind == "specialist":
        meta = packs_mod.get_specialist(entry_id)
        eid, title = str(meta["id"]), str(meta.get("name") or meta["id"])
        body = str(packs_mod.get_specialist_body(entry_id))
        uri = f"raildeck://playbook/specialist/{eid}"
    elif kind == "compliance":
        eid = title = entry_id.strip()
        body = str(packs_mod.get_compliance_map(entry_id))
        uri = f"raildeck://playbook/compliance/{eid}"
    else:
        raise ValueError(f"Unsupported skill playbook kind: {kind!r}")
    raw = body.encode("utf-8")
    return {
        "id": eid,
        "kind": kind,
        "source": "raildeck-packs",
        "uri": uri,
        "title": title,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes_len": len(raw),
        "content": body,
    }


def _delivery_result(page: dict[str, Any]) -> dict[str, Any]:
    ev_id = str(page["evidence_id"])
    res_link = str(page.get("resource_link") or f"raildeck://evidence/{ev_id}")
    summary = (
        f"Retained evidence {ev_id} (truncated={bool(page.get('truncated'))}, "
        f"delivered_bytes={int(page.get('byte_length', 0))}). Resource: {res_link}"
    )
    return {
        "content": [
            {"type": "text", "text": summary},
            {
                "type": "resource_link",
                "uri": res_link,
                "name": ev_id,
                "mimeType": "application/json",
            },
        ],
        "structuredContent": page,
        "isError": False,
    }


class LazyMcpRuntime:
    """Lazily materializes governance, SQLite kernel, evidence, and MCP task stores."""

    def __init__(self, workspace_root: Path, *, db_path: Path | None = None) -> None:
        self.workspace_root = workspace_root.resolve()
        self._db_path = (
            db_path.resolve()
            if db_path is not None
            else (self.workspace_root / ".raildeck" / "kernel.sqlite3")
        )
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
        self._mcp_tasks = McpTaskManager(self._db, self._tasks, str(self.workspace_root))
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
        import raildeck.contracts as rc

        paths = [str(p) for p in (arguments.get("target_paths") or []) if isinstance(p, str) and p]
        caller_path = arguments.get("caller_input_path")
        if isinstance(caller_path, str) and caller_path.strip():
            paths.append(caller_path)
        action = rc.ToolAction(
            tool_name=tool_name,
            effect=rc.ToolEffect(effect_str),
            arguments=arguments,
            target_paths=tuple(paths),
        )
        ctx = rc.PolicyContext(
            run_id=str(arguments.get("run_id") or "mcp-session"),
            stage="mcp",
            actor_id="mcp-agent",
            role=rc.AgentRole.BUILDER,
            autonomy_level=rc.AutonomyLevel.AUTO_PILOT,
            budget_ceiling=rc.BudgetCeiling(
                allowed_effects=frozenset(
                    {rc.ToolEffect.READ, rc.ToolEffect.WRITE, rc.ToolEffect.META}
                )
            ),
            workspace_root=str(self.workspace_root),
            registered_tools=registered_tools,
        )
        return self.ensure_broker().decide(action, ctx)

    def execute_tool(self, name: str, args: dict[str, Any], budget_bytes: int) -> dict[str, Any]:
        self.ensure()
        inner_budget = max(_MIN_DELIVERY_BUDGET, budget_bytes - _MCP_ENVELOPE_RESERVE)
        if name == "get_evidence":
            raw = self._evidence.get_bytes(str(args["evidence_id"]))
            page = self._delivery.deliver(raw, budget_bytes=inner_budget)
            return _delivery_result(page.model_dump(mode="json"))
        if name == "inspect_evidence_view":
            raw_lim = args.get("limit")
            cap = inner_budget - 512
            limit = cap if raw_lim is None else max(1, min(int(raw_lim), cap))
            page = self._delivery.inspect_evidence_view(
                str(args["evidence_id"]),
                offset=int(args.get("offset", 0)),
                limit=limit,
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
            return self._playbook_tool(name, args)
        if name in {"dag_readiness", "arena_readiness", "task_status", "task_cancel"}:
            return self._dag_or_task_tool(name, args)
        if name in {"propose_action", "check_policy", "breaker_status", "budget_summary"}:
            return self._governance_tool(name, args)
        if name in {"store_evidence", "verify_evidence", "list_outbox_events"}:
            return self._evidence_tool(name, args)
        if name in {"validate_profile", "list_gates", "list_approvals", "attestation_preview"}:
            return self._verification_tool(name, args)
        if name in {"inbox_list", "inbox_send"}:
            return self._inbox_tool(name, args)
        raise KeyError(f"No handler registered for tool {name}")

    def _playbook_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        import raildeck.playbooks.loader as pl

        if name == "get_stage_playbook":
            role = str(args.get("role") or "builder").strip().lower()
            doc, std = pl.load_stage_playbook(str(args["stage_id"])), pl.load_operating_standard()
            out: dict[str, Any] = {
                "stage_id": doc.id,
                "role": role,
                "playbook_uri": doc.uri,
                "title": doc.title,
                "sha256": doc.sha256,
                "bytes_len": doc.bytes_len,
                "content": doc.content,
                "operating_standard": {"uri": std.uri, "title": std.title, "sha256": std.sha256},
                "rubric_included": False,
            }
            if role in pl.VALIDATOR_ROLES:
                rub = pl.load_stage_rubric(doc.id, caller_role=role)
                out["rubric_included"] = True
                out["rubric"] = {
                    "uri": rub.uri, "title": rub.title,
                    "sha256": rub.sha256, "content": rub.content,
                }
            return out
        if name == "discover_skills":
            raw_st = args.get("stage")
            stage = raw_st.strip() if isinstance(raw_st, str) and raw_st.strip() else None
            return search_skills_and_packs(
                str(args.get("query") or ""), stage=stage, limit=int(args.get("limit") or 10)
            )
        skill_id = str(args["skill_id"]).strip()
        kind = str(args.get("kind") or "skill").strip().lower()
        if kind == "skill" and skill_id.lower() in pl.CORE_SKILL_IDS:
            sdoc = pl.load_core_skill(skill_id)
            return {
                "id": sdoc.id, "kind": "skill", "source": "core", "uri": sdoc.uri,
                "title": sdoc.title, "sha256": sdoc.sha256,
                "bytes_len": sdoc.bytes_len, "content": sdoc.content,
            }
        return _fetch_pack_markdown(skill_id, kind)

    def _workflow_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        from raildeck.contracts import TaskState

        if name == "task_detail":
            task = self._tasks.get_task(str(args["task_id"]))
            out: dict[str, Any] = {
                "task": task.model_dump(mode="json"),
                "playbook_uri": _stage_playbook_uri(task.stage),
            }
            if args.get("include_attempts"):
                out["attempts"] = [
                    a.model_dump(mode="json") for a in self._tasks.list_attempts(task.task_id)
                ]
            return out
        if name == "list_attempts":
            items = self._tasks.list_attempts(str(args["task_id"]))
            return {
                "task_id": str(args["task_id"]),
                "count": len(items),
                "attempts": [a.model_dump(mode="json") for a in items],
            }
        run_id = self._resolve_run_id(args.get("run_id"))
        if run_id is None:
            return {"run_id": None, "state": "idle", "task_counts": {}, "tasks": []}
        run = self._tasks.get_run(run_id)
        st = TaskState(str(args["state"])) if args.get("state") else None
        tasks = self._tasks.list_tasks(run_id, state=st)
        if name == "list_tasks":
            return {
                "run_id": run_id,
                "count": len(tasks),
                "tasks": [t.model_dump(mode="json") for t in tasks],
            }
        counts: dict[str, int] = {}
        for t in tasks:
            counts[t.state.value] = counts.get(t.state.value, 0) + 1
        base: dict[str, Any] = {
            "run_id": run.run_id,
            "state": run.state.value,
            "stage": run.stage,
            "playbook_uri": _stage_playbook_uri(run.stage),
            "revision": run.revision,
            "autonomy_level": run.autonomy_level.value,
            "task_counts": counts,
        }
        if name == "run_summary":
            bud = self._budgets.summarize(run_id)
            base["budget"] = {"cost_display": bud.cost_display, "total_tokens": bud.total_tokens}
            base["latest_outbox_seq"] = self._outbox.latest_seq(run_id)
        return base

    def _dag_or_task_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "task_status":
            return dict(self._mcp_tasks.get_task(str(args["task_id"])))
        if name == "task_cancel":
            reason = str(args.get("reason") or "cancelled via MCP")
            return dict(self._mcp_tasks.cancel_task(str(args["task_id"]), reason=reason))
        run_id = str(args["run_id"])
        run = self._tasks.get_run(run_id)
        ready = self._tasks.list_ready_tasks(run_id)
        all_tasks = self._tasks.list_tasks(run_id)
        if name == "arena_readiness":
            return {
                "run_id": run_id,
                "ready": bool(ready),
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

    def _governance_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        import raildeck.contracts as rc
        from raildeck.governance import normalize_failure_signature

        if name in {"propose_action", "check_policy"}:
            raw_scope = args.get("policy_scope")
            scope: dict[str, Any] = raw_scope if isinstance(raw_scope, dict) else {}
            action = rc.ToolAction(
                tool_name=str(args["tool_name"]),
                effect=rc.ToolEffect(str(args["effect"])),
                arguments=dict(args.get("arguments") or {}),
                target_paths=tuple(str(p) for p in (args.get("target_paths") or ())),
                target_hosts=tuple(str(h) for h in (args.get("target_hosts") or ())),
                is_third_party=bool(args.get("is_third_party", False)),
            )
            allowed = frozenset({
                rc.ToolEffect.READ, rc.ToolEffect.WRITE, rc.ToolEffect.EXEC,
                rc.ToolEffect.NETWORK, rc.ToolEffect.META,
            })
            ctx = rc.PolicyContext(
                run_id=str(args.get("run_id") or "mcp-policy-check"),
                stage=str(scope.get("stage", "build")),
                actor_id="mcp-agent",
                role=rc.AgentRole(str(scope.get("role", rc.AgentRole.BUILDER.value))),
                autonomy_level=rc.AutonomyLevel(
                    str(scope.get("autonomy_level", rc.AutonomyLevel.SUPERVISED_WRITES.value))
                ),
                budget_ceiling=rc.BudgetCeiling(
                    allowed_effects=allowed,
                    allowed_paths=tuple(str(p) for p in scope.get("allowed_paths", ())),
                    allowed_hosts=tuple(str(h) for h in scope.get("allowed_hosts", ())),
                ),
                workspace_root=str(self.workspace_root),
                registered_tools=_CANONICAL_POLICY_TOOLS - HUMAN_ONLY_FORBIDDEN_TOOLS,
            )
            return dict(self._broker.decide(action, ctx).model_dump(mode="json"))
        run_id = str(args["run_id"])
        task_id = str(args["task_id"]) if args.get("task_id") else None
        s = self._budgets.summarize(run_id, task_id=task_id)
        out: dict[str, Any] = {
            "run_id": run_id,
            "task_id": task_id,
            "cost_display": s.cost_display,
            "has_unpriced": s.has_unpriced,
            "total_tokens": s.total_tokens,
            "agent_exec_ms": s.agent_exec_ms,
            "human_wait_ms": s.human_wait_ms,
            "infra_retry_count": s.infra_retry_count,
            "content_attempt_count": s.content_attempt_count,
        }
        if name == "breaker_status":
            sample = args.get("sample_error")
            out["tripped"] = False
            out["normalized_signature"] = (
                normalize_failure_signature(str(sample)) if isinstance(sample, str) else None
            )
        return out

    def _evidence_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        from raildeck.contracts import EvidenceAuthority, EvidenceRecord

        if name == "store_evidence":
            run_id = str(args["run_id"]) if args.get("run_id") else None
            if isinstance(args.get("raw_text"), str):
                raw = args["raw_text"].encode("utf-8")
                ev_id = self._evidence.put_bytes(raw, run_id=run_id)
                return {
                    "evidence_id": ev_id,
                    "resource_link": f"raildeck://evidence/{ev_id}",
                    "byte_length": len(raw),
                }
            rec = EvidenceRecord(
                subject=dict(args.get("subject") or {"kind": "artifact"}),
                provider=str(args.get("provider") or "mcp"),
                predicate_type=str(args.get("predicate_type") or "raildeck.observation.v1"),
                operation=str(args.get("operation") or "store_evidence"),
                normalized_result=dict(args.get("normalized_result") or {}),
                authority=EvidenceAuthority(
                    str(args.get("authority") or EvidenceAuthority.CONTROLLED_REPLAY.value)
                ),
                caller_input_path=(
                    str(args["caller_input_path"]) if args.get("caller_input_path") else None
                ),
            )
            saved = self._evidence.put_record(rec, run_id=run_id)
            return {
                "evidence_id": saved.evidence_id,
                "resource_link": f"raildeck://evidence/{saved.evidence_id}",
            }
        if name == "verify_evidence":
            results: list[dict[str, Any]] = []
            ok = True
            for ev_id in list(args["evidence_ids"]):
                try:
                    raw = self._evidence.get_bytes(str(ev_id))
                    results.append({"evidence_id": str(ev_id), "ok": True, "bytes": len(raw)})
                except Exception as exc:  # noqa: BLE001
                    ok = False
                    results.append({"evidence_id": str(ev_id), "ok": False, "error": str(exc)})
            return {"verified": ok, "results": results}
        run_id = str(args["run_id"])
        evts = self._outbox.list_events(
            run_id, after_seq=int(args.get("after_seq", 0)), limit=int(args.get("limit", 100))
        )
        return {
            "run_id": run_id,
            "latest_seq": self._outbox.latest_seq(run_id),
            "events": [e.model_dump(mode="json") for e in evts],
        }

    def _verification_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        from raildeck.profiles import DEFAULT_PROFILES_SHA256, load_default_profiles

        if name == "validate_profile":
            profs = load_default_profiles()
            stage = args.get("stage")
            view = (
                {str(stage): profs.get(str(stage))} if isinstance(stage, str) and stage else profs
            )
            return {"digest_verified": True, "sha256": DEFAULT_PROFILES_SHA256, "profiles": view}
        if name == "list_gates":
            return {
                "gates": load_default_profiles().get("gates", []),
                "human_only_mutations_banned": True,
            }
        run_id = str(args["run_id"])
        gate = str(args["gate_id"]) if args.get("gate_id") else None
        aprs = self._approvals.list_approvals(run_id, gate_id=gate)
        if name == "list_approvals":
            return {
                "run_id": run_id,
                "count": len(aprs),
                "approvals": [a.model_dump(mode="json") for a in aprs],
            }
        run = self._tasks.get_run(run_id)
        return {
            "run_id": run_id,
            "spec_digest": run.spec_digest,
            "latest_seq": self._outbox.latest_seq(run_id),
            "approvals": [a.model_dump(mode="json") for a in aprs],
        }

    def _inbox_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        from raildeck.contracts import InboxMessage

        run_id = str(args["run_id"])
        if name == "inbox_list":
            rec = str(args["recipient"]) if args.get("recipient") else None
            lim = int(args.get("limit", 50))
            if args.get("unread_only") and rec is not None:
                msgs = self._inbox.receive_unread(run_id, rec, limit=lim)
            else:
                direction = str(args["direction"]) if args.get("direction") else None
                msgs = self._inbox.list_messages(run_id, recipient=rec, direction=direction)
            return {
                "run_id": run_id,
                "count": len(msgs),
                "messages": [m.model_dump(mode="json") for m in msgs],
            }
        msg = InboxMessage(
            message_id=f"msg_{secrets.token_hex(8)}",
            run_id=run_id,
            sender=str(args["sender"]),
            recipient=str(args["recipient"]),
            direction=args["direction"],
            kind=args["kind"],
            body=str(args["body"]),
            payload=dict(args.get("payload") or {}),
        )
        return dict(self._inbox.send(msg).model_dump(mode="json"))

    def _resolve_run_id(self, requested: Any) -> str | None:
        if isinstance(requested, str) and requested.strip():
            return requested.strip()
        row = self._db.query_one("SELECT run_id FROM runs ORDER BY updated_at DESC LIMIT 1")
        return None if row is None else str(row["run_id"])

    def _read_playbook_resource(self, uri: str) -> dict[str, Any]:
        from raildeck.playbooks.loader import PlaybookNotFoundError, resolve_playbook_uri

        def _md(res_uri: str, text: str, meta: dict[str, Any]) -> dict[str, Any]:
            item = {"uri": res_uri, "mimeType": "text/markdown", "text": text, "_meta": meta}
            return {"contents": [item]}

        for prefix, kind in (
            ("raildeck://playbook/specialist/", "specialist"),
            ("raildeck://playbook/compliance/", "compliance"),
        ):
            if uri.startswith(prefix):
                item = _fetch_pack_markdown(uri.removeprefix(prefix), kind)
                meta = {"sha256": item["sha256"], "kind": kind, "source": "raildeck-packs"}
                return _md(uri, item["content"], meta)
        try:
            doc = resolve_playbook_uri(uri, caller_role="builder")
            return _md(doc.uri, doc.content, {"sha256": doc.sha256, "kind": doc.kind, "id": doc.id})
        except PlaybookNotFoundError:
            if not uri.startswith("raildeck://skill/"):
                raise
            item = _fetch_pack_markdown(uri.removeprefix("raildeck://skill/"), "skill")
            meta = {"sha256": item["sha256"], "kind": "skill", "source": "raildeck-packs"}
            return _md(uri, item["content"], meta)

    def read_resource(self, uri: str) -> dict[str, Any]:
        if uri == GATE_REVIEW_UI_URI:
            html = (
                "<!doctype html><html><body><section data-raildeck-sep='SEP-1865'>"
                "<h1>Raildeck Gate Review</h1><p>Human-only approval card (Phase 3).</p>"
                "</section></body></html>"
            )
            meta = {"sep": "SEP-1865", "phase": "phase3-placeholder", "humanOnly": True}
            return {
                "contents": [{"uri": uri, "mimeType": "text/html+mcp", "text": html, "_meta": meta}]
            }
        if uri.startswith(("raildeck://playbook/", "raildeck://skill/")):
            return self._read_playbook_resource(uri)
        self.ensure()
        if uri.startswith("raildeck://evidence/"):
            raw = self._evidence.get_bytes(uri.removeprefix("raildeck://evidence/"))
            text = raw.decode("utf-8", "replace")
            return {"contents": [{"uri": uri, "mimeType": "application/json", "text": text}]}
        if uri.startswith("raildeck://run/") and uri.endswith("/status"):
            run_id = uri.removeprefix("raildeck://run/").removesuffix("/status")
            status = self._workflow_tool("run_status", {"run_id": run_id})
            text = json.dumps(status, separators=(",", ":"))
            return {"contents": [{"uri": uri, "mimeType": "application/json", "text": text}]}
        raise KeyError(f"Unknown MCP resource URI: {uri}")

    def handle_task_rpc(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self.ensure()
        if method == "tasks/create":
            return dict(self._mcp_tasks.create_task(params))
        if method == "tasks/get":
            return dict(self._mcp_tasks.get_task(str(params["taskId"])))
        if method == "tasks/list":
            run_id = params.get("runId") or params.get("run_id")
            state = params.get("state")
            return dict(
                self._mcp_tasks.list_tasks(
                    str(run_id) if isinstance(run_id, str) and run_id else None,
                    state=str(state) if isinstance(state, str) and state else None,
                )
            )
        if method == "tasks/cancel":
            reason = str(params.get("reason") or "cancelled via MCP")
            return dict(self._mcp_tasks.cancel_task(str(params["taskId"]), reason=reason))
        raise KeyError(f"Unsupported task RPC method: {method}")
