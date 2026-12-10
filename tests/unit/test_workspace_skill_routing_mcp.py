"""End-to-end tests for workspace skill routing, not_for vetoes, MCP discovery, & propose_skill."""

from __future__ import annotations

import hashlib
import importlib
import logging
import sys
from pathlib import Path
from typing import Any

import pytest

from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.workspace_skills import WorkspaceSkillStore
from raildeck.runtime.context.compiler import ContextCompiler, ContextCompileRequest
from raildeck.runtime.context.skill_router import DomainSkillRouter, RoutingRequest
from raildeck.runtime.skills import SkillDraftRequest, SkillSynthesizer, SynthesizerDeps
from raildeck.surfaces.mcp.registry import HOT_TOOL_NAMES, TOOL_SPECS
from raildeck.surfaces.mcp.server import RaildeckMcpServer
from raildeck.surfaces.mcp.transport import JSONRPC_INVALID_PARAMS

REPO_ROOT = Path(__file__).resolve().parents[2]
PACKS_SRC = REPO_ROOT / "packages/packs/src"

pytestmark = pytest.mark.unit


class _CompetingPack:
    """In-memory pack catalog competing on the exact same stage and stack tags."""

    def list_skills(self, stage: str | None = None) -> list[dict[str, Any]]:
        return [
            {
                "id": "generic-rest-pack",
                "name": "Generic REST Pack",
                "practice": "platform-infra-netsec",
                "role_class": "builder",
                "stage_ids": ["07-code"],
                "stack_tags": ["python", "rest"],
                "not_for": ["frontend"],
                "routing_tier": "daily",
                "sha256": "1" * 64,
            }
        ]

    def list_specialists(self, stage: str | None = None) -> list[dict[str, Any]]:
        return []

    def get_skill_body(self, sid: str) -> str:
        return f"---\nid: {sid}\n---\n# {sid}\n\n## Mission\nGeneric guidance.\n"


def _rpc(method: str, params: dict[str, Any] | None = None, req_id: int = 1) -> dict[str, Any]:
    msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        msg["params"] = params
    return msg


def _approve_in_workspace(workspace: Path, skill_id: str, approver: str = "alice") -> str:
    db = KernelDatabase(workspace / ".raildeck" / "kernel.sqlite3")
    try:
        synth = SkillSynthesizer(SynthesizerDeps(workspace, WorkspaceSkillStore(db)))
        return synth.approve_workspace_skill(skill_id, approved_by=approver).sha256
    finally:
        db.close()


def _propose_via_mcp(tr: Any, skill_id: str) -> dict[str, Any]:
    disc, _ = tr.handle_message(
        _rpc(
            "tools/call",
            {
                "name": "discover_tools",
                "arguments": {"names": ["propose_skill", "discover_skills"]},
            },
            req_id=10,
        )
    )
    assert disc is not None and disc["result"]["isError"] is False
    prop, _ = tr.handle_message(
        _rpc(
            "tools/call",
            {
                "name": "propose_skill",
                "arguments": {
                    "skill_id": skill_id,
                    "title": "F5 iRules Edge Guardrails",
                    "practice": "platform-infra-netsec",
                    "stage_ids": ["07-code", "09-deployment"],
                    "stack_tags": ["python", "rest"],
                    "not_for": ["frontend", "direct-prod-deploy"],
                    "directives": [
                        "Validate iRules syntax offline and pin TLS 1.3 cipher profiles.",
                        "Seal edge config diff digests via `store_evidence`.",
                    ],
                },
            },
            req_id=11,
        )
    )
    assert prop is not None and prop["result"]["isError"] is False
    return dict(prop["result"]["structuredContent"]["structured_content"])


def test_hot_tool_count_locked_at_five_and_propose_skill_is_cold(tmp_path: Path) -> None:
    assert len(HOT_TOOL_NAMES) == 5
    assert len(TOOL_SPECS) == 29
    propose_spec = next(s for s in TOOL_SPECS if s.name == "propose_skill")
    assert propose_spec.hot is False
    assert propose_spec.family == "workflow"

    srv = RaildeckMcpServer(tmp_path, profile="hot-cold")
    try:
        tr = srv.new_transport()
        hot_list, _ = tr.handle_message(_rpc("tools/list", req_id=1))
        assert hot_list is not None
        assert len(hot_list["result"]["tools"]) == 5
        assert tuple(t["name"] for t in hot_list["result"]["tools"]) == HOT_TOOL_NAMES

        err, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {
                    "name": "propose_skill",
                    "arguments": {
                        "skill_id": "legacy-struts",
                        "title": "Legacy Struts",
                        "practice": "app-engineering",
                    },
                },
                req_id=2,
            )
        )
        assert err is not None
        assert err["error"]["code"] == JSONRPC_INVALID_PARAMS
        assert 'names: ["propose_skill"]' in err["error"]["message"]

        tpl, _ = tr.handle_message(_rpc("resources/templates/list", req_id=3))
        assert tpl is not None
        uris = {t["uriTemplate"] for t in tpl["result"]["resourceTemplates"]}
        assert "raildeck://skill/workspace/{skill_id}" in uris
    finally:
        srv.close()


def test_propose_approve_route_compile_and_mcp_discovery(tmp_path: Path) -> None:
    srv = RaildeckMcpServer(tmp_path, profile="hot-cold")
    skill_id = "f5-irules-edge-guard"
    try:
        tr = srv.new_transport()
        pdata = _propose_via_mcp(tr, skill_id)
        assert pdata["ok"] is True
        assert pdata["status"] == "proposed"
        assert pdata["trust_tier"] == "T1"
        assert pdata["requires_human_approval"] is True
        assert pdata["lint_summary"]["ok"] is True

        # Before approval: NOT routed and DENIED by resources/read.
        pre_req = RoutingRequest(
            "07-code", "builder", ("python", "rest"), "irules", workspace_root=tmp_path
        )
        assert f"raildeck://skill/workspace/{skill_id}" not in DomainSkillRouter(
            packs_loader=lambda: None
        ).route(pre_req).skill_uris

        denied, _ = tr.handle_message(
            _rpc("resources/read", {"uri": f"raildeck://skill/workspace/{skill_id}"}, req_id=12)
        )
        assert denied is not None and denied["error"]["data"]["permission_denied"] is True

        pre_disc, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {
                    "name": "discover_skills",
                    "arguments": {"query": "irules", "practice": "platform-infra-netsec"},
                },
                req_id=13,
            )
        )
        assert pre_disc is not None
        pre_hits = pre_disc["result"]["structuredContent"]["structured_content"]["skills"]
        assert pre_hits[0]["status"] == "proposed"
        assert pre_hits[0]["requires_human_approval"] is True

        # Human approves -> +20 org bonus beats competing pack, ContextCompiler & MCP serve it.
        approved_sha = _approve_in_workspace(tmp_path, skill_id, approver="grace")
        ws_router = DomainSkillRouter(packs_loader=lambda: _CompetingPack())
        post_routed = ws_router.route(
            RoutingRequest(
                "07-code", "builder", ("python", "rest"), "update rest handler",
                workspace_root=tmp_path, practice="platform-infra-netsec",
            )
        )
        assert post_routed.skill_uris[0] == f"raildeck://skill/workspace/{skill_id}"
        assert post_routed.skills[0].source == "workspace"
        assert post_routed.skills[0].score > post_routed.skills[1].score

        pack = ContextCompiler().compile_request(
            ContextCompileRequest(
                run_id="run-ws-1", task_id="task-1", stage_id="07-code", role="builder",
                task_objective="update irules edge policy", workspace_root=str(tmp_path),
                stack_tags=("python", "rest"),
            ),
            routed_budget_tokens=3500,
        )
        assert f"raildeck://skill/workspace/{skill_id}" in pack.recommended_skill_uris
        assert any(b.key == f"skill:{skill_id}" for b in pack.context_blocks)

        res_list, _ = tr.handle_message(_rpc("resources/list", req_id=14))
        assert res_list is not None
        assert any(
            r["uri"] == f"raildeck://skill/workspace/{skill_id}"
            for r in res_list["result"]["resources"]
        )

        res_read, _ = tr.handle_message(
            _rpc("resources/read", {"uri": f"raildeck://skill/workspace/{skill_id}"}, req_id=15)
        )
        assert res_read is not None and "result" in res_read
        item = res_read["result"]["contents"][0]
        assert item["_meta"]["sha256"] == approved_sha
        assert hashlib.sha256(item["text"].encode("utf-8")).hexdigest() == approved_sha

        post_disc, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {
                    "name": "discover_skills",
                    "arguments": {"query": "irules", "practice": "platform-infra-netsec"},
                },
                req_id=16,
            )
        )
        assert post_disc is not None
        post_hits = post_disc["result"]["structuredContent"]["structured_content"]["skills"]
        assert post_hits[0]["status"] == "approved"
        assert post_hits[0]["requires_human_approval"] is False
    finally:
        srv.close()


def test_get_skill_playbook_workspace_skill_enforces_approval_and_sha256(tmp_path: Path) -> None:
    srv = RaildeckMcpServer(tmp_path, profile="full")
    skill_id = "f5-ws-playbook-tool"
    try:
        tr = srv.new_transport()
        _propose_via_mcp(tr, skill_id)

        # Proposed workspace skill MUST be denied before human approval.
        pre_pb, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {
                    "name": "get_skill_playbook",
                    "arguments": {"skill_id": skill_id, "kind": "workspace-skill"},
                },
                req_id=30,
            )
        )
        assert pre_pb is not None and "error" in pre_pb
        assert pre_pb["error"]["data"]["permission_denied"] is True

        # Approved workspace skill serves verified SHA-256 Markdown body.
        approved_sha = _approve_in_workspace(tmp_path, skill_id, approver="grace")
        ok_pb, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {
                    "name": "get_skill_playbook",
                    "arguments": {"skill_id": skill_id, "kind": "workspace-skill"},
                },
                req_id=31,
            )
        )
        assert ok_pb is not None and ok_pb["result"]["isError"] is False
        pb_data = ok_pb["result"]["structuredContent"]["structured_content"]
        assert pb_data["kind"] == "workspace-skill"
        assert pb_data["source"] == "workspace"
        assert pb_data["sha256"] == approved_sha
        assert hashlib.sha256(pb_data["content"].encode("utf-8")).hexdigest() == approved_sha
    finally:
        srv.close()


def test_not_for_veto_practice_filter_and_tamper_fail_closed(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    srv = RaildeckMcpServer(tmp_path, profile="hot-cold")
    skill_id = "f5-irules-edge-guard"
    try:
        tr = srv.new_transport()
        _propose_via_mcp(tr, skill_id)
        _approve_in_workspace(tmp_path, skill_id, approver="grace")

        # Wrong practice filters it out cleanly in MCP discover_skills.
        miss_disc, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {
                    "name": "discover_skills",
                    "arguments": {"query": "irules", "practice": "grc-compliance-finops"},
                },
                req_id=17,
            )
        )
        assert miss_disc is not None
        assert miss_disc["result"]["structuredContent"]["structured_content"]["skills"] == []

        # Negative-constraint veto (`not_for`) blocks misfiring skills on stack or objective.
        ws_router = DomainSkillRouter(packs_loader=lambda: _CompetingPack())
        vetoed_stack = ws_router.route(
            RoutingRequest(
                "07-code", "builder", ("python", "rest", "frontend"), "build edge page",
                workspace_root=tmp_path,
            )
        )
        assert f"raildeck://skill/workspace/{skill_id}" not in vetoed_stack.skill_uris
        assert "raildeck://skill/generic-rest-pack" not in vetoed_stack.skill_uris

        vetoed_obj = ws_router.route(
            RoutingRequest(
                "07-code", "builder", ("python", "rest"), "run direct prod deploy now",
                workspace_root=tmp_path,
            )
        )
        assert f"raildeck://skill/workspace/{skill_id}" not in vetoed_obj.skill_uris

        # Post-approval disk tampering fails CLOSED in BOTH router and MCP resource/discovery.
        skill_file = tmp_path / ".raildeck" / "skills" / f"{skill_id}.md"
        skill_file.write_text(skill_file.read_text(encoding="utf-8") + "\n# TAMPERED\n", "utf-8")

        with caplog.at_level(logging.WARNING):
            tampered_routed = ws_router.route(
                RoutingRequest(
                    "07-code", "builder", ("python", "rest"), "irules", workspace_root=tmp_path
                )
            )
        assert f"raildeck://skill/workspace/{skill_id}" not in tampered_routed.skill_uris
        assert any("SHA-256" in r.message or "tamper" in r.message.lower() for r in caplog.records)

        tampered_read, _ = tr.handle_message(
            _rpc("resources/read", {"uri": f"raildeck://skill/workspace/{skill_id}"}, req_id=18)
        )
        assert tampered_read is not None
        assert tampered_read["error"]["data"]["permission_denied"] is True

        tampered_disc, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {
                    "name": "discover_skills",
                    "arguments": {"query": "irules", "practice": "platform-infra-netsec"},
                },
                req_id=19,
            )
        )
        assert tampered_disc is not None
        assert tampered_disc["result"]["structuredContent"]["structured_content"]["skills"] == []
    finally:
        srv.close()


def test_real_packs_not_for_and_practice_filtering_in_router(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if str(PACKS_SRC) not in sys.path:
        monkeypatch.syspath_prepend(str(PACKS_SRC))
    real_packs: Any = importlib.import_module("raildeck_packs.catalog")

    db = KernelDatabase(tmp_path / ".raildeck" / "kernel.sqlite3")
    try:
        store = WorkspaceSkillStore(db)
        synth = SkillSynthesizer(SynthesizerDeps(tmp_path, store))
        synth.propose_skill(
            SkillDraftRequest(
                skill_id="org-python-conventions",
                title="Org Python Conventions",
                practice="app-engineering",
                stage_ids=("07-code",),
                stack_tags=("python", "fastapi"),
                not_for=("frontend-css",),
            )
        )
        synth.approve_workspace_skill("org-python-conventions", approved_by="bob")

        router = DomainSkillRouter(packs_loader=lambda: real_packs)
        res = router.route(
            RoutingRequest(
                "07-code", "builder", ("python", "fastapi"), "implement fastapi service",
                workspace_root=tmp_path, practice="app-engineering", workspace_skill_store=store,
            )
        )
        assert res.packs_installed is True
        assert res.skill_uris[0] == "raildeck://skill/workspace/org-python-conventions"
        for doc in res.skills:
            if doc.source == "raildeck-packs":
                entry = (
                    real_packs.get_skill(doc.id)
                    if doc.kind == "skill"
                    else real_packs.get_specialist(doc.id)
                )
                assert entry["practice"] == "app-engineering"
    finally:
        db.close()
