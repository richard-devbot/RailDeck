"""Phase 13 live E2E tests: stack probe, lens routing, progressive budget, MCP & CI gate."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from raildeck.playbooks import COGNITIVE_LENS_IDS
from raildeck.runtime.context import (
    ContextCompiler,
    ContextCompileRequest,
    DomainSkillRouter,
    RoutingRequest,
)
from raildeck.runtime.stages.stack_probe import probe_stack
from raildeck.surfaces.mcp.server import RaildeckMcpServer
from raildeck.surfaces.mcp.transport import JSONRPC_INVALID_PARAMS

pytestmark = pytest.mark.live
_REPO_ROOT = Path(__file__).resolve().parents[3]


def _rpc(method: str, params: dict[str, Any] | None = None, req_id: int = 1) -> dict[str, Any]:
    msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        msg["params"] = params
    return msg


def _seed_polyglot_workspace(ws: Path) -> None:
    (ws / "pyproject.toml").write_text(
        '[project]\nname = "svc"\ndependencies = ["fastapi", "psycopg", "cryptography"]\n',
        encoding="utf-8",
    )
    (ws / "package.json").write_text(
        json.dumps({"dependencies": {"react": "^19.0.0", "next": "^15.0.0"}}),
        encoding="utf-8",
    )
    (ws / "Dockerfile").write_text("FROM python:3.12-slim\n", encoding="utf-8")
    (ws / "k8s").mkdir(exist_ok=True)
    (ws / "k8s/Chart.yaml").write_text("apiVersion: v2\nname: svc\n", encoding="utf-8")
    (ws / ".raildeck").mkdir(exist_ok=True)
    (ws / ".raildeck/adopt_profile.json").write_text(
        json.dumps({"domain_vertical": "fintech", "stack_tags": ["terraform"]}),
        encoding="utf-8",
    )


def test_phase13_stack_probe_router_and_progressive_budget(tmp_path: Path) -> None:
    """Prove stack_probe -> DomainSkillRouter -> progressive Tier-2 -> Tier-1 -> URI-only."""
    _seed_polyglot_workspace(tmp_path)
    probe = probe_stack(tmp_path)
    expected = {
        "python", "fastapi", "postgres", "javascript", "react", "nextjs",
        "docker", "kubernetes", "helm", "terraform", "security", "compliance",
    }
    assert expected <= set(probe.stack_tags)
    assert probe.domain_vertical == "fintech"

    router = DomainSkillRouter()
    routed_code = router.route(RoutingRequest("07-code", "builder", probe.stack_tags, "FastAPI"))
    assert routed_code.lens_uris == ("raildeck://playbook/lens/tdd-verification-loop",)
    assert 1 <= len(routed_code.skill_uris) <= 2
    assert not any("/rubric/" in u for u in routed_code.lens_uris + routed_code.skill_uris)

    routed_deploy = router.route(
        RoutingRequest("09-deployment", "builder", probe.stack_tags, "Kubernetes rollout")
    )
    assert routed_deploy.lens_uris == ("raildeck://playbook/lens/canary-release-check",)

    compiler = ContextCompiler()
    req = ContextCompileRequest(
        run_id="run-p13-e2e",
        task_id="task-p13-07",
        stage_id="07-code",
        role="builder",
        task_objective="Implement FastAPI endpoint with strict validation",
        workspace_root=str(tmp_path),
    )
    full_pack = compiler.compile_request(req, routed_budget_tokens=16_000)
    full_lens = next(b for b in full_pack.context_blocks if b.kind == "cognitive_lens")
    assert "Pull full protocol via resources/read:" not in full_lens.text
    assert full_pack.recommended_lens_uris == ("raildeck://playbook/lens/tdd-verification-loop",)
    assert full_pack.recommended_skill_uris
    assert "python" in full_pack.detected_stack_tags

    tight_pack = compiler.compile_request(req, routed_budget_tokens=500)
    tight_lens = next(b for b in tight_pack.context_blocks if b.kind == "cognitive_lens")
    assert "Pull full protocol via resources/read: raildeck://playbook/lens/" in tight_lens.text
    assert tight_lens.tokens < full_lens.tokens
    tight_skills = [b for b in tight_pack.context_blocks if b.kind == "domain_skill"]
    assert len(tight_skills) <= len(tight_pack.recommended_skill_uris)
    assert tight_pack.recommended_lens_uris == full_pack.recommended_lens_uris
    assert tight_pack.recommended_skill_uris == full_pack.recommended_skill_uris


def test_phase13_mcp_lens_routing_resources_and_483_denial(tmp_path: Path) -> None:
    """Prove MCP run_status, task_detail, resources/read (lens/*), and #483 rubric denial."""
    _seed_polyglot_workspace(tmp_path)
    srv = RaildeckMcpServer(tmp_path, profile="full")
    try:
        tr = srv.new_transport()
        created, _ = tr.handle_message(
            _rpc(
                "tasks/create",
                {
                    "runId": "run-p13-mcp",
                    "stage": "07-code",
                    "role": "builder",
                    "title": "Build FastAPI + Docker service",
                },
                req_id=1,
            )
        )
        assert created is not None
        task_id = created["result"]["taskId"]

        st_resp, _ = tr.handle_message(
            _rpc("tools/call", {"name": "run_status", "arguments": {"run_id": "run-p13-mcp"}}, 2)
        )
        assert st_resp is not None
        st = st_resp["result"]["structuredContent"]["structured_content"]
        assert {"python", "docker", "kubernetes"} <= set(st["detected_stack_tags"])
        assert st["recommended_lens_uris"] == ["raildeck://playbook/lens/tdd-verification-loop"]
        assert st["recommended_skill_uris"]

        td_resp, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {"name": "task_detail", "arguments": {"run_id": "run-p13-mcp", "task_id": task_id}},
                3,
            )
        )
        assert td_resp is not None
        td = td_resp["result"]["structuredContent"]["structured_content"]
        assert td["recommended_lens_uris"] == ["raildeck://playbook/lens/tdd-verification-loop"]

        for idx, lid in enumerate(COGNITIVE_LENS_IDS, start=10):
            uri = f"raildeck://playbook/lens/{lid}"
            rd, _ = tr.handle_message(_rpc("resources/read", {"uri": uri}, idx))
            assert rd is not None and "result" in rd
            item = rd["result"]["contents"][0]
            assert item["_meta"]["kind"] == "lens"
            assert item["_meta"]["id"] == lid
            assert "## Stop" in item["text"]

        denied, _ = tr.handle_message(
            _rpc("resources/read", {"uri": "raildeck://playbook/rubric/07-code"}, 99)
        )
        assert denied is not None
        assert denied["error"]["code"] == JSONRPC_INVALID_PARAMS
        assert denied["error"]["data"]["rule_id"] == "RUBRIC_ISOLATION"
    finally:
        srv.close()


def test_phase13_verify_playbooks_gate_passes_all_core_and_pack_mds() -> None:
    """Prove Gate #11 passes with 0 errors across all 47 core + 154 pack MDs."""
    pb_root = _REPO_ROOT / "src/raildeck/playbooks"
    core_mds = list(pb_root.rglob("*.md"))
    assert len(core_mds) == 47

    packs_content = _REPO_ROOT / "packages/packs/src/raildeck_packs/content"
    pack_mds = list(packs_content.rglob("*.md"))
    assert len(pack_mds) == 154

    proc = subprocess.run(
        [
            sys.executable,
            str(_REPO_ROOT / "scripts/verify/verify_playbooks.py"),
            "--root",
            str(_REPO_ROOT),
            "--include-packs",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["ok"] is True
    assert payload["error_count"] == 0
    assert payload["warn_count"] == 0
