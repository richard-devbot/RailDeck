"""Integration tests for MCP Cognitive Lens resources, stack routing, and CLI commands."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from raildeck.playbooks import COGNITIVE_LENS_IDS
from raildeck.surfaces.mcp.registry import HOT_TOOL_NAMES, TOOL_SPECS
from raildeck.surfaces.mcp.server import RaildeckMcpServer
from raildeck.surfaces.mcp.transport import JSONRPC_INVALID_PARAMS

pytestmark = pytest.mark.integration


def _rpc(method: str, params: dict[str, Any] | None = None, req_id: int = 1) -> dict[str, Any]:
    msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        msg["params"] = params
    return msg


def _rdk_cmd(*args: str) -> list[str]:
    rdk_bin = Path(sys.executable).parent / "rdk"
    if rdk_bin.is_file():
        return [str(rdk_bin), *args]
    return [sys.executable, "-m", "raildeck.surfaces.cli.app", *args]


def test_mcp_lens_resources_templates_and_483_denial(tmp_path: Path) -> None:
    srv = RaildeckMcpServer(tmp_path, profile="hot-cold")
    try:
        tr = srv.new_transport()
        # Still 28 total tools and 5 hot tools (zero tool bloat).
        hot_list, _ = tr.handle_message(_rpc("tools/list", req_id=1))
        assert hot_list is not None
        assert tuple(t["name"] for t in hot_list["result"]["tools"]) == HOT_TOOL_NAMES
        assert len(TOOL_SPECS) == 29

        # Resource templates include Cognitive Lens URI template.
        tpl_resp, _ = tr.handle_message(_rpc("resources/templates/list", req_id=2))
        assert tpl_resp is not None
        templates = {t["uriTemplate"] for t in tpl_resp["result"]["resourceTemplates"]}
        assert "raildeck://playbook/lens/{lens_id}" in templates

        # resources/list includes all 7 lenses and ZERO validator rubrics.
        res_list, _ = tr.handle_message(_rpc("resources/list", req_id=3))
        assert res_list is not None
        uris = {r["uri"] for r in res_list["result"]["resources"]}
        for lid in COGNITIVE_LENS_IDS:
            assert f"raildeck://playbook/lens/{lid}" in uris
        assert not any("/rubric/" in u for u in uris)

        # resources/read returns verified Markdown + stage_ids/roles metadata for every lens.
        for idx, lid in enumerate(COGNITIVE_LENS_IDS, start=10):
            uri = f"raildeck://playbook/lens/{lid}"
            resp, _ = tr.handle_message(_rpc("resources/read", {"uri": uri}, req_id=idx))
            assert resp is not None and "result" in resp
            item = resp["result"]["contents"][0]
            assert item["mimeType"] == "text/markdown"
            assert item["_meta"]["kind"] == "lens"
            assert item["_meta"]["id"] == lid
            assert item["_meta"]["stage_ids"]
            assert item["_meta"]["roles"]
            digest = hashlib.sha256(item["text"].encode("utf-8")).hexdigest()
            assert item["_meta"]["sha256"] == digest

        # #483 rubric denial still enforced.
        rubric_uri = "raildeck://playbook/rubric/12-security-threat-model"
        denied, _ = tr.handle_message(_rpc("resources/read", {"uri": rubric_uri}, req_id=50))
        assert denied is not None
        assert denied["error"]["code"] == JSONRPC_INVALID_PARAMS
        assert denied["error"]["data"]["rule_id"] == "RUBRIC_ISOLATION"
        assert not srv.runtime.is_initialized
    finally:
        srv.close()


def test_mcp_stack_aware_recommendations_on_run_status_task_detail_and_playbook_tools(
    tmp_path: Path,
) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "api"\ndependencies = ["fastapi", "psycopg"]\n',
        encoding="utf-8",
    )
    (tmp_path / "Dockerfile").write_text("FROM python:3.12\n", encoding="utf-8")

    srv = RaildeckMcpServer(tmp_path, profile="full")
    try:
        tr = srv.new_transport()
        created, _ = tr.handle_message(
            _rpc(
                "tasks/create",
                {
                    "runId": "run-lens-route",
                    "stage": "07-code",
                    "role": "builder",
                    "title": "Implement FastAPI health endpoint",
                },
                req_id=1,
            )
        )
        assert created is not None
        task_id = created["result"]["taskId"]

        # Hot tool `run_status` emits detected_stack_tags + recommended lens/skill URIs!
        st_args = {"name": "run_status", "arguments": {"run_id": "run-lens-route"}}
        st_resp, _ = tr.handle_message(_rpc("tools/call", st_args, req_id=2))
        assert st_resp is not None
        st = st_resp["result"]["structuredContent"]["structured_content"]
        assert {"python", "fastapi", "postgres", "docker"} <= set(st["detected_stack_tags"])
        assert st["recommended_lens_uris"] == ["raildeck://playbook/lens/tdd-verification-loop"]
        assert st["recommended_skill_uris"]

        # `task_detail` emits the same lightweight URI pointers scoped to the task!
        td_resp, _ = tr.handle_message(
            _rpc("tools/call", {"name": "task_detail", "arguments": {"task_id": task_id}}, req_id=3)
        )
        assert td_resp is not None
        td = td_resp["result"]["structuredContent"]["structured_content"]
        assert td["recommended_lens_uris"] == ["raildeck://playbook/lens/tdd-verification-loop"]
        assert "python" in td["detected_stack_tags"]

        # `get_stage_playbook` emits recommendations and preserves #483 rubric isolation!
        gp_resp, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {
                    "name": "get_stage_playbook",
                    "arguments": {"stage_id": "12-security-threat-model", "role": "builder"},
                },
                req_id=4,
            )
        )
        assert gp_resp is not None
        gp = gp_resp["result"]["structuredContent"]["structured_content"]
        assert gp["rubric_included"] is False
        assert gp["recommended_lens_uris"] == ["raildeck://playbook/lens/cso-security-audit"]

        # `get_skill_playbook` supports `kind="lens"` directly!
        gl_resp, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {
                    "name": "get_skill_playbook",
                    "arguments": {"skill_id": "canary-release-check", "kind": "lens"},
                },
                req_id=5,
            )
        )
        assert gl_resp is not None
        gl = gl_resp["result"]["structuredContent"]["structured_content"]
        assert gl["kind"] == "lens"
        assert gl["source"] == "core"
        assert gl["uri"] == "raildeck://playbook/lens/canary-release-check"
        assert "anti-flap" in gl["content"].lower()

        # `discover_skills` locates lenses on keyword search!
        ds_args = {"name": "discover_skills", "arguments": {"query": "canary"}}
        ds_resp, _ = tr.handle_message(_rpc("tools/call", ds_args, req_id=6))
        assert ds_resp is not None
        ds = ds_resp["result"]["structuredContent"]["structured_content"]
        assert any(s["id"] == "canary-release-check" and s["kind"] == "lens" for s in ds["skills"])
    finally:
        srv.close()


def test_cli_playbook_lenses_adopt_stack_tags_and_cold_start(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "x"\ndependencies = ["django"]\n',
        encoding="utf-8",
    )
    (tmp_path / "Dockerfile").write_text("FROM python:3.12\n", encoding="utf-8")

    t0 = time.perf_counter()
    help_proc = subprocess.run(
        _rdk_cmd("playbook", "lenses", "--help"),
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_proc.returncode == 0, help_proc.stderr
    assert (time.perf_counter() - t0) * 1000.0 < 500.0

    lenses_proc = subprocess.run(
        _rdk_cmd("playbook", "lenses", "--json"), capture_output=True, text=True, check=False
    )
    assert lenses_proc.returncode == 0, lenses_proc.stderr
    lenses_data = json.loads(lenses_proc.stdout)
    assert lenses_data["ok"] is True and lenses_data["count"] == 7

    stage_lenses = subprocess.run(
        _rdk_cmd("playbook", "lenses", "--stage", "09-deployment", "--json"),
        capture_output=True,
        text=True,
        check=False,
    )
    assert stage_lenses.returncode == 0
    assert [x["id"] for x in json.loads(stage_lenses.stdout)["lenses"]] == ["canary-release-check"]

    show_lens = subprocess.run(
        _rdk_cmd("playbook", "show", "office-hours", "--json"),
        capture_output=True,
        text=True,
        check=False,
    )
    assert show_lens.returncode == 0
    show_data = json.loads(show_lens.stdout)
    assert show_data["kind"] == "lens"
    assert show_data["uri"] == "raildeck://playbook/lens/office-hours"

    adopt_proc = subprocess.run(
        _rdk_cmd("adopt", "--workspace", str(tmp_path), "--json"),
        capture_output=True,
        text=True,
        check=False,
    )
    assert adopt_proc.returncode == 0, adopt_proc.stderr
    adopt_data = json.loads(adopt_proc.stdout)
    assert {"python", "django", "rest", "docker"} <= set(adopt_data["detected_stack_tags"])
    assert "tdd-verification-loop" in adopt_data["recommended_lenses"]
    # Headless python/django workspace skips design-ux-review in default adopt recommendations.
    assert "design-ux-review" not in adopt_data["recommended_lenses"]
