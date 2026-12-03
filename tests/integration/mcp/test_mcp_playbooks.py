"""Integration tests for Phase 10 JIT MCP playbook resources, 3 cold tools, and rdk CLI."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from raildeck.surfaces.mcp import catalog as mcp_catalog
from raildeck.surfaces.mcp.registry import HOT_TOOL_NAMES, TOOL_SPECS
from raildeck.surfaces.mcp.server import RaildeckMcpServer
from raildeck.surfaces.mcp.transport import JSONRPC_INVALID_PARAMS

REPO_ROOT = Path(__file__).resolve().parents[3]
PACKS_SRC = REPO_ROOT / "packages" / "packs" / "src"

pytestmark = pytest.mark.integration


def _rpc(method: str, params: dict[str, Any] | None = None, req_id: int = 1) -> dict[str, Any]:
    msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        msg["params"] = params
    return msg


def _wire_bytes(obj: Any) -> int:
    return len(json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def _rdk_cmd(*args: str) -> list[str]:
    rdk_bin = Path(sys.executable).parent / "rdk"
    if rdk_bin.is_file():
        return [str(rdk_bin), *args]
    return [sys.executable, "-m", "raildeck.surfaces.cli.app", *args]


def _with_packs_path(monkeypatch: pytest.MonkeyPatch) -> None:
    if PACKS_SRC.is_dir() and str(PACKS_SRC) not in sys.path:
        monkeypatch.syspath_prepend(str(PACKS_SRC))


def test_hot_cold_savings_over_97_pct_and_resources_list_lazy(tmp_path: Path) -> None:
    hot_srv = RaildeckMcpServer(tmp_path, profile="hot-cold")
    full_srv = RaildeckMcpServer(tmp_path, profile="full")
    try:
        hot_tr = hot_srv.new_transport()
        full_tr = full_srv.new_transport()

        init_resp, _ = hot_tr.handle_message(_rpc("initialize", req_id=1))
        assert init_resp is not None
        assert init_resp["result"]["capabilities"]["resources"] == {
            "subscribe": False,
            "listChanged": False,
        }

        hot_list, _ = hot_tr.handle_message(_rpc("tools/list", req_id=2))
        full_list, _ = full_tr.handle_message(_rpc("tools/list", req_id=2))
        assert hot_list is not None and full_list is not None
        assert tuple(t["name"] for t in hot_list["result"]["tools"]) == HOT_TOOL_NAMES
        assert len(full_list["result"]["tools"]) == len(TOOL_SPECS) == 28

        reduction = 1.0 - (_wire_bytes(hot_list["result"]) / _wire_bytes(full_list["result"]))
        assert reduction >= 0.97, f"Expected >=97% upfront reduction, got {reduction:.4%}"

        res_list, _ = hot_tr.handle_message(_rpc("resources/list", req_id=3))
        assert res_list is not None
        uris = {r["uri"] for r in res_list["result"]["resources"]}
        assert "raildeck://playbook/operating-standard" in uris
        assert "raildeck://playbook/core/builder" in uris
        assert "raildeck://playbook/stage/07-code" in uris
        assert "raildeck://skill/security-owasp" in uris
        assert not any("/rubric/" in u for u in uris)
        # Listing tools and resources must never materialize SQLite kernel state.
        assert not hot_srv.runtime.is_initialized
    finally:
        hot_srv.close()
        full_srv.close()


def test_resources_read_playbooks_and_rubric_anti_leak_denial(tmp_path: Path) -> None:
    srv = RaildeckMcpServer(tmp_path, profile="hot-cold")
    try:
        tr = srv.new_transport()
        for uri in (
            "raildeck://playbook/operating-standard",
            "raildeck://playbook/core/builder",
            "raildeck://playbook/stage/07-code",
            "raildeck://playbook/stage/07-code.initial",
            "raildeck://skill/security-owasp",
        ):
            resp, _ = tr.handle_message(_rpc("resources/read", {"uri": uri}, req_id=10))
            assert resp is not None and "result" in resp
            item = resp["result"]["contents"][0]
            assert item["mimeType"] == "text/markdown"
            assert len(item["text"]) > 100
            digest = hashlib.sha256(item["text"].encode("utf-8")).hexdigest()
            assert item["_meta"]["sha256"] == digest

        # #483 anti-leak isolation: builder MCP resources/read MUST deny validator rubrics.
        denied, _ = tr.handle_message(
            _rpc("resources/read", {"uri": "raildeck://playbook/rubric/07-code"}, req_id=11)
        )
        assert denied is not None
        assert denied["error"]["code"] == JSONRPC_INVALID_PARAMS
        assert denied["error"]["data"]["permission_denied"] is True
        assert denied["error"]["data"]["rule_id"] == "RUBRIC_ISOLATION"

        invalid, _ = tr.handle_message(
            _rpc("resources/read", {"uri": "raildeck://playbook/stage/99-unknown"}, req_id=12)
        )
        assert invalid is not None
        assert invalid["error"]["code"] == JSONRPC_INVALID_PARAMS
        assert not srv.runtime.is_initialized
    finally:
        srv.close()


def test_cold_playbook_tools_and_role_based_rubric_isolation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    srv = RaildeckMcpServer(tmp_path, profile="hot-cold")
    try:
        tr = srv.new_transport()
        # Cold tool rejected before discovery with self-healing hint.
        cold_err, _ = tr.handle_message(
            _rpc("tools/call", {"name": "get_stage_playbook", "arguments": {"stage_id": "07-code"}})
        )
        assert cold_err is not None and cold_err["error"]["code"] == JSONRPC_INVALID_PARAMS
        assert 'names: ["get_stage_playbook"]' in cold_err["error"]["message"]

        disc, notes = tr.handle_message(
            _rpc(
                "tools/call",
                {
                    "name": "discover_tools",
                    "arguments": {
                        "names": ["get_stage_playbook", "discover_skills", "get_skill_playbook"]
                    },
                },
                req_id=2,
            )
        )
        assert disc is not None and disc["result"]["isError"] is False
        assert notes == [{"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}]

        # Builder gets stage playbook WITHOUT validator rubric (#483).
        b_resp, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {
                    "name": "get_stage_playbook",
                    "arguments": {"stage_id": "07-code", "role": "builder"},
                },
                req_id=3,
            )
        )
        assert b_resp is not None and b_resp["result"]["isError"] is False
        b_data = b_resp["result"]["structuredContent"]["structured_content"]
        assert b_data["stage_id"] == "07-code"
        assert b_data["playbook_uri"] == "raildeck://playbook/stage/07-code"
        assert b_data["rubric_included"] is False
        assert "rubric" not in b_data
        assert b_data["operating_standard"]["uri"] == "raildeck://playbook/operating-standard"

        # Builder session attempting to spoof role="validator" MUST NOT unlock #483 rubric.
        spoof_resp, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {
                    "name": "get_stage_playbook",
                    "arguments": {"stage_id": "07-code.final", "role": "validator"},
                },
                req_id=4,
            )
        )
        assert spoof_resp is not None and spoof_resp["result"]["isError"] is False
        spoof_data = spoof_resp["result"]["structuredContent"]["structured_content"]
        assert spoof_data["rubric_included"] is False
        assert "rubric" not in spoof_data

        # Server-pinned validator session receives the independent validator rubric.
        val_server = RaildeckMcpServer(tmp_path, session_role="validator")
        try:
            v_tr = val_server.new_transport()
            v_tr.handle_message(
                _rpc(
                    "tools/call",
                    {"name": "discover_tools", "arguments": {"names": ["get_stage_playbook"]}},
                    req_id=40,
                )
            )
            v_resp, _ = v_tr.handle_message(
                _rpc(
                    "tools/call",
                    {
                        "name": "get_stage_playbook",
                        "arguments": {"stage_id": "07-code.final", "role": "validator"},
                    },
                    req_id=41,
                )
            )
            assert v_resp is not None and v_resp["result"]["isError"] is False
            v_data = v_resp["result"]["structuredContent"]["structured_content"]
            assert v_data["stage_id"] == "07-code"
            assert v_data["rubric_included"] is True
            assert v_data["rubric"]["uri"] == "raildeck://playbook/rubric/07-code"
            assert len(v_data["rubric"]["content"]) > 100
        finally:
            val_server.close()

        # Graceful behavior when optional raildeck_packs is NOT installed.
        monkeypatch.setattr(mcp_catalog, "load_optional_packs_catalog", lambda: None)
        no_packs, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {"name": "discover_skills", "arguments": {"query": "security", "limit": 10}},
                req_id=5,
            )
        )
        assert no_packs is not None
        np_data = no_packs["result"]["structuredContent"]["structured_content"]
        assert np_data["packs_installed"] is False
        assert any(s["id"] == "security-owasp" for s in np_data["skills"])

        core_skill, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {"name": "get_skill_playbook", "arguments": {"skill_id": "security-owasp"}},
                req_id=6,
            )
        )
        assert core_skill is not None
        cs_data = core_skill["result"]["structuredContent"]["structured_content"]
        assert cs_data["source"] == "core"
        assert len(cs_data["content"]) > 200
    finally:
        srv.close()


def test_optional_raildeck_packs_mcp_tools_and_resources(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _with_packs_path(monkeypatch)
    srv = RaildeckMcpServer(tmp_path, profile="full")
    try:
        tr = srv.new_transport()
        disc, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {"name": "discover_skills", "arguments": {"query": "security", "limit": 10}},
                req_id=20,
            )
        )
        assert disc is not None
        d_data = disc["result"]["structuredContent"]["structured_content"]
        assert d_data["packs_installed"] is True
        assert d_data["count"] >= 2

        comp, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {
                    "name": "get_skill_playbook",
                    "arguments": {"skill_id": "iso-42001", "kind": "compliance"},
                },
                req_id=21,
            )
        )
        assert comp is not None
        c_data = comp["result"]["structuredContent"]["structured_content"]
        assert c_data["source"] == "raildeck-packs"
        assert c_data["kind"] == "compliance"
        assert "ISO" in c_data["content"]

        res_comp, _ = tr.handle_message(
            _rpc(
                "resources/read",
                {"uri": "raildeck://playbook/compliance/compliance-iso-42001"},
                req_id=22,
            )
        )
        assert res_comp is not None
        assert res_comp["result"]["contents"][0]["mimeType"] == "text/markdown"
        assert "ISO" in res_comp["result"]["contents"][0]["text"]

        # Review fix #1: non-compliance packs (e.g. drift-detection) must not emit compliance URIs.
        drift_resp, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {"name": "discover_skills", "arguments": {"query": "drift", "limit": 10}},
                req_id=23,
            )
        )
        assert drift_resp is not None
        drift_hits = drift_resp["result"]["structuredContent"]["structured_content"]["skills"]
        assert not any(
            h["uri"] == "raildeck://playbook/compliance/drift-detection" for h in drift_hits
        )
        for hit in drift_hits:
            read_hit, _ = tr.handle_message(
                _rpc("resources/read", {"uri": hit["uri"]}, req_id=24)
            )
            assert read_hit is not None and "result" in read_hit

        # Review fix #2: stage filter applies to core skills and leaves room for raildeck-packs.
        stage_args = {"query": "", "stage": "08-testing", "limit": 5}
        stage_resp, _ = tr.handle_message(
            _rpc("tools/call", {"name": "discover_skills", "arguments": stage_args}, req_id=25)
        )
        assert stage_resp is not None
        stage_hits = stage_resp["result"]["structuredContent"]["structured_content"]["skills"]
        assert len(stage_hits) == 5
        core_ids = {h["id"] for h in stage_hits if h["source"] == "core"}
        pack_hits = [h for h in stage_hits if h["source"] == "raildeck-packs"]
        assert core_ids <= {"investigate", "qa-only"}
        assert len(pack_hits) >= 3
        assert all("08-testing" in h["stage_ids"] for h in stage_hits)
    finally:
        srv.close()


def test_run_status_and_task_detail_include_playbook_uri(tmp_path: Path) -> None:
    srv = RaildeckMcpServer(tmp_path, profile="full")
    try:
        tr = srv.new_transport()
        created, _ = tr.handle_message(
            _rpc(
                "tasks/create",
                {
                    "runId": "run-pb-uri",
                    "stage": "07-code",
                    "role": "builder",
                    "title": "Implement feature",
                },
                req_id=30,
            )
        )
        assert created is not None
        task_id = created["result"]["taskId"]

        st_resp, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {"name": "run_status", "arguments": {"run_id": "run-pb-uri"}},
                req_id=31,
            )
        )
        assert st_resp is not None
        st_data = st_resp["result"]["structuredContent"]["structured_content"]
        assert st_data["playbook_uri"] == "raildeck://playbook/stage/07-code"

        td_resp, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {"name": "task_detail", "arguments": {"task_id": task_id}},
                req_id=32,
            )
        )
        assert td_resp is not None
        td_data = td_resp["result"]["structuredContent"]["structured_content"]
        assert td_data["playbook_uri"] == "raildeck://playbook/stage/07-code"
    finally:
        srv.close()


def test_cli_playbook_and_packs_subcommands_and_cold_start() -> None:
    t0 = time.perf_counter()
    help_proc = subprocess.run(
        _rdk_cmd("playbook", "--help"),
        capture_output=True,
        text=True,
        check=False,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert help_proc.returncode == 0, help_proc.stderr
    assert elapsed_ms < 500.0

    pb_list = subprocess.run(
        _rdk_cmd("playbook", "list", "--json"), capture_output=True, text=True, check=False
    )
    assert pb_list.returncode == 0, pb_list.stderr
    listed = json.loads(pb_list.stdout)
    assert listed["ok"] is True and listed["count"] == 32

    pb_builder = subprocess.run(
        _rdk_cmd("playbook", "show", "07-code", "--role", "builder", "--json"),
        capture_output=True,
        text=True,
        check=False,
    )
    assert pb_builder.returncode == 0
    assert json.loads(pb_builder.stdout)["rubric_included"] is False

    pb_validator = subprocess.run(
        _rdk_cmd("playbook", "show", "07-code", "--role", "validator", "--json"),
        capture_output=True,
        text=True,
        check=False,
    )
    assert pb_validator.returncode == 0
    assert json.loads(pb_validator.stdout)["rubric_included"] is True

    pb_denied = subprocess.run(
        _rdk_cmd(
            "playbook", "show", "raildeck://playbook/rubric/07-code", "--role", "builder", "--json"
        ),
        capture_output=True,
        text=True,
        check=False,
    )
    assert pb_denied.returncode == 1
    assert json.loads(pb_denied.stdout)["ok"] is False

    env = dict(os.environ)
    env["PYTHONPATH"] = f"{PACKS_SRC}{os.pathsep}{env.get('PYTHONPATH', '')}".rstrip(os.pathsep)
    pk_search = subprocess.run(
        _rdk_cmd("packs", "search", "security", "--json"),
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert pk_search.returncode == 0, pk_search.stderr
    assert json.loads(pk_search.stdout)["count"] >= 1

    pk_show = subprocess.run(
        _rdk_cmd("packs", "show", "iso-42001", "--kind", "compliance", "--json"),
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert pk_show.returncode == 0, pk_show.stderr
    assert "ISO" in json.loads(pk_show.stdout)["content"]

    # Generated plugin SKILL.md and AGENTS.md stay within size caps and include JIT playbook guide.
    ag_skill = REPO_ROOT / "plugins" / "antigravity" / "skills" / "raildeck" / "SKILL.md"
    ag_rules = REPO_ROOT / "plugins" / "antigravity" / "rules" / "AGENTS.md"
    assert ag_skill.stat().st_size <= 12_288
    assert ag_rules.stat().st_size <= 8_192
    assert "raildeck://playbook/stage/" in ag_skill.read_text(encoding="utf-8")
    assert "get_stage_playbook" in ag_rules.read_text(encoding="utf-8")
