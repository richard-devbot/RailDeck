"""Comprehensive unit tests for Raildeck Hot/Cold MCP Server (stdio + Streamable HTTP)."""

from __future__ import annotations

import asyncio
import io
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import ResourceConstraintError
from raildeck.surfaces.mcp.catalog import (
    DEFAULT_CATALOG_PATH,
    DISCOVERY_REFRESH_GUIDANCE,
    CatalogConfig,
    CatalogIntegrityError,
    DeferredMcpCatalog,
    ProgressiveCatalog,
)
from raildeck.surfaces.mcp.registry import (
    HOT_TOOL_NAMES,
    HUMAN_ONLY_FORBIDDEN_TOOLS,
    TOOL_FAMILIES,
    TOOL_REGISTRY,
    TOOL_SPECS,
)
from raildeck.surfaces.mcp.server import (
    RaildeckMcpServer,
    StreamableHttpApp,
    serve_stdio_streams,
    start_http_server,
)
from raildeck.surfaces.mcp.transport import GATE_REVIEW_UI_URI, JSONRPC_INVALID_PARAMS


def _rpc(method: str, params: dict[str, Any] | None = None, req_id: int = 1) -> dict[str, Any]:
    msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        msg["params"] = params
    return msg


def _wire_bytes(obj: Any) -> int:
    return len(json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


@pytest.mark.unit
def test_hot_cold_cuts_tools_list_bytes_by_at_least_95_percent(tmp_path: Path) -> None:
    hot_server = RaildeckMcpServer(tmp_path, profile="hot-cold")
    full_server = RaildeckMcpServer(tmp_path, profile="full")
    try:
        hot_transport = hot_server.new_transport()
        full_transport = full_server.new_transport()

        init_resp, _ = hot_transport.handle_message(_rpc("initialize"))
        assert init_resp is not None and init_resp["result"]["serverInfo"]["name"] == "raildeck"
        hot_resp, _ = hot_transport.handle_message(_rpc("tools/list", req_id=2))
        full_resp, _ = full_transport.handle_message(_rpc("tools/list", req_id=2))

        assert hot_resp is not None and full_resp is not None
        hot_tools = hot_resp["result"]["tools"]
        full_tools = full_resp["result"]["tools"]
        assert tuple(t["name"] for t in hot_tools) == HOT_TOOL_NAMES
        assert len(full_tools) >= 21
        assert len(full_tools) == len(TOOL_SPECS)

        hot_bytes = _wire_bytes(hot_resp["result"])
        full_bytes = _wire_bytes(full_resp["result"])
        reduction = 1.0 - (hot_bytes / full_bytes)
        assert reduction >= 0.95, f"Expected >=95% reduction, got {reduction:.4%}"
        # Deferred startup: initialize + tools/list must never materialize SQLite/kernel runtime.
        assert not hot_server.runtime.is_initialized
        assert not full_server.runtime.is_initialized
    finally:
        hot_server.close()
        full_server.close()


@pytest.mark.unit
def test_deferred_catalog_initialize_and_list_avoid_kernel_imports() -> None:
    script = (
        "import sys; "
        "from pathlib import Path; "
        "from raildeck.surfaces.mcp.server import RaildeckMcpServer; "
        "srv = RaildeckMcpServer(Path('.'), profile='hot-cold'); "
        "tr = srv.new_transport(); "
        "tr.handle_message({'jsonrpc':'2.0','id':1,'method':'initialize'}); "
        "tr.handle_message({'jsonrpc':'2.0','id':2,'method':'tools/list'}); "
        "heavy = ('raildeck.kernel', 'raildeck.runtime'); "
        "loaded = [m for m in sys.modules if m.startswith(heavy)]; "
        "assert not loaded, f'Heavy modules eagerly imported: {loaded}'"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


@pytest.mark.unit
def test_catalog_sha256_integrity_detects_tampering(tmp_path: Path) -> None:
    tampered_json = tmp_path / "mcp_catalog.json"
    tampered_sha = tmp_path / "mcp_catalog.sha256"
    shutil.copy2(DEFAULT_CATALOG_PATH, tampered_json)
    shutil.copy2(DEFAULT_CATALOG_PATH.with_suffix(".sha256"), tampered_sha)

    valid = DeferredMcpCatalog.load(tampered_json)
    assert len(valid.all_tools()) == len(TOOL_SPECS)

    raw = tampered_json.read_text(encoding="utf-8")
    tampered_json.write_text(raw.replace("run_status", "run_statuz", 1), encoding="utf-8")
    with pytest.raises(CatalogIntegrityError):
        DeferredMcpCatalog.load(tampered_json)


@pytest.mark.unit
def test_discover_tools_search_and_atomic_batch_load(tmp_path: Path) -> None:
    server = RaildeckMcpServer(tmp_path, profile="hot-cold")
    try:
        tr = server.new_transport()
        search_args = {"query": "tasks", "offset": 0, "limit": 2}
        search_resp, search_notes = tr.handle_message(
            _rpc("tools/call", {"name": "discover_tools", "arguments": search_args}, req_id=10)
        )
        assert search_resp is not None
        search_sc = search_resp["result"]["structuredContent"]
        assert search_sc["mode"] == "search"
        assert len(search_sc["tools"]) == 2
        assert search_sc["refresh_guidance"] == DISCOVERY_REFRESH_GUIDANCE
        assert all(len(t["description"]) <= 240 for t in search_sc["tools"])
        assert all("input_schema" in t for t in search_sc["tools"])
        assert search_notes == [{"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}]

        bad_args = {"names": ["list_gates"], "query": "gates"}
        bad_mode, _ = tr.handle_message(
            _rpc("tools/call", {"name": "discover_tools", "arguments": bad_args}, req_id=11)
        )
        assert bad_mode is not None and bad_mode["error"]["code"] == JSONRPC_INVALID_PARAMS

        before_enabled = {t.name for t in tr.catalog.advertised_tools()}
        atomic_fail, atomic_notes = tr.handle_message(
            _rpc(
                "tools/call",
                {
                    "name": "discover_tools",
                    "arguments": {"names": ["list_gates", "totally_fake_tool"]},
                },
                req_id=12,
            )
        )
        assert atomic_fail is not None and atomic_fail["error"]["code"] == JSONRPC_INVALID_PARAMS
        assert atomic_notes == []
        assert {t.name for t in tr.catalog.advertised_tools()} == before_enabled
        assert tr.catalog.is_unloaded_cold("list_gates")

        batch_args = {"names": ["list_gates", "budget_summary"]}
        batch_resp, batch_notes = tr.handle_message(
            _rpc("tools/call", {"name": "discover_tools", "arguments": batch_args}, req_id=13)
        )
        assert batch_resp is not None
        batch_sc = batch_resp["result"]["structuredContent"]
        assert batch_sc["mode"] == "names"
        assert batch_sc["refresh_guidance"] == DISCOVERY_REFRESH_GUIDANCE
        assert sorted(batch_sc["newly_enabled"]) == ["budget_summary", "list_gates"]
        assert batch_notes == [{"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}]
        assert tr.catalog.is_enabled("list_gates")
        assert tr.catalog.is_enabled("budget_summary")
        loaded_by_name = {t["name"]: t for t in batch_sc["tools"]}
        expected_desc = TOOL_REGISTRY["budget_summary"].description
        assert loaded_by_name["budget_summary"]["description"] == expected_desc
    finally:
        server.close()


@pytest.mark.unit
def test_discover_tools_budget_precheck_blocks_visibility_mutation() -> None:
    deferred = DeferredMcpCatalog.load()
    catalog = ProgressiveCatalog(
        deferred,
        config=CatalogConfig(profile="hot-cold", result_budget_bytes=4096),
        env={},
    )
    before = {t.name for t in catalog.advertised_tools()}
    with pytest.raises(ResourceConstraintError) as exc_info:
        catalog.discover_tools(
            {
                "names": [
                    "list_tasks",
                    "task_detail",
                    "list_attempts",
                    "dag_readiness",
                    "run_summary",
                    "store_evidence",
                ]
            }
        )
    assert exc_info.value.limit.effective_value == 4096
    assert {t.name for t in catalog.advertised_tools()} == before
    assert not catalog.consume_list_changed()


@pytest.mark.unit
def test_static_family_scoping_hides_out_of_scope_families(tmp_path: Path) -> None:
    server = RaildeckMcpServer(tmp_path, profile="hot-cold", families="core,workflow")
    try:
        tr = server.new_transport()
        assert tr.catalog.allowed_families == frozenset({"core", "workflow"})
        assert tr.catalog.is_in_scope("list_tasks")
        assert not tr.catalog.is_in_scope("budget_summary")

        search_resp, _ = tr.handle_message(
            _rpc("tools/call", {"name": "discover_tools", "arguments": {"query": "breaker"}})
        )
        assert search_resp is not None
        assert search_resp["result"]["structuredContent"]["tools"] == []

        budget_search, _ = tr.handle_message(
            _rpc("tools/call", {"name": "discover_tools", "arguments": {"query": "budget"}})
        )
        assert budget_search is not None
        found_names = {t["name"] for t in budget_search["result"]["structuredContent"]["tools"]}
        assert "budget_summary" not in found_names

        exact_args = {"names": ["budget_summary"]}
        exact_resp, _ = tr.handle_message(
            _rpc("tools/call", {"name": "discover_tools", "arguments": exact_args})
        )
        assert exact_resp is not None and exact_resp["error"]["code"] == JSONRPC_INVALID_PARAMS
    finally:
        server.close()


@pytest.mark.unit
def test_cold_tool_minus_32602_self_healing_and_typo_suggestions(tmp_path: Path) -> None:
    server = RaildeckMcpServer(tmp_path, profile="hot-cold")
    try:
        tr = server.new_transport()
        cold_err, _ = tr.handle_message(
            _rpc("tools/call", {"name": "list_gates", "arguments": {}}, req_id=20)
        )
        assert cold_err is not None
        assert cold_err["error"]["code"] == JSONRPC_INVALID_PARAMS
        assert cold_err["error"]["message"] == (
            "MCP tool list_gates is in scope but not loaded on this connection. "
            'Call discover_tools with names: ["list_gates"] to load it and read its '
            "input schema, then call it again."
        )

        disc_resp, notes = tr.handle_message(
            _rpc(
                "tools/call",
                {"name": "discover_tools", "arguments": {"names": ["list_gates"]}},
                req_id=21,
            )
        )
        assert disc_resp is not None and len(notes) == 1
        ok_resp, _ = tr.handle_message(
            _rpc("tools/call", {"name": "list_gates", "arguments": {}}, req_id=22)
        )
        assert ok_resp is not None
        assert ok_resp["result"]["isError"] is False
        inner = ok_resp["result"]["structuredContent"]["structured_content"]
        assert inner["human_only_mutations_banned"] is True

        typo_resp, _ = tr.handle_message(
            _rpc("tools/call", {"name": "run_statuz", "arguments": {}}, req_id=23)
        )
        assert typo_resp is not None
        assert typo_resp["error"]["code"] == JSONRPC_INVALID_PARAMS
        suggestions = typo_resp["error"]["data"]["suggestions"]
        assert 1 <= len(suggestions) <= 5
        assert suggestions[0] == "run_status"
    finally:
        server.close()


@pytest.mark.unit
def test_strict_human_only_mutation_ban_and_host_protected_broker_denial(tmp_path: Path) -> None:
    assert not (set(TOOL_REGISTRY) & HUMAN_ONLY_FORBIDDEN_TOOLS)
    deferred = DeferredMcpCatalog.load()
    assert not ({t.name for t in deferred.all_tools()} & HUMAN_ONLY_FORBIDDEN_TOOLS)

    server = RaildeckMcpServer(tmp_path, profile="full")
    try:
        tr = server.new_transport()
        for forbidden in (
            "approve_gate",
            "reject_gate",
            "relax_policy",
            "elevate_autonomy",
            "force_override",
            "authorize_secret",
        ):
            resp, _ = tr.handle_message(
                _rpc("tools/call", {"name": forbidden, "arguments": {}}, req_id=30)
            )
            assert resp is not None
            assert resp["error"]["code"] == JSONRPC_INVALID_PARAMS
            assert resp["error"]["data"]["human_only"] is True
            assert resp["error"]["data"]["rule_id"] in {
                "HUMAN_ONLY_MUTATION",
                "R6_UNREGISTERED_TOOL",
            }

        protected_resp, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {
                    "name": "store_evidence",
                    "arguments": {"raw_text": "attempt", "caller_input_path": ".git/config"},
                },
                req_id=31,
            )
        )
        assert protected_resp is not None
        assert protected_resp["result"]["isError"] is True
        assert protected_resp["result"]["structuredContent"]["decision"]["rule_id"] == (
            "HOST_PROTECTED_PATH"
        )
    finally:
        server.close()


@pytest.mark.unit
def test_over_64kib_evidence_never_refused_and_pages_round_trip(tmp_path: Path) -> None:
    server = RaildeckMcpServer(tmp_path, profile="hot-cold")
    try:
        tr = server.new_transport()
        load_args = {"names": ["store_evidence"]}
        tr.handle_message(_rpc("tools/call", {"name": "discover_tools", "arguments": load_args}))
        large_text = "".join(f"line-{i:05d}-raildeck-evidence-payload\n" for i in range(2200))
        assert len(large_text.encode("utf-8")) > 65_536

        stored_resp, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {"name": "store_evidence", "arguments": {"raw_text": large_text}},
                req_id=40,
            )
        )
        assert stored_resp is not None
        ev_id = stored_resp["result"]["structuredContent"]["structured_content"]["evidence_id"]
        assert ev_id.startswith("ev_")

        get_params = {"name": "get_evidence", "arguments": {"evidence_id": ev_id}}
        get_resp, _ = tr.handle_message(_rpc("tools/call", get_params, req_id=41))
        assert get_resp is not None
        assert _wire_bytes(get_resp) < 32_768
        page = get_resp["result"]["structuredContent"]
        assert page["evidence_id"] == ev_id
        assert page["truncated"] is True
        assert page["resource_link"] == f"raildeck://evidence/{ev_id}"
        assert any(
            block.get("type") == "resource_link"
            and block.get("uri") == f"raildeck://evidence/{ev_id}"
            for block in get_resp["result"]["content"]
        )

        chunks = [page["structured_content"]["preview"]]
        cursor = page["next_cursor"]
        while cursor is not None:
            assert cursor["tool"] == "inspect_evidence_view"
            next_params = {"name": cursor["tool"], "arguments": cursor["args"]}
            next_resp, _ = tr.handle_message(_rpc("tools/call", next_params, req_id=42))
            assert next_resp is not None
            assert _wire_bytes(next_resp) < 32_768
            next_page = next_resp["result"]["structuredContent"]
            chunks.append(next_page["structured_content"]["preview"])
            cursor = next_page["next_cursor"]

        assert "".join(chunks) == large_text

        res_resp, _ = tr.handle_message(
            _rpc("resources/read", {"uri": f"raildeck://evidence/{ev_id}"}, req_id=43)
        )
        assert res_resp is not None
        assert res_resp["result"]["contents"][0]["text"] == large_text
    finally:
        server.close()


@pytest.mark.unit
def test_mcp_tasks_lifecycle_and_resources(tmp_path: Path) -> None:
    server = RaildeckMcpServer(tmp_path, profile="hot-cold")
    try:
        tr = server.new_transport()
        created, _ = tr.handle_message(
            _rpc(
                "tasks/create",
                {"runId": "run-mcp-1", "stage": "verify", "role": "builder", "title": "Checks"},
                req_id=50,
            )
        )
        assert created is not None
        task_id = created["result"]["taskId"]
        assert created["result"]["status"] == "working"

        server.runtime.ensure()
        server.runtime._tasks.lease_task(task_id, "worker-1")
        server.runtime._mcp_tasks.suspend_for_input(task_id, "Awaiting G2 gate approval")

        fetched, _ = tr.handle_message(_rpc("tasks/get", {"taskId": task_id}, req_id=51))
        assert fetched is not None
        assert fetched["result"]["status"] == "inputRequired"
        assert fetched["result"]["kernelState"] == "input_required"

        listed, _ = tr.handle_message(_rpc("tasks/list", {"runId": "run-mcp-1"}, req_id=52))
        assert listed is not None and len(listed["result"]["tasks"]) == 1

        cancelled, _ = tr.handle_message(
            _rpc("tasks/cancel", {"taskId": task_id, "reason": "No longer needed"}, req_id=53)
        )
        assert cancelled is not None and cancelled["result"]["status"] == "cancelled"

        run_res, _ = tr.handle_message(
            _rpc("resources/read", {"uri": "raildeck://run/run-mcp-1/status"}, req_id=54)
        )
        assert run_res is not None
        assert json.loads(run_res["result"]["contents"][0]["text"])["run_id"] == "run-mcp-1"

        ui_list, _ = tr.handle_message(_rpc("resources/list", req_id=55))
        assert ui_list is not None
        assert any(r["uri"] == GATE_REVIEW_UI_URI for r in ui_list["result"]["resources"])
        ui_res, _ = tr.handle_message(
            _rpc("resources/read", {"uri": GATE_REVIEW_UI_URI}, req_id=56)
        )
        assert ui_res is not None
        assert ui_res["result"]["contents"][0]["_meta"]["sep"] == "SEP-1865"
    finally:
        server.close()


@pytest.mark.unit
def test_tools_list_wire_pagination_and_output_schema_profile() -> None:
    deferred = DeferredMcpCatalog.load()
    catalog = ProgressiveCatalog(
        deferred,
        config=CatalogConfig(profile="full", output_schema_profile="compact"),
        env={},
    )
    seen: list[str] = []
    cursor: str | None = None
    pages = 0
    while True:
        page = catalog.list_tools_page(cursor=cursor, wire_max_bytes=12_000)
        assert _wire_bytes(page) <= 12_000
        assert all("outputSchema" in t for t in page["tools"])
        seen.extend(t["name"] for t in page["tools"])
        pages += 1
        cursor = page.get("nextCursor")
        if cursor is None:
            break
    assert pages >= 4
    assert len(seen) == len(TOOL_SPECS)
    assert set(TOOL_FAMILIES) == set(deferred.families)


@pytest.mark.unit
def test_stdio_transport_round_trip(tmp_path: Path) -> None:
    server = RaildeckMcpServer(tmp_path, profile="hot-cold")
    try:
        lines = [
            json.dumps(_rpc("initialize", req_id=1)),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps(_rpc("tools/list", req_id=2)),
            json.dumps(
                _rpc(
                    "tools/call",
                    {"name": "discover_tools", "arguments": {"names": ["list_gates"]}},
                    req_id=3,
                )
            ),
            "{broken-json",
        ]
        stdin = io.StringIO("\n".join(lines) + "\n")
        stdout = io.StringIO()
        assert serve_stdio_streams(server, stdin, stdout) == 0

        frames = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
        assert frames[0]["id"] == 1
        assert frames[1]["id"] == 2
        assert len(frames[1]["result"]["tools"]) == 5
        assert frames[2] == {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}
        assert frames[3]["id"] == 3
        assert frames[4]["error"]["code"] == -32700
    finally:
        server.close()


@pytest.mark.unit
async def test_streamable_http_sessions_reset_and_loopback_guards(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="loopback"):
        await start_http_server(tmp_path, host="0.0.0.0", port=0)

    server = RaildeckMcpServer(tmp_path, profile="hot-cold")
    app = StreamableHttpApp(server)
    auth_hdr = {"Authorization": f"Bearer {app.auth_token}"}
    try:
        ping_body = json.dumps(_rpc("ping")).encode("utf-8")
        bad_host = app.handle_request("POST", "/mcp", {"Host": "evil.example:8765"}, ping_body)
        assert bad_host.status_code == 403

        bad_origin = app.handle_request(
            "POST",
            "/mcp",
            {"Host": "127.0.0.1:8765", "Origin": "https://evil.example", **auth_hdr},
            ping_body,
        )
        assert bad_origin.status_code == 403

        unauth = app.handle_request("POST", "/mcp", {"Host": "127.0.0.1:8765"}, ping_body)
        assert unauth.status_code == 401

        r1 = app.handle_request(
            "POST",
            "/mcp",
            {"Host": "127.0.0.1:8765", **auth_hdr},
            json.dumps(_rpc("initialize", req_id=1)).encode("utf-8"),
        )
        assert r1.status_code == 200
        sid1 = r1.headers["Mcp-Session-Id"]
        assert json.loads(r1.body)["result"]["serverInfo"]["name"] == "raildeck"

        disc_body = json.dumps(
            _rpc(
                "tools/call",
                {"name": "discover_tools", "arguments": {"names": ["list_gates"]}},
                req_id=2,
            )
        ).encode("utf-8")
        r2 = app.handle_request(
            "POST",
            "/mcp",
            {
                "Host": "127.0.0.1:8765",
                "Mcp-Session-Id": sid1,
                "Accept": "text/event-stream",
                **auth_hdr,
            },
            disc_body,
        )
        assert r2.status_code == 200
        assert r2.content_type == "text/event-stream"
        assert "notifications/tools/list_changed" in r2.body.decode("utf-8")

        call_body = json.dumps(
            _rpc("tools/call", {"name": "list_gates", "arguments": {}}, req_id=3)
        ).encode("utf-8")
        r3 = app.handle_request(
            "POST",
            "/mcp",
            {"Host": "127.0.0.1:8765", "Mcp-Session-Id": sid1, **auth_hdr},
            call_body,
        )
        assert r3.status_code == 200
        assert json.loads(r3.body)["result"]["isError"] is False

        # New connection (no Mcp-Session-Id) resets cleanly to the 5-tool hot inventory.
        r4 = app.handle_request(
            "POST",
            "/mcp",
            {"Host": "127.0.0.1:8765", **auth_hdr},
            json.dumps(_rpc("tools/list", req_id=4)).encode("utf-8"),
        )
        assert r4.status_code == 200
        assert r4.headers["Mcp-Session-Id"] != sid1
        assert len(json.loads(r4.body)["result"]["tools"]) == 5

        r5 = app.handle_request(
            "DELETE",
            "/mcp",
            {"Host": "127.0.0.1:8765", "Mcp-Session-Id": sid1, **auth_hdr},
            b"",
        )
        assert r5.status_code == 204
    finally:
        server.close()


@pytest.mark.unit
def test_check_policy_and_propose_action_enforce_closed_world_r6(tmp_path: Path) -> None:
    server = RaildeckMcpServer(tmp_path, profile="full")
    try:
        tr = server.new_transport()
        # Unknown/GUI tool 'computer' MUST be hard-denied under closed-world R6.
        comp_resp, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {
                    "name": "check_policy",
                    "arguments": {"tool_name": "computer", "effect": "gui"},
                },
                req_id=60,
            )
        )
        assert comp_resp is not None
        comp_dec = comp_resp["result"]["structuredContent"]["structured_content"]
        assert comp_dec["outcome"] == "deny"
        assert comp_dec["rule_id"] == "R6_UNREGISTERED_TOOL"

        # Unknown tool under propose_action is also hard-denied R6.
        unk_resp, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {
                    "name": "propose_action",
                    "arguments": {"tool_name": "unregistered_tool", "effect": "read"},
                },
                req_id=61,
            )
        )
        assert unk_resp is not None
        unk_dec = unk_resp["result"]["structuredContent"]["structured_content"]
        assert unk_dec["outcome"] == "deny"
        assert unk_dec["rule_id"] == "R6_UNREGISTERED_TOOL"

        # Canonical 'read' is allowed; 'write' to .git/config is denied HOST_PROTECTED.
        ok_resp, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {"name": "propose_action", "arguments": {"tool_name": "read", "effect": "read"}},
                req_id=62,
            )
        )
        assert ok_resp is not None
        assert ok_resp["result"]["structuredContent"]["structured_content"]["outcome"] == "allow"

        git_resp, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {
                    "name": "propose_action",
                    "arguments": {
                        "tool_name": "write",
                        "effect": "write",
                        "target_paths": [".git/config"],
                    },
                },
                req_id=63,
            )
        )
        assert git_resp is not None
        git_dec = git_resp["result"]["structuredContent"]["structured_content"]
        assert git_dec["outcome"] == "deny"
        assert git_dec["rule_id"] == "HOST_PROTECTED_PATH"
    finally:
        server.close()


@pytest.mark.unit
def test_task_rpcs_route_through_policy_broker(tmp_path: Path) -> None:
    server = RaildeckMcpServer(tmp_path, profile="hot-cold")
    try:
        tr = server.new_transport()
        denied, _ = tr.handle_message(
            _rpc(
                "tasks/create",
                {
                    "runId": "run-guard",
                    "title": "Mutate protected path",
                    "target_paths": [".git/config"],
                },
                req_id=70,
            )
        )
        assert denied is not None
        assert denied["error"]["code"] == JSONRPC_INVALID_PARAMS
        assert denied["error"]["data"]["rule_id"] == "HOST_PROTECTED_PATH"

        unknown, _ = tr.handle_message(_rpc("tasks/bogus", {}, req_id=71))
        assert unknown is not None
        assert unknown["error"]["code"] == -32601
    finally:
        server.close()


@pytest.mark.unit
async def test_discover_names_limit_exclusivity_and_http_session_hygiene(tmp_path: Path) -> None:
    server = RaildeckMcpServer(tmp_path, profile="hot-cold")
    try:
        tr = server.new_transport()
        bad, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {
                    "name": "discover_tools",
                    "arguments": {"names": ["list_gates"], "limit": 1},
                },
                req_id=80,
            )
        )
        assert bad is not None
        assert bad["error"]["code"] == JSONRPC_INVALID_PARAMS

        app = StreamableHttpApp(server, session_pool_bound=2)
        auth_hdr = {"Authorization": f"Bearer {app.auth_token}"}
        # Invalid JSON-RPC payloads must NOT persist zombie sessions.
        invalid = app.handle_request(
            "POST",
            "/mcp",
            {"Host": "127.0.0.1:8765", **auth_hdr},
            json.dumps({"not": "jsonrpc"}).encode("utf-8"),
        )
        assert invalid.status_code == 200
        assert "Mcp-Session-Id" not in invalid.headers
        assert app.session_count == 0

        # Valid sessions obey bounded LRU cap (evicting oldest when bound exceeded).
        ping = json.dumps(_rpc("ping")).encode("utf-8")
        sids: list[str] = []
        for _ in range(3):
            resp = app.handle_request(
                "POST", "/mcp", {"Host": "127.0.0.1:8765", **auth_hdr}, ping
            )
            sids.append(resp.headers["Mcp-Session-Id"])
        assert app.session_count == 2
        stale = app.handle_request(
            "POST",
            "/mcp",
            {"Host": "127.0.0.1:8765", "Mcp-Session-Id": sids[0], **auth_hdr},
            ping,
        )
        assert stale.status_code == 404

        # LimitOverrunError on oversized HTTP headers returns 431 cleanly.
        reader = asyncio.StreamReader(limit=32)
        reader.feed_data(b"POST /mcp HTTP/1.1\r\nHost: " + b"a" * 128 + b"\r\n\r\n")
        reader.feed_eof()

        class _FakeWriter:
            def __init__(self) -> None:
                self.buf = bytearray()

            def write(self, data: bytes) -> None:
                self.buf.extend(data)

            async def drain(self) -> None:
                return None

            def close(self) -> None:
                return None

            async def wait_closed(self) -> None:
                return None

        writer = _FakeWriter()
        await app.handle_client(reader, writer)  # type: ignore[arg-type]
        assert writer.buf.startswith(b"HTTP/1.1 431 ")
    finally:
        server.close()
