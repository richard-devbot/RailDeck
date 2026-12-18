"""Live Phase 2 E2E tests for Raildeck Hot/Cold MCP Server (stdio subprocess + Streamable HTTP)."""

from __future__ import annotations

import asyncio
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from raildeck.surfaces.mcp.registry import HOT_TOOL_NAMES, HUMAN_ONLY_FORBIDDEN_TOOLS
from raildeck.surfaces.mcp.server import start_http_server
from raildeck.surfaces.mcp.transport import JSONRPC_INVALID_PARAMS

pytestmark = pytest.mark.live


def _rpc(method: str, params: dict[str, Any] | None = None, req_id: int = 1) -> dict[str, Any]:
    msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        msg["params"] = params
    return msg


def _wire_bytes(obj: Any) -> int:
    return len(json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def _rdk_cmd(*args: str) -> list[str]:
    import raildeck.kernel._system_pin as sp

    if sp._SYSTEM_PIN_PATH is not None:
        bootstrap = (
            "import sys; from pathlib import Path; "
            "import raildeck.kernel._system_pin as sp; "
            f"sp._SYSTEM_PIN_PATH = Path({str(sp._SYSTEM_PIN_PATH)!r}); "
            "sp._REQUIRE_ROOT_PIN_OWNER = False; "
            "from raildeck.surfaces.cli.app import main; sys.exit(main(sys.argv[1:]))"
        )
        return [sys.executable, "-c", bootstrap, *args]
    rdk_bin = Path(sys.executable).parent / "rdk"
    if rdk_bin.is_file():
        return [str(rdk_bin), *args]
    return [sys.executable, "-m", "raildeck.surfaces.cli.app", *args]


class _StdioMcpClient:
    """Real subprocess JSON-RPC 2.0 client over stdio pipes."""

    def __init__(
        self, workspace: Path, *, profile: str = "hot-cold", autonomy: str = "auto_pilot"
    ) -> None:
        cmd = _rdk_cmd(
            "mcp",
            "--transport",
            "stdio",
            "--workspace",
            str(workspace),
            "--profile",
            profile,
            "--autonomy",
            autonomy,
        )
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        self._next_id = 1

    def send(
        self,
        method: str,
        params: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        assert self._proc.stdin is not None and self._proc.stdout is not None
        req_id = self._next_id
        self._next_id += 1
        self._proc.stdin.write(json.dumps(_rpc(method, params, req_id=req_id)) + "\n")
        self._proc.stdin.flush()
        notifications: list[dict[str, Any]] = []
        while True:
            raw_line = self._proc.stdout.readline()
            if not raw_line:
                stderr = self._proc.stderr.read() if self._proc.stderr else ""
                raise RuntimeError(f"MCP stdio subprocess exited early: {stderr}")
            frame = json.loads(raw_line)
            if "id" not in frame:
                notifications.append(frame)
                continue
            assert frame["id"] == req_id
            return frame, notifications

    def close(self) -> None:
        if self._proc.stdin is not None:
            self._proc.stdin.close()
        self._proc.wait(timeout=10)
        assert self._proc.returncode == 0


def _http_post_sync(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req_headers = {"Content-Type": "application/json", **(headers or {})}
    req = Request(
        url,
        data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
        headers=req_headers,
        method="POST",
    )
    try:
        with urlopen(req, timeout=10) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), hdrs, resp.read()
    except HTTPError as exc:
        hdrs = {k.lower(): v for k, v in exc.headers.items()}
        return int(exc.code), hdrs, exc.read()


def _parse_sse_frames(raw_bytes: bytes) -> list[dict[str, Any]]:
    frames: list[dict[str, Any]] = []
    for line in raw_bytes.decode("utf-8").splitlines():
        if line.startswith("data: "):
            frames.append(json.loads(line.removeprefix("data: ")))
    return frames


def test_mcp_stdio_hot_cold_self_heal_delivery_and_human_ban(tmp_path: Path) -> None:
    hot_client = _StdioMcpClient(tmp_path, profile="hot-cold")
    full_client = _StdioMcpClient(tmp_path, profile="full")
    try:
        init_resp, _ = hot_client.send("initialize", {"protocolVersion": "2025-03-26"})
        assert init_resp["result"]["serverInfo"]["name"] == "raildeck"

        hot_list, _ = hot_client.send("tools/list")
        full_list, _ = full_client.send("tools/list")
        hot_tools = hot_list["result"]["tools"]
        full_tools = full_list["result"]["tools"]
        assert tuple(t["name"] for t in hot_tools) == HOT_TOOL_NAMES
        reduction = 1.0 - (_wire_bytes(hot_list["result"]) / _wire_bytes(full_list["result"]))
        assert reduction >= 0.95, f"Expected >=95% reduction, got {reduction:.4%}"

        # Unloaded cold tool -> -32602 rewritten with exact discover_tools recovery hint.
        cold_err, _ = hot_client.send("tools/call", {"name": "list_gates", "arguments": {}})
        assert cold_err["error"]["code"] == JSONRPC_INVALID_PARAMS
        assert 'Call discover_tools with names: ["list_gates"]' in cold_err["error"]["message"]

        # Calling discover_tools unlocks the cold tool + emits notifications/tools/list_changed.
        disc, notes = hot_client.send(
            "tools/call",
            {"name": "discover_tools", "arguments": {"names": ["list_gates", "store_evidence"]}},
        )
        assert disc["result"]["isError"] is False
        assert notes == [{"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}]

        gates_resp, _ = hot_client.send("tools/call", {"name": "list_gates", "arguments": {}})
        assert gates_resp["result"]["isError"] is False
        assert gates_resp["result"]["structuredContent"]["structured_content"][
            "human_only_mutations_banned"
        ]

        # Human-only mutations are absent from full catalog and hard-denied on call.
        full_names = {t["name"] for t in full_tools}
        assert not (full_names & HUMAN_ONLY_FORBIDDEN_TOOLS)
        for forbidden in ("approve_gate", "relax_policy", "force_override"):
            deny_resp, _ = full_client.send("tools/call", {"name": forbidden, "arguments": {}})
            assert deny_resp["error"]["code"] == JSONRPC_INVALID_PARAMS
            assert deny_resp["error"]["data"]["human_only"] is True

        # Closed-world R6: propose_action rejects unregistered GUI `computer` tool.
        r6_resp, _ = hot_client.send(
            "tools/call",
            {
                "name": "propose_action",
                "arguments": {"tool_name": "computer", "effect": "gui"},
            },
        )
        assert r6_resp["result"]["isError"] is False
        r6_decision = r6_resp["result"]["structuredContent"]["structured_content"]
        assert r6_decision["outcome"] == "deny"
        assert r6_decision["rule_id"] == "R6_UNREGISTERED_TOOL"
    finally:
        hot_client.close()
        full_client.close()


def test_mcp_stdio_over_64kib_evidence_retained_0400_and_paged_under_32kib(
    tmp_path: Path,
) -> None:
    client = _StdioMcpClient(tmp_path, profile="hot-cold")
    try:
        client.send("initialize")
        client.send(
            "tools/call",
            {"name": "discover_tools", "arguments": {"names": ["store_evidence"]}},
        )

        large_payload = "".join(f"ev-row-{idx:05d}-raildeck-live-e2e\n" for idx in range(2500))
        assert len(large_payload.encode("utf-8")) > 65_536

        stored, _ = client.send(
            "tools/call",
            {"name": "store_evidence", "arguments": {"raw_text": large_payload}},
        )
        assert stored["result"]["isError"] is False
        ev_id = stored["result"]["structuredContent"]["structured_content"]["evidence_id"]
        assert ev_id.startswith("ev_")

        # Verify immutable 0400 blob on disk inside EvidenceStore.
        blob_path = tmp_path / ".raildeck" / "evidence" / "blobs" / f"{ev_id}.blob"
        assert blob_path.is_file()
        if os.name == "posix":
            assert stat.S_IMODE(blob_path.stat().st_mode) == 0o400

        fetched, _ = client.send(
            "tools/call",
            {"name": "get_evidence", "arguments": {"evidence_id": ev_id}},
        )
        assert _wire_bytes(fetched) < 32_768
        page = fetched["result"]["structuredContent"]
        assert page["evidence_id"] == ev_id
        assert page["truncated"] is True
        assert page["resource_link"] == f"raildeck://evidence/{ev_id}"
        assert any(
            item.get("type") == "resource_link"
            and item.get("uri") == f"raildeck://evidence/{ev_id}"
            for item in fetched["result"]["content"]
        )

        # Page through all chunks via inspect_evidence_view cursor and verify exact round-trip.
        chunks = [page["structured_content"]["preview"]]
        cursor = page["next_cursor"]
        assert cursor is not None
        while cursor is not None:
            assert cursor["tool"] == "inspect_evidence_view"
            nxt, _ = client.send(
                "tools/call",
                {"name": cursor["tool"], "arguments": cursor["args"]},
            )
            assert _wire_bytes(nxt) < 32_768
            nxt_page = nxt["result"]["structuredContent"]
            chunks.append(nxt_page["structured_content"]["preview"])
            cursor = nxt_page["next_cursor"]
        assert "".join(chunks) == large_payload

        # Read full evidence via MCP resource URI.
        res, _ = client.send("resources/read", {"uri": f"raildeck://evidence/{ev_id}"})
        assert res["result"]["contents"][0]["text"] == large_payload
    finally:
        client.close()


async def test_mcp_streamable_http_loopback_e2e(tmp_path: Path) -> None:
    async with (
        await start_http_server(tmp_path, host="127.0.0.1", port=0, profile="hot-cold") as hot,
        await start_http_server(
            tmp_path / "full_ws", host="127.0.0.1", port=0, profile="full"
        ) as full,
    ):
        hot_auth = {"Authorization": f"Bearer {hot.auth_token}"}
        full_auth = {"Authorization": f"Bearer {full.auth_token}"}
        # 1. Loopback Origin anti-DNS-rebinding guard + mandatory Bearer auth.
        bad_status, _, _ = await asyncio.to_thread(
            _http_post_sync,
            hot.url,
            _rpc("ping", req_id=1),
            {"Origin": "https://evil.example", **hot_auth},
        )
        assert bad_status == 403

        unauth_status, _, _ = await asyncio.to_thread(
            _http_post_sync, hot.url, _rpc("ping", req_id=1)
        )
        assert unauth_status == 401

        # 2. Hot-cold vs full >= 95% reduction over real HTTP TCP loopback.
        st_init, hdr_init, body_init = await asyncio.to_thread(
            _http_post_sync, hot.url, _rpc("initialize", req_id=1), hot_auth
        )
        assert st_init == 200
        sid = hdr_init["mcp-session-id"]
        assert json.loads(body_init)["result"]["serverInfo"]["name"] == "raildeck"

        _, _, hot_list_body = await asyncio.to_thread(
            _http_post_sync,
            hot.url,
            _rpc("tools/list", req_id=2),
            {"Mcp-Session-Id": sid, **hot_auth},
        )
        _, _, full_list_body = await asyncio.to_thread(
            _http_post_sync, full.url, _rpc("tools/list", req_id=2), full_auth
        )
        hot_res = json.loads(hot_list_body)["result"]
        full_res = json.loads(full_list_body)["result"]
        assert 1.0 - (_wire_bytes(hot_res) / _wire_bytes(full_res)) >= 0.95

        # 3. Unloaded cold tool -> -32602 self-heal -> discover_tools (SSE) -> execute.
        _, _, cold_body = await asyncio.to_thread(
            _http_post_sync,
            hot.url,
            _rpc("tools/call", {"name": "store_evidence", "arguments": {}}, req_id=3),
            {"Mcp-Session-Id": sid, **hot_auth},
        )
        cold_json = json.loads(cold_body)
        assert cold_json["error"]["code"] == JSONRPC_INVALID_PARAMS
        assert 'Call discover_tools with names: ["store_evidence"]' in cold_json["error"][
            "message"
        ]

        st_disc, hdr_disc, disc_body = await asyncio.to_thread(
            _http_post_sync,
            hot.url,
            _rpc(
                "tools/call",
                {"name": "discover_tools", "arguments": {"names": ["store_evidence"]}},
                req_id=4,
            ),
            {"Mcp-Session-Id": sid, "Accept": "text/event-stream", **hot_auth},
        )
        assert st_disc == 200
        assert "text/event-stream" in hdr_disc["content-type"]
        sse_frames = _parse_sse_frames(disc_body)
        assert any(f.get("method") == "notifications/tools/list_changed" for f in sse_frames)

        # 4. Over-64 KiB payload retained and delivered <32 KiB + resource_link over HTTP.
        big_text = "".join(f"http-ev-{i:05d}-payload-line\n" for i in range(2600))
        assert len(big_text.encode("utf-8")) > 65_536
        store_req = _rpc(
            "tools/call",
            {"name": "store_evidence", "arguments": {"raw_text": big_text}},
            req_id=5,
        )
        _, _, store_body = await asyncio.to_thread(
            _http_post_sync, hot.url, store_req, {"Mcp-Session-Id": sid, **hot_auth}
        )
        ev_id = json.loads(store_body)["result"]["structuredContent"]["structured_content"][
            "evidence_id"
        ]
        get_req = _rpc(
            "tools/call",
            {"name": "get_evidence", "arguments": {"evidence_id": ev_id}},
            req_id=6,
        )
        _, _, get_body = await asyncio.to_thread(
            _http_post_sync, hot.url, get_req, {"Mcp-Session-Id": sid, **hot_auth}
        )
        assert len(get_body) < 32_768
        get_json = json.loads(get_body)
        page = get_json["result"]["structuredContent"]
        assert page["truncated"] is True
        assert page["resource_link"] == f"raildeck://evidence/{ev_id}"
        assert page["next_cursor"]["tool"] == "inspect_evidence_view"

        # 5. Human-only mutations fail hard over HTTP too.
        _, _, ban_body = await asyncio.to_thread(
            _http_post_sync,
            hot.url,
            _rpc("tools/call", {"name": "approve_gate", "arguments": {}}, req_id=7),
            {"Mcp-Session-Id": sid, **hot_auth},
        )
        ban_json = json.loads(ban_body)
        assert ban_json["error"]["code"] == JSONRPC_INVALID_PARAMS
        assert ban_json["error"]["data"]["human_only"] is True

        # 6. Fresh HTTP connection resets cleanly to the 5-tool hot inventory.
        _, hdr_fresh, fresh_body = await asyncio.to_thread(
            _http_post_sync, hot.url, _rpc("tools/list", req_id=8), hot_auth
        )
        assert hdr_fresh["mcp-session-id"] != sid
        assert tuple(t["name"] for t in json.loads(fresh_body)["result"]["tools"]) == (
            HOT_TOOL_NAMES
        )
