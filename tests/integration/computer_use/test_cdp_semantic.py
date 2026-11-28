"""Integration tests for Phase 6 CDP semantic AX-tree targeting, SSRF guard & secret masking."""

from __future__ import annotations

import asyncio
import base64
import json
import socket
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    BudgetCeiling,
    ComputerActionKind,
    ComputerProposal,
    IsolationTier,
    PolicyContext,
    ToolEffect,
)
from raildeck.kernel.evidence import EvidenceStore
from raildeck.runtime.computer_use import (
    BrowserDesktopConfig,
    CdpNavigationError,
    CdpWebSocketClient,
    ComputerUseConfig,
    EffectJournal,
    GovernedComputerUseRunner,
    HeadlessBrowserDesktop,
    PipFrameStore,
    SemanticRefTable,
    expand_secret_placeholder,
    mask_url_secrets,
    prune_ax_tree,
    validate_navigation_url,
)
from raildeck.surfaces.hub.ws import build_handshake_response, encode_frame, read_frame

pytestmark = pytest.mark.integration


def _sample_ax_nodes() -> list[dict[str, Any]]:
    return [
        {
            "nodeId": "1",
            "ignored": False,
            "role": {"type": "role", "value": "RootWebArea"},
            "name": {"type": "computedString", "value": "Raildeck Settings"},
            "childIds": ["2", "3", "4", "5", "6"],
        },
        {
            "nodeId": "2",
            "ignored": True,
            "role": {"type": "role", "value": "generic"},
            "childIds": ["20"],
        },
        {
            "nodeId": "20",
            "ignored": False,
            "role": {"type": "role", "value": "button"},
            "name": {"type": "computedString", "value": "Save Configuration"},
            "backendDOMNodeId": 101,
        },
        {
            "nodeId": "3",
            "ignored": False,
            "role": {"type": "role", "value": "textbox"},
            "name": {"type": "computedString", "value": "API Key"},
            "backendDOMNodeId": 102,
        },
        {
            "nodeId": "4",
            "ignored": False,
            "role": {"type": "role", "value": "button"},
            "name": {"type": "computedString", "value": "Hidden Admin Button"},
            "properties": [{"name": "hidden", "value": {"type": "boolean", "value": True}}],
            "backendDOMNodeId": 103,
        },
        {
            "nodeId": "5",
            "ignored": False,
            "role": {"type": "role", "value": "StaticText"},
            "name": {"type": "computedString", "value": "Decorative noise text"},
            "backendDOMNodeId": 104,
        },
        {
            "nodeId": "6",
            "ignored": False,
            "role": {"type": "role", "value": "link"},
            "name": {
                "type": "computedString",
                "value": "Docs https://docs.raildeck.dev/auth?token=leaked-tok",
            },
            "properties": [
                {
                    "name": "url",
                    "value": {
                        "type": "string",
                        "value": "https://user:pw@docs.raildeck.dev/auth?api_key=abc123",
                    },
                }
            ],
            "backendDOMNodeId": 105,
        },
    ]


class _MockCdpResponder:
    """Real RFC 6455 WebSocket server over an OS socketpair answering CDP JSON-RPC calls."""

    def __init__(
        self,
        *,
        page_url: str,
        page_title: str,
        ax_nodes: list[dict[str, Any]],
        boxes: dict[int, list[float]],
    ) -> None:
        self.page_url = page_url
        self.page_title = page_title
        self.ax_nodes = ax_nodes
        self.boxes = boxes
        self.commands: list[tuple[str, dict[str, Any]]] = []
        self._frame_seq = 0

    def _reply(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        if method == "Runtime.evaluate":
            payload = json.dumps({"title": self.page_title, "url": self.page_url})
            return {"result": {"type": "string", "value": payload}}
        if method == "Accessibility.getFullAXTree":
            return {"nodes": self.ax_nodes}
        if method == "DOM.getBoxModel":
            nid = int(params.get("backendNodeId", -1))
            quad = self.boxes.get(nid)
            if quad is None:
                return {}
            return {"model": {"content": quad}}
        if method == "Page.captureScreenshot":
            self._frame_seq += 1
            raw = f"png-frame-{self._frame_seq}".encode()
            return {"data": base64.b64encode(raw).decode("ascii")}
        if method == "Page.navigate":
            self.page_url = str(params.get("url", self.page_url))
            return {"frameId": "main-frame"}
        return {}

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = (await reader.readuntil(b"\r\n\r\n")).decode("iso-8859-1")
            ws_key = ""
            for line in head.split("\r\n"):
                if line.lower().startswith("sec-websocket-key:"):
                    ws_key = line.split(":", maxsplit=1)[1].strip()
            writer.write(build_handshake_response(ws_key))
            await writer.drain()
            while True:
                frame = await read_frame(reader, require_masked=True)
                if frame is None or frame.opcode == 0x8:
                    break
                req = json.loads(frame.text())
                method = str(req["method"])
                params = dict(req.get("params") or {})
                self.commands.append((method, params))
                result = self._reply(method, params)
                wire = json.dumps({"id": req["id"], "result": result}).encode("utf-8")
                writer.write(encode_frame(wire, opcode=0x1))
                await writer.drain()
        finally:
            writer.close()


async def _open_socketpair_cdp(
    responder: _MockCdpResponder,
    *,
    config: BrowserDesktopConfig | None = None,
) -> tuple[HeadlessBrowserDesktop, asyncio.Task[None]]:
    srv_sock, cli_sock = socket.socketpair()
    srv_sock.setblocking(False)
    cli_sock.setblocking(False)
    srv_r, srv_w = await asyncio.open_connection(sock=srv_sock)
    cli_r, cli_w = await asyncio.open_connection(sock=cli_sock)
    server_task = asyncio.create_task(responder.serve(srv_r, srv_w))
    client = await CdpWebSocketClient.handshake(cli_r, cli_w, target="/devtools/page/1")
    return HeadlessBrowserDesktop(client, config=config), server_task


def test_semantic_ref_table_stability_capture_and_reset() -> None:
    table = SemanticRefTable()
    assert table.assign("a", "chromium") == "a1"
    assert table.assign("w", 77) == "w1"
    t1 = table.bind_element(101, "button", "Submit", (200.0, 300.0, 120.0, 40.0))
    t2 = table.bind_element(102, "textbox", "Email", (40.0, 120.0, 240.0, 36.0))
    assert (t1.ref, t2.ref) == ("r1", "r2")
    assert table.resolve_center("r1") == (260.0, 320.0)
    assert table.resolve_center("r2") == (160.0, 138.0)

    # New capture drops stale r2 while keeping r1 stable for surviving backend_node_id=101.
    table.begin_capture()
    t1_again = table.bind_element(101, "button", "Submit", (210.0, 310.0, 120.0, 40.0))
    assert t1_again.ref == "r1"
    assert table.resolve_center("r1") == (270.0, 330.0)
    with pytest.raises(ValueError, match="Unknown or stale"):
        table.resolve_center("r2")

    # Reset restarts numbering deterministically.
    table.reset()
    assert len(table) == 0
    assert table.assign("r", 999) == "r1"


def test_mask_url_secrets_and_prune_ax_tree() -> None:
    raw = (
        "https://alice:superpass@app.raildeck.dev/cb"
        "?token=tok123&api_key=k99&safe=ok&password=p1&jwt=eyJabc"
        "#access_token=fragTok&session=sess77&tab=overview"
    )
    masked = mask_url_secrets(raw)
    for leaked in ("alice", "superpass", "tok123", "k99", "p1", "eyJabc", "fragTok", "sess77"):
        assert leaked not in masked
    assert "[REDACTED]@app.raildeck.dev" in masked
    assert "safe=ok" in masked
    assert "tab=overview" in masked

    pruned = prune_ax_tree(_sample_ax_nodes(), max_elements=10)
    roles_names = [(n["role"], n["name"]) for n in pruned]
    assert ("button", "Save Configuration") in roles_names
    assert ("textbox", "API Key") in roles_names
    assert all("Hidden Admin Button" not in name for _, name in roles_names)
    assert all("Decorative noise" not in name for _, name in roles_names)
    link_node = next(n for n in pruned if n["role"] == "link")
    assert "leaked-tok" not in link_node["name"]
    assert "abc123" not in link_node["states"]["url"]
    assert "user:pw" not in link_node["states"]["url"]


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "chrome://settings",
        "about:blank",
        "ftp://files.example.com/secret.txt",
        "http://169.254.169.254/latest/meta-data",
        "http://169.254.1.2/metadata",
        "http://[fe80::1]/status",
        "http://0.0.0.0/",
        "http://10.0.0.1/admin",
        "http://172.16.5.4/internal",
        "http://192.168.1.1/router",
        "http://127.0.0.1:8080/health",
        "http://[::1]:8080/",
        "http://localhost:3000/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://2852039166/latest/meta-data",
        "http://0x7f000001/",
        "http://0177.0.0.1/",
        "http://127.1/",
        "http://[::ffff:169.254.169.254]/latest/meta-data",
        "http://good.example.com@169.254.169.254/",
        "http://evil.example.com\\@good.example.com/",
    ],
)
def test_validate_navigation_url_hard_blocks_schemes_ssrf_and_bypasses(bad_url: str) -> None:
    with pytest.raises(CdpNavigationError):
        validate_navigation_url(bad_url)


def test_validate_navigation_url_dns_rebinding_and_explicit_loopback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Loopback allowed only when allow_loopback=True or explicitly in allowed_hosts.
    assert validate_navigation_url("http://127.0.0.1:8770/ui", allow_loopback=True) == (
        "http://127.0.0.1:8770/ui"
    )
    assert validate_navigation_url("http://localhost:8770/ui", allowed_hosts=("localhost",)) == (
        "http://localhost:8770/ui"
    )
    # Cloud metadata stays hard-blocked even with allow_loopback=True or in allowed_hosts.
    with pytest.raises(CdpNavigationError):
        validate_navigation_url(
            "http://169.254.169.254/latest/meta-data",
            allowed_hosts=("169.254.169.254",),
            allow_loopback=True,
        )

    # DNS-rebinding: external domain resolving to metadata IP or RFC1918 IP is blocked.
    def _rebind_getaddrinfo(
        host: str, port: Any, *args: Any, **kwargs: Any
    ) -> list[tuple[Any, ...]]:
        if host == "rebind.example.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", _rebind_getaddrinfo)
    with pytest.raises(CdpNavigationError, match="SSRF"):
        validate_navigation_url("https://rebind.example.com/steal")
    assert validate_navigation_url("https://docs.raildeck.dev/guide") == (
        "https://docs.raildeck.dev/guide"
    )


def test_expand_secret_placeholder_fail_closed() -> None:
    expanded, names = expand_secret_placeholder(
        "Bearer <secret:API_KEY>",
        lambda key: {"API_KEY": "sk-live-secret-99"}.get(key),
    )
    assert expanded == "Bearer sk-live-secret-99"
    assert names == ("API_KEY",)
    assert expand_secret_placeholder("plain text", None) == ("plain text", ())

    with pytest.raises(ValueError, match="secret_resolver"):
        expand_secret_placeholder("<secret:API_KEY>", None)
    with pytest.raises(ValueError, match="Unknown secret"):
        expand_secret_placeholder("<secret:MISSING>", lambda _k: None)


async def test_cdp_wire_ax_tree_click_coords_fail_closed_ssrf_and_wire_only_secret(
    tmp_path: Path,
) -> None:
    secret_value = "sk-wire-only-secret-xyz987"
    responder = _MockCdpResponder(
        page_url="https://bob:pw123@app.raildeck.dev/settings?token=urltok&code=oauth9#jwt=frag1",
        page_title="Settings https://app.raildeck.dev/?api_key=titlekey",
        ax_nodes=_sample_ax_nodes(),
        boxes={
            # r1 Save Configuration: x=200..320 (cx=260), y=300..340 (cy=320)
            101: [200.0, 300.0, 320.0, 300.0, 320.0, 340.0, 200.0, 340.0],
            # r2 API Key textbox: x=40..280 (cx=160), y=120..156 (cy=138)
            102: [40.0, 120.0, 280.0, 120.0, 280.0, 156.0, 40.0, 156.0],
            # r3 Docs link: x=50..170 (cx=110), y=200..224 (cy=212)
            105: [50.0, 200.0, 170.0, 200.0, 170.0, 224.0, 50.0, 224.0],
        },
    )
    config = BrowserDesktopConfig(
        allowed_hosts=("app.raildeck.dev",),
        secret_resolver=lambda name: {"API_KEY": secret_value}.get(name),
    )
    desktop, server_task = await _open_socketpair_cdp(responder, config=config)
    try:
        snap = await desktop.aobserve()
        # URL and title secrets are masked before observation reaches any LLM.
        for leaked in ("bob", "pw123", "urltok", "oauth9", "frag1", "titlekey"):
            assert leaked not in snap.current_url
            assert leaked not in snap.observation.window_title

        refs = {el["ref"]: el for el in snap.observation.elements}
        assert set(refs) == {"r1", "r2", "r3"}
        assert refs["r1"]["name"] == "Save Configuration"
        assert refs["r1"]["bounds"] == [200.0, 300.0, 120.0, 40.0]
        assert refs["r2"]["name"] == "API Key"

        # CLICK on r1 dispatches exact resolved center (260.0, 320.0), NOT hardcoded (100, 100).
        await desktop.aexecute(
            ComputerProposal(
                proposal_id="p-click-r1",
                run_id="run-p6",
                task_id="task-p6",
                observation_id=snap.observation.observation_id,
                kind=ComputerActionKind.CLICK,
                target_app="chromium-headless",
                target_ref="r1",
            )
        )
        clicks = [p for m, p in responder.commands if m == "Input.dispatchMouseEvent"]
        assert len(clicks) == 2
        assert clicks[0]["type"] == "mousePressed"
        assert clicks[1]["type"] == "mouseReleased"
        assert (clicks[0]["x"], clicks[0]["y"]) == (260.0, 320.0)
        assert (clicks[0]["x"], clicks[0]["y"]) != (100, 100)

        # Unknown target_ref fails closed without sending any mouse event.
        before_count = len(responder.commands)
        with pytest.raises(ValueError, match="Unknown target_ref"):
            await desktop.aexecute(
                ComputerProposal(
                    proposal_id="p-click-bad",
                    run_id="run-p6",
                    task_id="task-p6",
                    observation_id=snap.observation.observation_id,
                    kind=ComputerActionKind.CLICK,
                    target_app="chromium-headless",
                    target_ref="r999",
                )
            )
        assert len(responder.commands) == before_count

        # SSRF / dangerous scheme navigation fails closed without sending Page.navigate.
        for bad_url in (
            "http://169.254.169.254/latest/meta-data",
            "file:///etc/passwd",
            "javascript:alert(1)",
        ):
            with pytest.raises(CdpNavigationError):
                await desktop.aexecute(
                    ComputerProposal(
                        proposal_id="p-nav-bad",
                        run_id="run-p6",
                        task_id="task-p6",
                        observation_id=snap.observation.observation_id,
                        kind=ComputerActionKind.NAVIGATE,
                        target_app="chromium-headless",
                        url=bad_url,
                    )
                )
        assert not any(m == "Page.navigate" for m, _ in responder.commands)

        # Full governed 5-step runner: <secret:API_KEY> expands wire-only without leaking.
        journal = EffectJournal(tmp_path / "effects.jsonl")
        evidence = EvidenceStore(tmp_path / "evidence")
        pip_store = PipFrameStore(tmp_path / "pip.json")
        runner = GovernedComputerUseRunner(
            desktop,
            journal,
            config=ComputerUseConfig(
                desk_id="desk-cdp-1",
                evidence_store=evidence,
                pip_store=pip_store,
            ),
        )
        ctx = PolicyContext(
            run_id="run-p6",
            task_id="task-p6",
            stage="validate",
            actor_id="qa-agent",
            role=AgentRole.BUILDER,
            autonomy_level=AutonomyLevel.AUTO_PILOT,
            isolation_tier=IsolationTier.TIER_4_VIRTUAL_DESKTOP,
            budget_ceiling=BudgetCeiling(
                allowed_effects=frozenset({ToolEffect.READ, ToolEffect.GUI}),
                allowed_hosts=("app.raildeck.dev",),
            ),
            registered_tools=frozenset({"computer_act", "computer_observe"}),
        )
        step = await runner.run_step(
            lambda obs: ComputerProposal(
                proposal_id="p-type-secret",
                run_id="run-p6",
                task_id="task-p6",
                observation_id=obs.observation_id,
                kind=ComputerActionKind.TYPE_TEXT,
                target_app="chromium-headless",
                target_ref="r2",
                text="Bearer <secret:API_KEY>",
            ),
            ctx,
        )
        assert step.journal_entry is not None
        assert step.receipt_evidence_id is not None

        # Wire received expanded secret after focusing r2 at (160.0, 138.0).
        inserted = [p["text"] for m, p in responder.commands if m == "Input.insertText"]
        assert inserted == [f"Bearer {secret_value}"]

        # Raw secret NEVER leaked into proposal, observations, journal, evidence receipt, or PiP!
        assert secret_value not in str(step.proposal.model_dump())
        assert secret_value not in str(step.observation.model_dump())
        assert step.post_observation is not None
        assert secret_value not in str(step.post_observation.model_dump())
        assert secret_value not in (tmp_path / "effects.jsonl").read_text(encoding="utf-8")
        assert secret_value not in (tmp_path / "pip.json").read_text(encoding="utf-8")
        assert secret_value not in evidence.get_bytes(step.receipt_evidence_id).decode("utf-8")
    finally:
        await desktop.close()
        await server_task
