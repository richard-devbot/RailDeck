"""Integration tests for Phase 4 governed computer-use, fsynced journal, CDP, and Hub /pip."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    BudgetCeiling,
    ComputerActionKind,
    ComputerAuthorization,
    ComputerProposal,
    DecisionOutcome,
    DesktopObservation,
    EffectJournalEntry,
    EffectJournalStatus,
    IsolationTier,
    PolicyContext,
    ToolEffect,
)
from raildeck.governance.computer_policy import (
    SAFE_SHORTCUTS,
    SHELL_CAPABLE_APPS,
    evaluate_computer_proposal,
)
from raildeck.kernel.approvals import ApprovalStore, PrincipalCreate
from raildeck.kernel.evidence import EvidenceStore
from raildeck.runtime.computer_use import (
    AmbiguousEffectError,
    CdpWebSocketClient,
    ComputerUseConfig,
    DesktopUnavailableError,
    EffectJournal,
    GovernedComputerUseRunner,
    HeadlessChromiumSession,
    PipFrameStore,
    SimulatedVirtualDesktop,
)
from raildeck.surfaces.hub import (
    APPROVE_TOKEN_HEADER,
    SESSION_COOKIE_NAME,
    HttpRequest,
    HubServer,
)
from raildeck.surfaces.hub.routes.pip import attach_pip_state
from raildeck.surfaces.hub.ws import build_handshake_response, encode_frame, read_frame

pytestmark = pytest.mark.integration

REPO_ROOT = Path(__file__).resolve().parents[3]


def _make_ctx(
    *,
    autonomy: AutonomyLevel = AutonomyLevel.SUPERVISED_WRITES,
    isolation: IsolationTier = IsolationTier.TIER_4_VIRTUAL_DESKTOP,
    allowed_hosts: tuple[str, ...] = ("app.local", "docs.raildeck.dev"),
    registered_tools: frozenset[str] = frozenset({"computer_act", "computer_observe"}),
) -> PolicyContext:
    return PolicyContext(
        run_id="run-cu-1",
        task_id="task-cu-1",
        stage="validate",
        actor_id="qa-agent-1",
        role=AgentRole.BUILDER,
        autonomy_level=autonomy,
        isolation_tier=isolation,
        budget_ceiling=BudgetCeiling(
            allowed_effects=frozenset({ToolEffect.READ, ToolEffect.GUI}),
            allowed_hosts=allowed_hosts,
        ),
        registered_tools=registered_tools,
    )


def _sample_obs(
    *,
    obs_id: str = "obs-1",
    active_app: str = "chromium-virtual",
    occluded: bool = False,
) -> DesktopObservation:
    return DesktopObservation(
        observation_id=obs_id,
        display_backend="simulated-virtual-desktop",
        active_app=active_app,
        window_title="QA Dashboard",
        signed_identity="tier4:simulated-virtual-desktop",
        occluded=occluded,
        elements=({"ref": "btn-submit", "role": "button", "label": "Submit"},),
        frame_sha256="a" * 64,
    )


def _sample_proposal(
    obs_id: str = "obs-1",
    *,
    proposal_id: str = "prop-1",
    kind: ComputerActionKind = ComputerActionKind.CLICK,
    target_app: str = "chromium-virtual",
    target_ref: str | None = "btn-submit",
    text: str | None = None,
    shortcut: str | None = None,
    url: str | None = None,
) -> ComputerProposal:
    return ComputerProposal(
        proposal_id=proposal_id,
        run_id="run-cu-1",
        task_id="task-cu-1",
        observation_id=obs_id,
        kind=kind,
        target_app=target_app,
        target_ref=target_ref,
        text=text,
        shortcut=shortcut,
        url=url,
    )


def test_computer_contracts_and_schema_generation_check() -> None:
    obs = _sample_obs()
    prop = _sample_proposal()
    with pytest.raises(ValidationError):
        obs.active_app = "mutated"  # type: ignore[misc]
    with pytest.raises(ValidationError):
        ComputerProposal(
            proposal_id="p",
            run_id="r",
            task_id="t",
            observation_id="o",
            kind=ComputerActionKind.CLICK,
            target_app="chromium",
            unknown_field=123,  # type: ignore[call-arg]
        )
    assert len(prop.proposal_digest()) == 64

    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "generate_schemas.py"), "--check"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


@pytest.mark.parametrize(
    "forbidden_app",
    [
        "Terminal",
        "Terminal.app",
        "iTerm2",
        "zsh",
        "/bin/bash",
        "1Password",
        "PowerShell",
        "cmd.exe",
        "Keychain Access",
        "Xcode",
        "python3.12",
    ],
)
def test_shell_capable_apps_hard_denied_on_target_and_active(forbidden_app: str) -> None:
    assert "terminal" in SHELL_CAPABLE_APPS and "1password" in SHELL_CAPABLE_APPS
    ctx = _make_ctx(
        autonomy=AutonomyLevel.AUTO_PILOT,
        isolation=IsolationTier.TIER_4_VIRTUAL_DESKTOP,
    )

    # Denied when targeted directly.
    dec_target = evaluate_computer_proposal(
        _sample_proposal(target_app=forbidden_app),
        _sample_obs(active_app="chromium-virtual"),
        ctx,
    )
    assert dec_target.is_denied
    assert dec_target.rule_id == "SHELL_CAPABLE_APP_DENIED"

    # Denied when active on the desktop even if proposal claims benign target_app.
    dec_active = evaluate_computer_proposal(
        _sample_proposal(target_app="chromium-virtual"),
        _sample_obs(active_app=forbidden_app),
        ctx,
    )
    assert dec_active.is_denied
    assert dec_active.rule_id == "SHELL_CAPABLE_APP_DENIED"


def test_policy_denies_occluded_unsafe_shortcuts_bad_hosts_and_requires_ask() -> None:
    ctx_auto = _make_ctx(autonomy=AutonomyLevel.AUTO_PILOT)
    ctx_sup = _make_ctx(autonomy=AutonomyLevel.SUPERVISED_WRITES)

    # Occluded window denial.
    occ = evaluate_computer_proposal(_sample_proposal(), _sample_obs(occluded=True), ctx_auto)
    assert occ.is_denied and occ.rule_id == "OCCLUDED_WINDOW_DENIED"

    # Dangerous shortcuts denied; safe shortcut allowed on Tier-4 auto_pilot.
    for bad_key in ("cmd+space", "Alt+F4", "cmd+q", "ctrl+alt+del"):
        dec = evaluate_computer_proposal(
            _sample_proposal(kind=ComputerActionKind.HOTKEY, shortcut=bad_key),
            _sample_obs(),
            ctx_auto,
        )
        assert dec.is_denied and dec.rule_id == "UNSAFE_SHORTCUT_DENIED"

    assert "cmd+c" in SAFE_SHORTCUTS
    ok_key = evaluate_computer_proposal(
        _sample_proposal(kind=ComputerActionKind.HOTKEY, shortcut="Cmd + C"),
        _sample_obs(),
        ctx_auto,
    )
    assert ok_key.is_allowed

    # Disallowed navigate host & non-http URL scheme denied.
    bad_host = evaluate_computer_proposal(
        _sample_proposal(kind=ComputerActionKind.NAVIGATE, url="https://evil.example/steal"),
        _sample_obs(),
        ctx_auto,
    )
    assert bad_host.is_denied and bad_host.rule_id == "HOST_NOT_ALLOWED"

    bad_scheme = evaluate_computer_proposal(
        _sample_proposal(kind=ComputerActionKind.NAVIGATE, url="file:///etc/passwd"),
        _sample_obs(),
        ctx_auto,
    )
    assert bad_scheme.is_denied and bad_scheme.rule_id == "NAVIGATE_URL_DENIED"

    # Closed-world R6 when tools are not registered.
    unreg = evaluate_computer_proposal(
        _sample_proposal(),
        _sample_obs(),
        _make_ctx(registered_tools=frozenset()),
    )
    assert unreg.is_denied and unreg.rule_id == "R6_UNREGISTERED_TOOL"

    # Non-Tier-4 or supervised requires ASK.
    ask_sup = evaluate_computer_proposal(_sample_proposal(), _sample_obs(), ctx_sup)
    assert ask_sup.requires_approval

    ask_tier0 = evaluate_computer_proposal(
        _sample_proposal(),
        _sample_obs(),
        _make_ctx(autonomy=AutonomyLevel.AUTO_PILOT, isolation=IsolationTier.TIER_0_WORKTREE),
    )
    assert ask_tier0.requires_approval


async def test_five_step_loop_with_0400_evidence_and_human_authorization(tmp_path: Path) -> None:
    desktop = SimulatedVirtualDesktop()
    journal = EffectJournal(tmp_path / "computer_use" / "effects.jsonl")
    evidence = EvidenceStore(tmp_path / "evidence")
    pip_store = PipFrameStore(tmp_path / "pip_sessions.json")

    def approve_human(
        proposal: ComputerProposal,
        _obs: DesktopObservation,
        _dec: Any,
    ) -> ComputerAuthorization:
        return ComputerAuthorization(
            proposal_id=proposal.proposal_id,
            decision=DecisionOutcome.ALLOW,
            approver_id="alice",
            reason="Approved in QA review",
            rule_id="HUMAN_APPROVED",
        )

    runner = GovernedComputerUseRunner(
        desktop,
        journal,
        config=ComputerUseConfig(
            desk_id="desk-qa-1",
            evidence_store=evidence,
            pip_store=pip_store,
            authorize_cb=approve_human,
        ),
    )
    ctx = _make_ctx(autonomy=AutonomyLevel.SUPERVISED_WRITES)

    res = await runner.run_step(
        lambda obs: _sample_proposal(
            obs.observation_id,
            proposal_id="prop-nav-1",
            kind=ComputerActionKind.NAVIGATE,
            url="https://app.local/settings",
        ),
        ctx,
    )
    assert res.decision.requires_approval
    assert res.authorization.decision is DecisionOutcome.ALLOW
    assert res.authorization.approver_id == "alice"
    assert res.journal_entry is not None
    assert res.journal_entry.status is EffectJournalStatus.VERIFIED
    assert res.post_observation is not None
    assert res.post_observation.frame_sha256 != res.observation.frame_sha256
    assert desktop.current_url == "https://app.local/settings"

    # Verify immutable 0400 EvidenceStore blobs and integrity reads.
    assert res.pre_evidence_id and res.post_evidence_id and res.receipt_evidence_id
    for ev_id in (res.pre_evidence_id, res.post_evidence_id, res.receipt_evidence_id):
        raw = evidence.get_bytes(ev_id)
        assert len(raw) > 0
        if os.name == "posix":
            mode = stat.S_IMODE(evidence.blob_path(ev_id).stat().st_mode)
            assert mode == 0o400

    # PiP store has live verified snapshot.
    sessions = pip_store.list_sessions()
    assert len(sessions) == 1
    assert sessions[0].desk_id == "desk-qa-1"
    assert sessions[0].step_status == "verified"
    assert sessions[0].current_url == "https://app.local/settings"


async def test_effect_journal_crash_blocks_until_human_reconcile(tmp_path: Path) -> None:
    journal_path = tmp_path / "computer_use" / "effects.jsonl"
    journal_before_crash = EffectJournal(journal_path)
    journal_before_crash.record_proposed("eff_crash_1", "prop-crash-1", "b" * 64)
    journal_before_crash.record_dispatched("eff_crash_1", "prop-crash-1", "b" * 64)

    # Simulate process restart with a fresh EffectJournal instance reading fsynced JSONL.
    journal_after_restart = EffectJournal(journal_path)
    assert journal_after_restart.has_ambiguous()
    ambiguous = journal_after_restart.ambiguous_entries()
    assert len(ambiguous) == 1
    assert ambiguous[0].entry_id == "eff_crash_1"
    assert ambiguous[0].status is EffectJournalStatus.AMBIGUOUS

    runner = GovernedComputerUseRunner(SimulatedVirtualDesktop(), journal_after_restart)
    with pytest.raises(AmbiguousEffectError):
        await runner.run_step(
            lambda obs: _sample_proposal(obs.observation_id, proposal_id="prop-after-crash"),
            _make_ctx(autonomy=AutonomyLevel.AUTO_PILOT),
        )

    # Explicit human reconciliation clears the blocker and persists approver identity.
    reconciled = journal_after_restart.reconcile(
        "eff_crash_1",
        "alice",
        "Confirmed no unintended mutation on virtual desktop.",
    )
    assert reconciled.status is EffectJournalStatus.RECONCILED
    assert reconciled.reconciled_by == "alice"
    assert not journal_after_restart.has_ambiguous()

    # Subsequent step now succeeds cleanly.
    res = await runner.run_step(
        lambda obs: _sample_proposal(obs.observation_id, proposal_id="prop-recovered"),
        _make_ctx(autonomy=AutonomyLevel.AUTO_PILOT),
    )
    assert res.journal_entry is not None
    assert res.journal_entry.status is EffectJournalStatus.VERIFIED


async def test_asyncio_event_loop_lag_under_20ms_during_slow_desktop_io(tmp_path: Path) -> None:
    # Each observe/execute blocks its worker thread for 60ms (~180ms total across 3 calls).
    desktop = SimulatedVirtualDesktop(io_delay_s=0.06)
    journal = EffectJournal(tmp_path / "lag_effects.jsonl")
    runner = GovernedComputerUseRunner(desktop, journal)
    ctx = _make_ctx(autonomy=AutonomyLevel.AUTO_PILOT)

    stop = asyncio.Event()
    max_lag_ms = 0.0

    async def monitor_loop_lag() -> None:
        nonlocal max_lag_ms
        interval_s = 0.005
        while not stop.is_set():
            t0 = time.perf_counter()
            await asyncio.sleep(interval_s)
            lag_ms = max(0.0, (time.perf_counter() - t0 - interval_s) * 1000.0)
            if lag_ms > max_lag_ms:
                max_lag_ms = lag_ms

    monitor_task = asyncio.create_task(monitor_loop_lag())
    try:
        res = await runner.run_step(
            lambda obs: _sample_proposal(obs.observation_id, proposal_id="prop-lag-1"),
            ctx,
        )
    finally:
        stop.set()
        await monitor_task

    assert res.journal_entry is not None
    assert res.journal_entry.status is EffectJournalStatus.VERIFIED
    assert max_lag_ms < 20.0, f"Event-loop lag spiked to {max_lag_ms:.2f} ms (must stay < 20 ms)"


async def test_cdp_rfc6455_client_roundtrip_and_unavailable_handling() -> None:
    # Real OS socketpair speaking RFC 6455 WebSocket handshake, masked client frames & JSON-RPC.
    server_sock, client_sock = socket.socketpair()
    server_sock.setblocking(False)
    client_sock.setblocking(False)
    srv_reader, srv_writer = await asyncio.open_connection(sock=server_sock)
    cli_reader, cli_writer = await asyncio.open_connection(sock=client_sock)

    async def handle_cdp_server() -> None:
        try:
            head = (await srv_reader.readuntil(b"\r\n\r\n")).decode("iso-8859-1")
            ws_key = ""
            for line in head.split("\r\n"):
                if line.lower().startswith("sec-websocket-key:"):
                    ws_key = line.split(":", maxsplit=1)[1].strip()
            srv_writer.write(build_handshake_response(ws_key))
            await srv_writer.drain()
            frame = await read_frame(srv_reader)
            req = json.loads(frame.payload.decode("utf-8"))
            # Emit an unsolicited CDP event first, then the matching command reply.
            event_wire = json.dumps({"method": "Page.loadEventFired", "params": {}}).encode("utf-8")
            reply_wire = json.dumps(
                {
                    "id": req["id"],
                    "result": {"data": base64.b64encode(b"fake-png-bytes").decode("ascii")},
                }
            ).encode("utf-8")
            srv_writer.write(encode_frame(event_wire, opcode=0x1))
            srv_writer.write(encode_frame(reply_wire, opcode=0x1))
            await srv_writer.drain()
        finally:
            srv_writer.close()

    server_task = asyncio.create_task(handle_cdp_server())
    client = await CdpWebSocketClient.handshake(
        cli_reader,
        cli_writer,
        host="127.0.0.1:9222",
        target="/devtools/page/1",
    )
    try:
        result = await client.send_command("Page.captureScreenshot", {"format": "png"})
        assert base64.b64decode(result["data"]) == b"fake-png-bytes"
    finally:
        await client.close()
        await server_task

    with pytest.raises(DesktopUnavailableError):
        await HeadlessChromiumSession.launch(binary_path=Path("/nonexistent/raildeck-chromium"))


async def _hub_login_and_approver(hub: HubServer) -> tuple[str, str]:
    approvals = ApprovalStore(hub.db)
    approvals.register_principal(
        PrincipalCreate("alice", "Alice Operator", ("adjudicator", "operator"), "alice-pass")
    )
    code = hub.issue_launch_code()
    login = await hub.handle_http_request(
        HttpRequest("GET", "/auth/launch", {"host": "127.0.0.1:8770"}, query={"code": [code]})
    )
    assert login.status_code == 302
    cookie = login.headers["Set-Cookie"].split(";", maxsplit=1)[0]
    assert cookie.startswith(f"{SESSION_COOKIE_NAME}=")
    sess = hub.auth.verify_request_session({"cookie": cookie})
    assert sess is not None

    appr = await hub.handle_http_request(
        HttpRequest(
            "POST",
            "/api/approver-session",
            {"host": "127.0.0.1:8770", "cookie": cookie, "x-raildeck-csrf": sess.csrf_token},
            body=json.dumps({"principal_id": "alice", "secret": "alice-pass"}).encode("utf-8"),
        )
    )
    assert appr.status_code == 200
    token = str(json.loads(appr.body)["token"])
    return cookie, token


async def test_hub_pip_routes_auth_xss_escaping_and_reconcile(tmp_path: Path) -> None:
    hub = HubServer(tmp_path)
    try:
        assert "raildeck.surfaces.hub.routes.pip" in hub.discovered_route_modules
        pip_store = PipFrameStore(tmp_path / ".raildeck" / "pip_sessions.json")
        journal = EffectJournal(tmp_path / ".raildeck" / "computer_use" / "effects.jsonl")
        attach_pip_state(hub, pip_store=pip_store, journal=journal)

        desktop = SimulatedVirtualDesktop(active_app="chromium-virtual")
        desktop.window_title = '<script>alert("xss")</script> QA Desk'
        runner = GovernedComputerUseRunner(
            desktop,
            journal,
            config=ComputerUseConfig(desk_id="desk-pip-1", pip_store=pip_store),
        )
        await runner.run_step(
            lambda obs: _sample_proposal(obs.observation_id, proposal_id="prop-pip-ok"),
            _make_ctx(autonomy=AutonomyLevel.AUTO_PILOT),
        )
        # Seed a crash-ambiguous entry that must surface in /pip and /api/pip/sessions.
        journal.record_dispatched("eff_hub_ambig", "prop-hub-ambig", "c" * 64)

        # Unauthenticated requests must be rejected with 401.
        for path in ("/pip", "/api/pip/sessions"):
            unauth = await hub.handle_http_request(
                HttpRequest("GET", path, {"host": "127.0.0.1:8770"})
            )
            assert unauth.status_code == 401

        cookie, approve_token = await _hub_login_and_approver(hub)

        # GET /pip renders PiP card, ambiguous alert banner, and escapes XSS payload.
        page = await hub.handle_http_request(
            HttpRequest("GET", "/pip", {"host": "127.0.0.1:8770", "cookie": cookie})
        )
        assert page.status_code == 200
        body_html = page.body.decode("utf-8")
        assert "desk-pip-1" in body_html
        assert "eff_hub_ambig" in body_html
        assert '<script>alert("xss")</script>' not in body_html
        assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in body_html

        # GET /api/pip/sessions reports live session and blocked=True.
        sessions_resp = await hub.handle_http_request(
            HttpRequest("GET", "/api/pip/sessions", {"host": "127.0.0.1:8770", "cookie": cookie})
        )
        assert sessions_resp.status_code == 200
        sess_data = json.loads(sessions_resp.body)
        assert sess_data["blocked"] is True
        assert len(sess_data["sessions"]) == 1
        assert sess_data["pending_reconciliations"][0]["entry_id"] == "eff_hub_ambig"

        # POST /api/pip/reconcile without approver token -> 403.
        no_tok = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/pip/reconcile",
                {"host": "127.0.0.1:8770", "cookie": cookie},
                body=json.dumps({"entry_id": "eff_hub_ambig", "resolution": "checked"}).encode(),
            )
        )
        assert no_tok.status_code == 403

        # POST /api/pip/reconcile with approver token -> 200 and unblocks journal!
        sess = hub.auth.verify_request_session({"cookie": cookie})
        assert sess is not None
        rec_resp = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/pip/reconcile",
                {
                    "host": "127.0.0.1:8770",
                    "cookie": cookie,
                    "x-raildeck-csrf": sess.csrf_token,
                    APPROVE_TOKEN_HEADER: approve_token,
                },
                body=json.dumps(
                    {"entry_id": "eff_hub_ambig", "resolution": "verified-safe-by-alice"}
                ).encode("utf-8"),
            )
        )
        assert rec_resp.status_code == 200
        rec_data = json.loads(rec_resp.body)
        assert rec_data["ok"] is True
        assert rec_data["approver_id"] == "alice"
        assert rec_data["blocked"] is False
        assert not journal.has_ambiguous()

        # Verify journal persisted reconciled entry.
        latest = journal.latest_entries()["eff_hub_ambig"]
        assert isinstance(latest, EffectJournalEntry)
        assert latest.status is EffectJournalStatus.RECONCILED
        assert latest.reconciled_by == "alice"
    finally:
        hub.close()
