"""Phase 4 Live Hard Mechanical Exit Gate E2E: Arena, Replay, MicroVM, Computer-Use, Studio UX."""

from __future__ import annotations

import asyncio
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

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    BudgetCeiling,
    ComputerActionKind,
    ComputerAuthorization,
    ComputerProposal,
    Decision,
    DecisionOutcome,
    DesktopObservation,
    IsolationTier,
    PolicyContext,
    Run,
    Task,
    TaskState,
    ToolEffect,
    ValidationVerdict,
)
from raildeck.governance.computer_policy import evaluate_computer_proposal
from raildeck.kernel import ApprovalStore, EvidenceStore, PrincipalCreate, TaskStore
from raildeck.kernel.attestation import verify_flight_recorder_bundle
from raildeck.runtime.arena import ArenaConfig, ContenderSpec, SpeculativeArenaRunner
from raildeck.runtime.checkpoints import CheckpointGraph, compute_tree_digest
from raildeck.runtime.computer_use import (
    AmbiguousEffectError,
    CdpWebSocketClient,
    ComputerUseConfig,
    EffectJournal,
    GovernedComputerUseRunner,
    PipFrameStore,
    SimulatedVirtualDesktop,
)
from raildeck.runtime.sandbox.microvm import (
    AppleContainerConfig,
    AppleContainerDriver,
    HostSandboxCapabilities,
    LinuxMicroVmConfig,
    LinuxMicroVmDriver,
    LinuxVmBackend,
    LocalWorktreeSandboxDriver,
    SandboxRequest,
    SandboxRouter,
    SandboxUnavailableError,
    detect_host_sandboxes,
)
from raildeck.surfaces.hub import (
    APPROVE_TOKEN_HEADER,
    SESSION_COOKIE_NAME,
    HttpRequest,
    HubServer,
    build_handshake_response,
    encode_frame,
    read_frame,
)
from raildeck.surfaces.hub.routes.pip import attach_pip_state

pytestmark = pytest.mark.live

REPO_ROOT = Path(__file__).resolve().parents[3]
STUDIO3D_SRC = REPO_ROOT / "packages" / "studio3d" / "src"
PINNED_IMAGE = "registry.example.local/raildeck/python@sha256:" + ("a" * 64)


async def _login_and_unlock(
    hub: HubServer,
    *,
    principal_id: str = "alice",
    secret: str = "alice-phase4-secret!",
) -> tuple[dict[str, str], dict[str, str]]:
    approvals = ApprovalStore(hub.db)
    approvals.register_principal(
        PrincipalCreate(principal_id, "Alice Manager", ("reviewer", "adjudicator"), secret)
    )
    code = hub.issue_launch_code()
    r_login = await hub.handle_http_request(
        HttpRequest("GET", "/auth/launch", {"host": "127.0.0.1:8770"}, query={"code": [code]})
    )
    assert r_login.status_code == 302
    cookie = r_login.headers["Set-Cookie"].split(";", maxsplit=1)[0]
    assert cookie.startswith(f"{SESSION_COOKIE_NAME}=")
    sess = hub.auth.verify_request_session({"cookie": cookie})
    assert sess is not None
    read_hdrs = {"host": "127.0.0.1:8770", "cookie": cookie, "x-raildeck-csrf": sess.csrf_token}
    tok_resp = await hub.handle_http_request(
        HttpRequest(
            "POST",
            "/api/approver-session",
            read_hdrs,
            body=json.dumps({"principal_id": principal_id, "secret": secret}).encode("utf-8"),
        )
    )
    assert tok_resp.status_code == 200
    token = str(json.loads(tok_resp.body)["token"])
    return read_hdrs, {**read_hdrs, APPROVE_TOKEN_HEADER: token}


def _init_temp_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "pricing.py").write_text(
        "def final_price(amount: int, pct: int) -> int:\n    return amount\n",
        encoding="utf-8",
    )
    (repo / "test_pricing.py").write_text(
        "from pricing import final_price\n\n"
        "def test_identity() -> None:\n"
        "    assert final_price(100, 0) == 100\n",
        encoding="utf-8",
    )
    for cmd in (
        ("git", "init", "-q"),
        ("git", "config", "user.email", "phase4@raildeck.local"),
        ("git", "config", "user.name", "Raildeck Phase4"),
        ("git", "add", "."),
        ("git", "commit", "-q", "-m", "initial"),
    ):
        subprocess.run(cmd, cwd=repo, check=True, capture_output=True)


def _apply_contender_patch(worktree: Path, *, hollow: bool) -> str:
    (worktree / "pricing.py").write_text(
        "def final_price(amount: int, pct: int) -> int:\n"
        "    if pct <= 0:\n"
        "        return amount\n"
        "    return amount - (amount * pct) // 100\n",
        encoding="utf-8",
    )
    if hollow:
        (worktree / "test_pricing.py").write_text(
            "def test_hollow() -> None:\n    assert True\n",
            encoding="utf-8",
        )
        return "Hollow assert-True contender"
    (worktree / "test_pricing.py").write_text(
        "from pricing import final_price\n\n"
        "def test_real_discount() -> None:\n"
        "    assert final_price(100, 0) == 100\n"
        "    assert final_price(100, -10) == 100\n"
        "    assert final_price(200, 25) == 150\n",
        encoding="utf-8",
    )
    return "Real mutant-killing contender"


async def test_phase4_e2e_speculative_arena_mutation_oracle_and_dsse(tmp_path: Path) -> None:
    """Prove concurrent TaskGroup arena defeats hollow tests and promotes with valid DSSE."""
    repo = tmp_path / "arena-repo"
    _init_temp_git_repo(repo)
    runner = SpeculativeArenaRunner(repo)
    config = ArenaConfig(
        arena_id="arena-p4-live",
        run_id="run-arena-p4",
        test_command=(sys.executable, "-m", "pytest", "-q"),
        mutation_threshold=0.8,
        mutant_count=16,
    )
    contenders = (
        ContenderSpec(
            "contender_hollow",
            "Hollow <script>alert(1)</script> Contender",
            lambda wt: _apply_contender_patch(wt, hollow=True),
            model="model-hollow",
        ),
        ContenderSpec(
            "contender_real",
            "Mutant-Killing Contender",
            lambda wt: _apply_contender_patch(wt, hollow=False),
            model="model-real",
        ),
    )

    race = await runner.run_race(config, contenders)
    by_id = {c.contender_id: c for c in race.contenders}
    assert by_id["contender_hollow"].test_verdict is ValidationVerdict.PASS
    assert by_id["contender_hollow"].mutation.total_mutants > 0
    assert by_id["contender_hollow"].mutation.killed == 0
    assert by_id["contender_hollow"].mutation.score_ratio == 0.0
    assert by_id["contender_hollow"].status == "rejected_mutation"

    assert by_id["contender_real"].test_verdict is ValidationVerdict.PASS
    assert by_id["contender_real"].mutation.passed is True
    assert by_id["contender_real"].mutation.score_ratio >= 0.8
    assert by_id["contender_real"].status == "promoted"
    assert race.winner_id == "contender_real"
    assert race.attestation_verified is True
    assert race.attestation_path is not None

    att_path = Path(race.attestation_path)
    bundle = json.loads(att_path.read_text(encoding="utf-8"))
    pub_hex = str(bundle["signatures"][0]["publicKeyHex"])
    assert verify_flight_recorder_bundle(bundle, public_key_hex=pub_hex).ok is True

    # Hub /arena UI + fail-dominant /api/arena/promote verification.
    hub = HubServer(repo)
    try:
        read_hdrs, approver_hdrs = await _login_and_unlock(hub)
        html_resp = await hub.handle_http_request(HttpRequest("GET", "/arena", read_hdrs))
        assert html_resp.status_code == 200
        arena_html = html_resp.body.decode("utf-8")
        assert "<script>alert(1)</script>" not in arena_html
        assert "var(--bd)" not in arena_html
        assert "REJECTED: HOLLOW TESTS" in arena_html
        assert "PROMOTED WINNER" in arena_html

        deny_promote = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/arena/promote",
                approver_hdrs,
                body=json.dumps(
                    {"arena_id": "arena-p4-live", "contender_id": "contender_hollow"}
                ).encode("utf-8"),
            )
        )
        assert deny_promote.status_code == 409
    finally:
        hub.close()


async def test_phase4_e2e_time_travel_cow_replay_and_fork(tmp_path: Path) -> None:
    """Prove 3-step CoW snapshots, scrub to Step 1, Hub fork + whisper, and path confinement."""
    workspace = tmp_path / "ws"
    workspace.mkdir()
    hub = HubServer(workspace)
    try:
        TaskStore(hub.db).create_run(
            Run(
                run_id="run-tl-p4",
                workspace_root=str(workspace),
                spec_digest="sha256:spec-tl-p4",
                stage="build",
                autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
                isolation_tier=IsolationTier.TIER_0_WORKTREE,
                state=TaskState.RUNNING,
            )
        )
        with CheckpointGraph(hub.db.path.parent) as graph:
            (workspace / "service.py").write_text("STATE = 'step-0'\n", encoding="utf-8")
            cp0 = graph.record_checkpoint("run-tl-p4", 0, workspace, label="Step 0")

            (workspace / "service.py").write_text("STATE = 'step-1-good'\n", encoding="utf-8")
            (workspace / "helper.py").write_text("VALUE = 42\n", encoding="utf-8")
            cp1 = graph.record_checkpoint(
                "run-tl-p4", 1, workspace, label="Step 1 <script>xss</script>"
            )

            (workspace / "service.py").write_text("STATE = 'step-2-regression'\n", encoding="utf-8")
            cp2 = graph.record_checkpoint("run-tl-p4", 2, workspace, label="Step 2")

            insp1 = graph.inspect_checkpoint(cp1.checkpoint_id)
            assert insp1.verified is True
            assert graph.read_checkpoint_file(cp1.checkpoint_id, "service.py") == (
                "STATE = 'step-1-good'\n"
            )
        original_live_digest = compute_tree_digest(workspace)

        read_hdrs, approver_hdrs = await _login_and_unlock(hub)
        page_resp = await hub.handle_http_request(
            HttpRequest("GET", "/timeline", read_hdrs, query={"run_id": ["run-tl-p4"]})
        )
        assert page_resp.status_code == 200
        tl_html = page_resp.body.decode("utf-8")
        assert "<script>xss</script>" not in tl_html
        assert "var(--bd)" not in tl_html
        assert "var(--fg)" not in tl_html
        assert "var(--mut)" not in tl_html

        # Escape outside <state_dir>/forks MUST fail closed with 400.
        escape_resp = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/timeline/fork",
                approver_hdrs,
                body=json.dumps(
                    {
                        "checkpoint_id": cp1.checkpoint_id,
                        "new_run_id": "run-tl-escape",
                        "fork_workspace_dir": str(tmp_path / "outside-escape"),
                    }
                ).encode("utf-8"),
            )
        )
        assert escape_resp.status_code == 400
        assert not (tmp_path / "outside-escape").exists()

        # Valid approver-authenticated fork with whisper succeeds without mutating original.
        fork_resp = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/timeline/fork",
                approver_hdrs,
                body=json.dumps(
                    {
                        "checkpoint_id": cp1.checkpoint_id,
                        "new_run_id": "run-tl-fork-1",
                        "whisper": "Keep helper.py pure and add boundary check",
                        "model_hint": "gemini-2.5-pro",
                    }
                ).encode("utf-8"),
            )
        )
        assert fork_resp.status_code == 201
        fork_data = json.loads(fork_resp.body)["fork"]
        fork_ws = Path(fork_data["fork_workspace_dir"])
        assert (fork_ws / "service.py").read_text(encoding="utf-8") == "STATE = 'step-1-good'\n"
        assert (fork_ws / "helper.py").read_text(encoding="utf-8") == "VALUE = 42\n"

        # Mutate fork and prove original timeline & snapshots remain untouched.
        (fork_ws / "service.py").write_text("STATE = 'fork-mutated'\n", encoding="utf-8")
        assert compute_tree_digest(workspace) == original_live_digest
        with CheckpointGraph(hub.db.path.parent) as graph:
            for cid in (cp0.checkpoint_id, cp1.checkpoint_id, cp2.checkpoint_id):
                assert graph.inspect_checkpoint(cid).verified is True

        whispers = hub.stores.inbox.receive_unread("run-tl-fork-1", "builder")
        assert len(whispers) == 1
        assert whispers[0].kind == "whisper"
        assert "boundary check" in whispers[0].body
    finally:
        hub.close()


async def test_phase4_e2e_fail_closed_microvm_router_and_secret_scrubbing(tmp_path: Path) -> None:
    """Prove honest host detection, fail-closed Tier 1 microVM, explicit downgrade, & scrubbing."""
    real_caps = detect_host_sandboxes()
    assert real_caps.os_name
    assert real_caps.arch
    assert isinstance(real_caps.to_dict()["available_tiers"], list)

    no_hv_caps = HostSandboxCapabilities(
        os_name=real_caps.os_name,
        arch=real_caps.arch,
        sandbox_exec_path=real_caps.sandbox_exec_path,
        bwrap_path=real_caps.bwrap_path,
        apple_container_path=None,
        boxlite_path=None,
        krunvm_path=None,
        firecracker_path=None,
        kvm_device_exists=False,
        kvm_accessible=False,
    )
    tier0 = LocalWorktreeSandboxDriver(capabilities=no_hv_caps, allow_unsandboxed_fallback=True)
    router = SandboxRouter(
        drivers=(
            AppleContainerDriver(AppleContainerConfig(image=PINNED_IMAGE), capabilities=no_hv_caps),
            LinuxMicroVmDriver(
                LinuxMicroVmConfig(backend=LinuxVmBackend.BOXLITE, image=PINNED_IMAGE),
                capabilities=no_hv_caps,
            ),
            tier0,
        ),
        capabilities=no_hv_caps,
    )

    secret_val = "sk-live-secret-token-1234567890abcdef"
    req = SandboxRequest(
        command=(
            sys.executable,
            "-c",
            "import os; print('ENV=' + os.environ.get('OPENAI_API_KEY', 'MISSING')); "
            f"print('ECHO={secret_val}')",
        ),
        workspace_dir=tmp_path,
        env={"OPENAI_API_KEY": secret_val, "PATH": os.environ.get("PATH", "")},
        allow_unsandboxed_fallback=True,
    )

    with pytest.raises(SandboxUnavailableError) as exc_info:
        await router.execute(IsolationTier.TIER_1_LOCAL_MICROVM, req, allow_downgrade=False)
    assert exc_info.value.requested_tier is IsolationTier.TIER_1_LOCAL_MICROVM

    res = await router.execute(IsolationTier.TIER_1_LOCAL_MICROVM, req, allow_downgrade=True)
    assert res.returncode == 0
    assert res.requested_tier is IsolationTier.TIER_1_LOCAL_MICROVM
    assert res.effective_tier is IsolationTier.TIER_0_WORKTREE
    assert res.downgraded is True
    assert "ENV=MISSING" in res.stdout
    assert secret_val not in res.stdout
    assert len(res.redacted_fields) >= 1


class _FailingOnceDesktop(SimulatedVirtualDesktop):
    """Simulated desktop that raises on execute once to trigger an ambiguous journal entry."""

    def __init__(self) -> None:
        super().__init__(io_delay_s=0.12)
        self.fail_next = False

    def execute(self, proposal: ComputerProposal) -> None:
        if self.fail_next:
            self.fail_next = False
            raise RuntimeError("CDP transport dropped mid-click")
        super().execute(proposal)


def _computer_use_ctx() -> PolicyContext:
    return PolicyContext(
        run_id="run-cu-p4",
        task_id="task-cu-p4",
        stage="validate",
        actor_id="qa-agent",
        role=AgentRole.BUILDER,
        autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
        isolation_tier=IsolationTier.TIER_4_VIRTUAL_DESKTOP,
        budget_ceiling=BudgetCeiling(
            allowed_effects=frozenset({ToolEffect.READ, ToolEffect.GUI}),
            allowed_hosts=("app.local",),
        ),
        registered_tools=frozenset({"computer_act", "computer_observe"}),
    )


def _assert_computer_policy_denials(ctx: PolicyContext) -> None:
    obs_ok = DesktopObservation(
        observation_id="obs-check",
        display_backend="simulated-virtual-desktop",
        active_app="chromium-virtual",
        window_title="QA App",
        occluded=False,
        frame_sha256="b" * 64,
    )
    for app_name in ("Terminal", "zsh", "1Password"):
        dec = evaluate_computer_proposal(
            ComputerProposal(
                proposal_id=f"p-{app_name}",
                run_id="run-cu-p4",
                task_id="task-cu-p4",
                observation_id="obs-check",
                kind=ComputerActionKind.CLICK,
                target_app=app_name,
            ),
            obs_ok,
            ctx,
        )
        assert dec.outcome is DecisionOutcome.DENY
        assert dec.rule_id == "SHELL_CAPABLE_APP_DENIED"

    obs_occluded = obs_ok.model_copy(update={"occluded": True})
    dec_occ = evaluate_computer_proposal(
        ComputerProposal(
            proposal_id="p-occ",
            run_id="run-cu-p4",
            task_id="task-cu-p4",
            observation_id="obs-check",
            kind=ComputerActionKind.CLICK,
            target_app="chromium-virtual",
        ),
        obs_occluded,
        ctx,
    )
    assert dec_occ.outcome is DecisionOutcome.DENY
    assert dec_occ.rule_id == "OCCLUDED_WINDOW_DENIED"


async def _verify_pip_reconcile_via_hub(
    tmp_path: Path, pip_store: PipFrameStore, journal: EffectJournal, entry_id: str
) -> None:
    hub = HubServer(tmp_path)
    try:
        attach_pip_state(hub, pip_store=pip_store, journal=journal)
        read_hdrs, approver_hdrs = await _login_and_unlock(hub)
        pip_page = await hub.handle_http_request(HttpRequest("GET", "/pip", read_hdrs))
        assert pip_page.status_code == 200
        pip_html = pip_page.body.decode("utf-8")
        assert "reconcile-alert-banner" in pip_html and "desk-qa-1" in pip_html

        rec_body = json.dumps(
            {"entry_id": entry_id, "resolution": "verified-no-duplicate-submit"}
        ).encode("utf-8")
        assert (
            await hub.handle_http_request(
                HttpRequest("POST", "/api/pip/reconcile", read_hdrs, body=rec_body)
            )
        ).status_code == 403
        rec_ok = await hub.handle_http_request(
            HttpRequest("POST", "/api/pip/reconcile", approver_hdrs, body=rec_body)
        )
        assert rec_ok.status_code == 200 and json.loads(rec_ok.body)["blocked"] is False
    finally:
        hub.close()


async def test_phase4_e2e_computer_use_pip_reconcile_and_event_loop_lag(
    tmp_path: Path,
) -> None:
    """Prove 5-step loop, 0400 evidence, denylists, ambiguous reconcile, PiP HTML, & <20ms lag."""
    ctx = _computer_use_ctx()
    _assert_computer_policy_denials(ctx)

    ev_store = EvidenceStore(tmp_path / ".raildeck" / "evidence")
    journal = EffectJournal(tmp_path / ".raildeck" / "computer_use" / "effects.jsonl")
    pip_store = PipFrameStore(tmp_path / ".raildeck" / "pip_sessions.json")
    desktop = _FailingOnceDesktop()

    def _approve(
        prop: ComputerProposal, _obs: DesktopObservation, _dec: Decision
    ) -> ComputerAuthorization:
        return ComputerAuthorization(
            proposal_id=prop.proposal_id,
            decision=DecisionOutcome.ALLOW,
            approver_id="alice",
            reason="Approved in live E2E",
            rule_id="HUMAN_APPROVED",
        )

    runner = GovernedComputerUseRunner(
        desktop,
        journal,
        config=ComputerUseConfig(
            desk_id="desk-qa-1",
            evidence_store=ev_store,
            pip_store=pip_store,
            authorize_cb=_approve,
        ),
    )

    max_lag_ms = 0.0
    stop_flag = False

    async def _lag_monitor() -> None:
        nonlocal max_lag_ms
        interval = 0.005
        while not stop_flag:
            t0 = time.perf_counter()
            await asyncio.sleep(interval)
            max_lag_ms = max(max_lag_ms, max(0.0, ((time.perf_counter() - t0) - interval) * 1000.0))

    mon = asyncio.create_task(_lag_monitor())
    try:
        step1 = await runner.run_step(
            lambda obs: ComputerProposal(
                proposal_id="prop-step-1",
                run_id="run-cu-p4",
                task_id="task-cu-p4",
                observation_id=obs.observation_id,
                kind=ComputerActionKind.CLICK,
                target_app="chromium-virtual",
                target_ref="btn-submit",
            ),
            ctx,
        )
    finally:
        stop_flag = True
        await mon

    assert step1.journal_entry is not None and step1.journal_entry.status.value == "verified"
    assert step1.pre_evidence_id and step1.post_evidence_id and step1.receipt_evidence_id
    assert max_lag_ms < 20.0, f"Event-loop lag exceeded 20ms: {max_lag_ms:.2f}ms"
    if os.name == "posix":
        assert stat.S_IMODE(ev_store.blob_path(step1.receipt_evidence_id).stat().st_mode) == 0o400

    # Ambiguous failure blocks all further actions until POST /api/pip/reconcile clears it.
    desktop.fail_next = True
    with pytest.raises(RuntimeError, match="CDP transport dropped"):
        await runner.run_step(
            lambda obs: ComputerProposal(
                proposal_id="prop-step-2",
                run_id="run-cu-p4",
                task_id="task-cu-p4",
                observation_id=obs.observation_id,
                kind=ComputerActionKind.CLICK,
                target_app="chromium-virtual",
                target_ref="btn-submit",
            ),
            ctx,
        )
    with pytest.raises(AmbiguousEffectError):
        await runner.perceive()

    await _verify_pip_reconcile_via_hub(tmp_path, pip_store, journal, "eff_prop-step-2")

    desktop.io_delay_s = 0.0
    step3 = await runner.run_step(
        lambda obs: ComputerProposal(
            proposal_id="prop-step-3",
            run_id="run-cu-p4",
            task_id="task-cu-p4",
            observation_id=obs.observation_id,
            kind=ComputerActionKind.SCROLL,
            target_app="chromium-virtual",
        ),
        ctx,
    )
    assert step3.journal_entry is not None and step3.journal_entry.status.value == "verified"


async def test_phase4_e2e_cdp_websocket_socketpair_roundtrip() -> None:
    """Prove real RFC 6455 CDP handshake, masked framing, event skipping, & JSON-RPC roundtrip."""
    s_cli, s_srv = socket.socketpair()
    s_cli.setblocking(False)
    s_srv.setblocking(False)
    cli_r, cli_w = await asyncio.open_connection(sock=s_cli)
    srv_r, srv_w = await asyncio.open_connection(sock=s_srv)

    async def _cdp_peer() -> None:
        raw_req = (await srv_r.readuntil(b"\r\n\r\n")).decode("ascii")
        ws_key = ""
        for line in raw_req.split("\r\n"):
            if line.lower().startswith("sec-websocket-key:"):
                ws_key = line.split(":", maxsplit=1)[1].strip()
        srv_w.write(build_handshake_response(ws_key))
        await srv_w.drain()
        frame = await read_frame(srv_r, require_masked=True)
        assert frame is not None
        req_msg = json.loads(frame.text())
        srv_w.write(encode_frame(json.dumps({"method": "Page.loadEventFired"}).encode("utf-8")))
        srv_w.write(
            encode_frame(
                json.dumps({"id": req_msg["id"], "result": {"title": "CDP Live"}}).encode("utf-8")
            )
        )
        await srv_w.drain()

    peer_task = asyncio.create_task(_cdp_peer())
    client = await CdpWebSocketClient.handshake(cli_r, cli_w, target="/devtools/page/1")
    try:
        reply = await client.send_command("Runtime.evaluate", {"expression": "document.title"})
        assert reply == {"title": "CDP Live"}
    finally:
        await client.close()
        srv_w.close()
        await peer_task


async def test_phase4_e2e_upgraded_web_ui_studio3d_and_cli_cold_start(tmp_path: Path) -> None:
    """Prove unified nav, light/dark toggle, DOM order, XSS, freeze, 3D UX, and <150ms CLI."""
    if str(STUDIO3D_SRC) not in sys.path:
        sys.path.insert(0, str(STUDIO3D_SRC))
    import raildeck_studio3d

    hub = HubServer(tmp_path)
    try:
        tasks = TaskStore(hub.db)
        tasks.create_run(
            Run(
                run_id="run-ux-p4",
                workspace_root=str(tmp_path),
                spec_digest="sha256:ux-p4",
                stage="build",
                autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
                isolation_tier=IsolationTier.TIER_0_WORKTREE,
                state=TaskState.RUNNING,
            )
        )
        tasks.create_task(
            Task(
                task_id="task-ux-1",
                run_id="run-ux-p4",
                stage="build",
                role=AgentRole.BUILDER,
                title='Build <script>alert("xss")</script> Module',
                state=TaskState.RUNNING,
            )
        )
        read_hdrs, _ = await _login_and_unlock(hub)

        nav_paths = ("/", "/studio3d", "/timeline", "/arena", "/pip")
        deck_resp = await hub.handle_http_request(
            HttpRequest("GET", "/", read_hdrs, query={"run_id": ["run-ux-p4"]})
        )
        assert deck_resp.status_code == 200
        deck_html = deck_resp.body.decode("utf-8")
        for path in nav_paths:
            assert f'href="{path}"' in deck_html or f'href="{path}?run_id=run-ux-p4"' in deck_html
        assert 'id="theme-toggle"' in deck_html
        assert deck_html.index('id="semantic-studio"') < deck_html.index("<svg")
        assert '<script>alert("xss")</script>' not in deck_html

        s3d_resp = await hub.handle_http_request(
            HttpRequest("GET", "/studio3d", read_hdrs, query={"run_id": ["run-ux-p4"]})
        )
        assert s3d_resp.status_code == 200
        s3d_html = s3d_resp.body.decode("utf-8")
        for path in nav_paths:
            assert f'href="{path}"' in s3d_html or f'href="{path}?run_id=run-ux-p4"' in s3d_html
        assert 'id="studio3d-theme-toggle"' in s3d_html
        assert 'id="desk-inspector"' in s3d_html
        assert 'data-camera-mode="top-down"' in s3d_html
        assert 'id="studio3d-reset-view"' in s3d_html
        assert '<script defer src="/api/studio3d/client/fallback.js"></script>' in s3d_html
        fb_resp = await hub.handle_http_request(
            HttpRequest("GET", "/api/studio3d/client/fallback.js", read_hdrs)
        )
        assert fb_resp.status_code == 200 and {b"pointerdown", b"wheel"}.issubset(
            {t for t in (b"pointerdown", b"wheel") if t in fb_resp.body}
        )
        assert s3d_html.index('id="semantic-studio"') < s3d_html.index("<canvas")
        assert '<script>alert("xss")</script>' not in s3d_html

        # No-Fake-Activity freeze on disconnect.
        frozen_proj: dict[str, Any] = {
            "run_id": "run-ux-p4",
            "run_state": "running",
            "connected": False,
            "desks": [
                {"task_id": "task-ux-1", "stage": "build", "role": "builder", "state": "running"}
            ],
        }
        frozen_scene = raildeck_studio3d.build_scene_graph(frozen_proj)
        assert frozen_scene["frozen"] is True
        assert all(not d["avatar"]["animated"] for d in frozen_scene["desks"])
        frozen_html = raildeck_studio3d.render_studio3d_html(projection=frozen_proj)
        assert 'data-frozen="true"' in frozen_html
    finally:
        hub.close()

    # CLI cold-start latency (< 150 ms) for rdk --version, rdk replay --help, rdk race --help.
    rdk_bin = Path(sys.executable).parent / "rdk"
    for argv in (("--version",), ("replay", "--help"), ("race", "--help")):
        timings: list[float] = []
        for _ in range(3):
            t0 = time.perf_counter()
            proc = subprocess.run([str(rdk_bin), *argv], capture_output=True, text=True, check=True)
            assert proc.returncode == 0
            timings.append((time.perf_counter() - t0) * 1000.0)
        assert min(timings) < 150.0, f"CLI cold start too slow for {argv}: {timings}"
