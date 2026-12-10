"""Phase 5 (Final Agent-OS) Hard Mechanical Exit Gate Live E2E Suite.

Proves all 5 Phase 5 Exit Gates live with zero mocks and full sandbox safety:
1. Multi-Runtime Cordis E2E (2 runtimes, zero leaked fibers/DB/locks on unload)
2. #107 Reload Containment E2E (third-party extension in scrubbed python -I child)
3. 2-Repo A2A Federation E2E (Agent Cards, Hub JSON-RPC, R8, merged DSSE + CLI)
4. OKF FTS5 + Policy Crystallizer E2E (Hub compile, replay DENY, FTS5 provenance)
5. Red-Team Shadow Gold Seal E2E (bug blocks seal, fix awards DSSE seal + CLI)
"""

from __future__ import annotations

import asyncio
import base64
import copy
import json
import os
import sqlite3
import stat
import subprocess
import sys
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    Attempt,
    AutonomyLevel,
    BudgetCeiling,
    DecisionOutcome,
    EnforcementTier,
    EvidenceRecord,
    IsolationTier,
    PolicyContext,
    Run,
    Task,
    TaskState,
    ToolAction,
    ToolEffect,
    ValidationVerdict,
    canonical_sha256,
    sha256_hex,
)
from raildeck.governance import PolicyBroker
from raildeck.governance.crystallizer import (
    CrystallizedRule,
    decide_with_crystallized,
)
from raildeck.governance.isolation import ExtensionIsolationError, IsolatedExtensionRequest
from raildeck.kernel import (
    ApprovalStore,
    EvidenceStore,
    LeaseFence,
    PrincipalCreate,
    TaskStore,
    ValidationOutcomeInput,
)
from raildeck.kernel.attestation import (
    build_flight_recorder_bundle,
    render_pr_badge,
    verify_flight_recorder_bundle,
)
from raildeck.kernel.ed25519 import Ed25519KeyPair
from raildeck.kernel.okf_fts5 import CrystallizedRuleStore
from raildeck.kernel.os_compat import ExclusiveFileLock
from raildeck.runtime.checkpoints.cow import compute_tree_digest
from raildeck.runtime.cordis import Context
from raildeck.runtime.cordis_host import RaildeckCordisHost, RaildeckRuntimeInstance
from raildeck.runtime.federation import (
    FederatedTaskRequest,
    FederatedTaskResult,
    FederationCoordinator,
    FederationPolicyError,
    LocalFederatedPeer,
)
from raildeck.runtime.redteam import (
    AdversarialCommand,
    RedTeamConfig,
    RedTeamDeps,
    RedTeamShadowRunner,
    verify_gold_attestation_seal,
)
from raildeck.runtime.worker import StepResult, WorkerStepContext
from raildeck.surfaces.a2a import (
    A2ADispatcherConfig,
    A2ARpcDispatcher,
    peer_card_from_agent_card,
)
from raildeck.surfaces.hub import APPROVE_TOKEN_HEADER, HttpRequest, HubServer
from raildeck.surfaces.hub.routes.a2a import attach_a2a_state

pytestmark = pytest.mark.live


def _flip_one_bit_b64(encoded: str) -> str:
    raw = bytearray(base64.b64decode(encoded.encode("ascii"), validate=True))
    raw[len(raw) // 2] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


def _run_cli_attest_verify(bundle_path: Path, public_key_hex: str) -> tuple[int, dict[str, Any]]:
    rdk_bin = Path(sys.executable).parent / "rdk"
    cmd = (
        [str(rdk_bin)]
        if rdk_bin.is_file()
        else [sys.executable, "-m", "raildeck.surfaces.cli.app"]
    )
    proc = subprocess.run(
        [
            *cmd,
            "attest",
            "verify",
            str(bundle_path),
            "--public-key",
            public_key_hex,
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert proc.stdout.strip(), f"rdk attest verify produced empty stdout: stderr={proc.stderr!r}"
    return proc.returncode, json.loads(proc.stdout)


async def _hub_login_and_approve(
    hub: HubServer,
    *,
    principal_id: str = "alice",
    secret: str = "alice-secret",
) -> tuple[str, dict[str, str]]:
    code = hub.issue_launch_code()
    launch = await hub.handle_http_request(
        HttpRequest("GET", "/auth/launch", {"host": "127.0.0.1:8770"}, query={"code": [code]})
    )
    assert launch.status_code == 302
    cookie = launch.headers["Set-Cookie"].split(";", maxsplit=1)[0]
    sess = hub.auth.verify_request_session({"cookie": cookie})
    assert sess is not None

    approvals = ApprovalStore(hub.db)
    if hub.db.query_one("SELECT 1 FROM principals WHERE principal_id = ?", (principal_id,)) is None:
        approvals.register_principal(
            PrincipalCreate(
                principal_id, f"{principal_id} Manager", ("adjudicator", "reviewer"), secret
            )
        )
    unlock = await hub.handle_http_request(
        HttpRequest(
            "POST",
            "/api/approver-session",
            {"host": "127.0.0.1:8770", "cookie": cookie, "x-raildeck-csrf": sess.csrf_token},
            body=json.dumps({"principal_id": principal_id, "secret": secret}).encode("utf-8"),
        )
    )
    assert unlock.status_code == 200
    token = str(json.loads(unlock.body)["token"])
    return cookie, {
        "host": "127.0.0.1:8770",
        "cookie": cookie,
        "x-raildeck-csrf": sess.csrf_token,
        APPROVE_TOKEN_HEADER: token,
    }


class _LiveDagExecutor:
    """Real async StepExecutor writing a workspace artifact and recording executed tasks."""

    def __init__(self, tag: str) -> None:
        self.tag = tag
        self.executed: list[str] = []

    async def execute(self, ctx: WorkerStepContext) -> StepResult:
        await asyncio.sleep(0.01)
        self.executed.append(ctx.task.task_id)
        return StepResult(
            summary=f"{self.tag}:{ctx.task.task_id}:done",
            succeeded=True,
            output={"runtime": self.tag, "task_id": ctx.task.task_id},
        )


def _seed_runtime_run(rt: RaildeckRuntimeInstance, run_id: str, task_ids: tuple[str, ...]) -> None:
    rt.task_store.create_run(
        Run(
            run_id=run_id,
            workspace_root=str(rt.workspace_root),
            spec_digest=sha256_hex(f"phase5-spec:{run_id}".encode()),
            stage="build",
            autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
            isolation_tier=IsolationTier.TIER_0_WORKTREE,
            state=TaskState.QUEUED,
            budget_ceiling=BudgetCeiling(),
        )
    )
    for task_id in task_ids:
        rt.task_store.create_task(
            Task(
                task_id=task_id,
                run_id=run_id,
                stage="build",
                role=AgentRole.BUILDER,
                title=f"Phase5 live task {task_id}",
                budget_ceiling=BudgetCeiling(),
            )
        )


async def _assert_chained_pending_plugins_activate_once() -> None:
    chain_ctx = Context("chain-check")
    activated: list[str] = []

    def _p2(c: Context) -> None:
        activated.append(f"p2:{c.inject('svc_b')}")

    def _p1(c: Context) -> None:
        val = c.inject("svc_a")
        activated.append(f"p1:{val}")
        c.provide("svc_b", f"{val}->b")

    chain_ctx.plugin(_p2, name="p2", inject=("svc_b",))
    chain_ctx.plugin(_p1, name="p1", inject=("svc_a",), provide=("svc_b",))
    chain_ctx.provide("svc_a", "a")
    assert activated == ["p1:a", "p2:a->b"]
    assert chain_ctx.diagnose().ok is True
    await chain_ctx.dispose_async()
    assert chain_ctx.diagnose().ok is True


async def test_live_gate1_multi_runtime_cordis_isolation_and_zero_leak_unload(
    tmp_path: Path,
) -> None:
    """Exit Gate 1: Boot 2 runtimes in 1 process, run tasks, unload A with 0 leaks while B runs."""
    await _assert_chained_pending_plugins_activate_once()

    # Boot 2 independent Raildeck runtimes in ONE Python process.
    host = RaildeckCordisHost()
    ws_a, state_a = tmp_path / "ws_alpha", tmp_path / "state_alpha"
    ws_b, state_b = tmp_path / "ws_beta", tmp_path / "state_beta"
    ws_a.mkdir()
    ws_b.mkdir()

    rt_a = host.boot_runtime("rt-alpha", ws_a, state_a)
    rt_b = host.boot_runtime("rt-beta", ws_b, state_b)
    assert set(host.active_runtime_ids()) == {"rt-alpha", "rt-beta"}
    assert host.diagnose("rt-alpha").ok is True
    assert host.diagnose("rt-beta").ok is True

    _seed_runtime_run(rt_a, "run-alpha-1", ("task-a1", "task-a2"))
    _seed_runtime_run(rt_b, "run-beta-1", ("task-b1", "task-b2"))
    exec_a = _LiveDagExecutor("alpha")
    exec_b = _LiveDagExecutor("beta")

    res_a, res_b = await asyncio.gather(
        rt_a.dag_scheduler.run("run-alpha-1", exec_a),
        rt_b.dag_scheduler.run("run-beta-1", exec_b),
    )
    assert res_a.run.state is TaskState.SUCCEEDED
    assert res_b.run.state is TaskState.SUCCEEDED
    assert set(exec_a.executed) == {"task-a1", "task-a2"}
    assert set(exec_b.executed) == {"task-b1", "task-b2"}
    assert rt_a.outbox_store.list_events("run-beta-1") == []
    assert rt_b.outbox_store.list_events("run-alpha-1") == []

    # Unload Runtime A -> diagnose().ok with 0 leaked fibers/DB handles/locks.
    report_a = await host.unload_runtime("rt-alpha")
    assert report_a.ok is True
    assert report_a.active_fibers == 0
    assert report_a.leaked_resources == ()
    assert report_a.dangling_services == ()
    assert report_a.leaked_disposers == ()
    assert host.diagnose("rt-alpha") == report_a
    with pytest.raises(sqlite3.ProgrammingError):
        rt_a.db.query_one("SELECT 1")
    with ExclusiveFileLock(state_a / "runtime.lock", timeout_seconds=0.2):
        pass

    # Runtime B continues executing cleanly after Runtime A unloads.
    _seed_runtime_run(rt_b, "run-beta-2", ("task-b3",))
    res_b2 = await rt_b.dag_scheduler.run("run-beta-2", exec_b)
    assert res_b2.run.state is TaskState.SUCCEEDED
    assert "task-b3" in exec_b.executed
    assert host.diagnose("rt-beta").ok is True

    final_reports = await host.unload_all()
    assert final_reports["rt-beta"].ok is True
    assert final_reports["rt-beta"].active_fibers == 0
    assert host.active_runtime_ids() == ()


async def test_live_gate2_reload_containment_python_i_subprocess(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exit Gate 2 (#107): Third-party reload runs strictly in scrubbed python -I child."""
    mod_name = "phase5_live_third_party_reload_plugin"
    plugin_script = tmp_path / f"{mod_name}.py"
    plugin_script.write_text(
        "\n".join(
            [
                "import json, os, sys",
                "req = json.loads(sys.stdin.read())",
                "print(json.dumps({",
                "    'pid': os.getpid(),",
                "    'isolated': sys.flags.isolated,",
                "    'lifecycle': req['lifecycle'],",
                "    'extension_id': req['extension_id'],",
                "    'openai_key': os.environ.get('OPENAI_API_KEY'),",
                "    'payload': req['payload'],",
                "}))",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("OPENAI_API_KEY", "sk-live-phase5-canary-secret-999999")

    host = RaildeckCordisHost()
    ws_dir, state_dir = tmp_path / "ws_ext", tmp_path / "state_ext"
    ws_dir.mkdir()
    rt = host.boot_runtime("rt-reload", ws_dir, state_dir)

    try:
        with pytest.raises(ExtensionIsolationError):
            host.forbid_in_process_extension("third-party-ext", "reload")

        with pytest.raises(ExtensionIsolationError):
            host.reload_third_party_extension(
                "rt-reload",
                IsolatedExtensionRequest(
                    extension_id="third-party-ext",
                    entrypoint=plugin_script,
                    lifecycle="reload",
                    payload={"in_process": True},
                ),
            )

        result = await asyncio.to_thread(
            host.reload_third_party_extension,
            "rt-reload",
            IsolatedExtensionRequest(
                extension_id="third-party-ext",
                entrypoint=plugin_script,
                lifecycle="reload",
                payload={"action": "hot_reload", "rev": 5},
            ),
        )
        assert result.ok is True
        assert result.exit_code == 0
        assert result.response["pid"] != os.getpid()
        assert result.response["isolated"] == 1
        assert result.response["lifecycle"] == "reload"
        assert result.response["openai_key"] is None
        assert result.response["payload"] == {"action": "hot_reload", "rev": 5}
        assert mod_name not in sys.modules

        events = rt.outbox_store.list_events(rt.audit_run_id)
        reload_events = [e for e in events if e.event_type == "extension.reload"]
        assert len(reload_events) == 1
        assert reload_events[0].payload["isolation_mode"] == "python-I"
        assert reload_events[0].payload["ok"] is True
    finally:
        reports = await host.unload_all()
        assert reports["rt-reload"].ok is True
        assert reports["rt-reload"].active_fibers == 0


def _run_real_repo_contract_task(
    hub: HubServer,
    repo_id: str,
    signing_key: Ed25519KeyPair,
    req: FederatedTaskRequest,
    tier: EnforcementTier,
) -> FederatedTaskResult:
    tasks = TaskStore(hub.db)
    evidence = EvidenceStore(hub.workspace_root / ".raildeck" / "evidence", db=hub.db)
    run_id = f"run-{repo_id}-{req.delegation_id}"
    tasks.create_run(
        Run(
            run_id=run_id,
            workspace_root=str(hub.workspace_root),
            spec_digest=req.contract_digest,
            stage="federated-contract",
            autonomy_level=AutonomyLevel.AUTO_PILOT,
            state=TaskState.RUNNING,
            budget_ceiling=req.effective_ceiling(),
        )
    )
    task = tasks.create_task(
        Task(
            task_id=f"task-{repo_id}-{req.delegation_id}",
            run_id=run_id,
            stage="federated-contract",
            role=AgentRole.BUILDER,
            title=req.task_title,
            state=TaskState.QUEUED,
            budget_ceiling=req.effective_ceiling(),
        )
    )
    leased = tasks.lease_task(task.task_id, f"worker-{repo_id}")
    tasks.transition_task(
        leased.task_id,
        TaskState.RUNNING,
        fence=LeaseFence(f"worker-{repo_id}", leased.fencing_epoch),
    )
    ev = evidence.put_record(
        EvidenceRecord(
            subject={"repo_id": repo_id, "contract_digest": req.contract_digest},
            provider="raildeck-a2a-live",
            predicate_type="https://raildeck.dev/evidence/api-client-contract/v1",
            operation="verify_api_client_contract",
            parameters={"source_repo": req.source_repo, "target_repo": repo_id},
            normalized_result={"repo_id": repo_id, "compatible": True, "payload": req.payload},
        ),
        run_id=run_id,
    )
    attempt = Attempt(
        attempt_id=f"att-{repo_id}-{req.delegation_id}",
        task_id=leased.task_id,
        run_id=run_id,
        fencing_epoch=leased.fencing_epoch,
        verdict=ValidationVerdict.PASS,
    )
    committed = tasks.finish_validation_and_schedule_retry(
        ValidationOutcomeInput(attempt=attempt, lease_owner=f"worker-{repo_id}", actor=repo_id)
    )
    tasks.update_run_state(run_id, TaskState.SUCCEEDED, actor=repo_id)
    bundle = build_flight_recorder_bundle(
        db=hub.db,
        evidence=evidence,
        run_id=run_id,
        signing_key=signing_key,
        enforcement_tier=tier.value,
    )
    return FederatedTaskResult(
        delegation_id=req.delegation_id,
        target_repo=repo_id,
        status=committed.task.state,
        verdict=ValidationVerdict.PASS,
        child_attestation=bundle,
        evidence_digests=(ev.evidence_id,),
        enforcement_tier=tier,
    )


def _assert_dsse_offline_and_tamper_rejected(
    bundle: dict[str, Any],
    public_key_hex: str,
    tmp_path: Path,
    *,
    prefix: str,
    expected_run_id: str | None = None,
    gold: bool = False,
) -> None:
    assert verify_flight_recorder_bundle(bundle, public_key_hex=public_key_hex).ok is True
    if gold:
        assert verify_gold_attestation_seal(bundle, public_key_hex=public_key_hex).ok is True

    att_file = tmp_path / f"{prefix}.attest.json"
    att_file.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    rc, cli_out = _run_cli_attest_verify(att_file, public_key_hex)
    assert rc == 0 and cli_out["ok"] is True
    if expected_run_id is not None:
        assert cli_out["run_id"] == expected_run_id

    tampered = copy.deepcopy(bundle)
    tampered["payload"] = _flip_one_bit_b64(str(tampered["payload"]))
    tampered_file = tmp_path / f"{prefix}-tampered.attest.json"
    tampered_file.write_text(json.dumps(tampered), encoding="utf-8")
    assert verify_flight_recorder_bundle(tampered, public_key_hex=public_key_hex).ok is False
    if gold:
        assert verify_gold_attestation_seal(tampered, public_key_hex=public_key_hex).ok is False
    bad_rc, bad_out = _run_cli_attest_verify(tampered_file, public_key_hex)
    assert bad_rc == 1 and bad_out["ok"] is False


async def _boot_two_repo_federation_hubs(
    tmp_path: Path,
) -> tuple[
    HubServer, HubServer, FederationCoordinator, Ed25519KeyPair, BudgetCeiling, dict[str, str]
]:
    coord_key = Ed25519KeyPair.generate()
    api_key = Ed25519KeyPair.generate()
    client_key = Ed25519KeyPair.generate()
    api_hub = HubServer(tmp_path / "repo-api")
    client_hub = HubServer(tmp_path / "repo-client")
    api_disp = A2ARpcDispatcher(
        api_hub.stores.tasks,
        A2ADispatcherConfig(
            repo_id="repo-api",
            url="http://127.0.0.1:8781",
            signing_key=api_key,
            workspace_root=str(api_hub.workspace_root),
            enforcement_tier=EnforcementTier.TIER_1_KERNEL,
        ),
    )
    client_disp = A2ARpcDispatcher(
        client_hub.stores.tasks,
        A2ADispatcherConfig(
            repo_id="repo-client",
            url="http://127.0.0.1:8782",
            signing_key=client_key,
            workspace_root=str(client_hub.workspace_root),
            enforcement_tier=EnforcementTier.TIER_2_HOST_HOOK,
        ),
    )
    attach_a2a_state(api_hub, dispatcher=api_disp)
    attach_a2a_state(client_hub, dispatcher=client_disp)
    assert (
        await api_hub.handle_http_request(
            HttpRequest("GET", "/.well-known/agent.json", {"host": "127.0.0.1:8770"})
        )
    ).status_code == 401
    api_cookie, api_hdrs = await _hub_login_and_approve(api_hub)
    client_cookie, _ = await _hub_login_and_approve(client_hub)
    api_card_resp = await api_hub.handle_http_request(
        HttpRequest(
            "GET", "/.well-known/agent.json", {"host": "127.0.0.1:8770", "cookie": api_cookie}
        )
    )
    client_card_resp = await client_hub.handle_http_request(
        HttpRequest(
            "GET", "/.well-known/agent.json", {"host": "127.0.0.1:8770", "cookie": client_cookie}
        )
    )
    assert api_card_resp.status_code == 200 and client_card_resp.status_code == 200
    api_card = peer_card_from_agent_card(json.loads(api_card_resp.body))
    client_card = peer_card_from_agent_card(json.loads(client_card_resp.body))
    parent_ceiling = BudgetCeiling(
        max_cost_usd=Decimal("5.00"),
        max_tokens=10_000,
        max_agent_exec_ms=60_000,
        allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE}),
    )
    coordinator = FederationCoordinator(
        source_repo="repo-api", signing_key=coord_key, root_ceiling=parent_ceiling
    )
    coordinator.register_peer(
        LocalFederatedPeer(
            api_card,
            lambda r: _run_real_repo_contract_task(
                api_hub, "repo-api", api_key, r, EnforcementTier.TIER_1_KERNEL
            ),
        ),
        ceiling=BudgetCeiling(
            max_cost_usd=Decimal("2.50"),
            max_tokens=5_000,
            max_agent_exec_ms=30_000,
            allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE}),
        ),
    )
    coordinator.register_peer(
        LocalFederatedPeer(
            client_card,
            lambda r: _run_real_repo_contract_task(
                client_hub, "repo-client", client_key, r, EnforcementTier.TIER_2_HOST_HOOK
            ),
        ),
        ceiling=BudgetCeiling(
            max_cost_usd=Decimal("2.00"),
            max_tokens=4_000,
            max_agent_exec_ms=25_000,
            allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE}),
        ),
    )
    attach_a2a_state(
        api_hub,
        dispatcher=A2ARpcDispatcher(
            api_hub.stores.tasks, api_disp.config, coordinator=coordinator
        ),
        coordinator=coordinator,
    )
    return api_hub, client_hub, coordinator, coord_key, parent_ceiling, api_hdrs


async def test_live_gate3_two_repo_a2a_federation_r8_and_merged_dsse_verify(
    tmp_path: Path,
) -> None:
    """Exit Gate 3: 2-Repo A2A Agent Card + JSON-RPC + R8 + merged DSSE + CLI verify & tamper."""
    (
        api_hub, client_hub, coordinator, coord_key, parent_ceiling, api_hdrs
    ) = await _boot_two_repo_federation_hubs(tmp_path)
    try:
        # R8 widening MUST be rejected over JSON-RPC AND against peer_ceiling.
        r8_rpc = await api_hub.handle_http_request(
            HttpRequest(
                "POST",
                "/a2a/rpc",
                api_hdrs,
                body=json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": "r8-rpc-1",
                        "method": "tasks/send",
                        "params": {
                            "delegation_id": "del-r8-rpc",
                            "source_repo": "repo-api",
                            "target_repo": "repo-client",
                            "task_title": "Attempt budget escape over A2A",
                            "parent_ceiling": {"max_cost_usd": "1.00", "max_tokens": 2000},
                            "requested_ceiling": {"max_cost_usd": "9.00", "max_tokens": 2000},
                        },
                    }
                ).encode("utf-8"),
            )
        )
        r8_json = json.loads(r8_rpc.body)
        assert r8_json["error"]["code"] == -32001
        assert r8_json["error"]["data"]["rule_id"] == "R8_CEILING_WIDENING"

        # Exceeding peer_ceiling ($2.00) while inside parent_ceiling ($5.00) MUST ALSO be denied.
        with pytest.raises(FederationPolicyError) as peer_exc:
            await coordinator.dispatch(
                FederatedTaskRequest(
                    delegation_id="del-peer-escape",
                    source_repo="repo-api",
                    target_repo="repo-client",
                    task_title="Exceed peer ceiling",
                    contract_digest="sha256:peer-escape",
                    parent_ceiling=parent_ceiling,
                    requested_ceiling=BudgetCeiling(
                        max_cost_usd=Decimal("3.50"),
                        max_tokens=3_000,
                        allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE}),
                    ),
                )
            )
        assert peer_exc.value.decision.rule_id == "R8_CEILING_WIDENING"

        # Unregistered target_repo over JSON-RPC MUST fail closed (-32004).
        unknown_rpc = await api_hub.handle_http_request(
            HttpRequest(
                "POST",
                "/a2a/rpc",
                api_hdrs,
                body=json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": "unknown-peer-1",
                        "method": "tasks/send",
                        "params": {
                            "delegation_id": "del-unknown-peer",
                            "source_repo": "repo-api",
                            "target_repo": "repo-nonexistent",
                            "task_title": "Must not run locally",
                        },
                    }
                ).encode("utf-8"),
            )
        )
        assert json.loads(unknown_rpc.body)["error"]["code"] == -32004

        # Delegate real API + Client cross-repo contract via JSON-RPC + Coordinator.
        contract = {"endpoint": "/v2/invoices", "schema": "2.0.0", "breaking": False}
        contract_digest = canonical_sha256(contract)

        fwd_rpc = await api_hub.handle_http_request(
            HttpRequest(
                "POST",
                "/a2a/rpc",
                api_hdrs,
                body=json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": "rpc-client-contract",
                        "method": "tasks/send",
                        "params": {
                            "delegation_id": "del-client-v2",
                            "source_repo": "repo-api",
                            "target_repo": "repo-client",
                            "task_title": "Validate client SDK against /v2/invoices",
                            "contract_digest": contract_digest,
                            "effect": ToolEffect.WRITE.value,
                            "parent_ceiling": parent_ceiling.model_dump(mode="json"),
                            "requested_ceiling": {
                                "max_cost_usd": "1.50",
                                "max_tokens": 3000,
                                "max_agent_exec_ms": 15000,
                                "allowed_effects": ["read", "write"],
                            },
                            "payload": contract,
                        },
                    }
                ).encode("utf-8"),
            )
        )
        assert fwd_rpc.status_code == 200
        client_res = FederatedTaskResult.model_validate(json.loads(fwd_rpc.body)["result"])
        assert client_res.status is TaskState.SUCCEEDED
        assert client_res.verdict is ValidationVerdict.PASS
        assert client_res.enforcement_tier is EnforcementTier.TIER_2_HOST_HOOK

        api_res = await coordinator.dispatch(
            FederatedTaskRequest(
                delegation_id="del-api-v2",
                source_repo="repo-api",
                target_repo="repo-api",
                task_title="Publish /v2/invoices OpenAPI contract",
                contract_digest=contract_digest,
                parent_ceiling=parent_ceiling,
                requested_ceiling=BudgetCeiling(
                    max_cost_usd=Decimal("1.80"),
                    max_tokens=4_000,
                    max_agent_exec_ms=20_000,
                    allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE}),
                ),
                effect=ToolEffect.WRITE,
                payload=contract,
            )
        )
        assert api_res.status is TaskState.SUCCEEDED

        # Merge & offline-verify cross-repo DSSE Ed25519 attestation (library + CLI + tamper).
        merged = coordinator.build_merged_attestation(
            "rel-invoices-v2", (api_res, client_res), policy_digest="sha256:phase5-a2a"
        )
        assert merged.verdict is ValidationVerdict.PASS
        assert len(merged.children) == 2
        assert merged.enforcement_tier is EnforcementTier.TIER_2_HOST_HOOK
        assert "VERIFIED (Ed25519 DSSE)" in render_pr_badge(
            merged.dsse_bundle, public_key_hex=coord_key.public_key_hex
        )
        _assert_dsse_offline_and_tamper_rejected(
            merged.dsse_bundle,
            coord_key.public_key_hex,
            tmp_path,
            prefix="merged-release",
            expected_run_id="rel-invoices-v2",
        )
    finally:
        api_hub.close()
        client_hub.close()


async def test_live_gate4_okf_fts5_and_policy_crystallizer_e2e(tmp_path: Path) -> None:
    """Exit Gate 4: Hub compile with approver -> replay DENY + OKF FTS5 cited provenance."""
    hub = HubServer(tmp_path / "okf_ws")
    try:
        run_id = "run-phase5-okf"
        TaskStore(hub.db).create_run(
            Run(
                run_id=run_id,
                workspace_root=str(hub.workspace_root),
                spec_digest="sha256:phase5-okf-spec",
                stage="build",
                autonomy_level=AutonomyLevel.AUTO_PILOT,
                state=TaskState.RUNNING,
            )
        )
        cookie, approver_hdrs = await _hub_login_and_approve(hub)

        # Baseline: AUTO_PILOT allows write_file on deploy/prod.yaml before crystallization.
        rejected_action = ToolAction(
            tool_name="write_file",
            effect=ToolEffect.WRITE,
            target_paths=("deploy/prod.yaml",),
        )
        policy_ctx = PolicyContext(
            run_id=run_id,
            task_id="task-okf-1",
            stage="build",
            actor_id="agent-builder",
            role=AgentRole.BUILDER,
            autonomy_level=AutonomyLevel.AUTO_PILOT,
            workspace_root=str(hub.workspace_root),
            registered_tools=frozenset({"write_file", "read_file"}),
            budget_ceiling=BudgetCeiling(
                allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE}),
                allowed_paths=(str(hub.workspace_root),),
            ),
        )
        broker = PolicyBroker()
        assert broker.decide(rejected_action, policy_ctx).outcome is DecisionOutcome.ALLOW

        # Compile guardrail via Hub POST /api/crystallizer/compile with approver token.
        compile_body = json.dumps(
            {
                "title": "Forbid direct prod manifest edits",
                "reason": "Manager rejected unreviewed edit to deploy/prod.yaml",
                "source_run_id": run_id,
                "source_evidence_id": "ev_live_reject_prod_01",
                "role": "builder",
                "tags": ["production", "deploy"],
                "action": {
                    "tool_name": "write_file",
                    "effect": "write",
                    "target_paths": ["deploy/prod.yaml"],
                },
            }
        ).encode("utf-8")

        # Read-only cookie without approver token MUST be 403.
        denied_compile = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/crystallizer/compile",
                {"host": "127.0.0.1:8770", "cookie": cookie},
                body=compile_body,
            )
        )
        assert denied_compile.status_code == 403

        compiled_resp = await hub.handle_http_request(
            HttpRequest("POST", "/api/crystallizer/compile", approver_hdrs, body=compile_body)
        )
        assert compiled_resp.status_code == 201
        compiled_json = json.loads(compiled_resp.body)
        rule_id = str(compiled_json["rule"]["rule_id"])
        assert rule_id.startswith("cryst_")
        assert compiled_json["rule"]["cedar_forbid_expr"].startswith("forbid(")
        assert compiled_json["okf_entry"]["evidence_id"] == "ev_live_reject_prod_01"
        assert compiled_json["okf_entry"]["advisory_only"] is True
        assert compiled_json["event"]["event_type"] == "crystallized_rule.compiled"

        # Load persisted crystallized rules and replay exact action -> deterministic DENY!
        okf_db = hub.db.path.parent / "okf.sqlite3"
        with CrystallizedRuleStore(okf_db) as rule_store:
            rules: list[CrystallizedRule] = rule_store.list_rules()
        assert len(rules) == 1 and rules[0].rule_id == rule_id

        replay_decision = decide_with_crystallized(
            rejected_action, policy_ctx, rules, broker=broker
        )
        assert replay_decision.outcome is DecisionOutcome.DENY
        assert replay_decision.rule_id == f"CRYSTALLIZED:{rule_id}"
        assert "ev_live_reject_prod_01" in replay_decision.reason

        # Absolute path replay is also denied; unrelated path stays allowed.
        abs_action = ToolAction(
            tool_name="write_file",
            effect=ToolEffect.WRITE,
            target_paths=(str(hub.workspace_root / "deploy" / "prod.yaml"),),
        )
        assert decide_with_crystallized(abs_action, policy_ctx, rules, broker=broker).is_denied
        safe_action = ToolAction(
            tool_name="write_file",
            effect=ToolEffect.WRITE,
            target_paths=("src/service.py",),
        )
        assert decide_with_crystallized(safe_action, policy_ctx, rules, broker=broker).is_allowed

        # Query GET /api/okf/search -> cited evidence_id provenance + advisory_only=True.
        search_resp = await hub.handle_http_request(
            HttpRequest(
                "GET",
                "/api/okf/search",
                {"host": "127.0.0.1:8770", "cookie": cookie},
                query={"q": ["prod manifest deploy"]},
            )
        )
        assert search_resp.status_code == 200
        search_data = json.loads(search_resp.body)
        assert search_data["advisory_only"] is True
        assert search_data["count"] >= 1
        hit = search_data["hits"][0]
        assert hit["evidence_id"] == "ev_live_reject_prod_01"
        assert hit["run_id"] == run_id
        assert hit["advisory_only"] is True

        # Hostile FTS5 operator injection query via Hub MUST NOT error (200 safe response).
        hostile_resp = await hub.handle_http_request(
            HttpRequest(
                "GET",
                "/api/okf/search",
                {"host": "127.0.0.1:8770", "cookie": cookie},
                query={"q": ['NEAR/3 OR NOT * ( ) ; DROP TABLE okf_entries;--']},
            )
        )
        assert hostile_resp.status_code == 200
        assert json.loads(hostile_resp.body)["advisory_only"] is True
    finally:
        hub.close()


async def test_live_gate5_redteam_shadow_blocks_bug_then_awards_gold_seal(
    tmp_path: Path,
) -> None:
    """Exit Gate 5: Seeded bug blocks Gold Seal in throwaway copy; fix awards DSSE Gold Seal."""
    repo = tmp_path / "billing_repo"
    state_dir = tmp_path / "redteam_state"
    repo.mkdir()
    (repo / "billing.py").write_text(
        "def split_total(amount: int, seats: int) -> float:\n"
        "    return amount / seats\n",
        encoding="utf-8",
    )
    (repo / "edge_probe.py").write_text(
        "from pathlib import Path\n"
        "from billing import split_total\n\n"
        "Path('redteam_throwaway_touch.txt').write_text('isolated', encoding='utf-8')\n"
        "assert split_total(100, 4) == 25.0\n"
        "assert split_total(100, 0) == 0.0, 'zero seats must not crash'\n",
        encoding="utf-8",
    )
    before_digest = compute_tree_digest(repo)

    key = Ed25519KeyPair.generate()
    runner = RedTeamShadowRunner(repo, deps=RedTeamDeps(signing_key=key))
    edge_cmd = AdversarialCommand(
        name="zero-seats-edge",
        argv=(sys.executable, "edge_probe.py"),
        severity="high",
    )

    # 1. Seeded bug -> reproduced in throwaway copy, Gold Seal BLOCKED, live repo untouched.
    blocked = await runner.run(
        RedTeamConfig(run_id="rt-live-buggy", commands=(edge_cmd,), state_dir=state_dir)
    )
    assert blocked.gold_seal_awarded is False
    assert blocked.gold_attestation is None
    assert len(blocked.blocking_findings) == 1
    assert "ZeroDivisionError" in blocked.blocking_findings[0].reproducer
    assert blocked.throwaway_cleaned is True
    assert not Path(blocked.throwaway_dir).exists()
    assert not (repo / "redteam_throwaway_touch.txt").exists()
    assert compute_tree_digest(repo) == before_digest

    ev_store = EvidenceStore(state_dir / "evidence")
    blob = ev_store.blob_path(blocked.blocking_findings[0].evidence_id)
    assert blob.exists()
    if os.name == "posix":
        assert stat.S_IMODE(os.lstat(blob).st_mode) == 0o400

    # 2. Fix bug -> re-run -> Gold Attestation Seal issued & verified offline (lib + CLI + tamper).
    (repo / "billing.py").write_text(
        "def split_total(amount: int, seats: int) -> float:\n"
        "    if seats <= 0:\n"
        "        return 0.0\n"
        "    return amount / seats\n",
        encoding="utf-8",
    )
    fixed_digest = compute_tree_digest(repo)
    passed = await runner.run(
        RedTeamConfig(run_id="rt-live-fixed", commands=(edge_cmd,), state_dir=state_dir)
    )
    assert passed.gold_seal_awarded is True
    assert passed.blocking_findings == ()
    assert passed.gold_attestation is not None
    assert passed.gold_attestation.seal == "gold"
    assert passed.throwaway_cleaned is True
    assert compute_tree_digest(repo) == fixed_digest

    seal = passed.gold_attestation
    assert seal.verify().ok is True
    assert seal.attestation_path is not None and Path(seal.attestation_path).is_file()
    _assert_dsse_offline_and_tamper_rejected(
        seal.dsse_bundle,
        key.public_key_hex,
        tmp_path,
        prefix="gold-seal",
        gold=True,
    )
