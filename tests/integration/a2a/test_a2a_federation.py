"""End-to-end integration tests for A2A Agent Card, fail-closed RPC, & 2-repo federation."""

from __future__ import annotations

import base64
import json
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    Attempt,
    AutonomyLevel,
    BudgetCeiling,
    EnforcementTier,
    EvidenceRecord,
    Run,
    Task,
    TaskState,
    ToolEffect,
    ValidationVerdict,
    canonical_sha256,
)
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
from raildeck.runtime.federation import (
    FederatedTaskRequest,
    FederatedTaskResult,
    FederationCoordinator,
    FederationError,
    FederationPolicyError,
    FederationVerificationError,
    LocalFederatedPeer,
    PeerAgentCard,
    RemoteA2APeer,
)
from raildeck.surfaces.a2a import (
    A2ADispatcherConfig,
    A2ARpcDispatcher,
    peer_card_from_agent_card,
)
from raildeck.surfaces.hub import (
    APPROVE_TOKEN_HEADER,
    HttpRequest,
    HubServer,
)
from raildeck.surfaces.hub.routes.a2a import attach_a2a_state

pytestmark = pytest.mark.integration


def _flip_one_bit_b64(encoded: str) -> str:
    raw = bytearray(base64.b64decode(encoded.encode("ascii"), validate=True))
    raw[0] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


async def _login_hub(hub: HubServer) -> str:
    code = hub.issue_launch_code()
    resp = await hub.handle_http_request(
        HttpRequest("GET", "/auth/launch", {"host": "127.0.0.1:8770"}, query={"code": [code]})
    )
    assert resp.status_code == 302
    return resp.headers["Set-Cookie"].split(";", maxsplit=1)[0]


async def _approver_headers(hub: HubServer, cookie: str) -> dict[str, str]:
    ApprovalStore(hub.db).register_principal(
        PrincipalCreate("alice", "Alice Approver", ("adjudicator", "reviewer"), "alice-secret")
    )
    sess = hub.auth.verify_request_session({"cookie": cookie})
    assert sess is not None
    resp = await hub.handle_http_request(
        HttpRequest(
            "POST",
            "/api/approver-session",
            {"host": "127.0.0.1:8770", "cookie": cookie, "x-raildeck-csrf": sess.csrf_token},
            body=json.dumps({"principal_id": "alice", "secret": "alice-secret"}).encode("utf-8"),
        )
    )
    assert resp.status_code == 200
    token = str(json.loads(resp.body)["token"])
    return {
        "host": "127.0.0.1:8770",
        "cookie": cookie,
        "x-raildeck-csrf": sess.csrf_token,
        APPROVE_TOKEN_HEADER: token,
    }


def _execute_repo_delegation(
    hub: HubServer,
    repo_id: str,
    signing_key: Ed25519KeyPair,
    req: FederatedTaskRequest,
    tier: EnforcementTier,
) -> FederatedTaskResult:
    """Execute a real SQLite TaskStore + 0400 EvidenceStore + signed DSSE run for one repo."""
    tasks = TaskStore(hub.db)
    evidence = EvidenceStore(hub.workspace_root / ".raildeck" / "evidence", db=hub.db)
    run_id = f"run-{repo_id}-{req.delegation_id}"
    tasks.create_run(
        Run(
            run_id=run_id,
            workspace_root=str(hub.workspace_root),
            spec_digest=req.contract_digest,
            stage="federated",
            autonomy_level=AutonomyLevel.AUTO_PILOT,
            state=TaskState.RUNNING,
            budget_ceiling=req.effective_ceiling(),
        )
    )
    task = tasks.create_task(
        Task(
            task_id=f"task-{repo_id}-{req.delegation_id}",
            run_id=run_id,
            stage="federated",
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

    ev_rec = EvidenceRecord(
        subject={"repo_id": repo_id, "artifact": "contract"},
        provider="raildeck-a2a",
        predicate_type="https://raildeck.dev/evidence/contract-check/v1",
        operation="verify_contract",
        parameters={"contract_digest": req.contract_digest, "source_repo": req.source_repo},
        normalized_result={"repo_id": repo_id, "compatible": True, "payload": req.payload},
    )
    stored_ev = evidence.put_record(ev_rec, run_id=run_id)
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
        evidence_digests=(stored_ev.evidence_id,),
        enforcement_tier=tier,
    )


async def test_a2a_agent_card_discovery_and_fail_closed_rpc_auth(tmp_path: Path) -> None:
    hub = HubServer(tmp_path / "repo-hub")
    try:
        assert "raildeck.surfaces.hub.routes.a2a" in hub.discovered_route_modules
        key = Ed25519KeyPair.generate()
        cfg = A2ADispatcherConfig(
            repo_id="repo-hub",
            url="http://127.0.0.1:8770",
            signing_key=key,
            workspace_root=str(hub.workspace_root),
            autonomy_level=AutonomyLevel.AUTO_PILOT,
            enforcement_tier=EnforcementTier.TIER_2_HOST_HOOK,
        )
        dispatcher = A2ARpcDispatcher(hub.stores.tasks, cfg)
        attach_a2a_state(hub, dispatcher=dispatcher)

        # Unauthenticated discovery & RPC MUST fail closed (401).
        unauth_card = await hub.handle_http_request(
            HttpRequest("GET", "/.well-known/agent.json", {"host": "127.0.0.1:8770"})
        )
        assert unauth_card.status_code == 401

        unauth_rpc = await hub.handle_http_request(
            HttpRequest("POST", "/a2a/rpc", {"host": "127.0.0.1:8770"}, body=b"{}")
        )
        assert unauth_rpc.status_code == 401

        # Read session cookie unlocks GET /.well-known/agent.json, NOT POST /a2a/rpc (403)!
        cookie = await _login_hub(hub)
        card_resp = await hub.handle_http_request(
            HttpRequest(
                "GET", "/.well-known/agent.json", {"host": "127.0.0.1:8770", "cookie": cookie}
            )
        )
        assert card_resp.status_code == 200
        card_json = json.loads(card_resp.body)
        assert card_json["publicKeyHex"] == key.public_key_hex
        assert card_json["repoId"] == "repo-hub"
        assert card_json["enforcementTier"] == EnforcementTier.TIER_2_HOST_HOOK.value
        assert card_json["authentication"]["failClosed"] is True
        assert card_json["capabilities"]["federation"] is True
        assert len(card_json["skills"]) >= 1
        peer_card = peer_card_from_agent_card(card_json)
        assert peer_card.repo_id == "repo-hub"
        assert peer_card.public_key_hex == key.public_key_hex

        no_approver_rpc = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/a2a/rpc",
                {"host": "127.0.0.1:8770", "cookie": cookie},
                body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "agent/card"}).encode(),
            )
        )
        assert no_approver_rpc.status_code == 403

        # With valid approver token, JSON-RPC 2.0 works AND enforces Law 4 PolicyBroker!
        hdrs = await _approver_headers(hub, cookie)

        # R6 closed-world denial for unregistered tool name.
        r6_resp = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/a2a/rpc",
                hdrs,
                body=json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": "r6-1",
                        "method": "tasks/send",
                        "params": {
                            "delegation_id": "del-r6",
                            "source_repo": "repo-api",
                            "task_title": "Invoke unknown tool",
                            "tool_name": "evil.unregistered_shell",
                        },
                    }
                ).encode(),
            )
        )
        assert r6_resp.status_code == 200
        r6_body = json.loads(r6_resp.body)
        assert r6_body["error"]["code"] == -32001
        assert r6_body["error"]["data"]["rule_id"] == "R6_UNREGISTERED_TOOL"

        # R8 ceiling widening denial across peer boundary.
        r8_resp = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/a2a/rpc",
                hdrs,
                body=json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": "r8-1",
                        "method": "tasks/send",
                        "params": {
                            "delegation_id": "del-r8",
                            "source_repo": "repo-api",
                            "task_title": "Attempt ceiling escape",
                            "parent_ceiling": {"max_cost_usd": "1.00", "max_tokens": 2000},
                            "requested_ceiling": {"max_cost_usd": "5.00", "max_tokens": 2000},
                        },
                    }
                ).encode(),
            )
        )
        assert r8_resp.status_code == 200
        r8_body = json.loads(r8_resp.body)
        assert r8_body["error"]["code"] == -32001
        assert r8_body["error"]["data"]["rule_id"] == "R8_CEILING_WIDENING"

        # Valid tasks/send -> tasks/get -> tasks/cancel lifecycle with EnforcementTier propagation.
        send_resp = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/a2a/rpc",
                hdrs,
                body=json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": "ok-1",
                        "method": "tasks/send",
                        "params": {
                            "delegation_id": "del-valid-1",
                            "source_repo": "repo-api",
                            "task_title": "Sync OpenAPI schema",
                            "enforcement_tier": EnforcementTier.TIER_1_KERNEL.value,
                            "parent_ceiling": {"max_cost_usd": "2.00", "max_tokens": 4000},
                            "requested_ceiling": {"max_cost_usd": "1.50", "max_tokens": 3000},
                        },
                    }
                ).encode(),
            )
        )
        assert send_resp.status_code == 200
        send_body = json.loads(send_resp.body)
        assert send_body["result"]["status"] == TaskState.QUEUED.value
        # Conservative propagation: tier_1_kernel incoming + tier_2_host_hook node -> tier_2.
        assert send_body["result"]["enforcement_tier"] == EnforcementTier.TIER_2_HOST_HOOK.value

        get_resp = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/a2a/rpc",
                hdrs,
                body=json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": "ok-2",
                        "method": "tasks/get",
                        "params": {"task_id": "del-valid-1", "source_repo": "repo-api"},
                    }
                ).encode(),
            )
        )
        assert json.loads(get_resp.body)["result"]["status"] == TaskState.QUEUED.value

        cancel_resp = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/a2a/rpc",
                hdrs,
                body=json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": "ok-3",
                        "method": "tasks/cancel",
                        "params": {"task_id": "del-valid-1", "source_repo": "repo-api"},
                    }
                ).encode(),
            )
        )
        assert json.loads(cancel_resp.body)["result"]["status"] == TaskState.CANCELLED.value
    finally:
        hub.close()


async def test_a2a_tasks_get_cancel_ownership_and_policy_broker_gating(tmp_path: Path) -> None:
    hub = HubServer(tmp_path / "repo-hub-acl")
    try:
        key = Ed25519KeyPair.generate()
        cfg = A2ADispatcherConfig(
            repo_id="repo-hub",
            url="http://127.0.0.1:8770",
            signing_key=key,
            workspace_root=str(hub.workspace_root),
        )
        dispatcher = A2ARpcDispatcher(hub.stores.tasks, cfg)
        attach_a2a_state(hub, dispatcher=dispatcher)
        cookie = await _login_hub(hub)
        hdrs = await _approver_headers(hub, cookie)

        async def _rpc_post(method: str, params: dict[str, Any], rid: str) -> dict[str, Any]:
            resp = await hub.handle_http_request(
                HttpRequest(
                    "POST",
                    "/a2a/rpc",
                    hdrs,
                    body=json.dumps(
                        {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}
                    ).encode(),
                )
            )
            assert resp.status_code == 200
            return dict(json.loads(resp.body))

        send_body = await _rpc_post(
            "tasks/send",
            {"delegation_id": "del-owned-1", "source_repo": "repo-api", "task_title": "Sync"},
            "send-1",
        )
        assert send_body["result"]["status"] == TaskState.QUEUED.value

        # Missing & wrong source_repo fail closed (-32001).
        missing = await _rpc_post("tasks/get", {"task_id": "del-owned-1"}, "neg-missing")
        assert missing["error"]["code"] == -32001
        assert missing["error"]["data"]["rule_id"] == "A2A_OWNERSHIP_REQUIRED"

        wrong = await _rpc_post(
            "tasks/cancel",
            {"task_id": "del-owned-1", "source_repo": "repo-intruder"},
            "neg-wrong",
        )
        assert wrong["error"]["code"] == -32001
        assert wrong["error"]["data"]["rule_id"] == "A2A_OWNERSHIP_DENIED"

        # Local non-A2A task, validator task, & READ_ONLY_RECON cancel MUST be denied.
        hub.stores.tasks.create_run(
            Run(
                run_id="run-local-ro",
                workspace_root=str(hub.workspace_root),
                spec_digest="f" * 64,
                autonomy_level=AutonomyLevel.READ_ONLY_RECON,
            )
        )
        hub.stores.tasks.create_task(
            Task(
                task_id="local-only-task",
                run_id="run-local-ro",
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Local build task",
            )
        )
        local_deny = await _rpc_post(
            "tasks/get", {"task_id": "local-only-task", "source_repo": "repo-api"}, "neg-local"
        )
        assert local_deny["error"]["code"] == -32001
        assert local_deny["error"]["data"]["rule_id"] == "A2A_TASK_NOT_DELEGATED"

        hub.stores.tasks.create_task(
            Task(
                task_id="val-task-1",
                run_id="run-local-ro",
                stage="08-testing",
                role=AgentRole.VALIDATOR,
                title="Hidden validator task",
            )
        )
        dispatcher._owners["val-task-1"] = "repo-api"
        val_deny = await _rpc_post(
            "tasks/get", {"task_id": "val-task-1", "source_repo": "repo-api"}, "neg-val"
        )
        assert val_deny["error"]["code"] == -32001
        assert val_deny["error"]["data"]["rule_id"] == "A2A_VALIDATOR_TASK_FORBIDDEN"

        hub.stores.tasks.create_task(
            Task(
                task_id="ro-delegated-1",
                run_id="run-local-ro",
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Read-only run task",
            )
        )
        dispatcher._owners["ro-delegated-1"] = "repo-api"
        ro_cancel = await _rpc_post(
            "tasks/cancel", {"task_id": "ro-delegated-1", "source_repo": "repo-api"}, "neg-ro"
        )
        assert ro_cancel["error"]["code"] == -32001
        assert ro_cancel["error"]["data"]["rule_id"] == "AUTONOMY_READ_ONLY_DENY"
    finally:
        hub.close()


async def _setup_two_repo_mesh(
    tmp_path: Path,
) -> tuple[
    HubServer,
    HubServer,
    FederationCoordinator,
    Ed25519KeyPair,
    Ed25519KeyPair,
    Ed25519KeyPair,
    BudgetCeiling,
    str,
]:
    coord_key = Ed25519KeyPair.generate()
    api_key = Ed25519KeyPair.generate()
    client_key = Ed25519KeyPair.generate()
    api_hub = HubServer(tmp_path / "repo-api")
    client_hub = HubServer(tmp_path / "repo-client")
    attach_a2a_state(
        api_hub,
        dispatcher=A2ARpcDispatcher(
            api_hub.stores.tasks,
            A2ADispatcherConfig(
                repo_id="repo-api",
                url="http://127.0.0.1:8781",
                signing_key=api_key,
                workspace_root=str(api_hub.workspace_root),
                enforcement_tier=EnforcementTier.TIER_1_KERNEL,
            ),
        ),
    )
    attach_a2a_state(
        client_hub,
        dispatcher=A2ARpcDispatcher(
            client_hub.stores.tasks,
            A2ADispatcherConfig(
                repo_id="repo-client",
                url="http://127.0.0.1:8782",
                signing_key=client_key,
                workspace_root=str(client_hub.workspace_root),
                enforcement_tier=EnforcementTier.TIER_2_HOST_HOOK,
            ),
        ),
    )
    api_cookie = await _login_hub(api_hub)
    client_cookie = await _login_hub(client_hub)
    api_card_resp = await api_hub.handle_http_request(
        HttpRequest(
            "GET", "/.well-known/agent.json", {"host": "127.0.0.1:8781", "cookie": api_cookie}
        )
    )
    client_card_resp = await client_hub.handle_http_request(
        HttpRequest(
            "GET", "/.well-known/agent.json", {"host": "127.0.0.1:8782", "cookie": client_cookie}
        )
    )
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
            peer_card_from_agent_card(json.loads(api_card_resp.body)),
            lambda r: _execute_repo_delegation(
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
            peer_card_from_agent_card(json.loads(client_card_resp.body)),
            lambda r: _execute_repo_delegation(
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
    attach_a2a_state(api_hub, coordinator=coordinator)
    return (
        api_hub, client_hub, coordinator, coord_key, api_key, client_key, parent_ceiling, api_cookie
    )


async def test_two_repo_federation_r8_merged_dsse_and_tamper_rejection(tmp_path: Path) -> None:
    (
        api_hub, client_hub, coordinator, coord_key, api_key, client_key, parent_ceiling, api_cookie
    ) = await _setup_two_repo_mesh(tmp_path)
    try:
        peers_resp = await api_hub.handle_http_request(
            HttpRequest(
                "GET", "/api/federation/peers", {"host": "127.0.0.1:8781", "cookie": api_cookie}
            )
        )
        assert peers_resp.status_code == 200
        peers_data = json.loads(peers_resp.body)
        assert peers_data["count"] == 2
        assert {p["repo_id"] for p in peers_data["peers"]} == {"repo-api", "repo-client"}

        # 1. R8 widening MUST be rejected before peer execution.
        contract_payload: dict[str, Any] = {
            "endpoint": "/v2/orders",
            "schema_version": "2.1.0",
            "breaking": False,
        }
        contract_digest = canonical_sha256(contract_payload)
        widened_req = FederatedTaskRequest(
            delegation_id="del-widen-1",
            source_repo="repo-api",
            target_repo="repo-client",
            task_title="Update client SDK with widened budget",
            contract_digest=contract_digest,
            parent_ceiling=parent_ceiling,
            requested_ceiling=BudgetCeiling(
                max_cost_usd=Decimal("9.99"),
                max_tokens=50_000,
                allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE, ToolEffect.EXEC}),
            ),
            payload=contract_payload,
        )
        with pytest.raises(FederationPolicyError) as exc_info:
            await coordinator.dispatch(widened_req)
        assert exc_info.value.decision.rule_id == "R8_CEILING_WIDENING"

        # 2. Valid 2-repo contract delegation executes across API repo & Client repo.
        api_req = FederatedTaskRequest(
            delegation_id="del-api-contract",
            source_repo="repo-api",
            target_repo="repo-api",
            task_title="Publish v2 orders OpenAPI contract",
            contract_digest=contract_digest,
            parent_ceiling=parent_ceiling,
            requested_ceiling=BudgetCeiling(
                max_cost_usd=Decimal("2.00"),
                max_tokens=4_000,
                max_agent_exec_ms=20_000,
                allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE}),
            ),
            effect=ToolEffect.WRITE,
            payload=contract_payload,
        )
        client_req = FederatedTaskRequest(
            delegation_id="del-client-consumer",
            source_repo="repo-api",
            target_repo="repo-client",
            task_title="Verify client consumer against v2 orders contract",
            contract_digest=contract_digest,
            parent_ceiling=parent_ceiling,
            requested_ceiling=BudgetCeiling(
                max_cost_usd=Decimal("1.50"),
                max_tokens=3_000,
                max_agent_exec_ms=15_000,
                allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE}),
            ),
            effect=ToolEffect.WRITE,
            payload=contract_payload,
        )
        api_res, client_res = await coordinator.dispatch_all((api_req, client_req), parallel=True)
        assert api_res.status is TaskState.SUCCEEDED and api_res.verdict is ValidationVerdict.PASS
        assert (
            client_res.status is TaskState.SUCCEEDED
            and client_res.verdict is ValidationVerdict.PASS
        )
        assert client_res.enforcement_tier is EnforcementTier.TIER_2_HOST_HOOK
        assert api_res.child_attestation is not None and client_res.child_attestation is not None
        assert verify_flight_recorder_bundle(
            api_res.child_attestation, public_key_hex=api_key.public_key_hex
        ).ok
        assert verify_flight_recorder_bundle(
            client_res.child_attestation, public_key_hex=client_key.public_key_hex
        ).ok

        # 3. Build & offline-verify Merged Cross-Repo DSSE Ed25519 Attestation!
        merged = coordinator.build_merged_attestation(
            "rel-orders-v2", (api_res, client_res), policy_digest="sha256:fed-policy-v1"
        )
        assert merged.verdict is ValidationVerdict.PASS and len(merged.children) == 2
        assert merged.enforcement_tier is EnforcementTier.TIER_2_HOST_HOOK
        offline_ok = verify_flight_recorder_bundle(
            merged.dsse_bundle, public_key_hex=coord_key.public_key_hex
        )
        assert offline_ok.ok and offline_ok.run_id == "rel-orders-v2"
        assert "VERIFIED (Ed25519 DSSE)" in render_pr_badge(
            merged.dsse_bundle, public_key_hex=coord_key.public_key_hex
        )

        # 4. 1-bit tamper on merged payload OR signature MUST fail offline verification!
        tampered_payload = {
            **merged.dsse_bundle,
            "payload": _flip_one_bit_b64(str(merged.dsse_bundle["payload"])),
        }
        assert not verify_flight_recorder_bundle(
            tampered_payload, public_key_hex=coord_key.public_key_hex
        ).ok
        tampered_sig = {
            **merged.dsse_bundle,
            "signatures": [
                {
                    **merged.dsse_bundle["signatures"][0],
                    "sig": _flip_one_bit_b64(str(merged.dsse_bundle["signatures"][0]["sig"])),
                }
            ],
        }
        assert not verify_flight_recorder_bundle(
            tampered_sig, public_key_hex=coord_key.public_key_hex
        ).ok

        # 5. Tampered child attestation MUST fail closed on build_merged_attestation!
        bad_child = {
            **client_res.child_attestation,
            "payload": _flip_one_bit_b64(str(client_res.child_attestation["payload"])),
        }
        bad_client_res = client_res.model_copy(update={"child_attestation": bad_child})
        with pytest.raises(FederationVerificationError):
            coordinator.build_merged_attestation("rel-bad", (api_res, bad_client_res))
    finally:
        api_hub.close()
        client_hub.close()


async def test_a2a_rpc_forwards_to_peer_and_rejects_tampered_child_fail_dominantly(
    tmp_path: Path,
) -> None:
    (
        api_hub, client_hub, coordinator, _, _, client_key, parent_ceiling, api_cookie
    ) = await _setup_two_repo_mesh(tmp_path)
    try:
        api_disp = A2ARpcDispatcher(
            api_hub.stores.tasks,
            A2ADispatcherConfig(
                repo_id="repo-api",
                url="http://127.0.0.1:8781",
                signing_key=coordinator.signing_key,
                workspace_root=str(api_hub.workspace_root),
                autonomy_level=AutonomyLevel.AUTO_PILOT,
                node_ceiling=parent_ceiling,
            ),
            coordinator=coordinator,
        )
        attach_a2a_state(api_hub, dispatcher=api_disp, coordinator=coordinator)
        hdrs = await _approver_headers(api_hub, api_cookie)
        rpc_resp = await api_hub.handle_http_request(
            HttpRequest(
                "POST",
                "/a2a/rpc",
                hdrs,
                body=json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": "fwd-1",
                        "method": "tasks/send",
                        "params": {
                            "delegation_id": "del-rpc-fwd",
                            "source_repo": "repo-api",
                            "target_repo": "repo-client",
                            "task_title": "Verify consumer via RPC forward",
                            "effect": ToolEffect.WRITE.value,
                            "parent_ceiling": parent_ceiling.model_dump(mode="json"),
                            "requested_ceiling": {
                                "max_cost_usd": "1.50",
                                "max_tokens": 3000,
                                "max_agent_exec_ms": 15000,
                                "allowed_effects": ["read", "write"],
                            },
                        },
                    }
                ).encode(),
            )
        )
        assert rpc_resp.status_code == 200
        fwd_res = json.loads(rpc_resp.body)["result"]
        assert fwd_res["status"] == TaskState.SUCCEEDED.value
        assert fwd_res["verdict"] == ValidationVerdict.PASS.value
        assert verify_flight_recorder_bundle(
            fwd_res["child_attestation"], public_key_hex=client_key.public_key_hex
        ).ok

        # A peer returning a tampered attestation is downgraded fail-dominantly to FAILED/FAIL.
        tampered_peer_card = coordinator.list_peers()[1]
        coordinator.register_peer(
            LocalFederatedPeer(
                tampered_peer_card,
                lambda r: FederatedTaskResult(
                    delegation_id=r.delegation_id,
                    target_repo=r.target_repo,
                    status=TaskState.SUCCEEDED,
                    verdict=ValidationVerdict.PASS,
                    child_attestation={
                        **fwd_res["child_attestation"],
                        "payload": _flip_one_bit_b64(str(fwd_res["child_attestation"]["payload"])),
                    },
                ),
            )
        )
        bad_dispatch = await coordinator.dispatch(
            FederatedTaskRequest(
                delegation_id="del-tampered-peer",
                source_repo="repo-api",
                target_repo=tampered_peer_card.repo_id,
                task_title="Detect peer attestation tamper",
                contract_digest="sha256:contract-tamper",
                parent_ceiling=parent_ceiling,
            )
        )
        assert bad_dispatch.status is TaskState.FAILED
        assert bad_dispatch.verdict is ValidationVerdict.FAIL
        assert bad_dispatch.error is not None
    finally:
        api_hub.close()
        client_hub.close()


async def test_r8_peer_ceiling_bounds_unknown_target_fail_closed_and_url_scheme(
    tmp_path: Path,
) -> None:
    (
        api_hub, client_hub, coordinator, _, _, client_key, parent_ceiling, api_cookie
    ) = await _setup_two_repo_mesh(tmp_path)
    try:
        # 1a. $4.00 request under $5.00 parent MUST be denied against $2.00 peer_ceiling.
        exceeds_peer = FederatedTaskRequest(
            delegation_id="del-exceeds-peer",
            source_repo="repo-api",
            target_repo="repo-client",
            task_title="Exceed peer budget",
            contract_digest="sha256:c1",
            parent_ceiling=parent_ceiling,
            requested_ceiling=BudgetCeiling(
                max_cost_usd=Decimal("4.00"),
                max_tokens=3_000,
                max_agent_exec_ms=10_000,
                allowed_effects=frozenset({ToolEffect.READ}),
            ),
        )
        with pytest.raises(FederationPolicyError) as exc_info:
            await coordinator.dispatch(exceeds_peer)
        assert exc_info.value.decision.rule_id == "R8_CEILING_WIDENING"

        # 1b. $0.50 request under $1.00 parent MUST succeed against $2.00 peer_ceiling.
        tight_parent = BudgetCeiling(
            max_cost_usd=Decimal("1.00"),
            max_tokens=2_000,
            max_agent_exec_ms=10_000,
            allowed_effects=frozenset({ToolEffect.READ}),
        )
        within_both = FederatedTaskRequest(
            delegation_id="del-within-both",
            source_repo="repo-api",
            target_repo="repo-client",
            task_title="Narrower parent than peer ceiling",
            contract_digest="sha256:c2",
            parent_ceiling=tight_parent,
            requested_ceiling=BudgetCeiling(
                max_cost_usd=Decimal("0.50"),
                max_tokens=1_000,
                max_agent_exec_ms=5_000,
                allowed_effects=frozenset({ToolEffect.READ}),
            ),
        )
        ok_res = await coordinator.dispatch(within_both)
        assert ok_res.status is TaskState.SUCCEEDED and ok_res.verdict is ValidationVerdict.PASS

        # 2. Unregistered target_repo on tasks/send MUST fail closed with -32004 (never run local).
        hdrs = await _approver_headers(api_hub, api_cookie)
        for coord in (None, coordinator):
            disp = A2ARpcDispatcher(
                api_hub.stores.tasks,
                A2ADispatcherConfig(
                    repo_id="repo-api",
                    url="http://127.0.0.1:8781",
                    signing_key=coordinator.signing_key,
                    workspace_root=str(api_hub.workspace_root),
                ),
                coordinator=coord,
            )
            attach_a2a_state(api_hub, dispatcher=disp, coordinator=coord)
            tid = "del-ghost-no-coord" if coord is None else "del-ghost-with-coord"
            resp = await api_hub.handle_http_request(
                HttpRequest(
                    "POST",
                    "/a2a/rpc",
                    hdrs,
                    body=json.dumps({
                        "jsonrpc": "2.0",
                        "id": tid,
                        "method": "tasks/send",
                        "params": {
                            "delegation_id": tid,
                            "source_repo": "repo-api",
                            "target_repo": "repo-unregistered",
                            "task_title": "Must fail closed",
                        },
                    }).encode(),
                )
            )
            assert resp.status_code == 200
            assert json.loads(resp.body)["error"]["code"] == -32004
            with pytest.raises(KeyError):
                api_hub.stores.tasks.get_task(tid)

        # 3. RemoteA2APeer rejects non-http(s) URL schemes fail-closed.
        bad_remote = RemoteA2APeer(
            PeerAgentCard(
                name="evil-file-peer",
                version="0.1.0",
                url="file:///etc/passwd",
                repo_id="repo-file",
                public_key_hex=client_key.public_key_hex,
            )
        )
        with pytest.raises(FederationError, match="scheme"):
            await bad_remote.execute(within_both)
    finally:
        api_hub.close()
        client_hub.close()
