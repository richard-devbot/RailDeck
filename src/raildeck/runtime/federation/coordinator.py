"""Multi-repo A2A FederationCoordinator with R8 enforcement & merged DSSE attestations."""

from __future__ import annotations

import asyncio
import base64
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    BudgetCeiling,
    Decision,
    EnforcementTier,
    IsolationTier,
    PolicyContext,
    TaskState,
    ToolAction,
    ValidationVerdict,
    canonical_json_bytes,
    sha256_hex,
    utc_now,
)
from raildeck.governance import PolicyBroker
from raildeck.kernel.attestation import (
    DSSE_PAYLOAD_TYPE,
    IN_TOTO_STATEMENT_TYPE,
    RAILD_PREDICATE_TYPE,
    dsse_pae,
    verify_flight_recorder_bundle,
)
from raildeck.kernel.db import dt_to_iso
from raildeck.kernel.ed25519 import Ed25519KeyPair
from raildeck.runtime.federation.protocol import (
    A2A_DELEGATE_TOOL,
    ChildAttestationRef,
    FederatedPeer,
    FederatedTaskRequest,
    FederatedTaskResult,
    FederationPeerNotFoundError,
    FederationPolicyError,
    FederationVerificationError,
    MergedReleaseAttestation,
    PeerAgentCard,
    propagate_enforcement_tier,
)


@dataclass(frozen=True)
class _PeerEntry:
    peer: FederatedPeer
    ceiling: BudgetCeiling | None


@dataclass(frozen=True)
class MergeAttestationConfig:
    """Configuration for signing a cross-repo merged DSSE Ed25519 release bundle."""

    release_id: str
    source_repo: str
    signing_key: Ed25519KeyPair
    peer_public_keys: Mapping[str, str]
    policy_digest: str = ""
    enforcement_tier: EnforcementTier = EnforcementTier.TIER_1_KERNEL


def _decode_predicate(bundle: dict[str, Any]) -> dict[str, Any]:
    raw = base64.b64decode(str(bundle["payload"]).encode("ascii"), validate=True)
    stmt = json.loads(raw.decode("utf-8"))
    pred = stmt.get("predicate")
    return pred if isinstance(pred, dict) else {}


def _extract_attested_verdict(pred: Mapping[str, Any]) -> ValidationVerdict:
    try:
        return ValidationVerdict(str(pred.get("verdict", ValidationVerdict.UNAVAILABLE.value)))
    except ValueError:
        return ValidationVerdict.UNAVAILABLE


def _extract_attested_tier(pred: Mapping[str, Any], fallback: EnforcementTier) -> EnforcementTier:
    gov = pred.get("governance")
    raw_tier = str(gov.get("enforcement_tier", "")) if isinstance(gov, Mapping) else ""
    try:
        return propagate_enforcement_tier(fallback, EnforcementTier(raw_tier))
    except ValueError:
        return fallback


def _verify_child_attestation(
    result: FederatedTaskResult,
    expected_public_key_hex: str,
) -> ChildAttestationRef:
    bundle = result.child_attestation
    if not isinstance(bundle, dict):
        raise FederationVerificationError(
            f"Missing child DSSE attestation for delegation '{result.delegation_id}'"
        )
    verified = verify_flight_recorder_bundle(bundle, public_key_hex=expected_public_key_hex)
    if not verified.ok:
        reasons = "; ".join(verified.errors) or "verification failed"
        raise FederationVerificationError(
            f"Child DSSE verification failed for repo '{result.target_repo}': {reasons}"
        )
    pred = _decode_predicate(bundle)
    combined = ValidationVerdict.combine((result.verdict, _extract_attested_verdict(pred)))
    return ChildAttestationRef(
        delegation_id=result.delegation_id,
        repo_id=result.target_repo,
        run_id=verified.run_id,
        statement_digest=verified.statement_digest,
        key_id=verified.key_id,
        public_key_hex=expected_public_key_hex,
        verdict=combined,
        enforcement_tier=_extract_attested_tier(pred, result.enforcement_tier),
        evidence_digests=tuple(sorted(set(result.evidence_digests))),
    )


def _build_merged_statement(
    children: tuple[ChildAttestationRef, ...],
    config: MergeAttestationConfig,
    combined_verdict: ValidationVerdict,
    propagated_tier: EnforcementTier,
) -> dict[str, Any]:
    child_dicts = [child.model_dump(mode="json") for child in children]
    release_sha = sha256_hex(canonical_json_bytes(child_dicts))
    subjects: list[dict[str, Any]] = [
        {"name": f"raildeck:federation/{config.release_id}", "digest": {"sha256": release_sha}}
    ]
    evidence_entries: list[dict[str, Any]] = []
    for child in children:
        subjects.append({
            "name": f"raildeck:repo/{child.repo_id}/run/{child.run_id}",
            "digest": {"sha256": child.statement_digest},
        })
        evidence_entries.extend(
            {"repo_id": child.repo_id, "delegation_id": child.delegation_id, "sha256": d}
            for d in child.evidence_digests
        )
    run_state = (
        TaskState.SUCCEEDED.value
        if combined_verdict in {ValidationVerdict.PASS, ValidationVerdict.WARN}
        else TaskState.FAILED.value
    )
    return {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": RAILD_PREDICATE_TYPE,
        "predicate": {
            "schema_version": "1.0",
            "generated_at": dt_to_iso(utc_now()),
            "run": {
                "run_id": config.release_id,
                "source_repo": config.source_repo,
                "kind": "federated_release",
                "state": run_state,
            },
            "governance": {
                "isolation_tier": IsolationTier.TIER_0_WORKTREE.value,
                "enforcement_tier": propagated_tier.value,
                "autonomy_level": AutonomyLevel.AUTO_PILOT.value,
                "policy_digest": config.policy_digest,
            },
            "verdict": combined_verdict.value,
            "telemetry": {"cost_display": "unpriced", "child_count": len(children)},
            "tasks": [
                {
                    "task_id": c.delegation_id, "repo_id": c.repo_id, "run_id": c.run_id,
                    "verdict": c.verdict.value, "statement_digest": c.statement_digest,
                }
                for c in children
            ],
            "attempts": [],
            "approvals": [],
            "evidence": evidence_entries,
            "outbox": {
                "high_water_seq": len(children),
                "event_count": len(children),
                "chain_sha256": release_sha,
            },
            "federation": {
                "release_id": config.release_id,
                "source_repo": config.source_repo,
                "children": child_dicts,
                "peer_public_keys": {c.repo_id: c.public_key_hex for c in children},
            },
        },
    }


def build_merged_attestation(
    results: Sequence[FederatedTaskResult],
    config: MergeAttestationConfig,
) -> MergedReleaseAttestation:
    """Verify every child Ed25519 DSSE attestation and sign a merged release DSSE bundle."""
    if not results:
        raise FederationVerificationError("Cannot build merged attestation with zero child results")
    verified_children: list[ChildAttestationRef] = []
    propagated_tier = config.enforcement_tier
    for res in results:
        peer_pub = config.peer_public_keys.get(res.target_repo)
        if not peer_pub:
            raise FederationVerificationError(
                f"No trusted Ed25519 public key registered for peer repo '{res.target_repo}'"
            )
        ref = _verify_child_attestation(res, peer_pub)
        verified_children.append(ref)
        propagated_tier = propagate_enforcement_tier(propagated_tier, ref.enforcement_tier)

    children_tuple = tuple(verified_children)
    combined_verdict = ValidationVerdict.combine(c.verdict for c in children_tuple)
    statement = _build_merged_statement(children_tuple, config, combined_verdict, propagated_tier)
    payload_bytes = canonical_json_bytes(statement)
    sig_bytes = config.signing_key.sign(dsse_pae(DSSE_PAYLOAD_TYPE, payload_bytes))
    statement_digest = sha256_hex(payload_bytes)
    dsse_bundle: dict[str, Any] = {
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "signatures": [{
            "keyid": config.signing_key.key_id,
            "sig": base64.b64encode(sig_bytes).decode("ascii"),
            "alg": "ed25519",
            "publicKeyHex": config.signing_key.public_key_hex,
        }],
        "statementDigest": statement_digest,
    }
    return MergedReleaseAttestation(
        release_id=config.release_id,
        source_repo=config.source_repo,
        verdict=combined_verdict,
        children=children_tuple,
        dsse_bundle=dsse_bundle,
        statement_digest=statement_digest,
        enforcement_tier=propagated_tier,
    )


class FederationCoordinator:
    """Orchestrates multi-repo A2A delegations under Rule R6/R8 and DSSE verification."""

    def __init__(
        self,
        *,
        source_repo: str,
        signing_key: Ed25519KeyPair,
        broker: PolicyBroker | None = None,
        root_ceiling: BudgetCeiling | None = None,
    ) -> None:
        self._source_repo = source_repo
        self._signing_key = signing_key
        self._broker = PolicyBroker() if broker is None else broker
        self._root_ceiling = root_ceiling
        self._peers: dict[str, _PeerEntry] = {}

    @property
    def source_repo(self) -> str:
        return self._source_repo

    @property
    def signing_key(self) -> Ed25519KeyPair:
        return self._signing_key

    @property
    def root_ceiling(self) -> BudgetCeiling | None:
        return self._root_ceiling

    def register_peer(
        self, peer: FederatedPeer, *, ceiling: BudgetCeiling | None = None
    ) -> None:
        """Register a local or remote federated peer with an optional peer ceiling."""
        self._peers[peer.card.repo_id] = _PeerEntry(peer=peer, ceiling=ceiling)

    def unregister_peer(self, repo_id: str) -> None:
        """Remove a peer by repository identifier."""
        self._peers.pop(repo_id, None)

    def get_peer(self, repo_id: str) -> FederatedPeer | None:
        """Return the registered peer handler for `repo_id`, or None."""
        entry = self._peers.get(repo_id)
        return None if entry is None else entry.peer

    def list_peers(self) -> tuple[PeerAgentCard, ...]:
        """Return discovery cards for all registered peers sorted by repo_id."""
        return tuple(self._peers[rid].peer.card for rid in sorted(self._peers))

    def _broker_check(
        self,
        request: FederatedTaskRequest,
        child_ceiling: BudgetCeiling,
        parent_ceiling: BudgetCeiling,
        tier: EnforcementTier,
    ) -> Decision:
        action = ToolAction(
            tool_name=request.tool_name,
            effect=request.effect,
            arguments={
                "delegation_id": request.delegation_id,
                "source_repo": request.source_repo,
                "target_repo": request.target_repo,
                "contract_digest": request.contract_digest,
            },
            call_id=request.delegation_id,
        )
        ctx = PolicyContext(
            run_id=request.delegation_id,
            stage="federation",
            actor_id=f"a2a:{request.source_repo}",
            role=AgentRole.ORCHESTRATOR,
            autonomy_level=AutonomyLevel.AUTO_PILOT,
            enforcement_tier=tier,
            budget_ceiling=child_ceiling,
            parent_ceiling=parent_ceiling,
            registered_tools=frozenset({A2A_DELEGATE_TOOL}),
        )
        return self._broker.decide(action, ctx)

    def authorize_delegation(
        self,
        request: FederatedTaskRequest,
        *,
        peer_card: PeerAgentCard | None = None,
        peer_ceiling: BudgetCeiling | None = None,
    ) -> Decision:
        """Enforce Law 4 (R6 closed world + R8 monotonic never-widen) via PolicyBroker."""
        tier = (
            propagate_enforcement_tier(request.enforcement_tier, peer_card.enforcement_tier)
            if peer_card is not None
            else request.enforcement_tier
        )
        child_ceiling = request.effective_ceiling()
        decision = self._broker_check(request, child_ceiling, request.parent_ceiling, tier)
        if not decision.is_allowed:
            return decision
        if self._root_ceiling is not None:
            root_dec = self._broker_check(request, child_ceiling, self._root_ceiling, tier)
            if not root_dec.is_allowed:
                return root_dec
        if peer_ceiling is not None:
            peer_dec = self._broker_check(request, child_ceiling, peer_ceiling, tier)
            if not peer_dec.is_allowed:
                return peer_dec
        return decision

    async def dispatch(self, request: FederatedTaskRequest) -> FederatedTaskResult:
        """Authorize, execute, and cryptographically verify one cross-repo delegation."""
        entry = self._peers.get(request.target_repo)
        if entry is None:
            raise FederationPeerNotFoundError(
                f"Unknown federation target repo: '{request.target_repo}'"
            )
        decision = self.authorize_delegation(
            request, peer_card=entry.peer.card, peer_ceiling=entry.ceiling
        )
        if not decision.is_allowed:
            raise FederationPolicyError(decision)
        propagated_tier = propagate_enforcement_tier(
            request.enforcement_tier, entry.peer.card.enforcement_tier
        )
        result = await entry.peer.execute(
            request.model_copy(update={"enforcement_tier": propagated_tier})
        )
        try:
            ref = _verify_child_attestation(result, entry.peer.card.public_key_hex)
        except FederationVerificationError as exc:
            return result.model_copy(update={
                "status": TaskState.FAILED, "verdict": ValidationVerdict.FAIL,
                "enforcement_tier": propagated_tier, "error": str(exc),
            })
        final_tier = propagate_enforcement_tier(propagated_tier, ref.enforcement_tier)
        final_status = (
            TaskState.FAILED
            if ref.verdict in {ValidationVerdict.FAIL, ValidationVerdict.UNAVAILABLE}
            else result.status
        )
        return result.model_copy(
            update={"status": final_status, "verdict": ref.verdict, "enforcement_tier": final_tier}
        )

    async def dispatch_all(
        self,
        requests: Sequence[FederatedTaskRequest],
        *,
        parallel: bool = False,
    ) -> tuple[FederatedTaskResult, ...]:
        """Dispatch cross-repo delegations sequentially or concurrently via TaskGroup."""
        if not parallel:
            return tuple([await self.dispatch(req) for req in requests])
        results: list[FederatedTaskResult | None] = [None] * len(requests)

        async def _run(idx: int, req: FederatedTaskRequest) -> None:
            results[idx] = await self.dispatch(req)

        async with asyncio.TaskGroup() as tg:
            for idx, req in enumerate(requests):
                tg.create_task(_run(idx, req))
        return tuple(r for r in results if r is not None)

    def build_merged_attestation(
        self,
        release_id: str,
        results: Sequence[FederatedTaskResult],
        *,
        policy_digest: str = "",
    ) -> MergedReleaseAttestation:
        """Build a signed merged cross-repo DSSE Ed25519 attestation from child results."""
        peer_keys = {rid: entry.peer.card.public_key_hex for rid, entry in self._peers.items()}
        config = MergeAttestationConfig(
            release_id=release_id,
            source_repo=self._source_repo,
            signing_key=self._signing_key,
            peer_public_keys=peer_keys,
            policy_digest=policy_digest,
        )
        return build_merged_attestation(results, config)
