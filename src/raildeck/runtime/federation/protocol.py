"""Frozen A2A peer discovery and cross-repo federation protocol models (Layer 4)."""

from __future__ import annotations

import asyncio
import inspect
import json
import urllib.request
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol, runtime_checkable
from urllib.parse import urlsplit

from pydantic import Field, field_validator

from raildeck.contracts import (
    BudgetCeiling,
    ContractModel,
    Decision,
    EnforcementTier,
    TaskState,
    ToolEffect,
    ValidationVerdict,
    check_finite_json,
    utc_now,
)

A2A_DELEGATE_TOOL = "a2a.delegate_task"

_ENFORCEMENT_HONESTY_RANK: dict[EnforcementTier, int] = {
    EnforcementTier.TIER_1_KERNEL: 1,
    EnforcementTier.TIER_2_HOST_HOOK: 2,
    EnforcementTier.TIER_3_ADVISORY: 3,
}


def propagate_enforcement_tier(
    source_tier: EnforcementTier,
    peer_tier: EnforcementTier,
) -> EnforcementTier:
    """Propagate EnforcementTier conservatively (never upgrade advisory/hook to kernel)."""
    if _ENFORCEMENT_HONESTY_RANK[peer_tier] >= _ENFORCEMENT_HONESTY_RANK[source_tier]:
        return peer_tier
    return source_tier


def _validate_ed25519_hex(value: str) -> str:
    cleaned = value.strip().lower()
    if len(cleaned) != 64 or any(ch not in "0123456789abcdef" for ch in cleaned):
        raise ValueError("public_key_hex must be a 64-character hexadecimal Ed25519 key")
    return cleaned


class FederationError(RuntimeError):
    """Base error for cross-repo A2A federation failures."""


class FederationPeerNotFoundError(FederationError, KeyError):
    """Raised when a delegation targets an unregistered peer repository."""


class FederationPolicyError(FederationError, PermissionError):
    """Raised when PolicyBroker denies a cross-repo delegation (R6/R8/Law 4)."""

    def __init__(self, decision: Decision) -> None:
        super().__init__(f"{decision.rule_id}: {decision.reason}")
        self.decision = decision


class FederationVerificationError(FederationError):
    """Raised when a child or merged DSSE Ed25519 attestation fails verification."""


class PeerAgentCard(ContractModel):
    """Discovery metadata for a peer Raildeck A2A repository node."""

    name: str = Field(min_length=1)
    version: str = Field(min_length=1)
    url: str = Field(min_length=1)
    repo_id: str = Field(min_length=1)
    capabilities: tuple[str, ...] = ()
    enforcement_tier: EnforcementTier = EnforcementTier.TIER_1_KERNEL
    public_key_hex: str = Field(min_length=64, max_length=64)

    @field_validator("public_key_hex")
    @classmethod
    def _check_pub_key(cls, value: str) -> str:
        return _validate_ed25519_hex(value)


class FederatedTaskRequest(ContractModel):
    """Cross-repo task delegation envelope with R8 parent budget ceiling."""

    delegation_id: str = Field(min_length=1)
    source_repo: str = Field(min_length=1)
    target_repo: str = Field(min_length=1)
    task_title: str = Field(min_length=1)
    contract_digest: str = Field(min_length=1)
    parent_ceiling: BudgetCeiling = Field(default_factory=BudgetCeiling)
    payload: dict[str, Any] = Field(default_factory=dict)
    requested_ceiling: BudgetCeiling | None = None
    effect: ToolEffect = ToolEffect.READ
    tool_name: str = Field(default=A2A_DELEGATE_TOOL, min_length=1)
    enforcement_tier: EnforcementTier = EnforcementTier.TIER_1_KERNEL

    @field_validator("payload")
    @classmethod
    def _validate_payload(cls, value: dict[str, Any]) -> dict[str, Any]:
        check_finite_json(value)
        return value

    def effective_ceiling(self) -> BudgetCeiling:
        """Return the requested child ceiling or inherit parent_ceiling."""
        return self.parent_ceiling if self.requested_ceiling is None else self.requested_ceiling


class FederatedTaskResult(ContractModel):
    """Cross-repo task execution outcome carrying signed child DSSE attestation."""

    delegation_id: str = Field(min_length=1)
    target_repo: str = Field(min_length=1)
    status: TaskState
    verdict: ValidationVerdict
    child_attestation: dict[str, Any] | None = None
    evidence_digests: tuple[str, ...] = ()
    enforcement_tier: EnforcementTier = EnforcementTier.TIER_1_KERNEL
    error: str | None = None

    @field_validator("child_attestation")
    @classmethod
    def _validate_attestation(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is not None:
            check_finite_json(value)
        return value


class ChildAttestationRef(ContractModel):
    """Verified child repo attestation reference embedded in a merged release bundle."""

    delegation_id: str = Field(min_length=1)
    repo_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    statement_digest: str = Field(min_length=1)
    key_id: str = Field(min_length=1)
    public_key_hex: str = Field(min_length=64, max_length=64)
    verdict: ValidationVerdict
    enforcement_tier: EnforcementTier = EnforcementTier.TIER_1_KERNEL
    evidence_digests: tuple[str, ...] = ()

    @field_validator("public_key_hex")
    @classmethod
    def _check_pub_key(cls, value: str) -> str:
        return _validate_ed25519_hex(value)


class MergedReleaseAttestation(ContractModel):
    """Signed cross-repo DSSE Ed25519 release attestation merging verified child repos."""

    release_id: str = Field(min_length=1)
    source_repo: str = Field(min_length=1)
    verdict: ValidationVerdict
    children: tuple[ChildAttestationRef, ...] = ()
    dsse_bundle: dict[str, Any]
    statement_digest: str = Field(min_length=1)
    enforcement_tier: EnforcementTier = EnforcementTier.TIER_1_KERNEL
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("dsse_bundle")
    @classmethod
    def _validate_bundle(cls, value: dict[str, Any]) -> dict[str, Any]:
        check_finite_json(value)
        return value


@runtime_checkable
class FederatedPeer(Protocol):
    """Uniform protocol implemented by local or remote A2A repository peers."""

    @property
    def card(self) -> PeerAgentCard:
        """Return this peer's discovery card and Ed25519 public key."""

    async def execute(self, request: FederatedTaskRequest) -> FederatedTaskResult:
        """Execute a delegated cross-repo task and return a signed result."""


PeerHandler = Callable[[FederatedTaskRequest], Awaitable[FederatedTaskResult] | FederatedTaskResult]


@dataclass(frozen=True)
class LocalFederatedPeer:
    """In-process federated peer backed by an async or sync task handler."""

    _card: PeerAgentCard
    handler: PeerHandler

    @property
    def card(self) -> PeerAgentCard:
        """Return this local peer's Agent Card."""
        return self._card

    async def execute(self, request: FederatedTaskRequest) -> FederatedTaskResult:
        """Invoke the local handler, awaiting coroutines cleanly."""
        res = self.handler(request)
        return await res if inspect.isawaitable(res) else res


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block 3xx HTTP redirects so SSRF/host checks cannot be bypassed via redirect."""

    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        code = _args[2] if len(_args) > 2 else "3xx"
        newurl = _args[5] if len(_args) > 5 else ""
        raise FederationError(f"Remote A2A peer redirect blocked (HTTP {code}): {newurl!r}")


def _post_json_rpc_sync(
    url: str,
    body: bytes,
    headers: Mapping[str, str],
    timeout_seconds: float,
) -> dict[str, Any]:
    if urlsplit(url).scheme.lower() not in {"http", "https"}:
        raise FederationError(f"Unsupported remote A2A URL scheme (must be http/https): {url!r}")
    req = urllib.request.Request(url, data=body, headers=dict(headers), method="POST")
    opener = urllib.request.build_opener(_NoRedirectHandler())
    with opener.open(req, timeout=timeout_seconds) as resp:  # noqa: S310
        raw = resp.read().decode("utf-8")
    loaded = json.loads(raw)
    if not isinstance(loaded, dict):
        raise FederationError("Remote A2A peer returned non-object JSON-RPC response")
    return loaded


@dataclass(frozen=True)
class RemoteA2APeer:
    """Stdlib HTTP JSON-RPC 2.0 federated peer (offloads I/O via asyncio.to_thread)."""

    _card: PeerAgentCard
    rpc_path: str = "/a2a/rpc"
    headers: Mapping[str, str] = field(default_factory=dict)
    timeout_seconds: float = 30.0

    @property
    def card(self) -> PeerAgentCard:
        """Return this remote peer's Agent Card."""
        return self._card

    async def execute(self, request: FederatedTaskRequest) -> FederatedTaskResult:
        """Send JSON-RPC 2.0 `tasks/send` to the remote peer and parse its result."""
        endpoint = f"{self._card.url.rstrip('/')}/{self.rpc_path.lstrip('/')}"
        rpc_payload = {
            "jsonrpc": "2.0",
            "id": request.delegation_id,
            "method": "tasks/send",
            "params": request.model_dump(mode="json"),
        }
        req_headers = {"Content-Type": "application/json", **dict(self.headers)}
        body = json.dumps(rpc_payload, separators=(",", ":")).encode("utf-8")
        response = await asyncio.to_thread(
            _post_json_rpc_sync, endpoint, body, req_headers, self.timeout_seconds
        )
        if "error" in response:
            err = response["error"]
            msg = err.get("message", "Remote A2A error") if isinstance(err, dict) else str(err)
            return FederatedTaskResult(
                delegation_id=request.delegation_id,
                target_repo=request.target_repo,
                status=TaskState.FAILED,
                verdict=ValidationVerdict.FAIL,
                enforcement_tier=propagate_enforcement_tier(
                    request.enforcement_tier, self._card.enforcement_tier
                ),
                error=str(msg),
            )
        result_obj = response.get("result")
        if not isinstance(result_obj, dict):
            raise FederationError("Remote A2A peer returned missing or invalid 'result'")
        return FederatedTaskResult.model_validate(result_obj)
