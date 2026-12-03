"""Standard A2A `/.well-known/agent.json` Agent Card builder & parser (Layer 5)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from raildeck import __version__
from raildeck.contracts import EnforcementTier
from raildeck.runtime.federation import PeerAgentCard

A2A_PROTOCOL_VERSION = "0.2.0"

_DEFAULT_CAPABILITIES: dict[str, bool] = {
    "streaming": False,
    "pushNotifications": False,
    "stateTransitionHistory": True,
    "federation": True,
}

_DEFAULT_SKILLS: tuple[dict[str, Any], ...] = (
    {
        "id": "federated-delegation",
        "name": "Federated Cross-Repo Task Delegation",
        "description": (
            "Accepts governed cross-repo SDLC tasks enforced by PolicyBroker (R6/R8) "
            "and returns Ed25519 DSSE flight-recorder attestations."
        ),
        "tags": ["sdlc", "federation", "governance", "a2a"],
    },
    {
        "id": "flight-recorder-attestation",
        "name": "DSSE Ed25519 Flight Recorder Attestation",
        "description": "Emits offline-verifiable in-toto v1 DSSE release attestations.",
        "tags": ["attestation", "dsse", "ed25519", "in-toto"],
    },
)

_DEFAULT_AUTHENTICATION: dict[str, Any] = {
    "schemes": ["raildeck-session-cookie", "raildeck-approver-token"],
    "credentials": None,
    "failClosed": True,
}


@dataclass(frozen=True)
class AgentCardOptions:
    """Optional metadata fields for `build_agent_card` (keeps Law 1 param budget <= 4)."""

    description: str = "Raildeck governed autonomous SDLC agent node"
    version: str = __version__
    repo_id: str = ""
    enforcement_tier: EnforcementTier = EnforcementTier.TIER_1_KERNEL
    capabilities: Mapping[str, Any] | None = None
    skills: tuple[dict[str, Any], ...] = ()
    authentication: Mapping[str, Any] | None = None


def _normalize_public_key_hex(public_key_hex: str) -> str:
    cleaned = public_key_hex.strip().lower()
    if len(cleaned) != 64 or any(ch not in "0123456789abcdef" for ch in cleaned):
        raise ValueError("public_key_hex must be a 64-character hexadecimal Ed25519 key")
    return cleaned


def build_agent_card(
    *,
    name: str,
    url: str,
    public_key_hex: str,
    options: AgentCardOptions | None = None,
) -> dict[str, Any]:
    """Emit a standard A2A `/.well-known/agent.json` Agent Card with Ed25519 identity."""
    if not name.strip():
        raise ValueError("Agent Card 'name' must be non-empty")
    if not url.strip():
        raise ValueError("Agent Card 'url' must be non-empty")
    opts = AgentCardOptions() if options is None else options
    pub_hex = _normalize_public_key_hex(public_key_hex)
    caps: dict[str, Any] = dict(_DEFAULT_CAPABILITIES)
    if opts.capabilities is not None:
        caps.update(opts.capabilities)
    skills = [dict(s) for s in (opts.skills or _DEFAULT_SKILLS)]
    auth = dict(_DEFAULT_AUTHENTICATION if opts.authentication is None else opts.authentication)
    return {
        "name": name.strip(),
        "description": opts.description,
        "version": opts.version,
        "url": url.strip(),
        "protocolVersion": A2A_PROTOCOL_VERSION,
        "defaultInputModes": ["application/json", "text/plain"],
        "defaultOutputModes": ["application/json", "text/plain"],
        "capabilities": caps,
        "skills": skills,
        "authentication": auth,
        "publicKeyHex": pub_hex,
        "repoId": opts.repo_id.strip() or name.strip(),
        "enforcementTier": opts.enforcement_tier.value,
    }


def peer_card_from_agent_card(card: Mapping[str, Any]) -> PeerAgentCard:
    """Parse a discovered `/.well-known/agent.json` dict into a frozen `PeerAgentCard`."""
    raw_caps = card.get("capabilities")
    cap_names: tuple[str, ...] = ()
    if isinstance(raw_caps, Mapping):
        cap_names = tuple(sorted(str(k) for k, v in raw_caps.items() if bool(v)))
    elif isinstance(raw_caps, (list, tuple)):
        cap_names = tuple(str(c) for c in raw_caps)
    raw_tier = str(card.get("enforcementTier") or EnforcementTier.TIER_1_KERNEL.value)
    return PeerAgentCard(
        name=str(card["name"]),
        version=str(card.get("version") or __version__),
        url=str(card["url"]),
        repo_id=str(card.get("repoId") or card["name"]),
        capabilities=cap_names,
        enforcement_tier=EnforcementTier(raw_tier),
        public_key_hex=str(card["publicKeyHex"]),
    )
