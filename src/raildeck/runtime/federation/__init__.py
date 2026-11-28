"""Layer 4 cross-repo A2A federation protocol, R8 coordinator, and merged DSSE attestations."""

from raildeck.runtime.federation.coordinator import (
    FederationCoordinator,
    MergeAttestationConfig,
    build_merged_attestation,
)
from raildeck.runtime.federation.protocol import (
    A2A_DELEGATE_TOOL,
    ChildAttestationRef,
    FederatedPeer,
    FederatedTaskRequest,
    FederatedTaskResult,
    FederationError,
    FederationPeerNotFoundError,
    FederationPolicyError,
    FederationVerificationError,
    LocalFederatedPeer,
    MergedReleaseAttestation,
    PeerAgentCard,
    PeerHandler,
    RemoteA2APeer,
    propagate_enforcement_tier,
)

__all__ = [
    "A2A_DELEGATE_TOOL",
    "ChildAttestationRef",
    "FederatedPeer",
    "FederatedTaskRequest",
    "FederatedTaskResult",
    "FederationCoordinator",
    "FederationError",
    "FederationPeerNotFoundError",
    "FederationPolicyError",
    "FederationVerificationError",
    "LocalFederatedPeer",
    "MergeAttestationConfig",
    "MergedReleaseAttestation",
    "PeerAgentCard",
    "PeerHandler",
    "RemoteA2APeer",
    "build_merged_attestation",
    "propagate_enforcement_tier",
]
