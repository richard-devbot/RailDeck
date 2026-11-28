"""Layer 5 A2A Agent Card and JSON-RPC 2.0 dispatcher."""

from raildeck.surfaces.a2a.card import (
    A2A_PROTOCOL_VERSION,
    AgentCardOptions,
    build_agent_card,
    peer_card_from_agent_card,
)
from raildeck.surfaces.a2a.rpc import (
    A2ADispatcherConfig,
    A2ARpcDispatcher,
    LocalA2AExecutor,
)

__all__ = [
    "A2A_PROTOCOL_VERSION",
    "A2ADispatcherConfig",
    "A2ARpcDispatcher",
    "AgentCardOptions",
    "LocalA2AExecutor",
    "build_agent_card",
    "peer_card_from_agent_card",
]
