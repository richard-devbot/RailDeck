"""Pure-stdlib governance and capability broker StrEnums (Layer 1)."""

from __future__ import annotations

from enum import StrEnum


class AgentRole(StrEnum):
    """Canonical agent roles across governed SDLC tracks."""

    ORCHESTRATOR = "orchestrator"
    BUILDER = "builder"
    VALIDATOR = "validator"
    ADJUDICATOR = "adjudicator"
    REDTEAM = "redteam"


class AutonomyLevel(StrEnum):
    """Live autonomy dial levels governing side-effect authorization."""

    AUTO_PILOT = "auto_pilot"
    SUPERVISED_WRITES = "supervised_writes"
    READ_ONLY_RECON = "read_only_recon"


class IsolationTier(StrEnum):
    """Pluggable execution sandbox isolation tiers recorded in attestations."""

    TIER_0_WORKTREE = "tier_0_worktree"
    TIER_1_LOCAL_MICROVM = "tier_1_local_microvm"
    TIER_2_CONTAINER = "tier_2_container"
    TIER_3_WASI = "tier_3_wasi"
    TIER_4_VIRTUAL_DESKTOP = "tier_4_virtual_desktop"


class EnforcementTier(StrEnum):
    """Honest reporting of how governance enforcement is wired on the host."""

    TIER_1_KERNEL = "tier_1_kernel"
    TIER_2_HOST_HOOK = "tier_2_host_hook"
    TIER_3_ADVISORY = "tier_3_advisory"


class ToolEffect(StrEnum):
    """Effect classes evaluated by the pure capability broker."""

    READ = "read"
    WRITE = "write"
    EXEC = "exec"
    NETWORK = "network"
    GUI = "gui"
    META = "meta"


class DecisionOutcome(StrEnum):
    """Tri-state capability broker decision outcome."""

    ALLOW = "allow"
    DENY = "deny"
    ASK = "ask"


class BlastRadius(StrEnum):
    """Structured impact classification surfaced to the Visual Office UI."""

    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
