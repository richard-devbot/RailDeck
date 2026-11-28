"""Adversarial Red-Team Shadow Agent and fail-dominant Gold Attestation Seal (Layer 4)."""

from raildeck.runtime.redteam.probes import (
    BLOCKING_SEVERITIES,
    DEFAULT_INJECTION_PAYLOADS,
    AdversarialCommand,
    AdversarialCommandProbe,
    FindingSeverity,
    PolicyBypassProbe,
    ProbeContext,
    ProbeResult,
    PromptInjectionProbe,
    RedTeamFinding,
    RedTeamProbe,
    SecretLeakProbe,
)
from raildeck.runtime.redteam.shadow import (
    GoldAttestationSeal,
    RedTeamConfig,
    RedTeamDeps,
    RedTeamShadowResult,
    RedTeamShadowRunner,
    verify_gold_attestation_seal,
)

__all__ = [
    "BLOCKING_SEVERITIES",
    "DEFAULT_INJECTION_PAYLOADS",
    "AdversarialCommand",
    "AdversarialCommandProbe",
    "FindingSeverity",
    "GoldAttestationSeal",
    "PolicyBypassProbe",
    "ProbeContext",
    "ProbeResult",
    "PromptInjectionProbe",
    "RedTeamConfig",
    "RedTeamDeps",
    "RedTeamFinding",
    "RedTeamProbe",
    "RedTeamShadowResult",
    "RedTeamShadowRunner",
    "SecretLeakProbe",
    "verify_gold_attestation_seal",
]
