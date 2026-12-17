"""Layer 2 pure default-deny capability broker, Blast-Door secrets, breakers, and isolation."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from raildeck.contracts.governance import PolicyContext
    from raildeck.governance.breakers import (
        BreakerState,
        BreakerTrip,
        CircuitBreaker,
        normalize_failure_signature,
    )
    from raildeck.governance.broker import (
        CallDeduplicator,
        PolicyBroker,
        decide,
    )
    from raildeck.governance.isolation import (
        VALID_LIFECYCLES,
        ExtensionIsolationError,
        ExtensionLifecycle,
        IsolatedExtensionRequest,
        IsolatedExtensionResult,
        build_isolated_command,
        refuse_in_process_extension,
        run_isolated_extension,
    )
    from raildeck.governance.paths import (
        HOST_CREDENTIAL_PATTERNS,
        HOST_GOVERNANCE_PATTERNS,
        HOST_PROTECTED_PATTERNS,
        HOST_READ_PROTECTED_PATTERNS,
        is_credential_path,
        is_host_protected,
        is_read_protected_path,
        is_within_allowed_paths,
        normalize_path,
    )
    from raildeck.governance.policy import (
        POLICY_ENGINE_VERSION,
        compute_policy_digest,
        evaluate_policy,
    )
    from raildeck.governance.policy_core import (
        BROKER_ENFORCED_RULES,
        HUMAN_ONLY_ACTIONS,
        ROLE_ALLOWED_EFFECTS,
        action_digest,
        classify_blast_radius,
        decide_core,
        evaluate_crystallized_core,
        evaluate_policy_core,
        is_human_only_mutation,
    )
    from raildeck.governance.secrets import (
        DEFAULT_ENV_ALLOWLIST,
        ScopedSecretProxyPolicy,
        ScopedSecretRule,
        SecretRedactor,
        scrub_env,
    )

_EXPORTS: dict[str, tuple[str, str]] = {
    "BreakerState": ("raildeck.governance.breakers", "BreakerState"),
    "BreakerTrip": ("raildeck.governance.breakers", "BreakerTrip"),
    "CircuitBreaker": ("raildeck.governance.breakers", "CircuitBreaker"),
    "normalize_failure_signature": ("raildeck.governance.breakers", "normalize_failure_signature"),
    "BROKER_ENFORCED_RULES": ("raildeck.governance.policy_core", "BROKER_ENFORCED_RULES"),
    "CallDeduplicator": ("raildeck.governance.broker", "CallDeduplicator"),
    "PolicyBroker": ("raildeck.governance.broker", "PolicyBroker"),
    "PolicyContext": ("raildeck.contracts.governance", "PolicyContext"),
    "decide": ("raildeck.governance.broker", "decide"),
    "VALID_LIFECYCLES": ("raildeck.governance.isolation", "VALID_LIFECYCLES"),
    "ExtensionIsolationError": ("raildeck.governance.isolation", "ExtensionIsolationError"),
    "ExtensionLifecycle": ("raildeck.governance.isolation", "ExtensionLifecycle"),
    "IsolatedExtensionRequest": ("raildeck.governance.isolation", "IsolatedExtensionRequest"),
    "IsolatedExtensionResult": ("raildeck.governance.isolation", "IsolatedExtensionResult"),
    "build_isolated_command": ("raildeck.governance.isolation", "build_isolated_command"),
    "refuse_in_process_extension": ("raildeck.governance.isolation", "refuse_in_process_extension"),
    "run_isolated_extension": ("raildeck.governance.isolation", "run_isolated_extension"),
    "HOST_CREDENTIAL_PATTERNS": ("raildeck.governance.paths", "HOST_CREDENTIAL_PATTERNS"),
    "HOST_GOVERNANCE_PATTERNS": ("raildeck.governance.paths", "HOST_GOVERNANCE_PATTERNS"),
    "HOST_PROTECTED_PATTERNS": ("raildeck.governance.paths", "HOST_PROTECTED_PATTERNS"),
    "HOST_READ_PROTECTED_PATTERNS": ("raildeck.governance.paths", "HOST_READ_PROTECTED_PATTERNS"),
    "is_credential_path": ("raildeck.governance.paths", "is_credential_path"),
    "is_host_protected": ("raildeck.governance.paths", "is_host_protected"),
    "is_read_protected_path": ("raildeck.governance.paths", "is_read_protected_path"),
    "is_within_allowed_paths": ("raildeck.governance.paths", "is_within_allowed_paths"),
    "normalize_path": ("raildeck.governance.paths", "normalize_path"),
    "HUMAN_ONLY_ACTIONS": ("raildeck.governance.policy_core", "HUMAN_ONLY_ACTIONS"),
    "POLICY_ENGINE_VERSION": ("raildeck.governance.policy", "POLICY_ENGINE_VERSION"),
    "ROLE_ALLOWED_EFFECTS": ("raildeck.governance.policy_core", "ROLE_ALLOWED_EFFECTS"),
    "action_digest": ("raildeck.governance.policy_core", "action_digest"),
    "classify_blast_radius": ("raildeck.governance.policy_core", "classify_blast_radius"),
    "compute_policy_digest": ("raildeck.governance.policy", "compute_policy_digest"),
    "decide_core": ("raildeck.governance.policy_core", "decide_core"),
    "evaluate_crystallized_core": ("raildeck.governance.policy_core", "evaluate_crystallized_core"),
    "evaluate_policy": ("raildeck.governance.policy", "evaluate_policy"),
    "evaluate_policy_core": ("raildeck.governance.policy_core", "evaluate_policy_core"),
    "is_human_only_mutation": ("raildeck.governance.policy_core", "is_human_only_mutation"),
    "DEFAULT_ENV_ALLOWLIST": ("raildeck.governance.secrets", "DEFAULT_ENV_ALLOWLIST"),
    "ScopedSecretProxyPolicy": ("raildeck.governance.secrets", "ScopedSecretProxyPolicy"),
    "ScopedSecretRule": ("raildeck.governance.secrets", "ScopedSecretRule"),
    "SecretRedactor": ("raildeck.governance.secrets", "SecretRedactor"),
    "scrub_env": ("raildeck.governance.secrets", "scrub_env"),
}

__all__ = [
    "BROKER_ENFORCED_RULES",
    "DEFAULT_ENV_ALLOWLIST",
    "HOST_CREDENTIAL_PATTERNS",
    "HOST_GOVERNANCE_PATTERNS",
    "HOST_PROTECTED_PATTERNS",
    "HOST_READ_PROTECTED_PATTERNS",
    "HUMAN_ONLY_ACTIONS",
    "POLICY_ENGINE_VERSION",
    "ROLE_ALLOWED_EFFECTS",
    "VALID_LIFECYCLES",
    "BreakerState",
    "BreakerTrip",
    "CallDeduplicator",
    "CircuitBreaker",
    "ExtensionIsolationError",
    "ExtensionLifecycle",
    "IsolatedExtensionRequest",
    "IsolatedExtensionResult",
    "PolicyBroker",
    "PolicyContext",
    "ScopedSecretProxyPolicy",
    "ScopedSecretRule",
    "SecretRedactor",
    "action_digest",
    "build_isolated_command",
    "classify_blast_radius",
    "compute_policy_digest",
    "decide",
    "decide_core",
    "evaluate_crystallized_core",
    "evaluate_policy",
    "evaluate_policy_core",
    "is_credential_path",
    "is_host_protected",
    "is_human_only_mutation",
    "is_read_protected_path",
    "is_within_allowed_paths",
    "normalize_failure_signature",
    "normalize_path",
    "refuse_in_process_extension",
    "run_isolated_extension",
    "scrub_env",
]


def __getattr__(name: str) -> Any:
    target = _EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr_name = target
    value = getattr(importlib.import_module(mod_name), attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return list(__all__)
