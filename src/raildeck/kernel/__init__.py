"""Layer 3 cross-platform SQLite STRICT WAL kernel, trust boundary, evidence, and delivery."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from raildeck.kernel.approvals import (
        ApprovalCheck,
        ApprovalError,
        ApprovalInvalidError,
        ApprovalRequest,
        ApprovalStore,
        Principal,
        PrincipalAuthError,
        PrincipalCreate,
        SeparationOfDutiesError,
    )
    from raildeck.kernel.budgets import (
        BudgetExceededError,
        BudgetLedger,
        BudgetSummary,
        BudgetUsage,
    )
    from raildeck.kernel.db import SCHEMA_VERSION, KernelDatabase
    from raildeck.kernel.delivery import DeliveryBudgeter, enforce_admission_limit
    from raildeck.kernel.evidence import (
        AccessScope,
        CacheConfig,
        EvidenceNotFoundError,
        EvidenceStore,
        EvidenceTamperError,
        RetentionCache,
    )
    from raildeck.kernel.inbox import InboxStore
    from raildeck.kernel.okf_reader import (
        load_crystallized_rules_fast,
        read_crystallized_rules_ro,
    )
    from raildeck.kernel.os_compat import (
        ExclusiveFileLock,
        SecurityPathError,
        atomic_write_bytes,
        fsync_directory,
        reject_symlink_or_foreign_owner,
        set_private_dir,
        set_private_file,
        set_readonly_file,
    )
    from raildeck.kernel.outbox import (
        CommandConflictError,
        CommandReceipt,
        OutboxEventInput,
        OutboxStore,
        StaleRevisionError,
    )
    from raildeck.kernel.tasks import (
        InvalidTransitionError,
        LeaseFence,
        RunNotFoundError,
        StaleFenceError,
        TaskNotFoundError,
        TaskStore,
        ValidationCommitResult,
        ValidationOutcomeInput,
    )
    from raildeck.kernel.trust import (
        APPROVAL_SIG_DOMAIN,
        TRUST_SCHEMA_VERSION,
        AutonomyResolution,
        TrustedWorkspaceEntry,
        canonical_approval_signing_bytes,
        ensure_operator_key,
        get_trusted_workspace,
        has_verified_approval,
        list_trusted_workspaces,
        load_operator_public_key,
        operator_key_path,
        resolve_effective_autonomy,
        resolve_raildeck_home,
        revoke_workspace,
        sign_approval_record,
        trust_workspace,
        trusted_workspaces_path,
    )
    from raildeck.kernel.workspace_skills import (
        WorkspaceSkillApprovalError,
        WorkspaceSkillNotFoundError,
        WorkspaceSkillStore,
        WorkspaceSkillTamperError,
    )

_EXPORTS: dict[str, tuple[str, str]] = {
    "ApprovalCheck": ("raildeck.kernel.approvals", "ApprovalCheck"),
    "ApprovalError": ("raildeck.kernel.approvals", "ApprovalError"),
    "ApprovalInvalidError": ("raildeck.kernel.approvals", "ApprovalInvalidError"),
    "ApprovalRequest": ("raildeck.kernel.approvals", "ApprovalRequest"),
    "ApprovalStore": ("raildeck.kernel.approvals", "ApprovalStore"),
    "Principal": ("raildeck.kernel.approvals", "Principal"),
    "PrincipalAuthError": ("raildeck.kernel.approvals", "PrincipalAuthError"),
    "PrincipalCreate": ("raildeck.kernel.approvals", "PrincipalCreate"),
    "SeparationOfDutiesError": ("raildeck.kernel.approvals", "SeparationOfDutiesError"),
    "BudgetExceededError": ("raildeck.kernel.budgets", "BudgetExceededError"),
    "BudgetLedger": ("raildeck.kernel.budgets", "BudgetLedger"),
    "BudgetSummary": ("raildeck.kernel.budgets", "BudgetSummary"),
    "BudgetUsage": ("raildeck.kernel.budgets", "BudgetUsage"),
    "SCHEMA_VERSION": ("raildeck.kernel.db", "SCHEMA_VERSION"),
    "KernelDatabase": ("raildeck.kernel.db", "KernelDatabase"),
    "DeliveryBudgeter": ("raildeck.kernel.delivery", "DeliveryBudgeter"),
    "enforce_admission_limit": ("raildeck.kernel.delivery", "enforce_admission_limit"),
    "AccessScope": ("raildeck.kernel.evidence", "AccessScope"),
    "CacheConfig": ("raildeck.kernel.evidence", "CacheConfig"),
    "EvidenceNotFoundError": ("raildeck.kernel.evidence", "EvidenceNotFoundError"),
    "EvidenceStore": ("raildeck.kernel.evidence", "EvidenceStore"),
    "EvidenceTamperError": ("raildeck.kernel.evidence", "EvidenceTamperError"),
    "RetentionCache": ("raildeck.kernel.evidence", "RetentionCache"),
    "InboxStore": ("raildeck.kernel.inbox", "InboxStore"),
    "load_crystallized_rules_fast": (
        "raildeck.kernel.okf_reader",
        "load_crystallized_rules_fast",
    ),
    "read_crystallized_rules_ro": ("raildeck.kernel.okf_reader", "read_crystallized_rules_ro"),
    "ExclusiveFileLock": ("raildeck.kernel.os_compat", "ExclusiveFileLock"),
    "SecurityPathError": ("raildeck.kernel.os_compat", "SecurityPathError"),
    "atomic_write_bytes": ("raildeck.kernel.os_compat", "atomic_write_bytes"),
    "fsync_directory": ("raildeck.kernel.os_compat", "fsync_directory"),
    "reject_symlink_or_foreign_owner": (
        "raildeck.kernel.os_compat",
        "reject_symlink_or_foreign_owner",
    ),
    "set_private_dir": ("raildeck.kernel.os_compat", "set_private_dir"),
    "set_private_file": ("raildeck.kernel.os_compat", "set_private_file"),
    "set_readonly_file": ("raildeck.kernel.os_compat", "set_readonly_file"),
    "CommandConflictError": ("raildeck.kernel.outbox", "CommandConflictError"),
    "CommandReceipt": ("raildeck.kernel.outbox", "CommandReceipt"),
    "OutboxEventInput": ("raildeck.kernel.outbox", "OutboxEventInput"),
    "OutboxStore": ("raildeck.kernel.outbox", "OutboxStore"),
    "StaleRevisionError": ("raildeck.kernel.outbox", "StaleRevisionError"),
    "InvalidTransitionError": ("raildeck.kernel.tasks", "InvalidTransitionError"),
    "LeaseFence": ("raildeck.kernel.tasks", "LeaseFence"),
    "RunNotFoundError": ("raildeck.kernel.tasks", "RunNotFoundError"),
    "StaleFenceError": ("raildeck.kernel.tasks", "StaleFenceError"),
    "TaskNotFoundError": ("raildeck.kernel.tasks", "TaskNotFoundError"),
    "TaskStore": ("raildeck.kernel.tasks", "TaskStore"),
    "ValidationCommitResult": ("raildeck.kernel.tasks", "ValidationCommitResult"),
    "ValidationOutcomeInput": ("raildeck.kernel.tasks", "ValidationOutcomeInput"),
    "APPROVAL_SIG_DOMAIN": ("raildeck.kernel.trust", "APPROVAL_SIG_DOMAIN"),
    "TRUST_SCHEMA_VERSION": ("raildeck.kernel.trust", "TRUST_SCHEMA_VERSION"),
    "AutonomyResolution": ("raildeck.kernel.trust", "AutonomyResolution"),
    "TrustedWorkspaceEntry": ("raildeck.kernel.trust", "TrustedWorkspaceEntry"),
    "canonical_approval_signing_bytes": (
        "raildeck.kernel.trust",
        "canonical_approval_signing_bytes",
    ),
    "ensure_operator_key": ("raildeck.kernel.trust", "ensure_operator_key"),
    "get_trusted_workspace": ("raildeck.kernel.trust", "get_trusted_workspace"),
    "has_verified_approval": ("raildeck.kernel.trust", "has_verified_approval"),
    "list_trusted_workspaces": ("raildeck.kernel.trust", "list_trusted_workspaces"),
    "load_operator_public_key": ("raildeck.kernel.trust", "load_operator_public_key"),
    "operator_key_path": ("raildeck.kernel.trust", "operator_key_path"),
    "resolve_effective_autonomy": ("raildeck.kernel.trust", "resolve_effective_autonomy"),
    "resolve_raildeck_home": ("raildeck.kernel.trust", "resolve_raildeck_home"),
    "revoke_workspace": ("raildeck.kernel.trust", "revoke_workspace"),
    "sign_approval_record": ("raildeck.kernel.trust", "sign_approval_record"),
    "trust_workspace": ("raildeck.kernel.trust", "trust_workspace"),
    "trusted_workspaces_path": ("raildeck.kernel.trust", "trusted_workspaces_path"),
    "WorkspaceSkillApprovalError": (
        "raildeck.kernel.workspace_skills",
        "WorkspaceSkillApprovalError",
    ),
    "WorkspaceSkillNotFoundError": (
        "raildeck.kernel.workspace_skills",
        "WorkspaceSkillNotFoundError",
    ),
    "WorkspaceSkillStore": ("raildeck.kernel.workspace_skills", "WorkspaceSkillStore"),
    "WorkspaceSkillTamperError": ("raildeck.kernel.workspace_skills", "WorkspaceSkillTamperError"),
}

__all__ = [
    "APPROVAL_SIG_DOMAIN",
    "SCHEMA_VERSION",
    "TRUST_SCHEMA_VERSION",
    "AccessScope",
    "ApprovalCheck",
    "ApprovalError",
    "ApprovalInvalidError",
    "ApprovalRequest",
    "ApprovalStore",
    "AutonomyResolution",
    "BudgetExceededError",
    "BudgetLedger",
    "BudgetSummary",
    "BudgetUsage",
    "CacheConfig",
    "CommandConflictError",
    "CommandReceipt",
    "DeliveryBudgeter",
    "EvidenceNotFoundError",
    "EvidenceStore",
    "EvidenceTamperError",
    "ExclusiveFileLock",
    "InboxStore",
    "InvalidTransitionError",
    "KernelDatabase",
    "LeaseFence",
    "OutboxEventInput",
    "OutboxStore",
    "Principal",
    "PrincipalAuthError",
    "PrincipalCreate",
    "RetentionCache",
    "RunNotFoundError",
    "SecurityPathError",
    "SeparationOfDutiesError",
    "StaleFenceError",
    "StaleRevisionError",
    "TaskNotFoundError",
    "TaskStore",
    "TrustedWorkspaceEntry",
    "ValidationCommitResult",
    "ValidationOutcomeInput",
    "WorkspaceSkillApprovalError",
    "WorkspaceSkillNotFoundError",
    "WorkspaceSkillStore",
    "WorkspaceSkillTamperError",
    "atomic_write_bytes",
    "canonical_approval_signing_bytes",
    "enforce_admission_limit",
    "ensure_operator_key",
    "fsync_directory",
    "get_trusted_workspace",
    "has_verified_approval",
    "list_trusted_workspaces",
    "load_crystallized_rules_fast",
    "load_operator_public_key",
    "operator_key_path",
    "read_crystallized_rules_ro",
    "reject_symlink_or_foreign_owner",
    "resolve_effective_autonomy",
    "resolve_raildeck_home",
    "revoke_workspace",
    "set_private_dir",
    "set_private_file",
    "set_readonly_file",
    "sign_approval_record",
    "trust_workspace",
    "trusted_workspaces_path",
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
