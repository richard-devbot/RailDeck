"""Legacy `.rstack/` quiescent importer and read-only `--shadow` governance auditor."""

from __future__ import annotations

from raildeck.runtime.legacy.importer import (
    ActiveRstackLockError,
    LegacyImportConfig,
    LegacyImportError,
    LegacyImportResult,
    LegacyPathSecurityError,
    import_rstack_directory,
)
from raildeck.runtime.legacy.shadow import (
    RunShadowReport,
    ShadowAuditReport,
    ShadowBlocker,
    StageVerdictComparison,
    audit_legacy_db,
    import_and_shadow_audit,
)

__all__ = [
    "ActiveRstackLockError",
    "LegacyImportConfig",
    "LegacyImportError",
    "LegacyImportResult",
    "LegacyPathSecurityError",
    "RunShadowReport",
    "ShadowAuditReport",
    "ShadowBlocker",
    "StageVerdictComparison",
    "audit_legacy_db",
    "import_and_shadow_audit",
    "import_rstack_directory",
]
