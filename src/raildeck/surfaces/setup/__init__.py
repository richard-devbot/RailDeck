"""Declarative multi-client setup, comment-preserving config formats, and doctor."""

from raildeck.surfaces.setup.clients import (
    DEFAULT_STATIC_FAMILIES,
    SUPPORTED_CLIENTS,
    CatalogProfile,
    ClientSpec,
    ConfigFormat,
    EnforcementTierValue,
    detect_installed_clients,
    get_client,
    list_clients,
    resolve_config_path,
    resolve_hooks_path,
    resolve_skill_dir,
)
from raildeck.surfaces.setup.doctor import (
    ClientDoctorCheck,
    DoctorReport,
    run_doctor,
)
from raildeck.surfaces.setup.formats import (
    ConfigFormatError,
    ServerPatch,
    parse_config,
    patch_config,
)
from raildeck.surfaces.setup.hook_installer import (
    HookActionKind,
    HookInstallResult,
    apply_hook_setup,
    inspect_client_hooks,
    plan_hook_setup,
    resolve_hook_binary,
)
from raildeck.surfaces.setup.installer import (
    ClientActionResult,
    SetupOptions,
    SetupReport,
    apply_setup,
    is_raildeck_owned,
    plan_setup,
    rollback_setup,
)

__all__ = [
    "CatalogProfile",
    "ClientActionResult",
    "ClientDoctorCheck",
    "ClientSpec",
    "ConfigFormat",
    "ConfigFormatError",
    "DEFAULT_STATIC_FAMILIES",
    "DoctorReport",
    "EnforcementTierValue",
    "HookActionKind",
    "HookInstallResult",
    "SUPPORTED_CLIENTS",
    "ServerPatch",
    "SetupOptions",
    "SetupReport",
    "apply_hook_setup",
    "apply_setup",
    "detect_installed_clients",
    "get_client",
    "inspect_client_hooks",
    "is_raildeck_owned",
    "list_clients",
    "parse_config",
    "patch_config",
    "plan_hook_setup",
    "plan_setup",
    "resolve_config_path",
    "resolve_hook_binary",
    "resolve_hooks_path",
    "resolve_skill_dir",
    "rollback_setup",
    "run_doctor",
]
