"""Universal Tier-2 host hook bridge for Antigravity, Claude, Gemini, Codex, Cursor & OpenCode."""

from __future__ import annotations

_EXPORTS: dict[str, tuple[str, str]] = {
    "HARNESS_ADAPTERS": ("raildeck.surfaces.hooks.adapters", "HARNESS_ADAPTERS"),
    "LIFECYCLE_PHASES": ("raildeck.surfaces.hooks.adapters", "LIFECYCLE_PHASES"),
    "HarnessAdapter": ("raildeck.surfaces.hooks.adapters", "HarnessAdapter"),
    "NormalizedHookEvent": ("raildeck.surfaces.hooks.adapters", "NormalizedHookEvent"),
    "get_adapter": ("raildeck.surfaces.hooks.adapters", "get_adapter"),
    "map_host_tool": ("raildeck.surfaces.hooks.adapters", "map_host_tool"),
    "DEFAULT_HOOK_REGISTERED_TOOLS": (
        "raildeck.surfaces.hooks.bridge",
        "DEFAULT_HOOK_REGISTERED_TOOLS",
    ),
    "HookResponse": ("raildeck.surfaces.hooks.bridge", "HookResponse"),
    "evaluate_hook_payload": ("raildeck.surfaces.hooks.bridge", "evaluate_hook_payload"),
    "fail_closed_response": ("raildeck.surfaces.hooks.bridge", "fail_closed_response"),
    "run_live_canary": ("raildeck.surfaces.hooks.bridge", "run_live_canary"),
    "main": ("raildeck.surfaces.hooks.cli", "main"),
    "HookDedupStore": ("raildeck.surfaces.hooks.dedup", "HookDedupStore"),
    "PromptDedupStore": ("raildeck.surfaces.hooks.dedup", "PromptDedupStore"),
    "fast_fail_closed": ("raildeck.surfaces.hooks.fast_path", "fast_fail_closed"),
    "try_fast_evaluate": ("raildeck.surfaces.hooks.fast_path", "try_fast_evaluate"),
    "evaluate_lifecycle_event": ("raildeck.surfaces.hooks.lifecycle", "evaluate_lifecycle_event"),
    "emit_hook_outbox": ("raildeck.surfaces.hooks.telemetry", "emit_hook_outbox"),
    "emit_pre_tool_telemetry": ("raildeck.surfaces.hooks.telemetry", "emit_pre_tool_telemetry"),
    "query_kernel_summary": ("raildeck.surfaces.hooks.telemetry", "query_kernel_summary"),
    "write_compact_handoff": ("raildeck.surfaces.hooks.telemetry", "write_compact_handoff"),
    "SUPPORTED_HOOK_HARNESSES": ("raildeck.surfaces.hooks.manifests", "SUPPORTED_HOOK_HARNESSES"),
    "build_harness_hooks_payload": (
        "raildeck.surfaces.hooks.manifests",
        "build_harness_hooks_payload",
    ),
    "format_hook_command": ("raildeck.surfaces.hooks.manifests", "format_hook_command"),
    "list_harness_hook_events": ("raildeck.surfaces.hooks.manifests", "list_harness_hook_events"),
    "detect_shell_obfuscation": ("raildeck.surfaces.hooks.shell_scan", "detect_shell_obfuscation"),
    "extract_target_hosts": ("raildeck.surfaces.hooks.shell_scan", "extract_target_hosts"),
    "extract_target_paths": ("raildeck.surfaces.hooks.shell_scan", "extract_target_paths"),
}

__all__ = sorted(_EXPORTS)


def __getattr__(name: str) -> object:
    target = _EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr_name = target
    mod = __import__(mod_name, fromlist=(attr_name,))
    value: object = getattr(mod, attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return list(__all__)
