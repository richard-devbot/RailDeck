"""Universal Tier-2 host hook bridge for Antigravity, Claude, Gemini, Codex, Cursor & OpenCode."""

from raildeck.surfaces.hooks.adapters import (
    HARNESS_ADAPTERS,
    LIFECYCLE_PHASES,
    HarnessAdapter,
    NormalizedHookEvent,
    get_adapter,
    map_host_tool,
)
from raildeck.surfaces.hooks.bridge import (
    DEFAULT_HOOK_REGISTERED_TOOLS,
    HookDedupStore,
    HookResponse,
    evaluate_hook_payload,
    fail_closed_response,
    run_live_canary,
)
from raildeck.surfaces.hooks.cli import main
from raildeck.surfaces.hooks.lifecycle import (
    emit_hook_outbox,
    evaluate_lifecycle_event,
    query_kernel_summary,
    write_compact_handoff,
)
from raildeck.surfaces.hooks.manifests import (
    SUPPORTED_HOOK_HARNESSES,
    build_harness_hooks_payload,
    format_hook_command,
    list_harness_hook_events,
)
from raildeck.surfaces.hooks.shell_scan import (
    detect_shell_obfuscation,
    extract_target_hosts,
    extract_target_paths,
)

__all__ = [
    "DEFAULT_HOOK_REGISTERED_TOOLS",
    "HARNESS_ADAPTERS",
    "LIFECYCLE_PHASES",
    "SUPPORTED_HOOK_HARNESSES",
    "HarnessAdapter",
    "HookDedupStore",
    "HookResponse",
    "NormalizedHookEvent",
    "build_harness_hooks_payload",
    "detect_shell_obfuscation",
    "emit_hook_outbox",
    "evaluate_hook_payload",
    "evaluate_lifecycle_event",
    "extract_target_hosts",
    "extract_target_paths",
    "fail_closed_response",
    "format_hook_command",
    "get_adapter",
    "list_harness_hook_events",
    "main",
    "map_host_tool",
    "query_kernel_summary",
    "run_live_canary",
    "write_compact_handoff",
]
