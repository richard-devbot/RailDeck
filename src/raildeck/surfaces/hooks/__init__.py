"""Universal Tier-2 host hook bridge for Antigravity, Claude, Gemini, Codex, Cursor & OpenCode."""

from raildeck.surfaces.hooks.adapters import (
    HARNESS_ADAPTERS,
    LIFECYCLE_PHASES,
    HarnessAdapter,
    NormalizedHookEvent,
    extract_target_hosts,
    extract_target_paths,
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

__all__ = [
    "DEFAULT_HOOK_REGISTERED_TOOLS",
    "HARNESS_ADAPTERS",
    "LIFECYCLE_PHASES",
    "HarnessAdapter",
    "HookDedupStore",
    "HookResponse",
    "NormalizedHookEvent",
    "emit_hook_outbox",
    "evaluate_hook_payload",
    "evaluate_lifecycle_event",
    "extract_target_hosts",
    "extract_target_paths",
    "fail_closed_response",
    "get_adapter",
    "main",
    "map_host_tool",
    "query_kernel_summary",
    "run_live_canary",
    "write_compact_handoff",
]
