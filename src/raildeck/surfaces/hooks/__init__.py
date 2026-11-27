"""Universal Tier-2 host hook bridge for Antigravity, Claude, Gemini, Codex, Cursor & OpenCode."""

from raildeck.surfaces.hooks.adapters import (
    HARNESS_ADAPTERS,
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

__all__ = [
    "DEFAULT_HOOK_REGISTERED_TOOLS",
    "HARNESS_ADAPTERS",
    "HarnessAdapter",
    "HookDedupStore",
    "HookResponse",
    "NormalizedHookEvent",
    "evaluate_hook_payload",
    "extract_target_hosts",
    "extract_target_paths",
    "fail_closed_response",
    "get_adapter",
    "main",
    "map_host_tool",
    "run_live_canary",
]
