"""Production context budgeting, progressive compaction, and JIT context compilation (Layer 4)."""

from raildeck.runtime.context.budgeter import (
    EVICTABLE_PRIORITY_KINDS,
    PINNED_INVARIANT_KINDS,
    ChatMessageLike,
    CompactionResult,
    ContextBudgetConfig,
    ContextBudgeter,
    ContextItem,
    MessageCompactionResult,
    PressureLevel,
    compact_items,
    estimate_tokens,
)
from raildeck.runtime.context.compiler import (
    RUBRIC_ALLOWED_ROLES,
    CompiledContextPack,
    ContextCompiler,
    ContextCompileRequest,
)

__all__ = [
    "EVICTABLE_PRIORITY_KINDS",
    "PINNED_INVARIANT_KINDS",
    "RUBRIC_ALLOWED_ROLES",
    "ChatMessageLike",
    "CompactionResult",
    "CompiledContextPack",
    "ContextBudgetConfig",
    "ContextBudgeter",
    "ContextCompileRequest",
    "ContextCompiler",
    "ContextItem",
    "MessageCompactionResult",
    "PressureLevel",
    "compact_items",
    "estimate_tokens",
]
