"""Layer 4 governed async background daemon manager and rotating log ring."""

from raildeck.runtime.daemons.log_ring import (
    DEFAULT_LOG_RING_BYTES,
    DEFAULT_PATTERN_CHARS,
    DEFAULT_READ_BYTES,
    DEFAULT_SEARCH_MATCHES,
    DEFAULT_TAIL_LINES,
    LogMatch,
    LogSlice,
    RotatingLogBuffer,
    UnsafePatternError,
    validate_safe_pattern,
)
from raildeck.runtime.daemons.manager import (
    DaemonHandle,
    DaemonManager,
    DaemonManagerOptions,
    DaemonPolicyError,
    DaemonSpec,
    DaemonStatus,
    NotifyMode,
)

__all__ = [
    "DEFAULT_LOG_RING_BYTES",
    "DEFAULT_PATTERN_CHARS",
    "DEFAULT_READ_BYTES",
    "DEFAULT_SEARCH_MATCHES",
    "DEFAULT_TAIL_LINES",
    "DaemonHandle",
    "DaemonManager",
    "DaemonManagerOptions",
    "DaemonPolicyError",
    "DaemonSpec",
    "DaemonStatus",
    "LogMatch",
    "LogSlice",
    "NotifyMode",
    "RotatingLogBuffer",
    "UnsafePatternError",
    "validate_safe_pattern",
]
