"""Hybrid Mode A (external harness) & Mode B (stdlib LLM) executors and guards (Layer 4)."""

from raildeck.runtime.executors.errors import (
    ClassifiedError,
    ErrorClass,
    classify_error,
)
from raildeck.runtime.executors.external_harness import (
    KNOWN_HARNESSES,
    ExternalHarnessConfig,
    ExternalHarnessStepExecutor,
    ExternalHarnessSubmission,
    HarnessAction,
    SubmissionProvider,
)
from raildeck.runtime.executors.guards import (
    GuardVerdict,
    HumanSlotScheduler,
    PeerAntiLoopGuard,
    StallStatus,
    StallWatchdog,
)
from raildeck.runtime.executors.llm_executor import (
    LlmExecutorConfig,
    LlmMessage,
    LlmRequest,
    LlmResponse,
    LlmStepExecutor,
    LlmToolCall,
    LlmToolSpec,
    LlmTransport,
    LlmTransportError,
    OpenAICompatibleTransport,
    OpenAIConfig,
    compact_messages,
)

__all__ = [
    "KNOWN_HARNESSES",
    "ClassifiedError",
    "ErrorClass",
    "ExternalHarnessConfig",
    "ExternalHarnessStepExecutor",
    "ExternalHarnessSubmission",
    "GuardVerdict",
    "HarnessAction",
    "HumanSlotScheduler",
    "LlmExecutorConfig",
    "LlmMessage",
    "LlmRequest",
    "LlmResponse",
    "LlmStepExecutor",
    "LlmToolCall",
    "LlmToolSpec",
    "LlmTransport",
    "LlmTransportError",
    "OpenAICompatibleTransport",
    "OpenAIConfig",
    "PeerAntiLoopGuard",
    "StallStatus",
    "StallWatchdog",
    "SubmissionProvider",
    "classify_error",
    "compact_messages",
]
