"""Clean-room Cordis microkernel for isolated Raildeck multi-runtime hosting (Layer 4)."""

from raildeck.runtime.cordis.context import (
    Context,
    ContextDisposedError,
    CordisError,
    EventHandler,
    PluginFn,
    ServiceAccessDeniedError,
    ServiceNotFoundError,
)
from raildeck.runtime.cordis.diagnose import (
    DiagnosableContext,
    DiagnosisReport,
    ResourceProbe,
    diagnose_context,
)
from raildeck.runtime.cordis.fiber import Disposer, EffectHandle, Fiber, FiberState
from raildeck.runtime.cordis.scope import (
    Layers,
    ScopeRegistry,
    ServiceEntry,
    ServiceRegistrationError,
    ServiceScope,
)

__all__ = [
    "Context",
    "ContextDisposedError",
    "CordisError",
    "DiagnosableContext",
    "DiagnosisReport",
    "Disposer",
    "EffectHandle",
    "EventHandler",
    "Fiber",
    "FiberState",
    "Layers",
    "PluginFn",
    "ResourceProbe",
    "ScopeRegistry",
    "ServiceAccessDeniedError",
    "ServiceEntry",
    "ServiceNotFoundError",
    "ServiceRegistrationError",
    "ServiceScope",
    "diagnose_context",
]
