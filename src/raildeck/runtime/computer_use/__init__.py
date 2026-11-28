"""Layer 4 governed virtual-desktop computer-use runtime package."""

from raildeck.runtime.computer_use.cdp import (
    CdpWebSocketClient,
    DesktopUnavailableError,
    HeadlessChromiumSession,
    find_chromium_binary,
)
from raildeck.runtime.computer_use.desktop import (
    AsyncVirtualDesktopBackend,
    HeadlessBrowserDesktop,
    PipFrameStore,
    PipSessionSnapshot,
    SimulatedVirtualDesktop,
    VirtualDesktopBackend,
    VirtualDesktopSnapshot,
)
from raildeck.runtime.computer_use.journal import AmbiguousEffectError, EffectJournal
from raildeck.runtime.computer_use.loop import (
    AuthorizationCallback,
    ComputerStepResult,
    ComputerUseConfig,
    GovernedComputerUseRunner,
    ProposalBuilder,
)

__all__ = [
    "AmbiguousEffectError",
    "AsyncVirtualDesktopBackend",
    "AuthorizationCallback",
    "CdpWebSocketClient",
    "ComputerStepResult",
    "ComputerUseConfig",
    "DesktopUnavailableError",
    "EffectJournal",
    "GovernedComputerUseRunner",
    "HeadlessBrowserDesktop",
    "HeadlessChromiumSession",
    "PipFrameStore",
    "PipSessionSnapshot",
    "ProposalBuilder",
    "SimulatedVirtualDesktop",
    "VirtualDesktopBackend",
    "VirtualDesktopSnapshot",
    "find_chromium_binary",
]
