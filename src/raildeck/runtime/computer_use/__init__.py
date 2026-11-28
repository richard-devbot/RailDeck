"""Layer 4 governed virtual-desktop computer-use runtime package."""

from raildeck.runtime.computer_use.cdp import (
    CdpWebSocketClient,
    DesktopUnavailableError,
    HeadlessChromiumSession,
    find_chromium_binary,
)
from raildeck.runtime.computer_use.cdp_dom import (
    BrowserDesktopConfig,
    CdpSend,
    dispatch_cdp_proposal,
    observe_ax_elements,
    resolve_click_coordinates,
)
from raildeck.runtime.computer_use.cdp_guard import (
    CdpNavigationError,
    SecretResolver,
    expand_secret_placeholder,
    validate_navigation_url,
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
from raildeck.runtime.computer_use.outline import mask_url_secrets, prune_ax_tree
from raildeck.runtime.computer_use.refs import ElementTarget, RefKind, SemanticRefTable

__all__ = [
    "AmbiguousEffectError",
    "AsyncVirtualDesktopBackend",
    "AuthorizationCallback",
    "BrowserDesktopConfig",
    "CdpNavigationError",
    "CdpSend",
    "CdpWebSocketClient",
    "ComputerStepResult",
    "ComputerUseConfig",
    "DesktopUnavailableError",
    "EffectJournal",
    "ElementTarget",
    "GovernedComputerUseRunner",
    "HeadlessBrowserDesktop",
    "HeadlessChromiumSession",
    "PipFrameStore",
    "PipSessionSnapshot",
    "ProposalBuilder",
    "RefKind",
    "SecretResolver",
    "SemanticRefTable",
    "SimulatedVirtualDesktop",
    "VirtualDesktopBackend",
    "VirtualDesktopSnapshot",
    "dispatch_cdp_proposal",
    "expand_secret_placeholder",
    "find_chromium_binary",
    "mask_url_secrets",
    "observe_ax_elements",
    "prune_ax_tree",
    "resolve_click_coordinates",
    "validate_navigation_url",
]
