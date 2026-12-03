"""Governed computer-use policy gate (Layer 2: contracts + governance only)."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from raildeck.contracts import (
    AutonomyLevel,
    BlastRadius,
    ComputerActionKind,
    ComputerProposal,
    Decision,
    DecisionOutcome,
    DesktopObservation,
    IsolationTier,
    PolicyContext,
    ToolAction,
    ToolEffect,
)
from raildeck.governance.broker import decide
from raildeck.governance.policy import action_digest

# Hard denylist blocking GUI-to-shell, script-host, IDE, and credential-manager escalation.
SHELL_CAPABLE_APPS: frozenset[str] = frozenset(
    {
        "terminal",
        "iterm",
        "iterm2",
        "warp",
        "kitty",
        "alacritty",
        "ghostty",
        "wezterm",
        "konsole",
        "gnome-terminal",
        "xterm",
        "powershell",
        "cmd.exe",
        "wt.exe",
        "bash",
        "zsh",
        "sh",
        "fish",
        "dash",
        "python",
        "node",
        "ruby",
        "perl",
        "osascript",
        "script editor",
        "automator",
        "xcode",
        "code",
        "cursor",
        "antigravity",
        "windsurf",
        "zed",
        "intellij",
        "1password",
        "keychain access",
        "bitwarden",
        "keepassxc",
        "passwords",
        "spotlight",
        "raycast",
        "finder",
    }
)

# Narrow keyboard shortcut allowlist blocking OS launchers, app-switchers, and force-quit combos.
SAFE_SHORTCUTS: frozenset[str] = frozenset(
    {
        "cmd+c",
        "ctrl+c",
        "cmd+v",
        "ctrl+v",
        "cmd+a",
        "ctrl+a",
        "tab",
        "shift+tab",
        "enter",
        "return",
        "escape",
        "esc",
        "pagedown",
        "pageup",
        "arrowup",
        "arrowdown",
        "arrowleft",
        "arrowright",
        "home",
        "end",
        "backspace",
    }
)

COMPUTER_OBSERVE_TOOL = "computer_observe"
COMPUTER_ACT_TOOL = "computer_act"

_ALLOWED_URL_SCHEMES: frozenset[str] = frozenset({"http", "https"})
_APP_ALIASES: dict[str, str] = {
    "pwsh": "powershell",
    "pwsh.exe": "powershell",
    "powershell.exe": "powershell",
    "windows terminal": "wt.exe",
    "cmd": "cmd.exe",
    "visual studio code": "code",
    "vs code": "code",
    "vscode": "code",
    "intellij idea": "intellij",
    "idea": "intellij",
    "gnome terminal": "gnome-terminal",
    "wezterm-gui": "wezterm",
    "apple passwords": "passwords",
}
_PYTHON_VERSION_RE = re.compile(r"^python\d*(?:\.\d+)*w?(?:\.exe)?$")
_ONEPASSWORD_RE = re.compile(r"^1password(?:\s+\d+)?(?:\.exe)?$")


def normalize_app_name(app_name: str) -> str:
    """Normalize an application name or executable path for deterministic denylist checks."""
    cleaned = app_name.strip().replace("\\", "/")
    if "/" in cleaned:
        cleaned = cleaned.rsplit("/", maxsplit=1)[-1]
    lowered = cleaned.lower().strip()
    if lowered.endswith(".app"):
        lowered = lowered[:-4]
    if lowered in _APP_ALIASES:
        return _APP_ALIASES[lowered]
    if _PYTHON_VERSION_RE.match(lowered):
        return "python"
    if _ONEPASSWORD_RE.match(lowered):
        return "1password"
    return lowered


def is_shell_capable_app(app_name: str) -> bool:
    """Return True if `app_name` matches the hard SHELL_CAPABLE_APPS denylist."""
    normalized = normalize_app_name(app_name)
    if normalized in SHELL_CAPABLE_APPS:
        return True
    return normalized.endswith(".exe") and normalized[:-4] in SHELL_CAPABLE_APPS


def normalize_shortcut(shortcut: str) -> str:
    """Normalize a keyboard shortcut string to lowercase `mod+key` form."""
    parts = [part.strip().lower() for part in shortcut.split("+") if part.strip()]
    return "+".join(parts)


def _extract_navigate_host(url: str | None) -> tuple[str | None, str | None]:
    if not url or not url.strip():
        return None, "Navigate proposal requires a non-empty http(s) URL."
    parsed = urlparse(url.strip())
    if parsed.scheme.lower() not in _ALLOWED_URL_SCHEMES:
        return None, f"Navigate URL scheme {parsed.scheme!r} is forbidden (http/https only)."
    if not parsed.hostname:
        return None, f"Navigate URL {url!r} is missing a valid hostname."
    return parsed.hostname.lower(), None


def _resolve_tool_name(kind: ComputerActionKind, ctx: PolicyContext) -> str:
    specific = f"computer_{kind.value}"
    if specific in ctx.registered_tools:
        return specific
    return COMPUTER_OBSERVE_TOOL if kind is ComputerActionKind.SCREENSHOT else COMPUTER_ACT_TOOL


def proposal_to_tool_action(proposal: ComputerProposal, ctx: PolicyContext) -> ToolAction:
    """Map a typed `ComputerProposal` onto a Law 4 `ToolAction` for `broker.decide()`."""
    effect = ToolEffect.READ if proposal.kind is ComputerActionKind.SCREENSHOT else ToolEffect.GUI
    target_hosts: tuple[str, ...] = ()
    if proposal.kind is ComputerActionKind.NAVIGATE:
        host, _ = _extract_navigate_host(proposal.url)
        if host is not None:
            target_hosts = (host,)
    return ToolAction(
        tool_name=_resolve_tool_name(proposal.kind, ctx),
        effect=effect,
        arguments={
            "proposal_id": proposal.proposal_id,
            "observation_id": proposal.observation_id,
            "kind": proposal.kind.value,
            "target_app": proposal.target_app,
            "target_ref": proposal.target_ref,
            "text": proposal.text,
            "shortcut": proposal.shortcut,
            "url": proposal.url,
        },
        target_hosts=target_hosts,
        call_id=proposal.proposal_id,
    )


def _deny(ctx: PolicyContext, rule_id: str, reason: str, blast: BlastRadius) -> Decision:
    return Decision(
        outcome=DecisionOutcome.DENY,
        reason=reason,
        rule_id=rule_id,
        blast_radius=blast,
        enforcement_tier=ctx.enforcement_tier,
    )


def _check_input_rules(
    proposal: ComputerProposal,
    observation: DesktopObservation,
    ctx: PolicyContext,
) -> Decision | None:
    if is_shell_capable_app(proposal.target_app):
        return _deny(
            ctx,
            "SHELL_CAPABLE_APP_DENIED",
            f"Target app {proposal.target_app!r} is on the SHELL_CAPABLE_APPS denylist.",
            BlastRadius.CRITICAL,
        )
    if is_shell_capable_app(observation.active_app):
        return _deny(
            ctx,
            "SHELL_CAPABLE_APP_DENIED",
            f"Active app {observation.active_app!r} is on the SHELL_CAPABLE_APPS denylist.",
            BlastRadius.CRITICAL,
        )
    if proposal.observation_id != observation.observation_id:
        return _deny(
            ctx,
            "STALE_OBSERVATION",
            "Proposal observation_id does not match current DesktopObservation.",
            BlastRadius.HIGH,
        )
    if observation.occluded and proposal.kind is not ComputerActionKind.SCREENSHOT:
        return _deny(
            ctx,
            "OCCLUDED_WINDOW_DENIED",
            f"Refusing '{proposal.kind.value}' on occluded window {observation.active_app!r}.",
            BlastRadius.HIGH,
        )
    return None


def _check_kind_rules(proposal: ComputerProposal, ctx: PolicyContext) -> Decision | None:
    if proposal.kind is ComputerActionKind.HOTKEY:
        normalized = normalize_shortcut(proposal.shortcut or "")
        if not normalized or normalized not in SAFE_SHORTCUTS:
            return _deny(
                ctx,
                "UNSAFE_SHORTCUT_DENIED",
                f"Shortcut {proposal.shortcut!r} is outside SAFE_SHORTCUTS allowlist.",
                BlastRadius.HIGH,
            )
    elif proposal.kind is ComputerActionKind.TYPE_TEXT:
        if proposal.text is None:
            return _deny(
                ctx,
                "UNSAFE_TEXT_INPUT",
                "type_text requires non-null text.",
                BlastRadius.MEDIUM,
            )
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in proposal.text):
            return _deny(
                ctx,
                "UNSAFE_TEXT_INPUT",
                "Control characters and newlines are forbidden in type_text input.",
                BlastRadius.HIGH,
            )
    elif proposal.kind is ComputerActionKind.NAVIGATE:
        host, err = _extract_navigate_host(proposal.url)
        if err is not None or host is None:
            return _deny(
                ctx,
                "NAVIGATE_URL_DENIED",
                err or "Invalid navigate URL.",
                BlastRadius.HIGH,
            )
        if not ctx.budget_ceiling.allowed_hosts:
            return _deny(
                ctx,
                "NAVIGATE_HOST_DENIED",
                f"Navigate host {host!r} denied: no allowed_hosts configured.",
                BlastRadius.HIGH,
            )
    return None


def evaluate_computer_proposal(
    proposal: ComputerProposal,
    observation: DesktopObservation,
    ctx: PolicyContext,
) -> Decision:
    """Evaluate a computer-use proposal through `broker.decide()` plus GUI safety invariants."""
    action = proposal_to_tool_action(proposal, ctx)
    broker_decision = decide(action, ctx)
    if broker_decision.is_denied:
        return broker_decision

    hard_denial = _check_input_rules(proposal, observation, ctx) or _check_kind_rules(proposal, ctx)
    if hard_denial is not None:
        return hard_denial

    if proposal.kind is ComputerActionKind.SCREENSHOT:
        return broker_decision

    preapproved = (
        proposal.proposal_digest() in ctx.approved_digests
        or action_digest(action) in ctx.approved_digests
    )
    tier4_autopilot = (
        ctx.isolation_tier is IsolationTier.TIER_4_VIRTUAL_DESKTOP
        and ctx.autonomy_level is AutonomyLevel.AUTO_PILOT
        and broker_decision.is_allowed
    )
    if preapproved or tier4_autopilot:
        return Decision(
            outcome=DecisionOutcome.ALLOW,
            reason=f"Tier-4 virtual-desktop action '{proposal.kind.value}' pre-authorized.",
            rule_id="COMPUTER_USE_PREAUTHORIZED" if preapproved else "COMPUTER_USE_TIER4_ALLOW",
            blast_radius=BlastRadius.HIGH,
            enforcement_tier=ctx.enforcement_tier,
        )

    return Decision(
        outcome=DecisionOutcome.ASK,
        reason=(
            f"Computer-use action '{proposal.kind.value}' on {proposal.target_app!r} "
            "requires explicit human authorization."
        ),
        rule_id="COMPUTER_USE_APPROVAL_REQUIRED",
        blast_radius=BlastRadius.HIGH,
        enforcement_tier=ctx.enforcement_tier,
    )
