"""Read-only Host Sandbox Capability Matrix & Fail-Closed Executions panel (S4, S6)."""

from __future__ import annotations

from raildeck.surfaces.hub.ui.badges import badge
from raildeck.surfaces.hub.ui.vdom import Node, el

SANDBOX_TIERS_4: tuple[tuple[str, str, str], ...] = (
    ("tier_0_worktree", "Tier 0 · Worktree OS",
     "sandbox-exec / bwrap — Worktree OS Sandbox (Not Container-Isolated)."),
    ("tier_1_local_microvm", "Tier 1 · Local MicroVM",
     "apple container / boxlite / krunvm / firecracker + /dev/kvm."),
    ("tier_2_container", "Tier 2 · Container",
     "docker daemon container isolation with fail-closed policy."),
    ("tier_3_wasi", "Tier 3 · WASI",
     "wasmtime WebAssembly system interface sandbox."),
)


def _tier_card(tier_id: str, title: str, desc: str) -> Node:
    return el(
        "article",
        {"class_": "posture-card", "data-sb-tier": tier_id},
        el(
            "div",
            {"class_": "panel-head"},
            el("strong", {"class_": "t-sm"}, title),
            badge(
                "Checking...",
                "neutral",
                attrs={"class_": "t-xs", "data-sb-tier-badge": tier_id},
            ),
        ),
        el("span", {"class_": "muted t-xs", "data-sb-tier-detail": tier_id}, desc),
    )


def _render_sandbox_exec_table() -> Node:
    return el(
        "section",
        {
            "id": "sec-sandbox-exec-panel",
            "class_": "panel",
            "aria-label": "Fail-Closed Sandbox Executions",
        },
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "Fail-Closed Sandbox Executions"),
            badge("0 executions", "neutral", attrs={"id": "sb-exec-summary"}),
        ),
        el(
            "div",
            {"class_": "table-wrap"},
            el(
                "table",
                {"id": "sb-exec-table"},
                el(
                    "thead",
                    None,
                    el(
                        "tr",
                        None,
                        el("th", None, "Check"),
                        el("th", None, "Requested → Effective"),
                        el("th", None, "Driver"),
                        el("th", None, "OS Sandbox"),
                        el("th", None, "Fail-Closed"),
                        el("th", None, "Verdict & Reason"),
                        el("th", None, "Caveats / Downgrade"),
                        el("th", {"class_": "num-cell"}, "Duration"),
                        el("th", None, "Evidence"),
                    ),
                ),
                el(
                    "tbody",
                    {"id": "sb-exec-rows"},
                    el(
                        "tr",
                        None,
                        el(
                            "td",
                            {"colspan": "9", "class_": "muted"},
                            "Hydrating fail-closed sandbox executions from /api/sandbox...",
                        ),
                    ),
                ),
            ),
        ),
    )


def render_sandbox_panel() -> Node:
    """Render Host Sandbox Capability Matrix (Tier 0-3) & Fail-Closed Executions table."""
    err_banner = el(
        "div",
        {"id": "sb-error-banner", "class_": "rdk-error-banner", "role": "alert", "hidden": True},
        el("span", {"id": "sb-error-text"}, "Failed to load /api/sandbox."),
        el("button", {"type": "button", "id": "sb-retry-btn", "class_": "btn btn-ghost"}, "Retry"),
    )
    matrix = el(
        "section",
        {
            "id": "sec-sandbox-matrix-panel",
            "class_": "panel",
            "aria-label": "Host Sandbox Capability Matrix",
        },
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "Host Sandbox Capability Matrix (Tier 0–3)"),
            el(
                "div",
                {"class_": "pill-row"},
                badge(
                    "Host: probing...",
                    "neutral",
                    attrs={"id": "sb-host-pill", "class_": "mono t-xs"},
                ),
                badge(
                    "Run tier: none",
                    "neutral",
                    attrs={"id": "sb-run-tier-pill", "class_": "mono t-xs"},
                ),
            ),
        ),
        el(
            "div",
            {"id": "sb-tier-grid", "class_": "sb-tier-grid-4"},
            *(_tier_card(tid, title, desc) for tid, title, desc in SANDBOX_TIERS_4),
        ),
    )
    return el(
        "div",
        {"id": "sec-sandbox-root", "class_": "ops-stack"},
        err_banner,
        matrix,
        _render_sandbox_exec_table(),
    )


__all__ = ["SANDBOX_TIERS_4", "render_sandbox_panel"]
