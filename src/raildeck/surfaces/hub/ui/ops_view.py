"""Dedicated Spend & Ops (/ops) sub-page: Honest Metering, Notifications/OTel & Entitlements."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from raildeck.surfaces.hub.ui._chrome import chrome_config_from_projection, render_chrome_page
from raildeck.surfaces.hub.ui.radar import format_honest_cost
from raildeck.surfaces.hub.ui.vdom import Node, el

_OPS_CSS = "".join(
    (
        ".ops-grid{display:grid;gap:12px;grid-template-columns:1.25fr 1fr;align-items:start}",
        "@media(max-width:1020px){.ops-grid{grid-template-columns:1fr}}",
        ".ledger-cards{display:grid;gap:10px;grid-template-columns:repeat(auto-fit,minmax(220px,1fr))}",
        ".bar-track{height:10px;border-radius:99px;background:var(--s2);border:1px solid var(--b);",
        "overflow:hidden}.bar-fill{height:100%;background:var(--cy);transition:width .2s}",
        ".chan-grid{display:grid;gap:8px;grid-template-columns:repeat(auto-fit,minmax(170px,1fr))}",
        ".chan-card{padding:9px;border:1px solid var(--b);border-radius:8px;background:var(--c2);",
        "display:grid;gap:4px}",
    )
)

NOTIFICATION_CHANNELS_6: tuple[tuple[str, str], ...] = (
    ("Slack", "Coalesced webhook alerts & gate notices"),
    ("Teams", "Adaptive Card approval & failure alerts"),
    ("Discord", "Coalesced webhook embed notifications"),
    ("Telegram", "Bot API alert stream for operators"),
    ("WhatsApp", "WhatsApp Business webhook alerts"),
    ("Email", "Coalesced SMTP/webhook email digest alerts"),
)


def _tab_btn(tid: str, label: str, active: bool) -> Node:
    return el(
        "button",
        {
            "type": "button",
            "id": f"tab-{tid}",
            "role": "tab",
            "data-tab": tid,
            "aria-selected": "true" if active else "false",
            "aria-controls": f"pane-{tid}",
        },
        label,
    )


def _tab_pane(tid: str, active: bool, *children: Node) -> Node:
    attrs: dict[str, Any] = {
        "id": f"pane-{tid}",
        "role": "tabpanel",
        "aria-labelledby": f"tab-{tid}",
        "data-pane": tid,
        "class_": "ops-stack",
    }
    if not active:
        attrs["hidden"] = True
    return el("div", attrs, *children)


def _ledger_card(
    title: str,
    val_id: str,
    value: str,
    note: str,
) -> Node:
    return el(
        "article",
        {"class_": "rdk-kpi-card"},
        el("span", {"class_": "muted t-xs"}, title),
        el("strong", {"id": val_id, "class_": "t-xl mono"}, value),
        el("span", {"class_": "muted t-xs"}, note),
    )


def _render_ceiling_panel(total_tok: int) -> Node:
    return el(
        "section",
        {"class_": "panel", "aria-label": "Budget Ceiling Progress"},
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "Budget Ceiling & Trigger-Immutable MeteringLedger"),
            el(
                "div",
                {"class_": "pill-row"},
                el("span", {"id": "ops-metering-badge", "class_": "pill pill-ok"},
                   "MeteringLedger Trigger-Immutable"),
                el("span", {"id": "ops-ceiling-label", "class_": "mono muted t-xs"},
                   f"{total_tok:,} tokens"),
            ),
        ),
        el(
            "div",
            {
                "id": "ops-ceiling-bar",
                "class_": "bar-track",
                "role": "progressbar",
                "aria-label": "Budget Ceiling Utilization",
                "aria-valuemin": "0",
                "aria-valuemax": "100",
                "aria-valuenow": "0",
            },
            el("div", {"id": "ops-ceiling-fill", "class_": "bar-fill", "style": "width:0%"}),
        ),
        el("p", {"id": "ops-metering-detail", "class_": "muted t-xs"},
           "SQLite append-only triggers forbid UPDATE/DELETE on metering_events."),
    )


def _render_stage_spend_table() -> Node:
    return el(
        "section",
        {"class_": "panel", "aria-label": "Per-Stage Token and Cost Breakdown"},
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "Per-Stage Token & Honest Cost Breakdown"),
            el("span", {"id": "ops-status", "class_": "pill pill-ok"}, "Live"),
        ),
        el(
            "table",
            None,
            el(
                "thead",
                None,
                el(
                    "tr",
                    None,
                    el("th", None, "Stage"),
                    el("th", None, "Input Tokens"),
                    el("th", None, "Output Tokens"),
                    el("th", None, "Honest Cost"),
                    el("th", None, "Unpriced"),
                    el("th", None, "Exec / Wait ms"),
                ),
            ),
            el(
                "tbody",
                {"id": "ops-stage-rows"},
                el("tr", None, el("td", {"colspan": "6", "class_": "muted"},
                                  "Hydrating per-stage spend from /api/ops...")),
            ),
        ),
    )


def _render_spend_tab(projection: Mapping[str, Any]) -> Node:
    raw_budget = projection.get("budget")
    budget = raw_budget if isinstance(raw_budget, Mapping) else {}
    cost_disp = format_honest_cost(budget)
    has_unpriced = bool(budget.get("has_unpriced", False))
    exec_ms = int(budget.get("agent_exec_ms", projection.get("agent_exec_ms", 0)) or 0)
    wait_ms = int(budget.get("human_wait_ms", projection.get("human_wait_ms", 0)) or 0)
    total_tok = int(budget.get("total_tokens", 0) or 0)
    cards = el(
        "section",
        {"class_": "ledger-cards", "aria-label": "Honest Spend Ledger Cards"},
        _ledger_card("Priced Spend USD", "ops-priced-usd", cost_disp,
                     "Verified priced entries only — never fabricated"),
        _ledger_card("Unpriced Events != $0.00", "ops-unpriced-cnt",
                     "Present" if has_unpriced else "0",
                     "Honest accounting: unpriced calls stay explicitly unpriced"),
        _ledger_card("Agent Exec vs Human Wait ms", "ops-exec-wait",
                     f"{exec_ms:,}ms / {wait_ms:,}ms",
                     f"Total tokens: {total_tok:,} (agent time separated from human wait)"),
    )
    return el("div", {"class_": "ops-stack"}, cards, _render_ceiling_panel(total_tok),
              _render_stage_spend_table())


def _render_notifications_otel_tab() -> Node:
    chan_cards = [
        el(
            "div",
            {"class_": "chan-card", "data-channel": name.lower()},
            el(
                "div",
                {"class_": "panel-head"},
                el("strong", None, name),
                el("span", {"class_": "pill t-xs", "data-chan-status": name.lower()}, "Standby"),
            ),
            el("span", {"class_": "muted t-xs"}, desc),
        )
        for name, desc in NOTIFICATION_CHANNELS_6
    ]
    notify_panel = el(
        "section",
        {"id": "ops-notify-panel", "class_": "panel", "aria-label": "Coalesced Notifications"},
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "6 Coalesced Notification Channels"),
            el(
                "div",
                {"class_": "pill-row"},
                el("span", {"id": "ops-notify-summary", "class_": "pill pill-tier"},
                   "0 configured"),
                el("button", {"type": "button", "id": "ops-notify-test-btn", "class_": "btn"},
                   "Dry-Run Test"),
            ),
        ),
        el("div", {"id": "ops-channels-grid", "class_": "chan-grid"}, *chan_cards),
        el("p", {"id": "ops-notify-msg", "class_": "muted t-xs", "aria-live": "polite"}),
    )
    otel_panel = el(
        "section",
        {"id": "ops-otel-panel", "class_": "panel", "aria-label": "Content-Filtered OTel Exporter"},
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "Content-Filtered OTel Export (#131)"),
            el("span", {"class_": "pill pill-ok"}, "Scalar-Only Allowlist"),
        ),
        el(
            "p",
            {"class_": "pill pill-ok"},
            "Privacy Guarantee: Source code, prompts, and secrets NEVER leave the host.",
        ),
        el(
            "dl",
            {"id": "ops-otel-meta"},
            el("dt", None, "Export Filter"),
            el("dd", {"class_": "mono"}, "SPAN_FIELDS scalar allowlist + SecretRedactor"),
            el("dt", None, "Cursor Sequence"),
            el("dd", {"id": "ops-otel-cursor", "class_": "mono"}, "0"),
            el("dt", None, "Pending Outbox Events"),
            el("dd", {"id": "ops-otel-pending", "class_": "mono"}, "0"),
            el("dt", None, "Content Leaves Host"),
            el("dd", {"id": "ops-otel-leaves", "class_": "mono"}, "false (strictly blocked)"),
        ),
    )
    return el("div", {"class_": "ops-grid"}, notify_panel, otel_panel)


def _render_entitlements_legacy_tab() -> Node:
    entitle = el(
        "section",
        {"id": "ops-entitlements-panel", "class_": "panel", "aria-label": "Offline Entitlements"},
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "Offline RFC 8032 Ed25519 Entitlements"),
            el("span", {"id": "ops-entitle-mode", "class_": "pill pill-tier"}, "observe"),
        ),
        el(
            "div",
            {"class_": "pill-row"},
            el("span", {"class_": "pill", "data-entitle-tier": "observe"}, "observe"),
            el("span", {"class_": "pill", "data-entitle-tier": "warn"}, "warn"),
            el("span", {"class_": "pill", "data-entitle-tier": "enforce"}, "enforce"),
        ),
        el(
            "dl",
            None,
            el("dt", None, "Signature Algorithm"),
            el("dd", {"id": "ops-entitle-alg", "class_": "mono"}, "EdDSA (RFC 8032)"),
            el("dt", None, "Verification Mode"),
            el("dd", {"id": "ops-entitle-offline", "class_": "mono"},
               "100% Offline (zero phone-home)"),
        ),
    )
    legacy = el(
        "section",
        {"id": "ops-legacy-panel", "class_": "panel", "aria-label": "Legacy rstack Shadow Audit"},
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "Legacy .rstack --shadow Migration Audit (#133)"),
            el("span", {"id": "ops-legacy-badge", "class_": "pill pill-ok"}, "live = 0 Isolated"),
        ),
        el(
            "dl",
            None,
            el("dt", None, "Migration Mode"),
            el("dd", {"id": "ops-legacy-mode", "class_": "mono"}, "shadow (read-only audit)"),
            el("dt", None, "Kernel Live Writes"),
            el("dd", {"id": "ops-legacy-live", "class_": "mono"}, "0 (CHECK(live = 0) enforced)"),
            el("dt", None, "Quarantine Posture"),
            el("dd", {"class_": "muted"},
               "Corrupt JSON, symlinks, or active .rstack locks are quarantined without touching "
               "kernel.sqlite3."),
        ),
    )
    return el("div", {"class_": "ops-grid"}, entitle, legacy)


def render_ops_html(
    projection: Mapping[str, Any],
    *,
    runs: Sequence[Mapping[str, Any]] = (),
    data: Mapping[str, Any] | None = None,
    csrf_hint: str = "",
) -> str:
    """Render the dedicated Spend & Ops (/ops) sub-page with 3 accessible tabs."""
    opts = data if isinstance(data, Mapping) else {}
    config = chrome_config_from_projection(
        "/ops",
        "Spend & Ops",
        projection,
        extra={
            "runs": runs,
            "has_studio3d": bool(opts.get("has_studio3d", False)),
            "csrf_hint": csrf_hint,
            "extra_css": _OPS_CSS,
            "extra_scripts": ("/static/trust-ops-panel.js",),
        },
    )
    tabs = el(
        "div",
        {"role": "tablist", "aria-label": "Spend and Operations Sections"},
        _tab_btn("ops-spend", "Honest Spend & Metering", True),
        _tab_btn("ops-notify", "Notifications & OTel (#131)", False),
        _tab_btn("ops-entitle", "Entitlements & Legacy .rstack", False),
    )
    panes = el(
        "div",
        {"class_": "ops-stack"},
        _tab_pane("ops-spend", True, _render_spend_tab(projection)),
        _tab_pane("ops-notify", False, _render_notifications_otel_tab()),
        _tab_pane("ops-entitle", False, _render_entitlements_legacy_tab()),
    )
    return render_chrome_page(config, tabs, panes)


__all__ = ["NOTIFICATION_CHANNELS_6", "render_ops_html"]
