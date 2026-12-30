"""Dedicated Spend & Telemetry (/spend, /ops) view: Honest Spend, OTel, Alerts & Entitlements."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from raildeck.surfaces.hub.ui._chrome import chrome_config_from_projection, render_chrome_page
from raildeck.surfaces.hub.ui.badges import BADGES_CSS
from raildeck.surfaces.hub.ui.ops_otel import render_otel_panel
from raildeck.surfaces.hub.ui.radar import format_honest_cost
from raildeck.surfaces.hub.ui.vdom import Node, el

_OPS_CSS = (
    BADGES_CSS
    + "".join(
        (
            ".ops-grid{display:grid;gap:12px;grid-template-columns:1fr 1fr;align-items:start}",
            "@media(max-width:1020px){.ops-grid{grid-template-columns:1fr}}",
            ".bar-track{height:10px;border-radius:var(--r-sm);background:var(--s2);",
            "border:1px solid var(--b);overflow:hidden}",
            ".bar-fill{height:100%;background:var(--cy);transition:width .2s}",
            ".rdk-channel-strip{display:flex;flex-wrap:wrap;gap:6px;align-items:center;",
            "padding-top:6px}",
            ".rdk-chan-chip{display:inline-flex;align-items:center;gap:6px;padding:4px 8px;",
            "border-radius:var(--r-sm);background:var(--c2);font-size:12px}",
            ".otel-signals-3{display:grid;gap:10px;grid-template-columns:repeat(3,minmax(0,1fr))}",
            "@media(max-width:860px){.otel-signals-3{grid-template-columns:1fr}}",
            ".otel-sig-card{padding:10px;border-radius:var(--r-sm);background:var(--c2);",
            "display:grid;gap:5px;min-width:0}",
            ".otel-sig-ep{word-break:break-all;white-space:normal;line-height:1.35}",
            ".otel-workbench-two{display:grid;gap:14px;grid-template-columns:1fr 1.15fr;",
            "align-items:start}",
            "@media(max-width:1020px){.otel-workbench-two{grid-template-columns:1fr}}",
            ".rdk-inline-cell{display:grid;gap:3px;justify-items:end}",
            ".rdk-inline-bar{width:96px;height:5px;border-radius:var(--r-xs);",
            "background:var(--s2);overflow:hidden}",
            ".rdk-inline-bar-fill{height:100%;background:var(--cy);border-radius:var(--r-xs)}",
            ".num-cell{text-align:right;font-variant-numeric:tabular-nums}",
        )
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


def _ledger_card(title: str, val_id: str, value: str, note: str) -> Node:
    return el(
        "article",
        {"class_": "rdk-kpi-card"},
        el("span", {"class_": "muted t-xs"}, title),
        el("strong", {"id": val_id, "class_": "t-lg mono t-num"}, value),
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
                el("span", {"id": "ops-metering-badge", "class_": "pill badge-neutral"},
                   "Standby (0 events)"),
                el("span", {"id": "ops-ceiling-label", "class_": "mono muted t-xs t-num"},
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


def _inline_token_cell(tokens: int, peak: int) -> Node:
    pct = min(100.0, (max(0, tokens) / max(1, peak)) * 100.0) if tokens > 0 else 0.0
    return el(
        "td",
        {"class_": "mono num-cell"},
        el(
            "div",
            {"class_": "rdk-inline-cell"},
            el("span", None, f"{tokens:,}"),
            el(
                "span",
                {"class_": "rdk-inline-bar", "aria-hidden": "true"},
                el("span", {"class_": "rdk-inline-bar-fill", "style": f"width:{pct:.1f}%"}),
            ),
        ),
    )


def _render_ssr_stage_rows(stages: Sequence[Mapping[str, Any]]) -> list[Node]:
    if not stages:
        return [
            el("tr", None, el("td", {"colspan": "6", "class_": "muted"},
                              "Hydrating per-stage spend from /api/ops..."))
        ]
    peak_in = max(1, max(int(s.get("input_tokens", 0) or 0) for s in stages))
    peak_out = max(1, max(int(s.get("output_tokens", 0) or 0) for s in stages))
    rows: list[Node] = []
    for s in stages:
        stage_lbl = str(s.get("stage") or "")
        title = str(s.get("stage_title") or "")
        in_tok = int(s.get("input_tokens", 0) or 0)
        out_tok = int(s.get("output_tokens", 0) or 0)
        rows.append(
            el(
                "tr",
                None,
                el("td", {"class_": "mono"}, f"{stage_lbl} ({title})" if title else stage_lbl),
                _inline_token_cell(in_tok, peak_in),
                _inline_token_cell(out_tok, peak_out),
                el("td", {"class_": "mono num-cell"}, str(s.get("cost_display") or "unpriced")),
                el("td", {"class_": "mono num-cell"}, str(int(s.get("unpriced_entries", 0) or 0))),
                el("td", {"class_": "mono num-cell"},
                   f"{int(s.get('agent_exec_ms', 0) or 0)}ms / "
                   f"{int(s.get('human_wait_ms', 0) or 0)}ms"),
            )
        )
    return rows


def _render_stage_spend_table(stages: Sequence[Mapping[str, Any]] = ()) -> Node:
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
            "div",
            {"class_": "table-wrap"},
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
                        el("th", {"class_": "num-cell"}, "Input Tokens"),
                        el("th", {"class_": "num-cell"}, "Output Tokens"),
                        el("th", {"class_": "num-cell"}, "Honest Cost"),
                        el("th", {"class_": "num-cell"}, "Unpriced"),
                        el("th", {"class_": "num-cell"}, "Exec / Wait ms"),
                    ),
                ),
                el("tbody", {"id": "ops-stage-rows"}, *_render_ssr_stage_rows(stages)),
            ),
        ),
    )


def _render_spend_tab(
    projection: Mapping[str, Any], stages: Sequence[Mapping[str, Any]] = ()
) -> Node:
    raw_budget = projection.get("budget")
    budget = raw_budget if isinstance(raw_budget, Mapping) else {}
    cost_disp = format_honest_cost(budget)
    unpriced_n = int(budget.get("unpriced_entries", 0) or 0)
    exec_ms = int(budget.get("agent_exec_ms", projection.get("agent_exec_ms", 0)) or 0)
    wait_ms = int(budget.get("human_wait_ms", projection.get("human_wait_ms", 0)) or 0)
    total_tok = int(budget.get("total_tokens", 0) or 0)
    cards = el(
        "section",
        {"class_": "rdk-kpi-grid", "aria-label": "Honest Spend Ledger Cards"},
        _ledger_card("Priced Spend USD", "ops-priced-usd", cost_disp,
                     "Verified priced entries only — never fabricated"),
        _ledger_card("Unpriced Entries", "ops-unpriced-cnt",
                     f"{unpriced_n} unpriced",
                     "Matches per-stage table · never coerced to $0.00"),
        _ledger_card("Agent Exec vs Human Wait ms", "ops-exec-wait",
                     f"{exec_ms:,}ms / {wait_ms:,}ms",
                     f"Total tokens: {total_tok:,} (agent time separated from human wait)"),
    )
    return el("div", {"class_": "ops-stack"}, cards, _render_ceiling_panel(total_tok),
              _render_stage_spend_table(stages))


def _render_notifications_otel_tab() -> Node:
    """Single-column stacked layout: compact 6-channel pill strip over full-width OTel."""
    chan_chips = [
        el(
            "span",
            {"class_": "rdk-chan-chip", "data-channel": name.lower(), "title": desc},
            el("strong", {"class_": "t-xs"}, name),
            el("span", {"class_": "pill badge-neutral t-xs", "data-chan-status": name.lower()},
               "Not configured"),
        )
        for name, desc in NOTIFICATION_CHANNELS_6
    ]
    notify_strip = el(
        "section",
        {"id": "ops-notify-panel", "class_": "panel", "aria-label": "Coalesced Notifications"},
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "Notification Channels"),
            el(
                "div",
                {"class_": "pill-row"},
                el("span", {"id": "ops-notify-summary", "class_": "pill badge-neutral t-xs"},
                   "0 / 6 configured"),
                el("button", {"type": "button", "id": "ops-notify-test-btn", "class_": "btn"},
                   "Dry-Run Test"),
            ),
        ),
        el("div", {"id": "ops-channels-grid", "class_": "rdk-channel-strip"}, *chan_chips),
        el("p", {"id": "ops-notify-msg", "class_": "muted t-xs", "aria-live": "polite"}),
    )
    return el("div", {"class_": "ops-stack"}, notify_strip, render_otel_panel())


def _render_entitlements_legacy_tab() -> Node:
    entitle = el(
        "section",
        {"id": "ops-entitlements-panel", "class_": "panel", "aria-label": "Offline Entitlements"},
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "Offline RFC 8032 Ed25519 Entitlements"),
            el("span", {"id": "ops-entitle-mode", "class_": "pill badge-neutral"},
               "Not configured"),
        ),
        el(
            "div",
            {"class_": "pill-row"},
            el("span", {"class_": "pill badge-neutral", "data-entitle-tier": "observe"}, "observe"),
            el("span", {"class_": "pill badge-neutral", "data-entitle-tier": "warn"}, "warn"),
            el("span", {"class_": "pill badge-neutral", "data-entitle-tier": "enforce"}, "enforce"),
        ),
        el(
            "dl",
            None,
            el("dt", None, "Signature Algorithm"),
            el("dd", {"id": "ops-entitle-alg", "class_": "mono"}, "EdDSA (RFC 8032)"),
            el("dt", None, "Verification Status"),
            el("dd", {"id": "ops-entitle-offline", "class_": "mono"}, "Not configured"),
        ),
    )
    legacy = el(
        "section",
        {"id": "ops-legacy-panel", "class_": "panel", "aria-label": "Legacy Shadow Audit"},
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "Legacy Shadow Migration Audit"),
            el("span", {"id": "ops-legacy-badge", "class_": "pill badge-neutral"}, "Not imported"),
        ),
        el(
            "dl",
            None,
            el("dt", None, "Import Status"),
            el("dd", {"id": "ops-legacy-mode", "class_": "mono"}, "Not imported"),
            el("dt", None, "Imported Runs / Live Writes"),
            el("dd", {"id": "ops-legacy-live", "class_": "mono"}, "0 imported · 0 live writes"),
            el("dt", None, "Quarantine Posture"),
            el("dd", {"id": "ops-legacy-quarantine", "class_": "muted"},
               "0 quarantined · shadow imports never write live kernel state."),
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
    """Render the Spend & Telemetry (/spend, /ops) sub-page with 3 accessible tabs."""
    opts = data if isinstance(data, Mapping) else {}
    raw_stages = opts.get("spend_by_stage")
    stages = (
        [s for s in raw_stages if isinstance(s, Mapping)]
        if isinstance(raw_stages, Sequence) and not isinstance(raw_stages, (str, bytes))
        else []
    )
    config = chrome_config_from_projection(
        "/spend",
        "Spend & Telemetry",
        projection,
        extra={
            "runs": runs,
            "has_studio3d": bool(opts.get("has_studio3d", False)),
            "csrf_hint": csrf_hint,
            "extra_css": _OPS_CSS,
            "extra_scripts": ("/static/trust-ops-panel.js",),
        },
    )
    err_banner = el(
        "div",
        {"id": "ops-error-banner", "class_": "rdk-error-banner", "role": "alert", "hidden": True},
        el("span", {"id": "ops-error-text"}, "Failed to load /api/ops telemetry."),
        el("button", {"type": "button", "id": "ops-retry-btn", "class_": "btn btn-ghost"}, "Retry"),
    )
    tabs = el(
        "div",
        {"role": "tablist", "aria-label": "Spend and Telemetry Sections"},
        _tab_btn("ops-spend", "Honest Spend & Metering", True),
        _tab_btn("ops-notify", "Notifications & OpenTelemetry", False),
        _tab_btn("ops-entitle", "Entitlements & Legacy Import", False),
    )
    panes = el(
        "div",
        {"class_": "ops-stack"},
        _tab_pane("ops-spend", True, _render_spend_tab(projection, stages)),
        _tab_pane("ops-notify", False, _render_notifications_otel_tab()),
        _tab_pane("ops-entitle", False, _render_entitlements_legacy_tab()),
    )
    return render_chrome_page(config, err_banner, tabs, panes)


__all__ = ["NOTIFICATION_CHANNELS_6", "render_ops_html"]
