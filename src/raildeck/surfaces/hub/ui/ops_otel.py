"""Read-only OTel Multi-Signal, Watch & GenAI SemConv Dry-Run panel for /spend (T3, T4, T6)."""

from __future__ import annotations

from raildeck.surfaces.hub.ui.badges import badge, empty_state_card
from raildeck.surfaces.hub.ui.vdom import Node, el

OTEL_SIGNALS_3: tuple[tuple[str, str, str], ...] = (
    ("traces", "Traces", "/v1/traces"),
    ("metrics", "Metrics", "/v1/metrics"),
    ("logs", "Logs", "/v1/logs"),
)


def _signal_card(sig_key: str, title: str, default_path: str) -> Node:
    return el(
        "article",
        {"class_": "otel-sig-card", "data-otel-signal": sig_key},
        el(
            "div",
            {"class_": "panel-head"},
            el("strong", None, title),
            badge(
                "Standby",
                "neutral",
                attrs={"class_": "t-xs", "data-otel-signal-badge": sig_key},
            ),
        ),
        el(
            "span",
            {"class_": "muted mono t-xs otel-sig-ep", "data-otel-signal-ep": sig_key},
            default_path,
        ),
    )


def _render_preview_block() -> Node:
    return el(
        "div",
        {"id": "ops-otel-preview-section", "class_": "ops-stack"},
        el(
            "div",
            {"class_": "panel-head"},
            el("h3", None, "Dry-Run OTLP Signal & GenAI SemConv Preview"),
            el(
                "div",
                {"class_": "pill-row"},
                badge(
                    "Dry-Run · Zero Egress",
                    "info",
                    attrs={"id": "ops-otel-preview-badge", "class_": "t-xs"},
                ),
                badge(
                    "raildeck.cost.usd: checking",
                    "neutral",
                    attrs={"id": "ops-otel-cost-metric-badge", "class_": "mono t-xs"},
                ),
            ),
        ),
        el(
            "div",
            {"class_": "table-wrap"},
            el(
                "table",
                {"id": "ops-otel-genai-table", "aria-label": "GenAI SemConv Breakdown"},
                el(
                    "thead",
                    None,
                    el(
                        "tr",
                        None,
                        el("th", None, "Dimension"),
                        el("th", None, "Key"),
                        el("th", {"class_": "num-cell"}, "Count / Tokens"),
                    ),
                ),
                el(
                    "tbody",
                    {"id": "ops-otel-genai-rows"},
                    el(
                        "tr",
                        None,
                        el(
                            "td",
                            {"colspan": "3", "class_": "muted"},
                            "Hydrating /api/ops/otel/preview...",
                        ),
                    ),
                ),
            ),
        ),
        el(
            "div",
            {"class_": "ops-stack"},
            el(
                "span",
                {"class_": "muted t-xs"},
                "gen_ai.client.operation.duration Histogram Distribution",
            ),
            el(
                "div",
                {
                    "id": "ops-otel-hist-strip",
                    "class_": "density-strip",
                    "aria-label": "Operation Duration Histogram",
                },
                el("span", {"class_": "muted t-xs"}, "No duration buckets sampled yet."),
            ),
        ),
    )


def _render_progress_and_meta() -> tuple[Node, Node]:
    progress = el(
        "div",
        {"class_": "ops-stack"},
        el(
            "div",
            {"class_": "panel-head"},
            el("span", {"class_": "muted t-xs"}, "Export Cursor Progress"),
            el(
                "span",
                {"id": "ops-otel-progress-label", "class_": "mono t-xs muted t-num"},
                "0 / 0 seq · 0 spans exported",
            ),
        ),
        el(
            "div",
            {
                "id": "ops-otel-progress-bar",
                "class_": "bar-track",
                "role": "progressbar",
                "aria-label": "OTel Export Cursor Progress",
                "aria-valuemin": "0",
                "aria-valuemax": "100",
                "aria-valuenow": "0",
            },
            el("div", {"id": "ops-otel-progress-fill", "class_": "bar-fill", "style": "width:0%"}),
        ),
    )
    meta = el(
        "dl",
        {"id": "ops-otel-meta"},
        el("dt", None, "Endpoint & SSRF Guard"),
        el(
            "dd",
            {"class_": "pill-row"},
            el("span", {"id": "ops-otel-endpoint", "class_": "mono t-xs"}, "not configured"),
            badge("SSRF Guard", "neutral", attrs={"id": "ops-otel-ssrf-pill", "class_": "t-xs"}),
        ),
        el("dt", None, "Cursor Sequence"),
        el("dd", {"id": "ops-otel-cursor", "class_": "mono t-num"}, "0"),
        el("dt", None, "Pending Outbox Events"),
        el("dd", {"id": "ops-otel-pending", "class_": "mono t-num"}, "0"),
        el("dt", None, "Content Leaves Host"),
        el("dd", {"id": "ops-otel-leaves", "class_": "mono"}, "false (scalar-only allowlist)"),
        el("dt", None, "Live Watch State"),
        el(
            "dd",
            {"id": "ops-otel-watch-state", "class_": "mono t-xs"},
            "CLI-managed · last cursor sync never",
        ),
        el("dt", None, "OpenTelemetry SDK"),
        el(
            "dd",
            None,
            badge("Checking...", "neutral", attrs={"id": "ops-otel-sdk-pill", "class_": "t-xs"}),
        ),
    )
    return progress, meta


def render_otel_panel() -> Node:
    """Render full-width OTel Multi-Signal Workbench with 3 equal signal cards & 2-col details."""
    err_banner = el(
        "div",
        {
            "id": "ops-otel-error-banner",
            "class_": "rdk-error-banner",
            "role": "alert",
            "hidden": True,
        },
        el("span", {"id": "ops-otel-error-text"}, "Failed to load OTel telemetry."),
        el(
            "button",
            {"type": "button", "id": "ops-otel-retry-btn", "class_": "btn btn-ghost"},
            "Retry",
        ),
    )
    signals_grid = el(
        "div",
        {"id": "ops-otel-signals-grid", "class_": "otel-signals-3"},
        *(_signal_card(k, title, path) for k, title, path in OTEL_SIGNALS_3),
    )
    progress, meta = _render_progress_and_meta()
    empty_hint = empty_state_card(
        "OTel Export Not Configured",
        "Export outbox traces, metrics, and logs locally or watch continuously from the CLI.",
        "rdk otel watch --endpoint http://127.0.0.1:4318/v1/traces",
        id_="ops-otel-empty-hint",
    )
    left_col = el(
        "div",
        {"class_": "ops-stack"},
        progress,
        meta,
        el(
            "div",
            {
                "id": "ops-otel-events-chips",
                "class_": "pill-row",
                "aria-label": "Exported Events By Type",
            },
        ),
        empty_hint,
    )
    workbench = el("div", {"class_": "otel-workbench-two"}, left_col, _render_preview_block())
    return el(
        "section",
        {"id": "ops-otel-panel", "class_": "panel", "aria-label": "Content-Filtered OTel Exporter"},
        err_banner,
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "OpenTelemetry Multi-Signal Export & GenAI SemConv"),
            badge("Not configured", "neutral", attrs={"id": "ops-otel-badge"}),
        ),
        el(
            "p",
            {"id": "ops-otel-policy-banner", "class_": "pill badge-ok pill-ok"},
            "Scalar-Only Policy: Source code, prompts, and secrets NEVER leave the host.",
        ),
        signals_grid,
        workbench,
    )


__all__ = ["OTEL_SIGNALS_3", "render_otel_panel"]
