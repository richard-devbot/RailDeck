"""Read-only Evals & Cross-Run Experiment Tracking (/evals) view (Layer 5, E3 / E5 / E7)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace
from typing import Any

from raildeck.surfaces.hub.ui._chrome import (
    ChromeConfig,
    chrome_config_from_projection,
    render_chrome_page,
)
from raildeck.surfaces.hub.ui.badges import BADGES_CSS, empty_state_card
from raildeck.surfaces.hub.ui.eval_charts import (
    format_eval_cost,
    render_eval_error_cost_svg,
    render_eval_latency_svg,
    render_eval_trend_svg,
)
from raildeck.surfaces.hub.ui.vdom import Node, RawSvg, el

_EVALS_CSS = (
    BADGES_CSS
    + "".join(
        (
            ".eval-filters{display:flex;flex-wrap:wrap;gap:8px;align-items:center}",
            ".eval-filters label{display:inline-flex;align-items:center;gap:6px}",
            ".eval-two{display:grid;gap:12px;grid-template-columns:1fr 1fr;align-items:start}",
            "@media(max-width:1020px){.eval-two{grid-template-columns:1fr}}",
            ".eval-rationale{margin:6px 0 0;padding:8px;border:1px solid var(--b);",
            "border-radius:var(--r-sm);background:var(--c2);white-space:pre-wrap;",
            "font:12px/1.45 var(--font-mono)}",
            ".num-cell{text-align:right;font-variant-numeric:tabular-nums}",
            "#evals-kpi-grid .rdk-kpi-card strong{white-space:nowrap;overflow:hidden;",
            "text-overflow:ellipsis;font-size:17px}",
            ".eval-scorecard{display:grid;gap:12px;padding:14px}",
            ".eval-sc-bars{display:grid;gap:10px;grid-template-columns:repeat(auto-fit,",
            "minmax(220px,1fr))}.eval-sc-track{height:8px;border-radius:var(--r-sm);",
            "background:var(--c2);overflow:hidden}.eval-sc-fill{height:100%;",
            "background:var(--ok);border-radius:var(--r-xs)}",
        )
    )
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


def _kpi_card(label: str, val_id: str, value: str, sub: str) -> Node:
    sub_id = f"{val_id}-sub"
    return el(
        "article",
        {"class_": "rdk-kpi-card"},
        el("span", {"class_": "muted t-xs"}, label),
        el("strong", {"id": val_id, "class_": "t-lg mono t-num"}, value),
        el("span", {"id": sub_id, "class_": "muted t-xs"}, sub),
    )


def _render_kpi_strip(eval_runs: Sequence[Mapping[str, Any]]) -> Node:
    latest = eval_runs[-1] if eval_runs else {}
    rate_txt = f"{float(latest.get('pass_rate', 0.0) or 0.0) * 100:.1f}%" if eval_runs else "—"
    pk = latest.get("pass_at_k")
    ppk = latest.get("pass_pow_k")
    pk_txt = (
        f"{float(pk) * 100:.1f}% / {float(ppk) * 100:.1f}%"
        if pk is not None and ppk is not None
        else "—"
    )
    p95 = f"{int(round(float(latest.get('p95_ms', 0.0) or 0.0)))}ms" if eval_runs else "—"
    cost_txt = format_eval_cost(latest) if eval_runs else "unpriced"
    cppt = str(latest.get("cppt_display") or "").strip() if eval_runs else ""
    cost_sub = f"CPPT {cppt} · never $0.00" if cppt else "CPPT n/a · never $0.00"
    attrs: dict[str, Any] = {
        "id": "evals-kpi-grid", "class_": "rdk-kpi-grid", "aria-label": "Eval Metrics Summary",
    }
    if not eval_runs:
        attrs["hidden"] = True
    return el(
        "section",
        attrs,
        _kpi_card("Runs", "evals-kpi-runs", str(len(eval_runs)), "Append-only SQLite ledger"),
        _kpi_card("Latest Pass Rate", "evals-kpi-pass-rate", rate_txt, "Capability pass ratio"),
        _kpi_card("pass@k / pass^k", "evals-kpi-pass-k", pk_txt, "Stochastic reliability"),
        _kpi_card("p95 Latency", "evals-kpi-p95", p95, "Per-trial duration p95"),
        _kpi_card("Honest Cost / CPPT", "evals-kpi-cost", cost_txt, cost_sub),
    )


def _render_filter_bar(*, hidden: bool = False) -> Node:
    attrs: dict[str, Any] = {
        "id": "evals-filter-bar",
        "class_": "panel eval-filters",
        "aria-label": "Eval Run Filters",
    }
    if hidden:
        attrs["hidden"] = True
    return el(
        "section",
        attrs,
        el("label", {"for": "eval-filter-dataset"}, "Dataset",
           el("select", {"id": "eval-filter-dataset"},
              el("option", {"value": ""}, "All datasets"))),
        el("label", {"for": "eval-filter-model"}, "Model",
           el("select", {"id": "eval-filter-model"}, el("option", {"value": ""}, "All models"))),
        el("label", {"for": "eval-filter-prompt"}, "Prompt",
           el("select", {"id": "eval-filter-prompt"},
              el("option", {"value": ""}, "All versions"))),
        el("button", {"type": "button", "id": "evals-refresh-btn", "class_": "btn btn-ghost"},
           "Refresh"),
        el("span", {"id": "evals-status", "class_": "pill badge-neutral"}, "Read-Only"),
    )


def _render_single_scorecard(eval_runs: Sequence[Mapping[str, Any]]) -> Node:
    is_single = len(eval_runs) == 1
    run = eval_runs[0] if is_single else {}
    rate_pct = round(float(run.get("pass_rate", 0.0) or 0.0) * 100.0, 1) if is_single else 0.0
    rid = str(run.get("eval_run_id") or "")
    attrs: dict[str, Any] = {
        "id": "evals-single-scorecard",
        "class_": "panel eval-scorecard",
        "aria-label": "Single Eval Run Scorecard",
    }
    if not is_single:
        attrs["hidden"] = True
    return el(
        "section",
        attrs,
        el("div", {"class_": "panel-head"},
           el("h2", None, "Single-Run Scorecard"),
           el("span", {"id": "evals-sc-meta", "class_": "mono muted t-xs"},
              f"{rid} · {run.get('dataset_name', '')} · {run.get('model', '')}"
              if is_single else "1 run recorded")),
        el("div", {"id": "evals-sc-bars", "class_": "eval-sc-bars"},
           el("div", {"class_": "ops-stack"},
              el("span", {"id": "evals-sc-pass-lbl", "class_": "mono t-xs"},
                 f"Pass Rate: {rate_pct:.1f}%"),
              el("div", {"class_": "eval-sc-track"},
                 el("div", {"id": "evals-sc-pass-fill", "class_": "eval-sc-fill",
                            "style": f"width:{rate_pct:.1f}%"}))),
           el("div", {"id": "evals-sc-pills", "class_": "pill-row"},
              el("span", {"class_": "muted t-xs"}, "Run >=2 evals to unlock trend lines."))),
        el("div", {"id": "evals-single-cases-wrap", "class_": "ops-stack"}),
    )


def _render_history_tab(eval_runs: Sequence[Mapping[str, Any]]) -> Node:
    multi_attrs: dict[str, Any] = {"id": "evals-multi-charts", "class_": "ops-stack"}
    if len(eval_runs) <= 1:
        multi_attrs["hidden"] = True
    charts = el(
        "div",
        multi_attrs,
        el(
            "div",
            {"class_": "eval-two"},
            el("article", {"id": "eval-chart-trend", "class_": "panel rdk-plot-card"},
               RawSvg(render_eval_trend_svg(eval_runs))),
            el("article", {"id": "eval-chart-latency", "class_": "panel rdk-plot-card"},
               RawSvg(render_eval_latency_svg(eval_runs))),
        ),
        el("article", {"id": "eval-chart-errors", "class_": "panel rdk-plot-card"},
           RawSvg(render_eval_error_cost_svg(eval_runs))),
    )
    table = el(
        "section",
        {"id": "evals-history-panel", "class_": "panel", "aria-label": "Persisted Eval Runs"},
        el("div", {"class_": "panel-head"},
           el("h2", None, "Persisted Eval Run History"),
           el("span", {"id": "evals-db-note", "class_": "muted mono t-xs"}, "Read-only SQLite")),
        el(
            "div",
            {"class_": "table-wrap"},
            el(
                "table",
                {"id": "evals-runs-table"},
                el("thead", None, el(
                    "tr", None,
                    el("th", None, "Run ID"), el("th", None, "Dataset"), el("th", None, "Model"),
                    el("th", None, "Prompt"), el("th", {"class_": "num-cell"}, "Pass Rate"),
                    el("th", {"class_": "num-cell"}, "pass@k / pass^k"),
                    el("th", {"class_": "num-cell"}, "p50 / p95 / p99"),
                    el("th", {"class_": "num-cell"}, "Infra / Cap"),
                    el("th", {"class_": "num-cell"}, "Honest Cost"), el("th", None, "Inspect"),
                )),
                el("tbody", {"id": "evals-runs-rows"},
                   el("tr", None, el("td", {"colspan": "10", "class_": "muted"},
                                     "Loading /api/evals/runs..."))),
            ),
        ),
    )
    return el("div", {"class_": "ops-stack"}, _render_single_scorecard(eval_runs), charts, table)


def _render_inspector_tab() -> Node:
    return el(
        "section",
        {"id": "eval-inspector-panel", "class_": "panel", "aria-label": "Run Case Inspector"},
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "Run Case & Trial Inspector"),
            el("label", {"for": "eval-inspect-select", "class_": "pill-row"},
               "Run", el("select", {"id": "eval-inspect-select"},
                         el("option", {"value": ""}, "Select eval run..."))),
        ),
        el("div", {"id": "eval-inspect-summary", "class_": "pill-row"},
           el("span", {"class_": "muted t-xs"}, "Select a run to inspect redacted case trials.")),
        el(
            "div",
            {"class_": "table-wrap"},
            el(
                "table",
                {"id": "eval-cases-table"},
                el("thead", None, el(
                    "tr", None,
                    el("th", None, "Case ID"), el("th", {"class_": "num-cell"}, "Trial"),
                    el("th", None, "Verdict"), el("th", None, "Grader"),
                    el("th", {"class_": "num-cell"}, "Score"),
                    el("th", {"class_": "num-cell"}, "Duration"),
                    el("th", {"class_": "num-cell"}, "Tokens"),
                    el("th", {"class_": "num-cell"}, "Honest Cost"),
                    el("th", None, "Error / Cache"), el("th", None, "Rationale"),
                )),
                el("tbody", {"id": "eval-cases-rows"},
                   el("tr", None, el("td", {"colspan": "10", "class_": "muted"},
                                     "Select an eval run to view case trials."))),
            ),
        ),
    )


def _render_compare_tab() -> Node:
    controls = el(
        "div",
        {"class_": "eval-filters"},
        el("label", {"for": "eval-cmp-baseline"}, "Baseline",
           el("select", {"id": "eval-cmp-baseline"},
              el("option", {"value": ""}, "Select baseline run..."))),
        el("label", {"for": "eval-cmp-candidate"}, "Candidate",
           el("select", {"id": "eval-cmp-candidate"},
              el("option", {"value": ""}, "Select candidate run..."))),
        el("span", {"id": "eval-cmp-gate", "class_": "pill badge-neutral"}, "Read-Only Diff"),
    )
    return el(
        "section",
        {"id": "eval-compare-panel", "class_": "panel", "aria-label": "Baseline vs Candidate Diff"},
        el("div", {"class_": "panel-head"},
           el("h2", None, "Baseline vs Candidate Regression Scorecard"),
           el("span", {"id": "eval-cmp-counts", "class_": "muted mono t-xs"}, "0 regressions")),
        controls,
        el("div", {"id": "eval-cmp-deltas", "class_": "rdk-kpi-grid"}),
        el(
            "div",
            {"class_": "table-wrap"},
            el(
                "table",
                {"id": "eval-cmp-table"},
                el("thead", None, el(
                    "tr", None,
                    el("th", None, "Case ID"), el("th", None, "Transition"),
                    el("th", None, "Baseline"), el("th", None, "Candidate"),
                    el("th", {"class_": "num-cell"}, "Score Δ"),
                )),
                el("tbody", {"id": "eval-cmp-rows"},
                   el("tr", None, el("td", {"colspan": "5", "class_": "muted"},
                                     "Pick two persisted eval runs to compare regressions."))),
            ),
        ),
    )


def _build_evals_body(eval_runs: Sequence[Mapping[str, Any]]) -> tuple[Node, ...]:
    is_empty = len(eval_runs) == 0
    err_banner = el(
        "div",
        {"id": "evals-error-banner", "class_": "rdk-error-banner", "role": "alert", "hidden": True},
        el("span", {"id": "evals-error-text"}, "Failed to load evals."),
        el("button", {"type": "button", "id": "evals-retry-btn", "class_": "btn btn-ghost"},
           "Retry"),
    )
    empty_box = empty_state_card(
        "No eval runs recorded yet",
        "RailDeck Hub reads persisted eval ledgers read-only and never creates missing DBs.",
        "rdk eval run --dataset <path> --db .raildeck/evals.sqlite3",
        id_="evals-empty-state",
    )
    if not is_empty:
        empty_box = replace(empty_box, attrs=(*empty_box.attrs, ("hidden", True)))
    tab_attrs: dict[str, Any] = {
        "id": "evals-tabs-bar", "role": "tablist", "aria-label": "Evals and Experiments Sections",
    }
    pane_attrs: dict[str, Any] = {"id": "evals-panes-wrap", "class_": "ops-stack"}
    if is_empty:
        tab_attrs["hidden"] = True
        pane_attrs["hidden"] = True
    tabs = el(
        "div",
        tab_attrs,
        _tab_btn("eval-history", "History & Trends", True),
        _tab_btn("eval-inspector", "Run Case Inspector", False),
        _tab_btn("eval-compare", "Baseline vs Candidate Scorecard", False),
    )
    panes = el(
        "div",
        pane_attrs,
        _tab_pane("eval-history", True, _render_history_tab(eval_runs)),
        _tab_pane("eval-inspector", False, _render_inspector_tab()),
        _tab_pane("eval-compare", False, _render_compare_tab()),
    )
    return (
        _render_kpi_strip(eval_runs),
        _render_filter_bar(hidden=is_empty),
        err_banner,
        empty_box,
        tabs,
        panes,
    )


def render_evals_html(
    projection: Mapping[str, Any],
    *,
    runs: Sequence[Mapping[str, Any]] = (),
    data: Mapping[str, Any] | None = None,
    csrf_hint: str = "",
) -> str:
    """Render the read-only Evals & Cross-Run Experiment Tracking (/evals) page."""
    opts = data if isinstance(data, Mapping) else {}
    raw_evals = opts.get("eval_runs")
    eval_runs = (
        [r for r in raw_evals if isinstance(r, Mapping)]
        if isinstance(raw_evals, Sequence) and not isinstance(raw_evals, (str, bytes))
        else []
    )
    config = chrome_config_from_projection(
        "/evals",
        "Evals & Experiments",
        projection,
        extra={
            "runs": runs,
            "has_studio3d": bool(opts.get("has_studio3d", False)),
            "csrf_hint": csrf_hint,
            "extra_css": _EVALS_CSS,
            "extra_scripts": ("/static/evals-panel.js",),
        },
    )
    return render_chrome_page(config, *_build_evals_body(eval_runs))


def render_evals_page(
    config: Mapping[str, Any] | ChromeConfig,
    *,
    runs: Sequence[Mapping[str, Any]] = (),
    data: Mapping[str, Any] | None = None,
    csrf_hint: str = "",
) -> str:
    """Render `/evals` accepting either a `ChromeConfig` or a projection mapping."""
    if isinstance(config, ChromeConfig):
        scripts = config.extra_scripts
        if "/static/evals-panel.js" not in scripts:
            scripts = (*scripts, "/static/evals-panel.js")
        css = f"{_EVALS_CSS}\n{config.extra_css}" if config.extra_css else _EVALS_CSS
        patched = replace(config, extra_css=css, extra_scripts=scripts)
        return render_chrome_page(patched, *_build_evals_body(()))
    return render_evals_html(config, runs=runs, data=data, csrf_hint=csrf_hint)


__all__ = ["render_evals_html", "render_evals_page"]
