"""Detailed stage execution ledger and assurance breakdown panel for Overview (`/`)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import quote

from raildeck.surfaces.hub.ui._chart_utils import fmt_ms
from raildeck.surfaces.hub.ui.badges import badge, sandbox_tier_badge
from raildeck.surfaces.hub.ui.stage_meta import resolve_stage_info
from raildeck.surfaces.hub.ui.vdom import Node, el

_STATE_CLS: dict[str, str] = {
    "succeeded": "ok", "completed": "ok", "done": "ok",
    "running": "cy", "leased": "cy", "validating": "cy",
    "input_required": "wn", "failed": "cr", "cancelled": "m",
}
_VERDICT_PILL: dict[str, tuple[str, str]] = {
    "pass": ("pill-ok", "PASS"),
    "succeeded": ("pill-ok", "PASS"),
    "fail": ("pill-critical", "FAIL"),
    "failed": ("pill-critical", "FAIL"),
    "unavailable": ("pill-warn", "UNAVAIL"),
    "input_required": ("pill-warn", "GATE"),
    "running": ("pill-tier", "LIVE"),
    "validating": ("pill-tier", "CHECK"),
    "skipped": ("badge-neutral", "SKIP"),
    "queued": ("badge-neutral", "QUEUED"),
}
_MAX_INLINE_ROWS = 8


def _stage_metrics_index(
    os_summary: Mapping[str, Any] | None,
) -> tuple[dict[str, Mapping[str, Any]], dict[str, int]]:
    charts = os_summary.get("charts") if isinstance(os_summary, Mapping) else None
    if not isinstance(charts, Mapping):
        return {}, {}
    vel_raw = charts.get("stage_velocity")
    vel = {
        str(s.get("stage_id") or ""): s
        for s in (vel_raw if isinstance(vel_raw, Sequence) else ())
        if isinstance(s, Mapping) and s.get("stage_id")
    }
    tr_raw = charts.get("validation_trend")
    tr_stages = tr_raw.get("stages") if isinstance(tr_raw, Mapping) else tr_raw
    att: dict[str, int] = {}
    keys = (
        "first_pass", "content_retries", "infra_retries", "guardrail_blocks",
        "content_retry", "infra_retry", "guardrail_block",
    )
    for s in tr_stages if isinstance(tr_stages, Sequence) else ():
        if isinstance(s, Mapping) and s.get("stage_id"):
            total = sum(int(s.get(k, 0) or 0) for k in keys)
            if total > 0:
                att[str(s["stage_id"])] = total
    return vel, att


def _with_run(href: str, run_id: str) -> str:
    rid = run_id.strip()
    if not rid or rid == "none":
        return href
    sep = "&" if "?" in href else "?"
    return f"{href}{sep}run_id={quote(rid, safe='')}"


def _stage_row(
    desk: Mapping[str, Any],
    agents_href: str,
    vel: Mapping[str, Any] | None,
    trend_att: int,
) -> Node:
    raw_stage = str(desk.get("stage") or desk.get("stage_id") or "")
    info = resolve_stage_info(raw_stage)
    stage_lbl = f"{info.short_label} · {info.title}" if info else (raw_stage or "Stage")
    task_id = str(desk.get("task_id") or "")
    role = str(desk.get("role") or "agent")
    state = str(desk.get("state") or "queued").lower()
    dot_var = _STATE_CLS.get(state, "m")
    raw_att = int(
        desk.get("attempt_count", desk.get("active_attempt", desk.get("attempts", 0))) or 0
    )
    attempts = max(raw_att, trend_att)
    exec_ms = int(
        (vel.get("agent_exec_ms") if vel else None)
        or desk.get("agent_exec_ms", desk.get("exec_ms", 0))
        or 0
    )
    wait_ms = int(
        (vel.get("human_wait_ms") if vel else None)
        or desk.get("human_wait_ms", desk.get("wait_ms", 0))
        or 0
    )
    verdict = str(desk.get("verdict") or ("pass" if state == "succeeded" else state)).lower()
    v_cls, v_lbl = _VERDICT_PILL.get(verdict, ("badge-neutral", verdict.upper() or "QUEUED"))
    timing = f"{fmt_ms(exec_ms)} / {fmt_ms(wait_ms)}"
    return el(
        "tr", None,
        el("td", None, el("strong", {"class_": "t-sm"}, stage_lbl),
           el("div", {"class_": "muted mono t-xs truncate"}, task_id or "—")),
        el("td", {"class_": "mono t-xs"}, role),
        el("td", None, el("span", {"class_": "sdot"},
           el("span", {"class_": f"sdot-b d-{dot_var}"}), state)),
        el("td", {"class_": "num mono"}, str(attempts)),
        el("td", {"class_": "num mono"}, timing),
        el("td", None, el("span", {"class_": f"pill {v_cls}".strip()}, v_lbl)),
        el("td", {"class_": "num"}, el("a", {"href": agents_href, "class_": "t-xs"}, "Trace →")),
    )


def _assurance_strip(
    projection: Mapping[str, Any], attestations: Sequence[Mapping[str, Any]], run_id: str
) -> Node:
    tier = str(projection.get("isolation_tier") or "tier_0_worktree")
    verified_n = sum(1 for a in attestations if a.get("verified") or a.get("ok"))
    drift_n = int(projection.get("drift_count", 0) or 0)
    outbox_seq = int(projection.get("last_outbox_seq", 0) or 0)
    pills = el(
        "div", {"class_": "pill-row"},
        sandbox_tier_badge(tier),
        badge(f"DSSE {verified_n}/{len(attestations)}", "ok" if verified_n else "neutral"),
        badge(f"Drift {drift_n}", "ok" if drift_n == 0 else "critical"),
        badge(f"Outbox #{outbox_seq}", "info", attrs={"class_": "mono"}),
    )
    links = el(
        "div", {"class_": "rdk-sublinks"},
        el("a", {"href": _with_run("/audit?tab=sec-redteam", run_id),
                 "class_": "rdk-sublink"}, "Red Team"),
        el("a", {"href": _with_run("/audit?tab=sec-guard", run_id),
                 "class_": "rdk-sublink"}, "PR Guard"),
        el("a", {"href": _with_run("/evals", run_id), "class_": "rdk-sublink"}, "Evals"),
        el("a", {"href": _with_run("/spend?tab=ops-notify", run_id),
                 "class_": "rdk-sublink"}, "OTel"),
        el("a", {"href": _with_run("/workspace", run_id), "class_": "rdk-sublink"}, "Diff"),
    )
    return el("div", {"class_": "rdk-subbar", "id": "overview-assurance-strip"}, pills, links)


def render_overview_detail_section(
    projection: Mapping[str, Any],
    attestations: Sequence[Mapping[str, Any]],
    *,
    os_summary: Mapping[str, Any] | None = None,
) -> Node:
    """Render detailed run task ledger + assurance deep-link bar on Overview (`/`)."""
    run_id = str(projection.get("run_id") or "")
    desks_raw = projection.get("desks")
    desks = (
        [d for d in desks_raw if isinstance(d, Mapping)]
        if isinstance(desks_raw, Sequence)
        else []
    )
    sub = f"Per-stage execution trace, timing & verdicts · {run_id or 'workspace'}"
    head = el(
        "div", {"class_": "panel-head"},
        el("div", {"class_": "rdk-ledger-head"},
           el("h2", None, "Stage Execution & Assurance Ledger"),
           el("span", {"class_": "muted t-xs"}, sub)),
        badge(
            f"{len(desks)} task{'s' if len(desks) != 1 else ''}",
            "info",
            attrs={"class_": "mono"},
        ),
    )
    strip = _assurance_strip(projection, attestations, run_id)
    if not desks:
        empty = el(
            "div", {"class_": "rdk-empty-state"},
            el("strong", {"class_": "t-sm"}, "No stage tasks persisted for this run yet"),
            el("span", {"class_": "muted t-xs"},
               "Run `rdk run start --objective \"...\" --express --mode dry-run` "
               "to populate the stage ledger."),
        )
        return el(
            "section", {"id": "overview-detail-panel", "class_": "panel ops-stack"},
            head, strip, empty,
        )
    thead = el(
        "thead", None,
        el("tr", None,
           el("th", None, "Stage & Task"), el("th", None, "Role"), el("th", None, "State"),
           el("th", {"class_": "num"}, "Attempts"), el("th", {"class_": "num"}, "Exec / Wait"),
           el("th", None, "Verdict"), el("th", {"class_": "num"}, "Inspect")),
    )
    agents_href = _with_run("/agents", run_id)
    vel_by_stage, att_by_stage = _stage_metrics_index(os_summary)
    shown = desks[:_MAX_INLINE_ROWS]
    rows = [
        _stage_row(
            d,
            agents_href,
            vel_by_stage.get(str(d.get("stage") or d.get("stage_id") or "")),
            att_by_stage.get(str(d.get("stage") or d.get("stage_id") or ""), 0),
        )
        for d in shown
    ]
    tbody = el("tbody", None, *rows)
    tbl = el("div", {"class_": "table-wrap"},
             el("table", {"id": "overview-stage-ledger"}, thead, tbody))
    more = (
        el("div", {"class_": "muted t-xs"},
           f"Showing {len(shown)} of {len(desks)} stages · ",
           el("a", {"href": agents_href}, f"Inspect all {len(desks)} stages in Agents →"))
        if len(desks) > _MAX_INLINE_ROWS else None
    )
    return el(
        "section", {"id": "overview-detail-panel", "class_": "panel ops-stack"},
        head, strip, tbl, more,
    )


__all__ = ["render_overview_detail_section"]
