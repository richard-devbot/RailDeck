"""Calm HTML5 Speculative Arena Split-Screen UI with Mutation Kill Score bars (Layer 5)."""

from __future__ import annotations

import importlib.util
from collections.abc import Mapping, Sequence
from typing import Any

from raildeck.surfaces.hub.ui._chrome import ChromeConfig, render_chrome_page
from raildeck.surfaces.hub.ui.vdom import Node, el

_ARENA_EXTRA_CSS = "".join(
    (
        ".arena-grid{display:grid;gap:14px;margin-top:12px;",
        "grid-template-columns:repeat(auto-fit,minmax(300px,1fr))}",
        ".contender-card{background:var(--c2);border:1px solid var(--b);border-radius:10px;",
        "padding:14px;display:grid;gap:10px}",
        ".contender-promoted{border-color:var(--ok);box-shadow:0 0 0 1px var(--ok)}",
        ".contender-rejected{border-color:var(--cr)}",
        ".mut-wrap{display:grid;gap:5px}.mut-track{height:10px;border-radius:999px;",
        "background:var(--s);overflow:hidden;border:1px solid var(--b)}",
        ".mut-fill{height:100%;transition:width .25s}.mut-pass{background:var(--ok)}",
        ".mut-fail{background:var(--cr)}",
        ".file-tags{display:flex;flex-wrap:wrap;gap:6px}",
    )
)


def _status_badge(status: str) -> tuple[str, str]:
    if status == "promoted":
        return "pill pill-ok", "PROMOTED WINNER"
    if status == "rejected_mutation":
        return "pill pill-critical", "REJECTED: HOLLOW TESTS"
    if status == "rejected_tests":
        return "pill pill-critical", "REJECTED: TESTS FAILED"
    if status == "rejected_policy":
        return "pill pill-critical", "REJECTED: POLICY"
    if status == "passed_unpromoted":
        return "pill pill-tier", "ELIGIBLE (RUNNER-UP)"
    return "pill pill-warn", status.upper()


def _render_mutation_bar(mutation: Mapping[str, Any]) -> Node:
    killed = int(mutation.get("killed", 0) or 0)
    total = int(mutation.get("total_mutants", 0) or 0)
    ratio = max(0.0, min(1.0, float(mutation.get("score_ratio", 0.0) or 0.0)))
    threshold = max(0.0, min(1.0, float(mutation.get("threshold", 0.8) or 0.8)))
    passed = bool(mutation.get("passed", False))
    pct = round(ratio * 100.0, 1)
    req_pct = round(threshold * 100.0, 1)
    fill_cls = "mut-fill mut-pass" if passed else "mut-fill mut-fail"
    label = f"Mutation Kill Score: {killed}/{total} ({pct:.1f}% vs {req_pct:.0f}% gate)"
    return el(
        "div",
        {"class_": "mut-wrap", "data-mutation-passed": "true" if passed else "false"},
        el("div", {"class_": "panel-head"}, el("span", {"class_": "mono"}, label)),
        el(
            "div",
            {
                "class_": "mut-track",
                "role": "progressbar",
                "aria-valuenow": f"{pct:.1f}",
                "aria-valuemin": "0",
                "aria-valuemax": "100",
                "aria-label": label,
            },
            el("div", {"class_": fill_cls, "style": f"width:{pct:.1f}%"}),
        ),
    )


def _render_contender_card(contender: Mapping[str, Any]) -> Node:
    cid = str(contender.get("contender_id") or "unknown")
    label = str(contender.get("label") or cid)
    model = str(contender.get("model") or "default")
    status = str(contender.get("status") or "failed")
    verdict = str(contender.get("test_verdict") or "unavailable").upper()
    diff_loc = int(contender.get("diff_loc", 0) or 0)
    diff_sha = str(contender.get("diff_sha256") or "")[:16]
    reason = str(contender.get("rejection_reason") or "")
    mut = contender.get("mutation")
    mut_map: Mapping[str, Any] = mut if isinstance(mut, Mapping) else {}
    changed = contender.get("changed_files")
    files = [str(f) for f in changed] if isinstance(changed, Sequence) else []

    badge_cls, badge_txt = _status_badge(status)
    verdict_cls = "pill pill-ok" if verdict == "PASS" else "pill pill-critical"
    card_cls = (
        "contender-card contender-promoted"
        if status == "promoted"
        else "contender-card contender-rejected"
        if status.startswith("rejected")
        else "contender-card"
    )
    reason_node = el("p", {"class_": "muted"}, reason) if reason else None
    file_pills = [el("span", {"class_": "pill mono"}, f) for f in files[:8]]
    return el(
        "article",
        {"class_": card_cls, "data-contender-id": cid, "data-status": status},
        el(
            "div",
            {"class_": "panel-head"},
            el("strong", None, label),
            el("span", {"class_": badge_cls}, badge_txt),
        ),
        el(
            "div",
            {"class_": "pill-row"},
            el("span", {"class_": "pill mono"}, cid),
            el("span", {"class_": "pill pill-tier"}, f"model: {model}"),
            el("span", {"class_": verdict_cls}, f"tests: {verdict}"),
            el("span", {"class_": "pill mono"}, f"diff: {diff_loc} LOC"),
        ),
        _render_mutation_bar(mut_map),
        reason_node,
        el(
            "dl",
            {"class_": "receipt-meta"},
            el("dt", None, "Diff SHA-256"),
            el("dd", {"class_": "mono"}, diff_sha or "none"),
            el("dt", None, "Summary"),
            el("dd", None, str(contender.get("summary") or "")),
        ),
        el("div", {"class_": "file-tags"}, *file_pills) if file_pills else None,
    )


def _render_race_section(race: Mapping[str, Any]) -> Node:
    arena_id = str(race.get("arena_id") or "unknown-arena")
    run_id = str(race.get("run_id") or "unknown-run")
    winner_id = str(race.get("winner_id") or "")
    verified = bool(race.get("attestation_verified", False))
    digest = str(race.get("attestation_digest") or "")
    raw_contenders = race.get("contenders")
    contenders = (
        [c for c in raw_contenders if isinstance(c, Mapping)]
        if isinstance(raw_contenders, Sequence)
        else []
    )
    winner_pill = (
        el("span", {"class_": "pill pill-ok"}, f"Winner: {winner_id}")
        if winner_id
        else el("span", {"class_": "pill pill-critical"}, "No Winner (All Rejected)")
    )
    receipt_node: Node | None = None
    if digest:
        badge = "Verified DSSE Receipt" if verified else "Unverified Receipt"
        receipt_node = el(
            "a",
            {"href": "/api/attestations", "class_": "btn btn-ok"},
            f"{badge} ({digest[:12]})",
        )
    cards = [_render_contender_card(c) for c in contenders]
    return el(
        "section",
        {"class_": "panel", "data-arena-id": arena_id, "aria-label": f"Arena {arena_id}"},
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", {"class_": "mono"}, arena_id),
            el(
                "div",
                {"class_": "pill-row"},
                el("span", {"class_": "pill mono"}, f"run: {run_id}"),
                winner_pill,
                receipt_node,
            ),
        ),
        el("div", {"class_": "arena-grid"}, *cards),
    )


def render_arena_html(
    races: Sequence[Mapping[str, Any]],
    *,
    csrf_hint: str = "",
) -> str:
    """Render the XSS-escaped HTML5 Speculative Arena Split-Screen view."""
    sections = [_render_race_section(r) for r in races]
    body_nodes: list[Node] = (
        sections
        if sections
        else [
            el(
                "section",
                {"class_": "panel"},
                el("h2", None, "Speculative Parallel Arenas"),
                el("p", {"class_": "muted"}, "No arena races recorded yet. Run `rdk race demo`."),
            )
        ]
    )
    toolbar = el(
        "div",
        {"class_": "panel panel-head"},
        el(
            "div",
            {"class_": "pill-row"},
            el("strong", None, "Speculative Arena Split-Screen"),
            el("span", {"class_": "pill pill-tier"}, f"{len(races)} races"),
        ),
        el("a", {"href": "/api/arena", "class_": "btn btn-ghost"}, "Arena JSON"),
    )
    wrapper = el(
        "div",
        {"id": "raildeck-arena", "class_": "ops-stack", "data-csrf-hint": csrf_hint},
        toolbar,
        *body_nodes,
    )
    cfg = ChromeConfig(
        active_path="/arena",
        title="Speculative Arena",
        has_studio3d=importlib.util.find_spec("raildeck_studio3d") is not None,
        csrf_hint=csrf_hint,
        extra_css=_ARENA_EXTRA_CSS,
    )
    return render_chrome_page(cfg, wrapper)


__all__ = ["render_arena_html"]
