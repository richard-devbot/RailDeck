"""Unified Raildeck OS Topbar Pills & Slide-Over Control/Action Center Drawer (Layer 5)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from raildeck.surfaces.hub.ui._icons import render_icon
from raildeck.surfaces.hub.ui.radar import SEVERITY_STYLES, normalize_severity
from raildeck.surfaces.hub.ui.receipts import render_receipts_inspector
from raildeck.surfaces.hub.ui.studio2d import render_gate_lock_glyph
from raildeck.surfaces.hub.ui.vdom import Node, el, render

_CHANNELS: tuple[str, ...] = ("Slack", "Teams", "Discord", "Telegram", "WhatsApp", "Email")


def _as_map(val: Any) -> Mapping[str, Any]:
    return val if isinstance(val, Mapping) else {}


def _as_list(val: Any) -> list[Mapping[str, Any]]:
    if not isinstance(val, Sequence) or isinstance(val, (str, bytes)):
        return []
    return [item for item in val if isinstance(item, Mapping)]


def _text_field(input_id: str, name: str, label: str, attrs: Mapping[str, Any]) -> list[Node]:
    return [
        el("label", {"for": input_id}, label),
        el("input", {"id": input_id, "name": name, "type": "text", **attrs}),
    ]


def render_os_topbar_pills(os_summary: Mapping[str, Any]) -> str:
    """Render shared OS topbar pills for Guardrails Shield and Action Center Drawer."""
    guardrails, needs = _as_map(os_summary.get("guardrails")), _as_map(os_summary.get("needs_decision"))  # noqa: E501
    armed = int(guardrails.get("armed_count", 0) or 0)
    drift = int(guardrails.get("drift_findings_count", 0) or 0)
    breaker = bool(guardrails.get("breaker_tripped", False))
    sod_clean = bool(guardrails.get("sod_clean", True))
    pending_total = int(needs.get("total_count", 0) or 0)
    g_tone = "critical" if (breaker or not sod_clean) else (
        "warn" if drift > 0 else ("ok" if armed > 0 else "neutral")
    )
    g_cls = "pill pill-critical" if g_tone == "critical" else (
        "pill pill-warn" if g_tone == "warn" else (
            "pill pill-ok" if g_tone == "ok" else "pill badge-neutral"
        )
    )
    g_lbl = f"Guardrails: {armed} Armed" + (f" · {drift} Drift" if drift > 0 else "")
    a_tone = "warn" if pending_total > 0 else "neutral"
    a_cls = "pill pill-warn" if pending_total > 0 else "pill badge-neutral"
    g_btn = el("button", {
        "type": "button", "id": "os-guardrails-pill", "class_": g_cls,
        "data-status-tone": g_tone, "data-open-os-drawer": "guardrails",
        "aria-controls": "rdk-os-drawer", "aria-expanded": "false",
    }, render_icon("shield"), g_lbl)
    a_btn = el("button", {
        "type": "button", "id": "os-actions-pill", "class_": a_cls,
        "data-status-tone": a_tone, "data-open-os-drawer": "decisions",
        "aria-controls": "rdk-os-drawer", "aria-expanded": "false",
    }, render_icon("bell"), f"Action Center ({pending_total})")
    return render(el("div", {"class_": "rdk-os-pills pill-row"}, g_btn, a_btn))


def _render_pending_gates(
    pending: list[Mapping[str, Any]], approvals: Sequence[Mapping[str, Any]]
) -> Node:
    items: list[Node] = []
    for gate in pending:
        gid, digest = str(gate.get("gate_id") or "G2"), str(gate.get("artifact_digest") or "")
        reason = str(gate.get("reason") or gate.get("title") or "Pending human sign-off")
        sel = el("button", {"type": "button", "class_": "btn btn-sm",
                            "data-select-gate": gid, "data-select-digest": digest}, "Select")
        items.append(el(
            "li", {"class_": "gate-item", "data-gate-id": gid},
            render_gate_lock_glyph("pending", gid), el("strong", {"class_": "mono"}, gid),
            el("span", {"class_": "muted truncate"}, reason), sel,
        ))
    for app in approvals[:4]:
        gid, dec = str(app.get("gate_id") or ""), str(app.get("decision") or "approved").lower()
        lock = "unlocked" if dec == "approved" else ("rejected" if dec == "rejected" else "pending")
        cls = "pill pill-ok" if dec == "approved" else "pill pill-critical"
        items.append(el(
            "li", {"class_": "gate-item", "data-gate-id": gid, "data-decision": dec},
            render_gate_lock_glyph(lock, gid), el("strong", {"class_": "mono"}, gid),
            el("span", {"class_": cls}, dec),
            el("span", {"class_": "mono muted"}, str(app.get("principal_id") or "")),
        ))
    if not items:
        items.append(el("li", {"class_": "muted t-xs"}, "No pending human gates."))
    return el("ul", {"id": "os-pending-gates-list", "class_": "gate-list"}, *items)


def _render_approve_form(pending: list[Mapping[str, Any]]) -> Node:
    first_gid = str(pending[0].get("gate_id") or "G2") if pending else "G2"
    first_dig = str(pending[0].get("artifact_digest") or "") if pending else ""
    ok_b = el("button", {"type": "submit", "name": "decision", "value": "approved",
                         "class_": "btn btn-ok"}, "Approve")
    no_b = el("button", {"type": "submit", "name": "decision", "value": "rejected",
                         "class_": "btn btn-danger"}, "Reject")
    pw_a = {"id": "approve-secret", "name": "secret", "type": "password",
            "autocomplete": "off", "required": True}
    return el(
        "form", {"id": "steer-approve-form", "action": "/api/approvals/decide", "method": "post"},
        el("h4", None, "Gate Decision"),
        *_text_field("approve-gate-id", "gate_id", "Gate ID", {"value": first_gid, "required": True}),  # noqa: E501
        *_text_field("approve-role", "role", "Role", {"value": "reviewer", "required": True}),
        *_text_field("approve-digest", "artifact_digest", "Artifact Digest",
                     {"value": first_dig, "placeholder": "sha256", "required": True}),
        el("label", {"for": "approve-secret"}, "Passphrase"), el("input", pw_a),
        *_text_field("approve-reason", "reason", "Note", {"placeholder": "Reason"}),
        el("div", {"class_": "action-row"}, ok_b, no_b),
    )


def _render_dor_section(blocking_dor: list[Mapping[str, Any]]) -> Node:
    items = [
        el("li", {"class_": "gate-item", "data-question-id": str(q.get("question_id") or "")},
           el("strong", {"class_": "mono t-xs"}, str(q.get("question_id") or "")),
           el("span", {"class_": "t-xs"}, str(q.get("question") or "")),
           el("button", {"type": "button", "class_": "btn btn-sm",
                         "data-select-dor": str(q.get("question_id") or "")}, "Answer"))
        for q in blocking_dor
    ] or [el("li", {"class_": "muted t-xs"}, "No blocking DoR questions.")]
    first_qid = str(blocking_dor[0].get("question_id") or "") if blocking_dor else ""
    form = el(
        "form", {"id": "dor-answer-form", "action": "/api/decisions/answer", "method": "post"},
        *_text_field("dor-question-id", "question_id", "Question ID",
                     {"value": first_qid, "required": True}),
        *_text_field("dor-answer", "answer", "Answer", {"placeholder": "Decision", "required": True}),  # noqa: E501
        el("button", {"type": "submit", "class_": "btn btn-ok"}, "Submit Answer"),
    )
    cnt = el("span", {"id": "dor-count", "class_": "pill pill-warn t-xs"}, f"{len(blocking_dor)} open")  # noqa: E501
    head = el("div", {"class_": "panel-head"}, el("h4", None, "Blocking DoR Questions"), cnt)
    return el("section", {"id": "dor-drawer", "class_": "panel", "data-endpoint": "/api/decisions"},
              head, el("ul", {"id": "dor-list", "class_": "gate-list"}, *items), form)


def _render_escalations_and_skills(
    escalations: list[Mapping[str, Any]], skills: list[Mapping[str, Any]]
) -> list[Node]:
    esc_items = [
        el("li", {"class_": "gate-item", "data-message-id": str(m.get("message_id") or "")},
           el("strong", {"class_": "mono t-xs"}, str(m.get("sender") or "agent")),
           el("span", {"class_": "t-xs"}, str(m.get("body") or "")),
           el("button", {"type": "button", "class_": "btn btn-sm",
                         "data-ack-message": str(m.get("message_id") or "")}, "Acknowledge"))
        for m in escalations
    ] or [el("li", {"class_": "muted t-xs"}, "No unread escalations.")]
    skill_items: list[Node] = []
    for sk in skills:
        sid, sha = str(sk.get("skill_id") or ""), str(sk.get("sha256") or "")
        ok_int = bool(sk.get("file_integrity", True))
        int_cls = "pill pill-ok t-xs" if ok_int else "pill pill-critical t-xs"
        acts = el(
            "div", {"class_": "action-row"},
            el("button", {"type": "button", "class_": "btn btn-ok btn-sm",
                          "data-skill-approve": sid, "data-skill-sha": sha}, "Approve"),
            el("button", {"type": "button", "class_": "btn btn-danger btn-sm",
                          "data-skill-reject": sid}, "Reject"),
        )
        skill_items.append(el(
            "li", {"class_": "gate-item", "data-skill-id": sid},
            el("strong", {"class_": "mono t-xs"}, sid),
            el("span", {"class_": int_cls}, "SHA OK" if ok_int else "TAMPERED"),
            el("span", {"class_": "muted t-xs"}, str(sk.get("tier1_summary") or "")[:90]), acts,
        ))
    if not skill_items:
        skill_items.append(el("li", {"class_": "muted t-xs"}, "No proposed workspace skills."))
    return [
        el("div", {"class_": "panel"}, el("h4", None, f"Agent Escalations ({len(escalations)})"),
           el("ul", {"id": "os-escalations-list", "class_": "gate-list"}, *esc_items)),
        el("div", {"class_": "panel"}, el("h4", None, f"Proposed Workspace Skills ({len(skills)})"),
           el("ul", {"id": "os-proposed-skills-list", "class_": "gate-list"}, *skill_items)),
    ]


def _render_sandbox_guardrail_row(sandbox: Mapping[str, Any]) -> Node:
    tier = str(
        sandbox.get("weakest_effective_tier")
        or sandbox.get("run_isolation_tier")
        or "unconfigured"
    )
    unavail = int(sandbox.get("unavailable_count", 0) or 0)
    downgraded = int(sandbox.get("downgraded_count", 0) or 0)
    if unavail > 0:
        cls, lbl = "badge badge-warn t-xs", f"{tier} · {unavail} unavailable"
    elif downgraded > 0:
        cls, lbl = "badge badge-warn t-xs", f"{tier} · {downgraded} downgraded"
    elif sandbox:
        cls, lbl = "badge badge-ok t-xs", tier
    else:
        cls, lbl = "badge badge-neutral t-xs", "Fail-Closed Ready"
    return el(
        "section",
        {"id": "os-sandbox-posture-row", "class_": "gate-item", "data-endpoint": "/api/sandbox"},
        el("span", None, "Fail-Closed Sandbox"),
        el("span", {"id": "os-sandbox-badge", "class_": cls}, lbl),
    )


def _render_guardrails_section(
    guardrails: Mapping[str, Any], sandbox: Mapping[str, Any] = ()  # type: ignore[assignment]
) -> Node:
    cedar = int(guardrails.get("cedar_rules_count", 0) or 0)
    breaker = bool(guardrails.get("breaker_tripped", False))
    util = guardrails.get("token_utilization_pct")
    util_txt = f" · {util}% tokens" if util is not None else ""
    sod_clean = bool(guardrails.get("sod_clean", True))
    drift_n = int(guardrails.get("drift_findings_count", 0) or 0)
    blast = normalize_severity(guardrails.get("blast_radius"))
    _, blast_lbl, _ = SEVERITY_STYLES[blast]
    packs = _as_list(guardrails.get("governance_packs"))
    sb_map = _as_map(sandbox) or _as_map(guardrails.get("sandbox"))
    b_cls = "pill pill-critical t-xs" if breaker else "pill pill-ok t-xs"
    d_cls = "pill pill-critical t-xs" if drift_n > 0 else "pill pill-ok t-xs"
    rows = [
        el("div", {"class_": "gate-item"}, el("span", None, "Cedar Compiled Rules"),
           el("span", {"class_": "pill pill-tier mono t-xs"}, f"{cedar} enforced")),
        el("div", {"class_": "gate-item"}, el("span", None, "Circuit Breaker & Spend"),
           el("span", {"class_": b_cls}, ("TRIPPED" if breaker else "ARMED") + util_txt)),
        el("div", {"class_": "gate-item"}, el("span", None, "Separation of Duties (G2 != G3)"),
           el("span", {"class_": "pill pill-ok t-xs" if sod_clean else "pill pill-critical t-xs"},
              "Clean" if sod_clean else "Conflict")),
        _render_sandbox_guardrail_row(sb_map),
        el("section", {"id": "drift-panel", "class_": "gate-item", "data-endpoint": "/api/drift"},
           el("span", None, "Traceability Drift"),
           el("span", {"id": "drift-badge", "class_": d_cls},
              f"{drift_n} drift" if drift_n > 0 else "Clean")),
        el("section", {"id": "os-blast-radius-row", "class_": "gate-item", "data-severity": blast,
                       "aria-label": "Blast-Radius Posture"},
           el("span", None, "Blast-Radius Ceiling"),
           el("span", {"class_": f"pill sev-{blast} t-xs"}, blast_lbl)),
    ]
    pack_chips = [
        el(
            "span",
            {
                "class_": "pill pill-ok t-xs" if bool(p.get("enforced")) else "pill t-xs muted",
                "data-pack-id": str(p.get("pack_id") or ""),
                "data-pack-status": "enforced" if bool(p.get("enforced")) else "available",
            },
            str(p.get("title") or p.get("pack_id") or "")
            + ("" if bool(p.get("enforced")) else " (available)"),
        )
        for p in packs
    ]
    return el(
        "section", {"class_": "panel", "data-os-section": "guardrails"},
        el("h3", None, "Active Guardrails Shield"), el("div", {"class_": "ops-stack"}, *rows),
        el("div", {"class_": "pill-row"}, *pack_chips) if pack_chips else None,
    )


def _render_alerts_section(
    alerts: list[Mapping[str, Any]],
    notif_status: Mapping[str, Any],
    attestations: Sequence[Mapping[str, Any]],
) -> Node:
    alert_items = [
        el("li", {"class_": "gate-item", "data-alert-seq": str(a.get("seq") or 0),
                  "data-severity": str(a.get("severity") or "medium")},
           el("span", {"class_": "mono t-xs muted"}, f"#{a.get('seq', 0)}"),
           el("strong", {"class_": "t-xs"}, str(a.get("event_type") or "alert")),
           el("span", {"class_": "t-xs muted truncate"}, str(a.get("summary") or "")))
        for a in alerts[:12]
    ] or [el("li", {"class_": "muted t-xs"}, "All quiet — zero high-signal alerts.")]
    cfg_raw = notif_status.get("channels") or notif_status.get("configured_channels") or ()
    cfg_str = " ".join(str(c).lower() for c in cfg_raw) if isinstance(cfg_raw, Sequence) else ""
    ch_dots = [
        el("span", {"class_": "sdot t-xs", "data-channel": ch.lower(),
                    "data-configured": "true" if ch.lower() in cfg_str else "false"},
           el("span", {"class_": "sdot-b",
                       "style": "background:var(--ok)" if ch.lower() in cfg_str else "background:var(--b)"}),  # noqa: E501
           ch)
        for ch in _CHANNELS
    ]
    test_btn = el("button", {
        "type": "button", "id": "os-test-notifications-btn", "class_": "btn btn-sm",
        "data-test-notifications": "true", "data-endpoint": "/api/notifications/test",
    }, "Test Channels")
    return el(
        "section", {"class_": "panel", "data-os-section": "alerts"},
        el("div", {"class_": "panel-head"}, el("h3", None, "Live Alerts & Channels"), test_btn),
        el("div", {"class_": "pill-row"}, *ch_dots),
        el("ul", {"id": "os-alerts-list", "class_": "gate-list"}, *alert_items),
        render_receipts_inspector(attestations),
    )


def render_os_drawer(
    os_summary: Mapping[str, Any],
    *,
    approvals: list[dict[str, Any]] | None = None,
    attestations: list[dict[str, Any]] | None = None,
    csrf_hint: str = "",
) -> str:
    """Render the slide-over `#rdk-os-drawer` (420px frosted right drawer, hidden by default)."""
    needs, guardrails = _as_map(os_summary.get("needs_decision")), _as_map(os_summary.get("guardrails"))  # noqa: E501
    alerts, notif = _as_list(os_summary.get("alerts")), _as_map(os_summary.get("notifications_status"))  # noqa: E501
    app_sess, run_id = _as_map(os_summary.get("approver_session")), str(os_summary.get("run_id") or "")  # noqa: E501
    pending, blocking_dor = _as_list(needs.get("pending_gates")), _as_list(needs.get("blocking_dor"))  # noqa: E501
    escalations, skills = _as_list(needs.get("escalations")), _as_list(needs.get("proposed_skills"))
    sess_lbl = f"Unlocked: {app_sess['display_name']}" if app_sess.get("display_name") else "Read-Only"  # noqa: E501
    sess_cls = "pill pill-ok t-xs" if app_sess.get("principal_id") else "pill t-xs"
    drawer_head = el(
        "div", {"class_": "panel-head rdk-os-drawer-head"},
        el("h2", {"class_": "t-md"}, "OS Control & Action Center"),
        el("span", {"id": "os-approver-badge", "class_": sess_cls}, sess_lbl),
        el("button", {"type": "button", "id": "rdk-os-drawer-close", "class_": "btn btn-ghost",
                      "data-close-os-drawer": "true", "aria-label": "Close OS Drawer"}, "×"),
    )
    decisions_sec = el(
        "section", {"class_": "panel", "data-os-section": "decisions"},
        el("h3", None, "Needs Your Decision"),
        _render_pending_gates(pending, approvals or ()), _render_approve_form(pending),
        _render_dor_section(blocking_dor), *_render_escalations_and_skills(escalations, skills),
    )
    drawer = el(
        "aside",
        {
            "id": "rdk-os-drawer", "class_": "rdk-os-drawer", "role": "dialog",
            "aria-modal": "false", "aria-label": "Raildeck OS Control and Action Center",
            "data-run-id": run_id, "data-csrf-hint": csrf_hint, "hidden": True,
        },
        drawer_head, decisions_sec,
        _render_guardrails_section(guardrails, _as_map(os_summary.get("sandbox"))),
        _render_alerts_section(alerts, notif, attestations or ()),
    )
    return render(drawer)


__all__ = ["render_os_drawer", "render_os_topbar_pills"]
