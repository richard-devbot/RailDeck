"""Dedicated Evidence & Audit (/audit, /security) view: Sealed Vault, DSSE, Drift & Guardrails."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from raildeck.surfaces.hub.ui._chrome import chrome_config_from_projection, render_chrome_page
from raildeck.surfaces.hub.ui.radar import render_blast_radius_radar
from raildeck.surfaces.hub.ui.receipts import render_receipts_inspector
from raildeck.surfaces.hub.ui.vdom import Node, el

_SEC_CSS = "".join(
    (
        ".sec-grid{display:grid;gap:12px;grid-template-columns:1.2fr 1fr;align-items:start}",
        "@media(max-width:1020px){.sec-grid{grid-template-columns:1fr}}",
        ".ev-preview-pre{margin:0;padding:10px;border-radius:8px;background:var(--c2);",
        "border:1px solid var(--b);max-height:280px;overflow:auto;white-space:pre-wrap}",
        ".posture-grid{display:grid;gap:8px;grid-template-columns:repeat(auto-fit,minmax(200px,1fr))}",
        ".posture-card{padding:9px;border:1px solid var(--b);border-radius:8px;",
        "background:var(--c2);display:grid;gap:4px}",
    )
)

DEFAULT_GOVERNANCE_PACKS: tuple[tuple[str, str, str], ...] = (
    ("dor-basic", "Definition of Ready (Basic)", "Enforces clear requirements before build."),
    ("dor-enterprise", "Definition of Ready (Enterprise)", "Blocking DoR + SoD sign-off gates."),
    ("cross-harness-review", "Cross-Harness Review", "Independent validator/model review."),
    ("attestations", "Ed25519 DSSE Attestations", "Signed in-toto flight recorder receipts."),
    ("drift-detection", "Traceability Drift Scanner", "Detects unlinked requirements/evidence."),
    ("untrusted-pr-gate", "Untrusted PR Gate", "Fail-closed sandbox for external PRs."),
    ("compliance-iso-42001", "ISO/IEC 42001 AI Mgmt", "AI governance & accountability controls."),
    ("compliance-nist-ai-rmf", "NIST AI RMF", "Map, Measure, Manage, Govern risk controls."),
)

EXCLUDED_ARR_SKILLS: tuple[tuple[str, str], ...] = (
    ("docx", "Anthropic ARR license excluded — SPDX clean audit"),
    ("pdf", "Anthropic ARR license excluded — SPDX clean audit"),
    ("pptx", "Anthropic ARR license excluded — SPDX clean audit"),
    ("xlsx", "Anthropic ARR license excluded — SPDX clean audit"),
)


def _as_list(val: Any) -> list[Mapping[str, Any]]:
    if not isinstance(val, Sequence) or isinstance(val, (str, bytes)):
        return []
    return [item for item in val if isinstance(item, Mapping)]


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
    return el(
        "div",
        {"class_": "rdk-kpi-card"},
        el("span", {"class_": "muted t-xs"}, label),
        el("strong", {"id": val_id, "class_": "t-lg mono"}, value),
        el("span", {"class_": "muted t-xs"}, sub),
    )


def _render_kpi_strip(projection: Mapping[str, Any], data: Mapping[str, Any]) -> Node:
    atts = _as_list(data.get("attestations"))
    verified = sum(1 for a in atts if a.get("verified") or a.get("ok"))
    drift_cnt = int(projection.get("drift_count", 0) or 0)
    ev_cnt = len(_as_list(data.get("evidence")))
    return el(
        "section",
        {"class_": "rdk-kpi-grid", "aria-label": "Evidence and Audit Summary"},
        _kpi_card("Sealed 0400 Evidence", "sec-kpi-evidence", str(ev_cnt),
                  "SHA-256 immutable vault"),
        _kpi_card("DSSE Ed25519 Seals", "sec-kpi-attest", f"{verified}/{len(atts)}",
                  "Gold Seal verified"),
        _kpi_card("Traceability Drift", "sec-kpi-drift", str(drift_cnt),
                  "Clean" if drift_cnt == 0 else "Findings active"),
        _kpi_card("OKF Advisory Memory", "sec-kpi-okf", "0", "Advisory-only recall"),
        _kpi_card("Cedar Guardrails", "sec-kpi-cryst", "0", "Compiled forbid rules"),
    )


def _render_evidence_vault_card() -> Node:
    return el(
        "section",
        {"id": "evidence-vault-panel", "class_": "panel", "aria-label": "Sealed Evidence Vault"},
        el("div", {"class_": "panel-head"},
           el("h2", None, "Sealed 0400 SHA-256 Evidence Vault"),
           el("span", {"id": "sec-status", "class_": "pill pill-ok"}, "0400 Immutable")),
        el("table", {"aria-label": "Evidence Index"},
           el("thead", None, el("tr", None, el("th", None, "SHA-256"), el("th", None, "Kind"),
                                el("th", None, "Bytes"), el("th", None, "Inspect"))),
           el("tbody", {"id": "sec-evidence-rows"},
              el("tr", None, el("td", {"colspan": "4", "class_": "muted"},
                                "Hydrating /api/evidence...")))),
        el("div", {"id": "sec-evidence-preview", "class_": "ops-stack"},
           el("div", {"class_": "panel-head"},
              el("h3", {"id": "sec-ev-title"}, "Evidence Preview (Secret-Redacted)"),
              el("span", {"id": "sec-ev-meta", "class_": "pill pill-tier t-xs"}, "Max 64 KiB")),
           el("pre", {"id": "sec-ev-pre", "class_": "ev-preview-pre mono"},
              "Select an evidence blob to inspect its SecretRedactor-scrubbed preview.")),
    )


def _render_drift_card() -> Node:
    return el(
        "section",
        {"id": "sec-drift-panel", "class_": "panel", "aria-label": "Traceability Drift"},
        el("div", {"class_": "panel-head"},
           el("h2", None, "Live Traceability Drift (/api/drift)"),
           el("div", {"class_": "pill-row"},
              el("span", {"id": "sec-drift-badge", "class_": "pill pill-ok"}, "Clean"),
              el("button", {"type": "button", "id": "sec-drift-rescan",
                            "class_": "btn btn-ghost"}, "Rescan"))),
        el("table", {"aria-label": "Drift Findings"},
           el("thead", None, el("tr", None, el("th", None, "Code"), el("th", None, "Severity"),
                                el("th", None, "Detail"))),
           el("tbody", {"id": "sec-drift-rows"},
              el("tr", None, el("td", {"colspan": "3", "class_": "muted"},
                                "No traceability drift findings.")))),
    )


def _render_evidence_tab(attestations: list[Mapping[str, Any]]) -> Node:
    okf_card = el(
        "section",
        {"id": "sec-okf-panel", "class_": "panel", "aria-label": "OKF FTS5 Advisory Memory"},
        el("div", {"class_": "panel-head"},
           el("h2", None, "OKF FTS5 Advisory Memory"),
           el("span", {"class_": "pill pill-purple"}, "Advisory Only · Non-Authoritative")),
        el("form", {"id": "sec-okf-form"},
           el("label", {"for": "sec-okf-q"}, "Recall Query"),
           el("div", {"class_": "pill-row"},
              el("input", {"id": "sec-okf-q", "name": "q",
                           "placeholder": "Search prior evidence or rules..."}),
              el("button", {"type": "submit", "class_": "btn"}, "Search OKF"))),
        el("ul", {"id": "sec-okf-hits"},
           el("li", {"class_": "muted"}, "Run a query to recall advisory OKF entries.")),
    )
    dsse = el(
        "div",
        {"id": "sec-attestations-wrap", "class_": "ops-stack"},
        el("div", {"class_": "pill-row"},
           el("span", {"class_": "pill pill-ok"}, "Ed25519 DSSE Gold Seal"),
           el("span", {"class_": "muted t-xs"}, "Cryptographic in-toto Flight Recorder bundles")),
        render_receipts_inspector(attestations),
    )
    left = el("div", {"class_": "ops-stack"}, _render_evidence_vault_card(), _render_drift_card())
    right = el("div", {"class_": "ops-stack"}, dsse, okf_card)
    return el("div", {"class_": "sec-grid"}, left, right)


def _posture_card(key: str, title: str, badge: str, detail: str) -> Node:
    return el(
        "div",
        {"class_": "posture-card", "data-posture-card": key},
        el("div", {"class_": "panel-head"}, el("strong", None, title),
           el("span", {"class_": "pill t-xs", "data-posture-badge": key}, badge)),
        el("span", {"class_": "muted t-xs", "data-posture-detail": key}, detail),
    )


def _render_broker_tab(projection: Mapping[str, Any]) -> Node:
    posture = el(
        "section",
        {"class_": "panel", "aria-label": "Policy Broker Posture"},
        el("div", {"class_": "panel-head"}, el("h2", None, "Policy Broker & Guardrails Posture"),
           el("span", {"id": "sec-broker-badge", "class_": "pill"}, "Checking...")),
        el(
            "div",
            {"id": "sec-posture-grid", "class_": "posture-grid"},
            _posture_card("default_deny", "R8 Default-Deny Broker", "Checking...",
                          "Every tool action requires explicit policy allow."),
            _posture_card("egress", "R6 Egress Allowlist", "Checking...",
                          "Blocks unlisted external hosts & metadata IPs."),
            _posture_card("host_protected", "HOST_PROTECTED Paths", "Checking...",
                          "Protects .raildeck, .git, keys & host secrets."),
            _posture_card("secret_redactor", "Secret Redactor", "Checking...",
                          "Scrubs credentials before UI or evidence preview."),
            _posture_card("redteam", "Red-Team Audit", "Not configured",
                          "Persisted adversarial audit records."),
        ),
    )
    cryst_form = el(
        "form",
        {"id": "sec-cryst-form", "action": "/api/crystallizer/compile", "method": "post"},
        el("div", {"class_": "panel-head"}, el("h3", None, "Compile Cedar Guardrail"),
           el("span", {"class_": "pill pill-tier t-xs"}, "POST /api/crystallizer/compile")),
        el("label", {"for": "cryst-title"}, "Guardrail Title"),
        el("input", {"id": "cryst-title", "name": "title",
                     "placeholder": "Forbid unsafe shell command", "required": True}),
        el("label", {"for": "cryst-tool"}, "Tool Name"),
        el("input", {"id": "cryst-tool", "name": "tool_name", "value": "shell.exec",
                     "required": True}),
        el("label", {"for": "cryst-reason"}, "Rejection Reason"),
        el("input", {"id": "cryst-reason", "name": "reason",
                     "placeholder": "Human rejection rationale", "required": True}),
        el("button", {"type": "submit", "class_": "btn btn-ok"}, "Crystallize Cedar Forbid"),
        el("p", {"id": "sec-cryst-msg", "class_": "muted t-xs", "aria-live": "polite"}),
    )
    cryst_panel = el(
        "section",
        {"id": "sec-crystallizer-panel", "class_": "panel",
         "aria-label": "Cedar Policy Crystallizer"},
        el("div", {"class_": "panel-head"}, el("h2", None, "Cedar Policy Crystallizer Candidates"),
           el("span", {"id": "sec-cryst-count", "class_": "pill pill-tier"}, "0 rules")),
        el("ul", {"id": "sec-cryst-list"},
           el("li", {"class_": "muted"}, "Loading /api/crystallizer/rules...")),
        cryst_form,
    )
    return el(
        "div",
        {"class_": "sec-grid"},
        el("div", {"class_": "ops-stack"}, posture, cryst_panel),
        render_blast_radius_radar(projection),
    )


def _render_compliance_tab() -> Node:
    pack_rows = [
        el(
            "tr",
            {"data-pack-id": pid},
            el("td", {"class_": "mono"}, pid),
            el("td", None, name),
            el("td", {"class_": "muted"}, desc),
            el("td", None, el("span", {"class_": "pill", "data-pack-status": pid}, "Available")),
        )
        for pid, name, desc in DEFAULT_GOVERNANCE_PACKS
    ]
    gov_packs = el(
        "section",
        {"class_": "panel", "aria-label": "Declarative Governance Packs"},
        el("div", {"class_": "panel-head"},
           el("h2", None, "Declarative Governance Packs"),
           el("span", {"id": "sec-gov-pack-count", "class_": "pill"}, "8 available")),
        el(
            "table",
            None,
            el("thead", None, el("tr", None, el("th", None, "Pack ID"), el("th", None, "Title"),
                                 el("th", None, "Controls"), el("th", None, "Status"))),
            el("tbody", {"id": "sec-gov-packs-rows"}, *pack_rows),
        ),
    )
    excl_rows = [
        el(
            "tr",
            {"data-excluded-skill": sid},
            el("td", {"class_": "mono"}, sid),
            el("td", None, el("span", {"class_": "pill pill-critical"}, "Excluded (ARR)")),
            el("td", {"class_": "muted"}, reason),
        )
        for sid, reason in EXCLUDED_ARR_SKILLS
    ]
    skill_catalog = el(
        "section",
        {"id": "sec-skill-packs-panel", "class_": "panel", "aria-label": "raildeck-packs Catalog"},
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "Optional Skill Packs Catalog"),
            el("span", {"id": "sec-skill-pack-badge", "class_": "pill"}, "Checking..."),
        ),
        el("p", {"id": "sec-skill-pack-summary", "class_": "muted t-sm"},
           "Checking whether optional extra raildeck[packs] is installed..."),
        el("h3", None, "Explicit Anthropic ARR Exclusion Audit (4 Excluded)"),
        el(
            "table",
            None,
            el("thead", None, el("tr", None, el("th", None, "Skill ID"), el("th", None, "Audit"),
                                 el("th", None, "Reason"))),
            el("tbody", {"id": "sec-excluded-skills-rows"}, *excl_rows),
        ),
    )
    return el("div", {"class_": "sec-grid"}, gov_packs, skill_catalog)


def render_security_html(
    projection: Mapping[str, Any],
    *,
    runs: Sequence[Mapping[str, Any]] = (),
    data: Mapping[str, Any] | None = None,
    csrf_hint: str = "",
) -> str:
    """Render the Evidence & Audit (/audit, /security) view with 3 accessible tabs."""
    opts = data if isinstance(data, Mapping) else {}
    attestations = _as_list(opts.get("attestations"))
    config = chrome_config_from_projection(
        "/audit",
        "Evidence & Audit",
        projection,
        extra={
            "runs": runs,
            "has_studio3d": bool(opts.get("has_studio3d", False)),
            "csrf_hint": csrf_hint,
            "extra_css": _SEC_CSS,
            "extra_scripts": ("/static/trust-ops-panel.js",),
        },
    )
    tabs = el(
        "div",
        {"role": "tablist", "aria-label": "Trust and Security Sections"},
        _tab_btn("sec-evidence", "Evidence & Traceability", True),
        _tab_btn("sec-broker", "Security & Policy Broker", False),
        _tab_btn("sec-compliance", "Compliance & Packs", False),
    )
    panes = el(
        "div",
        {"class_": "ops-stack"},
        _tab_pane("sec-evidence", True, _render_evidence_tab(attestations)),
        _tab_pane("sec-broker", False, _render_broker_tab(projection)),
        _tab_pane("sec-compliance", False, _render_compliance_tab()),
    )
    return render_chrome_page(config, _render_kpi_strip(projection, opts), tabs, panes)


__all__ = ["DEFAULT_GOVERNANCE_PACKS", "EXCLUDED_ARR_SKILLS", "render_security_html"]
