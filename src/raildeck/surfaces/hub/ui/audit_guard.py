"""Read-only PR Guard & Client Hook Enforcement Matrix panel for /audit?tab=sec-guard (G3, G6)."""

from __future__ import annotations

from raildeck.surfaces.hub.ui.badges import badge, empty_state_card
from raildeck.surfaces.hub.ui.vdom import Node, el


def _render_receipt_card() -> Node:
    err_banner = el(
        "div",
        {"id": "guard-error-banner", "class_": "rdk-error-banner", "role": "alert", "hidden": True},
        el("span", {"id": "guard-error-text"}, "Failed to load /api/guard."),
        el(
            "button",
            {"type": "button", "id": "guard-retry-btn", "class_": "btn btn-ghost"},
            "Retry",
        ),
    )
    empty_box = empty_state_card(
        "No PR Guard Receipt found",
        "guard.json presence alone never implies Guard Passed. Generate a signed Ed25519 DSSE "
        "receipt with rdk guard check.",
        "rdk guard check --receipt .raildeck/attestations/pr-guard.json",
        id_="guard-empty-state",
    )
    receipt_panel = el(
        "section",
        {
            "id": "guard-receipt-panel",
            "class_": "panel",
            "aria-label": "PR Guard Receipt and CI Gate",
        },
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "PR Guard Receipt & CI PR Gate"),
            el(
                "div",
                {"class_": "pill-row"},
                badge("No receipt", "neutral", attrs={"id": "guard-verdict-badge"}),
                badge("Unpinned", "neutral", attrs={"id": "guard-trust-badge"}),
                badge("HEAD: unknown", "neutral", attrs={"id": "guard-head-badge"}),
            ),
        ),
        el(
            "dl",
            {"id": "guard-meta-dl"},
            el("dt", None, "Commit SHA"),
            el("dd", {"id": "guard-commit-sha", "class_": "mono", "translate": "no"}, "—"),
            el("dt", None, "Changed Files"),
            el("dd", {"id": "guard-changed-files", "class_": "mono t-num"}, "0 files"),
            el("dt", None, "Policy (all_allowed)"),
            el("dd", {"id": "guard-policy-verdict"}, badge("—", "neutral")),
            el("dt", None, "Secret Scan"),
            el("dd", {"id": "guard-secret-verdict"}, badge("—", "neutral")),
            el("dt", None, "Tests Verdict"),
            el("dd", {"id": "guard-tests-verdict"}, badge("—", "neutral")),
            el("dt", None, "Statement Digest"),
            el("dd", {"id": "guard-digest", "class_": "mono truncate", "translate": "no"}, "—"),
        ),
        el(
            "div",
            {"id": "guard-ci-gate-row", "class_": "pill-row", "aria-label": "CI PR Gate Files"},
            badge(".github/workflows/raildeck-pr-gate.yml: checking", "neutral",
                  attrs={"id": "guard-ci-workflow-pill", "class_": "mono t-xs"}),
            badge(".github/actions/verify-attestation/action.yml: checking", "neutral",
                  attrs={"id": "guard-ci-action-pill", "class_": "mono t-xs"}),
            badge("Modes: attest | guard | replay", "info", attrs={"class_": "t-xs"}),
        ),
        el("p", {"id": "guard-config-note", "class_": "muted t-xs"},
           "Checking guard.json and .github/ PR Gate workflows..."),
    )
    return el("div", {"class_": "ops-stack"}, err_banner, receipt_panel, empty_box)


def _render_client_matrix_card() -> Node:
    return el(
        "section",
        {"id": "guard-clients-panel", "class_": "panel", "aria-label": "Client Enforcement Matrix"},
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "Client Hook Enforcement Matrix"),
            el(
                "div",
                {"class_": "pill-row"},
                el("span", {"class_": "muted mono t-xs"}, "● Native · ◐ Partial · — Gap"),
                badge("Loading...", "neutral", attrs={"id": "guard-clients-count"}),
            ),
        ),
        el(
            "div",
            {"class_": "table-wrap"},
            el(
                "table",
                {"id": "guard-clients-table"},
                el("thead", None, el(
                    "tr", None,
                    el("th", None, "Client"),
                    el("th", None, "Tier"),
                    el("th", {"class_": "hook-cell"}, "PreToolUse"),
                    el("th", {"class_": "hook-cell"}, "PostToolUse"),
                    el("th", {"class_": "hook-cell"}, "Subagent"),
                    el("th", {"class_": "hook-cell"}, "PreCompact"),
                    el("th", {"class_": "hook-cell"}, "Session"),
                    el("th", None, "Known Gaps"),
                )),
                el("tbody", {"id": "guard-clients-rows"},
                   el("tr", None, el("td", {"colspan": "8", "class_": "muted"},
                                     "Loading client hook enforcement matrix from /api/guard..."))),
            ),
        ),
    )


def render_guard_tab() -> Node:
    """Render the read-only PR Guard & Client Enforcement Matrix tab for `/audit?tab=sec-guard`."""
    return el(
        "div",
        {"id": "sec-guard-root", "class_": "ops-stack"},
        _render_receipt_card(),
        _render_client_matrix_card(),
    )


__all__ = ["render_guard_tab"]
