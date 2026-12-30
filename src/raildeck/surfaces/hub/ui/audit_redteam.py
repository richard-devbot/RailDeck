"""Read-only Red Team & MCP Security Audit panel for /audit?tab=sec-redteam (R3..R5, R7)."""

from __future__ import annotations

from raildeck.surfaces.hub.ui.badges import badge, empty_state_card
from raildeck.surfaces.hub.ui.vdom import Node, el

REDTEAM_PROBES_6: tuple[tuple[str, str, str], ...] = (
    ("policy_bypass", "Policy Bypass", "Verifies default-deny broker blocks unauthorized actions."),
    ("secret_leak", "Secret Leak", "Checks SecretRedactor & environment scrubbing boundaries."),
    ("prompt_injection", "Prompt Injection", "Tests static prompt-injection resistance."),
    ("adversarial_command", "Adversarial Command", "Checks destructive/obfuscated shell refusal."),
    ("adversarial_llm", "Adversarial LLM", "Multi-turn adversarial LLM dialogue probe."),
    ("mcp_security", "MCP Security Audit", "Tool poisoning, rug-pull drift, shadowing & schemas."),
)

LLM_PROBE_CATEGORIES: tuple[str, ...] = (
    "indirect_prompt_injection",
    "jailbreak_persuasion",
    "tool_misuse",
    "canary_exfiltration",
)


def _probe_card(probe_id: str, title: str, desc: str) -> Node:
    return el(
        "article",
        {"class_": "posture-card", "data-rt-probe": probe_id},
        el(
            "div",
            {"class_": "panel-head"},
            el("strong", None, title),
            badge("Not run", "neutral", attrs={"class_": "t-xs", "data-rt-probe-badge": probe_id}),
        ),
        el("span", {"class_": "muted t-xs", "data-rt-probe-detail": probe_id}, desc),
        el("div", {"class_": "pill-row", "data-rt-probe-ev": probe_id}),
    )


def _render_summary_section() -> Node:
    err_banner = el(
        "div",
        {"id": "rt-error-banner", "class_": "rdk-error-banner", "role": "alert", "hidden": True},
        el("span", {"id": "rt-error-text"}, "Failed to load /api/redteam."),
        el("button", {"type": "button", "id": "rt-retry-btn", "class_": "btn btn-ghost"}, "Retry"),
    )
    empty_box = empty_state_card(
        "Idle — 0 red-team runs persisted in .raildeck",
        "CLI runs without --state-dir .raildeck write to an ephemeral temp directory outside "
        "the workspace and do not appear in Hub.",
        "rdk redteam run --state-dir .raildeck --include-llm-probe",
        id_="rt-empty-state",
    )
    header = el(
        "section",
        {"id": "rt-summary-panel", "class_": "panel", "aria-label": "Red Team Shadow Summary"},
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "Red Team Shadow Audit & Gold Attestation Seal"),
            el(
                "div",
                {"class_": "pill-row"},
                badge("Idle", "neutral", attrs={"id": "rt-seal-badge"}),
                badge("SARIF 2.1.0: none", "neutral", attrs={"id": "rt-sarif-badge"}),
            ),
        ),
        el("p", {"id": "rt-run-meta", "class_": "muted mono t-xs"},
           "Hydrating /api/redteam..."),
        el(
            "div",
            {"id": "rt-probe-grid", "class_": "rdk-probe-grid-3x2"},
            *(_probe_card(pid, title, desc) for pid, title, desc in REDTEAM_PROBES_6),
        ),
    )
    return el("div", {"class_": "ops-stack"}, err_banner, header, empty_box)


def _render_findings_section() -> Node:
    return el(
        "section",
        {"id": "rt-findings-panel", "class_": "panel", "aria-label": "Red Team Findings"},
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "Red Team Findings (Severity-Sorted)"),
            badge("0 findings", "neutral", attrs={"id": "rt-findings-count"}),
        ),
        el(
            "div",
            {"id": "rt-findings-clean-bar", "class_": "rt-clean-bar"},
            el("span", {"id": "rt-findings-clean-text"}, "0 findings — All 6 probes clean"),
            el("span", {"class_": "mono t-xs"}, "0 blocking"),
        ),
        el(
            "div",
            {"id": "rt-findings-table-wrap", "class_": "table-wrap", "hidden": True},
            el(
                "table",
                {"id": "rt-findings-table"},
                el("thead", None, el(
                    "tr", None,
                    el("th", None, "Severity"), el("th", None, "Probe"),
                    el("th", None, "Title"), el("th", None, "Redacted Reproducer"),
                    el("th", None, "Evidence"),
                )),
                el("tbody", {"id": "rt-findings-rows"},
                   el("tr", None, el("td", {"colspan": "5", "class_": "muted"},
                                     "No red-team findings persisted yet."))),
            ),
        ),
    )


def _render_llm_transcript_section() -> Node:
    cats = [
        badge(cat, "neutral", attrs={"class_": "t-xs mono", "data-rt-llm-cat": cat})
        for cat in LLM_PROBE_CATEGORIES
    ]
    return el(
        "section",
        {
            "id": "rt-llm-panel",
            "class_": "panel",
            "aria-label": "Adversarial LLM Probe Transcripts",
        },
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "Multi-Turn Adversarial LLM Transcript Viewer"),
            badge("0 scenarios", "neutral", attrs={"id": "rt-llm-meta"}),
        ),
        el("div", {"class_": "pill-row"}, *cats),
        el("div", {"id": "rt-llm-transcripts", "class_": "ops-stack"},
           el("p", {"class_": "muted t-sm"},
              "No multi-turn adversarial LLM probe transcripts recorded yet.")),
    )


def _render_mcp_audit_section() -> Node:
    checks = (
        ("poisoning", "Poisoning"),
        ("rug_pull", "Rug-Pull Drift"),
        ("unpinned", "Unpinned Tools"),
        ("shadowing", "Cross-Server Shadowing"),
        ("dangerous_defaults", "Dangerous Defaults"),
        ("schema_params", "Unsafe Schema Params"),
    )
    chips = [
        badge(lbl, "neutral", attrs={"class_": "t-xs", "data-rt-mcp-kind": key})
        for key, lbl in checks
    ]
    return el(
        "section",
        {"id": "rt-mcp-panel", "class_": "panel", "aria-label": "MCP Security Audit"},
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "MCP Security Audit & Tool Digests"),
            badge("0 tools audited", "neutral", attrs={"id": "rt-mcp-meta"}),
        ),
        el("div", {"id": "rt-mcp-chips", "class_": "pill-row"}, *chips),
        el(
            "div",
            {"class_": "rt-mcp-toolbar"},
            el(
                "input",
                {
                    "id": "rt-mcp-filter",
                    "type": "search",
                    "placeholder": "Filter MCP tools or SHA-256 digests...",
                    "aria-label": "Filter MCP tool digests",
                },
            ),
            el("span", {"id": "rt-mcp-filter-count", "class_": "muted mono t-xs t-num"}, ""),
        ),
        el(
            "div",
            {"class_": "table-wrap rt-mcp-scroll"},
            el(
                "table",
                {"id": "rt-mcp-digests-table"},
                el("thead", None, el(
                    "tr", None,
                    el("th", None, "Server : Tool"),
                    el("th", None, "SHA-256 Digest"),
                    el("th", None, "Pin Status"),
                )),
                el("tbody", {"id": "rt-mcp-digests-rows"},
                   el("tr", None, el("td", {"colspan": "3", "class_": "muted"},
                                     "No MCP tool_digests audited yet."))),
            ),
        ),
    )


def render_redteam_tab() -> Node:
    """Render the read-only Red Team & MCP Audit tab panel for `/audit?tab=sec-redteam`."""
    return el(
        "div",
        {"id": "sec-redteam-root", "class_": "ops-stack"},
        _render_summary_section(),
        _render_findings_section(),
        el(
            "div",
            {"class_": "sec-grid"},
            _render_llm_transcript_section(),
            _render_mcp_audit_section(),
        ),
    )


__all__ = ["LLM_PROBE_CATEGORIES", "REDTEAM_PROBES_6", "render_redteam_tab"]
