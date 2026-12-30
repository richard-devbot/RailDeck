"""Unit tests for the Zero-Node Python VDOM Studio UI, Semantic Mirror, 2D SVG, Radar & Cards."""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest

from raildeck.surfaces.hub.ui import (
    el,
    raw_svg,
    render,
    render_deck_html,
    render_mcp_app_card,
)
from raildeck.surfaces.hub.ui.radar import SEVERITY_ORDER, render_blast_radius_radar
from raildeck.surfaces.hub.ui.vdom import safe_url


def _sample_projection(*, connected: bool = True) -> dict[str, Any]:
    return {
        "run_id": "run-demo-001",
        "last_outbox_seq": 42,
        "run_state": "running",
        "autonomy_level": "supervised_writes",
        "enforcement_tier": "tier_1_kernel",
        "connected": connected,
        "revision": 7,
        "budget": {
            "cost_usd": None,
            "total_tokens": 12450,
            "max_tokens": 50000,
            "breaker_tripped": False,
        },
        "desks": [
            {
                "task_id": "t-plan",
                "title": "Draft architecture",
                "role": "orchestrator",
                "stage": "plan",
                "state": "succeeded",
                "active_attempt": 1,
                "blast_radius": "none",
                "last_event_seq": 10,
            },
            {
                "task_id": "t-build",
                "title": "Implement core",
                "role": "builder",
                "stage": "build",
                "state": "running",
                "active_attempt": 1,
                "blast_radius": "medium",
                "last_event_seq": 30,
            },
            {
                "task_id": "t-val",
                "title": "Run pytest suite",
                "role": "validator",
                "stage": "validate",
                "state": "validating",
                "active_attempt": 1,
                "blast_radius": "low",
                "last_event_seq": 35,
            },
            {
                "task_id": "t-gov",
                "title": "Review G2 gate",
                "role": "adjudicator",
                "stage": "govern",
                "state": "input_required",
                "active_attempt": 1,
                "blast_radius": "high",
                "last_event_seq": 40,
            },
            {
                "task_id": "t-rel",
                "title": "Release candidate",
                "role": "redteam",
                "stage": "release",
                "state": "failed",
                "active_attempt": 2,
                "blast_radius": "critical",
                "last_event_seq": 42,
            },
        ],
        "pending_approvals": ["G2"],
    }


@pytest.mark.unit
def test_vdom_strict_escaping_and_validation() -> None:
    node = el(
        "div",
        {"data_note": 'x" onmouseover="alert(1)'},
        el("span", None, "<script>alert(1)</script>"),
        raw_svg('<circle cx="5" cy="5" r="3"/>'),
    )
    html_out = render(node)
    assert "<script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
    assert '&quot; onmouseover=&quot;alert(1)' in html_out
    assert '<circle cx="5" cy="5" r="3"/>' in html_out

    with pytest.raises(ValueError, match="Invalid HTML/SVG tag"):
        el("script onload=1")
    with pytest.raises(ValueError, match="Invalid HTML/SVG attribute"):
        el("div", {"bad attr": "1"})

    assert safe_url("http://127.0.0.1:8770/") == "http://127.0.0.1:8770/"
    assert safe_url("/studio3d") == "/studio3d"
    assert safe_url("javascript:alert(1)") == ""
    assert safe_url("data:text/html,<script>") == ""
    assert safe_url("//evil.example/x") == ""


@pytest.mark.unit
def test_xss_escaped_everywhere_in_deck_and_cards() -> None:
    xss_title = '<script>alert("title")</script>'
    xss_whisper = '<script>alert("whisper")</script>'
    xss_actor = '<script>alert("actor")</script>'
    proj = _sample_projection()
    proj["run_id"] = "run-<script>alert(0)</script>"
    proj["desks"][0]["title"] = xss_title
    proj["desks"][0]["actor"] = xss_actor
    proj["desks"][0]["whisper"] = xss_whisper
    proj["whispers"] = [{"sender": xss_actor, "body": xss_whisper}]
    approvals = [
        {
            "gate_id": "G2",
            "decision": "approved",
            "principal_id": xss_actor,
            "reason": xss_whisper,
        }
    ]
    attestations = [
        {
            "run_id": xss_actor,
            "statement_digest": "sha256:<script>x</script>",
            "key_id": xss_title,
            "verified": True,
            "download_url": "javascript:alert(9)",
        }
    ]

    deck_html = render_deck_html(
        projection=proj,
        runs=[{"run_id": xss_actor, "state": "running", "stage": "build"}],
        approvals=approvals,
        attestations=attestations,
        csrf_hint='"><script>alert(2)</script>',
    )
    assert "<script>alert(" not in deck_html
    assert "javascript:alert(9)" not in deck_html
    assert "&lt;script&gt;alert(&quot;title&quot;)&lt;/script&gt;" in deck_html
    assert "&lt;script&gt;alert(&quot;whisper&quot;)&lt;/script&gt;" in deck_html
    assert "&lt;script&gt;alert(&quot;actor&quot;)&lt;/script&gt;" in deck_html

    card_html = render_mcp_app_card(
        "gate-review",
        projection=proj,
        gate={
            "gate_id": "G2",
            "artifact_digest": "sha256:abc",
            "actor": xss_actor,
            "reason": xss_whisper,
        },
        hub_url="javascript:alert(3)",
    )
    assert "<script>" not in card_html
    assert "javascript:alert(3)" not in card_html
    assert "&lt;script&gt;alert(&quot;actor&quot;)&lt;/script&gt;" in card_html


@pytest.mark.unit
def test_semantic_mirror_before_2d_svg_and_all_canonical_elements() -> None:
    proj = _sample_projection(connected=True)
    html_out = render_deck_html(
        projection=proj,
        runs=[{"run_id": "run-demo-001", "state": "running", "stage": "build"}],
        approvals=[],
        attestations=[],
    )
    semantic_idx = html_out.index('id="semantic-studio"')
    svg_idx = html_out.index('id="plot-gate-rail"')
    assert semantic_idx < svg_idx
    assert semantic_idx < html_out.index("<svg")
    assert 'role="region"' in html_out
    assert 'aria-label="Raildeck Semantic Office Mirror"' in html_out
    assert 'aria-live="polite"' in html_out

    for room in (
        "Plan Desk",
        "Build Bullpen",
        "Glass Validator Lab",
        "Governance Room",
        "Release Bay",
    ):
        assert room in html_out

    for beacon in ("Working", "Verifying", "Needs Manager", "Breaker Tripped", "Complete"):
        assert beacon in html_out

    assert 'data-gate-lock="locked"' in html_out
    assert "unpriced" in html_out
    assert "$0.00" not in html_out
    assert "@keyframes" not in html_out
    assert "sessionStorage" in html_out
    assert "localStorage" not in html_out


@pytest.mark.unit
def test_no_fake_activity_freeze_and_unlocked_gate_glyph() -> None:
    proj = _sample_projection(connected=False)
    proj["pending_approvals"] = []
    html_out = render_deck_html(
        projection=proj,
        runs=[],
        approvals=[],
        attestations=[],
    )
    assert 'data-connection="disconnected"' in html_out
    assert 'data-frozen="true"' in html_out
    assert "frozen" in html_out
    assert 'data-gate-lock="unlocked"' in html_out


@pytest.mark.unit
@pytest.mark.parametrize("severity", SEVERITY_ORDER)
def test_blast_radius_radar_all_five_severities(severity: str) -> None:
    proj = {"run_id": "r1", "desks": [], "blast_radius": severity}
    radar_html = render(render_blast_radius_radar(proj))
    assert f'data-severity="{severity}"' in radar_html
    for ring in SEVERITY_ORDER:
        assert f'data-ring-severity="{ring}"' in radar_html
    assert severity.upper() in radar_html


@pytest.mark.unit
def test_sep_1865_mcp_app_cards_csp_and_validation() -> None:
    proj = _sample_projection()
    office_card = render_mcp_app_card(
        "office-mini",
        projection=proj,
        hub_url="http://127.0.0.1:8770/",
    )
    gate_card = render_mcp_app_card(
        "gate-review",
        projection=proj,
        gate={
            "gate_id": "G2",
            "artifact_digest": "sha256:deadbeef",
            "actor": "builder-1",
            "reason": "Promote validated patch",
            "blast_radius": "high",
        },
        hub_url="http://127.0.0.1:8770/",
    )
    for card in (office_card, gate_card):
        assert 'http-equiv="Content-Security-Policy"' in card
        assert "default-src &#x27;none&#x27;" in card
        assert 'id="semantic-studio"' in card
        assert "http://127.0.0.1:8770/" in card

    assert office_card.index('id="semantic-studio"') < office_card.index('id="studio-2d-svg"')
    assert 'data-gate-id="G2"' in gate_card
    assert "sha256:deadbeef" in gate_card

    with pytest.raises(ValueError, match="Unsupported MCP App card kind"):
        render_mcp_app_card("unknown-kind", projection=proj)


@pytest.mark.unit
def test_studio3d_toggle_receipts_dsse_and_payload_size_budget() -> None:
    statement = {
        "predicate": {
            "run_id": "run-dsse-9",
            "isolation_tier": "tier_1_local_microvm",
            "enforcement_tier": "tier_1_kernel",
        }
    }
    dsse_bundle = {
        "payloadType": "application/vnd.in-toto+json",
        "payload": base64.b64encode(json.dumps(statement).encode("utf-8")).decode("ascii"),
        "signatures": [{"keyid": "ed25519-key-01", "sig": "abcd"}],
        "statement_digest": "sha256:1234567890abcdef",
        "verified": True,
        "download_url": "/api/attestations/run-dsse-9.attest.json",
    }
    proj = _sample_projection()

    html_2d = render_deck_html(
        projection=proj,
        runs=[{"run_id": "run-demo-001", "state": "running", "stage": "build"}],
        approvals=[],
        attestations=[dsse_bundle],
        has_studio3d=False,
    )
    html_3d = render_deck_html(
        projection=proj,
        runs=[{"run_id": "run-demo-001", "state": "running", "stage": "build"}],
        approvals=[],
        attestations=[dsse_bundle],
        has_studio3d=True,
    )

    assert 'href="/studio3d"' not in html_2d
    assert 'data-studio3d="unavailable"' in html_2d
    assert 'href="/studio3d"' in html_3d
    assert 'data-studio3d="available"' in html_3d

    assert "run-dsse-9" in html_2d
    assert "ed25519-key-01" in html_2d
    assert "Verified DSSE" in html_2d
    assert "tier_1_local_microvm" in html_2d

    # Enforce Phase 7 15-desk/8-mission size budget (< 60 KB total HTML).
    encoded_bytes = len(html_3d.encode("utf-8"))
    assert encoded_bytes < 60_000, f"Deck HTML exceeded 60 KB payload: {encoded_bytes} B"


@pytest.mark.unit
def test_deck_html_parses_cleanly_and_validates_kwargs() -> None:
    from html.parser import HTMLParser

    class _TagTracker(HTMLParser):
        def __init__(self) -> None:
            super().__init__()
            self.ids: list[str] = []

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            for k, v in attrs:
                if k == "id" and v:
                    self.ids.append(v)

    html_out = render_deck_html(
        projection=_sample_projection(),
        runs=[],
        approvals=[],
        attestations=[],
    )
    tracker = _TagTracker()
    tracker.feed(html_out)
    assert tracker.ids.index("semantic-studio") < tracker.ids.index("plot-gate-rail")
    assert "os-blast-radius-row" in tracker.ids
    assert "blast-radius-radar" not in tracker.ids
    assert "flight-recorder-inspector" in tracker.ids

    with pytest.raises(TypeError, match="Missing required"):
        render_deck_html(projection={})  # type: ignore[call-arg]
    with pytest.raises(TypeError, match="Unexpected keyword"):
        render_deck_html(  # type: ignore[call-arg]
            projection={},
            runs=[],
            approvals=[],
            attestations=[],
            bogus=1,
        )


@pytest.mark.unit
def test_approve_form_fields_revision_sync_and_wrapped_hub_attestation() -> None:
    nested_statement = {
        "predicate": {
            "run": {"run_id": "run-wrapped-7", "isolation_tier": "tier_2_container"},
            "governance": {
                "isolation_tier": "tier_2_container",
                "enforcement_tier": "tier_2_host_hook",
            },
        }
    }
    hub_wrapped_entry = {
        "filename": "run-wrapped-7.attest.json",
        "ok": True,
        "bundle": {
            "payloadType": "application/vnd.in-toto+json",
            "payload": base64.b64encode(json.dumps(nested_statement).encode("utf-8")).decode(
                "ascii"
            ),
            "signatures": [{"keyid": "ed25519-wrapped-key", "sig": "abcd"}],
            "statementDigest": "sha256-wrapped-digest",
        },
    }
    html_out = render_deck_html(
        projection=_sample_projection(),
        runs=[],
        approvals=[],
        attestations=[hub_wrapped_entry],
    )
    # 1. Approve form exposes role (default reviewer) + password secret for /api/approvals/decide.
    assert 'name="role"' in html_out
    assert 'value="reviewer"' in html_out
    assert 'id="approve-secret"' in html_out
    assert 'name="secret"' in html_out
    assert 'type="password"' in html_out
    # 2. External /static/deck-boot.js syncs root.dataset.revision and reports ERR on !res.ok.
    from raildeck.surfaces.hub.ui.tokens import build_deck_js

    deck_boot_src = build_deck_js()
    assert '<script type="module" src="/static/deck-boot.js"></script>' in html_out
    assert "root.dataset.revision = String(out.revision)" in deck_boot_src
    assert "ERR ${res.status}" in deck_boot_src
    # 3. Wrapped HubServer._load_attestations entry renders verified status & nested tiers.
    assert 'data-run-id="run-wrapped-7"' in html_out
    assert 'data-verified="true"' in html_out
    assert "Verified DSSE" in html_out
    assert "sha256-wrapped-digest" in html_out
    assert "ed25519-wrapped-key" in html_out
    assert "tier_2_container" in html_out
    assert "tier_2_host_hook" in html_out


@pytest.mark.unit
def test_phase4_workspace_nav_theme_tabs_shortcuts_and_tooltips() -> None:
    proj = _sample_projection(connected=True)
    html_out = render_deck_html(
        projection=proj,
        runs=[
            {"run_id": "run-demo-001", "state": "running", "stage": "build"},
            {"run_id": "run-demo-002", "state": "queued", "stage": "plan"},
        ],
        approvals=[],
        attestations=[],
        has_studio3d=True,
    )
    # Unified workspace navigation bar + run selector + autonomy pill (preserving ?run_id=).
    nav_paths = (
        'href="/?run_id=run-demo-001"',
        'href="/studio3d?run_id=run-demo-001"',
        'href="/timeline?run_id=run-demo-001"',
        'href="/arena?run_id=run-demo-001"',
        'href="/pip?run_id=run-demo-001"',
        'href="/evals?run_id=run-demo-001"',
    )
    for path in nav_paths:
        assert path in html_out
    assert 'id="run-selector"' in html_out
    assert "run-demo-002" in html_out
    assert 'id="header-autonomy"' in html_out

    # Light/Dark theme toggle persisted in sessionStorage only (wired via external ui-behaviors.js).
    assert 'id="theme-toggle"' in html_out
    assert 'data-theme-toggle="true"' in html_out
    assert "html[data-theme='light']" in html_out
    assert 'src="/static/ui-behaviors.js"' in html_out
    assert 'src="/static/deck-boot.js"' in html_out
    assert "localStorage" not in html_out
    assert "@keyframes" not in html_out

    # Calm OS Control Center drawer + topbar pills + 4 pure-SVG plots replace legacy right tabs.
    assert 'id="rdk-os-drawer"' in html_out
    assert 'data-open-os-drawer="guardrails"' in html_out
    assert 'data-open-os-drawer="decisions"' in html_out
    assert 'id="rdk-dashboard-plots"' in html_out
    assert 'id="plot-gate-rail"' in html_out
    assert 'id="quick-studio-card"' in html_out
    assert 'src="/static/os-drawer.js"' in html_out
    assert 'src="/static/charts-live.js"' in html_out
    for legacy_id in ("proof-subway", "health-dials", "command-inspector", "runs-panel"):
        assert f'id="{legacy_id}"' not in html_out

    # Keyboard shortcuts guarded against typing in form controls (in external JS, zero inline JS).
    from pathlib import Path

    static_dir = Path(__file__).resolve().parents[3] / "src/raildeck/surfaces/hub/static"
    ui_beh_src = (static_dir / "ui-behaviors.js").read_text(encoding="utf-8")
    deck_boot_src = (static_dir / "deck-boot.js").read_text(encoding="utf-8")
    assert '"rdk_theme"' in ui_beh_src
    assert '["INPUT", "TEXTAREA", "SELECT"]' in ui_beh_src
    assert 'sc.register("/",' in ui_beh_src
    assert 'sc.register("t",' in ui_beh_src
    assert 'ev.key === "p"' in deck_boot_src
    assert 'href="/workspace?run_id=run-demo-001"' in html_out
    assert 'src="/static/live-studio.js"' in html_out
    assert len(html_out.encode("utf-8")) < 60_000


def _srgb_channel(value: int) -> float:
    c = value / 255.0
    return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4


def _contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    def _lum(code: str) -> float:
        raw = code.lstrip("#")
        assert len(raw) == 6, f"Expected #RRGGBB hex color, got {code!r}"
        r, g, b = int(raw[0:2], 16), int(raw[2:4], 16), int(raw[4:6], 16)
        return (
            0.2126 * _srgb_channel(r)
            + 0.7152 * _srgb_channel(g)
            + 0.0722 * _srgb_channel(b)
        )

    l1, l2 = _lum(fg_hex) + 0.05, _lum(bg_hex) + 0.05
    return l1 / l2 if l1 > l2 else l2 / l1


@pytest.mark.unit
def test_wcag_22_pair_dark_and_light_contrast_guard() -> None:
    """Mathematically verify all 22 foreground/background token pairs meet WCAG AA (#548)."""
    from raildeck.surfaces.hub.ui.shell import (
        DARK_THEME_TOKENS,
        DECK_CSS,
        LIGHT_THEME_TOKENS,
        WCAG_CONTRAST_PAIRS,
    )

    assert len(WCAG_CONTRAST_PAIRS) == 22
    assert set(DARK_THEME_TOKENS) == set(LIGHT_THEME_TOKENS)
    assert "color-scheme:dark" in DECK_CSS
    assert "color-scheme:light" in DECK_CSS

    for theme_name, palette in (("dark", DARK_THEME_TOKENS), ("light", LIGHT_THEME_TOKENS)):
        failures: list[str] = []
        for fg_tok, bg_tok, floor, reason in WCAG_CONTRAST_PAIRS:
            assert fg_tok in palette, f"{fg_tok} missing in {theme_name}"
            assert bg_tok in palette, f"{bg_tok} missing in {theme_name}"
            ratio = _contrast_ratio(palette[fg_tok], palette[bg_tok])
            if ratio < floor:
                failures.append(
                    f"{theme_name} {reason}: {fg_tok}({palette[fg_tok]}) on "
                    f"{bg_tok}({palette[bg_tok]}) = {ratio:.2f}:1 < {floor}:1"
                )
        assert not failures, "\n".join(failures)


@pytest.mark.unit
def test_15_desks_8_missions_4_state_locks_density_strip_and_ops_drawer() -> None:
    """Verify 15 canonical stages, 8 missions, #544 4-state locks, #546 density strip, DoR/Drift."""
    from raildeck.profiles.loader import load_sdlc15_dag
    from raildeck.surfaces.hub.ui.shell import DECK_CSS
    from raildeck.surfaces.hub.ui.studio2d import (
        CANONICAL_GATES,
        CANONICAL_MISSIONS_8,
        CANONICAL_STAGES_15,
        GATE_LOCK_STATES,
        render_gate_lock_glyph,
    )

    dag = load_sdlc15_dag()
    dag_stage_ids = [s["stage_id"] for s in dag["stages"]]
    dag_mission_ids = [m["mission_id"] for m in dag["missions"]]
    assert [s[0] for s in CANONICAL_STAGES_15] == dag_stage_ids
    assert set(m[0] for m in CANONICAL_MISSIONS_8) == set(dag_mission_ids)

    proj = _sample_projection(connected=True)
    proj["desks"] = [
        {
            "task_id": f"task-{sid}",
            "title": f"Run {sid}",
            "role": role,
            "stage": sid,
            "state": "succeeded" if idx < 5 else ("running" if idx == 5 else "queued"),
            "active_attempt": 1 if idx <= 5 else 0,
            "blast_radius": "low",
            "last_event_seq": idx + 1,
        }
        for idx, (sid, _lbl, _p, role, _m, _r, _a) in enumerate(CANONICAL_STAGES_15)
    ]
    proj["pending_approvals"] = ["G2"]
    proj["open_decisions"] = 2
    proj["drift_count"] = 1
    proj["recent_events"] = [
        {"seq": 1, "event_type": "task.started", "occurred_at": "2026-11-28T10:00:00Z"},
        {"seq": 2, "event_type": "task.updated", "occurred_at": "2026-11-28T10:01:00Z"},
        {"seq": 3, "event_type": "task.finished", "occurred_at": "2026-11-28T10:10:00Z"},
    ]
    approvals = [
        {"gate_id": "G0", "decision": "approved", "principal_id": "alice"},
        {"gate_id": "G1", "decision": "rejected", "principal_id": "bob"},
    ]
    html_out = render_deck_html(
        projection=proj,
        runs=[{"run_id": "run-demo-001", "state": "running", "stage": "05-jira"}],
        approvals=approvals,
        attestations=[],
    )

    assert html_out.index('id="semantic-studio"') < html_out.index('id="plot-gate-rail"')
    assert len(html_out.encode("utf-8")) < 60_000

    for sid, _lbl, _persona, *_rest in CANONICAL_STAGES_15:
        assert f'data-stage="{sid}"' in html_out
    for mid, *_rest in CANONICAL_MISSIONS_8:
        assert f'data-mission="{mid}"' in html_out

    # Standalone 2D Studio component still renders full 15-desk personas & 8 mission zones.
    from raildeck.surfaces.hub.ui.studio2d import render_studio2d

    studio2d_html = render(render_studio2d(proj, approvals=approvals))
    assert 'id="studio-2d-svg"' in studio2d_html
    for sid, _lbl, persona, *_rest in CANONICAL_STAGES_15:
        assert f'data-stage="{sid}"' in studio2d_html
        assert persona[:20] in studio2d_html

    assert 'id="humans-at-gates"' in html_out
    for gate in CANONICAL_GATES:
        assert f'data-gate-id="{gate}"' in html_out
    for state in GATE_LOCK_STATES:
        assert f'data-gate-lock="{state}"' in html_out
        glyph_html = render(render_gate_lock_glyph(state, "G2"))
        assert f'data-gate-lock="{state}"' in glyph_html
        assert "gate-shackle" in glyph_html and "gate-check" in glyph_html

    # #546 Live Feed event-density strip (demoted off calm /; helper + WCAG >=24px CSS preserved).
    from raildeck.surfaces.hub.ui.studio2d import render_event_density_strip

    density_html = render(render_event_density_strip(proj["recent_events"]))
    assert 'id="live-feed-density"' in density_html
    assert 'class="density-bucket"' in density_html
    assert 'class="density-gap"' in density_html
    assert "min-width:24px;min-height:24px" in DECK_CSS
    assert 'id="live-feed-density"' not in html_out
    assert 'id="rdk-dashboard-plots"' in html_out
    assert 'id="rdk-os-drawer"' in html_out

    # Workspace nav + Ops DoR/Drift drawer + live-studio.js ESM island.
    assert 'href="/workspace?run_id=run-demo-001"' in html_out
    assert 'data-endpoint="/api/decisions"' in html_out
    assert 'action="/api/decisions/answer"' in html_out
    assert 'data-endpoint="/api/drift"' in html_out
    assert 'id="drift-badge"' in html_out
    assert 'id="semantic-dor-badge"' in html_out
    assert 'id="semantic-drift-badge"' in html_out
    assert 'src="/static/live-studio.js"' in html_out


@pytest.mark.unit
def test_mcp_app_card_sandbox_iframe_csp_hardening() -> None:
    """Verify SEP-1865 MCP App card embeds opaque-origin sandbox iframe + connect-src 'none'."""
    proj = _sample_projection()
    card = render_mcp_app_card(
        "gate-review",
        projection=proj,
        gate={
            "gate_id": "G2",
            "artifact_digest": "sha256:abc",
            "artifact_preview": "<script>alert('xss')</script>diff --git a/x b/x",
        },
        hub_url="http://127.0.0.1:8770/",
    )
    assert "connect-src &#x27;none&#x27;" in card
    assert 'data-sandbox-policy="allow-scripts"' in card
    assert 'data-sandbox-controller="/static/sandbox.js"' in card
    assert 'data-opaque-origin="true"' in card
    assert 'sandbox="allow-scripts"' in card
    assert "allow-same-origin" not in card
    assert 'referrerpolicy="no-referrer"' in card
    assert "<script>alert(" not in card


@pytest.mark.unit
async def test_static_assets_route_serving_security_headers_and_traversal_rejection(
    tmp_path: Any,
) -> None:
    """Verify GET /static/{live-studio.js,sandbox.js}, nosniff header, and 404 on traversal."""
    from raildeck.surfaces.hub import HttpRequest, HubServer
    from raildeck.surfaces.hub.static import ALLOWED_STATIC_ASSETS, load_static_asset

    assert {"live-studio.js", "workspace-panel.js", "sandbox.js"} == set(ALLOWED_STATIC_ASSETS)

    for bad in ("../server.py", "a/b.js", "..\\server.py", "__init__.py", "unknown.js", ""):
        with pytest.raises(FileNotFoundError):
            load_static_asset(bad)

    hub = HubServer(tmp_path)
    try:
        # Unauthenticated request must fail closed with 401.
        unauth = await hub.handle_http_request(
            HttpRequest("GET", "/static/live-studio.js", {"host": "127.0.0.1:8770"})
        )
        assert unauth.status_code == 401

        code = hub.issue_launch_code()
        login = await hub.handle_http_request(
            HttpRequest("GET", "/auth/launch", {"host": "127.0.0.1:8770"}, query={"code": [code]})
        )
        cookie = login.headers["Set-Cookie"].split(";", maxsplit=1)[0]
        hdrs = {"host": "127.0.0.1:8770", "cookie": cookie}

        deck_resp = await hub.handle_http_request(HttpRequest("GET", "/", hdrs))
        assert deck_resp.status_code == 200
        csp = deck_resp.headers.get("Content-Security-Policy", "")
        script_src = next(
            (p.strip() for p in csp.split(";") if p.strip().startswith("script-src ")), ""
        )
        assert script_src == "script-src 'self'"
        assert "'unsafe-inline'" not in script_src

        live_resp = await hub.handle_http_request(
            HttpRequest("GET", "/static/live-studio.js", hdrs)
        )
        assert live_resp.status_code == 200
        assert live_resp.content_type == "application/javascript; charset=utf-8"
        assert live_resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert live_resp.headers.get("Cache-Control") == "no-store"
        live_src = live_resp.body.decode("utf-8")
        assert len(live_src.splitlines()) <= 350
        assert "disconnected" in live_src
        assert "setGateLockState" in live_src
        assert "computeDensityModel" in live_src
        assert "/api/decisions" in live_src and "/api/drift" in live_src
        assert 'f.category || f.kind || "drift"' in live_src
        assert "wireDorForm" not in live_src

        sb_resp = await hub.handle_http_request(HttpRequest("GET", "/static/sandbox.js", hdrs))
        assert sb_resp.status_code == 200
        assert sb_resp.content_type == "application/javascript; charset=utf-8"
        assert sb_resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert sb_resp.headers.get("Cache-Control") == "no-store"
        sb_src = sb_resp.body.decode("utf-8")
        assert len(sb_src.splitlines()) <= 250
        assert "allow-scripts" in sb_src
        assert "allow-same-origin" not in sb_src
        assert "connect-src 'none'" in sb_src
        assert "document.currentScript.remove()" in sb_src
        assert "isTrusted" in sb_src

        for bad_path in (
            "/static/unknown.js",
            "/static/__init__.py",
            "/static/..%2Fserver.py",
            "/static/../server.py",
            "/static/%2e%2e%2fserver.py",
        ):
            bad_resp = await hub.handle_http_request(HttpRequest("GET", bad_path, hdrs))
            assert bad_resp.status_code == 404, f"{bad_path} returned {bad_resp.status_code}"
    finally:
        hub.close()



