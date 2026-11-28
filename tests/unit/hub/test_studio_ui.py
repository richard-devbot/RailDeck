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
    svg_idx = html_out.index('id="studio-2d-svg"')
    assert semantic_idx < svg_idx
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

    # Enforce strict size budget (< 40 KB total HTML, < 25 KB lean target).
    encoded_bytes = len(html_3d.encode("utf-8"))
    assert encoded_bytes < 25_000, f"Deck HTML exceeded 25 KB lean payload: {encoded_bytes} B"
    assert encoded_bytes < 40_000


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
    assert tracker.ids.index("semantic-studio") < tracker.ids.index("studio-2d-svg")
    assert "blast-radius-radar" in tracker.ids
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
    # 2. wireSteer updates root.dataset.revision on success and reports ERR on !r.ok.
    assert "root.dataset.revision=String(o.revision)" in html_out
    assert "if(!r.ok){appendEvent({seq:'ERR '+r.status" in html_out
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
    # Unified workspace navigation bar + run selector + autonomy pill.
    nav_paths = ('href="/"', 'href="/studio3d"', 'href="/timeline"', 'href="/arena"', 'href="/pip"')
    for path in nav_paths:
        assert path in html_out
    assert 'id="run-selector"' in html_out
    assert "run-demo-002" in html_out
    assert 'id="header-autonomy"' in html_out

    # Light/Dark theme toggle persisted in sessionStorage only.
    assert 'id="theme-toggle"' in html_out
    assert 'data-theme-toggle="true"' in html_out
    assert "html[data-theme='light']" in html_out
    assert "rdk_theme" in html_out
    assert "localStorage" not in html_out
    assert "@keyframes" not in html_out

    # Tabbed right inspector (Steering, Blast Radar, Receipts) + 2D room hover tooltips.
    for elem_id in ("tab-steering", "tab-radar", "tab-receipts", "pane-steering", "pane-radar"):
        assert f'id="{elem_id}"' in html_out
    assert "<title>Plan Desk — t-plan" in html_out

    # Keyboard shortcuts guarded against typing in form controls.
    assert "['INPUT','TEXTAREA','SELECT']" in html_out
    assert "e.key==='/'" in html_out
    assert "e.key==='p'" in html_out
    assert "e.key==='t'" in html_out
    assert len(html_out.encode("utf-8")) < 25_000



