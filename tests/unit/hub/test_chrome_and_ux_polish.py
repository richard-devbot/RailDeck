"""Unit tests for Command Deck chrome, IA, design-kit tokens, live charts & a11y polish."""

from __future__ import annotations

from pathlib import Path

import pytest

from raildeck.contracts import AutonomyLevel, Run, TaskState
from raildeck.kernel import TaskStore
from raildeck.surfaces.hub import HttpRequest, HubServer
from raildeck.surfaces.hub.routes.static_assets import ROUTE_STATIC_ASSETS
from raildeck.surfaces.hub.ui._chrome import (
    NAV_ITEMS,
    ChromeConfig,
    page_chrome_context,
    render_chrome_page,
    render_command_palette,
    render_sibling_subbar,
)
from raildeck.surfaces.hub.ui.charts import (
    render_all_dashboard_plots,
    render_run_progress_rail_svg,
    render_stage_velocity_svg,
    render_token_burn_svg,
)
from raildeck.surfaces.hub.ui.os_drawer import render_os_drawer
from raildeck.surfaces.hub.ui.pip_monitor import render_pip_html
from raildeck.surfaces.hub.ui.radar import render_blast_radius_radar
from raildeck.surfaces.hub.ui.studio2d import render_studio2d
from raildeck.surfaces.hub.ui.timeline import render_timeline_html
from raildeck.surfaces.hub.ui.tokens import DARK_THEME_TOKENS, LIGHT_THEME_TOKENS, build_deck_css
from raildeck.surfaces.hub.ui.vdom import render

_STATIC_DIR = Path(__file__).resolve().parents[3] / "src/raildeck/surfaces/hub/static"
pytestmark = pytest.mark.unit


def _make_config(run_id: str = "run-polish-1") -> ChromeConfig:
    runs = (
        {"run_id": run_id, "state": "running", "stage": "07-code"},
        {"run_id": "run-polish-2"},
    )
    return ChromeConfig(
        active_path="/",
        title="Overview",
        run_id=run_id,
        runs=runs,
        has_studio3d=True,
        csrf_hint="csrf-123",
    )


def test_nav_rail_evals_item_brand_imgs_skip_link_and_run_id_preservation() -> None:
    assert len(NAV_ITEMS) == 8
    evals_item = next(i for i in NAV_ITEMS if i.key == "evals")
    assert evals_item.href == "/evals"
    assert evals_item.shortcut == "7"
    assert evals_item.group == "Governance"

    html = render_chrome_page(_make_config("run-alpha"))
    assert 'href="/evals?run_id=run-alpha"' in html
    assert 'href="/studio3d?run_id=run-alpha"' in html
    assert 'href="/workspace?run_id=run-alpha"' in html
    assert 'href="/?run_id=run-alpha"' in html
    assert 'href="/static/favicon-raildeck.svg"' in html
    assert 'src="/static/logo-raildeck-mark-dark.svg"' in html
    assert 'src="/static/logo-raildeck-mark-light.svg"' in html
    assert 'src="/static/theme-init.js"' in html
    assert 'class="skip-link"' in html and 'href="#main-content"' in html
    assert 'id="main-content" tabindex="-1"' in html
    assert 'id="rdk-rail-toggle"' in html
    assert 'id="freeze-retry-btn"' in html
    assert "1–7" in html


def test_command_palette_contains_runs_os_actions_and_pr23_deep_links() -> None:
    dlg = render(render_command_palette(_make_config("run-alpha")))
    for deep_link in (
        "/evals?run_id=run-alpha",
        "/audit?tab=sec-redteam&amp;run_id=run-alpha",
        "/audit?tab=sec-guard&amp;run_id=run-alpha",
        "/audit?tab=sec-broker&amp;run_id=run-alpha",
        "/spend?tab=ops-notify&amp;run_id=run-alpha",
    ):
        assert deep_link in dlg
    assert "Switch run: run-alpha" in dlg
    assert "Switch run: run-polish-2" in dlg
    assert 'data-cmdk-action="os-decisions"' in dlg
    assert 'data-cmdk-action="os-guardrails"' in dlg


def test_sibling_subbars_for_arena_pip_and_timeline() -> None:
    arena_bar = render(render_sibling_subbar("/arena", "run-9"))
    assert 'href="/agents?run_id=run-9"' in arena_bar
    assert 'href="/pip?run_id=run-9"' in arena_bar
    pip_bar = render(render_sibling_subbar("/pip", "run-9"))
    assert 'href="/agents?run_id=run-9"' in pip_bar
    assert 'href="/arena?run_id=run-9"' in pip_bar
    tl_bar = render(render_sibling_subbar("/timeline", "run-9"))
    assert 'href="/workspace?run_id=run-9"' in tl_bar
    assert 'href="/timeline?run_id=run-9"' in tl_bar


def test_design_kit_tokens_badges_radii_headings_and_responsive_css() -> None:
    assert DARK_THEME_TOKENS["--f-hi"] == "#f8fafc"
    assert LIGHT_THEME_TOKENS["--f-hi"] == "#0f172a"
    css = build_deck_css()
    for token in (
        "--r-xs:2px", "--r-sm:4px", "--r-md:8px",
        "h1{margin:0;font-size:18px",
        "h2{margin:0;font-size:15px",
        "h3{margin:0;font-size:13.5px",
        ".badge-ok", ".badge-critical", ".badge-warn", ".badge-info", ".badge-neutral",
        ".table-wrap", ".rdk-empty-state", ".skip-link", "#plot-gate-rail{min-height:76px}",
        "@media(max-width:1280px)", "@media(max-width:960px)",
    ):
        assert token in css, f"Missing CSS rule/token: {token}"
    assert "border-radius:99px" not in css

    studio_html = render(render_studio2d({"run_id": "r1", "desks": [], "connected": False}))
    assert "#64748b" not in studio_html
    assert "#94a6be" in studio_html


def test_charts_legends_ticks_gate_rail_height_and_radar_none_offset() -> None:
    rail = render_run_progress_rail_svg({"stages": [], "gates": []})
    assert 'viewBox="0 0 960 88"' in rail

    pts = [
        {"seq": 1, "cumulative_tokens": 500, "cumulative_output_tokens": 100,
         "cost_usd": None, "unpriced": True},
        {"seq": 5, "cumulative_tokens": 1500, "cumulative_output_tokens": 300,
         "cost_usd": "0.02"},
    ]
    plots = render_all_dashboard_plots(
        {
            "charts": {
                "stage_velocity": [
                    {"stage_id": "07-code", "agent_exec_ms": 1200, "human_wait_ms": 400}
                ],
                "token_burn": {"points": pts, "total_tokens": 1500},
                "validation_trend": {
                    "stages": [{"stage_id": "07-code", "first_pass": 2}],
                    "first_pass_rate_pct": 100,
                },
            }
        },
        {"desks": [], "pending_approvals": []},
    )
    assert "Agent Exec" in plots and "Human Wait" in plots
    assert "Total" in plots and "Output" in plots and "Ceiling" in plots
    assert "First-Pass" in plots and "Guardrail Block" in plots

    burn = render_token_burn_svg({
        "points": [
            {"seq": 1, "cumulative_tokens": 100, "cumulative_output_tokens": 20,
             "cost_usd": None, "unpriced": True},
            {"seq": 4, "cumulative_tokens": 400, "cumulative_output_tokens": 80,
             "cost_usd": "0.01"},
        ]
    })
    assert ">#1<" in burn and ">#4<" in burn

    many = [
        {"stage_id": f"{i:02d}-stage", "agent_exec_ms": 100, "human_wait_ms": 0}
        for i in range(10)
    ]
    vel = render_stage_velocity_svg(many)
    assert ">00<" in vel and ">09<" in vel

    radar_none = render(
        render_blast_radius_radar({"run_id": "r1", "desks": [], "blast_radius": "none"})
    )
    assert 'y="74"' in radar_none and 'y="96"' not in radar_none


def test_timeline_colored_diffs_aria_pip_overlay_and_os_drawer_sandbox_row() -> None:
    diff_entry = {
        "path": "a.py",
        "status": "modified",
        "unified_diff": "@@ -1 +1 @@\n-old\n+new\n ctx",
    }
    cp = {"checkpoint_id": "cp-1", "step_seq": 1, "label": "init", "tree_digest": "sha256:abc"}
    with page_chrome_context({"runs": [{"run_id": "run-1"}, {"run_id": "run-2"}]}):
        tl = render_timeline_html(
            "run-1",
            [cp],
            selected={
                "node": cp,
                "verified": True,
                "files": ["a.py"],
                "diffs": [diff_entry],
            },
        )
        pip = render_pip_html((), ())
    assert 'role="listitem"' in tl and 'aria-pressed="true"' in tl
    assert "diff-line diff-hunk" in tl
    assert "diff-line diff-add" in tl and "diff-line diff-del" in tl
    assert 'data-copy-text="sha256:abc"' in tl
    assert "run-2" in tl

    assert 'id="pip-expand-modal"' in pip and 'data-ui-state="closed"' in pip
    assert 'id="pip-modal-img"' in pip and " hidden>" in pip
    assert "run-2" in pip

    drawer = render_os_drawer({
        "run_id": "run-1",
        "guardrails": {"armed_count": 4},
        "sandbox": {"run_isolation_tier": "tier_1_microvm", "unavailable_count": 2},
    })
    assert 'id="os-blast-radius-row"' in drawer
    assert 'id="blast-radius-radar"' not in drawer
    assert 'id="os-sandbox-posture-row"' in drawer
    assert "2 unavailable" in drawer


def test_static_js_invariants_theme_init_and_zero_innerhtml() -> None:
    theme_init = (_STATIC_DIR / "theme-init.js").read_bytes()
    assert len(theme_init) < 250
    for asset in (
        "theme-init.js",
        "evals-panel.js",
        "favicon-raildeck.svg",
        "logo-raildeck-mark-dark.svg",
        "logo-raildeck-mark-light.svg",
    ):
        assert asset in ROUTE_STATIC_ASSETS
    for svg_name in (
        "favicon-raildeck.svg",
        "logo-raildeck-mark-dark.svg",
        "logo-raildeck-mark-light.svg",
    ):
        assert (_STATIC_DIR / svg_name).is_file()

    for js_name in (
        "live-studio.js",
        "charts-live.js",
        "ui-behaviors.js",
        "governance-panel.js",
        "os-drawer.js",
        "deck-boot.js",
        "timeline-panel.js",
        "theme-init.js",
    ):
        src = (_STATIC_DIR / js_name).read_text(encoding="utf-8")
        assert "innerHTML" not in src, f"Forbidden innerHTML in {js_name}"

    live_src = (_STATIC_DIR / "live-studio.js").read_text(encoding="utf-8")
    assert 'CustomEvent("rdk:outbox-event"' in live_src
    assert 'classList.toggle("pill-critical"' in live_src
    assert "RECONNECT_MAX_MS" in live_src

    charts_src = (_STATIC_DIR / "charts-live.js").read_text(encoding="utf-8")
    assert "createElementNS" in charts_src
    assert "patchPlot1StageVelocity" in charts_src
    assert "patchPlot2TokenBurn" in charts_src
    assert "patchPlot3ValidationTrend" in charts_src

    ui_src = (_STATIC_DIR / "ui-behaviors.js").read_text(encoding="utf-8")
    assert "history.replaceState" in ui_src
    assert "data-copy-text" in ui_src
    assert 'window.addEventListener("storage"' in ui_src
    assert '"/evals"' in ui_src

    gov_src = (_STATIC_DIR / "governance-panel.js").read_text(encoding="utf-8")
    assert "renderListError" in gov_src and '"Retry"' in gov_src

    os_src = (_STATIC_DIR / "os-drawer.js").read_text(encoding="utf-8")
    assert 'import { createOverlayDismiss } from "/static/ui-behaviors.js"' in os_src
    assert "OS summary unavailable" in os_src


async def test_pages_v11_evals_and_shared_context_on_secondary_routes(tmp_path: Path) -> None:
    hub = HubServer(tmp_path)
    try:
        tasks = TaskStore(hub.db)
        for rid in ("run-ctx-1", "run-ctx-2"):
            tasks.create_run(
                Run(
                    run_id=rid,
                    workspace_root=str(tmp_path),
                    spec_digest=f"sha256:{rid}",
                    stage="07-code",
                    autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
                    state=TaskState.RUNNING,
                )
            )
        code = hub.issue_launch_code()
        login = await hub.handle_http_request(
            HttpRequest("GET", "/auth/launch", {"host": "127.0.0.1:8770"}, query={"code": [code]})
        )
        cookie = login.headers["Set-Cookie"].split(";", maxsplit=1)[0]
        hdrs = {"host": "127.0.0.1:8770", "cookie": cookie}

        for path in ("/evals", "/workspace", "/timeline", "/arena", "/pip"):
            resp = await hub.handle_http_request(HttpRequest("GET", path, hdrs))
            assert resp.status_code == 200, f"{path} returned {resp.status_code}"
            html = resp.body.decode("utf-8")
            assert "run-ctx-1" in html and "run-ctx-2" in html, f"{path} missing run options"
            assert 'id="rdk-os-drawer"' in html
            assert 'href="/evals' in html

        for asset, mime in (
            ("favicon-raildeck.svg", "image/svg+xml; charset=utf-8"),
            ("logo-raildeck-mark-dark.svg", "image/svg+xml; charset=utf-8"),
            ("logo-raildeck-mark-light.svg", "image/svg+xml; charset=utf-8"),
            ("theme-init.js", "application/javascript; charset=utf-8"),
            ("rdk-deck.css", "text/css; charset=utf-8"),
        ):
            r = await hub.handle_http_request(HttpRequest("GET", f"/static/{asset}", hdrs))
            assert r.status_code == 200, f"/static/{asset} returned {r.status_code}"
            assert r.content_type == mime
            assert r.headers.get("X-Content-Type-Options") == "nosniff"

        fav = await hub.handle_http_request(HttpRequest("GET", "/favicon.ico", hdrs))
        assert fav.status_code == 200
        assert fav.content_type == "image/svg+xml; charset=utf-8"
        assert fav.headers.get("X-Content-Type-Options") == "nosniff"
    finally:
        hub.close()


def test_icons_sheet_zero_dingbats_52px_chrome_and_split_layout_css() -> None:
    from raildeck.surfaces.hub.ui._icons import ICON_PATHS, build_icons_css, render_icon
    from raildeck.surfaces.hub.ui.os_drawer import render_os_topbar_pills

    required_icons = (
        "cube", "grid", "bell", "cpu", "folder", "shield-check", "gauge", "flask",
        "search", "sun", "moon", "key", "shield", "menu", "chevron-right", "copy", "check", "alert",
    )
    for name in required_icons:
        assert name in ICON_PATHS
        rendered = render(render_icon(name))
        assert rendered == f'<span class="rdk-ico" data-ico="{name}" aria-hidden="true"></span>'

    icons_css = build_icons_css()
    assert "<svg" not in icons_css
    assert "%3Csvg" in icons_css

    css = build_deck_css()
    for token in (
        "--rail-w:220px",
        "--topbar-h:52px",
        "--line-subtle:",
        "--line-default:",
        "--edge-top:",
        ".rdk-ide-split",
        ".rdk-master-detail",
        ".rdk-probe-grid-3x2",
        ".rdk-channel-strip",
        ".rdk-milestone-stepper",
        "overscroll-behavior:contain",
    ):
        assert token in css, f"Missing Phase 2 CSS token/class: {token}"

    cfg = ChromeConfig(
        active_path="/",
        title="Overview — run-alpha",
        run_id="run-alpha",
        runs=(
            {"run_id": "run-alpha", "synthetic": False},
            {"run_id": "redteam-shadow", "synthetic": True},
        ),
        has_studio3d=True,
    )
    html = render_chrome_page(cfg)
    assert "<h1 class=\"t-md\">Overview</h1>" in html
    assert "Overview — run-alpha</h1>" not in html
    assert "redteam-shadow [audit]" in html
    assert 'class="rdk-status-cluster"' in html
    assert 'class="rdk-rail-footer"' in html
    forbidden_glyphs = (
        "■", "⚑", "○", "▤", "⊞", "◇", "◈", "▣",
        "◎", "⛨", "⟐", "⚿", "🔓", "🛡", "🔔", "☰",
    )
    for forbidden in forbidden_glyphs:
        assert forbidden not in html, f"Forbidden dingbat/tofu {forbidden!r} found in chrome"

    zero_pills = render_os_topbar_pills(
        {"guardrails": {"armed_count": 0}, "needs_decision": {"total_count": 0}}
    )
    assert 'id="os-actions-pill" class="pill badge-neutral"' in zero_pills
    assert 'id="os-guardrails-pill" class="pill badge-neutral"' in zero_pills


async def test_backend_default_run_selection_evidence_acl_and_outbox_chain(tmp_path: Path) -> None:
    import json

    from raildeck.contracts import AgentRole, EvidenceAuthority, EvidenceRecord, Task, utc_now
    from raildeck.kernel.evidence import AccessScope, EvidenceStore
    from raildeck.kernel.outbox import OutboxEventInput
    from raildeck.surfaces.hub.projection import (
        build_projection,
        list_runs_summary,
        resolve_latest_run_id,
    )
    from raildeck.surfaces.hub.ui.studio2d import map_stage_to_room, normalize_stage_id

    assert map_stage_to_room("redteam_shadow", "redteam") == "govern"
    assert map_stage_to_room("", "redteam") == "govern"
    assert normalize_stage_id("redteam_shadow", "redteam") == "12-security-threat-model"
    assert normalize_stage_id("", "redteam") == "12-security-threat-model"
    assert normalize_stage_id("release", "redteam") == "09-deployment"

    hub = HubServer(tmp_path)
    try:
        tasks = TaskStore(hub.db, outbox=hub.stores.outbox)
        # Only synthetic run exists -> fallback returns redteam-shadow.
        tasks.create_run(
            Run(
                run_id="redteam-shadow",
                workspace_root=str(tmp_path),
                spec_digest="a" * 64,
                stage="redteam_shadow",
                state=TaskState.SUCCEEDED,
            )
        )
        assert resolve_latest_run_id(hub.db) == "redteam-shadow"

        # Real SDLC run exists -> preferred over synthetic even when synthetic updated later.
        tasks.create_run(
            Run(
                run_id="run-real-1",
                workspace_root=str(tmp_path),
                spec_digest="b" * 64,
                stage="07-code",
                state=TaskState.RUNNING,
            )
        )
        tasks.create_task(
            Task(
                task_id="t-1",
                run_id="run-real-1",
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Build core",
                state=TaskState.INPUT_REQUIRED,
                depends_on=("t-0",),
                suspension_kind="approval_gate",
            )
        )
        with hub.db.transaction() as conn:
            conn.execute(
                "UPDATE runs SET updated_at = '2099-01-01T00:00:00+00:00' WHERE run_id = ?",
                ("redteam-shadow",),
            )
        assert resolve_latest_run_id(hub.db) == "run-real-1"

        summary = {r["run_id"]: r for r in list_runs_summary(hub.db)}
        assert summary["redteam-shadow"]["synthetic"] is True
        assert summary["run-real-1"]["synthetic"] is False

        proj, _ = build_projection(hub.db)
        assert proj["run_id"] == "run-real-1"
        assert proj["desks"][0]["depends_on"] == ["t-0"]
        assert proj["desks"][0]["suspension_kind"] == "approval_gate"

        ev_store = EvidenceStore(hub.db.path.parent / "evidence", db=hub.db)
        ev_store.put_record(
            EvidenceRecord(
                subject={"run_id": "run-real-1"},
                provider="raildeck.test",
                predicate_type="raildeck.test.v1",
                operation="check",
                parameters={},
                normalized_result={"ok": True},
                authority=EvidenceAuthority.CONTROLLED_REPLAY,
                recorded_at=utc_now(),
            ),
            run_id="run-real-1",
            scope=AccessScope(visibility="validator_only", owner_role="validator"),
        )
        hub.stores.outbox.append(
            OutboxEventInput(
                run_id="run-real-1",
                task_id="t-1",
                event_type="task.note",
                actor="builder",
                payload={"ok": True},
            )
        )

        code = hub.issue_launch_code()
        login = await hub.handle_http_request(
            HttpRequest("GET", "/auth/launch", {"host": "127.0.0.1:8770"}, query={"code": [code]})
        )
        cookie = login.headers["Set-Cookie"].split(";", maxsplit=1)[0]
        hdrs = {"host": "127.0.0.1:8770", "cookie": cookie}

        runs_resp = await hub.handle_http_request(HttpRequest("GET", "/api/runs", hdrs))
        assert json.loads(runs_resp.body)["latest_run_id"] == "run-real-1"

        ev_resp = await hub.handle_http_request(HttpRequest("GET", "/api/evidence", hdrs))
        ev_data = json.loads(ev_resp.body)
        assert ev_data["run_id"] == "run-real-1"
        assert ev_data["evidence"][0]["visibility"] == "validator_only"
        assert ev_data["evidence"][0]["owner_role"] == "validator"

        sec_resp = await hub.handle_http_request(HttpRequest("GET", "/api/security", hdrs))
        sec_data = json.loads(sec_resp.body)
        assert sec_data["outbox_chain"]["ok"] is True
        assert sec_data["outbox_chain"]["verified"] is True
        assert sec_data["outbox_chain"]["event_count"] >= 1
    finally:
        hub.close()


async def test_redteam_workspace_shadow_fallback_for_sdlc_run(tmp_path: Path) -> None:
    import json

    from raildeck.contracts import EvidenceAuthority, EvidenceRecord, utc_now
    from raildeck.kernel.evidence import EvidenceStore

    hub = HubServer(tmp_path)
    try:
        tasks = TaskStore(hub.db, outbox=hub.stores.outbox)
        tasks.create_run(
            Run(
                run_id="redteam-shadow",
                workspace_root=str(tmp_path),
                spec_digest="a" * 64,
                stage="redteam_shadow",
                state=TaskState.SUCCEEDED,
            )
        )
        tasks.create_run(
            Run(
                run_id="run-sdlc-1",
                workspace_root=str(tmp_path),
                spec_digest="b" * 64,
                stage="07-code",
                state=TaskState.RUNNING,
            )
        )
        ev_store = EvidenceStore(hub.db.path.parent / "evidence", db=hub.db)
        ev_store.put_record(
            EvidenceRecord(
                subject={"run_id": "redteam-shadow", "probe_id": "policy_bypass"},
                provider="raildeck.runtime.redteam",
                predicate_type="raildeck.redteam.probe.v1",
                operation="policy_bypass",
                parameters={"role": "redteam"},
                normalized_result={"checks": 3, "escapes": 0, "passed": True},
                authority=EvidenceAuthority.CONTROLLED_REPLAY,
                recorded_at=utc_now(),
            ),
            run_id="redteam-shadow",
        )
        code = hub.issue_launch_code()
        login = await hub.handle_http_request(
            HttpRequest("GET", "/auth/launch", {"host": "127.0.0.1:8770"}, query={"code": [code]})
        )
        cookie = login.headers["Set-Cookie"].split(";", maxsplit=1)[0]
        hdrs = {"host": "127.0.0.1:8770", "cookie": cookie}

        rt_resp = await hub.handle_http_request(
            HttpRequest("GET", "/api/redteam", hdrs, query={"run_id": ["run-sdlc-1"]})
        )
        rt_data = json.loads(rt_resp.body)
        assert rt_data["scope"] == "workspace_shadow"
        assert rt_data["run_id"] == "redteam-shadow"
        assert rt_data["requested_run_id"] == "run-sdlc-1"
        assert rt_data["probe_records_count"] == 1
    finally:
        hub.close()
