"""Unit tests for the standalone optional raildeck-studio3d package (v3 8-room office)."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

from raildeck_studio3d import (
    STUDIO3D_SCHEMA_VERSION,
    build_scene_graph,
    render_studio3d_html,
)

PACKAGE_ROOT = Path(__file__).resolve().parents[1]

EXPECTED_ROOM_IDS = [
    "skills_library",
    "orchestrator_hq",
    "governance",
    "evidence_vault",
    "pipeline_spine",
    "builder_bullpen",
    "validator_lab",
    "reception_inbox",
]


def _sample_projection(*, connected: bool = True) -> dict[str, Any]:
    return {
        "run_id": "run-phase7-001",
        "last_outbox_seq": 42,
        "run_state": "running",
        "autonomy_level": "supervised_writes",
        "enforcement_tier": "tier_1_kernel",
        "connected": connected,
        "evidence_count": 7,
        "drift_status": "clean",
        "drift_findings": 0,
        "decision_queue": [
            {
                "question_id": "dor-01",
                "stage": "04-planning",
                "question": "Confirm target SLA?",
                "blocking": True,
                "answer": None,
            }
        ],
        "desks": [
            {
                "task_id": "task-build-1",
                "role": "builder",
                "stage": "07-code",
                "previous_stage": "06-architecture",
                "state": "running",
                "active_attempt": 1,
                "blast_radius": "medium",
                "last_event_seq": 40,
            },
            {
                "task_id": "task-build-2",
                "role": "builder",
                "stage": "build",
                "state": "input_required",
                "active_attempt": 2,
                "blast_radius": "high",
                "last_event_seq": 41,
            },
            {
                "task_id": "task-val-1",
                "role": "validator",
                "stage": "08-testing",
                "state": "validating",
                "active_attempt": 1,
                "blast_radius": "none",
                "last_event_seq": 42,
            },
        ],
        "pending_approvals": [
            "G2-security-review",
            {"gate_id": "G3-release", "stage": "09-deployment"},
        ],
    }


def test_build_scene_graph_8_rooms_15_stages_8_missions_and_corridors() -> None:
    proj_a = _sample_projection()
    proj_b = _sample_projection()
    proj_b["desks"] = list(reversed(proj_b["desks"]))

    scene_a = build_scene_graph(proj_a)
    scene_b = build_scene_graph(proj_b)

    assert STUDIO3D_SCHEMA_VERSION == 2
    assert scene_a == scene_b
    assert scene_a["schema_version"] == 2
    assert scene_a["floor"] == {"width": 36.0, "depth": 26.0, "wall_height": 4.2}

    # Canonical 8 rooms inside 36x26 footprint with non-overlapping bounds.
    rooms = scene_a["rooms"]
    assert [room["id"] for room in rooms] == EXPECTED_ROOM_IDS
    room_by_id = {room["id"]: room for room in rooms}
    assert room_by_id["validator_lab"]["glass_partition"] is True
    assert room_by_id["validator_lab"]["read_only"] is True
    for room in rooms:
        b = room["bounds"]
        assert 0.0 <= b["x"] < b["x"] + b["w"] <= 36.0
        assert 0.0 <= b["z"] < b["z"] + b["d"] <= 26.0

    # Canonical 15 stages with personas.
    stages = scene_a["stages"]
    assert len(stages) == 15
    assert stages[0]["id"] == "00-environment"
    assert stages[0]["persona"] == "DevOps Engineer"
    assert stages[7]["id"] == "07-code"
    assert stages[7]["persona"] == "Senior Developer"
    assert stages[7]["state"] == "running"
    assert stages[-1]["id"] == "14-cost-estimation"
    assert stages[-1]["persona"] == "FinOps Analyst"

    # Canonical 8 delivery mission boards.
    missions = scene_a["missions"]
    assert len(missions) == 8
    assert [m["code"] for m in missions] == [f"{i:03d}" for i in range(1, 9)]
    mission_by_code = {m["code"]: m for m in missions}
    assert mission_by_code["004"]["status"] == "active"
    assert mission_by_code["005"]["status"] == "active"

    # Deterministic corridor waypoint graph + room-to-room transition routes.
    cp = scene_a["corridor_paths"]
    assert len(cp["room_doors"]) == 8
    assert len(cp["edges"]) >= 16
    assert len(cp["routes"]["builder_bullpen->validator_lab"]) >= 3
    by_id = {d["task_id"]: d for d in scene_a["desks"]}
    assert len(by_id["task-build-1"]["corridor_route"]) >= 2
    assert by_id["task-build-2"]["corridor_route"] == []


def test_governance_vault_humans_at_gates_and_glb_manifest() -> None:
    scene = build_scene_graph(_sample_projection())
    by_id = {d["task_id"]: d for d in scene["desks"]}

    # Desk positions bounded, distinct in Builder Bullpen, priority ordering intact.
    bullpen_pos = [
        (d["position"]["x"], d["position"]["z"])
        for d in scene["desks"]
        if d["room_id"] == "builder_bullpen"
    ]
    assert len(bullpen_pos) == 2
    assert bullpen_pos[0] != bullpen_pos[1]
    assert by_id["task-build-2"]["label"]["priority"] > by_id["task-val-1"]["label"]["priority"]
    assert by_id["task-val-1"]["label"]["priority"] > by_id["task-build-1"]["label"]["priority"]
    assert by_id["task-build-1"]["blast_halo"]["visible"] is True
    assert by_id["task-val-1"]["blast_halo"]["visible"] is False

    # Governance room (G0-G4, G-action, DoR), Evidence Vault, Humans at the Gates, GLB hook.
    assert [s["gate_id"] for s in scene["shackles"]] == ["G2-security-review", "G3-release"]
    gate_ids = [g["gate_id"] for g in scene["governance"]["gates"]]
    assert gate_ids == ["G0", "G1", "G2", "G3", "G4", "G-action"]
    assert scene["governance"]["blocking_dor_count"] == 1
    assert scene["evidence_vault"]["permissions"] == "0400"
    assert scene["evidence_vault"]["hash_algorithm"] == "SHA-256"
    assert scene["evidence_vault"]["blob_count"] == 7
    assert scene["evidence_vault"]["drift_status"] == "clean"

    humans = scene["human_approvers"]
    assert len(humans) == 3  # 2 pending gates + 1 blocking DoR question
    assert all(h["room_id"] == "orchestrator_hq" for h in humans)
    assert all(h["animated"] is False for h in humans)

    manifest = scene["glb_manifest"]
    assert manifest["bundle_status"] == "deferred_phase_8"
    assert len(manifest["slots"]) == 6
    assert all(slot["bundled"] is False for slot in manifest["slots"])
    assert {slot["slot"] for slot in manifest["slots"]} == {
        "manager",
        "worker",
        "librarian",
        "manager-desk",
        "manager-chair",
        "human-approver",
    }


def test_no_fake_activity_freezes_on_disconnect() -> None:
    live_scene = build_scene_graph(_sample_projection(connected=True))
    frozen_scene = build_scene_graph(_sample_projection(connected=False))

    assert live_scene["frozen"] is False
    assert any(d["avatar"]["animated"] for d in live_scene["desks"])
    assert any(d["corridor_route"] for d in live_scene["desks"])

    assert frozen_scene["frozen"] is True
    assert all(d["avatar"]["animated"] is False for d in frozen_scene["desks"])
    assert all(d["avatar"]["pose"] == "frozen" for d in frozen_scene["desks"])
    assert all(d["corridor_route"] == [] for d in frozen_scene["desks"])
    assert all(h["frozen"] is True for h in frozen_scene["human_approvers"])

    frozen_html = render_studio3d_html(projection=_sample_projection(connected=False))
    assert 'data-connection="disconnected"' in frozen_html
    assert 'data-frozen="true"' in frozen_html
    assert 'id="freeze-banner"' in frozen_html
    assert 'data-no-fake-activity="true">DISCONNECTED' in frozen_html

    live_html = render_studio3d_html(projection=_sample_projection(connected=True))
    assert 'data-connection="connected"' in live_html
    assert 'data-frozen="false"' in live_html
    assert 'data-no-fake-activity="true" hidden>' in live_html


def test_semantic_mirror_before_canvas_and_core_renderer_features() -> None:
    rendered = render_studio3d_html(projection=_sample_projection())
    mirror_pos = rendered.index('id="semantic-studio"')
    canvas_pos = rendered.index("<canvas")
    assert mirror_pos < canvas_pos

    # Offline-only: zero external CDN links, zero localStorage, zero CSS @keyframes.
    assert "http://" not in rendered
    assert "https://" not in rendered
    assert "localStorage" not in rendered
    assert "@keyframes" not in rendered

    # WebGL2 cutaway + 2D isometric fallback + label culling + camera modes + corridor walk.
    assert '<script defer src="/api/studio3d/client/fallback.js"></script>' in rendered
    fallback_src = (
        PACKAGE_ROOT / "src" / "raildeck_studio3d" / "client" / "fallback.js"
    ).read_text(encoding="utf-8")
    assert 'getContext("webgl2"' in fallback_src
    assert "#version 300 es" in fallback_src
    assert "render2DIsometric" in fallback_src
    assert "function cullLabels(" in fallback_src
    assert "function findCorridorRoute(" in fallback_src
    assert "function startWalk(" in fallback_src
    for mode in ("overview", "follow", "cinema", "top-down"):
        assert f'data-camera-mode="{mode}"' in rendered


def test_xss_and_script_breakout_escaping() -> None:
    payload = '</script><img src=x onerror="alert(1)">'
    proj = _sample_projection()
    proj["run_id"] = payload
    proj["drift_status"] = payload
    proj["desks"][0]["task_id"] = payload
    proj["pending_approvals"] = [payload]

    rendered = render_studio3d_html(
        projection=proj,
        hub_ws_path="javascript:alert(1)</script>",
    )

    assert "<img src=x" not in rendered
    assert "javascript:alert(1)" not in rendered
    assert r"\u003c\/script\u003e" in rendered

    match = re.search(
        r'<script id="studio3d-scene" type="application/json">(.*?)</script>',
        rendered,
        flags=re.DOTALL,
    )
    assert match is not None
    raw_json = match.group(1)
    assert "</script>" not in raw_json.lower()
    decoded = json.loads(raw_json)
    assert decoded["run_id"] == payload


def test_run_scoped_ws_path_and_string_pending_guard() -> None:
    proj = _sample_projection()
    proj["pending_approvals"] = "G2"
    proj["decision_queue"] = []
    scene = build_scene_graph(proj)
    assert scene["shackles"] == []
    assert scene["human_approvers"] == []

    ws_url = "/ws/events?run_id=run-1&after_seq=5"
    rendered = render_studio3d_html(projection=proj, hub_ws_path=ws_url)
    match = re.search(
        r'<script id="studio3d-ws-path" type="application/json">(.*?)</script>',
        rendered,
        flags=re.DOTALL,
    )
    assert match is not None
    assert json.loads(match.group(1)) == ws_url

    # Protocol-relative URLs must still fall back to /ws/events.
    evil = render_studio3d_html(projection=proj, hub_ws_path="//evil.example/ws")
    evil_match = re.search(
        r'<script id="studio3d-ws-path" type="application/json">(.*?)</script>',
        evil,
        flags=re.DOTALL,
    )
    assert evil_match is not None
    assert json.loads(evil_match.group(1)) == "/ws/events"


def test_standalone_wheel_builds_under_512_kib_with_vendored_three(tmp_path: Path) -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "build",
            "--wheel",
            "--no-isolation",
            "--outdir",
            str(tmp_path),
            str(PACKAGE_ROOT),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    wheels = list(tmp_path.glob("raildeck_studio3d-*.whl"))
    assert len(wheels) == 1
    wheel_path = wheels[0]
    assert wheel_path.stat().st_size < 512 * 1024

    with zipfile.ZipFile(wheel_path) as archive:
        names = set(archive.namelist())
    assert "raildeck_studio3d/__init__.py" in names
    assert "raildeck_studio3d/catalog.py" in names
    assert "raildeck_studio3d/client_assets.py" in names
    assert "raildeck_studio3d/client_events.py" in names
    assert "raildeck_studio3d/scene.py" in names
    assert "raildeck_studio3d/renderer.py" in names
    assert "raildeck_studio3d/client/fallback.js" in names
    for vendor_file in (
        "three.module.min.js",
        "three.core.min.js",
        "GLTFLoader.js",
        "SkeletonUtils.js",
        "OrbitControls.js",
        "BufferGeometryUtils.js",
        "LICENSE",
    ):
        assert f"raildeck_studio3d/vendor/three/{vendor_file}" in names
    assert not any(name.startswith("raildeck/") for name in names)


def test_v3_interactive_nav_workspace_missions_humans_and_live_ws() -> None:
    proj = _sample_projection(connected=True)
    proj["desks"][0]["title"] = "Build Widget Engine"
    scene = build_scene_graph(proj)
    assert "top-down" in scene["camera_modes"]
    by_id = {d["task_id"]: d for d in scene["desks"]}
    assert by_id["task-build-1"]["title"] == "Build Widget Engine"

    rendered = render_studio3d_html(projection=proj)
    assert len(rendered.encode("utf-8")) < 60_000

    # Unified calm 6-page workspace navigation + Studio 3D + clean CSP + zero #NNN tags.
    nav_paths = (
        'href="/"',
        'href="/studio3d"',
        'href="/inbox"',
        'href="/agents"',
        'href="/workspace"',
        'href="/audit"',
        'href="/spend"',
    )
    for path in nav_paths:
        assert path in rendered
    assert "ws://[::1]:*" not in rendered
    assert "connect-src 'self' ws: wss: blob:;" in rendered
    assert not re.search(r"#\d{3}\b", rendered.split("<script", 1)[0])

    # SSR KPI cost formatting matches hud-inspector.js for unpriced and mixed priced+unpriced.
    proj_unp = _sample_projection(connected=True)
    proj_unp["metrics"] = {"priced_cost_usd": None, "unpriced_entries": 3, "open_gates": 2}
    html_unp = render_studio3d_html(projection=proj_unp)
    assert "Cost: unpriced (3)" in html_unp
    assert "Gates: 2" in html_unp

    proj_mix = _sample_projection(connected=True)
    proj_mix["metrics"] = {"priced_cost_usd": "0.0125", "unpriced_entries": 2, "open_gates": 1}
    assert "Cost: $0.0125 (+2 unpriced)" in render_studio3d_html(projection=proj_mix)
    assert 'id="studio3d-theme-toggle"' in rendered
    assert 'html[data-theme="light"]' in rendered
    fallback_src = (
        PACKAGE_ROOT / "src" / "raildeck_studio3d" / "client" / "fallback.js"
    ).read_text(encoding="utf-8")
    assert "sessionStorage" in fallback_src
    assert '<script defer src="/api/studio3d/client/fallback.js"></script>' in rendered

    # Mission boards, Humans at the Gates, camera presets, orbit/pan/zoom, drawer, live WS sync.
    assert 'id="studio3d-missions"' in rendered
    assert 'data-mission-id="001-product-clarification"' in rendered
    assert 'data-mission-id="008-release-readiness"' in rendered
    assert 'id="studio3d-humans"' in rendered
    assert "Human Approver · G2-security-review" in rendered
    assert 'id="studio3d-reset-view"' in rendered
    assert 'id="desk-inspector"' in rendered
    assert "function openDeskInspector(" in fallback_src
    assert "function openRoomInspector(" in fallback_src
    assert "function openMissionInspector(" in fallback_src
    assert "function applyLiveEvent(" in fallback_src
    assert "function renderMirrorRows(" in fallback_src
    assert "approval.input_required" in fallback_src
    assert "approval.recorded" in fallback_src
    assert 'addEventListener("wheel"' in fallback_src
    assert 'addEventListener("pointerdown"' in fallback_src


def test_phase17_importmap_csrf_zero_tpose_and_vendor_route_jail(tmp_path: Path) -> None:
    proj = _sample_projection(connected=True)
    proj["csrf_hint"] = "csrf-test-token"
    proj["revision"] = 7
    rendered = render_studio3d_html(projection=proj)

    # Importmap maps vendored Three.js ESM cleanly with zero external URLs.
    im_match = re.search(
        r'<script type="importmap"(?: nonce="[^"]+")?>(.*?)</script>', rendered, flags=re.DOTALL
    )
    assert im_match is not None
    importmap = json.loads(im_match.group(1))
    assert importmap["imports"]["three"] == "/api/studio3d/vendor/three.module.min.js"
    assert importmap["imports"]["three/addons/"] == "/api/studio3d/vendor/"

    # CSRF alignment + shared OS chrome hooks.
    assert '<meta name="rdk-csrf-hint" content="csrf-test-token">' in rendered
    assert 'data-csrf-hint="csrf-test-token"' in rendered
    assert 'data-run-id="run-phase7-001"' in rendered
    assert 'data-revision="7"' in rendered
    assert 'id="rdk-os-drawer"' in rendered
    assert 'id="approver-modal"' in rendered
    assert 'data-open-os-drawer="guardrails"' in rendered
    assert 'data-open-os-drawer="decisions"' in rendered

    # Cast clip contract: NEVER pick TURN_ANIM, initialize Frame-0 pose before render.
    client_dir = PACKAGE_ROOT / "src" / "raildeck_studio3d" / "client"
    cast_src = (client_dir / "cast-assets.js").read_text(encoding="utf-8")
    assert "IDLE_SASSY" in cast_src
    assert "forbiddenClips: Object.freeze(['TURN_ANIM'])" in cast_src
    assert "zeroTPoseInitialized: true" in cast_src
    assert "mixer.update(0)" in cast_src

    # Syntax-check every Studio3D client ESM module with node --check when node is available.
    js_files = sorted(client_dir.glob("*.js"))
    assert len(js_files) == 11
    node_probe = subprocess.run(["node", "--version"], check=False, capture_output=True, text=True)
    if node_probe.returncode == 0:
        for js_file in js_files:
            chk = subprocess.run(
                ["node", "--check", str(js_file)], check=False, capture_output=True
            )
            assert chk.returncode == 0, f"node --check failed for {js_file}: {chk.stderr.decode()}"

    # Hub /api/studio3d/vendor/{name} strict allowlist + path-traversal 404 jail.
    repo_root = PACKAGE_ROOT.parents[1]
    if str(repo_root / "src") not in sys.path:
        sys.path.insert(0, str(repo_root / "src"))
    from raildeck.surfaces.hub.routes import HttpRequest
    from raildeck.surfaces.hub.routes.studio3d import _route_vendor_asset

    for allowed in (
        "three.module.min.js",
        "three.core.min.js",
        "GLTFLoader.js",
        "SkeletonUtils.js",
        "OrbitControls.js",
        "BufferGeometryUtils.js",
    ):
        req = HttpRequest(
            method="GET", path=f"/api/studio3d/vendor/{allowed}",
            query={}, headers={}, body=b"", path_params={"name": allowed},
        )
        resp = _route_vendor_asset(None, req)
        assert resp.status_code == 200
        assert resp.content_type == "application/javascript; charset=utf-8"
        assert "immutable" in resp.headers.get("Cache-Control", "")
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert len(resp.body) > 100

    for blocked in ("LICENSE", "..%2fLICENSE", "../boot.js", "unknown.js", ""):
        req = HttpRequest(
            method="GET", path=f"/api/studio3d/vendor/{blocked}",
            query={}, headers={}, body=b"", path_params={"name": blocked},
        )
        resp = _route_vendor_asset(None, req)
        assert resp.status_code == 404, f"Expected 404 for vendor/{blocked}"


def test_wave_d_studio3d_strict_csp_and_fallback_route() -> None:
    proj = _sample_projection(connected=True)
    rendered = render_studio3d_html(projection=proj)
    csp_match = re.search(
        r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', rendered
    )
    assert csp_match is not None
    script_src = next(
        (p.strip() for p in csp_match.group(1).split(";") if p.strip().startswith("script-src ")),
        "",
    )
    assert "'self'" in script_src and "'sha256-" in script_src
    assert "'unsafe-inline'" not in script_src

    nonced = render_studio3d_html(projection=proj, csp_nonce="nonce-unit-test-123")
    assert '<script type="importmap" nonce="nonce-unit-test-123">' in nonced
    assert "'nonce-nonce-unit-test-123'" in nonced
    nonced_csp = re.search(
        r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', nonced
    )
    assert nonced_csp is not None
    assert "'unsafe-inline'" not in nonced_csp.group(1).split("style-src")[0]

    repo_root = PACKAGE_ROOT.parents[1]
    if str(repo_root / "src") not in sys.path:
        sys.path.insert(0, str(repo_root / "src"))
    from raildeck.surfaces.hub.routes import HttpRequest
    from raildeck.surfaces.hub.routes.studio3d import _route_client_asset

    fb_req = HttpRequest(
        method="GET",
        path="/api/studio3d/client/fallback.js",
        query={},
        headers={},
        body=b"",
        path_params={"name": "fallback.js"},
    )
    fb_resp = _route_client_asset(None, fb_req)
    assert fb_resp.status_code == 200
    assert fb_resp.content_type == "application/javascript; charset=utf-8"
    assert b"__rdkStudio3dBootFallback" in fb_resp.body
