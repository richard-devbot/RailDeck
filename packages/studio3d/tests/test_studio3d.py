"""Unit tests for the standalone optional raildeck-studio3d package."""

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


def _sample_projection(*, connected: bool = True) -> dict[str, Any]:
    return {
        "run_id": "run-phase3-001",
        "last_outbox_seq": 42,
        "run_state": "running",
        "autonomy_level": "supervised_writes",
        "enforcement_tier": "tier_1_kernel",
        "connected": connected,
        "desks": [
            {
                "task_id": "task-build-1",
                "role": "builder",
                "stage": "build",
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
                "stage": "validate",
                "state": "validating",
                "active_attempt": 1,
                "blast_radius": "none",
                "last_event_seq": 42,
            },
        ],
        "pending_approvals": ["G2-security-review", {"gate_id": "G3-release", "stage": "release"}],
    }


def test_build_scene_graph_is_deterministic_and_bounded() -> None:
    proj_a = _sample_projection()
    proj_b = _sample_projection()
    proj_b["desks"] = list(reversed(proj_b["desks"]))

    scene_a = build_scene_graph(proj_a)
    scene_b = build_scene_graph(proj_b)

    assert STUDIO3D_SCHEMA_VERSION == 2
    assert scene_a == scene_b
    assert scene_a["schema_version"] == 2
    assert scene_a["floor"] == {"width": 36.0, "depth": 26.0, "wall_height": 4.2}
    room_ids = [room["id"] for room in scene_a["rooms"]]
    assert room_ids == ["plan", "build", "validate", "govern", "evidence", "release"]
    assert len(scene_a["corridors"]) == 7

    build_positions = [
        (d["position"]["x"], d["position"]["z"])
        for d in scene_a["desks"]
        if d["room_id"] == "build"
    ]
    assert len(build_positions) == 2
    assert build_positions[0] != build_positions[1]
    for desk in scene_a["desks"]:
        assert 0.0 <= desk["position"]["x"] <= 36.0
        assert 0.0 <= desk["position"]["z"] <= 26.0

    # Priority ordering: input_required > validating > running
    by_id = {d["task_id"]: d for d in scene_a["desks"]}
    assert by_id["task-build-2"]["label"]["priority"] > by_id["task-val-1"]["label"]["priority"]
    assert by_id["task-val-1"]["label"]["priority"] > by_id["task-build-1"]["label"]["priority"]
    assert by_id["task-build-1"]["blast_halo"]["visible"] is True
    assert by_id["task-val-1"]["blast_halo"]["visible"] is False
    assert [s["gate_id"] for s in scene_a["shackles"]] == ["G2-security-review", "G3-release"]


def test_no_fake_activity_freezes_on_disconnect() -> None:
    live_scene = build_scene_graph(_sample_projection(connected=True))
    frozen_scene = build_scene_graph(_sample_projection(connected=False))

    assert live_scene["frozen"] is False
    assert any(d["avatar"]["animated"] for d in live_scene["desks"])

    assert frozen_scene["frozen"] is True
    assert all(d["avatar"]["animated"] is False for d in frozen_scene["desks"])
    assert all(d["avatar"]["pose"] == "frozen" for d in frozen_scene["desks"])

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

    # Offline-only: zero external CDN links.
    assert "http://" not in rendered
    assert "https://" not in rendered

    # WebGL2 cutaway + 2D isometric fallback + screen-space label culling + camera modes.
    assert 'getContext("webgl2"' in rendered
    assert "#version 300 es" in rendered
    assert "render2DIsometric" in rendered
    assert "function cullLabels(" in rendered
    for mode in ("overview", "follow", "cinema"):
        assert f'data-camera-mode="{mode}"' in rendered


def test_xss_and_script_breakout_escaping() -> None:
    payload = '</script><img src=x onerror="alert(1)">'
    proj = _sample_projection()
    proj["run_id"] = payload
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
    scene = build_scene_graph(proj)
    assert scene["shackles"] == []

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


def test_standalone_wheel_builds_under_100_kib(tmp_path: Path) -> None:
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
    assert wheel_path.stat().st_size < 100 * 1024

    with zipfile.ZipFile(wheel_path) as archive:
        names = set(archive.namelist())
    assert "raildeck_studio3d/__init__.py" in names
    assert "raildeck_studio3d/scene.py" in names
    assert "raildeck_studio3d/renderer.py" in names
    assert not any(name.startswith("raildeck/") for name in names)


def test_phase4_interactive_orbit_pan_zoom_inspector_theme_and_live_ws() -> None:
    proj = _sample_projection(connected=True)
    proj["desks"][0]["title"] = "Build Widget Engine"
    scene = build_scene_graph(proj)
    assert "top-down" in scene["camera_modes"]
    by_id = {d["task_id"]: d for d in scene["desks"]}
    assert by_id["task-build-1"]["title"] == "Build Widget Engine"

    rendered = render_studio3d_html(projection=proj)
    assert len(rendered.encode("utf-8")) < 60_000
    assert "http://" not in rendered and "https://" not in rendered
    assert "localStorage" not in rendered
    assert "@keyframes" not in rendered

    # Unified workspace navigation + light/dark theme toggle.
    nav_paths = ('href="/"', 'href="/studio3d"', 'href="/timeline"', 'href="/arena"', 'href="/pip"')
    for path in nav_paths:
        assert path in rendered
    assert 'id="studio3d-theme-toggle"' in rendered
    assert 'html[data-theme="light"]' in rendered
    assert "sessionStorage" in rendered

    # Camera presets (incl. top-down), Reset View, orbit/pan/zoom, click-a-desk drawer, live WS.
    for mode in ("overview", "follow", "cinema", "top-down"):
        assert f'data-camera-mode="{mode}"' in rendered
    assert 'id="studio3d-reset-view"' in rendered
    assert 'id="desk-inspector"' in rendered
    assert "function openDeskInspector(" in rendered
    assert "function openRoomInspector(" in rendered
    assert "function applyLiveEvent(" in rendered
    assert "function renderMirrorRows(" in rendered
    assert 'addEventListener("wheel"' in rendered
    assert 'addEventListener("pointerdown"' in rendered

