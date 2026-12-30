"""Phase 9 (v1.1.0) live E2E tests for Multi-Page Hub, Agent Trace APIs, and 6-GLB Studio 3D."""

from __future__ import annotations

import asyncio
import importlib
import json
import re
import struct
import sys
from decimal import Decimal
from pathlib import Path

import pytest

from raildeck.contracts import (
    AgentRole,
    Attempt,
    GatePolicy,
    InboxMessage,
    Run,
    Task,
    TaskState,
    UsageEvent,
    ValidationVerdict,
)
from raildeck.contracts.stages import DecisionQuestion
from raildeck.kernel.approvals import ApprovalRequest, ApprovalStore, PrincipalCreate
from raildeck.kernel.decisions import DecisionQueueStore
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.inbox import InboxStore
from raildeck.kernel.metering import MeteringLedger
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore
from raildeck.kernel.tasks import LeaseFence, TaskStore, ValidationOutcomeInput
from raildeck.surfaces.hub.routes import HttpRequest, HttpResponse
from raildeck.surfaces.hub.server import HubServer

REPO_ROOT = Path(__file__).resolve().parents[3]
STUDIO3D_SRC = REPO_ROOT / "packages" / "studio3d" / "src"
REFS_GLB_DIR = REPO_ROOT.parent / "refs" / "SDLC-rstack" / "src" / "observability" / "dashboard" / "ui" / "studio3d" / "models"  # noqa: E501

pytestmark = pytest.mark.integration

_ALL_10_PAGES: tuple[str, ...] = (
    "/studio3d",
    "/",
    "/agents",
    "/decisions",
    "/workspace",
    "/timeline",
    "/arena",
    "/pip",
    "/security",
    "/ops",
)
_ASSET_ATTR_RE = re.compile(r'(?:src|href)="(/[^"]+\.(?:js|css))"')
_SECRET_SAMPLE = "sk-ant-api03-1234567890abcdef1234567890abcdef"


def _make_minimal_glb(tag: str) -> bytes:
    """Build a valid binary glTF 2.0 `.glb` container with JSON + BIN chunks."""
    doc = {
        "asset": {"version": "2.0", "generator": f"raildeck-test-{tag}"},
        "scene": 0,
        "scenes": [{"nodes": [0]}],
        "nodes": [{"name": tag}],
    }
    json_bytes = json.dumps(doc, separators=(",", ":")).encode("utf-8")
    pad = (-len(json_bytes)) % 4
    json_chunk = json_bytes + (b" " * pad)
    bin_chunk = b"\x00" * 4
    total_len = 12 + 8 + len(json_chunk) + 8 + len(bin_chunk)
    return (
        b"glTF"
        + struct.pack("<II", 2, total_len)
        + struct.pack("<II", len(json_chunk), 0x4E4F534A)
        + json_chunk
        + struct.pack("<II", len(bin_chunk), 0x004E4942)
        + bin_chunk
    )


def _req(
    hub: HubServer,
    path: str,
    headers: dict[str, str],
    query: dict[str, list[str]] | None = None,
) -> HttpResponse:
    req = HttpRequest(
        method="GET",
        path=path,
        headers={"host": "127.0.0.1:8770", **headers},
        body=b"",
        query=query or {},
    )
    return asyncio.run(hub.handle_http_request(req))


def _auth_headers(hub: HubServer) -> dict[str, str]:
    code = hub.issue_launch_code()
    resp = _req(hub, "/auth/launch", {}, query={"code": [code]})
    assert resp.status_code == 302
    cookie = resp.headers["Set-Cookie"].split(";", 1)[0]
    return {"cookie": cookie}


def _seed_rich_run(hub: HubServer) -> dict[str, str]:
    run_id = "run-p9-live"
    outbox = OutboxStore(hub.db)
    tasks = TaskStore(hub.db, outbox=outbox)
    approvals = ApprovalStore(hub.db, outbox=outbox)
    decisions = DecisionQueueStore(hub.db, outbox=outbox)
    inbox = InboxStore(hub.db, outbox=outbox)
    ev_store = EvidenceStore(hub.db.path.parent / "evidence", db=hub.db)
    metering = MeteringLedger(hub.db)

    tasks.create_run(
        Run(
            run_id=run_id,
            workspace_root=str(hub.workspace_root),
            spec_digest="a" * 64,
            stage="07-code",
            state=TaskState.RUNNING,
            revision=4,
        )
    )
    tasks.create_tasks(
        (
            Task(
                task_id="t-plan",
                run_id=run_id,
                stage="04-planning",
                role=AgentRole.ORCHESTRATOR,
                title="Lock delivery plan",
                state=TaskState.SUCCEEDED,
            ),
            Task(
                task_id="t-code",
                run_id=run_id,
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Implement v1.1 API",
                state=TaskState.QUEUED,
                max_content_attempts=3,
            ),
        )
    )
    # Multi-attempt execution on t-code: Attempt 1 fails (priced), Attempt 2 passes (unpriced).
    leased_1 = tasks.lease_task("t-code", "worker-alpha")
    tasks.transition_task(
        "t-code", TaskState.RUNNING, fence=LeaseFence("worker-alpha", leased_1.fencing_epoch)
    )
    tasks.finish_validation_and_schedule_retry(
        ValidationOutcomeInput(
            attempt=Attempt(
                attempt_id="att-1",
                task_id="t-code",
                run_id=run_id,
                fencing_epoch=leased_1.fencing_epoch,
                content_attempt_count=1,
                agent_exec_ms=1200,
                human_wait_ms=300,
                cost_usd=Decimal("0.0125"),
                input_tokens=1500,
                output_tokens=400,
                verdict=ValidationVerdict.FAIL,
                failure_signature="AssertionError: expected 42",
            ),
            lease_owner="worker-alpha",
            actor="validator-1",
        )
    )
    leased_2 = tasks.lease_task("t-code", "worker-alpha")
    tasks.transition_task(
        "t-code", TaskState.RUNNING, fence=LeaseFence("worker-alpha", leased_2.fencing_epoch)
    )
    tasks.finish_validation_and_schedule_retry(
        ValidationOutcomeInput(
            attempt=Attempt(
                attempt_id="att-2",
                task_id="t-code",
                run_id=run_id,
                fencing_epoch=leased_2.fencing_epoch,
                content_attempt_count=2,
                agent_exec_ms=800,
                human_wait_ms=150,
                cost_usd=None,
                input_tokens=900,
                output_tokens=250,
                verdict=ValidationVerdict.PASS,
            ),
            lease_owner="worker-alpha",
            actor="validator-1",
        )
    )

    approvals.register_principal(
        PrincipalCreate(
            principal_id="alice",
            display_name="Alice Lead",
            roles=("reviewer", "release_manager"),
            secret="alice-super-secret-pass",
        )
    )
    approvals.record_approval(
        ApprovalRequest(
            run_id=run_id,
            policy=GatePolicy(gate_id="G1", stage="02-requirements", required_roles=("reviewer",)),
            principal_id="alice",
            secret="alice-super-secret-pass",
            role="reviewer",
            artifact_digest="b" * 64,
            decision="approved",
            reason="Requirements complete",
            verdict=ValidationVerdict.PASS,
        )
    )
    outbox.append(
        OutboxEventInput(
            run_id=run_id,
            task_id="t-code",
            event_type="approval.input_required",
            actor="kernel",
            payload={
                "gate_id": "G2",
                "reason": "Design review sign-off",
                "artifact_digest": "c" * 64,
            },
        )
    )
    decisions.ask(
        DecisionQuestion(
            question_id="q-p9-1",
            run_id=run_id,
            stage="04-planning",
            asked_by="orchestrator",
            question="Confirm rollback SLA target?",
            blocking=True,
        )
    )
    inbox.send(
        InboxMessage(
            message_id="msg-p9-1",
            run_id=run_id,
            sender="manager",
            recipient="t-code",
            direction="manager_to_agent",
            kind="whisper",
            body="Prioritize strict CSP checks",
        )
    )
    ev = ev_store.put_bytes(
        f"pytest pass log token={_SECRET_SAMPLE}\n".encode(),
        run_id=run_id,
        metadata={"task_id": "t-code", "kind": "validator_log"},
    )
    metering.record(
        UsageEvent(
            event_id="use-p9-1",
            run_id=run_id,
            task_id="t-code",
            provider="anthropic",
            model="claude-sonnet",
            input_tokens=900,
            output_tokens=250,
            cost_usd=None,
        )
    )
    ev_sha = ev[3:] if ev.startswith("ev_") else ev
    return {"run_id": run_id, "task_id": "t-code", "ev_sha": ev_sha}


def _assert_trace_and_overview(
    hub: HubServer, hdrs: dict[str, str], seeded: dict[str, str]
) -> None:
    run_id, task_id, ev_sha = seeded["run_id"], seeded["task_id"], seeded["ev_sha"]
    runs_resp = _req(hub, "/api/runs", hdrs)
    assert runs_resp.status_code == 200
    runs_data = json.loads(runs_resp.body)
    assert runs_data["latest_run_id"] == run_id
    assert runs_data["runs"][0]["task_counts"]["succeeded"] == 2

    tr_resp = _req(hub, "/api/agents/trace", hdrs, query={"run_id": [run_id]})
    assert tr_resp.status_code == 200
    tr_data = json.loads(tr_resp.body)
    summary = tr_data["summary"]
    assert summary["attempt_count"] == 2
    assert (summary["total_input_tokens"], summary["total_output_tokens"]) == (2400, 650)
    assert summary["unpriced_entries"] == 1 and "+unpriced" in summary["cost_display"]
    assert (summary["agent_exec_ms"], summary["human_wait_ms"]) == (2000, 450)
    code_ag = next(a for a in tr_data["agents"] if a["task_id"] == task_id)
    assert len(code_ag["attempts"]) == 2
    assert code_ag["attempts"][0]["verdict"] == "fail"
    assert code_ag["attempts"][0]["failure_signature"] == "AssertionError: expected 42"
    assert code_ag["attempts"][1]["cost_usd"] is None
    assert code_ag["attempts"][1]["cost_display"] == "unpriced"
    assert code_ag["evidence"][0]["sha256_hex"] == ev_sha and len(code_ag["whispers"]) == 1

    ov_resp = _req(hub, "/api/metrics/overview", hdrs, query={"run_id": [run_id]})
    assert ov_resp.status_code == 200
    ov = json.loads(ov_resp.body)
    assert ov["pipeline"]["total"] == 2 and ov["tokens_and_cost"]["unpriced_entries"] == 1
    assert ov["governance"]["pending_gates"] == ["G2"]
    assert ov["governance"]["open_blocking_decisions"] == 1
    assert ov["trust"]["evidence_count"] == 1 and ov["ops"]["metering_events_count"] == 1


def _assert_pillar_apis(hub: HubServer, hdrs: dict[str, str], seeded: dict[str, str]) -> None:
    run_id, task_id, ev_sha = seeded["run_id"], seeded["task_id"], seeded["ev_sha"]
    app_resp = _req(hub, "/api/approvals", hdrs, query={"run_id": [run_id]})
    assert app_resp.status_code == 200
    raw_app_text = app_resp.body.decode("utf-8")
    for forbidden in ("secret_salt", "secret_hash", "alice-super-secret-pass"):
        assert forbidden not in raw_app_text
    app_data = json.loads(raw_app_text)
    assert app_data["principals"][0]["principal_id"] == "alice"
    assert app_data["pending_gates"][0]["gate_id"] == "G2"
    assert app_data["pending_gates"][0]["bound_facts"]["run_id"] == run_id

    rev_resp = _req(hub, "/api/review", hdrs, query={"run_id": [run_id], "task_id": [task_id]})
    assert rev_resp.status_code == 200 and _SECRET_SAMPLE not in rev_resp.body.decode("utf-8")
    ev_list_resp = _req(hub, "/api/evidence", hdrs, query={"run_id": [run_id]})
    assert ev_list_resp.status_code == 200 and json.loads(ev_list_resp.body)["count"] == 1
    ev_prev_resp = _req(hub, f"/api/evidence/{ev_sha}", hdrs)
    assert ev_prev_resp.status_code == 200
    ev_prev = json.loads(ev_prev_resp.body)
    assert _SECRET_SAMPLE not in ev_prev["content_preview"] and ev_prev["redacted_categories"]

    sec_resp = _req(hub, "/api/security", hdrs, query={"run_id": [run_id]})
    assert sec_resp.status_code == 200
    sec = json.loads(sec_resp.body)
    assert len(sec["governance_packs"]) == 8 and sec["broker_posture"]["default_deny"] is True

    ops_resp = _req(hub, "/api/ops", hdrs, query={"run_id": [run_id]})
    assert ops_resp.status_code == 200
    ops = json.loads(ops_resp.body)
    assert ops["otel"]["content_leaves_host"] is False and ops["metering"]["unpriced_events"] == 1
    assert ops["notifications"]["supported_channels"] == [
        "Slack", "Teams", "Discord", "Telegram", "WhatsApp", "Email",
    ]


def test_phase9_live_apis_multi_attempt_honest_metrics_and_redaction(tmp_path: Path) -> None:
    """All 9 live APIs return accurate multi-attempt data, honest unpriced spend, & 0 leaks."""
    hub = HubServer(tmp_path)
    try:
        seeded = _seed_rich_run(hub)
        assert _req(hub, "/api/metrics/overview", {}).status_code == 401
        hdrs = _auth_headers(hub)
        _assert_trace_and_overview(hub, hdrs, seeded)
        _assert_pillar_apis(hub, hdrs, seeded)
    finally:
        hub.close()


def _evict_studio3d_modules() -> None:
    for mod_name in [
        k
        for k in list(sys.modules)
        if k == "raildeck_studio3d" or k.startswith("raildeck_studio3d.")
    ]:
        sys.modules.pop(mod_name, None)
    importlib.invalidate_caches()


def test_phase9_all_10_multipage_html_routes_chrome_csp_and_static_assets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """All 10 HTML pages return 200 with unified nav, aligned CSP, and 0 broken static assets."""
    if str(STUDIO3D_SRC) not in sys.path:
        monkeypatch.syspath_prepend(str(STUDIO3D_SRC))

    hub = HubServer(tmp_path)
    try:
        seeded = _seed_rich_run(hub)
        hdrs = _auth_headers(hub)
        referenced_assets: set[str] = set()

        for route in _ALL_10_PAGES:
            resp = _req(hub, route, hdrs, query={"run_id": [seeded["run_id"]]})
            assert resp.status_code == 200, f"{route} returned {resp.status_code}"
            assert "text/html" in resp.content_type
            csp = resp.headers.get("Content-Security-Policy", "")
            assert "'self'" in csp, f"{route} CSP missing 'self': {csp}"
            assert "blob:" in csp, f"{route} CSP missing blob:: {csp}"
            assert "script-src 'self'" in csp, f"{route} CSP blocks external self scripts: {csp}"

            html_body = resp.body.decode("utf-8")
            assert f'href="/agents?run_id={seeded["run_id"]}"' in html_body
            assert 'href="/decisions"' in html_body
            assert 'href="/security"' in html_body
            assert 'href="/ops"' in html_body
            assert re.search(r"<[^>]*\sonclick\s*=", html_body, re.I) is None
            assert "@keyframes" not in html_body
            assert "localStorage" not in html_body
            assert "window.prompt" not in html_body
            referenced_assets.update(_ASSET_ATTR_RE.findall(html_body))

            if route == "/studio3d":
                match = re.search(
                    r'<script id="studio3d-scene" type="application/json">(.*?)</script>',
                    html_body,
                    re.S,
                )
                assert match is not None
                scene_doc = json.loads(match.group(1))
                assert scene_doc["evidence_vault"]["blob_count"] == 1
                assert scene_doc["revision"] == 4

        assert "/static/ui-behaviors.js" in referenced_assets
        assert "/static/agents-panel.js" in referenced_assets
        assert "/static/governance-panel.js" in referenced_assets
        assert "/static/trust-ops-panel.js" in referenced_assets
        assert "/api/studio3d/client/boot.js" in referenced_assets
        assert "/api/studio3d/client/studio3d.css" in referenced_assets

        for asset_path in sorted(referenced_assets):
            a_resp = _req(hub, asset_path, hdrs)
            assert a_resp.status_code == 200, f"Broken asset link: {asset_path}"
            assert len(a_resp.body) > 0

        # Static path traversal rejected with 404.
        assert _req(hub, "/static/..%2fserver.py", hdrs).status_code == 404
        assert _req(hub, "/static/unknown.js", hdrs).status_code == 404
    finally:
        hub.close()
        _evict_studio3d_modules()


def _assert_glb_security_jail(hub: HubServer, hdrs: dict[str, str], cache_dir: Path) -> None:
    for bad_path in (
        "/api/studio3d/assets/..%2fmanager.glb",
        "/api/studio3d/assets/../manager.glb",
        "/api/studio3d/assets/unknown-slot.glb",
        "/api/studio3d/client/..%2f__init__.py",
        "/api/studio3d/client/__init__.py",
    ):
        assert _req(hub, bad_path, hdrs).status_code == 404, f"Expected 404 for {bad_path}"
    outside = cache_dir.parent / "outside.glb"
    outside.write_bytes(_make_minimal_glb("outside"))
    worker_cached = cache_dir / "worker.glb"
    worker_cached.unlink()
    worker_cached.symlink_to(outside)
    assert _req(hub, "/api/studio3d/assets/worker.glb", hdrs).status_code == 404


def test_phase9_studio3d_6_glb_streaming_etag_304_and_security_jail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """6-GLB import, manifest 6/6, model/gltf-binary + ETag/304, and 401/404 security jail."""
    if str(STUDIO3D_SRC) not in sys.path:
        monkeypatch.syspath_prepend(str(STUDIO3D_SRC))

    hub: HubServer | None = None
    try:
        from raildeck_studio3d.glb_assets import CANONICAL_GLB_SLOTS, import_glb_assets

        assert CANONICAL_GLB_SLOTS["manager-chair"]["license"] == "Project asset"
        src_dir, cache_dir = tmp_path / "glb_src", tmp_path / "glb_cache"
        src_dir.mkdir()
        for slot, spec in CANONICAL_GLB_SLOTS.items():
            (src_dir / spec["filename"]).write_bytes(_make_minimal_glb(slot))
        (src_dir / "ATTRIBUTIONS.md").write_text(
            "# Model Attributions\n- manager-chair: Apache-2.0\n", encoding="utf-8"
        )
        if REFS_GLB_DIR.is_dir():
            ref_names = {p.name for p in REFS_GLB_DIR.iterdir() if p.is_file()}
            for spec in CANONICAL_GLB_SLOTS.values():
                assert spec["filename"] in ref_names
            assert "ATTRIBUTIONS.md" in ref_names

        monkeypatch.setenv("RAILDECK_STUDIO3D_ASSETS", str(cache_dir))
        imp = import_glb_assets(src_dir, target_dir=cache_dir)
        assert (imp["imported_count"], imp["total_slots"], imp["attributions_copied"]) == (
            6,
            6,
            True,
        )

        hub = HubServer(tmp_path)
        assert _req(hub, "/api/studio3d/assets/manager.glb", {}).status_code == 401
        hdrs = _auth_headers(hub)

        man_resp = _req(hub, "/api/studio3d/manifest", hdrs)
        assert man_resp.status_code == 200
        man = json.loads(man_resp.body)
        assert (man["mode"], man["loaded_count"], man["total_slots"]) == ("glb", 6, 6)
        assert man["slots"]["manager"]["url"] == "/api/studio3d/assets/manager.glb"

        glb_resp = _req(hub, "/api/studio3d/assets/manager.glb", hdrs)
        assert glb_resp.status_code == 200 and glb_resp.content_type == "model/gltf-binary"
        assert glb_resp.body[:4] == b"glTF"
        assert glb_resp.headers["X-Content-Type-Options"] == "nosniff"
        etag = glb_resp.headers["ETag"]
        assert etag.startswith('"') and etag.endswith('"')

        cond_resp = _req(
            hub, "/api/studio3d/assets/manager.glb", {**hdrs, "if-none-match": etag}
        )
        assert cond_resp.status_code == 304 and cond_resp.body == b""

        attr_resp = _req(hub, "/api/studio3d/attributions", hdrs)
        assert attr_resp.status_code == 200 and "Apache-2.0" in attr_resp.body.decode("utf-8")
        _assert_glb_security_jail(hub, hdrs, cache_dir)
    finally:
        if hub is not None:
            hub.close()
        _evict_studio3d_modules()
