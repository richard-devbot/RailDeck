"""Phase 19 Wave D regression suite: Hub CSRF, honest OS summary, strict CSP & polish."""

from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import AgentRole, AutonomyLevel, BudgetCeiling, Run, Task, TaskState
from raildeck.kernel import ApprovalStore, LeaseFence, PrincipalCreate, TaskStore
from raildeck.surfaces.hub import (
    APPROVE_TOKEN_HEADER,
    SESSION_COOKIE_NAME,
    HttpRequest,
    HubServer,
)
from raildeck.surfaces.hub.auth import CSRF_TOKEN_HEADER
from raildeck.surfaces.hub.ui.charts import (
    _honest_burn_badge,
    _parse_finite_decimal,
    render_token_burn_svg,
)

pytestmark = pytest.mark.unit
_HOST = "127.0.0.1:8770"
_STATIC_DIR = Path(__file__).resolve().parents[3] / "src/raildeck/surfaces/hub/static"


class _InlineExecScriptFinder(HTMLParser):
    """Find any executable inline <script> tags (ignoring type='application/json' & 'importmap')."""

    def __init__(self) -> None:
        super().__init__()
        self.inline_exec_scripts: list[dict[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "script":
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if "src" in attr_map and attr_map["src"]:
            return
        stype = attr_map.get("type", "").strip().lower()
        if stype in {"application/json", "importmap"}:
            return
        self.inline_exec_scripts.append(attr_map)


def _extract_directive(csp: str, name: str) -> str:
    for part in csp.split(";"):
        cleaned = part.strip()
        if cleaned.startswith(f"{name} "):
            return cleaned
    return ""


async def _login_cookie(hub: HubServer) -> tuple[str, str]:
    code = hub.issue_launch_code()
    resp = await hub.handle_http_request(
        HttpRequest("GET", "/auth/launch", {"host": _HOST}, query={"code": [code]})
    )
    assert resp.status_code == 302
    cookie = resp.headers["Set-Cookie"].split(";", maxsplit=1)[0]
    assert cookie.startswith(f"{SESSION_COOKIE_NAME}=")
    sess = hub.auth.verify_request_session({"cookie": cookie})
    assert sess is not None
    return cookie, sess.csrf_token


async def _unlock(hub: HubServer, cookie: str, csrf: str, principal_id: str, secret: str) -> str:
    resp = await hub.handle_http_request(
        HttpRequest(
            "POST",
            "/api/approver-session",
            {"host": _HOST, "cookie": cookie, CSRF_TOKEN_HEADER: csrf},
            body=json.dumps({"principal_id": principal_id, "secret": secret}).encode("utf-8"),
        )
    )
    assert resp.status_code == 200
    return str(json.loads(resp.body)["token"])


async def test_workspace_page_injects_csrf_and_comment_post_enforces_it(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("print('hello')\n", encoding="utf-8")
    hub = HubServer(tmp_path)
    try:
        tasks = TaskStore(hub.db, outbox=hub.stores.outbox)
        approvals = ApprovalStore(hub.db, outbox=hub.stores.outbox)
        tasks.create_run(
            Run(
                run_id="run-ws-csrf",
                workspace_root=str(tmp_path),
                spec_digest="b" * 64,
                stage="07-code",
                autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
                state=TaskState.RUNNING,
            )
        )
        approvals.register_principal(
            PrincipalCreate("alice", "Alice Reviewer", ("adjudicator", "reviewer"), "alice-pw")
        )
        cookie, csrf_expected = await _login_cookie(hub)
        approve_tok = await _unlock(hub, cookie, csrf_expected, "alice", "alice-pw")

        ws_resp = await hub.handle_http_request(
            HttpRequest("GET", "/workspace", {"host": _HOST, "cookie": cookie})
        )
        assert ws_resp.status_code == 200
        ws_html = ws_resp.body.decode("utf-8")
        meta_match = re.search(r'<meta name="rdk-csrf-hint" content="([^"]+)"', ws_html)
        assert meta_match is not None
        html_csrf = meta_match.group(1)
        assert html_csrf == csrf_expected
        assert f'data-csrf-hint="{csrf_expected}"' in ws_html

        payload = json.dumps(
            {
                "run_id": "run-ws-csrf",
                "file_path": "app.py",
                "line_number": 1,
                "side": "new",
                "body": "Use structured logger",
                "action": "comment",
            }
        ).encode("utf-8")

        # Without X-Raildeck-CSRF -> 403.
        no_csrf = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/workspace/comment",
                {"host": _HOST, "cookie": cookie, APPROVE_TOKEN_HEADER: approve_tok},
                body=payload,
            )
        )
        assert no_csrf.status_code == 403

        # With HTML-extracted X-Raildeck-CSRF -> 201 Created!
        ok_resp = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/workspace/comment",
                {
                    "host": _HOST,
                    "cookie": cookie,
                    APPROVE_TOKEN_HEADER: approve_tok,
                    CSRF_TOKEN_HEADER: html_csrf,
                },
                body=payload,
            )
        )
        assert ok_resp.status_code == 201
        body = json.loads(ok_resp.body)
        assert body["ok"] is True
        assert body["comment"]["file_path"] == "app.py"
    finally:
        hub.close()


async def test_os_drawer_pause_payload_and_consecutive_steer_revision_sync(tmp_path: Path) -> None:
    os_drawer_src = (_STATIC_DIR / "os-drawer.js").read_text(encoding="utf-8")
    assert "export function pickSteerTaskId" in os_drawer_src
    assert "command_id:" in os_drawer_src
    assert "expected_revision:" in os_drawer_src
    assert "document.body.dataset.revision = String(res.body.revision)" in os_drawer_src
    assert "document.body.dataset.revision = String(lastSummary.revision)" in os_drawer_src

    hub = HubServer(tmp_path)
    try:
        tasks = TaskStore(hub.db, outbox=hub.stores.outbox)
        approvals = ApprovalStore(hub.db, outbox=hub.stores.outbox)
        run = tasks.create_run(
            Run(
                run_id="run-steer-1",
                workspace_root=str(tmp_path),
                spec_digest="c" * 64,
                stage="07-code",
                autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
                state=TaskState.RUNNING,
                budget_ceiling=BudgetCeiling(max_tokens=50_000),
            )
        )
        task = tasks.create_task(
            Task(
                task_id="t-active-1",
                run_id=run.run_id,
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Build feature",
                state=TaskState.QUEUED,
            )
        )
        leased = tasks.lease_task(task.task_id, "worker-1")
        tasks.transition_task(
            task.task_id, TaskState.RUNNING, fence=LeaseFence("worker-1", leased.fencing_epoch)
        )
        approvals.register_principal(
            PrincipalCreate("alice", "Alice", ("adjudicator", "operator"), "alice-pw")
        )
        cookie, csrf = await _login_cookie(hub)
        approve_tok = await _unlock(hub, cookie, csrf, "alice", "alice-pw")
        auth_hdrs = {
            "host": _HOST,
            "cookie": cookie,
            CSRF_TOKEN_HEADER: csrf,
            APPROVE_TOKEN_HEADER: approve_tok,
        }

        sum_resp = await hub.handle_http_request(
            HttpRequest(
                "GET",
                "/api/os/summary",
                {"host": _HOST, "cookie": cookie},
                query={"run_id": [run.run_id]},
            )
        )
        assert sum_resp.status_code == 200
        summary = json.loads(sum_resp.body)
        rev0 = summary["revision"]
        assert isinstance(rev0, int)

        # Pause with command_id + expected_revision succeeds (200) and advances revision.
        pause_resp = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/steer/pause",
                auth_hdrs,
                body=json.dumps(
                    {
                        "run_id": run.run_id,
                        "task_id": task.task_id,
                        "command_id": "cmd-os-pause-1",
                        "expected_revision": rev0,
                        "reason": "os_drawer_pause",
                    }
                ).encode("utf-8"),
            )
        )
        assert pause_resp.status_code == 200
        pause_body = json.loads(pause_resp.body)
        assert pause_body["ok"] is True
        rev1 = int(pause_body["revision"])
        assert rev1 > rev0

        # Next steer using synced revision succeeds cleanly (no 409 StaleRevisionError).
        whisper_resp = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/steer/whisper",
                auth_hdrs,
                body=json.dumps(
                    {
                        "run_id": run.run_id,
                        "task_id": task.task_id,
                        "message": "Hold deployment until G2 passes",
                        "command_id": "cmd-os-whisper-2",
                        "expected_revision": rev1,
                    }
                ).encode("utf-8"),
            )
        )
        assert whisper_resp.status_code == 200
        assert int(json.loads(whisper_resp.body)["revision"]) > rev1
    finally:
        hub.close()


async def test_honest_os_summary_empty_vs_configured_packs(tmp_path: Path) -> None:
    hub = HubServer(tmp_path)
    try:
        cookie, _ = await _login_cookie(hub)
        r_empty = await hub.handle_http_request(
            HttpRequest("GET", "/api/os/summary", {"host": _HOST, "cookie": cookie})
        )
        assert r_empty.status_code == 200
        d_empty = json.loads(r_empty.body)
        assert d_empty["guardrails"]["armed_count"] == 0
        assert d_empty["revision"] == 0
        assert len(d_empty["guardrails"]["governance_packs"]) == 8
        assert all(
            p["enforced"] is False and p["status"] == "available"
            for p in d_empty["guardrails"]["governance_packs"]
        )

        # Configure workspace profile + explicit pack in .raildeck/config.yaml.
        cfg_dir = tmp_path / ".raildeck"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        (cfg_dir / "config.yaml").write_text(
            "profile: lean-mvp\ngovernance_packs:\n  - drift-detection\n",
            encoding="utf-8",
        )
        r_cfg = await hub.handle_http_request(
            HttpRequest("GET", "/api/os/summary", {"host": _HOST, "cookie": cookie})
        )
        assert r_cfg.status_code == 200
        d_cfg = json.loads(r_cfg.body)
        enforced = {
            p["pack_id"]
            for p in d_cfg["guardrails"]["governance_packs"]
            if p["enforced"] is True
        }
        assert enforced == {"dor-basic", "drift-detection"}
        assert d_cfg["guardrails"]["armed_count"] == 2
        assert d_cfg["guardrails"]["armed_breakdown"]["enforced_packs"] == 2
    finally:
        hub.close()


async def test_strict_zero_unsafe_inline_csp_across_all_hub_routes(tmp_path: Path) -> None:
    hub = HubServer(tmp_path)
    try:
        cookie, _ = await _login_cookie(hub)
        hdrs = {"host": _HOST, "cookie": cookie}
        routes = (
            "/",
            "/workspace",
            "/agents",
            "/inbox",
            "/decisions",
            "/audit",
            "/security",
            "/spend",
            "/ops",
            "/arena",
            "/timeline",
            "/pip",
        )
        for route in routes:
            resp = await hub.handle_http_request(HttpRequest("GET", route, hdrs))
            assert resp.status_code == 200, f"{route} returned {resp.status_code}"
            csp = resp.headers.get("Content-Security-Policy", "")
            script_src = _extract_directive(csp, "script-src")
            assert script_src == "script-src 'self'", f"{route}: unexpected {script_src!r}"
            assert "'unsafe-inline'" not in script_src, f"{route}: unsafe-inline in script-src"
            assert "object-src 'none'" in csp
            assert "form-action 'self'" in csp
            assert "frame-ancestors 'none'" in csp
            assert "base-uri 'none'" in csp

            finder = _InlineExecScriptFinder()
            finder.feed(resp.body.decode("utf-8"))
            assert finder.inline_exec_scripts == [], (
                f"{route} emitted inline executable script(s): {finder.inline_exec_scripts}"
            )

        # Verify newly externalized static JS modules serve cleanly with nosniff + no-store.
        for js_name in ("deck-boot.js", "timeline-panel.js", "pip-panel.js"):
            js_resp = await hub.handle_http_request(
                HttpRequest("GET", f"/static/{js_name}", hdrs)
            )
            assert js_resp.status_code == 200, f"/static/{js_name} returned {js_resp.status_code}"
            assert js_resp.content_type == "application/javascript; charset=utf-8"
            assert js_resp.headers.get("X-Content-Type-Options") == "nosniff"
            assert js_resp.headers.get("Cache-Control") == "no-store"
            assert len(js_resp.body) > 100
    finally:
        hub.close()


def test_charts_finite_decimal_guards_against_blank_nan_and_infinity() -> None:
    for bad in (None, "", "   ", True, False, "NaN", "Infinity", "-Infinity", "not-a-number"):
        assert _parse_finite_decimal(bad) is None
    assert str(_parse_finite_decimal("0.0125")) == "0.0125"

    for bad_cost in ("", "NaN", "Infinity", "-Infinity", "bad", True, None):
        badge = _honest_burn_badge({"priced_cost_usd": bad_cost, "unpriced_count": 0})
        assert badge == "unpriced"
        svg = render_token_burn_svg(
            {
                "points": [
                    {
                        "seq": 1,
                        "cumulative_tokens": 500,
                        "cumulative_output_tokens": 100,
                        "cost_usd": bad_cost,
                        "unpriced": False,
                    }
                ],
                "priced_cost_usd": bad_cost,
                "unpriced_count": 1,
            }
        )
        assert 'data-unpriced="true"' in svg
        assert "$NaN" not in svg
        assert "$Infinity" not in svg


def test_js_deduplication_and_none_run_id_guards() -> None:
    ws_js = (_STATIC_DIR / "workspace-panel.js").read_text(encoding="utf-8")
    live_js = (_STATIC_DIR / "live-studio.js").read_text(encoding="utf-8")
    deck_js = (_STATIC_DIR / "deck-boot.js").read_text(encoding="utf-8")
    agents_js = (_STATIC_DIR / "agents-panel.js").read_text(encoding="utf-8")
    gov_js = (_STATIC_DIR / "governance-panel.js").read_text(encoding="utf-8")

    # Zero duplicate form/chrome handlers across Hub JS islands.
    assert "wireThemeAndApprover" not in ws_js
    assert 'from "/static/ui-behaviors.js"' in ws_js
    assert "wireDorForm" not in live_js
    assert "approver-unlock-form" not in deck_js
    assert "steer-approve-form" not in deck_js
    assert "dor-answer-form" not in deck_js

    # All islands strip sentinel runId === "none".
    for name, src in (
        ("agents-panel.js", agents_js),
        ("live-studio.js", live_js),
        ("governance-panel.js", gov_js),
        ("deck-boot.js", deck_js),
    ):
        assert '!== "none"' in src, f"{name} missing runId === 'none' guard"


async def test_studio3d_route_per_request_nonce_csp_and_fallback_allowlist(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import types

    import raildeck.surfaces.hub.routes.studio3d as s3d_route

    assert s3d_route._CLIENT_ASSET_MIME["fallback.js"] == "application/javascript; charset=utf-8"

    seen_nonces: list[str] = []

    def _fake_build_csp(nonce: str | None = None) -> str:
        tok = f"'nonce-{nonce}' " if nonce else ""
        return (
            f"default-src 'self'; script-src 'self' {tok}'sha256-FAKEIMPORTMAPHASH='; "
            "style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss: blob:; "
            "img-src 'self' data: blob:; object-src 'none'; form-action 'self'; "
            "frame-ancestors 'none'; base-uri 'none'"
        )

    def _fake_render(
        *, projection: dict[str, Any], hub_ws_path: str = "/ws/events", csp_nonce: str | None = None
    ) -> str:
        assert csp_nonce is not None
        seen_nonces.append(csp_nonce)
        assert projection.get("csrf_hint")
        return (
            f'<!DOCTYPE html><html><head><script type="importmap" nonce="{csp_nonce}">'
            '{"imports":{}}</script></head><body>'
            '<script defer src="/api/studio3d/client/fallback.js"></script></body></html>'
        )

    fake_mod = types.SimpleNamespace(
        render_studio3d_html=_fake_render,
        build_studio3d_csp=_fake_build_csp,
    )
    monkeypatch.setattr(s3d_route, "_load_optional_module", lambda name: fake_mod)

    hub = HubServer(tmp_path)
    try:
        cookie, _ = await _login_cookie(hub)
        hdrs = {"host": _HOST, "cookie": cookie}
        r1 = await hub.handle_http_request(HttpRequest("GET", "/studio3d", hdrs))
        r2 = await hub.handle_http_request(HttpRequest("GET", "/studio3d", hdrs))
        assert r1.status_code == 200 and r2.status_code == 200
        assert len(seen_nonces) == 2 and seen_nonces[0] != seen_nonces[1]
        for resp, nonce in ((r1, seen_nonces[0]), (r2, seen_nonces[1])):
            csp = resp.headers.get("Content-Security-Policy", "")
            script_src = _extract_directive(csp, "script-src")
            assert "'self'" in script_src
            assert f"'nonce-{nonce}'" in script_src
            assert "'sha256-" in script_src
            assert "'unsafe-inline'" not in script_src
            html_body = resp.body.decode("utf-8")
            assert f'nonce="{nonce}"' in html_body
            assert '<script defer src="/api/studio3d/client/fallback.js"></script>' in html_body
    finally:
        hub.close()
