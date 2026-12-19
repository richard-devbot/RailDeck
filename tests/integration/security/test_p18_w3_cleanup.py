"""Phase 18 Wave 3B integration tests: SEP-1865 Gate Review UI, PiP CSRF, and honest docs."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from raildeck.contracts import GatePolicy, Run, ValidationVerdict
from raildeck.kernel.approvals import ApprovalRequest, ApprovalStore, PrincipalCreate
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore
from raildeck.kernel.tasks import TaskStore
from raildeck.runtime.computer_use.journal import EffectJournal
from raildeck.surfaces.hub.auth import APPROVE_TOKEN_HEADER, CSRF_TOKEN_HEADER, SESSION_COOKIE_NAME
from raildeck.surfaces.hub.routes import HttpRequest
from raildeck.surfaces.hub.routes.pip import attach_pip_state
from raildeck.surfaces.hub.server import HubServer
from raildeck.surfaces.hub.ui.pip_monitor import PIP_JS, render_pip_html
from raildeck.surfaces.mcp.apps_ui import (
    GATE_REVIEW_UI_URI,
    HUMAN_ONLY_NOTICE,
    MCP_APP_MIME_TYPE,
    STRICT_APP_CSP,
    render_gate_review_html,
)
from raildeck.surfaces.mcp.server import RaildeckMcpServer

pytestmark = pytest.mark.integration


def test_render_gate_review_html_escapes_inputs_and_handles_empty_state(tmp_path: Path) -> None:
    empty_html = render_gate_review_html(workspace_root=tmp_path)
    assert 'data-raildeck-sep="SEP-1865"' in empty_html
    assert "No active run" in empty_html
    assert HUMAN_ONLY_NOTICE in empty_html
    assert "phase3-placeholder" not in empty_html
    assert "http://" not in empty_html and "https://" not in empty_html

    xss_html = render_gate_review_html(
        workspace_root=tmp_path,
        run_id='<script>alert("run")</script>',
        pending_gates=[
            {
                "gate_id": 'G_XSS_<img src=x onerror=alert(1)>',
                "stage": "07-code",
                "status": "pending",
                "approver": "unassigned",
                "timestamp": "2026-12-05T00:00:00Z",
            }
        ],
        approvals=[
            {
                "gate_id": "G1_SPEC",
                "stage": "04-planning",
                "principal_id": "alice<script>",
                "decision": "approved",
                "created_at": "2026-12-05T00:01:00Z",
            }
        ],
    )
    assert "<script>" not in xss_html
    assert "&lt;script&gt;alert(&quot;run&quot;)&lt;/script&gt;" in xss_html
    assert "G_XSS_&lt;img src=x onerror=alert(1)&gt;" in xss_html
    assert "alice&lt;script&gt;" in xss_html
    assert "G1_SPEC" in xss_html
    assert "approved" in xss_html


def test_mcp_gate_review_resource_renders_live_run_and_approvals_without_placeholder(
    tmp_path: Path,
) -> None:
    server = RaildeckMcpServer(tmp_path, profile="hot-cold")
    try:
        # Before DB exists, direct runtime read renders clean "No active run" card.
        empty_res = server.runtime.read_resource(GATE_REVIEW_UI_URI)
        empty_item = empty_res["contents"][0]
        assert empty_item["mimeType"] == MCP_APP_MIME_TYPE
        assert 'data-raildeck-sep="SEP-1865"' in empty_item["text"]
        assert "No active run" in empty_item["text"]
        assert "phase3-placeholder" not in empty_item["text"]
        assert "phase3-placeholder" not in json.dumps(empty_item["_meta"])
        empty_meta = empty_item["_meta"]
        assert isinstance(empty_meta.get("etag"), str) and empty_meta["etag"].startswith('"')
        assert {k: v for k, v in empty_meta.items() if k != "etag"} == {
            "sep": "SEP-1865",
            "version": "2.3.0a1",
            "humanOnly": True,
            "pendingCount": 0,
            "approvalCount": 0,
            "projectionSchema": "StudioProjection",
            "ui": {"csp": STRICT_APP_CSP},
        }

        # Seed a real run, one recorded approval, and one pending gate event in SQLite.
        server.runtime.ensure()
        db = server.runtime._db
        tasks = TaskStore(db)
        outbox = OutboxStore(db)
        approvals = ApprovalStore(db, outbox=outbox)

        tasks.create_run(
            Run(
                run_id="run-p18-gate-ui",
                workspace_root=str(tmp_path),
                spec_digest="sha256:spec-p18",
                stage="08-testing",
            )
        )
        approvals.register_principal(
            PrincipalCreate("alice-reviewer", "Alice Reviewer", ("reviewer",), "alice-secret-1")
        )
        approvals.record_approval(
            ApprovalRequest(
                run_id="run-p18-gate-ui",
                policy=GatePolicy(
                    gate_id="G1_PLAN",
                    stage="08-testing",
                    required_roles=("reviewer",),
                ),
                principal_id="alice-reviewer",
                secret="alice-secret-1",
                role="reviewer",
                artifact_digest="sha256:plan-digest",
                decision="approved",
                reason="Verified plan",
                verdict=ValidationVerdict.PASS,
            )
        )
        outbox.append(
            OutboxEventInput(
                run_id="run-p18-gate-ui",
                event_type="approval.input_required",
                actor="pipeline",
                payload={"gate_id": "G2_RELEASE", "stage": "09-deployment"},
            )
        )

        # Verify BOTH JSON-RPC resources/read AND runtime.read_resource render live state.
        tr = server.new_transport()
        rpc_resp, _ = tr.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 77,
                "method": "resources/read",
                "params": {"uri": GATE_REVIEW_UI_URI},
            }
        )
        assert rpc_resp is not None and "result" in rpc_resp
        rpc_item = rpc_resp["result"]["contents"][0]
        direct_item = server.runtime.read_resource(GATE_REVIEW_UI_URI)["contents"][0]

        for item in (rpc_item, direct_item):
            html = item["text"]
            meta = item["_meta"]
            assert item["mimeType"] == MCP_APP_MIME_TYPE
            assert 'data-raildeck-sep="SEP-1865"' in html
            assert "run-p18-gate-ui" in html
            assert "G1_PLAN" in html
            assert "alice-reviewer" in html
            assert "approved" in html
            assert "G2_RELEASE" in html
            assert HUMAN_ONLY_NOTICE in html
            assert "phase3-placeholder" not in html
            assert "phase3-placeholder" not in json.dumps(meta)
            assert meta["sep"] == "SEP-1865"
            assert meta["version"] == "2.3.0a1"
            assert meta["humanOnly"] is True
            assert meta["pendingCount"] == 1
            assert meta["approvalCount"] == 1
    finally:
        server.close()


async def test_pip_monitor_js_and_live_hub_reconcile_enforce_csrf(tmp_path: Path) -> None:
    assert "X-Raildeck-CSRF" in PIP_JS
    assert 'meta[name="rdk-csrf-hint"]' in PIP_JS

    rendered = render_pip_html((), (), csrf_hint="test-csrf-token-123")
    assert 'name="rdk-csrf-hint" content="test-csrf-token-123"' in rendered
    assert '<script type="module" src="/static/pip-panel.js"></script>' in rendered

    hub = HubServer(tmp_path)
    try:
        journal = EffectJournal(tmp_path / ".raildeck" / "computer_use" / "effects.jsonl")
        journal.record_dispatched("eff_csrf_1", "prop-csrf-1", "a" * 64)
        attach_pip_state(hub, journal=journal)

        approvals = ApprovalStore(hub.db)
        approvals.register_principal(
            PrincipalCreate("alice", "Alice Reviewer", ("adjudicator", "operator"), "alice-pass")
        )
        code = hub.issue_launch_code()
        login = await hub.handle_http_request(
            HttpRequest("GET", "/auth/launch", {"host": "127.0.0.1:8770"}, query={"code": [code]})
        )
        assert login.status_code == 302
        cookie = login.headers["Set-Cookie"].split(";", maxsplit=1)[0]
        assert cookie.startswith(f"{SESSION_COOKIE_NAME}=")
        sess = hub.auth.verify_request_session({"cookie": cookie})
        assert sess is not None

        # Live GET /pip exposes session CSRF token & loads /static/pip-panel.js under strict CSP.
        pip_page = await hub.handle_http_request(
            HttpRequest("GET", "/pip", {"host": "127.0.0.1:8770", "cookie": cookie})
        )
        assert pip_page.status_code == 200
        pip_csp = pip_page.headers.get("Content-Security-Policy", "")
        pip_script_src = next(
            (p.strip() for p in pip_csp.split(";") if p.strip().startswith("script-src ")), ""
        )
        assert pip_script_src == "script-src 'self'"
        assert "'unsafe-inline'" not in pip_script_src
        pip_html = pip_page.body.decode("utf-8")
        assert f'name="rdk-csrf-hint" content="{sess.csrf_token}"' in pip_html
        assert '<script type="module" src="/static/pip-panel.js"></script>' in pip_html

        pip_js_resp = await hub.handle_http_request(
            HttpRequest("GET", "/static/pip-panel.js", {"host": "127.0.0.1:8770", "cookie": cookie})
        )
        assert pip_js_resp.status_code == 200
        assert "X-Raildeck-CSRF" in pip_js_resp.body.decode("utf-8")

        appr = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/approver-session",
                {"host": "127.0.0.1:8770", "cookie": cookie, CSRF_TOKEN_HEADER: sess.csrf_token},
                body=json.dumps({"principal_id": "alice", "secret": "alice-pass"}).encode("utf-8"),
            )
        )
        assert appr.status_code == 200
        approve_token = str(json.loads(appr.body)["token"])

        payload = json.dumps(
            {"entry_id": "eff_csrf_1", "resolution": "verified-no-side-effect"}
        ).encode("utf-8")

        # Missing X-Raildeck-CSRF -> 403 even when approver token is valid!
        no_csrf = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/pip/reconcile",
                {
                    "host": "127.0.0.1:8770",
                    "cookie": cookie,
                    APPROVE_TOKEN_HEADER: approve_token,
                },
                body=payload,
            )
        )
        assert no_csrf.status_code == 403

        # Valid X-Raildeck-CSRF + valid approver token -> 200 and reconciles entry!
        with_csrf = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/pip/reconcile",
                {
                    "host": "127.0.0.1:8770",
                    "cookie": cookie,
                    CSRF_TOKEN_HEADER: sess.csrf_token,
                    APPROVE_TOKEN_HEADER: approve_token,
                },
                body=payload,
            )
        )
        assert with_csrf.status_code == 200
        body = json.loads(with_csrf.body)
        assert body["ok"] is True
        assert body["blocked"] is False
    finally:
        hub.close()


def test_readme_documents_enforcement_boundaries() -> None:
    readme = (Path(__file__).resolve().parents[3] / "README.md").read_text(encoding="utf-8")
    assert "Enforcement Boundaries" in readme
    assert "Tier-2 container/sandbox isolation" in readme
    assert "runtime/cordis" not in readme
    assert "runtime/daemons" not in readme
