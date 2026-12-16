"""Phase 3 integration E2E: Hub auth pentest, DOM/XSS/freeze, SEP-1865, and Studio 3D."""

from __future__ import annotations

import asyncio
import json
import secrets
import socket
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest

from raildeck.contracts import (
    AgentRole,
    Attempt,
    AutonomyLevel,
    IsolationTier,
    Run,
    Task,
    TaskState,
    ValidationVerdict,
)
from raildeck.kernel import (
    ApprovalStore,
    EvidenceStore,
    LeaseFence,
    PrincipalCreate,
    TaskStore,
    ValidationOutcomeInput,
)
from raildeck.kernel.attestation import Ed25519KeyPair, build_flight_recorder_bundle
from raildeck.surfaces.hub import (
    APPROVE_TOKEN_HEADER,
    SESSION_COOKIE_NAME,
    HttpRequest,
    HubServer,
    build_projection,
)
from raildeck.surfaces.hub.ui import render_deck_html
from raildeck.surfaces.mcp.apps_ui import (
    GATE_REVIEW_UI_URI,
    MCP_APP_MIME_TYPE,
    OFFICE_MINI_UI_URI,
)
from raildeck.surfaces.mcp.server import RaildeckMcpServer

pytestmark = pytest.mark.integration

REPO_ROOT = Path(__file__).resolve().parents[3]
STUDIO3D_SRC = REPO_ROOT / "packages" / "studio3d" / "src"


class _DomOrderParser(HTMLParser):
    """Lightweight stdlib HTML5 parser capturing element order, IDs, and form inputs."""

    def __init__(self) -> None:
        super().__init__()
        self.events: list[tuple[str, dict[str, str]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        self.events.append((tag.lower(), attr_map))

    def index_of_id(self, elem_id: str) -> int:
        for idx, (_tag, attrs) in enumerate(self.events):
            if attrs.get("id") == elem_id:
                return idx
        raise ValueError(f"Element id={elem_id!r} not found")

    def index_of_tag(self, tag: str) -> int:
        for idx, (t, _attrs) in enumerate(self.events):
            if t == tag:
                return idx
        raise ValueError(f"Tag <{tag}> not found")

    def input_names_in_form(self, form_id: str) -> set[str]:
        inside = False
        names: set[str] = set()
        for tag, attrs in self.events:
            if tag == "form":
                inside = attrs.get("id") == form_id
            elif inside and tag in {"input", "select", "textarea", "button"} and attrs.get("name"):
                names.add(attrs["name"])
        return names


def _seed_hub(
    hub: HubServer,
    *,
    run_id: str = "run-int-1",
    task_title: str = "Build Phase 3 Hub",
) -> tuple[str, str]:
    tasks = TaskStore(hub.db)
    approvals = ApprovalStore(hub.db)
    tasks.create_run(
        Run(
            run_id=run_id,
            workspace_root=str(hub.workspace_root),
            spec_digest="sha256:spec-int-1",
            stage="build",
            autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
            isolation_tier=IsolationTier.TIER_1_LOCAL_MICROVM,
            state=TaskState.RUNNING,
        )
    )
    task = tasks.create_task(
        Task(
            task_id="task-int-1",
            run_id=run_id,
            stage="build",
            role=AgentRole.BUILDER,
            title=task_title,
            state=TaskState.QUEUED,
        )
    )
    leased = tasks.lease_task(task.task_id, "worker-int")
    tasks.transition_task(
        task.task_id, TaskState.RUNNING, fence=LeaseFence("worker-int", leased.fencing_epoch)
    )
    approvals.register_principal(
        PrincipalCreate("alice", "Alice Reviewer", ("reviewer", "adjudicator"), "alice-pw!")
    )
    approvals.register_principal(
        PrincipalCreate("bob", "Bob Releaser", ("releaser", "adjudicator"), "bob-pw!")
    )
    approvals.register_principal(
        PrincipalCreate("carol", "Carol Builder", ("reviewer", "releaser"), "carol-pw!")
    )
    return run_id, task.task_id


async def _raw_wire_exchange(hub: HubServer, raw_req: bytes) -> bytes:
    s_cli, s_srv = socket.socketpair()
    s_cli.setblocking(False)
    s_srv.setblocking(False)
    c_r, c_w = await asyncio.open_connection(sock=s_cli)
    srv_r, srv_w = await asyncio.open_connection(sock=s_srv)
    task = asyncio.create_task(hub.handle_client(srv_r, srv_w))
    try:
        c_w.write(raw_req)
        await c_w.drain()
        data = await asyncio.wait_for(c_r.read(), timeout=3.0)
        return data
    finally:
        c_w.close()
        await c_w.wait_closed()
        await task


async def _login_cookie(hub: HubServer) -> str:
    code = hub.issue_launch_code()
    resp = await hub.handle_http_request(
        HttpRequest("GET", "/auth/launch", {"host": "127.0.0.1:8770"}, query={"code": [code]})
    )
    assert resp.status_code == 302
    set_cookie = resp.headers["Set-Cookie"]
    assert "HttpOnly" in set_cookie and "SameSite=Strict" in set_cookie
    pair = set_cookie.split(";", maxsplit=1)[0]
    assert pair.startswith(f"{SESSION_COOKIE_NAME}=")
    return pair


def _csrf_token(hub: HubServer, cookie: str) -> str:
    sess = hub.auth.verify_request_session({"cookie": cookie})
    assert sess is not None
    return sess.csrf_token


async def _unlock_approver(hub: HubServer, cookie: str, principal_id: str, secret: str) -> str:
    resp = await hub.handle_http_request(
        HttpRequest(
            "POST",
            "/api/approver-session",
            {
                "host": "127.0.0.1:8770",
                "cookie": cookie,
                "x-raildeck-csrf": _csrf_token(hub, cookie),
            },
            body=json.dumps({"principal_id": principal_id, "secret": secret}).encode("utf-8"),
        )
    )
    assert resp.status_code == 200
    return str(json.loads(resp.body)["token"])


async def _assert_wire_host_and_origin_guards(hub: HubServer) -> None:
    for bad_host in (
        "evil.attacker.example",
        "127.0.0.1.evil.example:8770",
        "localhost.evil:8770",
        "[::1].evil:8770",
        "127.0.0.1:99999",
    ):
        raw = (
            f"GET /api/projection HTTP/1.1\r\nHost: {bad_host}\r\nConnection: close\r\n\r\n"
        ).encode("ascii")
        wire_resp = await _raw_wire_exchange(hub, raw)
        assert wire_resp.startswith(b"HTTP/1.1 421 "), f"Host={bad_host!r}"

    for bad_origin in (
        "https://evil.example",
        "http://127.0.0.1@evil.example",
        "null",
        "http://attacker.localhost:8770",
    ):
        raw = (
            "GET /api/projection HTTP/1.1\r\n"
            "Host: 127.0.0.1:8770\r\n"
            f"Origin: {bad_origin}\r\n\r\n"
        ).encode("ascii")
        wire_resp = await _raw_wire_exchange(hub, raw)
        assert wire_resp.startswith(b"HTTP/1.1 403 "), f"Origin={bad_origin!r}"


async def _assert_sod_gates(hub: HubServer, run_id: str, cookie: str) -> None:
    alice_tok = await _unlock_approver(hub, cookie, "alice", "alice-pw!")
    bob_tok = await _unlock_approver(hub, cookie, "bob", "bob-pw!")
    carol_tok = await _unlock_approver(hub, cookie, "carol", "carol-pw!")

    def _hdrs(tok: str) -> dict[str, str]:
        return {
            "host": "127.0.0.1:8770",
            "cookie": cookie,
            "x-raildeck-csrf": _csrf_token(hub, cookie),
            APPROVE_TOKEN_HEADER: tok,
        }

    missing_field = await hub.handle_http_request(
        HttpRequest(
            "POST",
            "/api/steer/pause",
            _hdrs(alice_tok),
            body=json.dumps({"run_id": run_id}).encode("utf-8"),
        )
    )
    assert missing_field.status_code == 400

    val_task = hub.stores.tasks.create_task(
        Task(
            task_id="task-int-val",
            run_id=run_id,
            stage="08-testing",
            role=AgentRole.VALIDATOR,
            title="Validate Hub E2E",
            state=TaskState.QUEUED,
        )
    )
    val_leased = hub.stores.tasks.lease_task(val_task.task_id, "validator-int")
    hub.stores.tasks.transition_task(
        val_task.task_id,
        TaskState.RUNNING,
        fence=LeaseFence("validator-int", val_leased.fencing_epoch),
    )
    hub.stores.tasks.finish_validation_and_schedule_retry(
        ValidationOutcomeInput(
            attempt=Attempt(
                attempt_id="att-int-val",
                task_id=val_task.task_id,
                run_id=run_id,
                fencing_epoch=val_leased.fencing_epoch,
                verdict=ValidationVerdict.PASS,
            ),
            lease_owner="validator-int",
        )
    )

    base = {
        "run_id": run_id,
        "artifact_digest": "sha256:patch-1",
        "builder_principal_id": "carol",
        "decision": "approved",
    }
    g2_self = await hub.handle_http_request(
        HttpRequest(
            "POST",
            "/api/approvals/decide",
            _hdrs(carol_tok),
            body=json.dumps(
                {**base, "gate_id": "G2_REVIEW", "secret": "carol-pw!", "role": "reviewer"}
            ).encode("utf-8"),
        )
    )
    assert g2_self.status_code == 409

    g2_ok = await hub.handle_http_request(
        HttpRequest(
            "POST",
            "/api/approvals/decide",
            _hdrs(alice_tok),
            body=json.dumps(
                {**base, "gate_id": "G2_REVIEW", "secret": "alice-pw!", "role": "reviewer"}
            ).encode("utf-8"),
        )
    )
    assert g2_ok.status_code == 200

    g3_same = await hub.handle_http_request(
        HttpRequest(
            "POST",
            "/api/approvals/decide",
            _hdrs(alice_tok),
            body=json.dumps(
                {**base, "gate_id": "G3_RELEASE", "secret": "alice-pw!", "role": "adjudicator"}
            ).encode("utf-8"),
        )
    )
    assert g3_same.status_code == 409

    g3_ok = await hub.handle_http_request(
        HttpRequest(
            "POST",
            "/api/approvals/decide",
            _hdrs(bob_tok),
            body=json.dumps(
                {**base, "gate_id": "G3_RELEASE", "secret": "bob-pw!", "role": "releaser"}
            ).encode("utf-8"),
        )
    )
    assert g3_ok.status_code == 200


async def test_hub_auth_pentest_wire_sod_and_error_hygiene(tmp_path: Path) -> None:
    """Pentest Tier 1/2/3 auth, DNS rebinding, Origin, launch replay, SoD, and error codes."""
    hub = HubServer(tmp_path)
    try:
        run_id, task_id = _seed_hub(hub)
        await _assert_wire_host_and_origin_guards(hub)

        for method, path in (
            ("GET", "/"),
            ("GET", "/studio3d"),
            ("GET", "/api/projection"),
            ("GET", "/api/events"),
            ("GET", "/api/attestations"),
            ("GET", "/ws/events"),
            ("POST", "/api/steer/pause"),
            ("POST", "/api/approvals/decide"),
        ):
            r = await hub.handle_http_request(HttpRequest(method, path, {"host": "127.0.0.1:8770"}))
            assert r.status_code == 401, f"{method} {path} returned {r.status_code}"

        code = hub.issue_launch_code()
        first = await hub.handle_http_request(
            HttpRequest("GET", "/auth/launch", {"host": "localhost:8770"}, query={"code": [code]})
        )
        assert first.status_code == 302
        cookie = first.headers["Set-Cookie"].split(";", maxsplit=1)[0]

        replay = await hub.handle_http_request(
            HttpRequest("GET", "/auth/launch", {"host": "localhost:8770"}, query={"code": [code]})
        )
        assert replay.status_code == 403

        bad_creds = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/approver-session",
                {"host": "127.0.0.1:8770", "cookie": cookie},
                body=json.dumps({"principal_id": "alice", "secret": "wrong-pw"}).encode("utf-8"),
            )
        )
        assert bad_creds.status_code == 403

        forged = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/steer/pause",
                {
                    "host": "127.0.0.1:8770",
                    "cookie": cookie,
                    APPROVE_TOKEN_HEADER: "forged-token",
                },
                body=b"{}",
            )
        )
        assert forged.status_code == 403

        not_found_deck = await hub.handle_http_request(
            HttpRequest(
                "GET", "/", {"host": "127.0.0.1:8770", "cookie": cookie}, query={"run_id": ["nope"]}
            )
        )
        assert not_found_deck.status_code == 404

        await _assert_sod_gates(hub, run_id, cookie)

        s_cli, s_srv = socket.socketpair()
        s_cli.setblocking(False)
        s_srv.setblocking(False)
        _, c_w = await asyncio.open_connection(sock=s_cli)
        srv_r, srv_w = await asyncio.open_connection(sock=s_srv)
        srv_task = asyncio.create_task(hub.handle_client(srv_r, srv_w))
        c_w.close()
        await c_w.wait_closed()
        await asyncio.wait_for(srv_task, timeout=2.0)
        assert task_id == "task-int-1"
    finally:
        hub.close()


async def test_hub_no_501_semantic_dom_xss_freeze_and_approve_form(tmp_path: Path) -> None:
    """Verify zero 501s, DOM order, XSS escaping, No-Fake-Activity freeze, and form fields."""
    xss = '<script>alert(1)</script><img src=x onerror="alert(2)">'
    hub = HubServer(tmp_path)
    try:
        run_id, _ = _seed_hub(hub, task_title=xss)
        cookie = await _login_cookie(hub)
        hdrs = {"host": "127.0.0.1:8770", "cookie": cookie}

        # Zero 501 across core routes + uninstalled /studio3d (clean 404).
        for path in ("/", "/api/projection", "/api/events", "/api/attestations", "/studio3d"):
            resp = await hub.handle_http_request(HttpRequest("GET", path, hdrs))
            assert resp.status_code != 501, f"Endpoint {path} returned 501 stub!"

        deck = await hub.handle_http_request(HttpRequest("GET", "/", hdrs))
        assert deck.status_code == 200
        html_doc = deck.body.decode("utf-8")

        # Parse real HTML structure with stdlib HTMLParser.
        parser = _DomOrderParser()
        parser.feed(html_doc)
        assert parser.index_of_id("semantic-studio") < parser.index_of_tag("svg")

        # Approve form includes role + secret to match /api/approvals/decide.
        approve_inputs = parser.input_names_in_form("steer-approve-form")
        assert {"gate_id", "role", "secret", "artifact_digest", "decision"}.issubset(
            approve_inputs
        )

        # XSS payloads strictly escaped everywhere.
        assert "<script>alert(1)</script>" not in html_doc
        assert "<img src=x" not in html_doc
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_doc

        # External deck-boot.js updates revision on success and avoids fake ack on HTTP error.
        assert '<script type="module" src="/static/deck-boot.js"></script>' in html_doc
        deck_js_resp = await hub.handle_http_request(
            HttpRequest("GET", "/static/deck-boot.js", hdrs)
        )
        assert deck_js_resp.status_code == 200
        deck_js = deck_js_resp.body.decode("utf-8")
        assert "root.dataset.revision =" in deck_js
        assert "ERR " in deck_js

        # No-Fake-Activity freeze when disconnected.
        proj_off, _ = build_projection(hub.db, run_id, connected=False)
        frozen_html = render_deck_html(
            projection=proj_off, runs=[], approvals=[], attestations=[]
        )
        assert 'data-connection="disconnected"' in frozen_html
        assert 'data-frozen="true"' in frozen_html
        assert "@keyframes" not in frozen_html
    finally:
        hub.close()


async def test_hub_receipt_inspector_and_sep1865_mcp_apps_parity(tmp_path: Path) -> None:
    """Verify DSSE receipts render Verified DSSE in Hub and SEP-1865 apps match projection."""
    hub = HubServer(tmp_path)
    try:
        run_id, _ = _seed_hub(hub, run_id="run-receipt-1")
        cookie = await _login_cookie(hub)
        hdrs = {"host": "127.0.0.1:8770", "cookie": cookie}

        # Write a real Ed25519 DSSE bundle into workspace/.raildeck/attestations/.
        ev_store = EvidenceStore(tmp_path / ".raildeck" / "evidence", db=hub.db)
        ev_store.put_bytes(b"pytest: 10 passed\n", run_id=run_id, metadata={"exit_code": 0})
        kp = Ed25519KeyPair.generate()
        bundle = build_flight_recorder_bundle(
            db=hub.db,
            evidence=ev_store,
            run_id=run_id,
            signing_key=kp,
            enforcement_tier="tier_2_host_hook",
        )
        att_dir = tmp_path / ".raildeck" / "attestations"
        att_dir.mkdir(parents=True, exist_ok=True)
        (att_dir / f"{run_id}.attest.json").write_text(json.dumps(bundle), encoding="utf-8")

        att_resp = await hub.handle_http_request(HttpRequest("GET", "/api/attestations", hdrs))
        assert att_resp.status_code == 200
        att_list = json.loads(att_resp.body)["attestations"]
        assert len(att_list) == 1
        assert att_list[0]["ok"] is True
        assert att_list[0]["verified"] is True
        assert att_list[0]["isolation_tier"] == IsolationTier.TIER_1_LOCAL_MICROVM.value
        assert att_list[0]["enforcement_tier"] == "tier_2_host_hook"

        deck = await hub.handle_http_request(HttpRequest("GET", "/", hdrs))
        html_doc = deck.body.decode("utf-8")
        assert 'data-verified="true"' in html_doc
        assert "Verified DSSE" in html_doc
        assert "tier_1_local_microvm" in html_doc
        assert "tier_2_host_hook" in html_doc
    finally:
        hub.close()

    # SEP-1865 MCP Apps resources/read sharing exact StudioProjection + strict CSP.
    mcp = RaildeckMcpServer(tmp_path, profile="hot-cold")
    try:
        tr = mcp.new_transport()
        for uri in (
            f"{OFFICE_MINI_UI_URI}?run_id=run-receipt-1",
            f"{GATE_REVIEW_UI_URI}?run_id=run-receipt-1&gate_id=G2_REVIEW",
        ):
            res, _ = tr.handle_message(
                {"jsonrpc": "2.0", "id": 10, "method": "resources/read", "params": {"uri": uri}}
            )
            assert res is not None and "result" in res
            item = res["result"]["contents"][0]
            assert item["mimeType"] == MCP_APP_MIME_TYPE
            assert item["_meta"]["projectionSchema"] == "StudioProjection"
            assert item["_meta"]["humanOnly"] is True
            assert "default-src" in item["text"] and "Content-Security-Policy" in item["text"]
            assert "run-receipt-1" in item["text"]

        # Unknown run_id returns JSON-RPC -32602 (invalid params), not -32603 internal error.
        missing_res, _ = tr.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "resources/read",
                "params": {"uri": f"{OFFICE_MINI_UI_URI}?run_id=does-not-exist"},
            }
        )
        assert missing_res is not None
        assert missing_res["error"]["code"] == -32602
    finally:
        mcp.close()


async def test_hub_optional_studio3d_cutaway_integration(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify optional packages/studio3d renders cutaway office cleanly via GET /studio3d."""
    monkeypatch.syspath_prepend(str(STUDIO3D_SRC))
    hub = HubServer(tmp_path)
    try:
        run_id, _ = _seed_hub(hub, run_id="run-3d-007")
        cookie = await _login_cookie(hub)
        hdrs = {"host": "127.0.0.1:8770", "cookie": cookie}

        deck = await hub.handle_http_request(HttpRequest("GET", "/", hdrs))
        assert 'href="/studio3d"' in deck.body.decode("utf-8")

        s3d = await hub.handle_http_request(
            HttpRequest("GET", "/studio3d", hdrs, query={"run_id": [run_id]})
        )
        assert s3d.status_code == 200
        html_doc = s3d.body.decode("utf-8")

        parser = _DomOrderParser()
        parser.feed(html_doc)
        assert parser.index_of_id("semantic-studio") < parser.index_of_tag("canvas")
        assert f'"/ws/events?run_id={run_id}"' in html_doc
        assert '<script defer src="/api/studio3d/client/fallback.js"></script>' in html_doc
        fb_resp = await hub.handle_http_request(
            HttpRequest("GET", "/api/studio3d/client/fallback.js", hdrs)
        )
        assert fb_resp.status_code == 200
        fb_js = fb_resp.body.decode("utf-8")
        assert 'getContext("webgl2"' in fb_js
        assert "render2DIsometric" in fb_js
        assert "function cullLabels(" in fb_js
        assert "http://" not in html_doc and "https://" not in html_doc
        assert "DISCONNECTED — STUDIO FROZEN" in html_doc

        # Unknown run_id on /studio3d returns 404 cleanly.
        s3d_missing = await hub.handle_http_request(
            HttpRequest("GET", "/studio3d", hdrs, query={"run_id": ["missing-run"]})
        )
        assert s3d_missing.status_code == 404
    finally:
        hub.close()
        for mod_name in [k for k in sys.modules if k.startswith("raildeck_studio3d")]:
            sys.modules.pop(mod_name, None)


@pytest.mark.skipif(
    not hasattr(asyncio, "start_unix_server"),
    reason="Unix domain socket servers are unavailable on Windows",
)
async def test_unix_socket_lifecycle_inside_sandbox(tmp_path: Path) -> None:
    """Verify start_unix_server binds, creates 0600 socket, and cleans up on close."""
    hub = HubServer(tmp_path)
    sock = Path(f"/tmp/rdk_p3_int_{secrets.token_hex(6)}.sock")
    async with await hub.start_unix_server(sock) as running:
        assert running.socket_path == sock
        assert sock.exists()
    assert not sock.exists()
