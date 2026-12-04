"""Phase 18 Wave 2C security tests: Ed25519 ladder, Hub CSRF, broker rules, A2A URL, MCP HTTP."""

from __future__ import annotations

import ast
import asyncio
import inspect
import json
import socket
from pathlib import Path
from typing import Any

import pytest

import raildeck.kernel.ed25519 as ed25519_mod
from raildeck.governance import BROKER_ENFORCED_RULES as GOV_BROKER_RULES
from raildeck.governance.broker import BROKER_ENFORCED_RULES
from raildeck.kernel.approvals import PrincipalCreate
from raildeck.kernel.ed25519 import Ed25519KeyPair, verify_signature
from raildeck.surfaces.hub.auth import (
    CSRF_TOKEN_HEADER,
    check_csrf_request,
    validate_csrf_token,
)
from raildeck.surfaces.hub.routes import HttpRequest
from raildeck.surfaces.hub.routes.a2a import _resolve_base_url
from raildeck.surfaces.hub.server import HubServer
from raildeck.surfaces.mcp.server import RaildeckMcpServer, StreamableHttpApp

pytestmark = pytest.mark.integration

# RFC 8032 Section 7.1 official test vectors (TEST 1 & TEST 2).
_RFC8032_VECTORS: tuple[tuple[str, str, str, str], ...] = (
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
)


# ---------------------------------------------------------------------------
# 1. Constant-Time Branchless Montgomery-Ladder Ed25519 Scalar Multiplication
# ---------------------------------------------------------------------------


def test_ed25519_montgomery_ladder_rfc8032_vectors_and_zero_branch_divergence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Module docstring explicitly documents control-flow & big-integer caveat.
    doc = (ed25519_mod.__doc__ or "").lower()
    assert "montgomery ladder" in doc
    assert "not" in doc and "hardware constant-time" in doc

    # 2. AST inspection: ZERO secret-dependent control-flow branches in _point_mul / _cswap.
    for fn in (ed25519_mod._point_mul, ed25519_mod._cswap):
        tree = ast.parse(inspect.getsource(fn))
        forbidden = [
            type(node).__name__
            for node in ast.walk(tree)
            if isinstance(node, (ast.If, ast.IfExp, ast.While, ast.Match))
        ]
        assert forbidden == [], f"{fn.__name__} contains forbidden branch nodes: {forbidden}"

    # 3. RFC 8032 Section 7.1 exact vector verification + sign/verify round-trip.
    for seed_hex, expected_pub_hex, msg_hex, expected_sig_hex in _RFC8032_VECTORS:
        kp = Ed25519KeyPair.from_seed(bytes.fromhex(seed_hex))
        assert kp.public_key_hex == expected_pub_hex
        msg = bytes.fromhex(msg_hex)
        sig = kp.sign(msg)
        assert sig.hex() == expected_sig_hex
        assert kp.verify(msg, sig) is True
        assert verify_signature(expected_pub_hex, msg, sig) is True
        # Flipping 1 bit in signature fails verification.
        tampered = bytearray(sig)
        tampered[0] ^= 0x01
        assert verify_signature(expected_pub_hex, msg, bytes(tampered)) is False

    fresh = Ed25519KeyPair.generate()
    payload = b"phase18-wave2c-branchless-ed25519"
    fresh_sig = fresh.sign(payload)
    assert fresh.verify(payload, fresh_sig) is True
    assert fresh.verify(payload + b"!", fresh_sig) is False

    # 4. Algebraic sanity: 0*B = neutral, 1*B = B, (a+b)*B = a*B + b*B.
    assert ed25519_mod._is_neutral(ed25519_mod._point_mul(0, ed25519_mod._BASE)) is True
    assert ed25519_mod._point_encode(
        ed25519_mod._point_mul(1, ed25519_mod._BASE)
    ) == ed25519_mod._point_encode(ed25519_mod._BASE)
    p_sum = ed25519_mod._point_add(
        ed25519_mod._point_mul(13, ed25519_mod._BASE),
        ed25519_mod._point_mul(29, ed25519_mod._BASE),
    )
    assert ed25519_mod._point_encode(
        ed25519_mod._point_mul(42, ed25519_mod._BASE)
    ) == ed25519_mod._point_encode(p_sum)

    # 5. Identical operation counts on 0x00..00 vs 0xff..ff vs 0x55..55 scalars.
    real_add = ed25519_mod._point_add
    real_cswap = ed25519_mod._cswap
    counts = {"add": 0, "cswap": 0}

    def _counted_add(p1: Any, p2: Any) -> Any:
        counts["add"] += 1
        return real_add(p1, p2)

    def _counted_cswap(bit: int, p0: Any, p1: Any) -> Any:
        counts["cswap"] += 1
        return real_cswap(bit, p0, p1)

    monkeypatch.setattr(ed25519_mod, "_point_add", _counted_add)
    monkeypatch.setattr(ed25519_mod, "_cswap", _counted_cswap)

    observed: list[tuple[int, int]] = []
    for scalar in (0, 1, int("55" * 32, 16), (1 << 256) - 1):
        counts["add"] = 0
        counts["cswap"] = 0
        ed25519_mod._point_mul(scalar, ed25519_mod._BASE)
        observed.append((counts["add"], counts["cswap"]))

    assert observed == [(512, 257)] * 4


# ---------------------------------------------------------------------------
# 2. Unconditional Hub X-Raildeck-CSRF on Cookie-Authenticated Mutations
# ---------------------------------------------------------------------------


async def test_hub_csrf_enforced_unconditionally_without_browser_headers(tmp_path: Path) -> None:
    hub = HubServer(tmp_path)
    try:
        hub.stores.approvals.register_principal(
            PrincipalCreate("alice", "Alice Approver", ("reviewer",), "alice-pw")
        )
        code = hub.issue_launch_code()
        login = await hub.handle_http_request(
            HttpRequest("GET", "/auth/launch", {"host": "127.0.0.1:8770"}, query={"code": [code]})
        )
        assert login.status_code == 302
        cookie = login.headers["Set-Cookie"].split(";", maxsplit=1)[0]
        session = hub.auth.verify_request_session({"cookie": cookie})
        assert session is not None

        # Unit-level defaults: require_header defaults to True.
        assert validate_csrf_token(session, {}) is False
        assert validate_csrf_token(session, {CSRF_TOKEN_HEADER: session.csrf_token}) is True
        assert check_csrf_request(session, "GET", {}) is None
        for mut_method in ("POST", "PUT", "PATCH", "DELETE"):
            err = check_csrf_request(session, mut_method, {})
            assert err == (403, "Forbidden: missing or invalid X-Raildeck-CSRF token")

        body = json.dumps({"principal_id": "alice", "secret": "alice-pw"}).encode("utf-8")

        # Cookie-only POST with NO Origin/Referer/Sec-Fetch-* and NO X-Raildeck-CSRF -> 403!
        missing_csrf = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/approver-session",
                {"host": "127.0.0.1:8770", "cookie": cookie},
                body=body,
            )
        )
        assert missing_csrf.status_code == 403
        assert "missing or invalid X-Raildeck-CSRF token" in json.loads(missing_csrf.body)["error"]

        # Blank or wrong X-Raildeck-CSRF -> 403!
        for bad_val in ("", "   ", "wrong-token"):
            bad_resp = await hub.handle_http_request(
                HttpRequest(
                    "POST",
                    "/api/approver-session",
                    {
                        "host": "127.0.0.1:8770",
                        "cookie": cookie,
                        CSRF_TOKEN_HEADER: bad_val,
                    },
                    body=body,
                )
            )
            assert bad_resp.status_code == 403

        # Valid X-Raildeck-CSRF passes CSRF and unlocks Tier 2 approver session (200 OK)!
        ok_resp = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/approver-session",
                {
                    "host": "127.0.0.1:8770",
                    "cookie": cookie,
                    CSRF_TOKEN_HEADER: session.csrf_token,
                },
                body=body,
            )
        )
        assert ok_resp.status_code == 200
        assert json.loads(ok_resp.body)["principal_id"] == "alice"
    finally:
        hub.close()


# ---------------------------------------------------------------------------
# 3. Real Enforced PolicyBroker Rules in /api/security
# ---------------------------------------------------------------------------


async def test_api_security_exposes_real_broker_enforced_rules(tmp_path: Path) -> None:
    expected = (
        "R6_UNREGISTERED_TOOL",
        "HOST_PROTECTED_PATH",
        "HOST_NOT_ALLOWED",
        "PATH_OUT_OF_SCOPE",
        "HUMAN_ONLY_MUTATION",
        "SHELL_OBFUSCATION_DENY",
        "CRYSTALLIZED_DENY",
        "AUTONOMY_SUPERVISED_ASK",
        "APPROVED_DIGEST_ALLOW",
    )
    assert expected == BROKER_ENFORCED_RULES
    assert expected == GOV_BROKER_RULES

    hub = HubServer(tmp_path)
    try:
        code = hub.issue_launch_code()
        login = await hub.handle_http_request(
            HttpRequest("GET", "/auth/launch", {"host": "127.0.0.1:8770"}, query={"code": [code]})
        )
        cookie = login.headers["Set-Cookie"].split(";", maxsplit=1)[0]
        resp = await hub.handle_http_request(
            HttpRequest("GET", "/api/security", {"host": "127.0.0.1:8770", "cookie": cookie})
        )
        assert resp.status_code == 200
        rules = json.loads(resp.body)["broker_posture"]["rules"]
        assert rules == list(BROKER_ENFORCED_RULES)
        assert "R6_EGRESS_ALLOWLIST" not in rules
        assert "R8_DEFAULT_DENY_BROKER" not in rules
    finally:
        hub.close()


# ---------------------------------------------------------------------------
# 4. Bound A2A Agent Card URL & Hub CSP Hardening
# ---------------------------------------------------------------------------


async def test_a2a_agent_card_uses_bound_server_url_and_hardened_csp(tmp_path: Path) -> None:
    hub = HubServer(tmp_path)
    try:
        assert hub.bound_base_url == "http://127.0.0.1:8770"
        code = hub.issue_launch_code()
        login = await hub.handle_http_request(
            HttpRequest("GET", "/auth/launch", {"host": "127.0.0.1:8770"}, query={"code": [code]})
        )
        cookie = login.headers["Set-Cookie"].split(";", maxsplit=1)[0]

        # Even with arbitrary loopback port in Host header, agent.json reflects bound URL, NOT 9999!
        card_default = await hub.handle_http_request(
            HttpRequest(
                "GET",
                "/.well-known/agent.json",
                {"host": "127.0.0.1:9999", "cookie": cookie},
            )
        )
        assert card_default.status_code == 200
        assert json.loads(card_default.body)["url"] == "http://127.0.0.1:8770"

        # Once TCP server binds an ephemeral port, bound_base_url updates and agent.json uses it!
        async with await hub.start_tcp_server("127.0.0.1", 0) as running:
            assert hub.bound_base_url == running.base_url
            assert running.port is not None and running.port != 9999
            card_bound = await hub.handle_http_request(
                HttpRequest(
                    "GET",
                    "/.well-known/agent.json",
                    {"host": "127.0.0.1:9999", "cookie": cookie},
                )
            )
            assert card_bound.status_code == 200
            assert json.loads(card_bound.body)["url"] == running.base_url

            # Hub HTML CSP hardening on GET /.
            deck = await hub.handle_http_request(
                HttpRequest("GET", "/", {"host": f"127.0.0.1:{running.port}", "cookie": cookie})
            )
            assert deck.status_code == 200
            csp = deck.headers.get("Content-Security-Policy", "")
            assert "object-src 'none'" in csp
            assert "form-action 'self'" in csp
            assert "frame-ancestors 'none'" in csp
            assert "base-uri 'none'" in csp

        # Unset bound_base_url falls back ONLY to validated loopback Host (never evil hosts).
        class _StubHub:
            pass

        req_loop = HttpRequest("GET", "/.well-known/agent.json", {"host": "127.0.0.1:8788"})
        req_evil = HttpRequest("GET", "/.well-known/agent.json", {"host": "evil.example:8788"})
        assert _resolve_base_url(_StubHub(), req_loop) == "http://127.0.0.1:8788"
        assert _resolve_base_url(_StubHub(), req_evil) == "http://127.0.0.1:8770"
    finally:
        hub.close()


# ---------------------------------------------------------------------------
# 5. Safe MCP HTTP wait_closed() & X-Raildeck-Notifications-Dropped Header
# ---------------------------------------------------------------------------


class _FailingWriter:
    """Fake StreamWriter whose drain() and wait_closed() raise ConnectionResetError."""

    def __init__(self) -> None:
        self.closed = False

    def write(self, _data: bytes) -> None:
        return None

    async def drain(self) -> None:
        raise ConnectionResetError("peer reset connection during write")

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        raise ConnectionResetError("peer reset connection during wait_closed")


async def test_mcp_http_survives_abrupt_disconnect_and_flags_dropped_notifications(
    tmp_path: Path,
) -> None:
    mcp_server = RaildeckMcpServer(tmp_path, profile="hot-cold")
    try:
        app = StreamableHttpApp(mcp_server)

        # 1. Abrupt client disconnect over real socketpair raises ZERO unhandled exceptions.
        s_cli, s_srv = socket.socketpair()
        s_cli.setblocking(False)
        s_srv.setblocking(False)
        _c_r, c_w = await asyncio.open_connection(sock=s_cli)
        srv_r, srv_w = await asyncio.open_connection(sock=s_srv)
        c_w.write(b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nContent-Length: 500\r\n\r\n{")
        await c_w.drain()
        c_w.close()
        await c_w.wait_closed()
        await app.handle_client(srv_r, srv_w)

        # 2. Writer failing in drain() and wait_closed() raises ZERO unhandled exceptions.
        reader = asyncio.StreamReader()
        raw_req = b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nContent-Length: 2\r\n\r\n{}"
        reader.feed_data(raw_req)
        reader.feed_eof()
        fake_writer: Any = _FailingWriter()
        await app.handle_client(reader, fake_writer)
        assert fake_writer.closed is True

        # 3. Non-SSE POST /mcp discover_tools emits X-Raildeck-Notifications-Dropped header.
        discover_body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "discover_tools", "arguments": {"query": "approval"}},
            }
        ).encode("utf-8")
        json_resp = app.handle_request(
            "POST",
            "/mcp",
            {
                "Host": "127.0.0.1:8765",
                "Authorization": f"Bearer {app.auth_token}",
                "Accept": "application/json",
            },
            discover_body,
        )
        assert json_resp.status_code == 200
        assert json_resp.content_type == "application/json"
        assert int(json_resp.headers.get("X-Raildeck-Notifications-Dropped", "0")) >= 1
        parsed = json.loads(json_resp.body)
        assert parsed["jsonrpc"] == "2.0" and parsed["id"] == 7

        # 4. SSE Accept: text/event-stream delivers notifications inline (NOT dropped).
        sse_resp = app.handle_request(
            "POST",
            "/mcp",
            {
                "Host": "127.0.0.1:8765",
                "Authorization": f"Bearer {app.auth_token}",
                "Accept": "text/event-stream",
            },
            discover_body,
        )
        assert sse_resp.status_code == 200
        assert sse_resp.content_type == "text/event-stream"
        assert "X-Raildeck-Notifications-Dropped" not in sse_resp.headers
        assert b"notifications/tools/list_changed" in sse_resp.body
    finally:
        mcp_server.close()
