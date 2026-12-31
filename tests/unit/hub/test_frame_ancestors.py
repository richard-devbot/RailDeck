"""Opt-in `rdk deck --frame-ancestor`: loopback-only iframe embedding of Hub pages."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

from raildeck.surfaces.cli.app import main as cli_main
from raildeck.surfaces.hub import HttpRequest, HubServer
from raildeck.surfaces.hub.auth import parse_frame_ancestor
from raildeck.surfaces.hub.routes import STRICT_HTML_SECURITY_HEADERS, with_frame_ancestors

pytestmark = pytest.mark.unit
_HOST = "127.0.0.1:8770"
_ORIGINS = ("http://127.0.0.1:8700", "http://localhost:8700")
_ALLOW = "frame-ancestors 'self' http://127.0.0.1:8700 http://localhost:8700"


async def _login(hub: HubServer) -> dict[str, str]:
    code = hub.issue_launch_code()
    resp = await hub.handle_http_request(
        HttpRequest("GET", "/auth/launch", {"host": _HOST}, query={"code": [code]})
    )
    assert resp.status_code == 302
    assert "X-Frame-Options" not in resp.headers
    assert "Content-Security-Policy" not in resp.headers
    return {"host": _HOST, "cookie": resp.headers["Set-Cookie"].split(";", maxsplit=1)[0]}


def _write_studio3d_stub(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (root / "raildeck_studio3d.py").write_text(
        "def render_studio3d_html(*, projection, hub_ws_path='/ws/events'):\n"
        "    return '<section id=\"semantic-studio\">studio</section>'\n",
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(root))


async def test_default_hub_framing_headers_are_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_studio3d_stub(tmp_path, monkeypatch)
    hub = HubServer(tmp_path)
    try:
        assert hub.frame_ancestors == ()
        hdrs = await _login(hub)
        for path in ("/", "/agents"):
            resp = await hub.handle_http_request(HttpRequest("GET", path, hdrs))
            assert resp.status_code == 200
            assert resp.headers == STRICT_HTML_SECURITY_HEADERS
        s3d = await hub.handle_http_request(HttpRequest("GET", "/studio3d", hdrs))
        assert s3d.status_code == 200
        assert s3d.headers["X-Frame-Options"] == "DENY"
        assert "frame-ancestors 'none'" in s3d.headers["Content-Security-Policy"]
    finally:
        hub.close()


async def test_frame_ancestors_reach_shell_page_route_and_studio3d(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_studio3d_stub(tmp_path, monkeypatch)
    hub = HubServer(tmp_path)
    try:
        hub.allow_frame_ancestors(_ORIGINS)
        hdrs = await _login(hub)
        for path in ("/", "/agents", "/studio3d"):
            resp = await hub.handle_http_request(HttpRequest("GET", path, hdrs))
            assert resp.status_code == 200, path
            csp = resp.headers["Content-Security-Policy"]
            assert _ALLOW in csp.split("; "), path
            assert "frame-ancestors 'none'" not in csp
            assert "object-src 'none'" in csp and "base-uri 'none'" in csp
            assert "X-Frame-Options" not in resp.headers
            assert resp.headers["X-Content-Type-Options"] == "nosniff"
    finally:
        hub.close()


def test_with_frame_ancestors_rewrites_only_framing_headers() -> None:
    plain = {"Cache-Control": "no-store"}
    assert with_frame_ancestors(plain, _ORIGINS) is plain
    assert with_frame_ancestors({"X-Frame-Options": "DENY"}, _ORIGINS) == {
        "Content-Security-Policy": _ALLOW
    }
    out = with_frame_ancestors(STRICT_HTML_SECURITY_HEADERS, _ORIGINS)
    expected_csp = STRICT_HTML_SECURITY_HEADERS["Content-Security-Policy"].replace(
        "frame-ancestors 'none'", _ALLOW
    )
    assert out["Content-Security-Policy"] == expected_csp
    assert "X-Frame-Options" in STRICT_HTML_SECURITY_HEADERS


@pytest.mark.parametrize(
    ("origin", "canonical"),
    [
        ("http://127.0.0.1:8700", "http://127.0.0.1:8700"),
        ("https://localhost", "https://localhost"),
        ("http://[::1]:8700", "http://[::1]:8700"),
        ("HTTP://LocalHost:8700", "http://localhost:8700"),
    ],
)
def test_parse_frame_ancestor_accepts_exact_loopback_origins(origin: str, canonical: str) -> None:
    assert parse_frame_ancestor(origin) == canonical


@pytest.mark.parametrize(
    "origin",
    [
        "http://example.com",
        "http://127.0.0.2:8700",
        "http://localhost.example.com:8700",
        "http://127.0.0.1:8700/",
        "http://127.0.0.1:8700/deck",
        "http://127.0.0.1:8700?x=1",
        "http://127.0.0.1:8700#frag",
        "http://user@127.0.0.1:8700",
        "http://127.0.0.1:0",
        "http://127.0.0.1:99999",
        "http://127.0.0.1:08700",
        " http://127.0.0.1:8700",
        "http://127.0.0.1:8700; script-src *",
        "ftp://127.0.0.1",
        "127.0.0.1:8700",
        "*",
        "'self'",
        "",
    ],
)
def test_parse_frame_ancestor_refuses_everything_else(origin: str) -> None:
    with pytest.raises(ValueError, match="not an exact loopback origin"):
        parse_frame_ancestor(origin)


def test_allow_frame_ancestors_refuses_bad_origin_and_keeps_default(tmp_path: Path) -> None:
    hub = HubServer(tmp_path)
    try:
        with pytest.raises(ValueError):
            hub.allow_frame_ancestors(["http://127.0.0.1:8700", "https://evil.example"])
        assert hub.frame_ancestors == ()
    finally:
        hub.close()


def test_rdk_deck_frame_ancestor_flag_repeats_and_refuses_non_loopback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    captured: dict[str, Any] = {}

    class _FakeHubMod:
        @staticmethod
        def run_hub_server(workspace_root: Path, **options: Any) -> int:
            captured.update(options)
            return 0

    monkeypatch.setitem(sys.modules, "raildeck.surfaces.hub.server", _FakeHubMod)  # type: ignore[arg-type]
    base = ["deck", "--workspace", str(tmp_path)]
    flags = ["--frame-ancestor", "http://127.0.0.1:8700", "--frame-ancestor", "http://LOCALHOST:8700"]
    assert cli_main([*base, *flags]) == 0
    assert captured["frame_ancestors"] == _ORIGINS

    with pytest.raises(SystemExit) as exc:
        cli_main([*base, "--frame-ancestor", "https://evil.example"])
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "argument --frame-ancestor" in err and "not an exact loopback origin" in err
