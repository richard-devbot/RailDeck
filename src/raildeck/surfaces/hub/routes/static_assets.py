"""Auto-discovered Hub route serving allowlisted static vanilla ESM islands."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import unquote

from raildeck.surfaces.hub.routes import HttpRequest, HttpResponse, RouteTable, json_response
from raildeck.surfaces.hub.static import ALLOWED_STATIC_ASSETS, load_static_asset
from raildeck.surfaces.hub.ui.tokens import build_deck_css

_V11_STATIC_ASSETS: frozenset[str] = frozenset(
    {
        "ui-behaviors.js",
        "agents-panel.js",
        "governance-panel.js",
        "trust-ops-panel.js",
        "os-drawer.js",
        "charts-live.js",
        "deck-boot.js",
        "timeline-panel.js",
        "pip-panel.js",
        "evals-panel.js",
        "theme-init.js",
        "favicon-raildeck.svg",
        "logo-raildeck-mark-dark.svg",
        "logo-raildeck-mark-light.svg",
        "rdk-deck.css",
    }
)
ROUTE_STATIC_ASSETS: frozenset[str] = ALLOWED_STATIC_ASSETS | _V11_STATIC_ASSETS
_STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
_JS_CONTENT_TYPE = "application/javascript; charset=utf-8"
_SVG_CONTENT_TYPE = "image/svg+xml; charset=utf-8"
_CSS_CONTENT_TYPE = "text/css; charset=utf-8"

_STATIC_SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
}


def _load_route_asset(name: str) -> tuple[bytes, str]:
    if name == "rdk-deck.css":
        return build_deck_css().encode("utf-8"), _CSS_CONTENT_TYPE
    if name in ALLOWED_STATIC_ASSETS:
        return load_static_asset(name)
    if name not in _V11_STATIC_ASSETS:
        raise FileNotFoundError(f"Unknown static asset: {name!r}")
    raw_path = _STATIC_DIR / name
    if raw_path.is_symlink():
        raise FileNotFoundError(f"Symlink static asset rejected: {name!r}")
    resolved = raw_path.resolve()
    if resolved.parent != _STATIC_DIR or resolved.name != name or not resolved.is_file():
        raise FileNotFoundError(f"Static asset not found on disk: {name!r}")
    ctype = _SVG_CONTENT_TYPE if name.endswith(".svg") else _JS_CONTENT_TYPE
    return resolved.read_bytes(), ctype


def _route_static_asset(_hub: Any, req: HttpRequest) -> HttpResponse:
    raw_name = req.path_params.get("name", "")
    decoded = unquote(raw_name)
    if (
        raw_name != decoded
        or "/" in decoded
        or "\\" in decoded
        or ".." in decoded
        or "\x00" in decoded
        or decoded not in ROUTE_STATIC_ASSETS
    ):
        return json_response({"error": f"Static asset not found: {raw_name}"}, status=404)
    try:
        body, content_type = _load_route_asset(decoded)
    except FileNotFoundError:
        return json_response({"error": f"Static asset not found: {raw_name}"}, status=404)
    return HttpResponse(
        status_code=200,
        status_text="OK",
        content_type=content_type,
        body=body,
        headers=dict(_STATIC_SECURITY_HEADERS),
    )


def _route_favicon_ico(_hub: Any, _req: HttpRequest) -> HttpResponse:
    try:
        body, content_type = _load_route_asset("favicon-raildeck.svg")
    except FileNotFoundError:
        return json_response({"error": "Favicon not found"}, status=404)
    return HttpResponse(
        status_code=200,
        status_text="OK",
        content_type=content_type,
        body=body,
        headers={
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "public, max-age=86400",
        },
    )


def register_routes(router: RouteTable) -> None:
    """Register `GET /static/{name}` and `GET /favicon.ico` on the Hub RouteTable."""
    router.add("GET", "/static/{name}", _route_static_asset, auth_tier="read")
    router.add("GET", "/favicon.ico", _route_favicon_ico, auth_tier="read")


__all__ = ["ROUTE_STATIC_ASSETS", "register_routes"]
