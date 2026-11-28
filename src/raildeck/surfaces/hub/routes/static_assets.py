"""Auto-discovered Hub route serving allowlisted static vanilla ESM islands."""

from __future__ import annotations

from typing import Any
from urllib.parse import unquote

from raildeck.surfaces.hub.routes import HttpRequest, HttpResponse, RouteTable, json_response
from raildeck.surfaces.hub.static import ALLOWED_STATIC_ASSETS, load_static_asset

_STATIC_SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
}


def _route_static_asset(_hub: Any, req: HttpRequest) -> HttpResponse:
    raw_name = req.path_params.get("name", "")
    decoded = unquote(raw_name)
    if (
        raw_name != decoded
        or "/" in decoded
        or "\\" in decoded
        or ".." in decoded
        or decoded not in ALLOWED_STATIC_ASSETS
    ):
        return json_response({"error": f"Static asset not found: {raw_name}"}, status=404)
    try:
        body, content_type = load_static_asset(decoded)
    except FileNotFoundError:
        return json_response({"error": f"Static asset not found: {raw_name}"}, status=404)
    return HttpResponse(
        status_code=200,
        status_text="OK",
        content_type=content_type,
        body=body,
        headers=dict(_STATIC_SECURITY_HEADERS),
    )


def register_routes(router: RouteTable) -> None:
    """Register `GET /static/{name}` on the Hub RouteTable (`auth_tier="read"`)."""
    router.add("GET", "/static/{name}", _route_static_asset, auth_tier="read")


__all__ = ["register_routes"]
