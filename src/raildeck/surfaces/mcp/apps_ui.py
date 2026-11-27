"""SEP-1865 MCP Apps UI resources (`ui://raildeck/*`) sharing Hub StudioProjection."""

from __future__ import annotations

import importlib
from typing import Any
from urllib.parse import parse_qs, urlsplit

OFFICE_MINI_UI_URI = "ui://raildeck/office-mini"
GATE_REVIEW_UI_URI = "ui://raildeck/gate-review"
MCP_APP_MIME_TYPE = "text/html;profile=mcp-app"
STRICT_APP_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)

_UI_KINDS: dict[str, str] = {
    "/office-mini": "office-mini",
    "/gate-review": "gate-review",
}


def list_mcp_app_resources() -> list[dict[str, Any]]:
    """Return static SEP-1865 `ui://raildeck/*` resource descriptors (zero heavy imports)."""
    return [
        {
            "uri": OFFICE_MINI_UI_URI,
            "name": "Raildeck Mini Visual Office",
            "description": "Truth-bound SEP-1865 mini office card backed by StudioProjection.",
            "mimeType": MCP_APP_MIME_TYPE,
        },
        {
            "uri": GATE_REVIEW_UI_URI,
            "name": "Raildeck Gate Review Card",
            "description": "SEP-1865 blast-radius diff & human-only gate approval card.",
            "mimeType": MCP_APP_MIME_TYPE,
        },
    ]


def _ensure_csp_meta(html: str) -> str:
    if 'http-equiv="Content-Security-Policy"' in html or (
        "http-equiv='Content-Security-Policy'" in html
    ):
        return html
    meta = f'<meta http-equiv="Content-Security-Policy" content="{STRICT_APP_CSP}">'
    lower = html.lower()
    head_idx = lower.find("<head>")
    if head_idx != -1:
        insert_at = head_idx + len("<head>")
        return html[:insert_at] + meta + html[insert_at:]
    return meta + html


def _resolve_gate_context(
    projection: dict[str, Any],
    db: Any,
    requested_gate: str | None,
) -> dict[str, Any] | None:
    pending = projection.get("pending_approvals") or []
    gate_id = requested_gate or (str(pending[0]) if pending else None)
    if gate_id is None:
        return None
    run_id = str(projection.get("run_id") or "")
    proj_mod = importlib.import_module("raildeck.surfaces.hub.projection")
    recorded = [
        item
        for item in proj_mod.list_approvals_summary(db, run_id)
        if item.get("gate_id") == gate_id
    ]
    latest = recorded[-1] if recorded else None
    return {
        "gate_id": gate_id,
        "run_id": run_id,
        "status": str(latest["decision"]) if latest is not None else "pending",
        "artifact_digest": str(latest["artifact_digest"]) if latest is not None else "",
        "principal_id": str(latest["principal_id"]) if latest is not None else None,
        "human_only": True,
    }


def read_mcp_app_resource(
    uri: str,
    runtime: Any,
    *,
    hub_url: str = "",
) -> dict[str, Any]:
    """Render a sandboxed SEP-1865 `ui://raildeck/*` card from live SQLite projection."""
    parsed = urlsplit(uri)
    if parsed.scheme != "ui" or parsed.netloc != "raildeck":
        raise KeyError(f"Unsupported MCP app URI: {uri}")
    kind = _UI_KINDS.get(parsed.path)
    if kind is None:
        raise KeyError(f"Unknown Raildeck MCP app URI: {uri}")

    query = parse_qs(parsed.query, keep_blank_values=False)
    run_id = query["run_id"][0] if "run_id" in query else None
    gate_id = query["gate_id"][0] if "gate_id" in query else None

    runtime.ensure()
    proj_mod = importlib.import_module("raildeck.surfaces.hub.projection")
    ui_mod = importlib.import_module("raildeck.surfaces.hub.ui")
    tasks_mod = importlib.import_module("raildeck.kernel.tasks")

    try:
        projection, etag = proj_mod.build_projection(runtime._db, run_id, connected=True)
    except tasks_mod.RunNotFoundError as exc:
        raise KeyError(str(exc)) from exc
    gate = (
        _resolve_gate_context(projection, runtime._db, gate_id)
        if kind == "gate-review"
        else None
    )
    html = str(
        ui_mod.render_mcp_app_card(
            kind,
            projection=projection,
            gate=gate,
            hub_url=hub_url,
        )
    )
    secured_html = _ensure_csp_meta(html)
    return {
        "contents": [
            {
                "uri": uri,
                "mimeType": MCP_APP_MIME_TYPE,
                "text": secured_html,
                "_meta": {
                    "sep": "SEP-1865",
                    "humanOnly": True,
                    "etag": etag,
                    "projectionSchema": "StudioProjection",
                    "ui": {"csp": STRICT_APP_CSP},
                },
            }
        ]
    }
