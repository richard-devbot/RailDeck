"""SEP-1865 MCP Apps UI resources (`ui://raildeck/*`) sharing Hub StudioProjection."""

from __future__ import annotations

import importlib
from collections.abc import Mapping, Sequence
from datetime import datetime
from html import escape
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

OFFICE_MINI_UI_URI = "ui://raildeck/office-mini"
GATE_REVIEW_UI_URI = "ui://raildeck/gate-review"
MCP_APP_MIME_TYPE = "text/html;profile=mcp-app"
APP_UI_VERSION = "2.1.0"
HUMAN_ONLY_NOTICE = "Approvals require Tier-2 principal auth in Raildeck Hub or CLI: rdk hub"
STRICT_APP_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)
_UI_KINDS: dict[str, str] = {"/office-mini": "office-mini", "/gate-review": "gate-review"}

_GATE_CARD_CSS = (
    "body{margin:0;padding:16px;font-family:system-ui,-apple-system,sans-serif;"
    "background:#0f172a;color:#e2e8f0;font-size:14px;line-height:1.45}"
    ".gate-card{max-width:760px;margin:0 auto;background:#1e293b;border:1px solid #334155;"
    "border-radius:10px;padding:18px;display:grid;gap:14px}"
    ".gate-head{display:flex;justify-content:space-between;align-items:center;gap:8px}"
    "h1{margin:0;font-size:18px}h2{margin:0 0 6px;font-size:14px;color:#94a3b8}"
    ".badge{padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600}"
    ".badge-warn{background:#78350f;color:#fef3c7}.badge-ok{background:#064e3b;color:#d1fae5}"
    ".badge-deny{background:#7f1d1d;color:#fee2e2}"
    "dl{display:grid;grid-template-columns:auto 1fr;gap:4px 12px;margin:0;font-size:13px}"
    "dt{color:#94a3b8}dd,.mono{margin:0;font-family:ui-monospace,monospace}"
    "table{width:100%;border-collapse:collapse;font-size:13px}"
    "th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #334155}"
    "th{color:#94a3b8;font-weight:600}.muted{color:#94a3b8;margin:0}"
    ".notice{margin:0;padding:10px 12px;border-radius:8px;background:#172554;"
    "border:1px solid #1d4ed8;color:#dbeafe;font-size:13px}"
)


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
    head_idx = html.lower().find("<head>")
    if head_idx != -1:
        pos = head_idx + len("<head>")
        return html[:pos] + meta + html[pos:]
    return meta + html


def _esc(value: Any, default: str = "") -> str:
    text = default if value is None or str(value) == "" else str(value)
    return escape(text, quote=True)


def _render_pending_gates_html(pending_gates: Sequence[Mapping[str, Any]]) -> str:
    if not pending_gates:
        return '<p class="muted">No pending gates.</p>'
    rows: list[str] = []
    for g in pending_gates:
        gid = _esc(g.get("gate_id") or g.get("id") or "unknown-gate")
        stg = _esc(g.get("stage") or "—")
        st = _esc(g.get("status") or "pending")
        apr = _esc(g.get("approver") or g.get("principal_id") or "unassigned")
        ts = _esc(g.get("timestamp") or g.get("created_at") or "—")
        rows.append(
            f'<tr><td class="mono">{gid}</td><td>{stg}</td>'
            f'<td><span class="badge badge-warn">{st}</span></td>'
            f'<td class="mono">{apr}</td><td class="mono">{ts}</td></tr>'
        )
    return (
        "<table><thead><tr>"
        "<th>Gate ID</th><th>Stage</th><th>Status</th><th>Approver</th><th>Timestamp</th>"
        f"</tr></thead><tbody>{''.join(rows)}</tbody></table>"
    )


def _render_approvals_html(approvals: Sequence[Mapping[str, Any]]) -> str:
    if not approvals:
        return '<p class="muted">No recorded approvals.</p>'
    rows: list[str] = []
    for item in approvals:
        gid = _esc(item.get("gate_id") or "unknown-gate")
        stg = _esc(item.get("stage") or item.get("role") or "—")
        apr = _esc(item.get("principal_id") or item.get("approver") or "unknown")
        raw_dec = str(item.get("decision") or "approved").lower()
        cls = "badge-ok" if raw_dec == "approved" else "badge-deny"
        ts = _esc(item.get("created_at") or item.get("timestamp") or "—")
        rows.append(
            f'<tr><td class="mono">{gid}</td><td>{stg}</td><td class="mono">{apr}</td>'
            f'<td><span class="badge {cls}">{_esc(raw_dec)}</span></td>'
            f'<td class="mono">{ts}</td></tr>'
        )
    return (
        "<table><thead><tr>"
        "<th>Gate ID</th><th>Stage / Role</th><th>Approver</th><th>Decision</th><th>Timestamp</th>"
        f"</tr></thead><tbody>{''.join(rows)}</tbody></table>"
    )


def render_gate_review_html(
    *,
    workspace_root: Path,
    run_id: str | None = None,
    pending_gates: Sequence[Mapping[str, Any]] = (),
    approvals: Sequence[Mapping[str, Any]] = (),
) -> str:
    """Render an escaped, zero-CDN SEP-1865 Gate Review HTML card."""
    run_display = _esc(run_id) if run_id else "No active run"
    ws_display = _esc(workspace_root.name or str(workspace_root))
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{STRICT_APP_CSP}">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>Raildeck Gate Review</title><style>{_GATE_CARD_CSS}</style></head><body>"
        '<section class="gate-card" data-raildeck-sep="SEP-1865">'
        '<div class="gate-head"><h1>Raildeck Gate Review</h1>'
        '<span class="badge badge-warn">Human-Only Governance</span></div>'
        f"<dl><dt>Active Run</dt><dd>{run_display}</dd>"
        f"<dt>Workspace</dt><dd>{ws_display}</dd>"
        f"<dt>Pending Gates</dt><dd>{len(pending_gates)}</dd>"
        f"<dt>Recorded Approvals</dt><dd>{len(approvals)}</dd></dl>"
        f"<div><h2>Pending Gates</h2>{_render_pending_gates_html(pending_gates)}</div>"
        f"<div><h2>Recorded Approvals</h2>{_render_approvals_html(approvals)}</div>"
        f'<p class="notice">{_esc(HUMAN_ONLY_NOTICE)}</p>'
        "</section></body></html>"
    )


def _collect_pending_from_outbox(
    runtime: Any,
    run_id: str,
    resolved_gates: set[str],
    default_stage: str,
) -> list[dict[str, Any]]:
    outbox = getattr(runtime, "_outbox", None)
    if outbox is None:
        return []
    pending: dict[str, dict[str, Any]] = {}
    for event in outbox.list_events(run_id, after_seq=0, limit=10_000):
        payload = getattr(event, "payload", None)
        if not isinstance(payload, Mapping):
            continue
        gate_id = payload.get("gate_id")
        if not isinstance(gate_id, str) or not gate_id:
            continue
        ev_type = str(getattr(event, "event_type", ""))
        if ev_type == "approval.input_required" and gate_id not in resolved_gates:
            occurred = getattr(event, "occurred_at", None)
            ts = occurred.isoformat() if isinstance(occurred, datetime) else str(occurred or "")
            pending[gate_id] = {
                "gate_id": gate_id,
                "stage": str(payload.get("stage") or default_stage),
                "status": "pending",
                "timestamp": ts,
            }
        elif ev_type == "approval.recorded":
            pending.pop(gate_id, None)
    return list(pending.values())


def _collect_runtime_gate_state(
    runtime: Any,
    *,
    requested_run_id: str | None = None,
) -> tuple[str | None, list[dict[str, Any]], list[dict[str, Any]]]:
    db_path = getattr(runtime, "_db_path", None)
    has_db = bool(getattr(runtime, "is_initialized", False)) or (
        isinstance(db_path, Path) and db_path.is_file()
    )
    if not has_db:
        return requested_run_id, [], []
    runtime.ensure()
    run_id = runtime._resolve_run_id(requested_run_id)
    if run_id is None:
        return None, [], []
    default_stage = ""
    tasks_store = getattr(runtime, "_tasks", None)
    if tasks_store is not None:
        try:
            default_stage = str(getattr(tasks_store.get_run(run_id), "stage", "") or "")
        except Exception:  # noqa: BLE001
            default_stage = ""
    raw_approvals = runtime._approvals.list_approvals(run_id)
    approvals = [
        {**a.model_dump(mode="json"), "stage": default_stage or a.role} for a in raw_approvals
    ]
    resolved_gates = {str(item.get("gate_id") or "") for item in approvals}
    pending = _collect_pending_from_outbox(runtime, run_id, resolved_gates, default_stage)
    return run_id, pending, approvals


def build_gate_review_resource(
    runtime: Any,
    *,
    uri: str = GATE_REVIEW_UI_URI,
    run_id: str | None = None,
) -> dict[str, Any]:
    """Build a live SEP-1865 Gate Review MCP resource envelope from runtime SQLite state."""
    resolved_run_id, pending_gates, approvals = _collect_runtime_gate_state(
        runtime, requested_run_id=run_id
    )
    ws_root = Path(getattr(runtime, "workspace_root", Path.cwd()))
    html_doc = render_gate_review_html(
        workspace_root=ws_root,
        run_id=resolved_run_id,
        pending_gates=pending_gates,
        approvals=approvals,
    )
    meta = {
        "sep": "SEP-1865",
        "version": APP_UI_VERSION,
        "humanOnly": True,
        "pendingCount": len(pending_gates),
        "approvalCount": len(approvals),
    }
    return {
        "contents": [{"uri": uri, "mimeType": MCP_APP_MIME_TYPE, "text": html_doc, "_meta": meta}]
    }


def _render_projected_gate_review(
    uri: str,
    runtime: Any,
    projection: Mapping[str, Any],
    etag: str,
) -> dict[str, Any]:
    query = parse_qs(urlsplit(uri).query, keep_blank_values=False)
    gate_id = query["gate_id"][0] if "gate_id" in query else None
    is_empty = bool(projection.get("empty"))
    resolved_run_id = None if is_empty else str(projection.get("run_id") or "") or None
    stage = str(projection.get("stage") or "")
    proj_mod = importlib.import_module("raildeck.surfaces.hub.projection")
    approvals = (
        [
            {**item, "stage": item.get("stage") or stage or item.get("role") or "—"}
            for item in proj_mod.list_approvals_summary(runtime._db, resolved_run_id)
        ]
        if resolved_run_id
        else []
    )
    pending_ids = [str(g) for g in (projection.get("pending_approvals") or []) if g]
    approved_ids = {str(a.get("gate_id") or "") for a in approvals}
    if gate_id and gate_id not in pending_ids and gate_id not in approved_ids:
        pending_ids.insert(0, gate_id)
    pending_gates = [
        {"gate_id": gid, "stage": stage or "review", "status": "pending"} for gid in pending_ids
    ]
    ws_root = Path(getattr(runtime, "workspace_root", Path.cwd()))
    html_doc = render_gate_review_html(
        workspace_root=ws_root,
        run_id=resolved_run_id,
        pending_gates=pending_gates,
        approvals=approvals,
    )
    meta = {
        "sep": "SEP-1865",
        "version": APP_UI_VERSION,
        "humanOnly": True,
        "pendingCount": len(pending_gates),
        "approvalCount": len(approvals),
        "etag": etag,
        "projectionSchema": "StudioProjection",
        "ui": {"csp": STRICT_APP_CSP},
    }
    return {
        "contents": [{"uri": uri, "mimeType": MCP_APP_MIME_TYPE, "text": html_doc, "_meta": meta}]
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

    runtime.ensure()
    proj_mod = importlib.import_module("raildeck.surfaces.hub.projection")
    tasks_mod = importlib.import_module("raildeck.kernel.tasks")
    try:
        projection, etag = proj_mod.build_projection(runtime._db, run_id, connected=True)
    except tasks_mod.RunNotFoundError as exc:
        raise KeyError(str(exc)) from exc

    if kind == "gate-review":
        return _render_projected_gate_review(uri, runtime, projection, etag)

    ui_mod = importlib.import_module("raildeck.surfaces.hub.ui")
    html_str = str(
        ui_mod.render_mcp_app_card(kind, projection=projection, gate=None, hub_url=hub_url)
    )
    meta = {
        "sep": "SEP-1865",
        "humanOnly": True,
        "etag": etag,
        "projectionSchema": "StudioProjection",
        "ui": {"csp": STRICT_APP_CSP},
    }
    return {
        "contents": [
            {
                "uri": uri,
                "mimeType": MCP_APP_MIME_TYPE,
                "text": _ensure_csp_meta(html_str),
                "_meta": meta,
            }
        ]
    }
