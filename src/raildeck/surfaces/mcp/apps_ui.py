"""SEP-1865 MCP Apps UI resources (`ui://raildeck/*`) sharing Hub StudioProjection."""

from __future__ import annotations

import hashlib
import importlib
import json
import sqlite3
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from html import escape
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

OFFICE_MINI_UI_URI = "ui://raildeck/office-mini"
GATE_REVIEW_UI_URI = "ui://raildeck/gate-review"
MCP_APP_MIME_TYPE = "text/html;profile=mcp-app"
APP_UI_VERSION = "2.3.0a1"
HUMAN_ONLY_NOTICE = "Approvals require Tier-2 principal auth in Raildeck Hub or CLI: rdk deck"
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


@dataclass(frozen=True, slots=True)
class _GateCardData:
    run_id: str | None
    pending_gates: Sequence[Mapping[str, Any]]
    approvals: Sequence[Mapping[str, Any]]
    focused_gate_id: str | None = None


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


def _render_gate_card_html(workspace_root: Path, data: _GateCardData) -> str:
    run_display = _esc(data.run_id) if data.run_id else "No active run"
    ws_display = _esc(workspace_root.name or str(workspace_root))
    focus_attr = ""
    focus_banner = ""
    if data.focused_gate_id:
        esc_focus = _esc(data.focused_gate_id)
        focus_attr = f' data-highlighted-gate="{esc_focus}"'
        if not data.pending_gates and not data.approvals:
            focus_banner = (
                f'<p class="muted">No persisted gate record matches \'{esc_focus}\'.</p>'
            )
        else:
            focus_banner = (
                f'<p class="muted">Focused gate: <span class="mono">{esc_focus}</span></p>'
            )
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{STRICT_APP_CSP}">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>Raildeck Gate Review</title><style>{_GATE_CARD_CSS}</style></head><body>"
        f'<section class="gate-card" data-raildeck-sep="SEP-1865"{focus_attr}>'
        '<div class="gate-head"><h1>Raildeck Gate Review</h1>'
        '<span class="badge badge-warn">Human-Only Governance</span></div>'
        f"{focus_banner}"
        f"<dl><dt>Active Run</dt><dd>{run_display}</dd>"
        f"<dt>Workspace</dt><dd>{ws_display}</dd>"
        f"<dt>Pending Gates</dt><dd>{len(data.pending_gates)}</dd>"
        f"<dt>Recorded Approvals</dt><dd>{len(data.approvals)}</dd></dl>"
        f"<div><h2>Pending Gates</h2>{_render_pending_gates_html(data.pending_gates)}</div>"
        f"<div><h2>Recorded Approvals</h2>{_render_approvals_html(data.approvals)}</div>"
        f'<p class="notice">{_esc(HUMAN_ONLY_NOTICE)}</p>'
        "</section></body></html>"
    )


def render_gate_review_html(
    *,
    workspace_root: Path,
    run_id: str | None = None,
    pending_gates: Sequence[Mapping[str, Any]] = (),
    approvals: Sequence[Mapping[str, Any]] = (),
) -> str:
    """Render an escaped, zero-CDN SEP-1865 Gate Review HTML card."""
    return _render_gate_card_html(
        workspace_root, _GateCardData(run_id, pending_gates, approvals)
    )


def _has_existing_db(runtime: Any) -> tuple[bool, Path | None]:
    if getattr(runtime, "is_initialized", False) and getattr(runtime, "_db", None) is not None:
        return True, getattr(runtime, "_db_path", None)
    db_path = getattr(runtime, "_db_path", None)
    if isinstance(db_path, Path) and db_path.is_file() and not db_path.is_symlink():
        return True, db_path
    return False, db_path if isinstance(db_path, Path) else None


def _query_gate_state_from_db(
    query_one: Callable[..., Any],
    query_all: Callable[..., Any],
    requested_run_id: str | None,
) -> tuple[str | None, str, list[dict[str, Any]], list[dict[str, Any]]]:
    if requested_run_id:
        run_row = query_one("SELECT run_id, stage FROM runs WHERE run_id = ?", (requested_run_id,))
        if run_row is None:
            raise KeyError(f"Run not found: {requested_run_id}")
    else:
        run_row = query_one("SELECT run_id, stage FROM runs ORDER BY updated_at DESC, rowid DESC LIMIT 1")  # noqa: E501
        if run_row is None:
            return None, "", [], []
    run_id, default_stage = str(run_row["run_id"]), str(run_row["stage"] or "")
    apr_rows = query_all(
        "SELECT approval_id, run_id, gate_id, principal_id, role, artifact_digest, "
        "decision, reason, created_at, expires_at FROM approvals "
        "WHERE run_id = ? ORDER BY created_at ASC, rowid ASC", (run_id,),
    )
    approvals = [
        {
            "approval_id": str(r["approval_id"]), "run_id": str(r["run_id"]),
            "gate_id": str(r["gate_id"]), "principal_id": str(r["principal_id"]),
            "role": str(r["role"]), "stage": default_stage or str(r["role"] or "—"),
            "artifact_digest": str(r["artifact_digest"]), "decision": str(r["decision"]),
            "reason": str(r["reason"]), "created_at": str(r["created_at"]),
            "expires_at": str(r["expires_at"]),
        }
        for r in apr_rows
    ]
    evt_rows = query_all(
        "SELECT seq, task_id, event_type, actor, payload_json, occurred_at FROM outbox "
        "WHERE run_id = ? ORDER BY seq ASC LIMIT 10000", (run_id,),
    )
    events: list[dict[str, Any]] = []
    for r in evt_rows:
        try:
            payload = json.loads(str(r["payload_json"]))
        except ValueError:
            payload = {}
        events.append({
            "seq": int(r["seq"]), "task_id": r["task_id"], "event_type": str(r["event_type"]),
            "actor": str(r["actor"]), "payload": payload if isinstance(payload, dict) else {},
            "occurred_at": str(r["occurred_at"]),
        })
    proj_mod = importlib.import_module("raildeck.surfaces.hub.projection")
    pending = [
        {
            "gate_id": str(item["gate_id"]), "status": "pending",
            "stage": str(item["stage"] or default_stage or "review"),
            "timestamp": str(item["occurred_at_iso"] or "—"),
        }
        for item in proj_mod.derive_chronological_pending_gates(events, approvals)
    ]
    return run_id, default_stage, pending, approvals


def _read_only_gate_state(
    runtime: Any, requested_run_id: str | None,
) -> tuple[str | None, str, list[dict[str, Any]], list[dict[str, Any]], bool]:
    """Read gate review state strictly read-only without ever calling `runtime.ensure()`."""
    if getattr(runtime, "is_initialized", False) and getattr(runtime, "_db", None) is not None:
        db = runtime._db
        rid, stg, pend, aprs = _query_gate_state_from_db(
            db.query_one, db.query_all, requested_run_id
        )
        return rid, stg, pend, aprs, True
    has_db, db_path = _has_existing_db(runtime)
    if not has_db or db_path is None:
        if requested_run_id:
            raise KeyError(f"Run not found: {requested_run_id}")
        return None, "", [], [], False
    conn = sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True, timeout=2.0)
    conn.row_factory = sqlite3.Row
    try:
        rid, stg, pend, aprs = _query_gate_state_from_db(
            lambda sql, params=(): conn.execute(sql, params).fetchone(),
            lambda sql, params=(): conn.execute(sql, params).fetchall(),
            requested_run_id,
        )
        return rid, stg, pend, aprs, True
    except sqlite3.OperationalError:
        if requested_run_id:
            raise KeyError(f"Run not found: {requested_run_id}") from None
        return None, "", [], [], False
    finally:
        conn.close()


def _compute_gate_etag(
    run_id: str | None, stage: str,
    pending: Sequence[Mapping[str, Any]], approvals: Sequence[Mapping[str, Any]],
) -> str:
    raw = json.dumps(
        {"run_id": run_id, "stage": stage, "pending": list(pending), "approvals": list(approvals)},
        sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")
    return f'"{hashlib.sha256(raw).hexdigest()}"'


def _query_param(query: Mapping[str, list[str]], key: str) -> str | None:
    vals = query.get(key)
    return vals[0].strip() if vals and vals[0].strip() else None


def build_gate_review_resource(
    runtime: Any, *, uri: str = GATE_REVIEW_UI_URI,
    run_id: str | None = None, include_ui_meta: bool = True,
) -> dict[str, Any]:
    """Build a strictly read-only SEP-1865 Gate Review MCP resource from persisted state."""
    query = parse_qs(urlsplit(uri).query, keep_blank_values=False)
    effective_run = run_id if run_id is not None else _query_param(query, "run_id")
    gate_filter = _query_param(query, "gate_id")
    resolved_run, stage, all_pending, all_approvals, _ = _read_only_gate_state(
        runtime, effective_run
    )
    if gate_filter is not None:
        pending_gates = [g for g in all_pending if g.get("gate_id") == gate_filter]
        approvals = [a for a in all_approvals if a.get("gate_id") == gate_filter]
    else:
        pending_gates, approvals = all_pending, all_approvals

    ws_root = Path(getattr(runtime, "workspace_root", Path.cwd()))
    html_doc = _render_gate_card_html(
        ws_root, _GateCardData(resolved_run, pending_gates, approvals, gate_filter)
    )
    meta: dict[str, Any] = {
        "sep": "SEP-1865", "version": APP_UI_VERSION, "humanOnly": True,
        "pendingCount": len(pending_gates), "approvalCount": len(approvals),
    }
    if gate_filter is not None:
        meta["focusedGateId"] = gate_filter
    if include_ui_meta:
        meta.update(
            etag=_compute_gate_etag(resolved_run, stage, pending_gates, approvals),
            projectionSchema="StudioProjection",
            ui={"csp": STRICT_APP_CSP},
        )
    return {
        "contents": [{"uri": uri, "mimeType": MCP_APP_MIME_TYPE, "text": html_doc, "_meta": meta}]
    }


def read_mcp_app_resource(uri: str, runtime: Any, *, hub_url: str = "") -> dict[str, Any]:
    """Render a sandboxed SEP-1865 `ui://raildeck/*` card from live SQLite projection."""
    parsed = urlsplit(uri)
    if parsed.scheme != "ui" or parsed.netloc != "raildeck":
        raise KeyError(f"Unsupported MCP app URI: {uri}")
    kind = _UI_KINDS.get(parsed.path)
    if kind is None:
        raise KeyError(f"Unknown Raildeck MCP app URI: {uri}")
    if kind == "gate-review":
        return build_gate_review_resource(runtime, uri=uri, include_ui_meta=True)

    run_id = _query_param(parse_qs(parsed.query, keep_blank_values=False), "run_id")
    proj_mod = importlib.import_module("raildeck.surfaces.hub.projection")
    has_db, _ = _has_existing_db(runtime)
    if not has_db:
        if run_id is not None:
            raise KeyError(f"Run not found: {run_id}")
        projection, etag = proj_mod._empty_projection(connected=True)
    else:
        runtime.ensure()
        tasks_mod = importlib.import_module("raildeck.kernel.tasks")
        try:
            projection, etag = proj_mod.build_projection(runtime._db, run_id, connected=True)
        except tasks_mod.RunNotFoundError as exc:
            raise KeyError(str(exc)) from exc

    ui_mod = importlib.import_module("raildeck.surfaces.hub.ui")
    html_str = str(ui_mod.render_mcp_app_card(kind, projection=projection, gate=None, hub_url=hub_url))  # noqa: E501
    meta = {
        "sep": "SEP-1865", "humanOnly": True, "etag": etag,
        "projectionSchema": "StudioProjection", "ui": {"csp": STRICT_APP_CSP},
    }
    return {
        "contents": [{
            "uri": uri, "mimeType": MCP_APP_MIME_TYPE,
            "text": _ensure_csp_meta(html_str), "_meta": meta,
        }]
    }
