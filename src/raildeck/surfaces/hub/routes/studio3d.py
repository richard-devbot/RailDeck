"""Auto-discovered Hub routes for Studio 3D shell, jailed GLB streaming, and client ESM."""

from __future__ import annotations

import importlib
import importlib.util
import secrets
import sqlite3
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Final
from urllib.parse import quote, unquote

from raildeck.kernel.drift import TraceabilityDriftScanner
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.tasks import RunNotFoundError
from raildeck.surfaces.hub.projection import build_projection, load_attestations
from raildeck.surfaces.hub.routes import (
    STRICT_HTML_SECURITY_HEADERS,
    HttpRequest,
    HttpResponse,
    RouteTable,
    html_response,
    json_response,
    text_response,
)
from raildeck.surfaces.hub.routes.live_metrics import (
    collect_pending_gates,
    summarize_budget_entries,
)

_CANONICAL_GLB_SLOTS: Final[frozenset[str]] = frozenset(
    {"manager", "worker", "librarian", "human-approver", "manager-desk", "manager-chair"}
)
_CLIENT_ASSET_MIME: Final[dict[str, str]] = {
    "studio3d.css": "text/css; charset=utf-8",
    "cast-assets.js": "application/javascript; charset=utf-8",
    "locomotion.js": "application/javascript; charset=utf-8",
    "robot-poses.js": "application/javascript; charset=utf-8",
    "robot.js": "application/javascript; charset=utf-8",
    "office-architecture.js": "application/javascript; charset=utf-8",
    "animator.js": "application/javascript; charset=utf-8",
    "glb-loader.js": "application/javascript; charset=utf-8",
    "office-scene.js": "application/javascript; charset=utf-8",
    "hud-inspector.js": "application/javascript; charset=utf-8",
    "boot.js": "application/javascript; charset=utf-8",
    "fallback.js": "application/javascript; charset=utf-8",
}
_VENDOR_ASSET_MIME: Final[dict[str, str]] = {
    "three.module.min.js": "application/javascript; charset=utf-8",
    "three.core.min.js": "application/javascript; charset=utf-8",
    "GLTFLoader.js": "application/javascript; charset=utf-8",
    "SkeletonUtils.js": "application/javascript; charset=utf-8",
    "OrbitControls.js": "application/javascript; charset=utf-8",
    "BufferGeometryUtils.js": "application/javascript; charset=utf-8",
}
_ASSET_HEADERS: Final[dict[str, str]] = {
    "Cache-Control": "private, max-age=3600",
    "X-Content-Type-Options": "nosniff",
}
_CLIENT_HEADERS: Final[dict[str, str]] = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
}
_VENDOR_HEADERS: Final[dict[str, str]] = {
    "Cache-Control": "public, max-age=31536000, immutable",
    "X-Content-Type-Options": "nosniff",
}
_MISSING_MSG: Final[str] = (
    "Optional extra 'raildeck-studio3d' is not installed. "
    "Install raildeck[studio3d] to enable /studio3d."
)


def _load_optional_module(name: str) -> Any | None:
    try:
        if importlib.util.find_spec(name) is None:
            return None
        return importlib.import_module(name)
    except (ImportError, ModuleNotFoundError):
        return None


def _etag_matches(if_none_match: str, etag: str) -> bool:
    return any(t.strip() in {"*", etag, f"W/{etag}"} for t in if_none_match.split(","))


def _is_safe_token(raw: str) -> bool:
    return (
        bool(raw)
        and raw == unquote(raw)
        and "/" not in raw
        and "\\" not in raw
        and ".." not in raw
    )


def _query_desk_traces(hub: Any, run_id: str) -> dict[str, dict[str, Any]]:
    """Aggregate per-task attempt stats (attempts, tokens, honest cost_usd, exec_ms)."""
    if not run_id or run_id == "none":
        return {}
    try:
        rows = hub.db.query_all(
            "SELECT task_id, input_tokens, output_tokens, cost_usd, agent_exec_ms "
            "FROM attempts WHERE run_id = ?",
            (run_id,),
        )
    except sqlite3.OperationalError:
        return {}
    buckets: dict[str, dict[str, Any]] = {}
    for row in rows:
        acc = buckets.setdefault(
            str(row["task_id"]),
            {"attempts": 0, "tokens": 0, "exec_ms": 0, "cost": Decimal("0"),
             "priced": False, "unpriced": False},
        )
        acc["attempts"] += 1
        acc["tokens"] += int(row["input_tokens"]) + int(row["output_tokens"])
        acc["exec_ms"] += int(row["agent_exec_ms"])
        raw_cost = row["cost_usd"]
        if raw_cost is None or str(raw_cost).strip() == "":
            acc["unpriced"] = True
        else:
            try:
                acc["cost"] += Decimal(str(raw_cost))
                acc["priced"] = True
            except InvalidOperation:
                acc["unpriced"] = True
    return {
        tid: {
            "attempts": a["attempts"],
            "tokens": a["tokens"],
            "cost_usd": str(a["cost"]) if a["priced"] and not a["unpriced"] else None,
            "exec_ms": a["exec_ms"],
        }
        for tid, a in buckets.items()
    }


def _query_evidence_and_drift(hub: Any, run_id: str) -> tuple[int, int, str]:
    if not run_id or run_id == "none":
        return 0, 0, "clean"
    evidence_count = 0
    try:
        row = hub.db.query_one(
            "SELECT COUNT(*) AS cnt FROM evidence_index WHERE run_id = ?", (run_id,)
        )
        evidence_count = int(row["cnt"]) if row is not None else 0
    except sqlite3.OperationalError:
        evidence_count = 0
    try:
        db_path = getattr(getattr(hub, "db", None), "path", None)
        state_dir = (
            db_path.parent
            if isinstance(db_path, Path)
            else Path(hub.workspace_root) / ".raildeck"
        )
        evidence = EvidenceStore(state_dir / "evidence", db=hub.db)
        report = TraceabilityDriftScanner(hub.db, evidence).scan(run_id)
        return evidence_count, len(report.findings), "clean" if report.clean else "drifted"
    except (sqlite3.OperationalError, RunNotFoundError, ValueError, OSError):
        return evidence_count, 0, "clean"


def _enrich_projection(hub: Any, req: HttpRequest, proj: dict[str, Any]) -> dict[str, Any]:
    run_id = str(proj.get("run_id") or "")
    traces = _query_desk_traces(hub, run_id)
    for desk in proj.get("desks") or ():
        if isinstance(desk, dict) and str(desk.get("task_id", "")) in traces:
            desk["trace"] = traces[str(desk["task_id"])]
    ev_count, drift_count, drift_status = _query_evidence_and_drift(hub, run_id)
    atts = load_attestations(hub.workspace_root)
    attest_count = sum(1 for a in atts if a.get("verified") or a.get("ok"))
    raw_budget = proj.get("budget")
    budget: dict[str, Any] = raw_budget if isinstance(raw_budget, dict) else {}
    total_tokens = int(budget.get("total_tokens", 0))
    priced_cost_usd: Any = budget.get("cost_usd")
    unpriced_entries = int(budget.get("unpriced_entries", 0) or 0)
    cost_display = str(budget.get("cost_display", "unpriced"))
    open_gates = len(proj.get("pending_approvals") or ())
    if run_id and run_id != "none":
        try:
            pending_gates = collect_pending_gates(hub.db, run_id)
            proj["pending_approvals"] = [str(g["gate_id"]) for g in pending_gates]
            open_gates = len(pending_gates)
        except (RunNotFoundError, sqlite3.OperationalError):
            pass
        try:
            bsum = summarize_budget_entries(hub.db, run_id)
            total_tokens = int(bsum["total_tokens"])
            priced_cost_usd = bsum["priced_cost_usd"]
            unpriced_entries = int(bsum["unpriced_entries"])
            cost_display = str(bsum["cost_display"])
            if isinstance(proj.get("budget"), dict):
                proj["budget"]["unpriced_entries"] = unpriced_entries
        except (RunNotFoundError, sqlite3.OperationalError):
            pass
    proj["evidence_count"] = ev_count
    proj["drift_findings"] = drift_count
    proj["drift_status"] = drift_status
    proj["metrics"] = {
        "total_tokens": total_tokens,
        "cost_usd": priced_cost_usd,
        "priced_cost_usd": priced_cost_usd,
        "unpriced_entries": unpriced_entries,
        "cost_display": cost_display,
        "open_gates": open_gates,
        "drift_findings": drift_count,
        "attestation_count": attest_count,
    }
    session = hub.auth.verify_request_session(req.headers)
    if session is not None and session.csrf_token:
        proj["csrf_hint"] = session.csrf_token
    return proj


def _fallback_studio3d_csp(nonce: str) -> str:
    return (
        "default-src 'self'; "
        f"script-src 'self' 'nonce-{nonce}'; "
        "style-src 'self' 'unsafe-inline'; "
        "connect-src 'self' ws: wss: blob:; "
        "img-src 'self' data: blob:; "
        "object-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    )


def _route_studio3d(hub: Any, req: HttpRequest) -> HttpResponse:
    mod = _load_optional_module("raildeck_studio3d")
    if mod is None:
        return text_response(_MISSING_MSG, status=404)
    try:
        proj, _ = build_projection(hub.db, req.query_one("run_id"), connected=True)
    except RunNotFoundError as exc:
        return text_response(str(exc), status=404)
    enriched = _enrich_projection(hub, req, proj)
    rid = str(enriched.get("run_id") or "")
    ws_path = f"/ws/events?run_id={quote(rid, safe='')}" if rid and rid != "none" else "/ws/events"
    nonce = secrets.token_urlsafe(16)
    renderer_mod = _load_optional_module("raildeck_studio3d.renderer")
    csp_builder = getattr(mod, "build_studio3d_csp", None) or getattr(
        renderer_mod, "build_studio3d_csp", None
    )
    try:
        rendered = str(
            mod.render_studio3d_html(projection=enriched, hub_ws_path=ws_path, csp_nonce=nonce)
        )
    except TypeError:
        rendered = str(mod.render_studio3d_html(projection=enriched, hub_ws_path=ws_path))
    csp = str(csp_builder(nonce)) if callable(csp_builder) else _fallback_studio3d_csp(nonce)
    headers = {**STRICT_HTML_SECURITY_HEADERS, "Content-Security-Policy": csp}
    return html_response(rendered, headers=headers)


def _route_manifest(_hub: Any, _req: HttpRequest) -> HttpResponse:
    glb_mod = _load_optional_module("raildeck_studio3d.glb_assets")
    if glb_mod is None:
        return json_response(
            {
                "installed": False, "mode": "procedural", "loaded_count": 0,
                "total_slots": len(_CANONICAL_GLB_SLOTS), "slots": {}, "assets": {},
            }
        )
    local: dict[str, Any] = glb_mod.load_glb_manifest()
    verified: dict[str, dict[str, Any]] = dict(local.get("assets", {}))
    canonical: dict[str, dict[str, str]] = dict(glb_mod.CANONICAL_GLB_SLOTS)
    slots_out: dict[str, dict[str, Any]] = {}
    assets_out: dict[str, dict[str, Any]] = {}
    for slot, spec in canonical.items():
        url = f"/api/studio3d/assets/{slot}.glb"
        meta = verified.get(slot)
        entry = {
            "url": url,
            "filename": spec["filename"],
            "role": spec["role"],
            "room_id": spec["room_id"],
            "sha256": str(meta["sha256"]) if meta is not None else None,
            "size_bytes": int(meta["size_bytes"]) if meta is not None else 0,
            "license": str(meta.get("license", spec["license"])) if meta else spec["license"],
            "author": str(meta.get("author", spec["author"])) if meta else spec["author"],
            "available": meta is not None,
        }
        slots_out[slot] = entry
        if meta is not None:
            assets_out[slot] = entry
    return json_response(
        {
            "installed": True,
            "mode": "glb" if assets_out else "procedural",
            "loaded_count": len(assets_out),
            "total_slots": len(canonical),
            "slots": slots_out,
            "assets": assets_out,
        },
        headers={"Cache-Control": "no-cache"},
    )


def _route_glb_asset(_hub: Any, req: HttpRequest) -> HttpResponse:
    raw_slot = req.path_params.get("slot", "")
    if not _is_safe_token(raw_slot) or raw_slot not in _CANONICAL_GLB_SLOTS:
        return json_response({"error": f"GLB asset not found: {raw_slot}"}, status=404)
    glb_mod = _load_optional_module("raildeck_studio3d.glb_assets")
    if glb_mod is None:
        return json_response({"error": "raildeck-studio3d is not installed"}, status=404)
    resolved: tuple[Path, str] | None = glb_mod.resolve_verified_glb_path(raw_slot)
    if resolved is None or resolved[0].is_symlink():
        return json_response({"error": f"GLB asset not available: {raw_slot}"}, status=404)
    real_path, sha256 = resolved
    etag = f'"{sha256}"'
    hdrs = {"ETag": etag, **_ASSET_HEADERS}
    if _etag_matches(req.header("if-none-match"), etag):
        return HttpResponse(304, "Not Modified", "", b"", hdrs)
    try:
        data = real_path.read_bytes()
    except OSError:
        return json_response({"error": f"GLB asset unreadable: {raw_slot}"}, status=404)
    return HttpResponse(200, "OK", "model/gltf-binary", data, hdrs)


def _route_attributions(_hub: Any, _req: HttpRequest) -> HttpResponse:
    glb_mod = _load_optional_module("raildeck_studio3d.glb_assets")
    if glb_mod is not None and callable(getattr(glb_mod, "load_attributions_text", None)):
        text = str(glb_mod.load_attributions_text())
    else:
        text = "# Raildeck Studio 3D Model Attributions\n\nNo local GLB assets installed.\n"
    return text_response(text, headers=_ASSET_HEADERS)


def _serve_packaged_file(
    raw_name: str,
    subdir: tuple[str, ...],
    allowlist: dict[str, str],
    headers: dict[str, str],
) -> HttpResponse:
    if not _is_safe_token(raw_name) or raw_name not in allowlist:
        return json_response({"error": f"Studio 3D asset not found: {raw_name}"}, status=404)
    mod = _load_optional_module("raildeck_studio3d")
    mod_file = getattr(mod, "__file__", None) if mod is not None else None
    if not isinstance(mod_file, str) or not mod_file:
        return json_response({"error": "raildeck-studio3d assets unavailable"}, status=404)
    base_dir = Path(mod_file).resolve().parent.joinpath(*subdir).resolve()
    candidate = base_dir / raw_name
    if candidate.is_symlink() or not candidate.is_file():
        return json_response({"error": f"Studio 3D asset missing: {raw_name}"}, status=404)
    resolved = candidate.resolve()
    if not resolved.is_relative_to(base_dir) or resolved.parent != base_dir:
        return json_response({"error": f"Studio 3D asset rejected: {raw_name}"}, status=404)
    try:
        body = resolved.read_bytes()
    except OSError:
        return json_response({"error": f"Studio 3D asset unreadable: {raw_name}"}, status=404)
    return HttpResponse(200, "OK", allowlist[raw_name], body, dict(headers))


def _route_client_asset(_hub: Any, req: HttpRequest) -> HttpResponse:
    return _serve_packaged_file(
        req.path_params.get("name", ""), ("client",), _CLIENT_ASSET_MIME, _CLIENT_HEADERS
    )


def _route_vendor_asset(_hub: Any, req: HttpRequest) -> HttpResponse:
    return _serve_packaged_file(
        req.path_params.get("name", ""), ("vendor", "three"), _VENDOR_ASSET_MIME, _VENDOR_HEADERS
    )


def register_routes(router: RouteTable) -> None:
    """Register Studio 3D HTML shell, GLB manifest/stream, vendor, and client ESM routes."""
    router.add("GET", "/studio3d", _route_studio3d, auth_tier="read")
    router.add("GET", "/api/studio3d/manifest", _route_manifest, auth_tier="read")
    router.add("GET", "/api/studio3d/assets/{slot}.glb", _route_glb_asset, auth_tier="read")
    router.add("GET", "/api/studio3d/attributions", _route_attributions, auth_tier="read")
    router.add("GET", "/api/studio3d/client/{name}", _route_client_asset, auth_tier="read")
    router.add("GET", "/api/studio3d/vendor/{name}", _route_vendor_asset, auth_tier="read")


__all__ = ["register_routes"]
