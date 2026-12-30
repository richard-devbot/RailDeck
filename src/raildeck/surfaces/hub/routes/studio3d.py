"""Auto-discovered Hub routes for Studio 3D shell, jailed GLB streaming, and client ESM."""

from __future__ import annotations

import base64
import contextlib
import importlib
import importlib.util
import json
import os
import secrets
import sqlite3
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Final
from urllib.parse import quote, unquote

from raildeck.governance.secrets import SecretRedactor
from raildeck.kernel.drift import TraceabilityDriftScanner
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.tasks import RunNotFoundError
from raildeck.runtime.redteam import verify_gold_attestation_seal
from raildeck.runtime.sandbox.microvm.detect import detect_host_sandboxes
from raildeck.runtime.telemetry.genai_semconv import is_content_capture_enabled
from raildeck.runtime.telemetry.otlp_signals import OtelEndpointError, validate_otlp_endpoint
from raildeck.surfaces.cli.guard_cmd import GUARD_PREDICATE_TYPE, verify_guard_receipt
from raildeck.surfaces.hub.projection import (
    build_projection,
    load_attestations,
    resolve_latest_run_id,
)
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

_FALLBACK_GLB_SLOTS: Final[frozenset[str]] = frozenset(
    {"manager", "worker", "librarian", "human-approver", "manager-desk", "manager-chair"}
)
_MAX_RECEIPT_BYTES: Final[int] = 262_144
_JS_MIME: Final[str] = "application/javascript; charset=utf-8"
_CLIENT_ASSET_MIME: Final[dict[str, str]] = {
    "studio3d.css": "text/css; charset=utf-8",
    **{f: _JS_MIME for f in (
        "cast-assets.js", "locomotion.js", "robot-poses.js", "robot.js",
        "office-architecture.js", "animator.js", "glb-loader.js",
        "office-scene.js", "hud-inspector.js", "boot.js", "fallback.js",
    )},
}
_VENDOR_ASSET_MIME: Final[dict[str, str]] = {
    f: _JS_MIME for f in (
        "three.module.min.js", "three.core.min.js", "GLTFLoader.js",
        "SkeletonUtils.js", "OrbitControls.js", "BufferGeometryUtils.js",
    )
}
_ASSET_HEADERS: Final[dict[str, str]] = {"Cache-Control": "private, max-age=3600", "X-Content-Type-Options": "nosniff"}  # noqa: E501
_CLIENT_HEADERS: Final[dict[str, str]] = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}  # noqa: E501
_VENDOR_HEADERS: Final[dict[str, str]] = {"Cache-Control": "public, max-age=31536000, immutable", "X-Content-Type-Options": "nosniff"}  # noqa: E501
_MISSING_MSG: Final[str] = "Optional extra 'raildeck-studio3d' is not installed. Install raildeck[studio3d] to enable /studio3d."  # noqa: E501


def _load_optional_module(name: str) -> Any | None:
    try:
        return importlib.import_module(name) if importlib.util.find_spec(name) is not None else None
    except (ImportError, ModuleNotFoundError):
        return None


def _canonical_glb_slots(glb_mod: Any | None) -> frozenset[str]:
    canonical = getattr(glb_mod, "CANONICAL_GLB_SLOTS", None) if glb_mod is not None else None
    return frozenset(canonical) if isinstance(canonical, dict) else _FALLBACK_GLB_SLOTS


def _resolve_hub_asset_dir(glb_mod: Any, hub: Any) -> Path | None:
    ws = getattr(hub, "workspace_root", None) if hub is not None else None
    resolver = getattr(glb_mod, "resolve_asset_dir", None) if glb_mod is not None else None
    if ws is None or not callable(resolver):
        return None
    try:
        return Path(resolver(workspace_root=Path(ws)))
    except TypeError:
        return None


def _state_dir(hub: Any) -> Path:
    db_path = getattr(getattr(hub, "db", None), "path", None)
    return db_path.parent if isinstance(db_path, Path) else Path(hub.workspace_root) / ".raildeck"


def _etag_matches(if_none_match: str, etag: str) -> bool:
    return any(t.strip() in {"*", etag, f"W/{etag}"} for t in if_none_match.split(","))


def _is_safe_token(raw: str) -> bool:
    return bool(raw) and raw == unquote(raw) and "/" not in raw and "\\" not in raw and ".." not in raw  # noqa: E501


def _open_sqlite_ro(path: Path) -> sqlite3.Connection | None:
    if not path.is_file() or path.is_symlink():
        return None
    with contextlib.suppress(sqlite3.Error):
        return sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=1.5)
    return None


def _read_safe_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file() or path.is_symlink():
        return None
    with contextlib.suppress(OSError, UnicodeDecodeError, json.JSONDecodeError):
        if path.stat().st_size <= _MAX_RECEIPT_BYTES:
            doc = json.loads(path.read_text(encoding="utf-8"))
            return doc if isinstance(doc, dict) else None
    return None


def _decode_dsse_statement(bundle: dict[str, Any]) -> dict[str, Any] | None:
    raw = bundle.get("payload")
    if not isinstance(raw, str) or not raw:
        return None
    with contextlib.suppress(ValueError, UnicodeDecodeError, json.JSONDecodeError):
        doc = json.loads(base64.b64decode(raw, validate=True).decode("utf-8"))
        return doc if isinstance(doc, dict) else None
    return None


def _load_evidence_docs(
    hub: Any, run_id: str, predicate_type: str, limit: int = 24
) -> list[dict[str, Any]]:
    """Read-only evidence JSON scan filtered by predicate_type (symlink-safe)."""
    ev_dir = _state_dir(hub) / "evidence"
    if not ev_dir.is_dir() or ev_dir.is_symlink():
        return []
    has_run = bool(run_id and run_id != "none")
    where = "WHERE run_id = ? " if has_run else ""
    sql = f"SELECT evidence_id FROM evidence_index {where}ORDER BY created_at DESC LIMIT {int(limit)}"  # noqa: E501
    try:
        rows = hub.db.query_all(sql, (run_id,) if has_run else ())
        store = EvidenceStore(ev_dir, db=hub.db)
    except (sqlite3.OperationalError, OSError):
        return []
    docs: list[dict[str, Any]] = []
    for row in rows:
        with contextlib.suppress(Exception):
            doc = json.loads(store.get_bytes(str(row["evidence_id"])).decode("utf-8"))
            if isinstance(doc, dict) and doc.get("predicate_type") == predicate_type:
                docs.append(doc)
    return docs


def _query_runs_list(hub: Any) -> list[dict[str, Any]]:
    with contextlib.suppress(sqlite3.OperationalError):
        rows = hub.db.query_all("SELECT run_id, state, stage FROM runs ORDER BY (stage = 'redteam_shadow' OR run_id LIKE 'redteam-%') ASC, updated_at DESC, rowid DESC LIMIT 25")  # noqa: E501
        return [{"run_id": str(r["run_id"]), "state": str(r["state"]), "stage": str(r["stage"]), "synthetic": r["stage"] == "redteam_shadow" or str(r["run_id"]).startswith("redteam-")} for r in rows]  # noqa: E501
    return []


def _query_desk_traces(hub: Any, run_id: str) -> dict[str, dict[str, Any]]:
    if not run_id or run_id == "none":
        return {}
    try:
        rows = hub.db.query_all("SELECT task_id, input_tokens, output_tokens, cost_usd, agent_exec_ms FROM attempts WHERE run_id = ?", (run_id,))  # noqa: E501
    except sqlite3.OperationalError:
        return {}
    buckets: dict[str, dict[str, Any]] = {}
    for row in rows:
        acc = buckets.setdefault(str(row["task_id"]), {"attempts": 0, "tokens": 0, "exec_ms": 0, "cost": Decimal("0"), "priced": False, "unpriced": False})  # noqa: E501
        acc["attempts"] += 1
        acc["tokens"] += int(row["input_tokens"]) + int(row["output_tokens"])
        acc["exec_ms"] += int(row["agent_exec_ms"])
        raw_cost = row["cost_usd"]
        if raw_cost is None or str(raw_cost).strip() == "":
            acc["unpriced"] = True
            continue
        try:
            acc["cost"] += Decimal(str(raw_cost))
            acc["priced"] = True
        except InvalidOperation:
            acc["unpriced"] = True
    return {tid: {"attempts": a["attempts"], "tokens": a["tokens"], "exec_ms": a["exec_ms"], "cost_usd": str(a["cost"]) if a["priced"] and not a["unpriced"] else None} for tid, a in buckets.items()}  # noqa: E501


def _query_evidence_and_drift(hub: Any, run_id: str) -> tuple[int, int, str]:
    if not run_id or run_id == "none":
        return 0, 0, "clean"
    evidence_count = 0
    with contextlib.suppress(sqlite3.OperationalError):
        row = hub.db.query_one(
            "SELECT COUNT(*) AS cnt FROM evidence_index WHERE run_id = ?", (run_id,)
        )
        evidence_count = int(row["cnt"]) if row is not None else 0
    try:
        evidence = EvidenceStore(_state_dir(hub) / "evidence", db=hub.db)
        report = TraceabilityDriftScanner(hub.db, evidence).scan(run_id)
        return evidence_count, len(report.findings), "clean" if report.clean else "drifted"
    except (sqlite3.OperationalError, RunNotFoundError, ValueError, OSError):
        return evidence_count, 0, "clean"


def _summarize_eval_cases(conn: sqlite3.Connection, eval_run_id: str) -> dict[str, Any]:
    rows = conn.execute(
        "SELECT passed, duration_ms, cost_usd, error_type FROM eval_cases WHERE eval_run_id = ?",
        (eval_run_id,),
    ).fetchall()
    total = len(rows)
    passed = sum(1 for r in rows if int(r[0]) == 1)
    infra = sum(1 for r in rows if r[3] and str(r[3]).startswith("infra"))
    cap = sum(1 for r in rows if int(r[0]) == 0 and not (r[3] and str(r[3]).startswith("infra")))
    durs = sorted(int(r[1]) for r in rows)
    p95 = durs[min(len(durs) - 1, int(len(durs) * 0.95))] if durs else None
    cost_sum, priced, unpriced = Decimal("0"), 0, 0
    for r in rows:
        if r[2] is None or str(r[2]).strip() == "":
            unpriced += 1
            continue
        try:
            cost_sum += Decimal(str(r[2]))
            priced += 1
        except InvalidOperation:
            unpriced += 1
    cost_display = (
        "unpriced" if priced == 0
        else (f"${cost_sum:.4f} (+{unpriced} unpriced)" if unpriced else f"${cost_sum:.4f}")
    )
    return {
        "pass_rate": round(passed / total, 4) if total else None, "p95_ms": p95,
        "infra_error_trials": infra, "capability_error_trials": cap,
        "cost_display": cost_display, "unpriced_trials": unpriced,
    }


def _project_evals(hub: Any, redactor: SecretRedactor) -> dict[str, Any]:
    """Read-only Evals ledger projection (mode=ro; never creates missing DB files)."""
    candidates = [_state_dir(hub) / "evals.sqlite3"]
    db_path = getattr(getattr(hub, "db", None), "path", None)
    if isinstance(db_path, Path) and db_path not in candidates:
        candidates.append(db_path)
    for cand in candidates:
        conn = _open_sqlite_ro(cand)
        if conn is None:
            continue
        try:
            cnt = conn.execute("SELECT COUNT(*) FROM eval_runs").fetchone()
            run_count = int(cnt[0]) if cnt else 0
            latest = (
                conn.execute(
                    "SELECT eval_run_id, dataset_name, model, prompt_version "
                    "FROM eval_runs ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                if run_count > 0 else None
            )
            if latest is None:
                continue
            return {
                "available": True, "run_count": run_count,
                "latest_run_id": redactor.redact(str(latest[0])),
                "dataset_name": redactor.redact(str(latest[1])),
                "model": redactor.redact(str(latest[2])),
                "prompt_version": redactor.redact(str(latest[3])),
                **_summarize_eval_cases(conn, str(latest[0])),
            }
        except sqlite3.Error:
            continue
        finally:
            conn.close()
    return {
        "available": False, "run_count": 0, "latest_run_id": None, "dataset_name": None,
        "model": None, "pass_rate": None, "p95_ms": None, "infra_error_trials": 0,
        "capability_error_trials": 0, "cost_display": "unpriced", "unpriced_trials": 0,
    }


def _norm_ev(doc: dict[str, Any]) -> dict[str, Any]:
    raw = doc.get("normalized_result")
    return raw if isinstance(raw, dict) else doc


def _project_redteam(hub: Any, run_id: str, redactor: SecretRedactor) -> dict[str, Any]:
    """Read-only Red Team probe & Gold Seal projection for Vault & Validator Lab."""
    docs = _load_evidence_docs(hub, run_id, "raildeck.redteam.probe.v1", limit=32)
    probe_records = len(docs)
    blocking_findings = sum(
        1 for d in docs
        if (n := _norm_ev(d)).get("passed") is False
        or n.get("blocked")
        or str(n.get("verdict") or "").lower() == "fail"
    )
    seal_present, seal_verified, self_signed = False, False, False
    probes_passed: list[str] = []
    att_dir = _state_dir(hub) / "attestations"
    files = sorted(att_dir.glob("*.gold.attest.json"), reverse=True)[:5] if (
        att_dir.is_dir() and not att_dir.is_symlink()
    ) else []
    for fp in files:
        bundle = _read_safe_json(fp)
        if bundle is None:
            continue
        seal_present = True
        stmt = _decode_dsse_statement(bundle) or {}
        raw_pred = stmt.get("predicate")
        pred: dict[str, Any] = raw_pred if isinstance(raw_pred, dict) else {}
        if isinstance(pred.get("probes_passed"), list):
            probes_passed = [redactor.redact(str(p)) for p in pred["probes_passed"][:8]]
        if verify_gold_attestation_seal(bundle).ok:
            seal_verified, self_signed = True, True
            break
    status = (
        "blocked" if blocking_findings > 0
        else ("gold_seal" if seal_verified else ("active" if probe_records > 0 else "idle"))
    )
    return {
        "status": status, "probe_records": probe_records, "blocking_findings": blocking_findings,
        "gold_seal_present": seal_present, "gold_seal_verified": seal_verified,
        "self_signed": self_signed, "probes_passed": probes_passed,
    }


def _project_otel(hub: Any, redactor: SecretRedactor) -> dict[str, Any]:
    """Read-only OTel cursor & privacy posture projection for Orchestrator HQ."""
    cursor = _read_safe_json(_state_dir(hub) / "otel_cursor.json") or {}
    ep = (
        os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
        or os.environ.get("RDK_OTEL_ENDPOINT", "").strip()
    )
    capture_on = bool(is_content_capture_enabled())
    ep_valid, ep_err = True, None
    if ep:
        try:
            validate_otlp_endpoint(ep, allow_loopback=True, resolve_dns=False)
        except (OtelEndpointError, ValueError) as exc:
            ep_valid, ep_err = False, redactor.redact(str(exc))
    return {
        "configured": bool(ep or cursor), "capture_content_enabled": capture_on,
        "scalar_only_filter": not capture_on, "content_leaves_host": capture_on,
        "endpoint_valid": ep_valid, "endpoint_error": ep_err,
        "last_seq": int(cursor.get("last_seq", 0) or 0),
        "spans_exported_total": int(cursor.get("spans_exported_total", 0) or 0),
        "updated_at": str(cursor["updated_at"]) if cursor.get("updated_at") else None,
        "supported_signals": ["traces", "metrics", "logs"],
    }


def _project_guard(hub: Any, redactor: SecretRedactor) -> dict[str, Any]:
    """Read-only PR Guard DSSE receipt & CI workflow presence projection."""
    ws = Path(hub.workspace_root)
    wf = ws / ".github" / "workflows" / "raildeck-pr-gate.yml"
    act = ws / ".github" / "actions" / "verify-attestation" / "action.yml"
    receipt_count, verified, self_signed = 0, False, False
    latest_verdict: str | None = None
    latest_sha: str | None = None
    candidates: list[Path] = []
    for sub in ("guard", "attestations"):
        d = _state_dir(hub) / sub
        if d.is_dir() and not d.is_symlink():
            candidates.extend(sorted(d.glob("*.json"), reverse=True)[:16])
    for fp in candidates:
        bundle = _read_safe_json(fp)
        stmt = _decode_dsse_statement(bundle) if bundle is not None else None
        if bundle is None or not stmt or stmt.get("predicateType") != GUARD_PREDICATE_TYPE:
            continue
        receipt_count += 1
        if latest_verdict is None:
            res = verify_guard_receipt(bundle, allow_self_signed=True)
            verified, self_signed = bool(res.ok), True
            latest_verdict = redactor.redact(str(res.verdict or ("pass" if res.ok else "fail")))
            latest_sha = redactor.redact(str(res.commit_sha or ""))[:12] or None
    return {
        "receipt_count": receipt_count, "latest_verdict": latest_verdict,
        "latest_commit_sha": latest_sha, "verified": verified, "self_signed": self_signed,
        "ci_workflow_present": wf.is_file() and not wf.is_symlink(),
        "ci_action_present": act.is_file() and not act.is_symlink(),
    }


def _project_sandbox(hub: Any, run_id: str, isolation_tier: str) -> dict[str, Any]:
    """Read-only fail-closed host sandbox capability & validation evidence projection."""
    caps = detect_host_sandboxes()
    unavailable_count, downgraded_count = 0, 0
    active_driver: str | None = None
    if run_id and run_id != "none":
        with contextlib.suppress(sqlite3.OperationalError):
            row = hub.db.query_one(
                "SELECT COUNT(*) AS cnt FROM attempts WHERE run_id = ? AND verdict = 'unavailable'",
                (run_id,),
            )
            unavailable_count = int(row["cnt"]) if row is not None else 0
    docs = _load_evidence_docs(hub, run_id, "raildeck.validation.v1", limit=24)
    ev_unavail = 0
    for doc in docs:
        norm = _norm_ev(doc)
        if active_driver is None and norm.get("driver_name"):
            active_driver = str(norm["driver_name"])
        if norm.get("downgraded"):
            downgraded_count += 1
        if str(norm.get("verdict") or "").lower() == "unavailable":
            ev_unavail += 1
    return {
        "run_isolation_tier": isolation_tier,
        "available_tiers": [t.value for t in caps.available_tiers()],
        "os_name": caps.os_name, "arch": caps.arch,
        "unavailable_count": max(unavailable_count, ev_unavail),
        "downgraded_count": downgraded_count, "active_driver": active_driver,
    }


def _enrich_projection(hub: Any, req: HttpRequest, proj: dict[str, Any]) -> dict[str, Any]:
    run_id, redactor = str(proj.get("run_id") or ""), SecretRedactor()
    traces = _query_desk_traces(hub, run_id)
    for desk in proj.get("desks") or ():
        if isinstance(desk, dict) and str(desk.get("task_id", "")) in traces:
            desk["trace"] = traces[str(desk["task_id"])]
    ev_count, drift_count, drift_status = _query_evidence_and_drift(hub, run_id)
    atts = load_attestations(hub.workspace_root)
    attest_count = sum(1 for a in atts if a.get("verified") or a.get("ok"))
    raw_budget = proj.get("budget")
    budget: dict[str, Any] = raw_budget if isinstance(raw_budget, dict) else {}
    total_tokens, priced_cost_usd = int(budget.get("total_tokens", 0)), budget.get("cost_usd")
    unpriced_entries = int(budget.get("unpriced_entries", 0) or 0)
    cost_display = str(budget.get("cost_display", "unpriced"))
    open_gates = len(proj.get("pending_approvals") or ())
    if run_id and run_id != "none":
        with contextlib.suppress(RunNotFoundError, sqlite3.OperationalError):
            pending_gates = collect_pending_gates(hub.db, run_id)
            proj["pending_approvals"] = [str(g["gate_id"]) for g in pending_gates]
            open_gates = len(pending_gates)
        with contextlib.suppress(RunNotFoundError, sqlite3.OperationalError):
            bsum = summarize_budget_entries(hub.db, run_id)
            total_tokens, priced_cost_usd = int(bsum["total_tokens"]), bsum["priced_cost_usd"]
            unpriced_entries, cost_display = int(bsum["unpriced_entries"]), str(bsum["cost_display"])  # noqa: E501
            if isinstance(proj.get("budget"), dict):
                proj["budget"]["unpriced_entries"] = unpriced_entries
    iso_tier = str(proj.get("isolation_tier", "tier_0_worktree"))
    proj.update(
        evidence_count=ev_count, drift_findings=drift_count, drift_status=drift_status,
        runs=_query_runs_list(hub), evals=_project_evals(hub, redactor),
        redteam=_project_redteam(hub, run_id, redactor), otel=_project_otel(hub, redactor),
        guard=_project_guard(hub, redactor), sandbox=_project_sandbox(hub, run_id, iso_tier),
    )
    proj["metrics"] = {
        "total_tokens": total_tokens, "cost_usd": priced_cost_usd,
        "priced_cost_usd": priced_cost_usd, "unpriced_entries": unpriced_entries,
        "cost_display": cost_display, "open_gates": open_gates,
        "drift_findings": drift_count, "attestation_count": attest_count,
        "eval_pass_rate": proj["evals"].get("pass_rate"),
        "sandbox_unavailable": proj["sandbox"]["unavailable_count"],
    }
    session = hub.auth.verify_request_session(req.headers)
    if session is not None and session.csrf_token:
        proj["csrf_hint"] = session.csrf_token
    return proj


def _fallback_studio3d_csp(nonce: str) -> str:
    return f"default-src 'self'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss: blob:; img-src 'self' data: blob:; object-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"  # noqa: E501


def _route_studio3d(hub: Any, req: HttpRequest) -> HttpResponse:
    mod = _load_optional_module("raildeck_studio3d")
    if mod is None:
        return text_response(_MISSING_MSG, status=404)
    try:
        proj, _ = build_projection(hub.db, req.query_one("run_id") or resolve_latest_run_id(hub.db), connected=True)  # noqa: E501
    except RunNotFoundError as exc:
        return text_response(str(exc), status=404)
    enriched = _enrich_projection(hub, req, proj)
    rid = str(enriched.get("run_id") or "")
    ws_path = f"/ws/events?run_id={quote(rid, safe='')}" if rid and rid != "none" else "/ws/events"
    nonce = secrets.token_urlsafe(16)
    glb_mod = _load_optional_module("raildeck_studio3d.glb_assets")
    asset_dir = _resolve_hub_asset_dir(glb_mod, hub) if glb_mod is not None else None
    csp_builder = getattr(mod, "build_studio3d_csp", None) or getattr(
        _load_optional_module("raildeck_studio3d.renderer"), "build_studio3d_csp", None
    )
    kwargs: dict[str, Any] = {"projection": enriched, "hub_ws_path": ws_path, "csp_nonce": nonce}
    if asset_dir is not None:
        kwargs["asset_dir"] = asset_dir
    try:
        rendered = str(mod.render_studio3d_html(**kwargs))
    except TypeError:
        kwargs.pop("asset_dir", None)
        try:
            rendered = str(mod.render_studio3d_html(**kwargs))
        except TypeError:
            rendered = str(mod.render_studio3d_html(projection=enriched, hub_ws_path=ws_path))
    csp = str(csp_builder(nonce)) if callable(csp_builder) else _fallback_studio3d_csp(nonce)
    return html_response(rendered, headers={**STRICT_HTML_SECURITY_HEADERS, "Content-Security-Policy": csp})  # noqa: E501


def _route_manifest(hub: Any, _req: HttpRequest) -> HttpResponse:
    glb_mod = _load_optional_module("raildeck_studio3d.glb_assets")
    if glb_mod is None:
        return json_response({"installed": False, "mode": "procedural", "loaded_count": 0, "total_slots": len(_FALLBACK_GLB_SLOTS), "slots": {}, "assets": {}})  # noqa: E501
    verified: dict[str, dict[str, Any]] = dict(glb_mod.load_glb_manifest(_resolve_hub_asset_dir(glb_mod, hub)).get("assets", {}))  # noqa: E501
    canonical: dict[str, dict[str, str]] = dict(glb_mod.CANONICAL_GLB_SLOTS)
    slots_out: dict[str, dict[str, Any]] = {}
    assets_out: dict[str, dict[str, Any]] = {}
    for slot, spec in canonical.items():
        meta = verified.get(slot)
        entry = {
            "url": f"/api/studio3d/assets/{slot}.glb", "filename": spec["filename"],
            "role": spec["role"], "room_id": spec["room_id"],
            "sha256": str(meta["sha256"]) if meta is not None else None,
            "size_bytes": int(meta["size_bytes"]) if meta is not None else 0,
            "license": str(meta.get("license", spec["license"])) if meta else spec["license"],
            "author": str(meta.get("author", spec["author"])) if meta else spec["author"],
            "available": meta is not None,
        }
        slots_out[slot] = entry
        if meta is not None:
            assets_out[slot] = entry
    return json_response({"installed": True, "mode": "glb" if assets_out else "procedural", "loaded_count": len(assets_out), "total_slots": len(canonical), "slots": slots_out, "assets": assets_out}, headers={"Cache-Control": "no-cache"})  # noqa: E501


def _route_glb_asset(hub: Any, req: HttpRequest) -> HttpResponse:
    raw_slot = req.path_params.get("slot", "")
    glb_mod = _load_optional_module("raildeck_studio3d.glb_assets")
    if not _is_safe_token(raw_slot) or raw_slot not in _canonical_glb_slots(glb_mod):
        return json_response({"error": f"GLB asset not found: {raw_slot}"}, status=404)
    if glb_mod is None:
        return json_response({"error": "raildeck-studio3d is not installed"}, status=404)
    resolved = glb_mod.resolve_verified_glb_path(raw_slot, _resolve_hub_asset_dir(glb_mod, hub))
    if resolved is None or resolved[0].is_symlink():
        return json_response({"error": f"GLB asset not available: {raw_slot}"}, status=404)
    real_path, sha256 = resolved
    etag = f'"{sha256}"'
    hdrs = {"ETag": etag, **_ASSET_HEADERS}
    if _etag_matches(req.header("if-none-match"), etag):
        return HttpResponse(304, "Not Modified", "", b"", hdrs)
    with contextlib.suppress(OSError):
        return HttpResponse(200, "OK", "model/gltf-binary", real_path.read_bytes(), hdrs)
    return json_response({"error": f"GLB asset unreadable: {raw_slot}"}, status=404)


def _route_attributions(hub: Any, _req: HttpRequest) -> HttpResponse:
    glb_mod = _load_optional_module("raildeck_studio3d.glb_assets")
    loader = getattr(glb_mod, "load_attributions_text", None) if glb_mod is not None else None
    text = str(loader(_resolve_hub_asset_dir(glb_mod, hub))) if callable(loader) else "# Raildeck Studio 3D Model Attributions\n\nNo local GLB assets installed.\n"  # noqa: E501
    return text_response(text, headers=_ASSET_HEADERS)


def _serve_packaged_file(
    raw_name: str, subdir: tuple[str, ...], allowlist: dict[str, str], headers: dict[str, str]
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
    with contextlib.suppress(OSError):
        return HttpResponse(200, "OK", allowlist[raw_name], resolved.read_bytes(), dict(headers))
    return json_response({"error": f"Studio 3D asset unreadable: {raw_name}"}, status=404)


def _route_client_asset(_hub: Any, req: HttpRequest) -> HttpResponse:
    return _serve_packaged_file(req.path_params.get("name", ""), ("client",), _CLIENT_ASSET_MIME, _CLIENT_HEADERS)  # noqa: E501


def _route_vendor_asset(_hub: Any, req: HttpRequest) -> HttpResponse:
    return _serve_packaged_file(req.path_params.get("name", ""), ("vendor", "three"), _VENDOR_ASSET_MIME, _VENDOR_HEADERS)  # noqa: E501


def register_routes(router: RouteTable) -> None:
    """Register Studio 3D HTML shell, GLB manifest/stream, vendor, and client ESM routes."""
    for path, handler in (
        ("/studio3d", _route_studio3d),
        ("/api/studio3d/manifest", _route_manifest),
        ("/api/studio3d/assets/{slot}.glb", _route_glb_asset),
        ("/api/studio3d/attributions", _route_attributions),
        ("/api/studio3d/client/{name}", _route_client_asset),
        ("/api/studio3d/vendor/{name}", _route_vendor_asset),
    ):
        router.add("GET", path, handler, auth_tier="read")


__all__ = ["register_routes"]
