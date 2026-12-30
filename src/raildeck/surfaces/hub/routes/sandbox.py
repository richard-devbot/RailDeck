"""Auto-discovered read-only Hub JSON API route for Fail-Closed Sandbox Posture (Layer 5)."""

from __future__ import annotations

import json
import os
import sqlite3
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from raildeck.governance.secrets import SecretRedactor
from raildeck.kernel.evidence import EvidenceNotFoundError, EvidenceStore, EvidenceTamperError
from raildeck.kernel.os_compat import SecurityPathError
from raildeck.runtime.sandbox.microvm.detect import HostSandboxCapabilities, detect_host_sandboxes
from raildeck.runtime.telemetry.genai_semconv import (
    CAPTURE_CONTENT_ENV_VAR,
    is_content_capture_enabled,
)
from raildeck.runtime.telemetry.otel_exporter import (
    DEFAULT_OTLP_ENDPOINT,
    OtelExporterConfig,
    OutboxOtelExporter,
)
from raildeck.runtime.telemetry.otlp_signals import (
    OTLP_SIGNALS,
    OtelEndpointError,
    derive_signal_endpoint,
    validate_otlp_endpoint,
)
from raildeck.surfaces.hub.projection import resolve_latest_run_id
from raildeck.surfaces.hub.routes import HttpRequest, HttpResponse, RouteTable, json_response

_NO_STORE = {"Cache-Control": "no-store"}
_MAX_EXECUTIONS = 100
_TIER_RANK: dict[str, int] = {
    "tier_0_worktree": 0,
    "tier_1_local_microvm": 1,
    "tier_2_container": 2,
    "tier_3_wasi": 3,
    "tier_4_virtual_desktop": 4,
}


def _state_dir(hub: Any) -> Path:
    db_path = getattr(getattr(hub, "db", None), "path", None)
    return db_path.parent if isinstance(db_path, Path) else Path(hub.workspace_root) / ".raildeck"


def _evidence_store(hub: Any) -> EvidenceStore | None:
    ex = getattr(hub, "evidence_store", None)
    if isinstance(ex, EvidenceStore):
        return ex
    ev_dir = _state_dir(hub) / "evidence"
    return EvidenceStore(ev_dir, db=hub.db) if ev_dir.is_dir() else None


def _run_isolation_tier(hub: Any, run_id: str | None) -> str | None:
    if not run_id:
        return None
    try:
        row = hub.db.query_one("SELECT isolation_tier FROM runs WHERE run_id = ?", (run_id,))
    except sqlite3.Error:
        return None
    return None if row is None or row["isolation_tier"] is None else str(row["isolation_tier"])


def _tier_matrix(caps: HostSandboxCapabilities) -> list[dict[str, Any]]:
    t0_bins = [n for n, p in (("sandbox-exec", caps.sandbox_exec_path), ("bwrap", caps.bwrap_path)) if p]  # noqa: E501
    t0_miss = (
        None if caps.tier_0_os_sandbox_available
        else f"No native OS sandbox binary (sandbox-exec/bwrap) on {caps.os_name}/{caps.arch}"
    )
    t1_bins = [
        n for n, p in (
            ("container", caps.apple_container_path), ("boxlite", caps.boxlite_path),
            ("krunvm", caps.krunvm_path), ("firecracker", caps.firecracker_path),
        ) if p
    ]
    if caps.tier_1_available:
        t1_miss = None
    elif caps.is_macos:
        t1_miss = "Apple `container` CLI not found (requires macOS arm64 + Apple Containerization)"
    elif caps.is_linux:
        t1_miss = (
            "No /dev/kvm R/W access" if not caps.kvm_accessible
            else "No Linux microVM binary (boxlite/krunvm/firecracker) found"
        )
    else:
        t1_miss = f"Local microVM runtime not available on {caps.os_name}/{caps.arch}"

    t2_bins = [
        n for n, ok in (
            ("docker", caps.docker_path is not None),
            ("firecracker+kvm", caps.is_linux and caps.kvm_accessible and caps.firecracker_path is not None),  # noqa: E501
        ) if ok
    ]
    t2_miss = None if caps.tier_2_available else f"`docker` binary not found on {caps.os_name}/{caps.arch}"  # noqa: E501
    t3_bins = ["wasmtime"] if caps.wasmtime_path is not None else []
    t3_miss = None if caps.tier_3_available else f"`wasmtime` binary not found on {caps.os_name}/{caps.arch}"  # noqa: E501
    return [
        {"tier": "tier_0_worktree", "label": "Tier 0 · Worktree OS Sandbox",
         "available": caps.tier_0_os_sandbox_available, "detected_binaries": t0_bins, "missing_reason": t0_miss},  # noqa: E501
        {"tier": "tier_1_local_microvm", "label": "Tier 1 · Local MicroVM",
         "available": caps.tier_1_available, "detected_binaries": t1_bins, "missing_reason": t1_miss},  # noqa: E501
        {"tier": "tier_2_container", "label": "Tier 2 · Container",
         "available": caps.tier_2_available, "detected_binaries": t2_bins, "missing_reason": t2_miss},  # noqa: E501
        {"tier": "tier_3_wasi", "label": "Tier 3 · WASI",
         "available": caps.tier_3_available, "detected_binaries": t3_bins, "missing_reason": t3_miss},  # noqa: E501
    ]


def serialize_host_capabilities(caps: HostSandboxCapabilities) -> dict[str, Any]:
    """Serialize `HostSandboxCapabilities` into an honest read-only API dict."""
    return {
        "os_name": caps.os_name,
        "arch": caps.arch,
        "available_tiers": [t.value for t in caps.available_tiers()],
        "tier_0_os_sandbox_available": caps.tier_0_os_sandbox_available,
        "apple_container_available": caps.apple_container_available,
        "linux_microvm_available": caps.linux_microvm_available,
        "tier_1_available": caps.tier_1_available,
        "tier_2_available": caps.tier_2_available,
        "tier_3_available": caps.tier_3_available,
        "kvm_device_exists": caps.kvm_device_exists,
        "kvm_accessible": caps.kvm_accessible,
        "binaries": {
            "sandbox_exec": caps.sandbox_exec_path is not None,
            "bwrap": caps.bwrap_path is not None,
            "apple_container": caps.apple_container_path is not None,
            "boxlite": caps.boxlite_path is not None,
            "krunvm": caps.krunvm_path is not None,
            "firecracker": caps.firecracker_path is not None,
            "docker": caps.docker_path is not None,
            "wasmtime": caps.wasmtime_path is not None,
        },
        "tiers": _tier_matrix(caps),
    }


def _as_map(parent: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    val = parent.get(key)
    return val if isinstance(val, Mapping) else {}


def _parse_sandbox_record(
    raw: Mapping[str, Any], ev_id: str, sha: str, recorded_fallback: str
) -> dict[str, Any] | None:
    if raw.get("predicate_type") != "raildeck.validation.v1":
        return None
    provider = str(raw.get("provider") or "")
    if not provider.startswith("raildeck.runtime.sandbox."):
        return None
    subj, params = _as_map(raw, "subject"), _as_map(raw, "parameters")
    norm = _as_map(raw, "normalized_result")
    red = SecretRedactor()
    lims = [str(x) for x in raw.get("limitations", ()) if isinstance(x, str)]
    eff = str(norm.get("effective_tier") or norm.get("isolation_tier") or "tier_0_worktree")
    req = str(norm.get("requested_tier") or eff)
    tier_0_caveat = eff == "tier_0_worktree" or "tier_0_worktree_sandbox_not_container" in lims
    return {
        "evidence_id": ev_id,
        "sha256_hex": sha,
        "preview_url": f"/api/evidence/{sha}",
        "run_id": str(subj.get("run_id") or ""),
        "task_id": str(subj.get("task_id") or ""),
        "check_name": str(raw.get("operation") or ""),
        "requested_tier": req,
        "effective_tier": eff,
        "driver_name": str(norm.get("driver_name") or "unavailable"),
        "fail_closed": bool(params.get("fail_closed", True)),
        "os_sandbox_applied": bool(norm.get("os_sandbox_applied", False)),
        "downgraded": bool(norm.get("downgraded", False)),
        "verdict": str(norm.get("verdict") or "unavailable").lower(),
        "is_infra_failure": bool(norm.get("is_infra_failure", False)),
        "returncode": norm.get("returncode"),
        "timed_out": bool(norm.get("timed_out", False)),
        "elapsed_ms": int(norm.get("elapsed_ms") or 0),
        "limitations": lims,
        "tier_0_caveat": tier_0_caveat,
        "summary": red.redact(str(norm.get("summary") or ""))[:1000],
        "recorded_at": str(raw.get("recorded_at") or recorded_fallback),
    }


def load_sandbox_executions(
    hub: Any, run_id: str | None = None, *, limit: int = _MAX_EXECUTIONS
) -> list[dict[str, Any]]:
    """Load up to `limit` redacted `raildeck.validation.v1` sandbox evidence records (no stdout)."""
    ev_store = _evidence_store(hub)
    if ev_store is None:
        return []
    sql = (
        "SELECT evidence_id, sha256_hex, created_at FROM evidence_index "
        + ("WHERE run_id = ? " if run_id else "")
        + "ORDER BY created_at DESC LIMIT 300"
    )
    try:
        rows = hub.db.query_all(sql, (run_id,) if run_id else ())
    except sqlite3.Error:
        return []
    items: list[dict[str, Any]] = []
    for row in rows:
        ev_id, sha = str(row["evidence_id"]), str(row["sha256_hex"])
        try:
            loaded = json.loads(ev_store.get_bytes(ev_id).decode("utf-8"))
        except (
            ValueError, UnicodeDecodeError, EvidenceNotFoundError,
            EvidenceTamperError, SecurityPathError, OSError,
        ):
            continue
        if not isinstance(loaded, dict):
            continue
        parsed = _parse_sandbox_record(loaded, ev_id, sha, str(row["created_at"]))
        if parsed is not None:
            items.append(parsed)
            if len(items) >= limit:
                break
    return items


def load_task_sandbox_executions(hub: Any, run_id: str) -> dict[str, list[dict[str, Any]]]:
    """Return `{task_id: [sandbox_execution, ...]}` for `/api/agents/trace` and `/api/review`."""
    by_task: dict[str, list[dict[str, Any]]] = {}
    for rec in load_sandbox_executions(hub, run_id, limit=_MAX_EXECUTIONS):
        tid = rec.get("task_id")
        if isinstance(tid, str) and tid:
            by_task.setdefault(tid, []).append(rec)
    return by_task


def hydrate_arena_race_sandbox(hub: Any, race: Mapping[str, Any]) -> dict[str, Any]:
    """Return a shallow copy of an Arena race dict with contender `sandbox` hydrated read-only."""
    ev_store = _evidence_store(hub)
    out = dict(race)
    contenders = race.get("contenders")
    if not isinstance(contenders, list):
        return out
    hydrated: list[dict[str, Any]] = []
    for c in contenders:
        if not isinstance(c, Mapping):
            continue
        item = dict(c)
        sb_meta: dict[str, Any] | None = None
        ev_ids = c.get("evidence_ids")
        if ev_store is not None and isinstance(ev_ids, list):
            for raw_eid in reversed(ev_ids):
                eid = str(raw_eid)
                try:
                    loaded = json.loads(ev_store.get_bytes(eid).decode("utf-8"))
                except (
                    ValueError, UnicodeDecodeError, EvidenceNotFoundError,
                    EvidenceTamperError, SecurityPathError, OSError,
                ):
                    continue
                if not isinstance(loaded, dict):
                    continue
                sha = eid.removeprefix("ev_")
                parsed = _parse_sandbox_record(loaded, eid, sha, "")
                if parsed is not None:
                    sb_meta = {
                        "requested_tier": parsed["requested_tier"],
                        "effective_tier": parsed["effective_tier"],
                        "driver_name": parsed["driver_name"],
                        "os_sandbox_applied": parsed["os_sandbox_applied"],
                        "downgraded": parsed["downgraded"],
                        "verdict": parsed["verdict"],
                        "is_infra_failure": parsed["is_infra_failure"],
                        "limitations": parsed["limitations"],
                        "evidence_id": parsed["evidence_id"],
                        "preview_url": parsed["preview_url"],
                    }
                    break
        item["sandbox"] = sb_meta
        hydrated.append(item)
    out["contenders"] = hydrated
    return out


def _rollup_executions(executions: list[dict[str, Any]]) -> dict[str, Any]:
    pass_n = sum(1 for e in executions if e["verdict"] == "pass")
    fail_n = sum(1 for e in executions if e["verdict"] == "fail")
    unavail_n = sum(1 for e in executions if e["verdict"] == "unavailable" or e["is_infra_failure"])
    down_n = sum(1 for e in executions if e["downgraded"])
    tiers = [str(e["effective_tier"]) for e in executions if e.get("effective_tier")]
    weakest = min(tiers, key=lambda t: _TIER_RANK.get(t, 0)) if tiers else None
    return {
        "total_executions": len(executions),
        "pass_count": pass_n,
        "fail_count": fail_n,
        "unavailable_count": unavail_n,
        "downgraded_count": down_n,
        "weakest_effective_tier": weakest,
    }


def summarize_sandbox_for_hub(hub: Any, run_id: str | None = None) -> dict[str, Any]:
    """Build compact sandbox posture summary for `/api/security`, `/api/metrics/overview`, OS."""
    caps = detect_host_sandboxes()
    iso_tier = _run_isolation_tier(hub, run_id)
    executions = load_sandbox_executions(hub, run_id, limit=_MAX_EXECUTIONS)
    rollup = _rollup_executions(executions)
    return {
        "host_os": caps.os_name,
        "host_arch": caps.arch,
        "host_available_tiers": [t.value for t in caps.available_tiers()],
        "run_isolation_tier": iso_tier,
        "isolation_tier": iso_tier or "tier_0_worktree",
        "effective_tier": rollup["weakest_effective_tier"] or iso_tier or "tier_0_worktree",
        "executions_count": rollup["total_executions"],
        "pass_count": rollup["pass_count"],
        "fail_count": rollup["fail_count"],
        "unavailable_count": rollup["unavailable_count"],
        "downgraded_count": rollup["downgraded_count"],
        "weakest_effective_tier": rollup["weakest_effective_tier"],
    }


def _route_sandbox(hub: Any, req: HttpRequest) -> HttpResponse:
    raw_rid = (req.query_one("run_id") or "").strip()
    if raw_rid:
        if hub.db.query_one("SELECT 1 FROM runs WHERE run_id = ?", (raw_rid,)) is None:
            return json_response({"error": f"Run not found: {raw_rid}"}, status=404, headers=_NO_STORE)  # noqa: E501
        run_id: str | None = raw_rid
    else:
        run_id = resolve_latest_run_id(hub.db)
    caps = detect_host_sandboxes()
    executions = load_sandbox_executions(hub, raw_rid or None, limit=_MAX_EXECUTIONS)
    return json_response(
        {
            "run_id": run_id,
            "run_isolation_tier": _run_isolation_tier(hub, run_id),
            "host_capabilities": serialize_host_capabilities(caps),
            "executions": executions,
            "summary": _rollup_executions(executions),
        },
        headers=_NO_STORE,
    )


def _sanitize_endpoint_display(raw_url: str, red: SecretRedactor) -> tuple[str, bool]:
    parsed = urlsplit(raw_url.strip())
    host = (parsed.hostname or "").strip().lower()
    is_loop = host in {"localhost", "127.0.0.1", "::1"} or host.endswith(".localhost")
    if not parsed.scheme or not host:
        return red.redact(raw_url.strip())[:200], is_loop
    netloc = f"[{host}]" if ":" in host else host
    if parsed.port is not None:
        netloc = f"{netloc}:{parsed.port}"
    return red.redact(urlunsplit((parsed.scheme.lower(), netloc, parsed.path, "", ""))), is_loop


def inspect_otel_status(hub: Any, run_id: str | None) -> dict[str, Any]:
    """Return truthful read-only OTel status, content capture policy, and SSRF endpoint checks."""
    cursor_path = _state_dir(hub) / "otel_cursor.json"
    cursor_exists = cursor_path.is_file() and not cursor_path.is_symlink()
    raw_env = (
        os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
        or os.environ.get("RDK_OTEL_ENDPOINT", "").strip()
    )
    effective = raw_env or DEFAULT_OTLP_ENDPOINT
    red = SecretRedactor()
    ep_disp, is_loop = _sanitize_endpoint_display(effective, red)
    ep_valid, ep_err, derived = False, None, {}
    try:
        validated = validate_otlp_endpoint(effective, allow_loopback=True, resolve_dns=False)
        ep_valid = True
        derived = {
            sig: _sanitize_endpoint_display(
                derive_signal_endpoint(validated, sig, allow_loopback=True, resolve_dns=False), red
            )[0]
            for sig in OTLP_SIGNALS
        }
    except OtelEndpointError as exc:
        ep_err = red.redact(str(exc))
    try:
        status = OutboxOtelExporter(hub.db).status(run_id=run_id).to_dict()
    except (OSError, ValueError, sqlite3.Error):
        status = {
            "db_path": str(getattr(hub.db, "path", "")), "cursor_path": str(cursor_path),
            "last_seq": 0, "latest_outbox_seq": 0, "pending_events": 0,
            "spans_exported_total": 0, "events_by_type": {}, "updated_at": None,
            "sdk_available": False,
        }
    configured = cursor_exists or bool(raw_env)
    capture = is_content_capture_enabled()
    exp_state = (
        "not_configured" if not configured
        else "configured_idle" if int(status["spans_exported_total"]) == 0 and int(status["last_seq"]) == 0  # noqa: E501
        else "synced" if int(status["pending_events"]) == 0 else "lagging"
    )
    return {
        **status, "configured": configured, "cursor_exists": cursor_exists,
        "export_state": exp_state, "capture_content_enabled": capture,
        "content_leaves_host": capture, "scalar_only_filter": not capture,
        "capture_content_env_var": CAPTURE_CONTENT_ENV_VAR, "endpoint_display": ep_disp,
        "endpoint_valid": ep_valid, "endpoint_error": ep_err, "endpoint_is_loopback": is_loop,
        "supported_signals": list(OTLP_SIGNALS), "derived_endpoints": derived,
        "genai_semconv_supported": True, "watch_state": "external_cli_no_heartbeat",
    }


def _otlp_attr_map(attrs: list[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for item in attrs:
        k, v = str(item.get("key") or ""), item.get("value")
        if not k or not isinstance(v, dict):
            continue
        for vk in ("stringValue", "intValue", "doubleValue", "boolValue"):
            if vk in v:
                out[k] = v[vk]
                break
    return out


def _summarize_duration_hist(dps: list[dict[str, Any]]) -> dict[str, Any]:
    empty: dict[str, Any] = {
        "total_count": 0, "total_sum_seconds": 0.0, "min_seconds": None,
        "max_seconds": None, "buckets": [], "overflow_count": 0,
    }
    if not dps:
        return empty
    bounds = [float(b) for b in dps[0].get("explicitBounds", [])]
    b_cnts = [0] * (len(bounds) + 1)
    mins: list[float] = []
    maxs: list[float] = []
    total_count, total_sum = 0, 0.0
    for dp in dps:
        total_count += int(dp.get("count") or 0)
        total_sum = round(total_sum + float(dp.get("sum") or 0.0), 6)
        if dp.get("min") is not None:
            mins.append(float(dp["min"]))
        if dp.get("max") is not None:
            maxs.append(float(dp["max"]))
        raw_counts = dp.get("bucketCounts", [])
        for idx in range(min(len(raw_counts), len(b_cnts))):
            b_cnts[idx] += int(raw_counts[idx])
    return {
        "total_count": total_count, "total_sum_seconds": total_sum,
        "min_seconds": min(mins) if mins else None, "max_seconds": max(maxs) if maxs else None,
        "buckets": [{"le_seconds": b, "count": b_cnts[i]} for i, b in enumerate(bounds)],
        "overflow_count": b_cnts[-1] if b_cnts else 0,
    }


def _summarize_metrics_payload(payload: dict[str, Any]) -> dict[str, Any]:
    rms = payload.get("resourceMetrics") or []
    metrics = rms[0].get("scopeMetrics", [{}])[0].get("metrics", []) if rms else []
    names = [str(m.get("name") or "") for m in metrics if m.get("name")]
    tok_series: list[dict[str, Any]] = []
    cost_series: list[dict[str, Any]] = []
    hist = _summarize_duration_hist([])
    for m in metrics:
        name = str(m.get("name") or "")
        if name == "gen_ai.client.token.usage":
            for dp in m.get("sum", {}).get("dataPoints", []):
                am = _otlp_attr_map(dp.get("attributes", []))
                tok_series.append({
                    "operation": am.get("gen_ai.operation.name"),
                    "provider": am.get("gen_ai.provider.name"),
                    "model": am.get("gen_ai.request.model"),
                    "token_type": am.get("gen_ai.token.type"),
                    "tokens": int(dp.get("asInt") or 0),
                })
        elif name == "raildeck.cost.usd":
            for dp in m.get("sum", {}).get("dataPoints", []):
                am = _otlp_attr_map(dp.get("attributes", []))
                cost_series.append({
                    "operation": am.get("gen_ai.operation.name"),
                    "provider": am.get("gen_ai.provider.name"),
                    "model": am.get("gen_ai.request.model"),
                    "cost_usd": float(dp.get("asDouble") or 0.0),
                })
        elif name == "gen_ai.client.operation.duration":
            hist = _summarize_duration_hist(m.get("histogram", {}).get("dataPoints", []))
    return {
        "metric_names": names, "token_usage_series": tok_series,
        "duration_histogram_summary": hist, "cost_metric_emitted": "raildeck.cost.usd" in names,
        "cost_series": cost_series,
    }


def build_otel_preview(hub: Any, run_id: str | None, limit: int) -> dict[str, Any]:
    """Run dry-run OTLP multi-signal export with capture_content=False forced (zero egress)."""
    cfg = OtelExporterConfig(
        include_genai_semconv=True, signals=OTLP_SIGNALS, capture_content=False, batch_limit=limit
    )
    exporter = OutboxOtelExporter(hub.db, cfg)
    status = exporter.status(run_id=run_id)
    res = exporter.export_signals(run_id=run_id, dry_run=True, limit=limit)
    payloads = res.signal_payloads or {}
    r_spans = (payloads.get("traces", {}).get("resourceSpans") or [{}])[0]
    spans = (r_spans.get("scopeSpans") or [{}])[0].get("spans", [])
    by_op: dict[str, int] = {}
    by_prov: dict[str, int] = {}
    by_mod: dict[str, int] = {}
    err_types: dict[str, int] = {}
    for sp in spans:
        am = _otlp_attr_map(sp.get("attributes", []))
        pairs = (
            ("gen_ai.operation.name", by_op), ("gen_ai.provider.name", by_prov),
            ("gen_ai.request.model", by_mod), ("error.type", err_types),
        )
        for key, bucket in pairs:
            if isinstance(am.get(key), str) and am[key]:
                bucket[am[key]] = bucket.get(am[key], 0) + 1
    r_logs = (payloads.get("logs", {}).get("resourceLogs") or [{}])[0]
    logs = (r_logs.get("scopeLogs") or [{}])[0].get("logRecords", [])
    metrics_sum = _summarize_metrics_payload(payloads.get("metrics", {}))
    return {
        "run_id": run_id, "limit": limit, "sampled_spans": len(spans),
        "pending_events": status.pending_events, "dry_run": True,
        "capture_content_forced_off": True,
        "signals": {
            "traces": {"span_count": len(spans), "error_span_count": sum(1 for s in spans if s.get("status", {}).get("code") == 2)},  # noqa: E501
            "metrics": metrics_sum,
            "logs": {"record_count": len(logs), "error_log_count": sum(1 for r in logs if r.get("severityText") == "ERROR")},  # noqa: E501
        },
        "genai_breakdown": {
            "by_operation": by_op, "by_provider": by_prov,
            "by_model": by_mod, "error_types": err_types,
        },
        "cost_metric_emitted": bool(metrics_sum["cost_metric_emitted"]),
    }


def register_routes(router: RouteTable) -> None:
    """Register strictly read-only `GET /api/sandbox` on the Hub RouteTable."""
    router.add("GET", "/api/sandbox", _route_sandbox, auth_tier="read")


__all__ = [
    "build_otel_preview",
    "hydrate_arena_race_sandbox",
    "inspect_otel_status",
    "load_sandbox_executions",
    "load_task_sandbox_executions",
    "register_routes",
    "serialize_host_capabilities",
    "summarize_sandbox_for_hub",
]
