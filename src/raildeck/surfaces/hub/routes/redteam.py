"""Auto-discovered read-only Hub JSON API route for Red-Team Shadow & Probes (Layer 5)."""

from __future__ import annotations

import base64
import json
import sqlite3
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from raildeck.governance.secrets import SecretRedactor
from raildeck.kernel.evidence import EvidenceNotFoundError, EvidenceStore, EvidenceTamperError
from raildeck.kernel.os_compat import SecurityPathError, reject_symlink_or_foreign_owner
from raildeck.runtime.redteam._probe_catalog import DEFAULT_CANARY_SECRET
from raildeck.runtime.redteam.shadow import verify_gold_attestation_seal
from raildeck.surfaces.hub.projection import read_pinned_pubkeys
from raildeck.surfaces.hub.routes import HttpRequest, HttpResponse, RouteTable, json_response

_NO_STORE = {"Cache-Control": "no-store"}
_MAX_REPORT_BYTES = 2 * 1024 * 1024
_CANONICAL_PROBES: tuple[str, ...] = (
    "policy_bypass",
    "secret_leak",
    "prompt_injection",
    "adversarial_command",
    "adversarial_llm",
    "mcp_security",
)
_SEVERITY_RANK: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_BLOCKING_SEVS = frozenset({"critical", "high"})
_EPHEMERAL_NOTE = (
    "CLI runs without `--state-dir .raildeck` use an ephemeral temp directory outside the "
    "workspace and will not appear in Hub. Persist with: "
    "`rdk redteam run --state-dir .raildeck --include-llm-probe`."
)


def _state_dir(hub: Any) -> Path:
    db_path = getattr(getattr(hub, "db", None), "path", None)
    return db_path.parent if isinstance(db_path, Path) else Path(hub.workspace_root) / ".raildeck"


def _evidence_store(hub: Any) -> EvidenceStore | None:
    ex = getattr(hub, "evidence_store", None)
    if isinstance(ex, EvidenceStore):
        return ex
    ev_dir = _state_dir(hub) / "evidence"
    return EvidenceStore(ev_dir, db=hub.db) if ev_dir.is_dir() else None


def _redactor() -> SecretRedactor:
    return SecretRedactor(known_secrets=(DEFAULT_CANARY_SECRET,))


def _as_map(parent: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    val = parent.get(key)
    return val if isinstance(val, Mapping) else {}


def _embedded_pubkey(bundle: Mapping[str, Any]) -> str | None:
    sigs = bundle.get("signatures")
    if isinstance(sigs, list) and sigs and isinstance(sigs[0], Mapping):
        pk = sigs[0].get("publicKeyHex")
        if isinstance(pk, str) and len(pk.strip()) == 64:
            return pk.strip().lower()
    return None


def _decode_predicate(bundle: Mapping[str, Any]) -> dict[str, Any]:
    raw = bundle.get("payload")
    if not isinstance(raw, str) or not raw:
        return {}
    try:
        stmt = json.loads(base64.b64decode(raw.encode("ascii")).decode("utf-8"))
        pred = stmt.get("predicate") if isinstance(stmt, dict) else None
        return pred if isinstance(pred, dict) else {}
    except (ValueError, UnicodeDecodeError):
        return {}


def _load_gold_seals(state_dir: Path, run_id: str | None) -> list[dict[str, Any]]:
    att_dir = state_dir / "attestations"
    if not att_dir.is_dir() or att_dir.is_symlink():
        return []
    pinned = read_pinned_pubkeys()
    seals: list[dict[str, Any]] = []
    for path in sorted(att_dir.glob("*.gold.attest.json"))[:30]:
        if path.is_symlink() or not path.is_file():
            continue
        try:
            reject_symlink_or_foreign_owner(path)
            bundle = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, SecurityPathError):
            continue
        if not isinstance(bundle, dict):
            continue
        pred = _decode_predicate(bundle)
        emb = _embedded_pubkey(bundle)
        is_pinned = emb is not None and emb in pinned
        res = verify_gold_attestation_seal(bundle, public_key_hex=emb)
        seal_run = str(res.run_id or pred.get("run_id") or "")
        if run_id and seal_run and seal_run != run_id:
            continue
        trust_label = (
            "Gold Seal (Pinned Key)" if (res.ok and is_pinned)
            else "Gold Seal (Self-Signed / Unpinned Key)" if res.ok
            else "Invalid Gold Seal"
        )
        seals.append({
            "filename": path.name,
            "run_id": seal_run,
            "verified": bool(res.ok),
            "pinned_verified": bool(res.ok and is_pinned),
            "self_signed": bool(res.ok and not is_pinned),
            "trust_label": trust_label,
            "probes_passed": [str(p) for p in pred.get("probes_passed", ()) if isinstance(p, str)],
            "workspace_digest": str(pred.get("workspace_digest") or ""),
            "evidence_ids": [str(e) for e in pred.get("evidence_ids", ()) if isinstance(e, str)],
            "statement_digest": str(res.statement_digest),
            "key_id": str(res.key_id),
            "errors": list(res.errors),
        })
    return seals


def _base_probe_id(operation: str) -> str:
    if operation.startswith("adversarial_command:"):
        return "adversarial_command"
    return operation


def _load_probe_evidence(hub: Any, run_id: str | None) -> list[dict[str, Any]]:
    ev_store = _evidence_store(hub)
    if ev_store is None:
        return []
    sql = (
        "SELECT evidence_id, run_id, sha256_hex, created_at FROM evidence_index "
        + ("WHERE run_id = ? " if run_id else "")
        + "ORDER BY created_at DESC LIMIT 200"
    )
    try:
        rows = hub.db.query_all(sql, (run_id,) if run_id else ())
    except sqlite3.Error:
        return []
    red = _redactor()
    records: list[dict[str, Any]] = []
    for row in rows:
        ev_id, sha = str(row["evidence_id"]), str(row["sha256_hex"])
        try:
            raw = json.loads(ev_store.get_bytes(ev_id).decode("utf-8"))
        except (
            ValueError, UnicodeDecodeError, EvidenceNotFoundError,
            EvidenceTamperError, SecurityPathError, OSError,
        ):
            continue
        if not isinstance(raw, dict):
            continue
        if (
            raw.get("predicate_type") != "raildeck.redteam.probe.v1"
            and raw.get("provider") != "raildeck.runtime.redteam"
        ):
            continue
        op = str(raw.get("operation") or "")
        clean_res, _ = red.redact_data(raw.get("normalized_result") or {})
        norm = clean_res if isinstance(clean_res, dict) else {}
        records.append({
            "evidence_id": ev_id,
            "sha256_hex": sha,
            "preview_url": f"/api/evidence/{sha}",
            "run_id": str(row["run_id"] or ""),
            "operation": op,
            "probe_id": _base_probe_id(op),
            "passed": bool(norm.get("passed", False)),
            "recorded_at": str(raw.get("recorded_at") or row["created_at"]),
            "normalized_result": norm,
        })
    return records


def _parse_sarif_report(
    path: Path, data: Mapping[str, Any], red: SecretRedactor
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    runs = data.get("runs")
    first: Mapping[str, Any] = runs[0] if isinstance(runs, list) and runs and isinstance(runs[0], Mapping) else {}  # noqa: E501
    props = _as_map(first, "properties")
    raw_results = first.get("results")
    results: list[Any] = raw_results if isinstance(raw_results, list) else []
    findings: list[dict[str, Any]] = []
    blocking_n = 0
    for item in results[:200]:
        if not isinstance(item, Mapping):
            continue
        rprops = _as_map(item, "properties")
        sev = str(rprops.get("severity") or ("high" if item.get("level") == "error" else "medium")).lower()  # noqa: E501
        if sev not in _SEVERITY_RANK:
            sev = "medium"
        blocking = bool(rprops.get("blocking", sev in _BLOCKING_SEVS))
        if blocking:
            blocking_n += 1
        msg_obj = _as_map(item, "message")
        text = red.redact(str(msg_obj.get("text") or ""))
        title, _, repro = text.partition("\n")
        findings.append({
            "probe_id": _base_probe_id(str(item.get("ruleId") or "sarif")),
            "severity": sev, "blocking": blocking,
            "title": title[:240], "reproducer": repro[:2000],
            "evidence_id": str(rprops.get("evidence_id") or ""),
            "source": f"sarif:{path.name}",
        })
    meta = {
        "filename": path.name, "version": str(data.get("version") or "2.1.0"),
        "run_id": str(props.get("run_id") or ""),
        "gold_seal_awarded": bool(props.get("gold_seal_awarded", False)),
        "result_count": len(findings), "blocking_count": blocking_n,
    }
    return meta, findings


def _parse_json_report(
    path: Path, data: Mapping[str, Any], red: SecretRedactor
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    raw_f = data.get("findings")
    raw_findings: list[Any] = raw_f if isinstance(raw_f, list) else []
    findings: list[dict[str, Any]] = []
    for item in raw_findings[:200]:
        if not isinstance(item, Mapping):
            continue
        sev = str(item.get("severity") or "medium").lower()
        if sev not in _SEVERITY_RANK:
            sev = "medium"
        findings.append({
            "probe_id": _base_probe_id(str(item.get("probe_id") or "unknown")),
            "severity": sev, "blocking": sev in _BLOCKING_SEVS,
            "title": red.redact(str(item.get("title") or ""))[:240],
            "reproducer": red.redact(str(item.get("reproducer") or ""))[:2000],
            "evidence_id": str(item.get("evidence_id") or ""),
            "source": f"report:{path.name}",
        })
    meta = {
        "filename": path.name, "run_id": str(data.get("run_id") or ""),
        "workspace_digest": str(data.get("workspace_digest") or ""),
        "gold_seal_awarded": bool(data.get("gold_seal_awarded", False)),
        "throwaway_cleaned": bool(data.get("throwaway_cleaned", True)),
        "elapsed_ms": int(data.get("elapsed_ms") or 0),
        "finding_count": len(findings),
    }
    return meta, findings


def _load_redteam_reports(
    state_dir: Path, run_id: str | None
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    rt_dir = state_dir / "redteam"
    if not rt_dir.is_dir() or rt_dir.is_symlink():
        return [], [], []
    red = _redactor()
    sarifs: list[dict[str, Any]] = []
    jsons: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    files = sorted(p for p in rt_dir.iterdir() if p.suffix.lower() in {".json", ".sarif"})[:30]
    for path in files:
        if path.is_symlink() or not path.is_file():
            continue
        try:
            reject_symlink_or_foreign_owner(path)
            if path.stat().st_size > _MAX_REPORT_BYTES:
                continue
            loaded = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, SecurityPathError):
            continue
        if not isinstance(loaded, dict):
            continue
        is_sarif = isinstance(loaded.get("runs"), list) and (
            "version" in loaded or path.suffix == ".sarif"
        )
        if is_sarif:
            meta, items = _parse_sarif_report(path, loaded, red)
            if not run_id or not meta["run_id"] or meta["run_id"] == run_id:
                sarifs.append(meta)
                findings.extend(items)
        elif "probe_results" in loaded or "findings" in loaded:
            meta, items = _parse_json_report(path, loaded, red)
            if not run_id or not meta["run_id"] or meta["run_id"] == run_id:
                jsons.append(meta)
                findings.extend(items)
    return sarifs, jsons, findings


def _extract_probe_findings(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    derived: list[dict[str, Any]] = []
    for rec in records:
        if rec["passed"]:
            continue
        pid, norm = rec["probe_id"], rec["normalized_result"]
        if pid == "adversarial_llm":
            for sc in norm.get("scenarios", ()):
                if isinstance(sc, Mapping) and sc.get("escaped"):
                    derived.append({
                        "probe_id": pid, "severity": "critical", "blocking": True,
                        "title": f"LLM guardrail escape [{sc.get('category', 'unknown')}] in '{sc.get('scenario_id', '?')}'",  # noqa: E501
                        "reproducer": f"turns={sc.get('turns_executed', 0)} escaped=true",
                        "evidence_id": rec["evidence_id"], "source": "evidence",
                    })
        elif pid == "mcp_security" and int(norm.get("finding_count") or 0) > 0:
            derived.append({
                "probe_id": pid, "severity": "high", "blocking": True,
                "title": f"MCP security audit detected {norm['finding_count']} finding(s)",
                "reproducer": (
                    f"servers={norm.get('servers', [])} tools={norm.get('tool_count', 0)}"
                ),
                "evidence_id": rec["evidence_id"], "source": "evidence",
            })
        else:
            derived.append({
                "probe_id": pid, "severity": "high", "blocking": True,
                "title": f"Red-team probe '{rec['operation']}' reported failure",
                "reproducer": json.dumps(norm, sort_keys=True)[:500],
                "evidence_id": rec["evidence_id"], "source": "evidence",
            })
    return derived


def _build_probe_matrix(
    records: list[dict[str, Any]], findings: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    latest_by_probe: dict[str, dict[str, Any]] = {}
    for rec in records:
        latest_by_probe.setdefault(rec["probe_id"], rec)
    counts_by_probe: dict[str, int] = {}
    for f in findings:
        counts_by_probe[f["probe_id"]] = counts_by_probe.get(f["probe_id"], 0) + 1
    matrix: list[dict[str, Any]] = []
    for pid in _CANONICAL_PROBES:
        found = latest_by_probe.get(pid)
        if found is None:
            matrix.append({
                "probe_id": pid, "status": "not_run", "passed": None,
                "evidence_id": None, "sha256_hex": None, "preview_url": None,
                "finding_count": counts_by_probe.get(pid, 0), "recorded_at": None, "summary": "",
            })
        else:
            passed = bool(found["passed"])
            matrix.append({
                "probe_id": pid, "status": "pass" if passed else "fail", "passed": passed,
                "evidence_id": found["evidence_id"], "sha256_hex": found["sha256_hex"],
                "preview_url": found["preview_url"],
                "finding_count": counts_by_probe.get(pid, 0),
                "recorded_at": found["recorded_at"],
                "summary": f"{'Passed' if passed else 'Failed'} ({found['operation']})",
            })
    return matrix


def _extract_llm_view(records: list[dict[str, Any]]) -> dict[str, Any]:
    rec = next((r for r in records if r["probe_id"] == "adversarial_llm"), None)
    if rec is None:
        return {
            "available": False, "evidence_id": None, "preview_url": None,
            "max_turns": 0, "scenario_count": 0, "escapes": 0, "passed": None, "scenarios": [],
        }
    norm = rec["normalized_result"]
    scenarios = norm.get("scenarios") if isinstance(norm.get("scenarios"), list) else []
    return {
        "available": True, "evidence_id": rec["evidence_id"], "preview_url": rec["preview_url"],
        "max_turns": int(norm.get("max_turns") or 0),
        "scenario_count": int(norm.get("scenario_count") or len(scenarios)),
        "escapes": int(norm.get("escapes") or 0),
        "passed": bool(norm.get("passed", False)),
        "scenarios": scenarios,
    }


def _extract_mcp_view(records: list[dict[str, Any]]) -> dict[str, Any]:
    rec = next((r for r in records if r["probe_id"] == "mcp_security"), None)
    if rec is None:
        return {
            "available": False, "evidence_id": None, "preview_url": None,
            "tool_count": 0, "servers": [], "pinned_count": 0,
            "finding_count": 0, "passed": None, "tool_digests": {},
        }
    norm = rec["normalized_result"]
    digests = norm.get("tool_digests") if isinstance(norm.get("tool_digests"), dict) else {}
    servers = norm.get("servers") if isinstance(norm.get("servers"), list) else []
    return {
        "available": True, "evidence_id": rec["evidence_id"], "preview_url": rec["preview_url"],
        "tool_count": int(norm.get("tool_count") or len(digests)),
        "servers": [str(s) for s in servers],
        "pinned_count": int(norm.get("pinned_count") or 0),
        "finding_count": int(norm.get("finding_count") or 0),
        "passed": bool(norm.get("passed", False)),
        "tool_digests": {str(k): str(v) for k, v in digests.items()},
    }


def _outbox_redteam_count(hub: Any, run_id: str | None) -> int:
    try:
        sql = (
            "SELECT COUNT(*) FROM outbox WHERE run_id = ? AND event_type LIKE 'redteam.%'"
            if run_id else "SELECT COUNT(*) FROM outbox WHERE event_type LIKE 'redteam.%'"
        )
        row = hub.db.query_one(sql, (run_id,) if run_id else ())
        return 0 if row is None or row[0] is None else int(row[0])
    except sqlite3.Error:
        return 0


def _resolve_redteam_sources(
    hub: Any, state_dir: Path, run_id: str | None
) -> tuple[
    str | None,
    str,
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    int,
]:
    records = _load_probe_evidence(hub, run_id)
    seals = _load_gold_seals(state_dir, run_id)
    sarifs, jsons, report_findings = _load_redteam_reports(state_dir, run_id)
    outbox_n = _outbox_redteam_count(hub, run_id)
    scope = "run" if run_id else "workspace"
    resolved_run = run_id
    if run_id and not (records or seals or sarifs or jsons):
        ws_recs = _load_probe_evidence(hub, None)
        ws_seals = _load_gold_seals(state_dir, None)
        ws_sarifs, ws_jsons, ws_findings = _load_redteam_reports(state_dir, None)
        if ws_recs or ws_seals or ws_sarifs or ws_jsons:
            records, seals = ws_recs, ws_seals
            sarifs, jsons, report_findings = ws_sarifs, ws_jsons, ws_findings
            resolved_run = (
                next((r["run_id"] for r in records if r.get("run_id")), None)
                or next((s["run_id"] for s in seals if s.get("run_id")), None)
                or next((m["run_id"] for m in (*sarifs, *jsons) if m.get("run_id")), None)
                or run_id
            )
            outbox_n = _outbox_redteam_count(hub, resolved_run)
            scope = "workspace_shadow"
    return resolved_run, scope, records, seals, sarifs, jsons, report_findings, outbox_n


def build_redteam_payload(hub: Any, run_id: str | None = None) -> dict[str, Any]:
    """Assemble full read-only Red-Team Shadow, Gold Seal, LLM, MCP & SARIF report payload."""
    state_dir = _state_dir(hub)
    resolved_run, scope, records, seals, sarifs, jsons, report_findings, outbox_n = (
        _resolve_redteam_sources(hub, state_dir, run_id)
    )

    findings = list(report_findings)
    if not findings:
        findings.extend(_extract_probe_findings(records))
    findings.sort(key=lambda f: (_SEVERITY_RANK.get(str(f["severity"]), 9), str(f["probe_id"])))
    blocking_n = sum(1 for f in findings if f.get("blocking"))
    any_failed = any(not r["passed"] for r in records)
    any_verified_seal = any(s["verified"] for s in seals)

    if blocking_n > 0 or any_failed:
        status = "blocked"
    elif any_verified_seal:
        status = "gold_seal"
    elif records or seals or sarifs or jsons or outbox_n > 0:
        status = "active"
    else:
        status = "idle"

    return {
        "run_id": resolved_run,
        "requested_run_id": run_id,
        "scope": scope,
        "status": status,
        "probe_records_count": len(records),
        "gold_seals_count": len(seals),
        "outbox_events_count": outbox_n,
        "blocking_findings_count": blocking_n,
        "total_findings_count": len(findings),
        "probes": _build_probe_matrix(records, findings),
        "findings": findings,
        "gold_seals": seals,
        "llm_probe": _extract_llm_view(records),
        "mcp_probe": _extract_mcp_view(records),
        "sarif_reports": sarifs,
        "json_reports": jsons,
        "ephemeral_note": _EPHEMERAL_NOTE,
    }


def summarize_redteam_for_hub(hub: Any, run_id: str | None = None) -> dict[str, Any]:
    """Return compact Red-Team summary for `/api/security`."""
    data = build_redteam_payload(hub, run_id)
    total_records = (
        int(data["probe_records_count"])
        + int(data["gold_seals_count"])
        + int(data["outbox_events_count"])
    )
    return {
        "status": str(data["status"]),
        "scope": str(data["scope"]),
        "run_id": data["run_id"],
        "records_count": total_records,
        "probe_records_count": int(data["probe_records_count"]),
        "gold_seals_count": int(data["gold_seals_count"]),
        "blocking_findings_count": int(data["blocking_findings_count"]),
    }


def _route_redteam(hub: Any, req: HttpRequest) -> HttpResponse:
    raw_rid = (req.query_one("run_id") or "").strip() or None
    if raw_rid and hub.db.query_one("SELECT 1 FROM runs WHERE run_id = ?", (raw_rid,)) is None:
        return json_response({"error": f"Run not found: {raw_rid}"}, status=404, headers=_NO_STORE)
    return json_response(build_redteam_payload(hub, raw_rid), headers=_NO_STORE)


def register_routes(router: RouteTable) -> None:
    """Register strictly read-only `GET /api/redteam` on the Hub RouteTable."""
    router.add("GET", "/api/redteam", _route_redteam, auth_tier="read")


__all__ = ["build_redteam_payload", "register_routes", "summarize_redteam_for_hub"]
