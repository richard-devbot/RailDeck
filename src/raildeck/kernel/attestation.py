"""Cryptographic DSSE + in-toto v1 Flight Recorder attestations (Layer 3)."""

from __future__ import annotations

import base64
import binascii
import hmac
import json
from dataclasses import asdict, dataclass
from typing import Any, Required, TypedDict, Unpack

from raildeck.contracts import (
    Run,
    TaskState,
    ValidationVerdict,
    canonical_json_bytes,
    sha256_hex,
    utc_now,
)
from raildeck.kernel.approvals import ApprovalStore
from raildeck.kernel.budgets import BudgetLedger
from raildeck.kernel.db import KernelDatabase, dt_to_iso
from raildeck.kernel.ed25519 import Ed25519KeyPair, key_id_from_public_bytes, verify_signature
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.outbox import OutboxStore
from raildeck.kernel.tasks import TaskStore

IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
RAILD_PREDICATE_TYPE = "https://raildeck.dev/attestation/flight-recorder/v1"
DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json"
MAX_DSSE_SIGNATURES = 16

_OPTION_KEYS = frozenset(
    {"signing_key", "base_commit", "diff_sha256", "enforcement_tier", "policy_digest"}
)


class FlightRecorderOptions(TypedDict, total=False):
    """Keyword options for `build_flight_recorder_bundle` (enforcing Law 1 param budget)."""

    signing_key: Required[Ed25519KeyPair]
    base_commit: str
    diff_sha256: str
    enforcement_tier: str
    policy_digest: str


@dataclass(frozen=True)
class AttestationVerifyResult:
    """Offline verification result for a DSSE + in-toto Flight Recorder bundle."""

    ok: bool
    statement_digest: str
    key_id: str
    run_id: str
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize verification result to a plain JSON-safe dictionary."""
        return {**asdict(self), "errors": list(self.errors)}


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """Compute canonical IETF DSSEv1 Pre-Authentication Encoding (PAE)."""
    tb = payload_type.encode("utf-8")
    head = f"DSSEv1 {len(tb)} ".encode("ascii") + tb + f" {len(payload)} ".encode("ascii")
    return head + payload


def _extract_options(options: FlightRecorderOptions) -> tuple[Ed25519KeyPair, dict[str, str]]:
    unknown = set(options) - _OPTION_KEYS
    if unknown:
        raise TypeError(f"Unexpected keyword argument(s): {', '.join(sorted(unknown))}")
    signing_key = options.get("signing_key")
    if not isinstance(signing_key, Ed25519KeyPair):
        raise TypeError("build_flight_recorder_bundle requires signing_key: Ed25519KeyPair")
    return signing_key, {
        "base_commit": str(options.get("base_commit", "HEAD")),
        "diff_sha256": str(options.get("diff_sha256", "")),
        "enforcement_tier": str(options.get("enforcement_tier", "tier_1_kernel")),
        "policy_digest": str(options.get("policy_digest", "")),
    }


def _resolve_subject_sha256(run: Run, diff_sha256: str) -> str:
    cleaned = diff_sha256.strip().lower().removeprefix("sha256:")
    if len(cleaned) == 64 and all(ch in "0123456789abcdef" for ch in cleaned):
        return cleaned
    return sha256_hex(f"{run.run_id}:{run.spec_digest}:{diff_sha256}".encode())


def _resolve_overall_verdict(run: Run, verdicts: list[ValidationVerdict]) -> str:
    if verdicts:
        return ValidationVerdict.combine(verdicts).value
    if run.state is TaskState.SUCCEEDED:
        return ValidationVerdict.PASS.value
    if run.state is TaskState.FAILED:
        return ValidationVerdict.FAIL.value
    return ValidationVerdict.UNAVAILABLE.value


def _collect_tasks_and_attempts(
    task_store: TaskStore, run_id: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[ValidationVerdict]]:
    tasks_out: list[dict[str, Any]] = []
    attempts_out: list[dict[str, Any]] = []
    verdicts: list[ValidationVerdict] = []
    for t in task_store.list_tasks(run_id):
        tasks_out.append(t.model_dump(mode="json", exclude={"run_id", "budget_ceiling"}))
        for a in task_store.list_attempts(t.task_id):
            if a.verdict is not None:
                verdicts.append(a.verdict)
            dump = a.model_dump(mode="json", exclude={"run_id", "cost_usd"})
            dump["cost_display"] = a.cost_display
            attempts_out.append(dump)
    return tasks_out, attempts_out, verdicts


def _collect_verified_evidence(
    db: KernelDatabase, evidence: EvidenceStore, run_id: str,
) -> list[dict[str, Any]]:
    rows = db.query_all(
        "SELECT evidence_id, kind, metadata_json FROM evidence_index "
        "WHERE run_id = ? ORDER BY created_at ASC, evidence_id ASC",
        (run_id,),
    )
    verified: list[dict[str, Any]] = []
    for row in rows:
        eid = str(row["evidence_id"])
        # Re-read and SHA-256 verify every 0400 evidence blob; fails closed on tamper.
        blob = evidence.get_bytes(eid)
        entry: dict[str, Any] = {
            "evidence_id": eid, "sha256": sha256_hex(blob),
            "byte_length": len(blob), "kind": str(row["kind"]),
        }
        meta = json.loads(str(row["metadata_json"]))
        if isinstance(meta, dict) and "exit_code" in meta:
            entry["exit_code"] = meta["exit_code"]
        verified.append(entry)
    return verified


def _collect_outbox_summary(db: KernelDatabase, run_id: str) -> dict[str, Any]:
    rows = db.query_all(
        "SELECT seq, event_id, event_type, actor, payload_json FROM outbox "
        "WHERE run_id = ? ORDER BY seq ASC",
        (run_id,),
    )
    chain: list[dict[str, Any]] = []
    exit_codes: list[dict[str, Any]] = []
    for row in rows:
        seq, etype = int(row["seq"]), str(row["event_type"])
        chain.append({
            "seq": seq, "event_id": str(row["event_id"]),
            "event_type": etype, "actor": str(row["actor"]),
        })
        payload = json.loads(str(row["payload_json"]))
        if isinstance(payload, dict) and "exit_code" in payload:
            exit_codes.append({"seq": seq, "event_type": etype, "exit_code": payload["exit_code"]})
    return {
        "high_water_seq": OutboxStore(db).latest_seq(run_id),
        "event_count": len(rows),
        "chain_sha256": sha256_hex(canonical_json_bytes(chain)),
        "verification_exit_codes": exit_codes,
    }


def _assemble_statement(
    db: KernelDatabase, evidence: EvidenceStore, run_id: str, meta: dict[str, str],
) -> dict[str, Any]:
    task_store = TaskStore(db)
    run = task_store.get_run(run_id)
    tasks_out, attempts_out, verdicts = _collect_tasks_and_attempts(task_store, run_id)
    approvals = ApprovalStore(db).list_approvals(run_id)
    approvals_out = [apr.model_dump(mode="json", exclude={"run_id"}) for apr in approvals]
    sod_gate_ids = sorted({apr.gate_id for apr in approvals if apr.decision == "approved"})
    verified_evidence = _collect_verified_evidence(db, evidence, run_id)
    budget = BudgetLedger(db).summarize(run_id)
    run_sha = _resolve_subject_sha256(run, meta["diff_sha256"])
    subjects: list[dict[str, Any]] = [{
        "name": f"raildeck:run/{run.run_id}",
        "digest": {"sha256": run_sha, "gitCommit": meta["base_commit"]},
    }]
    subjects.extend(
        {"name": f"raildeck:evidence/{item['evidence_id']}", "digest": {"sha256": item["sha256"]}}
        for item in verified_evidence
    )
    return {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": RAILD_PREDICATE_TYPE,
        "predicate": {
            "schema_version": "1.0",
            "generated_at": dt_to_iso(utc_now()),
            "run": run.model_dump(mode="json", exclude={"budget_ceiling"}),
            "git": {"base_commit": meta["base_commit"], "diff_sha256": meta["diff_sha256"]},
            "governance": {
                "isolation_tier": run.isolation_tier.value,
                "enforcement_tier": meta["enforcement_tier"],
                "autonomy_level": run.autonomy_level.value,
                "policy_digest": meta["policy_digest"],
            },
            "verdict": _resolve_overall_verdict(run, verdicts),
            "telemetry": {
                **asdict(budget),
                "total_cost_usd": (
                    None if budget.total_cost_usd is None
                    else format(budget.total_cost_usd.normalize(), "f")
                ),
                "cost_display": budget.cost_display,
            },
            "tasks": tasks_out, "attempts": attempts_out, "approvals": approvals_out,
            "sod_gate_ids": sod_gate_ids, "outbox": _collect_outbox_summary(db, run_id),
            "evidence": verified_evidence,
        },
    }


def build_flight_recorder_bundle(
    *, db: KernelDatabase, evidence: EvidenceStore, run_id: str,
    **options: Unpack[FlightRecorderOptions],
) -> dict[str, Any]:
    """Compile persisted SQLite + 0400 Evidence state into a signed DSSE in-toto v1 bundle."""
    signing_key, meta = _extract_options(options)
    payload_bytes = canonical_json_bytes(_assemble_statement(db, evidence, run_id, meta))
    sig_bytes = signing_key.sign(dsse_pae(DSSE_PAYLOAD_TYPE, payload_bytes))
    return {
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "signatures": [{
            "keyid": signing_key.key_id, "sig": base64.b64encode(sig_bytes).decode("ascii"),
            "alg": "ed25519", "publicKeyHex": signing_key.public_key_hex,
        }],
        "statementDigest": sha256_hex(payload_bytes),
    }


def _decode_strict_b64(raw: Any, field: str) -> tuple[bytes | None, str | None]:
    if not isinstance(raw, str) or not raw:
        return None, f"DSSE field '{field}' must be a non-empty base64 string"
    try:
        decoded = base64.b64decode(raw.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError):
        return None, f"DSSE field '{field}' contains invalid base64"
    # Canonical round-trip check catches 1-bit flips even in unused base64 padding bits.
    if base64.b64encode(decoded).decode("ascii") != raw:
        return None, f"DSSE field '{field}' is non-canonical base64 (possible bit tamper)"
    return decoded, None


def _validate_predicate(predicate: Any) -> tuple[str, list[str]]:
    if not isinstance(predicate, dict):
        return "", ["in-toto statement predicate must be a JSON object"]
    errors: list[str] = []
    run_obj = predicate.get("run")
    raw_rid = run_obj.get("run_id") if isinstance(run_obj, dict) else None
    run_id = raw_rid if isinstance(raw_rid, str) else ""
    if not run_id:
        errors.append("in-toto predicate.run.run_id must be a non-empty string")
    for req_list in ("tasks", "attempts", "approvals", "evidence"):
        if not isinstance(predicate.get(req_list), list):
            errors.append(f"in-toto predicate.{req_list} must be a list")
    if not isinstance(predicate.get("outbox"), dict):
        errors.append("in-toto predicate.outbox must be an object")
    return run_id, errors


def _validate_statement(payload_bytes: bytes) -> tuple[str, list[str]]:
    try:
        stmt = json.loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return "", [f"in-toto payload is not valid UTF-8 JSON: {exc}"]
    if not isinstance(stmt, dict):
        return "", ["in-toto payload must be a JSON object"]
    errors: list[str] = []
    if stmt.get("_type") != IN_TOTO_STATEMENT_TYPE:
        errors.append(f"Invalid in-toto _type: expected {IN_TOTO_STATEMENT_TYPE!r}")
    if stmt.get("predicateType") != RAILD_PREDICATE_TYPE:
        errors.append(f"Invalid predicateType: expected {RAILD_PREDICATE_TYPE!r}")
    subjects = stmt.get("subject")
    valid_subjects = isinstance(subjects, list) and bool(subjects) and all(
        isinstance(s, dict) and isinstance(s.get("name"), str) and bool(s["name"])
        and isinstance(s.get("digest"), dict) and bool(s["digest"])
        for s in subjects
    )
    if not valid_subjects:
        errors.append("in-toto statement must include valid non-empty subject entries")
    run_id, pred_errors = _validate_predicate(stmt.get("predicate"))
    errors.extend(pred_errors)
    return run_id, errors


def _verify_sig_entry(entry: Any, pae: bytes, expected_pub: str | None) -> tuple[str, list[str]]:
    if not isinstance(entry, dict):
        return "", ["DSSE signature entry must be an object"]
    keyid, alg, pub_hex = entry.get("keyid"), entry.get("alg"), entry.get("publicKeyHex")
    if not isinstance(keyid, str) or not keyid:
        return "", ["DSSE signature missing keyid"]
    if alg != "ed25519":
        return keyid, [f"Unsupported DSSE signature alg: {alg!r}"]
    if not isinstance(pub_hex, str) or len(pub_hex) != 64:
        return keyid, ["DSSE signature missing valid 64-hex publicKeyHex"]
    try:
        pub_bytes = bytes.fromhex(pub_hex)
    except ValueError:
        return keyid, ["DSSE publicKeyHex is not valid hexadecimal"]
    if not hmac.compare_digest(keyid, key_id_from_public_bytes(pub_bytes)):
        return keyid, ["DSSE keyid does not match publicKeyHex fingerprint"]
    verify_pub = pub_hex.lower()
    if expected_pub is not None:
        normalized = expected_pub.strip().lower()
        if not hmac.compare_digest(verify_pub, normalized):
            return keyid, ["DSSE signature public key does not match expected public_key_hex"]
        verify_pub = normalized
    sig_bytes, b64_err = _decode_strict_b64(entry.get("sig"), "signatures[].sig")
    if b64_err is not None or sig_bytes is None:
        return keyid, [b64_err or "Invalid signature base64"]
    if not verify_signature(verify_pub, pae, sig_bytes):
        return keyid, ["Ed25519 DSSE PAE signature verification failed"]
    return keyid, []


def verify_flight_recorder_bundle(
    bundle: dict[str, Any],
    *,
    public_key_hex: str | None = None,
    allow_untrusted_embedded_key: bool = False,
) -> AttestationVerifyResult:
    """Verify DSSE envelope, canonical PAE Ed25519 signature, in-toto v1 schema, and digest."""
    raw_bundle: Any = bundle
    if not isinstance(raw_bundle, dict):
        return AttestationVerifyResult(False, "", "", "", ("Bundle must be a JSON object",))
    errors: list[str] = []
    if raw_bundle.get("payloadType") != DSSE_PAYLOAD_TYPE:
        errors.append(f"Invalid DSSE payloadType: expected {DSSE_PAYLOAD_TYPE!r}")
    payload_bytes, b64_err = _decode_strict_b64(raw_bundle.get("payload"), "payload")
    if b64_err is not None or payload_bytes is None:
        errs = (*errors, b64_err or "Invalid DSSE payload")
        return AttestationVerifyResult(False, "", "", "", errs)
    actual_digest = sha256_hex(payload_bytes)
    declared = raw_bundle.get("statementDigest")
    if not isinstance(declared, str) or not hmac.compare_digest(declared, actual_digest):
        errors.append("statementDigest mismatch or missing")
    run_id, stmt_errors = _validate_statement(payload_bytes)
    errors.extend(stmt_errors)
    if public_key_hex is None and not allow_untrusted_embedded_key:
        errors.append(
            "untrusted_embedded_key: trusted public_key_hex is required to verify DSSE bundle"
        )
    sigs, key_id = raw_bundle.get("signatures"), ""
    if not isinstance(sigs, list) or not sigs:
        errors.append("DSSE envelope must contain at least one signature")
    elif len(sigs) > MAX_DSSE_SIGNATURES:
        errors.append(
            f"DSSE envelope exceeds max signatures ({len(sigs)} > {MAX_DSSE_SIGNATURES})"
        )
    else:
        pae = dsse_pae(DSSE_PAYLOAD_TYPE, payload_bytes)
        for entry in sigs:
            entry_kid, sig_errs = _verify_sig_entry(entry, pae, public_key_hex)
            key_id = key_id or entry_kid
            errors.extend(sig_errs)
    return AttestationVerifyResult(not errors, actual_digest, key_id, run_id, tuple(errors))


def _safe_md(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def render_pr_badge(
    bundle: dict[str, Any],
    *,
    public_key_hex: str | None = None,
) -> str:
    """Render a concise Markdown PR Verification Badge (refusing fake VERIFIED without a key)."""
    trusted = public_key_hex is not None
    result = verify_flight_recorder_bundle(
        bundle,
        public_key_hex=public_key_hex,
        allow_untrusted_embedded_key=not trusted,
    )
    if not result.ok:
        reasons = "; ".join(_safe_md(err) for err in result.errors) or "verification failed"
        return (
            "### Raildeck Flight Recorder: UNVERIFIED\n\n"
            f"- **Status:** INVALID ({reasons})\n"
            f"- **Run ID:** `{_safe_md(result.run_id or 'unknown')}`\n"
            f"- **Digest:** `sha256:{_safe_md(result.statement_digest or 'none')}`\n"
        )
    raw_payload = base64.b64decode(str(bundle["payload"]).encode("ascii"), validate=True)
    pred = json.loads(raw_payload)["predicate"]
    gov = pred.get("governance", {})
    approvals, evidence = pred.get("approvals", []), pred.get("evidence", [])
    verdict = str(pred.get("verdict", "unavailable")).upper()
    iso = _safe_md(gov.get("isolation_tier", "unknown"))
    enf = _safe_md(gov.get("enforcement_tier", "unknown"))
    cost = _safe_md(pred.get("telemetry", {}).get("cost_display", "unpriced"))
    seq = _safe_md(pred.get("outbox", {}).get("high_water_seq", 0))
    heading = (
        "### Raildeck Flight Recorder: VERIFIED (Ed25519 DSSE)\n\n"
        if trusted
        else "### Raildeck Flight Recorder: UNVERIFIED (self-signed)\n\n"
    )
    trust_row = (
        ""
        if trusted
        else "| **Trust** | `UNVERIFIED (self-signed; no trusted public key pinned)` |\n"
    )
    return (
        f"{heading}"
        "| Field | Value |\n| :--- | :--- |\n"
        f"{trust_row}"
        f"| **Run ID** | `{_safe_md(result.run_id)}` |\n"
        f"| **Verdict** | `{_safe_md(verdict)}` |\n"
        f"| **Isolation / Enforcement** | `{iso}` / `{enf}` |\n"
        f"| **Approvals / Evidence** | `{len(approvals)} approvals` / `{len(evidence)} blobs` |\n"
        f"| **Outbox High-Water / Cost** | seq `{seq}` / `{cost}` |\n"
        f"| **Key ID** | `{_safe_md(result.key_id)}` |\n"
        f"| **Statement Digest** | `sha256:{_safe_md(result.statement_digest)}` |\n"
    )


__all__ = [
    "DSSE_PAYLOAD_TYPE", "IN_TOTO_STATEMENT_TYPE", "MAX_DSSE_SIGNATURES",
    "RAILD_PREDICATE_TYPE", "AttestationVerifyResult", "Ed25519KeyPair",
    "FlightRecorderOptions", "build_flight_recorder_bundle", "dsse_pae",
    "render_pr_badge", "verify_flight_recorder_bundle",
]
