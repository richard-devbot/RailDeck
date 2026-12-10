"""Cryptographic DSSE + in-toto v1 Flight Recorder attestations (Layer 3)."""

from __future__ import annotations

import base64
import binascii
import hmac
import json
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any, Required, TypedDict, Unpack

from raildeck.contracts import (
    Attempt,
    Run,
    Task,
    TaskState,
    ValidationVerdict,
    canonical_json_bytes,
    sha256_hex,
)
from raildeck.kernel.approvals import ApprovalStore
from raildeck.kernel.budgets import BudgetLedger
from raildeck.kernel.db import KernelDatabase, dt_to_iso, ensure_utc, iso_to_dt
from raildeck.kernel.ed25519 import Ed25519KeyPair, key_id_from_public_bytes, verify_signature
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.outbox import OUTBOX_CHAIN_VERSION, OutboxStore
from raildeck.kernel.tasks import TaskStore

IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
RAILD_PREDICATE_TYPE = "https://raildeck.dev/attestation/flight-recorder/v1"
DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json"
MAX_DSSE_SIGNATURES = 16
_OPTION_KEYS = frozenset({
    "signing_key", "base_commit", "diff_sha256",
    "enforcement_tier", "policy_digest", "generated_at",
})


class FlightRecorderOptions(TypedDict, total=False):
    """Keyword options for `build_flight_recorder_bundle` (enforcing Law 1 param budget)."""

    signing_key: Required[Ed25519KeyPair]
    base_commit: str
    diff_sha256: str
    enforcement_tier: str
    policy_digest: str
    generated_at: datetime | None


@dataclass(frozen=True)
class _BundleMeta:
    base_commit: str
    diff_sha256: str
    enforcement_tier: str
    policy_digest: str
    generated_at: datetime | None = None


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


def _extract_options(options: FlightRecorderOptions) -> tuple[Ed25519KeyPair, _BundleMeta]:
    unknown = set(options) - _OPTION_KEYS
    if unknown:
        raise TypeError(f"Unexpected keyword argument(s): {', '.join(sorted(unknown))}")
    signing_key = options.get("signing_key")
    if not isinstance(signing_key, Ed25519KeyPair):
        raise TypeError("build_flight_recorder_bundle requires signing_key: Ed25519KeyPair")
    raw_gen = options.get("generated_at")
    if raw_gen is not None and not isinstance(raw_gen, datetime):
        raise TypeError("generated_at must be a datetime or None")
    return signing_key, _BundleMeta(
        str(options.get("base_commit", "HEAD")),
        str(options.get("diff_sha256", "")),
        str(options.get("enforcement_tier", "tier_1_kernel")),
        str(options.get("policy_digest", "")),
        raw_gen,
    )


def _resolve_subject_sha256(run: Run, diff_sha256: str) -> str:
    cleaned = diff_sha256.strip().lower().removeprefix("sha256:")
    if len(cleaned) == 64 and all(ch in "0123456789abcdef" for ch in cleaned):
        return cleaned
    return sha256_hex(f"{run.run_id}:{run.spec_digest}:{diff_sha256}".encode())


def compute_run_verdict(
    run: Run, tasks: Sequence[Task], attempts_by_task: Mapping[str, Sequence[Attempt]]
) -> ValidationVerdict:
    """Compute fail-closed overall verdict from latest attempt per task and run/task states."""
    if run.state is TaskState.FAILED or any(t.state is TaskState.FAILED for t in tasks):
        return ValidationVerdict.FAIL
    latest_verdicts: list[ValidationVerdict] = []
    for t in tasks:
        attempts = attempts_by_task.get(t.task_id, ())
        if attempts:
            last = attempts[-1]
            latest_verdicts.append(
                last.verdict if last.verdict is not None else ValidationVerdict.UNAVAILABLE
            )
        elif t.state is TaskState.SUCCEEDED:
            latest_verdicts.append(ValidationVerdict.UNAVAILABLE)
    if latest_verdicts:
        return ValidationVerdict.combine(latest_verdicts)
    return ValidationVerdict.UNAVAILABLE


def _collect_tasks_and_attempts(
    task_store: TaskStore, run: Run
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], ValidationVerdict]:
    tasks = task_store.list_tasks(run.run_id)
    tasks_out: list[dict[str, Any]] = []
    attempts_out: list[dict[str, Any]] = []
    attempts_by_task: dict[str, list[Attempt]] = {}
    for t in tasks:
        tasks_out.append(t.model_dump(mode="json", exclude={"run_id", "budget_ceiling"}))
        t_attempts = task_store.list_attempts(t.task_id)
        attempts_by_task[t.task_id] = t_attempts
        for a in t_attempts:
            dump = a.model_dump(mode="json", exclude={"run_id", "cost_usd"})
            dump["cost_display"] = a.cost_display
            attempts_out.append(dump)
    return tasks_out, attempts_out, compute_run_verdict(run, tasks, attempts_by_task)


def _collect_verified_evidence(
    db: KernelDatabase, evidence: EvidenceStore, run_id: str
) -> list[dict[str, Any]]:
    rows = db.query_all(
        "SELECT evidence_id, kind, metadata_json FROM evidence_index "
        "WHERE run_id = ? ORDER BY created_at ASC, evidence_id ASC",
        (run_id,),
    )
    verified: list[dict[str, Any]] = []
    for row in rows:
        eid = str(row["evidence_id"])
        blob = evidence.get_bytes(eid)
        entry: dict[str, Any] = {
            "evidence_id": eid,
            "sha256": sha256_hex(blob),
            "byte_length": len(blob),
            "kind": str(row["kind"]),
        }
        meta = json.loads(str(row["metadata_json"]))
        if isinstance(meta, dict) and "exit_code" in meta:
            entry["exit_code"] = meta["exit_code"]
        verified.append(entry)
    return verified


def _extract_checkpoint_entry(seq: int, payload: dict[str, Any]) -> dict[str, Any] | None:
    cp_id, digest = payload.get("checkpoint_id"), payload.get("tree_digest")
    if not isinstance(cp_id, str) or not cp_id or not isinstance(digest, str) or not digest:
        return None
    raw_step, raw_files = payload.get("step_seq", seq), payload.get("file_count", 0)
    return {
        "checkpoint_id": cp_id,
        "step_seq": int(raw_step) if isinstance(raw_step, int) else seq,
        "tree_digest": digest,
        "file_count": int(raw_files) if isinstance(raw_files, int) else 0,
        "strategy": str(payload.get("strategy", "")),
        "stage": str(payload.get("stage", "")),
        "label": str(payload.get("label", "")),
    }


def _collect_outbox_and_checkpoints(
    db: KernelDatabase, run_id: str
) -> tuple[dict[str, Any], list[dict[str, Any]], datetime | None]:
    verification = OutboxStore(db).verify_chain(run_id)
    if not verification.ok:
        detail = "; ".join(verification.errors) or "outbox hash chain mismatch"
        raise RuntimeError(f"Outbox hash chain verification failed for run {run_id}: {detail}")
    rows = db.query_all(
        "SELECT seq, event_type, payload_json, occurred_at FROM outbox "
        "WHERE run_id = ? ORDER BY seq ASC",
        (run_id,),
    )
    exit_codes: list[dict[str, Any]] = []
    checkpoints: list[dict[str, Any]] = []
    latest_dt: datetime | None = None
    for row in rows:
        seq, etype = int(row["seq"]), str(row["event_type"])
        ev_dt = iso_to_dt(str(row["occurred_at"]))
        if latest_dt is None or ev_dt > latest_dt:
            latest_dt = ev_dt
        payload = json.loads(str(row["payload_json"]))
        if isinstance(payload, dict) and "exit_code" in payload:
            exit_codes.append({"seq": seq, "event_type": etype, "exit_code": payload["exit_code"]})
        if etype == "checkpoint.recorded" and isinstance(payload, dict):
            cp = _extract_checkpoint_entry(seq, payload)
            if cp is not None:
                checkpoints.append(cp)
    summary = {
        "chain_version": OUTBOX_CHAIN_VERSION,
        "high_water_seq": verification.high_water_seq,
        "event_count": verification.event_count,
        "chain_sha256": verification.head_hash,
        "verification_exit_codes": exit_codes,
    }
    return summary, checkpoints, latest_dt


def _assemble_statement(
    db: KernelDatabase, evidence: EvidenceStore, run_id: str, meta: _BundleMeta
) -> dict[str, Any]:
    task_store = TaskStore(db)
    run = task_store.get_run(run_id)
    tasks_out, attempts_out, overall_verdict = _collect_tasks_and_attempts(task_store, run)
    approvals = ApprovalStore(db).list_approvals(run_id)
    approvals_out = [apr.model_dump(mode="json", exclude={"run_id"}) for apr in approvals]
    sod_gate_ids = sorted({apr.gate_id for apr in approvals if apr.decision == "approved"})
    verified_evidence = _collect_verified_evidence(db, evidence, run_id)
    outbox_summary, checkpoints, latest_outbox_dt = _collect_outbox_and_checkpoints(db, run_id)
    budget = BudgetLedger(db).summarize(run_id)
    run_sha = _resolve_subject_sha256(run, meta.diff_sha256)
    subjects: list[dict[str, Any]] = [
        {
            "name": f"raildeck:run/{run.run_id}",
            "digest": {"sha256": run_sha, "gitCommit": meta.base_commit},
        },
        *(
            {
                "name": f"raildeck:evidence/{item['evidence_id']}",
                "digest": {"sha256": item["sha256"]},
            }
            for item in verified_evidence
        ),
        *(
            {
                "name": f"raildeck:checkpoint/{cp['checkpoint_id']}",
                "digest": {"sha256": str(cp["tree_digest"]).removeprefix("sha256:")},
            }
            for cp in checkpoints
        ),
    ]
    run_updated = ensure_utc(run.updated_at)
    resolved_gen = (
        ensure_utc(meta.generated_at)
        if meta.generated_at is not None
        else (max(latest_outbox_dt, run_updated) if latest_outbox_dt is not None else run_updated)
    )
    return {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": RAILD_PREDICATE_TYPE,
        "predicate": {
            "schema_version": "1.0",
            "generated_at": dt_to_iso(resolved_gen),
            "run": run.model_dump(mode="json", exclude={"budget_ceiling"}),
            "git": {"base_commit": meta.base_commit, "diff_sha256": meta.diff_sha256},
            "governance": {
                "isolation_tier": run.isolation_tier.value,
                "enforcement_tier": meta.enforcement_tier,
                "autonomy_level": run.autonomy_level.value,
                "policy_digest": meta.policy_digest,
            },
            "verdict": overall_verdict.value,
            "telemetry": {
                **asdict(budget),
                "total_cost_usd": (
                    None if budget.total_cost_usd is None
                    else format(budget.total_cost_usd.normalize(), "f")
                ),
                "cost_display": budget.cost_display,
            },
            "tasks": tasks_out,
            "attempts": attempts_out,
            "approvals": approvals_out,
            "sod_gate_ids": sod_gate_ids,
            "outbox": outbox_summary,
            "checkpoints": checkpoints,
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
        errors.append(f"DSSE envelope exceeds max signatures ({len(sigs)} > {MAX_DSSE_SIGNATURES})")
    else:
        pae = dsse_pae(DSSE_PAYLOAD_TYPE, payload_bytes)
        for entry in sigs:
            entry_kid, sig_errs = _verify_sig_entry(entry, pae, public_key_hex)
            key_id = key_id or entry_kid
            errors.extend(sig_errs)
    return AttestationVerifyResult(not errors, actual_digest, key_id, run_id, tuple(errors))


def _safe_md(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def render_pr_badge(bundle: dict[str, Any], *, public_key_hex: str | None = None) -> str:
    """Render a concise Markdown PR Verification Badge (refusing fake VERIFIED without a key)."""
    trusted = public_key_hex is not None
    result = verify_flight_recorder_bundle(
        bundle, public_key_hex=public_key_hex, allow_untrusted_embedded_key=not trusted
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
        f"{heading}| Field | Value |\n| :--- | :--- |\n{trust_row}"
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
    "FlightRecorderOptions", "build_flight_recorder_bundle", "compute_run_verdict",
    "dsse_pae", "render_pr_badge", "verify_flight_recorder_bundle",
]
