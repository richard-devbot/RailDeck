"""Named principals (scrypt), Separation of Duties, and digest-bound gate approvals."""

from __future__ import annotations

import hmac
import json
import secrets
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Literal, TypedDict, Unpack

from raildeck.contracts import (
    VERDICT_SEVERITY,
    Approval,
    GatePolicy,
    TaskState,
    ValidationVerdict,
    utc_now,
)
from raildeck.governance.paths import normalize_path
from raildeck.kernel._approval_queries import (
    Principal,
    _hash_secret,
    _row_to_approval,
    _row_to_principal,
    canonical_principal_id,
    derive_latest_verdict_in_tx,
    derive_run_builders_in_tx,
    validate_principal_id,
)
from raildeck.kernel.db import (
    KernelDatabase,
    dt_to_iso,
    ensure_utc,
    json_dumps_canonical,
)
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore
from raildeck.kernel.trust import (
    load_operator_public_key,
    sign_approval_record,
    verify_approval_row,
)

if TYPE_CHECKING:
    from raildeck.kernel.ed25519 import Ed25519KeyPair


class ApprovalError(PermissionError):
    """Base error for principal auth, SoD, or gate approval failures."""


class PrincipalAuthError(ApprovalError):
    """Raised when principal credentials are invalid or principal is inactive."""


class SeparationOfDutiesError(ApprovalError):
    """Raised when builder self-approval or cross-gate SoD is violated."""


class ApprovalInvalidError(ApprovalError):
    """Raised when an approval is missing, rejected, expired, or digest-mismatched."""


@dataclass(frozen=True)
class PrincipalCreate:
    """Registration payload for a named human or adjudicator principal."""

    principal_id: str
    display_name: str
    roles: tuple[str, ...]
    secret: str


@dataclass(frozen=True)
class ApprovalRequest:
    """Authenticated human/adjudicator gate approval submission."""

    run_id: str
    policy: GatePolicy
    principal_id: str
    secret: str
    role: str
    artifact_digest: str
    decision: Literal["approved", "rejected"] = "approved"
    reason: str = ""
    ttl_seconds: int = 3_600
    builder_principal_id: str | None = None
    verdict: ValidationVerdict | None = None
    now: datetime | None = None
    require_verdict: bool = True


@dataclass(frozen=True)
class ApprovalCheck:
    """Query payload for verifying a digest-bound gate approval at an explicit timestamp."""

    run_id: str
    gate_id: str
    artifact_digest: str
    now: datetime | None = None


class ApprovalStoreOptions(TypedDict, total=False):
    """Optional dependencies and workspace/key binding for `ApprovalStore`."""

    outbox: OutboxStore | None
    clock: Callable[[], datetime]
    operator_key: Ed25519KeyPair | None
    workspace_root: Path | None


class ApprovalStore:
    """Named scrypt principals, cross-gate SoD, and digest-bound approval ledger."""

    def __init__(
        self,
        db: KernelDatabase,
        **options: Unpack[ApprovalStoreOptions],
    ) -> None:
        self._db = db
        outbox = options.get("outbox")
        self._outbox = outbox if outbox is not None else OutboxStore(db)
        self._clock = options.get("clock", utc_now)
        self._operator_key = options.get("operator_key")
        ws = options.get("workspace_root")
        if ws is None:
            ws = db.path.parent.parent if db.path.parent.name == ".raildeck" else db.path.parent
        self._workspace_root = normalize_path(str(ws))

    def register_principal(self, spec: PrincipalCreate) -> Principal:
        """Register a named principal storing only scrypt salt + hash (never plaintext)."""
        if not spec.principal_id.strip() or not spec.secret:
            raise ValueError("principal_id and secret must be non-empty")
        pid = validate_principal_id(spec.principal_id)
        canon_pid = canonical_principal_id(pid)
        salt = secrets.token_bytes(16)
        secret_hash = _hash_secret(spec.secret, salt)
        created_at = ensure_utc(self._clock())
        with self._db.transaction() as conn:
            existing = conn.execute(
                "SELECT principal_id, secret_salt, secret_hash, active FROM principals"
            ).fetchall()
            for row in existing:
                other_pid = str(row["principal_id"])
                if canonical_principal_id(other_pid) == canon_pid:
                    raise ValueError(
                        f"Principal ID {pid!r} collides with existing principal {other_pid!r}"
                    )
                if bool(int(row["active"])):
                    other_salt = bytes.fromhex(str(row["secret_salt"]))
                    if hmac.compare_digest(
                        _hash_secret(spec.secret, other_salt), str(row["secret_hash"])
                    ):
                        raise ValueError(
                            "Principal secret cannot be shared with an existing active principal"
                        )
            conn.execute(
                """
                INSERT INTO principals (principal_id, display_name, roles_json, secret_salt,
                                        secret_hash, created_at, active)
                VALUES (?, ?, ?, ?, ?, ?, 1)
                """,
                (
                    pid,
                    spec.display_name,
                    json_dumps_canonical(list(spec.roles)),
                    salt.hex(),
                    secret_hash,
                    dt_to_iso(created_at),
                ),
            )
        return self.get_principal(pid)

    def get_principal(self, principal_id: str) -> Principal:
        """Fetch a principal's public metadata."""
        row = self._db.query_one(
            "SELECT * FROM principals WHERE principal_id = ?",
            (principal_id,),
        )
        if row is None:
            raise KeyError(f"Principal not found: {principal_id}")
        return _row_to_principal(row)

    def list_principals(self, *, active_only: bool = False) -> list[Principal]:
        """List registered principals' public metadata (never exposes secrets/salts/hashes)."""
        sql = (
            "SELECT principal_id, display_name, roles_json, created_at, active "
            "FROM principals "
            + ("WHERE active = 1 " if active_only else "")
            + "ORDER BY created_at ASC, principal_id ASC"
        )
        return [_row_to_principal(row) for row in self._db.query_all(sql)]

    def deactivate_principal(self, principal_id: str) -> Principal:
        """Deactivate a named principal so it can no longer authenticate or approve gates."""
        with self._db.transaction() as conn:
            cur = conn.execute(
                "UPDATE principals SET active = 0 WHERE principal_id = ?",
                (principal_id,),
            )
            if cur.rowcount == 0:
                raise KeyError(f"Principal not found: {principal_id}")
        return self.get_principal(principal_id)

    def authenticate(self, principal_id: str, secret: str) -> Principal | None:
        """Authenticate principal credentials using constant-time scrypt comparison."""
        row = self._db.query_one(
            "SELECT * FROM principals WHERE principal_id = ?",
            (principal_id,),
        )
        if row is None or not bool(int(row["active"])):
            return None
        salt = bytes.fromhex(str(row["secret_salt"]))
        expected_hash = str(row["secret_hash"])
        actual_hash = _hash_secret(secret, salt)
        if not hmac.compare_digest(actual_hash, expected_hash):
            return None
        return _row_to_principal(row)

    def derive_run_builders(self, run_id: str) -> frozenset[str]:
        """Derive all builder principals for `run_id` from tasks, outbox, & inbox history."""
        with self._db.transaction() as conn:
            return derive_run_builders_in_tx(conn, run_id)

    def derive_latest_verdict(
        self, run_id: str, *, stage: str | None = None
    ) -> ValidationVerdict | None:
        """Derive fail-dominant latest validation verdict for `run_id` (optionally stage-scoped)."""
        with self._db.transaction() as conn:
            return derive_latest_verdict_in_tx(conn, run_id, stage=stage)

    def _sign_and_persist_approval(
        self,
        conn: sqlite3.Connection,
        request: ApprovalRequest,
        created_at: datetime,
        expires_at: datetime,
    ) -> Approval:
        approval_id = f"apr_{secrets.token_hex(12)}"
        created_iso, expires_iso = dt_to_iso(created_at), dt_to_iso(expires_at)
        op_key_id, op_sig_hex = sign_approval_record(
            {
                "approval_id": approval_id, "run_id": request.run_id,
                "gate_id": request.policy.gate_id, "principal_id": request.principal_id,
                "role": request.role, "artifact_digest": request.artifact_digest,
                "decision": request.decision, "workspace_root": self._workspace_root,
                "created_at": created_iso, "expires_at": expires_iso,
            },
            operator_key=self._operator_key,
        )
        conn.execute(
            "INSERT INTO approvals (approval_id, run_id, gate_id, principal_id, role, "
            "artifact_digest, decision, reason, created_at, expires_at, operator_key_id, "
            "operator_sig_hex) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                approval_id, request.run_id, request.policy.gate_id, request.principal_id,
                request.role, request.artifact_digest, request.decision, request.reason,
                created_iso, expires_iso, op_key_id, op_sig_hex,
            ),
        )
        self._outbox.append(
            OutboxEventInput(
                run_id=request.run_id,
                event_type="approval.recorded",
                actor=request.principal_id,
                payload={
                    "approval_id": approval_id, "gate_id": request.policy.gate_id,
                    "role": request.role, "decision": request.decision,
                    "artifact_digest": request.artifact_digest,
                    "distinct_from_gates": list(request.policy.distinct_from_gates),
                },
            ),
        )
        return Approval(
            approval_id=approval_id, run_id=request.run_id, gate_id=request.policy.gate_id,
            principal_id=request.principal_id, role=request.role,
            artifact_digest=request.artifact_digest, decision=request.decision,
            reason=request.reason, created_at=created_at, expires_at=expires_at,
        )

    def record_approval(self, request: ApprovalRequest) -> Approval:
        """Authenticate principal, enforce atomic SoD & policy in BEGIN IMMEDIATE, and persist."""
        principal = self.authenticate(request.principal_id, request.secret)
        if principal is None:
            raise PrincipalAuthError(f"Authentication failed for principal {request.principal_id}")

        with self._db.transaction() as conn:
            p_row = conn.execute(
                "SELECT principal_id, display_name, roles_json, created_at, active "
                "FROM principals WHERE principal_id = ?",
                (request.principal_id,),
            ).fetchone()
            if p_row is None or not bool(int(p_row["active"])):
                raise PrincipalAuthError(
                    f"Principal {request.principal_id} is inactive or missing",
                )
            fresh_principal = _row_to_principal(p_row)
            server_builders = derive_run_builders_in_tx(conn, request.run_id)
            server_verdict = derive_latest_verdict_in_tx(
                conn, request.run_id, stage=request.policy.stage
            )
            self._validate_request_policy(
                fresh_principal,
                request,
                server_builders=server_builders,
                server_verdict=server_verdict,
            )
            self._enforce_cross_gate_sod(conn, request)
            created_at = ensure_utc(self._clock() if request.now is None else request.now)
            expires_at = created_at + timedelta(seconds=request.ttl_seconds)
            return self._sign_and_persist_approval(conn, request, created_at, expires_at)

    @staticmethod
    def _validate_request_policy(
        principal: Principal,
        request: ApprovalRequest,
        *,
        server_builders: frozenset[str] = frozenset(),
        server_verdict: ValidationVerdict | None = None,
    ) -> None:
        policy = request.policy
        if request.role not in principal.roles:
            raise ApprovalError(f"Principal {principal.principal_id} lacks role {request.role!r}")
        if policy.required_roles and request.role not in policy.required_roles:
            raise ApprovalError(
                f"Role {request.role!r} not permitted for gate {policy.gate_id}",
            )
        all_builders = {canonical_principal_id(b) for b in server_builders if b.strip()}
        if request.builder_principal_id is not None and request.builder_principal_id.strip():
            all_builders.add(canonical_principal_id(request.builder_principal_id))
        if (
            request.decision == "approved"
            and policy.forbid_builder_self_approval
            and canonical_principal_id(request.principal_id) in all_builders
        ):
            raise SeparationOfDutiesError(
                f"Builder {request.principal_id} cannot self-approve gate {policy.gate_id}",
            )
        if policy.require_digest_binding and not request.artifact_digest.strip():
            raise ApprovalInvalidError("Gate requires a non-empty artifact_digest")
        if request.ttl_seconds < 1 or request.ttl_seconds > policy.max_approval_ttl_seconds:
            raise ApprovalInvalidError(
                f"ttl_seconds={request.ttl_seconds} exceeds policy max "
                f"{policy.max_approval_ttl_seconds}",
            )
        if request.decision == "approved":
            verdicts = [v for v in (request.verdict, server_verdict) if v is not None]
            effective = ValidationVerdict.combine(verdicts) if verdicts else None
            if effective is None and request.require_verdict:
                raise ApprovalInvalidError(
                    f"Gate {policy.gate_id} requires validation verdict >= "
                    f"{policy.min_verdict.value}, but none was recorded",
                )
            if (
                effective is not None
                and VERDICT_SEVERITY[effective] > VERDICT_SEVERITY[policy.min_verdict]
            ):
                raise ApprovalInvalidError(
                    f"Verdict {effective.value} fails gate minimum {policy.min_verdict.value}",
                )

    @staticmethod
    def _enforce_cross_gate_sod(conn: sqlite3.Connection, request: ApprovalRequest) -> None:
        # Rejections are always permitted by cross-gate SoD (e.g. a G2 approver may reject G3).
        if request.decision != "approved":
            return
        gate_id = request.policy.gate_id
        canon_req = canonical_principal_id(request.principal_id)
        distinct = tuple(dict.fromkeys(request.policy.distinct_from_gates))
        if distinct:
            placeholders = ",".join("?" for _ in distinct)
            rows = conn.execute(
                f"""
                SELECT gate_id, principal_id FROM approvals
                WHERE run_id = ? AND decision = 'approved'
                  AND gate_id IN ({placeholders})
                """,
                (request.run_id, *distinct),
            ).fetchall()
            for row in rows:
                if canonical_principal_id(str(row["principal_id"])) == canon_req:
                    raise SeparationOfDutiesError(
                        f"Principal {request.principal_id} already approved distinct gate "
                        f"{row['gate_id']} and cannot approve {gate_id}",
                    )
        # Bidirectional check: block if principal previously approved another gate whose
        # policy declared this gate_id as distinct.
        prev_events = conn.execute(
            "SELECT actor, payload_json FROM outbox "
            "WHERE run_id = ? AND event_type = 'approval.recorded'",
            (request.run_id,),
        ).fetchall()
        for evt in prev_events:
            if canonical_principal_id(str(evt["actor"])) != canon_req:
                continue
            try:
                payload = json.loads(str(evt["payload_json"]))
            except ValueError:
                continue
            if not isinstance(payload, dict) or payload.get("decision") != "approved":
                continue
            prior_distinct = payload.get("distinct_from_gates")
            if isinstance(prior_distinct, list) and gate_id in prior_distinct:
                prior_gate = str(payload.get("gate_id") or "prior_gate")
                raise SeparationOfDutiesError(
                    f"Principal {request.principal_id} already approved distinct gate "
                    f"{prior_gate} and cannot approve {gate_id}",
                )

    def _trusted_public_keys(
        self, extra_public_keys: tuple[tuple[str, str], ...] = ()
    ) -> tuple[tuple[str, str], ...]:
        keys: list[tuple[str, str]] = []
        if self._operator_key is not None:
            keys.append((self._operator_key.key_id, self._operator_key.public_key_hex))
        if (loaded := load_operator_public_key()) is not None and loaded not in keys:
            keys.append(loaded)
        for item in extra_public_keys:
            if item not in keys:
                keys.append(item)
        return tuple(keys)

    def find_invalid_signatures(
        self,
        run_id: str,
        *,
        extra_public_keys: tuple[tuple[str, str], ...] = (),
    ) -> list[tuple[str, str]]:
        """Return `(approval_id, gate_id)` for approved rows lacking a valid Ed25519 signature."""
        rows = self._db.query_all(
            "SELECT * FROM approvals WHERE run_id = ? AND decision = 'approved' "
            "ORDER BY created_at ASC, rowid ASC",
            (run_id,),
        )
        if not rows:
            return []
        keys = self._trusted_public_keys(extra_public_keys)
        return [
            (str(r["approval_id"]), str(r["gate_id"]))
            for r in rows
            if not verify_approval_row(r, self._workspace_root, operator_public_keys=keys)
        ]

    def verify_approval(self, run_id: str, gate_id: str, artifact_digest: str) -> Approval:
        """Verify an unexpired, Ed25519-signed, exact-digest approval using the store clock."""
        return self.verify_approval_check(
            ApprovalCheck(run_id=run_id, gate_id=gate_id, artifact_digest=artifact_digest),
        )

    def verify_approval_check(self, check: ApprovalCheck) -> Approval:
        """Verify latest approval for (run_id, gate_id) is Ed25519-signed, unexpired, & exact."""
        row = self._db.query_one(
            """
            SELECT * FROM approvals
            WHERE run_id = ? AND gate_id = ?
            ORDER BY created_at DESC, rowid DESC
            LIMIT 1
            """,
            (check.run_id, check.gate_id),
        )
        if row is None:
            raise ApprovalInvalidError(f"No approval recorded for gate {check.gate_id}")
        if not verify_approval_row(
            row, self._workspace_root, operator_public_keys=self._trusted_public_keys()
        ):
            raise ApprovalInvalidError(
                f"Approval signature missing or invalid for gate {check.gate_id}",
            )
        approval = _row_to_approval(row)
        check_time = ensure_utc(self._clock() if check.now is None else check.now)
        if approval.decision != "approved":
            raise ApprovalInvalidError(f"Gate {check.gate_id} was rejected")
        if approval.artifact_digest != check.artifact_digest:
            raise ApprovalInvalidError(
                f"Approval digest mismatch for gate {check.gate_id}: artifact changed",
            )
        if not approval.is_valid_for(check.artifact_digest, now=check_time):
            raise ApprovalInvalidError(f"Approval for gate {check.gate_id} has expired")
        return approval

    def suspend_for_approval(
        self, task_id: str, gate_id: str, *, reason: str = ""
    ) -> TaskState:
        """Suspend task into zero-cost indefinite `input_required` while awaiting gate sign-off."""
        now_iso = dt_to_iso(ensure_utc(self._clock()))
        with self._db.transaction() as conn:
            row = conn.execute(
                "SELECT run_id, state FROM tasks WHERE task_id = ?", (task_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"Task not found: {task_id}")
            current = TaskState(str(row["state"]))
            if current in {TaskState.SUCCEEDED, TaskState.FAILED, TaskState.CANCELLED}:
                raise ApprovalError(
                    f"Cannot suspend terminal task {task_id} in state {current.value}",
                )
            conn.execute(
                "UPDATE tasks SET state = ?, lease_owner = NULL, lease_expires_at = NULL, "
                "suspension_kind = 'approval_gate', revision = revision + 1, updated_at = ? "
                "WHERE task_id = ?",
                (TaskState.INPUT_REQUIRED.value, now_iso, task_id),
            )
            self._outbox.append(
                OutboxEventInput(
                    run_id=str(row["run_id"]),
                    task_id=task_id,
                    event_type="approval.input_required",
                    actor="kernel",
                    payload={
                        "gate_id": gate_id,
                        "reason": reason,
                        "suspension_kind": "approval_gate",
                    },
                ),
            )
        return TaskState.INPUT_REQUIRED

    def list_approvals(self, run_id: str, *, gate_id: str | None = None) -> list[Approval]:
        """List recorded approvals for a run, optionally filtered by gate_id."""
        if gate_id is None:
            rows = self._db.query_all(
                "SELECT * FROM approvals WHERE run_id = ? ORDER BY created_at ASC, rowid ASC",
                (run_id,),
            )
        else:
            rows = self._db.query_all(
                "SELECT * FROM approvals WHERE run_id = ? AND gate_id = ? "
                "ORDER BY created_at ASC, rowid ASC",
                (run_id, gate_id),
            )
        return [_row_to_approval(row) for row in rows]


__all__ = [
    "ApprovalCheck",
    "ApprovalError",
    "ApprovalInvalidError",
    "ApprovalRequest",
    "ApprovalStore",
    "ApprovalStoreOptions",
    "Principal",
    "PrincipalAuthError",
    "PrincipalCreate",
    "SeparationOfDutiesError",
]
