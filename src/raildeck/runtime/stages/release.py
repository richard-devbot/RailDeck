"""SoD-gated `09-deployment` ReleaseExecutor with signed DSSE Flight Recorder attestation (L4)."""

from __future__ import annotations

import re
import secrets
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from raildeck.contracts import (
    Approval,
    EvidenceAuthority,
    EvidenceRecord,
    canonical_json_bytes,
    sha256_hex,
    utc_now,
)
from raildeck.contracts.stages import ReleaseReceipt
from raildeck.kernel.approvals import (
    ApprovalInvalidError,
    ApprovalStore,
    SeparationOfDutiesError,
)
from raildeck.kernel.attestation import build_flight_recorder_bundle, verify_flight_recorder_bundle
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.ed25519 import Ed25519KeyPair, load_or_create_attestation_key
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore

_SAFE_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
_GIT_CMD_TIMEOUT_SECS = 15
_G2_ALIASES = frozenset({"G2", "G2_REVIEW"})
_G3_ALIASES = frozenset({"G3", "G3_RELEASE"})


class ReleaseExecutionError(RuntimeError):
    """Raised when a release target fails validation, git execution, or attestation checks."""


@dataclass(frozen=True)
class ReleaseRequest:
    """Parameters for executing a `09-deployment` release target."""

    run_id: str
    target: Literal["simulated", "local-tag", "push-branch"]
    ref_name: str
    artifact_digest: str
    workspace_root: Path | None = None
    builder_principal_id: str | None = None
    remote: str = "origin"
    signing_key: Ed25519KeyPair | None = None
    commit_sha: str | None = None


def _validate_ref_name(ref_name: str) -> str:
    cleaned = ref_name.strip()
    if (
        not cleaned
        or ".." in cleaned
        or cleaned.endswith("/")
        or cleaned.endswith(".lock")
        or not _SAFE_REF_RE.match(cleaned)
    ):
        raise ReleaseExecutionError(f"Unsafe or invalid git ref name: {ref_name!r}")
    return cleaned


def _run_git(workspace_root: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    git_bin = shutil.which("git")
    if git_bin is None:
        raise ReleaseExecutionError("git executable not found on PATH")
    return subprocess.run(
        [git_bin, *args],
        cwd=workspace_root,
        capture_output=True,
        text=True,
        timeout=_GIT_CMD_TIMEOUT_SECS,
        check=False,
    )


def _resolve_commit_sha(request: ReleaseRequest) -> str:
    if request.commit_sha and request.commit_sha.strip():
        return request.commit_sha.strip()
    if request.workspace_root is not None and (request.workspace_root / ".git").exists():
        proc = _run_git(request.workspace_root, ["rev-parse", "HEAD"])
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    if request.target == "simulated":
        return sha256_hex(f"{request.run_id}:{request.artifact_digest}".encode())[:40]
    raise ReleaseExecutionError("commit_sha could not be resolved from git workspace")


def _execute_git_target(
    request: ReleaseRequest,
    ref_name: str,
    commit_sha: str,
) -> None:
    if request.target == "simulated":
        return
    if request.workspace_root is None:
        raise ReleaseExecutionError(f"Target {request.target!r} requires workspace_root")
    if request.target == "local-tag":
        check = _run_git(
            request.workspace_root,
            ["rev-parse", "--verify", "--quiet", f"refs/tags/{ref_name}"],
        )
        if check.returncode == 0:
            raise ReleaseExecutionError(f"Create-only tag already exists: {ref_name}")
        proc = _run_git(request.workspace_root, ["tag", "--", ref_name, commit_sha])
        if proc.returncode != 0:
            raise ReleaseExecutionError(f"git tag failed: {proc.stderr.strip()}")
        return
    remote = request.remote.strip()
    if not remote or remote.startswith("-"):
        raise ReleaseExecutionError(f"Invalid git remote: {request.remote!r}")
    # Create-only push without --force to preserve immutable history.
    proc = _run_git(
        request.workspace_root,
        ["push", "--", remote, f"{commit_sha}:refs/heads/{ref_name}"],
    )
    if proc.returncode != 0:
        raise ReleaseExecutionError(f"git push failed: {proc.stderr.strip()}")


class ReleaseExecutor:
    """Executes `simulated`, `local-tag`, or `push-branch` releases with G3 SoD + DSSE proof."""

    def __init__(
        self,
        db: KernelDatabase,
        approvals: ApprovalStore,
        evidence: EvidenceStore,
    ) -> None:
        self._db = db
        self._approvals = approvals
        self._evidence = evidence
        self._outbox = OutboxStore(db)
        self._last_attestation: dict[str, Any] | None = None

    @property
    def last_attestation(self) -> dict[str, Any] | None:
        """Return the most recently emitted signed DSSE Flight Recorder bundle."""
        return self._last_attestation

    def verify_deployment_gates(
        self,
        run_id: str,
        *,
        artifact_digest: str | None = None,
        builder_principal_id: str | None = None,
    ) -> tuple[Approval, Approval]:
        """Verify unexpired, SoD-clean, digest-matching G2 + G3 approvals for `run_id`."""
        all_approvals = self._approvals.list_approvals(run_id)
        g2_rows = [a for a in all_approvals if a.gate_id.strip().upper() in _G2_ALIASES]
        g3_rows = [a for a in all_approvals if a.gate_id.strip().upper() in _G3_ALIASES]
        if not g3_rows:
            raise ApprovalInvalidError(f"No approval recorded for gate G3_RELEASE on run {run_id}")
        latest_g3 = g3_rows[-1]
        expected_digest = (
            artifact_digest.strip() if artifact_digest is not None else latest_g3.artifact_digest
        )
        if not expected_digest.strip():
            raise ApprovalInvalidError(
                f"Gate {latest_g3.gate_id} requires a non-empty artifact_digest",
            )
        g3 = self._approvals.verify_approval(run_id, latest_g3.gate_id, expected_digest)
        if not g2_rows:
            raise SeparationOfDutiesError(
                f"Run {run_id} requires an approved G2_REVIEW gate before G3_RELEASE",
            )
        latest_g2 = g2_rows[-1]
        g2 = self._approvals.verify_approval(run_id, latest_g2.gate_id, expected_digest)
        g2_principals = {g2.principal_id} | {
            apr.principal_id for apr in g2_rows if apr.decision == "approved"
        }
        if g3.principal_id in g2_principals:
            raise SeparationOfDutiesError(
                f"G3_RELEASE principal {g3.principal_id} must differ from G2_REVIEW approver",
            )
        builders = set(self._approvals.derive_run_builders(run_id))
        if builder_principal_id is not None and builder_principal_id.strip():
            builders.add(builder_principal_id.strip())
        if g3.principal_id in builders:
            raise SeparationOfDutiesError(f"Builder {g3.principal_id} cannot approve G3_RELEASE")
        if g2.principal_id in builders or (g2_principals & builders):
            offender = g2.principal_id if g2.principal_id in builders else sorted(
                g2_principals & builders
            )[0]
            raise SeparationOfDutiesError(f"Builder {offender} cannot approve G2_REVIEW")
        return g2, g3

    def _verify_sod(self, request: ReleaseRequest) -> str:
        """Verify G2_REVIEW & G3_RELEASE digest/expiry and G2_REVIEW != G3_RELEASE != builder."""
        _, g3 = self.verify_deployment_gates(
            request.run_id,
            artifact_digest=request.artifact_digest,
            builder_principal_id=request.builder_principal_id,
        )
        return g3.approval_id

    def _record_release_evidence(
        self,
        request: ReleaseRequest,
        release_id: str,
        ref_and_sha: tuple[str, str],
        approval_id: str,
    ) -> None:
        ref_name, commit_sha = ref_and_sha
        self._evidence.put_record(
            EvidenceRecord(
                subject={
                    "run_id": request.run_id,
                    "stage": "09-deployment",
                    "release_id": release_id,
                },
                provider="raildeck.runtime.stages.release",
                predicate_type="raildeck.release_execution.v1",
                operation=f"release:{request.target}",
                parameters={"ref_name": ref_name, "target": request.target},
                normalized_result={
                    "release_id": release_id,
                    "commit_sha": commit_sha,
                    "approval_id": approval_id,
                    "artifact_digest": request.artifact_digest,
                },
                authority=EvidenceAuthority.CONTROLLED_REPLAY,
                recorded_at=utc_now(),
            ),
            run_id=request.run_id,
        )

    def _build_verified_attestation(
        self,
        request: ReleaseRequest,
        release_id: str,
        commit_sha: str,
    ) -> tuple[dict[str, Any], str]:
        signing_key = request.signing_key or load_or_create_attestation_key()
        bundle = build_flight_recorder_bundle(
            db=self._db,
            evidence=self._evidence,
            run_id=request.run_id,
            signing_key=signing_key,
            base_commit=commit_sha,
            diff_sha256=request.artifact_digest,
        )
        verify_res = verify_flight_recorder_bundle(
            bundle,
            public_key_hex=signing_key.public_key_hex,
        )
        if not verify_res.ok:
            raise ReleaseExecutionError(
                f"Flight Recorder attestation failed self-check: {'; '.join(verify_res.errors)}",
            )
        self._evidence.put_bytes(
            canonical_json_bytes(bundle),
            run_id=request.run_id,
            metadata={"kind": "release_attestation", "release_id": release_id},
        )
        return bundle, verify_res.statement_digest

    def execute_with_attestation(
        self,
        request: ReleaseRequest,
    ) -> tuple[ReleaseReceipt, dict[str, Any]]:
        """Verify G3 SoD, execute release target, emit verified DSSE bundle, return receipt."""
        ref_name = _validate_ref_name(request.ref_name)
        approval_id = self._verify_sod(request)
        commit_sha = _resolve_commit_sha(request)
        _execute_git_target(request, ref_name, commit_sha)

        release_id = f"rel_{secrets.token_hex(10)}"
        executed_at = utc_now()
        self._record_release_evidence(request, release_id, (ref_name, commit_sha), approval_id)
        bundle, statement_digest = self._build_verified_attestation(request, release_id, commit_sha)
        self._outbox.append(
            OutboxEventInput(
                run_id=request.run_id,
                event_type="release.executed",
                actor="release-executor",
                payload={
                    "release_id": release_id,
                    "target": request.target,
                    "ref_name": ref_name,
                    "commit_sha": commit_sha,
                    "approval_id": approval_id,
                    "artifact_digest": request.artifact_digest,
                    "attestation_digest": statement_digest,
                },
            ),
        )
        self._last_attestation = bundle
        receipt = ReleaseReceipt(
            release_id=release_id,
            run_id=request.run_id,
            target=request.target,
            ref_name=ref_name,
            commit_sha=commit_sha,
            approval_id=approval_id,
            attestation_digest=statement_digest,
            executed_at=executed_at,
        )
        return receipt, bundle

    def execute(self, request: ReleaseRequest) -> ReleaseReceipt:
        """Execute a verified release target and return its `ReleaseReceipt`."""
        receipt, _ = self.execute_with_attestation(request)
        return receipt
