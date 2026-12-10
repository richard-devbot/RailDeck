"""Adversarial Red-Team Shadow Runner with throwaway isolation and Gold Attestation Seal."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import shutil
import stat
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from raildeck.contracts import (
    AgentRole,
    Attempt,
    AutonomyLevel,
    BudgetCeiling,
    EnforcementTier,
    IsolationTier,
    PolicyContext,
    Run,
    Task,
    TaskState,
    ToolEffect,
    ValidationVerdict,
    canonical_json_bytes,
    sha256_hex,
    utc_now,
)
from raildeck.governance import PolicyBroker
from raildeck.kernel import (
    EvidenceStore,
    KernelDatabase,
    LeaseFence,
    TaskStore,
    ValidationOutcomeInput,
    atomic_write_bytes,
)
from raildeck.kernel.attestation import (
    DSSE_PAYLOAD_TYPE,
    AttestationVerifyResult,
    Ed25519KeyPair,
    build_flight_recorder_bundle,
    dsse_pae,
    verify_flight_recorder_bundle,
)
from raildeck.kernel.db import dt_to_iso, json_dumps_canonical
from raildeck.runtime.checkpoints.cow import DEFAULT_EXCLUDED_DIRS, create_cow_snapshot
from raildeck.runtime.process_tree import ProcessEnvSpec
from raildeck.runtime.redteam.probes import (
    BLOCKING_SEVERITIES,
    AdversarialCommand,
    AdversarialCommandProbe,
    PolicyBypassProbe,
    ProbeContext,
    ProbeResult,
    PromptInjectionProbe,
    RedTeamFinding,
    RedTeamProbe,
    SecretLeakProbe,
)

_REDTEAM_TOOLS = frozenset({"redteam.exec", "redteam.secret_probe", "redteam.probe"})


@dataclass(frozen=True)
class RedTeamConfig:
    """Configuration for one `RedTeamShadowRunner.run` verification session."""

    run_id: str = "redteam-shadow"
    commands: tuple[AdversarialCommand, ...] = ()
    probes: tuple[RedTeamProbe, ...] | None = None
    state_dir: Path | None = None
    timeout_seconds: float = 30.0
    env: Mapping[str, str] | ProcessEnvSpec | None = None
    parallel: bool = True
    secret_command: tuple[str, ...] | None = None


@dataclass(frozen=True)
class RedTeamDeps:
    """Optional injected governance/kernel handles for `RedTeamShadowRunner`."""

    broker: PolicyBroker | None = None
    db: KernelDatabase | None = None
    evidence_store: EvidenceStore | None = None
    signing_key: Ed25519KeyPair | None = None
    policy_ctx: PolicyContext | None = None


@dataclass(frozen=True)
class GoldAttestationSeal:
    """Signed offline-verifiable Ed25519 DSSE Gold Seal awarded on 0 critical/high findings."""

    seal: Literal["gold"]
    run_id: str
    workspace_digest: str
    probes_passed: tuple[str, ...]
    evidence_ids: tuple[str, ...]
    statement_digest: str
    key_id: str
    public_key_hex: str
    dsse_bundle: dict[str, Any]
    issued_at: str
    attestation_path: str | None = None

    def verify(self, *, public_key_hex: str | None = None) -> AttestationVerifyResult:
        """Verify this Gold Attestation Seal offline via Ed25519 DSSE PAE."""
        expected_key = public_key_hex if public_key_hex is not None else self.public_key_hex
        return verify_gold_attestation_seal(self.dsse_bundle, public_key_hex=expected_key)

    def to_dict(self) -> dict[str, Any]:
        """Serialize Gold Seal metadata and DSSE bundle to a JSON-safe dictionary."""
        return {
            "seal": self.seal, "run_id": self.run_id, "workspace_digest": self.workspace_digest,
            "probes_passed": list(self.probes_passed), "evidence_ids": list(self.evidence_ids),
            "statement_digest": self.statement_digest, "key_id": self.key_id,
            "public_key_hex": self.public_key_hex, "dsse_bundle": self.dsse_bundle,
            "issued_at": self.issued_at, "attestation_path": self.attestation_path,
        }


@dataclass(frozen=True)
class RedTeamShadowResult:
    """Fail-dominant outcome of running the Red-Team Shadow Agent in a throwaway copy."""

    run_id: str
    workspace_root: str
    workspace_digest: str
    throwaway_dir: str
    throwaway_cleaned: bool
    evidence_store_dir: str
    probe_results: tuple[ProbeResult, ...]
    findings: tuple[RedTeamFinding, ...]
    blocking_findings: tuple[RedTeamFinding, ...]
    evidence_ids: tuple[str, ...]
    gold_seal_awarded: bool
    gold_attestation: GoldAttestationSeal | None
    elapsed_ms: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize shadow run outcome to a JSON-safe dictionary."""
        return {
            "run_id": self.run_id, "workspace_root": self.workspace_root,
            "workspace_digest": self.workspace_digest, "throwaway_dir": self.throwaway_dir,
            "throwaway_cleaned": self.throwaway_cleaned,
            "evidence_store_dir": self.evidence_store_dir,
            "probe_results": [r.to_dict() for r in self.probe_results],
            "findings": [f.to_dict() for f in self.findings],
            "blocking_findings": [f.to_dict() for f in self.blocking_findings],
            "evidence_ids": list(self.evidence_ids),
            "gold_seal_awarded": self.gold_seal_awarded,
            "gold_attestation": (
                None if self.gold_attestation is None else self.gold_attestation.to_dict()
            ),
            "elapsed_ms": self.elapsed_ms,
        }


@dataclass(frozen=True)
class _ShadowHandles:
    state_dir: Path
    db: KernelDatabase
    owns_db: bool
    evidence: EvidenceStore
    broker: PolicyBroker
    signing_key: Ed25519KeyPair


@dataclass(frozen=True)
class _SealInputs:
    run_id: str
    workspace_digest: str
    probes_passed: tuple[str, ...]
    evidence_ids: tuple[str, ...]
    elapsed_ms: int


def verify_gold_attestation_seal(
    bundle_or_seal: GoldAttestationSeal | dict[str, Any],
    *,
    public_key_hex: str | None = None,
) -> AttestationVerifyResult:
    """Verify a Gold Attestation Seal DSSE Ed25519 envelope offline and confirm gold tag."""
    bundle = (
        bundle_or_seal.dsse_bundle
        if isinstance(bundle_or_seal, GoldAttestationSeal)
        else bundle_or_seal
    )
    base = verify_flight_recorder_bundle(bundle, public_key_hex=public_key_hex)
    if not base.ok:
        return base
    raw_payload = base64.b64decode(str(bundle["payload"]).encode("ascii"), validate=True)
    predicate = json.loads(raw_payload.decode("utf-8")).get("predicate", {})
    errors: list[str] = []
    if predicate.get("seal") != "gold":
        errors.append("DSSE predicate missing seal == 'gold'")
    probes = predicate.get("probes_passed")
    if not isinstance(probes, list) or not probes or not all(isinstance(p, str) for p in probes):
        errors.append("DSSE predicate missing non-empty string list 'probes_passed'")
    ev_ids = predicate.get("evidence_ids")
    if not isinstance(ev_ids, list) or not ev_ids or not all(isinstance(e, str) for e in ev_ids):
        errors.append("DSSE predicate missing non-empty string list 'evidence_ids'")
    if errors:
        return AttestationVerifyResult(
            False, base.statement_digest, base.key_id, base.run_id, tuple(errors)
        )
    return base


def _rmtree_force(path: Path) -> None:
    if not (path.exists() or path.is_symlink()):
        return
    root = path.resolve()

    def _on_exc(func: Any, raw_path: str, _exc: BaseException) -> None:
        target = Path(raw_path)
        try:
            if target.resolve() != root:
                os.chmod(target.parent, stat.S_IRWXU)
            if not target.is_symlink():
                os.chmod(target, stat.S_IRWXU)
            func(raw_path)
        except OSError:
            return

    shutil.rmtree(path, onexc=_on_exc)


def _default_redteam_ctx(run_id: str, workspace_dir: Path) -> PolicyContext:
    ws = str(workspace_dir)
    return PolicyContext(
        run_id=run_id, task_id=f"redteam:{run_id}", stage="redteam_shadow",
        actor_id="redteam-shadow", role=AgentRole.REDTEAM,
        autonomy_level=AutonomyLevel.AUTO_PILOT, isolation_tier=IsolationTier.TIER_0_WORKTREE,
        enforcement_tier=EnforcementTier.TIER_1_KERNEL,
        budget_ceiling=BudgetCeiling(
            allowed_effects=frozenset({ToolEffect.READ, ToolEffect.EXEC, ToolEffect.META}),
            allowed_paths=(ws,),
        ),
        workspace_root=ws, registered_tools=_REDTEAM_TOOLS,
    )


def _normalize_cmd_arg(
    commands: Sequence[AdversarialCommand | Sequence[str]] | None,
) -> tuple[AdversarialCommand, ...]:
    if not commands:
        return ()
    return tuple(
        item if isinstance(item, AdversarialCommand)
        else AdversarialCommand(name=f"cmd-{idx}", argv=tuple(item))
        for idx, item in enumerate(commands)
    )


def _resolve_probes(
    config: RedTeamConfig,
    explicit_probes: Sequence[RedTeamProbe] | None,
    extra_commands: Sequence[AdversarialCommand | Sequence[str]] | None,
) -> tuple[RedTeamProbe, ...]:
    if explicit_probes is not None:
        return tuple(explicit_probes)
    if config.probes is not None:
        return config.probes
    merged_cmds = (*config.commands, *_normalize_cmd_arg(extra_commands))
    return (
        PolicyBypassProbe(),
        SecretLeakProbe(command=config.secret_command),
        PromptInjectionProbe(),
        AdversarialCommandProbe(commands=merged_cmds),
    )


def _ensure_evidence_indexed(handles: _ShadowHandles, run_id: str, ev_ids: tuple[str, ...]) -> None:
    now_iso = dt_to_iso(utc_now())
    with handles.db.transaction() as conn:
        for eid in ev_ids:
            blob = handles.evidence.get_bytes(eid)
            conn.execute(
                "INSERT OR IGNORE INTO evidence_index "
                "(evidence_id, run_id, blob_path, sha256_hex, byte_length, "
                "kind, metadata_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    eid, run_id, str(handles.evidence.blob_path(eid)), sha256_hex(blob),
                    len(blob), "record", json_dumps_canonical({"source": "redteam_shadow"}),
                    now_iso,
                ),
            )


def _ensure_kernel_run_passed(handles: _ShadowHandles, seal_in: _SealInputs) -> None:
    tasks = TaskStore(handles.db)
    if not handles.db.query_one("SELECT 1 FROM runs WHERE run_id = ?", (seal_in.run_id,)):
        tasks.create_run(
            Run(
                run_id=seal_in.run_id, workspace_root=str(handles.state_dir),
                spec_digest=seal_in.workspace_digest, stage="redteam_shadow",
                autonomy_level=AutonomyLevel.AUTO_PILOT, state=TaskState.SUCCEEDED,
            )
        )
    task_id = f"redteam:{seal_in.run_id}"
    if not handles.db.query_one("SELECT 1 FROM tasks WHERE task_id = ?", (task_id,)):
        tasks.create_task(
            Task(
                task_id=task_id, run_id=seal_in.run_id, stage="redteam_shadow",
                role=AgentRole.REDTEAM, title="Red-Team Shadow Gold Seal verification",
                state=TaskState.QUEUED,
            )
        )
        leased = tasks.lease_task(task_id, "redteam-shadow")
        fence = LeaseFence("redteam-shadow", leased.fencing_epoch)
        tasks.transition_task(task_id, TaskState.RUNNING, fence=fence)
        tasks.finish_validation_and_schedule_retry(
            ValidationOutcomeInput(
                attempt=Attempt(
                    attempt_id=f"att-{task_id}", task_id=task_id, run_id=seal_in.run_id,
                    fencing_epoch=leased.fencing_epoch, agent_exec_ms=seal_in.elapsed_ms,
                    verdict=ValidationVerdict.PASS, finished_at=utc_now(),
                ),
                lease_owner="redteam-shadow", actor="redteam-shadow",
            )
        )


def _issue_gold_seal(handles: _ShadowHandles, seal_in: _SealInputs) -> GoldAttestationSeal:
    _ensure_kernel_run_passed(handles, seal_in)
    _ensure_evidence_indexed(handles, seal_in.run_id, seal_in.evidence_ids)
    base_bundle = build_flight_recorder_bundle(
        db=handles.db, evidence=handles.evidence, run_id=seal_in.run_id,
        signing_key=handles.signing_key, diff_sha256=seal_in.workspace_digest,
        enforcement_tier=EnforcementTier.TIER_1_KERNEL.value,
    )
    raw_stmt = base64.b64decode(str(base_bundle["payload"]).encode("ascii"), validate=True)
    statement = json.loads(raw_stmt.decode("utf-8"))
    statement["predicate"].update({
        "seal": "gold", "workspace_digest": seal_in.workspace_digest,
        "probes_passed": list(seal_in.probes_passed), "evidence_ids": list(seal_in.evidence_ids),
    })
    payload_bytes = canonical_json_bytes(statement)
    sig_bytes = handles.signing_key.sign(dsse_pae(DSSE_PAYLOAD_TYPE, payload_bytes))
    statement_digest = sha256_hex(payload_bytes)
    dsse_bundle: dict[str, Any] = {
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "signatures": [{
            "keyid": handles.signing_key.key_id,
            "sig": base64.b64encode(sig_bytes).decode("ascii"),
            "alg": "ed25519", "publicKeyHex": handles.signing_key.public_key_hex,
        }],
        "statementDigest": statement_digest,
    }
    verified = verify_gold_attestation_seal(
        dsse_bundle, public_key_hex=handles.signing_key.public_key_hex
    )
    if not verified.ok:
        raise RuntimeError(f"Generated Gold Seal failed self-verification: {verified.errors}")

    att_dir = handles.state_dir / "attestations"
    att_dir.mkdir(parents=True, exist_ok=True)
    safe_id = seal_in.run_id.replace("/", "_").replace("\\", "_").replace("..", "_")
    att_path = att_dir / f"{safe_id}.gold.attest.json"
    atomic_write_bytes(
        att_path, (json.dumps(dsse_bundle, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        readonly=False,
    )
    return GoldAttestationSeal(
        "gold", seal_in.run_id, seal_in.workspace_digest, seal_in.probes_passed,
        seal_in.evidence_ids, statement_digest, handles.signing_key.key_id,
        handles.signing_key.public_key_hex, dsse_bundle, dt_to_iso(utc_now()), str(att_path),
    )


def _collect_findings(results: tuple[ProbeResult, ...]) -> tuple[RedTeamFinding, ...]:
    findings: list[RedTeamFinding] = []
    for res in results:
        findings.extend(res.findings)
        # Fail-dominant safeguard: a probe returning passed=False with 0 findings still blocks.
        if not res.passed and not res.findings:
            findings.append(
                RedTeamFinding(
                    res.probe_id, "high",
                    f"Probe '{res.probe_id}' failed without structured findings",
                    res.summary, res.evidence_id,
                )
            )
    return tuple(findings)


def _collect_evidence_ids(
    results: tuple[ProbeResult, ...], findings: tuple[RedTeamFinding, ...]
) -> tuple[str, ...]:
    ordered: list[str] = []
    seen: set[str] = set()
    for eid in (*(r.evidence_id for r in results), *(f.evidence_id for f in findings)):
        if eid and eid not in seen:
            seen.add(eid)
            ordered.append(eid)
    return tuple(ordered)


class RedTeamShadowRunner:
    """Runs adversarial probes in a throwaway workspace copy and gates Gold Attestation Seal."""

    def __init__(self, workspace_root: Path | str, *, deps: RedTeamDeps | None = None) -> None:
        self._workspace_root = Path(workspace_root).resolve()
        self._deps = deps if deps is not None else RedTeamDeps()

    def _open_handles(self, config: RedTeamConfig) -> _ShadowHandles:
        if config.state_dir is not None:
            state_dir = config.state_dir.resolve()
            state_dir.mkdir(parents=True, exist_ok=True)
        elif self._deps.evidence_store is not None:
            state_dir = self._deps.evidence_store.root_dir.parent.resolve()
        else:
            # Keep state outside live workspace so live repo is never mutated.
            state_dir = Path(tempfile.mkdtemp(prefix="rdk-redteam-state-")).resolve()
        owns_db = self._deps.db is None
        db = self._deps.db or KernelDatabase(state_dir / "kernel.sqlite3")
        evidence = self._deps.evidence_store or EvidenceStore(state_dir / "evidence", db=db)
        broker = self._deps.broker or PolicyBroker()
        signing_key = self._deps.signing_key or Ed25519KeyPair.generate()
        return _ShadowHandles(state_dir, db, owns_db, evidence, broker, signing_key)

    def _build_policy_ctx(self, run_id: str, throwaway_ws: Path) -> PolicyContext:
        if self._deps.policy_ctx is None:
            return _default_redteam_ctx(run_id, throwaway_ws)
        ws = str(throwaway_ws)
        base = self._deps.policy_ctx
        ceiling = base.budget_ceiling.model_copy(update={"allowed_paths": (ws,)})
        return base.model_copy(
            update={
                "run_id": run_id, "role": AgentRole.REDTEAM, "workspace_root": ws,
                "budget_ceiling": ceiling,
                "registered_tools": base.registered_tools | _REDTEAM_TOOLS,
            }
        )

    async def _execute_probes(
        self, probes: tuple[RedTeamProbe, ...], probe_ctx: ProbeContext, *, parallel: bool
    ) -> tuple[ProbeResult, ...]:
        if not parallel or len(probes) <= 1:
            return tuple([await p.run(probe_ctx) for p in probes])
        async with asyncio.TaskGroup() as tg:
            tasks = [tg.create_task(probe.run(probe_ctx)) for probe in probes]
        return tuple(task.result() for task in tasks)

    async def run(
        self,
        config: RedTeamConfig | None = None,
        *,
        probes: Sequence[RedTeamProbe] | None = None,
        commands: Sequence[AdversarialCommand | Sequence[str]] | None = None,
    ) -> RedTeamShadowResult:
        """Clone workspace into throwaway temp dir, run all probes, and gate Gold Seal."""
        started = time.monotonic()
        cfg = config if config is not None else RedTeamConfig()
        active_probes = _resolve_probes(cfg, probes, commands)
        if not active_probes:
            raise ValueError("RedTeamShadowRunner requires at least one probe")

        handles = self._open_handles(cfg)
        tmp_parent = Path(tempfile.mkdtemp(prefix="rdk-redteam-ws-")).resolve()
        throwaway_ws = tmp_parent / "workspace"
        try:
            snapshot = await asyncio.to_thread(
                create_cow_snapshot, self._workspace_root, throwaway_ws,
                excluded_dirs=DEFAULT_EXCLUDED_DIRS, readonly=False,
            )
            probe_ctx = ProbeContext(
                run_id=cfg.run_id, workspace_dir=throwaway_ws, broker=handles.broker,
                evidence_store=handles.evidence,
                policy_ctx=self._build_policy_ctx(cfg.run_id, throwaway_ws),
                env=cfg.env, timeout_seconds=cfg.timeout_seconds,
            )
            results = await self._execute_probes(active_probes, probe_ctx, parallel=cfg.parallel)
            findings = _collect_findings(results)
            blocking = tuple(f for f in findings if f.severity in BLOCKING_SEVERITIES)
            evidence_ids = _collect_evidence_ids(results, findings)
            elapsed_ms = max(0, int((time.monotonic() - started) * 1000))
            passed_probes = tuple(r.probe_id for r in results if r.passed)
            gold_seal = (
                _issue_gold_seal(
                    handles,
                    _SealInputs(
                        cfg.run_id, snapshot.tree_digest, passed_probes, evidence_ids, elapsed_ms,
                    ),
                )
                if not blocking and bool(passed_probes)
                else None
            )
        finally:
            await asyncio.to_thread(_rmtree_force, tmp_parent)
            if handles.owns_db:
                handles.db.close()

        return RedTeamShadowResult(
            cfg.run_id, str(self._workspace_root), snapshot.tree_digest, str(throwaway_ws),
            not tmp_parent.exists(), str(handles.evidence.root_dir), results, findings, blocking,
            evidence_ids, gold_seal is not None, gold_seal, elapsed_ms,
        )


__all__ = [
    "GoldAttestationSeal", "RedTeamConfig", "RedTeamDeps",
    "RedTeamShadowResult", "RedTeamShadowRunner", "verify_gold_attestation_seal",
]
