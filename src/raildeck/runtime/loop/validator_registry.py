"""Per-stage Maker/Checker ValidatorRegistry and executable StageValidatorRunner (Layer 4)."""

from __future__ import annotations

import inspect
import json
import logging
import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Literal

from raildeck.contracts import (
    AgentRole,
    BudgetCeiling,
    EvidenceAuthority,
    EvidenceRecord,
    PolicyContext,
    ToolAction,
    ToolEffect,
    ValidationVerdict,
    reduce_verdicts,
    utc_now,
)
from raildeck.governance.broker import PolicyBroker, evaluate_crystallized_guardrails
from raildeck.governance.secrets import SecretRedactor
from raildeck.kernel.evidence import (
    AccessScope,
    EvidenceNotFoundError,
    EvidenceStore,
    EvidenceTamperError,
)
from raildeck.kernel.okf_fts5 import CrystallizedRuleStore
from raildeck.kernel.os_compat import SecurityPathError
from raildeck.playbooks.loader import (
    CANONICAL_STAGE_IDS,
    PlaybookDoc,
    load_stage_rubric,
    normalize_stage_id,
)
from raildeck.runtime.loop._gate_checks import (
    evaluate_code_diff,
    evaluate_verdict_signals,
    parse_explicit_verdict,
)
from raildeck.runtime.process_tree import run_process_tree

_LOG, _V, _HEX64 = logging.getLogger(__name__), ValidationVerdict, re.compile(r"^[0-9a-f]{64}$")
_EV_ERRS = (EvidenceNotFoundError, EvidenceTamperError, SecurityPathError, ValueError, OSError)
RetryRecommendation = Literal["none", "retry_builder", "ask_user", "block"]

# Priority order: security > compliance > code > testing > architecture > others.
STAGE_PRIORITY_ORDER: tuple[str, ...] = (
    "12-security-threat-model", "13-compliance-checker", "07-code", "08-testing",
    "06-architecture", "09-deployment", "02-requirements", "04-planning", "11-feedback-loop",
    "14-cost-estimation", "05-jira", "03-documentation", "10-summary", "01-transcript",
    "00-environment",
)
_PRIO = {stage: idx for idx, stage in enumerate(STAGE_PRIORITY_ORDER)}
_DEF_CHECKS = ("rubric_loaded", "output_contract", "evidence_integrity")
_DEF_FIELDS = ("summary", "evidence_refs")
_SONNET = {"12-security-threat-model", "13-compliance-checker", "06-architecture", "07-code"}
_CODE_DIFF_STAGES = frozenset({"07-code"})
_VAL_PREDICATES = frozenset({"raildeck.validation.v1", "raildeck.stage_validation.v1"})
_NON_SUBSTANTIVE_KEYS = frozenset({
    "summary", "evidence_refs", "artifact_digest", "kind", "status", "stage", "stage_id",
    "model", "playbook_uris", "context_pack_sha256", "compactions",
    "compacted_refs", "deduped_call_ids", "infra_retries", "tool_calls",
    "assignment_id", "harness_id", "dispatch_message_id",
})


class ValidatorSecurityError(ValueError):
    """Raised when an override attempts to violate read-only validator invariants."""

@dataclass(frozen=True)
class ValidatorProfile:
    """Frozen per-stage Maker/Checker validator profile (always read-only)."""
    stage_id: str
    validator_id: str
    model_hint: str
    read_only: bool = True
    required_checks: tuple[str, ...] = _DEF_CHECKS
    rubric_uri: str = ""
    output_contract_fields: tuple[str, ...] = _DEF_FIELDS
    require_code_diff: bool = False

    def __post_init__(self) -> None:
        if self.read_only is not True:
            raise ValidatorSecurityError(f"Profile {self.stage_id!r} requires read_only=True")
        if not self.rubric_uri:
            object.__setattr__(self, "rubric_uri", f"raildeck://playbook/rubric/{self.stage_id}")

@dataclass(frozen=True)
class CheckResult:
    """Single deterministic check result produced by `StageValidatorRunner`."""
    name: str
    verdict: ValidationVerdict
    detail: str
    issues: tuple[str, ...] = ()
    elapsed_ms: int = 0
    returncode: int | None = None
    is_infra_failure: bool = False

@dataclass(frozen=True)
class StageValidationInput:
    """Builder stage output and optional command checks submitted for validation."""
    run_id: str
    task_id: str
    stage_id: str
    builder_output: Mapping[str, Any]
    workspace_dir: Path | str | None = None
    command_checks: Mapping[str, Sequence[str]] = field(default_factory=dict)
    timeout_seconds: float = 60.0
    caller_role: str = "validator"
    policy_ctx: PolicyContext | None = None
    unrun_checks: Mapping[str, str] = field(default_factory=dict)
    baseline_commit: str | None = None
    baseline_files: Mapping[str, str] | None = None
    execution_mode: str = "external"

@dataclass(frozen=True)
class StageValidationResult:
    """Fail-dominant Maker/Checker verdict with structured issues and sealed evidence."""
    run_id: str
    task_id: str
    stage_id: str
    profile: ValidatorProfile
    verdict: ValidationVerdict
    checks: tuple[CheckResult, ...]
    issues: tuple[str, ...]
    retry_recommendation: RetryRecommendation
    rubric_uri: str
    rubric_sha256: str
    evidence_id: str | None = None
    is_infra_failure: bool = False

StageCheckerFn = Callable[
    [ValidatorProfile, StageValidationInput, PlaybookDoc],
    Awaitable[Sequence[CheckResult]] | Sequence[CheckResult],
]
DEFAULT_VALIDATOR_PROFILES: Mapping[str, ValidatorProfile] = {
    s: ValidatorProfile(
        s, f"validator.{s}", "sonnet" if s in _SONNET else "haiku",
        True, _DEF_CHECKS, f"raildeck://playbook/rubric/{s}", _DEF_FIELDS,
        s in _CODE_DIFF_STAGES,
    )
    for s in CANONICAL_STAGE_IDS
}

def _reject_read_only_flip(stage_id: str, raw: Mapping[str, Any]) -> None:
    for key, val in raw.items():
        if key == "read_only" and val is not True:
            raise ValidatorSecurityError(f"Override for {stage_id!r} cannot set read_only=False")
        if isinstance(val, Mapping):
            _reject_read_only_flip(stage_id, val)
def _deep_merge(base: dict[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for k, v in override.items():
        both = isinstance(v, Mapping) and isinstance(out.get(k), Mapping)
        out[k] = _deep_merge(dict(out[k]), v) if both else v
    return out
def _str_tup(val: Any, fallback: tuple[str, ...]) -> tuple[str, ...]:
    ok = isinstance(val, (list, tuple)) and bool(val)
    if ok and all(isinstance(x, str) and x.strip() for x in val):
        return tuple(x.strip() for x in val)
    return fallback
def _merge_profile(base: ValidatorProfile, override: Mapping[str, Any]) -> ValidatorProfile:
    _reject_read_only_flip(base.stage_id, override)
    if base.require_code_diff and override.get("require_code_diff") is False:
        raise ValidatorSecurityError(
            f"Override for {base.stage_id!r} cannot disable require_code_diff"
        )
    vid = override.get("validator_id") or override.get("validator") or base.validator_id
    m = _deep_merge({
        "validator_id": base.validator_id, "model_hint": base.model_hint, "read_only": True,
        "required_checks": list(base.required_checks), "rubric_uri": base.rubric_uri,
        "output_contract_fields": list(base.output_contract_fields),
        "require_code_diff": base.require_code_diff,
    }, {**override, "validator_id": vid})
    req_diff = base.require_code_diff or bool(m.get("require_code_diff", False))
    return ValidatorProfile(
        base.stage_id, str(m["validator_id"] or base.validator_id),
        str(m["model_hint"] or base.model_hint), bool(m.get("read_only", True)),
        _str_tup(m.get("required_checks"), base.required_checks),
        str(m["rubric_uri"] or base.rubric_uri),
        _str_tup(m.get("output_contract_fields"), base.output_contract_fields),
        req_diff,
    )

class ValidatorRegistry:
    """Maps all 15 canonical stages to read-only Maker/Checker profiles with overrides."""
    def __init__(
        self, profiles: Mapping[str, ValidatorProfile] | None = None, *,
        warnings: Sequence[str] = (),
    ) -> None:
        merged = dict(DEFAULT_VALIDATOR_PROFILES)
        for stage_key, profile in (profiles or {}).items():
            canonical = normalize_stage_id(stage_key)
            if profile.read_only is not True:
                raise ValidatorSecurityError(f"Profile {canonical!r} must be read_only=True")
            merged[canonical] = profile
        self._profiles, self._warnings = merged, tuple(warnings)
    @property
    def warnings(self) -> tuple[str, ...]:
        return self._warnings
    @classmethod
    def from_workspace(cls, workspace_root: Path | str | None = None) -> ValidatorRegistry:
        """Load defaults and deep-merge `.raildeck/validators/registry.json` if present."""
        path = (
            Path(workspace_root) / ".raildeck/validators/registry.json" if workspace_root else None
        )
        if path is None or not path.exists():
            return cls()
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            _LOG.warning(msg := f"Malformed validator registry {path}: {exc}; using defaults")
            return cls(warnings=(msg,))
        if not isinstance(raw, dict):
            _LOG.warning(msg := f"Validator registry {path} must be a JSON object; using defaults")
            return cls(warnings=(msg,))
        profiles, warnings = dict(DEFAULT_VALIDATOR_PROFILES), []
        for stage_key, override in raw.items():
            try:
                canonical = normalize_stage_id(str(stage_key))
            except ValueError:
                _LOG.warning(msg := f"Ignoring unknown stage key {stage_key!r} in {path}")
                warnings.append(msg)
                continue
            if not isinstance(override, Mapping):
                _LOG.warning(msg := f"Ignoring non-object override for {canonical!r} in {path}")
                warnings.append(msg)
                continue
            profiles[canonical] = _merge_profile(profiles[canonical], override)
        return cls(profiles, warnings=warnings)
    def get(self, stage_id: str) -> ValidatorProfile:
        return self._profiles[normalize_stage_id(stage_id)]
    def resolve_for_stages(self, stage_ids: Sequence[str]) -> ValidatorProfile:
        if not stage_ids:
            raise ValueError("stage_ids must not be empty")
        chosen = min((normalize_stage_id(s) for s in stage_ids), key=lambda s: _PRIO.get(s, 999))
        return self._profiles[chosen]
    def all_profiles(self) -> dict[str, ValidatorProfile]:
        return dict(self._profiles)

def _non_empty(val: Any) -> bool:
    if isinstance(val, str):
        return bool(val.strip())
    return bool(val) if isinstance(val, (list, tuple, set, dict)) else val is not None
def _check_contract(profile: ValidatorProfile, output: Mapping[str, Any]) -> CheckResult:
    ev_ok = _non_empty(output.get("evidence_refs")) or _non_empty(output.get("artifact_digest"))
    ev_f = {"evidence_refs", "artifact_digest"}
    missing = [
        n for n in profile.output_contract_fields
        if not (ev_ok if n in ev_f else _non_empty(output.get(n)))
    ]
    if missing:
        iss = tuple(f"missing_contract_field:{n}" for n in missing)
        return CheckResult("output_contract", _V.FAIL, f"Missing: {', '.join(missing)}", iss)
    return CheckResult("output_contract", _V.PASS, "All contract fields present")
def _verdict_issues(payload: Any, ev_id: str) -> list[str]:
    if not isinstance(payload, (Mapping, list, tuple, str)):
        return []
    ev_v, ev_blk, ev_toks = parse_explicit_verdict(payload)
    if ev_v not in {_V.FAIL, _V.UNAVAILABLE}:
        return []
    tag = "explicit_verdict_block" if ev_blk else f"explicit_verdict_{ev_v.value}"
    return [f"{tag}:{ev_id}:{','.join(ev_toks) or ev_v.value}"]


def _inspect_evidence_blob(
    ev_id: str, raw: bytes, run_id: str | None
) -> tuple[bool, list[str]]:
    if b"\x00" in raw:
        return True, []
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return True, []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return True, _verdict_issues(text, ev_id)
    if not isinstance(parsed, Mapping) or "predicate_type" not in parsed:
        return True, _verdict_issues(parsed, ev_id)
    issues: list[str] = []
    if run_id is not None:
        subj = parsed.get("subject")
        rec_run = subj.get("run_id") if isinstance(subj, Mapping) else None
        if rec_run != run_id:
            issues.append(f"evidence_run_mismatch:{ev_id}:expected={run_id}:got={rec_run}")
    ptype = str(parsed.get("predicate_type") or "")
    norm = parsed.get("normalized_result")
    if ptype in _VAL_PREDICATES:
        verdict_val = str(norm.get("verdict") or "").lower() if isinstance(norm, Mapping) else ""
        if verdict_val in {"fail", "unavailable"} or verdict_val not in {"pass", "warn"}:
            issues.append(f"evidence_validation_failed:{ev_id}:{verdict_val or 'missing'}")
    issues.extend(_verdict_issues(norm, ev_id))
    if ptype == "raildeck.worker_attempt.v1":
        out = norm.get("output") if isinstance(norm, Mapping) else None
        if not isinstance(out, Mapping):
            return False, issues
        has_real = any(_non_empty(v) for k, v in out.items() if k not in _NON_SUBSTANTIVE_KEYS)
        return has_real, issues
    return True, issues


def _check_evidence(
    output: Mapping[str, Any], store: EvidenceStore | None, *, run_id: str | None = None
) -> CheckResult:
    refs, digest = output.get("evidence_refs"), str(output.get("artifact_digest") or "").strip()
    ev_ids = (
        [refs.strip()] if isinstance(refs, str) and refs.strip()
        else [str(x).strip() for x in refs if str(x).strip()] if isinstance(refs, Sequence) else []
    )
    if digest.startswith("ev_") and digest not in ev_ids:
        ev_ids.append(digest)
    elif digest.startswith("sha256:") and _HEX64.match(digest[7:]) and not ev_ids:
        ev_ids.append(f"ev_{digest[7:]}")
    if not ev_ids:
        iss = ("unverified_evidence_digest",) if digest else ("missing_evidence",)
        msg = f"Unverifiable artifact_digest: {digest[:24]}" if digest else "No sealed evidence"
        return CheckResult("evidence_integrity", _V.FAIL, msg, iss)
    if store is None:
        iss = ("no_evidence_store",)
        return CheckResult("evidence_integrity", _V.UNAVAILABLE, "No store", iss, 0, None, True)
    issues: list[str] = []
    has_substantive = False
    for ev_id in ev_ids:
        try:
            raw = store.get_bytes(ev_id)
        except _EV_ERRS as exc:
            issues.append(f"evidence_failed:{ev_id}:{exc}")
            continue
        sub, blob_issues = _inspect_evidence_blob(ev_id, raw, run_id)
        has_substantive = has_substantive or sub
        issues.extend(blob_issues)
    if not issues and not has_substantive:
        has_stage_fields = any(
            _non_empty(v) for k, v in output.items() if k not in _NON_SUBSTANTIVE_KEYS
        )
        if not has_stage_fields:
            issues.append("tautological_evidence:empty_worker_attempt_only")
    if issues:
        return CheckResult("evidence_integrity", _V.FAIL, f"{len(issues)} failed", tuple(issues))
    return CheckResult("evidence_integrity", _V.PASS, f"Verified {len(ev_ids)} blob(s)")

def _is_pytest_argv(argv: Sequence[str]) -> bool:
    if not argv:
        return False
    exe = Path(argv[0]).name.lower()
    if exe in {"pytest", "pytest.exe", "py.test"}:
        return True
    return exe.startswith("python") and "-m" in argv and "pytest" in argv


def _load_cryst_rules(okf_db_path: Path | None) -> tuple[Any, ...]:
    if okf_db_path is None or not okf_db_path.is_file():
        return ()
    try:
        with CrystallizedRuleStore(okf_db_path) as store:
            return tuple(store.list_rules())
    except Exception:  # noqa: BLE001
        return ()


def _check_cmd_policy(
    name: str,
    argv: Sequence[str],
    req: StageValidationInput,
    gate: tuple[PolicyBroker | None, Path | None],
) -> CheckResult | None:
    broker, okf_db_path = gate
    if broker is None:
        return None
    rules = _load_cryst_rules(okf_db_path)
    base_ctx = req.policy_ctx or PolicyContext(
        run_id=req.run_id, task_id=req.task_id, stage=req.stage_id, actor_id="validator",
        role=AgentRole.VALIDATOR, workspace_root=str(req.workspace_dir),
        budget_ceiling=BudgetCeiling(allowed_effects=frozenset({ToolEffect.READ})),
        registered_tools=frozenset({"validator.run", "validator.stage"}),
    )
    enforced_ctx = base_ctx.model_copy(
        update={
            "role": AgentRole.VALIDATOR,
            "registered_tools": base_ctx.registered_tools | frozenset({"validator.run"}),
            "budget_ceiling": base_ctx.budget_ceiling.model_copy(
                update={"allowed_effects": frozenset({ToolEffect.READ})},
            ),
        }
    )
    read_act = ToolAction(
        tool_name="validator.run", effect=ToolEffect.READ,
        arguments={"check_name": name, "command": list(argv)},
        target_paths=(str(req.workspace_dir),),
    )
    dec = broker.decide(read_act, enforced_ctx, crystallized_rules=rules or None)
    if not dec.is_allowed:
        return CheckResult(
            name, _V.FAIL, f"Policy denied ({dec.rule_id}): {dec.reason}",
            (f"policy_denied:{name}:{dec.rule_id}",),
        )
    all_rules = rules or getattr(broker, "_crystallized_rules", ())
    if all_rules:
        exec_act = read_act.model_copy(update={"effect": ToolEffect.EXEC})
        cryst = evaluate_crystallized_guardrails(exec_act, enforced_ctx, all_rules)
        if cryst is not None:
            return CheckResult(
                name, _V.FAIL, f"Policy denied ({cryst.rule_id}): {cryst.reason}",
                (f"policy_denied:{name}:{cryst.rule_id}",),
            )
    return None


async def _run_cmd(
    name: str,
    argv: Sequence[str],
    req: StageValidationInput,
    deps: tuple[SecretRedactor, PolicyBroker | None, Path | None],
) -> CheckResult:
    redactor, broker, okf_db_path = deps
    if (denied := _check_cmd_policy(name, argv, req, (broker, okf_db_path))) is not None:
        return denied
    try:
        t_out = req.timeout_seconds
        proc = await run_process_tree(argv, cwd=req.workspace_dir, timeout_seconds=t_out)
    except OSError as exc:
        msg = redactor.redact(f"Command {name!r} unavailable: {exc}")
        return CheckResult(name, _V.UNAVAILABLE, msg, (f"cmd_unavail:{name}",), 0, None, True)
    ms, rc = proc.elapsed_ms, proc.returncode
    if proc.timed_out:
        return CheckResult(name, _V.FAIL, f"Timed out ({ms}ms)", (f"cmd_timeout:{name}",), ms, rc)
    if rc == 0:
        combined = f"{proc.stdout}\n{proc.stderr}".lower()
        if _is_pytest_argv(argv) and (
            "no tests ran" in combined or "collected 0 items" in combined
        ):
            return CheckResult(
                name, _V.FAIL, f"Command {name!r} collected 0 tests",
                (f"empty_test_suite:{name}",), ms, rc,
            )
        return CheckResult(name, _V.PASS, f"Command {name!r} exited 0", (), ms, 0)
    err = redactor.redact((proc.stderr or proc.stdout).strip()[:160])
    return CheckResult(name, _V.FAIL, f"rc={rc}: {err}", (f"cmd_failed:{name}:rc={rc}",), ms, rc)

def _retry_rec(verdict: ValidationVerdict, issues: Sequence[str]) -> RetryRecommendation:
    if verdict in {_V.PASS, _V.WARN}:
        return "none"
    if verdict is _V.UNAVAILABLE:
        return "block"
    joined = " ".join(issues).lower()
    is_block = "tamper" in joined or "security" in joined or "block" in joined
    return "block" if is_block else "retry_builder"

class StageValidatorRunner:
    """Real executable Maker/Checker validator enforcing #483 rubrics and fail-dominant verdicts."""
    def __init__(
        self, registry: ValidatorRegistry | None = None, *,
        evidence_store: EvidenceStore | None = None, checker: StageCheckerFn | None = None,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self._registry = registry if registry is not None else ValidatorRegistry()
        self._evidence_store, self._checker = evidence_store, checker
        self._redactor = redactor if redactor is not None else SecretRedactor()
        self._broker: PolicyBroker | None = None
        self._okf_db_path: Path | None = None

    def configure_policy(
        self, broker: PolicyBroker | None, okf_db_path: Path | None = None
    ) -> StageValidatorRunner:
        """Bind a PolicyBroker and optional OKF rule store to gate validator command checks."""
        self._broker, self._okf_db_path = broker, okf_db_path
        return self
    @property
    def registry(self) -> ValidatorRegistry:
        return self._registry
    async def validate(self, request: StageValidationInput) -> StageValidationResult:
        """Execute independent rubric, contract, evidence, command, and custom checks."""
        profile = self._registry.get(request.stage_id)
        rubric = load_stage_rubric(profile.stage_id, caller_role=request.caller_role)
        checks: list[CheckResult] = [
            CheckResult("rubric_loaded", _V.PASS, f"Loaded {rubric.uri}"),
            _check_contract(profile, request.builder_output),
            _check_evidence(request.builder_output, self._evidence_store, run_id=request.run_id),
            CheckResult(*evaluate_verdict_signals(request.builder_output)),
        ]
        if profile.require_code_diff or "+ workspace diff" in rubric.content.lower():
            diff_res = await evaluate_code_diff(request, self._evidence_store, self._redactor)
            checks.append(CheckResult(*diff_res))
        cmd_deps = (self._redactor, self._broker, self._okf_db_path)
        for check_name, argv in request.command_checks.items():
            checks.append(await _run_cmd(check_name, argv, request, cmd_deps))
        for unrun_name, reason in request.unrun_checks.items():
            checks.append(CheckResult(unrun_name, _V.UNAVAILABLE, reason, (f"unrun:{unrun_name}",)))
        if self._checker is not None:
            raw_res = self._checker(profile, request, rubric)
            checks.extend(await raw_res if inspect.isawaitable(raw_res) else raw_res)
        executed = {item.name for item in checks}
        for req_check in profile.required_checks:
            if req_check not in executed:
                iss = (f"unrun:{req_check}",)
                checks.append(CheckResult(req_check, _V.UNAVAILABLE, "Unrun", iss))
        verdict = reduce_verdicts(item.verdict for item in checks)
        issues = tuple(issue for item in checks for issue in item.issues)
        infra = verdict is _V.UNAVAILABLE and any(c.is_infra_failure for c in checks)
        res = StageValidationResult(
            request.run_id, request.task_id, profile.stage_id, profile, verdict, tuple(checks),
            issues, _retry_rec(verdict, issues), rubric.uri, rubric.sha256, is_infra_failure=infra,
        )
        if self._evidence_store is None:
            return res
        chks = [{"name": c.name, "verdict": c.verdict.value, "detail": c.detail} for c in checks]
        subj = {"run_id": res.run_id, "task_id": res.task_id, "stage": res.stage_id}
        subj["role"] = "validator"
        subj["visibility"] = "validator_only"
        norm = {
            "verdict": verdict.value, "retry": res.retry_recommendation,
            "rubric_uri": rubric.uri, "rubric_sha256": rubric.sha256,
            "issues": list(issues), "checks": chks,
        }
        rec = EvidenceRecord(
            subject=subj, provider=profile.validator_id,
            predicate_type="raildeck.stage_validation.v1", operation=f"validate:{res.stage_id}",
            parameters={"required_checks": list(profile.required_checks)},
            normalized_result=norm, authority=EvidenceAuthority.CONTROLLED_REPLAY,
            recorded_at=utc_now(),
        )
        stored = self._evidence_store.put_record(
            rec,
            run_id=res.run_id,
            scope=AccessScope(visibility="validator_only", owner_role="validator"),
        )
        return replace(res, evidence_id=stored.evidence_id)


__all__ = [
    "DEFAULT_VALIDATOR_PROFILES", "STAGE_PRIORITY_ORDER", "CheckResult", "RetryRecommendation",
    "StageCheckerFn", "StageValidationInput", "StageValidationResult", "StageValidatorRunner",
    "ValidatorProfile", "ValidatorRegistry", "ValidatorSecurityError",
]
