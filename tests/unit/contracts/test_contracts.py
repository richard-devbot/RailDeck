"""Unit tests for Layer 1 Raildeck contracts, profiles, and schema generation."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest
from pydantic import ValidationError

from raildeck import __version__
from raildeck import contracts as c
from raildeck.profiles import (
    DEFAULT_PROFILES_PATH,
    DEFAULT_PROFILES_SHA256,
    load_default_profiles,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPTS_DIR = REPO_ROOT / "scripts"
CONTRACTS_DIR = REPO_ROOT / "src" / "raildeck" / "contracts"


def _sample_evidence(**overrides: object) -> c.EvidenceRecord:
    base: dict[str, object] = {
        "subject": {"artifact": "diff.patch", "sha256": "a" * 64},
        "provider": "pytest-validator",
        "predicate_type": "raildeck.test.v1",
        "operation": "run_unit_suite",
        "parameters": {"markers": "unit"},
        "normalized_result": {"passed": 42, "failed": 0},
        "authority": c.EvidenceAuthority.CONTROLLED_REPLAY,
        "coverage": {"files": 7},
        "limitations": ("offline",),
    }
    base.update(overrides)
    return c.EvidenceRecord.model_validate(base)


@pytest.mark.unit
def test_package_version_and_lazy_import() -> None:
    assert __version__ == "2.3.0a1"
    code = (
        "import sys, raildeck; "
        "assert raildeck.__version__ == '2.3.0a1'; "
        "assert 'pydantic' not in sys.modules"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(REPO_ROOT),
        env={"PYTHONPATH": str(REPO_ROOT / "src")},
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


@pytest.mark.unit
def test_contracts_are_frozen_and_forbid_extra() -> None:
    action = c.ToolAction(tool_name="read_file", effect=c.ToolEffect.READ)
    run = c.Run(run_id="run-1", workspace_root="/repo", spec_digest="b" * 64)
    decision = c.Decision(
        outcome=c.DecisionOutcome.DENY,
        reason="unregistered tool",
        rule_id="R6_UNREGISTERED_TOOL",
        blast_radius=c.BlastRadius.HIGH,
    )
    with pytest.raises(ValidationError):
        action.tool_name = "mutated"
    with pytest.raises(ValidationError):
        run.stage = "release"
    with pytest.raises(ValidationError):
        decision.reason = "mutated"
    with pytest.raises(ValidationError):
        c.ToolAction(tool_name="read_file", effect=c.ToolEffect.READ, unknown_field=1)  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        c.Run(run_id="run-1", workspace_root="/repo", spec_digest="b" * 64, rogue="x")  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        c.Decision(outcome=c.DecisionOutcome.ALLOW, reason="ok", rule_id="R1", extra_flag=True)  # type: ignore[call-arg]


@pytest.mark.unit
@pytest.mark.parametrize("bad_num", [float("nan"), float("inf"), float("-inf")])
def test_rejects_non_finite_floats_in_payloads(bad_num: float) -> None:
    with pytest.raises(ValidationError):
        c.ToolAction(tool_name="t", effect=c.ToolEffect.READ, arguments={"nested": [bad_num]})
    with pytest.raises(ValidationError):
        c.CommandEnvelope(
            command_id="cmd-1",
            expected_revision=0,
            actor="mgr",
            command_type="steer",
            payload={"score": bad_num},
        )
    with pytest.raises(ValidationError):
        _sample_evidence(normalized_result={"metric": bad_num})


@pytest.mark.unit
@pytest.mark.parametrize("bad_dec", [Decimal("NaN"), Decimal("Infinity"), Decimal("-Infinity")])
def test_rejects_non_finite_decimals(bad_dec: Decimal) -> None:
    with pytest.raises(ValidationError):
        c.BudgetCeiling(max_cost_usd=bad_dec)
    with pytest.raises(ValidationError):
        c.Attempt(attempt_id="a1", task_id="t1", run_id="r1", cost_usd=bad_dec)


@pytest.mark.unit
def test_parameter_budget_validation_precedence_and_errors() -> None:
    with pytest.raises(ValidationError):
        c.ParameterBudget(name="bad", min_value=10, max_value=5, default_value=7, unit="bytes")
    with pytest.raises(ValidationError):
        c.ParameterBudget(
            name="bad_env", min_value=1, max_value=10, default_value=5, unit="count", env_var="BAD"
        )
    budget = c.DEFAULT_LIMIT_REGISTRY.get("agent_result_budget_bytes")
    assert budget.default_value == c.RDK_AGENT_RESULT_BUDGET_BYTES == 32_768
    assert (
        c.DEFAULT_LIMIT_REGISTRY.get_by_env("RDK_CLI_RETAINED_EVIDENCE_BYTES").default_value
        == c.RDK_CLI_RETAINED_EVIDENCE_BYTES
    )
    assert (
        c.DEFAULT_LIMIT_REGISTRY.get_by_env("RDK_WIRE_LIST_MAX_BYTES").default_value
        == c.RDK_WIRE_LIST_MAX_BYTES
    )
    env = {"RDK_AGENT_RESULT_BUDGET_BYTES": "65536"}
    assert budget.resolve(call_value=8_192, runtime_value=16_384, env=env) == 8_192
    assert budget.resolve(runtime_value=16_384, env=env) == 16_384
    assert budget.resolve(env=env) == 65_536
    assert budget.resolve(env={"RDK_AGENT_RESULT_BUDGET_BYTES": ""}) == 32_768
    assert budget.resolve(env={}) == 32_768

    with pytest.raises(c.ResourceConstraintError) as exc_info:
        budget.resolve(call_value=1024)
    err = exc_info.value
    assert isinstance(err.limit, c.LimitDetails)
    assert err.details["limit"]["minimum"] == 4_096
    assert err.details["limit"]["required_value"] == 1024
    assert err.to_payload().code == "LIMIT_OUT_OF_RANGE"


@pytest.mark.unit
def test_numeric_limit_registry_rejects_duplicates() -> None:
    b1 = c.ParameterBudget(
        name="x", min_value=1, max_value=10, default_value=5, unit="count", env_var="RDK_X"
    )
    with pytest.raises(ValueError, match="Duplicate budget name"):
        c.NumericLimitRegistry((b1, b1))
    assert "RDK_AGENT_RESULT_BUDGET_BYTES" in c.DEFAULT_LIMIT_REGISTRY.env_vars()


@pytest.mark.unit
def test_budget_ceiling_meet_and_fits_within() -> None:
    parent = c.BudgetCeiling(
        max_cost_usd=Decimal("5.00"),
        max_tokens=100_000,
        max_agent_exec_ms=60_000,
        allowed_effects=frozenset({c.ToolEffect.READ, c.ToolEffect.WRITE}),
        allowed_paths=("src/", "tests/"),
    )
    child = c.BudgetCeiling(
        max_cost_usd=Decimal("2.50"),
        max_tokens=50_000,
        max_agent_exec_ms=30_000,
        allowed_effects=frozenset({c.ToolEffect.READ}),
        allowed_paths=("src/",),
    )
    wider = c.BudgetCeiling(
        max_cost_usd=Decimal("9.00"),
        allowed_effects=frozenset({c.ToolEffect.READ, c.ToolEffect.EXEC}),
    )
    unscoped_child = c.BudgetCeiling(
        max_cost_usd=Decimal("1.00"), max_tokens=1_000, max_agent_exec_ms=1_000
    )
    assert child.fits_within(parent) and not wider.fits_within(parent)
    assert not unscoped_child.fits_within(parent)
    met = parent.meet(wider)
    assert met.max_cost_usd == Decimal("5.00")
    assert met.allowed_effects == frozenset({c.ToolEffect.READ})
    assert met.allowed_paths == ("src/", "tests/")
    assert met.fits_within(parent)


@pytest.mark.unit
def test_validation_verdict_fail_dominant_reducer() -> None:
    v = c.ValidationVerdict
    assert c.reduce_verdicts([]) is v.UNAVAILABLE
    assert c.reduce_verdicts([v.PASS]) is v.PASS
    assert c.reduce_verdicts([v.PASS, v.WARN]) is v.WARN
    assert c.reduce_verdicts([v.WARN, v.UNAVAILABLE]) is v.UNAVAILABLE
    assert v.combine([v.PASS, v.UNAVAILABLE, v.FAIL]) is v.FAIL


@pytest.mark.unit
def test_attempt_telemetry_and_approval_validity() -> None:
    unpriced = c.Attempt(
        attempt_id="att-1",
        task_id="task-1",
        run_id="run-1",
        infra_retry_count=2,
        content_attempt_count=1,
        human_wait_ms=120_000,
        agent_exec_ms=4_500,
        cost_usd=None,
    )
    assert unpriced.cost_display == "unpriced"
    zero_cost = c.Attempt(
        attempt_id="att-2", task_id="task-1", run_id="run-1", cost_usd=Decimal("0")
    )
    assert zero_cost.cost_display == "$0.0000"

    now = datetime(2026, 11, 27, 12, 0, tzinfo=UTC)
    approval = c.Approval(
        approval_id="apr-1",
        run_id="run-1",
        gate_id="G2_REVIEW",
        principal_id="alice",
        role="adjudicator",
        artifact_digest="c" * 64,
        expires_at=now + timedelta(hours=1),
    )
    assert approval.is_valid_for("c" * 64, now=now)
    assert not approval.is_valid_for("d" * 64, now=now)
    assert not approval.is_valid_for("c" * 64, now=now + timedelta(hours=2))


@pytest.mark.unit
def test_evidence_semantic_id_invariant_to_local_provenance() -> None:
    rec_a = _sample_evidence(
        caller_input_path="/Users/alice/repo/diff.patch",
        provider_selection={"host": "mac-arm64"},
        recorded_at=datetime(2026, 11, 27, 10, 0, tzinfo=UTC),
    )
    rec_b = _sample_evidence(
        caller_input_path="C:\\Users\\bob\\repo\\diff.patch",
        provider_selection={"host": "win-x64"},
        recorded_at=datetime(2026, 11, 27, 15, 0, tzinfo=UTC),
    )
    assert rec_a.evidence_id.startswith("ev_") and len(rec_a.evidence_id) == 67
    assert rec_a.evidence_id == rec_b.evidence_id
    changed = _sample_evidence(normalized_result={"passed": 41, "failed": 1})
    assert changed.evidence_id != rec_a.evidence_id
    with pytest.raises(ValidationError, match="evidence_id mismatch"):
        _sample_evidence(evidence_id="ev_" + "0" * 64)


@pytest.mark.unit
def test_evidence_ref_bundle_dag_delivery_and_studio_projection() -> None:
    rec = _sample_evidence()
    assert c.EvidenceRef(kind="retained-evidence", evidence_id=rec.evidence_id).path is None
    file_ref = c.EvidenceRef(kind="evidence-file", evidence_id=rec.evidence_id, path="/tmp/e.json")
    assert file_ref.path == "/tmp/e.json"
    with pytest.raises(ValidationError):
        c.EvidenceRef(kind="evidence-file", evidence_id=rec.evidence_id)
    with pytest.raises(ValidationError):
        c.EvidenceRef(kind="retained-evidence", evidence_id=rec.evidence_id, path="/tmp/nope")

    u1 = c.EvidenceUnknown(
        unknown_id="u1", question="q1", reason="r1", depends_on_unknown_ids=("u2",)
    )
    u2 = c.EvidenceUnknown(
        unknown_id="u2", question="q2", reason="r2", depends_on_unknown_ids=("u1",)
    )
    with pytest.raises(ValidationError, match="Cycle detected"):
        c.EvidenceBundle(run_id="run-1", records=(rec,), unknowns=(u1, u2))
    assert len(c.EvidenceBundle(run_id="run-1", records=(rec,)).bundle_digest()) == 64

    page = c.DeliveryPage(
        structured_content={"summary": "ok"},
        evidence_id=rec.evidence_id,
        truncated=True,
        byte_length=4096,
        next_cursor=c.DeliveryCursor(args={"evidence_id": rec.evidence_id, "offset": 1}),
        resource_link=f"raildeck://evidence/{rec.evidence_id}",
    )
    assert page.truncated and page.next_cursor is not None
    studio = c.StudioProjection(
        run_id="run-1",
        last_outbox_seq=12,
        run_state=c.TaskState.RUNNING,
        autonomy_level=c.AutonomyLevel.SUPERVISED_WRITES,
        enforcement_tier=c.EnforcementTier.TIER_1_KERNEL,
        desks=(
            c.DeskProjection(
                task_id="task-1",
                role=c.AgentRole.BUILDER,
                stage="build",
                state=c.TaskState.RUNNING,
                last_event_seq=12,
            ),
        ),
    )
    assert studio.connected is True


@pytest.mark.unit
def test_workflow_ipc_and_policy_context_models() -> None:
    ctx = c.PolicyContext(
        run_id="run-1",
        stage="build",
        actor_id="builder-1",
        role=c.AgentRole.BUILDER,
        registered_tools=frozenset({"read_file"}),
    )
    task = c.Task(
        task_id="t1", run_id="run-1", stage="build", role=c.AgentRole.BUILDER, title="Build"
    )
    msg = c.InboxMessage(
        message_id="m1",
        run_id="run-1",
        sender="manager",
        recipient="builder-1",
        direction="manager_to_agent",
        kind="whisper",
        body="Focus on unit tests.",
    )
    evt = c.OutboxEvent(
        seq=1, event_id="e1", run_id="run-1", event_type="task.started", actor="kernel"
    )
    assert ctx.isolation_tier is c.IsolationTier.TIER_0_WORKTREE
    assert task.state is c.TaskState.QUEUED and msg.acked_at is None and evt.seq == 1


@pytest.mark.unit
def test_default_profiles_digest_size_and_canonical_mapping(tmp_path: Path) -> None:
    assert DEFAULT_PROFILES_PATH.stat().st_size < 15_000
    data = load_default_profiles()
    stages = {item["stage"]: item for item in data["stages"]}
    assert set(stages) == {"plan", "build", "validate", "review", "release"}
    for stage_cfg in stages.values():
        c.AgentRole(stage_cfg["role"])
        c.AutonomyLevel(stage_cfg["default_autonomy"])
        c.IsolationTier(stage_cfg["default_isolation"])
        for effect in stage_cfg["allowed_effects"]:
            c.ToolEffect(effect)
        c.GatePolicy.model_validate(stage_cfg["gate_policy"])
    release_gate = c.GatePolicy.model_validate(stages["release"]["gate_policy"])
    assert "G2_REVIEW" in release_gate.distinct_from_gates
    assert release_gate.forbid_builder_self_approval is True

    tampered = tmp_path / "tampered.json"
    tampered.write_text(json.dumps(data) + " ", encoding="utf-8")
    assert len(DEFAULT_PROFILES_SHA256) == 64
    with pytest.raises(ValueError, match="Profile digest mismatch"):
        load_default_profiles(tampered)


@pytest.mark.unit
def test_generate_schemas_check_passes_and_detects_drift(tmp_path: Path) -> None:
    script = SCRIPTS_DIR / "generate_schemas.py"
    check_ok = subprocess.run(
        [sys.executable, str(script), "--check"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert check_ok.returncode == 0, check_ok.stderr

    gen_tmp = subprocess.run(
        [sys.executable, str(script), "--output-dir", str(tmp_path)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert gen_tmp.returncode == 0, gen_tmp.stderr
    (tmp_path / "run.schema.json").write_text('{"drifted": true}\n', encoding="utf-8")
    drift = subprocess.run(
        [sys.executable, str(script), "--check", "--output-dir", str(tmp_path)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert drift.returncode != 0
    assert "Drifted generated file: run.schema.json" in drift.stderr


@pytest.mark.unit
def test_layer1_contracts_have_zero_external_internal_imports() -> None:
    for py_file in sorted(CONTRACTS_DIR.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith("raildeck.") or alias.name.startswith(
                        "raildeck.contracts",
                    ), f"Forbidden import {alias.name} in {py_file.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith("raildeck.") or node.module.startswith(
                    "raildeck.contracts",
                ), f"Forbidden import {node.module} in {py_file.name}"
