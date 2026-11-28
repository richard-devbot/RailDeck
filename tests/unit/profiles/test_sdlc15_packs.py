"""Unit tests for canonical 15-stage SDLC DAG, Business Flex profiles, packs, and contracts."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from raildeck import contracts as c
from raildeck.profiles import (
    BUSINESS_FLEX_PATH,
    GOVERNANCE_PACKS_PATH,
    SDLC15_DAG_PATH,
    expand_dag_to_tasks,
    load_business_flex_profiles,
    load_default_profiles,
    load_governance_packs,
    load_sdlc15_dag,
)

EXPECTED_STAGE_IDS = (
    "00-environment",
    "01-transcript",
    "02-requirements",
    "03-documentation",
    "04-planning",
    "05-jira",
    "06-architecture",
    "07-code",
    "08-testing",
    "09-deployment",
    "10-summary",
    "11-feedback-loop",
    "12-security-threat-model",
    "13-compliance-checker",
    "14-cost-estimation",
)

EXPECTED_PACK_IDS = {
    "attestations",
    "compliance-iso-42001",
    "compliance-nist-ai-rmf",
    "cross-harness-review",
    "dor-basic",
    "dor-enterprise",
    "drift-detection",
    "untrusted-pr-gate",
}


@pytest.mark.unit
def test_catalog_json_total_size_under_60kb() -> None:
    total_bytes = sum(
        p.stat().st_size for p in (SDLC15_DAG_PATH, BUSINESS_FLEX_PATH, GOVERNANCE_PACKS_PATH)
    )
    assert total_bytes <= 60_000


@pytest.mark.unit
def test_sdlc15_dag_full_and_express_structure() -> None:
    dag = load_sdlc15_dag()
    assert dag["graph_id"] == "sdlc-15"
    assert dag["express"] is False
    assert tuple(s["stage_id"] for s in dag["stages"]) == EXPECTED_STAGE_IDS
    assert len(dag["personas"]) == 15
    assert set(dag["personas"]) == set(EXPECTED_STAGE_IDS)
    assert len(dag["missions"]) == 8
    missions = [c.MissionSpec.model_validate(m) for m in dag["missions"]]
    assert [m.mission_id[:3] for m in missions] == [f"{i:03d}" for i in range(1, 9)]

    tasks = dag["tasks"]
    assert len(tasks) == 19
    task_ids = {t["task_id"] for t in tasks}
    for required in (
        "00-environment",
        "04-planning.approve",
        "12-security-threat-model.initial",
        "13-compliance-checker.initial",
        "14-cost-estimation.initial",
        "12-security-threat-model.final",
        "13-compliance-checker.final",
        "14-cost-estimation.final",
        "09-deployment",
        "11-feedback-loop",
    ):
        assert required in task_ids

    express_dag = load_sdlc15_dag(express=True)
    assert express_dag["graph_id"] == "sdlc-express"
    assert express_dag["express"] is True
    assert len(express_dag["tasks"]) == 7
    assert len(express_dag["skipped_stages"]) == 8


@pytest.mark.unit
def test_business_flex_profiles_and_governance_packs_valid() -> None:
    profiles = load_business_flex_profiles()["profiles"]
    assert set(profiles) == {"lean-mvp", "business-flex", "enterprise-webapp"}
    for cfg in profiles.values():
        c.AutonomyLevel(cfg["default_autonomy"])
        c.IsolationTier(cfg["default_isolation"])
        assert set(cfg["default_packs"]).issubset(EXPECTED_PACK_IDS)

    packs = load_governance_packs()["packs"]
    assert set(packs) == EXPECTED_PACK_IDS
    for pack_id, raw in packs.items():
        spec = c.GovernancePackSpec.model_validate(raw)
        assert spec.pack_id == pack_id
        assert spec.required_gates
        assert spec.extra_checks

    # Existing legacy default profile loader remains intact.
    assert len(load_default_profiles()["stages"]) == 5


@pytest.mark.unit
def test_catalog_loaders_reject_tampered_digests(tmp_path: Path) -> None:
    for src, loader in (
        (SDLC15_DAG_PATH, lambda p: load_sdlc15_dag(path=p)),
        (BUSINESS_FLEX_PATH, lambda p: load_business_flex_profiles(path=p)),
        (GOVERNANCE_PACKS_PATH, lambda p: load_governance_packs(path=p)),
    ):
        tampered = tmp_path / src.name
        tampered.write_text(src.read_text(encoding="utf-8") + " ", encoding="utf-8")
        with pytest.raises(ValueError, match="Catalog digest mismatch"):
            loader(tampered)


@pytest.mark.unit
def test_expand_dag_to_tasks_topological_and_pack_hardened() -> None:
    full_tasks = expand_dag_to_tasks("run-1", profile="business-flex")
    assert len(full_tasks) == 19
    seen: set[str] = set()
    for task in full_tasks:
        assert task.run_id == "run-1"
        assert set(task.depends_on).issubset(seen)
        seen.add(task.task_id)

    express_tasks = expand_dag_to_tasks("run-exp", express=True, profile="lean-mvp")
    assert len(express_tasks) == 7
    assert express_tasks[0].task_id == "00-environment"
    assert express_tasks[-1].task_id == "10-summary"

    hardened = expand_dag_to_tasks(
        "run-1",
        profile="business-flex",
        packs=("dor-enterprise", "untrusted-pr-gate"),
    )
    base_by_id = {t.task_id: t for t in full_tasks}
    for task in hardened:
        base_ceiling = base_by_id[task.task_id].budget_ceiling
        assert task.budget_ceiling.fits_within(base_ceiling)
    assert hardened[0].budget_ceiling.max_cost_usd is not None
    assert base_by_id[hardened[0].task_id].budget_ceiling.max_cost_usd is not None
    assert (
        hardened[0].budget_ceiling.max_cost_usd
        < base_by_id[hardened[0].task_id].budget_ceiling.max_cost_usd
    )
    assert hardened[0].budget_ceiling.max_tokens == 100_000
    assert c.ToolEffect.NETWORK not in hardened[0].budget_ceiling.allowed_effects

    with pytest.raises(ValueError, match="Unknown Business Flex profile"):
        expand_dag_to_tasks("run-1", profile="nonexistent")
    with pytest.raises(ValueError, match="Unknown governance pack"):
        expand_dag_to_tasks("run-1", packs=("bogus-pack",))
    with pytest.raises(ValueError, match="run_id"):
        expand_dag_to_tasks("")


@pytest.mark.unit
def test_stage_contracts_frozen_strict_and_roundtrip() -> None:
    now = datetime(2026, 11, 28, 16, 0, tzinfo=UTC)
    env = c.EnvironmentReport(
        workspace_root="/repo",
        git_clean=True,
        python_version="3.12.7",
        detected_languages=("python",),
        test_commands=("pytest -q",),
        capabilities={"docker": False, "git": True},
        checked_at=now,
    )
    q = c.DecisionQuestion(
        question_id="q-1",
        run_id="run-1",
        stage="04-planning",
        asked_by="agent.04-planning",
        question="Approve PostgreSQL over SQLite?",
        created_at=now,
    )
    art = c.StageArtifact(
        artifact_id="art-1",
        run_id="run-1",
        task_id="04-planning",
        stage="04-planning",
        kind="plan",
        content_digest="a" * 64,
        evidence_id="ev_" + "b" * 64,
        produced_by="agent.04-planning",
        created_at=now,
    )
    receipt = c.ReleaseReceipt(
        release_id="rel-1",
        run_id="run-1",
        target="simulated",
        ref_name="v0.1.0",
        commit_sha="c" * 40,
        approval_id="apr-1",
        attestation_digest="d" * 64,
        executed_at=now,
    )
    assert env.recommended_profile == "business-flex"
    assert q.blocking is True and q.answer is None
    assert art.stage == "04-planning"
    assert receipt.target == "simulated"
    assert json.loads(receipt.model_dump_json())["ref_name"] == "v0.1.0"

    with pytest.raises(ValidationError):
        c.GovernancePackSpec(
            pack_id="p1",
            title="Bad",
            standard="S",
            policy_rules={"score": float("nan")},
        )
    with pytest.raises(ValidationError):
        c.ReleaseReceipt(
            release_id="rel-2",
            run_id="run-1",
            target="invalid-target",  # type: ignore[arg-type]
            ref_name="v0.1.0",
            commit_sha="c" * 40,
            approval_id="apr-1",
            attestation_digest="d" * 64,
            executed_at=now,
        )
