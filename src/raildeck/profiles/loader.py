"""Digest-pinned 15-stage SDLC DAG, Business Flex profiles, and governance pack loader."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from decimal import Decimal
from pathlib import Path
from typing import Any

from raildeck.contracts import (
    AgentRole,
    BudgetCeiling,
    GovernancePackSpec,
    MissionSpec,
    Task,
    ToolEffect,
)

_PROFILES_DIR = Path(__file__).resolve().parent
SDLC15_DAG_PATH = _PROFILES_DIR / "sdlc15_dag.json"
BUSINESS_FLEX_PATH = _PROFILES_DIR / "business_flex.json"
GOVERNANCE_PACKS_PATH = _PROFILES_DIR / "governance_packs.json"

SDLC15_DAG_SHA256 = "c8d23ae0b7e30e0d683172007d00641188a61196a64d80f717a263d791afa436"
BUSINESS_FLEX_SHA256 = "ea5088d131cc718767d25207d211806062b62365b52bc717ca0ce5ef2c24d0d8"
GOVERNANCE_PACKS_SHA256 = "5b8f7605617047f582341f37f6c3584a1d5b0c7e098a4451d01bc770e27b6f2e"


def _load_verified_json(path: Path, expected_sha256: str) -> dict[str, Any]:
    raw = path.read_bytes()
    actual = hashlib.sha256(raw).hexdigest()
    if actual != expected_sha256:
        raise ValueError(
            f"Catalog digest mismatch for {path.name}: expected {expected_sha256}, got {actual}"
        )
    data: dict[str, Any] = json.loads(raw.decode("utf-8"))
    return data


def _validate_dag_integrity(raw: dict[str, Any]) -> None:
    stage_ids = [s["stage_id"] for s in raw["stages"]]
    if len(stage_ids) != 15 or len(set(stage_ids)) != 15:
        raise ValueError(f"Expected 15 unique canonical stages, got {len(stage_ids)}")
    valid_stages = set(stage_ids)
    for mission_raw in raw["missions"]:
        mission = MissionSpec.model_validate(mission_raw)
        unknown = [s for s in mission.stages if s not in valid_stages]
        if unknown:
            raise ValueError(f"Mission {mission.mission_id} references unknown stages: {unknown}")


def load_sdlc15_dag(*, express: bool = False, path: Path | None = None) -> dict[str, Any]:
    """Load the digest-pinned 19-task/15-stage SDLC DAG (or 7-task express path)."""
    target = SDLC15_DAG_PATH if path is None else path
    raw = _load_verified_json(target, SDLC15_DAG_SHA256)
    _validate_dag_integrity(raw)
    if express:
        express_tasks = list(raw["express_tasks"])
        included = {t["stage_id"] for t in express_tasks}
        skipped = [s["stage_id"] for s in raw["stages"] if s["stage_id"] not in included]
        return {
            "schema_version": raw["schema_version"],
            "graph_id": "sdlc-express",
            "revision": raw["revision"],
            "express": True,
            "stages": list(raw["stages"]),
            "personas": dict(raw["personas"]),
            "missions": list(raw["missions"]),
            "tasks": express_tasks,
            "skipped_stages": skipped,
        }
    return {
        "schema_version": raw["schema_version"],
        "graph_id": raw["graph_id"],
        "revision": raw["revision"],
        "express": False,
        "stages": list(raw["stages"]),
        "personas": dict(raw["personas"]),
        "missions": list(raw["missions"]),
        "tasks": list(raw["tasks"]),
    }


def load_business_flex_profiles(path: Path | None = None) -> dict[str, Any]:
    """Load the digest-pinned Business Flex delivery profiles."""
    target = BUSINESS_FLEX_PATH if path is None else path
    return _load_verified_json(target, BUSINESS_FLEX_SHA256)


def load_governance_packs(path: Path | None = None) -> dict[str, Any]:
    """Load and validate all 8 digest-pinned governance and compliance packs."""
    target = GOVERNANCE_PACKS_PATH if path is None else path
    data = _load_verified_json(target, GOVERNANCE_PACKS_SHA256)
    for pack_id, pack_raw in data["packs"].items():
        spec = GovernancePackSpec.model_validate(pack_raw)
        if spec.pack_id != pack_id:
            raise ValueError(f"Pack key {pack_id!r} disagrees with pack_id {spec.pack_id!r}")
    return data


def _topological_order(raw_tasks: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {}
    for item in raw_tasks:
        tid = str(item["task_id"])
        if tid in by_id:
            raise ValueError(f"Duplicate task_id in DAG: {tid}")
        by_id[tid] = item

    indegree: dict[str, int] = {tid: 0 for tid in by_id}
    dependents: dict[str, list[str]] = {tid: [] for tid in by_id}
    for tid, item in by_id.items():
        for dep in item.get("depends_on", ()):
            if dep not in by_id:
                raise ValueError(f"Task {tid!r} depends on unknown task {dep!r}")
            indegree[tid] += 1
            dependents[dep].append(tid)

    ready = [tid for tid in by_id if indegree[tid] == 0]
    ordered: list[dict[str, Any]] = []
    while ready:
        current = ready.pop(0)
        ordered.append(by_id[current])
        for nxt in dependents[current]:
            indegree[nxt] -= 1
            if indegree[nxt] == 0:
                ready.append(nxt)
    if len(ordered) != len(by_id):
        raise ValueError("Cycle detected in SDLC DAG task dependencies")
    return ordered


def _narrow_ceiling_by_pack(ceiling: BudgetCeiling, pack: GovernancePackSpec) -> BudgetCeiling:
    rules = pack.policy_rules
    effects = ceiling.allowed_effects
    forbidden = rules.get("forbid_effects", ())
    if forbidden:
        blocked = frozenset(ToolEffect(e) for e in forbidden)
        effects = effects - blocked
    cost = ceiling.max_cost_usd
    if "cost_cap_factor" in rules and cost is not None:
        factor = min(Decimal("1"), Decimal(str(rules["cost_cap_factor"])))
        cost = (cost * factor).quantize(Decimal("0.0001"))
    tokens = int(rules["max_tokens_cap"]) if "max_tokens_cap" in rules else ceiling.max_tokens
    exec_ms = (
        int(rules["max_exec_ms_cap"]) if "max_exec_ms_cap" in rules else ceiling.max_agent_exec_ms
    )
    narrowing = BudgetCeiling(
        max_cost_usd=cost,
        max_tokens=tokens,
        max_agent_exec_ms=exec_ms,
        allowed_effects=effects,
        allowed_paths=ceiling.allowed_paths,
        allowed_hosts=ceiling.allowed_hosts,
    )
    return ceiling.meet(narrowing)


def _task_budget_ceiling(
    task_spec: dict[str, Any],
    profile_cfg: dict[str, Any],
    pack_specs: Sequence[GovernancePackSpec],
) -> BudgetCeiling:
    budget_cfg = profile_cfg["budget"]
    stage_budgets: dict[str, Any] = budget_cfg.get("stage_budgets", {})
    stage_id = str(task_spec["stage_id"])
    if stage_id in stage_budgets:
        base_cost = Decimal(str(stage_budgets[stage_id]))
    else:
        run_usd = Decimal(str(budget_cfg["run_budget_usd"]))
        base_cost = (run_usd / Decimal("15")).quantize(Decimal("0.01"))
    ceiling = BudgetCeiling(
        max_cost_usd=base_cost,
        max_tokens=int(budget_cfg["default_task_tokens"]),
        max_agent_exec_ms=int(budget_cfg["default_task_exec_ms"]),
        allowed_effects=frozenset(ToolEffect(e) for e in task_spec["allowed_effects"]),
    )
    for pack in pack_specs:
        ceiling = _narrow_ceiling_by_pack(ceiling, pack)
    return ceiling


def expand_dag_to_tasks(
    run_id: str,
    *,
    express: bool = False,
    profile: str = "business-flex",
    packs: Sequence[str] = (),
) -> list[Task]:
    """Expand the canonical 15-stage (or express) DAG into topologically ordered `Task`s."""
    if not run_id:
        raise ValueError("run_id must be a non-empty string")
    dag = load_sdlc15_dag(express=express)
    profiles_data = load_business_flex_profiles()["profiles"]
    if profile not in profiles_data:
        raise ValueError(f"Unknown Business Flex profile: {profile!r}")
    profile_cfg = profiles_data[profile]

    packs_data = load_governance_packs()["packs"]
    effective_pack_ids = list(dict.fromkeys([*profile_cfg["default_packs"], *packs]))
    pack_specs: list[GovernancePackSpec] = []
    for pack_id in effective_pack_ids:
        if pack_id not in packs_data:
            raise ValueError(f"Unknown governance pack: {pack_id!r}")
        pack_specs.append(GovernancePackSpec.model_validate(packs_data[pack_id]))

    ordered = _topological_order(dag["tasks"])
    return [
        Task(
            task_id=str(spec["task_id"]),
            run_id=run_id,
            stage=str(spec["stage_id"]),
            role=AgentRole(spec["role"]),
            title=str(spec["title"]),
            depends_on=tuple(str(d) for d in spec["depends_on"]),
            budget_ceiling=_task_budget_ceiling(spec, profile_cfg, pack_specs),
        )
        for spec in ordered
    ]


__all__ = [
    "BUSINESS_FLEX_PATH",
    "BUSINESS_FLEX_SHA256",
    "GOVERNANCE_PACKS_PATH",
    "GOVERNANCE_PACKS_SHA256",
    "SDLC15_DAG_PATH",
    "SDLC15_DAG_SHA256",
    "expand_dag_to_tasks",
    "load_business_flex_profiles",
    "load_governance_packs",
    "load_sdlc15_dag",
]
