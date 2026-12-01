"""Unit tests for stack_probe, Law-10 budgets, DomainSkillRouter, and ContextCompiler routing."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts.limits import DEFAULT_LIMIT_REGISTRY, ResourceConstraintError
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.evidence import EvidenceStore
from raildeck.runtime.context.budgeter import ContextBudgetConfig, ContextItem, compact_items
from raildeck.runtime.context.compiler import ContextCompiler, ContextCompileRequest
from raildeck.runtime.context.skill_router import DomainSkillRouter, RoutingRequest
from raildeck.runtime.stages.env_adopt import probe_environment
from raildeck.runtime.stages.stack_probe import (
    detect_domain_vertical,
    detect_stack_tags,
    probe_stack,
)

pytestmark = pytest.mark.unit


class _FakePacksCatalog:
    """In-memory raildeck-packs stub for deterministic router testing."""

    def list_skills(self, stage: str | None = None) -> list[dict[str, Any]]:
        items = [
            {
                "id": "fastapi-patterns",
                "name": "FastAPI Patterns",
                "stage_ids": ["07-code", "06-architecture"],
                "stack_tags": ["python", "fastapi", "rest"],
                "routing_tier": "daily",
                "sha256": "a" * 64,
            },
            {
                "id": "secret-rubric-leak",
                "name": "Should Never Route",
                "stage_ids": ["07-code"],
                "stack_tags": ["python", "fastapi"],
                "routing_tier": "daily",
                "sha256": "b" * 64,
            },
        ]
        return [i for i in items if stage is None or stage in i["stage_ids"]]

    def list_specialists(self, stage: str | None = None) -> list[dict[str, Any]]:
        items = [
            {
                "id": "python-pro",
                "name": "Python Pro",
                "stage_ids": ["07-code"],
                "stack_tags": ["python"],
                "role_class": "builder",
                "routing_tier": "daily",
                "sha256": "c" * 64,
            },
            {
                "id": "api-security-audit",
                "name": "API Security Auditor",
                "stage_ids": ["07-code", "12-security-threat-model"],
                "stack_tags": ["security", "rest"],
                "role_class": "reviewer",
                "routing_tier": "daily",
                "sha256": "d" * 64,
            },
        ]
        return [i for i in items if stage is None or stage in i["stage_ids"]]

    def get_skill_body(self, skill_id: str) -> str:
        return f"---\nid: {skill_id}\n---\n# {skill_id}\n\n## Mission\n- Build FastAPI routes.\n"

    def get_specialist_body(self, specialist_id: str) -> str:
        return (
            f"---\nid: {specialist_id}\n---\n# {specialist_id}\n\n## Mission\n"
            "- Specialist guidance.\n"
        )


def test_stack_probe_detects_manifests_adopt_profile_and_is_fast(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["fastapi>=0.110", "psycopg[binary]", "pyjwt"]\n',
        encoding="utf-8",
    )
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"react": "^18.0.0", "next": "^14.0.0", "tailwindcss": "^3"}}),
        encoding="utf-8",
    )
    (tmp_path / "Dockerfile").write_text("FROM python:3.12\n", encoding="utf-8")
    (tmp_path / "terraform").mkdir()
    (tmp_path / "SECURITY.md").write_text("# Security\n", encoding="utf-8")
    rdk_dir = tmp_path / ".raildeck"
    rdk_dir.mkdir()
    (rdk_dir / "adopt_profile.json").write_text(
        json.dumps({"stack_tags": ["kubernetes"], "domain_vertical": "fintech"}),
        encoding="utf-8",
    )

    t0 = time.perf_counter()
    res = probe_stack(tmp_path)
    first_ms = (time.perf_counter() - t0) * 1000.0
    assert first_ms < 200.0
    assert {"python", "fastapi", "postgres", "rest", "react", "nextjs", "tailwind",
            "docker", "terraform", "kubernetes", "security", "compliance"} <= set(res.stack_tags)
    assert res.domain_vertical == "fintech"
    assert detect_domain_vertical(tmp_path) == "fintech"

    # Cached steady-state probe is sub-millisecond.
    t1 = time.perf_counter()
    assert detect_stack_tags(tmp_path) == res.stack_tags
    assert (time.perf_counter() - t1) * 1000.0 < 20.0

    # EnvironmentReport carries detected_stack_tags seamlessly.
    env_report = probe_environment(tmp_path)
    assert env_report.detected_stack_tags == res.stack_tags


def test_law10_routing_budgets_registered_and_validated() -> None:
    assert DEFAULT_LIMIT_REGISTRY.resolve_env("RDK_MAX_ROUTED_LENSES", env={}) == 1
    assert DEFAULT_LIMIT_REGISTRY.resolve_env("RDK_MAX_ROUTED_SKILLS", env={}) == 2
    assert DEFAULT_LIMIT_REGISTRY.resolve_env("RDK_ROUTED_EXPERTISE_BUDGET_TOKENS", env={}) == 3500
    assert (
        DEFAULT_LIMIT_REGISTRY.resolve_env(
            "RDK_MAX_ROUTED_LENSES", env={"RDK_MAX_ROUTED_LENSES": "2"}
        )
        == 2
    )

    with pytest.raises(ResourceConstraintError):
        DEFAULT_LIMIT_REGISTRY.resolve_env(
            "RDK_MAX_ROUTED_LENSES", env={"RDK_MAX_ROUTED_LENSES": "9"}
        )
    with pytest.raises(ResourceConstraintError):
        DEFAULT_LIMIT_REGISTRY.resolve_env(
            "RDK_ROUTED_EXPERTISE_BUDGET_TOKENS",
            env={"RDK_ROUTED_EXPERTISE_BUDGET_TOKENS": "100"},
        )


def test_domain_skill_router_scoring_core_fallback_and_role_safety() -> None:
    # 1. Core-only install (no raildeck-packs): degrades cleanly with zero errors.
    core_router = DomainSkillRouter(packs_loader=lambda: None)
    r_code = core_router.route_for_stage("07-code", "builder", stack_tags=("python", "fastapi"))
    assert r_code.packs_installed is False
    assert r_code.lens_uris == ("raildeck://playbook/lens/tdd-verification-loop",)
    assert len(r_code.skills) <= 2
    assert all(d.source == "core" for d in r_code.skills)
    assert not any("rubric" in u for u in (*r_code.lens_uris, *r_code.skill_uris))

    # 2. Frontend stack on 06-architecture routes design-ux-review over cso-security-audit.
    r_ui = core_router.route_for_stage("06-architecture", "builder", stack_tags=("react", "nextjs"))
    assert r_ui.lens_uris == ("raildeck://playbook/lens/design-ux-review",)

    # 3. Security stack on 12-security-threat-model routes cso-security-audit + security-owasp.
    r_sec = core_router.route_for_stage(
        "12-security-threat-model", "validator", stack_tags=("security", "docker")
    )
    assert r_sec.lens_uris == ("raildeck://playbook/lens/cso-security-audit",)
    assert "raildeck://skill/security-owasp" in r_sec.skill_uris

    # 4. With raildeck-packs: stack-matched win, rubrics excluded, validator drops builder-only.
    pack_router = DomainSkillRouter(packs_loader=lambda: _FakePacksCatalog())
    r_py = pack_router.route(
        RoutingRequest("07-code", "builder", ("python", "fastapi", "rest"), "build fastapi route")
    )
    assert r_py.packs_installed is True
    assert r_py.skill_uris[0] == "raildeck://skill/fastapi-patterns"
    assert not any("rubric" in u for u in r_py.skill_uris)

    r_val = pack_router.route(
        RoutingRequest("07-code", "validator", ("python", "security", "rest"), "audit auth")
    )
    assert "raildeck://playbook/specialist/python-pro" not in r_val.skill_uris
    assert "raildeck://playbook/specialist/api-security-audit" in r_val.skill_uris

    # 5. Deterministic across repeated invocations.
    r_py_2 = pack_router.route(
        RoutingRequest("07-code", "builder", ("rest", "python", "fastapi"), "build fastapi route")
    )
    assert r_py.lens_uris == r_py_2.lens_uris
    assert r_py.skill_uris == r_py_2.skill_uris


def test_context_compiler_progressive_tier2_tier1_uri_fallback_and_eviction(tmp_path: Path) -> None:
    compiler = ContextCompiler()

    # Generous expertise budget (3500 tok): injects full Tier-2 cognitive lens body.
    full_pack = compiler.compile_request(
        ContextCompileRequest(
            run_id="run-1",
            task_id="07-code",
            stage_id="07-code",
            role="builder",
            stack_tags=("python", "fastapi"),
        ),
        routed_budget_tokens=3500,
    )
    assert "raildeck://playbook/lens/tdd-verification-loop" in full_pack.recommended_lens_uris
    lens_blocks = [b for b in full_pack.context_blocks if b.kind == "cognitive_lens"]
    assert len(lens_blocks) == 1
    assert lens_blocks[0].pinned is False
    assert "## Four-Phase Verification Protocol" in lens_blocks[0].text

    # Tight expertise budget (500 tok): degrades lens to Tier-1 compact card + resources/read URI!
    tight_pack = compiler.compile_request(
        ContextCompileRequest(
            run_id="run-1",
            task_id="07-code",
            stage_id="07-code",
            role="builder",
            stack_tags=("python", "fastapi"),
        ),
        routed_budget_tokens=500,
    )
    assert "raildeck://playbook/lens/tdd-verification-loop" in tight_pack.recommended_lens_uris
    tight_lens = [b for b in tight_pack.context_blocks if b.kind == "cognitive_lens"]
    assert len(tight_lens) == 1
    pull_hint = "Pull full protocol via resources/read: raildeck://playbook/lens/tdd-verification-loop"
    assert pull_hint in tight_lens[0].text
    assert "## Four-Phase Verification Protocol" not in tight_lens[0].text

    # Secondary eviction: tool_output evicted before cognitive_lens; URI + MCP hint preserved.
    db = KernelDatabase(tmp_path / "evict.db")
    try:
        store = EvidenceStore(tmp_path / "ev", db=db)
        cfg = ContextBudgetConfig(max_window_tokens=400, warn_ratio=0.70, compact_ratio=0.85)
        items = [
            ContextItem("std", "operating_standard", "PINNED_" + ("P" * 200), pinned=True),
            ContextItem(
                "lens:tdd-verification-loop",
                "cognitive_lens",
                "## TDD [raildeck://playbook/lens/tdd-verification-loop]\n" + ("L" * 900),
                pinned=False,
            ),
            ContextItem("tool_1", "tool_output", "RAW_TOOL_" + ("T" * 900), pinned=False),
        ]
        res = compact_items(items, cfg, evidence_store=store, run_id="run-1")
        assert res.pressure == "compacted"
        assert res.items[0].pinned is True and res.items[0].text.startswith("PINNED_")
        # tool_output evicted first; evicted lens preserves URI and real MCP tool hint.
        assert res.compacted_keys[0] == "tool_1"
        assert "read_evidence" not in res.items[2].text
        assert "use get_evidence/inspect_evidence_view]" in res.items[2].text
        if "lens:tdd-verification-loop" in res.compacted_keys:
            assert "uri=raildeck://playbook/lens/tdd-verification-loop" in res.items[1].text
    finally:
        db.close()
