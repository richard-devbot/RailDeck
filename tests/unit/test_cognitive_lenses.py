"""Unit tests for pure-stdlib frontmatter parser and all 7 Cognitive Lenses."""

from __future__ import annotations

import hashlib
import re

import pytest

from raildeck.playbooks import (
    CANONICAL_STACK_TAGS,
    CANONICAL_STAGE_IDS,
    COGNITIVE_LENS_IDS,
    LENS_STAGE_MAP,
    PlaybookDoc,
    PlaybookNotFoundError,
    RubricAccessError,
    estimate_markdown_tokens,
    extract_tier1_summary,
    is_validator_only_visibility,
    lenses_for_stage,
    list_playbooks,
    load_lens,
    parse_frontmatter,
    resolve_playbook_uri,
)
from raildeck.surfaces.mcp.registry import TOOL_REGISTRY

pytestmark = pytest.mark.unit

_FORBIDDEN_LEAKS = (
    ".rstack",
    "AskUserQuestion",
    "$B ",
    "$D ",
    "Codex",
    "Claude",
    "Greptile",
    "read_evidence",
    "<workspace>",
    "<playbook-dir>",
    "an DecisionQueue",
)
_SLOP_WORDS = ("delve", "tapestry", "multifaceted", "nuanced", "pivotal", "showcase")
_VALID_ROLES = frozenset({"orchestrator", "builder", "validator", "adjudicator", "redteam"})


def test_frontmatter_parser_inline_block_and_missing() -> None:
    raw = (
        "---\n"
        "id: sample-lens\n"
        "kind: lens\n"
        'version: "2.1.0"\n'
        "stage_ids:\n"
        "  - 07-code\n"
        "  - 08-testing\n"
        "roles: [builder, validator]\n"
        "visibility: validator-only\n"
        'stack_tags: ["*"]\n'
        "token_budget: 1000\n"
        "---\n\n"
        "# Sample Lens\n\n"
        "## Mission & Rules\n"
        "<!-- comment ignored -->\n"
        "- Rule one.\n"
        "- Rule two.\n\n"
        "## Details\n"
        "Body details.\n"
    )
    meta, body = parse_frontmatter(raw)
    assert meta.id == "sample-lens"
    assert meta.kind == "lens"
    assert meta.version == "2.1.0"
    assert meta.stage_ids == ("07-code", "08-testing")
    assert meta.roles == ("builder", "validator")
    assert is_validator_only_visibility(meta.visibility) is True
    assert is_validator_only_visibility("validator_only") is True
    assert is_validator_only_visibility("public") is False
    assert meta.token_budget == 1000
    assert body.startswith("# Sample Lens")

    t1 = extract_tier1_summary(body)
    assert "## Mission & Rules" in t1
    assert "Rule one." in t1
    assert "Body details." not in t1
    assert "comment ignored" not in t1
    assert estimate_markdown_tokens(t1) <= 250

    plain_meta, plain_body = parse_frontmatter("# Plain doc\n\nNo frontmatter here.")
    assert plain_meta.id == ""
    assert plain_body.startswith("# Plain doc")


def test_all_7_cognitive_lenses_anatomy_budgets_and_hygiene() -> None:
    assert len(COGNITIVE_LENS_IDS) == 7
    real_tools = set(TOOL_REGISTRY)
    stage_set = set(CANONICAL_STAGE_IDS)

    for lens_id in COGNITIVE_LENS_IDS:
        doc = load_lens(lens_id)
        assert isinstance(doc, PlaybookDoc)
        assert doc.uri == f"raildeck://playbook/lens/{lens_id}"
        assert doc.kind == "lens"
        assert doc.id == lens_id
        assert doc.sha256 == hashlib.sha256(doc.content.encode("utf-8")).hexdigest()
        assert doc.meta.id == lens_id
        assert doc.meta.kind == "lens"
        assert doc.meta.version == "2.1.0"
        assert set(doc.meta.stage_ids) == set(LENS_STAGE_MAP[lens_id])
        assert set(doc.meta.stage_ids) <= stage_set
        assert set(doc.meta.roles) <= _VALID_ROLES
        assert doc.meta.output_schema.endswith(".json")
        for tag in doc.meta.stack_tags:
            assert tag == "*" or tag in CANONICAL_STACK_TAGS

        total_tokens = estimate_markdown_tokens(doc.content)
        tier1_tokens = estimate_markdown_tokens(doc.tier1_summary)
        assert 700 <= total_tokens <= 1_200, f"{lens_id}: {total_tokens} tok out of 700..1200"
        assert total_tokens <= doc.meta.token_budget, f"{lens_id} exceeded declared token_budget"
        assert 20 <= tier1_tokens <= 250, f"{lens_id}: Tier-1 {tier1_tokens} tok out of bounds"
        assert "## Stop & Escalation Conditions" in doc.content

        cited_tools = {t for t in real_tools if re.search(rf"`{re.escape(t)}(?:\(|`)", doc.content)}
        assert len(cited_tools) >= 2, f"{lens_id} cited too few real MCP tools: {cited_tools}"

        for forbidden in _FORBIDDEN_LEAKS:
            assert forbidden not in doc.content, f"{lens_id} leaked {forbidden!r}"
        lower = doc.content.lower()
        for slop in _SLOP_WORDS:
            assert not re.search(rf"\b{slop}\b", lower), f"{lens_id} contains slop word {slop!r}"


def test_lens_stage_lookup_uri_resolution_and_483_preservation() -> None:
    assert [d.id for d in lenses_for_stage("01-transcript")] == ["office-hours"]
    assert {d.id for d in lenses_for_stage("02-requirements")} == {
        "office-hours",
        "ceo-scope-review",
    }
    assert {d.id for d in lenses_for_stage("06-architecture", role="validator")} == {
        "design-ux-review",
        "cso-security-audit",
    }
    assert [d.id for d in lenses_for_stage("07-code.initial", role="builder")] == [
        "tdd-verification-loop"
    ]
    assert [d.id for d in lenses_for_stage("09-deployment")] == ["canary-release-check"]
    assert [d.id for d in lenses_for_stage("11-feedback-loop")] == ["retro-instinct-harvest"]

    for lens_id in COGNITIVE_LENS_IDS:
        resolved = resolve_playbook_uri(f"raildeck://playbook/lens/{lens_id}")
        assert resolved == load_lens(lens_id)

    with pytest.raises(PlaybookNotFoundError):
        load_lens("nonexistent-lens")

    # #483 rubric isolation remains intact when listing or resolving playbooks.
    public_items = list_playbooks(include_lenses=True, include_rubrics=False)
    assert sum(1 for item in public_items if item["kind"] == "lens") == 7
    assert all(item["kind"] != "rubric" for item in public_items)
    with pytest.raises(RubricAccessError):
        resolve_playbook_uri("raildeck://playbook/rubric/07-code", caller_role="builder")
