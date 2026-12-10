"""Declarative SDLC MCP tool registry across 9 families with strict human-mutation ban."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from raildeck.surfaces.mcp._skills_tool import propose_skill_schema_props
from raildeck.surfaces.mcp._tool_schemas import (
    ROLES,
    SKILL_KINDS,
    ColdToolDef,
    enum_prop,
    evidence_and_verify_tool_defs,
    gov_and_attestation_tool_defs,
    inbox_replay_arena_tool_defs,
    obj_schema,
    shared_cold_props,
    str_prop,
    workflow_tool_defs,
)

TOOL_FAMILIES: tuple[str, ...] = (
    "core", "workflow", "evidence", "verification", "attestation",
    "governance", "inbox", "replay", "arena",
)

HOT_TOOL_NAMES: tuple[str, ...] = (
    "run_status",
    "propose_action",
    "get_evidence",
    "inspect_evidence_view",
    "discover_tools",
)

# Physically absent from model MCP registry and double-blocked by PolicyBroker.decide().
HUMAN_ONLY_FORBIDDEN_TOOLS: frozenset[str] = frozenset({
    "approve_gate", "reject_gate", "override_gate", "force_override",
    "relax_policy", "update_policy", "set_policy", "set_autonomy",
    "elevate_autonomy", "authorize_secret", "authorize_credential",
    "raise_budget", "widen_budget", "bypass_broker", "disable_guard",
    "approve_skill", "reject_skill", "deprecate_skill", "approve_workspace_skill",
})

_SKILL_KINDS = SKILL_KINDS


@dataclass(frozen=True)
class McpToolSpec:
    """Declarative specification for one model-facing SDLC MCP tool."""

    name: str
    family: str
    effect: str
    hot: bool
    description: str
    input_schema: dict[str, Any]
    output_schema: dict[str, Any]
    annotations: dict[str, Any]


def _spec(
    meta: tuple[str, str, str, bool],
    description: str,
    input_schema: dict[str, Any],
    output_keys: tuple[str, ...],
) -> McpToolSpec:
    name, family, effect, hot = meta
    is_read = effect == "read"
    return McpToolSpec(
        name=name,
        family=family,
        effect=effect,
        hot=hot,
        description=description,
        input_schema=input_schema,
        output_schema={
            "type": "object",
            "properties": {k: {} for k in output_keys},
            "additionalProperties": True,
        },
        annotations={
            "readOnlyHint": is_read,
            "destructiveHint": effect in {"write", "exec", "gui"},
            "idempotentHint": is_read,
        },
    )


def _hot_specs() -> tuple[McpToolSpec, ...]:
    """Five tiny hot tools enabled at connection start (~1.2 KB total in tools/list)."""
    return (
        _spec(
            ("run_status", "core", "read", True),
            "Get concise status, stage, revision, and task counts for a run.",
            obj_schema({"run_id": {"type": "string"}}, compact=True),
            ("run_id", "state", "stage", "task_counts"),
        ),
        _spec(
            ("propose_action", "core", "meta", True),
            "Evaluate a proposed tool action through PolicyBroker.decide().",
            obj_schema(
                {
                    "tool_name": {"type": "string"},
                    "effect": {"type": "string"},
                    "target_paths": {"type": "array", "items": {"type": "string"}},
                    "arguments": {"type": "object"},
                },
                ("tool_name", "effect"),
                compact=True,
            ),
            ("outcome", "rule_id", "reason", "blast_radius"),
        ),
        _spec(
            ("get_evidence", "core", "read", True),
            "Fetch content-addressed ev_<sha256> evidence under 32 KiB cap.",
            obj_schema({"evidence_id": {"type": "string"}}, ("evidence_id",), compact=True),
            ("evidence_id", "truncated", "structured_content"),
        ),
        _spec(
            ("inspect_evidence_view", "core", "read", True),
            "Page retained over-budget evidence by UTF-8 byte offset and limit.",
            obj_schema(
                {
                    "evidence_id": {"type": "string"},
                    "offset": {"type": "integer"},
                    "limit": {"type": "integer"},
                },
                ("evidence_id",),
                compact=True,
            ),
            ("evidence_id", "preview", "next_offset", "has_more"),
        ),
        _spec(
            ("discover_tools", "core", "read", True),
            "Search cold tools (query/offset/limit) or load exact names (names).",
            obj_schema(
                {
                    "query": {"type": "string"},
                    "offset": {"type": "integer"},
                    "limit": {"type": "integer"},
                    "names": {"type": "array", "items": {"type": "string"}},
                },
                compact=True,
            ),
            ("mode", "tools", "newly_enabled", "refresh_guidance"),
        ),
    )


def _cold(
    meta: tuple[str, str, str],
    desc: str,
    props: dict[str, Any],
    req: tuple[str, ...] = (),
) -> McpToolSpec:
    name, family, effect = meta
    merged = {**props, **shared_cold_props(name)}
    return _spec((name, family, effect, False), desc, obj_schema(merged, req), ("ok",))


def _cold_from_defs(defs: tuple[ColdToolDef, ...]) -> tuple[McpToolSpec, ...]:
    return tuple(_cold(meta, desc, props, req) for meta, desc, props, req in defs)


def _playbook_specs() -> tuple[McpToolSpec, ...]:
    return (
        _cold(
            ("get_stage_playbook", "workflow", "read"),
            "Load the enhanced Raildeck stage playbook, operating standard reference, and "
            "SHA-256 digest JIT. Independent validator rubrics are returned ONLY when role is "
            "validator/adjudicator/redteam; builder callers never receive validator rubrics.",
            {
                "stage_id": str_prop(
                    "SDLC stage identifier (e.g. 00-environment..14-cost-estimation)."
                ),
                "role": enum_prop(
                    "Caller role governing rubric isolation (default builder).", ROLES
                ),
            },
            ("stage_id",),
        ),
        _cold(
            ("discover_skills", "workflow", "read"),
            "Search core Raildeck engineering skills, workspace skills, and optional installed "
            "raildeck-packs skills, specialists, and compliance maps by keyword, stage, and "
            "practice without dumping full Markdown bodies into context.",
            {
                "query": str_prop(
                    "Optional keyword query across core, workspace & packs.", min_len=0
                ),
                "stage": str_prop("Optional SDLC stage slug filter (e.g. 07-code, 08-testing)."),
                "practice": str_prop(
                    "Optional enterprise practice ID filter (e.g. app-engineering)."
                ),
            },
        ),
        _cold(
            ("get_skill_playbook", "workflow", "read"),
            "Fetch the full scrubbed Markdown playbook body and SHA-256 digest for a core "
            "Raildeck skill or an optional raildeck-packs skill, specialist, or compliance map.",
            {
                "skill_id": str_prop(
                    "Core skill/lens ID or optional raildeck-packs entry identifier."
                ),
                "kind": enum_prop(
                    "Entry kind: skill, specialist, compliance, lens, or workspace-skill.",
                    _SKILL_KINDS,
                ),
            },
            ("skill_id",),
        ),
        _cold(("propose_skill", "workflow", "write"), *propose_skill_schema_props()),
    )


def build_tool_registry() -> tuple[McpToolSpec, ...]:
    """Build and invariant-check the complete declarative model-facing MCP tool registry."""
    specs = (
        _hot_specs()
        + _cold_from_defs(workflow_tool_defs())
        + _playbook_specs()
        + _cold_from_defs(evidence_and_verify_tool_defs())
        + _cold_from_defs(gov_and_attestation_tool_defs())
        + _cold_from_defs(inbox_replay_arena_tool_defs())
    )
    seen: set[str] = set()
    valid_families = frozenset(TOOL_FAMILIES)
    for spec in specs:
        if spec.name in seen:
            raise ValueError(f"Duplicate MCP tool name: {spec.name}")
        if spec.name in HUMAN_ONLY_FORBIDDEN_TOOLS:
            raise ValueError(f"Human-only mutation forbidden in MCP registry: {spec.name}")
        if spec.family not in valid_families:
            raise ValueError(f"Unknown MCP tool family {spec.family!r} for {spec.name}")
        seen.add(spec.name)
    if tuple(s.name for s in specs if s.hot) != HOT_TOOL_NAMES:
        raise ValueError("Hot tool set drifted from HOT_TOOL_NAMES")
    return specs


TOOL_SPECS: tuple[McpToolSpec, ...] = build_tool_registry()
TOOL_REGISTRY: dict[str, McpToolSpec] = {spec.name: spec for spec in TOOL_SPECS}
