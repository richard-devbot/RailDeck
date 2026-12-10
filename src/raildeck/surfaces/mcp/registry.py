"""Declarative SDLC MCP tool registry across 9 families with strict human-mutation ban."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from raildeck.surfaces.mcp._skills_tool import propose_skill_schema_props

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

_ROLES = ("orchestrator", "builder", "validator", "adjudicator", "redteam")
_STATES = (
    "queued", "leased", "running", "validating",
    "input_required", "succeeded", "failed", "cancelled",
)
_EFFECTS = ("read", "write", "exec", "network", "gui", "meta")
_AUTONOMY = ("auto_pilot", "supervised_writes", "read_only_recon")
_VERDICTS = ("pass", "warn", "unavailable", "fail")
_AUTHORITIES = (
    "shipped-artifact", "controlled-replay", "historical-reference",
    "external-service", "analyst-inference",
)
_TIERS = (
    "tier_0_worktree", "tier_1_local_microvm", "tier_2_container",
    "tier_3_wasi", "tier_4_virtual_desktop",
)
_DIRECTIONS = ("manager_to_agent", "agent_to_manager", "agent_to_agent")
_INBOX_KINDS = ("whisper", "pause", "resume", "question", "status", "escalation")
_SKILL_KINDS = ("skill", "specialist", "compliance", "lens", "workspace-skill")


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


def _s(desc: str, *, pattern: str | None = None, min_len: int = 1) -> dict[str, Any]:
    out: dict[str, Any] = {"type": "string", "description": desc, "minLength": min_len}
    if pattern is not None:
        out["pattern"] = pattern
    return out


def _e(desc: str, values: tuple[str, ...]) -> dict[str, Any]:
    return {"type": "string", "enum": list(values), "description": desc}


def _i(desc: str, *, minimum: int = 0, maximum: int | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"type": "integer", "minimum": minimum, "description": desc}
    if maximum is not None:
        out["maximum"] = maximum
    return out


def _b(desc: str, *, default: bool = False) -> dict[str, Any]:
    return {"type": "boolean", "default": default, "description": desc}


def _arr(desc: str, *, min_items: int = 0, max_items: int = 50) -> dict[str, Any]:
    return {
        "type": "array",
        "items": {"type": "string", "minLength": 1},
        "minItems": min_items,
        "maxItems": max_items,
        "description": desc,
    }


def _obj(
    props: dict[str, Any],
    req: tuple[str, ...] = (),
    *,
    compact: bool = False,
) -> dict[str, Any]:
    out: dict[str, Any] = {"type": "object", "properties": props}
    if not compact:
        out["additionalProperties"] = False
    if req:
        out["required"] = list(req)
    return out


def _shared_cold_props(entity: str) -> dict[str, Any]:
    """Rich standard filtering, policy-scope, evidence-ref, and budget schema fields."""
    ev_kinds = ("retained-evidence", "evidence-file")
    return {
        "cursor": _s(f"Opaque pagination cursor from a previous {entity} response.", min_len=0),
        "limit": _i(f"Maximum {entity} records per page (1..100).", minimum=1, maximum=100),
        "sort_order": _e(f"Chronological sort order for {entity} results.", ("asc", "desc")),
        "include_telemetry": _b(f"Include honest latency and pricing metrics for each {entity}."),
        "delivery_budget_bytes": _i(
            "Optional inline delivery byte budget override (4096..10485760); never refuses work.",
            minimum=4096,
            maximum=10_485_760,
        ),
        "evidence_ref": _obj(
            {
                "kind": _e("Compact cross-tool evidence reference.", ev_kinds),
                "evidence_id": _s("Canonical ev_<64 hex> digest.", pattern=r"^ev_[0-9a-f]{64}$"),
                "path": _s("Optional workspace-relative path for evidence-file refs."),
            },
            ("kind", "evidence_id"),
        ),
        "policy_scope": _obj(
            {
                "role": _e("Canonical agent role evaluated under default-deny policy.", _ROLES),
                "autonomy_level": _e("Active autonomy dial level for side effects.", _AUTONOMY),
                "stage": _s("SDLC stage identifier such as plan, build, verify, or release."),
                "allowed_paths": _arr("Monotonic allowed workspace path prefixes for scope."),
                "allowed_hosts": _arr("Allowlisted destination hostnames for network effects."),
                "approved_digests": _arr("Human digest-bound approval SHA-256 hashes."),
            }
        ),
        "budget_filter": _obj(
            {
                "max_cost_usd": _s("Optional USD spend ceiling; None stays unpriced."),
                "max_tokens": _i("Optional cumulative input+output token ceiling."),
                "max_agent_exec_ms": _i("Optional agent execution cap in ms (no human wait)."),
                "include_unpriced": _b("Retain unpriced entries (never $0.00).", default=True),
            }
        ),
    }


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
            _obj({"run_id": {"type": "string"}}, compact=True),
            ("run_id", "state", "stage", "task_counts"),
        ),
        _spec(
            ("propose_action", "core", "meta", True),
            "Evaluate a proposed tool action through PolicyBroker.decide().",
            _obj(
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
            _obj({"evidence_id": {"type": "string"}}, ("evidence_id",), compact=True),
            ("evidence_id", "truncated", "structured_content"),
        ),
        _spec(
            ("inspect_evidence_view", "core", "read", True),
            "Page retained over-budget evidence by UTF-8 byte offset and limit.",
            _obj(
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
            _obj(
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
    merged = {**props, **_shared_cold_props(name)}
    return _spec((name, family, effect, False), desc, _obj(merged, req), ("ok",))


def _workflow_specs() -> tuple[McpToolSpec, ...]:
    return (
        _cold(
            ("list_tasks", "workflow", "read"),
            "List persisted DAG tasks for a run with state, role, stage, and dependency filters. "
            "Read-only kernel query returning lease epochs, retry caps, and revision numbers "
            "under the 32 KiB delivery budget; use task_detail for deep single-task inspection.",
            {
                "run_id": _s("Target Raildeck run identifier."),
                "state": _e("Optional lifecycle state filter.", _STATES),
                "role": _e("Optional canonical agent role filter.", _ROLES),
                "stage": _s("Optional SDLC stage slug filter."),
                "only_ready": _b("Restrict results to tasks ready for immediate lease."),
            },
            ("run_id",),
        ),
        _cold(
            ("task_detail", "workflow", "read"),
            "Inspect full persisted metadata for one DAG task including dependencies, lease "
            "owner, fencing epoch, revision, retry caps, and budget ceiling. Read-only lookup "
            "optionally embedding chronological attempts and outbox events.",
            {
                "task_id": _s("Unique DAG task identifier."),
                "include_attempts": _b("Embed chronological execution attempts."),
                "include_outbox": _b("Embed recent monotonic outbox events."),
            },
            ("task_id",),
        ),
        _cold(
            ("list_attempts", "workflow", "read"),
            "List chronological execution attempts for a task separating infra retries, content "
            "attempts, human wait ms, agent exec ms, and honest unpriced cost. Read-only "
            "telemetry tool for diagnosing fail-dominant verdicts and failure signatures.",
            {
                "task_id": _s("Task identifier whose execution attempts to list."),
                "verdict": _e("Optional fail-dominant validation verdict filter.", _VERDICTS),
                "failure_signature": _s("Optional normalized sig_<hex> filter."),
                "only_infra_retries": _b("Return only infrastructure retry attempts."),
            },
            ("task_id",),
        ),
        _cold(
            ("dag_readiness", "workflow", "read"),
            "Compute DAG scheduling readiness for a run: ready-to-lease queued tasks, blocked "
            "tasks with unsatisfied predecessor IDs, and terminal counts. Read-only analysis "
            "mirroring the parallel TaskGroup scheduler without mutating leases.",
            {
                "run_id": _s("Run identifier to analyze for DAG readiness."),
                "stage": _s("Optional stage filter for scoped readiness frontier."),
                "include_blocked_reasons": _b("Include unsatisfied predecessor IDs.", default=True),
            },
            ("run_id",),
        ),
        _cold(
            ("run_summary", "workflow", "read"),
            "Compile a consolidated read-only telemetry summary for a run spanning task states, "
            "honest budget spend (preserving unpriced entries), approvals, and latest outbox "
            "sequence number for manager checkpoints without raw log bloat.",
            {
                "run_id": _s("Run identifier to summarize."),
                "include_tasks": _b("Embed compact task status table.", default=True),
                "include_budget": _b("Embed honest budget rollup.", default=True),
                "include_approvals": _b("Embed gate approval summary.", default=True),
            },
            ("run_id",),
        ),
    )


def _evidence_and_verify_specs() -> tuple[McpToolSpec, ...]:
    return (
        _cold(
            ("store_evidence", "evidence", "write"),
            "Persist an immutable content-addressed EvidenceRecord or raw payload into the "
            "0400 SHA-256 EvidenceStore with fsync-before-DB commit. Separates semantic identity "
            "from local provenance paths so identical observations deduplicate cleanly.",
            {
                "run_id": _s("Optional run identifier indexed with the stored blob."),
                "provider": _s("Evidence producer identifier such as pytest or ruff."),
                "predicate_type": _s("Semantic predicate URI or type slug."),
                "operation": _s("Operation name that produced the observation."),
                "subject": {"type": "object", "description": "Canonical subject descriptor."},
                "normalized_result": {"type": "object", "description": "Normalized result object."},
                "raw_text": _s("Optional raw UTF-8 blob stored directly in 0400 EvidenceStore."),
                "authority": _e("Provenance authority level.", _AUTHORITIES),
                "caller_input_path": _s("Local path excluded from semantic ev_<sha256> identity."),
                "limitations": _arr("Explicit coverage caveats recorded with evidence."),
            },
        ),
        _cold(
            ("verify_evidence", "evidence", "read"),
            "Re-verify on-disk SHA-256 integrity and SQLite evidence_index consistency for one "
            "or more ev_<sha256> IDs. Read-only tamper detector surfacing byte-level mismatches "
            "without mutating immutable 0400 blobs.",
            {
                "evidence_ids": _arr("One or more ev_<sha256> IDs.", min_items=1, max_items=25),
                "verify_index": _b("Cross-check SQLite evidence_index metadata.", default=True),
            },
            ("evidence_ids",),
        ),
        _cold(
            ("list_outbox_events", "evidence", "read"),
            "Read strictly monotonic persisted kernel outbox events for a run after a sequence "
            "number. Read-only audit log query feeding Studio projections, flight-recorder "
            "attestations, and deterministic replay checkpoints.",
            {
                "run_id": _s("Run identifier whose monotonic outbox to query."),
                "after_seq": _i("Return only events with seq strictly greater than N."),
                "event_types": _arr("Optional event_type allowlist filter."),
                "task_id": _s("Optional task_id scope filter."),
            },
            ("run_id",),
        ),
        _cold(
            ("validate_profile", "verification", "read"),
            "Load and verify the SHA-256 digest-pinned default stage profiles shipped in "
            "Raildeck core, optionally inspecting one named stage profile. Read-only check "
            "confirming profile integrity and declared validation requirements.",
            {
                "stage": _s("Optional stage name inside pinned default profiles."),
                "role": _e("Optional role filter inside the profile manifest.", _ROLES),
                "verify_digest": _b("Enforce pinned SHA-256 digest verification.", default=True),
            },
        ),
        _cold(
            ("list_gates", "verification", "read"),
            "Inspect configured stage gates, Separation of Duties constraints, minimum "
            "fail-dominant verdicts, and digest-binding rules. Read-only gate discovery "
            "(human gate approvals and rejections are strictly excluded from model MCP).",
            {
                "stage": _s("Optional SDLC stage filter such as review or release."),
                "include_sod_matrix": _b("Include cross-gate SoD constraints.", default=True),
            },
        ),
    )


def _gov_and_attestation_specs() -> tuple[McpToolSpec, ...]:
    return (
        _cold(
            ("list_approvals", "attestation", "read"),
            "List persisted digest-bound gate approval records for a run without exposing "
            "principal scrypt salts or secrets. Read-only audit tool for checking approval "
            "validity, expiration timestamps, and Separation of Duties trails.",
            {
                "run_id": _s("Run identifier whose gate approvals to list."),
                "gate_id": _s("Optional gate identifier filter (e.g. G2, G3)."),
                "artifact_digest": _s("Optional artifact SHA-256 to check digest binding."),
            },
            ("run_id",),
        ),
        _cold(
            ("attestation_preview", "attestation", "read"),
            "Preview deterministic flight-recorder attestation inputs for a run: spec digest, "
            "outbox head sequence, task verdicts, and digest-bound approvals. Read-only summary "
            "matching in-toto/DSSE provenance structure without signing.",
            {"run_id": _s("Run identifier to compile attestation preview for.")},
            ("run_id",),
        ),
        _cold(
            ("check_policy", "governance", "read"),
            "Dry-run evaluate a ToolAction against the pure default-deny PolicyBroker (Rule R6 "
            "closed world, Rule R8 never-widen ceilings, HOST_PROTECTED firewall, and autonomy "
            "dial) without executing any side effect.",
            {
                "tool_name": _s("Candidate tool name to evaluate under closed-world R6."),
                "effect": _e("Declared ToolEffect class.", _EFFECTS),
                "target_paths": _arr("Candidate workspace or host paths touched."),
                "target_hosts": _arr("Candidate network hostnames accessed."),
                "arguments": {"type": "object", "description": "Candidate tool arguments."},
                "is_third_party": _b("Mark action as out-of-process third-party extension."),
            },
            ("tool_name", "effect"),
        ),
        _cold(
            ("breaker_status", "governance", "read"),
            "Inspect SRE cost, token, agent execution time, and 3x failure-signature circuit "
            "breaker status for a run or task. Read-only diagnostic surfacing normalized "
            "sig_<hex> failure clusters and active ceiling headroom.",
            {
                "run_id": _s("Run identifier to evaluate circuit breaker telemetry."),
                "task_id": _s("Optional task identifier for scoped failure clusters."),
                "sample_error": _s("Optional raw error text to normalize into sig_<hex>."),
            },
            ("run_id",),
        ),
        _cold(
            ("budget_summary", "governance", "read"),
            "Summarize honest budget totals for a run or task separating priced USD spend, "
            "unpriced attempts (never $0.00), input/output tokens, agent exec ms, human wait "
            "ms, infra retries, and content attempts. Read-only ledger query.",
            {
                "run_id": _s("Run identifier to aggregate budget totals for."),
                "task_id": _s("Optional task identifier for task-scoped totals."),
            },
            ("run_id",),
        ),
    )


def _inbox_replay_arena_specs() -> tuple[McpToolSpec, ...]:
    return (
        _cold(
            ("inbox_list", "inbox", "read"),
            "List or fetch unread bidirectional inbox messages between DAG workers, subagents, "
            "and the AI Manager for a run. Read-only query supporting recipient, direction, "
            "and unread-only FIFO filtering.",
            {
                "run_id": _s("Run identifier whose inbox messages to list."),
                "recipient": _s("Optional recipient actor ID filter."),
                "direction": _e("Optional message direction filter.", _DIRECTIONS),
                "unread_only": _b("Return only unacknowledged FIFO messages."),
            },
            ("run_id",),
        ),
        _cold(
            ("inbox_send", "inbox", "write"),
            "Send a typed bidirectional inbox message (question, status, escalation, or "
            "whisper) for a run and emit an atomic outbox event. Subject to PolicyBroker "
            "authorization before persisting to SQLite.",
            {
                "run_id": _s("Run identifier owning the inbox conversation."),
                "sender": _s("Sender actor or agent identifier."),
                "recipient": _s("Target recipient actor or manager identifier."),
                "direction": _e("Bidirectional message channel.", _DIRECTIONS),
                "kind": _e("Typed message classification.", _INBOX_KINDS),
                "body": _s("Human- and agent-readable message content."),
                "payload": {"type": "object", "description": "Optional structured JSON payload."},
            },
            ("run_id", "sender", "recipient", "direction", "kind", "body"),
        ),
        _cold(
            ("task_status", "replay", "read"),
            "Query durable MCP Task handle status (working, inputRequired, completed, failed, "
            "cancelled) mapped directly to SQLite TaskStore state and progress. Read-only "
            "lookup supporting long-running stage and approval pauses.",
            {
                "task_id": _s("Durable MCP task handle identifier."),
                "include_attempts": _b("Attach attempt counters and latest verdict."),
            },
            ("task_id",),
        ),
        _cold(
            ("task_cancel", "replay", "write"),
            "Cancel an active non-terminal durable MCP Task handle and transition its backing "
            "SQLite TaskStore record to cancelled with an outbox audit event. Subject to "
            "PolicyBroker authorization.",
            {
                "task_id": _s("Durable MCP task handle identifier to cancel."),
                "reason": _s("Concise cancellation reason recorded in audit log."),
            },
            ("task_id",),
        ),
        _cold(
            ("arena_readiness", "arena", "read"),
            "Inspect speculative arena contender eligibility, configured sandbox isolation "
            "tier, and fail-dominant verifier readiness for a run. Read-only preflight check "
            "before launching parallel arena contenders.",
            {
                "run_id": _s("Run identifier to evaluate for arena readiness."),
                "contender_count": _i("Requested contenders (1..8).", minimum=1, maximum=8),
                "isolation_tier": _e("Target sandbox isolation tier.", _TIERS),
            },
            ("run_id",),
        ),
    )


def _playbook_specs() -> tuple[McpToolSpec, ...]:
    return (
        _cold(
            ("get_stage_playbook", "workflow", "read"),
            "Load the enhanced Raildeck stage playbook, operating standard reference, and "
            "SHA-256 digest JIT. Independent validator rubrics are returned ONLY when role is "
            "validator/adjudicator/redteam; builder callers never receive validator rubrics.",
            {
                "stage_id": _s("SDLC stage identifier (e.g. 00-environment..14-cost-estimation)."),
                "role": _e("Caller role governing rubric isolation (default builder).", _ROLES),
            },
            ("stage_id",),
        ),
        _cold(
            ("discover_skills", "workflow", "read"),
            "Search core Raildeck engineering skills, workspace skills, and optional installed "
            "raildeck-packs skills, specialists, and compliance maps by keyword, stage, and "
            "practice without dumping full Markdown bodies into context.",
            {
                "query": _s("Optional keyword query across core, workspace & packs.", min_len=0),
                "stage": _s("Optional SDLC stage slug filter (e.g. 07-code, 08-testing)."),
                "practice": _s("Optional enterprise practice ID filter (e.g. app-engineering)."),
            },
        ),
        _cold(
            ("get_skill_playbook", "workflow", "read"),
            "Fetch the full scrubbed Markdown playbook body and SHA-256 digest for a core "
            "Raildeck skill or an optional raildeck-packs skill, specialist, or compliance map.",
            {
                "skill_id": _s("Core skill/lens ID or optional raildeck-packs entry identifier."),
                "kind": _e(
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
        + _workflow_specs()
        + _playbook_specs()
        + _evidence_and_verify_specs()
        + _gov_and_attestation_specs()
        + _inbox_replay_arena_specs()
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
