"""Static JSON schema builders and cold tool schema tables for the SDLC MCP registry."""

from __future__ import annotations

from typing import Any

ColdToolDef = tuple[tuple[str, str, str], str, dict[str, Any], tuple[str, ...]]

ROLES = ("orchestrator", "builder", "validator", "adjudicator", "redteam")
STATES = (
    "queued", "leased", "running", "validating",
    "input_required", "succeeded", "failed", "cancelled",
)
EFFECTS = ("read", "write", "exec", "network", "gui", "meta")
AUTONOMY = ("auto_pilot", "supervised_writes", "read_only_recon")
VERDICTS = ("pass", "warn", "unavailable", "fail")
AUTHORITIES = (
    "shipped-artifact", "controlled-replay", "historical-reference",
    "external-service", "analyst-inference",
)
TIERS = (
    "tier_0_worktree", "tier_1_local_microvm", "tier_2_container",
    "tier_3_wasi", "tier_4_virtual_desktop",
)
DIRECTIONS = ("manager_to_agent", "agent_to_manager", "agent_to_agent")
INBOX_KINDS = ("whisper", "pause", "resume", "question", "status", "escalation")
SKILL_KINDS = ("skill", "specialist", "compliance", "lens", "workspace-skill")


def str_prop(desc: str, *, pattern: str | None = None, min_len: int = 1) -> dict[str, Any]:
    out: dict[str, Any] = {"type": "string", "description": desc, "minLength": min_len}
    if pattern is not None:
        out["pattern"] = pattern
    return out


def enum_prop(desc: str, values: tuple[str, ...]) -> dict[str, Any]:
    return {"type": "string", "enum": list(values), "description": desc}


def int_prop(desc: str, *, minimum: int = 0, maximum: int | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"type": "integer", "minimum": minimum, "description": desc}
    if maximum is not None:
        out["maximum"] = maximum
    return out


def bool_prop(desc: str, *, default: bool = False) -> dict[str, Any]:
    return {"type": "boolean", "default": default, "description": desc}


def arr_prop(desc: str, *, min_items: int = 0, max_items: int = 50) -> dict[str, Any]:
    return {
        "type": "array",
        "items": {"type": "string", "minLength": 1},
        "minItems": min_items,
        "maxItems": max_items,
        "description": desc,
    }


def obj_schema(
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


_s = str_prop
_e = enum_prop
_i = int_prop
_b = bool_prop
_arr = arr_prop


def shared_cold_props(entity: str) -> dict[str, Any]:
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
        "evidence_ref": obj_schema(
            {
                "kind": _e("Compact cross-tool evidence reference.", ev_kinds),
                "evidence_id": _s("Canonical ev_<64 hex> digest.", pattern=r"^ev_[0-9a-f]{64}$"),
                "path": _s("Optional workspace-relative path for evidence-file refs."),
            },
            ("kind", "evidence_id"),
        ),
        "policy_scope": obj_schema(
            {
                "role": _e("Canonical agent role evaluated under default-deny policy.", ROLES),
                "autonomy_level": _e("Active autonomy dial level for side effects.", AUTONOMY),
                "stage": _s("SDLC stage identifier such as plan, build, verify, or release."),
                "allowed_paths": _arr("Monotonic allowed workspace path prefixes for scope."),
                "allowed_hosts": _arr("Allowlisted destination hostnames for network effects."),
                "approved_digests": _arr("Human digest-bound approval SHA-256 hashes."),
            }
        ),
        "budget_filter": obj_schema(
            {
                "max_cost_usd": _s("Optional USD spend ceiling; None stays unpriced."),
                "max_tokens": _i("Optional cumulative input+output token ceiling."),
                "max_agent_exec_ms": _i("Optional agent execution cap in ms (no human wait)."),
                "include_unpriced": _b("Retain unpriced entries (never $0.00).", default=True),
            }
        ),
    }


def workflow_tool_defs() -> tuple[ColdToolDef, ...]:
    return (
        (
            ("list_tasks", "workflow", "read"),
            "List persisted DAG tasks for a run with state, role, stage, and dependency filters. "
            "Read-only kernel query returning lease epochs, retry caps, and revision numbers "
            "under the 32 KiB delivery budget; use task_detail for deep single-task inspection.",
            {
                "run_id": str_prop("Target Raildeck run identifier."),
                "state": enum_prop("Optional lifecycle state filter.", STATES),
                "role": enum_prop("Optional canonical agent role filter.", ROLES),
                "stage": str_prop("Optional SDLC stage slug filter."),
                "only_ready": bool_prop("Restrict results to tasks ready for immediate lease."),
            },
            ("run_id",),
        ),
        (
            ("task_detail", "workflow", "read"),
            "Inspect full persisted metadata for one DAG task including dependencies, lease "
            "owner, fencing epoch, revision, retry caps, and budget ceiling. Read-only lookup "
            "optionally embedding chronological attempts and outbox events.",
            {
                "task_id": str_prop("Unique DAG task identifier."),
                "include_attempts": bool_prop("Embed chronological execution attempts."),
                "include_outbox": bool_prop("Embed recent monotonic outbox events."),
            },
            ("task_id",),
        ),
        (
            ("list_attempts", "workflow", "read"),
            "List chronological execution attempts for a task separating infra retries, content "
            "attempts, human wait ms, agent exec ms, and honest unpriced cost. Read-only "
            "telemetry tool for diagnosing fail-dominant verdicts and failure signatures.",
            {
                "task_id": str_prop("Task identifier whose execution attempts to list."),
                "verdict": enum_prop("Optional fail-dominant validation verdict filter.", VERDICTS),
                "failure_signature": str_prop("Optional normalized sig_<hex> filter."),
                "only_infra_retries": bool_prop("Return only infrastructure retry attempts."),
            },
            ("task_id",),
        ),
        (
            ("dag_readiness", "workflow", "read"),
            "Compute DAG scheduling readiness for a run: ready-to-lease queued tasks, blocked "
            "tasks with unsatisfied predecessor IDs, and terminal counts. Read-only analysis "
            "mirroring the parallel TaskGroup scheduler without mutating leases.",
            {
                "run_id": str_prop("Run identifier to analyze for DAG readiness."),
                "stage": str_prop("Optional stage filter for scoped readiness frontier."),
                "include_blocked_reasons": bool_prop(
                    "Include unsatisfied predecessor IDs.", default=True
                ),
            },
            ("run_id",),
        ),
        (
            ("run_summary", "workflow", "read"),
            "Compile a consolidated read-only telemetry summary for a run spanning task states, "
            "honest budget spend (preserving unpriced entries), approvals, and latest outbox "
            "sequence number for manager checkpoints without raw log bloat.",
            {
                "run_id": str_prop("Run identifier to summarize."),
                "include_tasks": bool_prop("Embed compact task status table.", default=True),
                "include_budget": bool_prop("Embed honest budget rollup.", default=True),
                "include_approvals": bool_prop("Embed gate approval summary.", default=True),
            },
            ("run_id",),
        ),
    )


def evidence_and_verify_tool_defs() -> tuple[ColdToolDef, ...]:
    return (
        (
            ("store_evidence", "evidence", "write"),
            "Persist an immutable content-addressed EvidenceRecord or raw payload into the "
            "0400 SHA-256 EvidenceStore with fsync-before-DB commit. Separates semantic identity "
            "from local provenance paths so identical observations deduplicate cleanly.",
            {
                "run_id": str_prop("Optional run identifier indexed with the stored blob."),
                "provider": str_prop("Evidence producer identifier such as pytest or ruff."),
                "predicate_type": str_prop("Semantic predicate URI or type slug."),
                "operation": str_prop("Operation name that produced the observation."),
                "subject": {"type": "object", "description": "Canonical subject descriptor."},
                "normalized_result": {"type": "object", "description": "Normalized result object."},
                "raw_text": _s("Optional raw UTF-8 blob stored directly in 0400 EvidenceStore."),
                "authority": _e("Provenance authority level.", AUTHORITIES),
                "caller_input_path": _s("Local path excluded from semantic ev_<sha256> identity."),
                "limitations": _arr("Explicit coverage caveats recorded with evidence."),
            },
            (),
        ),
        (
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
        (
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
        (
            ("validate_profile", "verification", "read"),
            "Load and verify the SHA-256 digest-pinned default stage profiles shipped in "
            "Raildeck core, optionally inspecting one named stage profile. Read-only check "
            "confirming profile integrity and declared validation requirements.",
            {
                "stage": _s("Optional stage name inside pinned default profiles."),
                "role": _e("Optional role filter inside the profile manifest.", ROLES),
                "verify_digest": _b("Enforce pinned SHA-256 digest verification.", default=True),
            },
            (),
        ),
        (
            ("list_gates", "verification", "read"),
            "Inspect configured stage gates, Separation of Duties constraints, minimum "
            "fail-dominant verdicts, and digest-binding rules. Read-only gate discovery "
            "(human gate approvals and rejections are strictly excluded from model MCP).",
            {
                "stage": _s("Optional SDLC stage filter such as review or release."),
                "include_sod_matrix": _b("Include cross-gate SoD constraints.", default=True),
            },
            (),
        ),
    )


def gov_and_attestation_tool_defs() -> tuple[ColdToolDef, ...]:
    return (
        (
            ("list_approvals", "attestation", "read"),
            "List persisted digest-bound gate approval records for a run without exposing "
            "principal scrypt salts or secrets. Read-only audit tool for checking approval "
            "validity, expiration timestamps, and Separation of Duties trails.",
            {
                "run_id": str_prop("Run identifier whose gate approvals to list."),
                "gate_id": str_prop("Optional gate identifier filter (e.g. G2, G3)."),
                "artifact_digest": str_prop("Optional artifact SHA-256 to check digest binding."),
            },
            ("run_id",),
        ),
        (
            ("attestation_preview", "attestation", "read"),
            "Preview deterministic flight-recorder attestation inputs for a run: spec digest, "
            "outbox head sequence, task verdicts, and digest-bound approvals. Read-only summary "
            "matching in-toto/DSSE provenance structure without signing.",
            {"run_id": str_prop("Run identifier to compile attestation preview for.")},
            ("run_id",),
        ),
        (
            ("check_policy", "governance", "read"),
            "Dry-run evaluate a ToolAction against the pure default-deny PolicyBroker (Rule R6 "
            "closed world, Rule R8 never-widen ceilings, HOST_PROTECTED firewall, and autonomy "
            "dial) without executing any side effect.",
            {
                "tool_name": str_prop("Candidate tool name to evaluate under closed-world R6."),
                "effect": enum_prop("Declared ToolEffect class.", EFFECTS),
                "target_paths": arr_prop("Candidate workspace or host paths touched."),
                "target_hosts": arr_prop("Candidate network hostnames accessed."),
                "arguments": {"type": "object", "description": "Candidate tool arguments."},
                "is_third_party": bool_prop("Mark action as out-of-process third-party extension."),
            },
            ("tool_name", "effect"),
        ),
        (
            ("breaker_status", "governance", "read"),
            "Inspect SRE cost, token, agent execution time, and 3x failure-signature circuit "
            "breaker status for a run or task. Read-only diagnostic surfacing normalized "
            "sig_<hex> failure clusters and active ceiling headroom.",
            {
                "run_id": str_prop("Run identifier to evaluate circuit breaker telemetry."),
                "task_id": str_prop("Optional task identifier for scoped failure clusters."),
                "sample_error": str_prop("Optional raw error text to normalize into sig_<hex>."),
            },
            ("run_id",),
        ),
        (
            ("budget_summary", "governance", "read"),
            "Summarize honest budget totals for a run or task separating priced USD spend, "
            "unpriced attempts (never $0.00), input/output tokens, agent exec ms, human wait "
            "ms, infra retries, and content attempts. Read-only ledger query.",
            {
                "run_id": str_prop("Run identifier to aggregate budget totals for."),
                "task_id": str_prop("Optional task identifier for task-scoped totals."),
            },
            ("run_id",),
        ),
    )


def inbox_replay_arena_tool_defs() -> tuple[ColdToolDef, ...]:
    return (
        (
            ("inbox_list", "inbox", "read"),
            "List or fetch unread bidirectional inbox messages between DAG workers, subagents, "
            "and the AI Manager for a run. Read-only query supporting recipient, direction, "
            "and unread-only FIFO filtering.",
            {
                "run_id": str_prop("Run identifier whose inbox messages to list."),
                "recipient": str_prop("Optional recipient actor ID filter."),
                "direction": enum_prop("Optional message direction filter.", DIRECTIONS),
                "unread_only": bool_prop("Return only unacknowledged FIFO messages."),
            },
            ("run_id",),
        ),
        (
            ("inbox_send", "inbox", "write"),
            "Send a typed bidirectional inbox message (question, status, escalation, or "
            "whisper) for a run and emit an atomic outbox event. Subject to PolicyBroker "
            "authorization before persisting to SQLite.",
            {
                "run_id": str_prop("Run identifier owning the inbox conversation."),
                "sender": str_prop("Sender actor or agent identifier."),
                "recipient": str_prop("Target recipient actor or manager identifier."),
                "direction": enum_prop("Bidirectional message channel.", DIRECTIONS),
                "kind": enum_prop("Typed message classification.", INBOX_KINDS),
                "body": str_prop("Human- and agent-readable message content."),
                "payload": {"type": "object", "description": "Optional structured JSON payload."},
            },
            ("run_id", "sender", "recipient", "direction", "kind", "body"),
        ),
        (
            ("task_status", "replay", "read"),
            "Query durable MCP Task handle status (working, inputRequired, completed, failed, "
            "cancelled) mapped directly to SQLite TaskStore state and progress. Read-only "
            "lookup supporting long-running stage and approval pauses.",
            {
                "task_id": str_prop("Durable MCP task handle identifier."),
                "include_attempts": bool_prop("Attach attempt counters and latest verdict."),
            },
            ("task_id",),
        ),
        (
            ("task_cancel", "replay", "write"),
            "Cancel an active non-terminal durable MCP Task handle and transition its backing "
            "SQLite TaskStore record to cancelled with an outbox audit event. Subject to "
            "PolicyBroker authorization.",
            {
                "task_id": str_prop("Durable MCP task handle identifier to cancel."),
                "reason": str_prop("Concise cancellation reason recorded in audit log."),
            },
            ("task_id",),
        ),
        (
            ("arena_readiness", "arena", "read"),
            "Inspect speculative arena contender eligibility, configured sandbox isolation "
            "tier, and fail-dominant verifier readiness for a run. Read-only preflight check "
            "before launching parallel arena contenders.",
            {
                "run_id": str_prop("Run identifier to evaluate for arena readiness."),
                "contender_count": int_prop("Requested contenders (1..8).", minimum=1, maximum=8),
                "isolation_tier": enum_prop("Target sandbox isolation tier.", TIERS),
            },
            ("run_id",),
        ),
    )
