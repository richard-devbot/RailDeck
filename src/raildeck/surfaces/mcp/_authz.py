"""Per-session MCP role/autonomy authorization, builder provenance, and task ACLs (Layer 5)."""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any

from raildeck.contracts._enums import AutonomyLevel
from raildeck.surfaces.mcp.evidence_guard import RUBRIC_ALLOWED_ROLES

_CANONICAL_ROLE_NAMES: frozenset[str] = frozenset(
    {"orchestrator", "builder", "validator", "adjudicator", "redteam"}
)
_RESTRICTED_PROVIDER_NAMES: frozenset[str] = frozenset({"validator", "adjudicator", "redteam"})
_VALIDATOR_PROVIDER_PREFIXES: tuple[str, ...] = (
    "validator.",
    "raildeck.runtime.validator.",
    "raildeck.validator.",
    "adjudicator.",
    "raildeck.runtime.adjudicator.",
    "raildeck.adjudicator.",
    "redteam.",
    "raildeck.runtime.redteam.",
    "raildeck.redteam.",
)
_VALIDATOR_PREDICATE_MARKERS: tuple[str, ...] = (
    "validator",
    "validation",
    "rubric",
    "adjudicator",
    "adjudication",
    "redteam",
)
_AUTONOMY_RANK: dict[AutonomyLevel, int] = {
    AutonomyLevel.READ_ONLY_RECON: 0,
    AutonomyLevel.SUPERVISED_WRITES: 1,
    AutonomyLevel.AUTO_PILOT: 2,
}
_NON_TERMINAL_STATES_SQL = "state NOT IN ('succeeded', 'failed', 'cancelled')"


@dataclass(frozen=True)
class McpAuthzRequest:
    """Bundled MCP tool/RPC authorization request (Law 1 <= 4 params)."""

    tool_name: str
    effect_str: str
    arguments: Mapping[str, Any]
    registered_tools: frozenset[str]


class _ReadOnlySqliteView:
    """Lightweight read-only SQLite view avoiding eager kernel init or DB file creation."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        self._conn: sqlite3.Connection | None = None

    def __enter__(self) -> _ReadOnlySqliteView:
        uri = f"{self._db_path.resolve().as_uri()}?mode=ro"
        self._conn = sqlite3.connect(uri, uri=True, timeout=2.0)
        self._conn.row_factory = sqlite3.Row
        return self

    def __exit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc: BaseException | None,
        _tb: TracebackType | None,
    ) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def query_one(self, sql: str, params: tuple[Any, ...] = ()) -> sqlite3.Row | None:
        assert self._conn is not None
        row: sqlite3.Row | None = self._conn.execute(sql, params).fetchone()
        return row

    def query_all(self, sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        assert self._conn is not None
        return list(self._conn.execute(sql, params).fetchall())


def _role_root(identity: str) -> str:
    return identity.strip().lower().split(":", maxsplit=1)[0].split("/", maxsplit=1)[0].strip()


def _parse_autonomy(value: Any) -> AutonomyLevel:
    if isinstance(value, AutonomyLevel):
        return value
    return AutonomyLevel(str(value).strip().lower())


def _is_unexpired(expires_at: Any, now_utc: datetime) -> bool:
    if not isinstance(expires_at, str) or not expires_at.strip():
        return False
    try:
        parsed = datetime.fromisoformat(expires_at.strip())
    except ValueError:
        return False
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC) > now_utc


def _load_approved_digests(
    db: Any, run_id: str, workspace_root: Path | str | None
) -> frozenset[str]:
    if workspace_root is None:
        return frozenset()
    from raildeck.kernel.trust import verify_approval_row

    now_utc = datetime.now(UTC)
    rows = db.query_all(
        "SELECT approval_id, run_id, gate_id, principal_id, role, artifact_digest, "
        "decision, created_at, expires_at, operator_key_id, operator_sig_hex "
        "FROM approvals WHERE run_id = ? AND decision = 'approved' "
        "AND operator_key_id IS NOT NULL AND operator_sig_hex IS NOT NULL",
        (run_id,),
    )
    return frozenset(
        str(row["artifact_digest"])
        for row in rows
        if row["artifact_digest"]
        and _is_unexpired(row["expires_at"], now_utc)
        and verify_approval_row(row, workspace_root)
    )


def _more_restrictive(a: AutonomyLevel, b: AutonomyLevel) -> AutonomyLevel:
    return a if _AUTONOMY_RANK[a] <= _AUTONOMY_RANK[b] else b


def _find_most_restrictive_active_run(db: Any) -> tuple[str, AutonomyLevel] | None:
    rows = db.query_all(
        f"SELECT run_id, autonomy_level FROM runs WHERE {_NON_TERMINAL_STATES_SQL} "
        "ORDER BY updated_at DESC"
    )
    best: tuple[str, AutonomyLevel] | None = None
    for row in rows:
        level = AutonomyLevel(str(row["autonomy_level"]))
        if best is None or _AUTONOMY_RANK[level] < _AUTONOMY_RANK[best[1]]:
            best = (str(row["run_id"]), level)
    return best


def _lookup_run_row(db: Any, run_id: str) -> Any:
    return db.query_one("SELECT run_id, autonomy_level FROM runs WHERE run_id = ?", (run_id,))


def _extract_id(arguments: Mapping[str, Any], primary: str, alt: str) -> str | None:
    raw = arguments.get(primary) or arguments.get(alt)
    return raw.strip() if isinstance(raw, str) and raw.strip() else None


def _clamp_run_autonomy(
    run_level: AutonomyLevel,
    default_level: AutonomyLevel,
    workspace_root: Path | str | None,
) -> AutonomyLevel:
    capped = _more_restrictive(run_level, default_level)
    if workspace_root is None:
        return capped
    from raildeck.kernel.trust import get_trusted_workspace, resolve_effective_autonomy

    try:
        trusted = get_trusted_workspace(workspace_root)
        if trusted is not None:
            return _more_restrictive(capped, trusted.autonomy)
        if default_level is not AutonomyLevel.AUTO_PILOT:
            return _more_restrictive(capped, resolve_effective_autonomy(workspace_root).level)
    except (OSError, PermissionError, ValueError):
        return AutonomyLevel.READ_ONLY_RECON
    return capped


def _resolve_task_run(db: Any, task_id: str | None) -> tuple[str | None, AutonomyLevel | None]:
    if task_id is None:
        return None, None
    trow = db.query_one("SELECT run_id FROM tasks WHERE task_id = ?", (task_id,))
    if trow is None:
        return None, None
    task_run_id = str(trow["run_id"])
    rrow = _lookup_run_row(db, task_run_id)
    return task_run_id, (None if rrow is None else AutonomyLevel(str(rrow["autonomy_level"])))


def _finalize_run_decision(
    db: Any,
    run_id: str,
    level: AutonomyLevel,
    meta: tuple[tuple[str, AutonomyLevel] | None, Path | str | None],
) -> tuple[str, AutonomyLevel, frozenset[str]]:
    strictest, ws = meta
    if strictest is not None and strictest[1] is AutonomyLevel.READ_ONLY_RECON:
        level = AutonomyLevel.READ_ONLY_RECON
    if level is AutonomyLevel.READ_ONLY_RECON:
        return run_id, level, frozenset()
    return run_id, level, _load_approved_digests(db, run_id, ws)


def resolve_run_autonomy_and_approvals(
    db: Any,
    arguments: Mapping[str, Any],
    default_autonomy: AutonomyLevel | str,
    *,
    workspace_root: Path | str | None = None,
) -> tuple[str, AutonomyLevel, frozenset[str]]:
    """Resolve effective `(run_id, autonomy_level, approved_digests)` from persisted state."""
    default_level = _parse_autonomy(default_autonomy)
    explicit_run = _extract_id(arguments, "run_id", "runId")
    task_id = _extract_id(arguments, "task_id", "taskId")
    if db is None:
        return explicit_run or "mcp-session", default_level, frozenset()
    ws = workspace_root
    if ws is None and hasattr(db, "path") and isinstance(db.path, Path):
        ws = db.path.parent.parent if db.path.parent.name == ".raildeck" else db.path.parent
    try:
        strictest = _find_most_restrictive_active_run(db)
        task_run_id, task_level = _resolve_task_run(db, task_id)
        if explicit_run is not None:
            row = _lookup_run_row(db, explicit_run)
            if row is None:
                fallback = (
                    _more_restrictive(strictest[1], default_level)
                    if strictest is not None
                    else default_level
                )
                return explicit_run, fallback, frozenset()
            level = _clamp_run_autonomy(
                AutonomyLevel(str(row["autonomy_level"])), default_level, ws
            )
            if task_level is not None:
                level = _more_restrictive(level, task_level)
            return _finalize_run_decision(db, explicit_run, level, (strictest, ws))
        if task_run_id is not None and task_level is not None:
            level = _clamp_run_autonomy(task_level, default_level, ws)
            return _finalize_run_decision(db, task_run_id, level, (strictest, ws))
        if strictest is not None:
            rid, raw_level = strictest
            level = _clamp_run_autonomy(raw_level, default_level, ws)
            return _finalize_run_decision(db, rid, level, (strictest, ws))
        return "mcp-session", default_level, frozenset()
    except (sqlite3.Error, ValueError):
        return explicit_run or "mcp-session", AutonomyLevel.READ_ONLY_RECON, frozenset()


def _resolve_for_runtime(
    runtime: Any, arguments: Mapping[str, Any]
) -> tuple[str, AutonomyLevel, frozenset[str]]:
    ws = runtime.workspace_root
    if runtime._db is not None:
        return resolve_run_autonomy_and_approvals(
            runtime._db, arguments, runtime.default_autonomy, workspace_root=ws
        )
    db_path: Path = runtime._db_path
    if db_path.is_file() and not db_path.is_symlink():
        try:
            with _ReadOnlySqliteView(db_path) as ro_db:
                return resolve_run_autonomy_and_approvals(
                    ro_db, arguments, runtime.default_autonomy, workspace_root=ws
                )
        except sqlite3.Error:
            explicit_run = _extract_id(arguments, "run_id", "runId")
            return explicit_run or "mcp-session", AutonomyLevel.READ_ONLY_RECON, frozenset()
    return resolve_run_autonomy_and_approvals(
        None, arguments, runtime.default_autonomy, workspace_root=ws
    )


def _extract_target_paths(tool_name: str, arguments: Mapping[str, Any]) -> tuple[str, ...]:
    if tool_name in {"propose_action", "check_policy"}:
        return ()
    paths = [str(p) for p in (arguments.get("target_paths") or []) if isinstance(p, str) and p]
    caller_path = arguments.get("caller_input_path")
    if isinstance(caller_path, str) and caller_path.strip():
        paths.append(caller_path)
    return tuple(paths)


def authorize_mcp_tool(runtime: Any, req: McpAuthzRequest) -> Any:
    """Evaluate MCP tool/RPC authorization using session role, persisted autonomy, & approvals."""
    import raildeck.contracts as rc
    from raildeck.governance.policy_core import ROLE_ALLOWED_EFFECTS

    try:
        role = rc.AgentRole(runtime.session_role)
    except ValueError:
        return rc.Decision(
            outcome=rc.DecisionOutcome.DENY,
            reason=f"Invalid MCP session role: {runtime.session_role!r}",
            rule_id="INVALID_SESSION_ROLE",
            blast_radius=rc.BlastRadius.CRITICAL,
            enforcement_tier=rc.EnforcementTier.TIER_1_KERNEL,
        )
    run_id, autonomy, approved_digests = _resolve_for_runtime(runtime, req.arguments)
    base_effects = frozenset({rc.ToolEffect.READ, rc.ToolEffect.WRITE, rc.ToolEffect.META})
    effective_effects = base_effects & ROLE_ALLOWED_EFFECTS[role]
    action = rc.ToolAction(
        tool_name=req.tool_name,
        effect=rc.ToolEffect(req.effect_str),
        arguments=dict(req.arguments),
        target_paths=_extract_target_paths(req.tool_name, req.arguments),
    )
    ctx = rc.PolicyContext(
        run_id=run_id,
        stage="mcp",
        actor_id=f"mcp:{role.value}",
        role=role,
        autonomy_level=autonomy,
        budget_ceiling=rc.BudgetCeiling(allowed_effects=effective_effects),
        workspace_root=str(runtime.workspace_root),
        registered_tools=req.registered_tools,
        approved_digests=approved_digests,
    )
    return runtime._decide_policy(action, ctx)


def check_builder_provenance(
    session_role: str,
    *,
    provider: str = "",
    predicate_type: str = "",
    subject: Mapping[str, Any] | None = None,
) -> None:
    """Reject non-privileged sessions attempting to forge checker/rubric evidence provenance."""
    role_key = session_role.strip().lower()
    if role_key in RUBRIC_ALLOWED_ROLES:
        return
    prov = provider.strip().lower()
    is_restricted_prov = (
        prov in _RESTRICTED_PROVIDER_NAMES
        or prov.startswith(_VALIDATOR_PROVIDER_PREFIXES)
        or any(f".{r}." in prov or prov.endswith(f".{r}") for r in _RESTRICTED_PROVIDER_NAMES)
    )
    if is_restricted_prov:
        raise PermissionError(
            f"Role '{role_key}' cannot write evidence with checker provider {provider!r}."
        )
    pred = predicate_type.strip().lower()
    if any(marker in pred for marker in _VALIDATOR_PREDICATE_MARKERS):
        raise PermissionError(
            f"Role '{role_key}' cannot write checker/rubric predicate {predicate_type!r}."
        )
    if isinstance(subject, Mapping):
        subj_role = _role_root(str(subject.get("role") or ""))
        subj_vis = str(subject.get("visibility") or "").strip().lower().replace("-", "_")
        if subj_role in RUBRIC_ALLOWED_ROLES or subj_vis in {"validator_only", "human_only"}:
            raise PermissionError(
                f"Role '{role_key}' cannot forge restricted subject role/visibility metadata."
            )


def check_builder_task_create(session_role: str, requested_role: str) -> None:
    """Restrict builder MCP sessions to creating builder tasks only."""
    if session_role.strip().lower() == "builder" and requested_role.strip().lower() != "builder":
        raise PermissionError(
            f"Builder MCP session is forbidden from creating '{requested_role}' tasks."
        )


def check_builder_task_cancel(session_role: str, task_role: str) -> None:
    """Prevent builder MCP sessions from cancelling non-builder tasks."""
    if session_role.strip().lower() == "builder" and task_role.strip().lower() != "builder":
        raise PermissionError(
            f"Builder MCP session is forbidden from cancelling '{task_role}' tasks."
        )


def assert_task_accessible(session_role: str, task_role: str) -> None:
    """Block non-privileged MCP sessions from inspecting validator/adjudicator/redteam tasks."""
    t_role = task_role.strip().lower()
    s_role = session_role.strip().lower()
    if t_role in RUBRIC_ALLOWED_ROLES and s_role not in RUBRIC_ALLOWED_ROLES:
        raise PermissionError(
            f"Role '{s_role}' is forbidden from inspecting '{t_role}' task details."
        )


def redact_task_dict_for_role(session_role: str, task_dict: dict[str, Any]) -> dict[str, Any]:
    """Redact titles of validator/adjudicator/redteam tasks for non-privileged callers."""
    t_role = str(task_dict.get("role") or "").strip().lower()
    if t_role in RUBRIC_ALLOWED_ROLES and session_role.strip().lower() not in RUBRIC_ALLOWED_ROLES:
        return {**task_dict, "title": f"[REDACTED:{t_role}]"}
    return task_dict


_RESERVED_INBOX_SENDERS: frozenset[str] = frozenset(
    {"manager", "human", "approver", "kernel", "system"}
)


def identity_matches_role(identity: str, role: str) -> bool:
    """Return True if `identity` is bound to `role` (exact or delimited role instance prefix)."""
    ident = identity.strip().lower()
    r = role.strip().lower()
    if not ident or not r:
        return False
    return ident == r or ident.startswith((f"{r}:", f"{r}-", f"{r}/"))


def check_inbox_sender_impersonation(session_role: str, sender: str) -> None:
    """Bind MCP inbox sender strictly to `session_role` (never reserved or cross-role)."""
    s_role = session_role.strip().lower()
    cleaned = sender.strip().lower()
    if not cleaned:
        raise PermissionError("MCP inbox sender must be non-empty.")
    root = _role_root(cleaned)
    head = root.split("-", maxsplit=1)[0].split("_", maxsplit=1)[0].split(".", maxsplit=1)[0]
    if root in _RESERVED_INBOX_SENDERS or head in _RESERVED_INBOX_SENDERS:
        raise PermissionError(f"MCP agent sessions cannot spoof reserved sender {sender!r}")
    if not identity_matches_role(cleaned, s_role):
        raise PermissionError(
            f"MCP session role '{s_role}' cannot impersonate sender role {sender!r}."
        )


def check_inbox_send_allowed(session_role: str, direction: str, sender: str) -> None:
    """Block `manager_to_agent` direction and reserved/cross-role sender spoofing."""
    if direction.strip().lower() == "manager_to_agent":
        raise PermissionError(
            "MCP agent sessions are forbidden from sending 'manager_to_agent' messages"
        )
    check_inbox_sender_impersonation(session_role, sender)


def evaluate_policy_dry_run(
    runtime: Any, args: Mapping[str, Any], registered_tools: frozenset[str]
) -> dict[str, Any]:
    """Evaluate a dry-run `propose_action` / `check_policy` tool call via PolicyBroker."""
    import raildeck.contracts as rc
    from raildeck.surfaces.hooks.shell_scan import extract_target_hosts, extract_target_paths

    raw_scope = args.get("policy_scope")
    scope: dict[str, Any] = raw_scope if isinstance(raw_scope, dict) else {}
    effect = rc.ToolEffect(str(args["effect"]))
    raw_arguments = dict(args.get("arguments") or {})
    is_exec = effect is rc.ToolEffect.EXEC
    explicit_paths = tuple(str(p) for p in (args.get("target_paths") or ()))
    scanned_paths = extract_target_paths(raw_arguments, is_exec=is_exec)
    explicit_hosts = tuple(str(h) for h in (args.get("target_hosts") or ()))
    scanned_hosts = extract_target_hosts(raw_arguments, is_exec=is_exec)
    action = rc.ToolAction(
        tool_name=str(args["tool_name"]),
        effect=effect,
        arguments=raw_arguments,
        target_paths=tuple(dict.fromkeys((*explicit_paths, *scanned_paths))),
        target_hosts=tuple(dict.fromkeys((*explicit_hosts, *scanned_hosts))),
        is_third_party=bool(args.get("is_third_party", False)),
    )
    allowed = frozenset(rc.ToolEffect) - {rc.ToolEffect.GUI}
    ctx = rc.PolicyContext(
        run_id=str(args.get("run_id") or "mcp-policy-check"),
        stage=str(scope.get("stage", "build")),
        actor_id=f"mcp:{runtime.session_role}",
        role=rc.AgentRole(str(scope.get("role", rc.AgentRole.BUILDER.value))),
        autonomy_level=rc.AutonomyLevel(
            str(scope.get("autonomy_level", rc.AutonomyLevel.SUPERVISED_WRITES.value))
        ),
        budget_ceiling=rc.BudgetCeiling(
            allowed_effects=allowed,
            allowed_paths=tuple(str(p) for p in scope.get("allowed_paths", ())),
            allowed_hosts=tuple(str(h) for h in scope.get("allowed_hosts", ())),
        ),
        workspace_root=str(runtime.workspace_root),
        registered_tools=registered_tools,
    )
    return dict(runtime._decide_policy(action, ctx).model_dump(mode="json"))
