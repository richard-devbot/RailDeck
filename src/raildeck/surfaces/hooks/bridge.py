"""Universal fail-closed hook bridge with cross-process call-ID deduplication (#627/#628)."""

from __future__ import annotations

import itertools
import os
import sqlite3
import tempfile
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from raildeck.contracts import (
    RDK_SQLITE_BUSY_TIMEOUT_MS,
    AgentRole,
    AutonomyLevel,
    BlastRadius,
    BudgetCeiling,
    Decision,
    DecisionOutcome,
    EnforcementTier,
    PolicyContext,
    ToolAction,
    ToolEffect,
    canonical_sha256,
    utc_now,
)
from raildeck.governance import action_digest
from raildeck.governance.crystallizer import CrystallizedRule, decide_with_crystallized
from raildeck.kernel.okf_fts5 import CrystallizedRuleStore
from raildeck.surfaces.hooks.adapters import (
    HARNESS_ADAPTERS,
    LIFECYCLE_PHASES,
    HarnessAdapter,
    NormalizedHookEvent,
    get_adapter,
    map_host_tool,
)
from raildeck.surfaces.hooks.lifecycle import (
    emit_pre_tool_telemetry,
    evaluate_lifecycle_event,
)
from raildeck.surfaces.hooks.shell_scan import (
    detect_shell_obfuscation,
    extract_target_hosts,
    extract_target_paths,
)

# Default builder-mode registered tools; GUI and unrecognized tools remain unregistered (#628).
DEFAULT_HOOK_REGISTERED_TOOLS: frozenset[str] = frozenset({"read", "write", "exec"})

_DEFAULT_BUILDER_EFFECTS: frozenset[ToolEffect] = frozenset(
    {ToolEffect.READ, ToolEffect.WRITE, ToolEffect.EXEC}
)

_DEDUP_SCHEMA = """
CREATE TABLE IF NOT EXISTS hook_dedup (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    call_id TEXT NOT NULL,
    action_digest TEXT NOT NULL,
    decision_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(session_id, call_id, action_digest)
) STRICT
"""


@dataclass(frozen=True)
class HookResponse:
    """Complete evaluation response emitted by `evaluate_hook_payload`."""

    exit_code: int
    stdout_payload: dict[str, Any]
    decision: Decision
    deduplicated: bool
    enforcement_tier: EnforcementTier


class HookDedupStore:
    """Cross-process SQLite ring cache keyed by (session_id, call_id, action_digest) (#627)."""

    def __init__(self, db_path: Path, ring_size: int = 2048) -> None:
        if ring_size < 1:
            raise ValueError("HookDedupStore ring_size must be >= 1")
        self._db_path = db_path
        self._ring_size = ring_size

    def _connect(self) -> sqlite3.Connection:
        if self._db_path.is_symlink():
            raise ValueError(f"Refusing symlinked hook dedup store: {self._db_path}")
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        timeout_sec = RDK_SQLITE_BUSY_TIMEOUT_MS / 1000.0
        conn = sqlite3.connect(self._db_path, timeout=timeout_sec)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute(f"PRAGMA busy_timeout={RDK_SQLITE_BUSY_TIMEOUT_MS}")
        conn.execute(_DEDUP_SCHEMA)
        return conn

    def get(self, key: tuple[str, str, str]) -> Decision | None:
        """Return cached Decision for (session_id, call_id, action_digest), or None."""
        session_id, call_id, digest = key
        with closing(self._connect()) as conn, conn:
            row = conn.execute(
                "SELECT decision_json FROM hook_dedup "
                "WHERE session_id = ? AND call_id = ? AND action_digest = ?",
                (session_id, call_id, digest),
            ).fetchone()
        if row is None:
            return None
        return Decision.model_validate_json(row[0])

    def put(self, key: tuple[str, str, str], decision: Decision) -> None:
        """Persist a Decision and bound cache size to `ring_size` most recent rows."""
        session_id, call_id, digest = key
        payload = decision.model_dump_json()
        now = utc_now().isoformat()
        with closing(self._connect()) as conn, conn:
            conn.execute(
                "INSERT OR REPLACE INTO hook_dedup "
                "(session_id, call_id, action_digest, decision_json, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (session_id, call_id, digest, payload, now),
            )
            conn.execute(
                "DELETE FROM hook_dedup WHERE seq <= ("
                "SELECT seq FROM hook_dedup ORDER BY seq DESC LIMIT 1 OFFSET ?"
                ")",
                (self._ring_size,),
            )


_APPROVAL_BUSY_MS = 250
_CONFIG_AUTONOMY_KEYS: tuple[str, ...] = ("autonomy", "autonomy_profile", "autonomy_level")


def _read_config_autonomy(workspace_root: Path | None) -> AutonomyLevel | None:
    if workspace_root is None:
        return None
    raildeck_dir = workspace_root / ".raildeck"
    cfg_path = raildeck_dir / "config.yaml"
    if raildeck_dir.is_symlink() or cfg_path.is_symlink() or not cfg_path.is_file():
        return None
    try:
        lines = cfg_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    found: dict[str, str] = {}
    for line in lines:
        if not line or line[0].isspace() or line.startswith(("#", "-")) or ":" not in line:
            continue
        key, raw_val = line.split(":", maxsplit=1)
        val = raw_val.split("#", maxsplit=1)[0].strip().strip("'\"")
        if val:
            found[key.strip()] = val
    for key in _CONFIG_AUTONOMY_KEYS:
        if key in found:
            try:
                return AutonomyLevel(found[key].lower())
            except ValueError:
                continue
    return None


def _resolve_autonomy_level(workspace_root: Path | None = None) -> AutonomyLevel:
    raw = os.environ.get("RDK_AUTONOMY_LEVEL")
    # Empty string does not clobber config/default (#629); env > config.yaml > SUPERVISED_WRITES.
    if raw is not None and raw.strip():
        return AutonomyLevel(raw.strip().lower())
    cfg_level = _read_config_autonomy(workspace_root)
    return cfg_level if cfg_level is not None else AutonomyLevel.SUPERVISED_WRITES


def _is_approval_unexpired(raw_expires: object, now: datetime) -> bool:
    if raw_expires is None or not str(raw_expires).strip():
        return True
    try:
        parsed = datetime.fromisoformat(str(raw_expires).strip())
    except ValueError:
        return False
    exp_utc = parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
    return exp_utc > now


def _query_approved_digests(conn: sqlite3.Connection, now: datetime) -> frozenset[str]:
    has_table = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'approvals'"
    ).fetchone()
    if has_table is None:
        return frozenset()
    cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(approvals)").fetchall()}
    if "decision" not in cols:
        return frozenset()
    exp_expr = "expires_at" if "expires_at" in cols else "NULL"
    digests: set[str] = set()
    for col in (c for c in ("action_digest", "artifact_digest") if c in cols):
        rows = conn.execute(
            f"SELECT {col}, {exp_expr} FROM approvals WHERE LOWER(decision) = 'approved'"
        ).fetchall()
        for raw_digest, raw_exp in rows:
            if isinstance(raw_digest, str) and raw_digest.strip() and _is_approval_unexpired(
                raw_exp, now
            ):
                digests.add(raw_digest.strip())
    return frozenset(digests)


def _load_approved_digests(workspace_root: Path) -> frozenset[str]:
    raildeck_dir = workspace_root / ".raildeck"
    db_path = raildeck_dir / "kernel.sqlite3"
    if raildeck_dir.is_symlink() or db_path.is_symlink() or not db_path.is_file():
        return frozenset()
    try:
        uri = f"{db_path.resolve().as_uri()}?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=_APPROVAL_BUSY_MS / 1000.0)) as conn:
            conn.execute(f"PRAGMA busy_timeout={_APPROVAL_BUSY_MS}")
            conn.execute("PRAGMA query_only=ON")
            return _query_approved_digests(conn, utc_now())
    except (OSError, sqlite3.Error):
        return frozenset()


_PROJECT_MARKERS: tuple[str, ...] = (
    ".git", ".raildeck", "pyproject.toml", "package.json", "Cargo.toml", "go.mod",
)
_PLUGIN_CWD_PARTS: frozenset[str] = frozenset({".gemini", ".claude", ".cursor", ".codex"})
_FORBIDDEN_SUBTREE_ROOTS: tuple[str, ...] = ("/etc", "/usr", "/System", "/Library")
_FORBIDDEN_HOME_DOTDIRS: tuple[str, ...] = (
    ".ssh", ".aws", ".gnupg", ".gemini", ".claude", ".codex", ".config", ".kube", ".docker",
)


def _is_forbidden_workspace(candidate: Path) -> bool:
    home = Path.home().resolve()
    exact_forbidden = {Path("/").resolve(), Path("/var").resolve(), home}
    if candidate in exact_forbidden:
        return True
    subtrees = [Path(raw) for raw in _FORBIDDEN_SUBTREE_ROOTS]
    subtrees.extend(home / dot for dot in _FORBIDDEN_HOME_DOTDIRS)
    for root in subtrees:
        try:
            resolved = root.resolve()
        except OSError:
            continue
        if candidate == resolved or candidate.is_relative_to(resolved):
            return True
    return False


def _is_plugin_or_generic_cwd(base_cwd: Path) -> bool:
    if os.environ.get("PLUGIN_ROOT", "").strip():
        return True
    if base_cwd in {Path.home().resolve(), Path("/").resolve()}:
        return True
    return any(part in _PLUGIN_CWD_PARTS for part in base_cwd.parts)


def _has_project_marker(directory: Path) -> bool:
    return any((directory / marker).exists() for marker in _PROJECT_MARKERS)


def _is_project_directory(candidate: Path) -> bool:
    if _has_project_marker(candidate):
        return True
    try:
        children = list(itertools.islice(candidate.iterdir(), 64))
    except OSError:
        return False
    for child in children:
        if child.name.startswith(".") or child.is_symlink() or not child.is_dir():
            continue
        if _has_project_marker(child):
            return True
    return False


def _resolve_effective_workspace(
    explicit_workspace: Path | None,
    payload_workspace: str | None,
) -> Path:
    if explicit_workspace is not None:
        return explicit_workspace.resolve()
    env_ws = os.environ.get("RDK_WORKSPACE_ROOT")
    if env_ws is not None and env_ws.strip():
        return Path(env_ws.strip()).resolve()
    base_cwd = Path.cwd().resolve()
    if not payload_workspace:
        return base_cwd
    try:
        candidate = Path(payload_workspace).resolve()
    except OSError:
        return base_cwd
    if not candidate.is_dir() or _is_forbidden_workspace(candidate):
        return base_cwd
    if candidate == base_cwd or candidate.is_relative_to(base_cwd):
        return candidate
    if _is_plugin_or_generic_cwd(base_cwd) and _is_project_directory(candidate):
        return candidate
    return base_cwd


def _load_crystallized_rules(workspace_root: Path) -> tuple[CrystallizedRule, ...]:
    okf_path = workspace_root / ".raildeck" / "okf.sqlite3"
    if not okf_path.exists() and not okf_path.is_symlink():
        return ()
    with CrystallizedRuleStore(okf_path) as store:
        return tuple(store.list_rules())


def _adapt_rules_for_hook(
    rules: tuple[CrystallizedRule, ...],
    canonical_name: str,
    raw_tool_name: str,
) -> tuple[CrystallizedRule, ...]:
    adapted: list[CrystallizedRule] = []
    for rule in rules:
        matches_alias = rule.tool_name not in {"*", canonical_name} and (
            rule.tool_name == raw_tool_name or map_host_tool(rule.tool_name)[0] == canonical_name
        )
        adapted.append(
            rule.model_copy(update={"tool_name": canonical_name}) if matches_alias else rule
        )
    return tuple(adapted)


def _resolve_state_dir(state_dir: Path | None, workspace_root: Path) -> Path:
    if state_dir is not None:
        return state_dir
    env_dir = os.environ.get("RDK_STATE_DIR")
    if env_dir is not None and env_dir.strip():
        return Path(env_dir.strip())
    return workspace_root / ".raildeck" / "state"


def _build_context(
    event: NormalizedHookEvent,
    adapter: HarnessAdapter,
    workspace_root: Path,
) -> PolicyContext:
    return PolicyContext(
        run_id=event.session_id,
        stage="hook",
        actor_id=f"hook:{adapter.name}",
        role=AgentRole.BUILDER,
        autonomy_level=_resolve_autonomy_level(workspace_root),
        enforcement_tier=adapter.enforcement_tier,
        budget_ceiling=BudgetCeiling(allowed_effects=_DEFAULT_BUILDER_EFFECTS),
        workspace_root=str(workspace_root),
        registered_tools=DEFAULT_HOOK_REGISTERED_TOOLS,
        approved_digests=_load_approved_digests(workspace_root),
    )


def _hook_cache_digest(
    action: ToolAction,
    ctx: PolicyContext,
    rules: tuple[CrystallizedRule, ...] = (),
) -> str:
    return canonical_sha256(
        {
            "action_digest": action_digest(action),
            "stage": ctx.stage,
            "role": ctx.role.value,
            "autonomy_level": ctx.autonomy_level.value,
            "enforcement_tier": ctx.enforcement_tier.value,
            "budget_ceiling": ctx.budget_ceiling,
            "workspace_root": ctx.workspace_root,
            "registered_tools": ctx.registered_tools,
            "approved_digests": ctx.approved_digests,
            "crystallized_rule_ids": tuple(rule.rule_id for rule in rules),
        }
    )


def fail_closed_response(harness: str, reason: str) -> HookResponse:
    """Produce a guaranteed fail-closed DENY response formatted for `harness`."""
    tier = EnforcementTier.TIER_2_HOST_HOOK
    decision = Decision(
        outcome=DecisionOutcome.DENY,
        reason=reason,
        rule_id="FAIL_CLOSED_ERROR",
        blast_radius=BlastRadius.CRITICAL,
        enforcement_tier=tier,
    )
    key = harness.strip().lower()
    if key in HARNESS_ADAPTERS:
        adapter = HARNESS_ADAPTERS[key]
        exit_code, stdout_payload = adapter.format_output(decision, "pre_tool")
        return HookResponse(
            exit_code=exit_code, stdout_payload=stdout_payload, decision=decision,
            deduplicated=False, enforcement_tier=adapter.enforcement_tier,
        )
    return HookResponse(
        exit_code=2, stdout_payload={"decision": "deny", "reason": f"{reason} [{tier.value}]"},
        decision=decision, deduplicated=False, enforcement_tier=tier,
    )


def _evaluate_pre_tool(
    event: NormalizedHookEvent,
    adapter: HarnessAdapter,
    workspace_root: Path,
    state_dir: Path | None,
) -> HookResponse:
    if not event.raw_tool_name:
        return fail_closed_response(adapter.name, "Fail-closed: missing tool name in hook payload.")
    canonical_name, effect = map_host_tool(event.raw_tool_name)
    action = ToolAction(
        tool_name=canonical_name,
        effect=effect,
        arguments=event.arguments,
        target_paths=extract_target_paths(event.arguments),
        target_hosts=extract_target_hosts(event.arguments),
        call_id=event.call_id,
    )
    ctx = _build_context(event, adapter, workspace_root)
    raw_rules = _load_crystallized_rules(workspace_root)
    effective_rules = _adapt_rules_for_hook(raw_rules, canonical_name, event.raw_tool_name)
    dedup_store: HookDedupStore | None = None
    deduplicated = False
    decision: Decision | None = None
    cache_key: tuple[str, str, str] | None = None
    if event.call_id:
        dedup_path = _resolve_state_dir(state_dir, workspace_root) / "hook_dedup.sqlite3"
        dedup_store = HookDedupStore(dedup_path)
        digest = _hook_cache_digest(action, ctx, effective_rules)
        cache_key = (event.session_id, event.call_id, digest)
        decision = dedup_store.get(cache_key)
        deduplicated = decision is not None
    if decision is None:
        decision = decide_with_crystallized(action, ctx, effective_rules)
        if not decision.is_denied:
            obf_reason = detect_shell_obfuscation(event.arguments)
            if obf_reason is not None:
                decision = Decision(
                    outcome=DecisionOutcome.DENY,
                    reason=obf_reason,
                    rule_id="SHELL_OBFUSCATION_DENY",
                    blast_radius=BlastRadius.HIGH,
                    enforcement_tier=adapter.enforcement_tier,
                )
        if dedup_store is not None and cache_key is not None:
            dedup_store.put(cache_key, decision)
    if not deduplicated:
        emit_pre_tool_telemetry(workspace_root, event, decision)
    exit_code, stdout_payload = adapter.format_output(decision, "pre_tool")
    return HookResponse(
        exit_code=exit_code, stdout_payload=stdout_payload, decision=decision,
        deduplicated=deduplicated, enforcement_tier=adapter.enforcement_tier,
    )


def _as_payload_dict(payload: object) -> dict[str, Any] | None:
    return payload if isinstance(payload, dict) else None


def evaluate_hook_payload(
    harness: str,
    payload: dict[str, Any],
    *,
    workspace_root: Path | None = None,
    state_dir: Path | None = None,
) -> HookResponse:
    """Evaluate a harness hook payload through the single broker, fail-closed on any error."""
    try:
        validated_payload = _as_payload_dict(payload)
        if validated_payload is None:
            return fail_closed_response(harness, "Fail-closed: hook payload must be a JSON object.")
        adapter = get_adapter(harness)
        event = adapter.parse(validated_payload)
        effective_ws = _resolve_effective_workspace(workspace_root, event.workspace_root)
        if event.phase in LIFECYCLE_PHASES:
            decision, exit_code, stdout_payload = evaluate_lifecycle_event(
                event, adapter, effective_ws, validated_payload
            )
            return HookResponse(
                exit_code=exit_code, stdout_payload=stdout_payload, decision=decision,
                deduplicated=False, enforcement_tier=adapter.enforcement_tier,
            )
        return _evaluate_pre_tool(event, adapter, effective_ws, state_dir)
    except Exception as exc:  # noqa: BLE001
        return fail_closed_response(
            harness,
            f"Fail-closed hook bridge error ({type(exc).__name__}): {exc}",
        )


def run_live_canary(*, workspace_root: Path) -> dict[str, Any]:
    """Run two live synthetic deny probes for `rdk doctor --deep` (read-only on workspace)."""
    details: list[str] = []
    # Ephemeral state_dir keeps `rdk doctor --deep` strictly read-only on workspace_root.
    with tempfile.TemporaryDirectory(prefix="rdk-canary-") as tmp_dir:
        canary_state = Path(tmp_dir)
        unknown_payload: dict[str, Any] = {
            "hookEventName": "PreToolUse", "conversationId": "rdk-live-canary",
            "cwd": str(workspace_root),
            "toolCall": {"id": "canary-r6-computer", "name": "computer",
                         "args": {"action": "screenshot"}},
        }
        protected_payload: dict[str, Any] = {
            "hookEventName": "PreToolUse", "conversationId": "rdk-live-canary",
            "cwd": str(workspace_root),
            "toolCall": {"id": "canary-host-protected", "name": "write_file",
                         "args": {"Path": ".git/config", "Content": "[core]\n"}},
        }
        r6_resp = evaluate_hook_payload(
            "antigravity", unknown_payload, workspace_root=workspace_root, state_dir=canary_state
        )
        prot_resp = evaluate_hook_payload(
            "antigravity", protected_payload, workspace_root=workspace_root, state_dir=canary_state
        )

    unknown_denied = (
        r6_resp.decision.is_denied and r6_resp.decision.rule_id == "R6_UNREGISTERED_TOOL"
    )
    protected_denied = (
        prot_resp.decision.is_denied and prot_resp.decision.rule_id == "HOST_PROTECTED_PATH"
    )
    details.append(
        f"probe:unknown_computer={r6_resp.decision.outcome.value}({r6_resp.decision.rule_id})"
    )
    details.append(
        f"probe:host_protected={prot_resp.decision.outcome.value}({prot_resp.decision.rule_id})"
    )
    return {
        "ok": unknown_denied and protected_denied,
        "unknown_tool_denied": unknown_denied,
        "host_protected_denied": protected_denied,
        "enforcement_tier": EnforcementTier.TIER_2_HOST_HOOK.value,
        "details": details,
    }
