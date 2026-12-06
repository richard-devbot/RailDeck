"""Pure-stdlib read-only SQLite reader for SHA-256-verified OKF crystallized rules (Layer 3)."""

from __future__ import annotations

import json
import re
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from raildeck.contracts._canonical import sha256_hex
from raildeck.contracts._enums import AgentRole, ToolEffect
from raildeck.contracts._policy_types import CrystallizedRuleRecord

_BUSY_TIMEOUT_MS = 250
_CEDAR_STR_RE = re.compile(r'"(?:\\.|[^"\\])*"')
_CEDAR_PERMIT_RE = re.compile(r"\bpermit\s*\(", flags=re.IGNORECASE)


def _require_non_empty_str(data: dict[str, Any], key: str) -> str:
    raw = data.get(key)
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"CrystallizedRule field '{key}' must be a non-empty string")
    return raw.strip()


def _validate_cedar_forbid(raw_expr: object) -> str:
    if not isinstance(raw_expr, str) or not raw_expr.strip():
        raise ValueError("cedar_forbid_expr must be a non-empty string")
    cleaned = raw_expr.strip()
    stripped = _CEDAR_STR_RE.sub('""', cleaned)
    if (
        not stripped.startswith("forbid(")
        or not stripped.endswith(";")
        or stripped.count(";") != 1
        or "permit(" in stripped.lower()
        or _CEDAR_PERMIT_RE.search(stripped) is not None
    ):
        raise ValueError("cedar_forbid_expr must be a single Cedar forbid(...); statement")
    return cleaned


def _parse_str_tuple(data: dict[str, Any], key: str) -> tuple[str, ...]:
    raw = data.get(key, ())
    if not isinstance(raw, (list, tuple)):
        raise ValueError(f"CrystallizedRule field '{key}' must be a list of strings")
    result: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise ValueError(f"CrystallizedRule field '{key}' entries must be strings")
        result.append(item)
    return tuple(result)


def _decode_rule_row(row: sqlite3.Row) -> CrystallizedRuleRecord:
    row_rule_id = str(row["rule_id"])
    payload_json = str(row["payload_json"])
    expected_sha = str(row["payload_sha256"])
    if sha256_hex(payload_json.encode("utf-8")) != expected_sha:
        raise ValueError(f"CrystallizedRule '{row_rule_id}' failed SHA-256 verification")
    try:
        data = json.loads(payload_json)
    except json.JSONDecodeError as exc:
        raise ValueError(f"CrystallizedRule '{row_rule_id}' invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"CrystallizedRule '{row_rule_id}' payload must be a JSON object")

    rule_id = _require_non_empty_str(data, "rule_id")
    if not rule_id.startswith("cryst_") or rule_id != row_rule_id:
        raise ValueError(f"CrystallizedRule ID invalid or mismatched: '{row_rule_id}'")

    raw_effect = data.get("effect")
    effect = None if raw_effect is None else ToolEffect(str(raw_effect))
    raw_role = data.get("role")
    role = None if raw_role is None else AgentRole(str(raw_role))
    cedar_expr = _validate_cedar_forbid(data.get("cedar_forbid_expr"))

    return CrystallizedRuleRecord(
        rule_id=rule_id,
        title=_require_non_empty_str(data, "title"),
        reason=_require_non_empty_str(data, "reason"),
        tool_name=_require_non_empty_str(data, "tool_name"),
        source_evidence_id=_require_non_empty_str(data, "source_evidence_id"),
        source_run_id=_require_non_empty_str(data, "source_run_id"),
        effect=effect,
        role=role,
        path_globs=_parse_str_tuple(data, "path_globs"),
        host_globs=_parse_str_tuple(data, "host_globs"),
        approved_by=_require_non_empty_str(data, "approved_by"),
        created_at=str(data.get("created_at", row["created_at"])),
        cedar_forbid_expr=cedar_expr,
    )


def read_crystallized_rules_ro(okf_db_path: Path | str) -> tuple[CrystallizedRuleRecord, ...]:
    """Read and SHA-256-verify crystallized rules from an `okf.sqlite3` file in RO mode."""
    db_path = Path(okf_db_path)
    if db_path.parent.is_symlink() or db_path.is_symlink():
        raise ValueError(f"Refusing symlinked OKF database: {db_path}")
    if not db_path.exists():
        return ()
    if not db_path.is_file():
        raise ValueError(f"OKF database path is not a regular file: {db_path}")
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=_BUSY_TIMEOUT_MS / 1000.0)) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute(f"PRAGMA busy_timeout={_BUSY_TIMEOUT_MS}")
            conn.execute("PRAGMA query_only=ON")
            has_table = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'crystallized_rules'"
            ).fetchone()
            if has_table is None:
                return ()
            rows = conn.execute(
                "SELECT rule_id, source_run_id, source_evidence_id, approved_by, "
                "payload_json, payload_sha256, created_at "
                "FROM crystallized_rules ORDER BY created_at ASC, rule_id ASC"
            ).fetchall()
    except sqlite3.Error as exc:
        raise ValueError(f"Failed reading OKF crystallized rules: {exc}") from exc
    return tuple(_decode_rule_row(row) for row in rows)


def load_crystallized_rules_fast(
    workspace_root: Path | str,
) -> tuple[CrystallizedRuleRecord, ...]:
    """Load verified DENY-only crystallized rules from `<workspace_root>/.raildeck/okf.sqlite3`."""
    ws = Path(workspace_root)
    return read_crystallized_rules_ro(ws / ".raildeck" / "okf.sqlite3")
