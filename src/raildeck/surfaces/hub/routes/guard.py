"""Auto-discovered read-only Hub JSON API route for PR Guard & Client Enforcement Matrix (L5)."""

from __future__ import annotations

import base64
import contextlib
import json
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from raildeck.governance.secrets import SecretRedactor
from raildeck.kernel.os_compat import SecurityPathError, reject_symlink_or_foreign_owner
from raildeck.surfaces.cli.guard_cmd import GUARD_PREDICATE_TYPE, verify_guard_receipt
from raildeck.surfaces.hooks.manifests import SUPPORTED_HOOK_HARNESSES, list_harness_hook_events
from raildeck.surfaces.hub.projection import read_pinned_pubkeys
from raildeck.surfaces.hub.routes import HttpRequest, HttpResponse, RouteTable, json_response
from raildeck.surfaces.setup.clients import SUPPORTED_CLIENTS

_NO_STORE = {"Cache-Control": "no-store"}
_MAX_CFG_BYTES = 256 * 1024
_PR_GATE_WORKFLOW = ".github/workflows/raildeck-pr-gate.yml"
_VERIFY_ACTION = ".github/actions/verify-attestation/action.yml"

_CLIENT_METADATA: dict[str, tuple[str, str, str]] = {
    "antigravity": (
        "Yes (exit 2 on deny, JSON decision/reason)",
        "No native SubagentStart/SubagentStop, PermissionRequest, PostToolUseFailure, or PreCompact in manifest; Tier-2 depends on host honoring exit 2.",  # noqa: E501
        "rdk guard check + .github/workflows/raildeck-pr-gate.yml + container validator.",
    ),
    "claude-code": (
        "Yes (exit 2 on deny, continue: false)",
        "Broadest native coverage, but still Tier-2 host-level; subprocesses outside hook mediation are not OS-sandboxed by hooks alone.",  # noqa: E501
        "rdk guard check + CI DSSE gate + OS/Docker sandbox for untrusted commands.",
    ),
    "codex": (
        "Yes (exit 2 on deny, continue: false)",
        "Manifest omits PostToolUseFailure and Notification; relies on Codex CLI honoring ~/.codex/hooks.json.",  # noqa: E501
        "Pair Codex OS sandbox with rdk guard check --receipt + CI PR gate.",
    ),
    "cursor": (
        "Partial (JSON-only; exit 0 permission allow/ask/deny)",
        "Pre-write file gap: installs beforeShellExecution, beforeMCPExecution, beforeReadFile, and post-hoc afterFileEdit (no native pre-write file hook). Static full MCP catalog only.",  # noqa: E501
        "Always gate diffs pre-PR with rdk guard check --allow-path and .github/workflows/raildeck-pr-gate.yml.",  # noqa: E501
    ),
    "gemini-cli": (
        "Yes (exit 2 on deny, JSON decision/reason)",
        "Manifest omits PermissionRequest, PostToolUseFailure, SubagentStart, and SubagentStop; shares ~/.gemini/settings.json; static full MCP catalog.",  # noqa: E501
        "rdk guard check + CI DSSE gate + containerized validation for untrusted runs.",
    ),
    "vscode": (
        "MCP-surface only (host-native tools not intercepted)",
        "Tier-3 advisory: hooks_path_template=None; host-native shell/file tools bypass RailDeck unless wrapped or run in an isolated sandbox.",  # noqa: E501
        "Run in isolated worktree/container + require rdk guard check --receipt + CI PR gate.",
    ),
    "windsurf": (
        "MCP-surface only (host-native tools not intercepted)",
        "Tier-3 advisory: hooks_path_template=None; host-native shell/file tools bypass RailDeck unless wrapped or run in an isolated sandbox.",  # noqa: E501
        "Run in isolated worktree/container + require rdk guard check --receipt + CI PR gate.",
    ),
    "opencode": (
        "Adapter-only (manual wiring via rdk-hook --harness opencode)",
        "Registry gap: HARNESS_ADAPTERS implements opencode, but manifests.py & clients.py have no native hook manifest path so rdk setup --with-hooks cannot auto-wire.",  # noqa: E501
        "Manually wire rdk-hook --harness opencode or enforce rdk guard check + CI PR gate.",
    ),
}


def _state_dir(hub: Any) -> Path:
    db_path = getattr(getattr(hub, "db", None), "path", None)
    return db_path.parent if isinstance(db_path, Path) else Path(hub.workspace_root) / ".raildeck"


def _workspace_git_head(workspace_root: Path) -> str | None:
    try:
        proc = subprocess.run(
            ["git", "-C", str(workspace_root), "rev-parse", "HEAD"],
            capture_output=True, check=False, timeout=2.0,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    sha = proc.stdout.decode("utf-8", errors="replace").strip()
    return sha or None


def _as_map(parent: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    val = parent.get(key)
    return val if isinstance(val, Mapping) else {}


def _decode_guard_statement(bundle: Mapping[str, Any]) -> dict[str, Any] | None:
    raw = bundle.get("payload")
    if not isinstance(raw, str) or not raw:
        return None
    try:
        stmt = json.loads(base64.b64decode(raw.encode("ascii")).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(stmt, dict) or stmt.get("predicateType") != GUARD_PREDICATE_TYPE:
        return None
    return stmt


def _verify_one_receipt(
    bundle: dict[str, Any], pinned_keys: tuple[str, ...]
) -> tuple[Any, bool, bool]:
    for pub in pinned_keys:
        res = verify_guard_receipt(bundle, pubkey_hex=pub, allow_self_signed=False)
        if res.ok:
            return res, True, False
    res = verify_guard_receipt(bundle, allow_self_signed=True)
    return res, False, bool(res.ok)


def _format_receipt_entry(
    path: Path, bundle: dict[str, Any], ctx: tuple[Path, str | None, tuple[str, ...]]
) -> dict[str, Any] | None:
    state_dir, head_sha, pinned_keys = ctx
    stmt = _decode_guard_statement(bundle)
    if stmt is None:
        return None
    pred = _as_map(stmt, "predicate")
    git_o, pol_o = _as_map(pred, "git"), _as_map(pred, "policy")
    sec_o, tst_o = _as_map(pred, "secret_scan"), _as_map(pred, "tests")
    res, pinned_ok, self_signed = _verify_one_receipt(bundle, pinned_keys)
    red = SecretRedactor()
    sha = str(res.commit_sha or git_o.get("commit_sha") or "")
    changed = [str(f) for f in git_o.get("changed_files", ()) if isinstance(f, str)]
    allowed = [str(p) for p in pol_o.get("allowed_paths", ()) if isinstance(p, str)]
    trust_label = (
        "Pinned Key" if pinned_ok
        else "Self-Signed (Unpinned Key)" if self_signed
        else "Invalid"
    )
    rel_path = path.name
    with contextlib.suppress(ValueError):
        rel_path = path.relative_to(state_dir).as_posix()
    return {
        "filename": path.name,
        "rel_path": rel_path,
        "statement_digest": str(res.statement_digest),
        "key_id": str(res.key_id),
        "verified": bool(res.ok),
        "pinned_verified": pinned_ok,
        "self_signed_only": self_signed,
        "trust_label": trust_label,
        "errors": [red.redact(e) for e in res.errors],
        "verdict": str(res.verdict or pred.get("verdict") or "unknown"),
        "commit_sha": sha,
        "base_ref": str(git_o.get("base_ref") or ""),
        "matches_workspace_head": bool(head_sha and sha and sha == head_sha),
        "changed_files_count": len(changed),
        "changed_files": changed[:100],
        "changed_files_digest": str(git_o.get("changed_files_digest") or ""),
        "allowed_paths": allowed[:100],
        "policy_all_allowed": bool(pol_o.get("all_allowed", False)),
        "secret_scan_clean": bool(sec_o.get("clean", False)),
        "secret_findings_count": int(sec_o.get("findings_count") or 0),
        "tests_verdict": str(tst_o.get("verdict") or "skipped"),
        "tests_command": red.redact(str(tst_o.get("command") or "")),
        "tests_output_sha256": str(tst_o.get("output_sha256") or ""),
        "generated_at": str(pred.get("generated_at") or ""),
    }


def _discover_guard_receipts(state_dir: Path, head_sha: str | None) -> list[dict[str, Any]]:
    pinned_keys = tuple(sorted(read_pinned_pubkeys()))
    candidates: list[Path] = []
    for sub in ("guard", "attestations"):
        d = state_dir / sub
        if d.is_dir() and not d.is_symlink():
            candidates.extend(sorted(d.glob("*.json"))[:30])
    receipts: list[dict[str, Any]] = []
    for path in candidates[:40]:
        if path.is_symlink() or not path.is_file():
            continue
        try:
            reject_symlink_or_foreign_owner(path)
            if path.stat().st_size > _MAX_CFG_BYTES:
                continue
            bundle = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, SecurityPathError):
            continue
        if not isinstance(bundle, dict):
            continue
        entry = _format_receipt_entry(path, bundle, (state_dir, head_sha, pinned_keys))
        if entry is not None:
            receipts.append(entry)
    receipts.sort(key=lambda r: (str(r["generated_at"]), str(r["filename"])), reverse=True)
    return receipts


def _inspect_guard_config(workspace_root: Path, state_dir: Path) -> dict[str, Any]:
    red = SecretRedactor()
    for path in (workspace_root / "guard.json", state_dir / "guard.json"):
        if not path.is_file() or path.is_symlink():
            continue
        try:
            reject_symlink_or_foreign_owner(path)
            if path.stat().st_size > _MAX_CFG_BYTES:
                continue
            loaded = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, SecurityPathError):
            continue
        if not isinstance(loaded, dict):
            continue
        raw_cmd = loaded.get("test_cmd")
        cmd_str = red.redact(str(raw_cmd)) if isinstance(raw_cmd, str) and raw_cmd.strip() else None
        raw_paths = loaded.get("allow_paths")
        allow_paths = [str(p) for p in raw_paths if isinstance(p, str)] if isinstance(raw_paths, list) else []  # noqa: E501
        raw_base = loaded.get("base_ref")
        return {
            "present": True,
            "path": str(path.name if path.parent == workspace_root else f".raildeck/{path.name}"),
            "allow_paths": allow_paths,
            "base_ref": str(raw_base) if isinstance(raw_base, str) and raw_base.strip() else None,
            "has_test_cmd": cmd_str is not None,
            "test_cmd": cmd_str,
        }
    return {
        "present": False, "path": None, "allow_paths": [],
        "base_ref": None, "has_test_cmd": False, "test_cmd": None,
    }


def _inspect_ci_gate(workspace_root: Path) -> dict[str, Any]:
    wf = workspace_root / _PR_GATE_WORKFLOW
    act = workspace_root / _VERIFY_ACTION
    return {
        "workflow_present": wf.is_file() and not wf.is_symlink(),
        "workflow_path": _PR_GATE_WORKFLOW,
        "action_present": act.is_file() and not act.is_symlink(),
        "action_path": _VERIFY_ACTION,
        "supported_modes": ["attest", "guard", "replay"],
    }


def build_client_enforcement_matrix() -> list[dict[str, Any]]:
    """Build live Client Enforcement Matrix from SUPPORTED_CLIENTS + SUPPORTED_HOOK_HARNESSES."""
    rows: list[dict[str, Any]] = []
    for name, spec in SUPPORTED_CLIENTS.items():
        harness = spec.hook_harness
        supports_hooks = harness is not None and harness in SUPPORTED_HOOK_HARNESSES
        events = list(list_harness_hook_events(harness)) if supports_hooks and harness else []
        pre_block, gaps, fallback = _CLIENT_METADATA.get(
            name,
            ("MCP-surface only", "No native hook manifest configured.", "Use rdk guard check + CI gate."),  # noqa: E501
        )
        rows.append({
            "name": spec.name,
            "display_name": spec.display_name,
            "enforcement_tier": spec.enforcement_tier,
            "supports_hook_install": supports_hooks,
            "hook_harness": harness,
            "native_event_count": len(events),
            "native_events": events,
            "pre_tool_blocking": pre_block,
            "default_catalog_profile": spec.default_catalog_profile,
            "known_gaps": gaps,
            "recommended_fallback": fallback,
        })
    rows.append({
        "name": "generic-mcp",
        "display_name": "Generic MCP (`rdk mcp`)",
        "enforcement_tier": "tier_3_advisory",
        "supports_hook_install": False,
        "hook_harness": None,
        "native_event_count": 0,
        "native_events": [],
        "pre_tool_blocking": "MCP-surface only (host-native shell/file tools not intercepted)",
        "default_catalog_profile": "hot-cold",
        "known_gaps": "Arbitrary MCP hosts have no hook manifest; host-native tools bypass RailDeck unless wrapped with rdk-hook or run in an isolated sandbox.",  # noqa: E501
        "recommended_fallback": "Run in isolated worktree/container + require rdk guard check --receipt + CI PR gate.",  # noqa: E501
    })
    return rows


def _compute_head_guard(
    head_sha: str | None, receipts: list[dict[str, Any]], ci_gate: Mapping[str, Any]
) -> dict[str, Any]:
    ci_present = bool(ci_gate.get("workflow_present")) or bool(ci_gate.get("action_present"))
    if not receipts:
        return {
            "status": "no_receipt", "workspace_head": head_sha, "latest_commit_sha": None,
            "matches_workspace_head": False, "verified": False, "pinned_verified": False,
            "self_signed_only": False, "verdict": None, "tests_verdict": None,
            "receipt_count": 0, "ci_gate_present": ci_present, "label": "PR Guard: No receipt",
        }
    latest = receipts[0]
    sha = str(latest["commit_sha"])
    short = sha[:7] if sha else "unknown"
    verified = bool(latest["verified"])
    pinned = bool(latest["pinned_verified"])
    matches = bool(latest["matches_workspace_head"])
    if not verified:
        status, label = "invalid", f"PR Guard: Invalid @ {short}"
    elif not matches:
        status, label = "stale", f"PR Guard: Stale ({short} != HEAD)"
    elif pinned:
        status, label = "verified_head", f"PR Guard: Verified @ {short}"
    else:
        status, label = "self_signed_head", f"PR Guard: Self-Signed @ {short}"
    return {
        "status": status, "workspace_head": head_sha, "latest_commit_sha": sha or None,
        "matches_workspace_head": matches, "verified": verified, "pinned_verified": pinned,
        "self_signed_only": bool(latest["self_signed_only"]), "verdict": latest["verdict"],
        "tests_verdict": latest["tests_verdict"], "receipt_count": len(receipts),
        "ci_gate_present": ci_present, "label": label,
    }


def summarize_head_guard(hub: Any) -> dict[str, Any]:
    """Build compact read-only HEAD guard summary for `/api/workspace/tree`."""
    ws_root = Path(hub.workspace_root).resolve()
    state_dir = _state_dir(hub)
    head_sha = _workspace_git_head(ws_root)
    receipts = _discover_guard_receipts(state_dir, head_sha)
    ci_gate = _inspect_ci_gate(ws_root)
    return _compute_head_guard(head_sha, receipts, ci_gate)


def _route_guard(hub: Any, _req: HttpRequest) -> HttpResponse:
    ws_root = Path(hub.workspace_root).resolve()
    state_dir = _state_dir(hub)
    head_sha = _workspace_git_head(ws_root)
    receipts = _discover_guard_receipts(state_dir, head_sha)
    ci_gate = _inspect_ci_gate(ws_root)
    return json_response(
        {
            "workspace_head": head_sha,
            "head_guard": _compute_head_guard(head_sha, receipts, ci_gate),
            "receipts": receipts,
            "config": _inspect_guard_config(ws_root, state_dir),
            "ci_gate": ci_gate,
            "client_enforcement_matrix": build_client_enforcement_matrix(),
        },
        headers=_NO_STORE,
    )


def register_routes(router: RouteTable) -> None:
    """Register strictly read-only `GET /api/guard` on the Hub RouteTable."""
    router.add("GET", "/api/guard", _route_guard, auth_tier="read")


__all__ = ["build_client_enforcement_matrix", "register_routes", "summarize_head_guard"]
