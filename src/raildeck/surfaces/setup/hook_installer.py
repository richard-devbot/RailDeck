"""Safe, merge-preserving, transactional global hook installer and read-only inspector."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any, Literal

from filelock import FileLock
from filelock import Timeout as FileLockTimeout

from raildeck.surfaces.hooks.manifests import (
    SUPPORTED_HOOK_HARNESSES,
    build_harness_hooks_payload,
    list_harness_hook_events,
)
from raildeck.surfaces.setup.clients import ClientSpec, resolve_hooks_path

HookActionKind = Literal["create", "update", "unchanged", "unsupported", "error"]
_LOCK_WAIT_SECONDS = 5.0
_HOOK_MARKER = "rdk-hook"
_ANTIGRAVITY_GROUP_KEY = "raildeck-policy-gate"


@dataclass(frozen=True, slots=True)
class HookInstallResult:
    """Structured outcome for planning or applying global hook setup on one client."""

    client: str
    harness: str | None
    hooks_path: str | None
    action: HookActionKind
    applied: bool
    ok: bool
    reason: str
    events_count: int
    backup_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize hook install outcome to a plain JSON-compatible dict."""
        return asdict(self)


def resolve_hook_binary(hook_binary: str | None = None) -> str:
    """Resolve the `rdk-hook` executable path (sibling bin -> PATH -> bare command)."""
    if hook_binary is not None and hook_binary.strip():
        return hook_binary.strip()
    exe_name = "rdk-hook.exe" if os.name == "nt" else "rdk-hook"
    sibling = Path(sys.executable).parent / exe_name
    try:
        if sibling.is_file():
            return str(sibling)
    except OSError:
        pass
    return shutil.which("rdk-hook") or "rdk-hook"


def _sha256_bytes(data: bytes | None) -> str | None:
    return None if data is None else hashlib.sha256(data).hexdigest()


def _is_raildeck_hook_item(item: Any) -> bool:
    if isinstance(item, str):
        return _HOOK_MARKER in item
    if not isinstance(item, Mapping):
        return False
    cmd = item.get("command")
    if isinstance(cmd, str) and _HOOK_MARKER in cmd:
        return True
    nested = item.get("hooks")
    return isinstance(nested, list) and any(_is_raildeck_hook_item(sub) for sub in nested)


def _strip_raildeck_from_item(item: Any) -> tuple[Any | None, bool]:
    if isinstance(item, str):
        return (None, True) if _HOOK_MARKER in item else (item, False)
    if not isinstance(item, Mapping):
        return item, False
    cmd = item.get("command")
    if isinstance(cmd, str) and _HOOK_MARKER in cmd:
        return None, True
    nested = item.get("hooks")
    if not isinstance(nested, list):
        return dict(item), False
    pairs = [_strip_raildeck_from_item(sub) for sub in nested]
    had_rdk = any(flag for _, flag in pairs)
    if not had_rdk:
        return dict(item), False
    kept = [rem for rem, _ in pairs if rem is not None]
    if not kept:
        return None, True
    return {**item, "hooks": kept}, True


def _merge_event_entries(existing: Any, desired: Sequence[Any]) -> list[Any]:
    if not isinstance(existing, list):
        return list(desired)
    merged: list[Any] = []
    insert_at: int | None = None
    for item in existing:
        kept, had_rdk = _strip_raildeck_from_item(item)
        if had_rdk and insert_at is None:
            insert_at = len(merged)
        if kept is not None:
            merged.append(kept)
    if insert_at is None:
        merged.extend(desired)
    else:
        merged[insert_at:insert_at] = list(desired)
    return merged


def _merge_event_map(
    existing_map: Mapping[str, Any],
    desired_map: Mapping[str, Any],
) -> dict[str, Any]:
    merged: dict[str, Any] = dict(existing_map)
    for event_name, desired_entries in desired_map.items():
        merged[event_name] = (
            _merge_event_entries(merged.get(event_name), desired_entries)
            if isinstance(desired_entries, list)
            else desired_entries
        )
    return merged


def _merge_hooks_document(
    harness: str,
    existing: Mapping[str, Any],
    payload: Mapping[str, Any],
) -> dict[str, Any]:
    merged: dict[str, Any] = dict(existing)
    if harness == "antigravity":
        existing_group = merged.get(_ANTIGRAVITY_GROUP_KEY)
        if existing_group is not None and not isinstance(existing_group, Mapping):
            raise ValueError(f"Key {_ANTIGRAVITY_GROUP_KEY!r} must be a JSON object.")
        base_group: Mapping[str, Any] = existing_group or {}
        merged[_ANTIGRAVITY_GROUP_KEY] = _merge_event_map(
            base_group, payload.get(_ANTIGRAVITY_GROUP_KEY, {})
        )
        return merged

    if harness == "cursor":
        merged.setdefault("version", payload.get("version", 1))
    existing_hooks = merged.get("hooks")
    if existing_hooks is not None and not isinstance(existing_hooks, Mapping):
        raise ValueError("Key 'hooks' must be a JSON object.")
    base_hooks: Mapping[str, Any] = existing_hooks or {}
    merged["hooks"] = _merge_event_map(base_hooks, payload.get("hooks", {}))
    return merged


def _parse_json_object(raw_bytes: bytes | None) -> dict[str, Any]:
    if raw_bytes is None:
        return {}
    text = raw_bytes.decode("utf-8")
    if not text.strip():
        return {}
    parsed = json.loads(text)
    if not isinstance(parsed, dict):
        raise ValueError("Top-level hooks config must be a JSON object.")
    return parsed


def _error_result(spec: ClientSpec, target: Path | None, reason: str) -> HookInstallResult:
    path_str = str(target) if target is not None else None
    return HookInstallResult(
        spec.name, spec.hook_harness, path_str, "error", False, False, reason, 0
    )


def _unsupported_result(spec: ClientSpec) -> HookInstallResult:
    msg = f"Client {spec.name!r} has no native global hook support."
    return HookInstallResult(spec.name, None, None, "unsupported", False, True, msg, 0)


def _validate_target(
    spec: ClientSpec, home: Path | None
) -> tuple[Path | None, HookInstallResult | None]:
    harness = spec.hook_harness
    if harness is None or harness not in SUPPORTED_HOOK_HARNESSES:
        return None, _unsupported_result(spec)
    target = resolve_hooks_path(spec, home=home)
    if target is None:
        return None, _unsupported_result(spec)
    try:
        if target.is_symlink():
            return None, _error_result(spec, target, "symlink_refused")
        if target.is_dir():
            return None, _error_result(spec, target, "target_is_directory")
    except OSError as exc:
        return None, _error_result(spec, target, f"io_error: {exc}")
    return target, None


def _compute_hook_plan(
    spec: ClientSpec,
    target: Path,
    raw_bytes: bytes | None,
    hook_binary: str | None,
) -> tuple[HookInstallResult, bytes | None]:
    harness = spec.hook_harness
    if harness is None or harness not in SUPPORTED_HOOK_HARNESSES:
        return _unsupported_result(spec), None
    try:
        existing = _parse_json_object(raw_bytes)
        payload = build_harness_hooks_payload(harness, resolve_hook_binary(hook_binary))
        merged = _merge_hooks_document(harness, existing, payload)
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return _error_result(spec, target, f"invalid_hooks_config: {exc}"), None

    rendered = (json.dumps(merged, indent=2) + "\n").encode("utf-8")
    unchanged = _sha256_bytes(raw_bytes) == _sha256_bytes(rendered)
    action: HookActionKind = (
        "unchanged" if unchanged else ("create" if raw_bytes is None else "update")
    )
    result = HookInstallResult(
        client=spec.name,
        harness=harness,
        hooks_path=str(target),
        action=action,
        applied=False,
        ok=True,
        reason="unchanged" if unchanged else "planned",
        events_count=len(list_harness_hook_events(harness)),
    )
    return result, rendered


def _atomic_write_bytes(target: Path, payload: bytes) -> None:
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", prefix=".rdk-hook-", dir=str(target.parent), delete=False
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
        tmp_path = None
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def plan_hook_setup(
    spec: ClientSpec,
    *,
    home: Path | None = None,
    hook_binary: str | None = None,
) -> HookInstallResult:
    """Dry-run global hook installation for `spec` with zero filesystem writes."""
    target, early = _validate_target(spec, home)
    if early is not None or target is None:
        return early or _unsupported_result(spec)
    try:
        raw_bytes = target.read_bytes() if target.exists() else None
    except OSError as exc:
        return _error_result(spec, target, f"io_error: {exc}")
    result, _ = _compute_hook_plan(spec, target, raw_bytes, hook_binary)
    return result


def apply_hook_setup(
    spec: ClientSpec,
    *,
    home: Path | None = None,
    hook_binary: str | None = None,
) -> HookInstallResult:
    """Install or update Raildeck global hooks transactionally with backup and lock."""
    target, early = _validate_target(spec, home)
    if early is not None or target is None:
        return early or _unsupported_result(spec)

    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        lock_path = target.with_name(f"{target.name}.rdk.lock")
        with FileLock(str(lock_path), timeout=_LOCK_WAIT_SECONDS):
            if target.is_symlink():
                return _error_result(spec, target, "symlink_refused")
            if target.is_dir():
                return _error_result(spec, target, "target_is_directory")
            cur_bytes = target.read_bytes() if target.exists() else None
            plan_result, rendered = _compute_hook_plan(spec, target, cur_bytes, hook_binary)
            if not plan_result.ok or rendered is None or plan_result.action == "unchanged":
                return plan_result

            backup_str: str | None = None
            if cur_bytes is not None:
                backup_path = target.with_name(f"{target.name}.bak")
                if backup_path.is_symlink():
                    return _error_result(spec, target, "backup_symlink_refused")
                if not backup_path.exists():
                    _atomic_write_bytes(backup_path, cur_bytes)
                backup_str = str(backup_path)
            _atomic_write_bytes(target, rendered)
            return replace(plan_result, applied=True, reason="applied", backup_path=backup_str)
    except FileLockTimeout as exc:
        return _error_result(spec, target, f"lock_timeout: {exc}")
    except OSError as exc:
        return _error_result(spec, target, f"io_error: {exc}")


def _strip_event_map(raw_map: Mapping[str, Any]) -> tuple[dict[str, Any], bool]:
    new_map: dict[str, Any] = {}
    changed = False
    for evt, items in raw_map.items():
        if not isinstance(items, list):
            new_map[evt] = items
            continue
        pairs = [_strip_raildeck_from_item(item) for item in items]
        changed = changed or any(mod for _, mod in pairs)
        kept = [cleaned for cleaned, _ in pairs if cleaned is not None]
        if kept:
            new_map[evt] = kept
    return new_map, changed


def _strip_hooks_document(harness: str, existing: Mapping[str, Any]) -> tuple[dict[str, Any], bool]:
    doc = dict(existing)
    container_key = _ANTIGRAVITY_GROUP_KEY if harness == "antigravity" else "hooks"
    raw_map = doc.get(container_key)
    if not isinstance(raw_map, Mapping):
        return doc, False
    new_map, changed = _strip_event_map(raw_map)
    if new_map:
        doc[container_key] = new_map
    else:
        doc.pop(container_key, None)
    return doc, changed


def remove_hook_setup(spec: ClientSpec, *, home: Path | None = None) -> HookInstallResult:
    """Remove Raildeck hook entries from `spec`'s global hook config under file lock."""
    target, early = _validate_target(spec, home)
    if early is not None or target is None:
        return early or _unsupported_result(spec)
    harness = spec.hook_harness
    if harness is None or not target.exists():
        return HookInstallResult(
            spec.name, harness, str(target), "unchanged", False, True, "not_present", 0,
        )
    try:
        lock_path = target.with_name(f"{target.name}.rdk.lock")
        with FileLock(str(lock_path), timeout=_LOCK_WAIT_SECONDS):
            if target.is_symlink():
                return _error_result(spec, target, "symlink_refused")
            cur_bytes = target.read_bytes()
            doc = _parse_json_object(cur_bytes)
            stripped, changed = _strip_hooks_document(harness, doc)
            if not changed:
                return HookInstallResult(
                    spec.name, harness, str(target), "unchanged", False, True, "unchanged", 0,
                )
            rendered = (json.dumps(stripped, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
            _atomic_write_bytes(target, rendered)
            return HookInstallResult(
                spec.name, harness, str(target), "update", True, True, "removed", 0,
            )
    except (FileLockTimeout, OSError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return _error_result(spec, target, f"remove_error: {exc}")


def _extract_event_maps(harness: str, data: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    if harness == "antigravity":
        return [val for val in data.values() if isinstance(val, Mapping)]
    hooks_obj = data.get("hooks")
    return [hooks_obj] if isinstance(hooks_obj, Mapping) else []


def _event_configured(event_maps: Sequence[Mapping[str, Any]], event_name: str) -> bool:
    for event_map in event_maps:
        entries = event_map.get(event_name)
        if isinstance(entries, list) and any(_is_raildeck_hook_item(item) for item in entries):
            return True
    return False


def _hooks_summary(
    hooks_path: str | None,
    expected: Sequence[str],
    missing: Sequence[str],
    *,
    supported: bool,
) -> dict[str, Any]:
    return {
        "supported": supported,
        "configured": supported and bool(expected) and not missing,
        "hooks_path": hooks_path,
        "events_configured": len(expected) - len(missing),
        "events_expected": len(expected),
        "missing_events": list(missing),
    }


def inspect_client_hooks(spec: ClientSpec, *, home: Path | None = None) -> dict[str, Any]:
    """Inspect a client's native global hook configuration strictly read-only."""
    harness = spec.hook_harness
    target = resolve_hooks_path(spec, home=home)
    if harness is None or harness not in SUPPORTED_HOOK_HARNESSES or target is None:
        return _hooks_summary(None, (), (), supported=False)

    expected = list_harness_hook_events(harness)
    try:
        if target.is_symlink() or not target.is_file():
            return _hooks_summary(str(target), expected, expected, supported=True)
        parsed = _parse_json_object(target.read_bytes())
    except OSError as exc:
        summary = _hooks_summary(str(target), expected, expected, supported=True)
        summary["error"] = f"io_error: {exc}"
        return summary
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return _hooks_summary(str(target), expected, expected, supported=True)

    event_maps = _extract_event_maps(harness, parsed)
    missing = [evt for evt in expected if not _event_configured(event_maps, evt)]
    return _hooks_summary(str(target), expected, missing, supported=True)
