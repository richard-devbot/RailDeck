"""Transactional multi-client setup planner, applier, and rollback engine."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import sys
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

from filelock import FileLock
from filelock import Timeout as FileLockTimeout

from raildeck.surfaces.setup.clients import (
    ClientSpec,
    ConfigFormat,
    accepted_server_names,
    get_client,
    resolve_config_format,
    resolve_config_path,
)
from raildeck.surfaces.setup.formats import (
    ConfigFormatError,
    ServerPatch,
    parse_config,
    patch_config,
)
from raildeck.surfaces.setup.hook_installer import (
    HookInstallResult,
    apply_hook_setup,
    plan_hook_setup,
    remove_hook_setup,
)

ActionKind = Literal["create", "update", "unchanged", "blocked", "conflict", "error"]
_VALID_PROFILES = frozenset({"hot-cold", "full"})
_LOCK_WAIT_SECONDS = 5.0
_OWNED_BINS = frozenset({"rdk", "rdk.exe", "raildeck", "raildeck.exe"})
_WRAPPER_RUNNERS = frozenset({"uvx", "uvx.exe", "uv", "uv.exe", "pipx", "pipx.exe"})
_OWNED_PKG_RE = re.compile(
    r"^(?:raildeck(?:(?:==|>=|<=|~=|!=|@)[a-z0-9._+-]+)?|rdk)$",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class SetupOptions:
    """Options controlling transactional client setup planning and execution."""

    profile: str | None = None
    families: str | None = None
    force: bool = False
    command: str | None = None
    args: tuple[str, ...] | None = None
    home: Path | None = None
    with_hooks: bool = False
    hook_binary: str | None = None


@dataclass(frozen=True, slots=True)
class ClientActionResult:
    """Structured outcome for planning or applying Raildeck MCP setup on one client."""

    client: str
    display_name: str
    config_path: str
    config_format: str
    server_key: str
    action: ActionKind
    applied: bool
    ok: bool
    reason: str
    catalog_profile: str
    enforcement_tier: str
    pre_read_sha256: str | None = None
    post_write_sha256: str | None = None
    backup_path: str | None = None
    recovery_path: str | None = None
    planned_entry: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize action outcome to plain JSON-compatible dict."""
        return asdict(self)


@dataclass(frozen=True, slots=True)
class SetupReport:
    """Aggregate report returned by `plan_setup` and `apply_setup`."""

    ok: bool
    dry_run: bool
    results: tuple[ClientActionResult, ...]
    hook_results: tuple[HookInstallResult, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize aggregate setup report to plain JSON-compatible dict."""
        return {
            "ok": self.ok,
            "dry_run": self.dry_run,
            "results": [item.to_dict() for item in self.results],
            "hook_results": [item.to_dict() for item in self.hook_results],
        }


def _sha256_bytes(data: bytes | None) -> str | None:
    return None if data is None else hashlib.sha256(data).hexdigest()


def _resolve_launcher(options: SetupOptions) -> tuple[str, list[str]]:
    if options.command is not None:
        args = list(options.args) if options.args is not None else ["mcp", "--transport", "stdio"]
        return options.command, args
    exe_dir = Path(sys.executable).parent
    for name in ("rdk", "rdk.exe"):
        candidate = exe_dir / name
        if candidate.is_file():
            return str(candidate), ["mcp", "--transport", "stdio"]
    found = shutil.which("rdk")
    if found:
        return found, ["mcp", "--transport", "stdio"]
    return sys.executable, ["-m", "raildeck.surfaces.cli.app", "mcp", "--transport", "stdio"]


def _basename_lower(raw: str) -> str:
    return raw.strip().replace("\\", "/").rsplit("/", 1)[-1].lower()


def _wrapper_targets_raildeck(args: list[str]) -> bool:
    idx = 0
    while idx < len(args):
        tok = args[idx]
        low = tok.lower()
        if low in {"run", "tool"}:
            idx += 1
            continue
        if low == "--from" and idx + 1 < len(args):
            return bool(_OWNED_PKG_RE.match(args[idx + 1]))
        if low.startswith("--from="):
            return bool(_OWNED_PKG_RE.match(tok.split("=", 1)[1]))
        if tok.startswith("-"):
            idx += 1
            continue
        return bool(_OWNED_PKG_RE.match(tok))
    return False


def is_raildeck_owned(entry: Mapping[str, Any]) -> bool:
    """Return True iff an existing MCP server entry proves exact Raildeck ownership."""
    cmd_base = _basename_lower(str(entry.get("command", "")))
    if cmd_base in _OWNED_BINS:
        return True
    raw_args = entry.get("args")
    if not isinstance(raw_args, list):
        return False
    args = [str(item).strip() for item in raw_args]
    for idx, tok in enumerate(args):
        if tok == "-m" and idx + 1 < len(args):
            mod = args[idx + 1].lower()
            if mod == "raildeck" or mod.startswith("raildeck."):
                return True
    if cmd_base in _WRAPPER_RUNNERS:
        return _wrapper_targets_raildeck(args)
    return any(_basename_lower(arg) in _OWNED_BINS for arg in args) and any(
        arg.lower() == "mcp" for arg in args
    )


def _merge_rdk_env(
    client: ClientSpec,
    existing: Mapping[str, Any] | None,
    options: SetupOptions,
) -> tuple[dict[str, str], str]:
    env: dict[str, str] = {}
    if isinstance(existing, Mapping) and isinstance(existing.get("env"), Mapping):
        for key, val in existing["env"].items():
            # Preserve existing non-empty RDK_* overrides; drop empty strings (#629).
            if (
                isinstance(key, str)
                and key.startswith("RDK_")
                and isinstance(val, str)
                and val.strip()
            ):
                env[key] = val
    if options.profile is not None:
        if options.profile not in _VALID_PROFILES:
            raise ValueError(f"Unsupported catalog profile: {options.profile!r}")
        profile = options.profile
    elif env.get("RDK_MCP_TOOL_CATALOG_PROFILE") in _VALID_PROFILES:
        profile = env["RDK_MCP_TOOL_CATALOG_PROFILE"]
    else:
        profile = client.default_catalog_profile
    env["RDK_MCP_TOOL_CATALOG_PROFILE"] = profile
    env.setdefault("RDK_MCP_OUTPUT_SCHEMA_PROFILE", "off")
    if options.families is not None:
        cleaned = ",".join(part.strip() for part in options.families.split(",") if part.strip())
        if cleaned:
            env["RDK_MCP_TOOL_FAMILIES"] = cleaned
    elif profile == "full" and "RDK_MCP_TOOL_FAMILIES" not in env and client.default_families:
        env["RDK_MCP_TOOL_FAMILIES"] = ",".join(client.default_families)
    return env, profile


def _status_result(
    client: ClientSpec,
    target: Path,
    status: tuple[ActionKind, str],
    pre_sha: str | None,
) -> ClientActionResult:
    action, reason = status
    return ClientActionResult(
        client=client.name,
        display_name=client.display_name,
        config_path=str(target),
        config_format=resolve_config_format(client, target),
        server_key=client.server_key,
        action=action,
        applied=False,
        ok=False,
        reason=reason,
        catalog_profile=client.default_catalog_profile,
        enforcement_tier=client.enforcement_tier,
        pre_read_sha256=pre_sha,
    )


def _compute_client_plan(
    client: ClientSpec,
    target: Path,
    raw_bytes: bytes | None,
    options: SetupOptions,
) -> tuple[ClientActionResult, str | None]:
    pre_sha = _sha256_bytes(raw_bytes)
    effective_format = resolve_config_format(client, target)
    try:
        text = raw_bytes.decode("utf-8") if raw_bytes is not None else None
        parsed = parse_config(text, effective_format) if text is not None else {}
    except (ConfigFormatError, UnicodeDecodeError) as exc:
        return _status_result(client, target, ("error", f"invalid_config: {exc}"), pre_sha), None

    table = parsed.get(client.server_key)
    existing: Mapping[str, Any] | None = None
    target_server_name = client.server_name
    if table is not None and not isinstance(table, dict):
        msg = f"invalid_config: {client.server_key!r} is not a mapping"
        return _status_result(client, target, ("error", msg), pre_sha), None
    if isinstance(table, dict):
        matched_name = next((name for name in accepted_server_names(client) if name in table), None)
        if matched_name is not None:
            candidate = table[matched_name]
            owned = isinstance(candidate, Mapping) and is_raildeck_owned(candidate)
            if not owned and not options.force:
                return _status_result(
                    client, target, ("blocked", "ownership_mismatch"), pre_sha
                ), None
            target_server_name = matched_name
            if isinstance(candidate, Mapping):
                existing = candidate

    command, args = _resolve_launcher(options)
    env, profile = _merge_rdk_env(client, existing, options)
    entry: dict[str, Any] = {"command": command, "args": args, "env": env}
    try:
        patch = ServerPatch(client.server_key, entry, server_name=target_server_name)
        updated = patch_config(text, effective_format, patch)
    except ConfigFormatError as exc:
        return _status_result(client, target, ("error", f"invalid_config: {exc}"), pre_sha), None

    unchanged = text is not None and updated == text
    action: ActionKind = "unchanged" if unchanged else ("create" if raw_bytes is None else "update")
    result = ClientActionResult(
        client=client.name,
        display_name=client.display_name,
        config_path=str(target),
        config_format=effective_format,
        server_key=client.server_key,
        action=action,
        applied=False,
        ok=True,
        reason="unchanged" if unchanged else "planned",
        catalog_profile=profile,
        enforcement_tier=client.enforcement_tier,
        pre_read_sha256=pre_sha,
        planned_entry=entry,
    )
    return result, updated


def _write_temp_synced(parent: Path, payload: bytes) -> Path:
    fd, tmp_name = tempfile.mkstemp(prefix=".rdk-tmp-", dir=str(parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise
    return Path(tmp_name)


def _atomic_create_exclusive(target: Path, payload: bytes) -> None:
    tmp_path = _write_temp_synced(target.parent, payload)
    try:
        try:
            os.link(tmp_path, target)
        except FileExistsError:
            raise
        except OSError:
            # Fallback for filesystems that disallow hard links.
            fd = os.open(str(target), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
    finally:
        tmp_path.unlink(missing_ok=True)


def _write_dual_backups(target: Path, raw_bytes: bytes, digest: str) -> tuple[Path, Path]:
    backup_path = target.with_name(f"{target.name}.backup")
    recovery_path = target.with_name(f"{target.name}.backup.{digest[:12]}.recovery")
    if not backup_path.exists():
        os.replace(_write_temp_synced(target.parent, raw_bytes), backup_path)
    os.replace(_write_temp_synced(target.parent, raw_bytes), recovery_path)
    return backup_path, recovery_path


def _check_target_kind(client: ClientSpec, target: Path) -> ClientActionResult | None:
    if target.is_symlink():
        return _status_result(client, target, ("error", "symlink_refused"), None)
    if target.is_dir():
        return _status_result(client, target, ("error", "target_is_directory"), None)
    return None


def _plan_single_client(
    client: ClientSpec,
    target: Path,
    options: SetupOptions,
) -> ClientActionResult:
    try:
        early = _check_target_kind(client, target)
        if early is not None:
            return early
        raw_bytes = target.read_bytes() if target.exists() else None
    except OSError as exc:
        return _status_result(client, target, ("error", f"io_error: {exc}"), None)
    return _compute_client_plan(client, target, raw_bytes, options)[0]


def _apply_under_lock(
    client: ClientSpec,
    target: Path,
    options: SetupOptions,
    baseline_sha: str | None,
) -> ClientActionResult:
    early = _check_target_kind(client, target)
    if early is not None:
        return early
    cur_bytes = target.read_bytes() if target.exists() else None
    cur_sha = _sha256_bytes(cur_bytes)
    if cur_sha != baseline_sha:
        return _status_result(client, target, ("conflict", "conflict"), cur_sha)

    plan_result, updated_text = _compute_client_plan(client, target, cur_bytes, options)
    if not plan_result.ok or updated_text is None or plan_result.action == "unchanged":
        return plan_result

    payload = updated_text.encode("utf-8")
    backup_str = recovery_str = None
    if cur_bytes is not None and cur_sha is not None:
        b_path, r_path = _write_dual_backups(target, cur_bytes, cur_sha)
        backup_str, recovery_str = str(b_path), str(r_path)
        os.replace(_write_temp_synced(target.parent, payload), target)
    else:
        try:
            _atomic_create_exclusive(target, payload)
        except FileExistsError:
            return _status_result(client, target, ("conflict", "conflict"), cur_sha)

    return ClientActionResult(
        client=client.name,
        display_name=client.display_name,
        config_path=str(target),
        config_format=plan_result.config_format,
        server_key=client.server_key,
        action=plan_result.action,
        applied=True,
        ok=True,
        reason="applied",
        catalog_profile=plan_result.catalog_profile,
        enforcement_tier=client.enforcement_tier,
        pre_read_sha256=cur_sha,
        post_write_sha256=_sha256_bytes(payload),
        backup_path=backup_str,
        recovery_path=recovery_str,
        planned_entry=plan_result.planned_entry,
    )


def _apply_single_client(
    client: ClientSpec,
    target: Path,
    options: SetupOptions,
    expected_info: tuple[bool, str | None],
) -> ClientActionResult:
    has_expected, expected_sha = expected_info
    pre_sha: str | None = None
    try:
        early = _check_target_kind(client, target)
        if early is not None:
            return early
        pre_bytes = target.read_bytes() if target.exists() else None
        pre_sha = _sha256_bytes(pre_bytes)
        baseline_sha = expected_sha if has_expected else pre_sha

        target.parent.mkdir(parents=True, exist_ok=True)
        lock_path = target.with_name(f"{target.name}.rdk.lock")
        with FileLock(str(lock_path), timeout=_LOCK_WAIT_SECONDS):
            return _apply_under_lock(client, target, options, baseline_sha)
    except FileLockTimeout as exc:
        return _status_result(client, target, ("error", f"lock_timeout: {exc}"), pre_sha)
    except OSError as exc:
        return _status_result(client, target, ("error", f"io_error: {exc}"), pre_sha)


def _normalize_clients(clients: Sequence[str | ClientSpec]) -> list[ClientSpec]:
    return [c if isinstance(c, ClientSpec) else get_client(c) for c in clients]


def _target_path(
    client: ClientSpec,
    options: SetupOptions,
    config_overrides: Mapping[str, Path] | None,
) -> Path:
    if config_overrides and client.name in config_overrides:
        return config_overrides[client.name]
    return resolve_config_path(client, home=options.home)


def plan_setup(
    clients: Sequence[str | ClientSpec],
    *,
    options: SetupOptions | None = None,
    config_overrides: Mapping[str, Path] | None = None,
) -> SetupReport:
    """Dry-run multi-client setup with zero filesystem writes."""
    opts = options or SetupOptions()
    normalized = _normalize_clients(clients)
    results = [
        _plan_single_client(client, _target_path(client, opts, config_overrides), opts)
        for client in normalized
    ]
    hook_results = (
        tuple(
            plan_hook_setup(client, home=opts.home, hook_binary=opts.hook_binary)
            for client in normalized
        )
        if opts.with_hooks
        else ()
    )
    overall_ok = all(r.ok for r in results) and all(h.ok for h in hook_results)
    return SetupReport(
        ok=overall_ok,
        dry_run=True,
        results=tuple(results),
        hook_results=hook_results,
    )


def apply_setup(
    clients: Sequence[str | ClientSpec],
    *,
    options: SetupOptions | None = None,
    config_overrides: Mapping[str, Path] | None = None,
    expected_hashes: Mapping[str, str | None] | None = None,
) -> SetupReport:
    """Apply transactional, lock-guarded, backup-protected multi-client setup."""
    opts = options or SetupOptions()
    normalized = _normalize_clients(clients)
    results: list[ClientActionResult] = []
    for client in normalized:
        target = _target_path(client, opts, config_overrides)
        has_expected = expected_hashes is not None and client.name in expected_hashes
        expected_sha = expected_hashes[client.name] if has_expected and expected_hashes else None
        results.append(_apply_single_client(client, target, opts, (has_expected, expected_sha)))
    hook_results = (
        tuple(
            apply_hook_setup(client, home=opts.home, hook_binary=opts.hook_binary)
            for client in normalized
        )
        if opts.with_hooks
        else ()
    )
    overall_ok = all(r.ok for r in results) and all(h.ok for h in hook_results)
    return SetupReport(
        ok=overall_ok,
        dry_run=False,
        results=tuple(results),
        hook_results=hook_results,
    )


def _strip_mcp_bytes(
    client: ClientSpec, raw_bytes: bytes, effective_format: ConfigFormat
) -> bytes | None:
    import json as _json

    if effective_format == "toml":
        text = raw_bytes.decode("utf-8")
        cleaned = re.sub(r"(?ms)^\[mcp_servers\.raildeck[^\]]*\]\n(?:(?!^\[).*\n?)*", "", text)
        return None if cleaned == text else cleaned.encode("utf-8")
    parsed = parse_config(raw_bytes.decode("utf-8"), effective_format)
    table = parsed.get(client.server_key)
    if not isinstance(table, dict):
        return None
    owned = [
        name for name in accepted_server_names(client)
        if name in table and isinstance(table[name], Mapping) and is_raildeck_owned(table[name])
    ]
    if not owned:
        return None
    for name in owned:
        del table[name]
    return (_json.dumps(parsed, indent=2) + "\n").encode("utf-8")


def _remove_single_client(client: ClientSpec, target: Path) -> ClientActionResult:
    if not target.exists():
        return _status_result(client, target, ("unchanged", "not_present"), None)
    if target.is_symlink():
        return _status_result(client, target, ("error", "symlink_refused"), None)
    lock_path = target.with_name(f"{target.name}.rdk.lock")
    try:
        with FileLock(str(lock_path), timeout=_LOCK_WAIT_SECONDS):
            raw_bytes = target.read_bytes()
            pre_sha = _sha256_bytes(raw_bytes)
            effective_format = resolve_config_format(client, target)
            updated_bytes = _strip_mcp_bytes(client, raw_bytes, effective_format)
            if updated_bytes is None:
                return _status_result(client, target, ("unchanged", "unchanged"), pre_sha)
            os.replace(_write_temp_synced(target.parent, updated_bytes), target)
            return ClientActionResult(
                client=client.name, display_name=client.display_name, config_path=str(target),
                config_format=effective_format, server_key=client.server_key, action="update",
                applied=True, ok=True, reason="removed",
                catalog_profile=client.default_catalog_profile,
                enforcement_tier=client.enforcement_tier,
                pre_read_sha256=pre_sha, post_write_sha256=_sha256_bytes(updated_bytes),
            )
    except (FileLockTimeout, ConfigFormatError, OSError, UnicodeDecodeError) as exc:
        return _status_result(client, target, ("error", f"remove_error: {exc}"), None)


def remove_setup(
    clients: Sequence[str | ClientSpec],
    *,
    options: SetupOptions | None = None,
    config_overrides: Mapping[str, Path] | None = None,
) -> SetupReport:
    """Remove Raildeck MCP entries and global hooks for the selected clients."""
    opts = options or SetupOptions()
    normalized = _normalize_clients(clients)
    results = [
        _remove_single_client(client, _target_path(client, opts, config_overrides))
        for client in normalized
    ]
    hook_results = tuple(remove_hook_setup(client, home=opts.home) for client in normalized)
    overall_ok = all(r.ok for r in results) and all(h.ok for h in hook_results)
    return SetupReport(
        ok=overall_ok, dry_run=False, results=tuple(results), hook_results=hook_results,
    )


def rollback_setup(backup_path: Path, target_path: Path) -> dict[str, Any]:
    """Restore a client config atomically from a `.backup` or `.recovery` snapshot."""
    if backup_path.is_symlink() or not backup_path.is_file():
        raise FileNotFoundError(f"Backup snapshot not found or invalid: {backup_path}")
    target_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = target_path.with_name(f"{target_path.name}.rdk.lock")
    with FileLock(str(lock_path), timeout=_LOCK_WAIT_SECONDS):
        raw_bytes = backup_path.read_bytes()
        os.replace(_write_temp_synced(target_path.parent, raw_bytes), target_path)
    return {
        "ok": True,
        "restored_from": str(backup_path),
        "target_path": str(target_path),
        "sha256": _sha256_bytes(raw_bytes),
    }
