"""Strictly read-only host registration & live-canary diagnostics (`rdk doctor`)."""

from __future__ import annotations

import os
import shutil
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from raildeck.surfaces.setup.clients import (
    ClientSpec,
    accepted_server_names,
    detect_installed_clients,
    get_client,
    list_clients,
    resolve_config_format,
    resolve_config_path,
    resolve_plugin_config_path,
)
from raildeck.surfaces.setup.formats import ConfigFormatError, parse_config
from raildeck.surfaces.setup.hook_installer import inspect_client_hooks
from raildeck.surfaces.setup.installer import is_raildeck_owned

ClientHealthStatus = Literal[
    "ok",
    "missing",
    "invalid",
    "io_error",
    "unregistered",
    "disabled",
    "broken_binary",
    "ownership_mismatch",
    "hooks_missing",
]


@dataclass(frozen=True, slots=True)
class ClientDoctorCheck:
    """Strictly read-only verification result for one host client configuration."""

    client: str
    display_name: str
    config_path: str
    config_format: str
    server_key: str
    ok: bool
    status: ClientHealthStatus
    enforcement_tier: str
    catalog_profile: str | None
    command: str | None
    issues: tuple[str, ...]
    hooks: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize single client check to JSON-compatible dict."""
        return {
            "client": self.client,
            "display_name": self.display_name,
            "config_path": self.config_path,
            "config_format": self.config_format,
            "server_key": self.server_key,
            "ok": self.ok,
            "status": self.status,
            "enforcement_tier": self.enforcement_tier,
            "catalog_profile": self.catalog_profile,
            "command": self.command,
            "issues": list(self.issues),
            "hooks": self.hooks,
        }


@dataclass(frozen=True, slots=True)
class DoctorReport:
    """Aggregate read-only health and live-canary report."""

    ok: bool
    deep: bool
    clients: tuple[ClientDoctorCheck, ...]
    canary: dict[str, Any] | None
    issues: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize doctor report to JSON-compatible dict."""
        return {
            "ok": self.ok,
            "deep": self.deep,
            "clients": [c.to_dict() for c in self.clients],
            "canary": self.canary,
            "issues": list(self.issues),
        }


def _command_exists(command: str) -> bool:
    if not command.strip():
        return False
    if "/" in command or "\\" in command:
        path = Path(command)
        try:
            if not path.is_file():
                return False
            return True if os.name != "posix" else os.access(path, os.X_OK)
        except OSError:
            return False
    return shutil.which(command) is not None


def _is_entry_disabled(entry: Mapping[str, Any]) -> bool:
    return entry.get("disabled") is True or entry.get("enabled") is False


def _extract_profile(entry: Mapping[str, Any], client: ClientSpec) -> str:
    env = entry.get("env")
    if isinstance(env, Mapping):
        val = env.get("RDK_MCP_TOOL_CATALOG_PROFILE")
        if isinstance(val, str) and val.strip():
            return val.strip()
    return client.default_catalog_profile


def _check_failure(
    client: ClientSpec,
    target: Path,
    status: ClientHealthStatus,
    issue: str,
) -> ClientDoctorCheck:
    return ClientDoctorCheck(
        client=client.name,
        display_name=client.display_name,
        config_path=str(target),
        config_format=resolve_config_format(client, target),
        server_key=client.server_key,
        ok=False,
        status=status,
        enforcement_tier=client.enforcement_tier,
        catalog_profile=None,
        command=None,
        issues=(issue,),
        hooks=inspect_client_hooks(client),
    )


def _entry_result(
    client: ClientSpec,
    target: Path,
    entry: Mapping[str, Any],
    outcome: tuple[bool, ClientHealthStatus, tuple[str, ...]],
) -> ClientDoctorCheck:
    ok, status, issues = outcome
    return ClientDoctorCheck(
        client=client.name,
        display_name=client.display_name,
        config_path=str(target),
        config_format=resolve_config_format(client, target),
        server_key=client.server_key,
        ok=ok,
        status=status,
        enforcement_tier=client.enforcement_tier,
        catalog_profile=_extract_profile(entry, client),
        command=str(entry.get("command", "")).strip() or None,
        issues=issues,
        hooks=inspect_client_hooks(client),
    )


def _check_single_client(client: ClientSpec, target: Path) -> ClientDoctorCheck:
    effective_format = resolve_config_format(client, target)
    try:
        if not target.is_file():
            return _check_failure(client, target, "missing", f"Config file not found: {target}")
        parsed = parse_config(target.read_text(encoding="utf-8"), effective_format)
    except OSError as exc:
        return _check_failure(client, target, "io_error", f"io_error: {exc}")
    except (ConfigFormatError, UnicodeDecodeError) as exc:
        return _check_failure(client, target, "invalid", f"Invalid {effective_format}: {exc}")

    table = parsed.get(client.server_key)
    matched_name: str | None = None
    entry: Mapping[str, Any] | None = None
    if isinstance(table, Mapping):
        for candidate_name in accepted_server_names(client):
            candidate = table.get(candidate_name)
            if isinstance(candidate, Mapping):
                matched_name = candidate_name
                entry = candidate
                break
    if entry is None or matched_name is None:
        msg = f"Missing '{client.server_key}.{client.server_name}' registration."
        return _check_failure(client, target, "unregistered", msg)

    command = str(entry.get("command", "")).strip() or None
    if _is_entry_disabled(entry):
        msg = "Raildeck MCP server entry is explicitly disabled."
        return _entry_result(client, target, entry, (False, "disabled", (msg,)))
    if not is_raildeck_owned(entry):
        msg = f"Existing '{matched_name}' entry does not point to a Raildeck launcher."
        return _entry_result(client, target, entry, (False, "ownership_mismatch", (msg,)))
    if command is None or not _command_exists(command):
        msg = f"Configured Raildeck launcher binary does not exist: {command!r}"
        return _entry_result(client, target, entry, (False, "broken_binary", (msg,)))
    return _entry_result(client, target, entry, (True, "ok", ()))


def _execute_live_canary(workspace_root: Path) -> tuple[dict[str, Any], list[str]]:
    try:
        from raildeck.surfaces.hooks.bridge import run_live_canary

        canary = run_live_canary(workspace_root=workspace_root)
    except Exception as exc:
        failure: dict[str, Any] = {
            "ok": False,
            "unknown_tool_denied": False,
            "host_protected_denied": False,
            "enforcement_tier": "tier_3_advisory",
            "details": [f"Live canary execution failed: {exc}"],
        }
        return failure, [f"live_canary_error: {exc}"]

    issues: list[str] = []
    if not canary.get("ok"):
        issues.append("live_canary_failed")
    if not canary.get("unknown_tool_denied"):
        issues.append("canary_unknown_tool_not_denied")
    if not canary.get("host_protected_denied"):
        issues.append("canary_host_protected_not_denied")
    return canary, issues


def _select_clients(
    clients: Sequence[str | ClientSpec] | None,
    config_overrides: Mapping[str, Path] | None,
) -> list[ClientSpec]:
    if clients is not None:
        return [c if isinstance(c, ClientSpec) else get_client(c) for c in clients]
    if config_overrides:
        return [get_client(name) for name in config_overrides]
    detected = detect_installed_clients()
    return detected if detected else list(list_clients())


def _check_client_with_fallback(
    client: ClientSpec,
    target: Path,
    *,
    allow_plugin_fallback: bool,
) -> ClientDoctorCheck:
    primary = _check_single_client(client, target)
    if primary.ok or not allow_plugin_fallback or primary.status not in {"missing", "unregistered"}:
        return primary
    plugin_target = resolve_plugin_config_path(client)
    if plugin_target is None or plugin_target == target:
        return primary
    try:
        if not plugin_target.is_file():
            return primary
    except OSError as exc:
        return _check_failure(client, plugin_target, "io_error", f"io_error: {exc}")
    plugin_check = _check_single_client(client, plugin_target)
    if plugin_check.ok or primary.status == "missing":
        return plugin_check
    return primary


def run_doctor(
    clients: Sequence[str | ClientSpec] | None = None,
    *,
    deep: bool = False,
    workspace_root: Path | None = None,
    config_overrides: Mapping[str, Path] | None = None,
) -> DoctorReport:
    """Verify host MCP registrations read-only and optionally run live broker canary."""
    selected = _select_clients(clients, config_overrides)
    checks: list[ClientDoctorCheck] = []
    issues: list[str] = []
    for client in selected:
        has_override = bool(config_overrides and client.name in config_overrides)
        target = (
            config_overrides[client.name]
            if config_overrides and has_override
            else resolve_config_path(client)
        )
        check = _check_client_with_fallback(
            client, target, allow_plugin_fallback=not has_override
        )
        hooks_info = check.hooks or {}
        if (
            deep
            and not has_override
            and check.ok
            and client.enforcement_tier == "tier_2_host_hook"
            and hooks_info.get("supported")
            and not hooks_info.get("configured")
        ):
            missing_ev = ", ".join(hooks_info.get("missing_events") or ())
            msg = (
                f"Native host hooks not installed ({missing_ev or 'all events'}). "
                f"Run: rdk setup --client {client.name} --with-hooks"
            )
            check = ClientDoctorCheck(
                client=check.client,
                display_name=check.display_name,
                config_path=check.config_path,
                config_format=check.config_format,
                server_key=check.server_key,
                ok=False,
                status="hooks_missing",
                enforcement_tier=check.enforcement_tier,
                catalog_profile=check.catalog_profile,
                command=check.command,
                issues=(*check.issues, msg),
                hooks=check.hooks,
            )
        checks.append(check)
        if not check.ok:
            issues.append(f"{client.name}: {check.status}")

    if not checks:
        issues.append("no_clients_checked")

    canary_result: dict[str, Any] | None = None
    canary_ok = True
    if deep:
        ws = (workspace_root or Path.cwd()).resolve()
        canary_result, canary_issues = _execute_live_canary(ws)
        issues.extend(canary_issues)
        canary_ok = not canary_issues and bool(canary_result.get("ok"))

    overall_ok = bool(checks) and all(c.ok for c in checks) and canary_ok
    return DoctorReport(
        ok=overall_ok,
        deep=deep,
        clients=tuple(checks),
        canary=canary_result,
        issues=tuple(issues),
    )
