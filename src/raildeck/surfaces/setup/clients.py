"""Declarative registry of supported coding-agent MCP clients."""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Literal

ConfigFormat = Literal["json", "jsonc", "toml", "yaml"]
CatalogProfile = Literal["hot-cold", "full"]
EnforcementTierValue = Literal["tier_1_kernel", "tier_2_host_hook", "tier_3_advisory"]

DEFAULT_STATIC_FAMILIES: tuple[str, ...] = (
    "core",
    "workflow",
    "evidence",
    "verification",
)


@dataclass(frozen=True, slots=True)
class ClientSpec:
    """Single declarative configuration contract for a supported host client."""

    name: str
    display_name: str
    config_path_template: str
    config_format: ConfigFormat
    server_key: str
    default_catalog_profile: CatalogProfile
    default_families: tuple[str, ...]
    enforcement_tier: EnforcementTierValue
    skill_dir_template: str
    detect_marker_template: str
    server_name: str = "raildeck"
    legacy_server_names: tuple[str, ...] = ()
    hooks_path_template: str | None = None
    hook_harness: str | None = None
    plugin_config_path_template: str | None = None


_CLIENT_SPECS: tuple[ClientSpec, ...] = (
    ClientSpec(
        name="antigravity",
        display_name="Antigravity",
        config_path_template="~/.gemini/antigravity/mcp_config.json",
        config_format="json",
        server_key="mcpServers",
        default_catalog_profile="hot-cold",
        default_families=(),
        enforcement_tier="tier_2_host_hook",
        skill_dir_template="~/.gemini/config/skills/raildeck",
        detect_marker_template="~/.gemini/antigravity",
        server_name="raildeck-mcp",
        legacy_server_names=("raildeck",),
        hooks_path_template="~/.gemini/config/plugins/raildeck/hooks.json",
        hook_harness="antigravity",
        plugin_config_path_template="~/.gemini/config/plugins/raildeck/mcp_config.json",
    ),
    ClientSpec(
        name="claude-code",
        display_name="Claude Code",
        config_path_template="~/.claude.json",
        config_format="json",
        server_key="mcpServers",
        default_catalog_profile="hot-cold",
        default_families=(),
        enforcement_tier="tier_2_host_hook",
        skill_dir_template="~/.claude/skills/raildeck",
        detect_marker_template="~/.claude",
        hooks_path_template="~/.claude/settings.json",
        hook_harness="claude-code",
    ),
    ClientSpec(
        name="codex",
        display_name="Codex",
        config_path_template="~/.codex/config.toml",
        config_format="toml",
        server_key="mcp_servers",
        default_catalog_profile="hot-cold",
        default_families=(),
        enforcement_tier="tier_2_host_hook",
        skill_dir_template="~/.codex/skills/raildeck",
        detect_marker_template="~/.codex",
        hooks_path_template="~/.codex/hooks.json",
        hook_harness="codex",
    ),
    ClientSpec(
        name="cursor",
        display_name="Cursor",
        config_path_template="~/.cursor/mcp.json",
        config_format="json",
        server_key="mcpServers",
        default_catalog_profile="full",
        default_families=DEFAULT_STATIC_FAMILIES,
        enforcement_tier="tier_2_host_hook",
        skill_dir_template="~/.cursor/skills/raildeck",
        detect_marker_template="~/.cursor",
        hooks_path_template="~/.cursor/hooks.json",
        hook_harness="cursor",
    ),
    ClientSpec(
        name="gemini-cli",
        display_name="Gemini CLI",
        config_path_template="~/.gemini/settings.json",
        config_format="json",
        server_key="mcpServers",
        default_catalog_profile="full",
        default_families=DEFAULT_STATIC_FAMILIES,
        enforcement_tier="tier_2_host_hook",
        skill_dir_template="~/.gemini/skills/raildeck",
        detect_marker_template="~/.gemini/settings.json",
        hooks_path_template="~/.gemini/settings.json",
        hook_harness="gemini-cli",
    ),
    ClientSpec(
        name="vscode",
        display_name="VS Code",
        config_path_template="~/.config/Code/User/mcp.json",
        config_format="jsonc",
        server_key="servers",
        default_catalog_profile="hot-cold",
        default_families=(),
        enforcement_tier="tier_3_advisory",
        skill_dir_template="~/.vscode/skills/raildeck",
        detect_marker_template="~/.vscode",
    ),
    ClientSpec(
        name="windsurf",
        display_name="Windsurf",
        config_path_template="~/.codeium/windsurf/mcp_config.json",
        config_format="json",
        server_key="mcpServers",
        default_catalog_profile="full",
        default_families=DEFAULT_STATIC_FAMILIES,
        enforcement_tier="tier_3_advisory",
        skill_dir_template="~/.codeium/windsurf/skills/raildeck",
        detect_marker_template="~/.codeium/windsurf",
    ),
    ClientSpec(
        name="opencode",
        display_name="OpenCode",
        config_path_template="~/.config/opencode/opencode.jsonc",
        config_format="jsonc",
        server_key="mcp",
        default_catalog_profile="full",
        default_families=DEFAULT_STATIC_FAMILIES,
        enforcement_tier="tier_3_advisory",
        skill_dir_template="~/.config/opencode/skills/raildeck",
        detect_marker_template="~/.config/opencode",
    ),
)

SUPPORTED_CLIENTS: Mapping[str, ClientSpec] = MappingProxyType(
    {spec.name: spec for spec in _CLIENT_SPECS}
)


def _expand_template(template: str, home: Path | None = None) -> Path:
    if template.startswith("~/"):
        base = Path.home() if home is None else home
        return base / template[2:]
    return Path(template).expanduser()


def get_client(name: str) -> ClientSpec:
    """Return a ClientSpec by canonical client name or raise KeyError."""
    normalized = name.strip().lower()
    if normalized not in SUPPORTED_CLIENTS:
        known = ", ".join(SUPPORTED_CLIENTS)
        raise KeyError(f"Unknown client {name!r}. Supported clients: {known}")
    return SUPPORTED_CLIENTS[normalized]


def list_clients() -> tuple[ClientSpec, ...]:
    """Return all supported clients in deterministic declaration order."""
    return _CLIENT_SPECS


def accepted_server_names(client: ClientSpec) -> tuple[str, ...]:
    """Return canonical + legacy accepted MCP server entry names for `client`."""
    names: list[str] = [client.server_name]
    for legacy in client.legacy_server_names:
        if legacy not in names:
            names.append(legacy)
    return tuple(names)


def resolve_config_format(client: ClientSpec, target: Path) -> ConfigFormat:
    """Resolve effective config format, honoring explicit file extension overrides."""
    suffix = target.suffix.lower()
    if suffix in {".yaml", ".yml"}:
        return "yaml"
    if suffix == ".toml":
        return "toml"
    if suffix == ".jsonc":
        return "jsonc"
    return client.config_format


def resolve_config_path(
    client: ClientSpec,
    home: Path | None = None,
    *,
    platform: str | None = None,
    appdata: str | None = None,
) -> Path:
    """Expand a client's OS-specific config path template against home (default: user home)."""
    if client.name == "vscode":
        plat = (platform or sys.platform).lower()
        base = Path.home() if home is None else home
        if plat == "darwin":
            return base / "Library" / "Application Support" / "Code" / "User" / "mcp.json"
        if plat.startswith("win"):
            if appdata is not None:
                return Path(appdata) / "Code" / "User" / "mcp.json"
            if home is not None:
                return home / "AppData" / "Roaming" / "Code" / "User" / "mcp.json"
            env_appdata = os.environ.get("APPDATA")
            if env_appdata:
                return Path(env_appdata) / "Code" / "User" / "mcp.json"
            return base / "AppData" / "Roaming" / "Code" / "User" / "mcp.json"
        return base / ".config" / "Code" / "User" / "mcp.json"
    return _expand_template(client.config_path_template, home=home)


def resolve_skill_dir(client: ClientSpec, home: Path | None = None) -> Path:
    """Expand a client's skill directory template against home."""
    return _expand_template(client.skill_dir_template, home=home)


def resolve_hooks_path(spec: ClientSpec, *, home: Path | None = None) -> Path | None:
    """Expand a client's native global hooks path template, or return None if unsupported."""
    if spec.hooks_path_template is None:
        return None
    return _expand_template(spec.hooks_path_template, home=home)


def resolve_plugin_config_path(spec: ClientSpec, *, home: Path | None = None) -> Path | None:
    """Expand a client's global plugin MCP config path template, or return None."""
    if spec.plugin_config_path_template is None:
        return None
    return _expand_template(spec.plugin_config_path_template, home=home)


def _safe_exists(path: Path) -> bool:
    """Return True if `path` exists; return False on `OSError` (e.g. `PermissionError`)."""
    try:
        return path.exists()
    except OSError:
        return False


def _safe_is_file(path: Path) -> bool:
    """Return True if `path` is a regular file; return False on `OSError`."""
    try:
        return path.is_file()
    except OSError:
        return False


def _has_existing_subroot(path: Path, base: Path) -> bool:
    """Return True when an ancestor strictly below `base` exists (e.g. `chmod 000` host dir)."""
    cur = path.parent
    while cur != base and cur != cur.parent:
        if _safe_exists(cur):
            return True
        cur = cur.parent
    return False


def _path_present_or_locked(path: Path, base: Path) -> bool:
    """Return True if `path` exists or its host subdir below `base` exists but is unreadable."""
    try:
        return path.exists()
    except OSError:
        return _has_existing_subroot(path, base)


def detect_installed_clients(home: Path | None = None) -> list[ClientSpec]:
    """Detect clients whose config file, plugin config, or host marker exists."""
    base = Path.home() if home is None else home
    detected: list[ClientSpec] = []
    for client in _CLIENT_SPECS:
        cfg_path = resolve_config_path(client, home=home)
        marker_path = _expand_template(client.detect_marker_template, home=home)
        plugin_cfg = resolve_plugin_config_path(client, home=home)
        has_plugin = plugin_cfg is not None and _path_present_or_locked(plugin_cfg, base)
        if (
            _path_present_or_locked(cfg_path, base)
            or _path_present_or_locked(marker_path, base)
            or has_plugin
        ):
            detected.append(client)
    return detected
