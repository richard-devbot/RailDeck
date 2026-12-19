#!/usr/bin/env python3
"""Compile single-source SKILL.md and generate thin multi-harness plugin manifests."""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SOURCE_SKILL_REL = Path(".agents/skills/raildeck/SKILL.md")
PLUGINS_REL = Path("plugins")


def _load_hooks_builder() -> Callable[..., dict[str, Any]]:
    src_dir = str(REPO_ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    try:
        from raildeck.surfaces.hooks.manifests import build_harness_hooks_payload

        return build_harness_hooks_payload
    except ImportError:
        manifests_path = REPO_ROOT / "src" / "raildeck" / "surfaces" / "hooks" / "manifests.py"
        spec = importlib.util.spec_from_file_location("_raildeck_hook_manifests", manifests_path)
        if spec is None or spec.loader is None:
            raise ImportError(f"Unable to load hook manifests from {manifests_path}") from None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        builder: Callable[..., dict[str, Any]] = module.build_harness_hooks_payload
        return builder


build_harness_hooks_payload = _load_hooks_builder()

REPO_URL = "https://github.com/richard-devbot/raildeck"
DESCRIPTION = (
    "Responsible Harness Agent-OS for Agentic Auto-SDLC with Hot/Cold "
    "progressive MCP discovery and default-deny governance."
)
KEYWORDS = ["raildeck", "agent-os", "sdlc", "governance", "mcp-server"]
HOT_COLD_ENV = {
    "RDK_MCP_TOOL_CATALOG_PROFILE": "hot-cold",
    "RDK_MCP_OUTPUT_SCHEMA_PROFILE": "off",
}
STATIC_FULL_ENV = {
    "RDK_MCP_TOOL_CATALOG_PROFILE": "full",
    "RDK_MCP_TOOL_FAMILIES": "core,workflow,evidence,verification",
    "RDK_MCP_OUTPUT_SCHEMA_PROFILE": "off",
}

ANTIGRAVITY_RULES_MD = (
    "# Raildeck Governance Rules\n\n"
    "- Route all side effects through Raildeck's default-deny PolicyBroker "
    "(`rdk-hook` / MCP).\n"
    "- Use `discover_tools` to load cold MCP tools on demand; handle `-32602` "
    "unloaded-tool errors by calling `discover_tools(names=[...])` before retrying.\n"
    "- Load stage playbooks and skills JIT via `raildeck://playbook/...` MCP resources "
    "or cold tools (`get_stage_playbook`, `discover_skills`, `get_skill_playbook`); "
    "builders never access validator rubrics.\n"
    "- Never attempt human-only governance mutations (`approve_gate`, `reject_gate`, "
    "`relax_policy`, `elevate_autonomy`, `force_override`, `authorize_secret`).\n"
    "- Never modify `HOST_PROTECTED` paths (`.git/**`, `.github/workflows/**`, "
    "policy registries, or credential stores).\n"
    "- For evidence payloads over 32 KiB, inspect pages via `inspect_evidence_view` "
    "or `raildeck://evidence/<id>` instead of echoing raw dumps.\n"
)

JIT_PLAYBOOKS_SECTION_MD = (
    "\n## 5. JIT Stage Playbooks, Cognitive Lenses & Domain Skills\n\n"
    "- Read `playbook_uri`, `recommended_lens_uris`, and `recommended_skill_uris` from "
    "`run_status`, `task_detail`, or `get_stage_playbook`, then pull them JIT via MCP "
    "`resources/read` (`raildeck://playbook/stage/<id>`, `raildeck://playbook/lens/<id>`, "
    "`raildeck://skill/<id>`).\n"
    "- Load cold playbook tools on demand via `discover_tools(names=[\"get_stage_playbook\", "
    "\"discover_skills\", \"get_skill_playbook\"])` while keeping upfront context minimal.\n"
    "- Builders never receive independent validator rubrics (`#483` isolation); only "
    "validator roles may inspect stage rubrics.\n"
    "- Inspect playbooks, Cognitive Lenses, and optional `raildeck-packs` from CLI via "
    "`rdk playbook list`, `rdk playbook lenses`, `rdk playbook show <id>`, and "
    "`rdk packs search <query>`.\n"
)


def _json_bytes(payload: dict[str, Any]) -> bytes:
    return (json.dumps(payload, indent=2) + "\n").encode("utf-8")


_PEP440_PRE_RE = re.compile(r"^(\d+\.\d+\.\d+)(a|b|rc)(\d+)$")
_SEMVER_PRE_RE = re.compile(r"^(\d+\.\d+\.\d+)-(alpha|beta|rc)\.(\d+)$")
_PRE_TO_SEMVER = {"a": "alpha", "b": "beta", "rc": "rc"}
_PRE_TO_PEP440 = {"alpha": "a", "beta": "b", "rc": "rc"}


def pep440_to_semver(version: str) -> str:
    """Convert PEP 440 pre-release (`2.3.0a1`) to SemVer (`2.3.0-alpha.1`) where required."""
    match = _PEP440_PRE_RE.match(version.strip())
    if match:
        base, tag, num = match.groups()
        return f"{base}-{_PRE_TO_SEMVER[tag]}.{num}"
    return version.strip()


def normalize_version(version: str) -> str:
    """Normalize SemVer/PEP 440 pre-release versions to canonical PEP 440 for lockstep checks."""
    clean = version.strip()
    match = _SEMVER_PRE_RE.match(clean)
    if match:
        base, tag, num = match.groups()
        return f"{base}{_PRE_TO_PEP440[tag]}{num}"
    return clean


def read_project_version(root: Path) -> str:
    """Read the canonical package version from pyproject.toml."""
    pyproject_path = root / "pyproject.toml"
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    version = data.get("project", {}).get("version")
    if not isinstance(version, str) or not version.strip():
        raise ValueError(f"Missing [project].version in {pyproject_path}")
    return version.strip()


def _mcp_server_entry(env: dict[str, str], extra: dict[str, Any] | None = None) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "command": "rdk",
        "args": ["mcp", "--transport", "stdio"],
        "env": env,
    }
    if extra:
        entry.update(extra)
    return entry


def _antigravity_bundle(version: str, skill_bytes: bytes) -> dict[str, bytes]:
    # Antigravity plugin.json strictly permits only documented top-level keys.
    manifest: dict[str, Any] = {
        "name": "raildeck",
        "displayName": "Raildeck",
        "version": version,
        "description": DESCRIPTION,
        "author": {"name": "Raildeck", "url": REPO_URL},
        "homepage": REPO_URL,
        "repository": {"type": "git", "url": REPO_URL},
        "suggestedPrompts": [
            "Check current Raildeck run status and pending gates",
            "Run rdk doctor --deep to verify policy broker enforcement",
            "Discover Raildeck verification tools for this repository",
        ],
    }
    mcp_config = {"mcpServers": {"raildeck-mcp": _mcp_server_entry(HOT_COLD_ENV)}}
    hooks = build_harness_hooks_payload("antigravity")
    return {
        "plugins/antigravity/plugin.json": _json_bytes(manifest),
        "plugins/antigravity/mcp_config.json": _json_bytes(mcp_config),
        "plugins/antigravity/hooks.json": _json_bytes(hooks),
        "plugins/antigravity/rules/AGENTS.md": ANTIGRAVITY_RULES_MD.encode("utf-8"),
        "plugins/antigravity/skills/raildeck/SKILL.md": skill_bytes,
    }


def _agent_plugin_bundle(version: str) -> dict[str, bytes]:
    manifest: dict[str, Any] = {
        "name": "raildeck",
        "version": version,
        "description": DESCRIPTION,
        "license": "Apache-2.0",
        "author": {"name": "Raildeck", "url": REPO_URL},
        "homepage": REPO_URL,
        "repository": REPO_URL,
        "mcp": "./mcp.json",
    }
    mcp = {"mcpServers": {"raildeck": _mcp_server_entry(HOT_COLD_ENV)}}
    return {
        "plugins/agent-plugin/plugin.json": _json_bytes(manifest),
        "plugins/agent-plugin/mcp.json": _json_bytes(mcp),
    }


def _claude_bundle(semver_version: str, pypi_version: str, skill_bytes: bytes) -> dict[str, bytes]:
    plugin_json: dict[str, Any] = {
        "name": "raildeck",
        "version": semver_version,
        "description": DESCRIPTION,
        "author": {"name": "Raildeck", "url": REPO_URL},
        "homepage": REPO_URL,
        "repository": REPO_URL,
        "license": "Apache-2.0",
        "keywords": KEYWORDS,
        "skills": "./skills",
        "mcpServers": "./.mcp.json",
        "hooks": "./hooks/hooks.json",
    }
    marketplace: dict[str, Any] = {
        "$schema": "https://anthropic.com/claude-code/marketplace.schema.json",
        "name": "raildeck",
        "description": DESCRIPTION,
        "owner": {"name": "Raildeck", "url": REPO_URL},
        "plugins": [
            {
                "name": "raildeck",
                "description": DESCRIPTION,
                "source": {"source": "pypi", "package": "raildeck", "version": pypi_version},
                "category": "development",
            }
        ],
    }
    mcp = {"mcpServers": {"raildeck": _mcp_server_entry(HOT_COLD_ENV)}}
    hooks = build_harness_hooks_payload("claude-code")
    return {
        "plugins/claude-plugin/.claude-plugin/plugin.json": _json_bytes(plugin_json),
        "plugins/claude-plugin/.claude-plugin/marketplace.json": _json_bytes(marketplace),
        "plugins/claude-plugin/.mcp.json": _json_bytes(mcp),
        "plugins/claude-plugin/hooks/hooks.json": _json_bytes(hooks),
        "plugins/claude-plugin/skills/raildeck/SKILL.md": skill_bytes,
    }


def _codex_bundle(version: str, skill_bytes: bytes) -> dict[str, bytes]:
    plugin_json: dict[str, Any] = {
        "name": "raildeck",
        "version": version,
        "description": DESCRIPTION,
        "author": {"name": "Raildeck", "url": REPO_URL},
        "homepage": REPO_URL,
        "repository": REPO_URL,
        "license": "Apache-2.0",
        "keywords": KEYWORDS,
        "skills": "./skills",
        "mcpServers": "./.codex-plugin/mcp.json",
        "hooks": "./hooks.json",
        "interface": {
            "displayName": "Raildeck",
            "shortDescription": "Responsible Harness Agent-OS",
            "longDescription": DESCRIPTION,
            "developerName": "Raildeck",
            "category": "Developer Tools",
            "capabilities": ["Interactive", "Read", "Write"],
            "websiteURL": REPO_URL,
        },
    }
    mcp = {
        "mcpServers": {
            "raildeck": _mcp_server_entry(HOT_COLD_ENV, {"startup_timeout_sec": 30}),
        }
    }
    hooks = build_harness_hooks_payload("codex")
    return {
        "plugins/codex-plugin/.codex-plugin/plugin.json": _json_bytes(plugin_json),
        "plugins/codex-plugin/.codex-plugin/mcp.json": _json_bytes(mcp),
        "plugins/codex-plugin/hooks.json": _json_bytes(hooks),
        "plugins/codex-plugin/skills/raildeck/SKILL.md": skill_bytes,
    }


def _cursor_bundle(version: str, skill_bytes: bytes) -> dict[str, bytes]:
    plugin_json: dict[str, Any] = {
        "name": "raildeck",
        "version": version,
        "description": DESCRIPTION,
        "author": {"name": "Raildeck", "url": REPO_URL},
        "homepage": REPO_URL,
        "repository": REPO_URL,
        "license": "Apache-2.0",
        "keywords": KEYWORDS,
        "skills": "./skills",
    }
    mcp = {"mcpServers": {"raildeck": _mcp_server_entry(STATIC_FULL_ENV)}}
    hooks = build_harness_hooks_payload("cursor")
    return {
        "plugins/cursor-plugin/.cursor-plugin/plugin.json": _json_bytes(plugin_json),
        "plugins/cursor-plugin/mcp.json": _json_bytes(mcp),
        "plugins/cursor-plugin/hooks.json": _json_bytes(hooks),
        "plugins/cursor-plugin/skills/raildeck/SKILL.md": skill_bytes,
    }


def _gemini_cli_bundle(version: str) -> dict[str, bytes]:
    extension: dict[str, Any] = {
        "name": "raildeck",
        "version": version,
        "description": DESCRIPTION,
        "mcpServers": {"raildeck": _mcp_server_entry(STATIC_FULL_ENV)},
    }
    hooks = build_harness_hooks_payload("gemini-cli")
    return {
        "plugins/gemini-cli/gemini-extension.json": _json_bytes(extension),
        "plugins/gemini-cli/hooks/hooks.json": _json_bytes(hooks),
    }


def _compile_plugin_skill(raw_skill: bytes) -> bytes:
    """Append concise JIT playbook/skills discovery rules if not already present."""
    text = raw_skill.decode("utf-8")
    if "raildeck://playbook/" in text:
        return raw_skill
    sep = "" if text.endswith("\n") else "\n"
    return (text + sep + JIT_PLAYBOOKS_SECTION_MD).encode("utf-8")


def build_plugin_files(root: Path) -> dict[str, bytes]:
    """Build deterministic expected bytes for all multi-harness plugin files."""
    skill_path = root / SOURCE_SKILL_REL
    if not skill_path.is_file():
        raise FileNotFoundError(f"Missing single-source skill: {skill_path}")
    version = read_project_version(root)
    semver_version = pep440_to_semver(version)
    skill_bytes = _compile_plugin_skill(skill_path.read_bytes())
    files: dict[str, bytes] = {}
    files.update(_antigravity_bundle(semver_version, skill_bytes))
    files.update(_agent_plugin_bundle(semver_version))
    files.update(_claude_bundle(semver_version, version, skill_bytes))
    files.update(_codex_bundle(semver_version, skill_bytes))
    files.update(_cursor_bundle(semver_version, skill_bytes))
    files.update(_gemini_cli_bundle(semver_version))
    return files


def check_plugins(root: Path) -> list[str]:
    """Compare on-disk plugins/ directory against generated expected files."""
    expected = build_plugin_files(root)
    plugins_dir = root / PLUGINS_REL
    if not plugins_dir.is_dir():
        return [f"Missing plugins directory: {plugins_dir}"]
    actual = {
        p.relative_to(root).as_posix()
        for p in plugins_dir.rglob("*")
        if p.is_file() and "__pycache__" not in p.parts
    }
    issues: list[str] = [
        f"Stale generated plugin file: {p}" for p in sorted(actual - set(expected))
    ]
    for rel, content in sorted(expected.items()):
        target = root / rel
        if not target.is_file():
            issues.append(f"Missing generated plugin file: {rel}")
        elif target.read_bytes() != content:
            issues.append(f"Drifted generated plugin file: {rel}")
    return issues


def sync_plugins(root: Path) -> int:
    """Write all generated plugin files and prune stale files under plugins/."""
    expected = build_plugin_files(root)
    plugins_dir = root / PLUGINS_REL
    if plugins_dir.is_dir():
        for existing in sorted(plugins_dir.rglob("*"), reverse=True):
            if existing.is_file():
                rel = existing.relative_to(root).as_posix()
                if rel not in expected:
                    existing.unlink()
            elif existing.is_dir() and not any(existing.iterdir()):
                existing.rmdir()
    for rel, content in sorted(expected.items()):
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    return len(expected)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint supporting `--check` and `--root`."""
    parser = argparse.ArgumentParser(description="Generate and verify Raildeck plugin bundles.")
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="Repository root.")
    parser.add_argument("--check", action="store_true", help="Exit non-zero on drift.")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    if args.check:
        issues = check_plugins(root)
        if issues:
            for issue in issues:
                print(f"[ERROR] {issue}", file=sys.stderr)
            return 1
        print(f"generate_skills: OK ({len(build_plugin_files(root))} plugin files in sync)")
        return 0
    written = sync_plugins(root)
    print(f"generate_skills: wrote {written} plugin files under {root / PLUGINS_REL}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
