#!/usr/bin/env python3
"""Verify MCP Registry metadata, version parity, Antigravity schema, SKILL.md, and install.sh."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import generate_skills  # noqa: E402

REPO_ROOT = SCRIPTS_DIR.parent
SKILL_MAX_BYTES = 12_288
EXPECTED_SERVER_NAME = "io.github.richard-devbot/raildeck"
EXPECTED_SCHEMA_TAG = "2025-12-11"
ANTIGRAVITY_ALLOWED_FIELDS = frozenset(
    {
        "name",
        "description",
        "logo",
        "suggestedPrompts",
        "displayName",
        "version",
        "author",
        "homepage",
        "repository",
        "disabled",
    }
)
LOGO_EXTENSIONS = (".png", ".svg", ".jpg", ".jpeg", ".webp")
VERSIONED_PLUGIN_JSONS = (
    "plugins/antigravity/plugin.json",
    "plugins/agent-plugin/plugin.json",
    "plugins/claude-plugin/.claude-plugin/plugin.json",
    "plugins/codex-plugin/.codex-plugin/plugin.json",
    "plugins/cursor-plugin/.cursor-plugin/plugin.json",
    "plugins/gemini-cli/gemini-extension.json",
)
MARKETPLACE_PATH = "plugins/claude-plugin/.claude-plugin/marketplace.json"
_FRONTMATTER_RE = re.compile(r"\A---\r?\n(.*?)\r?\n---(?:\r?\n|\Z)", re.DOTALL)


def _load_json(path: Path, errors: list[str]) -> dict[str, Any] | None:
    if not path.is_file():
        errors.append(f"Missing required JSON file: {path.name} ({path})")
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        errors.append(f"Invalid JSON in {path}: {exc}")
        return None
    if not isinstance(raw, dict):
        errors.append(f"Expected JSON object in {path}")
        return None
    return raw


def _check_server_json(root: Path, version: str) -> list[str]:
    errors: list[str] = []
    data = _load_json(root / "server.json", errors)
    if data is None:
        return errors
    schema = data.get("$schema")
    if not isinstance(schema, str) or EXPECTED_SCHEMA_TAG not in schema:
        errors.append(f"server.json $schema must reference {EXPECTED_SCHEMA_TAG} (got {schema!r}).")
    if data.get("name") != EXPECTED_SERVER_NAME:
        errors.append(f"server.json name must be {EXPECTED_SERVER_NAME!r}.")
    if data.get("version") != version:
        errors.append(f"server.json version {data.get('version')!r} != {version!r}.")
    packages = data.get("packages")
    if not isinstance(packages, list) or not packages:
        return [*errors, "server.json packages must be a non-empty list."]
    transports: set[str] = set()
    for idx, pkg in enumerate(packages):
        if not isinstance(pkg, dict):
            errors.append(f"server.json packages[{idx}] must be an object.")
            continue
        if pkg.get("version") != version:
            msg = f"server.json packages[{idx}].version {pkg.get('version')!r} != {version!r}."
            errors.append(msg)
        transport = pkg.get("transport")
        if isinstance(transport, dict) and isinstance(transport.get("type"), str):
            transports.add(transport["type"])
    for required in ("stdio", "streamable-http"):
        if required not in transports:
            errors.append(f"server.json missing required transport '{required}'.")
    return errors


def _check_release_please(root: Path, version: str) -> list[str]:
    errors: list[str] = []
    manifest = _load_json(root / ".release-please-manifest.json", errors)
    expected_norm = generate_skills.normalize_version(version)
    if manifest is not None:
        raw_ver = manifest.get(".")
        actual_norm = (
            generate_skills.normalize_version(raw_ver) if isinstance(raw_ver, str) else None
        )
        if actual_norm != expected_norm:
            errors.append(
                f".release-please-manifest.json '.'={raw_ver!r} != {expected_norm!r} (normalized)."
            )
    config = _load_json(root / "release-please-config.json", errors)
    if config is None:
        return errors
    root_pkg = config.get("packages", {}).get(".", {})
    extra_files = root_pkg.get("extra-files", []) if isinstance(root_pkg, dict) else []
    pinned_paths = {
        item.get("path") for item in extra_files if isinstance(item, dict) and item.get("path")
    }
    required_pins = {"server.json", *VERSIONED_PLUGIN_JSONS, MARKETPLACE_PATH}
    for rel in sorted(required_pins - pinned_paths):
        errors.append(f"release-please-config.json missing version pin for '{rel}'.")
    return errors


def _check_plugin_versions(root: Path, version: str) -> list[str]:
    errors: list[str] = []
    expected_norm = generate_skills.normalize_version(version)
    for rel in VERSIONED_PLUGIN_JSONS:
        data = _load_json(root / rel, errors)
        if data is not None:
            raw_ver = data.get("version")
            actual_norm = (
                generate_skills.normalize_version(raw_ver) if isinstance(raw_ver, str) else None
            )
            if actual_norm != expected_norm:
                errors.append(f"{rel} version {raw_ver!r} != {expected_norm!r} (normalized).")
    market = _load_json(root / MARKETPLACE_PATH, errors)
    if market is not None:
        plugins = market.get("plugins")
        src_ver = (
            plugins[0].get("source", {}).get("version")
            if isinstance(plugins, list) and plugins and isinstance(plugins[0], dict)
            else None
        )
        actual_src = (
            generate_skills.normalize_version(src_ver) if isinstance(src_ver, str) else None
        )
        if actual_src != expected_norm:
            msg = (
                f"{MARKETPLACE_PATH} plugins[0].source.version "
                f"{src_ver!r} != {expected_norm!r} (normalized)."
            )
            errors.append(msg)
    return errors


def _check_antigravity_manifest(ag_dir: Path, errors: list[str]) -> None:
    manifest = _load_json(ag_dir / "plugin.json", errors)
    if manifest is None:
        return
    unknown = sorted(set(manifest) - ANTIGRAVITY_ALLOWED_FIELDS)
    if unknown:
        errors.append(f"plugins/antigravity/plugin.json has disallowed top-level keys: {unknown}.")
    prompts = manifest.get("suggestedPrompts")
    if prompts is not None:
        valid_prompts = (
            isinstance(prompts, list)
            and len(prompts) <= 3
            and all(isinstance(p, str) and p.strip() for p in prompts)
        )
        if not valid_prompts:
            errors.append("plugins/antigravity/plugin.json suggestedPrompts must be <=3 strings.")
    logo = manifest.get("logo")
    if logo is not None:
        bad_logo = (
            not isinstance(logo, str)
            or logo.startswith(("/", "http://", "https://"))
            or not logo.lower().endswith(LOGO_EXTENSIONS)
            or not (ag_dir / logo).is_file()
        )
        if bad_logo:
            errors.append(f"plugins/antigravity/plugin.json invalid relative logo path: {logo!r}.")


def _check_antigravity_bundle(root: Path) -> list[str]:
    errors: list[str] = []
    ag_dir = root / "plugins/antigravity"
    _check_antigravity_manifest(ag_dir, errors)

    if (ag_dir / "hooks/hooks.json").exists():
        errors.append("plugins/antigravity/hooks/hooks.json forbidden; hooks.json must be at root.")
    hooks_data = _load_json(ag_dir / "hooks.json", errors)
    if hooks_data is not None and "rdk-hook --harness antigravity" not in json.dumps(hooks_data):
        errors.append("plugins/antigravity/hooks.json must invoke 'rdk-hook --harness antigravity'")

    mcp_data = _load_json(ag_dir / "mcp_config.json", errors)
    if mcp_data is not None:
        servers = mcp_data.get("mcpServers")
        if not isinstance(servers, dict) or not servers:
            errors.append("plugins/antigravity/mcp_config.json must declare non-empty mcpServers.")
        else:
            bad_names = [name for name in servers if not str(name).startswith("raildeck-")]
            if bad_names:
                errors.append(f"Antigravity MCP servers must start with 'raildeck-': {bad_names}.")

    rules = ag_dir / "rules/AGENTS.md"
    if not rules.is_file():
        errors.append("Missing plugins/antigravity/rules/AGENTS.md.")
    else:
        text = rules.read_text(encoding="utf-8")
        if not text.strip():
            errors.append("plugins/antigravity/rules/AGENTS.md must not be empty.")
        if text.lstrip().startswith("---"):
            errors.append("plugins/antigravity/rules/AGENTS.md must NOT contain YAML frontmatter.")
    return errors


def _validate_skill_file(path: Path, root: Path) -> list[str]:
    rel = path.relative_to(root).as_posix()
    raw = path.read_bytes()
    errors: list[str] = []
    if len(raw) > SKILL_MAX_BYTES:
        errors.append(f"{rel} is {len(raw)} B (hard cap {SKILL_MAX_BYTES} B).")
    text = raw.decode("utf-8")
    match = _FRONTMATTER_RE.match(text)
    if not match:
        return [*errors, f"{rel} missing YAML frontmatter delimited by '---'."]
    fields: dict[str, str] = {}
    for line in match.group(1).splitlines():
        if ":" in line:
            key, val = line.split(":", 1)
            fields[key.strip()] = val.strip()
    for required in ("name", "description"):
        if not fields.get(required):
            errors.append(f"{rel} frontmatter missing non-empty '{required}'.")
    return errors


def _check_skills(root: Path) -> list[str]:
    source = root / generate_skills.SOURCE_SKILL_REL
    if not source.is_file():
        return [f"Missing source skill: {generate_skills.SOURCE_SKILL_REL.as_posix()}"]
    errors = _validate_skill_file(source, root)
    plugins_dir = root / "plugins"
    if plugins_dir.is_dir():
        for skill in sorted(plugins_dir.rglob("SKILL.md")):
            errors.extend(_validate_skill_file(skill, root))
    return errors


def _posix_sh() -> str:
    return "/bin/sh" if Path("/bin/sh").is_file() else "sh"


def _check_install_sh(root: Path) -> list[str]:
    installer = root / "install.sh"
    if not installer.is_file():
        return ["Missing install.sh at repository root."]
    errors: list[str] = []
    if os.name == "posix" and not os.access(installer, os.X_OK):
        errors.append("install.sh must be executable (chmod +x).")
    lines = [
        line.strip()
        for line in installer.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    non_shebang = [line for line in lines if not line.startswith("#!")]
    if len(non_shebang) < 2 or non_shebang[0] != "{" or non_shebang[-1] != "}":
        errors.append("install.sh must wrap its entire body in '{ ... }' truncation guard.")
    proc = subprocess.run(
        [_posix_sh(), "-n", str(installer)], capture_output=True, text=True, check=False
    )
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
        errors.append(f"install.sh failed 'sh -n' syntax check: {detail}")
    return errors


def verify_all(root: Path) -> list[str]:
    """Run all packaging, registry, version parity, Antigravity, skill, and installer checks."""
    try:
        version = generate_skills.read_project_version(root)
    except (OSError, ValueError) as exc:
        return [str(exc)]
    errors: list[str] = []
    errors.extend(_check_server_json(root, version))
    errors.extend(_check_release_please(root, version))
    errors.extend(_check_plugin_versions(root, version))
    errors.extend(_check_antigravity_bundle(root))
    errors.extend(_check_skills(root))
    errors.extend(_check_install_sh(root))
    try:
        errors.extend(generate_skills.check_plugins(root))
    except (OSError, ValueError) as exc:
        errors.append(str(exc))
    return errors


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint supporting `--root` and `--json`."""
    parser = argparse.ArgumentParser(description="Verify Raildeck packaging & registry parity.")
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="Repository root.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    args = parser.parse_args(argv)
    errors = verify_all(args.root.resolve())
    if args.as_json:
        print(json.dumps({"ok": not errors, "errors": errors}, indent=2))
    elif errors:
        for err in errors:
            print(f"[ERROR] {err}", file=sys.stderr)
    else:
        print("verify_registry: OK")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
