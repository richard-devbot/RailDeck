"""`rdk adopt` and `rdk env-scan` subcommands (stdlib-only top-level; lazy stage imports)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def _print_report_text(data: dict[str, Any], *, include_packs: bool) -> None:
    langs = ", ".join(data.get("detected_languages", [])) or "none"
    tags = ", ".join(data.get("detected_stack_tags", [])) or "none"
    tests = ", ".join(data.get("test_commands", [])) or "none"
    caps = data.get("capabilities", {})
    print(f"Workspace: {data['workspace_root']}")
    print(f"Git clean: {data['git_clean']}  Python: {data['python_version']}")
    print(f"Languages: {langs}")
    print(f"Stack tags: {tags}")
    print(f"Test runners: {tests}")
    print(
        f"Capabilities: ci={caps.get('ci', False)} docker={caps.get('docker', False)} "
        f"env_example={caps.get('env_example', False)}"
    )
    print(f"Recommended profile: {data['recommended_profile']}")
    if include_packs:
        packs = ", ".join(data.get("recommended_packs", [])) or "none"
        lenses = ", ".join(data.get("recommended_lenses", [])) or "none"
        print(f"Recommended packs: {packs}")
        print(f"Recommended lenses: {lenses}")


def _run_scan(workspace: Path, *, as_json: bool, include_packs: bool) -> int:
    # Lazy import preserves <150 ms CLI cold-start isolation.
    from raildeck.playbooks.loader import COGNITIVE_LENS_IDS
    from raildeck.runtime.stages.env_adopt import probe_environment, recommend_packs

    try:
        report = probe_environment(workspace)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    data: dict[str, Any] = report.model_dump(mode="json")
    if include_packs:
        data["recommended_packs"] = list(recommend_packs(report))
        ui_tags = {"react", "nextjs", "angular", "vue", "tailwind", "playwright", "accessibility"}
        has_ui = bool(set(report.detected_stack_tags) & ui_tags)
        data["recommended_lenses"] = [
            lid for lid in COGNITIVE_LENS_IDS if lid != "design-ux-review" or has_ui
        ]

    if as_json:
        print(json.dumps(data, indent=2, sort_keys=True))
    else:
        _print_report_text(data, include_packs=include_packs)
    return 0


def _resolve_workspace(args: argparse.Namespace) -> Path:
    if args.workspace is not None:
        return Path(args.workspace)
    if args.workspace_pos is not None:
        return Path(args.workspace_pos)
    return Path(".")


def _handle_adopt(args: argparse.Namespace) -> int:
    return _run_scan(_resolve_workspace(args), as_json=bool(args.as_json), include_packs=True)


def _handle_env_scan(args: argparse.Namespace) -> int:
    return _run_scan(_resolve_workspace(args), as_json=bool(args.as_json), include_packs=False)


def _add_common_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "workspace_pos",
        nargs="?",
        type=Path,
        default=None,
        metavar="workspace",
        help="Target repository directory to inspect read-only (default: .).",
    )
    parser.add_argument(
        "--workspace",
        type=Path,
        default=None,
        help="Target repository directory to inspect read-only (overrides positional path).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON output.",
    )


def register(subparsers: Any) -> None:
    """Register `adopt` and `env-scan` subcommands on the `rdk` CLI parser."""
    adopt_parser: argparse.ArgumentParser = subparsers.add_parser(
        "adopt",
        help="Scan a brownfield repository read-only and recommend Raildeck profile & packs.",
    )
    _add_common_flags(adopt_parser)
    adopt_parser.set_defaults(handler=_handle_adopt)

    scan_parser: argparse.ArgumentParser = subparsers.add_parser(
        "env-scan",
        help="Run a read-only 00-environment readiness probe on the target workspace.",
    )
    _add_common_flags(scan_parser)
    scan_parser.set_defaults(handler=_handle_env_scan)
