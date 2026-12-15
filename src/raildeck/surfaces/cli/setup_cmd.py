"""`rdk setup` subcommand (stdlib-only top-level; lazy setup imports)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def _parse_overrides(raw_overrides: list[str] | None) -> dict[str, Path]:
    overrides: dict[str, Path] = {}
    for raw in raw_overrides or []:
        if "=" not in raw:
            raise ValueError(f"Expected CLIENT=PATH for --config-override, got {raw!r}")
        client_name, path_str = raw.split("=", 1)
        overrides[client_name.strip().lower()] = Path(path_str.strip())
    return overrides


def _print_text_report(report_dict: dict[str, Any]) -> None:
    mode = "DRY-RUN" if report_dict["dry_run"] else "APPLY"
    for item in report_dict["results"]:
        status = "OK" if item["ok"] else "FAIL"
        print(
            f"[{mode}][{status}] {item['client']} ({item['config_format']}:{item['server_key']}) "
            f"action={item['action']} reason={item['reason']} "
            f"profile={item['catalog_profile']} tier={item['enforcement_tier']} "
            f"path={item['config_path']}"
        )
    for hook in report_dict.get("hook_results", []):
        status = "OK" if hook["ok"] else "FAIL"
        print(
            f"[{mode}][{status}] {hook['client']} (hooks:{hook['harness'] or 'none'}) "
            f"action={hook['action']} reason={hook['reason']} "
            f"events={hook['events_count']} path={hook['hooks_path'] or '-'}"
        )
        if (
            not report_dict["dry_run"]
            and hook["client"] == "codex"
            and hook["ok"]
            and hook["action"] in {"create", "update"}
        ):
            print("Run /hooks in Codex CLI to approve newly registered hooks.")


def _select_setup_clients(args: argparse.Namespace, overrides: dict[str, Path]) -> list[Any]:
    from raildeck.surfaces.setup.clients import detect_installed_clients

    if args.client:
        return list(args.client)
    if args.all_detected:
        return list(detect_installed_clients())
    return list(overrides) if overrides else list(detect_installed_clients())


def _resolve_with_hooks(args: argparse.Namespace, overrides: dict[str, Path]) -> bool:
    if args.no_hooks:
        return False
    return True if args.with_hooks else not bool(overrides)


def _handle_setup(args: argparse.Namespace) -> int:
    from raildeck.surfaces.setup.installer import (
        SetupOptions,
        apply_setup,
        plan_setup,
        remove_setup,
    )

    try:
        overrides = _parse_overrides(args.config_override)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    target_clients = _select_setup_clients(args, overrides)
    if not target_clients:
        payload = {
            "ok": False,
            "dry_run": bool(args.dry_run),
            "results": [],
            "reason": "no_clients",
        }
        if args.as_json:
            print(json.dumps(payload, indent=2))
        else:
            print("No clients specified or detected. Pass --client <name> or --all-detected.")
        return 1

    options = SetupOptions(
        profile=args.profile,
        families=args.families,
        force=bool(args.force),
        with_hooks=_resolve_with_hooks(args, overrides),
    )
    try:
        if getattr(args, "remove", False):
            report = remove_setup(
                target_clients, options=options, config_overrides=overrides or None
            )
        elif args.dry_run:
            report = plan_setup(
                target_clients, options=options, config_overrides=overrides or None
            )
        else:
            report = apply_setup(
                target_clients, options=options, config_overrides=overrides or None
            )
    except (KeyError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    data = report.to_dict()
    if args.as_json:
        print(json.dumps(data, indent=2))
    else:
        _print_text_report(data)
    return 0 if report.ok else 1


def register(subparsers: Any) -> None:
    """Register the `setup` subcommand on the `rdk` CLI parser."""
    parser: argparse.ArgumentParser = subparsers.add_parser(
        "setup",
        help="Configure Raildeck MCP registration across supported coding-agent clients.",
    )
    parser.add_argument(
        "--client",
        action="append",
        help="Target client name (repeatable, e.g. --client antigravity --client codex).",
    )
    parser.add_argument(
        "--all-detected",
        action="store_true",
        help="Target all supported clients detected on this host.",
    )
    parser.add_argument(
        "--profile",
        choices=("hot-cold", "full"),
        help="Override MCP tool catalog profile.",
    )
    parser.add_argument(
        "--families",
        help="Comma-separated static MCP tool families (e.g. core,workflow,evidence).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview planned changes without writing to disk.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON output.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing non-Raildeck 'raildeck' MCP entry.",
    )
    parser.add_argument(
        "--config-override",
        action="append",
        help="Override config path for a client (CLIENT=PATH, repeatable).",
    )
    parser.add_argument(
        "--with-hooks",
        action="store_true",
        help="Install native global Raildeck hooks for supported clients (default on).",
    )
    parser.add_argument(
        "--no-hooks",
        action="store_true",
        help="Skip installing native global Raildeck hooks (MCP registration only).",
    )
    parser.add_argument(
        "--remove",
        action="store_true",
        help="Remove Raildeck MCP entries and global hooks for the targeted clients.",
    )
    parser.set_defaults(handler=_handle_setup)
