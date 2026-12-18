"""`rdk doctor` subcommand (stdlib-only top-level; lazy doctor imports)."""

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


def _hooks_tag(item: dict[str, Any]) -> str:
    hooks = item.get("hooks")
    if not isinstance(hooks, dict) or not hooks.get("supported"):
        return "n/a"
    return "ok" if hooks.get("configured") else "missing"


def _print_text_report(data: dict[str, Any]) -> None:
    if not data["clients"]:
        for issue in data.get("issues") or ["no_clients_checked"]:
            print(f"[FAIL] {issue}")
    for item in data["clients"]:
        tag = "OK" if item["ok"] else "FAIL"
        print(
            f"[{tag}] {item['client']} status={item['status']} "
            f"tier={item['enforcement_tier']} hooks={_hooks_tag(item)} "
            f"profile={item['catalog_profile']} path={item['config_path']}"
        )
        for issue in item["issues"]:
            print(f"  - {issue}")
    if data["canary"] is not None:
        canary = data["canary"]
        tag = "OK" if canary.get("ok") else "FAIL"
        print(
            f"[{tag}] live-canary unknown_tool_denied={canary.get('unknown_tool_denied')} "
            f"host_protected_denied={canary.get('host_protected_denied')} "
            f"tier={canary.get('enforcement_tier')}"
        )


def _handle_doctor(args: argparse.Namespace) -> int:
    from raildeck.surfaces.setup.doctor import run_doctor

    try:
        overrides = _parse_overrides(args.config_override)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        report = run_doctor(
            args.client or None,
            deep=bool(args.deep),
            workspace_root=args.workspace,
            config_overrides=overrides or None,
        )
    except KeyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    data = report.to_dict()
    if args.as_json:
        print(json.dumps(data, indent=2))
    else:
        _print_text_report(data)
    has_failure = (not report.ok) or any(not c.ok for c in report.clients) or bool(report.issues)
    return 0 if not has_failure else 1


def register(subparsers: Any) -> None:
    """Register the `doctor` subcommand on the `rdk` CLI parser."""
    parser: argparse.ArgumentParser = subparsers.add_parser(
        "doctor",
        help="Verify host MCP registrations read-only and optionally run a live deny-canary.",
    )
    parser.add_argument(
        "--client",
        action="append",
        help="Check specific client name (repeatable).",
    )
    parser.add_argument(
        "--deep",
        action="store_true",
        help="Execute live broker/hook deny-canary probes in addition to config checks.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON output.",
    )
    parser.add_argument(
        "--workspace",
        type=Path,
        default=None,
        help="Workspace root for live-canary verification.",
    )
    parser.add_argument(
        "--config-override",
        action="append",
        help="Override config path for a client (CLIENT=PATH, repeatable).",
    )
    parser.set_defaults(handler=_handle_doctor)
