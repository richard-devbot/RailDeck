"""`rdk hook` subcommand (stdlib-only top-level; lazy hook CLI delegation)."""

from __future__ import annotations

import argparse
from typing import Any


def _handle_hook(args: argparse.Namespace) -> int:
    from raildeck.surfaces.hooks.cli import main as hook_main

    hook_argv = ["--harness", args.harness]
    if args.workspace is not None:
        hook_argv.extend(["--workspace", str(args.workspace)])
    if args.state_dir is not None:
        hook_argv.extend(["--state-dir", str(args.state_dir)])
    if args.extra:
        hook_argv.extend(args.extra)
    return int(hook_main(hook_argv))


def register(subparsers: Any) -> None:
    """Register the `hook` subcommand on the `rdk` CLI parser."""
    parser: argparse.ArgumentParser = subparsers.add_parser(
        "hook",
        help="Evaluate a host coding-agent lifecycle hook event against the capability broker.",
    )
    parser.add_argument(
        "--harness",
        required=True,
        help="Host harness name (antigravity, claude-code, gemini-cli, codex, cursor, opencode).",
    )
    parser.add_argument(
        "--workspace",
        default=None,
        help="Workspace root directory.",
    )
    parser.add_argument(
        "--state-dir",
        default=None,
        help="State directory for hook call-ID deduplication.",
    )
    parser.add_argument(
        "extra",
        nargs=argparse.REMAINDER,
        help="Additional arguments forwarded to rdk-hook.",
    )
    parser.set_defaults(handler=_handle_hook)
