"""`rdk mcp` subcommand (stdlib-only top-level; lazy MCP server imports)."""

from __future__ import annotations

import argparse
import importlib
from pathlib import Path
from typing import Any

_SESSION_ROLES = ("builder", "validator", "orchestrator", "adjudicator", "redteam")
_AUTONOMY_LEVELS = ("read_only_recon", "supervised_writes", "auto_pilot")


def _handle_mcp(args: argparse.Namespace) -> int:
    if str(args.autonomy) == "auto_pilot":
        import sys

        from raildeck.kernel._system_pin import require_pinned_operator_public_key

        try:
            require_pinned_operator_public_key(context="auto_pilot")
        except PermissionError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    # Lazy dynamic import preserves Law 2 startup isolation across phases.
    server = importlib.import_module("raildeck.surfaces.mcp.server")

    workspace_root = (args.workspace or Path.cwd()).resolve()
    if args.transport == "http":
        return int(
            server.run_http_server(
                workspace_root,
                host=args.host,
                port=args.port,
                db_path=args.db_path,
                profile=args.profile,
                families=args.families,
                session_role=args.session_role,
                default_autonomy=args.autonomy,
            )
        )
    return int(
        server.run_stdio_server(
            workspace_root,
            db_path=args.db_path,
            profile=args.profile,
            families=args.families,
            session_role=args.session_role,
            default_autonomy=args.autonomy,
        )
    )


def register(subparsers: Any) -> None:
    """Register the `mcp` subcommand on the `rdk` CLI parser."""
    parser: argparse.ArgumentParser = subparsers.add_parser(
        "mcp",
        help="Run the Raildeck Hot/Cold MCP server over stdio or Streamable HTTP.",
    )
    parser.add_argument(
        "--transport",
        choices=("stdio", "http"),
        default="stdio",
        help="MCP transport mode (default: stdio).",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind host for Streamable HTTP transport (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8765,
        help="Bind port for Streamable HTTP transport (default: 8765).",
    )
    parser.add_argument(
        "--workspace",
        type=Path,
        default=None,
        help="Workspace root directory (default: current working directory).",
    )
    parser.add_argument(
        "--db-path",
        type=Path,
        default=None,
        help="Optional SQLite kernel database path.",
    )
    parser.add_argument(
        "--profile",
        choices=("hot-cold", "full"),
        default=None,
        help="MCP tool catalog profile override.",
    )
    parser.add_argument(
        "--families",
        default=None,
        help="Comma-separated MCP tool family allowlist.",
    )
    parser.add_argument(
        "--session-role",
        choices=_SESSION_ROLES,
        default="builder",
        help="Server-pinned MCP session role (default: builder).",
    )
    parser.add_argument(
        "--autonomy",
        choices=_AUTONOMY_LEVELS,
        default="supervised_writes",
        help="Default autonomy level when no persisted Run exists (default: supervised_writes).",
    )
    parser.set_defaults(handler=_handle_mcp)
