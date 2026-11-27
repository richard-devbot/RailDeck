"""`rdk deck` subcommand (stdlib-only top-level; lazy HubServer import)."""

from __future__ import annotations

import argparse
import importlib
from pathlib import Path
from typing import Any


def _handle_deck(args: argparse.Namespace) -> int:
    # Lazy dynamic import preserves Law 2 CLI startup isolation (<150 ms).
    hub_mod = importlib.import_module("raildeck.surfaces.hub.server")
    workspace_root = (args.workspace or Path.cwd()).resolve()
    return int(
        hub_mod.run_hub_server(
            workspace_root,
            host=args.host,
            port=args.port,
            db_path=args.db_path,
        )
    )


def register(subparsers: Any) -> None:
    """Register the `deck` subcommand on the `rdk` CLI parser."""
    parser: argparse.ArgumentParser = subparsers.add_parser(
        "deck",
        help="Launch the Zero-Node Raildeck Visual Office Command Deck on loopback.",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Loopback bind host (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8770,
        help="Loopback bind port (default: 8770).",
    )
    parser.add_argument(
        "--workspace",
        type=Path,
        default=None,
        help="Workspace root directory (default: current working directory).",
    )
    parser.add_argument(
        "--db",
        "--db-path",
        dest="db_path",
        type=Path,
        default=None,
        help="Optional SQLite kernel database path.",
    )
    parser.set_defaults(handler=_handle_deck)
