"""`rdk import rstack` subcommand (stdlib-only top-level; lazy legacy runtime imports)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def _print_import_text(import_data: dict[str, Any], shadow_data: dict[str, Any] | None) -> None:
    print(f"Legacy import: {import_data['import_id']}")
    print(f"Source: {import_data['source_dir']}")
    print(f"Isolated DB (live=0): {import_data['db_path']}")
    print(
        f"Imported: runs={import_data['runs_imported']} stages={import_data['stages_imported']} "
        f"approvals={import_data['approvals_imported']} "
        f"quarantined={import_data['quarantined_count']}"
    )
    if shadow_data is None:
        return
    verdict = "PASS" if shadow_data["would_pass_here"] else "FAIL"
    print(f"Shadow audit: would_pass_here={shadow_data['would_pass_here']} ({verdict})")
    for blocker in shadow_data["blockers"]:
        run_label = blocker["run_id"] or "global"
        print(f"  [BLOCKER:{blocker['rule']}] ({run_label}) {blocker['message']}")


def _handle_import_rstack(args: argparse.Namespace) -> int:
    # Lazy import preserves <150 ms CLI cold-start isolation.
    import sqlite3

    from raildeck.runtime.legacy import (
        LegacyImportError,
        import_and_shadow_audit,
        import_rstack_directory,
    )

    source_dir: Path = args.source_rstack_dir
    out_db: Path | None = args.out
    run_shadow = bool(args.shadow)
    as_json = bool(args.as_json)

    try:
        if run_shadow:
            import_res, shadow_rep = import_and_shadow_audit(source_dir, out_db)
            shadow_dict: dict[str, Any] | None = shadow_rep.to_dict()
        else:
            import_res = import_rstack_directory(source_dir, out_db)
            shadow_dict = None
    except (FileNotFoundError, LegacyImportError, sqlite3.Error) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    import_dict = import_res.to_dict()
    if as_json:
        payload: dict[str, Any] = {"import": import_dict}
        if shadow_dict is not None:
            payload["shadow"] = shadow_dict
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        _print_import_text(import_dict, shadow_dict)

    if shadow_dict is not None and not shadow_dict["would_pass_here"]:
        return 1
    return 0


def _handle_import_help(args: argparse.Namespace) -> int:
    parser: argparse.ArgumentParser = args._import_parser
    parser.print_help()
    return 0


def register(subparsers: Any) -> None:
    """Register the `import` subcommand tree (`rdk import rstack`) on the `rdk` CLI parser."""
    import_parser: argparse.ArgumentParser = subparsers.add_parser(
        "import",
        help="Import quiescent legacy state into isolated non-live storage for shadow auditing.",
    )
    import_sub = import_parser.add_subparsers(dest="import_source", metavar="<source>")
    rstack_parser: argparse.ArgumentParser = import_sub.add_parser(
        "rstack",
        help=(
            "Import a quiescent legacy .rstack/ directory into isolated "
            ".raildeck/legacy/rstack.db."
        ),
    )
    rstack_parser.add_argument(
        "source_rstack_dir",
        type=Path,
        help="Path to the quiescent legacy .rstack/ directory.",
    )
    rstack_parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help=(
            "Destination SQLite DB path "
            "(default: <parent>/.raildeck/legacy/rstack.db; never kernel.sqlite3 or kernel.db)."
        ),
    )
    rstack_parser.add_argument(
        "--shadow",
        action="store_true",
        help="Run a read-only shadow governance audit against Raildeck invariants.",
    )
    rstack_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON output.",
    )
    rstack_parser.set_defaults(handler=_handle_import_rstack)
    import_parser.set_defaults(handler=_handle_import_help, _import_parser=import_parser)
