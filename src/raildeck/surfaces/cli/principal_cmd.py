"""`rdk principal` subcommand (stdlib-only top-level; lazy kernel approval imports)."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path
from typing import Any

_DEFAULT_DB = Path(".raildeck/kernel.sqlite3")


def _principal_to_dict(principal: Any) -> dict[str, Any]:
    return {
        "principal_id": str(principal.principal_id),
        "display_name": str(principal.display_name),
        "roles": list(principal.roles),
        "active": bool(principal.active),
        "created_at": principal.created_at.isoformat(),
    }


def _resolve_secret(args: argparse.Namespace) -> str:
    if args.secret_env and args.secret is not None:
        raise ValueError("Specify either --secret-env or --secret, not both")
    if args.secret_env:
        val = os.environ.get(str(args.secret_env), "")
        if not val:
            raise ValueError(f"Environment variable {args.secret_env!r} is unset or empty")
        return val
    if args.secret is not None:
        if not str(args.secret):
            raise ValueError("--secret must be non-empty")
        return str(args.secret)
    if sys.stdin.isatty():
        entered = getpass.getpass("Principal secret: ")
        if not entered:
            raise ValueError("Principal secret must be non-empty")
        return entered
    raise ValueError("Provide --secret-env <VAR> or --secret <str>")


def _handle_add(args: argparse.Namespace) -> int:
    import sqlite3

    from raildeck.kernel.approvals import ApprovalStore, PrincipalCreate
    from raildeck.kernel.db import KernelDatabase
    from raildeck.kernel.operator_custody import authorize_principal_mutation

    roles = tuple(r.strip() for r in str(args.roles).split(",") if r.strip())
    if not roles:
        print("error: --roles must contain at least one role", file=sys.stderr)
        return 1
    try:
        principal_id = str(args.principal_id).strip()
        secret = _resolve_secret(args)
        display_name = str(args.display_name or principal_id).strip()
        authorize_principal_mutation("add", principal_id, args.db, roles=roles)
        with KernelDatabase(args.db) as db:
            created = ApprovalStore(db).register_principal(
                PrincipalCreate(
                    principal_id=principal_id,
                    display_name=display_name,
                    roles=roles,
                    secret=secret,
                )
            )
    except sqlite3.IntegrityError:
        print(f"error: principal already exists: {args.principal_id}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        print(f"error: {exc}", file=sys.stderr)
        return 1

    payload = _principal_to_dict(created)
    if args.as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(
            f"[OK] added principal={payload['principal_id']} "
            f"display_name={payload['display_name']!r} "
            f"roles={','.join(payload['roles'])} active=true"
        )
    return 0


def _handle_list(args: argparse.Namespace) -> int:
    from raildeck.kernel.approvals import ApprovalStore
    from raildeck.kernel.db import KernelDatabase

    db_path: Path = args.db
    items: list[dict[str, Any]] = []
    if db_path.exists():
        try:
            with KernelDatabase(db_path) as db:
                principals = ApprovalStore(db).list_principals(
                    active_only=bool(args.active_only),
                )
            items = [_principal_to_dict(p) for p in principals]
        except Exception as exc:  # noqa: BLE001
            print(f"error: {exc}", file=sys.stderr)
            return 1

    if args.as_json:
        print(json.dumps({"count": len(items), "principals": items}, indent=2, sort_keys=True))
    elif not items:
        print("No principals registered.")
    else:
        for item in items:
            state = "active" if item["active"] else "inactive"
            print(
                f"{item['principal_id']}\t{item['display_name']}\t"
                f"roles={','.join(item['roles'])}\t{state}"
            )
    return 0


def _handle_deactivate(args: argparse.Namespace) -> int:
    from raildeck.kernel.approvals import ApprovalStore
    from raildeck.kernel.db import KernelDatabase
    from raildeck.kernel.operator_custody import authorize_principal_mutation

    db_path: Path = args.db
    if not db_path.exists():
        print(f"error: kernel database not found: {db_path}", file=sys.stderr)
        return 1
    try:
        principal_id = str(args.principal_id).strip()
        authorize_principal_mutation("deactivate", principal_id, db_path)
        with KernelDatabase(db_path) as db:
            updated = ApprovalStore(db).deactivate_principal(principal_id)
    except KeyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        print(f"error: {exc}", file=sys.stderr)
        return 1

    payload = _principal_to_dict(updated)
    if args.as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"[OK] deactivated principal={payload['principal_id']} active=false")
    return 0


def _handle_principal_help(args: argparse.Namespace) -> int:
    parser: argparse.ArgumentParser = args._principal_parser
    parser.print_help()
    return 0


def _add_common_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--db",
        type=Path,
        default=_DEFAULT_DB,
        help="SQLite kernel database path (default: ./.raildeck/kernel.sqlite3).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON output.",
    )


def register(subparsers: Any) -> None:
    """Register the `principal` subcommand tree on the `rdk` CLI parser."""
    parser: argparse.ArgumentParser = subparsers.add_parser(
        "principal",
        help="Manage named human/adjudicator principals (scrypt credentials, SoD roles).",
    )
    sub = parser.add_subparsers(dest="principal_action", metavar="<action>")

    add_p: argparse.ArgumentParser = sub.add_parser("add", help="Register a named principal.")
    add_p.add_argument("principal_id", help="Unique principal identifier (e.g. alice).")
    add_p.add_argument("--display-name", required=True, help="Human-readable display name.")
    add_p.add_argument("--roles", required=True, help="Comma-separated roles (reviewer,releaser).")
    add_p.add_argument("--secret-env", default=None, help="Env var holding principal secret.")
    add_p.add_argument("--secret", default=None, help="Principal secret string.")
    _add_common_flags(add_p)
    add_p.set_defaults(handler=_handle_add)

    list_p: argparse.ArgumentParser = sub.add_parser(
        "list", help="List principals (never prints secrets, salts, or hashes)."
    )
    list_p.add_argument(
        "--active-only", action="store_true", help="Show only active principals."
    )
    _add_common_flags(list_p)
    list_p.set_defaults(handler=_handle_list)

    deact_p: argparse.ArgumentParser = sub.add_parser(
        "deactivate", help="Deactivate a principal so it can no longer authenticate."
    )
    deact_p.add_argument("principal_id", help="Principal identifier to deactivate.")
    _add_common_flags(deact_p)
    deact_p.set_defaults(handler=_handle_deactivate)

    parser.set_defaults(handler=_handle_principal_help, _principal_parser=parser)
