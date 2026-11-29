"""`rdk otel` subcommand (stdlib-only top-level; lazy telemetry imports)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any


def _resolve_endpoint(cli_endpoint: str | None) -> str:
    if cli_endpoint:
        return cli_endpoint
    env_endpoint = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
    if env_endpoint:
        return env_endpoint
    return "http://127.0.0.1:4318/v1/traces"


def _handle_export(args: argparse.Namespace) -> int:
    # Lazy imports preserve <150 ms CLI cold-start isolation.
    from raildeck.runtime.telemetry.otel_exporter import (
        OtelEndpointError,
        OtelExporterConfig,
        OutboxOtelExporter,
    )

    config = OtelExporterConfig(
        endpoint=_resolve_endpoint(args.endpoint),
        cursor_path=args.cursor,
        allow_loopback=not bool(args.no_loopback),
        batch_limit=max(1, int(args.limit)),
    )
    try:
        exporter = OutboxOtelExporter(args.db, config)
        result = exporter.export_once(run_id=args.run_id, dry_run=bool(args.dry_run))
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (OtelEndpointError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    else:
        mode = "dry-run" if result.dry_run else "export"
        state = "OK" if result.ok else "FAIL"
        print(
            f"[{state}] otel {mode}: spans={result.spans_exported} "
            f"seq={result.previous_seq}->{result.new_seq} endpoint={result.endpoint}"
        )
        if result.error:
            print(f"  error: {result.error}", file=sys.stderr)
    return 0 if result.ok else 1


def _handle_status(args: argparse.Namespace) -> int:
    # Lazy imports preserve <150 ms CLI cold-start isolation.
    from raildeck.runtime.telemetry.otel_exporter import (
        OtelExporterConfig,
        OutboxOtelExporter,
    )

    config = OtelExporterConfig(cursor_path=args.cursor)
    try:
        exporter = OutboxOtelExporter(args.db, config)
        status = exporter.status(run_id=args.run_id)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(status.to_dict(), indent=2, sort_keys=True))
    else:
        print(f"Database: {status.db_path}")
        print(f"Cursor:   {status.cursor_path}")
        print(
            f"Progress: last_seq={status.last_seq} latest_seq={status.latest_outbox_seq} "
            f"pending={status.pending_events}"
        )
        print(
            f"Totals:   spans_exported={status.spans_exported_total} "
            f"sdk_available={status.sdk_available}"
        )
    return 0


def _handle_otel_help(args: argparse.Namespace) -> int:
    parser: argparse.ArgumentParser = args._otel_parser
    parser.print_help()
    return 0


def _register_export(subparsers: Any) -> None:
    export_p: argparse.ArgumentParser = subparsers.add_parser(
        "export",
        help="Export content-filtered scalar outbox spans via OTLP/HTTP JSON v1.",
    )
    export_p.add_argument("--db", required=True, type=Path, help="Kernel SQLite database path.")
    export_p.add_argument(
        "--endpoint",
        default=None,
        help="OTLP/HTTP traces endpoint URL (default: OTEL_EXPORTER_OTLP_ENDPOINT or loopback).",
    )
    export_p.add_argument(
        "--cursor",
        type=Path,
        default=None,
        help="Optional atomic cursor JSON path (default: <db_dir>/otel_cursor.json).",
    )
    export_p.add_argument("--run-id", default=None, help="Optional filter for a single run ID.")
    export_p.add_argument(
        "--limit",
        type=int,
        default=500,
        help="Maximum outbox events to export per batch (default: 500).",
    )
    export_p.add_argument(
        "--no-loopback",
        action="store_true",
        help="Disallow localhost/127.0.0.1/::1 OTLP endpoints.",
    )
    export_p.add_argument(
        "--dry-run",
        action="store_true",
        help="Build filtered OTLP JSON without sending HTTP requests or advancing cursor.",
    )
    export_p.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON output.",
    )
    export_p.set_defaults(handler=_handle_export)


def _register_status(subparsers: Any) -> None:
    status_p: argparse.ArgumentParser = subparsers.add_parser(
        "status",
        help="Show read-only outbox watermark and OTel exporter cursor state.",
    )
    status_p.add_argument("--db", required=True, type=Path, help="Kernel SQLite database path.")
    status_p.add_argument(
        "--cursor",
        type=Path,
        default=None,
        help="Optional cursor JSON path (default: <db_dir>/otel_cursor.json).",
    )
    status_p.add_argument("--run-id", default=None, help="Optional filter for a single run ID.")
    status_p.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON output.",
    )
    status_p.set_defaults(handler=_handle_status)


def register(subparsers: Any) -> None:
    """Register the `otel` subcommand tree on the `rdk` CLI parser."""
    parser: argparse.ArgumentParser = subparsers.add_parser(
        "otel",
        help="Content-filtered OpenTelemetry outbox exporter (`#131`).",
    )
    otel_sub = parser.add_subparsers(dest="otel_action", metavar="<action>")
    _register_export(otel_sub)
    _register_status(otel_sub)
    parser.set_defaults(handler=_handle_otel_help, _otel_parser=parser)
