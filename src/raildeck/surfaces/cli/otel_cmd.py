"""`rdk otel` subcommand (stdlib-only top-level; lazy telemetry imports)."""

from __future__ import annotations

import argparse
import asyncio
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
    from raildeck.runtime.telemetry.otlp_signals import parse_signals

    try:
        signals = parse_signals(args.signals)
        config = OtelExporterConfig(
            endpoint=_resolve_endpoint(args.endpoint),
            cursor_path=args.cursor,
            allow_loopback=not bool(args.no_loopback),
            batch_limit=max(1, int(args.limit)),
            include_genai_semconv=bool(args.genai_semconv),
            signals=signals,
        )
        exporter = OutboxOtelExporter(args.db, config)
        result = exporter.export_signals(
            signals=signals, run_id=args.run_id, dry_run=bool(args.dry_run)
        )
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
        sigs = ",".join(signals)
        print(
            f"[{state}] otel {mode}: spans={result.spans_exported} "
            f"seq={result.previous_seq}->{result.new_seq} signals={sigs} "
            f"endpoint={result.endpoint}"
        )
        if result.error:
            print(f"  error: {result.error}", file=sys.stderr)
    return 0 if result.ok else 1


def _handle_watch(args: argparse.Namespace) -> int:
    # Lazy imports preserve <150 ms CLI cold-start isolation.
    from raildeck.runtime.telemetry.otel_exporter import (
        OtelEndpointError,
        OtelExporterConfig,
        OutboxOtelExporter,
    )
    from raildeck.runtime.telemetry.otlp_signals import parse_signals
    from raildeck.runtime.telemetry.streamer import OutboxOtelStreamer, StreamerConfig

    if not args.db.exists():
        print(f"error: Kernel SQLite database not found: {args.db}", file=sys.stderr)
        return 2
    try:
        signals = parse_signals(args.signals)
        exp_cfg = OtelExporterConfig(
            endpoint=_resolve_endpoint(args.endpoint),
            cursor_path=args.cursor,
            allow_loopback=not bool(args.no_loopback),
            batch_limit=max(1, int(args.limit)),
            include_genai_semconv=True,
            signals=signals,
        )
        exporter = OutboxOtelExporter(args.db, exp_cfg)
        stream_cfg = StreamerConfig(
            poll_interval_seconds=float(args.interval),
            signals=signals,
            run_id=args.run_id,
            dry_run=bool(args.dry_run),
            max_cycles=args.max_cycles,
        )
        streamer = OutboxOtelStreamer(exporter, stream_cfg)
        stats = asyncio.run(streamer.run())
    except KeyboardInterrupt:
        return 0
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (OtelEndpointError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(stats.to_dict(), indent=2, sort_keys=True))
    else:
        state = "OK" if stats.consecutive_failures == 0 else "FAIL"
        sigs = ",".join(stats.signals)
        print(
            f"[{state}] otel watch: cycles={stats.cycles} batches={stats.batches_exported} "
            f"spans={stats.spans_exported} last_seq={stats.last_seq} signals={sigs}"
        )
        if stats.last_error:
            print(f"  error: {stats.last_error}", file=sys.stderr)
    return 0 if stats.consecutive_failures == 0 else 1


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


def _add_common_export_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--db", required=True, type=Path, help="Kernel SQLite database path.")
    parser.add_argument(
        "--endpoint",
        default=None,
        help="OTLP/HTTP endpoint URL (default: OTEL_EXPORTER_OTLP_ENDPOINT or loopback).",
    )
    parser.add_argument(
        "--cursor",
        type=Path,
        default=None,
        help="Optional atomic cursor JSON path (default: <db_dir>/otel_cursor.json).",
    )
    parser.add_argument("--run-id", default=None, help="Optional filter for a single run ID.")
    parser.add_argument(
        "--limit",
        type=int,
        default=500,
        help="Maximum outbox events to export per batch (default: 500).",
    )
    parser.add_argument(
        "--no-loopback",
        action="store_true",
        help="Disallow localhost/127.0.0.1/::1 OTLP endpoints.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Build filtered OTLP JSON without sending HTTP requests or advancing cursor.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON output.",
    )


def _register_export(subparsers: Any) -> None:
    export_p: argparse.ArgumentParser = subparsers.add_parser(
        "export",
        help="Export content-filtered scalar outbox signals via OTLP/HTTP JSON v1.",
    )
    _add_common_export_args(export_p)
    export_p.add_argument(
        "--signals",
        default="traces",
        help="Comma-separated OTLP signals to export: traces,metrics,logs (default: traces).",
    )
    export_p.add_argument(
        "--genai-semconv",
        action="store_true",
        help="Attach OTel GenAI Semantic Convention attributes (gen_ai.*) to trace spans.",
    )
    export_p.set_defaults(handler=_handle_export)


def _register_watch(subparsers: Any) -> None:
    watch_p: argparse.ArgumentParser = subparsers.add_parser(
        "watch",
        help="Tail outbox events live and stream OTLP traces/metrics/logs.",
    )
    _add_common_export_args(watch_p)
    watch_p.add_argument(
        "--signals",
        default="traces,metrics,logs",
        help="Comma-separated OTLP signals to stream (default: traces,metrics,logs).",
    )
    watch_p.add_argument(
        "--interval",
        type=float,
        default=2.0,
        help="Polling interval in seconds between export cycles (default: 2.0).",
    )
    watch_p.add_argument(
        "--max-cycles",
        type=int,
        default=None,
        help="Optional maximum number of polling cycles before exiting.",
    )
    watch_p.set_defaults(handler=_handle_watch)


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
    _register_watch(otel_sub)
    _register_status(otel_sub)
    parser.set_defaults(handler=_handle_otel_help, _otel_parser=parser)
