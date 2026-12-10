"""`rdk meter` subcommand (stdlib-only top-level; lazy kernel metering imports)."""

from __future__ import annotations

import argparse
import contextlib
import json
import sys
from pathlib import Path
from typing import Any


def _handle_summary(args: argparse.Namespace) -> int:
    from raildeck.kernel.metering import MeteringLedger

    db_path: Path = args.db
    if not db_path.exists():
        print(f"error: metering database not found: {db_path}", file=sys.stderr)
        return 1
    try:
        with MeteringLedger(db_path) as ledger:
            summary = ledger.summarize(run_id=args.run_id)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(summary.model_dump(mode="json"), indent=2, sort_keys=True))
    else:
        hw = "none" if summary.high_water_utc is None else summary.high_water_utc.isoformat()
        print(
            f"events={summary.total_events} priced={summary.priced_events} "
            f"unpriced={summary.unpriced_events} cost_usd={summary.total_cost_usd} "
            f"tokens_in={summary.total_input_tokens} tokens_out={summary.total_output_tokens} "
            f"high_water_utc={hw}"
        )
    return 0


def _read_ledger_admission_state(db_path: Path, now_utc: Any) -> tuple[Any, int]:
    from raildeck.kernel.metering import ClockRollbackError, MeteringLedger

    month_start = now_utc.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    with MeteringLedger(db_path) as ledger:
        high_water = ledger.high_water_utc()
        monthly_runs_used = ledger.count_distinct_runs(since_utc=month_start)
        # Keep pre-existing high_water so evaluate_admission emits clock_rollback_detected.
        with contextlib.suppress(ClockRollbackError):
            ledger.advance_clock(now_utc)
    return high_water, monthly_runs_used


def _handle_verify(args: argparse.Namespace) -> int:
    from raildeck.contracts import utc_now
    from raildeck.kernel.entitlements import (
        AdmissionRequest,
        EntitlementVerifyOptions,
        evaluate_admission,
        load_public_key_bytes,
    )

    try:
        token_text = Path(args.token_file).read_text(encoding="utf-8").strip()
        pubkey_bytes = load_public_key_bytes(args.pubkey)
        now_utc = utc_now()
        high_water = None
        monthly_runs_used: int | None = None
        if args.db is not None:
            db_path = Path(args.db)
            if not db_path.exists():
                print(f"error: metering database not found: {db_path}", file=sys.stderr)
                return 1
            high_water, monthly_runs_used = _read_ledger_admission_state(db_path, now_utc)
        request = AdmissionRequest(
            mode=args.mode,
            required_feature=args.feature,
            monthly_runs_used=monthly_runs_used,
            options=EntitlementVerifyOptions(
                now_utc=now_utc,
                revoked_jtis=frozenset(args.revoked_jti or ()),
                ledger_high_water_utc=high_water,
            ),
        )
        decision = evaluate_admission(token_text, pubkey_bytes, request)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(decision.model_dump(mode="json"), indent=2, sort_keys=True))
    else:
        tag = "[OK]" if decision.allowed else "[DENY]"
        print(
            f"{tag} mode={decision.mode} reason={decision.reason} "
            f"in_grace={decision.in_grace} jti={decision.claims_jti or 'none'}"
        )
    return 0 if decision.allowed else 1


def _handle_meter_help(args: argparse.Namespace) -> int:
    parser: argparse.ArgumentParser = args._meter_parser
    parser.print_help()
    return 0


def _register_summary(subparsers: Any) -> None:
    summary_p: argparse.ArgumentParser = subparsers.add_parser(
        "summary",
        help="Summarize honest priced and unpriced usage from a metering ledger.",
    )
    summary_p.add_argument(
        "--db",
        required=True,
        type=Path,
        help="SQLite metering ledger database path.",
    )
    summary_p.add_argument(
        "--run-id",
        default=None,
        help="Optional run_id filter.",
    )
    summary_p.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON summary.",
    )
    summary_p.set_defaults(handler=_handle_summary)


def _register_verify(subparsers: Any) -> None:
    verify_p: argparse.ArgumentParser = subparsers.add_parser(
        "verify",
        help="Offline-verify an Ed25519 entitlement token against a trusted public key.",
    )
    verify_p.add_argument(
        "token_file",
        type=Path,
        help="Path to compact Ed25519 entitlement token file.",
    )
    verify_p.add_argument(
        "--pubkey",
        required=True,
        type=Path,
        help="Path to trusted 32-byte Ed25519 public key (raw, hex, or key JSON).",
    )
    verify_p.add_argument(
        "--mode",
        choices=("observe", "warn", "enforce"),
        default="enforce",
        help="Admission policy mode (default: enforce).",
    )
    verify_p.add_argument(
        "--db",
        type=Path,
        default=None,
        help="Optional metering ledger DB for monotonic clock-rollback enforcement.",
    )
    verify_p.add_argument(
        "--feature",
        default=None,
        help="Optional required entitlement feature flag.",
    )
    verify_p.add_argument(
        "--revoked-jti",
        action="append",
        default=[],
        help="Revoked token jti (may be passed multiple times).",
    )
    verify_p.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON admission decision.",
    )
    verify_p.set_defaults(handler=_handle_verify)


def register(subparsers: Any) -> None:
    """Register the `meter` subcommand tree on the `rdk` CLI parser."""
    parser: argparse.ArgumentParser = subparsers.add_parser(
        "meter",
        help="Inspect honest metering ledgers and offline-verify Ed25519 entitlements.",
    )
    meter_sub = parser.add_subparsers(dest="meter_action", metavar="<action>")
    _register_summary(meter_sub)
    _register_verify(meter_sub)
    parser.set_defaults(handler=_handle_meter_help, _meter_parser=parser)
