"""`rdk attest` subcommand (stdlib-only top-level; lazy kernel attestation imports)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def _load_or_create_key(key_path: Path | None) -> Any:
    from raildeck.kernel.attestation import Ed25519KeyPair

    if key_path is None:
        return Ed25519KeyPair.generate()
    if key_path.exists():
        return Ed25519KeyPair.load_private_key(key_path)
    kp = Ed25519KeyPair.generate()
    kp.save_private_key(key_path)
    return kp


def _handle_export(args: argparse.Namespace) -> int:
    from raildeck.kernel.attestation import build_flight_recorder_bundle, render_pr_badge
    from raildeck.kernel.db import KernelDatabase
    from raildeck.kernel.evidence import EvidenceStore

    try:
        signing_key = _load_or_create_key(args.key)
        with KernelDatabase(args.db) as db:
            evidence = EvidenceStore(args.evidence_dir, db=db)
            bundle = build_flight_recorder_bundle(
                db=db,
                evidence=evidence,
                run_id=args.run_id,
                signing_key=signing_key,
                base_commit=args.base_commit,
                diff_sha256=args.diff_sha256,
                enforcement_tier=args.enforcement_tier,
                policy_digest=args.policy_digest,
            )
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    out_path: Path = args.out
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if args.badge:
        print(render_pr_badge(bundle))
    else:
        print(
            f"[OK] exported run={args.run_id} key={signing_key.key_id} "
            f"digest=sha256:{bundle['statementDigest']} out={out_path}"
        )
    return 0


def _handle_verify(args: argparse.Namespace) -> int:
    from raildeck.kernel.attestation import AttestationVerifyResult, verify_flight_recorder_bundle

    bundle_path: Path = args.bundle
    try:
        loaded = json.loads(bundle_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        result = AttestationVerifyResult(
            ok=False,
            statement_digest="",
            key_id="",
            run_id="",
            errors=(f"Failed to read bundle {bundle_path}: {exc}",),
        )
    else:
        result = verify_flight_recorder_bundle(loaded, public_key_hex=args.public_key)

    if args.as_json:
        print(json.dumps(result.to_dict(), indent=2))
    elif result.ok:
        print(
            f"[OK] verified run={result.run_id} key={result.key_id} "
            f"digest=sha256:{result.statement_digest}"
        )
    else:
        print(f"[FAIL] run={result.run_id or 'unknown'} digest=sha256:{result.statement_digest}")
        for err in result.errors:
            print(f"  - {err}")
    return 0 if result.ok else 1


def _handle_attest_help(args: argparse.Namespace) -> int:
    parser: argparse.ArgumentParser = args._attest_parser
    parser.print_help()
    return 0


def _register_export(subparsers: Any) -> None:
    export_p: argparse.ArgumentParser = subparsers.add_parser(
        "export",
        help="Compile a signed DSSE/in-toto Flight Recorder bundle for a run.",
    )
    export_p.add_argument("--run-id", required=True, help="Target Raildeck run ID.")
    export_p.add_argument("--db", required=True, type=Path, help="SQLite kernel database path.")
    export_p.add_argument(
        "--evidence-dir", required=True, type=Path, help="EvidenceStore root directory."
    )
    export_p.add_argument(
        "--out", required=True, type=Path, help="Destination .attest.json output file."
    )
    export_p.add_argument(
        "--key",
        type=Path,
        default=None,
        help="Optional Ed25519 private key JSON path (generated with 0600 perms if missing).",
    )
    export_p.add_argument("--base-commit", default="HEAD", help="Git base commit SHA.")
    export_p.add_argument("--diff-sha256", default="", help="Final diff SHA-256 digest.")
    export_p.add_argument(
        "--enforcement-tier",
        default="tier_1_kernel",
        help="Governance enforcement tier recorded in predicate.",
    )
    export_p.add_argument("--policy-digest", default="", help="Policy bundle SHA-256 digest.")
    export_p.add_argument(
        "--badge",
        action="store_true",
        help="Print Markdown PR Verification Badge to stdout.",
    )
    export_p.set_defaults(handler=_handle_export)


def _register_verify(subparsers: Any) -> None:
    verify_p: argparse.ArgumentParser = subparsers.add_parser(
        "verify",
        help="Verify a signed .attest.json Flight Recorder bundle offline.",
    )
    verify_p.add_argument("bundle", type=Path, help="Path to .attest.json bundle file.")
    verify_p.add_argument(
        "--public-key",
        default=None,
        help="Optional expected 64-hex Ed25519 public key to pin verification against.",
    )
    verify_p.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON verification output.",
    )
    verify_p.set_defaults(handler=_handle_verify)


def register(subparsers: Any) -> None:
    """Register the `attest` subcommand tree on the `rdk` CLI parser."""
    parser: argparse.ArgumentParser = subparsers.add_parser(
        "attest",
        help="Export and offline-verify DSSE/in-toto Flight Recorder attestations.",
    )
    attest_sub = parser.add_subparsers(dest="attest_action", metavar="<action>")
    _register_export(attest_sub)
    _register_verify(attest_sub)
    parser.set_defaults(handler=_handle_attest_help, _attest_parser=parser)
