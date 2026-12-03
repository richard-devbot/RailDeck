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
        print(render_pr_badge(bundle, public_key_hex=signing_key.public_key_hex))
    else:
        print(
            f"[OK] exported run={args.run_id} key={signing_key.key_id} "
            f"digest=sha256:{bundle['statementDigest']} out={out_path}"
        )
    return 0


def _read_pubkey_file(path: Path) -> str:
    raw_bytes = path.read_bytes()
    if len(raw_bytes) == 32:
        return raw_bytes.hex()
    text = raw_bytes.decode("utf-8").strip()
    if text.startswith("{"):
        parsed = json.loads(text)
        if not isinstance(parsed, dict) or not isinstance(parsed.get("public_key_hex"), str):
            raise ValueError(f"Key file {path} JSON is missing string 'public_key_hex'")
        return str(parsed["public_key_hex"]).strip().lower()
    return text.lower()


def _resolve_verify_pubkey(args: argparse.Namespace) -> tuple[str | None, str | None]:
    if args.public_key and args.pubkey_file is not None:
        return None, "Specify either --pubkey/--public-key or --pubkey-file, not both"
    if args.pubkey_file is not None:
        try:
            return _read_pubkey_file(args.pubkey_file), None
        except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            return None, f"Failed to read public key file {args.pubkey_file}: {exc}"
    if args.public_key is not None:
        return str(args.public_key).strip(), None
    return None, None


def _handle_verify(args: argparse.Namespace) -> int:
    from raildeck.kernel.attestation import AttestationVerifyResult, verify_flight_recorder_bundle

    bundle_path: Path = args.bundle
    resolved_pub, pub_err = _resolve_verify_pubkey(args)
    if pub_err is not None:
        result = AttestationVerifyResult(False, "", "", "", (pub_err,))
    else:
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
            result = verify_flight_recorder_bundle(
                loaded,
                public_key_hex=resolved_pub,
                allow_untrusted_embedded_key=bool(args.allow_self_signed),
            )

    if args.as_json:
        print(json.dumps(result.to_dict(), indent=2))
    elif result.ok:
        mode_note = " (self-signed, UNTRUSTED key)" if resolved_pub is None else ""
        print(
            f"[OK] verified{mode_note} run={result.run_id} key={result.key_id} "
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
    export_p.add_argument(
        "--db",
        type=Path,
        default=Path(".raildeck/kernel.sqlite3"),
        help="SQLite kernel database path (default: ./.raildeck/kernel.sqlite3).",
    )
    export_p.add_argument(
        "--evidence-dir",
        type=Path,
        default=Path(".raildeck/evidence"),
        help="EvidenceStore root directory (default: ./.raildeck/evidence).",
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
        "--pubkey",
        "--public-key",
        dest="public_key",
        default=None,
        help="Trusted 64-hex Ed25519 public key to pin verification against.",
    )
    verify_p.add_argument(
        "--pubkey-file",
        type=Path,
        default=None,
        help="Path to trusted Ed25519 public key (64-hex text, raw 32-byte, or key JSON).",
    )
    verify_p.add_argument(
        "--allow-self-signed",
        action="store_true",
        help="Explicitly allow verification against untrusted embedded publicKeyHex.",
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
