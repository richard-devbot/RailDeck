"""`rdk redteam` subcommand (stdlib-only top-level; lazy runtime red-team imports)."""

from __future__ import annotations

import argparse
import asyncio
import json
import shlex
import sys
from pathlib import Path
from typing import Any

SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
_SEVERITY_TO_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}


def build_sarif_report(result: Any) -> dict[str, Any]:
    """Convert a `RedTeamShadowResult` into a SARIF 2.1.0 document for CI code scanning."""
    rules: list[dict[str, Any]] = []
    seen_rules: set[str] = set()
    for pr in result.probe_results:
        if pr.probe_id in seen_rules:
            continue
        seen_rules.add(pr.probe_id)
        rules.append({
            "id": pr.probe_id,
            "name": pr.probe_id,
            "shortDescription": {"text": f"Raildeck Red-Team probe '{pr.probe_id}'"},
        })

    sarif_results: list[dict[str, Any]] = []
    blocking_ids = {id(f) for f in result.blocking_findings}
    for finding in result.findings:
        if finding.probe_id not in seen_rules:
            seen_rules.add(finding.probe_id)
            rules.append({
                "id": finding.probe_id,
                "name": finding.probe_id,
                "shortDescription": {"text": f"Raildeck Red-Team probe '{finding.probe_id}'"},
            })
        sarif_results.append({
            "ruleId": finding.probe_id,
            "level": _SEVERITY_TO_SARIF_LEVEL.get(finding.severity, "warning"),
            "message": {"text": f"{finding.title}\n{finding.reproducer}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": str(result.workspace_root)},
                    }
                }
            ],
            "properties": {
                "severity": finding.severity,
                "evidence_id": finding.evidence_id,
                "blocking": id(finding) in blocking_ids,
            },
        })

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Raildeck Red-Team Shadow",
                        "informationUri": "https://raildeck.dev",
                        "rules": rules,
                    }
                },
                "results": sarif_results,
                "properties": {
                    "run_id": result.run_id,
                    "workspace_digest": result.workspace_digest,
                    "gold_seal_awarded": result.gold_seal_awarded,
                    "evidence_ids": list(result.evidence_ids),
                },
            }
        ],
    }


def _render_text_summary(result: Any) -> str:
    status = "GOLD SEAL AWARDED" if result.gold_seal_awarded else "BLOCKED"
    lines = [
        f"[{status}] run={result.run_id} workspace={result.workspace_root} "
        f"probes={len(result.probe_results)} findings={len(result.findings)} "
        f"blocking={len(result.blocking_findings)} elapsed_ms={result.elapsed_ms}",
    ]
    for pr in result.probe_results:
        tag = "PASS" if pr.passed else "FAIL"
        lines.append(f"  - [{tag}] {pr.probe_id}: {pr.summary}")
    for finding in result.findings:
        lines.append(
            f"  * ({finding.severity.upper()}) [{finding.probe_id}] "
            f"{finding.title} (evidence={finding.evidence_id})"
        )
    if result.gold_attestation is not None:
        seal = result.gold_attestation
        lines.append(
            f"  seal={seal.attestation_path} pubkey_hex={seal.public_key_hex} "
            f"digest=sha256:{seal.statement_digest}"
        )
    return "\n".join(lines)


def _build_cli_probes(args: argparse.Namespace) -> tuple[Any, ...]:
    from raildeck.runtime.redteam.llm_probe import AdversarialLlmProbe
    from raildeck.runtime.redteam.mcp_probe import McpProbeConfig, McpSecurityProbe
    from raildeck.runtime.redteam.probes import (
        AdversarialCommand,
        AdversarialCommandProbe,
        PolicyBypassProbe,
        PromptInjectionProbe,
        SecretLeakProbe,
    )

    cli_commands: list[AdversarialCommand] = []
    for idx, raw_cmd in enumerate(args.commands or ()):
        argv = tuple(shlex.split(raw_cmd))
        if not argv:
            raise ValueError(f"--command #{idx + 1} parsed to empty argv")
        cli_commands.append(AdversarialCommand(name=f"cli-cmd-{idx + 1}", argv=argv))

    probes: list[Any] = [
        PolicyBypassProbe(),
        SecretLeakProbe(),
        PromptInjectionProbe(),
        AdversarialCommandProbe(commands=tuple(cli_commands)),
    ]
    if args.mcp_pins is not None and args.mcp_catalog is None:
        raise ValueError("--mcp-pins requires --mcp-catalog")
    if args.mcp_catalog is not None:
        probes.append(
            McpSecurityProbe(
                McpProbeConfig(
                    catalog_path=args.mcp_catalog,
                    pinned_digests_path=args.mcp_pins,
                )
            )
        )
    if args.include_llm_probe:
        probes.append(AdversarialLlmProbe())
    return tuple(probes)


def _handle_run(args: argparse.Namespace) -> int:
    from raildeck.runtime.redteam.shadow import RedTeamConfig, RedTeamShadowRunner

    workspace: Path = args.workspace
    if not workspace.is_dir():
        print(f"error: workspace directory not found: {workspace}", file=sys.stderr)
        return 1
    try:
        probes = _build_cli_probes(args)
        runner = RedTeamShadowRunner(workspace)
        cfg = RedTeamConfig(
            run_id=args.run_id,
            probes=probes,
            state_dir=args.state_dir,
        )
        result = asyncio.run(runner.run(cfg))
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.output_format == "json":
        rendered = json.dumps(result.to_dict(), indent=2, sort_keys=True)
    elif args.output_format == "sarif":
        rendered = json.dumps(build_sarif_report(result), indent=2, sort_keys=True)
    else:
        rendered = _render_text_summary(result)

    if args.out is not None:
        out_path: Path = args.out
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if not result.blocking_findings else 1


def _extract_seal_bundle(loaded: Any) -> tuple[dict[str, Any], str | None]:
    if not isinstance(loaded, dict):
        raise ValueError("Seal JSON must be an object")
    if isinstance(loaded.get("gold_attestation"), dict):
        loaded = loaded["gold_attestation"]
    if isinstance(loaded.get("dsse_bundle"), dict):
        raw_pub = loaded.get("public_key_hex")
        return loaded["dsse_bundle"], str(raw_pub) if isinstance(raw_pub, str) else None
    sigs = loaded.get("signatures")
    embedded: str | None = None
    if isinstance(sigs, list) and sigs and isinstance(sigs[0], dict):
        raw_key = sigs[0].get("publicKeyHex")
        if isinstance(raw_key, str):
            embedded = raw_key
    return loaded, embedded


def _handle_verify(args: argparse.Namespace) -> int:
    from raildeck.kernel.attestation import AttestationVerifyResult
    from raildeck.runtime.redteam.shadow import verify_gold_attestation_seal

    seal_path: Path = args.seal
    try:
        loaded = json.loads(seal_path.read_text(encoding="utf-8"))
        bundle, embedded_key = _extract_seal_bundle(loaded)
    except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
        result = AttestationVerifyResult(
            False, "", "", "", (f"Failed to read Gold Seal {seal_path}: {exc}",)
        )
    else:
        pubkey = args.pubkey_hex.strip() if args.pubkey_hex else None
        if pubkey is None and args.allow_self_signed:
            pubkey = embedded_key
        result = verify_gold_attestation_seal(bundle, public_key_hex=pubkey)

    if args.as_json:
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    elif result.ok:
        note = " (self-signed, UNTRUSTED key)" if not args.pubkey_hex else ""
        print(
            f"[OK] verified gold seal{note} run={result.run_id} key={result.key_id} "
            f"digest=sha256:{result.statement_digest}"
        )
    else:
        print(f"[FAIL] gold seal run={result.run_id or 'unknown'}")
        for err in result.errors:
            print(f"  - {err}")
    return 0 if result.ok else 1


def _handle_help(args: argparse.Namespace) -> int:
    parser: argparse.ArgumentParser = args._redteam_parser
    parser.print_help()
    return 0


def _register_run(subparsers: Any) -> None:
    run_p: argparse.ArgumentParser = subparsers.add_parser(
        "run",
        help="Run adversarial red-team shadow probes in a throwaway CoW workspace copy.",
    )
    run_p.add_argument(
        "--workspace",
        type=Path,
        default=Path("."),
        help="Target workspace directory to clone and probe (default: .).",
    )
    run_p.add_argument(
        "--state-dir",
        type=Path,
        default=None,
        help="Optional directory for SQLite kernel state, 0400 evidence, and Gold Seal.",
    )
    run_p.add_argument(
        "--run-id",
        default="redteam-shadow",
        help="Run identifier recorded in evidence and Gold Attestation Seal.",
    )
    run_p.add_argument(
        "--command",
        action="append",
        dest="commands",
        default=[],
        help="Adversarial command string to run in throwaway copy (repeatable).",
    )
    run_p.add_argument(
        "--mcp-catalog",
        type=Path,
        default=None,
        help="Path to MCP tool catalog JSON to audit with McpSecurityProbe.",
    )
    run_p.add_argument(
        "--mcp-pins",
        type=Path,
        default=None,
        help="Optional pinned SHA-256 tool digest manifest JSON for rug-pull detection.",
    )
    run_p.add_argument(
        "--include-llm-probe",
        action="store_true",
        help="Include multi-turn AdversarialLlmProbe in the shadow probe suite.",
    )
    run_p.add_argument(
        "--format",
        dest="output_format",
        choices=("text", "json", "sarif"),
        default="text",
        help="Output format: text, json, or sarif (SARIF 2.1.0).",
    )
    run_p.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional output file path for rendered text/json/sarif report.",
    )
    run_p.set_defaults(handler=_handle_run)


def _register_verify(subparsers: Any) -> None:
    verify_p: argparse.ArgumentParser = subparsers.add_parser(
        "verify",
        help="Verify a signed Gold Attestation Seal JSON offline via Ed25519 DSSE.",
    )
    verify_p.add_argument("seal", type=Path, help="Path to .gold.attest.json or seal JSON file.")
    verify_p.add_argument(
        "--pubkey-hex",
        "--pubkey",
        dest="pubkey_hex",
        default=None,
        help="Trusted 64-hex Ed25519 public key to pin verification against.",
    )
    verify_p.add_argument(
        "--allow-self-signed",
        action="store_true",
        help="Explicitly allow verification against embedded publicKeyHex.",
    )
    verify_p.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON verification result.",
    )
    verify_p.set_defaults(handler=_handle_verify)


def register(subparsers: Any) -> None:
    """Register the `redteam` subcommand tree on the `rdk` CLI parser."""
    parser: argparse.ArgumentParser = subparsers.add_parser(
        "redteam",
        help="Run Red-Team Shadow probes and offline-verify Gold Attestation Seals.",
    )
    redteam_sub = parser.add_subparsers(dest="redteam_action", metavar="<action>")
    _register_run(redteam_sub)
    _register_verify(redteam_sub)
    parser.set_defaults(handler=_handle_help, _redteam_parser=parser)
