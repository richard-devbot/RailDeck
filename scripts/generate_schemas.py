#!/usr/bin/env python3
"""Generate Draft 2020-12 JSON Schemas and manifest.sha256 from Layer 1 contracts."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from pydantic import BaseModel  # noqa: E402

from raildeck import contracts  # noqa: E402

DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"
DEFAULT_OUTPUT_DIR = SRC_DIR / "raildeck" / "contracts" / "generated"

SCHEMA_MODELS: tuple[type[BaseModel], ...] = (
    contracts.ParameterBudget,
    contracts.LimitDetails,
    contracts.ResourceConstraintPayload,
    contracts.ToolAction,
    contracts.BudgetCeiling,
    contracts.PolicyContext,
    contracts.Decision,
    contracts.Run,
    contracts.Task,
    contracts.Attempt,
    contracts.Approval,
    contracts.GatePolicy,
    contracts.CommandEnvelope,
    contracts.InboxMessage,
    contracts.OutboxEvent,
    contracts.EvidenceRecord,
    contracts.EvidenceRef,
    contracts.EvidenceUnknown,
    contracts.EvidenceBundle,
    contracts.DeliveryPage,
    contracts.StudioProjection,
    contracts.DesktopObservation,
    contracts.ComputerProposal,
    contracts.ComputerAuthorization,
    contracts.EffectJournalEntry,
    contracts.EnvironmentReport,
    contracts.DecisionQuestion,
    contracts.StageArtifact,
    contracts.GovernancePackSpec,
    contracts.MissionSpec,
    contracts.ReleaseReceipt,
    contracts.EntitlementClaims,
    contracts.EntitlementDecision,
    contracts.UsageEvent,
    contracts.UsageSummary,
)


def _to_snake(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


def _render_model_schema(model: type[BaseModel]) -> tuple[str, bytes]:
    slug = _to_snake(model.__name__)
    filename = f"{slug}.schema.json"
    raw: dict[str, Any] = model.model_json_schema()
    schema: dict[str, Any] = {
        "$schema": DRAFT_2020_12,
        "$id": f"https://raildeck.dev/schemas/{filename}",
        **raw,
    }
    payload = (json.dumps(schema, indent=2, sort_keys=True) + "\n").encode("utf-8")
    return filename, payload


def build_expected_files() -> dict[str, bytes]:
    """Build deterministic schema files plus `manifest.sha256` in memory."""
    files: dict[str, bytes] = {}
    for model in SCHEMA_MODELS:
        filename, payload = _render_model_schema(model)
        files[filename] = payload
    manifest_lines = [
        f"{hashlib.sha256(files[name]).hexdigest()}  {name}"
        for name in sorted(files)
    ]
    files["manifest.sha256"] = ("\n".join(manifest_lines) + "\n").encode("utf-8")
    return files


def check_schemas(output_dir: Path) -> list[str]:
    """Compare on-disk generated schemas against in-memory Pydantic schemas."""
    expected = build_expected_files()
    issues: list[str] = []
    if not output_dir.is_dir():
        return [f"Missing generated schema directory: {output_dir}"]
    actual_names = {
        p.name for p in output_dir.iterdir()
        if p.is_file() and (p.name.endswith(".schema.json") or p.name == "manifest.sha256")
    }
    for extra in sorted(actual_names - set(expected)):
        issues.append(f"Stale generated file: {extra}")
    for name, expected_bytes in sorted(expected.items()):
        target = output_dir / name
        if not target.is_file():
            issues.append(f"Missing generated file: {name}")
        elif target.read_bytes() != expected_bytes:
            issues.append(f"Drifted generated file: {name}")
    return issues


def write_schemas(output_dir: Path) -> int:
    """Write deterministic schema files and remove stale generated files."""
    expected = build_expected_files()
    output_dir.mkdir(parents=True, exist_ok=True)
    for path in output_dir.iterdir():
        is_managed = path.name.endswith(".schema.json") or path.name == "manifest.sha256"
        if path.is_file() and is_managed and path.name not in expected:
            path.unlink()
    for name, payload in sorted(expected.items()):
        (output_dir / name).write_bytes(payload)
    return len(expected)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint supporting `--check` and `--output-dir`."""
    parser = argparse.ArgumentParser(description="Generate Layer 1 JSON Schemas.")
    parser.add_argument("--check", action="store_true", help="Exit non-zero on schema drift.")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Destination directory for generated schemas.",
    )
    args = parser.parse_args(argv)
    if args.check:
        issues = check_schemas(args.output_dir)
        if issues:
            for issue in issues:
                print(issue, file=sys.stderr)
            return 1
        print(f"OK: {len(SCHEMA_MODELS)} Draft 2020-12 schemas and manifest.sha256 verified.")
        return 0
    written = write_schemas(args.output_dir)
    print(f"Generated {written - 1} Draft 2020-12 schemas + manifest.sha256 in {args.output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
