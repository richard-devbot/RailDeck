#!/usr/bin/env python3
"""Generate build-recorded compact MCP catalog and SHA-256 digest from registry.py."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from raildeck.surfaces.mcp.registry import (  # noqa: E402
    HOT_TOOL_NAMES,
    TOOL_FAMILIES,
    TOOL_SPECS,
    McpToolSpec,
)

DEFAULT_OUTPUT_DIR = SRC_DIR / "raildeck" / "surfaces" / "mcp" / "generated"
CATALOG_FILENAME = "mcp_catalog.json"
DIGEST_FILENAME = "mcp_catalog.sha256"


def _canonical_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def _serialize_tool(spec: McpToolSpec) -> dict[str, Any]:
    return {
        "name": spec.name,
        "family": spec.family,
        "effect": spec.effect,
        "hot": spec.hot,
        "description": spec.description,
        "input_schema": spec.input_schema,
        "output_schema": spec.output_schema,
        "annotations": spec.annotations,
    }


def _wire_tool(spec: McpToolSpec) -> dict[str, Any]:
    return {
        "name": spec.name,
        "description": spec.description,
        "inputSchema": spec.input_schema,
    }


def build_catalog_document() -> dict[str, Any]:
    """Compile the deterministic catalog JSON document with embedded canonical SHA-256."""
    hot_wire = [_wire_tool(spec) for spec in TOOL_SPECS if spec.hot]
    full_wire = [_wire_tool(spec) for spec in TOOL_SPECS]
    hot_bytes = len(json.dumps(hot_wire, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    full_bytes = len(
        json.dumps(full_wire, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    )
    reduction = round(1.0 - (hot_bytes / full_bytes), 4) if full_bytes else 0.0
    body: dict[str, Any] = {
        "catalog_version": "1.0",
        "families": list(TOOL_FAMILIES),
        "hot_tools": list(HOT_TOOL_NAMES),
        "tool_count": len(TOOL_SPECS),
        "metrics": {
            "unit": "bytes",
            "hot_wire_bytes": hot_bytes,
            "full_wire_bytes": full_bytes,
            "byte_reduction_ratio": reduction,
        },
        "tools": [_serialize_tool(spec) for spec in TOOL_SPECS],
    }
    digest = hashlib.sha256(_canonical_bytes(body)).hexdigest()
    return {**body, "sha256": digest}


def build_expected_files() -> dict[str, bytes]:
    """Return exact expected bytes for mcp_catalog.json and mcp_catalog.sha256."""
    doc = build_catalog_document()
    catalog_bytes = (
        json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    ).encode("utf-8")
    file_digest = hashlib.sha256(catalog_bytes).hexdigest()
    digest_bytes = f"{file_digest}  {CATALOG_FILENAME}\n".encode()
    return {
        CATALOG_FILENAME: catalog_bytes,
        DIGEST_FILENAME: digest_bytes,
    }


def check_catalog(output_dir: Path) -> list[str]:
    """Compare on-disk generated MCP catalog against registry.py and report any drift."""
    expected = build_expected_files()
    issues: list[str] = []
    if not output_dir.is_dir():
        return [f"Missing generated MCP catalog directory: {output_dir}"]
    for name, expected_bytes in sorted(expected.items()):
        target = output_dir / name
        if not target.is_file():
            issues.append(f"Missing generated file: {name}")
        elif target.read_bytes() != expected_bytes:
            issues.append(f"Drifted generated file: {name}")
    return issues


def write_catalog(output_dir: Path) -> dict[str, Any]:
    """Write deterministic mcp_catalog.json and mcp_catalog.sha256 to output_dir."""
    expected = build_expected_files()
    output_dir.mkdir(parents=True, exist_ok=True)
    for name, payload in sorted(expected.items()):
        (output_dir / name).write_bytes(payload)
    return build_catalog_document()


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint supporting `--check` and `--output-dir`."""
    parser = argparse.ArgumentParser(description="Record compact MCP tool catalog + SHA-256.")
    parser.add_argument("--check", action="store_true", help="Exit non-zero on catalog drift.")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Destination directory for generated MCP catalog artifacts.",
    )
    args = parser.parse_args(argv)
    if args.check:
        issues = check_catalog(args.output_dir)
        if issues:
            for issue in issues:
                print(issue, file=sys.stderr)
            return 1
        print(f"OK: {len(TOOL_SPECS)} MCP tools and SHA-256 digest verified.")
        return 0
    doc = write_catalog(args.output_dir)
    print(
        f"Recorded {doc['tool_count']} MCP tools (sha256={doc['sha256'][:12]}...) "
        f"in {args.output_dir}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
