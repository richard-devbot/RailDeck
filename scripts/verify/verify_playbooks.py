#!/usr/bin/env python3
"""Gate #11: Thin CLI wrapper around `raildeck.playbooks.linter` (PB-001..PB-014)."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

_SRC_DIR = Path(__file__).resolve().parents[2] / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from raildeck.playbooks.linter import LintFinding, lint_repository  # noqa: E402

Finding = LintFinding


def verify_playbooks(root: Path, *, include_packs: bool = False) -> list[LintFinding]:
    """Run deterministic rules PB-001..PB-014 across core (and optional pack) playbooks."""
    return list(lint_repository(root, include_packs=include_packs).findings)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint preserving exact flags, output format, and exit codes."""
    ap = argparse.ArgumentParser(description="Lint Raildeck playbooks (PB-001..PB-014).")
    ap.add_argument("--root", type=Path, default=Path.cwd())
    ap.add_argument("--include-packs", action="store_true")
    ap.add_argument("--json", action="store_true", dest="as_json")
    args = ap.parse_args(argv)

    res = verify_playbooks(args.root.resolve(), include_packs=args.include_packs)
    errs = [f for f in res if f.severity == "ERROR"]
    warns = [f for f in res if f.severity == "WARN"]
    if args.as_json:
        print(
            json.dumps(
                {
                    "ok": not errs,
                    "error_count": len(errs),
                    "warn_count": len(warns),
                    "findings": [asdict(f) for f in res],
                },
                indent=2,
            )
        )
    else:
        lines = [f"[{f.severity}] {f.rule} {f.path}: {f.message}" for f in res]
        if not errs:
            lines.append(f"verify_playbooks: OK (0 errors, {len(warns)} warnings)")
        print("\n".join(lines))
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
