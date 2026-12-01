#!/usr/bin/env python3
"""Compact <=10-line stdout runner for all static Iron-Law checks -> JSON report."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path

REPORT_REL_PATH = Path(".cache/static-checks/report.json")


@dataclass(frozen=True)
class GateResult:
    name: str
    status: str  # "pass" | "fail" | "skip"
    exit_code: int
    duration_s: float
    command: list[str]
    stdout: str
    stderr: str


def _first_detail_line(stdout: str, stderr: str) -> str:
    for stream in (stderr, stdout):
        for line in stream.splitlines():
            stripped = line.strip()
            if stripped:
                return stripped[:120]
    return "failed without output"


def _run_gate(name: str, cmd: list[str], cwd: Path) -> GateResult:
    t0 = time.monotonic()
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False)
    elapsed = round(time.monotonic() - t0, 3)
    status = "pass" if proc.returncode == 0 else "fail"
    return GateResult(name, status, proc.returncode, elapsed, cmd, proc.stdout, proc.stderr)


def _skip_gate(name: str, reason: str) -> GateResult:
    return GateResult(name, "skip", 0, 0.0, [], reason, "")


def _resolve_tool(name: str, bin_dir: Path | None = None) -> str | None:
    """Resolve CLI tools from the active interpreter's bin dir before PATH."""
    base = bin_dir if bin_dir is not None else Path(sys.executable).parent
    for candidate_name in (name, f"{name}.exe"):
        candidate = base / candidate_name
        if candidate.is_file():
            return str(candidate)
    return shutil.which(name)


def _build_plan(root: Path, skip_external: bool) -> list[tuple[str, list[str] | str]]:
    py = sys.executable
    plan: list[tuple[str, list[str] | str]] = [
        ("architecture", [py, "scripts/check_architecture.py"]),
        ("boundaries", [py, "scripts/verify_boundaries.py"]),
        ("guards", [py, "scripts/verify/architecture_guards.py"]),
        ("ceilings", [py, "scripts/verify/fixed_ceilings.py"]),
        ("limits", [py, "scripts/verify/numeric_limits.py"]),
        ("clones", [py, "scripts/verify/check_clones.py"]),
        ("licenses", [py, "scripts/verify/verify_licenses.py"]),
        ("playbooks", [py, "scripts/verify/verify_playbooks.py"]),
    ]
    gen_schemas = root / "scripts/generate_schemas.py"
    if gen_schemas.exists():
        plan.append(("schemas", [py, "scripts/generate_schemas.py", "--check"]))
    else:
        plan.append(("schemas", "scripts/generate_schemas.py not present yet"))

    if skip_external:
        return plan

    ruff_bin = _resolve_tool("ruff")
    if ruff_bin:
        targets = [d for d in ("src", "scripts", "tests") if (root / d).exists()]
        plan.append(("ruff", [ruff_bin, "check", *targets]))
    else:
        plan.append(("ruff", "ruff not found in venv or PATH"))

    mypy_bin = _resolve_tool("mypy")
    if mypy_bin and (root / "src/raildeck").exists():
        plan.append(("mypy", [mypy_bin]))
    elif not mypy_bin:
        plan.append(("mypy", "mypy not found in venv or PATH"))
    else:
        plan.append(("mypy", "src/raildeck not present yet"))
    return plan


def _format_compact(results: list[GateResult], total_s: float, report_path: Path) -> list[str]:
    passed = sum(1 for r in results if r.status == "pass")
    failed = [r for r in results if r.status == "fail"]
    skipped = sum(1 for r in results if r.status == "skip")
    verdict = "PASS" if not failed else "FAIL"
    header = (
        f"STATIC CHECKS: {verdict} "
        f"({passed}/{len(results)} pass, {len(failed)} fail, {skipped} skip) in {total_s:.2f}s"
    )
    lines = [header]
    if failed:
        # Reserve 1 header + 1 footer line -> at most 8 failure lines (<=10 total).
        for r in failed[:7]:
            lines.append(f"  FAIL {r.name}: {_first_detail_line(r.stdout, r.stderr)}")
        if len(failed) > 7:
            lines.append(f"  ... +{len(failed) - 7} more failures (see JSON report)")
    else:
        summary = ", ".join(f"{r.name}={r.status}" for r in results)
        lines.append(f"  Gates: {summary}")
    lines.append(f"Report: {report_path.as_posix()}")
    return lines[:10]


def run_all(root: Path, skip_external: bool = False) -> tuple[bool, list[str], Path]:
    t0 = time.monotonic()
    results: list[GateResult] = []
    for name, item in _build_plan(root, skip_external):
        if isinstance(item, str):
            results.append(_skip_gate(name, item))
        else:
            results.append(_run_gate(name, item, root))
    total_s = round(time.monotonic() - t0, 3)
    ok = all(r.status != "fail" for r in results)

    report_path = root / REPORT_REL_PATH
    report_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "ok": ok,
        "duration_s": total_s,
        "results": [asdict(r) for r in results],
    }
    report_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    lines = _format_compact(results, total_s, REPORT_REL_PATH)
    return ok, lines, report_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run all static gates with <=10-line stdout.")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument(
        "--skip-external",
        action="store_true",
        help="Skip external linters (ruff/mypy) and run stdlib Iron-Law scripts only.",
    )
    args = parser.parse_args(argv)
    ok, lines, _ = run_all(args.root.resolve(), skip_external=args.skip_external)
    print("\n".join(lines))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
