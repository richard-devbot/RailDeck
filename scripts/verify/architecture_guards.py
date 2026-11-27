#!/usr/bin/env python3
"""Law 10 shrink-only ratcheting baseline engine (auto-deletes baseline files at 0)."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

DEFAULT_BASELINES_DIR = Path("scripts/verify/baselines")


@dataclass(frozen=True)
class GuardResult:
    guard: str
    ok: bool
    baseline_count: int
    current_count: int
    action: str  # "pass" | "regression" | "shrunk" | "deleted" | "shrink-available"
    message: str


def _load_baseline(path: Path) -> tuple[int, list[str]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Invalid baseline JSON object in {path}")
    count = raw.get("count")
    entries = raw.get("entries", [])
    if not isinstance(count, int) or count < 0 or not isinstance(entries, list):
        raise ValueError(f"Malformed baseline schema in {path}")
    return count, [str(e) for e in entries]


def _write_baseline(path: Path, guard: str, entries: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"guard": guard, "count": len(entries), "entries": sorted(entries)}
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def check_guard_baseline(
    guard: str,
    current_entries: list[str],
    baselines_dir: Path = DEFAULT_BASELINES_DIR,
    shrink: bool = False,
) -> GuardResult:
    """Enforce a shrink-only baseline for one guard; deletes the file when count hits 0."""
    entries = sorted(current_entries)
    current = len(entries)
    baseline_path = baselines_dir / f"{guard}.json"

    if not baseline_path.exists():
        if current == 0:
            return GuardResult(guard, True, 0, 0, "pass", f"{guard}: 0 findings (no baseline).")
        return GuardResult(
            guard,
            False,
            0,
            current,
            "regression",
            f"{guard}: {current} findings with no baseline (new baselines are forbidden).",
        )

    base_count, base_entries = _load_baseline(baseline_path)
    new_entries = sorted(set(entries) - set(base_entries)) if base_entries else []
    if current > base_count or new_entries:
        detail = f" new={new_entries[:3]}" if new_entries else ""
        return GuardResult(
            guard,
            False,
            base_count,
            current,
            "regression",
            f"{guard}: regressed ({current} vs baseline {base_count}).{detail}",
        )
    if current == 0:
        if shrink:
            baseline_path.unlink()
            return GuardResult(
                guard, True, base_count, 0, "deleted", f"{guard}: 0 findings; deleted baseline."
            )
        return GuardResult(
            guard,
            True,
            base_count,
            0,
            "shrink-available",
            f"{guard}: 0 findings (baseline {base_count}); run --shrink-baselines to delete.",
        )
    if current < base_count:
        if shrink:
            _write_baseline(baseline_path, guard, entries)
            return GuardResult(
                guard,
                True,
                base_count,
                current,
                "shrunk",
                f"{guard}: shrunk baseline {base_count} -> {current}.",
            )
        return GuardResult(
            guard,
            True,
            base_count,
            current,
            "shrink-available",
            f"{guard}: improved {base_count} -> {current}; run --shrink-baselines.",
        )
    return GuardResult(
        guard, True, base_count, current, "pass", f"{guard}: {current}/{base_count} (at baseline)."
    )


def audit_baselines_dir(baselines_dir: Path, shrink: bool = False) -> list[GuardResult]:
    """Validate all baseline JSON files on disk; reject stale 0-count or malformed files."""
    if not baselines_dir.exists():
        return []
    results: list[GuardResult] = []
    for path in sorted(baselines_dir.glob("*.json")):
        guard = path.stem
        try:
            count, entries = _load_baseline(path)
        except (ValueError, json.JSONDecodeError) as exc:
            results.append(GuardResult(guard, False, 0, 0, "regression", str(exc)))
            continue
        if entries and len(entries) != count:
            results.append(
                GuardResult(
                    guard,
                    False,
                    count,
                    len(entries),
                    "regression",
                    f"{guard}: baseline count={count} disagrees with {len(entries)} entries.",
                )
            )
        elif count == 0:
            if shrink:
                path.unlink()
                results.append(
                    GuardResult(guard, True, 0, 0, "deleted", f"{guard}: deleted zero baseline.")
                )
            else:
                results.append(
                    GuardResult(
                        guard,
                        False,
                        0,
                        0,
                        "regression",
                        f"{guard}: zero-count baseline must be deleted (--shrink-baselines).",
                    )
                )
        else:
            msg = f"{guard}: baseline valid ({count})."
            results.append(GuardResult(guard, True, count, count, "pass", msg))
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit shrink-only architecture guard baselines.")
    parser.add_argument("--baselines-dir", type=Path, default=DEFAULT_BASELINES_DIR)
    parser.add_argument(
        "--shrink-baselines",
        action="store_true",
        help="Shrink improved baselines and auto-delete zero-count baseline files.",
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    args = parser.parse_args(argv)

    results = audit_baselines_dir(args.baselines_dir.resolve(), shrink=args.shrink_baselines)
    ok = all(r.ok for r in results)
    if args.as_json:
        print(json.dumps({"ok": ok, "results": [asdict(r) for r in results]}, indent=2))
    else:
        for r in results:
            tag = "OK" if r.ok else "ERROR"
            print(f"[{tag}] {r.message}")
        if not results:
            print("architecture_guards: OK (0 baselines)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
