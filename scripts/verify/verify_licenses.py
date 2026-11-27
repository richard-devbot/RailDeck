#!/usr/bin/env python3
"""Laws 5 & 10 gate: SPDX hygiene, doc size caps, 0 dupes >1 KB in src/, wheel <3 MB."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tomllib
import zipfile
from pathlib import Path

CANONICAL_SPDX_ALLOWLIST = frozenset(
    {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "CC-BY-4.0"}
)
AGENTS_MD_MAX_BYTES = 8_192
SKILL_MD_MAX_BYTES = 12_288
DUPLICATE_MIN_BYTES = 1_024
WHEEL_MAX_BYTES = 3 * 1024 * 1024  # 3 MiB
PNG_MAX_BYTES = 15 * 1024
_DEP_NAME_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")


def _normalize_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _check_doc_budgets(root: Path) -> list[str]:
    errors: list[str] = []
    for doc_name in ("AGENTS.md", "CLAUDE.md"):
        doc = root / doc_name
        if doc.exists():
            size = doc.stat().st_size
            if size > AGENTS_MD_MAX_BYTES:
                errors.append(f"{doc_name} is {size} B (hard cap {AGENTS_MD_MAX_BYTES} B).")
    for skill in sorted(root.rglob("SKILL.md")):
        if any(p in {".venv", ".git", "dist", ".cache"} for p in skill.parts):
            continue
        size = skill.stat().st_size
        if size > SKILL_MD_MAX_BYTES:
            rel = skill.relative_to(root).as_posix()
            errors.append(f"{rel} is {size} B (hard cap {SKILL_MD_MAX_BYTES} B).")
    return errors


def _check_duplicates(root: Path) -> list[str]:
    src = root / "src"
    if not src.exists():
        return []
    seen: dict[str, str] = {}
    errors: list[str] = []
    for path in sorted(src.rglob("*")):
        if not path.is_file():
            continue
        if any(p in {"__pycache__", "generated"} for p in path.parts):
            continue
        if path.stat().st_size <= DUPLICATE_MIN_BYTES:
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        rel = path.relative_to(root).as_posix()
        if digest in seen:
            errors.append(f"Exact duplicate file >1 KB: {rel} matches {seen[digest]}.")
        else:
            seen[digest] = rel
    return errors


def _check_spdx(root: Path) -> list[str]:
    licenses_path = root / "LICENSES.json"
    if not licenses_path.exists():
        return ["Missing LICENSES.json at repository root."]
    raw = json.loads(licenses_path.read_text(encoding="utf-8"))
    errors: list[str] = []
    allowlist = set(raw.get("allowlist", []))
    disallowed_in_allow = sorted(allowlist - CANONICAL_SPDX_ALLOWLIST)
    if disallowed_in_allow:
        errors.append(f"LICENSES.json allowlist contains forbidden SPDX: {disallowed_in_allow}.")

    declared_deps: dict[str, str] = {}
    for section in ("dependencies", "assets"):
        entries = raw.get(section, {})
        if not isinstance(entries, dict):
            errors.append(f"LICENSES.json '{section}' must be an object.")
            continue
        for name, meta in entries.items():
            spdx = meta.get("license") if isinstance(meta, dict) else None
            if not isinstance(spdx, str) or spdx not in allowlist:
                errors.append(f"LICENSES.json {section}.{name} license '{spdx}' not in allowlist.")
            if section == "dependencies":
                declared_deps[_normalize_pkg(name)] = str(spdx)

    pyproject_path = root / "pyproject.toml"
    if pyproject_path.exists():
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        for spec in data.get("project", {}).get("dependencies", []):
            match = _DEP_NAME_RE.match(spec.strip())
            if not match:
                continue
            pkg = _normalize_pkg(match.group(1))
            if pkg not in declared_deps:
                errors.append(f"Direct dependency '{pkg}' missing from LICENSES.json.")
    return errors


def _check_wheel(wheel_target: Path) -> list[str]:
    if not wheel_target.exists():
        return [f"Wheel target does not exist: {wheel_target}"]
    wheels = (
        [wheel_target]
        if wheel_target.is_file()
        else sorted(wheel_target.glob("*.whl"))
    )
    if not wheels:
        return [f"No .whl files found in {wheel_target}"]
    errors: list[str] = []
    for whl in wheels:
        size = whl.stat().st_size
        if size >= WHEEL_MAX_BYTES:
            errors.append(f"Wheel {whl.name} is {size} B (must be < {WHEEL_MAX_BYTES} B).")
        with zipfile.ZipFile(whl, "r") as zf:
            for info in zf.infolist():
                low = info.filename.lower()
                if low.endswith(".glb") or low.endswith("mermaid.js"):
                    errors.append(f"Forbidden asset in wheel {whl.name}: {info.filename}")
                if low.endswith(".png") and info.file_size > PNG_MAX_BYTES:
                    errors.append(
                        f"Oversized PNG ({info.file_size} B > {PNG_MAX_BYTES} B) "
                        f"in {whl.name}: {info.filename}"
                    )
    return errors


def verify_all(root: Path, wheel: Path | None = None) -> list[str]:
    errors: list[str] = []
    errors.extend(_check_doc_budgets(root))
    errors.extend(_check_duplicates(root))
    errors.extend(_check_spdx(root))
    if wheel is not None:
        errors.extend(_check_wheel(wheel))
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify SPDX, doc caps, dedup, and wheel size.")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--wheel", type=Path, default=None, help="Optional .whl file or dist dir.")
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)

    root = args.root.resolve()
    wheel = None
    if args.wheel is not None:
        wheel = args.wheel if args.wheel.is_absolute() else (root / args.wheel)
    errors = verify_all(root, wheel)
    if args.as_json:
        print(json.dumps({"ok": not errors, "errors": errors}, indent=2))
    else:
        for err in errors:
            print(f"[ERROR] {err}")
        if not errors:
            print("verify_licenses: OK")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
