#!/usr/bin/env python3
"""Law 10 self-auditing registry check for hardcoded numeric ceilings in src/raildeck/."""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from pathlib import Path

VALID_CLASSES = frozenset({"protocol", "representation", "derived", "forwarding", "pending"})
_CEILING_RE = re.compile(
    r"^(?:MAX|DEFAULT_MAX)_[A-Z0-9_]+$|^[A-Z][A-Z0-9_]*_(?:MAX|LIMIT|CAP|CEILING|BUDGET|MAX_[A-Z0-9_]+)$"
)


def _is_numeric_literal(node: ast.expr | None) -> bool:
    if isinstance(node, ast.Constant):
        return isinstance(node.value, (int, float)) and not isinstance(node.value, bool)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        return _is_numeric_literal(node.operand)
    return False


def _scan_file_ceilings(py_file: Path) -> set[str]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=py_file.as_posix())
    found: set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and _is_numeric_literal(stmt.value):
            for target in stmt.targets:
                if isinstance(target, ast.Name) and _CEILING_RE.match(target.id):
                    found.add(target.id)
        elif (
            isinstance(stmt, ast.AnnAssign)
            and isinstance(stmt.target, ast.Name)
            and _CEILING_RE.match(stmt.target.id)
            and _is_numeric_literal(stmt.value)
        ):
            found.add(stmt.target.id)
    return found


def _validate_registry_entries(
    registry: dict[str, object],
    discovered: dict[str, set[str]],
) -> list[str]:
    errors: list[str] = []
    for rel_path, symbols in registry.items():
        if not isinstance(symbols, dict):
            errors.append(f"Registry entry '{rel_path}' must be an object.")
            continue
        actual_symbols = discovered.get(rel_path, set())
        for sym, meta in symbols.items():
            if sym not in actual_symbols:
                errors.append(f"Stale registry entry '{rel_path}:{sym}' (symbol not found).")
            if not isinstance(meta, dict):
                errors.append(f"Metadata for '{rel_path}:{sym}' must be an object.")
                continue
            cls = meta.get("class")
            reason = meta.get("reason")
            if cls not in VALID_CLASSES:
                allowed = sorted(VALID_CLASSES)
                errors.append(f"Invalid class '{cls}' for '{rel_path}:{sym}' (expected {allowed}).")
            if not isinstance(reason, str) or not reason.strip():
                errors.append(f"Missing non-empty reason for '{rel_path}:{sym}'.")
    return errors


def verify_fixed_ceilings(src_root: Path, registry_path: Path, root: Path) -> list[str]:
    errors: list[str] = []
    raw = json.loads(registry_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        return [f"Registry {registry_path} must contain a JSON object."]

    discovered: dict[str, set[str]] = {}
    if src_root.exists():
        for py_file in sorted(src_root.rglob("*.py")):
            if any(part in {"generated", "__pycache__"} for part in py_file.parts):
                continue
            # contracts/limits.py is the central ParameterBudget / NumericLimitRegistry owner.
            if py_file.name == "limits.py" and py_file.parent.name == "contracts":
                continue
            rel = (
                py_file.relative_to(root).as_posix()
                if py_file.is_relative_to(root)
                else py_file.as_posix()
            )
            symbols = _scan_file_ceilings(py_file)
            if symbols:
                discovered[rel] = symbols

    errors.extend(_validate_registry_entries(raw, discovered))
    for rel_path, symbols in sorted(discovered.items()):
        registered = raw.get(rel_path)
        reg_syms = set(registered.keys()) if isinstance(registered, dict) else set()
        for sym in sorted(symbols - reg_syms):
            errors.append(
                f"Unregistered hardcoded ceiling '{rel_path}:{sym}'. "
                f"Register in {registry_path.name} or move to contracts/limits.py."
            )
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Self-auditing hardcoded ceiling registry check.")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--src", type=Path, default=Path("src/raildeck"))
    parser.add_argument(
        "--registry",
        type=Path,
        default=Path("scripts/verify/fixed_ceiling_registry.json"),
    )
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)

    root = args.root.resolve()
    src = args.src if args.src.is_absolute() else (root / args.src)
    registry = args.registry if args.registry.is_absolute() else (root / args.registry)
    errors = verify_fixed_ceilings(src.resolve(), registry.resolve(), root)
    if args.as_json:
        print(json.dumps({"ok": not errors, "errors": errors}, indent=2))
    else:
        for err in errors:
            print(f"[ERROR] {err}")
        if not errors:
            print("fixed_ceilings: OK")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
