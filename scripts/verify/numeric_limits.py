#!/usr/bin/env python3
"""Law 10 self-auditing check: every numeric RDK_* env var is registered in contracts/limits.py."""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from pathlib import Path

_RDK_ENV_RE = re.compile(r"^RDK_[A-Z0-9_]+$")
_NUMERIC_SUFFIXES = (
    "_BYTES",
    "_KB",
    "_MB",
    "_MS",
    "_SEC",
    "_SECONDS",
    "_TIMEOUT",
    "_TTL",
    "_COUNT",
    "_LIMIT",
    "_MAX",
    "_MIN",
    "_SIZE",
    "_CAP",
    "_BUDGET",
    "_USD",
    "_TOKENS",
    "_DEPTH",
    "_RETRIES",
    "_PORT",
)
_NUMERIC_CASTS = frozenset({"int", "float", "Decimal"})


def _is_numeric_env_name(name: str) -> bool:
    return bool(_RDK_ENV_RE.match(name)) and any(name.endswith(s) for s in _NUMERIC_SUFFIXES)


def _call_name(func: ast.expr) -> str | None:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _extract_registered_env_vars(registry_path: Path) -> tuple[set[str], list[str]]:
    if not registry_path.exists():
        return set(), []
    tree = ast.parse(registry_path.read_text(encoding="utf-8"), filename=registry_path.as_posix())
    registered: set[str] = set()
    dupes: list[str] = []
    # Count explicit env_var="RDK_..." keyword bindings or dict keys to detect duplicates.
    seen_kw: set[str] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and _RDK_ENV_RE.match(node.value)
        ):
            registered.add(node.value)
        if (
            isinstance(node, ast.keyword)
            and node.arg == "env_var"
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
            and _RDK_ENV_RE.match(node.value.value)
        ):
            val = node.value.value
            if val in seen_kw:
                dupes.append(f"Duplicate env_var registration '{val}' in {registry_path.name}.")
            seen_kw.add(val)
    return registered, dupes


def _extract_numeric_env_refs(py_file: Path) -> set[str]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=py_file.as_posix())
    refs: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if _is_numeric_env_name(node.value):
                refs.add(node.value)
        elif isinstance(node, ast.Call) and _call_name(node.func) in _NUMERIC_CASTS:
            for sub in ast.walk(node):
                if (
                    isinstance(sub, ast.Constant)
                    and isinstance(sub.value, str)
                    and _RDK_ENV_RE.match(sub.value)
                ):
                    refs.add(sub.value)
    return refs


def verify_numeric_limits(src_root: Path, registry_path: Path, root: Path) -> list[str]:
    registered, errors = _extract_registered_env_vars(registry_path)
    if not src_root.exists():
        return errors

    reg_resolved = registry_path.resolve()
    for py_file in sorted(src_root.rglob("*.py")):
        if any(part in {"generated", "__pycache__"} for part in py_file.parts):
            continue
        if py_file.resolve() == reg_resolved:
            continue
        refs = _extract_numeric_env_refs(py_file)
        missing = sorted(refs - registered)
        if not missing:
            continue
        rel = (
            py_file.relative_to(root).as_posix()
            if py_file.is_relative_to(root)
            else py_file.as_posix()
        )
        for name in missing:
            errors.append(
                f"Unregistered numeric env var '{name}' in {rel}. Register in {registry_path.name}."
            )
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify RDK_* numeric env vars are registered.")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--src", type=Path, default=Path("src/raildeck"))
    parser.add_argument("--registry", type=Path, default=Path("src/raildeck/contracts/limits.py"))
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)

    root = args.root.resolve()
    src = args.src if args.src.is_absolute() else (root / args.src)
    registry = args.registry if args.registry.is_absolute() else (root / args.registry)
    errors = verify_numeric_limits(src.resolve(), registry.resolve(), root)
    if args.as_json:
        print(json.dumps({"ok": not errors, "errors": errors}, indent=2))
    else:
        for err in errors:
            print(f"[ERROR] {err}")
        if not errors:
            print("numeric_limits: OK")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
