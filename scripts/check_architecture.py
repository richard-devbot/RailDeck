#!/usr/bin/env python3
"""Law 1 AST architecture gate: file/function LOC, internal imports, params, nesting."""

from __future__ import annotations

import argparse
import ast
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

FILE_LOC_WARN = 400
FILE_LOC_HARD = 600
FN_LOC_HARD = 80
MAX_INTERNAL_IMPORTS = 15
MAX_PARAMS = 4
MAX_NESTING = 4

_NESTING_NODES = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.With,
    ast.AsyncWith,
    ast.Try,
    ast.TryStar,
    ast.Match,
)


@dataclass(frozen=True)
class Finding:
    severity: str  # "error" | "warn"
    rule: str
    path: str
    line: int
    message: str


def _is_ignored(path: Path) -> bool:
    return any(part in {"generated", "__pycache__", ".venv"} for part in path.parts)


def _iter_python_files(paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    for target in paths:
        if not target.exists():
            continue
        if target.is_file() and target.suffix == ".py" and not _is_ignored(target):
            files.append(target)
        elif target.is_dir():
            for child in sorted(target.rglob("*.py")):
                if not _is_ignored(child):
                    files.append(child)
    return files


def _count_params(args: ast.arguments) -> int:
    positional = list(args.posonlyargs) + list(args.args)
    if positional and positional[0].arg in {"self", "cls"}:
        positional = positional[1:]
    extra = int(args.vararg is not None) + int(args.kwarg is not None)
    return len(positional) + len(args.kwonlyargs) + extra


def _max_nesting_in_stmts(stmts: list[ast.stmt], depth: int) -> int:
    peak = depth
    for stmt in stmts:
        peak = max(peak, _max_nesting_node(stmt, depth))
    return peak


def _max_nesting_node(node: ast.stmt, depth: int) -> int:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return depth
    if not isinstance(node, _NESTING_NODES):
        return depth
    next_depth = depth + 1
    peak = next_depth
    if isinstance(node, ast.If):
        peak = max(peak, _max_nesting_in_stmts(node.body, next_depth))
        if len(node.orelse) == 1 and isinstance(node.orelse[0], ast.If):
            # Treat elif chain as sibling branch at the same depth as its parent if.
            return max(peak, _max_nesting_node(node.orelse[0], depth))
        return max(peak, _max_nesting_in_stmts(node.orelse, next_depth))
    if isinstance(node, ast.Match):
        for case in node.cases:
            peak = max(peak, _max_nesting_in_stmts(case.body, next_depth))
        return peak
    for field in ("body", "orelse", "finalbody"):
        child_stmts = getattr(node, field, None)
        if isinstance(child_stmts, list):
            peak = max(peak, _max_nesting_in_stmts(child_stmts, next_depth))
    for handler in getattr(node, "handlers", []):
        peak = max(peak, _max_nesting_in_stmts(handler.body, next_depth))
    return peak


def _collect_internal_imports(tree: ast.Module, package: str) -> set[str]:
    targets: set[str] = set()
    prefix = f"{package}."
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == package or alias.name.startswith(prefix):
                    targets.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                mod = node.module or ""
                for alias in node.names:
                    targets.add(f".{'*' * node.level}{mod}.{alias.name}")
            elif node.module and (node.module == package or node.module.startswith(prefix)):
                targets.add(node.module)
    return targets


def _check_function(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    rel_path: str,
) -> list[Finding]:
    findings: list[Finding] = []
    end_line = node.end_lineno or node.lineno
    fn_loc = end_line - node.lineno + 1
    if fn_loc > FN_LOC_HARD:
        findings.append(
            Finding(
                "error",
                "function-loc",
                rel_path,
                node.lineno,
                f"Function '{node.name}' is {fn_loc} LOC (hard cap {FN_LOC_HARD}).",
            )
        )
    params = _count_params(node.args)
    if params > MAX_PARAMS:
        findings.append(
            Finding(
                "error",
                "max-params",
                rel_path,
                node.lineno,
                f"Function '{node.name}' has {params} params (hard cap {MAX_PARAMS}).",
            )
        )
    depth = _max_nesting_in_stmts(node.body, 0)
    if depth > MAX_NESTING:
        findings.append(
            Finding(
                "error",
                "max-nesting",
                rel_path,
                node.lineno,
                f"Function '{node.name}' reaches nesting depth {depth} (hard cap {MAX_NESTING}).",
            )
        )
    return findings


def check_file(path: Path, root: Path, package: str = "raildeck") -> list[Finding]:
    rel_path = path.relative_to(root).as_posix() if path.is_relative_to(root) else path.as_posix()
    text = path.read_text(encoding="utf-8")
    loc = len(text.splitlines())
    findings: list[Finding] = []
    if loc > FILE_LOC_HARD:
        msg = f"{loc} LOC exceeds hard cap {FILE_LOC_HARD}."
        findings.append(Finding("error", "file-loc", rel_path, 1, msg))
    elif loc > FILE_LOC_WARN:
        msg = f"{loc} LOC exceeds soft cap {FILE_LOC_WARN}."
        findings.append(Finding("warn", "file-loc-warn", rel_path, 1, msg))
    try:
        tree = ast.parse(text, filename=rel_path)
    except SyntaxError as exc:
        findings.append(Finding("error", "syntax", rel_path, exc.lineno or 1, str(exc)))
        return findings

    internal_imports = _collect_internal_imports(tree, package)
    if len(internal_imports) > MAX_INTERNAL_IMPORTS:
        findings.append(
            Finding(
                "error",
                "internal-imports",
                rel_path,
                1,
                f"{len(internal_imports)} internal imports exceed hard cap {MAX_INTERNAL_IMPORTS}.",
            )
        )
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            findings.extend(_check_function(node, rel_path))
    return findings


def run_check(targets: list[Path], root: Path, package: str = "raildeck") -> list[Finding]:
    findings: list[Finding] = []
    for py_file in _iter_python_files(targets):
        findings.extend(check_file(py_file, root, package))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Enforce Law 1 AST architecture budgets.")
    parser.add_argument("paths", nargs="*", help="Files or directories to check.")
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="Repository root.")
    parser.add_argument("--package", default="raildeck", help="Internal package prefix.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    args = parser.parse_args(argv)

    root = args.root.resolve()
    targets = (
        [(root / p).resolve() if not Path(p).is_absolute() else Path(p) for p in args.paths]
        if args.paths
        else [root / "src" / args.package, root / "scripts"]
    )
    findings = run_check(targets, root, args.package)
    errors = [f for f in findings if f.severity == "error"]
    if args.as_json:
        print(json.dumps({"ok": not errors, "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        for f in findings:
            print(f"[{f.severity.upper()}] {f.path}:{f.line} ({f.rule}) {f.message}")
        if not findings:
            print("check_architecture: OK")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
