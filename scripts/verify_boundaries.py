#!/usr/bin/env python3
"""Law 2 AST import-graph gate: 5-layer direction, cycles, barrel shims, CLI startup isolation."""

from __future__ import annotations

import argparse
import ast
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

LAYERS: dict[str, int] = {
    "contracts": 1,
    "governance": 2,
    "kernel": 3,
    "runtime": 4,
    "surfaces": 5,
}

# Heavy internal/external modules forbidden at top level of raildeck/__init__.py & CLI app.py.
STARTUP_FORBIDDEN_INTERNAL = frozenset(
    {
        "raildeck.kernel",
        "raildeck.runtime",
        "raildeck.surfaces.hub",
        "raildeck.surfaces.mcp",
    }
)
STARTUP_FORBIDDEN_EXTERNAL = frozenset(
    {"pydantic", "sqlite3", "uvicorn", "starlette", "httpx", "fastapi"}
)


@dataclass(frozen=True)
class Violation:
    rule: str
    module: str
    path: str
    line: int
    message: str


def _module_name(py_file: Path, src_root: Path, package: str) -> str:
    rel = py_file.relative_to(src_root).with_suffix("")
    parts = list(rel.parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join([package, *parts]) if parts else package


def _layer_of(mod: str, package: str) -> tuple[str | None, int | None]:
    parts = mod.split(".")
    if len(parts) < 2 or parts[0] != package:
        return None, None
    sub = parts[1]
    return (sub, LAYERS[sub]) if sub in LAYERS else (None, None)


def _resolve_relative(cur_mod: str, is_pkg: bool, node: ast.ImportFrom) -> str | None:
    base_parts = cur_mod.split(".") if is_pkg else cur_mod.split(".")[:-1]
    up = node.level - 1
    if up > len(base_parts):
        return None
    prefix = base_parts[: len(base_parts) - up]
    if node.module:
        prefix.extend(node.module.split("."))
    return ".".join(prefix)


def _imports_from_node(
    stmt: ast.Import | ast.ImportFrom,
    cur_mod: str,
    is_pkg: bool,
    top_level: bool,
) -> list[tuple[int, str, bool]]:
    if isinstance(stmt, ast.Import):
        return [(stmt.lineno, alias.name, top_level) for alias in stmt.names]
    base = _resolve_relative(cur_mod, is_pkg, stmt) if stmt.level > 0 else stmt.module
    if not base:
        return []
    out: list[tuple[int, str, bool]] = [(stmt.lineno, base, top_level)]
    for alias in stmt.names:
        if alias.name != "*":
            out.append((stmt.lineno, f"{base}.{alias.name}", top_level))
    return out


def _extract_imports(
    tree: ast.Module,
    cur_mod: str,
    is_pkg: bool,
) -> list[tuple[int, str, bool]]:
    """Return (line, imported_module, is_top_level) triples."""
    imports: list[tuple[int, str, bool]] = []
    top_ids = {id(stmt) for stmt in tree.body}
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            imports.extend(_imports_from_node(node, cur_mod, is_pkg, id(node) in top_ids))
    return imports


def _is_docstring(stmt: ast.stmt) -> bool:
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and isinstance(stmt.value.value, str)
    )


def _is_all_assign(stmt: ast.stmt) -> bool:
    if isinstance(stmt, ast.Assign):
        return any(isinstance(t, ast.Name) and t.id == "__all__" for t in stmt.targets)
    if isinstance(stmt, ast.AnnAssign):
        return isinstance(stmt.target, ast.Name) and stmt.target.id == "__all__"
    return False


def _check_barrel_shim(tree: ast.Module, mod: str, path: Path) -> list[Violation]:
    if path.name == "__init__.py":
        return []
    violations: list[Violation] = []
    non_doc = [s for s in tree.body if not _is_docstring(s)]
    real_imports = [
        s
        for s in non_doc
        if isinstance(s, (ast.Import, ast.ImportFrom))
        and not (isinstance(s, ast.ImportFrom) and s.module == "__future__")
    ]
    if real_imports and all(
        isinstance(s, (ast.Import, ast.ImportFrom)) or _is_all_assign(s) for s in non_doc
    ):
        violations.append(
            Violation(
                "module-re-export",
                mod,
                path.as_posix(),
                real_imports[0].lineno,
                "Re-export barrel shim is forbidden outside __init__.py.",
            )
        )
        return violations
    for stmt in tree.body:
        if isinstance(stmt, ast.ImportFrom):
            for alias in stmt.names:
                if alias.asname and alias.asname == alias.name:
                    msg = (
                        f"Explicit re-export '{alias.name} as {alias.asname}' "
                        "forbidden outside __init__.py."
                    )
                    violations.append(
                        Violation("module-re-export", mod, path.as_posix(), stmt.lineno, msg)
                    )
    return violations


def _check_startup_isolation(
    mod: str,
    path: Path,
    imports: list[tuple[int, str, bool]],
    package: str,
) -> list[Violation]:
    if mod not in {package, f"{package}.surfaces.cli.app"}:
        return []
    violations: list[Violation] = []
    for line, target, is_top in imports:
        if not is_top:
            continue
        root_pkg = target.split(".")[0]
        is_heavy_internal = any(
            target == f or target.startswith(f"{f}.") for f in STARTUP_FORBIDDEN_INTERNAL
        )
        if is_heavy_internal or root_pkg in STARTUP_FORBIDDEN_EXTERNAL:
            violations.append(
                Violation(
                    "startup-isolation",
                    mod,
                    path.as_posix(),
                    line,
                    f"Eager top-level import '{target}' violates CLI/package startup isolation.",
                )
            )
    return violations


def _find_cycles(graph: dict[str, set[str]]) -> list[list[str]]:
    state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
    stack: list[str] = []
    cycles: list[list[str]] = []
    seen_sigs: set[tuple[str, ...]] = set()

    def dfs(node: str) -> None:
        state[node] = 1
        stack.append(node)
        for nxt in sorted(graph.get(node, set())):
            if nxt not in graph:
                continue
            nxt_state = state.get(nxt, 0)
            if nxt_state == 1:
                cycle = stack[stack.index(nxt) :] + [nxt]
                sig = tuple(sorted(set(cycle)))
                if sig not in seen_sigs:
                    seen_sigs.add(sig)
                    cycles.append(cycle)
            elif nxt_state == 0:
                dfs(nxt)
        stack.pop()
        state[node] = 2

    for mod in sorted(graph):
        if state.get(mod, 0) == 0:
            dfs(mod)
    return cycles


def _resolve_known_module(target: str, known: set[str]) -> str | None:
    parts = target.split(".")
    while parts:
        candidate = ".".join(parts)
        if candidate in known:
            return candidate
        parts.pop()
    return None


def verify_boundaries(src_root: Path, package: str = "raildeck") -> list[Violation]:
    if not src_root.exists():
        return []
    files = [
        p
        for p in sorted(src_root.rglob("*.py"))
        if not any(part in {"generated", "__pycache__"} for part in p.parts)
    ]
    mod_to_path = {_module_name(p, src_root, package): p for p in files}
    known_mods = set(mod_to_path)
    graph: dict[str, set[str]] = {m: set() for m in known_mods}
    violations: list[Violation] = []

    for mod, path in mod_to_path.items():
        text = path.read_text(encoding="utf-8")
        try:
            tree = ast.parse(text, filename=path.as_posix())
        except SyntaxError as exc:
            violations.append(Violation("syntax", mod, path.as_posix(), exc.lineno or 1, str(exc)))
            continue

        violations.extend(_check_barrel_shim(tree, mod, path))
        imports = _extract_imports(tree, mod, path.name == "__init__.py")
        violations.extend(_check_startup_isolation(mod, path, imports, package))

        src_layer, src_rank = _layer_of(mod, package)
        for line, target, _ in imports:
            if not (target == package or target.startswith(f"{package}.")):
                continue
            dst_layer, dst_rank = _layer_of(target, package)
            if src_rank is not None and dst_rank is not None and dst_rank > src_rank:
                msg = (
                    f"Layer '{src_layer}' (L{src_rank}) cannot import upward from "
                    f"'{dst_layer}' (L{dst_rank}): '{target}'."
                )
                violations.append(Violation("layer-direction", mod, path.as_posix(), line, msg))
            resolved = _resolve_known_module(target, known_mods)
            if resolved and resolved != mod:
                graph[mod].add(resolved)

    for cycle in _find_cycles(graph):
        first = cycle[0]
        violations.append(
            Violation(
                "import-cycle",
                first,
                mod_to_path[first].as_posix(),
                1,
                f"Circular import cycle detected: {' -> '.join(cycle)}",
            )
        )
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Enforce Law 2 module & layer boundaries.")
    parser.add_argument("--src", type=Path, default=Path("src/raildeck"), help="Package root dir.")
    parser.add_argument("--package", default="raildeck", help="Top-level package name.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    args = parser.parse_args(argv)

    violations = verify_boundaries(args.src.resolve(), args.package)
    if args.as_json:
        payload = {"ok": not violations, "violations": [asdict(v) for v in violations]}
        print(json.dumps(payload, indent=2))
    else:
        for v in violations:
            print(f"[ERROR] {v.path}:{v.line} ({v.rule}) {v.message}")
        if not violations:
            print("verify_boundaries: OK")
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
