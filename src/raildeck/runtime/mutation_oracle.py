"""Diff-scoped AST mutation testing oracle defeating hollow AI unit tests (Layer 4)."""

from __future__ import annotations

import ast
import asyncio
import copy
import os
import shutil
import stat
import tempfile
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from raildeck.governance.secrets import DEFAULT_ENV_ALLOWLIST
from raildeck.runtime._diff_utils import (
    is_safe_diff_rel_path,
    parse_unified_diff_hunks,
    validate_safe_rel_path,
)
from raildeck.runtime.process_tree import ProcessEnvSpec, run_process_tree

_IGNORED_COPY_DIRS = frozenset({".git", "__pycache__", ".pytest_cache", ".venv", ".raildeck"})
_TEST_FILE_PARTS = frozenset({"tests", "test"})

_CMP_FLIPS: dict[type[ast.cmpop], tuple[type[ast.cmpop], str]] = {
    ast.Eq: (ast.NotEq, "== -> !="),
    ast.NotEq: (ast.Eq, "!= -> =="),
    ast.Lt: (ast.GtE, "< -> >="),
    ast.LtE: (ast.Gt, "<= -> >"),
    ast.Gt: (ast.LtE, "> -> <="),
    ast.GtE: (ast.Lt, ">= -> <"),
    ast.Is: (ast.IsNot, "is -> is not"),
    ast.IsNot: (ast.Is, "is not -> is"),
    ast.In: (ast.NotIn, "in -> not in"),
    ast.NotIn: (ast.In, "not in -> in"),
}

_BINOP_FLIPS: dict[type[ast.operator], tuple[type[ast.operator], str]] = {
    ast.Add: (ast.Sub, "+ -> -"),
    ast.Sub: (ast.Add, "- -> +"),
    ast.Mult: (ast.Sub, "* -> -"),
    ast.Div: (ast.Mult, "/ -> *"),
    ast.FloorDiv: (ast.Mult, "// -> *"),
    ast.Mod: (ast.Mult, "% -> *"),
}


@dataclass(frozen=True)
class MutantSpec:
    """Deterministic descriptor for one AST mutation anchored to a changed line."""

    mutant_id: str
    rel_path: str
    lineno: int
    col_offset: int
    kind: str
    description: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize mutant metadata to a JSON-safe dictionary."""
        return {
            "mutant_id": self.mutant_id, "rel_path": self.rel_path, "lineno": self.lineno,
            "col_offset": self.col_offset, "kind": self.kind, "description": self.description,
        }


@dataclass(frozen=True)
class MutantOutcome:
    """Execution outcome for one mutant evaluated against the contender's test suite."""

    mutant: MutantSpec
    killed: bool
    timed_out: bool
    returncode: int | None
    elapsed_ms: int
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize outcome to a JSON-safe dictionary."""
        return {
            "mutant": self.mutant.to_dict(), "killed": self.killed,
            "timed_out": self.timed_out, "returncode": self.returncode,
            "elapsed_ms": self.elapsed_ms, "error": self.error,
        }


@dataclass(frozen=True)
class MutationOracleConfig:
    """Configuration for `run_diff_mutation_oracle`."""

    test_command: tuple[str, ...]
    threshold: float = 0.8
    mutant_count: int = 24
    timeout_seconds: float = 30.0
    base_ref: str = "HEAD"
    env: Mapping[str, str] | ProcessEnvSpec | None = None
    include_test_files: bool = False

    def __post_init__(self) -> None:
        if not self.test_command:
            raise ValueError("test_command must not be empty")
        if not (0.0 <= self.threshold <= 1.0):
            raise ValueError("threshold must be within [0.0, 1.0]")
        if self.mutant_count < 1:
            raise ValueError("mutant_count must be >= 1")
        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be > 0")


@dataclass(frozen=True)
class MutationScore:
    """Fail-dominant diff-scoped AST mutation testing verdict and per-mutant details."""

    total_mutants: int
    killed: int
    survived: int
    score_ratio: float
    threshold: float
    passed: bool
    details: tuple[MutantOutcome, ...] = ()
    skipped_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize score and details to a JSON-safe dictionary."""
        return {
            "total_mutants": self.total_mutants, "killed": self.killed, "survived": self.survived,
            "score_ratio": round(self.score_ratio, 4), "threshold": self.threshold,
            "passed": self.passed, "skipped_reason": self.skipped_reason,
            "details": [item.to_dict() for item in self.details],
        }


@dataclass(frozen=True)
class _GeneratedMutant:
    spec: MutantSpec
    mutated_source: str


def parse_unified_diff_lines(diff_text: str) -> dict[str, set[int]]:
    """Parse unified diff hunks into `{posix_rel_path: {changed_new_line_numbers}}`."""
    _, _, parsed = parse_unified_diff_hunks(diff_text)
    return {
        rel_path: lines
        for rel_path, lines in parsed.items()
        if lines and is_safe_diff_rel_path(rel_path)
    }


def _is_test_python_file(rel_path: str) -> bool:
    parts = Path(rel_path).parts
    name = Path(rel_path).name
    return any(part in _TEST_FILE_PARTS for part in parts) or name.startswith("test_")


def _is_safe_regular_workspace_file(workspace_root: Path, rel_path: str) -> Path | None:
    if not is_safe_diff_rel_path(rel_path):
        return None
    try:
        safe_rel = validate_safe_rel_path(rel_path, workspace_root, reject_symlinks=True)
    except ValueError:
        return None
    full_path = workspace_root / safe_rel
    if full_path.is_symlink():
        return None
    try:
        st = os.lstat(full_path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    resolved = full_path.resolve()
    if not resolved.is_relative_to(workspace_root):
        return None
    return resolved


async def discover_changed_python_lines(
    workspace: Path,
    *,
    base_ref: str = "HEAD",
    include_test_files: bool = False,
) -> dict[str, set[int]]:
    """Discover changed & newly added Python source line ranges via `git diff` + untracked."""
    changed: dict[str, set[int]] = {}
    ws_root = workspace.resolve()
    if not (ws_root / ".git").exists():
        return changed
    diff_proc = await run_process_tree(
        ("git", "diff", "--unified=0", "--no-color", base_ref),
        cwd=ws_root,
        timeout_seconds=15.0,
    )
    if diff_proc.returncode == 0:
        for rel_path, lines in parse_unified_diff_lines(diff_proc.stdout).items():
            if not rel_path.endswith(".py"):
                continue
            if not include_test_files and _is_test_python_file(rel_path):
                continue
            if _is_safe_regular_workspace_file(ws_root, rel_path) is not None:
                changed[rel_path] = lines

    untracked_proc = await run_process_tree(
        ("git", "ls-files", "--others", "--exclude-standard"),
        cwd=ws_root,
        timeout_seconds=15.0,
    )
    if untracked_proc.returncode == 0:
        for raw_rel in untracked_proc.stdout.splitlines():
            rel_path = raw_rel.strip()
            if not rel_path.endswith(".py"):
                continue
            if not include_test_files and _is_test_python_file(rel_path):
                continue
            full_path = _is_safe_regular_workspace_file(ws_root, rel_path)
            if full_path is not None:
                line_count = len(full_path.read_text(encoding="utf-8").splitlines())
                if line_count > 0:
                    changed.setdefault(rel_path, set()).update(range(1, line_count + 1))
    return changed


def _mutate_return_constant(value: Any) -> tuple[ast.expr, str] | None:
    if isinstance(value, bool):
        flipped = not value
        return ast.Constant(value=flipped), f"return {value!r} -> return {flipped!r}"
    if isinstance(value, (int, float)):
        replacement = 1 if value == 0 else 0
        return ast.Constant(value=replacement), f"return {value!r} -> return {replacement!r}"
    if isinstance(value, str):
        replacement_s = "mutated" if value == "" else ""
        return ast.Constant(value=replacement_s), f"return {value!r} -> return {replacement_s!r}"
    if value is None:
        return ast.Constant(value=True), "return None -> return True"
    return None


def _candidate_sites(
    tree: ast.Module,
    changed_lines: set[int],
) -> list[tuple[int, int, int, str, str]]:
    """Return deterministic `(node_index, lineno, col, kind, desc)` tuples on changed lines."""
    sites: list[tuple[int, int, int, str, str]] = []
    for idx, node in enumerate(ast.walk(tree)):
        lineno = getattr(node, "lineno", None)
        if lineno is None or lineno not in changed_lines:
            continue
        col = int(getattr(node, "col_offset", 0))
        if isinstance(node, ast.Compare) and node.ops:
            flip = _CMP_FLIPS.get(type(node.ops[0]))
            if flip is not None:
                sites.append((idx, lineno, col, "compare", flip[1]))
        elif isinstance(node, ast.BoolOp):
            desc = "and -> or" if isinstance(node.op, ast.And) else "or -> and"
            sites.append((idx, lineno, col, "boolop", desc))
        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.Not, ast.USub)):
            desc = "remove not" if isinstance(node.op, ast.Not) else "-x -> +x"
            sites.append((idx, lineno, col, "unary", desc))
        elif isinstance(node, ast.BinOp):
            bflip = _BINOP_FLIPS.get(type(node.op))
            if bflip is not None:
                sites.append((idx, lineno, col, "binop", bflip[1]))
        elif isinstance(node, ast.Return) and node.value is not None:
            if isinstance(node.value, ast.Constant):
                mut = _mutate_return_constant(node.value.value)
                if mut is not None:
                    sites.append((idx, lineno, col, "return_const", mut[1]))
            else:
                sites.append((idx, lineno, col, "return_none", "return <expr> -> return None"))
    sites.sort(key=lambda item: (item[1], item[2], item[0]))
    return sites


def _replace_in_field(parent: ast.AST, field: str, value: Any, target: ast.UnaryOp) -> bool:
    if value is target:
        setattr(parent, field, target.operand)
        return True
    if not isinstance(value, list):
        return False
    for pos, elem in enumerate(value):
        if elem is target:
            value[pos] = target.operand
            return True
    return False


def _replace_not_node(tree: ast.Module, target: ast.UnaryOp) -> bool:
    for parent in ast.walk(tree):
        for field, value in ast.iter_fields(parent):
            if _replace_in_field(parent, field, value, target):
                return True
    return False


def _apply_return_mutation(target: ast.Return, kind: str) -> bool:
    if kind == "return_none":
        target.value = ast.Constant(value=None)
        return True
    if kind == "return_const" and isinstance(target.value, ast.Constant):
        mut = _mutate_return_constant(target.value.value)
        if mut is not None:
            target.value = mut[0]
            return True
    return False


def _apply_op_mutation(tree: ast.Module, target: ast.AST, kind: str) -> bool:
    if kind == "compare" and isinstance(target, ast.Compare) and target.ops:
        flip = _CMP_FLIPS.get(type(target.ops[0]))
        if flip is not None:
            target.ops[0] = flip[0]()
            return True
    if kind == "boolop" and isinstance(target, ast.BoolOp):
        target.op = ast.Or() if isinstance(target.op, ast.And) else ast.And()
        return True
    if kind == "unary" and isinstance(target, ast.UnaryOp):
        if isinstance(target.op, ast.Not):
            return _replace_not_node(tree, target)
        if isinstance(target.op, ast.USub):
            target.op = ast.UAdd()
            return True
    if kind == "binop" and isinstance(target, ast.BinOp):
        bflip = _BINOP_FLIPS.get(type(target.op))
        if bflip is not None:
            target.op = bflip[0]()
            return True
    return False


def _apply_site_mutation(tree: ast.Module, node_index: int, kind: str) -> bool:
    nodes = list(ast.walk(tree))
    if node_index >= len(nodes):
        return False
    target = nodes[node_index]
    if isinstance(target, ast.Return):
        return _apply_return_mutation(target, kind)
    return _apply_op_mutation(tree, target, kind)


def generate_diff_mutants(
    source: str,
    rel_path: str,
    changed_lines: Collection[int],
    *,
    mutant_count: int = 24,
) -> list[_GeneratedMutant]:
    """Generate targeted AST mutants strictly on `changed_lines` of one Python file."""
    line_set = {int(ln) for ln in changed_lines if int(ln) > 0}
    if not line_set or mutant_count < 1:
        return []
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return []
    mutants: list[_GeneratedMutant] = []
    for site_idx, (node_index, lineno, col, kind, desc) in enumerate(
        _candidate_sites(tree, line_set),
        start=1,
    ):
        if len(mutants) >= mutant_count:
            break
        cloned = copy.deepcopy(tree)
        if not _apply_site_mutation(cloned, node_index, kind):
            continue
        ast.fix_missing_locations(cloned)
        mutated_src = ast.unparse(cloned) + "\n"
        if mutated_src == source:
            continue
        spec = MutantSpec(
            mutant_id=f"{Path(rel_path).stem}-m{site_idx:03d}",
            rel_path=rel_path,
            lineno=lineno,
            col_offset=col,
            kind=kind,
            description=desc,
        )
        mutants.append(_GeneratedMutant(spec=spec, mutated_source=mutated_src))
    return mutants


def _validate_workspace_symlinks(src_root: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(src_root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in _IGNORED_COPY_DIRS]
        cur = Path(dirpath)
        for name in (*dirnames, *filenames):
            entry = cur / name
            if not entry.is_symlink():
                continue
            try:
                resolved = entry.resolve()
            except (OSError, RuntimeError) as exc:
                rel = entry.relative_to(src_root).as_posix()
                raise ValueError(f"Unresolvable symlink in workspace: {rel!r}") from exc
            if not resolved.is_relative_to(src_root):
                rel = entry.relative_to(src_root).as_posix()
                raise ValueError(f"Symlink escapes workspace root: {rel!r}")


def _copy_isolated_workspace(src: Path, dst: Path) -> None:
    src_root = src.resolve()
    _validate_workspace_symlinks(src_root)

    def _ignore(_directory: str, names: list[str]) -> set[str]:
        return {name for name in names if name in _IGNORED_COPY_DIRS}

    shutil.copytree(src_root, dst, symlinks=True, ignore=_ignore, dirs_exist_ok=True)


def _build_mutant_env(
    env: Mapping[str, str] | ProcessEnvSpec | None,
    isolated_dir: Path,
) -> ProcessEnvSpec:
    extra_keys = {"PYTHONDONTWRITEBYTECODE", "PYTHONPATH"}
    if isinstance(env, ProcessEnvSpec):
        base = dict(os.environ if env.env is None else env.env)
        allow = (
            DEFAULT_ENV_ALLOWLIST if env.allowlist is None else frozenset(env.allowlist)
        ) | extra_keys
    else:
        base = dict(os.environ if env is None else env)
        allow = DEFAULT_ENV_ALLOWLIST | extra_keys
    base["PYTHONDONTWRITEBYTECODE"] = "1"
    existing_pp = base.get("PYTHONPATH", "")
    base["PYTHONPATH"] = f"{isolated_dir}{os.pathsep}{existing_pp}" if existing_pp else str(
        isolated_dir
    )
    return ProcessEnvSpec(env=base, allowlist=allow)


def _clear_pycache_for(file_path: Path) -> None:
    cache_dir = file_path.parent / "__pycache__"
    if cache_dir.is_dir():
        shutil.rmtree(cache_dir, ignore_errors=True)


async def _evaluate_single_mutant(
    isolated_dir: Path, item: _GeneratedMutant,
    config: MutationOracleConfig, env_spec: ProcessEnvSpec,
) -> MutantOutcome:
    target = _is_safe_regular_workspace_file(isolated_dir.resolve(), item.spec.rel_path)
    if target is None:
        return MutantOutcome(
            item.spec, False, False, None, 0, "Target path escaped isolated mutation directory"
        )
    original_bytes = target.read_bytes()
    try:
        target.write_text(item.mutated_source, encoding="utf-8")
        _clear_pycache_for(target)
        proc = await run_process_tree(
            config.test_command, cwd=isolated_dir, env=env_spec,
            timeout_seconds=config.timeout_seconds,
        )
    finally:
        target.write_bytes(original_bytes)
        _clear_pycache_for(target)
    killed = proc.timed_out or proc.returncode != 0
    return MutantOutcome(item.spec, killed, proc.timed_out, proc.returncode, proc.elapsed_ms)


async def run_diff_mutation_oracle(
    workspace: Path | str, config: MutationOracleConfig, *,
    changed_lines: Mapping[str, Collection[int]] | None = None,
) -> MutationScore:
    """Run diff-scoped AST mutation testing in an isolated copy; never mutates `workspace`."""
    ws = Path(workspace).resolve()
    line_map: Mapping[str, Collection[int]] = (
        changed_lines
        if changed_lines is not None
        else await discover_changed_python_lines(
            ws, base_ref=config.base_ref, include_test_files=config.include_test_files,
        )
    )
    generated: list[_GeneratedMutant] = []
    remaining = config.mutant_count
    for rel_path in sorted(line_map):
        if remaining <= 0:
            break
        if not rel_path.endswith(".py") or (
            not config.include_test_files and _is_test_python_file(rel_path)
        ):
            continue
        full_path = _is_safe_regular_workspace_file(ws, rel_path)
        if full_path is None:
            continue
        source = full_path.read_text(encoding="utf-8")
        file_mutants = generate_diff_mutants(
            source, rel_path, line_map[rel_path], mutant_count=remaining,
        )
        generated.extend(file_mutants)
        remaining -= len(file_mutants)

    if not generated:
        return MutationScore(
            0, 0, 0, 0.0, config.threshold, False, (), "no_executable_mutants_in_diff"
        )

    outcomes: list[MutantOutcome] = []
    with tempfile.TemporaryDirectory(prefix="rdk-mut-") as tmp_dir:
        isolated = Path(tmp_dir) / "workspace"
        await asyncio.to_thread(_copy_isolated_workspace, ws, isolated)
        env_spec = _build_mutant_env(config.env, isolated)
        for item in generated:
            outcomes.append(await _evaluate_single_mutant(isolated, item, config, env_spec))

    total = len(outcomes)
    killed = sum(1 for item in outcomes if item.killed)
    ratio = killed / total if total > 0 else 0.0
    return MutationScore(
        total, killed, total - killed, ratio, config.threshold,
        total > 0 and ratio >= config.threshold, tuple(outcomes),
    )


__all__ = [
    "MutantOutcome", "MutantSpec", "MutationOracleConfig", "MutationScore",
    "discover_changed_python_lines", "generate_diff_mutants",
    "parse_unified_diff_lines", "run_diff_mutation_oracle",
]
