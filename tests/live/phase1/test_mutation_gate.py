"""Phase 1 AST-targeted mutation gate (>=85% kill score, stdlib-only, in-memory)."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.live

REPO_ROOT = Path(__file__).resolve().parents[3]
MIN_KILL_SCORE = 0.85

# Critical security/state functions mutated per target module.
MUTATION_TARGETS: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    (
        "raildeck.governance.policy_core",
        "src/raildeck/governance/policy_core.py",
        "tests/unit/governance/test_broker_security.py",
        (
            "_check_host_protected",
            "check_pre_policy_core",
            "evaluate_policy_core",
            "_check_host_scope",
            "_check_path_scope",
        ),
    ),
    (
        "raildeck.kernel.tasks",
        "src/raildeck/kernel/tasks.py",
        "tests/unit/kernel/test_tasks_and_outbox.py",
        (
            "_deps_succeeded",
            "_check_fence",
            "_resolve_next_state",
            "TaskStore.lease_task",
            "TaskStore.reclaim_expired_leases",
            "TaskStore.transition_task",
            "TaskStore.resume_from_input",
            "TaskStore.finish_validation_and_schedule_retry",
        ),
    ),
    (
        "raildeck.kernel.approvals",
        "src/raildeck/kernel/approvals.py",
        "tests/unit/kernel/test_approvals_budgets_inbox.py",
        (
            "ApprovalStore.authenticate",
            "ApprovalStore.record_approval",
            "ApprovalStore._validate_request_policy",
            "ApprovalStore._enforce_cross_gate_sod",
            "ApprovalStore.verify_approval_check",
        ),
    ),
)

_WORKER_SCRIPT = r"""
import ast
import contextlib
import copy
import importlib
import io
import json
import sys
from pathlib import Path

import pytest

COMPARE_SWAPS = {
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
    ast.In: ast.NotIn,
    ast.NotIn: ast.In,
    ast.Is: ast.IsNot,
    ast.IsNot: ast.Is,
    ast.Lt: ast.GtE,
    ast.LtE: ast.Gt,
    ast.Gt: ast.LtE,
    ast.GtE: ast.Lt,
}
BOOL_SWAPS = {
    ast.And: ast.Or,
    ast.Or: ast.And,
}


def find_target_functions(tree, target_names):
    found = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name in target_names:
                found.append((node.name, node))
        elif isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    qual = f"{node.name}.{item.name}"
                    if qual in target_names:
                        found.append((qual, item))
    return found


def enumerate_sites(tree, target_names):
    sites = []
    for qual, fn in find_target_functions(tree, set(target_names)):
        for node in ast.walk(fn):
            if isinstance(node, ast.Compare):
                for idx, op in enumerate(node.ops):
                    if type(op) in COMPARE_SWAPS:
                        sites.append({
                            "qual": qual,
                            "kind": "compare",
                            "lineno": getattr(node, "lineno", 0),
                            "col": getattr(node, "col_offset", 0),
                            "op_idx": idx,
                            "desc": f"{type(op).__name__}->{COMPARE_SWAPS[type(op)].__name__}",
                        })
            elif isinstance(node, ast.BoolOp) and type(node.op) in BOOL_SWAPS:
                sites.append({
                    "qual": qual,
                    "kind": "boolop",
                    "lineno": getattr(node, "lineno", 0),
                    "col": getattr(node, "col_offset", 0),
                    "op_idx": 0,
                    "desc": f"{type(node.op).__name__}->{BOOL_SWAPS[type(node.op)].__name__}",
                })
            elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
                sites.append({
                    "qual": qual,
                    "kind": "not",
                    "lineno": getattr(node, "lineno", 0),
                    "col": getattr(node, "col_offset", 0),
                    "op_idx": 0,
                    "desc": "drop_not",
                })
    return sites


class SingleMutator(ast.NodeTransformer):
    def __init__(self, target_site):
        self.site = target_site
        self.applied = False

    def _matches(self, node):
        return (
            not self.applied
            and getattr(node, "lineno", 0) == self.site["lineno"]
            and getattr(node, "col_offset", 0) == self.site["col"]
        )

    def visit_Compare(self, node):
        if self.site["kind"] == "compare" and self._matches(node):
            idx = self.site["op_idx"]
            node.ops[idx] = COMPARE_SWAPS[type(node.ops[idx])]()
            self.applied = True
            return node
        return self.generic_visit(node)

    def visit_BoolOp(self, node):
        if self.site["kind"] == "boolop" and self._matches(node):
            node.op = BOOL_SWAPS[type(node.op)]()
            self.applied = True
            return node
        return self.generic_visit(node)

    def visit_UnaryOp(self, node):
        if self.site["kind"] == "not" and isinstance(node.op, ast.Not) and self._matches(node):
            self.applied = True
            return node.operand
        return self.generic_visit(node)


def run_quiet_pytest(test_path):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        rc = int(pytest.main(["-x", "-q", "--no-header", "--tb=no", "-o", "addopts=", test_path]))
    return rc


def main():
    mod_name, src_path_str, test_path_str, targets_json = sys.argv[1:5]
    target_names = json.loads(targets_json)
    src_path = Path(src_path_str)
    source = src_path.read_text(encoding="utf-8")
    base_tree = ast.parse(source, filename=str(src_path))
    sites = enumerate_sites(base_tree, target_names)

    target_mod = importlib.import_module(mod_name)
    parent_pkg_name = mod_name.rpartition(".")[0]
    parent_pkg = importlib.import_module(parent_pkg_name)
    orig_mod_dict = dict(target_mod.__dict__)
    orig_parent_dict = dict(parent_pkg.__dict__)

    test_stem = Path(test_path_str).stem
    baseline_rc = run_quiet_pytest(test_path_str)
    if baseline_rc != 0:
        print(json.dumps({"error": f"Baseline tests failed with rc={baseline_rc}"}))
        return 1

    killed = 0
    survivors = []
    for site in sites:
        mut_tree = copy.deepcopy(base_tree)
        transformer = SingleMutator(site)
        mut_tree = transformer.visit(mut_tree)
        if not transformer.applied:
            continue
        ast.fix_missing_locations(mut_tree)
        code = compile(mut_tree, str(src_path), "exec")
        new_ns = {
            "__name__": mod_name,
            "__file__": str(src_path),
            "__package__": parent_pkg_name,
            "__spec__": orig_mod_dict.get("__spec__"),
            "__builtins__": __builtins__,
        }
        try:
            exec(code, new_ns)
            target_mod.__dict__.clear()
            target_mod.__dict__.update(new_ns)
            for k, v in new_ns.items():
                if k in orig_parent_dict and not k.startswith("__"):
                    setattr(parent_pkg, k, v)
            for loaded in list(sys.modules):
                if loaded == test_stem or loaded.endswith(f".{test_stem}"):
                    sys.modules.pop(loaded, None)
            rc = run_quiet_pytest(test_path_str)
        except Exception:
            rc = 1
        finally:
            target_mod.__dict__.clear()
            target_mod.__dict__.update(orig_mod_dict)
            parent_pkg.__dict__.clear()
            parent_pkg.__dict__.update(orig_parent_dict)
            for loaded in list(sys.modules):
                if loaded == test_stem or loaded.endswith(f".{test_stem}"):
                    sys.modules.pop(loaded, None)

        if rc != 0:
            killed += 1
        else:
            survivors.append(f"{site['qual']}:L{site['lineno']} ({site['desc']})")

    total = killed + len(survivors)
    print(json.dumps({
        "module": mod_name,
        "killed": killed,
        "total": total,
        "score": (killed / total) if total else 0.0,
        "survivors": survivors,
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
"""


def _run_module_mutation(
    mod_name: str,
    rel_src: str,
    rel_test: str,
    target_fns: tuple[str, ...],
) -> dict[str, object]:
    src_path = REPO_ROOT / rel_src
    test_path = REPO_ROOT / rel_test
    before_bytes = src_path.read_bytes()
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            _WORKER_SCRIPT,
            mod_name,
            str(src_path),
            str(test_path),
            json.dumps(list(target_fns)),
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    # Invariant: production source file on disk is NEVER modified.
    assert src_path.read_bytes() == before_bytes
    assert proc.returncode == 0, f"Mutation worker failed: {proc.stdout}\n{proc.stderr}"
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    result: dict[str, object] = json.loads(lines[-1])
    assert "error" not in result, str(result)
    return result


def test_ast_mutation_gate_meets_85_percent_across_critical_modules() -> None:
    """Prove >=85% AST mutant kill score across broker.py, tasks.py, and approvals.py."""
    total_killed = 0
    total_mutants = 0
    reports: list[str] = []

    for mod_name, rel_src, rel_test, target_fns in MUTATION_TARGETS:
        res = _run_module_mutation(mod_name, rel_src, rel_test, target_fns)
        killed = int(res["killed"])  # type: ignore[arg-type]
        total = int(res["total"])  # type: ignore[arg-type]
        score = float(res["score"])  # type: ignore[arg-type]
        survivors = list(res["survivors"])  # type: ignore[arg-type]
        assert total >= 10, f"Expected >=10 mutants in {mod_name}, got {total}"
        total_killed += killed
        total_mutants += total
        reports.append(
            f"{mod_name}: {killed}/{total} ({score:.1%}) survivors={survivors}",
        )
        print(f"[MUTATION] {mod_name}: {killed}/{total} ({score:.1%}) survivors={survivors}")
        assert score >= MIN_KILL_SCORE, (
            f"Mutation kill score below {MIN_KILL_SCORE:.0%} for {mod_name}: "
            f"{killed}/{total} ({score:.1%}); survivors={survivors}"
        )

    overall = total_killed / total_mutants
    print(f"[MUTATION] OVERALL: {total_killed}/{total_mutants} ({overall:.1%})")
    assert overall >= MIN_KILL_SCORE, (
        f"Overall mutation kill score {overall:.1%} < {MIN_KILL_SCORE:.0%}\n" + "\n".join(reports)
    )
    # Sanity check AST parser helper itself parses all 3 targets cleanly.
    for _, rel_src, _, _ in MUTATION_TARGETS:
        ast.parse((REPO_ROOT / rel_src).read_text(encoding="utf-8"))
