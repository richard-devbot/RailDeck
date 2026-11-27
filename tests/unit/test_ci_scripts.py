"""Unit tests proving Raildeck Iron-Law CI scripts catch real violations."""

from __future__ import annotations

import json
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
sys.path.insert(0, str(REPO_ROOT / "scripts" / "verify"))
sys.path.insert(0, str(REPO_ROOT / "scripts" / "ci"))

import architecture_guards  # noqa: E402
import check_clones  # noqa: E402
import fixed_ceilings  # noqa: E402
import numeric_limits  # noqa: E402
import static_check_report  # noqa: E402
import verify_licenses  # noqa: E402

import check_architecture  # noqa: E402
import verify_boundaries  # noqa: E402


def _write(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


@pytest.mark.unit
def test_check_architecture_catches_all_law1_violations(tmp_path: Path) -> None:
    bad_file = _write(
        tmp_path / "src/raildeck/bad.py",
        "\n".join(
            [*(f"import raildeck.m{i}" for i in range(16)), ""]
            + ["def too_many(a, b, c, d, e):"]
            + ["    if a:"]
            + ["        if b:"]
            + ["            if c:"]
            + ["                if d:"]
            + ["                    if e:"]
            + ["                        return 1"]
            + ["    return 0"]
            + ["def too_long():"]
            + [f"    x = {i}" for i in range(85)]
            + ["    return x"]
            + ["# pad"] * 520
        )
        + "\n",
    )
    # Generated files must be ignored even when huge.
    _write(tmp_path / "src/raildeck/contracts/generated/big.py", "# line\n" * 700)
    # elif chain must NOT inflate nesting depth.
    _write(
        tmp_path / "src/raildeck/ok_elif.py",
        "def f(x):\n"
        "    if x == 1:\n        return 1\n"
        "    elif x == 2:\n        return 2\n"
        "    elif x == 3:\n        return 3\n"
        "    elif x == 4:\n        return 4\n"
        "    elif x == 5:\n        return 5\n"
        "    return 0\n",
    )

    findings = check_architecture.run_check([tmp_path / "src/raildeck"], tmp_path)
    rules = {f.rule for f in findings if f.severity == "error"}
    assert {"file-loc", "function-loc", "internal-imports", "max-params", "max-nesting"} <= rules
    assert all("generated" not in f.path and "ok_elif" not in f.path for f in findings)
    assert bad_file.exists()


@pytest.mark.unit
def test_verify_boundaries_catches_upward_cycle_barrel_and_startup(tmp_path: Path) -> None:
    src = tmp_path / "src/raildeck"
    _write(src / "__init__.py", "import pydantic\n__version__ = '0.1.0'\n")
    _write(src / "contracts/models.py", "from raildeck.governance import policy\nX = 1\n")
    _write(src / "governance/policy.py", "from raildeck.kernel import db\nY = 2\n")
    _write(src / "kernel/db.py", "from raildeck.kernel import other\nZ = 3\n")
    _write(src / "kernel/other.py", "from raildeck.kernel import db\nW = 4\n")
    _write(src / "runtime/barrel.py", "from raildeck.kernel.db import Z\n__all__ = ['Z']\n")
    _write(src / "surfaces/cli/app.py", "from raildeck.runtime import barrel\ndef main(): pass\n")

    violations = verify_boundaries.verify_boundaries(src)
    rules = {v.rule for v in violations}
    assert {"layer-direction", "import-cycle", "module-re-export", "startup-isolation"} <= rules


@pytest.mark.unit
def test_verify_boundaries_allows_clean_downward_and_lazy_cli(tmp_path: Path) -> None:
    src = tmp_path / "src/raildeck"
    _write(src / "__init__.py", "__version__ = '0.1.0'\n")
    _write(src / "contracts/models.py", "X = 1\n")
    _write(src / "governance/policy.py", "from raildeck.contracts.models import X\nY = X + 1\n")
    _write(
        src / "surfaces/cli/app.py",
        "def main():\n    from raildeck.governance.policy import Y\n    return Y\n",
    )
    assert verify_boundaries.verify_boundaries(src) == []


@pytest.mark.unit
def test_verify_licenses_catches_docs_dupes_spdx_and_wheel(tmp_path: Path) -> None:
    _write(tmp_path / "AGENTS.md", "x" * 9000)
    _write(tmp_path / ".agents/skills/rdk/SKILL.md", "y" * 13000)
    dup_body = "a = 1\n" * 300
    _write(tmp_path / "src/raildeck/a.py", dup_body)
    _write(tmp_path / "src/raildeck/b.py", dup_body)
    _write(
        tmp_path / "pyproject.toml",
        '[project]\nname = "raildeck"\ndependencies = ["pydantic>=2.10", "undeclared>=1"]\n',
    )
    _write(
        tmp_path / "LICENSES.json",
        json.dumps(
            {
                "allowlist": ["MIT"],
                "dependencies": {"pydantic": {"license": "GPL-3.0"}},
                "assets": {},
            }
        ),
    )
    bad_whl = tmp_path / "dist/raildeck-0.1.0-py3-none-any.whl"
    bad_whl.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(bad_whl, "w") as zf:
        zf.writestr("raildeck/scene.glb", b"0" * 16)

    errors = verify_licenses.verify_all(tmp_path, bad_whl)
    joined = "\n".join(errors)
    assert "AGENTS.md" in joined
    assert "SKILL.md" in joined
    assert "Exact duplicate" in joined
    assert "GPL-3.0" in joined
    assert "undeclared" in joined
    assert "scene.glb" in joined


@pytest.mark.unit
def test_architecture_guards_ratchet_and_auto_delete(tmp_path: Path) -> None:
    bdir = tmp_path / "baselines"
    # No baseline + findings -> regression
    r0 = architecture_guards.check_guard_baseline("demo", ["a.py:1"], bdir)
    assert not r0.ok and r0.action == "regression"

    # Seed baseline with 2 findings
    _write(
        bdir / "demo.json",
        json.dumps({"guard": "demo", "count": 2, "entries": ["a.py:1", "b.py:2"]}),
    )
    # Regression when count grows
    r_reg = architecture_guards.check_guard_baseline("demo", ["a.py:1", "b.py:2", "c.py:3"], bdir)
    assert not r_reg.ok
    # Shrink from 2 -> 1
    r_shrink = architecture_guards.check_guard_baseline("demo", ["a.py:1"], bdir, shrink=True)
    assert r_shrink.ok and r_shrink.action == "shrunk"
    assert json.loads((bdir / "demo.json").read_text())["count"] == 1
    # Shrink to 0 -> auto-deletes baseline file
    r_del = architecture_guards.check_guard_baseline("demo", [], bdir, shrink=True)
    assert r_del.ok and r_del.action == "deleted"
    assert not (bdir / "demo.json").exists()


@pytest.mark.unit
def test_fixed_ceilings_numeric_limits_clones_and_exclusive_lock(tmp_path: Path) -> None:
    _write(tmp_path / "src/raildeck/mod.py", "MAX_ITEMS = 99\n")
    reg = _write(tmp_path / "registry.json", "{}")
    assert fixed_ceilings.verify_fixed_ceilings(tmp_path / "src/raildeck", reg, tmp_path)

    _write(tmp_path / "src/raildeck/contracts/limits.py", 'REG = {"env_var": "RDK_OK_BYTES"}\n')
    _write(tmp_path / "src/raildeck/reader.py", 'X = "RDK_MISSING_BYTES"\n')
    errs = numeric_limits.verify_numeric_limits(
        tmp_path / "src/raildeck",
        tmp_path / "src/raildeck/contracts/limits.py",
        tmp_path,
    )
    assert any("RDK_MISSING_BYTES" in e for e in errs)

    block = "\n".join(
        [
            "def dup_fn(alpha, beta, gamma):",
            "    total = alpha + beta + gamma",
            "    scaled = total * 2 + alpha - beta",
            "    clipped = max(0, min(100, scaled + gamma))",
            "    adjusted = clipped * 3 - alpha + beta",
            "    normalized = adjusted // (gamma + 1)",
            "    return (total, scaled, clipped, adjusted, normalized)",
        ]
    )
    _write(tmp_path / "clones/a.py", block + "\n")
    _write(tmp_path / "clones/b.py", block + "\n")
    clone_res = check_clones.check_clones(
        tmp_path / "clones", max_pct=4.0, min_lines=5, min_tokens=50
    )
    assert not clone_res["ok"]

    proc = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts/run_exclusive.py"),
            "--lock",
            "unit-test",
            "--lock-dir",
            str(tmp_path / "locks"),
            "--",
            sys.executable,
            "-c",
            "print('locked-ok')",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "locked-ok" in proc.stdout


@pytest.mark.unit
def test_static_check_report_resolves_venv_sibling_without_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_bin = tmp_path / "venv/bin"
    tool = _write(fake_bin / "ruff", "#!/bin/sh\n")
    monkeypatch.setenv("PATH", "")
    assert static_check_report._resolve_tool("ruff", bin_dir=fake_bin) == str(tool)


@pytest.mark.unit
def test_static_check_report_compact_output_and_json() -> None:
    ok, lines, report_path = static_check_report.run_all(REPO_ROOT, skip_external=True)
    assert ok, f"Expected clean repo static checks, got: {lines}"
    assert len(lines) <= 10
    assert report_path.exists()
    data = json.loads(report_path.read_text(encoding="utf-8"))
    assert data["ok"] is True
