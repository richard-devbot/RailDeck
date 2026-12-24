"""A6 (Claims) regression tests: honest packaging, maturity matrix, and W1b JS wheel compaction."""

from __future__ import annotations

import base64
import csv
import hashlib
import re
import shutil
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.unit


def _read_readme() -> str:
    return (REPO_ROOT / "README.md").read_text(encoding="utf-8")


def test_a6_pyproject_beta_classifier_and_no_cedar_keyword() -> None:
    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = data["project"]
    classifiers = project.get("classifiers", [])
    keywords = [str(k).lower() for k in project.get("keywords", [])]

    assert "Development Status :: 4 - Beta" in classifiers
    assert "Development Status :: 5 - Production/Stable" not in classifiers
    assert "cedar" not in keywords

    for pkg in ("packages/packs/pyproject.toml", "packages/studio3d/pyproject.toml"):
        pkg_data = tomllib.loads((REPO_ROOT / pkg).read_text(encoding="utf-8"))
        pkg_cls = pkg_data["project"].get("classifiers", [])
        assert "Development Status :: 5 - Production/Stable" not in pkg_cls, pkg


def test_a6_readme_working_git_install_commands() -> None:
    readme = _read_readme()
    repo_url = "git+https://github.com/richard-devbot/RailDeck.git"
    assert f'pip install "{repo_url}"' in readme
    assert f'uv tool install "{repo_url}"' in readme
    assert not re.search(r"(?m)^\s*pip install raildeck\s*$", readme)
    assert not re.search(r"(?m)^\s*uv tool install raildeck\s*$", readme)
    assert not re.search(r'(?m)^\s*pip install "raildeck\[', readme)


def test_a6_readme_honest_claims_and_ci_metadata_invariants() -> None:
    readme = _read_readme()
    lower = readme.lower()

    assert "glob-based deny rules" in lower
    assert "cedar crystallizer" not in lower
    assert "cedar policies" not in lower
    assert "agent-task eval benchmarks tracked separately" not in lower

    # Preserve ci.yml METADATA & p18 README invariants.
    assert "# Raildeck (`rdk`)" in readme
    assert "Responsible Harness Agent-OS for Agentic Auto-SDLC" in readme
    assert "AGENTS.md" not in "\n".join(readme.splitlines()[:20])
    assert "Enforcement Boundaries" in readme
    assert "Tier-2 container/sandbox isolation" in readme


def test_a6_readme_maturity_matrix_covers_all_14_subsystems_honestly() -> None:
    readme = _read_readme()
    lower = readme.lower()
    assert "## subsystem maturity" in lower
    assert "excluded from security claims" in lower

    section = readme.split("## Subsystem Maturity", maxsplit=1)[1].split("\n---", maxsplit=1)[0]
    rows: list[tuple[str, str, str]] = []
    for line in section.splitlines():
        if not line.startswith("|") or ":---" in line or "| Subsystem |" in line:
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 3:
            rows.append((cells[0], cells[1], cells[2]))

    expected_subsystems: list[tuple[str, set[str]]] = [
        ("policybroker", {"Beta", "Stable"}),
        ("dsse", {"Beta", "Stable"}),
        ("mcp hot/cold", {"Stable", "Beta"}),
        ("contextcompiler", {"Stable", "Beta"}),
        ("15", {"Beta"}),
        ("packs", {"Stable", "Beta"}),
        ("skillsynthesizer", {"Beta"}),
        ("arenas", {"Beta"}),
        ("a2a", {"Beta"}),
        ("computer use", {"Experimental"}),
        ("command deck", {"Beta"}),
        ("studio3d", {"Experimental"}),
        (".rstack", {"Beta"}),
        ("sandbox backends", {"Experimental"}),
    ]
    assert len(rows) >= 14, f"Expected >= 14 maturity rows, got {len(rows)}"

    for needle, allowed_tiers in expected_subsystems:
        matches = [r for r in rows if needle in r[0].lower()]
        assert matches, f"Missing subsystem {needle!r} in Subsystem Maturity table"
        tier = matches[0][1].replace("*", "").strip()
        assert tier in allowed_tiers, f"{needle!r} has tier {tier!r}, expected {allowed_tiers}"
        if tier == "Experimental":
            assert "excluded from security claims" in matches[0][2].lower(), matches[0]


def test_a6_compact_js_preserves_strings_templates_and_regexes(tmp_path: Path) -> None:
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    import hatch_build

    sample = (
        b"// leading comment\n"
        b"const url = 'https://example.com//keep/*not-comment*/';\n"
        b"const re = /https?:\\/\\/[^/]+/g; /* block\ncomment */\n"
        b"function greet(name) {\n"
        b"    // indented comment\n"
        b"    return `hello\n"
        b"      // keep inside template\n"
        b"      ${name} // ${url}`;\n"
        b"}\n"
    )

    compacted = hatch_build.compact_js(sample).decode("utf-8")
    assert "leading comment" not in compacted
    assert "indented comment" not in compacted
    assert "block\ncomment" not in compacted
    assert "'https://example.com//keep/*not-comment*/'" in compacted
    assert "/https?:\\/\\/[^/]+/g" in compacted
    assert "// keep inside template" in compacted

    node_bin = shutil.which("node")
    if node_bin is not None:
        js_file = tmp_path / "sample.js"
        js_file.write_text(compacted, encoding="utf-8")
        chk = subprocess.run(
            [node_bin, "--check", str(js_file)], capture_output=True, text=True, check=False
        )
        assert chk.returncode == 0, chk.stderr


def test_a6_core_wheel_under_1100kib_record_valid_and_all_js_pass_node_check(
    tmp_path: Path,
) -> None:
    cmd = [
        sys.executable, "-m", "build", "--wheel", "--no-isolation", "--outdir", str(tmp_path), "."
    ]
    proc = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    wheels = sorted(tmp_path.glob("raildeck-*.whl"))
    assert len(wheels) == 1, wheels
    core = wheels[0]
    assert core.stat().st_size < 1100 * 1024, f"Wheel {core.stat().st_size} B >= 1100 KiB"

    lic = subprocess.run(
        [sys.executable, "scripts/verify/verify_licenses.py", "--wheel", str(tmp_path)],
        cwd=REPO_ROOT, capture_output=True, text=True, check=False,
    )
    assert lic.returncode == 0, lic.stdout + lic.stderr

    node_bin = shutil.which("node")
    with zipfile.ZipFile(core) as zf:
        assert zf.testzip() is None
        names = set(zf.namelist())
        meta_name = next(n for n in names if n.endswith(".dist-info/METADATA"))
        rec_name = next(n for n in names if n.endswith(".dist-info/RECORD"))

        meta = zf.read(meta_name).decode("utf-8")
        assert "Classifier: Development Status :: 4 - Beta" in meta
        assert "Classifier: Development Status :: 5 - Production/Stable" not in meta
        assert "## Subsystem Maturity" in meta

        rows = list(csv.reader(zf.read(rec_name).decode("utf-8").splitlines()))
        recorded = {r[0]: (r[1], r[2]) for r in rows}
        assert set(recorded) == names
        for name in names:
            digest_col, size_col = recorded[name]
            if name == rec_name:
                assert (digest_col, size_col) == ("", "")
                continue
            data = zf.read(name)
            expected = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
            assert digest_col == f"sha256={expected}", name
            assert size_col == str(len(data)), name

        js_names = sorted(n for n in names if n.endswith(".js"))
        assert len(js_names) == 12
        total_wheel_js = 0
        total_src_js = 0
        for js_name in js_names:
            js_bytes = zf.read(js_name)
            total_wheel_js += len(js_bytes)
            src_path = REPO_ROOT / "src" / js_name
            total_src_js += src_path.stat().st_size
            if node_bin is not None:
                out_js = tmp_path / Path(js_name).name
                out_js.write_bytes(js_bytes)
                chk = subprocess.run(
                    [node_bin, "--check", str(out_js)], capture_output=True, text=True, check=False
                )
                assert chk.returncode == 0, f"{js_name}: {chk.stderr}"
        assert total_wheel_js < total_src_js - 5_000, (
            f"Expected W1b JS compaction in wheel: wheel={total_wheel_js} B vs src={total_src_js} B"
        )
