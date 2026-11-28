"""Read-only `00-environment` host readiness & brownfield `adopt` / `env-scan` probes (Layer 4)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from raildeck.contracts import utc_now
from raildeck.contracts.stages import EnvironmentReport

_SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        "dist",
        "build",
        "target",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)
_EXT_TO_LANG: dict[str, str] = {
    ".py": "python",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
}
_MARKER_TO_LANG: dict[str, str] = {
    "pyproject.toml": "python",
    "setup.py": "python",
    "requirements.txt": "python",
    "tsconfig.json": "typescript",
    "go.mod": "go",
    "Cargo.toml": "rust",
    "pom.xml": "java",
    "build.gradle": "java",
    "build.gradle.kts": "java",
}
_CI_MARKERS: tuple[str, ...] = (
    ".github/workflows",
    ".gitlab-ci.yml",
    "Jenkinsfile",
    ".circleci/config.yml",
    "azure-pipelines.yml",
    ".buildkite",
)
_ENTERPRISE_MARKERS: tuple[str, ...] = (
    "SECURITY.md",
    "CODEOWNERS",
    ".github/CODEOWNERS",
    "terraform",
    "k8s",
    "helm",
)
_SCAN_DEPTH = 3
_GIT_TIMEOUT_SECS = 5


def _probe_git_clean(workspace_root: Path) -> tuple[bool, bool]:
    """Return `(is_git_repo, is_clean)` without mutating the repository."""
    if not (workspace_root / ".git").exists():
        return False, False
    git_bin = shutil.which("git")
    if git_bin is None:
        return True, False
    try:
        proc = subprocess.run(
            [git_bin, "status", "--porcelain"],
            cwd=workspace_root,
            capture_output=True,
            text=True,
            timeout=_GIT_TIMEOUT_SECS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return True, False
    return True, (proc.returncode == 0 and proc.stdout.strip() == "")


def _detect_languages(workspace_root: Path) -> tuple[str, ...]:
    """Scan markers and shallow source tree (bounded depth) for known languages."""
    found: set[str] = set()
    for marker, lang in _MARKER_TO_LANG.items():
        if (workspace_root / marker).exists():
            found.add(lang)
    pkg_json = workspace_root / "package.json"
    if pkg_json.is_file() and "typescript" not in found:
        found.add("javascript")
    base_depth = len(workspace_root.parts)
    for root, dirs, files in os.walk(workspace_root):
        rel_depth = len(Path(root).parts) - base_depth
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        if rel_depth >= _SCAN_DEPTH:
            dirs.clear()
        for name in files:
            ext_lang = _EXT_TO_LANG.get(Path(name).suffix.lower())
            if ext_lang is not None:
                found.add(ext_lang)
    return tuple(sorted(found))


def _read_package_json(workspace_root: Path) -> dict[str, object]:
    pkg_path = workspace_root / "package.json"
    if not pkg_path.is_file():
        return {}
    try:
        parsed = json.loads(pkg_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _detect_js_test_runners(workspace_root: Path) -> list[str]:
    pkg = _read_package_json(workspace_root)
    if not pkg:
        return []
    dep_names: set[str] = set()
    for key in ("dependencies", "devDependencies"):
        section = pkg.get(key)
        if isinstance(section, dict):
            dep_names.update(str(k).lower() for k in section)
    scripts = pkg.get("scripts")
    test_script = str(scripts.get("test", "")).lower() if isinstance(scripts, dict) else ""
    runners: list[str] = []
    if "vitest" in dep_names or "vitest" in test_script:
        runners.append("vitest")
    if "jest" in dep_names or "jest" in test_script:
        runners.append("jest")
    return runners


def _has_pytest(workspace_root: Path, languages: tuple[str, ...]) -> bool:
    if any((workspace_root / name).exists() for name in ("pytest.ini", "conftest.py")):
        return True
    pyproject = workspace_root / "pyproject.toml"
    if pyproject.is_file():
        try:
            text = pyproject.read_text(encoding="utf-8", errors="ignore").lower()
        except OSError:
            text = ""
        if "pytest" in text:
            return True
    return "python" in languages and (workspace_root / "tests").is_dir()


def _detect_test_commands(workspace_root: Path, languages: tuple[str, ...]) -> tuple[str, ...]:
    commands: list[str] = []
    if _has_pytest(workspace_root, languages):
        commands.append("pytest")
    commands.extend(_detect_js_test_runners(workspace_root))
    if (workspace_root / "Cargo.toml").is_file():
        commands.append("cargo test")
    if (workspace_root / "go.mod").is_file():
        commands.append("go test")
    return tuple(commands)


def _recommend_profile(
    workspace_root: Path,
    languages: tuple[str, ...],
    capabilities: dict[str, bool],
) -> str:
    has_enterprise_marker = any((workspace_root / m).exists() for m in _ENTERPRISE_MARKERS)
    if has_enterprise_marker or (
        capabilities["ci"] and (len(languages) >= 2 or capabilities["dockerfile"])
    ):
        return "enterprise-webapp"
    if capabilities["ci"] or capabilities["tests"] or len(languages) >= 2:
        return "business-flex"
    return "lean-mvp"


def recommend_packs(report: EnvironmentReport) -> tuple[str, ...]:
    """Recommend default governance packs for an `EnvironmentReport`."""
    packs: list[str]
    if report.recommended_profile == "enterprise-webapp":
        packs = [
            "dor-enterprise",
            "attestations",
            "drift-detection",
            "cross-harness-review",
            "compliance-iso-42001",
            "compliance-nist-ai-rmf",
        ]
    elif report.recommended_profile == "business-flex":
        packs = ["dor-basic", "attestations", "drift-detection"]
    else:
        packs = ["dor-basic"]
    if report.capabilities.get("ci") and "untrusted-pr-gate" not in packs:
        packs.append("untrusted-pr-gate")
    return tuple(packs)


def probe_environment(workspace_root: Path) -> EnvironmentReport:
    """Perform a read-only `00-environment` readiness and brownfield scan."""
    resolved = workspace_root.resolve()
    if not resolved.exists() or not resolved.is_dir():
        raise FileNotFoundError(f"Workspace directory not found: {resolved}")

    is_git_repo, git_clean = _probe_git_clean(resolved)
    languages = _detect_languages(resolved)
    test_commands = _detect_test_commands(resolved, languages)
    has_ci = any((resolved / marker).exists() for marker in _CI_MARKERS)
    has_dockerfile = any(
        (resolved / name).exists()
        for name in ("Dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yaml")
    )
    # Presence-only check: NEVER read .env or secret file values.
    capabilities: dict[str, bool] = {
        "git": shutil.which("git") is not None,
        "git_repo": is_git_repo,
        "ci": has_ci,
        "docker": shutil.which("docker") is not None,
        "dockerfile": has_dockerfile,
        "env_example": (resolved / ".env.example").is_file(),
        "tests": bool(test_commands),
    }
    recommended = _recommend_profile(resolved, languages, capabilities)
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    return EnvironmentReport(
        workspace_root=str(resolved),
        git_clean=git_clean,
        python_version=py_ver,
        detected_languages=languages,
        test_commands=test_commands,
        recommended_profile=recommended,
        capabilities=capabilities,
        checked_at=utc_now(),
    )
