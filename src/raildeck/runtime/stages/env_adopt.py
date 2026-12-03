"""Read-only `00-environment` host readiness, brownfield `adopt`, and intake probes (Layer 4)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from raildeck.contracts import utc_now
from raildeck.contracts.stages import DecisionQuestion, EnvironmentReport
from raildeck.kernel.decisions import DecisionQueueStore
from raildeck.runtime.stages.stack_probe import detect_stack_tags

_SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", ".venv", "venv", "node_modules", "__pycache__",
    "dist", "build", "target", ".mypy_cache", ".pytest_cache", ".ruff_cache",
})
_EXT_TO_LANG: dict[str, str] = {
    ".py": "python", ".ts": "typescript", ".tsx": "typescript", ".js": "javascript",
    ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".go": "go", ".rs": "rust", ".java": "java", ".cs": "csharp",
}
_MARKER_TO_LANG: dict[str, str] = {
    "pyproject.toml": "python", "setup.py": "python", "requirements.txt": "python",
    "tsconfig.json": "typescript", "go.mod": "go", "Cargo.toml": "rust",
    "pom.xml": "java", "build.gradle": "java", "build.gradle.kts": "java",
}
_DOTENV_KEY_RE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=")
_DOTENV_MAX_BYTES = 262_144
_MANIFEST_SCAN_DEPTH = 2
_CI_MARKERS = (
    ".github/workflows", ".gitlab-ci.yml", "Jenkinsfile",
    ".circleci/config.yml", "azure-pipelines.yml", ".buildkite",
)
_ENTERPRISE_MARKERS = (
    "SECURITY.md", "CODEOWNERS", ".github/CODEOWNERS", "terraform", "k8s", "helm",
)
_SCAN_DEPTH = 3
_GIT_TIMEOUT_SECS = 5

_CREDENTIAL_KEY_TOKENS = (
    "token", "secret", "password", "api_key", "apikey", "bearer", "private_key",
)
_DEPLOY_TARGETS = frozenset(
    {"github_actions", "kubernetes", "aws", "gcp", "azure", "docker", "local", "none"}
)
_SECTION_RULES: dict[str, tuple[str, frozenset[str], frozenset[str], bool]] = {
    "ticketing": (
        "provider", frozenset({"jira", "github", "azure_devops", "linear", "file-based"}),
        frozenset({"provider", "base_url", "project_key"}), True,
    ),
    "docs": (
        "provider", frozenset({"confluence", "none"}),
        frozenset({"provider", "base_url", "space_key"}), False,
    ),
    "notifications": (
        "channel", frozenset({"slack", "teams", "discord", "telegram", "none"}),
        frozenset({"channel"}), False,
    ),
    "deployment": ("target", _DEPLOY_TARGETS, frozenset({"target"}), False),
}
_CONSUMER_STAGE = {
    "ticketing": "05-jira", "docs": "09-deployment",
    "deployment": "09-deployment", "notifications": "10-summary",
}
_PLATFORM_VARS: dict[tuple[str, str], tuple[str, ...]] = {
    ("ticketing", "github"): ("GITHUB_TOKEN",),
    ("ticketing", "azure_devops"): ("AZURE_DEVOPS_ORG_URL", "AZURE_DEVOPS_PAT"),
    ("ticketing", "linear"): ("LINEAR_API_KEY",),
    ("ticketing", "file-based"): (),
    ("notifications", "slack"): ("RDK_SLACK_WEBHOOK",),
    ("notifications", "teams"): ("RDK_TEAMS_WEBHOOK",),
    ("notifications", "discord"): ("RDK_DISCORD_WEBHOOK",),
    ("notifications", "telegram"): ("RDK_TELEGRAM_BOT_TOKEN", "RDK_TELEGRAM_CHAT_ID"),
    ("deployment", "github_actions"): ("GITHUB_TOKEN",),
    ("deployment", "kubernetes"): ("KUBECONFIG",),
    ("deployment", "aws"): ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"),
    ("deployment", "gcp"): ("GOOGLE_APPLICATION_CREDENTIALS",),
    ("deployment", "azure"): ("AZURE_SUBSCRIPTION_ID",),
    ("deployment", "docker"): (),
    ("deployment", "local"): (),
}


@dataclass(frozen=True)
class SetupNeed:
    """Stage-scoped integration prerequisite derived from `.raildeck/integrations.json`."""

    kind: str
    platform: str
    consumer_stage: str
    required_vars: tuple[str, ...]
    satisfied: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize this setup need into a JSON-safe dictionary."""
        return asdict(self)


def _probe_git_clean(workspace_root: Path) -> tuple[bool, bool]:
    if not (workspace_root / ".git").exists():
        return False, False
    git_bin = shutil.which("git")
    if git_bin is None:
        return True, False
    try:
        proc = subprocess.run(
            [git_bin, "status", "--porcelain"], cwd=workspace_root,
            capture_output=True, text=True, timeout=_GIT_TIMEOUT_SECS, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return True, False
    return True, (proc.returncode == 0 and proc.stdout.strip() == "")


def _iter_manifest_dirs(
    workspace_root: Path, max_depth: int = _MANIFEST_SCAN_DEPTH
) -> list[Path]:
    dirs: list[Path] = [workspace_root]
    frontier: list[tuple[Path, int]] = [(workspace_root, 0)]
    while frontier:
        cur, depth = frontier.pop(0)
        if depth >= max_depth:
            continue
        try:
            with os.scandir(cur) as it:
                children = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        for entry in children:
            if entry.name in _SKIP_DIRS or entry.name.startswith("."):
                continue
            try:
                if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                    continue
            except OSError:
                continue
            child = Path(entry.path)
            dirs.append(child)
            if depth + 1 < max_depth:
                frontier.append((child, depth + 1))
    return dirs


def _has_dotnet_project(directory: Path) -> bool:
    try:
        with os.scandir(directory) as it:
            return any(
                entry.name.endswith((".csproj", ".sln"))
                and not entry.is_symlink()
                and entry.is_file(follow_symlinks=False)
                for entry in it
            )
    except OSError:
        return False


def _detect_languages(workspace_root: Path) -> tuple[str, ...]:
    found: set[str] = set()
    manifest_dirs = _iter_manifest_dirs(workspace_root)
    for mdir in manifest_dirs:
        for marker, lang in _MARKER_TO_LANG.items():
            if (mdir / marker).exists():
                found.add(lang)
        if _has_dotnet_project(mdir):
            found.add("csharp")
    has_pkg_json = any((mdir / "package.json").is_file() for mdir in manifest_dirs)
    if has_pkg_json and "typescript" not in found:
        found.add("javascript")
    base_depth = len(workspace_root.parts)
    for root, dirs, files in os.walk(workspace_root):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        if len(Path(root).parts) - base_depth >= _SCAN_DEPTH:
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
    return [r for r in ("vitest", "jest") if r in dep_names or r in test_script]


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


def _append_unique(commands: list[str], item: str) -> None:
    if item not in commands:
        commands.append(item)


def _detect_monorepo_runners(workspace_root: Path) -> list[str]:
    runners: list[str] = []
    if (workspace_root / "turbo.json").is_file():
        runners.append("turbo run test")
    if (workspace_root / "nx.json").is_file():
        runners.append("nx run-many -t test")
    if (workspace_root / "pnpm-workspace.yaml").is_file():
        runners.append("pnpm -r test")
    elif _read_package_json(workspace_root).get("workspaces") is not None:
        runners.append("npm test --workspaces")
    return runners


def _detect_test_commands(workspace_root: Path, languages: tuple[str, ...]) -> tuple[str, ...]:
    commands: list[str] = []
    manifest_dirs = _iter_manifest_dirs(workspace_root)

    if any(_has_pytest(mdir, languages) for mdir in manifest_dirs):
        _append_unique(commands, "pytest")
    for mdir in manifest_dirs:
        for runner in _detect_js_test_runners(mdir):
            _append_unique(commands, runner)
    for mono in _detect_monorepo_runners(workspace_root):
        _append_unique(commands, mono)

    marker_cmds = (
        (("Cargo.toml",), "cargo test"),
        (("go.mod",), "go test"),
        (("pom.xml",), "mvn test"),
        (("gradlew", "build.gradle", "build.gradle.kts"), "./gradlew test"),
    )
    for filenames, cmd in marker_cmds:
        if any(any((mdir / fname).is_file() for fname in filenames) for mdir in manifest_dirs):
            _append_unique(commands, cmd)
    if any(_has_dotnet_project(mdir) for mdir in manifest_dirs):
        _append_unique(commands, "dotnet test")
    return tuple(commands)


def _recommend_profile(
    workspace_root: Path, languages: tuple[str, ...], capabilities: dict[str, bool]
) -> str:
    has_ent = any((workspace_root / m).exists() for m in _ENTERPRISE_MARKERS)
    multi_or_docker = len(languages) >= 2 or capabilities["dockerfile"]
    if has_ent or (capabilities["ci"] and multi_or_docker):
        return "enterprise-webapp"
    if capabilities["ci"] or capabilities["tests"] or len(languages) >= 2:
        return "business-flex"
    return "lean-mvp"


def recommend_packs(report: EnvironmentReport) -> tuple[str, ...]:
    """Recommend default governance packs for an `EnvironmentReport`."""
    if report.recommended_profile == "enterprise-webapp":
        packs = [
            "dor-enterprise", "attestations", "drift-detection",
            "cross-harness-review", "compliance-iso-42001", "compliance-nist-ai-rmf",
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
    docker_files = ("Dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yaml")
    capabilities: dict[str, bool] = {
        "git": shutil.which("git") is not None,
        "git_repo": is_git_repo,
        "ci": has_ci,
        "docker": shutil.which("docker") is not None,
        "dockerfile": any((resolved / name).exists() for name in docker_files),
        "env_example": (resolved / ".env.example").is_file(),
        "tests": bool(test_commands),
    }
    recommended = _recommend_profile(resolved, languages, capabilities)
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    stack_tags = detect_stack_tags(resolved)
    return EnvironmentReport(
        workspace_root=str(resolved), git_clean=git_clean, python_version=py_ver,
        detected_languages=languages, detected_stack_tags=stack_tags,
        test_commands=test_commands,
        recommended_profile=recommended, capabilities=capabilities, checked_at=utc_now(),
    )


def _reject_credential_keys(obj: object, prefix: str = "") -> None:
    if isinstance(obj, Mapping):
        for raw_key, value in obj.items():
            key = str(raw_key)
            dotted = f"{prefix}.{key}" if prefix else key
            norm = key.lower().replace("-", "_").replace(" ", "_")
            if any(tok in norm for tok in _CREDENTIAL_KEY_TOKENS):
                raise ValueError(
                    f"Credential-shaped key '{dotted}' is forbidden in integrations.json; "
                    "secrets belong in .env"
                )
            _reject_credential_keys(value, dotted)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _reject_credential_keys(item, f"{prefix}[{idx}]")


def _validate_section(section: str, body: object) -> dict[str, str]:
    if not isinstance(body, Mapping):
        raise ValueError(f"Section '{section}' must be a JSON object")
    key_field, allowed_vals, allowed_keys, required = _SECTION_RULES[section]
    clean: dict[str, str] = {}
    for raw_k, val in body.items():
        k = str(raw_k)
        if k.startswith("_"):
            continue
        if k not in allowed_keys:
            raise ValueError(f"Unknown key '{section}.{k}' in integrations.json")
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"Field '{section}.{k}' must be a non-empty string")
        clean[k] = val.strip()
    choice = clean.get(key_field)
    if choice is None and required:
        raise ValueError(f"Field '{section}.{key_field}' is required")
    if choice is not None and choice not in allowed_vals:
        opts = " | ".join(sorted(allowed_vals))
        raise ValueError(f"Invalid '{section}.{key_field}'={choice!r}; expected: {opts}")
    return clean


def validate_integrations_config(raw: object) -> dict[str, dict[str, str]]:
    """Validate `.raildeck/integrations.json`, rejecting credential-shaped keys and bad shapes."""
    if not isinstance(raw, Mapping):
        raise ValueError("integrations.json root must be a JSON object")
    _reject_credential_keys(raw)
    normalized: dict[str, dict[str, str]] = {}
    for raw_sec, body in raw.items():
        section = str(raw_sec)
        if section.startswith("_"):
            continue
        if section not in _SECTION_RULES:
            raise ValueError(f"Unknown integrations.json section: '{section}'")
        normalized[section] = _validate_section(section, body)
    return normalized


def _required_vars_for(section: str, cfg: Mapping[str, str]) -> tuple[str, tuple[str, ...]] | None:
    platform = cfg.get(_SECTION_RULES[section][0])
    if platform is None or platform == "none":
        return None
    if section == "ticketing" and platform == "jira":
        needed = ["JIRA_API_TOKEN"]
        if not cfg.get("base_url"):
            needed.append("JIRA_BASE_URL")
        if not cfg.get("project_key"):
            needed.append("JIRA_PROJECT_KEY")
        return platform, tuple(needed)
    if section == "docs" and platform == "confluence":
        needed = ["CONFLUENCE_API_TOKEN"]
        if not cfg.get("base_url"):
            needed.append("CONFLUENCE_BASE_URL")
        return platform, tuple(needed)
    return platform, _PLATFORM_VARS[(section, platform)]


def _read_dotenv_key_names(workspace_root: Path) -> frozenset[str]:
    """Extract defined variable NAMES ONLY from `.env`; never store or log secret values."""
    dotenv = workspace_root / ".env"
    if dotenv.is_symlink() or not dotenv.is_file():
        return frozenset()
    keys: set[str] = set()
    try:
        with dotenv.open("r", encoding="utf-8", errors="ignore") as handle:
            remaining = _DOTENV_MAX_BYTES
            for raw_line in handle:
                if remaining <= 0:
                    break
                remaining -= len(raw_line)
                match = _DOTENV_KEY_RE.match(raw_line.lstrip())
                if match is not None:
                    keys.add(match.group(1))
    except OSError:
        return frozenset()
    return frozenset(keys)


def scan_setup_needs(
    workspace_root: Path, env: Mapping[str, str] | None = None
) -> tuple[SetupNeed, ...]:
    """Validate `.raildeck/integrations.json` and check env + `.env` presence by NAME ONLY."""
    resolved_ws = workspace_root.resolve()
    cfg_path = resolved_ws / ".raildeck" / "integrations.json"
    if not cfg_path.is_file():
        return ()
    try:
        parsed = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid JSON in {cfg_path}: {exc}") from exc
    validated = validate_integrations_config(parsed)
    target_env: Mapping[str, str] = os.environ if env is None else env
    dotenv_keys = _read_dotenv_key_names(resolved_ws)
    needs: list[SetupNeed] = []
    for section in ("ticketing", "docs", "deployment", "notifications"):
        sec_cfg = validated.get(section)
        resolved = None if not sec_cfg else _required_vars_for(section, sec_cfg)
        if resolved is None:
            continue
        platform, req_vars = resolved
        # Security boundary: check key membership ONLY — never read or log values.
        satisfied = all(
            (var_name in target_env) or (var_name in dotenv_keys) for var_name in req_vars
        )
        needs.append(SetupNeed(section, platform, _CONSUMER_STAGE[section], req_vars, satisfied))
    return tuple(needs)


def enqueue_setup_decisions(
    needs: Sequence[SetupNeed],
    run_id: str,
    decision_store: DecisionQueueStore,
    *,
    asked_by: str = "00-environment",
) -> list[DecisionQuestion]:
    """Create blocking stage-scoped `DecisionQuestion`s for every unsatisfied `SetupNeed`."""
    existing_ids = {q.question_id for q in decision_store.list_questions(run_id)}
    created: list[DecisionQuestion] = []
    for need in needs:
        qid = f"q-setup-{need.kind}-{need.platform}"
        if need.satisfied or qid in existing_ids:
            continue
        vars_text = ", ".join(need.required_vars)
        q = DecisionQuestion(
            question_id=qid, run_id=run_id, stage=need.consumer_stage, asked_by=asked_by,
            question=(
                f"Configure {need.kind} integration '{need.platform}' before stage "
                f"'{need.consumer_stage}': set env var(s) [{vars_text}] in .env."
            ),
            blocking=True,
        )
        created.append(decision_store.ask(q))
        existing_ids.add(qid)
    return created
