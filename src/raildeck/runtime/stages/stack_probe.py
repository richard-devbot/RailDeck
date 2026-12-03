"""Deterministic zero-subprocess workspace stack-tag & domain-vertical probe (Layer 4)."""

from __future__ import annotations

import json
import os
import re
import tomllib
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from raildeck.playbooks.frontmatter import CANONICAL_STACK_TAGS, DOMAIN_VERTICALS

_WALK_DEPTH = 3
_MANIFEST_SCAN_DEPTH = 2
_SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", ".venv", "venv", "node_modules", "__pycache__",
    "dist", "build", "target", ".mypy_cache", ".pytest_cache", ".ruff_cache",
})
_FINGERPRINT_PATHS = (
    "package.json", "pyproject.toml", "requirements.txt", "requirements-dev.txt",
    "go.mod", "Cargo.toml", "pom.xml", "build.gradle", "build.gradle.kts",
    "Dockerfile", "docker-compose.yml", "docker-compose.yaml",
    "compose.yaml", "SECURITY.md", ".github/workflows", ".raildeck/adopt_profile.json",
)
_CHILD_MANIFEST_MARKERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("tsconfig.json", ("typescript",)),
    ("go.mod", ("go",)),
    ("Cargo.toml", ("rust",)),
    ("pom.xml", ("java",)),
    ("build.gradle", ("java",)),
    ("build.gradle.kts", ("java",)),
)
_CHILD_FINGERPRINT_FILES = frozenset({
    "package.json", "pyproject.toml", "requirements.txt", "requirements-dev.txt",
    "go.mod", "Cargo.toml", "pom.xml", "build.gradle", "build.gradle.kts", "tsconfig.json",
})
_EXT_TAGS = {
    ".py": "python", ".ts": "typescript", ".tsx": "typescript", ".js": "javascript",
    ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".go": "go",
    ".rs": "rust", ".java": "java", ".sql": "sql", ".sh": "bash", ".tf": "terraform",
}
_JS_DEPS = (
    ("react", "react"), ("next", "nextjs"), ("@angular/", "angular"), ("vue", "vue"),
    ("tailwindcss", "tailwind"), ("playwright", "playwright"), ("@axe-core/", "accessibility"),
    ("jest-axe", "accessibility"), ("express", "express"), ("@nestjs/", "nestjs"),
    ("graphql", "graphql"), ("apollo", "graphql"), ("prisma", "prisma"), ("pg", "postgres"),
    ("postgres", "postgres"), ("redis", "redis"), ("ioredis", "redis"), ("mongodb", "mongodb"),
    ("mongoose", "mongodb"), ("sqlite", "sqlite"), ("better-sqlite3", "sqlite"),
    ("jsonwebtoken", "security"), ("passport", "security"), ("oauth", "security"),
    ("helmet", "security"), ("@aws-sdk/", "aws"), ("aws-sdk", "aws"),
    ("@google-cloud/", "gcp"), ("@azure/", "azure"), ("typescript", "typescript"),
)
_PY_DEPS = (
    ("fastapi", "fastapi"), ("django", "django"), ("flask", "flask"), ("strawberry", "graphql"),
    ("graphene", "graphql"), ("psycopg", "postgres"), ("asyncpg", "postgres"), ("boto3", "aws"),
    ("sqlalchemy", "sqlalchemy"), ("redis", "redis"), ("pymongo", "mongodb"), ("numpy", "ml"),
    ("playwright", "playwright"), ("torch", "ml"), ("tensorflow", "ml"), ("scikit-learn", "ml"),
    ("transformers", "ml"), ("pandas", "ml"), ("google-cloud", "gcp"), ("azure-", "azure"),
    ("cryptography", "security"), ("pyjwt", "security"), ("python-jose", "security"),
    ("authlib", "security"), ("passlib", "security"),
)
_VERTICAL_TAGS = {
    "healthcare": ("compliance", "security"), "fintech": ("compliance", "security"),
    "government": ("compliance", "security", "accessibility"),
    "education": ("compliance", "accessibility"), "legal": ("compliance", "security"),
}
_MARKERS = (
    ("tsconfig.json", ("typescript",)), ("go.mod", ("go",)), ("Cargo.toml", ("rust",)),
    ("pom.xml", ("java",)), ("build.gradle", ("java",)), ("build.gradle.kts", ("java",)),
    ("Dockerfile", ("docker",)), ("docker-compose.yml", ("docker",)), ("k8s", ("kubernetes",)),
    ("docker-compose.yaml", ("docker",)), ("compose.yaml", ("docker",)),
    ("SECURITY.md", ("security",)), (".github/workflows", ("github-actions", "security")),
    ("kubernetes", ("kubernetes",)), ("terraform", ("terraform",)), ("ansible", ("ansible",)),
    ("helm", ("helm", "kubernetes")), ("Chart.yaml", ("helm", "kubernetes")),
    ("ansible.cfg", ("ansible",)),
)
_REQ_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)")


@dataclass(frozen=True, slots=True)
class StackProbeResult:
    """Deterministic stack tags and optional industry domain vertical for a workspace."""

    stack_tags: tuple[str, ...]
    domain_vertical: str | None = None


def _iter_manifest_dirs(root: Path, max_depth: int = _MANIFEST_SCAN_DEPTH) -> list[Path]:
    dirs: list[Path] = [root]
    frontier: list[tuple[Path, int]] = [(root, 0)]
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


def _is_child_fingerprint_file(name: str) -> bool:
    return name in _CHILD_FINGERPRINT_FILES or (
        name.startswith("requirements") and name.endswith(".txt")
    )


def _scan_dir_mtimes(root: Path, sub: Path, out: list[tuple[str, int]]) -> None:
    try:
        with os.scandir(sub) as it:
            entries = sorted(it, key=lambda e: e.name)
    except OSError:
        return
    for entry in entries:
        if not _is_child_fingerprint_file(entry.name):
            continue
        try:
            if not entry.is_symlink() and entry.is_file(follow_symlinks=False):
                rel_path = Path(entry.path).relative_to(root).as_posix()
                out.append((rel_path, entry.stat(follow_symlinks=False).st_mtime_ns))
        except OSError:
            continue


def _mtime_fingerprint(root: Path) -> tuple[tuple[str, int], ...]:
    out: list[tuple[str, int]] = []
    for rel in (".", *_FINGERPRINT_PATHS):
        if (target := root / rel).exists():
            out.append((rel, target.stat().st_mtime_ns))
    for sub in _iter_manifest_dirs(root)[1:]:
        _scan_dir_mtimes(root, sub, out)
    return tuple(out)


def _match_deps(names: set[str], rules: tuple[tuple[str, str], ...], out: set[str]) -> None:
    out.update(tag for dep in names for nd, tag in rules if dep == nd or dep.startswith(nd))


def _read_json_dict(path: Path) -> dict[str, object]:
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
        return parsed if isinstance(parsed, dict) else {}
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return {}


def _scan_package_json(root: Path, out: set[str]) -> None:
    if not (path := root / "package.json").is_file():
        return
    out.add("javascript")
    parsed = _read_json_dict(path)
    deps = {
        str(k).strip().lower() for sec in ("dependencies", "devDependencies", "peerDependencies")
        if isinstance(block := parsed.get(sec), dict) for k in block
    }
    _match_deps(deps, _JS_DEPS, out)


def _scan_python_manifests(root: Path, out: set[str]) -> None:
    deps: set[str] = set()
    if (pyproject := root / "pyproject.toml").is_file():
        out.add("python")
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
            data = {}
        if isinstance(proj := data.get("project") if isinstance(data, dict) else None, dict):
            raw = list(proj.get("dependencies") or [])
            if isinstance(opt := proj.get("optional-dependencies"), dict):
                raw.extend(x for grp in opt.values() if isinstance(grp, list) for x in grp)
            deps.update(
                m.group(1).lower() for s in raw if isinstance(s, str) and (m := _REQ_RE.match(s))
            )
    for req in sorted(root.glob("requirements*.txt")):
        if req.is_file():
            out.add("python")
            try:
                lines = req.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue
            deps.update(
                m.group(1).lower() for ln in lines
                if not ln.strip().startswith("#") and (m := _REQ_RE.match(ln))
            )
    _match_deps(deps, _PY_DEPS, out)


def _scan_infra_and_walk(root: Path, out: set[str]) -> None:
    for rel, tags in _MARKERS:
        if (root / rel).exists():
            out.update(tags)
    base = len(root.parts)
    for cur, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        if len(Path(cur).parts) - base >= _WALK_DEPTH:
            dirs.clear()
        for name in files:
            if name == "Dockerfile":
                out.add("docker")
            elif name == "Chart.yaml":
                out.update({"helm", "kubernetes"})
            if tag := _EXT_TAGS.get(Path(name).suffix.lower()):
                out.add(tag)


def _read_adopt_profile(root: Path) -> tuple[set[str], str | None]:
    parsed = _read_json_dict(root / ".raildeck" / "adopt_profile.json")
    raw_tags = parsed.get("stack_tags")
    extra = {
        t for x in (raw_tags if isinstance(raw_tags, list) else ())
        if (t := str(x).strip().lower()) in CANONICAL_STACK_TAGS
    }
    vert = str(parsed.get("domain_vertical") or "").strip().lower()
    if vert not in DOMAIN_VERTICALS:
        return extra, None
    extra.update(_VERTICAL_TAGS.get(vert, ()))
    return extra, vert


@lru_cache(maxsize=64)
def _probe_cached(root_str: str, _fp: tuple[tuple[str, int], ...]) -> StackProbeResult:
    root, tags = Path(root_str), set[str]()
    for manifest_dir in _iter_manifest_dirs(root):
        _scan_package_json(manifest_dir, tags)
        _scan_python_manifests(manifest_dir, tags)
        for marker, marker_tags in _CHILD_MANIFEST_MARKERS:
            if (manifest_dir / marker).is_file():
                tags.update(marker_tags)
    _scan_infra_and_walk(root, tags)
    if tags & {"fastapi", "django", "flask", "express", "nestjs"}:
        tags.add("rest")
    overlay, vertical = _read_adopt_profile(root)
    tags.update(overlay)
    return StackProbeResult(tuple(sorted(t for t in tags if t in CANONICAL_STACK_TAGS)), vertical)


def probe_stack(workspace_root: Path | str) -> StackProbeResult:
    """Detect canonical stack tags and optional domain vertical for `workspace_root`."""
    resolved = Path(workspace_root).resolve()
    if not resolved.is_dir():
        return StackProbeResult((), None)
    return _probe_cached(str(resolved), _mtime_fingerprint(resolved))


def detect_stack_tags(workspace_root: Path | str) -> tuple[str, ...]:
    """Return sorted canonical stack tags detected in `workspace_root`."""
    return probe_stack(workspace_root).stack_tags


def detect_domain_vertical(workspace_root: Path | str) -> str | None:
    """Return optional validated domain vertical from `.raildeck/adopt_profile.json`."""
    return probe_stack(workspace_root).domain_vertical


__all__ = ["StackProbeResult", "detect_domain_vertical", "detect_stack_tags", "probe_stack"]
