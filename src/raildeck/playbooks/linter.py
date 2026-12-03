"""Layer 1 pure-stdlib deterministic playbook & workspace-skill linter (PB-001..PB-014).

Shared single source of truth used by both CI Gate #11 (`scripts/verify/verify_playbooks.py`)
and runtime `SkillSynthesizer` (Gate 1 static & CSO Phase-8 supply-chain audit).
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

from raildeck.playbooks._linter_rules import (
    DEFAULT_MCP_TOOLS,
    LintFinding,
    check_frontmatter,
    check_hygiene,
    check_rubric,
    check_structure,
    check_supply_chain,
    parse_raw_frontmatter,
)
from raildeck.playbooks.frontmatter import CANONICAL_PRACTICES, VALID_SKILL_STATUSES
from raildeck.playbooks.loader import CORE_SKILL_IDS

_FENCE_RE = re.compile(r"```[a-zA-Z0-9_-]*\n.*?```", re.S)
_LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(([^)\s]+)\)")
_URI_RE = re.compile(r"raildeck://(?:playbook/[a-z0-9/_-]+|skill/[a-z0-9/_-]+)")
_KNOWN_KINDS = frozenset({
    "operating-standard", "core", "stage", "rubric", "lens",
    "skill", "pack-skill", "specialist", "compliance", "workspace-skill",
})

_RepoCtx = tuple[frozenset[str], frozenset[str], bool, bool]


@dataclass(frozen=True, slots=True)
class LintReport:
    """Immutable deterministic lint report for a playbook document or repository."""

    ok: bool
    findings: tuple[LintFinding, ...]
    error_count: int
    warn_count: int
    path: str = ""
    sha256: str = ""
    bytes_len: int = 0

    @property
    def errors(self) -> tuple[LintFinding, ...]:
        """Return only ERROR-severity findings."""
        return tuple(f for f in self.findings if f.severity == "ERROR")

    @property
    def warnings(self) -> tuple[LintFinding, ...]:
        """Return only WARN-severity findings."""
        return tuple(f for f in self.findings if f.severity == "WARN")

    def to_dict(self) -> dict[str, object]:
        """Serialize into JSON-friendly dictionary matching CI output shape."""
        return {
            "ok": self.ok,
            "error_count": self.error_count,
            "warn_count": self.warn_count,
            "path": self.path,
            "sha256": self.sha256,
            "bytes_len": self.bytes_len,
            "findings": [asdict(f) for f in self.findings],
        }


def _build_report(
    findings: list[LintFinding],
    *,
    path: str = "",
    sha256: str = "",
    bytes_len: int = 0,
) -> LintReport:
    errs = sum(1 for f in findings if f.severity == "ERROR")
    warns = sum(1 for f in findings if f.severity == "WARN")
    return LintReport(
        ok=errs == 0,
        findings=tuple(findings),
        error_count=errs,
        warn_count=warns,
        path=path,
        sha256=sha256,
        bytes_len=bytes_len,
    )


def lint_playbook_markdown(
    raw: str,
    *,
    path_label: str = "",
    is_workspace_skill: bool = False,
    valid_tools: frozenset[str] | None = None,
) -> LintReport:
    """Lint a single Markdown playbook or synthesized workspace skill in memory."""
    raw_bytes = raw.encode("utf-8")
    digest = hashlib.sha256(raw_bytes).hexdigest()
    meta, body, has_fm = parse_raw_frontmatter(raw)
    findings: list[LintFinding] = []
    raw_kind = str(meta.get("kind", ""))
    if is_workspace_skill:
        kind = "workspace-skill"
        if has_fm and raw_kind and raw_kind not in {"workspace-skill", "skill"}:
            findings.append(
                LintFinding("PB-009", "ERROR", path_label, f"Invalid workspace kind: {raw_kind!r}")
            )
    else:
        kind = raw_kind if raw_kind in _KNOWN_KINDS else "skill"
        if has_fm and raw_kind not in _KNOWN_KINDS:
            findings.append(
                LintFinding("PB-009", "ERROR", path_label, f"Unknown kind: {raw_kind!r}")
            )
    if has_fm:
        findings.extend(check_frontmatter(path_label, kind, raw_bytes, meta))
    else:
        findings.append(LintFinding("PB-009", "ERROR", path_label, "Missing YAML frontmatter"))
    tools = valid_tools if valid_tools is not None else DEFAULT_MCP_TOOLS
    findings.extend(check_structure(path_label, kind, body, meta))
    findings.extend(check_hygiene(path_label, kind, body, tools))
    findings.extend(check_supply_chain(path_label, kind, raw, body))
    if kind == "rubric":
        findings.extend(check_rubric(path_label, meta, body))
    return _build_report(findings, path=path_label, sha256=digest, bytes_len=len(raw_bytes))


def _load_mcp_tools(root: Path) -> frozenset[str]:
    reg = root / "src/raildeck/surfaces/mcp/registry.py"
    spec = importlib.util.spec_from_file_location("_pb_reg", reg) if reg.is_file() else None
    if not (spec and spec.loader):
        return DEFAULT_MCP_TOOLS
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_pb_reg"] = mod
    try:
        spec.loader.exec_module(mod)
        r = getattr(mod, "TOOL_REGISTRY", None)
        return frozenset(str(k) for k in r) if isinstance(r, dict) else DEFAULT_MCP_TOOLS
    finally:
        sys.modules.pop("_pb_reg", None)


def _load_loader_ids(root: Path) -> dict[str, set[str]]:
    loader = root / "src/raildeck/playbooks/loader.py"
    out: dict[str, set[str]] = {}
    want = {"CORE_ROLES", "CANONICAL_STAGE_IDS", "CORE_SKILL_IDS", "COGNITIVE_LENS_IDS"}
    nodes = ast.parse(loader.read_text(encoding="utf-8")).body if loader.is_file() else []
    for n in nodes:
        t = n.target if isinstance(n, ast.AnnAssign) else (
            n.targets[0] if isinstance(n, ast.Assign) and len(n.targets) == 1 else None
        )
        v = getattr(n, "value", None)
        if isinstance(t, ast.Name) and t.id in want and isinstance(v, (ast.Tuple, ast.List)):
            out[t.id] = {str(x) for x in ast.literal_eval(v)}
    return out


def _check_links(path: Path, rel: str, body: str, ctx: _RepoCtx) -> list[LintFinding]:
    out: list[LintFinding] = []
    plain = _FENCE_RE.sub("", body)
    _, valid_uris, has_ssp, has_s7 = ctx
    for target in _LINK_RE.findall(plain):
        clean = target.split("#", 1)[0].split("?", 1)[0]
        if (
            clean
            and not target.startswith(("http://", "https://", "mailto:", "#", "raildeck://"))
            and not (path.parent / clean).resolve().exists()
        ):
            out.append(LintFinding("PB-007", "ERROR", rel, f"Dead relative link: {target!r}"))
    bad_uris = [
        u for u in sorted(set(_URI_RE.findall(plain)))
        if not any(c in u for c in "{<*") and valid_uris and u not in valid_uris
    ]
    out.extend(LintFinding("PB-007", "ERROR", rel, f"Unresolved URI: {u!r}") for u in bad_uris)
    if "Shared Specialist Protocol" in plain and not has_ssp:
        out.append(LintFinding("PB-007", "ERROR", rel, "Missing Shared Specialist Protocol anchor"))
    if "OPERATING-STANDARD §7" in plain and not has_s7:
        out.append(LintFinding("PB-007", "ERROR", rel, "Stale OPERATING-STANDARD §7 reference"))
    return out


def _check_packs_parity(pb: Path, packs: Path) -> list[LintFinding]:
    out: list[LintFinding] = []
    core_s = {p.stem for p in (pb / "skills").glob("*.md")} if (pb / "skills").is_dir() else set()
    pack_s = {p.stem for p in (packs / "content/skills").glob("*.md")}
    out.extend(
        LintFinding("PB-008", "ERROR", f"content/skills/{d}.md", f"Shadows {d!r}")
        for d in sorted(core_s & pack_s)
    )
    mpath = packs / "manifest.json"
    if not mpath.is_file():
        return out
    mdata = json.loads(mpath.read_text(encoding="utf-8"))
    seen: set[Path] = set()
    entries = [x for s in ("skills", "specialists", "compliance_maps") for x in mdata.get(s, [])]
    for entry in entries:
        rel = str(entry.get("content_path", ""))
        cp = packs / rel
        seen.add(cp.resolve())
        if not cp.is_file() or hashlib.sha256(cp.read_bytes()).hexdigest() != entry.get("sha256"):
            out.append(LintFinding("PB-014", "ERROR", rel, "Missing or SHA-256 mismatch"))
    out.extend(
        LintFinding("PB-014", "ERROR", p.relative_to(packs).as_posix(), "Orphan pack")
        for p in sorted((packs / "content").rglob("*.md"))
        if p.resolve() not in seen
    )
    return out


def _check_parity(root: Path, include_packs: bool) -> list[LintFinding]:
    out: list[LintFinding] = []
    pb = root / "src/raildeck/playbooks"
    ids = _load_loader_ids(root)
    checks = [
        ("CORE_ROLES", pb / "core"),
        ("CANONICAL_STAGE_IDS", pb / "stages"),
        ("CANONICAL_STAGE_IDS", pb / "rubrics"),
        ("CORE_SKILL_IDS", pb / "skills"),
    ]
    if "COGNITIVE_LENS_IDS" in ids or (pb / "lenses").is_dir():
        checks.append(("COGNITIVE_LENS_IDS", pb / "lenses"))
    for const, folder in checks:
        disk = {p.stem for p in folder.glob("*.md")} if folder.is_dir() else set()
        if const in ids and disk != ids[const]:
            msg = f"{const}: -{sorted(ids[const] - disk)} +{sorted(disk - ids[const])}"
            out.append(LintFinding("PB-014", "ERROR", folder.relative_to(root).as_posix(), msg))
    packs = root / "packages/packs/src/raildeck_packs"
    if include_packs and packs.is_dir():
        out.extend(_check_packs_parity(pb, packs))
    return out


def lint_repository(root: Path, *, include_packs: bool = False) -> LintReport:
    """Run deterministic rules PB-001..PB-014 across core (and optional pack) playbooks."""
    pb = root / "src/raildeck/playbooks"
    op = pb / "operating-standard.md"
    dirs = [
        (pb / s, k)
        for s, k in (
            ("core", "core"), ("stages", "stage"), ("rubrics", "rubric"),
            ("lenses", "lens"), ("skills", "skill"),
        )
    ]
    if include_packs:
        c = root / "packages/packs/src/raildeck_packs/content"
        dirs += [
            (c / s, k)
            for s, k in (("skills", "pack-skill"), ("specialists", "specialist"),
                         ("compliance", "compliance"))
        ]
    files = ([(op, "operating-standard")] if op.is_file() else []) + [
        (p, k) for d, k in dirs if d.is_dir() for p in sorted(d.glob("*.md"))
    ]
    uris = {
        "raildeck://playbook/operating-standard" if k == "operating-standard"
        else f"raildeck://skill/{p.stem}" if k in {"skill", "pack-skill"}
        else f"raildeck://playbook/{k}/{p.stem}"
        for p, k in files
    }
    uris |= {f"raildeck://playbook/compliance/compliance-{p.stem}"
             for p, k in files if k == "compliance"}
    op_t = op.read_text(encoding="utf-8") if op.is_file() else ""
    ssp = bool(re.search(r"^#+\s+.*shared specialist protocol", op_t, re.M | re.I))
    ctx: _RepoCtx = (_load_mcp_tools(root), frozenset(uris), ssp, "§7" in op_t)
    findings = _check_parity(root, include_packs)
    for path, kind in files:
        rel = path.relative_to(root).as_posix()
        raw_bytes = path.read_bytes()
        raw_text = raw_bytes.decode("utf-8")
        meta, body, has_fm = parse_raw_frontmatter(raw_text)
        fm_res = (
            check_frontmatter(rel, kind, raw_bytes, meta)
            if has_fm
            else [LintFinding("PB-009", "ERROR", rel, "Missing YAML frontmatter")]
        )
        findings += (
            fm_res
            + check_structure(rel, kind, body, meta)
            + check_hygiene(rel, kind, body, ctx[0])
            + check_supply_chain(rel, kind, raw_text, body)
            + _check_links(path, rel, body, ctx)
            + (check_rubric(rel, meta, body) if kind == "rubric" else [])
        )
    return _build_report(findings, path=root.as_posix())


__all__ = [
    "CANONICAL_PRACTICES",
    "CORE_SKILL_IDS",
    "DEFAULT_MCP_TOOLS",
    "VALID_SKILL_STATUSES",
    "LintFinding",
    "LintReport",
    "lint_playbook_markdown",
    "lint_repository",
]
