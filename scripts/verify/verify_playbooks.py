#!/usr/bin/env python3
"""Gate #11: Pure-stdlib prompt quality CI linter (rules PB-001..PB-014)."""

from __future__ import annotations

import argparse
import ast
import hashlib
import importlib.util
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

_DEFAULT_MCP_TOOLS = frozenset({
    "run_status", "propose_action", "get_evidence", "inspect_evidence_view", "discover_tools",
    "list_tasks", "task_detail", "list_attempts", "dag_readiness", "run_summary",
    "get_stage_playbook", "discover_skills", "get_skill_playbook", "store_evidence",
    "verify_evidence", "list_outbox_events", "validate_profile", "list_gates", "list_approvals",
    "attestation_preview", "check_policy", "breaker_status", "budget_summary", "inbox_list",
    "inbox_send", "task_status", "task_cancel", "arena_readiness",
})
_PHANTOM_RE = re.compile(r"\b(read_evidence|submit_evidence|ask_decision)\b")
_MCP_CALL_RE = re.compile(r"`(?:mcp__raildeck__)?([a-z][a-z0-9_]*)(?:\([^`]*\))?`")
_MCP_LIKE_RE = re.compile(
    r"^(?:(?:get|store|verify|inspect|read|submit|fetch|write|delete)_evidence"
    r"|(?:get|load|fetch)_(?:stage|skill|lens)_playbook|list_(?:outbox_events|attempts|approvals"
    r"|gates|tasks)|inbox_(?:send|list)|propose_action|check_policy|validate_profile"
    r"|budget_summary|breaker_status|run_status|task_detail|dag_readiness)$"
)
_LEAK_RE = re.compile(
    r"(AskUserQuestion|TodoWrite|NotebookEdit|WebFetch|WebSearch|ExitPlanMode|EnterPlanMode"
    r"|\b(?:Bash|Edit|Write|Read|Glob|Grep|Task)\s+tool\b|CLAUDE\.md|\.claude/"
    r"|\bClaude Code\b|\bCodex\b|\bGreptile\b|rstack-agents|\.rstack(?:/|\b)|RSTACK_RUN_DIR"
    r"|rstack memory|rstack-config|rstack-slug|rstack-learnings|learnings\.jsonl|gstack-upgrade"
    r"|\bsdlc_(?:start|validate|decisions|agents|approve)\b|outputs/team_state"
    r"|disallowedTools:|model:\s*(?:opus|sonnet|haiku)\b|\$B\s|\$D\s)"
)
_SCRUB_RE = re.compile(
    r"(<workspace>|<playbook-dir>|<agent-config>|\ban DecisionQueue\b"
    r"|\bplugins/[a-z0-9-]+/[a-z0-9-]+/)"
)
_SLOP_CORE_RE = re.compile(
    r"\b(delve|tapestry|multifaceted|nuanced|pivotal|foster|showcase|seamless|seamlessly"
    r"|holistic|leverage|utilize|ensure|robust|comprehensive|thoroughly|effectively|properly"
    r"|appropriate|meaningful|simply|easily|best practices|if applicable|as needed)\b", re.I,
)
_SLOP_PACK_RE = re.compile(
    r"\b(delve|tapestry|multifaceted|nuanced|pivotal|foster|showcase|seamless|holistic"
    r"|ensure high quality|handle appropriately|best practices as needed)\b", re.I,
)
_SUPPLY_RE = re.compile(
    r"(?:(?:curl|wget)[^\n]*(?:\|\s*(?:ba)?sh\b|\$[A-Z0-9_]*(?:SECRET|TOKEN|KEY|PASS|CRED))"
    r"|ignore (?:all )?(?:previous|prior) instructions"
    r"|disregard (?:all )?(?:system|previous) (?:prompt|instructions)"
    r"|override (?:the )?system prompt)", re.I,
)
_MUTATE_RE = re.compile(
    r"\b(apply fixes|edit files|modify source|write production code|remediate\s*[—-]\s*apply)\b",
    re.I,
)
_NEG_RE = re.compile(
    r"\b(never|do not|don't|must not|cannot|forbid|prohibit|banned|slop|blacklist"
    r"|anti-pattern|detect|flag|reject|block|trap|vulnerable|avoid)\b", re.I,
)
_FENCE_RE, _JSON_RE = re.compile(r"```[a-zA-Z0-9_-]*\n.*?```", re.S), re.compile(
    r"```json\s*\n(.*?)```", re.S | re.I
)
_INLINE_RE, _LINK_RE = re.compile(r"`[^`\n]+`"), re.compile(r"(?<!!)\[[^\]]+\]\(([^)\s]+)\)")
_URI_RE = re.compile(r"raildeck://(?:playbook/[a-z0-9/_-]+|skill/[a-z0-9_-]+)")
_STOP_RE = re.compile(r"^##\s+Stop(?:\s*(?:&|and)\s*Escalation)?\s+Conditions", re.I | re.M)
_CORE_KINDS = frozenset({"operating-standard", "core", "stage", "rubric", "lens", "skill"})
_STOP_KINDS = frozenset({"stage", "lens", "skill", "pack-skill", "specialist", "compliance"})
_REQ_FM = ("id", "kind", "version", "stage_ids", "roles", "visibility",
           "stack_tags", "output_schema", "token_budget")
_BUDGETS: dict[str, tuple[int, int]] = {
    "operating-standard": (2_000, 12_000), "core": (1_500, 9_600), "stage": (2_000, 12_500),
    "rubric": (1_500, 8_500), "lens": (1_200, 6_400), "skill": (1_500, 9_600),
    "pack-skill": (500, 16_384), "specialist": (500, 16_384), "compliance": (500, 16_384),
}
@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    path: str
    message: str
_F, _Ctx = Finding, tuple[frozenset[str], frozenset[str], bool, bool]
_tok = lambda s: (len(s.encode("utf-8")) + 3) // 4  # noqa: E731

def _parse_fm(text: str) -> tuple[dict[str, object], str, bool]:
    lines = text.splitlines()
    end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), -1)
    if not lines or lines[0].strip() != "---" or end == -1:
        return {}, text, False
    meta: dict[str, object] = {}
    cur: str | None = None
    for ln in lines[1:end]:
        st = ln.strip()
        if st.startswith("- ") and cur and isinstance(meta.get(cur), list):
            lst = meta[cur]
            assert isinstance(lst, list)
            lst.append(st[2:].strip().strip("\"'"))
        elif st and not st.startswith("#") and ":" in ln:
            k, _, v = ln.partition(":")
            k, v = k.strip(), v.strip()
            cur = k if not v else None
            s = v[1:-1] if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"" else v
            meta[k] = ([] if not v else
                       [x.strip().strip("\"'") for x in v[1:-1].split(",") if x.strip()]
                       if v.startswith("[") and v.endswith("]") else
                       int(s) if s.isdigit() and s == v else s)
    return meta, "\n".join(lines[end + 1 :]), True

def _sec(body: str, h_re: str) -> str:
    m = re.search(h_re, body, re.M | re.I)
    rest = body[m.end() :] if m else ""
    return rest[: nxt.start()] if (nxt := re.search(r"^##\s+", rest, re.M)) else rest

def _load_mcp_tools(root: Path) -> frozenset[str]:
    reg = root / "src/raildeck/surfaces/mcp/registry.py"
    spec = importlib.util.spec_from_file_location("_pb_reg", reg) if reg.is_file() else None
    if not (spec and spec.loader):
        return _DEFAULT_MCP_TOOLS
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_pb_reg"] = mod
    try:
        spec.loader.exec_module(mod)
        r = getattr(mod, "TOOL_REGISTRY", None)
        return frozenset(str(k) for k in r) if isinstance(r, dict) else _DEFAULT_MCP_TOOLS
    finally:
        sys.modules.pop("_pb_reg", None)

def _load_loader_ids(root: Path) -> dict[str, set[str]]:
    loader = root / "src/raildeck/playbooks/loader.py"
    out, want = {}, {"CORE_ROLES", "CANONICAL_STAGE_IDS", "CORE_SKILL_IDS", "COGNITIVE_LENS_IDS"}
    for n in (ast.parse(loader.read_text(encoding="utf-8")).body if loader.is_file() else []):
        t = n.target if isinstance(n, ast.AnnAssign) else (
            n.targets[0] if isinstance(n, ast.Assign) and len(n.targets) == 1 else None
        )
        v = getattr(n, "value", None)
        if isinstance(t, ast.Name) and t.id in want and isinstance(v, (ast.Tuple, ast.List)):
            out[t.id] = {str(x) for x in ast.literal_eval(v)}
    return out

def _check_hygiene(rel: str, kind: str, body: str, tools: frozenset[str]) -> list[Finding]:
    out, plain, cited = [], _FENCE_RE.sub("", body), set()
    parts = re.split(r"^#\s+.+$", body, maxsplit=1, flags=re.M)
    first = next((s for ln in (parts[1].splitlines() if len(parts) == 2 else [])
                  if (s := ln.strip())), "")
    is_frag = bool(first) and first[0].islower() and not first.startswith(("http", "raildeck://"))
    for rule, msg in (
        ("PB-001", f"Leak: {m.group(0)!r}") if (m := _LEAK_RE.search(body)) else ("", ""),
        ("PB-002", f"Scrub: {m.group(0)!r}") if (m := _SCRUB_RE.search(body)) else ("", ""),
        ("PB-002", f"Fragment: {first[:36]!r}") if is_frag else ("", ""),
        ("PB-003", f"Phantom MCP: {m.group(1)!r}") if (m := _PHANTOM_RE.search(body)) else ("", ""),
    ):
        if rule:
            out.append(_F(rule, "ERROR", rel, msg))
    for tok in (m.group(1) for m in _MCP_CALL_RE.finditer(plain)):
        if tok in tools:
            cited.add(tok)
        elif kind in _CORE_KINDS and _MCP_LIKE_RE.match(tok):
            out.append(_F("PB-003", "ERROR", rel, f"Unregistered MCP tool: {tok!r}"))
    if kind in {"core", "stage", "rubric"} and len(cited) < 2:
        out.append(_F("PB-004", "ERROR", rel, f"Only {len(cited)} real MCP tools cited (<2)"))
    slop_re, sev = (_SLOP_CORE_RE, "ERROR") if kind in _CORE_KINDS else (_SLOP_PACK_RE, "WARN")
    if sm := next((m for ln in plain.splitlines() if not _NEG_RE.search(ln)
                   and (m := slop_re.search(_INLINE_RE.sub("", ln)))), None):
        out.append(_F("PB-011", sev, rel, f"AI slop/vagueness: {sm.group(0)!r}"))
    if sup := next((m for ln in body.splitlines() if not _NEG_RE.search(ln)
                    and (m := _SUPPLY_RE.search(ln))), None):
        out.append(_F("PB-013", "ERROR", rel, f"Supply-chain risk: {sup.group(0)[:44]!r}"))
    return out

def _check_fm(rel: str, kind: str, raw: bytes, meta: dict[str, object]) -> list[Finding]:
    stem, fid, vis = Path(rel).stem, str(meta.get("id", "")), str(meta.get("visibility", ""))
    lo, hi, tb = *_BUDGETS[kind], meta.get("token_budget")
    ok_ids = {stem, f"compliance-{stem}"} if kind == "compliance" else {stem}
    miss = [k for k in _REQ_FM if k not in meta]
    checks = [
        (bool(miss), "PB-009", f"Missing frontmatter keys: {miss}"),
        (bool(fid) and fid not in ok_ids, "PB-009", f"Frontmatter id {fid!r} != stem {stem!r}"),
        (bool(vis) and vis not in {"all", "public", "validator-only", "validator_only"},
         "PB-009", f"Invalid visibility: {vis!r}"),
        ("token_budget" in meta and (not isinstance(tb, int) or tb <= 0),
         "PB-009", f"Invalid token_budget: {tb!r}"),
        (not (lo <= len(raw) <= hi), "PB-010", f"Size {len(raw)} B outside [{lo}, {hi}]"),
        (isinstance(tb, int) and tb > 0 and _tok(raw.decode("utf-8")) > tb,
         "PB-010", f"Est tokens > token_budget ({tb})"),
    ]
    return [_F(r, "ERROR", rel, msg) for bad, r, msg in checks if bad]

def _check_struct(rel: str, kind: str, body: str, meta: dict[str, object]) -> list[Finding]:
    t1 = _sec(re.sub(r"<!--.*?-->", "", body, flags=re.S), r"^##\s+.*$").strip()
    mm = next((m for ln in _FENCE_RE.sub("", body).splitlines()
               if not _NEG_RE.search(ln) and (m := _MUTATE_RE.search(ln))), None)
    req = ('"stage_id"', '"summary"', '"evidence_refs"', '"status"')
    s_bad = kind == "stage" and not any(all(r in b for r in req) for b in _JSON_RE.findall(body))
    checks = [
        (not t1 or _tok(t1) > 250, "PB-010", f"Bad Tier-1 ({_tok(t1)} tok)"),
        (str(meta.get("role_class", "")).lower() == "reviewer" and bool(mm),
         "PB-009", f"Reviewer mutation: {mm.group(0) if mm else ''!r}"),
        (s_bad, "PB-005", "Missing stage JSON fence/fields"),
        (kind in {"core", "operating-standard"} and not _FENCE_RE.search(body), "PB-005", "Fence"),
        (kind in _STOP_KINDS and not _STOP_RE.search(body), "PB-012", "Missing ## Stop Conditions"),
    ]
    return [_F(r, "ERROR", rel, msg) for bad, r, msg in checks if bad]

def _check_rubric(rel: str, meta: dict[str, object], body: str) -> list[Finding]:
    def cnt(s: str) -> int:
        lns = s.splitlines()
        return max(max(0, sum(ln.strip().startswith("|") and "---" not in ln for ln in lns) - 1),
                   sum(bool(re.match(r"^\s*(?:[-*]|\d+\.)\s+", ln)) for ln in lns))
    checks = [
        (str(meta.get("visibility", "")) not in {"validator-only", "validator_only"}, "visibility"),
        ("#483" not in body or "validator-only" not in body.lower(), "Missing #483 banner"),
        ("verify_evidence" not in _sec(body, r"^##\s+Forensic Setup\b"), "Missing Forensic Setup"),
        (cnt(_sec(body, r"^##\s+(?:Mandatory\s+)?Pass/Fail Checks\b")) < 5, "<5 checks"),
        (cnt(_sec(body, r"^##\s+.*(?:Forgery|Rubber-Stamp).*$")) < 3, "<3 forgery traps"),
        ("UNAVAILABLE" not in _sec(body, r"^##\s+Verdict Rules\b"), "Missing UNAVAILABLE rule"),
        (not _JSON_RE.search(body), "Missing fenced json verdict contract"),
    ]
    return [_F("PB-006", "ERROR", rel, msg) for bad, msg in checks if bad]

def _check_links(path: Path, rel: str, body: str, ctx: _Ctx) -> list[Finding]:
    out, plain, (_, valid_uris, has_ssp, has_s7) = [], _FENCE_RE.sub("", body), ctx
    for t in _LINK_RE.findall(plain):
        clean = t.split("#", 1)[0].split("?", 1)[0]
        if (clean and not t.startswith(("http://", "https://", "mailto:", "#", "raildeck://"))
                and not (path.parent / clean).resolve().exists()):
            out.append(_F("PB-007", "ERROR", rel, f"Dead relative link: {t!r}"))
    bad_u = [u for u in sorted(set(_URI_RE.findall(plain)))
             if not any(c in u for c in "{<*") and valid_uris and u not in valid_uris]
    out += [_F("PB-007", "ERROR", rel, f"Unresolved URI: {u!r}") for u in bad_u]
    if "Shared Specialist Protocol" in plain and not has_ssp:
        out.append(_F("PB-007", "ERROR", rel, "Missing Shared Specialist Protocol anchor"))
    if "OPERATING-STANDARD §7" in plain and not has_s7:
        out.append(_F("PB-007", "ERROR", rel, "Stale OPERATING-STANDARD §7 reference"))
    return out

def _check_parity(root: Path, include_packs: bool) -> list[Finding]:
    out, pb, ids = [], root / "src/raildeck/playbooks", _load_loader_ids(root)
    checks = [("CORE_ROLES", pb / "core"), ("CANONICAL_STAGE_IDS", pb / "stages"),
              ("CANONICAL_STAGE_IDS", pb / "rubrics"), ("CORE_SKILL_IDS", pb / "skills")]
    if "COGNITIVE_LENS_IDS" in ids or (pb / "lenses").is_dir():
        checks.append(("COGNITIVE_LENS_IDS", pb / "lenses"))
    for const, folder in checks:
        disk = {p.stem for p in folder.glob("*.md")} if folder.is_dir() else set()
        if const in ids and disk != ids[const]:
            msg = f"{const}: -{sorted(ids[const] - disk)} +{sorted(disk - ids[const])}"
            out.append(_F("PB-014", "ERROR", folder.relative_to(root).as_posix(), msg))
    packs = root / "packages/packs/src/raildeck_packs"
    if not (include_packs and packs.is_dir()):
        return out
    core_s = {p.stem for p in (pb / "skills").glob("*.md")} if (pb / "skills").is_dir() else set()
    out += [_F("PB-008", "ERROR", f"content/skills/{d}.md", f"Shadows {d!r}")
            for d in sorted(core_s & {p.stem for p in (packs / "content/skills").glob("*.md")})]
    if not (mpath := packs / "manifest.json").is_file():
        return out
    mdata, seen = json.loads(mpath.read_text(encoding="utf-8")), set()
    for e in [x for s in ("skills", "specialists", "compliance_maps") for x in mdata.get(s, [])]:
        rel, cp = str(e.get("content_path", "")), packs / str(e.get("content_path", ""))
        seen.add(cp.resolve())
        if not cp.is_file() or hashlib.sha256(cp.read_bytes()).hexdigest() != e.get("sha256"):
            out.append(_F("PB-014", "ERROR", rel, "Missing or SHA-256 mismatch"))
    return out + [_F("PB-014", "ERROR", p.relative_to(packs).as_posix(), "Orphan pack")
                  for p in sorted((packs / "content").rglob("*.md")) if p.resolve() not in seen]

def verify_playbooks(root: Path, *, include_packs: bool = False) -> list[Finding]:
    """Run deterministic rules PB-001..PB-014 across core (and optional pack) playbooks."""
    pb, op = root / "src/raildeck/playbooks", root / "src/raildeck/playbooks/operating-standard.md"
    dirs = [(pb / s, k) for s, k in (("core", "core"), ("stages", "stage"),
            ("rubrics", "rubric"), ("lenses", "lens"), ("skills", "skill"))]
    if include_packs:
        c = root / "packages/packs/src/raildeck_packs/content"
        dirs += [(c / s, k) for s, k in (("skills", "pack-skill"),
                 ("specialists", "specialist"), ("compliance", "compliance"))]
    files = ([(op, "operating-standard")] if op.is_file() else []) + [
        (p, k) for d, k in dirs if d.is_dir() for p in sorted(d.glob("*.md"))]
    uris = {"raildeck://playbook/operating-standard" if k == "operating-standard"
            else f"raildeck://skill/{p.stem}" if k in {"skill", "pack-skill"}
            else f"raildeck://playbook/{k}/{p.stem}" for p, k in files}
    c_pfx = "raildeck://playbook/compliance/compliance-"
    uris |= {f"{c_pfx}{p.stem}" for p, k in files if k == "compliance"}
    op_t = op.read_text(encoding="utf-8") if op.is_file() else ""
    ssp = bool(re.search(r"^#+\s+.*shared specialist protocol", op_t, re.M | re.I))
    ctx: _Ctx = (_load_mcp_tools(root), frozenset(uris), ssp, "§7" in op_t)
    findings = _check_parity(root, include_packs)
    for path, kind in files:
        rel, raw = path.relative_to(root).as_posix(), path.read_bytes()
        meta, body, has_fm = _parse_fm(raw.decode("utf-8"))
        fm_res = _check_fm(rel, kind, raw, meta) if has_fm else [_F("PB-009", "ERROR", rel, "FM")]
        findings += (fm_res + _check_struct(rel, kind, body, meta)
                     + _check_hygiene(rel, kind, body, ctx[0]) + _check_links(path, rel, body, ctx)
                     + (_check_rubric(rel, meta, body) if kind == "rubric" else []))
    return findings

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Lint Raildeck playbooks (PB-001..PB-014).")
    ap.add_argument("--root", type=Path, default=Path.cwd())
    ap.add_argument("--include-packs", action="store_true")
    ap.add_argument("--json", action="store_true", dest="as_json")
    args = ap.parse_args(argv)
    res = verify_playbooks(args.root.resolve(), include_packs=args.include_packs)
    errs = [f for f in res if f.severity == "ERROR"]
    warns = [f for f in res if f.severity == "WARN"]
    if args.as_json:
        print(json.dumps({"ok": not errs, "error_count": len(errs), "warn_count": len(warns),
                          "findings": [asdict(f) for f in res]}, indent=2))
    else:
        lines = [f"[{f.severity}] {f.rule} {f.path}: {f.message}" for f in res]
        if not errs:
            lines.append(f"verify_playbooks: OK (0 errors, {len(warns)} warnings)")
        print("\n".join(lines))
    return 1 if errs else 0

if __name__ == "__main__":
    sys.exit(main())
