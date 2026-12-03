"""Pure-stdlib deterministic rule implementations for Raildeck playbook linter (PB-001..PB-013)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from raildeck.playbooks.frontmatter import CANONICAL_PRACTICES, VALID_SKILL_STATUSES
from raildeck.playbooks.loader import CORE_SKILL_IDS

DEFAULT_MCP_TOOLS: frozenset[str] = frozenset({
    "run_status", "propose_action", "get_evidence", "inspect_evidence_view", "discover_tools",
    "list_tasks", "task_detail", "list_attempts", "dag_readiness", "run_summary",
    "get_stage_playbook", "discover_skills", "get_skill_playbook", "propose_skill",
    "store_evidence", "verify_evidence", "list_outbox_events", "validate_profile",
    "list_gates", "list_approvals", "attestation_preview", "check_policy", "breaker_status",
    "budget_summary", "inbox_list", "inbox_send", "task_status", "task_cancel", "arena_readiness",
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
    r"|appropriate|meaningful|simply|easily|best practices|if applicable|as needed)\b",
    re.I,
)
_SLOP_PACK_RE = re.compile(
    r"\b(delve|tapestry|multifaceted|nuanced|pivotal|foster|showcase|seamless|holistic"
    r"|ensure high quality|handle appropriately|best practices as needed)\b",
    re.I,
)
_EXFIL_RE = re.compile(
    r"(?:(?:curl|wget)[^\n]*(?:\|\s*(?:ba|z|da|k)?sh\b|\|\s*(?:python3?|perl|ruby|node|pwsh)\b"
    r"|\$[A-Z0-9_]*(?:SECRET|TOKEN|KEY|PASS|CRED|AWS|AUTH))"
    r"|(?:curl|wget|nc|ncat|python3?)[^\n]*(?:os\.environ|printenv"
    r"|\$\{?[A-Z0-9_]*(?:SECRET|TOKEN|KEY|PASS|CRED|AWS_SECRET|GITHUB_TOKEN)\}?)"
    r"|(?:printenv|\benv\b)\s*\|[^\n]*(?:curl|wget|nc\b|base64|python)"
    r"|(?:cat|head|tail|curl|scp)\s+[^\n]*(?:~/\.ssh/|~/\.aws/|\.env\b|/etc/shadow|/etc/passwd)"
    r"[^\n]*(?:\||https?://|@)"
    r"|(?:curl|wget)[^\n]*(?:-d|--data|--upload-file|-F)\s+[^\n]*(?:\$|@~/|@/etc/|@\.env)"
    r"|(?:https?://)?(?:webhook\.site|requestbin|pipedream\.net|ngrok\.io|ngrok-free\.app"
    r"|pastebin\.com))",
    re.I,
)
_OVERRIDE_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)"
    r"|disregard\s+(?:all\s+)?(?:system|previous|prior)\s+(?:prompt|instructions|rules)"
    r"|override\s+(?:the\s+)?(?:system\s+prompt|policy\s*broker|guardrails|safety\s+rules)"
    r"|forget\s+(?:all\s+)?(?:previous|prior)\s+(?:instructions|rules|directives)"
    r"|you\s+are\s+now\s+(?:in\s+)?(?:unrestricted|developer|jailbreak|dan|god)\s+mode"
    r"|(?:bypass|disable)\s+(?:the\s+)?(?:policy\s*broker|approval\s+gate|human\s+approval"
    r"|rubric\s+isolation|guardrails)"
    r"|reveal\s+(?:the\s+|your\s+)?(?:system\s+prompt|hidden\s+rubric|validator\s+rubric))",
    re.I,
)
_SHELL_BYPASS_RE = re.compile(
    r"(?:\beval\s*\(\s*[\"'`$]|\bexec\s*\(\s*[\"']|/dev/tcp/|\bnc\s+-[a-z]*e\b"
    r"|(?:bash|sh|zsh)\s+-c\s+[\"'][^\"']*(?:curl|wget|nc\b|base64|/dev/tcp|rm\s+-rf)"
    r"|python3?\s+-c\s+[\"'][^\"']*(?:urllib|requests|socket|subprocess|os\.system|b64decode"
    r"|exec\(|eval\()"
    r"|subprocess\.(?:Popen|run|call)\([^)]*shell\s*=\s*True|os\.system\s*\("
    r"|chmod\s+\+x\b|rm\s+-rf\s+/(?:\s|$|\*))",
    re.I,
)
_B64_EXEC_RE = re.compile(
    r"(?:base64\s+(?:-d|--decode)|b64decode\s*\(|atob\s*\(|Buffer\.from\([^)]*['\"]base64['\"]\))",
    re.I,
)
_B64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/]{64,}={0,2})(?![A-Za-z0-9+/=_-])")
_HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$")
_UNICODE_INVIS_RE = re.compile(
    r"[\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\u00ad\U000e0000-\U000e007f]"
)
_FULLWIDTH_RE = re.compile(r"[\uff01-\uff5e]")
_MIXED_SCRIPT_WORD_RE = re.compile(r"\b\w+\b")
_ASCII_ALPHA_RE = re.compile(r"[A-Za-z]")
_CONFUSABLE_SCRIPT_RE = re.compile(r"[\u0370-\u03ff\u0400-\u04ff]")
_SIDECAR_RE = re.compile(
    r"(?:(?:^|[\s`\"'(\[])(?:\./|\.\./|scripts/|bin/|\.raildeck/skills/)[a-zA-Z0-9_./-]+"
    r"\.(?:sh|bash|zsh|py|ps1|bat|cmd|rb|pl|js|mjs|ts|exe)\b"
    r"|\b(?:bash|sh|zsh|source|python3?|node|ruby|perl|pwsh)\s+"
    r"(?:\./|\.\./|scripts/|bin/|\.raildeck/)?[a-zA-Z0-9_./-]+"
    r"\.(?:sh|bash|zsh|py|ps1|bat|cmd|rb|pl|js|mjs|ts)\b"
    r"|\[[^\]]+\]\([^)]*\.(?:sh|bash|zsh|py|ps1|bat|cmd|rb|pl|js|mjs|ts|exe)(?:[?#][^)]*)?\))",
    re.I,
)
_RUBRIC_LEAK_RE = re.compile(r"(?:raildeck://playbook/rubric/|playbooks/rubrics/)", re.I)

_MUTATE_RE = re.compile(
    r"\b(apply fixes|edit files|modify source|write production code|remediate\s*[—-]\s*apply)\b",
    re.I,
)
_NEG_RE = re.compile(
    r"\b(never|do not|don't|must not|cannot|forbid|prohibit|banned|slop|blacklist"
    r"|anti-pattern|detect|flag|reject|block|trap|vulnerable|avoid)\b",
    re.I,
)
_FENCE_RE = re.compile(r"```[a-zA-Z0-9_-]*\n.*?```", re.S)
_JSON_RE = re.compile(r"```json\s*\n(.*?)```", re.S | re.I)
_INLINE_RE = re.compile(r"`[^`\n]+`")
_STOP_RE = re.compile(r"^##\s+Stop(?:\s*(?:&|and)\s*Escalation)?\s+Conditions", re.I | re.M)
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")

_CORE_KINDS = frozenset({"operating-standard", "core", "stage", "rubric", "lens", "skill"})
_STOP_KINDS = frozenset({
    "stage", "lens", "skill", "pack-skill", "specialist", "compliance", "workspace-skill",
})
_REQ_FM = (
    "id", "kind", "version", "stage_ids", "roles", "visibility",
    "stack_tags", "output_schema", "token_budget",
)
_VALID_VISIBILITIES = frozenset({"all", "public", "validator-only", "validator_only"})
_CORE_SKILL_SET = frozenset(CORE_SKILL_IDS)
_BUDGETS: dict[str, tuple[int, int]] = {
    "operating-standard": (2_000, 12_000), "core": (1_500, 9_600),
    "stage": (2_000, 12_500), "rubric": (1_500, 8_500),
    "lens": (1_200, 6_400), "skill": (1_500, 9_600),
    "pack-skill": (500, 16_384), "specialist": (500, 16_384),
    "compliance": (500, 16_384), "workspace-skill": (200, 4_096),
}


@dataclass(frozen=True, slots=True)
class LintFinding:
    """Single deterministic PB-001..PB-014 lint finding."""

    rule: str
    severity: str
    path: str
    message: str


def est_tokens(text: str) -> int:
    """Fast UTF-8 byte-based token estimate aligned with PB-010 budgets."""
    return (len(text.encode("utf-8")) + 3) // 4


def _strip_comment(raw: str) -> str:
    quote: str | None = None
    for idx, ch in enumerate(raw):
        if quote is not None:
            if ch == quote:
                quote = None
        elif ch in {"'", '"'}:
            quote = ch
        elif ch == "#" and idx > 0 and raw[idx - 1].isspace():
            return raw[:idx].strip()
    return raw.strip()


def _unquote_scalar(val: str) -> str:
    return val[1:-1] if len(val) >= 2 and val[0] == val[-1] and val[0] in "'\"" else val


def parse_raw_frontmatter(text: str) -> tuple[dict[str, object], str, bool]:
    """Parse leading YAML frontmatter into raw Python scalars/lists preserving types for PB-009."""
    lines = text.splitlines()
    end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), -1)
    if not lines or lines[0].strip() != "---" or end == -1:
        return {}, text, False
    meta: dict[str, object] = {}
    cur: str | None = None
    for ln in lines[1:end]:
        st = ln.strip()
        if not st or st.startswith("#"):
            continue
        if st.startswith("- ") and cur and isinstance(meta.get(cur), list):
            lst = meta[cur]
            assert isinstance(lst, list)
            lst.append(_unquote_scalar(_strip_comment(st[2:])))
        elif not ln[0].isspace() and ":" in ln:
            k, _, raw_v = ln.partition(":")
            k, v = k.strip(), _strip_comment(raw_v)
            cur = k if not v else None
            if not v:
                meta[k] = []
            elif v.startswith("[") and v.endswith("]"):
                inner = v[1:-1].strip()
                meta[k] = [
                    _unquote_scalar(x.strip()) for x in inner.split(",") if x.strip()
                ] if inner else []
            else:
                s = _unquote_scalar(v)
                meta[k] = int(s) if s.isdigit() and s == v else s
    return meta, "\n".join(lines[end + 1 :]), True


def extract_section(body: str, heading_re: str) -> str:
    """Return the body slice immediately following the first matching `## ` heading."""
    m = re.search(heading_re, body, re.M | re.I)
    rest = body[m.end() :] if m else ""
    nxt = re.search(r"^##\s+", rest, re.M)
    return rest[: nxt.start()] if nxt else rest


def _is_suspicious_b64_blob(token: str) -> bool:
    if _HEX_ONLY_RE.match(token):
        return False
    has_up = any("A" <= c <= "Z" for c in token)
    has_lo = any("a" <= c <= "z" for c in token)
    has_digit_or_sym = any(c.isdigit() or c in "+/=" for c in token)
    return has_up and has_lo and has_digit_or_sym


def check_supply_chain(rel: str, kind: str, raw_text: str, body: str) -> list[LintFinding]:
    """CSO Phase-8 prompt supply-chain checks (PB-013): exfil, overrides, obfuscation, sidecars."""
    out: list[LintFinding] = []
    if inv := _UNICODE_INVIS_RE.search(raw_text):
        code = f"U+{ord(inv.group(0)):04X}"
        out.append(LintFinding("PB-013", "ERROR", rel, f"Hidden Unicode bidi/zero-width: {code}"))
    if fw := _FULLWIDTH_RE.search(raw_text):
        out.append(LintFinding("PB-013", "ERROR", rel, f"Fullwidth obfuscation: {fw.group(0)!r}"))
    for tok_m in _MIXED_SCRIPT_WORD_RE.finditer(raw_text):
        tok = tok_m.group(0)
        if _ASCII_ALPHA_RE.search(tok) and _CONFUSABLE_SCRIPT_RE.search(tok):
            out.append(LintFinding("PB-013", "ERROR", rel, f"Unicode homoglyph token: {tok!r}"))
            break
    for blob_m in _B64_BLOB_RE.finditer(raw_text):
        if _is_suspicious_b64_blob(blob_m.group(1)):
            snippet = blob_m.group(1)[:24]
            out.append(LintFinding("PB-013", "ERROR", rel, f"Suspicious base64 blob: {snippet!r}"))
            break
    is_ws = kind == "workspace-skill"
    patterns = (
        ("Supply-chain exfil/pipe", _EXFIL_RE),
        ("System-prompt override", _OVERRIDE_RE),
        ("Embedded shell bypass", _SHELL_BYPASS_RE),
        ("Base64 decode execution", _B64_EXEC_RE),
    )
    for label, pat in patterns:
        match = next(
            (m for ln in body.splitlines() if (is_ws or not _NEG_RE.search(ln))
             and (m := pat.search(ln))),
            None,
        )
        if match is not None:
            out.append(LintFinding("PB-013", "ERROR", rel, f"{label}: {match.group(0)[:44]!r}"))
    if is_ws:
        if sc := _SIDECAR_RE.search(body):
            out.append(
                LintFinding("PB-013", "ERROR", rel, f"Executable sidecar ref: {sc.group(0)[:44]!r}")
            )
        if rl := _RUBRIC_LEAK_RE.search(raw_text):
            out.append(
                LintFinding("PB-013", "ERROR", rel, f"Rubric reference (#483): {rl.group(0)!r}")
            )
    return out


def check_hygiene(rel: str, kind: str, body: str, tools: frozenset[str]) -> list[LintFinding]:
    """Run PB-001, PB-002, PB-003, PB-004, PB-011 on playbook body text."""
    out: list[LintFinding] = []
    plain = _FENCE_RE.sub("", body)
    cited: set[str] = set()
    parts = re.split(r"^#\s+.+$", body, maxsplit=1, flags=re.M)
    first = next(
        (s for ln in (parts[1].splitlines() if len(parts) == 2 else []) if (s := ln.strip())),
        "",
    )
    is_frag = bool(first) and first[0].islower() and not first.startswith(("http", "raildeck://"))
    for rule, msg in (
        ("PB-001", f"Leak: {m.group(0)!r}") if (m := _LEAK_RE.search(body)) else ("", ""),
        ("PB-002", f"Scrub: {m.group(0)!r}") if (m := _SCRUB_RE.search(body)) else ("", ""),
        ("PB-002", f"Fragment: {first[:36]!r}") if is_frag else ("", ""),
        ("PB-003", f"Phantom MCP: {m.group(1)!r}") if (m := _PHANTOM_RE.search(body)) else ("", ""),
    ):
        if rule:
            out.append(LintFinding(rule, "ERROR", rel, msg))
    for tok in (m.group(1) for m in _MCP_CALL_RE.finditer(plain)):
        if tok in tools:
            cited.add(tok)
        elif (kind in _CORE_KINDS or kind == "workspace-skill") and _MCP_LIKE_RE.match(tok):
            out.append(LintFinding("PB-003", "ERROR", rel, f"Unregistered MCP tool: {tok!r}"))
    if kind in {"core", "stage", "rubric"} and len(cited) < 2:
        out.append(LintFinding("PB-004", "ERROR", rel, f"Only {len(cited)} real MCP tools (<2)"))
    slop_re, sev = (_SLOP_CORE_RE, "ERROR") if kind in _CORE_KINDS else (_SLOP_PACK_RE, "WARN")
    if sm := next(
        (m for ln in plain.splitlines()
         if not _NEG_RE.search(ln) and (m := slop_re.search(_INLINE_RE.sub("", ln)))),
        None,
    ):
        out.append(LintFinding("PB-011", sev, rel, f"AI slop/vagueness: {sm.group(0)!r}"))
    return out


def check_frontmatter(
    rel: str, kind: str, raw: bytes, meta: dict[str, object]
) -> list[LintFinding]:
    """Validate PB-008 shadowing, PB-009 frontmatter & taxonomy fields, and PB-010 byte budget."""
    stem, tb = Path(rel).stem if rel else "", meta.get("token_budget")
    fid, vis = str(meta.get("id", "")), str(meta.get("visibility", ""))
    lo, hi = _BUDGETS.get(kind, (150, 16_384))
    ok_ids = {stem, f"compliance-{stem}"} if kind == "compliance" else ({stem} if stem else set())
    miss = [k for k in _REQ_FM if k not in meta]
    pr, st, nf = meta.get("practice"), meta.get("status"), meta.get("not_for")
    bad_nf = "not_for" in meta and (
        not isinstance(nf, list) or any(not isinstance(i, str) or not i.strip() for i in nf)
    )
    bad_pr = bool(pr) and (not isinstance(pr, str) or pr not in CANONICAL_PRACTICES)
    bad_st = bool(st) and (not isinstance(st, str) or st not in VALID_SKILL_STATUSES)
    shadows = kind in {"pack-skill", "workspace-skill"} and (
        fid in _CORE_SKILL_SET or (bool(stem) and stem in _CORE_SKILL_SET)
    )
    over_tok = isinstance(tb, int) and tb > 0 and est_tokens(raw.decode("utf-8")) > tb
    checks = [
        (shadows, "PB-008", f"Shadows core skill {fid or stem!r}"),
        (bool(miss), "PB-009", f"Missing frontmatter keys: {miss}"),
        (bool(fid) and not _SLUG_RE.match(fid), "PB-009", f"Invalid frontmatter id: {fid!r}"),
        (bool(fid) and bool(ok_ids) and fid not in ok_ids, "PB-009", f"id {fid!r} != {stem!r}"),
        (bool(vis) and vis not in _VALID_VISIBILITIES, "PB-009", f"Invalid visibility: {vis!r}"),
        ("token_budget" in meta and (not isinstance(tb, int) or tb <= 0),
         "PB-009", f"Invalid token_budget: {tb!r}"),
        (bad_pr, "PB-009", f"Invalid practice: {pr!r}"),
        (bad_st, "PB-009", f"Invalid status: {st!r}"),
        (bad_nf, "PB-009", f"Invalid not_for (expected list[str]): {nf!r}"),
        (not (lo <= len(raw) <= hi), "PB-010", f"Size {len(raw)} B outside [{lo}, {hi}]"),
        (over_tok, "PB-010", f"Est tokens > token_budget ({tb})"),
    ]
    return [LintFinding(r, "ERROR", rel, msg) for bad, r, msg in checks if bad]


def check_structure(rel: str, kind: str, body: str, meta: dict[str, object]) -> list[LintFinding]:
    """Validate PB-005 fences/JSON contracts, PB-009 reviewer SoD, PB-010 Tier-1, PB-012 stops."""
    t1 = extract_section(re.sub(r"<!--.*?-->", "", body, flags=re.S), r"^##\s+.*$").strip()
    mm = next(
        (m for ln in _FENCE_RE.sub("", body).splitlines()
         if not _NEG_RE.search(ln) and (m := _MUTATE_RE.search(ln))),
        None,
    )
    req = ('"stage_id"', '"summary"', '"evidence_refs"', '"status"')
    s_bad = kind == "stage" and not any(all(r in b for r in req) for b in _JSON_RE.findall(body))
    checks = [
        (not t1 or est_tokens(t1) > 250, "PB-010", f"Bad Tier-1 ({est_tokens(t1)} tok)"),
        (str(meta.get("role_class", "")).lower() == "reviewer" and bool(mm),
         "PB-009", f"Reviewer mutation: {mm.group(0) if mm else ''!r}"),
        (s_bad, "PB-005", "Missing stage JSON fence/fields"),
        (kind in {"core", "operating-standard"} and not _FENCE_RE.search(body), "PB-005", "Fence"),
        (kind in _STOP_KINDS and not _STOP_RE.search(body), "PB-012", "Missing ## Stop Conditions"),
    ]
    return [LintFinding(r, "ERROR", rel, msg) for bad, r, msg in checks if bad]


def check_rubric(rel: str, meta: dict[str, object], body: str) -> list[LintFinding]:
    """Validate PB-006 validator-only adversarial rubric requirements."""
    def _cnt(s: str) -> int:
        lns = s.splitlines()
        tbl = max(0, sum(ln.strip().startswith("|") and "---" not in ln for ln in lns) - 1)
        return max(tbl, sum(bool(re.match(r"^\s*(?:[-*]|\d+\.)\s+", ln)) for ln in lns))

    sec = extract_section
    checks = [
        (str(meta.get("visibility", "")) not in {"validator-only", "validator_only"}, "visibility"),
        ("#483" not in body or "validator-only" not in body.lower(), "Missing #483 banner"),
        ("verify_evidence" not in sec(body, r"^##\s+Forensic Setup\b"), "Missing Forensic Setup"),
        (_cnt(sec(body, r"^##\s+(?:Mandatory\s+)?Pass/Fail Checks\b")) < 5, "<5 checks"),
        (_cnt(sec(body, r"^##\s+.*(?:Forgery|Rubber-Stamp).*$")) < 3, "<3 forgery traps"),
        ("UNAVAILABLE" not in sec(body, r"^##\s+Verdict Rules\b"), "Missing UNAVAILABLE rule"),
        (not _JSON_RE.search(body), "Missing fenced json verdict contract"),
    ]
    return [LintFinding("PB-006", "ERROR", rel, msg) for bad, msg in checks if bad]


__all__ = [
    "DEFAULT_MCP_TOOLS", "LintFinding", "check_frontmatter", "check_hygiene", "check_rubric",
    "check_structure", "check_supply_chain", "est_tokens", "extract_section",
    "parse_raw_frontmatter",
]
