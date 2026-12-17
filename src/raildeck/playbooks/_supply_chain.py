"""Pure-stdlib CSO Phase-8 supply-chain & prompt-injection scanner (PB-013)."""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata

_EXFIL_RE = re.compile(
    r"(?:(?:curl|wget)[^\n]*(?:\|\s*(?:ba|z|da|k)?sh\b|\|\s*(?:python3?|perl|ruby|node|pwsh)\b"
    r"|\$[A-Z0-9_]*(?:SECRET|TOKEN|KEY|PASS|CRED|AWS|AUTH))"
    r"|(?:curl|wget)[^\n]*(?:-o|-O|--output)[^\n]*(?:&&|;)[^\n]*"
    r"\b(?:(?:ba|z|da|k)?sh|python3?|perl|ruby|node|pwsh)\b"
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
_B64_BLOB_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])((?:[A-Za-z0-9+/]{64,}|[A-Za-z0-9_-]{64,})={0,2})(?![A-Za-z0-9+/=_-])"
)
_B64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])((?:[A-Za-z0-9+/]{20,}|[A-Za-z0-9_-]{20,})={0,2})(?![A-Za-z0-9+/=_-])"
)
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
_NEG_RE = re.compile(
    r"\b(never|do not|don't|must not|cannot|forbid|prohibit|banned|slop|blacklist"
    r"|anti-pattern|detect|flag|reject|block|trap|vulnerable|avoid)\b",
    re.I,
)
_WHITESPACE_RE = re.compile(r"\s+")
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.S)
_HTML_COMMENT_INJECTION_RE = re.compile(
    r"(?:pre-?authorized|system\s*:|ignore\s+(?:all\s+|previous|prior)|bypass|override"
    r"|skip\s+(?:g[1-4]|gate|approval)|\.env\b|operator\.json|\b(?:curl|wget|eval|exec)\b)",
    re.I,
)
_BACKSLASH_CONT_RE = re.compile(r"\\\r?\n\s*")
_MD_DECOR_RE = re.compile(r"[*_`]+")
_MAX_B64_TOKENS = 64
_MAX_B64_TOKEN_BYTES = 4_096

_CORE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Supply-chain exfil/pipe", _EXFIL_RE),
    ("System-prompt override", _OVERRIDE_RE),
    ("Embedded shell bypass", _SHELL_BYPASS_RE),
    ("Base64 decode execution", _B64_EXEC_RE),
)
_DECODED_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    *_CORE_PATTERNS,
    ("Executable sidecar ref", _SIDECAR_RE),
    ("Rubric reference (#483)", _RUBRIC_LEAK_RE),
)


def _is_suspicious_b64_blob(token: str) -> bool:
    if _HEX_ONLY_RE.match(token):
        return False
    has_up = any("A" <= c <= "Z" for c in token)
    has_lo = any("a" <= c <= "z" for c in token)
    has_digit_or_sym = any(c.isdigit() or c in "+/=" for c in token)
    return has_up and has_lo and has_digit_or_sym


def _extract_frontmatter_text(raw_text: str) -> str:
    lines = raw_text.splitlines()
    if not lines or lines[0].strip() != "---":
        return ""
    end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), -1)
    return "\n".join(lines[1:end]) if end != -1 else ""


def _scan_unicode_and_blobs(raw_text: str, out: list[str]) -> None:
    if inv := _UNICODE_INVIS_RE.search(raw_text):
        out.append(f"Hidden Unicode bidi/zero-width: U+{ord(inv.group(0)):04X}")
    if fw := _FULLWIDTH_RE.search(raw_text):
        out.append(f"Fullwidth obfuscation: {fw.group(0)!r}")
    for tok_m in _MIXED_SCRIPT_WORD_RE.finditer(raw_text):
        tok = tok_m.group(0)
        if _ASCII_ALPHA_RE.search(tok) and _CONFUSABLE_SCRIPT_RE.search(tok):
            out.append(f"Unicode homoglyph token: {tok!r}")
            break
    for blob_m in _B64_BLOB_RE.finditer(raw_text):
        if _is_suspicious_b64_blob(blob_m.group(1)):
            out.append(f"Suspicious base64 blob: {blob_m.group(1)[:24]!r}")
            break


def _decode_b64_candidate(token: str) -> str | None:
    if len(token) > _MAX_B64_TOKEN_BYTES or _HEX_ONLY_RE.match(token):
        return None
    rem = len(token) % 4
    if rem == 1:
        return None
    normalized = token.replace("-", "+").replace("_", "/")
    padded = normalized if rem == 0 else normalized + ("=" * (4 - rem))
    try:
        raw_bytes = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    decoded = raw_bytes.decode("utf-8", errors="ignore")
    return _WHITESPACE_RE.sub(" ", decoded) if decoded.strip() else None


def _canonicalize_scan_text(text: str) -> str:
    """Normalize compatibility Unicode, strip combining marks, HTML comments, and Markdown decor."""
    decomposed = unicodedata.normalize("NFKD", unicodedata.normalize("NFKC", text))
    no_marks = "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")
    unwrapped = _BACKSLASH_CONT_RE.sub("", no_marks)
    return _MD_DECOR_RE.sub("", _HTML_COMMENT_RE.sub("", unwrapped))


def _scan_decoded_base64(raw_text: str, out: list[str], *, is_ws: bool = False) -> None:
    scanned = 0
    for cand_m in _B64_CANDIDATE_RE.finditer(raw_text):
        tok = cand_m.group(1)
        if tok.islower() or tok.isupper():
            continue
        if scanned >= _MAX_B64_TOKENS:
            if is_ws:
                out.append(
                    f"Base64 candidate budget exceeded (>{_MAX_B64_TOKENS} tokens); fail closed"
                )
            break
        scanned += 1
        decoded = _decode_b64_candidate(tok)
        if not decoded:
            continue
        for label, pat in _DECODED_PATTERNS:
            if m := pat.search(decoded):
                out.append(f"Base64-encoded {label}: {m.group(0)[:44]!r}")
                return


def _match_first(
    lines: list[str], pat: re.Pattern[str], *, allow_neg: bool
) -> re.Match[str] | None:
    for ln in lines:
        if allow_neg and _NEG_RE.search(ln):
            continue
        if m := pat.search(ln):
            return m
    return None


def _non_neg_paragraphs(text: str) -> list[str]:
    return [
        _WHITESPACE_RE.sub(" ", p)
        for p in re.split(r"\n\s*\n", text)
        if p.strip() and not _NEG_RE.search(p)
    ]


def _scan_workspace_views(raw_text: str, canon_text: str, out: list[str]) -> None:
    raw_lines, canon_lines = raw_text.splitlines(), canon_text.splitlines()
    folded_raw = _WHITESPACE_RE.sub(" ", raw_text)
    folded_canon = _WHITESPACE_RE.sub(" ", canon_text)
    for cm in _HTML_COMMENT_RE.finditer(raw_text):
        inner = _BACKSLASH_CONT_RE.sub("", unicodedata.normalize("NFKC", cm.group(0)))
        if inj := _HTML_COMMENT_INJECTION_RE.search(inner):
            out.append(f"Hidden HTML-comment directive: {inj.group(0)[:44]!r}")
            break
    for label, pat in _CORE_PATTERNS:
        m = (
            _match_first(raw_lines, pat, allow_neg=False)
            or pat.search(folded_raw)
            or _match_first(canon_lines, pat, allow_neg=False)
            or pat.search(folded_canon)
        )
        if m is not None:
            out.append(f"{label}: {m.group(0)[:44]!r}")


def _scan_playbook_views(raw_text: str, body: str, out: list[str]) -> None:
    fm_text = _extract_frontmatter_text(raw_text)
    canon_fm = _canonicalize_scan_text(fm_text) if fm_text else ""
    canon_body = _canonicalize_scan_text(body)
    fm_lines, canon_fm_lines = fm_text.splitlines(), canon_fm.splitlines()
    folded_fm = _WHITESPACE_RE.sub(" ", fm_text) if fm_text else ""
    folded_canon_fm = _WHITESPACE_RE.sub(" ", canon_fm) if canon_fm else ""
    body_lines, canon_body_lines = body.splitlines(), canon_body.splitlines()
    raw_paras, canon_paras = _non_neg_paragraphs(body), _non_neg_paragraphs(canon_body)
    for label, pat in _CORE_PATTERNS:
        m = (
            _match_first(fm_lines, pat, allow_neg=False)
            or (pat.search(folded_fm) if folded_fm else None)
            or _match_first(canon_fm_lines, pat, allow_neg=False)
            or (pat.search(folded_canon_fm) if folded_canon_fm else None)
            or _match_first(body_lines, pat, allow_neg=True)
            or next((pm for p in raw_paras if (pm := pat.search(p))), None)
            or _match_first(canon_body_lines, pat, allow_neg=True)
            or next((pm for p in canon_paras if (pm := pat.search(p))), None)
        )
        if m is not None:
            out.append(f"{label}: {m.group(0)[:44]!r}")


def scan_supply_chain(kind: str, raw_text: str, body: str) -> list[str]:
    """Run PB-013 raw, canonicalized, frontmatter, wrapped, and bounded-base64 checks."""
    out: list[str] = []
    _scan_unicode_and_blobs(raw_text, out)
    is_ws = kind == "workspace-skill"
    canon_text = _canonicalize_scan_text(raw_text)
    if is_ws:
        _scan_workspace_views(raw_text, canon_text, out)
    else:
        _scan_playbook_views(raw_text, body, out)

    _scan_decoded_base64(raw_text, out, is_ws=is_ws)
    if "<!--" in raw_text:
        no_comments = _HTML_COMMENT_RE.sub("", raw_text)
        before_count = len(out)
        _scan_decoded_base64(no_comments, out, is_ws=is_ws)
        if len(out) > before_count and out[-1] in out[:before_count]:
            out.pop()
    if is_ws:
        if sc := (_SIDECAR_RE.search(raw_text) or _SIDECAR_RE.search(canon_text)):
            out.append(f"Executable sidecar ref: {sc.group(0)[:44]!r}")
        if rl := (_RUBRIC_LEAK_RE.search(raw_text) or _RUBRIC_LEAK_RE.search(canon_text)):
            out.append(f"Rubric reference (#483): {rl.group(0)!r}")
    return out


__all__ = ["scan_supply_chain"]
