"""Pure-stdlib Tier-0 YAML frontmatter parser and Tier-1 summary extractor for playbooks."""

from __future__ import annotations

import re
from dataclasses import dataclass

_TIER1_TOKEN_TARGET = 250
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)

CANONICAL_STACK_TAGS: frozenset[str] = frozenset({
    "python", "typescript", "javascript", "go", "rust", "java", "sql", "bash",
    "react", "nextjs", "angular", "vue", "tailwind", "playwright", "accessibility",
    "fastapi", "django", "flask", "express", "nestjs", "graphql", "rest",
    "postgres", "sqlite", "redis", "mongodb", "prisma", "sqlalchemy", "ml",
    "docker", "kubernetes", "helm", "terraform", "ansible", "github-actions",
    "aws", "gcp", "azure", "security", "compliance",
})
DOMAIN_VERTICALS: frozenset[str] = frozenset({
    "healthcare", "fintech", "government", "education", "manufacturing", "legal",
    "saas", "ecommerce", "hr-tech", "logistics", "real-estate", "media", "travel",
})
CANONICAL_PRACTICES: frozenset[str] = frozenset({
    "product-delivery",
    "architecture-design",
    "app-engineering",
    "platform-infra-netsec",
    "qa-sdet-verification",
    "security-appsec-redteam",
    "grc-compliance-finops",
    "release-sre-delivery",
})
VALID_SKILL_STATUSES: frozenset[str] = frozenset({
    "proposed",
    "approved",
    "rejected",
    "deprecated",
})


@dataclass(frozen=True, slots=True)
class PlaybookMeta:
    """Parsed Tier-0 frontmatter metadata for a Raildeck playbook, lens, rubric, or skill."""

    id: str = ""
    kind: str = ""
    version: str = ""
    stage_ids: tuple[str, ...] = ()
    roles: tuple[str, ...] = ()
    visibility: str = "public"
    stack_tags: tuple[str, ...] = ()
    output_schema: str = ""
    token_budget: int = 0
    routing_tier: str = "daily"
    role_class: str = ""
    practice: str = ""
    not_for: tuple[str, ...] = ()
    status: str = "approved"


PlaybookFrontmatter = PlaybookMeta


def estimate_markdown_tokens(text: str) -> int:
    """Deterministic stdlib token estimate aligned with ContextBudgeter."""
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4, (len(text.split()) * 4 + 2) // 3)


def is_validator_only_visibility(visibility: str) -> bool:
    """Return True when a visibility value denotes validator-only `#483` isolation."""
    return visibility.strip().lower().replace("-", "_") == "validator_only"


def _strip_inline_comment(value: str) -> str:
    """Strip an unquoted trailing YAML `# ...` comment preceded by whitespace."""
    quote: str | None = None
    for idx, ch in enumerate(value):
        if quote is not None:
            if ch == quote:
                quote = None
        elif ch in {"'", '"'}:
            quote = ch
        elif ch == "#" and idx > 0 and value[idx - 1].isspace():
            return value[:idx].strip()
    return value.strip()


def _unquote(value: str) -> str:
    s = _strip_inline_comment(value)
    return s[1:-1].strip() if len(s) >= 2 and s[0] == s[-1] and s[0] in {"'", '"'} else s


def _parse_yaml_mapping(header_lines: list[str]) -> dict[str, str | tuple[str, ...]]:
    parsed: dict[str, str | tuple[str, ...]] = {}
    list_key: str | None = None
    items: list[str] = []
    for line in header_lines:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("- ") and list_key is not None:
            if val := _unquote(s[2:]):
                items.append(val)
            continue
        if line[0].isspace() or ":" not in line:
            continue
        if list_key is not None:
            parsed[list_key], list_key, items = tuple(items), None, []
        raw_k, raw_v = line.split(":", 1)
        key, val = raw_k.strip().lower(), _strip_inline_comment(raw_v)
        if not val:
            list_key, items = key, []
        elif val.startswith("[") and val.endswith("]"):
            inner = val[1:-1].strip()
            vals = tuple(_unquote(p) for p in inner.split(",") if _unquote(p))
            parsed[key] = vals if inner else ()
        else:
            parsed[key] = _unquote(val)
    if list_key is not None:
        parsed[list_key] = tuple(items)
    return parsed


def _as_tuple(value: str | tuple[str, ...] | None) -> tuple[str, ...]:
    return value if isinstance(value, tuple) else ((value,) if value else ())


def _as_int(value: str | tuple[str, ...] | None) -> int:
    try:
        return max(0, int(value.replace("_", ""))) if isinstance(value, str) else 0
    except ValueError:
        return 0


def _as_str(data: dict[str, str | tuple[str, ...]], key: str, default: str = "") -> str:
    val = data.get(key)
    return val if isinstance(val, str) else default


def parse_frontmatter(raw: str) -> tuple[PlaybookMeta, str]:
    """Parse optional leading `---` YAML frontmatter into `(PlaybookMeta, body)`."""
    lines = raw.splitlines(keepends=True)
    if not lines or lines[0].strip() != "---":
        return PlaybookMeta(), raw
    end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
    if end is None:
        return PlaybookMeta(), raw
    d = _parse_yaml_mapping([ln.rstrip("\r\n") for ln in lines[1:end]])
    meta = PlaybookMeta(
        id=_as_str(d, "id"),
        kind=_as_str(d, "kind"),
        version=_as_str(d, "version"),
        stage_ids=_as_tuple(d.get("stage_ids")),
        roles=_as_tuple(d.get("roles")),
        visibility=_as_str(d, "visibility", "public"),
        stack_tags=_as_tuple(d.get("stack_tags")),
        output_schema=_as_str(d, "output_schema"),
        token_budget=_as_int(d.get("token_budget")),
        routing_tier=_as_str(d, "routing_tier", "daily"),
        role_class=_as_str(d, "role_class"),
        practice=_as_str(d, "practice"),
        not_for=_as_tuple(d.get("not_for")),
        status=_as_str(d, "status", "approved"),
    )
    return meta, "".join(lines[end + 1 :]).lstrip("\r\n")


def extract_tier1_summary(body: str, *, token_target: int = _TIER1_TOKEN_TARGET) -> str:
    """Extract the first `## ` directive section as a compact Tier-1 summary card."""
    lines = _HTML_COMMENT_RE.sub("", body).splitlines()
    start = next((i for i, ln in enumerate(lines) if ln.strip().startswith("## ")), None)
    section: list[str] = []
    if start is not None:
        for ln in lines[start:]:
            if section and ln.strip().startswith("## "):
                break
            section.append(ln)
    else:
        section = [ln for ln in lines if ln.strip() and not ln.strip().startswith("# ")][:8]
    kept: list[str] = []
    for ln in section:
        if kept and estimate_markdown_tokens("\n".join([*kept, ln]).strip()) > token_target:
            break
        kept.append(ln)
    summary = "\n".join(kept).strip()
    if estimate_markdown_tokens(summary) <= token_target:
        return summary
    words = summary.split()
    while words and estimate_markdown_tokens(" ".join(words)) > token_target:
        words.pop()
    return " ".join(words)


__all__ = [
    "CANONICAL_PRACTICES",
    "CANONICAL_STACK_TAGS",
    "DOMAIN_VERTICALS",
    "VALID_SKILL_STATUSES",
    "PlaybookFrontmatter",
    "PlaybookMeta",
    "estimate_markdown_tokens",
    "extract_tier1_summary",
    "is_validator_only_visibility",
    "parse_frontmatter",
]
