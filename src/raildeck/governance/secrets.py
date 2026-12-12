"""Zero-Secret 'Blast-Door' env scrub, output redaction, and wire-only proxy policy (Layer 2)."""

from __future__ import annotations

import math
import os
import re
from collections.abc import Callable, Collection, Iterable, Mapping
from typing import Any, NamedTuple

DEFAULT_ENV_ALLOWLIST: frozenset[str] = frozenset(
    {
        "PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE",
        "TERM", "TZ", "TMPDIR", "TMP", "TEMP", "SYSTEMROOT", "COMSPEC",
        "PATHEXT", "WINDIR", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
        "HOMEDRIVE", "HOMEPATH", "VIRTUAL_ENV", "PYTHONUTF8",
    }
)

# High-confidence secret categories blocked by default in user prompts.
# `bearer_header` and `bearer_token` remain strict-flag only (RDK_HOOK_BLOCK_PROMPT_SECRETS=1).
PROMPT_BLOCK_CATEGORIES: frozenset[str] = frozenset(
    {
        "pem_private_key", "jwt_token", "openai_anthropic_key", "stripe_key",
        "github_token", "aws_access_key", "aws_secret_access_key", "google_api_key",
        "slack_token", "npm_token", "pypi_token", "huggingface_token",
        "azure_storage_key", "sendgrid_api_key", "url_credentials", "ed25519_seed_hex",
    }
)

_SECRET_KEY_RE = re.compile(
    r"(?:TOKEN|SECRET|KEY|PASSWORD|PASSWD|CREDENTIAL|AUTH|COOKIE|SESSION|PRIVATE|"
    r"API_KEY|DSN|DATABASE_URL|^AWS_|^GITHUB_|^OPENAI_|^ANTHROPIC_|^GEMINI_|"
    r"^GOOGLE_API|^AZURE_|^GCP_|^NPM_TOKEN|^PYPI_)",
    re.IGNORECASE,
)
_BEARER_TOKEN_CHARS = frozenset("._~+/=-")
_SK_SPLIT_RE = re.compile(r"[-_]")
_SK_PLACEHOLDER_WORDS: frozenset[str] = frozenset(
    {"your", "example", "placeholder", "dummy", "changeme", "sample", "insert", "replace", "here"}
)
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})
_LOCALHOST_DUMMY_PASSWORDS: frozenset[str] = frozenset(
    {
        "pass", "password", "passwd", "secret", "test", "dev", "local", "admin",
        "root", "user", "postgres", "mysql", "redis", "guest", "changeme",
        "example", "dummy", "1234", "123456", "12345678",
    }
)

_PEM_NL = r"(?:(?:\\r)?\\n|\r?\n)"

_SECRET_VALUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "pem_private_key",
        re.compile(
            r"-----BEGIN (?:[A-Z0-9 ]*PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----"
            r"(?:[\s\S]+?-----END (?:[A-Z0-9 ]*PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----|"
            + _PEM_NL
            + r"(?:(?:Version|Proc-Type|Comment|DEK-Info):[^\r\n]*?"
            + _PEM_NL
            + r")*(?:"
            + _PEM_NL
            + r")?(?:[A-Za-z0-9+/=]{16,}(?:"
            + _PEM_NL
            + r")?)+)"
        ),
    ),
    ("bearer_header", re.compile(r"(?i)(authorization\s*[:=]\s*(?:bearer|basic)\s+)[^\s\"']+")),
    ("bearer_token", re.compile(r"(?i)(bearer\s+)([A-Za-z0-9._~+/=-]{12,})")),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}\b"),
    ),
    (
        "openai_anthropic_key",
        re.compile(
            r"(?:\bsk-(?:ant-(?:api\d{2}-)?|proj-|svcacct-|live-)[A-Za-z0-9_-]{16,}\b|"
            r"(?<![A-Za-z0-9_./-])sk-[A-Za-z0-9]{20,}(?![A-Za-z0-9_-]|\.[A-Za-z0-9]))"
        ),
    ),
    ("stripe_key", re.compile(r"\b(?:sk_live_|rk_live_|whsec_)[0-9A-Za-z]{20,}\b")),
    (
        "github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "aws_secret_access_key",
        re.compile(
            r"""(?i)(aws_secret_access_key['"]?\s*[:=]\s*['"]?)[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])"""
        ),
    ),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b")),
    ("pypi_token", re.compile(r"\bpypi-AgE[A-Za-z0-9_-]{40,}\b")),
    ("huggingface_token", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("azure_storage_key", re.compile(r"(?i)(AccountKey\s*=\s*)[A-Za-z0-9+/]{40,}={0,2}")),
    ("sendgrid_api_key", re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,}\b")),
    (
        "url_credentials",
        re.compile(
            r"(?i)((?:https?|postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|"
            r"amqps?|mssql|sqlserver|sftp|ftp|ldaps?|nats|clickhouse)://)"
            r"([^:@/\s]*):([^@/\s]+)@(\[[0-9a-fA-F:]+\]|[^\s/:?#]+)"
        ),
    ),
    ("ed25519_seed_hex", re.compile(r'(?i)(["\']seed_hex["\']\s*:\s*["\'])[0-9a-f]{64}(["\'])')),
)

_MIN_KNOWN_SECRET_LEN = 6


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    length = len(value)
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_plausible_bearer(token: str) -> bool:
    if any(ch.isdigit() or ch in _BEARER_TOKEN_CHARS for ch in token):
        return True
    has_upper = any(ch.isupper() for ch in token)
    has_lower = any(ch.islower() for ch in token)
    if not (has_upper and has_lower):
        return False
    is_title_word = token[0].isupper() and token[1:].islower()
    return not is_title_word and _shannon_entropy(token) >= 3.3


def _is_plausible_sk_key(token: str) -> bool:
    return not bool(set(_SK_SPLIT_RE.split(token.lower())) & _SK_PLACEHOLDER_WORDS)


def _is_plausible_url_creds(user: str, pwd: str, host: str) -> bool:
    _ = user
    return not (
        host.lower() in _LOOPBACK_HOSTS
        and (
            len(pwd) < 12
            or pwd.lower() in _LOCALHOST_DUMMY_PASSWORDS
            or _shannon_entropy(pwd) < 3.0
        )
    )


def _subn_filtered(
    pattern: re.Pattern[str],
    text: str,
    replacer: Callable[[re.Match[str]], str | None],
) -> tuple[str, int]:
    hits = 0

    def _callback(match: re.Match[str]) -> str:
        nonlocal hits
        replaced = replacer(match)
        if replaced is None:
            return match.group(0)
        hits += 1
        return replaced

    return pattern.sub(_callback, text), hits


def _apply_secret_pattern(
    text: str,
    label: str,
    pattern: re.Pattern[str],
    replacement: str,
) -> tuple[str, int]:
    if label in {"bearer_header", "azure_storage_key", "aws_secret_access_key"}:
        return pattern.subn(lambda m: f"{m.group(1)}{replacement}", text)
    if label == "bearer_token":
        return _subn_filtered(
            pattern,
            text,
            lambda m: f"{m.group(1)}{replacement}" if _is_plausible_bearer(m.group(2)) else None,
        )
    if label == "openai_anthropic_key":
        return _subn_filtered(
            pattern,
            text,
            lambda m: replacement if _is_plausible_sk_key(m.group(0)) else None,
        )
    if label == "url_credentials":
        return _subn_filtered(
            pattern,
            text,
            lambda m: (
                f"{m.group(1)}{replacement}@{m.group(4)}"
                if _is_plausible_url_creds(m.group(2), m.group(3), m.group(4))
                else None
            ),
        )
    if label == "ed25519_seed_hex":
        return pattern.subn(lambda m: f"{m.group(1)}{replacement}{m.group(2)}", text)
    return pattern.subn(replacement, text)


def _looks_like_secret_value(value: str) -> bool:
    return any(
        _apply_secret_pattern(value, label, pattern, "[REDACTED]")[1] > 0
        for label, pattern in _SECRET_VALUE_PATTERNS
    )


def scrub_env(
    env: Mapping[str, str] | None = None,
    allowlist: Collection[str] | None = None,
) -> dict[str, str]:
    """Return a clean child-process environment stripped of raw secrets and tokens."""
    source = os.environ if env is None else env
    allowed = DEFAULT_ENV_ALLOWLIST if allowlist is None else frozenset(allowlist)
    allowed_upper = {name.upper() for name in allowed}
    scrubbed: dict[str, str] = {}
    for key, value in source.items():
        if key.upper() not in allowed_upper:
            continue
        if _SECRET_KEY_RE.search(key) or _looks_like_secret_value(value):
            continue
        scrubbed[key] = value
    return scrubbed


class SecretRedactor:
    """Scrubs known secret literals and common token patterns from logs and tool outputs."""

    def __init__(
        self,
        known_secrets: Iterable[str] = (),
        replacement: str = "[REDACTED]",
    ) -> None:
        self._replacement = replacement
        self._secrets: set[str] = set()
        for secret in known_secrets:
            self.add_secret(secret)

    def add_secret(self, value: str) -> None:
        """Register a raw secret string to scrub from all future output."""
        if len(value) >= _MIN_KNOWN_SECRET_LEN:
            self._secrets.add(value)

    def redact(self, text: str) -> str:
        """Return `text` with all known secrets and bearer/API token patterns replaced."""
        redacted, _ = self.redact_with_matches(text)
        return redacted

    def redact_with_matches(self, text: str) -> tuple[str, tuple[str, ...]]:
        """Return `(redacted_text, matched_categories)` for audit reporting."""
        out = text
        matched: list[str] = []
        for literal in sorted(self._secrets, key=len, reverse=True):
            if literal in out:
                out = out.replace(literal, self._replacement)
                if "known_secret" not in matched:
                    matched.append("known_secret")
        for label, pattern in _SECRET_VALUE_PATTERNS:
            out, count = _apply_secret_pattern(out, label, pattern, self._replacement)
            if count > 0:
                matched.append(label)
        return out, tuple(matched)

    def redact_data(self, value: Any) -> tuple[Any, tuple[str, ...]]:
        """Recursively redact strings inside dicts, lists, and tuples."""
        if isinstance(value, str):
            return self.redact_with_matches(value)
        if isinstance(value, Mapping):
            cleaned: dict[str, Any] = {}
            found: list[str] = []
            for k, v in value.items():
                redacted_v, hits = self.redact_data(v)
                cleaned[str(k)] = redacted_v
                for hit in hits:
                    if hit not in found:
                        found.append(hit)
            return cleaned, tuple(found)
        if isinstance(value, list):
            return self._redact_sequence(value, as_tuple=False)
        if isinstance(value, tuple):
            return self._redact_sequence(value, as_tuple=True)
        return value, ()

    def _redact_sequence(
        self,
        items: list[Any] | tuple[Any, ...],
        *,
        as_tuple: bool,
    ) -> tuple[Any, tuple[str, ...]]:
        out: list[Any] = []
        found: list[str] = []
        for item in items:
            redacted_item, hits = self.redact_data(item)
            out.append(redacted_item)
            for hit in hits:
                if hit not in found:
                    found.append(hit)
        return (tuple(out) if as_tuple else out), tuple(found)

    def __repr__(self) -> str:
        return f"SecretRedactor(known_secrets={len(self._secrets)})"


class ScopedSecretRule(NamedTuple):
    """Allowlisted host + HTTP method rule for wire-only credential injection."""

    secret_ref: str
    allowed_hosts: frozenset[str]
    allowed_methods: frozenset[str]
    header_name: str = "Authorization"
    header_prefix: str = "Bearer "


class ScopedSecretProxyPolicy:
    """Wire-only credential injector enforcing strict per-secret host and method allowlists."""

    def __init__(
        self,
        rules: Iterable[ScopedSecretRule] = (),
        secret_values: Mapping[str, str] | None = None,
    ) -> None:
        self._rules: dict[str, ScopedSecretRule] = {r.secret_ref: r for r in rules}
        self._values: dict[str, str] = dict(secret_values or {})

    def authorize_injection(
        self,
        secret_ref: str,
        host: str,
        method: str,
    ) -> ScopedSecretRule | None:
        """Return the matching rule iff `(secret_ref, host, method)` is explicitly allowlisted."""
        rule = self._rules.get(secret_ref)
        if rule is None:
            return None
        norm_host = host.strip().lower().rstrip(".")
        norm_method = method.strip().upper()
        allowed_hosts = {h.strip().lower().rstrip(".") for h in rule.allowed_hosts}
        allowed_methods = {m.strip().upper() for m in rule.allowed_methods}
        if norm_host not in allowed_hosts or norm_method not in allowed_methods:
            return None
        return rule

    def build_wire_headers(self, secret_ref: str, host: str, method: str) -> dict[str, str]:
        """Build outbound wire-only auth headers or raise PermissionError on policy denial."""
        rule = self.authorize_injection(secret_ref, host, method)
        if rule is None:
            msg = f"Credential injection denied for ref={secret_ref!r} host={host!r} ({method!r})"
            raise PermissionError(msg)
        secret_value = self._values.get(secret_ref)
        if not secret_value:
            raise KeyError(f"Secret reference {secret_ref!r} has no bound value")
        return {rule.header_name: f"{rule.header_prefix}{secret_value}"}

    def make_redactor(self) -> SecretRedactor:
        """Return a SecretRedactor pre-seeded with every managed secret value."""
        return SecretRedactor(known_secrets=self._values.values())

    def __repr__(self) -> str:
        return f"ScopedSecretProxyPolicy(rules={len(self._rules)})"
