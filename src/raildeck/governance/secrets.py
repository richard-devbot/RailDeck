"""Zero-Secret 'Blast-Door' env scrub, output redaction, and wire-only proxy policy (Layer 2)."""

from __future__ import annotations

import os
import re
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

DEFAULT_ENV_ALLOWLIST: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "TZ",
        "TMPDIR",
        "TMP",
        "TEMP",
        "SYSTEMROOT",
        "COMSPEC",
        "PATHEXT",
        "WINDIR",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "HOMEDRIVE",
        "HOMEPATH",
        "VIRTUAL_ENV",
        "PYTHONUTF8",
    }
)

_SECRET_KEY_RE = re.compile(
    r"(?:TOKEN|SECRET|KEY|PASSWORD|PASSWD|CREDENTIAL|AUTH|COOKIE|SESSION|PRIVATE|"
    r"API_KEY|DSN|DATABASE_URL|^AWS_|^GITHUB_|^OPENAI_|^ANTHROPIC_|^GEMINI_|"
    r"^GOOGLE_API|^AZURE_|^GCP_|^NPM_TOKEN|^PYPI_)",
    re.IGNORECASE,
)

_SECRET_VALUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "pem_private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    (
        "bearer_header",
        re.compile(r"(?i)(authorization\s*[:=]\s*(?:bearer|basic)\s+)[^\s\"']+"),
    ),
    ("bearer_token", re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{12,}")),
    ("openai_anthropic_key", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}\b")),
    (
        "github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("url_credentials", re.compile(r"(https?://)([^:@/\s]+):([^@/\s]+)@")),
    (
        "ed25519_seed_hex",
        re.compile(r'(?i)(["\']seed_hex["\']\s*:\s*["\'])[0-9a-f]{64}(["\'])'),
    ),
)

_MIN_KNOWN_SECRET_LEN = 6


def _looks_like_secret_value(value: str) -> bool:
    return any(pattern.search(value) for _, pattern in _SECRET_VALUE_PATTERNS)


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
            out, count = self._apply_pattern(out, label, pattern)
            if count > 0:
                matched.append(label)
        return out, tuple(matched)

    def _apply_pattern(
        self,
        text: str,
        label: str,
        pattern: re.Pattern[str],
    ) -> tuple[str, int]:
        if label in {"bearer_header", "bearer_token"}:
            return pattern.subn(rf"\1{self._replacement}", text)
        if label == "url_credentials":
            return pattern.subn(rf"\1{self._replacement}@", text)
        if label == "ed25519_seed_hex":
            return pattern.subn(rf"\1{self._replacement}\2", text)
        return pattern.subn(self._replacement, text)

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


@dataclass(frozen=True)
class ScopedSecretRule:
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
