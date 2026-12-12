"""Phase 19 Wave A unit tests for SecretRedactor overhaul (P1-4) and zero-dataclasses import."""

from __future__ import annotations

import subprocess
import sys

import pytest

from raildeck.governance.secrets import (
    PROMPT_BLOCK_CATEGORIES,
    ScopedSecretRule,
    SecretRedactor,
    _shannon_entropy,
    scrub_env,
)

pytestmark = pytest.mark.unit


def _true_positive_cases() -> list[tuple[str, str, str]]:
    """Build synthetic secret samples via concatenation so secret scanners never false-trip."""
    pem_full = (
        "-----BEGIN " + "RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7Mhg\n"
        "-----END " + "RSA PRIVATE KEY-----"
    )
    pem_truncated = (
        "-----BEGIN " + "RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7Mhg"
    )
    pgp_block = (
        "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----\n"
        "Version: GnuPG v2\n\n"
        "lQOYBGX0123456789abcdefghijklmnopqrstuvwxyz0123456789\n"
        "-----END " + "PGP PRIVATE KEY BLOCK-----"
    )
    pgp_truncated = (
        "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----\n"
        "Version: GnuPG\n\n"
        "lQOYBGX0123456789abcdefghijklmnopqrstuvwxyz0123456789"
    )
    jwt_real = (
        "eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkRldiJ9."
        + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    azure_key = "AccountKey=" + "A" * 44 + "=="
    seed_hex = "ab" * 32
    return [
        ("pem_full", "pem_private_key", f"key:\n{pem_full}\nend"),
        ("pem_truncated", "pem_private_key", f"pasted:\n{pem_truncated}"),
        ("pgp_full", "pem_private_key", f"pgp:\n{pgp_block}"),
        ("pgp_truncated", "pem_private_key", f"pgp:\n{pgp_truncated}"),
        ("bearer_header", "bearer_header", "Authorization: Bearer tok_9f8e7d6c5b4a3210"),
        ("bearer_token_digits", "bearer_token", "Send bearer abcdef1234567890 in call"),
        ("bearer_token_entropy", "bearer_token", "Send Bearer aBcDeFgHiJkLmNoPqR in call"),
        ("jwt_real", "jwt_token", f"token={jwt_real}"),
        ("openai_proj", "openai_anthropic_key", "key=" + "sk-" + "proj-" + "A" * 36),
        (
            "openai_proj_in_path",
            "openai_anthropic_key",
            "/tmp/t-" + "sk-" + "proj-1234567890abcdefghijklmnop.jsonl",
        ),
        (
            "openai_proj_prefixed",
            "openai_anthropic_key",
            "auditor-" + "sk-" + "proj-1234567890abcdefghijklmnop",
        ),
        (
            "openai_svcacct",
            "openai_anthropic_key",
            "key=" + "sk-" + "svcacct-" + "b1C2d3E4f5G6h7I8j9",
        ),
        (
            "anthropic_api03",
            "openai_anthropic_key",
            "key=" + "sk-" + "ant-api03-" + "a1B2c3D4e5F6g7H8i9",
        ),
        ("openai_legacy", "openai_anthropic_key", "key=" + "sk-" + "supersecretkey1234567890"),
        (
            "sk_live_hyphen",
            "openai_anthropic_key",
            "ECHO=" + "sk-" + "live-secret-token-1234567890abcdef",
        ),
        ("stripe_sk_live", "stripe_key", "key=" + "sk_" + "live_" + "51H1234567890abcdefghijKL"),
        ("stripe_rk_live", "stripe_key", "key=" + "rk_" + "live_" + "51H1234567890abcdefghijKL"),
        ("stripe_whsec", "stripe_key", "key=" + "wh" + "sec_" + "1234567890abcdefghijKL99"),
        ("github_ghp", "github_token", "tok=" + "gh" + "p_" + "1234567890abcdefghij1234567890ab"),
        ("github_pat", "github_token", "tok=" + "github_" + "pat_" + "11AAAAAA00000000_abcdefg"),
        ("aws_akia", "aws_access_key", "aws=" + "AK" + "IA" + "IOSFODNN7EXAMPLE"),
        ("aws_asia", "aws_access_key", "aws=" + "AS" + "IA" + "IOSFODNN7EXAMPLE"),
        (
            "google_api",
            "google_api_key",
            "gcp=" + "AI" + "za" + "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqeQe",
        ),
        ("slack_xoxb", "slack_token", "slk=" + "xox" + "b-123456789012-1234567890123-abcdefgh"),
        ("npm_token", "npm_token", "npm=" + "npm" + "_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6"),
        ("pypi_token", "pypi_token", "pypi=" + "pypi" + "-AgE" + "a1B2c3D4e5F6g7H8i9J0" * 2),
        ("hf_token", "huggingface_token", "hf=" + "hf" + "_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ"),
        ("azure_storage", "azure_storage_key", f"DefaultEndpointsProtocol=https;{azure_key}"),
        (
            "sendgrid",
            "sendgrid_api_key",
            "sg=" + "SG." + "1234567890abcdef." + "0123456789abcdefghijKL",
        ),
        ("url_https", "url_credentials", "https://deploy:Pr0dPass99!@git.example.com/repo"),
        ("url_postgres", "url_credentials", "postgres://u:Pr0dPass99!@db.prod.local:5432/app"),
        ("url_postgresql", "url_credentials", "postgresql://u:Pr0dPass99!@db.prod.local:5432/app"),
        ("url_mysql", "url_credentials", "mysql://root:Pr0dPass99!@mysql.prod.local:3306/app"),
        ("url_mariadb", "url_credentials", "mariadb://app:Pr0dPass99!@maria.prod.local:3306/app"),
        ("url_mongodb_srv", "url_credentials", "mongodb+srv://app:Pr0dPass99!@cluster.prod.net/db"),
        ("url_redis", "url_credentials", "redis://default:Pr0dPass99!@cache.prod.local:6379/0"),
        ("url_rediss_empty_user", "url_credentials", "rediss://:Pr0dPass99!@cache.prod.local:6379/0"),
        ("url_amqp", "url_credentials", "amqp://mq:Pr0dPass99!@broker.prod.local:5672/vhost"),
        ("url_mssql", "url_credentials", "mssql://sa:Pr0dPass99!@sql.prod.local:1433/db"),
        ("url_sftp", "url_credentials", "sftp://ops:Pr0dPass99!@files.prod.local/export"),
        ("url_ldaps", "url_credentials", "ldaps://svc:Pr0dPass99!@ldap.prod.local/dc=corp"),
        ("url_nats", "url_credentials", "nats://svc:Pr0dPass99!@nats.prod.local:4222"),
        ("url_clickhouse", "url_credentials", "clickhouse://ch:Pr0dPass99!@ch.prod.local:9000/db"),
        (
            "url_localhost_strong",
            "url_credentials",
            "postgres://admin:S3cr3tPr0d!Pass99@localhost:5432/db",
        ),
        ("ed25519_seed", "ed25519_seed_hex", f'{{"seed_hex": "{seed_hex}"}}'),
    ]


@pytest.mark.parametrize(("label", "expected_cat", "sample"), _true_positive_cases())
def test_secret_redactor_true_positives(label: str, expected_cat: str, sample: str) -> None:
    redactor = SecretRedactor()
    redacted, matches = redactor.redact_with_matches(sample)
    assert expected_cat in matches, f"{label}: expected {expected_cat}, got {matches}"
    assert "[REDACTED]" in redacted
    assert redacted != sample


@pytest.mark.parametrize(
    ("label", "benign_text"),
    [
        ("sk_ts_filename", "Edit sk-billing-service-handler.ts for retries"),
        ("sk_kebab_worker", "Restart sk-production-worker-1 on staging"),
        ("sk_placeholder_legacy", "Export OPENAI_API_KEY=sk-your-api-key-here"),
        ("sk_proj_placeholder", "Set sk-proj-your-api-key-here in .env.example"),
        ("sk_ant_placeholder", "Use sk-ant-example-placeholder-token in docs"),
        ("localhost_http_dummy", "Healthcheck http://user:pass@localhost:8080/health"),
        ("loopback_ip_dummy", "Connect postgres://dev:password@127.0.0.1:5432/app"),
        ("loopback_ipv6_dummy", "Ping http://user:test@[::1]:8080/ready"),
        ("loopback_low_entropy", "Test redis://user:aaaaaaaaaaaa@localhost:6379/0"),
        ("bearer_english_lower", "Use bearer authentication for APIs"),
        ("bearer_english_title", "Configure Bearer Authorization middleware"),
        ("bearer_english_upper", "Check BEARER AUTHENTICATION docs"),
        ("placeholder_jwt_only", "Sample format eyJhbGciOiJIUzI1NiJ9.payload.sig"),
    ],
)
def test_secret_redactor_zero_false_positives(label: str, benign_text: str) -> None:
    redactor = SecretRedactor()
    redacted, matches = redactor.redact_with_matches(benign_text)
    assert matches == (), f"{label}: false positive {matches} on {benign_text!r}"
    assert redacted == benign_text


def test_bearer_header_placeholder_jwt_matches_only_bearer_header() -> None:
    sample = "Test header Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"
    redacted, matches = SecretRedactor().redact_with_matches(sample)
    assert matches == ("bearer_header",)
    assert "eyJhbGciOiJIUzI1NiJ9" not in redacted
    assert redacted == "Test header Authorization: Bearer [REDACTED]"


def test_prompt_block_categories_cover_all_hard_blocks_and_exclude_bearer() -> None:
    expected = {
        "pem_private_key",
        "jwt_token",
        "openai_anthropic_key",
        "stripe_key",
        "github_token",
        "aws_access_key",
        "aws_secret_access_key",
        "google_api_key",
        "slack_token",
        "npm_token",
        "pypi_token",
        "huggingface_token",
        "azure_storage_key",
        "sendgrid_api_key",
        "url_credentials",
        "ed25519_seed_hex",
    }
    assert expected == PROMPT_BLOCK_CATEGORIES
    assert "bearer_header" not in PROMPT_BLOCK_CATEGORIES
    assert "bearer_token" not in PROMPT_BLOCK_CATEGORIES


def test_shannon_entropy_and_scrub_env_filter_parity() -> None:
    assert _shannon_entropy("") == 0.0
    assert _shannon_entropy("aaaa") == 0.0
    assert _shannon_entropy("abcd") == pytest.approx(2.0)

    clean = scrub_env(
        {
            "PATH": "/opt/sk-billing-service-handler.ts:/usr/bin",
            "TERM": "Use bearer authentication",
            "HOME": "/Users/dev",
            "TMPDIR": "sk_" + "live_" + "51H1234567890abcdefghijKL",
        }
    )
    assert clean == {
        "PATH": "/opt/sk-billing-service-handler.ts:/usr/bin",
        "TERM": "Use bearer authentication",
        "HOME": "/Users/dev",
    }


def test_scoped_secret_rule_is_namedtuple_and_imports_zero_dataclasses() -> None:
    rule = ScopedSecretRule(
        secret_ref="gh",
        allowed_hosts=frozenset({"api.github.com"}),
        allowed_methods=frozenset({"GET"}),
    )
    assert isinstance(rule, tuple)
    assert rule.header_name == "Authorization"
    assert rule.header_prefix == "Bearer "

    code = (
        "import sys; "
        "import raildeck.governance.secrets as s; "
        "assert 'dataclasses' not in sys.modules, 'dataclasses must not be imported'; "
        "assert hasattr(s, 'PROMPT_BLOCK_CATEGORIES')"
    )
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
