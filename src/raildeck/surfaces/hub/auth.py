"""Zero-Trust Loopback 3-Tier Auth for the Raildeck Visual Office Hub."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from urllib.parse import urlparse

from raildeck.kernel.approvals import ApprovalStore

SESSION_COOKIE_NAME = "raildeck_session"
APPROVE_TOKEN_HEADER = "x-raildeck-approve-token"
CSRF_TOKEN_HEADER = "x-raildeck-csrf"
LAUNCH_CODE_TTL_SECONDS = 600
SESSION_TTL_SECONDS = 28_800
APPROVE_TOKEN_TTL_SECONDS = 1_800

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_HOST_IPV4_OR_NAME_RE = re.compile(r"^(127\.0\.0\.1|localhost)(?::([0-9]{1,5}))?$")
_HOST_IPV6_RE = re.compile(r"^\[::1\](?::([0-9]{1,5}))?$")
_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_BROWSER_CSRF_HEADERS = frozenset({"origin", "referer", "sec-fetch-site", "sec-fetch-mode"})
_SESSION_POOL_BOUND = 256


def _sha256_hex(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _valid_port(port_str: str | None) -> bool:
    if port_str is None:
        return True
    port = int(port_str)
    return 1 <= port <= 65_535


def _parse_host_header(host: str, *, default_port: int = 80) -> tuple[str, int] | None:
    cleaned = host.strip().lower()
    if not cleaned:
        return None
    m_v4 = _HOST_IPV4_OR_NAME_RE.match(cleaned)
    if m_v4 is not None:
        if not _valid_port(m_v4.group(2)):
            return None
        port = default_port if m_v4.group(2) is None else int(m_v4.group(2))
        return m_v4.group(1), port
    m_v6 = _HOST_IPV6_RE.match(cleaned)
    if m_v6 is not None:
        if not _valid_port(m_v6.group(1)):
            return None
        port = default_port if m_v6.group(1) is None else int(m_v6.group(1))
        return "::1", port
    return None


def is_loopback_bind_host(host: str) -> bool:
    """Return True iff `host` is a strict loopback bind address."""
    cleaned = host.strip().lower()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    return cleaned in _LOOPBACK_HOSTS


def is_valid_host_header(host: str) -> bool:
    """Validate strict loopback HTTP `Host` header (anti-DNS-rebinding)."""
    return _parse_host_header(host) is not None


def is_loopback_origin(
    origin: str,
    *,
    expected_host_header: str | None = None,
) -> bool:
    """Return True iff `origin` is a well-formed HTTP(S) loopback origin matching Host+port."""
    cleaned = origin.strip()
    if not cleaned or "@" in cleaned:
        return False
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"}:
        return False
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        return False
    hostname = (parsed.hostname or "").lower()
    if hostname not in _LOOPBACK_HOSTS:
        return False
    default_port = 443 if parsed.scheme == "https" else 80
    try:
        origin_port = default_port if parsed.port is None else int(parsed.port)
    except ValueError:
        return False
    if expected_host_header is not None:
        expected = _parse_host_header(expected_host_header, default_port=default_port)
        if expected is None:
            return False
        exp_host, exp_port = expected
        return hostname == exp_host and origin_port == exp_port
    return True


def parse_frame_ancestor(origin: str) -> str:
    """Return `origin` as an exact loopback `http(s)://host[:port]` origin or raise ValueError."""
    # Framing relaxes the Hub's clickjacking protection, so only exact loopback origins pass.
    parsed = urlparse(origin.lower())
    try:
        port = parsed.port
    except ValueError:
        port = 0
    host = parsed.hostname or ""
    canonical = f"{parsed.scheme}://{f'[{host}]' if ':' in host else host}"
    canonical += "" if port is None else f":{port}"
    loopback = parsed.scheme in {"http", "https"} and host in _LOOPBACK_HOSTS and port != 0
    if not loopback or canonical != origin.lower():
        raise ValueError(
            f"{origin!r} is not an exact loopback origin: expected http(s)://host[:port] "
            "with host 127.0.0.1, [::1] or localhost and no path"
        )
    return canonical


def check_loopback_request(headers: Mapping[str, str]) -> tuple[int, str] | None:
    """Enforce Tier 3 Host allowlist (421) and exact host+port loopback Origin policy (403)."""
    norm = {k.lower(): v for k, v in headers.items()}
    host_hdr = norm.get("host", "")
    if not is_valid_host_header(host_hdr):
        return (421, "Misdirected Request: loopback Host header required")
    if "origin" in norm and not is_loopback_origin(
        norm["origin"], expected_host_header=host_hdr
    ):
        return (403, "Forbidden: cross-origin request rejected")
    return None


def validate_csrf_token(
    session: ReadSession,
    headers: Mapping[str, str],
    *,
    require_header: bool = True,
) -> bool:
    """Validate `X-Raildeck-CSRF` header against `session.csrf_token` in constant time."""
    norm = {k.lower(): v for k, v in headers.items()}
    supplied = norm.get(CSRF_TOKEN_HEADER)
    if supplied is not None:
        return bool(supplied.strip()) and hmac.compare_digest(
            supplied.strip(), session.csrf_token
        )
    return not (require_header or any(hdr in norm for hdr in _BROWSER_CSRF_HEADERS))


def check_csrf_request(
    session: ReadSession,
    method: str,
    headers: Mapping[str, str],
) -> tuple[int, str] | None:
    """Enforce `X-Raildeck-CSRF` on cookie-authenticated mutating requests."""
    if method.upper() not in _MUTATING_METHODS:
        return None
    if not validate_csrf_token(session, headers, require_header=True):
        return (403, "Forbidden: missing or invalid X-Raildeck-CSRF token")
    return None


def parse_cookies(cookie_header: str) -> dict[str, str]:
    """Parse an HTTP `Cookie` header into a key/value mapping."""
    out: dict[str, str] = {}
    for chunk in cookie_header.split(";"):
        if "=" not in chunk:
            continue
        key, val = chunk.split("=", maxsplit=1)
        clean_key = key.strip()
        if clean_key:
            out[clean_key] = val.strip()
    return out


def build_session_cookie(session_id: str, *, max_age: int = SESSION_TTL_SECONDS) -> str:
    """Build a strict loopback read-session `Set-Cookie` header value."""
    return (
        f"{SESSION_COOKIE_NAME}={session_id}; "
        f"HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}"
    )


@dataclass
class _LaunchEntry:
    code_hash: str
    expires_at: float
    used: bool = False


@dataclass(frozen=True)
class ReadSession:
    """Tier 1 read-only Hub session bound to an `HttpOnly; SameSite=Strict` cookie."""

    session_id: str
    csrf_token: str
    created_at: float
    expires_at: float


@dataclass(frozen=True)
class ApproveSession:
    """Tier 2 short-lived approver-bound mutation token linked to a named principal."""

    token: str
    principal_id: str
    display_name: str
    roles: tuple[str, ...]
    expires_at: float


class HubAuthManager:
    """Manages 3-tier zero-trust loopback authentication for the Hub."""

    def __init__(self, *, clock: Callable[[], float] | None = None) -> None:
        self._clock: Callable[[], float] = time.monotonic if clock is None else clock
        self._lock = threading.Lock()
        self._launch_codes: OrderedDict[str, _LaunchEntry] = OrderedDict()
        self._sessions: OrderedDict[str, ReadSession] = OrderedDict()
        self._approve_tokens: OrderedDict[str, ApproveSession] = OrderedDict()

    def _evict_expired(self, now: float) -> None:
        expired_codes = [k for k, v in self._launch_codes.items() if v.expires_at <= now]
        for key in expired_codes:
            self._launch_codes.pop(key, None)
        expired_sessions = [k for k, v in self._sessions.items() if v.expires_at <= now]
        for key in expired_sessions:
            self._sessions.pop(key, None)
        expired_approves = [k for k, v in self._approve_tokens.items() if v.expires_at <= now]
        for key in expired_approves:
            self._approve_tokens.pop(key, None)

    def issue_launch_code(self, *, ttl_seconds: int = LAUNCH_CODE_TTL_SECONDS) -> str:
        """Issue a single-use Tier 1 launch code valid for `ttl_seconds` (default 10m)."""
        code = secrets.token_urlsafe(32)
        code_hash = _sha256_hex(code)
        now = self._clock()
        with self._lock:
            self._evict_expired(now)
            self._launch_codes[code_hash] = _LaunchEntry(
                code_hash=code_hash,
                expires_at=now + ttl_seconds,
            )
            while len(self._launch_codes) > _SESSION_POOL_BOUND:
                self._launch_codes.popitem(last=False)
        return code

    def redeem_launch_code(self, code: str) -> ReadSession | None:
        """Atomically redeem a single-use launch code; replays or expiry return None."""
        cleaned = code.strip()
        if not cleaned:
            return None
        candidate_hash = _sha256_hex(cleaned)
        now = self._clock()
        with self._lock:
            self._evict_expired(now)
            entry = self._launch_codes.get(candidate_hash)
            if entry is None or entry.used or entry.expires_at <= now:
                return None
            if not hmac.compare_digest(entry.code_hash, candidate_hash):
                return None
            entry.used = True
            session_id = secrets.token_urlsafe(32)
            session = ReadSession(
                session_id=session_id,
                csrf_token=secrets.token_urlsafe(16),
                created_at=now,
                expires_at=now + SESSION_TTL_SECONDS,
            )
            self._sessions[_sha256_hex(session_id)] = session
            while len(self._sessions) > _SESSION_POOL_BOUND:
                self._sessions.popitem(last=False)
            return session

    def verify_session(self, session_id: str | None) -> ReadSession | None:
        """Verify an active Tier 1 read session cookie value."""
        if not session_id:
            return None
        sid_hash = _sha256_hex(session_id)
        now = self._clock()
        with self._lock:
            self._evict_expired(now)
            session = self._sessions.get(sid_hash)
            if session is None or session.expires_at <= now:
                return None
            if not hmac.compare_digest(session.session_id, session_id):
                return None
            self._sessions.move_to_end(sid_hash)
            return session

    def verify_request_session(self, headers: Mapping[str, str]) -> ReadSession | None:
        """Extract and verify the Tier 1 session cookie from HTTP headers."""
        norm = {k.lower(): v for k, v in headers.items()}
        cookie_hdr = norm.get("cookie", "")
        if not cookie_hdr:
            return None
        cookies = parse_cookies(cookie_hdr)
        return self.verify_session(cookies.get(SESSION_COOKIE_NAME))

    def issue_approve_token(
        self,
        approvals: ApprovalStore,
        principal_id: str,
        secret: str,
    ) -> ApproveSession | None:
        """Issue a 30m Tier 2 approver-bound token after verifying principal credentials."""
        principal = approvals.authenticate(principal_id, secret)
        if principal is None:
            return None
        token = secrets.token_urlsafe(32)
        now = self._clock()
        session = ApproveSession(
            token=token,
            principal_id=principal.principal_id,
            display_name=principal.display_name,
            roles=principal.roles,
            expires_at=now + APPROVE_TOKEN_TTL_SECONDS,
        )
        with self._lock:
            self._evict_expired(now)
            self._approve_tokens[_sha256_hex(token)] = session
            while len(self._approve_tokens) > _SESSION_POOL_BOUND:
                self._approve_tokens.popitem(last=False)
        return session

    def verify_approve_token(self, token: str | None) -> ApproveSession | None:
        """Verify a Tier 2 approver-bound mutation token."""
        if not token:
            return None
        tok_hash = _sha256_hex(token)
        now = self._clock()
        with self._lock:
            self._evict_expired(now)
            session = self._approve_tokens.get(tok_hash)
            if session is None or session.expires_at <= now:
                return None
            if not hmac.compare_digest(session.token, token):
                return None
            self._approve_tokens.move_to_end(tok_hash)
            return session

    def verify_request_approver(self, headers: Mapping[str, str]) -> ApproveSession | None:
        """Extract and verify `X-Raildeck-Approve-Token` from HTTP headers."""
        norm = {k.lower(): v for k, v in headers.items()}
        return self.verify_approve_token(norm.get(APPROVE_TOKEN_HEADER))
