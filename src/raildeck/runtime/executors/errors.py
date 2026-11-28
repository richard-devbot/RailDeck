"""Provider error taxonomy with billing-before-429 and compaction classification (Layer 4)."""

from __future__ import annotations

import asyncio
import json
import math
import re
import time
import warnings
from collections.abc import Mapping
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from enum import StrEnum
from typing import Any

from raildeck.governance import SecretRedactor

_REDACTOR = SecretRedactor()
_MAX_MESSAGE_CHARS = 2000
_MAX_RETRY_AFTER_MS = 60_000


class ErrorClass(StrEnum):
    """Canonical failure classes separating infra retries, billing stops, and compaction."""

    BILLING_QUOTA = "billing_quota"
    RATE_LIMIT = "rate_limit"
    CONTEXT_OVERFLOW = "context_overflow"
    TRANSIENT_INFRA = "transient_infra"
    AUTH_ERROR = "auth_error"
    CONTENT_ERROR = "content_error"
    CANCELLED = "cancelled"


@dataclass(frozen=True)
class ClassifiedError:
    """Normalized provider/harness failure driving `#626` retry and compaction decisions."""

    error_class: ErrorClass
    retryable_infra: bool
    requires_compaction: bool
    retry_after_ms: int | None
    message: str
    status_code: int | None = None


_RECOVERY: dict[ErrorClass, tuple[bool, bool]] = {
    ErrorClass.BILLING_QUOTA: (False, False),
    ErrorClass.RATE_LIMIT: (True, False),
    ErrorClass.CONTEXT_OVERFLOW: (False, True),
    ErrorClass.TRANSIENT_INFRA: (True, False),
    ErrorClass.AUTH_ERROR: (False, False),
    ErrorClass.CONTENT_ERROR: (False, False),
    ErrorClass.CANCELLED: (False, False),
}

# Checked BEFORE generic 429 rate-limit so exhausted credits suspend instead of retry-looping.
_BILLING_PATTERNS: tuple[str, ...] = (
    "insufficient credits", "insufficient_quota", "insufficient balance",
    "credits exhausted", "no usable credits", "top up your credits",
    "payment required", "billing hard limit", "exceeded your current quota",
    "account is deactivated", "out of funds", "balance_depleted",
    "not available on the free tier", "requires more credits", "upgrade to a paid account",
    "monthly usage limit", "free usage limit", "out of budget", "quota exceeded", "resets in",
)
_BILLING_CODE_RE = re.compile(r"""["']code["']\s*:\s*["']?1308(?!\d)""")
_THROTTLED_QUOTA_PATTERNS = ("throttling.allocationquota", "allocated quota exceeded")
_TERMINAL_QUOTA_PATTERNS = ("free allocated quota", "free tier", "overdue", "arrearage")

_RATE_LIMIT_PATTERNS: tuple[str, ...] = (
    "rate limit", "rate_limit", "too many requests", "throttled", "throttlingexception",
    "requests per minute", "tokens per minute", "requests per day", "try again in",
    "please retry after", "resource_exhausted", "resourceexhausted",
    "too many concurrent requests",
)

_CONTEXT_OVERFLOW_PATTERNS: tuple[str, ...] = (
    "context length", "context size", "context window", "maximum context",
    "maximum model length", "token limit", "too many tokens", "reduce the length",
    "context_length_exceeded", "exceeds the limit", "prompt is too long", "prompt too long",
    "prompt exceeds max length", "request_too_large", "input is too long",
    "maximum number of tokens", "maximum prompt length", "max input token", "max_model_len",
    "maximum allowed input length", "exceeds the available context size",
    "greater than the context length", "exceeded model token limit",
    "model_context_window_exceeded", "n_ctx_slot",
)

_CONTENT_BLOCKED_PATTERNS: tuple[str, ...] = (
    "violates our usage policies", "your request was flagged by",
    "prompt was flagged by our safety", "responses cannot be generated due to safety",
    "content_filter", "responsibleaipolicyviolation",
)

_AUTH_PATTERNS: tuple[str, ...] = (
    "invalid api key", "invalid_api_key", "incorrect api key", "authentication",
    "unauthorized", "forbidden", "invalid token", "token expired", "token revoked",
    "access denied", "no api key", "permission denied",
)

_FORMAT_ERROR_PATTERNS: tuple[str, ...] = (
    "invalid request", "invalid_request_error", "bad request",
    "bad_request", "unknown parameter", "unsupported parameter",
)

_TRANSIENT_TEXT_PATTERNS: tuple[str, ...] = (
    "overloaded", "overloaded_error", "currently experiencing high demand",
    "service unavailable", "timed out", "deadline exceeded", "bad gateway", "gateway timeout",
)

_TRANSPORT_ERROR_NAMES: frozenset[str] = frozenset({
    "ReadTimeout", "WriteTimeout", "ConnectTimeout", "PoolTimeout", "TimeoutException",
    "ConnectError", "ReadError", "WriteError", "RemoteProtocolError", "ConnectionError",
    "ConnectionResetError", "ConnectionAbortedError", "BrokenPipeError", "TimeoutError",
    "URLError", "APIConnectionError", "APITimeoutError",
})


def _matches(text: str, patterns: tuple[str, ...]) -> bool:
    return any(pat in text for pat in patterns)


def _is_throttled_quota(text: str) -> bool:
    return _matches(text, _THROTTLED_QUOTA_PATTERNS) and not _matches(
        text, _TERMINAL_QUOTA_PATTERNS
    )


def _is_billing(text: str) -> bool:
    return _matches(text, _BILLING_PATTERNS) or _BILLING_CODE_RE.search(text) is not None


def _extract_status(exc_or_status: BaseException | int) -> int | None:
    if isinstance(exc_or_status, int) and not isinstance(exc_or_status, bool):
        return exc_or_status
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        for attr in ("status_code", "status", "code", "http_status"):
            val = getattr(exc_or_status, attr, None)
            if isinstance(val, int) and not isinstance(val, bool):
                return val
    return 429 if type(exc_or_status).__name__ == "RateLimitError" else None


def _extract_headers(exc_or_status: BaseException | int) -> Mapping[str, Any] | None:
    if isinstance(exc_or_status, int):
        return None
    resp = getattr(exc_or_status, "response", None)
    headers = getattr(resp, "headers", None) if resp is not None else None
    if headers is None:
        headers = getattr(exc_or_status, "headers", None)
    return headers if isinstance(headers, Mapping) else None


def _parse_numeric_ms(raw: object, multiplier: float) -> int | None:
    if not isinstance(raw, (str, int, float)) or isinstance(raw, bool):
        return None
    try:
        value_ms = float(raw) * multiplier
    except (TypeError, ValueError):
        return None
    if not math.isfinite(value_ms) or value_ms < 0:
        return None
    return min(int(round(value_ms)), _MAX_RETRY_AFTER_MS)


def _extract_retry_after_ms(exc_or_status: BaseException | int) -> int | None:
    headers = _extract_headers(exc_or_status)
    if headers is None:
        return None
    lowered = {str(k).lower(): v for k, v in headers.items()}
    if (raw_ms := lowered.get("retry-after-ms")) is not None:
        parsed = _parse_numeric_ms(raw_ms, 1.0)
        if parsed is not None:
            return parsed
    raw = lowered.get("retry-after")
    if raw is None:
        return None
    if (parsed := _parse_numeric_ms(raw, 1000.0)) is not None:
        return parsed
    if isinstance(raw, str):
        try:
            delay_s = parsedate_to_datetime(raw).timestamp() - time.time()
        except (TypeError, ValueError):
            return None
        if math.isfinite(delay_s) and delay_s > 0:
            return min(int(round(delay_s * 1000.0)), _MAX_RETRY_AFTER_MS)
    return None


def _extract_server_message(body_text: str) -> str:
    stripped = body_text.strip()
    if not stripped:
        return ""
    try:
        parsed = json.loads(stripped)
    except (ValueError, TypeError):
        return stripped
    if isinstance(parsed, dict):
        err = parsed.get("error")
        if isinstance(err, dict) and err.get("message"):
            return str(err["message"])
        if isinstance(err, str) and err.strip():
            return err.strip()
        if parsed.get("message"):
            return str(parsed["message"])
    return stripped


def _format_message(exc_or_status: BaseException | int, body_text: str) -> str:
    extracted = _extract_server_message(body_text)
    if not extracted:
        if isinstance(exc_or_status, int):
            extracted = f"HTTP {exc_or_status}"
        else:
            raw = getattr(exc_or_status, "body", None)
            extracted = (
                _extract_server_message(raw)
                if isinstance(raw, str) and raw.strip()
                else str(exc_or_status) or type(exc_or_status).__name__
            )
    clean = " ".join(_REDACTOR.redact(extracted[: _MAX_MESSAGE_CHARS + 256]).split())
    return clean if len(clean) <= _MAX_MESSAGE_CHARS else f"{clean[:_MAX_MESSAGE_CHARS]}..."


def _classify_status(status: int, text: str) -> ErrorClass | None:
    if status in (401, 403):
        return ErrorClass.AUTH_ERROR
    if status == 402:
        return ErrorClass.BILLING_QUOTA
    if status == 429:
        if _is_throttled_quota(text):
            return ErrorClass.RATE_LIMIT
        return ErrorClass.BILLING_QUOTA if _is_billing(text) else ErrorClass.RATE_LIMIT
    if status in (400, 413, 422):
        if _matches(text, _CONTEXT_OVERFLOW_PATTERNS):
            return ErrorClass.CONTEXT_OVERFLOW
        return ErrorClass.BILLING_QUOTA if _is_billing(text) else ErrorClass.CONTENT_ERROR
    if status == 404:
        return ErrorClass.CONTENT_ERROR
    if status in (408, 500, 502, 503, 504, 529):
        if status in (500, 502) and _matches(text, _FORMAT_ERROR_PATTERNS):
            return ErrorClass.CONTENT_ERROR
        return ErrorClass.TRANSIENT_INFRA
    return None


def _classify_text(text: str) -> ErrorClass | None:
    if _is_throttled_quota(text):
        return ErrorClass.RATE_LIMIT
    if _is_billing(text):
        return ErrorClass.BILLING_QUOTA
    if _matches(text, _RATE_LIMIT_PATTERNS):
        return ErrorClass.RATE_LIMIT
    if _matches(text, _CONTEXT_OVERFLOW_PATTERNS):
        return ErrorClass.CONTEXT_OVERFLOW
    if _matches(text, _AUTH_PATTERNS):
        return ErrorClass.AUTH_ERROR
    if _matches(text, _TRANSIENT_TEXT_PATTERNS):
        return ErrorClass.TRANSIENT_INFRA
    if _matches(text, _FORMAT_ERROR_PATTERNS):
        return ErrorClass.CONTENT_ERROR
    return None


def _build_classified(
    error_class: ErrorClass,
    exc_or_status: BaseException | int,
    body_text: str,
    status: int | None,
) -> ClassifiedError:
    retryable_infra, requires_compaction = _RECOVERY[error_class]
    retry_ms = _extract_retry_after_ms(exc_or_status) if retryable_infra else None
    return ClassifiedError(
        error_class=error_class,
        retryable_infra=retryable_infra,
        requires_compaction=requires_compaction,
        retry_after_ms=retry_ms,
        message=_format_message(exc_or_status, body_text),
        status_code=status,
    )


def classify_error(
    exc_or_status: BaseException | int,
    body_text: str = "",
) -> ClassifiedError:
    """Classify an exception or HTTP status into billing, rate-limit, overflow, or infra."""
    if isinstance(exc_or_status, (asyncio.CancelledError, KeyboardInterrupt)):
        return _build_classified(ErrorClass.CANCELLED, exc_or_status, body_text, None)

    status = _extract_status(exc_or_status)
    extra_body = "" if isinstance(exc_or_status, int) else str(getattr(exc_or_status, "body", ""))
    exc_str = "" if isinstance(exc_or_status, int) else str(exc_or_status)
    lowered = f"{exc_str} {extra_body} {body_text}".lower()

    if _matches(lowered, _CONTENT_BLOCKED_PATTERNS):
        return _build_classified(ErrorClass.CONTENT_ERROR, exc_or_status, body_text, status)
    if status is not None and (by_status := _classify_status(status, lowered)) is not None:
        return _build_classified(by_status, exc_or_status, body_text, status)
    if (by_text := _classify_text(lowered)) is not None:
        return _build_classified(by_text, exc_or_status, body_text, status)
    if not isinstance(exc_or_status, int) and (
        type(exc_or_status).__name__ in _TRANSPORT_ERROR_NAMES
        or isinstance(exc_or_status, (OSError, TimeoutError))
    ):
        return _build_classified(ErrorClass.TRANSIENT_INFRA, exc_or_status, body_text, status)
    return _build_classified(ErrorClass.CONTENT_ERROR, exc_or_status, body_text, status)
