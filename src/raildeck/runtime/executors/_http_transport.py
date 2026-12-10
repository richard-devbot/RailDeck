"""Stdlib HTTP transport, SSRF/no-redirect guards, and OpenAI wire types (Layer 4)."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any, Literal, Protocol
from urllib.parse import urlsplit

from raildeck.contracts import ToolEffect
from raildeck.runtime.worker import ToolHandler

_MAX_ERROR_BODY_BYTES = 32_768
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
_STDLIB_URLOPEN = urllib.request.urlopen
_BLOCKED_LLM_HOSTS = frozenset({
    "metadata",
    "metadata.goog",
    "metadata.google.internal",
    "metadata.azure.internal",
    "instance-data",
    "instance-data.ec2.internal",
})


@dataclass(frozen=True)
class LlmToolCall:
    """Single model-requested tool call."""

    call_id: str
    tool_name: str
    arguments: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class LlmMessage:
    """Provider-neutral chat message."""

    role: Literal["system", "user", "assistant", "tool"]
    content: str
    tool_calls: tuple[LlmToolCall, ...] = ()
    tool_call_id: str | None = None
    name: str | None = None

    def to_openai_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"role": self.role, "content": self.content}
        if self.tool_calls:
            out["tool_calls"] = [
                {
                    "id": tc.call_id,
                    "type": "function",
                    "function": {"name": tc.tool_name, "arguments": json.dumps(tc.arguments)},
                }
                for tc in self.tool_calls
            ]
        if self.tool_call_id is not None:
            out["tool_call_id"] = self.tool_call_id
        if self.name is not None:
            out["name"] = self.name
        return out


@dataclass(frozen=True)
class LlmToolSpec:
    """Registered tool declaration exposed to the LLM and bound to a broker-gated handler."""

    tool_name: str
    description: str
    effect: ToolEffect
    parameters_schema: dict[str, Any] = field(
        default_factory=lambda: {"type": "object", "properties": {}}
    )
    handler: ToolHandler | None = None

    def to_openai_dict(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.tool_name,
                "description": self.description,
                "parameters": self.parameters_schema,
            },
        }


@dataclass(frozen=True)
class LlmRequest:
    """Single chat completion request dispatched to an `LlmTransport`."""

    model: str
    messages: tuple[LlmMessage, ...]
    tools: tuple[LlmToolSpec, ...] = ()
    max_tokens: int | None = None
    temperature: float | None = None


@dataclass(frozen=True)
class LlmResponse:
    """Normalized response returned by an `LlmTransport`."""

    content: str
    tool_calls: tuple[LlmToolCall, ...] = ()
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: Decimal | None = None
    finish_reason: str = "stop"


class LlmTransport(Protocol):
    """Protocol implemented by stdlib HTTP or deterministic test LLM transports."""

    async def complete(self, request: LlmRequest) -> LlmResponse: ...


class LlmTransportError(RuntimeError):
    """HTTP transport error carrying status code, body, and headers for `classify_error`."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        body: str = "",
        headers: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code, self.body, self.headers = status_code, body, dict(headers or {})


@dataclass(frozen=True)
class OpenAIConfig:
    """Connection config for `OpenAICompatibleTransport` (OpenAI/Anthropic/Gemini/Ollama/vLLM)."""

    base_url: str
    api_key: str = ""
    timeout_seconds: float = 60.0
    extra_headers: tuple[tuple[str, str], ...] = ()


def _parse_openai_tool_calls(raw_calls: Any) -> tuple[LlmToolCall, ...]:
    if not isinstance(raw_calls, list):
        return ()
    parsed: list[LlmToolCall] = []
    for idx, item in enumerate(raw_calls):
        if not isinstance(item, Mapping) or not isinstance(fn := item.get("function"), Mapping):
            continue
        raw_args = fn.get("arguments", {})
        if isinstance(raw_args, str):
            try:
                loaded = json.loads(raw_args) if raw_args.strip() else {}
            except ValueError:
                loaded = {"raw": raw_args}
            args = loaded if isinstance(loaded, dict) else {"value": loaded}
        else:
            args = dict(raw_args) if isinstance(raw_args, Mapping) else {}
        cid = str(item.get("id") or f"call_{idx}")
        parsed.append(LlmToolCall(cid, str(fn.get("name", "")), args))
    return tuple(parsed)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block HTTP 3xx redirects so `Authorization: Bearer` tokens are never leaked."""

    def _block(self, *args: Any, **kwargs: Any) -> Any:
        code = int(args[2]) if len(args) > 2 else 302
        raise LlmTransportError(f"LLM HTTP redirect blocked (status={code})", status_code=code)

    redirect_request = http_error_301 = http_error_302 = _block
    http_error_303 = http_error_307 = http_error_308 = _block


def _is_loopback_host(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _validate_llm_base_url(base_url: str) -> str:
    raw = base_url.strip()
    if not raw or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError("LLM base_url is empty or contains control characters")
    parsed = urlsplit(raw)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported LLM endpoint scheme: {scheme!r}")
    if "\\" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise ValueError("LLM base_url must not contain credentials or backslashes")
    if not parsed.hostname:
        raise ValueError(f"LLM endpoint missing hostname: {base_url!r}")
    host = parsed.hostname.strip().rstrip(".").lower()
    if host in _BLOCKED_LLM_HOSTS or host in {"169.254.169.254", "fd00:ec2::254"}:
        raise ValueError(f"Blocked metadata LLM endpoint host: {host!r}")
    if scheme == "http" and not _is_loopback_host(host):
        raise ValueError(f"Insecure non-loopback HTTP LLM endpoint forbidden: {host!r}")
    return raw.rstrip("/")


def _read_bounded(resp: Any, limit: int) -> bytes:
    try:
        raw: bytes = resp.read(limit + 1)
    except TypeError:
        raw = resp.read()
    if len(raw) > limit:
        raise LlmTransportError(f"Provider response exceeded {limit} bytes")
    return raw


def _post_openai_sync(
    url: str, headers: dict[str, str], body_bytes: bytes, timeout_seconds: float
) -> dict[str, Any]:
    req = urllib.request.Request(url, data=body_bytes, headers=headers, method="POST")
    try:
        opener = (
            urllib.request.build_opener(_NoRedirectHandler()).open
            if urllib.request.urlopen is _STDLIB_URLOPEN
            else urllib.request.urlopen
        )
        with opener(req, timeout=timeout_seconds) as resp:  # noqa: S310
            raw = _read_bounded(resp, MAX_RESPONSE_BYTES)
    except urllib.error.HTTPError as exc:
        err_body = exc.read(_MAX_ERROR_BODY_BYTES).decode("utf-8", errors="replace")
        hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        raise LlmTransportError(
            f"HTTP {exc.code}: {exc.reason}", status_code=exc.code, body=err_body, headers=hdrs
        ) from exc
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise LlmTransportError("Provider response must be a JSON object")
    return data


class OpenAICompatibleTransport:
    """Zero-dep stdlib transport for OpenAI-compatible chat endpoints via `asyncio.to_thread`."""

    def __init__(self, config: OpenAIConfig) -> None:
        base = _validate_llm_base_url(config.base_url)
        self._config = config
        self._url = f"{base}/chat/completions"

    async def complete(self, request: LlmRequest) -> LlmResponse:
        """Send chat completion request off the event loop via `asyncio.to_thread`."""
        payload: dict[str, Any] = {
            "model": request.model,
            "messages": [m.to_openai_dict() for m in request.messages],
        }
        if request.tools:
            payload["tools"] = [t.to_openai_dict() for t in request.tools]
        if request.max_tokens is not None:
            payload["max_tokens"] = request.max_tokens
        if request.temperature is not None:
            payload["temperature"] = request.temperature
        headers = {"Content-Type": "application/json", **dict(self._config.extra_headers)}
        if self._config.api_key:
            headers["Authorization"] = f"Bearer {self._config.api_key}"
        body = json.dumps(payload).encode("utf-8")
        data = await asyncio.to_thread(
            _post_openai_sync, self._url, headers, body, self._config.timeout_seconds
        )
        choices = data.get("choices") or [{}]
        first = choices[0] if isinstance(choices[0], Mapping) else {}
        msg = first.get("message", {}) if isinstance(first.get("message"), Mapping) else {}
        usage = data.get("usage", {}) if isinstance(data.get("usage"), Mapping) else {}
        return LlmResponse(
            content=str(msg.get("content") or ""),
            tool_calls=_parse_openai_tool_calls(msg.get("tool_calls")),
            input_tokens=int(usage.get("prompt_tokens", 0)),
            output_tokens=int(usage.get("completion_tokens", 0)),
            cost_usd=None,
            finish_reason=str(first.get("finish_reason") or "stop"),
        )


__all__ = [
    "MAX_RESPONSE_BYTES",
    "LlmMessage",
    "LlmRequest",
    "LlmResponse",
    "LlmToolCall",
    "LlmToolSpec",
    "LlmTransport",
    "LlmTransportError",
    "OpenAICompatibleTransport",
    "OpenAIConfig",
    "_NoRedirectHandler",
    "_validate_llm_base_url",
]
