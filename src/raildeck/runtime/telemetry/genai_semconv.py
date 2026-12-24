"""OpenTelemetry GenAI Semantic Conventions, span filtering & content policy (Layer 4)."""

from __future__ import annotations

import hashlib
import json
import math
import os
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from raildeck import __version__
from raildeck.contracts import OutboxEvent
from raildeck.governance.secrets import SecretRedactor
from raildeck.kernel.db import dt_to_iso

ScalarValue = str | int | float | bool
CAPTURE_CONTENT_ENV_VAR = "OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT"
SPAN_ENVELOPE_FIELDS: frozenset[str] = frozenset(
    {"seq", "event_id", "run_id", "task_id", "event_type", "actor", "created_at"}
)
SPAN_PAYLOAD_FIELDS: frozenset[str] = frozenset({
    "stage", "verdict", "gate_id", "decision", "status", "autonomy_level", "duration_ms",
    "input_tokens", "output_tokens", "cost_usd", "agent_exec_ms", "human_wait_ms",
    "fencing_epoch", "role", "isolation_tier", "exit_code",
})
SPAN_FIELDS: frozenset[str] = SPAN_ENVELOPE_FIELDS | SPAN_PAYLOAD_FIELDS

_MAX_ATTR_STR_LEN = 256
_TRUTHY_CAPTURE_VALUES = frozenset({"1", "true", "yes", "on", "content_only", "both"})
_PROVIDER_KEYS = ("gen_ai.provider.name", "provider", "model_provider", "llm_provider")
_MODEL_KEYS = ("gen_ai.request.model", "model", "request_model", "model_id")
_OPERATION_KEYS = ("gen_ai.operation.name", "operation_name", "operation")
_CONTENT_KEY_MAP: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("gen_ai.input.messages", ("input_messages", "prompt")),
    ("gen_ai.output.messages", ("output_messages", "completion", "response")),
    ("gen_ai.system_instructions", ("system_instructions",)),
)
_OPERATION_BY_PREFIX: tuple[tuple[str, str], ...] = (
    ("llm.", "chat"), ("chat.", "chat"), ("model.", "chat"),
    ("inference.", "chat"), ("completion.", "chat"),
    ("embedding.", "embeddings"), ("embeddings.", "embeddings"),
    ("tool.", "execute_tool"), ("mcp.", "execute_tool"), ("hook.", "execute_tool"),
    ("agent.", "invoke_agent"), ("task.", "invoke_agent"), ("worker.", "invoke_agent"),
    ("run.", "invoke_agent"), ("stage.", "invoke_agent"), ("gate.", "invoke_agent"),
    ("approval.", "invoke_agent"), ("validator.", "invoke_agent"), ("validation.", "invoke_agent"),
)
_PROVIDER_BY_MODEL_PREFIX: tuple[tuple[str, str], ...] = (
    ("claude", "anthropic"), ("gpt-", "openai"), ("o1", "openai"),
    ("o3", "openai"), ("o4", "openai"), ("gemini", "google"),
)


@dataclass(frozen=True)
class GenAiContentPolicy:
    """Opt-in content capture policy governed by standard OTel GenAI env var."""

    capture_content: bool = False
    max_content_chars: int = 2048

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> GenAiContentPolicy:
        return cls(capture_content=is_content_capture_enabled(env))


@dataclass(frozen=True)
class FilteredSpan:
    """Privacy-filtered scalar representation of one Raildeck outbox event span."""

    seq: int
    trace_id: str
    span_id: str
    name: str
    event_type: str
    start_time_unix_nano: int
    end_time_unix_nano: int
    status_code: int
    attributes: tuple[tuple[str, ScalarValue], ...]
    genai_attributes: tuple[tuple[str, ScalarValue], ...] = ()


def is_content_capture_enabled(env: Mapping[str, str] | None = None) -> bool:
    """Return True only when OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT opts in."""
    source = os.environ if env is None else env
    return source.get(CAPTURE_CONTENT_ENV_VAR, "").strip().lower() in _TRUTHY_CAPTURE_VALUES


def derive_trace_id(run_id: str) -> str:
    """Derive a deterministic 16-byte (32 lowercase hex) OTLP traceId from `run_id`."""
    digest = hashlib.sha256(f"raildeck:trace:{run_id}".encode()).hexdigest()[:32]
    return digest if digest != "0" * 32 else ("0" * 31) + "1"


def derive_span_id(event_id: str) -> str:
    """Derive a deterministic 8-byte (16 lowercase hex) OTLP spanId from `event_id`."""
    digest = hashlib.sha256(f"raildeck:span:{event_id}".encode()).hexdigest()[:16]
    return digest if digest != "0" * 16 else ("0" * 15) + "1"


def sanitize_scalar(value: Any, redactor: SecretRedactor) -> ScalarValue | None:
    """Return a finite scalar (with strings redacted and bounded) or None."""
    if isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    return redactor.redact(value)[:_MAX_ATTR_STR_LEN] if isinstance(value, str) else None


def otlp_any_value(value: ScalarValue) -> dict[str, Any]:
    """Encode a scalar value into OTLP/HTTP JSON v1 `AnyValue`."""
    if isinstance(value, bool):
        return {"boolValue": value}
    if isinstance(value, int):
        return {"intValue": str(value)}
    return {"doubleValue": value} if isinstance(value, float) else {"stringValue": value}


def otlp_resource_attributes(service_name: str) -> list[dict[str, Any]]:
    """Build standard OTLP resource attributes for RailDeck."""
    pairs = (
        ("service.name", service_name),
        ("service.version", __version__),
        ("telemetry.sdk.name", "raildeck-stdlib-otlp"),
        ("telemetry.sdk.language", "python"),
    )
    return [{"key": k, "value": {"stringValue": v}} for k, v in pairs]


def _first_nonempty_str(
    payload: Mapping[str, Any], keys: tuple[str, ...], redactor: SecretRedactor
) -> str | None:
    for key in keys:
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return redactor.redact(val.strip())[:_MAX_ATTR_STR_LEN]
    return None


def _nonneg_int(payload: Mapping[str, Any], key: str) -> int | None:
    val = payload.get(key)
    return val if isinstance(val, int) and not isinstance(val, bool) and val >= 0 else None


def infer_genai_operation(
    event_type: str,
    payload: Mapping[str, Any] | None = None,
    redactor: SecretRedactor | None = None,
) -> str:
    """Map a RailDeck event type/payload to an OTel GenAI `gen_ai.operation.name`."""
    scrub = SecretRedactor() if redactor is None else redactor
    if payload is not None:
        explicit = _first_nonempty_str(payload, _OPERATION_KEYS, scrub)
        if explicit is not None:
            return explicit
    lowered = event_type.strip().lower()
    for prefix, op_name in _OPERATION_BY_PREFIX:
        if lowered.startswith(prefix):
            return op_name
    return "invoke_agent"


def _infer_provider(
    payload: Mapping[str, Any], model: str | None, redactor: SecretRedactor
) -> str | None:
    explicit = _first_nonempty_str(payload, _PROVIDER_KEYS, redactor)
    if explicit is not None or model is None:
        return explicit
    lowered = model.lower()
    for prefix, provider in _PROVIDER_BY_MODEL_PREFIX:
        if lowered.startswith(prefix):
            return provider
    return None


def _infer_error_type(payload: Mapping[str, Any], redactor: SecretRedactor) -> str | None:
    explicit = _first_nonempty_str(payload, ("error.type", "error_type", "error_code"), redactor)
    if explicit is not None:
        return explicit
    verdict = payload.get("verdict")
    if isinstance(verdict, str) and verdict.strip().lower() == "fail":
        return "validation_failed"
    status = payload.get("status")
    if isinstance(status, str) and status.strip().lower() in {"failed", "error"}:
        return status.strip().lower()
    exit_code = payload.get("exit_code")
    if isinstance(exit_code, int) and not isinstance(exit_code, bool) and exit_code != 0:
        return f"exit_code_{exit_code}"
    return None


def _serialize_content_value(value: Any, redactor: SecretRedactor, max_chars: int) -> str | None:
    if isinstance(value, str):
        text = value
    elif isinstance(value, (dict, list)):
        text = json.dumps(value, sort_keys=True, separators=(",", ":"))
    else:
        return None
    return redactor.redact(text)[: max(1, max_chars)] if text else None


def extract_redacted_content(
    payload: Mapping[str, Any], redactor: SecretRedactor, *, policy: GenAiContentPolicy
) -> tuple[tuple[str, str], ...]:
    """Extract redacted message content attributes ONLY when `policy.capture_content` is True."""
    if not policy.capture_content or not isinstance(payload, Mapping):
        return ()
    extracted: list[tuple[str, str]] = []
    for semconv_key, candidates in _CONTENT_KEY_MAP:
        for cand in candidates:
            if cand not in payload:
                continue
            cleaned = _serialize_content_value(payload[cand], redactor, policy.max_content_chars)
            if cleaned is not None:
                extracted.append((semconv_key, cleaned))
                break
    return tuple(sorted(extracted))


def map_event_to_genai_attributes(
    event: OutboxEvent, redactor: SecretRedactor, *, policy: GenAiContentPolicy | None = None
) -> tuple[tuple[str, ScalarValue], ...]:
    """Map one `OutboxEvent` onto standard OTel GenAI SemConv attributes."""
    payload: Mapping[str, Any] = event.payload if isinstance(event.payload, Mapping) else {}
    effective = GenAiContentPolicy() if policy is None else policy
    attrs: dict[str, ScalarValue] = {
        "gen_ai.operation.name": infer_genai_operation(event.event_type, payload, redactor),
    }
    agent = _first_nonempty_str(payload, ("gen_ai.agent.name", "agent_name", "role"), redactor)
    if agent is None and event.actor.strip():
        agent = redactor.redact(event.actor.strip())[:_MAX_ATTR_STR_LEN]
    if agent is not None:
        attrs["gen_ai.agent.name"] = agent

    model = _first_nonempty_str(payload, _MODEL_KEYS, redactor)
    if model is not None:
        attrs["gen_ai.request.model"] = model
    provider = _infer_provider(payload, model, redactor)
    if provider is not None:
        attrs["gen_ai.provider.name"] = provider

    in_tokens = _nonneg_int(payload, "input_tokens")
    out_tokens = _nonneg_int(payload, "output_tokens")
    if in_tokens is not None:
        attrs["gen_ai.usage.input_tokens"] = in_tokens
    if out_tokens is not None:
        attrs["gen_ai.usage.output_tokens"] = out_tokens

    err_type = _infer_error_type(payload, redactor)
    if err_type is not None:
        attrs["error.type"] = err_type

    for c_key, c_val in extract_redacted_content(payload, redactor, policy=effective):
        attrs[c_key] = c_val
    return tuple(sorted(attrs.items()))


def filter_event_to_span(
    event: OutboxEvent, redactor: SecretRedactor, *, policy: GenAiContentPolicy | None = None
) -> FilteredSpan:
    """Convert one `OutboxEvent` into a privacy-filtered `FilteredSpan` using `SPAN_FIELDS`."""
    clean_type = redactor.redact(event.event_type)[:128]
    attrs: dict[str, ScalarValue] = {
        "seq": int(event.seq),
        "event_id": redactor.redact(event.event_id)[:_MAX_ATTR_STR_LEN],
        "run_id": redactor.redact(event.run_id)[:_MAX_ATTR_STR_LEN],
        "event_type": clean_type,
        "actor": redactor.redact(event.actor)[:_MAX_ATTR_STR_LEN],
        "created_at": dt_to_iso(event.occurred_at),
    }
    if event.task_id is not None:
        attrs["task_id"] = redactor.redact(event.task_id)[:_MAX_ATTR_STR_LEN]
    if isinstance(event.payload, Mapping):
        for key in sorted(k for k in event.payload if k in SPAN_PAYLOAD_FIELDS):
            val = sanitize_scalar(event.payload[key], redactor)
            if val is not None:
                attrs[key] = val
    start_ns, dur = int(event.occurred_at.timestamp() * 1_000_000_000), attrs.get("duration_ms")
    delta_ns = (
        int(float(dur) * 1e6)
        if isinstance(dur, (int, float)) and not isinstance(dur, bool) and dur > 0
        else 0
    )
    is_err = attrs.get("verdict") == "fail" or attrs.get("status") in {"failed", "error"}
    return FilteredSpan(
        seq=event.seq,
        trace_id=derive_trace_id(event.run_id),
        span_id=derive_span_id(event.event_id),
        name=f"raildeck.{clean_type}",
        event_type=clean_type,
        start_time_unix_nano=start_ns,
        end_time_unix_nano=start_ns + delta_ns,
        status_code=2 if is_err else 1,
        attributes=tuple(sorted(attrs.items())),
        genai_attributes=map_event_to_genai_attributes(event, redactor, policy=policy),
    )
