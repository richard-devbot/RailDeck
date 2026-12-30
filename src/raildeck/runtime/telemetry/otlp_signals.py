"""Pure-stdlib OTLP/HTTP JSON v1 metrics/logs builders & SSRF endpoint guards (Layer 4)."""

from __future__ import annotations

import ipaddress
import math
import socket
from collections.abc import Callable, Mapping, Sequence
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from raildeck import __version__
from raildeck.contracts import OutboxEvent
from raildeck.governance.secrets import SecretRedactor
from raildeck.kernel.db import dt_to_iso
from raildeck.runtime.telemetry.genai_semconv import (
    SPAN_PAYLOAD_FIELDS,
    FilteredSpan,
    GenAiContentPolicy,
    ScalarValue,
    derive_span_id,
    derive_trace_id,
    extract_redacted_content,
    map_event_to_genai_attributes,
    otlp_any_value,
    otlp_resource_attributes,
    sanitize_scalar,
)

DnsResolver = Callable[[str, int], Sequence[str] | Sequence[tuple[Any, ...]]]
OTLP_SIGNALS: tuple[str, ...] = ("traces", "metrics", "logs")
# Standard OTel GenAI SemConv explicit histogram buckets (seconds).
GENAI_DURATION_BUCKETS_SECONDS: tuple[float, ...] = (
    0.01, 0.02, 0.04, 0.08, 0.16, 0.32, 0.64, 1.28, 2.56, 5.12, 10.24, 20.48, 40.96, 81.92,
)
_SIGNAL_SUFFIXES = ("/v1/traces", "/v1/metrics", "/v1/logs")
_ALLOWED_SCHEMES = frozenset({"http", "https"})
_BLOCKED_METADATA_HOSTS = frozenset({
    "metadata", "metadata.goog", "metadata.google.internal",
    "metadata.azure.internal", "instance-data", "instance-data.ec2.internal",
})
_BLOCKED_OTLP_NETS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("::/96"),
)
_MAX_ATTR_STR_LEN = 256


class OtelEndpointError(ValueError):
    """Raised fail-closed when an OTLP endpoint URL violates scheme, SSRF, or redirect guards."""


def _parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    try:
        return ipaddress.IPv4Address(socket.inet_aton(host))
    except OSError:
        return None


def _check_ip_obj(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_loopback: bool
) -> None:
    cands: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [addr]
    if isinstance(addr, ipaddress.IPv6Address):
        cands.extend(x for x in (addr.ipv4_mapped, addr.sixtofour) if x is not None)
        cands.extend(addr.teredo or ())
    for cand in cands:
        if cand.is_loopback:
            if not allow_loopback:
                raise OtelEndpointError(f"Blocked loopback OTLP IP: {cand}")
        elif (
            not cand.is_global or cand.is_multicast or cand.is_link_local or cand.is_unspecified
            or cand.is_reserved or any(cand in net for net in _BLOCKED_OTLP_NETS)
        ):
            raise OtelEndpointError(f"Blocked private/metadata OTLP IP: {cand}")


def _resolve_otlp_ips(host: str, port: int, resolver: DnsResolver | None) -> tuple[str, ...]:
    try:
        raw = (
            socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            if resolver is None
            else resolver(host, port)
        )
    except OSError as exc:
        raise OtelEndpointError(f"DNS resolution failed for OTLP host {host!r}: {exc}") from exc
    ips = [(item if isinstance(item, str) else str(item[4][0])).split("%", 1)[0] for item in raw]
    if not ips:
        raise OtelEndpointError(f"DNS resolution returned no addresses for OTLP host: {host!r}")
    return tuple(ips)


def validate_otlp_endpoint(
    url: str,
    *,
    allow_loopback: bool = True,
    resolve_dns: bool = True,
    resolver: DnsResolver | None = None,
) -> str:
    """Validate an OTLP HTTP(S) endpoint URL against scheme, IP literal, and DNS SSRF bypasses."""
    raw = url.strip()
    if not raw or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise OtelEndpointError("OTLP endpoint URL is empty or contains control characters.")
    parsed = urlsplit(raw)
    if "\\" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise OtelEndpointError("OTLP endpoint authority contains forbidden syntax or credentials.")
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES or not parsed.hostname:
        raise OtelEndpointError(f"Invalid OTLP endpoint scheme or host: {raw!r}")
    host = parsed.hostname.strip().rstrip(".").lower()
    if host in _BLOCKED_METADATA_HOSTS:
        raise OtelEndpointError(f"Blocked cloud metadata OTLP host: {host!r}")
    if host == "localhost" or host.endswith(".localhost"):
        if not allow_loopback:
            raise OtelEndpointError(f"Blocked loopback OTLP host: {host!r}")
        return raw
    ip_addr = _parse_ip(host)
    if ip_addr is not None:
        _check_ip_obj(ip_addr, allow_loopback=allow_loopback)
        return raw
    if resolve_dns:
        port = parsed.port or (443 if scheme == "https" else 80)
        for ip_str in _resolve_otlp_ips(host, port, resolver):
            resolved = _parse_ip(ip_str)
            if resolved is None:
                raise OtelEndpointError(f"Unparseable resolved OTLP IP: {ip_str!r}")
            _check_ip_obj(resolved, allow_loopback=allow_loopback)
    return raw


def parse_signals(raw: str | Sequence[str]) -> tuple[str, ...]:
    """Parse and validate OTLP signal names into a deduplicated canonical tuple."""
    items = (
        [part.strip().lower() for part in raw.split(",")]
        if isinstance(raw, str)
        else [str(part).strip().lower() for part in raw]
    )
    cleaned: list[str] = []
    for item in items:
        if not item:
            continue
        if item not in OTLP_SIGNALS:
            allowed = ", ".join(OTLP_SIGNALS)
            raise ValueError(f"Unsupported OTLP signal {item!r}; expected one of: {allowed}")
        if item not in cleaned:
            cleaned.append(item)
    if not cleaned:
        raise ValueError("At least one OTLP signal must be specified.")
    return tuple(cleaned)


def derive_signal_endpoint(
    endpoint: str,
    signal: str,
    *,
    allow_loopback: bool = True,
    resolve_dns: bool = True,
) -> str:
    """Derive an SSRF-validated `/v1/<signal>` endpoint from a base or `/v1/traces` OTLP URL."""
    sig = signal.strip().lower()
    if sig not in OTLP_SIGNALS:
        raise ValueError(f"Unsupported OTLP signal {signal!r}; expected one of {OTLP_SIGNALS}.")
    validated = validate_otlp_endpoint(
        endpoint, allow_loopback=allow_loopback, resolve_dns=resolve_dns
    )
    parsed = urlsplit(validated)
    path = parsed.path.rstrip("/")
    for suffix in _SIGNAL_SUFFIXES:
        if path.endswith(suffix):
            path = path[: -len(suffix)]
            break
    new_path = f"{path}/{sig}" if path.endswith("/v1") else f"{path}/v1/{sig}"
    derived = urlunsplit((parsed.scheme, parsed.netloc, new_path, parsed.query, ""))
    return validate_otlp_endpoint(derived, allow_loopback=allow_loopback, resolve_dns=resolve_dns)


def _genai_group_attrs(genai: Mapping[str, ScalarValue]) -> tuple[tuple[str, str], ...]:
    keys = ("gen_ai.operation.name", "gen_ai.provider.name", "gen_ai.request.model")
    return tuple((k, str(genai[k])) for k in keys if k in genai and isinstance(genai[k], str))


def _kv_list(pairs: Sequence[tuple[str, ScalarValue]]) -> list[dict[str, Any]]:
    return [{"key": k, "value": otlp_any_value(v)} for k, v in pairs]


def _histogram_bucket_counts(samples: Sequence[float]) -> list[str]:
    counts = [0] * (len(GENAI_DURATION_BUCKETS_SECONDS) + 1)
    for sample in samples:
        idx = len(GENAI_DURATION_BUCKETS_SECONDS)
        for pos, bound in enumerate(GENAI_DURATION_BUCKETS_SECONDS):
            if sample <= bound:
                idx = pos
                break
        counts[idx] += 1
    return [str(c) for c in counts]


def _collect_metric_aggregates(
    spans: Sequence[FilteredSpan],
) -> tuple[
    dict[tuple[tuple[str, str], ...], int],
    dict[tuple[tuple[str, str], ...], list[float]],
    dict[str, int],
    dict[tuple[tuple[str, str], ...], float],
]:
    tokens: dict[tuple[tuple[str, str], ...], int] = {}
    durations: dict[tuple[tuple[str, str], ...], list[float]] = {}
    events: dict[str, int] = {}
    costs: dict[tuple[tuple[str, str], ...], float] = {}
    for span in spans:
        events[span.event_type] = events.get(span.event_type, 0) + 1
        attr_map, group = dict(span.attributes), _genai_group_attrs(dict(span.genai_attributes))
        for field, token_type in (("input_tokens", "input"), ("output_tokens", "output")):
            val = attr_map.get(field)
            if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
                t_key = (("gen_ai.token.type", token_type), *group)
                tokens[t_key] = tokens.get(t_key, 0) + val
        delta_ns = span.end_time_unix_nano - span.start_time_unix_nano
        if delta_ns > 0 or "duration_ms" in attr_map:
            durations.setdefault(group, []).append(max(0.0, delta_ns / 1_000_000_000.0))
        cost_val = attr_map.get("cost_usd")
        if (
            isinstance(cost_val, (int, float))
            and not isinstance(cost_val, bool)
            and math.isfinite(float(cost_val))
        ):
            costs[group] = costs.get(group, 0.0) + float(cost_val)
    return tokens, durations, events, costs


def _sum_metric(
    name: str, description: str, unit: str, data_points: list[dict[str, Any]]
) -> dict[str, Any]:
    return {
        "name": name,
        "description": description,
        "unit": unit,
        "sum": {"dataPoints": data_points, "aggregationTemporality": 1, "isMonotonic": True},
    }


def _histogram_metric(
    durations: Mapping[tuple[tuple[str, str], ...], list[float]], start_ns: str, end_ns: str
) -> dict[str, Any]:
    points = [
        {
            "attributes": _kv_list(key),
            "startTimeUnixNano": start_ns,
            "timeUnixNano": end_ns,
            "count": str(len(samples)),
            "sum": sum(samples),
            "min": min(samples),
            "max": max(samples),
            "explicitBounds": list(GENAI_DURATION_BUCKETS_SECONDS),
            "bucketCounts": _histogram_bucket_counts(samples),
        }
        for key, samples in sorted(durations.items())
    ]
    return {
        "name": "gen_ai.client.operation.duration",
        "description": "GenAI operation duration in seconds.",
        "unit": "s",
        "histogram": {"dataPoints": points, "aggregationTemporality": 1},
    }


def build_otlp_metrics_payload(
    spans: Sequence[FilteredSpan], *, service_name: str = "raildeck"
) -> dict[str, Any]:
    """Build a pure-stdlib OTLP/HTTP JSON v1 `ExportMetricsServiceRequest` payload."""
    start_ns = str(min((s.start_time_unix_nano for s in spans), default=0))
    end_ns = str(max((s.end_time_unix_nano for s in spans), default=0))
    tokens, durations, events, costs = _collect_metric_aggregates(spans)
    metrics: list[dict[str, Any]] = []
    if tokens:
        token_pts: list[dict[str, Any]] = [
            {
                "attributes": _kv_list(k), "startTimeUnixNano": start_ns,
                "timeUnixNano": end_ns, "asInt": str(total),
            }
            for k, total in sorted(tokens.items())
        ]
        metrics.append(
            _sum_metric("gen_ai.client.token.usage", "Tokens used.", "{token}", token_pts)
        )
    if durations:
        metrics.append(_histogram_metric(durations, start_ns, end_ns))
    if events:
        event_pts: list[dict[str, Any]] = [
            {
                "attributes": _kv_list((("raildeck.event_type", etype),)),
                "startTimeUnixNano": start_ns, "timeUnixNano": end_ns, "asInt": str(count),
            }
            for etype, count in sorted(events.items())
        ]
        metrics.append(
            _sum_metric("raildeck.events.total", "Exported outbox events.", "{event}", event_pts)
        )
    # Honest telemetry: emit cost metric ONLY when priced events exist (never fabricate $0).
    if costs:
        cost_pts: list[dict[str, Any]] = [
            {
                "attributes": _kv_list(k), "startTimeUnixNano": start_ns,
                "timeUnixNano": end_ns, "asDouble": total,
            }
            for k, total in sorted(costs.items())
        ]
        metrics.append(
            _sum_metric("raildeck.cost.usd", "Observed priced USD cost.", "USD", cost_pts)
        )
    scope = {"name": "raildeck.runtime.telemetry.otlp_signals", "version": __version__}
    return {
        "resourceMetrics": [{
            "resource": {"attributes": otlp_resource_attributes(service_name)},
            "scopeMetrics": [{"scope": scope, "metrics": metrics}],
        }]
    }


def _event_to_log_record(
    event: OutboxEvent, redactor: SecretRedactor, policy: GenAiContentPolicy
) -> dict[str, Any]:
    clean_type = redactor.redact(event.event_type)[:128]
    event_name = f"raildeck.{clean_type}"
    payload: Mapping[str, Any] = event.payload if isinstance(event.payload, Mapping) else {}
    attrs: dict[str, ScalarValue] = {
        "event.name": event_name,
        "raildeck.seq": int(event.seq),
        "raildeck.event_id": redactor.redact(event.event_id)[:_MAX_ATTR_STR_LEN],
        "raildeck.run_id": redactor.redact(event.run_id)[:_MAX_ATTR_STR_LEN],
        "raildeck.event_type": clean_type,
        "raildeck.actor": redactor.redact(event.actor)[:_MAX_ATTR_STR_LEN],
        "raildeck.created_at": dt_to_iso(event.occurred_at),
    }
    if event.task_id is not None:
        attrs["raildeck.task_id"] = redactor.redact(event.task_id)[:_MAX_ATTR_STR_LEN]
    for key in sorted(k for k in payload if k in SPAN_PAYLOAD_FIELDS):
        val = sanitize_scalar(payload[key], redactor)
        if val is not None:
            attrs[f"raildeck.{key}"] = val
    for g_key, g_val in map_event_to_genai_attributes(event, redactor, policy=policy):
        attrs[g_key] = g_val
    is_err = attrs.get("raildeck.verdict") == "fail" or attrs.get("raildeck.status") in {
        "failed", "error",
    }
    ts_ns = str(int(event.occurred_at.timestamp() * 1_000_000_000))
    content_pairs = extract_redacted_content(payload, redactor, policy=policy)
    body: dict[str, Any] = (
        {"kvlistValue": {"values": _kv_list(content_pairs)}}
        if content_pairs
        else {"stringValue": event_name}
    )
    return {
        "timeUnixNano": ts_ns,
        "observedTimeUnixNano": ts_ns,
        "severityNumber": 17 if is_err else 9,
        "severityText": "ERROR" if is_err else "INFO",
        "eventName": event_name,
        "traceId": derive_trace_id(event.run_id),
        "spanId": derive_span_id(event.event_id),
        "body": body,
        "attributes": _kv_list(sorted(attrs.items())),
    }


def build_otlp_logs_payload(
    events: Sequence[OutboxEvent],
    *,
    service_name: str = "raildeck",
    capture_content: bool = False,
    redactor: SecretRedactor | None = None,
) -> dict[str, Any]:
    """Build a pure-stdlib OTLP/HTTP JSON v1 `ExportLogsServiceRequest` payload."""
    scrub = SecretRedactor() if redactor is None else redactor
    policy = GenAiContentPolicy(capture_content=bool(capture_content))
    records = [_event_to_log_record(ev, scrub, policy) for ev in events]
    scope = {"name": "raildeck.runtime.telemetry.otlp_signals", "version": __version__}
    return {
        "resourceLogs": [{
            "resource": {"attributes": otlp_resource_attributes(service_name)},
            "scopeLogs": [{"scope": scope, "logRecords": records}],
        }]
    }
