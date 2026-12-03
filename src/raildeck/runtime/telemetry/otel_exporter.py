"""Content-filtered read-only SQLite outbox OpenTelemetry exporter (#131, Layer 4)."""

from __future__ import annotations

import hashlib
import importlib
import importlib.util
import ipaddress
import json
import math
import socket
import sqlite3
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from raildeck import __version__
from raildeck.contracts import OutboxEvent, utc_now
from raildeck.governance.secrets import SecretRedactor
from raildeck.kernel.db import KernelDatabase, dt_to_iso, iso_to_dt, json_loads_dict
from raildeck.kernel.os_compat import (
    atomic_write_bytes,
    reject_symlink_or_foreign_owner,
    set_private_dir,
)

OtelSender = Callable[[str, bytes, dict[str, str], float], tuple[int, str]]
DnsResolver = Callable[[str, int], Sequence[str] | Sequence[tuple[Any, ...]]]
ScalarValue = str | int | float | bool
DEFAULT_OTLP_ENDPOINT, DEFAULT_CURSOR_FILENAME, _MAX_ATTR_STR_LEN = (
    "http://127.0.0.1:4318/v1/traces", "otel_cursor.json", 256
)
SPAN_ENVELOPE_FIELDS: frozenset[str] = frozenset(
    {"seq", "event_id", "run_id", "task_id", "event_type", "actor", "created_at"}
)
SPAN_PAYLOAD_FIELDS: frozenset[str] = frozenset({
    "stage", "verdict", "gate_id", "decision", "status", "autonomy_level", "duration_ms",
    "input_tokens", "output_tokens", "cost_usd", "agent_exec_ms", "human_wait_ms",
    "fencing_epoch", "role", "isolation_tier", "exit_code",
})
SPAN_FIELDS: frozenset[str] = SPAN_ENVELOPE_FIELDS | SPAN_PAYLOAD_FIELDS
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

class OtelEndpointError(ValueError):
    """Raised fail-closed when an OTLP endpoint URL violates scheme, SSRF, or redirect guards."""

@dataclass(frozen=True)
class OtelExporterConfig:
    """Configuration for read-only content-filtered OpenTelemetry outbox export."""
    endpoint: str = DEFAULT_OTLP_ENDPOINT
    cursor_path: Path | None = None
    allow_loopback: bool = True
    timeout_seconds: float = 10.0
    service_name: str = "raildeck"
    batch_limit: int = 500
    use_sdk: bool = False

@dataclass(frozen=True)
class OtelCursor:
    """Persisted monotonic outbox cursor for idempotent OTel span export."""
    last_seq: int = 0
    spans_exported_total: int = 0
    events_by_type: tuple[tuple[str, int], ...] = ()
    updated_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"version": 1, **asdict(self), "events_by_type": dict(self.events_by_type)}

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

@dataclass(frozen=True)
class OtelExportResult:
    """Outcome and summary metrics from one `OutboxOtelExporter.export_once()` run."""
    ok: bool
    status_code: int
    previous_seq: int
    new_seq: int
    spans_exported: int
    events_by_type: dict[str, int]
    dry_run: bool
    endpoint: str
    cursor_path: str
    otlp_payload: dict[str, Any]
    sdk_available: bool
    sdk_spans_emitted: int = 0
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

@dataclass(frozen=True)
class OtelExporterStatus:
    """Read-only status snapshot of outbox progress and persisted OTel cursor."""
    db_path: str
    cursor_path: str
    last_seq: int
    latest_outbox_seq: int
    pending_events: int
    spans_exported_total: int
    events_by_type: dict[str, int]
    updated_at: str | None
    sdk_available: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

def is_otel_sdk_available() -> bool:
    """Return True when the optional `opentelemetry-sdk` extra is installed."""
    try:
        return importlib.util.find_spec("opentelemetry.sdk.trace") is not None
    except ModuleNotFoundError:
        return False

def derive_trace_id(run_id: str) -> str:
    """Derive a deterministic 16-byte (32 lowercase hex) OTLP traceId from `run_id`."""
    d = hashlib.sha256(f"raildeck:trace:{run_id}".encode()).hexdigest()[:32]
    return d if d != "0" * 32 else ("0" * 31) + "1"

def derive_span_id(event_id: str) -> str:
    """Derive a deterministic 8-byte (16 lowercase hex) OTLP spanId from `event_id`."""
    d = hashlib.sha256(f"raildeck:span:{event_id}".encode()).hexdigest()[:16]
    return d if d != "0" * 16 else ("0" * 15) + "1"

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
    p = urlsplit(raw)
    if "\\" in p.netloc or p.username is not None or p.password is not None:
        raise OtelEndpointError("OTLP endpoint authority contains forbidden syntax or credentials.")
    scheme = p.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES or not p.hostname:
        raise OtelEndpointError(f"Invalid OTLP endpoint scheme or host: {raw!r}")
    host = p.hostname.strip().rstrip(".").lower()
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
        port = p.port or (443 if scheme == "https" else 80)
        for ip_str in _resolve_otlp_ips(host, port, resolver):
            resolved = _parse_ip(ip_str)
            if resolved is None:
                raise OtelEndpointError(f"Unparseable resolved OTLP IP: {ip_str!r}")
            _check_ip_obj(resolved, allow_loopback=allow_loopback)
    return raw

class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block all HTTP 3xx redirects so OTLP exports cannot bounce to SSRF targets."""

    def _block(self, *args: Any, **kwargs: Any) -> Any:
        code = args[2] if len(args) > 2 else 302
        raise OtelEndpointError(f"OTLP HTTP redirect blocked (status={code})")

    redirect_request = http_error_301 = http_error_302 = _block
    http_error_303 = http_error_307 = http_error_308 = _block

def _urllib_post(
    url: str, body: bytes, headers: dict[str, str], timeout_seconds: float
) -> tuple[int, str]:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.build_opener(_NoRedirectHandler()).open(req, timeout=timeout_seconds) as r:  # noqa: E501, S310
            return int(getattr(r, "status", 200)), r.read(1024).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return int(exc.code), str(exc.reason)

def _sanitize_scalar(value: Any, redactor: SecretRedactor) -> ScalarValue | None:
    if isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    return redactor.redact(value)[:_MAX_ATTR_STR_LEN] if isinstance(value, str) else None

def _otlp_any_value(v: ScalarValue) -> dict[str, Any]:
    if isinstance(v, bool):
        return {"boolValue": v}
    return {"intValue": str(v)} if isinstance(v, int) else (
        {"doubleValue": v} if isinstance(v, float) else {"stringValue": v}
    )

def filter_event_to_span(event: OutboxEvent, redactor: SecretRedactor) -> FilteredSpan:
    """Convert one `OutboxEvent` into a privacy-filtered `FilteredSpan` using `SPAN_FIELDS`."""
    clean_type = redactor.redact(event.event_type)[:128]
    attrs: dict[str, ScalarValue] = {
        "seq": int(event.seq), "event_id": redactor.redact(event.event_id)[:_MAX_ATTR_STR_LEN],
        "run_id": redactor.redact(event.run_id)[:_MAX_ATTR_STR_LEN], "event_type": clean_type,
        "actor": redactor.redact(event.actor)[:_MAX_ATTR_STR_LEN],
        "created_at": dt_to_iso(event.occurred_at),
    }
    if event.task_id is not None:
        attrs["task_id"] = redactor.redact(event.task_id)[:_MAX_ATTR_STR_LEN]
    if isinstance(event.payload, Mapping):
        for k in sorted(k for k in event.payload if k in SPAN_PAYLOAD_FIELDS):
            val = _sanitize_scalar(event.payload[k], redactor)
            if val is not None:
                attrs[k] = val
    start_ns, dur = int(event.occurred_at.timestamp() * 1_000_000_000), attrs.get("duration_ms")
    delta_ns = int(float(dur) * 1e6) if (
        isinstance(dur, (int, float)) and not isinstance(dur, bool) and dur > 0
    ) else 0
    is_err = attrs.get("verdict") == "fail" or attrs.get("status") in {"failed", "error"}
    return FilteredSpan(
        seq=event.seq, trace_id=derive_trace_id(event.run_id),
        span_id=derive_span_id(event.event_id), name=f"raildeck.{clean_type}",
        event_type=clean_type, start_time_unix_nano=start_ns,
        end_time_unix_nano=start_ns + delta_ns, status_code=2 if is_err else 1,
        attributes=tuple(sorted(attrs.items())),
    )

def build_otlp_payload(spans: Sequence[FilteredSpan], *, service_name: str = "raildeck") -> dict[str, Any]:  # noqa: E501
    """Build a pure-stdlib OTLP/HTTP JSON v1 `ExportTraceServiceRequest` payload."""
    otlp_spans = [{
        "traceId": s.trace_id, "spanId": s.span_id, "name": s.name, "kind": 1,
        "startTimeUnixNano": str(s.start_time_unix_nano), "endTimeUnixNano": str(s.end_time_unix_nano),  # noqa: E501
        "attributes": [{"key": f"raildeck.{k}", "value": _otlp_any_value(v)} for k, v in s.attributes],  # noqa: E501
        "status": {"code": s.status_code},
    } for s in spans]
    res = [{"key": k, "value": {"stringValue": v}} for k, v in (
        ("service.name", service_name), ("service.version", __version__),
        ("telemetry.sdk.name", "raildeck-stdlib-otlp"), ("telemetry.sdk.language", "python"),
    )]
    scope = {"name": "raildeck.runtime.telemetry.otel_exporter", "version": __version__}
    return {"resourceSpans": [{"resource": {"attributes": res}, "scopeSpans": [{"scope": scope, "spans": otlp_spans}]}]}  # noqa: E501

def emit_spans_to_otel_sdk(spans: Sequence[FilteredSpan]) -> int:
    """Optionally emit already-filtered spans to `opentelemetry.trace` if SDK is installed."""
    if not spans or not is_otel_sdk_available():
        return 0
    tracer = importlib.import_module("opentelemetry.trace").get_tracer("raildeck.runtime.telemetry.otel_exporter", __version__)  # noqa: E501
    for s in spans:
        with tracer.start_as_current_span(s.name, attributes={f"raildeck.{k}": v for k, v in s.attributes}):  # noqa: E501
            pass
    return len(spans)

def read_cursor(cursor_path: Path) -> OtelCursor:
    """Load persisted OTel export cursor safely, defaulting to seq=0 if absent."""
    reject_symlink_or_foreign_owner(cursor_path)
    if not cursor_path.exists():
        return OtelCursor()
    raw = json.loads(cursor_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Invalid OTel cursor JSON object at {cursor_path}")
    rc, upd = raw.get("events_by_type", {}), raw.get("updated_at")
    counts = tuple(sorted((str(k), int(v)) for k, v in rc.items())) if isinstance(rc, dict) else ()
    return OtelCursor(
        last_seq=max(0, int(raw.get("last_seq", 0))),
        spans_exported_total=max(0, int(raw.get("spans_exported_total", 0))),
        events_by_type=counts, updated_at=str(upd) if isinstance(upd, str) else None,
    )

def write_cursor(cursor_path: Path, cursor: OtelCursor) -> None:
    """Atomically persist `cursor` with private directory and symlink guards."""
    set_private_dir(cursor_path.parent)
    reject_symlink_or_foreign_owner(cursor_path)
    atomic_write_bytes(cursor_path, (json.dumps(cursor.to_dict(), indent=2, sort_keys=True) + "\n").encode("utf-8"))  # noqa: E501

class OutboxOtelExporter:
    """Read-only SQLite outbox exporter producing content-filtered OTLP/HTTP JSON v1 spans."""

    def __init__(
        self, db: KernelDatabase | Path | str, config: OtelExporterConfig | None = None,
        *, redactor: SecretRedactor | None = None, sender: OtelSender | None = None,
    ) -> None:
        cfg = OtelExporterConfig() if config is None else config
        self._resolve_dns = sender is None
        self._endpoint = validate_otlp_endpoint(
            cfg.endpoint, allow_loopback=cfg.allow_loopback, resolve_dns=self._resolve_dns
        )
        self._config, self._redactor = cfg, (SecretRedactor() if redactor is None else redactor)
        self._kernel_db = db if isinstance(db, KernelDatabase) else None
        self._db_path = db.path if isinstance(db, KernelDatabase) else Path(db)
        self._cursor_path = cfg.cursor_path or (self._db_path.parent / DEFAULT_CURSOR_FILENAME)
        self._sender: OtelSender = _urllib_post if sender is None else sender

    @property
    def cursor_path(self) -> Path:
        return self._cursor_path

    @property
    def endpoint(self) -> str:
        return self._endpoint

    def _query_readonly(self, sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        if self._kernel_db is not None:
            return self._kernel_db.query_all(sql, params)
        if not self._db_path.exists():
            raise FileNotFoundError(f"Kernel SQLite database not found: {self._db_path}")
        reject_symlink_or_foreign_owner(self._db_path)
        conn = sqlite3.connect(str(self._db_path), timeout=5.0)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA query_only = ON")
            return conn.execute(sql, params).fetchall()
        finally:
            conn.close()

    def status(self, *, run_id: str | None = None) -> OtelExporterStatus:
        """Inspect read-only outbox watermark and persisted OTel cursor without exporting."""
        c = read_cursor(self._cursor_path)
        agg = "SELECT MAX(seq) AS max_seq, SUM(CASE WHEN seq > ? THEN 1 ELSE 0 END) AS pending"
        sql = f"{agg} FROM outbox WHERE run_id = ?" if run_id is not None else f"{agg} FROM outbox"
        q_params: tuple[Any, ...] = (c.last_seq, run_id) if run_id is not None else (c.last_seq,)
        rows = self._query_readonly(sql, q_params)
        r0 = rows[0] if rows else None
        return OtelExporterStatus(
            db_path=str(self._db_path), cursor_path=str(self._cursor_path), last_seq=c.last_seq,
            latest_outbox_seq=int(r0["max_seq"]) if r0 and r0["max_seq"] is not None else 0,
            pending_events=int(r0["pending"]) if r0 and r0["pending"] is not None else 0,
            spans_exported_total=c.spans_exported_total, events_by_type=dict(c.events_by_type),
            updated_at=c.updated_at, sdk_available=is_otel_sdk_available(),
        )

    def _send_payload(self, payload: dict[str, Any]) -> tuple[bool, int, str | None]:
        encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        hdrs = {"Content-Type": "application/json; charset=utf-8", "User-Agent": f"rdk/{__version__}"}  # noqa: E501
        try:
            if self._resolve_dns:
                validate_otlp_endpoint(
                    self._endpoint, allow_loopback=self._config.allow_loopback, resolve_dns=True
                )
            code, resp = self._sender(self._endpoint, encoded, hdrs, float(self._config.timeout_seconds))  # noqa: E501
        except OtelEndpointError:
            raise
        except Exception as exc:  # noqa: BLE001
            return False, 0, self._redactor.redact(str(exc))
        ok = 200 <= code < 300
        return ok, code, None if ok else self._redactor.redact(resp[:240])

    def export_once(
        self, *, run_id: str | None = None, dry_run: bool = False, limit: int | None = None
    ) -> OtelExportResult:
        """Read unexported outbox events, filter to `SPAN_FIELDS`, export OTLP JSON, save cursor."""
        c, lim = read_cursor(self._cursor_path), max(1, self._config.batch_limit if limit is None else limit)  # noqa: E501
        cols = "seq, event_id, run_id, task_id, event_type, actor, payload_json, occurred_at"
        where = "run_id = ? AND seq > ?" if run_id is not None else "seq > ?"
        params: tuple[Any, ...] = (run_id, c.last_seq, lim) if run_id is not None else (c.last_seq, lim)  # noqa: E501
        rows = self._query_readonly(f"SELECT {cols} FROM outbox WHERE {where} ORDER BY seq ASC LIMIT ?", params)  # noqa: E501
        spans = [
            filter_event_to_span(
                OutboxEvent(
                    seq=int(r["seq"]), event_id=str(r["event_id"]), run_id=str(r["run_id"]),
                    task_id=r["task_id"], event_type=str(r["event_type"]), actor=str(r["actor"]),
                    payload=json_loads_dict(str(r["payload_json"])),
                    occurred_at=iso_to_dt(str(r["occurred_at"])),
                ),
                self._redactor,
            )
            for r in rows
        ]
        payload = build_otlp_payload(spans, service_name=self._config.service_name)
        counts: dict[str, int] = {}
        for s in spans:
            counts[s.event_type] = counts.get(s.event_type, 0) + 1
        max_seq, ok, code, error, sdk_emitted = max((s.seq for s in spans), default=c.last_seq), True, 200, None, 0  # noqa: E501
        if spans and not dry_run:
            ok, code, error = self._send_payload(payload)
            if ok:
                sdk_emitted = emit_spans_to_otel_sdk(spans) if self._config.use_sdk else 0
                merged = dict(c.events_by_type)
                for k, v in counts.items():
                    merged[k] = merged.get(k, 0) + v
                write_cursor(self._cursor_path, OtelCursor(
                    last_seq=max_seq, spans_exported_total=c.spans_exported_total + len(spans),
                    events_by_type=tuple(sorted(merged.items())), updated_at=dt_to_iso(utc_now()),
                ))
        return OtelExportResult(
            ok=ok, status_code=code, previous_seq=c.last_seq, new_seq=max_seq if ok else c.last_seq,
            spans_exported=len(spans) if ok else 0, events_by_type=counts if ok else {},
            dry_run=dry_run, endpoint=self._endpoint, cursor_path=str(self._cursor_path),
            otlp_payload=payload, sdk_available=is_otel_sdk_available(),
            sdk_spans_emitted=sdk_emitted, error=error,
        )
