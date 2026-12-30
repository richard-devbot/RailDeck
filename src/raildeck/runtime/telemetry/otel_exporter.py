"""Content-filtered read-only SQLite outbox OpenTelemetry exporter (#131, Layer 4)."""

from __future__ import annotations

import importlib
import importlib.util
import json
import sqlite3
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from raildeck import __version__
from raildeck.contracts import OutboxEvent, utc_now
from raildeck.governance.secrets import SecretRedactor
from raildeck.kernel.db import KernelDatabase, dt_to_iso, iso_to_dt, json_loads_dict
from raildeck.kernel.os_compat import (
    atomic_write_bytes,
    reject_symlink_or_foreign_owner,
    set_private_dir,
)
from raildeck.runtime.telemetry.genai_semconv import (
    SPAN_ENVELOPE_FIELDS,
    SPAN_FIELDS,
    SPAN_PAYLOAD_FIELDS,
    FilteredSpan,
    GenAiContentPolicy,
    ScalarValue,
    derive_span_id,
    derive_trace_id,
    filter_event_to_span,
    is_content_capture_enabled,
    otlp_any_value,
    otlp_resource_attributes,
)
from raildeck.runtime.telemetry.otlp_signals import (
    DnsResolver,
    OtelEndpointError,
    build_otlp_logs_payload,
    build_otlp_metrics_payload,
    derive_signal_endpoint,
    parse_signals,
    validate_otlp_endpoint,
)

__all__ = [
    "DEFAULT_CURSOR_FILENAME", "DEFAULT_OTLP_ENDPOINT", "DnsResolver", "FilteredSpan",
    "OtelCursor", "OtelEndpointError", "OtelExportResult", "OtelExporterConfig",
    "OtelExporterStatus", "OtelSender", "OutboxOtelExporter", "SPAN_ENVELOPE_FIELDS",
    "SPAN_FIELDS", "SPAN_PAYLOAD_FIELDS", "ScalarValue", "build_otlp_payload", "derive_span_id",
    "derive_trace_id", "emit_spans_to_otel_sdk", "filter_event_to_span", "is_otel_sdk_available",
    "read_cursor", "validate_otlp_endpoint", "write_cursor",
]

OtelSender = Callable[[str, bytes, dict[str, str], float], tuple[int, str]]
DEFAULT_OTLP_ENDPOINT, DEFAULT_CURSOR_FILENAME = (
    "http://127.0.0.1:4318/v1/traces", "otel_cursor.json",
)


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
    include_genai_semconv: bool = False
    capture_content: bool | None = None
    signals: tuple[str, ...] = ("traces",)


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
    signals_exported: tuple[str, ...] = ("traces",)
    signal_payloads: dict[str, dict[str, Any]] | None = None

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
        with urllib.request.build_opener(_NoRedirectHandler()).open(  # noqa: S310
            req, timeout=timeout_seconds
        ) as resp:
            return int(getattr(resp, "status", 200)), resp.read(1024).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return int(exc.code), str(exc.reason)


def build_otlp_payload(
    spans: Sequence[FilteredSpan],
    *,
    service_name: str = "raildeck",
    include_genai_semconv: bool = False,
) -> dict[str, Any]:
    """Build a pure-stdlib OTLP/HTTP JSON v1 `ExportTraceServiceRequest` payload."""
    otlp_spans: list[dict[str, Any]] = []
    for span in spans:
        span_attrs = [
            {"key": f"raildeck.{k}", "value": otlp_any_value(v)} for k, v in span.attributes
        ]
        if include_genai_semconv:
            span_attrs.extend(
                {"key": k, "value": otlp_any_value(v)} for k, v in span.genai_attributes
            )
        otlp_spans.append({
            "traceId": span.trace_id,
            "spanId": span.span_id,
            "name": span.name,
            "kind": 1,
            "startTimeUnixNano": str(span.start_time_unix_nano),
            "endTimeUnixNano": str(span.end_time_unix_nano),
            "attributes": span_attrs,
            "status": {"code": span.status_code},
        })
    scope = {"name": "raildeck.runtime.telemetry.otel_exporter", "version": __version__}
    return {
        "resourceSpans": [{
            "resource": {"attributes": otlp_resource_attributes(service_name)},
            "scopeSpans": [{"scope": scope, "spans": otlp_spans}],
        }]
    }


def emit_spans_to_otel_sdk(
    spans: Sequence[FilteredSpan], *, include_genai_semconv: bool = False
) -> int:
    """Optionally emit already-filtered spans to `opentelemetry.trace` if SDK is installed."""
    if not spans or not is_otel_sdk_available():
        return 0
    tracer = importlib.import_module("opentelemetry.trace").get_tracer(
        "raildeck.runtime.telemetry.otel_exporter", __version__
    )
    for span in spans:
        attrs: dict[str, ScalarValue] = {f"raildeck.{k}": v for k, v in span.attributes}
        if include_genai_semconv:
            attrs.update(span.genai_attributes)
        with tracer.start_as_current_span(span.name, attributes=attrs):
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
        events_by_type=counts,
        updated_at=str(upd) if isinstance(upd, str) else None,
    )


def write_cursor(cursor_path: Path, cursor: OtelCursor) -> None:
    """Atomically persist `cursor` with private directory and symlink guards."""
    set_private_dir(cursor_path.parent)
    reject_symlink_or_foreign_owner(cursor_path)
    body = (json.dumps(cursor.to_dict(), indent=2, sort_keys=True) + "\n").encode("utf-8")
    atomic_write_bytes(cursor_path, body)


class OutboxOtelExporter:
    """Read-only SQLite outbox exporter producing content-filtered OTLP/HTTP JSON v1 signals."""

    def __init__(
        self,
        db: KernelDatabase | Path | str,
        config: OtelExporterConfig | None = None,
        *,
        redactor: SecretRedactor | None = None,
        sender: OtelSender | None = None,
    ) -> None:
        cfg = OtelExporterConfig() if config is None else config
        self._resolve_dns = sender is None
        self._endpoint = validate_otlp_endpoint(
            cfg.endpoint, allow_loopback=cfg.allow_loopback, resolve_dns=self._resolve_dns
        )
        self._signals, self._config = parse_signals(cfg.signals), cfg
        self._redactor = SecretRedactor() if redactor is None else redactor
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
        rows = self._query_readonly(sql, (c.last_seq, run_id) if run_id is not None else (c.last_seq,))  # noqa: E501
        r0 = rows[0] if rows else None
        return OtelExporterStatus(
            db_path=str(self._db_path), cursor_path=str(self._cursor_path), last_seq=c.last_seq,
            latest_outbox_seq=int(r0["max_seq"]) if r0 and r0["max_seq"] is not None else 0,
            pending_events=int(r0["pending"]) if r0 and r0["pending"] is not None else 0,
            spans_exported_total=c.spans_exported_total, events_by_type=dict(c.events_by_type),
            updated_at=c.updated_at, sdk_available=is_otel_sdk_available(),
        )

    def _send_to(self, endpoint: str, payload: dict[str, Any]) -> tuple[bool, int, str | None]:
        encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        hdrs = {
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": f"rdk/{__version__}",
        }
        try:
            if self._resolve_dns:
                validate_otlp_endpoint(
                    endpoint, allow_loopback=self._config.allow_loopback, resolve_dns=True
                )
            code, resp = self._sender(endpoint, encoded, hdrs, float(self._config.timeout_seconds))
        except OtelEndpointError:
            raise
        except Exception as exc:  # noqa: BLE001
            return False, 0, self._redactor.redact(str(exc))
        ok = 200 <= code < 300
        return ok, code, None if ok else self._redactor.redact(resp[:240])

    def _load_events(self, last_seq: int, run_id: str | None, limit: int) -> list[OutboxEvent]:
        cols = "seq, event_id, run_id, task_id, event_type, actor, payload_json, occurred_at"
        where = "run_id = ? AND seq > ?" if run_id is not None else "seq > ?"
        params: tuple[Any, ...] = (run_id, last_seq, limit) if run_id is not None else (last_seq, limit)  # noqa: E501
        rows = self._query_readonly(
            f"SELECT {cols} FROM outbox WHERE {where} ORDER BY seq ASC LIMIT ?", params
        )
        return [
            OutboxEvent(
                seq=int(r["seq"]), event_id=str(r["event_id"]), run_id=str(r["run_id"]),
                task_id=r["task_id"], event_type=str(r["event_type"]), actor=str(r["actor"]),
                payload=json_loads_dict(str(r["payload_json"])),
                occurred_at=iso_to_dt(str(r["occurred_at"])),
            )
            for r in rows
        ]

    def _build_signal_payloads(
        self,
        active: tuple[str, ...],
        events: Sequence[OutboxEvent],
        spans: Sequence[FilteredSpan],
        capture: bool,
    ) -> dict[str, dict[str, Any]]:
        payloads: dict[str, dict[str, Any]] = {}
        svc = self._config.service_name
        if "traces" in active:
            payloads["traces"] = build_otlp_payload(
                spans, service_name=svc, include_genai_semconv=self._config.include_genai_semconv
            )
        if "metrics" in active:
            payloads["metrics"] = build_otlp_metrics_payload(spans, service_name=svc)
        if "logs" in active:
            payloads["logs"] = build_otlp_logs_payload(
                events, service_name=svc, capture_content=capture, redactor=self._redactor
            )
        return payloads

    def _commit_cursor(
        self, cursor: OtelCursor, counts: Mapping[str, int], max_seq: int, span_count: int
    ) -> None:
        merged = dict(cursor.events_by_type)
        for key, val in counts.items():
            merged[key] = merged.get(key, 0) + val
        write_cursor(
            self._cursor_path,
            OtelCursor(
                last_seq=max_seq,
                spans_exported_total=cursor.spans_exported_total + span_count,
                events_by_type=tuple(sorted(merged.items())),
                updated_at=dt_to_iso(utc_now()),
            ),
        )

    def export_signals(
        self,
        *,
        signals: Sequence[str] | None = None,
        run_id: str | None = None,
        dry_run: bool = False,
        limit: int | None = None,
    ) -> OtelExportResult:
        """Atomically export selected OTLP signals (traces/metrics/logs) before advancing cursor."""
        active = self._signals if signals is None else parse_signals(signals)
        cursor = read_cursor(self._cursor_path)
        lim = max(1, self._config.batch_limit if limit is None else limit)
        capture = (
            is_content_capture_enabled()
            if self._config.capture_content is None
            else bool(self._config.capture_content)
        )
        events = self._load_events(cursor.last_seq, run_id, lim)
        policy = GenAiContentPolicy(capture_content=capture)
        spans = [filter_event_to_span(ev, self._redactor, policy=policy) for ev in events]
        payloads = self._build_signal_payloads(active, events, spans, capture)
        counts: dict[str, int] = {}
        for span in spans:
            counts[span.event_type] = counts.get(span.event_type, 0) + 1
        max_seq = max((s.seq for s in spans), default=cursor.last_seq)
        ok, code, error, sdk_emitted = True, 200, None, 0

        if spans and not dry_run:
            for sig in active:
                url = (
                    self._endpoint
                    if sig == "traces" and active == ("traces",)
                    else derive_signal_endpoint(
                        self._endpoint, sig,
                        allow_loopback=self._config.allow_loopback,
                        resolve_dns=self._resolve_dns,
                    )
                )
                ok, code, error = self._send_to(url, payloads[sig])
                if not ok:
                    break
            if ok:
                sdk_emitted = (
                    emit_spans_to_otel_sdk(
                        spans, include_genai_semconv=self._config.include_genai_semconv
                    )
                    if self._config.use_sdk and "traces" in active
                    else 0
                )
                self._commit_cursor(cursor, counts, max_seq, len(spans))

        return OtelExportResult(
            ok=ok, status_code=code, previous_seq=cursor.last_seq,
            new_seq=max_seq if ok else cursor.last_seq,
            spans_exported=len(spans) if ok else 0, events_by_type=counts if ok else {},
            dry_run=dry_run, endpoint=self._endpoint, cursor_path=str(self._cursor_path),
            otlp_payload=payloads.get("traces", payloads[active[0]]),
            sdk_available=is_otel_sdk_available(), sdk_spans_emitted=sdk_emitted, error=error,
            signals_exported=active if ok else (), signal_payloads=payloads,
        )

    def export_once(
        self, *, run_id: str | None = None, dry_run: bool = False, limit: int | None = None
    ) -> OtelExportResult:
        """Read unexported outbox events, filter to `SPAN_FIELDS`, export OTLP JSON, save cursor."""
        return self.export_signals(
            signals=self._signals, run_id=run_id, dry_run=dry_run, limit=limit
        )
