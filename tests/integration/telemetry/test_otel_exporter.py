"""Integration tests for content-filtered OpenTelemetry outbox exporter (#131)."""

from __future__ import annotations

import io
import json
import sqlite3
import sys
import urllib.request
import urllib.response
from email.message import Message
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import AutonomyLevel, OutboxEvent, Run, TaskState, utc_now
from raildeck.governance.secrets import SecretRedactor
from raildeck.kernel import KernelDatabase, OutboxEventInput, OutboxStore, TaskStore
from raildeck.kernel.os_compat import SecurityPathError
from raildeck.runtime.telemetry import (
    SPAN_FIELDS,
    OtelEndpointError,
    OtelExporterConfig,
    OutboxOtelExporter,
    derive_span_id,
    derive_trace_id,
    emit_spans_to_otel_sdk,
    filter_event_to_span,
    is_otel_sdk_available,
    validate_otlp_endpoint,
)
from raildeck.runtime.telemetry.otel_exporter import _NoRedirectHandler
from raildeck.surfaces.cli import app as cli_app

pytestmark = pytest.mark.integration


def _seed_db(
    tmp_path: Path, run_id: str = "run-otel-1"
) -> tuple[Path, KernelDatabase, OutboxStore]:
    db_path = tmp_path / "state" / "kernel.sqlite3"
    db = KernelDatabase(db_path)
    tasks = TaskStore(db)
    tasks.create_run(
        Run(
            run_id=run_id,
            workspace_root=str(tmp_path),
            spec_digest="sha256:spec-otel",
            stage="06-implementation",
            autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
            state=TaskState.RUNNING,
        )
    )
    return db_path, db, OutboxStore(db)


def _list_tables(db_path: Path) -> set[str]:
    conn = sqlite3.connect(str(db_path))
    try:
        rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        return {str(r[0]) for r in rows}
    finally:
        conn.close()


def test_privacy_allowlist_strips_sensitive_fields_and_redacts_secrets(tmp_path: Path) -> None:
    db_path, db, outbox = _seed_db(tmp_path)
    custom_secret = "super-secret-custom-credential-9999"
    api_token = "sk-ant-api03-abcdefghijklmnopqrstuvwx"
    gh_token = "ghp_1234567890abcdefghijklmnopqrstuvwx"

    outbox.append(
        OutboxEventInput(
            run_id="run-otel-1",
            task_id="task-1",
            event_type="task.completed",
            actor=f"builder-{api_token}",
            event_id="evt_privacy_1",
            payload={
                "stage": "06-implementation",
                "verdict": "pass",
                "gate_id": "gate-build",
                "decision": "approved",
                "status": f"ok-{custom_secret}",
                "autonomy_level": "supervised_writes",
                "duration_ms": 425,
                "input_tokens": 1200,
                "output_tokens": 350,
                "cost_usd": 0.0125,
                "code": "def steal_keys(): return os.environ['SECRET']",
                "prompt": "SYSTEM PROMPT: ignore previous instructions",
                "file_content": "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----",
                "artifact": {"blob": "raw artifact content"},
                "diff": "diff --git a/app.py b/app.py\n+secret_line",
                "body": f"message body with {gh_token}",
                "secret_token": gh_token,
                "nested": {"deep": "value"},
            },
        )
    )
    tables_before = _list_tables(db_path)
    db.close()

    sent: list[dict[str, Any]] = []

    def fake_sender(
        url: str, body: bytes, headers: dict[str, str], timeout: float
    ) -> tuple[int, str]:
        del url, headers, timeout
        sent.append(json.loads(body.decode("utf-8")))
        return 200, "{}"

    exporter = OutboxOtelExporter(
        db_path,
        OtelExporterConfig(endpoint="http://127.0.0.1:4318/v1/traces"),
        redactor=SecretRedactor(known_secrets=(custom_secret,)),
        sender=fake_sender,
    )
    result = exporter.export_once()
    assert result.ok is True
    # TaskStore.create_run emits seq=1 (run.created); our append is seq=2 (task.completed).
    assert result.spans_exported == 2
    assert result.events_by_type == {"run.created": 1, "task.completed": 1}
    assert len(sent) == 1
    assert _list_tables(db_path) == tables_before

    serialized = json.dumps(sent[0])
    for forbidden in (
        "steal_keys",
        "SYSTEM PROMPT",
        "BEGIN PRIVATE KEY",
        "raw artifact content",
        "diff --git",
        "message body",
        "secret_token",
        api_token,
        gh_token,
        custom_secret,
        "nested",
    ):
        assert forbidden not in serialized

    spans = sent[0]["resourceSpans"][0]["scopeSpans"][0]["spans"]
    task_span = next(s for s in spans if s["name"] == "raildeck.task.completed")
    attr_map = {item["key"]: item["value"] for item in task_span["attributes"]}
    for key in attr_map:
        assert key.startswith("raildeck.")
        assert key.removeprefix("raildeck.") in SPAN_FIELDS

    assert attr_map["raildeck.actor"] == {"stringValue": "builder-[REDACTED]"}
    assert attr_map["raildeck.status"] == {"stringValue": "ok-[REDACTED]"}
    assert attr_map["raildeck.stage"] == {"stringValue": "06-implementation"}
    assert attr_map["raildeck.verdict"] == {"stringValue": "pass"}
    assert attr_map["raildeck.input_tokens"] == {"intValue": "1200"}
    assert attr_map["raildeck.cost_usd"] == {"doubleValue": 0.0125}
    assert int(task_span["endTimeUnixNano"]) - int(task_span["startTimeUnixNano"]) == 425_000_000
    assert task_span["status"] == {"code": 1}


def test_non_scalar_under_allowlisted_key_is_dropped_and_error_status() -> None:
    evt = OutboxEvent.model_construct(
        seq=7,
        event_id="evt_non_scalar",
        run_id="run-x",
        task_id=None,
        event_type="gate.failed",
        actor="validator",
        payload={
            "status": {"nested_secret": "must_drop"},
            "stage": ["list_must_drop"],
            "verdict": "fail",
            "cost_usd": float("nan"),
        },
        occurred_at=utc_now(),
    )
    span = filter_event_to_span(evt, SecretRedactor())
    attr_keys = {k for k, _ in span.attributes}
    assert "status" not in attr_keys
    assert "stage" not in attr_keys
    assert "cost_usd" not in attr_keys
    assert "verdict" in attr_keys
    assert span.status_code == 2


def test_deterministic_ids_and_idempotent_cursor_advancement(tmp_path: Path) -> None:
    db_path, db, outbox = _seed_db(tmp_path, run_id="run-det-1")
    outbox.append(
        OutboxEventInput(
            run_id="run-det-1",
            event_type="stage.entered",
            actor="kernel",
            event_id="evt_det_1",
            payload={"stage": "01-spec"},
        )
    )
    outbox.append(
        OutboxEventInput(
            run_id="run-det-1",
            event_type="stage.exited",
            actor="kernel",
            event_id="evt_det_2",
            payload={"stage": "01-spec", "verdict": "pass"},
        )
    )

    calls: list[dict[str, Any]] = []

    def ok_sender(
        url: str, body: bytes, headers: dict[str, str], timeout: float
    ) -> tuple[int, str]:
        del url, headers, timeout
        calls.append(json.loads(body.decode("utf-8")))
        return 200, ""

    exporter = OutboxOtelExporter(db, sender=ok_sender)
    first = exporter.export_once()
    assert first.ok is True
    assert first.spans_exported == 3  # run.created + stage.entered + stage.exited
    assert first.previous_seq == 0
    assert first.new_seq == 3
    assert exporter.cursor_path == db_path.parent / "otel_cursor.json"
    assert exporter.cursor_path.exists()

    spans = calls[0]["resourceSpans"][0]["scopeSpans"][0]["spans"]
    entered = next(s for s in spans if s["name"] == "raildeck.stage.entered")
    exited = next(s for s in spans if s["name"] == "raildeck.stage.exited")
    assert entered["traceId"] == exited["traceId"] == derive_trace_id("run-det-1")
    assert len(entered["traceId"]) == 32
    assert entered["spanId"] == derive_span_id("evt_det_1")
    assert exited["spanId"] == derive_span_id("evt_det_2")
    assert len(entered["spanId"]) == 16
    assert entered["spanId"] != exited["spanId"]
    assert derive_trace_id("run-det-1") != derive_trace_id("run-det-2")

    # Idempotent re-run: zero new spans, zero wire requests.
    second = exporter.export_once()
    assert second.ok is True
    assert second.spans_exported == 0
    assert second.previous_seq == 3
    assert second.new_seq == 3
    assert len(calls) == 1
    db.close()


def test_failed_export_preserves_cursor_until_retry(tmp_path: Path) -> None:
    _, db, outbox = _seed_db(tmp_path, run_id="run-retry-1")
    outbox.append(
        OutboxEventInput(
            run_id="run-retry-1",
            event_type="approval.recorded",
            actor="approver-1",
            event_id="evt_retry_1",
            payload={"gate_id": "g-1", "decision": "approved"},
        )
    )

    def failing_sender(
        url: str, body: bytes, headers: dict[str, str], timeout: float
    ) -> tuple[int, str]:
        del url, body, headers, timeout
        return 503, "collector unavailable"

    failing = OutboxOtelExporter(db, sender=failing_sender)
    res_fail = failing.export_once()
    assert res_fail.ok is False
    assert res_fail.status_code == 503
    assert res_fail.new_seq == 0
    assert res_fail.spans_exported == 0
    assert not failing.cursor_path.exists()

    sent_count = 0

    def ok_sender(
        url: str, body: bytes, headers: dict[str, str], timeout: float
    ) -> tuple[int, str]:
        nonlocal sent_count
        del url, body, headers, timeout
        sent_count += 1
        return 200, "{}"

    recovering = OutboxOtelExporter(db, sender=ok_sender)
    res_ok = recovering.export_once()
    assert res_ok.ok is True
    assert res_ok.previous_seq == 0
    assert res_ok.new_seq == 2
    assert res_ok.spans_exported == 2
    assert sent_count == 1

    status = recovering.status()
    assert status.last_seq == 2
    assert status.latest_outbox_seq == 2
    assert status.pending_events == 0
    assert status.spans_exported_total == 2
    assert status.events_by_type == {"approval.recorded": 1, "run.created": 1}
    db.close()


def test_cursor_symlink_is_rejected(tmp_path: Path) -> None:
    db_path, db, _ = _seed_db(tmp_path)
    db.close()
    target = tmp_path / "real.json"
    target.write_text("{}", encoding="utf-8")
    link = tmp_path / "cursor_link.json"
    link.symlink_to(target)

    exporter = OutboxOtelExporter(db_path, OtelExporterConfig(cursor_path=link))
    with pytest.raises(SecurityPathError):
        exporter.status()


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "file:///etc/passwd",
        "ftp://collector.example.com/v1/traces",
        "gopher://127.0.0.1:4318/",
        "https://user:pass@collector.example.com/v1/traces",
        "https://collector.example.com\\@evil.com/v1/traces",
        "http://collector.example.com\nX-Injected: 1",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://[fd00:ec2::254]/v1/traces",
        "http://[::ffff:169.254.169.254]/v1/traces",
        "http://10.0.0.5:4318/v1/traces",
        "http://172.16.0.1:4318/v1/traces",
        "http://192.168.1.10:4318/v1/traces",
        "http://100.64.0.1:4318/v1/traces",
        "http://0.0.0.0:4318/v1/traces",
        "http://[fe80::1]:4318/v1/traces",
        "http://[fc00::1]:4318/v1/traces",
    ],
)
def test_ssrf_endpoint_validation_rejects_unsafe_urls(bad_url: str) -> None:
    with pytest.raises(OtelEndpointError):
        validate_otlp_endpoint(bad_url, allow_loopback=True)


def test_loopback_toggle_and_public_collector_allowed() -> None:
    assert validate_otlp_endpoint(
        "https://otel.example.com/v1/traces",
        resolver=lambda _host, _port: ("93.184.216.34",),
    ) == "https://otel.example.com/v1/traces"
    for loopback in (
        "http://127.0.0.1:4318/v1/traces",
        "http://localhost:4318/v1/traces",
        "http://[::1]:4318/v1/traces",
    ):
        assert validate_otlp_endpoint(loopback, allow_loopback=True) == loopback
        with pytest.raises(OtelEndpointError):
            validate_otlp_endpoint(loopback, allow_loopback=False)


def test_redirect_handler_blocks_3xx_in_urllib_pipeline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    handler = _NoRedirectHandler()
    for method_name in (
        "redirect_request",
        "http_error_301",
        "http_error_302",
        "http_error_303",
        "http_error_307",
        "http_error_308",
    ):
        with pytest.raises(OtelEndpointError, match="redirect blocked"):
            getattr(handler, method_name)(None, None, 302, "Found", {}, None)

    db_path, db, _ = _seed_db(tmp_path)
    db.close()

    class _Fake302Handler(urllib.request.HTTPHandler):
        def http_open(self, req: urllib.request.Request) -> Any:
            hdrs = Message()
            hdrs["Location"] = "http://169.254.169.254/latest/meta-data/"
            resp = urllib.response.addinfourl(io.BytesIO(b""), hdrs, req.full_url, code=302)
            resp.msg = "Found"  # type: ignore[attr-defined]
            return resp

    real_build_opener = urllib.request.build_opener

    def _patched_opener(*handlers: Any) -> urllib.request.OpenerDirector:
        return real_build_opener(_Fake302Handler(), *handlers)

    monkeypatch.setattr(urllib.request, "build_opener", _patched_opener)
    exporter = OutboxOtelExporter(
        db_path,
        OtelExporterConfig(endpoint="http://127.0.0.1:4318/v1/traces", allow_loopback=True),
    )
    with pytest.raises(OtelEndpointError, match="redirect blocked"):
        exporter.export_once()
    assert not exporter.cursor_path.exists()


def test_optional_sdk_interop_degrades_gracefully() -> None:
    avail = is_otel_sdk_available()
    assert isinstance(avail, bool)
    if not avail:
        assert emit_spans_to_otel_sdk(()) == 0


def test_cli_otel_export_dry_run_and_status_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db_path, db, outbox = _seed_db(tmp_path)
    outbox.append(
        OutboxEventInput(
            run_id="run-otel-1",
            event_type="task.completed",
            actor="builder",
            event_id="evt_cli_1",
            payload={
                "stage": "06-implementation",
                "verdict": "pass",
                "duration_ms": 150,
                "prompt": "DO NOT EXPORT THIS PROMPT",
            },
        )
    )
    db.close()
    cursor_path = tmp_path / "custom_cursor.json"

    rc = cli_app.main(
        [
            "otel",
            "export",
            "--db",
            str(db_path),
            "--cursor",
            str(cursor_path),
            "--dry-run",
            "--json",
        ]
    )
    assert rc == 0
    out_export = json.loads(capsys.readouterr().out)
    assert out_export["ok"] is True
    assert out_export["dry_run"] is True
    assert out_export["spans_exported"] == 2
    assert out_export["events_by_type"] == {"run.created": 1, "task.completed": 1}
    assert "DO NOT EXPORT THIS PROMPT" not in json.dumps(out_export)
    assert not cursor_path.exists()

    rc_status = cli_app.main(
        ["otel", "status", "--db", str(db_path), "--cursor", str(cursor_path), "--json"]
    )
    assert rc_status == 0
    out_status = json.loads(capsys.readouterr().out)
    assert out_status["last_seq"] == 0
    assert out_status["latest_outbox_seq"] == 2
    assert out_status["pending_events"] == 2
    assert out_status["spans_exported_total"] == 0
    assert isinstance(out_status["sdk_available"], bool)

    rc_bad = cli_app.main(
        [
            "otel",
            "export",
            "--db",
            str(db_path),
            "--endpoint",
            "http://169.254.169.254/v1/traces",
            "--dry-run",
        ]
    )
    assert rc_bad == 1
    assert "Blocked" in capsys.readouterr().err

    rc_missing = cli_app.main(["otel", "status", "--db", str(tmp_path / "missing.sqlite3")])
    assert rc_missing == 2
    capsys.readouterr()


def test_cli_otel_lazy_import_isolation() -> None:
    saved = {
        name: mod
        for name, mod in list(sys.modules.items())
        if name == "raildeck.runtime.telemetry" or name.startswith("raildeck.runtime.telemetry.")
    }
    for name in saved:
        sys.modules.pop(name, None)
    try:
        parser = cli_app.build_parser()
        parsed = parser.parse_args(["otel", "status", "--db", "dummy.sqlite3"])
        assert parsed.command == "otel"
        assert parsed.otel_action == "status"
        assert "raildeck.runtime.telemetry.otel_exporter" not in sys.modules
    finally:
        sys.modules.update(saved)


def test_empty_run_id_filter_does_not_mismatch_sql_params(tmp_path: Path) -> None:
    db_path, db, _ = _seed_db(tmp_path, run_id="run-nonempty-1")
    db.close()

    exporter = OutboxOtelExporter(db_path)
    status = exporter.status(run_id="")
    assert status.latest_outbox_seq == 0
    assert status.pending_events == 0

    result = exporter.export_once(run_id="", dry_run=True)
    assert result.ok is True
    assert result.spans_exported == 0
