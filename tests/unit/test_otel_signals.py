"""Unit tests for OTel GenAI SemConv, OTLP metrics/logs, async streamer, and CLI watch."""

from __future__ import annotations

import ast
import asyncio
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import AutonomyLevel, OutboxEvent, Run, TaskState
from raildeck.governance.secrets import SecretRedactor
from raildeck.kernel import KernelDatabase, OutboxEventInput, OutboxStore, TaskStore
from raildeck.runtime.telemetry import (
    CAPTURE_CONTENT_ENV_VAR,
    GENAI_DURATION_BUCKETS_SECONDS,
    SPAN_FIELDS,
    GenAiContentPolicy,
    OtelEndpointError,
    OtelExporterConfig,
    OutboxOtelExporter,
    OutboxOtelStreamer,
    StreamerConfig,
    build_otlp_logs_payload,
    build_otlp_metrics_payload,
    build_otlp_payload,
    derive_signal_endpoint,
    derive_span_id,
    derive_trace_id,
    filter_event_to_span,
    infer_genai_operation,
    is_content_capture_enabled,
    map_event_to_genai_attributes,
    parse_signals,
)
from raildeck.surfaces.cli import app as cli_app

pytestmark = pytest.mark.unit


def _make_event(
    *,
    seq: int = 1,
    event_id: str = "evt-1",
    run_id: str = "run-1",
    event_type: str = "llm.completed",
    actor: str = "builder-agent",
    payload: dict[str, Any] | None = None,
    task_id: str | None = "task-1",
) -> OutboxEvent:
    return OutboxEvent.model_construct(
        seq=seq,
        event_id=event_id,
        run_id=run_id,
        task_id=task_id,
        event_type=event_type,
        actor=actor,
        payload=payload or {},
        occurred_at=datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC),
    )


def _seed_db(
    tmp_path: Path, run_id: str = "run-signals-1"
) -> tuple[Path, KernelDatabase, OutboxStore]:
    db_path = tmp_path / "state" / "kernel.sqlite3"
    db = KernelDatabase(db_path)
    TaskStore(db).create_run(
        Run(
            run_id=run_id,
            workspace_root=str(tmp_path),
            spec_digest="sha256:spec-signals",
            stage="06-implementation",
            autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
            state=TaskState.RUNNING,
        )
    )
    return db_path, db, OutboxStore(db)


def test_genai_semconv_maps_standard_attributes_and_error_types() -> None:
    redactor = SecretRedactor(known_secrets=("my-custom-secret-42",))
    evt = _make_event(
        event_type="llm.response",
        actor="coder-my-custom-secret-42",
        payload={
            "model": "claude-3-7-sonnet",
            "input_tokens": 1200,
            "output_tokens": 350,
            "verdict": "fail",
            "prompt": "SECRET PROMPT DO NOT LEAK",
            "completion": "SECRET COMPLETION DO NOT LEAK",
        },
    )
    attrs = dict(map_event_to_genai_attributes(evt, redactor))
    assert attrs["gen_ai.operation.name"] == "chat"
    assert attrs["gen_ai.provider.name"] == "anthropic"
    assert attrs["gen_ai.request.model"] == "claude-3-7-sonnet"
    assert attrs["gen_ai.usage.input_tokens"] == 1200
    assert attrs["gen_ai.usage.output_tokens"] == 350
    assert attrs["gen_ai.agent.name"] == "coder-[REDACTED]"
    assert attrs["error.type"] == "validation_failed"
    assert "gen_ai.input.messages" not in attrs
    assert "gen_ai.output.messages" not in attrs

    assert infer_genai_operation("tool.executed") == "execute_tool"
    assert infer_genai_operation("mcp.call") == "execute_tool"
    assert infer_genai_operation("embeddings.batch") == "embeddings"
    assert infer_genai_operation("task.completed") == "invoke_agent"
    assert (
        infer_genai_operation("custom.op", {"operation": "generate_content"}) == "generate_content"
    )

    # Passing event has no error.type; exit_code != 0 derives error.type.
    ok_attrs = dict(
        map_event_to_genai_attributes(
            _make_event(payload={"model": "gpt-4o", "verdict": "pass"}), redactor
        )
    )
    assert ok_attrs["gen_ai.provider.name"] == "openai"
    assert "error.type" not in ok_attrs

    exit_attrs = dict(
        map_event_to_genai_attributes(
            _make_event(payload={"model": "gemini-2.5-pro", "exit_code": 137}), redactor
        )
    )
    assert exit_attrs["gen_ai.provider.name"] == "google"
    assert exit_attrs["error.type"] == "exit_code_137"


def test_opt_in_content_policy_defaults_off_and_redacts_when_enabled() -> None:
    assert is_content_capture_enabled({}) is False
    assert is_content_capture_enabled({CAPTURE_CONTENT_ENV_VAR: "false"}) is False
    assert is_content_capture_enabled({CAPTURE_CONTENT_ENV_VAR: "0"}) is False
    assert is_content_capture_enabled({CAPTURE_CONTENT_ENV_VAR: "off"}) is False
    assert is_content_capture_enabled({CAPTURE_CONTENT_ENV_VAR: "true"}) is True
    assert is_content_capture_enabled({CAPTURE_CONTENT_ENV_VAR: "1"}) is True
    assert is_content_capture_enabled({CAPTURE_CONTENT_ENV_VAR: "content_only"}) is True

    api_key = "sk-ant-api03-abcdefghijklmnopqrstuvwx"
    gh_tok = "ghp_1234567890abcdefghijklmnopqrstuvwx"
    evt = _make_event(
        payload={
            "model": "claude-3-7-sonnet",
            "prompt": f"Use key {api_key} to call API",
            "completion": f"Token is {gh_tok}",
            "system_instructions": "Be safe",
        }
    )
    redactor = SecretRedactor()

    off_policy = GenAiContentPolicy(capture_content=False)
    off_attrs = dict(map_event_to_genai_attributes(evt, redactor, policy=off_policy))
    assert "gen_ai.input.messages" not in off_attrs
    assert "gen_ai.output.messages" not in off_attrs

    on_policy = GenAiContentPolicy.from_env({CAPTURE_CONTENT_ENV_VAR: "true"})
    assert on_policy.capture_content is True
    on_attrs = dict(map_event_to_genai_attributes(evt, redactor, policy=on_policy))
    assert api_key not in str(on_attrs["gen_ai.input.messages"])
    assert "[REDACTED]" in str(on_attrs["gen_ai.input.messages"])
    assert gh_tok not in str(on_attrs["gen_ai.output.messages"])
    assert "[REDACTED]" in str(on_attrs["gen_ai.output.messages"])
    assert on_attrs["gen_ai.system_instructions"] == "Be safe"


def test_build_otlp_payload_preserves_backward_compat_and_supports_genai_opt_in() -> None:
    evt = _make_event(
        payload={
            "stage": "06-implementation",
            "model": "claude-3-7-sonnet",
            "input_tokens": 500,
            "output_tokens": 120,
            "verdict": "pass",
        }
    )
    span = filter_event_to_span(evt, SecretRedactor())

    # Default: strictly raildeck.* SPAN_FIELDS (100% backward compatible).
    default_payload = build_otlp_payload([span])
    default_span = default_payload["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
    default_keys = {a["key"] for a in default_span["attributes"]}
    assert all(
        k.startswith("raildeck.") and k.removeprefix("raildeck.") in SPAN_FIELDS
        for k in default_keys
    )

    # Enriched: includes standard gen_ai.* attributes alongside raildeck.*.
    genai_payload = build_otlp_payload([span], include_genai_semconv=True)
    genai_attrs = {
        a["key"]: a["value"]
        for a in genai_payload["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["attributes"]
    }
    assert genai_attrs["raildeck.stage"] == {"stringValue": "06-implementation"}
    assert genai_attrs["gen_ai.operation.name"] == {"stringValue": "chat"}
    assert genai_attrs["gen_ai.provider.name"] == {"stringValue": "anthropic"}
    assert genai_attrs["gen_ai.request.model"] == {"stringValue": "claude-3-7-sonnet"}
    assert genai_attrs["gen_ai.usage.input_tokens"] == {"intValue": "500"}
    assert genai_attrs["gen_ai.usage.output_tokens"] == {"intValue": "120"}


def test_build_otlp_metrics_payload_schema_and_honest_unpriced_cost() -> None:
    redactor = SecretRedactor()
    priced_span = filter_event_to_span(
        _make_event(
            seq=1,
            event_id="evt-m1",
            event_type="llm.completed",
            payload={
                "model": "claude-3-7-sonnet",
                "duration_ms": 250,
                "input_tokens": 1000,
                "output_tokens": 200,
                "cost_usd": 0.0125,
            },
        ),
        redactor,
    )
    unpriced_span = filter_event_to_span(
        _make_event(
            seq=2,
            event_id="evt-m2",
            event_type="task.completed",
            payload={"duration_ms": 50},
        ),
        redactor,
    )

    payload = build_otlp_metrics_payload([priced_span, unpriced_span], service_name="raildeck-test")
    scope_metrics = payload["resourceMetrics"][0]["scopeMetrics"][0]
    by_name = {m["name"]: m for m in scope_metrics["metrics"]}
    assert set(by_name) == {
        "gen_ai.client.token.usage",
        "gen_ai.client.operation.duration",
        "raildeck.events.total",
        "raildeck.cost.usd",
    }

    token_pts = by_name["gen_ai.client.token.usage"]["sum"]["dataPoints"]
    tok_map: dict[str, int] = {}
    for pt in token_pts:
        pt_attrs = {a["key"]: a["value"]["stringValue"] for a in pt["attributes"]}
        tok_map[pt_attrs["gen_ai.token.type"]] = int(pt["asInt"])
    assert tok_map == {"input": 1000, "output": 200}

    hist = by_name["gen_ai.client.operation.duration"]["histogram"]
    assert hist["aggregationTemporality"] == 1
    for pt in hist["dataPoints"]:
        assert pt["explicitBounds"] == list(GENAI_DURATION_BUCKETS_SECONDS)
        assert len(pt["bucketCounts"]) == len(GENAI_DURATION_BUCKETS_SECONDS) + 1
        assert sum(int(c) for c in pt["bucketCounts"]) == int(pt["count"])

    ev_pts = by_name["raildeck.events.total"]["sum"]["dataPoints"]
    ev_counts = {
        pt["attributes"][0]["value"]["stringValue"]: int(pt["asInt"]) for pt in ev_pts
    }
    assert ev_counts == {"llm.completed": 1, "task.completed": 1}

    cost_pts = by_name["raildeck.cost.usd"]["sum"]["dataPoints"]
    assert len(cost_pts) == 1
    assert cost_pts[0]["asDouble"] == pytest.approx(0.0125)

    # Purely unpriced events MUST omit raildeck.cost.usd (never fabricating $0).
    unpriced_payload = build_otlp_metrics_payload([unpriced_span])
    unpriced_names = {
        m["name"] for m in unpriced_payload["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
    }
    assert "raildeck.cost.usd" not in unpriced_names
    assert "raildeck.events.total" in unpriced_names


def test_build_otlp_logs_payload_correlation_and_opt_in_content_redaction() -> None:
    secret_tok = "sk-ant-api03-secretsecretsecretsecret"
    evt = _make_event(
        seq=5,
        event_id="evt-log-5",
        run_id="run-log-1",
        event_type="gate.failed",
        payload={
            "verdict": "fail",
            "model": "claude-3-7-sonnet",
            "prompt": f"Inspect {secret_tok}",
        },
    )

    # Default capture_content=False -> zero prompt text in body or attributes.
    logs_off = build_otlp_logs_payload([evt], service_name="raildeck")
    rec_off = logs_off["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
    assert rec_off["eventName"] == "raildeck.gate.failed"
    assert rec_off["traceId"] == derive_trace_id("run-log-1")
    assert rec_off["spanId"] == derive_span_id("evt-log-5")
    assert rec_off["severityNumber"] == 17
    assert rec_off["severityText"] == "ERROR"
    assert rec_off["body"] == {"stringValue": "raildeck.gate.failed"}
    attr_off = {a["key"]: a["value"] for a in rec_off["attributes"]}
    assert attr_off["event.name"] == {"stringValue": "raildeck.gate.failed"}
    assert attr_off["error.type"] == {"stringValue": "validation_failed"}
    assert "Inspect" not in json.dumps(logs_off)
    assert secret_tok not in json.dumps(logs_off)

    # Explicit capture_content=True -> redacted content present, raw secret scrubbed.
    logs_on = build_otlp_logs_payload([evt], capture_content=True)
    rec_on = logs_on["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
    serialized = json.dumps(logs_on)
    assert secret_tok not in serialized
    assert "[REDACTED]" in serialized
    assert "kvlistValue" in rec_on["body"]


def test_endpoint_derivation_and_ssrf_guards() -> None:
    assert (
        derive_signal_endpoint("http://127.0.0.1:4318/v1/traces", "metrics")
        == "http://127.0.0.1:4318/v1/metrics"
    )
    assert (
        derive_signal_endpoint("http://127.0.0.1:4318/v1/traces", "logs")
        == "http://127.0.0.1:4318/v1/logs"
    )
    assert (
        derive_signal_endpoint("http://127.0.0.1:4318", "traces")
        == "http://127.0.0.1:4318/v1/traces"
    )
    assert (
        derive_signal_endpoint("http://localhost:4318/collector/v1", "metrics")
        == "http://localhost:4318/collector/v1/metrics"
    )
    assert (
        derive_signal_endpoint("http://localhost:4318/collector/v1/traces", "logs")
        == "http://localhost:4318/collector/v1/logs"
    )

    with pytest.raises(OtelEndpointError):
        derive_signal_endpoint("http://169.254.169.254/v1/traces", "metrics")
    with pytest.raises(OtelEndpointError):
        derive_signal_endpoint("http://127.0.0.1:4318/v1/traces", "logs", allow_loopback=False)
    with pytest.raises(ValueError, match="Unsupported OTLP signal"):
        derive_signal_endpoint("http://127.0.0.1:4318/v1/traces", "profiles")

    assert parse_signals("traces, metrics, logs, traces") == ("traces", "metrics", "logs")
    with pytest.raises(ValueError, match="Unsupported OTLP signal"):
        parse_signals("traces,bogus")
    with pytest.raises(ValueError, match="At least one"):
        parse_signals(" , ")


def test_atomic_multi_signal_export_does_not_advance_cursor_on_partial_failure(
    tmp_path: Path,
) -> None:
    _, db, outbox = _seed_db(tmp_path)
    outbox.append(
        OutboxEventInput(
            run_id="run-signals-1",
            event_type="llm.completed",
            actor="builder",
            payload={"model": "claude-3-7-sonnet", "input_tokens": 100, "output_tokens": 50},
        )
    )

    urls_hit: list[str] = []

    def fail_on_metrics(
        url: str, body: bytes, headers: dict[str, str], timeout: float
    ) -> tuple[int, str]:
        del body, headers, timeout
        urls_hit.append(url)
        return (503, "metrics down") if url.endswith("/v1/metrics") else (200, "{}")

    cfg = OtelExporterConfig(
        endpoint="http://127.0.0.1:4318/v1/traces",
        include_genai_semconv=True,
        signals=("traces", "metrics", "logs"),
    )
    exporter = OutboxOtelExporter(db, cfg, sender=fail_on_metrics)
    failed = exporter.export_signals(signals=("traces", "metrics", "logs"))
    assert failed.ok is False
    assert failed.status_code == 503
    assert failed.new_seq == 0
    assert not exporter.cursor_path.exists()
    assert urls_hit == [
        "http://127.0.0.1:4318/v1/traces",
        "http://127.0.0.1:4318/v1/metrics",
    ]

    ok_urls: list[str] = []

    def ok_sender(
        url: str, body: bytes, headers: dict[str, str], timeout: float
    ) -> tuple[int, str]:
        del body, headers, timeout
        ok_urls.append(url)
        return 200, "{}"

    exporter_ok = OutboxOtelExporter(db, cfg, sender=ok_sender)
    res = exporter_ok.export_signals(signals=("traces", "metrics", "logs"))
    assert res.ok is True
    assert res.new_seq == 2
    assert res.signals_exported == ("traces", "metrics", "logs")
    assert ok_urls == [
        "http://127.0.0.1:4318/v1/traces",
        "http://127.0.0.1:4318/v1/metrics",
        "http://127.0.0.1:4318/v1/logs",
    ]
    db.close()


@pytest.mark.asyncio
async def test_async_streamer_live_batching_backoff_and_graceful_shutdown(
    tmp_path: Path,
) -> None:
    _, db, outbox = _seed_db(tmp_path, run_id="run-stream-1")
    attempt = 0

    def flaky_sender(
        url: str, body: bytes, headers: dict[str, str], timeout: float
    ) -> tuple[int, str]:
        nonlocal attempt
        del url, body, headers, timeout
        attempt += 1
        # Fail first 2 cycles, succeed thereafter.
        if attempt <= 2:
            return 503, "transient collector error"
        return 200, "{}"

    exporter = OutboxOtelExporter(
        db,
        OtelExporterConfig(endpoint="http://127.0.0.1:4318/v1/traces", include_genai_semconv=True),
        sender=flaky_sender,
    )
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)
        if len(sleeps) == 3:
            outbox.append(
                OutboxEventInput(
                    run_id="run-stream-1",
                    event_type="task.completed",
                    actor="builder",
                    payload={"duration_ms": 120, "input_tokens": 50},
                )
            )

    streamer = OutboxOtelStreamer(
        exporter,
        StreamerConfig(
            poll_interval_seconds=0.5,
            backoff_base_seconds=1.0,
            backoff_cap_seconds=4.0,
            signals=("traces", "metrics", "logs"),
            max_cycles=4,
        ),
        sleep_fn=fake_sleep,
    )
    stats = await streamer.run()
    assert stats.cycles == 4
    assert stats.total_failures == 2
    assert stats.consecutive_failures == 0
    assert stats.batches_exported == 2
    assert stats.spans_exported == 2  # run.created + task.completed
    assert stats.last_seq == 2
    # Backoff: 1.0 (fail #1), 2.0 (fail #2), then 0.5 (recovered poll interval).
    assert sleeps == [1.0, 2.0, 0.5]

    # Graceful stop_event interrupts sleep immediately.
    stop_event = asyncio.Event()

    async def cancel_soon() -> None:
        await asyncio.sleep(0.02)
        stop_event.set()

    long_streamer = OutboxOtelStreamer(
        exporter,
        StreamerConfig(poll_interval_seconds=60.0, signals=("traces",)),
    )
    canceller = asyncio.create_task(cancel_soon())
    stop_stats = await long_streamer.run(stop_event=stop_event)
    await canceller
    assert stop_stats.cycles == 1
    assert stop_stats.consecutive_failures == 0
    db.close()


def test_streamer_module_has_zero_blocking_time_sleep() -> None:
    src = Path(__file__).resolve().parents[2] / "src/raildeck/runtime/telemetry/streamer.py"
    tree = ast.parse(src.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all(alias.name != "time" for alias in node.names)
        if isinstance(node, ast.ImportFrom):
            assert node.module != "time"


def test_cli_export_signals_and_watch_max_cycles(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db_path, db, outbox = _seed_db(tmp_path, run_id="run-cli-sig")
    outbox.append(
        OutboxEventInput(
            run_id="run-cli-sig",
            event_type="llm.completed",
            actor="builder",
            payload={
                "model": "claude-3-7-sonnet",
                "duration_ms": 180,
                "input_tokens": 300,
                "output_tokens": 90,
                "cost_usd": 0.004,
                "prompt": "CLI_SECRET_PROMPT_DO_NOT_LEAK",
            },
        )
    )
    db.close()
    cursor_path = tmp_path / "sig_cursor.json"

    rc = cli_app.main(
        [
            "otel",
            "export",
            "--db",
            str(db_path),
            "--cursor",
            str(cursor_path),
            "--signals",
            "traces,metrics,logs",
            "--genai-semconv",
            "--dry-run",
            "--json",
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert out["signals_exported"] == ["traces", "metrics", "logs"]
    assert set(out["signal_payloads"]) == {"traces", "metrics", "logs"}
    assert "CLI_SECRET_PROMPT_DO_NOT_LEAK" not in json.dumps(out)
    assert not cursor_path.exists()

    rc_bad_sig = cli_app.main(
        ["otel", "export", "--db", str(db_path), "--signals", "invalid", "--dry-run"]
    )
    assert rc_bad_sig == 1
    assert "Unsupported OTLP signal" in capsys.readouterr().err

    rc_watch = cli_app.main(
        [
            "otel",
            "watch",
            "--db",
            str(db_path),
            "--cursor",
            str(cursor_path),
            "--signals",
            "traces,metrics,logs",
            "--interval",
            "0.01",
            "--max-cycles",
            "2",
            "--dry-run",
            "--json",
        ]
    )
    assert rc_watch == 0
    watch_out = json.loads(capsys.readouterr().out)
    assert watch_out["cycles"] == 2
    assert watch_out["consecutive_failures"] == 0
    assert watch_out["signals"] == ["traces", "metrics", "logs"]

    rc_missing = cli_app.main(["otel", "watch", "--db", str(tmp_path / "no_such.sqlite3")])
    assert rc_missing == 2
    capsys.readouterr()


def test_cli_otel_watch_preserves_lazy_import_isolation() -> None:
    saved = {
        name: mod
        for name, mod in list(sys.modules.items())
        if name == "raildeck.runtime.telemetry" or name.startswith("raildeck.runtime.telemetry.")
    }
    for name in saved:
        sys.modules.pop(name, None)
    try:
        parser = cli_app.build_parser()
        parsed = parser.parse_args(["otel", "watch", "--db", "dummy.sqlite3", "--max-cycles", "1"])
        assert parsed.command == "otel"
        assert parsed.otel_action == "watch"
        assert "raildeck.runtime.telemetry.streamer" not in sys.modules
        assert "raildeck.runtime.telemetry.otlp_signals" not in sys.modules
    finally:
        sys.modules.update(saved)
