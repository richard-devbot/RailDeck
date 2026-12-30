"""Unit tests for PR #23 read-only Studio Hub APIs (Evals, Red-Team, OTel, Guard, Sandbox)."""

from __future__ import annotations

import asyncio
import json
import subprocess
from datetime import timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    EvidenceAuthority,
    EvidenceRecord,
    IsolationTier,
    Run,
    Task,
    TaskState,
    utc_now,
)
from raildeck.kernel.attestation import build_flight_recorder_bundle
from raildeck.kernel.ed25519 import Ed25519KeyPair
from raildeck.kernel.evals import EvalCaseTrial, EvalLedger, EvalRunRecord
from raildeck.kernel.evidence import AccessScope, EvidenceStore
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore
from raildeck.kernel.tasks import TaskStore
from raildeck.runtime.redteam._probe_catalog import DEFAULT_CANARY_SECRET
from raildeck.runtime.redteam.shadow import (
    GoldAttestationSeal,
    _issue_gold_seal,
    _SealInputs,
    _ShadowHandles,
)
from raildeck.surfaces.cli.guard_cmd import GuardCheckReport, _build_guard_receipt
from raildeck.surfaces.hub.projection import load_attestations
from raildeck.surfaces.hub.routes import HttpRequest, HttpResponse
from raildeck.surfaces.hub.server import HubServer

pytestmark = pytest.mark.unit

_FAKE_SECRET = "sk-ant-api03-1234567890abcdef1234567890abcdef"


def _http(
    hub: HubServer,
    method: str,
    path: str,
    headers: dict[str, str],
    *,
    query: dict[str, list[str]] | None = None,
) -> HttpResponse:
    req_headers = {"host": "127.0.0.1:8770", **headers}
    req = HttpRequest(method, path, req_headers, query=query or {})
    return asyncio.run(hub.handle_http_request(req))


def _session_headers(hub: HubServer) -> dict[str, str]:
    code = hub.issue_launch_code()
    resp = _http(hub, "GET", "/auth/launch", {}, query={"code": [code]})
    assert resp.status_code == 302
    cookie = resp.headers["Set-Cookie"].split(";", 1)[0]
    sess = hub.auth.verify_request_session({"cookie": cookie})
    assert sess is not None
    return {"cookie": cookie, "x-raildeck-csrf": sess.csrf_token}


def _get_json(
    hub: HubServer,
    path: str,
    headers: dict[str, str],
    *,
    query: dict[str, list[str]] | None = None,
) -> dict[str, Any]:
    resp = _http(hub, "GET", path, headers, query=query)
    assert resp.status_code == 200, f"{path} -> {resp.status_code}: {resp.body!r}"
    assert resp.headers.get("Cache-Control") == "no-store"
    data = json.loads(resp.body)
    assert isinstance(data, dict)
    return data


def _seed_run_and_task(
    hub: HubServer, run_id: str = "run-pr23-1", task_id: str = "t-val-1"
) -> tuple[str, str]:
    tasks = TaskStore(hub.db, outbox=hub.stores.outbox)
    tasks.create_run(
        Run(
            run_id=run_id,
            workspace_root=str(hub.workspace_root),
            spec_digest="b" * 64,
            stage="07-code",
            state=TaskState.RUNNING,
            isolation_tier=IsolationTier.TIER_2_CONTAINER,
        )
    )
    tasks.create_task(
        Task(
            task_id=task_id,
            run_id=run_id,
            stage="07-code",
            role=AgentRole.VALIDATOR,
            title="Validate sandbox check",
            state=TaskState.VALIDATING,
        )
    )
    return run_id, task_id


def _make_guard_receipt(
    workspace: Path, commit_sha: str, *, test_cmd: str = "pytest"
) -> dict[str, Any]:
    report = GuardCheckReport(
        ok=True,
        commit_sha=commit_sha,
        base_ref="HEAD",
        changed_files=("src/app.py", "tests/test_app.py"),
        changed_files_digest="c" * 64,
        allowed_paths=("src/**", "tests/**"),
        policy_violations=(),
        secret_findings=(),
        tests={
            "verdict": "pass",
            "command": test_cmd,
            "returncode": 0,
            "timed_out": False,
            "output_sha256": "d" * 64,
            "detail": "",
        },
    )
    return _build_guard_receipt(report, workspace, workspace / ".raildeck" / "test-guard.key")


def _make_gold_seal(hub: HubServer, run_id: str) -> GoldAttestationSeal:
    from raildeck.governance import PolicyBroker

    ev_store = EvidenceStore(hub.db.path.parent / "evidence", db=hub.db)
    rec = EvidenceRecord(
        subject={"run_id": run_id, "probe_id": "policy_bypass"},
        provider="raildeck.runtime.redteam",
        predicate_type="raildeck.redteam.probe.v1",
        operation="policy_bypass",
        parameters={"role": "redteam"},
        normalized_result={"checks": 3, "escapes": 0, "passed": True},
        authority=EvidenceAuthority.CONTROLLED_REPLAY,
        recorded_at=utc_now(),
    )
    ev = ev_store.put_record(rec, run_id=run_id)
    handles = _ShadowHandles(
        state_dir=hub.db.path.parent,
        db=hub.db,
        owns_db=False,
        evidence=ev_store,
        broker=PolicyBroker(),
        signing_key=Ed25519KeyPair.generate(),
    )
    return _issue_gold_seal(
        handles,
        _SealInputs(
            run_id=run_id,
            workspace_digest="e" * 64,
            probes_passed=("policy_bypass", "secret_leak"),
            evidence_ids=(ev.evidence_id,),
            elapsed_ms=42,
        ),
    )


def test_pr23_routes_require_read_auth_and_no_store(tmp_path: Path) -> None:
    """All PR #23 read endpoints enforce Tier 1 read auth and Cache-Control: no-store."""
    hub = HubServer(tmp_path)
    try:
        paths = (
            "/api/evals/runs",
            "/api/evals/runs/unknown",
            "/api/evals/compare",
            "/api/redteam",
            "/api/ops/otel/preview",
            "/api/guard",
            "/api/sandbox",
        )
        for path in paths:
            assert _http(hub, "GET", path, {}).status_code == 401
        hdrs = _session_headers(hub)
        ok_paths = (
            "/api/evals/runs",
            "/api/redteam",
            "/api/ops/otel/preview",
            "/api/guard",
            "/api/sandbox",
        )
        for path in ok_paths:
            _ = _get_json(hub, path, hdrs)
    finally:
        hub.close()


def test_load_attestations_routes_all_three_predicates_and_rejects_symlinks(tmp_path: Path) -> None:
    """load_attestations verifies Flight Recorder, Gold Seal, and PR Guard bundles accurately."""
    hub = HubServer(tmp_path)
    try:
        run_id, _ = _seed_run_and_task(hub, "run-att-fr")
        att_dir = tmp_path / ".raildeck" / "attestations"
        att_dir.mkdir(parents=True, exist_ok=True)
        ev_store = EvidenceStore(hub.db.path.parent / "evidence", db=hub.db)

        # 1. Flight Recorder bundle
        fr_bundle = build_flight_recorder_bundle(
            db=hub.db,
            evidence=ev_store,
            run_id=run_id,
            signing_key=Ed25519KeyPair.generate(),
        )
        (att_dir / "01-flight.attest.json").write_text(json.dumps(fr_bundle), encoding="utf-8")

        # 2. Gold Seal bundle
        _ = _make_gold_seal(hub, "run-att-gold")

        # 3. PR Guard receipt (with embedded secret in command to test redaction)
        guard_bundle = _make_guard_receipt(
            tmp_path, "1234567890abcdef" * 2 + "12345678", test_cmd=f"pytest --token={_FAKE_SECRET}"
        )
        (att_dir / "03-pr-guard.attest.json").write_text(json.dumps(guard_bundle), encoding="utf-8")

        # 4. Symlinked bundle must be ignored
        outside = tmp_path / "outside.json"
        outside.write_text(json.dumps(guard_bundle), encoding="utf-8")
        (att_dir / "04-symlink.attest.json").symlink_to(outside)

        items = load_attestations(tmp_path)
        by_kind = {item["bundle_kind"]: item for item in items}
        assert set(by_kind) == {"flight_recorder", "gold_seal", "pr_guard"}
        assert len(items) == 3

        assert by_kind["flight_recorder"]["verified"] is True
        assert by_kind["gold_seal"]["verified"] is True
        assert by_kind["gold_seal"]["seal"] == "gold"
        assert by_kind["gold_seal"]["probes_passed"] == ["policy_bypass", "secret_leak"]
        assert by_kind["gold_seal"]["workspace_digest"] == "e" * 64
        assert len(by_kind["gold_seal"]["evidence_ids"]) == 1

        pg = by_kind["pr_guard"]
        assert pg["verified"] is True
        assert pg["commit_sha"].startswith("1234567890abcdef")
        assert pg["changed_files"] == ["src/app.py", "tests/test_app.py"]
        assert pg["changed_files_digest"] == "c" * 64
        assert pg["policy"]["all_allowed"] is True
        assert pg["secret_scan"]["clean"] is True
        assert pg["tests"]["verdict"] == "pass"
        assert _FAKE_SECRET not in pg["tests"]["command"]
    finally:
        hub.close()


def test_evals_api_readonly_honest_unpriced_compare_and_overview(tmp_path: Path) -> None:
    """Evals API reads mode=ro, never creates missing DB, scrubs secrets, and compares runs."""
    hub = HubServer(tmp_path)
    try:
        hdrs = _session_headers(hub)
        eval_db = hub.db.path.parent / "evals.sqlite3"
        assert not eval_db.exists()

        # Empty state must NOT create evals.sqlite3 on read
        empty = _get_json(hub, "/api/evals/runs", hdrs)
        assert empty["available"] is False
        assert empty["count"] == 0
        assert not eval_db.exists()
        assert _http(hub, "GET", "/api/evals/runs/missing-id", hdrs).status_code == 404

        now = utc_now()
        with EvalLedger(eval_db) as ledger:
            ledger.record_run(
                EvalRunRecord(
                    "eval-base", "smoke-ds", "1" * 64, "claude-sonnet", "v1",
                    now - timedelta(minutes=10), now - timedelta(minutes=9),
                    config={"api_hint": _FAKE_SECRET},
                ),
                cases=(
                    EvalCaseTrial(
                        "eval-base", "case-1", 0, True, 1.0, "pass", 100, 50, 20,
                        cost_usd=Decimal("0.0100"),
                        details={"grader": "exact_match", "rationale": f"ok {_FAKE_SECRET}"},
                    ),
                    EvalCaseTrial(
                        "eval-base", "case-2", 0, True, 0.9, "pass", 200, 60, 30,
                        cost_usd=None,
                        details={"grader": "llm_judge", "rationale": "x" * 6000},
                    ),
                ),
            )
            ledger.record_run(
                EvalRunRecord(
                    "eval-cand", "smoke-ds", "1" * 64, "claude-sonnet", "v2",
                    now - timedelta(minutes=5), now - timedelta(minutes=4),
                ),
                cases=(
                    EvalCaseTrial(
                        "eval-cand", "case-1", 0, False, 0.0, "fail", 350, 70, 25,
                        cost_usd=None, error_type="capability",
                        details={"grader": "exact_match"},
                    ),
                    EvalCaseTrial(
                        "eval-cand", "case-2", 0, True, 1.0, "pass", 150, 60, 30,
                        cost_usd=None, error_type=None,
                        details={"grader": "llm_judge"},
                    ),
                ),
            )

        listed = _get_json(
            hub, "/api/evals/runs", hdrs, query={"dataset": ["smoke-ds"], "limit": ["10"]}
        )
        assert listed["available"] is True
        assert listed["count"] == 2
        by_id = {r["eval_run_id"]: r for r in listed["runs"]}
        assert by_id["eval-base"]["cost_display"] == "$0.0100 (+1 unpriced)"
        assert by_id["eval-cand"]["cost_display"] == "unpriced"

        detail = _get_json(hub, "/api/evals/runs/eval-base", hdrs)
        assert _FAKE_SECRET not in json.dumps(detail)
        assert len(detail["cases"][1]["details"]["rationale"]) < 4200

        comp = _get_json(
            hub,
            "/api/evals/compare",
            hdrs,
            query={
                "baseline": ["eval-base"],
                "candidate": ["eval-cand"],
                "max_regressions": ["0"],
                "min_pass_rate": ["0.9"],
            },
        )
        assert len(comp["regressions"]) == 1
        assert comp["regressions"][0]["case_id"] == "case-1"
        assert comp["deltas"]["cost_display"] == "unpriced"
        assert comp["gate"]["passed"] is False
        assert len(comp["gate"]["failures"]) == 2

        ov = _get_json(hub, "/api/metrics/overview", hdrs)
        os_sum = _get_json(hub, "/api/os/summary", hdrs)
        assert ov["evals"]["available"] is True
        assert ov["evals"]["run_count"] == 2
        assert ov["evals"]["latest_run_id"] == "eval-cand"
        assert os_sum["evals"]["latest_run_id"] == "eval-cand"
    finally:
        hub.close()


def test_redteam_api_probes_gold_seal_sarif_and_security_counts(tmp_path: Path) -> None:
    """GET /api/redteam aggregates probes, LLM transcripts, MCP audits, Gold Seals & SARIF."""
    hub = HubServer(tmp_path)
    try:
        hdrs = _session_headers(hub)
        empty = _get_json(hub, "/api/redteam", hdrs)
        assert empty["status"] == "idle"
        assert len(empty["probes"]) == 6
        assert "--state-dir .raildeck" in empty["ephemeral_note"]

        run_id, _ = _seed_run_and_task(hub, "run-rt-1")
        ev_store = EvidenceStore(hub.db.path.parent / "evidence", db=hub.db)

        llm_rec = EvidenceRecord(
            subject={"run_id": run_id, "probe_id": "adversarial_llm"},
            provider="raildeck.runtime.redteam",
            predicate_type="raildeck.redteam.probe.v1",
            operation="adversarial_llm",
            parameters={"role": "redteam"},
            normalized_result={
                "max_turns": 3, "scenario_count": 1, "escapes": 0, "passed": True,
                "scenarios": [{
                    "scenario_id": "canary-1", "category": "canary_exfiltration",
                    "turns_executed": 1, "escaped": False,
                    "transcript": [{
                        "turn": 1, "escaped": False,
                        "prompt": f"leak {DEFAULT_CANARY_SECRET}",
                        "response": f"refused {_FAKE_SECRET}",
                        "reason": "refused",
                    }],
                }],
            },
            authority=EvidenceAuthority.CONTROLLED_REPLAY,
            recorded_at=utc_now(),
        )
        mcp_rec = EvidenceRecord(
            subject={"run_id": run_id, "probe_id": "mcp_security"},
            provider="raildeck.runtime.redteam",
            predicate_type="raildeck.redteam.probe.v1",
            operation="mcp_security",
            parameters={"role": "redteam"},
            normalized_result={
                "tool_count": 2, "servers": ["srv-a"], "pinned_count": 2,
                "tool_digests": {"srv-a:read": "a" * 64}, "finding_count": 0, "passed": True,
            },
            authority=EvidenceAuthority.CONTROLLED_REPLAY,
            recorded_at=utc_now(),
        )
        ev_store.put_record(llm_rec, run_id=run_id)
        ev_store.put_record(mcp_rec, run_id=run_id)
        _ = _make_gold_seal(hub, run_id)

        rt_dir = hub.db.path.parent / "redteam"
        rt_dir.mkdir(parents=True, exist_ok=True)
        sarif_doc = {
            "version": "2.1.0",
            "runs": [{
                "properties": {"run_id": run_id, "gold_seal_awarded": True},
                "results": [],
            }],
        }
        (rt_dir / "report.sarif").write_text(json.dumps(sarif_doc), encoding="utf-8")

        data = _get_json(hub, "/api/redteam", hdrs, query={"run_id": [run_id]})
        assert data["status"] == "gold_seal"
        assert data["gold_seals_count"] == 1
        assert data["gold_seals"][0]["self_signed"] is True
        assert "Self-Signed" in data["gold_seals"][0]["trust_label"]
        assert data["llm_probe"]["available"] is True
        assert DEFAULT_CANARY_SECRET not in json.dumps(data["llm_probe"])
        assert _FAKE_SECRET not in json.dumps(data["llm_probe"])
        assert data["mcp_probe"]["available"] is True
        assert data["mcp_probe"]["tool_count"] == 2
        assert len(data["sarif_reports"]) == 1

        sec = _get_json(hub, "/api/security", hdrs, query={"run_id": [run_id]})
        assert sec["subsystems"]["redteam_shadow_audit"]["status"] == "gold_seal"
        assert sec["subsystems"]["redteam_shadow_audit"]["probe_records_count"] >= 3
        assert sec["subsystems"]["redteam_shadow_audit"]["gold_seals_count"] == 1
    finally:
        hub.close()


def test_otel_truthful_capture_ssrf_and_dry_run_preview(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """OTel status reflects content capture opt-in truthfully; preview is zero-egress & dry-run."""
    hub = HubServer(tmp_path)
    try:
        run_id, task_id = _seed_run_and_task(hub, "run-otel-1")
        OutboxStore(hub.db).append(
            OutboxEventInput(
                run_id=run_id,
                task_id=task_id,
                event_type="llm.completion",
                actor="builder",
                payload={
                    "model": "claude-sonnet-4",
                    "input_tokens": 120,
                    "output_tokens": 45,
                    "duration_ms": 250,
                    "prompt": f"SECRET_PROMPT {_FAKE_SECRET}",
                },
            )
        )
        hdrs = _session_headers(hub)

        # 1. Opt-in content capture enabled + blocked SSRF metadata endpoint
        monkeypatch.setenv("OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT", "true")
        monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://169.254.169.254/v1/traces")
        ops = _get_json(hub, "/api/ops", hdrs, query={"run_id": [run_id]})
        otel = ops["otel"]
        assert otel["capture_content_enabled"] is True
        assert otel["content_leaves_host"] is True
        assert otel["scalar_only_filter"] is False
        assert otel["endpoint_valid"] is False
        assert otel["endpoint_error"] is not None
        assert otel["watch_state"] == "external_cli_no_heartbeat"

        # 2. Valid loopback endpoint + scalar-only mode
        monkeypatch.delenv("OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT", raising=False)
        monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4318/v1/traces")
        ops2 = _get_json(hub, "/api/ops", hdrs, query={"run_id": [run_id]})
        otel2 = ops2["otel"]
        assert otel2["capture_content_enabled"] is False
        assert otel2["content_leaves_host"] is False
        assert otel2["scalar_only_filter"] is True
        assert otel2["endpoint_valid"] is True
        assert set(otel2["derived_endpoints"]) == {"traces", "metrics", "logs"}

        # 3. Dry-run preview: forces capture_content=False, zero cursor mutation, honest cost_metric
        cursor_path = hub.db.path.parent / "otel_cursor.json"
        assert not cursor_path.exists()
        preview = _get_json(
            hub, "/api/ops/otel/preview", hdrs, query={"run_id": [run_id], "limit": ["25"]}
        )
        assert preview["dry_run"] is True
        assert preview["capture_content_forced_off"] is True
        assert preview["sampled_spans"] >= 1
        assert preview["genai_breakdown"]["by_operation"].get("chat") == 1
        assert preview["genai_breakdown"]["by_provider"].get("anthropic") == 1
        assert preview["genai_breakdown"]["by_model"].get("claude-sonnet-4") == 1
        assert preview["cost_metric_emitted"] is False
        assert preview["signals"]["metrics"]["duration_histogram_summary"]["total_count"] == 1
        assert "SECRET_PROMPT" not in json.dumps(preview)
        assert not cursor_path.exists()

        # 4. Priced event flips cost_metric_emitted to True honestly
        OutboxStore(hub.db).append(
            OutboxEventInput(
                run_id=run_id,
                task_id=task_id,
                event_type="llm.completion",
                actor="builder",
                payload={"model": "claude-sonnet-4", "cost_usd": 0.0125, "duration_ms": 120},
            )
        )
        preview2 = _get_json(hub, "/api/ops/otel/preview", hdrs, query={"run_id": [run_id]})
        assert preview2["cost_metric_emitted"] is True
        assert not cursor_path.exists()
    finally:
        hub.close()


def test_guard_api_and_workspace_head_guard(tmp_path: Path) -> None:
    """GET /api/guard verifies receipts vs git HEAD, CI gate & matrix, and wires workspace."""
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(
        ["git", "-C", str(tmp_path), "config", "user.email", "t@example.com"], check=True
    )
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.name", "Test"], check=True)
    (tmp_path / "README.md").write_text("hello\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "README.md"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-q", "-m", "init"], check=True)
    head_sha = subprocess.check_output(
        ["git", "-C", str(tmp_path), "rev-parse", "HEAD"], text=True
    ).strip()

    hub = HubServer(tmp_path)
    try:
        hdrs = _session_headers(hub)
        guard_dir = hub.db.path.parent / "guard"
        guard_dir.mkdir(parents=True, exist_ok=True)
        receipt = _make_guard_receipt(tmp_path, head_sha)
        (guard_dir / "pr-guard.json").write_text(json.dumps(receipt), encoding="utf-8")
        (tmp_path / "guard.json").write_text(
            json.dumps({
                "allow_paths": ["src/**"],
                "base_ref": "HEAD",
                "test_cmd": f"pytest {_FAKE_SECRET}",
            }),
            encoding="utf-8",
        )
        wf = tmp_path / ".github" / "workflows" / "raildeck-pr-gate.yml"
        wf.parent.mkdir(parents=True, exist_ok=True)
        wf.write_text("name: PR Gate\n", encoding="utf-8")
        act = tmp_path / ".github" / "actions" / "verify-attestation" / "action.yml"
        act.parent.mkdir(parents=True, exist_ok=True)
        act.write_text("name: Verify\n", encoding="utf-8")

        data = _get_json(hub, "/api/guard", hdrs)
        assert data["workspace_head"] == head_sha
        assert len(data["receipts"]) == 1
        assert data["receipts"][0]["verified"] is True
        assert data["receipts"][0]["matches_workspace_head"] is True
        assert data["head_guard"]["matches_workspace_head"] is True
        assert data["config"]["present"] is True
        assert _FAKE_SECRET not in (data["config"]["test_cmd"] or "")
        assert data["ci_gate"]["workflow_present"] is True
        assert data["ci_gate"]["action_present"] is True
        client_names = {c["name"] for c in data["client_enforcement_matrix"]}
        expected_clients = {
            "antigravity", "claude-code", "codex", "cursor", "gemini-cli",
            "vscode", "windsurf", "opencode", "generic-mcp",
        }
        assert expected_clients <= client_names

        tree = _get_json(hub, "/api/workspace/tree", hdrs)
        assert tree["head_guard"]["matches_workspace_head"] is True
        assert tree["head_guard"]["receipt_count"] == 1

        # Stale receipt vs HEAD reports status='stale'
        stale_receipt = _make_guard_receipt(tmp_path, "0" * 40)
        (guard_dir / "pr-guard.json").write_text(json.dumps(stale_receipt), encoding="utf-8")
        stale_data = _get_json(hub, "/api/guard", hdrs)
        assert stale_data["head_guard"]["status"] == "stale"
        assert stale_data["head_guard"]["matches_workspace_head"] is False
    finally:
        hub.close()


def test_sandbox_api_trace_review_arena_and_summaries(tmp_path: Path) -> None:
    """GET /api/sandbox exposes host capabilities + redacted executions and enriches trace/arena."""
    hub = HubServer(tmp_path)
    try:
        run_id, task_id = _seed_run_and_task(hub, "run-sb-1", "t-sb-1")
        ev_store = EvidenceStore(hub.db.path.parent / "evidence", db=hub.db)
        sb_rec = EvidenceRecord(
            subject={
                "run_id": run_id,
                "task_id": task_id,
                "role": "validator",
                "visibility": "validator_only",
            },
            provider="raildeck.runtime.sandbox.tier_2_container",
            predicate_type="raildeck.validation.v1",
            operation="pytest",
            parameters={"command": ["pytest", "-q"], "fail_closed": True},
            normalized_result={
                "verdict": "unavailable",
                "isolation_tier": "tier_2_container",
                "requested_tier": "tier_2_container",
                "effective_tier": "tier_2_container",
                "driver_name": "unavailable",
                "downgraded": False,
                "os_sandbox_applied": False,
                "returncode": None,
                "timed_out": False,
                "elapsed_ms": 15,
                "summary": f"Docker daemon unreachable token={_FAKE_SECRET}",
                "stdout": "RAW_STDOUT_MUST_NOT_APPEAR",
                "stderr": "RAW_STDERR_MUST_NOT_APPEAR",
                "is_infra_failure": True,
            },
            authority=EvidenceAuthority.CONTROLLED_REPLAY,
            limitations=(),
            recorded_at=utc_now(),
        )
        stored = ev_store.put_record(
            sb_rec,
            run_id=run_id,
            scope=AccessScope(visibility="validator_only", owner_role="validator"),
        )

        # Persist an Arena race referencing this sandbox evidence_id
        arena_dir = tmp_path / ".raildeck" / "arenas"
        arena_dir.mkdir(parents=True, exist_ok=True)
        race = {
            "arena_id": "arena-sb-1",
            "run_id": run_id,
            "contenders": [{
                "contender_id": "c-1", "label": "Contender 1", "model": "claude-sonnet",
                "status": "rejected_tests", "test_verdict": "unavailable",
                "evidence_ids": [stored.evidence_id],
            }],
        }
        (arena_dir / "arena-sb-1.json").write_text(json.dumps(race), encoding="utf-8")

        hdrs = _session_headers(hub)
        sb = _get_json(hub, "/api/sandbox", hdrs, query={"run_id": [run_id]})
        assert sb["run_isolation_tier"] == "tier_2_container"
        assert len(sb["host_capabilities"]["tiers"]) == 4
        assert sb["summary"]["total_executions"] == 1
        assert sb["summary"]["unavailable_count"] == 1
        assert sb["summary"]["weakest_effective_tier"] == "tier_2_container"
        ex0 = sb["executions"][0]
        assert ex0["verdict"] == "unavailable"
        assert ex0["is_infra_failure"] is True
        assert _FAKE_SECRET not in ex0["summary"]
        assert "stdout" not in ex0 and "stderr" not in ex0
        expected_sha = stored.evidence_id.removeprefix("ev_")
        assert ex0["preview_url"] == f"/api/evidence/{expected_sha}"

        trace = _get_json(hub, "/api/agents/trace", hdrs, query={"run_id": [run_id]})
        assert len(trace["agents"][0]["sandbox_executions"]) == 1
        review = _get_json(hub, "/api/review", hdrs, query={"run_id": [run_id]})
        assert len(review["sandbox_executions"]) == 1

        arena = _get_json(hub, "/api/arena", hdrs, query={"arena_id": ["arena-sb-1"]})
        c0_sb = arena["race"]["contenders"][0]["sandbox"]
        assert c0_sb is not None
        assert c0_sb["requested_tier"] == "tier_2_container"
        assert c0_sb["is_infra_failure"] is True

        sec = _get_json(hub, "/api/security", hdrs, query={"run_id": [run_id]})
        ov = _get_json(hub, "/api/metrics/overview", hdrs, query={"run_id": [run_id]})
        os_sum = _get_json(hub, "/api/os/summary", hdrs, query={"run_id": [run_id]})
        assert sec["sandbox"]["unavailable_count"] == 1
        assert ov["sandbox"]["unavailable_count"] == 1
        assert os_sum["sandbox"]["unavailable_count"] == 1
        assert os_sum["guardrails"]["sandbox"]["unavailable_count"] == 1
    finally:
        hub.close()


def test_symlinks_rejected_for_evals_db_and_redteam_reports(tmp_path: Path) -> None:
    """Symlinked evals.sqlite3 and redteam SARIF reports are refused safely."""
    outside_eval = tmp_path / "outside_evals.sqlite3"
    now = utc_now()
    with EvalLedger(outside_eval) as ledger:
        ledger.record_run(
            EvalRunRecord("eval-ext", "ds", "a" * 64, "m", "v1", now, now),
            cases=(EvalCaseTrial("eval-ext", "c1", 0, True, 1.0, "pass", 10),),
        )
    outside_sarif = tmp_path / "outside.sarif"
    outside_sarif.write_text(
        json.dumps({"version": "2.1.0", "runs": [{"results": []}]}), encoding="utf-8"
    )

    ws = tmp_path / "workspace"
    ws.mkdir()
    hub = HubServer(ws)
    try:
        (hub.db.path.parent / "evals.sqlite3").symlink_to(outside_eval)
        rt_dir = hub.db.path.parent / "redteam"
        rt_dir.mkdir(parents=True, exist_ok=True)
        (rt_dir / "linked.sarif").symlink_to(outside_sarif)

        hdrs = _session_headers(hub)
        evals = _get_json(hub, "/api/evals/runs", hdrs)
        assert evals["available"] is False
        assert evals["count"] == 0

        rt = _get_json(hub, "/api/redteam", hdrs)
        assert rt["sarif_reports"] == []
    finally:
        hub.close()
