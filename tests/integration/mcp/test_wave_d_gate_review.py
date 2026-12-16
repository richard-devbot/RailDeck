"""Wave D integration tests: strictly read-only SEP-1865 gate-review & chronological gates."""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from raildeck.contracts import GatePolicy, Run, ValidationVerdict
from raildeck.kernel.approvals import ApprovalRequest, ApprovalStore, PrincipalCreate
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore
from raildeck.kernel.tasks import TaskStore
from raildeck.surfaces.hub.projection import build_projection, derive_chronological_pending_gates
from raildeck.surfaces.hub.routes.live_metrics import collect_pending_gates
from raildeck.surfaces.mcp.apps_ui import (
    GATE_REVIEW_UI_URI,
    HUMAN_ONLY_NOTICE,
    OFFICE_MINI_UI_URI,
    read_mcp_app_resource,
)
from raildeck.surfaces.mcp.server import RaildeckMcpServer

pytestmark = pytest.mark.integration


def test_empty_workspace_gate_review_and_office_mini_create_zero_sqlite_db(tmp_path: Path) -> None:
    db_file = tmp_path / ".raildeck" / "kernel.sqlite3"
    server = RaildeckMcpServer(tmp_path, profile="hot-cold")
    try:
        assert not db_file.exists()

        # Direct runtime read of gate-review
        direct = server.runtime.read_resource(GATE_REVIEW_UI_URI)
        assert not db_file.exists()
        assert server.runtime.is_initialized is False
        assert "CLI: rdk deck" in direct["contents"][0]["text"]
        assert HUMAN_ONLY_NOTICE == (
            "Approvals require Tier-2 principal auth in Raildeck Hub or CLI: rdk deck"
        )

        # JSON-RPC resources/read of gate-review
        tr = server.new_transport()
        rpc_gate, _ = tr.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "resources/read",
                "params": {"uri": GATE_REVIEW_UI_URI},
            }
        )
        assert rpc_gate is not None and "result" in rpc_gate
        assert not db_file.exists()
        assert rpc_gate["result"]["contents"][0]["text"] == direct["contents"][0]["text"]

        # JSON-RPC resources/read of office-mini
        rpc_office, _ = tr.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "resources/read",
                "params": {"uri": OFFICE_MINI_UI_URI},
            }
        )
        assert rpc_office is not None and "result" in rpc_office
        assert not db_file.exists()
        assert not (tmp_path / ".raildeck").exists()

        # Explicit missing run_id still raises KeyError without creating DB
        with pytest.raises(KeyError, match="Run not found: run-missing"):
            read_mcp_app_resource(f"{GATE_REVIEW_UI_URI}?run_id=run-missing", server.runtime)
        assert not db_file.exists()
    finally:
        server.close()


def test_gate_id_query_filters_and_highlights_without_fabricating_pending_gate(
    tmp_path: Path,
) -> None:
    server = RaildeckMcpServer(tmp_path, profile="hot-cold")
    try:
        server.runtime.ensure()
        db = server.runtime._db
        tasks = TaskStore(db)
        outbox = OutboxStore(db)
        tasks.create_run(
            Run(
                run_id="run-filter-1",
                workspace_root=str(tmp_path),
                spec_digest="sha256:filter-spec",
                stage="07-code",
            )
        )
        outbox.append(
            OutboxEventInput(
                run_id="run-filter-1",
                event_type="approval.input_required",
                actor="pipeline",
                payload={"gate_id": "G1_PLAN", "stage": "04-planning"},
            )
        )

        # Nonexistent gate_id MUST NOT fabricate a pending gate
        miss = read_mcp_app_resource(f"{GATE_REVIEW_UI_URI}?gate_id=NONEXISTENT", server.runtime)
        miss_item = miss["contents"][0]
        assert miss_item["_meta"]["pendingCount"] == 0
        assert miss_item["_meta"]["approvalCount"] == 0
        assert miss_item["_meta"]["focusedGateId"] == "NONEXISTENT"
        assert 'data-highlighted-gate="NONEXISTENT"' in miss_item["text"]
        assert "No persisted gate record matches" in miss_item["text"]

        # Existing gate_id filters & highlights cleanly
        hit = read_mcp_app_resource(f"{GATE_REVIEW_UI_URI}?gate_id=G1_PLAN", server.runtime)
        hit_item = hit["contents"][0]
        assert hit_item["_meta"]["pendingCount"] == 1
        assert hit_item["_meta"]["focusedGateId"] == "G1_PLAN"
        assert 'data-highlighted-gate="G1_PLAN"' in hit_item["text"]
        assert "G1_PLAN" in hit_item["text"]
    finally:
        server.close()


def test_rejected_then_reopened_gate_stays_pending_across_mcp_projection_and_live_metrics(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / ".raildeck" / "kernel.sqlite3"
    with KernelDatabase(db_path) as db:
        tasks = TaskStore(db)
        outbox = OutboxStore(db)
        approvals = ApprovalStore(db, outbox=outbox)

        tasks.create_run(
            Run(
                run_id="run-reopen-1",
                workspace_root=str(tmp_path),
                spec_digest="sha256:reopen-spec",
                stage="09-deployment",
            )
        )
        approvals.register_principal(
            PrincipalCreate("alice", "Alice Reviewer", ("reviewer",), "alice-secret-1")
        )
        # seq 1: gate G2_RELEASE opened
        outbox.append(
            OutboxEventInput(
                run_id="run-reopen-1",
                event_type="approval.input_required",
                actor="pipeline",
                payload={"gate_id": "G2_RELEASE", "stage": "09-deployment"},
            )
        )
        # seq 2: gate G2_RELEASE rejected (writes approval row + approval.recorded)
        approvals.record_approval(
            ApprovalRequest(
                run_id="run-reopen-1",
                policy=GatePolicy(
                    gate_id="G2_RELEASE",
                    stage="09-deployment",
                    required_roles=("reviewer",),
                ),
                principal_id="alice",
                secret="alice-secret-1",
                role="reviewer",
                artifact_digest="sha256:v1",
                decision="rejected",
                reason="Needs stronger rollback plan",
                verdict=ValidationVerdict.FAIL,
            )
        )
        # seq 3: gate G2_RELEASE re-opened after fix
        outbox.append(
            OutboxEventInput(
                run_id="run-reopen-1",
                event_type="approval.input_required",
                actor="pipeline",
                payload={"gate_id": "G2_RELEASE", "stage": "09-deployment", "reason": "v2 ready"},
            )
        )

        # 1. Hub projection
        proj, _ = build_projection(db, "run-reopen-1")
        assert proj["pending_approvals"] == ["G2_RELEASE"]

        # 2. Hub live_metrics
        lm_pending = collect_pending_gates(db, "run-reopen-1")
        assert [g["gate_id"] for g in lm_pending] == ["G2_RELEASE"]

    # 3. MCP apps_ui on a FRESH uninitialized runtime (read-only sqlite open!)
    server = RaildeckMcpServer(tmp_path, profile="hot-cold")
    try:
        assert server.runtime.is_initialized is False
        rpc_res = read_mcp_app_resource(GATE_REVIEW_UI_URI, server.runtime)
        direct_res = server.runtime.read_resource(GATE_REVIEW_UI_URI)
        assert server.runtime.is_initialized is False  # Never called runtime.ensure()!

        for item in (rpc_res["contents"][0], direct_res["contents"][0]):
            assert item["_meta"]["pendingCount"] == 1
            assert item["_meta"]["approvalCount"] == 1
            assert "G2_RELEASE" in item["text"]
            assert "rejected" in item["text"]
            assert "CLI: rdk deck" in item["text"]
        assert rpc_res["contents"][0]["text"] == direct_res["contents"][0]["text"]
    finally:
        server.close()


def test_outboxless_approval_fallback_respects_timestamps() -> None:
    t0 = datetime(2026, 12, 10, 12, 0, 0, tzinfo=UTC)
    t1 = t0 + timedelta(seconds=10)
    t2 = t0 + timedelta(seconds=20)

    # Approval occurred BEFORE re-open -> stays pending
    events_reopened = [
        {
            "seq": 1,
            "event_type": "approval.input_required",
            "actor": "kernel",
            "task_id": None,
            "payload": {"gate_id": "G1", "stage": "04-planning"},
            "occurred_at": t2.isoformat(),
        }
    ]
    prior_approval = [{"gate_id": "G1", "created_at": t1.isoformat(), "decision": "rejected"}]
    assert [g["gate_id"] for g in derive_chronological_pending_gates(events_reopened, prior_approval)] == ["G1"]  # noqa: E501

    # Approval occurred AFTER open without outbox event -> suppressed
    later_approval = [{"gate_id": "G1", "created_at": t2.isoformat(), "decision": "approved"}]
    events_older = [
        {
            "seq": 1,
            "event_type": "approval.input_required",
            "actor": "kernel",
            "task_id": None,
            "payload": {"gate_id": "G1", "stage": "04-planning"},
            "occurred_at": t0.isoformat(),
        }
    ]
    assert derive_chronological_pending_gates(events_older, later_approval) == []


def test_workspace_path_with_hash_and_question_mark_opens_read_only_sqlite(tmp_path: Path) -> None:
    tricky_ws = tmp_path / ("proj#hash_query" if os.name == "nt" else "proj#hash?query")
    tricky_ws.mkdir()
    db_path = tricky_ws / ".raildeck" / "kernel.sqlite3"
    with KernelDatabase(db_path) as db:
        tasks = TaskStore(db)
        outbox = OutboxStore(db)
        tasks.create_run(
            Run(
                run_id="run-hash-uri",
                workspace_root=str(tricky_ws),
                spec_digest="sha256:hash-uri",
                stage="07-code",
            )
        )
        outbox.append(
            OutboxEventInput(
                run_id="run-hash-uri",
                event_type="approval.input_required",
                actor="pipeline",
                payload={"gate_id": "G_HASH", "stage": "07-code"},
            )
        )

    server = RaildeckMcpServer(tricky_ws, profile="hot-cold")
    try:
        res = read_mcp_app_resource(GATE_REVIEW_UI_URI, server.runtime)
        item = res["contents"][0]
        assert server.runtime.is_initialized is False
        assert item["_meta"]["pendingCount"] == 1
        assert "run-hash-uri" in item["text"]
        assert "G_HASH" in item["text"]
    finally:
        server.close()
