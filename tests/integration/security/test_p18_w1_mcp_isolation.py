"""Integration security tests for Phase 18 Wave 1B: #483 MCP rubric & outbox isolation."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import EvidenceAuthority, EvidenceRecord, Run
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore
from raildeck.kernel.tasks import TaskStore
from raildeck.surfaces.mcp.evidence_guard import (
    RUBRIC_ALLOWED_ROLES,
    assert_evidence_accessible,
    filter_outbox_events_for_role,
    is_rubric_restricted_event,
    is_rubric_restricted_evidence,
)
from raildeck.surfaces.mcp.server import RaildeckMcpServer
from raildeck.surfaces.mcp.transport import JSONRPC_INVALID_PARAMS

pytestmark = pytest.mark.integration

_SECRET_RUBRIC_TOKEN = "SECRET_VALIDATOR_RUBRIC_CANARY_9483"
_SECRET_HIDDEN_TEST_TOKEN = "SECRET_HIDDEN_TEST_ASSERTION_7721"
_SECRET_MARKDOWN_TOKEN = "SECRET_MARKDOWN_ANSWER_KEY_5512"


def _rpc(method: str, params: dict[str, Any], req_id: int = 1) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}


def _seed_workspace(tmp_path: Path) -> tuple[Path, str, dict[str, str], int]:
    """Seed kernel DB + EvidenceStore with restricted rubric items, normal items, and outbox."""
    db_path = tmp_path / ".raildeck" / "kernel.sqlite3"
    ev_dir = db_path.parent / "evidence"
    run_id = "run-p18-w1-isolation"
    ids: dict[str, str] = {}

    with KernelDatabase(db_path) as db:
        outbox = OutboxStore(db)
        tasks = TaskStore(db, outbox=outbox)
        evidence = EvidenceStore(ev_dir, db=db)

        tasks.create_run(
            Run(run_id=run_id, workspace_root=str(tmp_path), spec_digest="b" * 64)
        )

        # 1. validator_rubric JSON EvidenceRecord
        rubric_rec = EvidenceRecord(
            subject={"kind": "validator_rubric", "stage": "07-code"},
            provider="validator",
            predicate_type="raildeck.rubric.v1",
            operation="load_rubric",
            normalized_result={
                "grading_rubric": [_SECRET_RUBRIC_TOKEN],
                "pass_threshold": 0.95,
            },
            authority=EvidenceAuthority.CONTROLLED_REPLAY,
        )
        ids["rubric_record"] = evidence.put_record(rubric_rec, run_id=run_id).evidence_id

        # 2. provider="validator" record with grading/hidden criteria (no rubric word in predicate)
        val_rec = EvidenceRecord(
            subject={"kind": "stage_check", "stage": "08-testing"},
            provider="validator",
            predicate_type="raildeck.observation.v1",
            operation="evaluate_submission",
            normalized_result={
                "grading_criteria": ["must handle edge case"],
                "hidden_cases": [_SECRET_HIDDEN_TEST_TOKEN],
            },
            authority=EvidenceAuthority.CONTROLLED_REPLAY,
        )
        ids["validator_grading_record"] = evidence.put_record(
            val_rec, run_id=run_id
        ).evidence_id

        # 3. hidden_tests JSON blob
        hidden_blob = json.dumps(
            {
                "hidden_tests": ["tests/hidden/test_secret.py"],
                "answer_key": _SECRET_HIDDEN_TEST_TOKEN,
            }
        ).encode("utf-8")
        ids["hidden_tests_blob"] = evidence.put_bytes(hidden_blob, run_id=run_id)

        # 4. Raw Markdown rubric blob
        md_rubric = (
            "# Validator Rubric (07-code)\n\n"
            "kind: validator_rubric\n\n"
            f"- Secret check: {_SECRET_MARKDOWN_TOKEN}\n"
        ).encode()
        ids["markdown_rubric_blob"] = evidence.put_bytes(md_rubric, run_id=run_id)

        # 5. Opaque blob tagged ONLY in evidence_index metadata_json
        opaque_bytes = b"opaque-payload-42-without-inline-keywords"
        ids["index_tagged_rubric"] = evidence.put_bytes(
            opaque_bytes,
            run_id=run_id,
            metadata={"predicate_type": "raildeck.validator.rubric.v1", "provider": "validator"},
        )

        # 6. Normal builder evidence: pytest log, stage_output JSON record, Python code artifact
        ids["pytest_log"] = evidence.put_bytes(
            b"tests/unit/test_math.py .... [100%]\n4 passed in 0.09s\n",
            run_id=run_id,
        )
        normal_rec = EvidenceRecord(
            subject={"kind": "stage_output", "stage": "07-code"},
            provider="raildeck.runtime.worker",
            predicate_type="raildeck.stage_output.v1",
            operation="command_check",
            normalized_result={
                "build_log": "build succeeded",
                "diff_summary": "+12 -3 lines",
                "exit_code": 0,
            },
            authority=EvidenceAuthority.CONTROLLED_REPLAY,
        )
        ids["stage_output_record"] = evidence.put_record(
            normal_rec, run_id=run_id
        ).evidence_id
        ids["code_artifact"] = evidence.put_bytes(
            b"def compute_checksum(items: list[int]) -> int:\n    return sum(items)\n",
            run_id=run_id,
        )

        # Outbox events: mix of normal workflow events and validator/rubric events
        outbox.append(
            OutboxEventInput(
                run_id=run_id,
                event_type="task.state_changed",
                actor="orchestrator",
                payload={"task_id": "t-build-1", "from": "queued", "to": "running"},
            )
        )
        outbox.append(
            OutboxEventInput(
                run_id=run_id,
                event_type="validator.rubric_loaded",
                actor="validator",
                payload={
                    "stage": "07-code",
                    "rubric_id": "rubric-07-code",
                    "notes": _SECRET_RUBRIC_TOKEN,
                },
            )
        )
        outbox.append(
            OutboxEventInput(
                run_id=run_id,
                event_type="attempt.completed",
                actor="builder",
                payload={"attempt_id": "att-1", "verdict": "submitted"},
            )
        )
        outbox.append(
            OutboxEventInput(
                run_id=run_id,
                event_type="stage.artifact_attached",
                actor="validator",
                payload={
                    "stage": "08-testing",
                    "hidden_tests": ["test_edge_a", "test_edge_b"],
                },
            )
        )
        outbox.append(
            OutboxEventInput(
                run_id=run_id,
                event_type="approval.recorded",
                actor="human-approver",
                payload={"gate_id": "gate-code", "decision": "approved"},
            )
        )
        outbox.append(
            OutboxEventInput(
                run_id=run_id,
                event_type="hook.allowed",
                actor="hook-engine",
                payload={"tool": "edit", "rule_id": "DEFAULT_ALLOW"},
            )
        )
        latest_seq = outbox.latest_seq(run_id)

    return db_path, run_id, ids, latest_seq


def _assert_denied(resp: dict[str, Any] | None, *, expected_rule_id: str) -> None:
    assert resp is not None
    assert "error" in resp and "result" not in resp
    err = resp["error"]
    assert err["code"] == JSONRPC_INVALID_PARAMS
    assert err["data"]["permission_denied"] is True
    assert err["data"]["rule_id"] == expected_rule_id
    serialized = json.dumps(resp)
    assert _SECRET_RUBRIC_TOKEN not in serialized
    assert _SECRET_HIDDEN_TEST_TOKEN not in serialized
    assert _SECRET_MARKDOWN_TOKEN not in serialized


@pytest.mark.parametrize(
    "evidence_key",
    [
        "rubric_record",
        "validator_grading_record",
        "hidden_tests_blob",
        "markdown_rubric_blob",
        "index_tagged_rubric",
    ],
)
def test_builder_denied_on_all_three_mcp_evidence_surfaces(
    tmp_path: Path, evidence_key: str
) -> None:
    db_path, _, ids, _ = _seed_workspace(tmp_path)
    ev_id = ids[evidence_key]
    srv = RaildeckMcpServer(tmp_path, db_path=db_path, profile="full", session_role="builder")
    try:
        tr = srv.new_transport()

        resp_get, _ = tr.handle_message(
            _rpc("tools/call", {"name": "get_evidence", "arguments": {"evidence_id": ev_id}}, 1)
        )
        _assert_denied(resp_get, expected_rule_id="MCP_PERMISSION_DENIED")

        resp_view, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {
                    "name": "inspect_evidence_view",
                    "arguments": {"evidence_id": ev_id, "offset": 0, "limit": 512},
                },
                2,
            )
        )
        _assert_denied(resp_view, expected_rule_id="MCP_PERMISSION_DENIED")

        resp_res, _ = tr.handle_message(
            _rpc("resources/read", {"uri": f"raildeck://evidence/{ev_id}"}, 3)
        )
        _assert_denied(resp_res, expected_rule_id="RUBRIC_ISOLATION")
    finally:
        srv.close()


def test_builder_outbox_strips_rubric_events_and_preserves_normal_events(tmp_path: Path) -> None:
    db_path, run_id, _, expected_latest_seq = _seed_workspace(tmp_path)
    srv = RaildeckMcpServer(tmp_path, db_path=db_path, profile="full", session_role="builder")
    try:
        tr = srv.new_transport()
        resp, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {"name": "list_outbox_events", "arguments": {"run_id": run_id, "limit": 50}},
                10,
            )
        )
        assert resp is not None and "result" in resp
        content = resp["result"]["structuredContent"]["structured_content"]
        assert content["latest_seq"] == expected_latest_seq

        event_types = [evt["event_type"] for evt in content["events"]]
        assert "run.created" in event_types
        assert "task.state_changed" in event_types
        assert "attempt.completed" in event_types
        assert "approval.recorded" in event_types
        assert "hook.allowed" in event_types
        assert "validator.rubric_loaded" not in event_types
        assert "stage.artifact_attached" not in event_types
        assert _SECRET_RUBRIC_TOKEN not in json.dumps(resp)
    finally:
        srv.close()


@pytest.mark.parametrize(
    ("evidence_key", "expected_snippet"),
    [
        ("pytest_log", "4 passed in 0.09s"),
        ("stage_output_record", "build succeeded"),
        ("code_artifact", "def compute_checksum"),
    ],
)
def test_builder_can_read_normal_evidence_via_all_three_surfaces(
    tmp_path: Path, evidence_key: str, expected_snippet: str
) -> None:
    db_path, _, ids, _ = _seed_workspace(tmp_path)
    ev_id = ids[evidence_key]
    srv = RaildeckMcpServer(tmp_path, db_path=db_path, profile="full", session_role="builder")
    try:
        tr = srv.new_transport()

        resp_get, _ = tr.handle_message(
            _rpc("tools/call", {"name": "get_evidence", "arguments": {"evidence_id": ev_id}}, 1)
        )
        assert resp_get is not None and "result" in resp_get
        assert expected_snippet in json.dumps(resp_get["result"])

        resp_view, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {
                    "name": "inspect_evidence_view",
                    "arguments": {"evidence_id": ev_id, "offset": 0, "limit": 512},
                },
                2,
            )
        )
        assert resp_view is not None and "result" in resp_view
        assert expected_snippet in json.dumps(resp_view["result"])

        resp_res, _ = tr.handle_message(
            _rpc("resources/read", {"uri": f"raildeck://evidence/{ev_id}"}, 3)
        )
        assert resp_res is not None and "result" in resp_res
        assert expected_snippet in resp_res["result"]["contents"][0]["text"]
    finally:
        srv.close()


@pytest.mark.parametrize("role", sorted(RUBRIC_ALLOWED_ROLES))
def test_validator_and_privileged_roles_read_all_rubric_evidence_and_outbox(
    tmp_path: Path, role: str
) -> None:
    db_path, run_id, ids, expected_latest_seq = _seed_workspace(tmp_path)
    srv = RaildeckMcpServer(tmp_path, db_path=db_path, profile="full", session_role=role)
    try:
        tr = srv.new_transport()
        for key in (
            "rubric_record",
            "validator_grading_record",
            "hidden_tests_blob",
            "markdown_rubric_blob",
            "index_tagged_rubric",
        ):
            ev_id = ids[key]
            r_get, _ = tr.handle_message(
                _rpc(
                    "tools/call",
                    {"name": "get_evidence", "arguments": {"evidence_id": ev_id}},
                    1,
                )
            )
            assert r_get is not None and "result" in r_get

            r_view, _ = tr.handle_message(
                _rpc(
                    "tools/call",
                    {
                        "name": "inspect_evidence_view",
                        "arguments": {"evidence_id": ev_id, "offset": 0, "limit": 512},
                    },
                    2,
                )
            )
            assert r_view is not None and "result" in r_view

            r_res, _ = tr.handle_message(
                _rpc("resources/read", {"uri": f"raildeck://evidence/{ev_id}"}, 3)
            )
            assert r_res is not None and "result" in r_res

        r_outbox, _ = tr.handle_message(
            _rpc(
                "tools/call",
                {"name": "list_outbox_events", "arguments": {"run_id": run_id, "limit": 50}},
                4,
            )
        )
        assert r_outbox is not None and "result" in r_outbox
        content = r_outbox["result"]["structuredContent"]["structured_content"]
        assert content["latest_seq"] == expected_latest_seq
        event_types = [evt["event_type"] for evt in content["events"]]
        assert "validator.rubric_loaded" in event_types
        assert "stage.artifact_attached" in event_types
        assert "run.created" in event_types

        # Defense-in-depth: retained DeliveryPage evidence_id from validator's outbox response
        # MUST still be denied if a builder attempts to fetch it directly via get_evidence.
        retained_ev_id = r_outbox["result"]["structuredContent"]["evidence_id"]
        builder_srv = RaildeckMcpServer(
            tmp_path, db_path=db_path, profile="full", session_role="builder"
        )
        try:
            b_tr = builder_srv.new_transport()
            b_resp, _ = b_tr.handle_message(
                _rpc(
                    "tools/call",
                    {"name": "get_evidence", "arguments": {"evidence_id": retained_ev_id}},
                    99,
                )
            )
            _assert_denied(b_resp, expected_rule_id="MCP_PERMISSION_DENIED")
        finally:
            builder_srv.close()
    finally:
        srv.close()


def test_evidence_guard_fail_safe_without_index_table_and_depth_bound() -> None:
    class _BrokenDb:
        def query_one(self, _sql: str, _params: tuple[Any, ...]) -> Any:
            raise sqlite3.OperationalError("no such table: evidence_index")

    raw_normal = json.dumps({"status": "ok", "logs": "pytest passed"}).encode("utf-8")
    # Fail-closed on SQLite errors (Phase 19 P0-4): never allow evidence when ACL cannot be read.
    assert is_rubric_restricted_evidence(
        raw_normal, db=_BrokenDb(), evidence_id="ev_" + "0" * 64  # type: ignore[arg-type]
    )

    shallow: dict[str, Any] = {"leaf": "clean"}
    for _ in range(10):
        shallow = {"nested": shallow}
    assert not is_rubric_restricted_evidence(json.dumps(shallow).encode("utf-8"))

    deep: dict[str, Any] = {"leaf": "clean"}
    for _ in range(12):
        deep = {"nested": deep}
    # Depth > 12 fails closed so deeply nested payloads cannot hide rubric markers.
    assert is_rubric_restricted_evidence(json.dumps(deep).encode("utf-8"))

    rubric_bytes = json.dumps({"predicate_type": "raildeck.validator.rubric.v1"}).encode("utf-8")
    assert_evidence_accessible(" Validator ", rubric_bytes)
    with pytest.raises(PermissionError, match="#483 isolation"):
        assert_evidence_accessible("builder", rubric_bytes)

    events = [
        {"event_type": "run.created", "payload": {"stage": "01-intake"}},
        {"event_type": "validator.rubric_loaded", "payload": {"rubric_id": "r1"}},
    ]
    assert is_rubric_restricted_event(events[1])
    assert not is_rubric_restricted_event(events[0])
    assert len(filter_outbox_events_for_role("builder", events)) == 1
    assert len(filter_outbox_events_for_role("validator", events)) == 2
