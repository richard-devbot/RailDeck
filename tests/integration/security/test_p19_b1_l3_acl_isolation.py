"""Integration security tests for Phase 19 Wave B1: L3 ACL schema V2 & fail-closed #483."""

from __future__ import annotations

import base64
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    BudgetCeiling,
    EvidenceAuthority,
    EvidenceRecord,
    InboxMessage,
    PolicyContext,
    Run,
    ToolAction,
    ToolEffect,
)
from raildeck.governance.paths import is_read_protected_path
from raildeck.kernel._migrations import MIGRATION_V1_STATEMENTS
from raildeck.kernel.db import SCHEMA_VERSION, KernelDatabase
from raildeck.kernel.evidence import AccessScope, EvidenceStore
from raildeck.kernel.inbox import InboxStore
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore
from raildeck.kernel.tasks import TaskStore
from raildeck.runtime.loop.pipeline_driver import _workspace_read_tool
from raildeck.runtime.loop.validator_registry import StageValidationInput, StageValidatorRunner
from raildeck.runtime.validator import SubprocessValidatorBackend, ValidationRequest
from raildeck.surfaces.mcp.evidence_guard import (
    RUBRIC_ALLOWED_ROLES,
    allowed_visibilities_for_role,
    assert_evidence_accessible,
    filter_inbox_messages_for_role,
    filter_outbox_events_for_role,
    is_rubric_restricted_evidence,
)

pytestmark = pytest.mark.integration


def _seed_run(db: KernelDatabase, ws: Path, run_id: str = "run-b1") -> None:
    TaskStore(db).create_run(Run(run_id=run_id, workspace_root=str(ws), spec_digest="a" * 64))


def test_v1_to_v2_upgrade_backfill_and_wave_a_columns_preserved(tmp_path: Path) -> None:
    db_path = tmp_path / ".raildeck" / "kernel.sqlite3"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    ts = "2026-01-01T00:00:00+00:00"

    raw = sqlite3.connect(str(db_path))
    try:
        for stmt in MIGRATION_V1_STATEMENTS:
            raw.execute(stmt)
        raw.execute("INSERT INTO schema_migrations (version, applied_at) VALUES (1, ?)", (ts,))
        raw.execute(
            "INSERT INTO runs VALUES ('r-v1', ?, ?, '07-code', 'supervised_writes', "
            "'tier_0_worktree', 'running', 0, '{}', ?, ?)",
            (str(tmp_path), "f" * 64, ts, ts),
        )
        raw.execute(
            "INSERT INTO evidence_index VALUES (?, 'r-v1', '/b1', ?, 5, 'record', ?, ?)",
            (
                "ev_" + "a" * 64,
                "a" * 64,
                '{"provider":"raildeck.runtime.validator.subprocess"}',
                ts,
            ),
        )
        raw.execute(
            "INSERT INTO evidence_index VALUES (?, 'r-v1', '/b2', ?, 5, 'blob', ?, ?)",
            ("ev_" + "b" * 64, "b" * 64, '{"note":"hidden_test_suite"}', ts),
        )
        raw.execute(
            "INSERT INTO evidence_index VALUES (?, 'r-v1', '/b3', ?, 5, 'blob', '{}', ?)",
            ("ev_" + "c" * 64, "c" * 64, ts),
        )
        raw.execute(
            "INSERT INTO outbox (event_id, run_id, task_id, event_type, actor, payload_json, "
            "occurred_at) VALUES ('ev-1', 'r-v1', NULL, 'rubric.evaluated', 'system', '{}', ?)",
            (ts,),
        )
        raw.execute(
            "INSERT INTO outbox (event_id, run_id, task_id, event_type, actor, payload_json, "
            "occurred_at) VALUES ('ev-2', 'r-v1', NULL, 'task.created', 'orchestrator', '{}', ?)",
            (ts,),
        )
        raw.execute(
            "INSERT INTO inbox VALUES ('ib-1', 'r-v1', 'redteam:sec', 'orchestrator', "
            "'agent_to_agent', 'status', 'secret', '{}', ?, NULL)",
            (ts,),
        )
        raw.execute(
            "INSERT INTO inbox VALUES ('ib-2', 'r-v1', 'builder', 'orchestrator', "
            "'agent_to_agent', 'status', 'normal', '{}', ?, NULL)",
            (ts,),
        )
        raw.commit()
    finally:
        raw.close()

    with KernelDatabase(db_path) as db:
        assert db.schema_version() == SCHEMA_VERSION == 3
        ev = EvidenceStore(tmp_path / ".raildeck" / "evidence", db=db)
        assert ev.get_index_acl("ev_" + "a" * 64) == ("validator_only", "validator")
        assert ev.get_index_acl("ev_" + "b" * 64) == ("validator_only", "validator")
        assert ev.get_index_acl("ev_" + "c" * 64) == ("public", "builder")
        ob = OutboxStore(db)
        pub_events = ob.list_events("r-v1", allowed_visibilities=("public",))
        assert [e.event_id for e in pub_events] == ["ev-2"]
        ib = InboxStore(db, ob)
        pub_msgs = ib.list_messages("r-v1", allowed_visibilities=("public",))
        assert [m.message_id for m in pub_msgs] == ["ib-2"]
        apr_cols = {str(r[1]) for r in db.query_all("PRAGMA table_info(approvals)")}
        assert {"operator_key_id", "operator_sig_hex"} <= apr_cols


def test_evidence_monotonic_tightening_and_non_downgradable_inference(tmp_path: Path) -> None:
    db_path = tmp_path / ".raildeck" / "kernel.sqlite3"
    with KernelDatabase(db_path) as db:
        _seed_run(db, tmp_path)
        ev = EvidenceStore(tmp_path / ".raildeck" / "evidence", db=db)
        payload = b"deterministic-shared-blob-content"

        # 1. Start public -> tighten to validator_only -> tighten to human_only.
        ev_id = ev.put_bytes(payload, run_id="run-b1", scope=AccessScope("public", "builder"))
        assert ev.get_index_acl(ev_id) == ("public", "builder")

        ev.put_bytes(payload, run_id="run-b1", scope=AccessScope("validator_only", "validator"))
        assert ev.get_index_acl(ev_id) == ("validator_only", "validator")

        # Attempted downgrade validator_only -> public MUST be ignored.
        ev.put_bytes(payload, run_id="run-b1", scope=AccessScope("public", "builder"))
        assert ev.get_index_acl(ev_id) == ("validator_only", "validator")

        ev.put_bytes(payload, run_id="run-b1", scope=AccessScope("human_only", "approver"))
        assert ev.get_index_acl(ev_id) == ("human_only", "approver")

        # Attempted downgrade human_only -> validator_only or public MUST be ignored.
        ev.put_bytes(payload, run_id="run-b1", scope=AccessScope("validator_only", "validator"))
        ev.put_bytes(payload, run_id="run-b1", scope=AccessScope("public", "builder"))
        assert ev.get_index_acl(ev_id) == ("human_only", "approver")

        # 2. Validator EvidenceRecord cannot be downgraded even if caller passes public scope.
        rec = EvidenceRecord(
            subject={"run_id": "run-b1", "task_id": "t1"},
            provider="raildeck.runtime.validator.subprocess",
            predicate_type="raildeck.validation.v1",
            operation="pytest",
            normalized_result={"verdict": "pass"},
            authority=EvidenceAuthority.CONTROLLED_REPLAY,
        )
        stored = ev.put_record(rec, run_id="run-b1", scope=AccessScope("public", "builder"))
        assert ev.get_index_acl(stored.evidence_id) == ("validator_only", "validator")
        row = db.query_one(
            "SELECT metadata_json FROM evidence_index WHERE evidence_id = ?",
            (stored.evidence_id,),
        )
        assert row is not None
        meta = json.loads(str(row["metadata_json"]))
        assert meta["provider"] == "raildeck.runtime.validator.subprocess"
        assert meta["predicate_type"] == "raildeck.validation.v1"
        assert meta["operation"] == "pytest"


async def test_validator_backends_auto_tag_evidence_validator_only(tmp_path: Path) -> None:
    db_path = tmp_path / ".raildeck" / "kernel.sqlite3"
    with KernelDatabase(db_path) as db:
        _seed_run(db, tmp_path)
        ev = EvidenceStore(tmp_path / ".raildeck" / "evidence", db=db)

        # 1. SubprocessValidatorBackend
        backend = SubprocessValidatorBackend(evidence_store=ev)
        ctx = PolicyContext(
            run_id="run-b1",
            task_id="t-val",
            stage="08-testing",
            actor_id="validator",
            role=AgentRole.VALIDATOR,
            budget_ceiling=BudgetCeiling(allowed_effects=frozenset({ToolEffect.READ})),
            workspace_root=str(tmp_path),
            registered_tools=frozenset({"validator.run"}),
        )
        req = ValidationRequest(
            run_id="run-b1",
            task_id="t-val",
            check_name="echo-ok",
            command=(sys.executable, "-c", "print('ok')"),
            workspace_dir=tmp_path,
            policy_ctx=ctx,
        )
        outcome = await backend.validate(req)
        assert outcome.evidence_id is not None
        assert ev.get_index_acl(outcome.evidence_id) == ("validator_only", "validator")
        stored_sub = ev.get_record(outcome.evidence_id)
        assert stored_sub.subject["visibility"] == "validator_only"
        assert stored_sub.subject["role"] == "validator"
        raw_sub = ev.get_bytes(outcome.evidence_id)
        with pytest.raises(PermissionError, match="#483 isolation"):
            assert_evidence_accessible("builder", raw_sub, db=db, evidence_id=outcome.evidence_id)
        assert_evidence_accessible("validator", raw_sub, db=db, evidence_id=outcome.evidence_id)

        # 2. StageValidatorRunner
        builder_ev = ev.put_bytes(b"builder artifact output", run_id="run-b1")
        runner = StageValidatorRunner(evidence_store=ev)
        stage_res = await runner.validate(
            StageValidationInput(
                run_id="run-b1",
                task_id="t-stage",
                stage_id="07-code",
                builder_output={"summary": "implemented feature", "evidence_refs": [builder_ev]},
                workspace_dir=tmp_path,
            )
        )
        assert stage_res.evidence_id is not None
        assert ev.get_index_acl(stage_res.evidence_id) == ("validator_only", "validator")
        stored_stage = ev.get_record(stage_res.evidence_id)
        assert stored_stage.subject["visibility"] == "validator_only"
        assert stored_stage.subject["role"] == "validator"
        raw_stage = ev.get_bytes(stage_res.evidence_id)
        with pytest.raises(PermissionError, match="#483 isolation"):
            assert_evidence_accessible(
                "builder", raw_stage, db=db, evidence_id=stage_res.evidence_id
            )
        assert_evidence_accessible("validator", raw_stage, db=db, evidence_id=stage_res.evidence_id)


def test_evidence_guard_depth_13_b64_separators_sqlite_error_and_human_only(tmp_path: Path) -> None:
    # 1. Depth-13 JSON fails closed; depth-11 clean JSON passes.
    depth_11: dict[str, Any] = {"leaf": "clean"}
    for _ in range(10):
        depth_11 = {"n": depth_11}
    assert not is_rubric_restricted_evidence(json.dumps(depth_11).encode("utf-8"))

    depth_13: dict[str, Any] = {"leaf": "clean"}
    for _ in range(12):
        depth_13 = {"n": depth_13}
    assert is_rubric_restricted_evidence(json.dumps(depth_13).encode("utf-8"))

    # 2. Base64-encoded rubric & hidden_tests blocked in JSON and plain text.
    b64_rubric = base64.b64encode(b"secret grading rubric criteria for stage 07").decode("ascii")
    b64_hidden = base64.b64encode(b"run hidden-tests suite now").decode("ascii")
    assert is_rubric_restricted_evidence(json.dumps({"blob": b64_rubric}).encode("utf-8"))
    assert is_rubric_restricted_evidence(f"opaque note: {b64_hidden}".encode())

    # 3. Separator variants blocked identically across spaces, hyphens, underscores.
    for variant in (
        "hidden tests failed",
        "hidden-tests-list",
        "validator-only artifact",
        "validator only notes",
        "grading-rubric score",
        "answer-key v1",
    ):
        assert is_rubric_restricted_evidence(json.dumps({"msg": variant}).encode("utf-8"))
        assert is_rubric_restricted_evidence(variant.encode("utf-8"))

    # 4. sqlite3.Error fails closed even for privileged validator role.
    class _FailingDb:
        def query_one(self, _sql: str, _params: tuple[Any, ...]) -> Any:
            raise sqlite3.DatabaseError("disk I/O error")

    clean_bytes = json.dumps({"ok": True}).encode("utf-8")
    assert is_rubric_restricted_evidence(
        clean_bytes, db=_FailingDb(), evidence_id="ev_" + "1" * 64  # type: ignore[arg-type]
    )
    for role in ("builder", *sorted(RUBRIC_ALLOWED_ROLES)):
        with pytest.raises(PermissionError, match="#483 isolation"):
            assert_evidence_accessible(
                role, clean_bytes, db=_FailingDb(), evidence_id="ev_" + "1" * 64  # type: ignore[arg-type]
            )

    # 5. human_only is DENIED for ALL MCP roles (including validator/adjudicator/redteam).
    db_path = tmp_path / ".raildeck" / "kernel.sqlite3"
    with KernelDatabase(db_path) as db:
        _seed_run(db, tmp_path)
        ev = EvidenceStore(tmp_path / ".raildeck" / "evidence", db=db)
        human_id = ev.put_bytes(
            b"human-only executive approval notes",
            run_id="run-b1",
            scope=AccessScope("human_only", "human"),
        )
        human_raw = ev.get_bytes(human_id)
        for role in ("builder", "orchestrator", *sorted(RUBRIC_ALLOWED_ROLES)):
            with pytest.raises(PermissionError, match="#483 isolation"):
                assert_evidence_accessible(role, human_raw, db=db, evidence_id=human_id)

    assert allowed_visibilities_for_role("builder") == ("public",)
    assert allowed_visibilities_for_role("validator") == ("public", "validator_only")
    assert "human_only" not in allowed_visibilities_for_role("validator")


def test_outbox_and_inbox_sql_visibility_filtering_and_promotion(tmp_path: Path) -> None:
    db_path = tmp_path / ".raildeck" / "kernel.sqlite3"
    with KernelDatabase(db_path) as db:
        _seed_run(db, tmp_path)
        ob = OutboxStore(db)
        ib = InboxStore(db, ob)

        e_pub = ob.append(OutboxEventInput("run-b1", "task.started", "builder"))
        e_val = ob.append(OutboxEventInput("run-b1", "stage.checked", "validator"))
        e_rub = ob.append(OutboxEventInput("run-b1", "rubric.scored", "system"))
        e_hum = ob.append(
            OutboxEventInput(
                "run-b1", "human.note", "human", visibility="human_only", owner_role="human"
            )
        )
        assert e_pub.visibility == "public"
        assert e_val.visibility == "validator_only"
        assert e_rub.visibility == "validator_only"
        assert e_hum.visibility == "human_only"

        m_pub = ib.send(
            InboxMessage(
                message_id="m-pub",
                run_id="run-b1",
                sender="builder",
                recipient="orchestrator",
                direction="agent_to_agent",
                kind="status",
                body="build complete",
            )
        )
        m_val = ib.send(
            InboxMessage(
                message_id="m-val",
                run_id="run-b1",
                sender="validator:08-testing",
                recipient="orchestrator",
                direction="agent_to_agent",
                kind="status",
                body="all checks green",
            )
        )
        m_hum = ib.send(
            InboxMessage(
                message_id="m-hum",
                run_id="run-b1",
                sender="human",
                recipient="orchestrator",
                direction="manager_to_agent",
                kind="whisper",
                body="private human guidance",
                visibility="human_only",
                owner_role="human",
            )
        )
        assert m_pub.visibility == "public"
        assert m_val.visibility == "validator_only" and m_val.owner_role == "validator"
        assert m_hum.visibility == "human_only"

        # Verify inbox.message_sent outbox events inherited exact visibility!
        builder_vis = allowed_visibilities_for_role("builder")
        val_vis = allowed_visibilities_for_role("validator")

        builder_outbox = ob.list_events("run-b1", allowed_visibilities=builder_vis)
        assert all(e.visibility == "public" for e in builder_outbox)
        assert e_val.event_id not in {e.event_id for e in builder_outbox}
        assert e_rub.event_id not in {e.event_id for e in builder_outbox}
        assert e_hum.event_id not in {e.event_id for e in builder_outbox}
        # Validator inbox.message_sent event MUST NOT leak into builder's SQL outbox query.
        assert all(e.payload.get("message_id") != "m-val" for e in builder_outbox)
        assert all(e.payload.get("message_id") != "m-hum" for e in builder_outbox)

        val_outbox = ob.list_events("run-b1", allowed_visibilities=val_vis)
        assert e_val.event_id in {e.event_id for e in val_outbox}
        assert e_hum.event_id not in {e.event_id for e in val_outbox}

        # Filter helpers strip human_only even for validator role.
        all_evt_dicts = [e.model_dump(mode="json") for e in ob.list_events("run-b1")]
        assert all(
            e["visibility"] != "human_only"
            for e in filter_outbox_events_for_role("validator", all_evt_dicts)
        )

        # Inbox SQL filtering on list_messages and receive_unread.
        builder_msgs = ib.list_messages("run-b1", allowed_visibilities=builder_vis)
        assert [m.message_id for m in builder_msgs] == ["m-pub"]
        assert [
            m.message_id
            for m in ib.receive_unread("run-b1", "orchestrator", allowed_visibilities=builder_vis)
        ] == ["m-pub"]
        assert [m.message_id for m in ib.list_messages("run-b1", allowed_visibilities=val_vis)] == [
            "m-pub",
            "m-val",
        ]

        all_msg_dicts = [m.model_dump(mode="json") for m in ib.list_messages("run-b1")]
        filtered_builder = filter_inbox_messages_for_role("builder", all_msg_dicts)
        assert [m["message_id"] for m in filtered_builder] == ["m-pub"]
        assert [
            m["message_id"] for m in filter_inbox_messages_for_role("validator", all_msg_dicts)
        ] == ["m-pub", "m-val"]


def test_llm_fs_read_tool_blocks_evidence_validators_symlinks_and_allows_source(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "ws"
    (ws / "src").mkdir(parents=True)
    (ws / "src" / "app.py").write_text("print('hello')\n", encoding="utf-8")
    blob = ws / ".raildeck" / "evidence" / "blobs" / ("ev_" + "0" * 64 + ".blob")
    blob.parent.mkdir(parents=True)
    blob.write_text("SECRET_RUBRIC_ON_DISK", encoding="utf-8")
    val_reg = ws / ".raildeck" / "validators" / "registry.json"
    val_reg.parent.mkdir(parents=True)
    val_reg.write_text("{}", encoding="utf-8")
    (ws / ".raildeck" / "kernel.sqlite3").write_bytes(b"sqlite")
    (ws / ".env").write_text("API_KEY=secret\n", encoding="utf-8")

    # Symlink inside workspace pointing at evidence blob & symlinked directory.
    ev_link = ws / "src" / "sneaky_link.txt"
    ev_link.symlink_to(blob)
    dir_link = ws / "alias_ev"
    dir_link.symlink_to(blob.parent)

    tool = _workspace_read_tool(ws)
    assert tool.handler is not None

    def _call(path: str) -> dict[str, Any]:
        handler = tool.handler
        assert handler is not None
        result = handler(
            ToolAction(tool_name="fs.read", effect=ToolEffect.READ, arguments={"path": path})
        )
        assert isinstance(result, dict)
        return result

    # Normal source file read succeeds.
    res = _call("src/app.py")
    assert "hello" in res["content"]

    # Direct protected Raildeck paths & credentials blocked.
    for blocked in (
        f".raildeck/evidence/blobs/{blob.name}",
        ".raildeck/validators/registry.json",
        ".raildeck/kernel.sqlite3",
        ".env",
        "src/app.py\x00.txt",
        "src/sneaky_link.txt",
        f"alias_ev/{blob.name}",
    ):
        with pytest.raises(PermissionError):
            _call(blocked)

    # Path traversal outside workspace blocked.
    with pytest.raises(ValueError, match="outside workspace"):
        _call("../outside.txt")

    # Layer 2 HOST_READ_PROTECTED_PATTERNS also blocks .raildeck/evidence and .raildeck/validators.
    assert is_read_protected_path(f".raildeck/evidence/blobs/{blob.name}", str(ws))
    assert is_read_protected_path(".raildeck/validators/registry.json", str(ws))
