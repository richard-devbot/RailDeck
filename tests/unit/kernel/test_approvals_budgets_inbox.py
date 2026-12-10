"""Unit tests for ApprovalStore (SoD/scrypt/digest/expiry), BudgetLedger, and InboxStore."""

from __future__ import annotations

from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest

from raildeck.contracts import (
    AgentRole,
    BudgetCeiling,
    GatePolicy,
    InboxMessage,
    Run,
    Task,
    TaskState,
    ValidationVerdict,
    utc_now,
)
from raildeck.kernel.approvals import (
    ApprovalCheck,
    ApprovalError,
    ApprovalInvalidError,
    ApprovalRequest,
    ApprovalStore,
    PrincipalAuthError,
    PrincipalCreate,
    SeparationOfDutiesError,
)
from raildeck.kernel.budgets import BudgetExceededError, BudgetLedger, BudgetUsage
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.inbox import InboxStore
from raildeck.kernel.tasks import TaskStore

pytestmark = pytest.mark.unit


def _setup_run(db: KernelDatabase, run_id: str = "run-1") -> None:
    TaskStore(db).create_run(
        Run(run_id=run_id, workspace_root="/repo", spec_digest="sha256:spec"),
    )


def test_approvals_scrypt_sod_digest_binding_and_expiry(tmp_path: Path) -> None:
    now_box: list[datetime] = [utc_now()]
    with KernelDatabase(tmp_path / "k.db") as db:
        _setup_run(db)
        store = ApprovalStore(db, clock=lambda: now_box[0])

        store.register_principal(
            PrincipalCreate("alice", "Alice Reviewer", ("reviewer", "releaser"), "s3cret-alice!"),
        )
        store.register_principal(
            PrincipalCreate("bob", "Bob Releaser", ("releaser",), "s3cret-bob!"),
        )
        store.register_principal(
            PrincipalCreate("carol", "Carol Builder", ("builder", "reviewer"), "s3cret-carol!"),
        )

        # Plaintext secret must NEVER be persisted in SQLite.
        raw_row = db.query_one(
            "SELECT secret_salt, secret_hash FROM principals WHERE principal_id = 'alice'",
        )
        assert raw_row is not None
        assert "s3cret-alice!" not in str(raw_row["secret_hash"])
        assert store.authenticate("alice", "wrong") is None
        assert store.authenticate("alice", "s3cret-alice!") is not None

        g2 = GatePolicy(
            gate_id="G2_REVIEW",
            stage="review",
            required_roles=("reviewer",),
            forbid_builder_self_approval=True,
        )
        g3 = GatePolicy(
            gate_id="G3_RELEASE",
            stage="release",
            required_roles=("releaser",),
            distinct_from_gates=("G2_REVIEW",),
            forbid_builder_self_approval=True,
        )

        # Wrong credentials rejected.
        with pytest.raises(PrincipalAuthError):
            store.record_approval(
                ApprovalRequest("run-1", g2, "alice", "bad-pass", "reviewer", "sha256:diff1"),
            )

        # Builder self-approval rejected.
        with pytest.raises(SeparationOfDutiesError):
            store.record_approval(
                ApprovalRequest(
                    "run-1",
                    g2,
                    "carol",
                    "s3cret-carol!",
                    "reviewer",
                    "sha256:diff1",
                    builder_principal_id="carol",
                ),
            )

        # Alice approves G2_REVIEW bound to sha256:diff1.
        apr_g2 = store.record_approval(
            ApprovalRequest(
                "run-1",
                g2,
                "alice",
                "s3cret-alice!",
                "reviewer",
                "sha256:diff1",
                ttl_seconds=120,
                builder_principal_id="carol",
                verdict=ValidationVerdict.PASS,
            ),
        )
        assert store.verify_approval("run-1", "G2_REVIEW", "sha256:diff1").approval_id == (
            apr_g2.approval_id
        )

        # Cross-gate SoD: Alice CANNOT also approve G3_RELEASE.
        with pytest.raises(SeparationOfDutiesError):
            store.record_approval(
                ApprovalRequest(
                    "run-1",
                    g3,
                    "alice",
                    "s3cret-alice!",
                    "releaser",
                    "sha256:diff1",
                    verdict=ValidationVerdict.PASS,
                ),
            )

        # Distinct principal Bob CAN approve G3_RELEASE.
        store.record_approval(
            ApprovalRequest(
                "run-1",
                g3,
                "bob",
                "s3cret-bob!",
                "releaser",
                "sha256:diff1",
                verdict=ValidationVerdict.PASS,
            ),
        )
        assert store.verify_approval("run-1", "G3_RELEASE", "sha256:diff1").principal_id == "bob"

        # Digest mutation invalidates approval.
        with pytest.raises(ApprovalInvalidError):
            store.verify_approval("run-1", "G2_REVIEW", "sha256:diff2-mutated")

        # Expiry invalidates approval.
        with pytest.raises(ApprovalInvalidError):
            store.verify_approval_check(
                ApprovalCheck(
                    run_id="run-1",
                    gate_id="G2_REVIEW",
                    artifact_digest="sha256:diff1",
                    now=now_box[0] + timedelta(seconds=121),
                ),
            )

        # Zero-cost indefinite input_required suspension releases lease.
        tasks = TaskStore(db)
        tasks.create_task(
            Task(task_id="t1", run_id="run-1", stage="review", role=AgentRole.BUILDER, title="PR"),
        )
        tasks.lease_task("t1", "worker-1")
        assert store.suspend_for_approval("t1", "G2_REVIEW", reason="awaiting review") is (
            TaskState.INPUT_REQUIRED
        )
        suspended = tasks.get_task("t1")
        assert suspended.state is TaskState.INPUT_REQUIRED
        assert suspended.lease_owner is None
        assert suspended.suspension_kind == "approval_gate"

        # Terminal tasks (SUCCEEDED, FAILED, CANCELLED) cannot be resurrected via suspend.
        for tid, terminal_state in (
            ("t-term-ok", TaskState.SUCCEEDED),
            ("t-term-fail", TaskState.FAILED),
            ("t-term-cancel", TaskState.CANCELLED),
        ):
            tasks.create_task(
                Task(
                    task_id=tid,
                    run_id="run-1",
                    stage="review",
                    role=AgentRole.BUILDER,
                    title=tid,
                    state=terminal_state,
                ),
            )
            with pytest.raises(ApprovalError, match="terminal"):
                store.suspend_for_approval(tid, "G2_REVIEW")
            assert tasks.get_task(tid).state is terminal_state


def test_budget_ledger_honest_telemetry_and_ceilings(tmp_path: Path) -> None:
    with KernelDatabase(tmp_path / "k.db") as db:
        _setup_run(db)
        ledger = BudgetLedger(db)
        ceiling = BudgetCeiling(
            max_cost_usd=Decimal("1.00"),
            max_tokens=1_000,
            max_agent_exec_ms=5_000,
        )

        # Unpriced usage renders honestly as `unpriced`, never `$0.00`.
        s1 = ledger.record_usage(
            BudgetUsage(
                run_id="run-1",
                task_id="t1",
                cost_usd=None,
                input_tokens=100,
                output_tokens=50,
                agent_exec_ms=1_000,
                human_wait_ms=86_400_000,  # 24h overnight wait must NOT trip agent_exec_ms (#629)
                infra_retry_delta=2,
                content_attempt_delta=0,
            ),
            ceiling=ceiling,
        )
        assert s1.total_cost_usd is None
        assert s1.cost_display == "unpriced"
        assert s1.agent_exec_ms == 1_000
        assert s1.human_wait_ms == 86_400_000
        assert s1.infra_retry_count == 2
        assert s1.content_attempt_count == 0

        # Explicit $0.0000 is distinct from unpriced on a clean task.
        s_zero = ledger.record_usage(
            BudgetUsage(run_id="run-1", task_id="t_zero", cost_usd=Decimal("0")),
        )
        assert s_zero.total_cost_usd == Decimal("0")
        assert s_zero.cost_display == "$0.0000"

        # Exceeding max_agent_exec_ms trips BudgetExceededError and rolls back atomically.
        with pytest.raises(BudgetExceededError) as exc_info:
            ledger.record_usage(
                BudgetUsage(run_id="run-1", task_id="t1", agent_exec_ms=4_500),
                ceiling=ceiling,
            )
        assert exc_info.value.metric == "max_agent_exec_ms"
        assert ledger.summarize("run-1", task_id="t1").agent_exec_ms == 1_000


def test_bidirectional_inbox_send_receive_ack_and_filter(tmp_path: Path) -> None:
    with KernelDatabase(tmp_path / "k.db") as db:
        _setup_run(db)
        inbox = InboxStore(db)

        m1 = inbox.send(
            InboxMessage(
                message_id="msg-1",
                run_id="run-1",
                sender="manager",
                recipient="builder-1",
                direction="manager_to_agent",
                kind="whisper",
                body="Use SQLite STRICT mode",
            ),
        )
        m2 = inbox.send(
            InboxMessage(
                message_id="msg-2",
                run_id="run-1",
                sender="builder-1",
                recipient="manager",
                direction="agent_to_manager",
                kind="question",
                body="Should we keep WAL enabled?",
            ),
        )
        m3 = inbox.send(
            InboxMessage(
                message_id="msg-3",
                run_id="run-1",
                sender="builder-1",
                recipient="validator-1",
                direction="agent_to_agent",
                kind="status",
                body="Patch ready for verification",
            ),
        )

        assert [m.message_id for m in inbox.receive_unread("run-1", "builder-1")] == [m1.message_id]
        assert [m.message_id for m in inbox.receive_unread("run-1", "manager")] == [m2.message_id]
        assert [m.message_id for m in inbox.receive_unread("run-1", "validator-1")] == [
            m3.message_id
        ]

        acked = inbox.ack("msg-1")
        assert acked.acked_at is not None
        assert inbox.receive_unread("run-1", "builder-1") == []
        # Idempotent second ack preserves original timestamp.
        assert inbox.ack("msg-1").acked_at == acked.acked_at

        agent_to_mgr = inbox.list_messages("run-1", direction="agent_to_manager")
        assert [m.message_id for m in agent_to_mgr] == ["msg-2"]
        assert len(inbox.list_messages("run-1")) == 3


def test_approvals_deactivation_rejections_verdict_and_bidirectional_sod(tmp_path: Path) -> None:
    with KernelDatabase(tmp_path / "k_sod.db") as db:
        _setup_run(db, "run-a")
        _setup_run(db, "run-b")
        store = ApprovalStore(db)
        store.register_principal(
            PrincipalCreate("alice", "Alice", ("reviewer", "releaser"), "pw-alice")
        )
        store.register_principal(
            PrincipalCreate("bob", "Bob", ("reviewer", "releaser"), "pw-bob")
        )
        store.register_principal(
            PrincipalCreate("dave", "Dave", ("reviewer", "releaser"), "pw-dave")
        )

        # Deactivated principal cannot authenticate or approve.
        deactivated = store.deactivate_principal("dave")
        assert deactivated.active is False
        assert store.authenticate("dave", "pw-dave") is None
        assert any(p.principal_id == "alice" for p in store.list_principals(active_only=True))

        g2 = GatePolicy(gate_id="G2_REVIEW", stage="review", required_roles=("reviewer",))
        g3 = GatePolicy(
            gate_id="G3_RELEASE",
            stage="release",
            required_roles=("releaser",),
            distinct_from_gates=("G2_REVIEW",),
            max_approval_ttl_seconds=3600,
        )

        # Role, digest, TTL, and min_verdict / require_verdict fail-closed checks.
        with pytest.raises(ApprovalError, match="not permitted"):
            store.record_approval(
                ApprovalRequest("run-a", g2, "alice", "pw-alice", "releaser", "sha256:d1")
            )
        with pytest.raises(ApprovalInvalidError, match="artifact_digest"):
            store.record_approval(ApprovalRequest("run-a", g2, "alice", "pw-alice", "reviewer", ""))
        with pytest.raises(ApprovalInvalidError, match="ttl_seconds"):
            store.record_approval(
                ApprovalRequest(
                    "run-a", g3, "bob", "pw-bob", "releaser", "sha256:d1", ttl_seconds=0
                )
            )
        with pytest.raises(ApprovalInvalidError, match="ttl_seconds"):
            store.record_approval(
                ApprovalRequest(
                    "run-a", g3, "bob", "pw-bob", "releaser", "sha256:d1", ttl_seconds=3601
                )
            )
        with pytest.raises(ApprovalInvalidError, match="none was recorded"):
            store.record_approval(
                ApprovalRequest(
                    "run-a", g2, "alice", "pw-alice", "reviewer", "sha256:d1", require_verdict=True
                )
            )
        with pytest.raises(ApprovalInvalidError, match="fails gate minimum"):
            store.record_approval(
                ApprovalRequest(
                    "run-a",
                    g2,
                    "alice",
                    "pw-alice",
                    "reviewer",
                    "sha256:d1",
                    verdict=ValidationVerdict.FAIL,
                )
            )

        # Rejections bypass min_verdict and cross-gate SoD (G2 approver CAN reject G3).
        store.record_approval(
            ApprovalRequest(
                "run-a",
                g2,
                "alice",
                "pw-alice",
                "reviewer",
                "sha256:d1",
                verdict=ValidationVerdict.PASS,
            )
        )
        rej = store.record_approval(
            ApprovalRequest(
                "run-a",
                g3,
                "alice",
                "pw-alice",
                "releaser",
                "sha256:d1",
                decision="rejected",
                verdict=ValidationVerdict.FAIL,
            )
        )
        assert rej.decision == "rejected"

        # A prior REJECTION on G3 does NOT block Bob from approving G2 on run-b.
        store.record_approval(
            ApprovalRequest(
                "run-b", g3, "bob", "pw-bob", "releaser", "sha256:d2", decision="rejected"
            )
        )
        store.record_approval(
            ApprovalRequest(
                "run-b",
                g2,
                "bob",
                "pw-bob",
                "reviewer",
                "sha256:d2",
                verdict=ValidationVerdict.PASS,
            )
        )

        # Bidirectional cross-gate SoD: Alice approving G3 FIRST blocks Alice from approving G2!
        store.record_approval(
            ApprovalRequest(
                "run-b",
                g3,
                "alice",
                "pw-alice",
                "releaser",
                "sha256:d2",
                verdict=ValidationVerdict.PASS,
            )
        )
        with pytest.raises(SeparationOfDutiesError, match="already approved distinct gate"):
            store.record_approval(
                ApprovalRequest(
                    "run-b",
                    g2,
                    "alice",
                    "pw-alice",
                    "reviewer",
                    "sha256:d2",
                    verdict=ValidationVerdict.PASS,
                )
            )


def test_approvals_require_verdict_default_inbox_builders_and_stage_normalization(
    tmp_path: Path,
) -> None:
    with KernelDatabase(tmp_path / "k_c2.db") as db:
        _setup_run(db, "run-c2")
        store = ApprovalStore(db)
        inbox = InboxStore(db)
        tasks = TaskStore(db)
        store.register_principal(
            PrincipalCreate("ext-coder", "Ext Coder", ("reviewer",), "pw-ext")
        )
        store.register_principal(
            PrincipalCreate("alice", "Alice Reviewer", ("reviewer",), "pw-alice")
        )
        g2 = GatePolicy(
            gate_id="G2_REVIEW", stage="09-deployment.prod", required_roles=("reviewer",)
        )

        # Default require_verdict=True fails closed when no validation verdict exists.
        with pytest.raises(ApprovalInvalidError, match="none was recorded"):
            store.record_approval(
                ApprovalRequest("run-c2", g2, "alice", "pw-alice", "reviewer", "sha256:d1")
            )

        # Inbox harness_submission actors are derived as builders and cannot self-approve.
        inbox.send(
            InboxMessage(
                message_id="msg-sub-1",
                run_id="run-c2",
                sender="kernel",
                recipient="orchestrator",
                direction="agent_to_manager",
                kind="status",
                body="Submitted patch",
                payload={"kind": "harness_submission", "submitted_by": "ext-coder"},
            )
        )
        builders = store.derive_run_builders("run-c2")
        assert "ext-coder" in builders
        assert "kernel" not in builders
        with pytest.raises(SeparationOfDutiesError, match="cannot self-approve"):
            store.record_approval(
                ApprovalRequest(
                    "run-c2",
                    g2,
                    "ext-coder",
                    "pw-ext",
                    "reviewer",
                    "sha256:d1",
                    verdict=ValidationVerdict.PASS,
                )
            )

        # Dotted run-wide stage sees 0-attempt FAILED task as FAIL and blocks approval.
        tasks.create_task(
            Task(
                task_id="t-fail-0att",
                run_id="run-c2",
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Failed with 0 attempts",
                state=TaskState.FAILED,
            )
        )
        assert store.derive_latest_verdict("run-c2", stage="09-deployment.prod") is (
            ValidationVerdict.FAIL
        )
        with pytest.raises(ApprovalInvalidError, match="fails gate minimum"):
            store.record_approval(
                ApprovalRequest(
                    "run-c2",
                    g2,
                    "alice",
                    "pw-alice",
                    "reviewer",
                    "sha256:d1",
                    verdict=ValidationVerdict.PASS,
                )
            )
