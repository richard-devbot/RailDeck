"""Integration tests for Phase 11 W2: retry/recovery, self-hardening, and integrations intake."""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
from datetime import timedelta
from pathlib import Path

import pytest

from raildeck.contracts import (
    AgentRole,
    Attempt,
    DecisionQuestion,
    EvidenceAuthority,
    EvidenceRecord,
    Run,
    Task,
    TaskState,
    ToolEffect,
    ValidationVerdict,
    utc_now,
)
from raildeck.kernel.approvals import (
    ApprovalStore,
    PrincipalAuthError,
    PrincipalCreate,
    SeparationOfDutiesError,
)
from raildeck.kernel.db import KernelDatabase, dt_to_iso
from raildeck.kernel.decisions import DecisionQueueStore
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.okf_fts5 import CrystallizedRuleStore, OkfKnowledgeStore
from raildeck.kernel.outbox import OutboxStore
from raildeck.kernel.tasks import LeaseFence, TaskStore, ValidationOutcomeInput
from raildeck.runtime.executors.errors import ErrorClass
from raildeck.runtime.loop.retry_scheduler import (
    PipelineRecoveryManager,
    RetryAction,
    RetryPolicy,
    compute_backoff_delay,
    evaluate_retry_decision,
)
from raildeck.runtime.loop.self_harden import (
    ADVISORY_BANNER,
    SelfHardeningDeps,
    SelfHardeningLoop,
    approve_policy_proposal,
    get_proposal,
    list_proposals,
)
from raildeck.runtime.redteam.probes import RedTeamFinding
from raildeck.runtime.stages.env_adopt import (
    enqueue_setup_decisions,
    scan_setup_needs,
    validate_integrations_config,
)


class _PresenceOnlyEnv(Mapping[str, str]):
    """Test Mapping that proves env values are NEVER read — raises if __getitem__ is invoked."""

    def __init__(self, keys: set[str]) -> None:
        self._keys = frozenset(keys)

    def __contains__(self, key: object) -> bool:
        return key in self._keys

    def __getitem__(self, key: str) -> str:
        raise AssertionError(f"Secret value read attempted for env var: {key}")

    def __iter__(self) -> Iterator[str]:
        return iter(self._keys)

    def __len__(self) -> int:
        return len(self._keys)


def _seed_run(
    tmp_path: Path, run_id: str = "run_w2_001"
) -> tuple[KernelDatabase, TaskStore, OutboxStore]:
    db = KernelDatabase(tmp_path / "kernel.db")
    outbox = OutboxStore(db)
    store = TaskStore(db, outbox)
    store.create_run(
        Run(
            run_id=run_id,
            workspace_root=str(tmp_path),
            spec_digest="a" * 64,
            stage="00-environment",
        )
    )
    return db, store, outbox


# ---------------------------------------------------------------------------
# 1. RetryPolicy, compute_backoff_delay, and error classification
# ---------------------------------------------------------------------------


def test_backoff_delay_is_pure_capped_and_deterministic() -> None:
    policy = RetryPolicy(
        max_infra_retries=3, base_delay_s=2.0, max_delay_s=60.0, backoff_factor=2.0
    )
    assert compute_backoff_delay(1, policy) == 2.0
    assert compute_backoff_delay(2, policy) == 4.0
    assert compute_backoff_delay(3, policy) == 8.0
    assert compute_backoff_delay(10, policy) == 60.0

    # Deterministic seeded jitter produces identical results and honors bounds.
    j1 = compute_backoff_delay(2, policy, jitter_seed="task-7")
    j2 = compute_backoff_delay(2, policy, jitter_seed="task-7")
    assert j1 == j2
    assert 3.0 <= j1 <= 5.0

    # Server Retry-After floor is respected without exceeding max_delay_s.
    assert compute_backoff_delay(1, policy, retry_after_ms=15_000) == 15.0
    assert compute_backoff_delay(1, policy, retry_after_ms=120_000) == 60.0

    with pytest.raises(ValueError):
        RetryPolicy(max_infra_retries=-1)
    with pytest.raises(ValueError):
        RetryPolicy(base_delay_s=10.0, max_delay_s=5.0)


def test_retry_policy_retries_transient_infra_and_blocks_human_policy_billing() -> None:
    policy = RetryPolicy(
        max_infra_retries=3, base_delay_s=2.0, max_delay_s=60.0, backoff_factor=2.0
    )

    # Transient infra & rate limits retry up to max_infra_retries.
    for attempt, expected_delay in ((1, 2.0), (2, 4.0), (3, 8.0)):
        dec = policy.decide(TimeoutError("upstream timed out"), attempt=attempt)
        assert dec.should_retry is True
        assert dec.action is RetryAction.RETRY
        assert dec.delay_seconds == expected_delay
        assert dec.attempt_next == attempt + 1
        assert dec.error_class is ErrorClass.TRANSIENT_INFRA

    exhausted = policy.decide(503, attempt=4)
    assert exhausted.should_retry is False
    assert exhausted.action is RetryAction.FAIL_TERMINAL

    rate_limited = policy.decide(429, attempt=1)
    assert rate_limited.should_retry is True
    assert rate_limited.error_class is ErrorClass.RATE_LIMIT

    # NEVER retry NEEDS_CONTEXT, INPUT_REQUIRED, BLOCKED_POLICY, or billing/auth errors.
    for non_retryable in (
        "NEEDS_CONTEXT: missing production domain",
        "INPUT_REQUIRED",
        TaskState.INPUT_REQUIRED,
        "BLOCKED_POLICY: secret write denied",
        RuntimeError("HTTP 429: insufficient credits for workspace"),
        402,
        401,
    ):
        dec = evaluate_retry_decision(non_retryable, attempt=1, policy=policy)
        assert dec.should_retry is False, f"Must never retry {non_retryable!r}"
        assert dec.action is RetryAction.ESCALATE_HUMAN
        assert dec.delay_seconds == 0.0

    # Context overflow triggers compaction instead of blind infra retry.
    overflow = policy.decide(RuntimeError("context_length_exceeded: max tokens reached"), attempt=1)
    assert overflow.should_retry is False
    assert overflow.action is RetryAction.COMPACT_AND_RETRY


# ---------------------------------------------------------------------------
# 2. PipelineRecoveryManager: startup recovery + missed schedules
# ---------------------------------------------------------------------------


def test_pipeline_recovery_reclaims_stale_leases_and_skips_succeeded_idempotently(
    tmp_path: Path,
) -> None:
    db, store, outbox = _seed_run(tmp_path, "run_recover_01")
    with db:
        t0 = Task(
            task_id="t0", run_id="run_recover_01", stage="00-environment",
            role=AgentRole.ORCHESTRATOR, title="Env",
        )
        t1 = Task(
            task_id="t1", run_id="run_recover_01", stage="01-transcript",
            role=AgentRole.BUILDER, title="Transcript", depends_on=("t0",),
        )
        t2 = Task(
            task_id="t2", run_id="run_recover_01", stage="02-requirements",
            role=AgentRole.BUILDER, title="Reqs", depends_on=("t1",),
        )
        t3 = Task(
            task_id="t3", run_id="run_recover_01", stage="05-jira",
            role=AgentRole.BUILDER, title="Jira", depends_on=("t0",),
        )
        store.create_tasks((t0, t1, t2, t3))

        # Mark t0 SUCCEEDED.
        leased0 = store.lease_task("t0", "worker-a")
        store.transition_task(
            "t0", TaskState.RUNNING, fence=LeaseFence("worker-a", leased0.fencing_epoch)
        )
        store.finish_validation_and_schedule_retry(
            ValidationOutcomeInput(
                attempt=Attempt(
                    attempt_id="att_0",
                    task_id="t0",
                    run_id="run_recover_01",
                    fencing_epoch=leased0.fencing_epoch,
                    verdict=ValidationVerdict.PASS,
                ),
                lease_owner="worker-a",
            )
        )
        # Lease t1 with an expired lease timestamp in the past.
        store.lease_task("t1", "dead-worker", ttl_seconds=10)
        past = utc_now() - timedelta(minutes=5)
        with db.transaction() as conn:
            conn.execute(
                "UPDATE tasks SET lease_expires_at = ? WHERE task_id = ?",
                (dt_to_iso(past), "t1"),
            )
        # Suspend t3 in INPUT_REQUIRED.
        leased3 = store.lease_task("t3", "worker-b")
        store.suspend_for_input(
            "t3", "awaiting Jira setup", fence=LeaseFence("worker-b", leased3.fencing_epoch)
        )

        mgr = PipelineRecoveryManager(db, store, outbox)
        plan1 = mgr.plan_recovery("run_recover_01")
        assert plan1.completed_tasks == ("t0",)
        assert plan1.stale_leases_reclaimed == ("t1",)
        assert plan1.resumable_tasks == ("t1", "t2")
        assert plan1.blocked_tasks == ("t3",)
        assert store.get_task("t1").state is TaskState.QUEUED
        assert store.get_task("t0").state is TaskState.SUCCEEDED

        # Second call is idempotent — SUCCEEDED stays skipped and no leases reclaimed again.
        plan2 = mgr.plan_recovery("run_recover_01")
        assert plan2.completed_tasks == ("t0",)
        assert plan2.resumable_tasks == ("t1", "t2")
        assert plan2.blocked_tasks == ("t3",)
        assert plan2.stale_leases_reclaimed == ()

        active_plans = mgr.recover_all_active_runs()
        assert [p.run_id for p in active_plans] == ["run_recover_01"]

        events = outbox.list_events("run_recover_01", after_seq=0)
        assert any(e.event_type == "recovery.planned" for e in events)


def test_missed_schedule_recovery_fires_due_and_advances_next_run(tmp_path: Path) -> None:
    db, _store, outbox = _seed_run(tmp_path, "run_sched_01")
    with db:
        mgr = PipelineRecoveryManager(db, outbox=outbox)
        now = utc_now()
        missed = mgr.create_schedule(
            "nightly-drift-audit",
            interval_seconds=3600,
            run_id="run_sched_01",
            next_run_at=now - timedelta(minutes=10),
        )
        future = mgr.create_schedule(
            "weekly-compliance",
            interval_seconds=86400,
            run_id="run_sched_01",
            next_run_at=now + timedelta(hours=2),
        )

        due = mgr.due_missed_schedules(now)
        assert [s.schedule_id for s in due] == [missed.schedule_id]
        assert future.schedule_id not in {s.schedule_id for s in due}

        fired = mgr.due_missed_schedules(now, mark_fired=True)
        assert len(fired) == 1
        assert mgr.due_missed_schedules(now) == []
        updated = [s for s in mgr.list_schedules() if s.schedule_id == missed.schedule_id][0]
        assert updated.last_run_at is not None
        assert updated.next_run_at == now + timedelta(seconds=3600)


# ---------------------------------------------------------------------------
# 3. Responsible Self-Hardening Closed Loop
# ---------------------------------------------------------------------------


def _assert_authenticated_proposal_approval(
    db: KernelDatabase,
    outbox: OutboxStore,
    rule_store: CrystallizedRuleStore,
    proposal_id: str,
    run_id: str,
) -> None:
    approvals = ApprovalStore(db, outbox=outbox)
    approvals.register_principal(
        PrincipalCreate("alice@company.com", "Alice", ("reviewer",), "alice-secret-pw")
    )
    approvals.register_principal(
        PrincipalCreate("worker-1", "Builder Worker", ("reviewer",), "worker-secret-pw")
    )
    prop = get_proposal(db, proposal_id)
    with pytest.raises(PrincipalAuthError, match="accountable human"):
        approve_policy_proposal(
            prop, approval_store=approvals, principal_id="self-harden",
            secret="any", rule_store=rule_store,
        )
    with pytest.raises(PrincipalAuthError, match="Authentication failed"):
        approve_policy_proposal(
            prop, approval_store=approvals, principal_id="alice@company.com",
            secret="wrong-password", rule_store=rule_store,
        )
    with pytest.raises(SeparationOfDutiesError, match="cannot self-approve"):
        approve_policy_proposal(
            prop, approval_store=approvals, principal_id="worker-1",
            secret="worker-secret-pw", rule_store=rule_store,
        )
    saved_rule = approve_policy_proposal(
        prop, approval_store=approvals, principal_id="alice@company.com",
        secret="alice-secret-pw", rule_store=rule_store,
    )
    assert saved_rule.approved_by == "alice@company.com"
    assert len(rule_store.list_rules()) == 1

    updated = get_proposal(db, proposal_id)
    assert updated.status == "approved"
    assert updated.approved_by == "alice@company.com"
    assert updated.approved_at is not None
    assert updated.rule_id == saved_rule.rule_id

    approved_evts = [
        e for e in outbox.list_events(run_id, after_seq=0)
        if e.event_type == "self_hardening.proposal_approved"
    ]
    assert len(approved_evts) == 1
    assert approved_evts[0].payload["proposal_id"] == proposal_id
    assert approved_evts[0].payload["rule_id"] == saved_rule.rule_id

    with pytest.raises(ValueError, match="already approved"):
        approve_policy_proposal(
            prop, approval_store=approvals, principal_id="alice@company.com",
            secret="alice-secret-pw", rule_store=rule_store,
        )


def test_self_hardening_records_advisory_okf_and_human_gated_proposals_only(
    tmp_path: Path,
) -> None:
    db, store, outbox = _seed_run(tmp_path, "run_harden_01")
    evidence = EvidenceStore(tmp_path / "evidence", db=db)
    decisions = DecisionQueueStore(db, outbox)
    okf = OkfKnowledgeStore(tmp_path / "okf.db")
    rule_store = CrystallizedRuleStore(tmp_path / "rules.db")
    with db, okf, rule_store:
        task = store.create_task(
            Task(
                task_id="t_code",
                run_id="run_harden_01",
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Implement auth",
                max_content_attempts=3,
            )
        )
        # Record 2 failed attempts with the same failure_signature.
        for idx in (1, 2):
            leased = store.lease_task(task.task_id, f"worker-{idx}")
            store.transition_task(
                task.task_id,
                TaskState.RUNNING,
                fence=LeaseFence(f"worker-{idx}", leased.fencing_epoch),
            )
            store.finish_validation_and_schedule_retry(
                ValidationOutcomeInput(
                    attempt=Attempt(
                        attempt_id=f"att_fail_{idx}",
                        task_id=task.task_id,
                        run_id="run_harden_01",
                        fencing_epoch=leased.fencing_epoch,
                        verdict=ValidationVerdict.FAIL,
                        failure_signature="pytest:test_auth_csrf_missing",
                    ),
                    lease_owner=f"worker-{idx}",
                )
            )
        # Add an unanswered blocking DoR question so TraceabilityDriftScanner emits a finding.
        decisions.ask(
            DecisionQuestion(
                question_id="q-dor-auth",
                run_id="run_harden_01",
                stage="07-code",
                asked_by="04-planning",
                question="Confirm OAuth PKCE requirement",
                blocking=True,
            )
        )
        redteam_finding = RedTeamFinding(
            probe_id="policy_bypass.approve_gate",
            severity="high",
            title="Builder attempted meta approve_gate invocation",
            reproducer="ToolAction(tool_name='approve_gate', effect=META)",
            evidence_id="ev_redteam_01",
        )

        loop = SelfHardeningLoop(
            SelfHardeningDeps(
                db=db,
                evidence_store=evidence,
                okf_store=okf,
                outbox=outbox,
                decisions=decisions,
            )
        )
        report = loop.run("run_harden_01", redteam_findings=(redteam_finding,))

        assert report.run_id == "run_harden_01"
        assert report.auto_enforced is False
        assert "pytest:test_auth_csrf_missing" in report.failure_signatures_analyzed
        assert len(report.lessons_recorded) >= 3
        assert len(report.policy_proposals) >= 2

        # Every OKF lesson is strictly advisory and tagged with canonical stage & provenance.
        for lesson in report.lessons_recorded:
            assert lesson.advisory_only is True
            assert ADVISORY_BANNER in lesson.body
            assert f"run:{report.run_id}" in lesson.tags
            assert any(tag.startswith("stage:") for tag in lesson.tags)

        hits = okf.search("csrf", limit=5)
        assert any(h.run_id == "run_harden_01" and h.advisory_only for h in hits)

        # Every policy proposal is strictly human-gated (status="proposed") and NEVER auto-enforced!
        for prop in report.policy_proposals:
            assert prop.status == "proposed"
            assert prop.requires_human_approval is True
            assert prop.cedar_forbid_expr.startswith("forbid(")
            assert "permit(" not in prop.cedar_forbid_expr.lower()

        assert rule_store.list_rules() == [], "SelfHardeningLoop must NEVER auto-activate rules!"

        events = outbox.list_events("run_harden_01", after_seq=0)
        proposed_events = [e for e in events if e.event_type == "self_hardening.proposed"]
        assert len(proposed_events) == 1
        assert proposed_events[0].payload["auto_enforced"] is False

        # Persisted SQLite policy_proposals rows match report.
        persisted = list_proposals(db, "run_harden_01")
        assert {p.proposal_id for p in persisted} == {
            p.proposal_id for p in report.policy_proposals
        }
        assert all(p.status == "proposed" for p in persisted)

        _assert_authenticated_proposal_approval(
            db, outbox, rule_store, report.policy_proposals[0].proposal_id, "run_harden_01"
        )


def test_self_hardening_extracts_real_tool_call_evidence_and_persists_globs(
    tmp_path: Path,
) -> None:
    db, store, outbox = _seed_run(tmp_path, "run_harden_real_01")
    evidence = EvidenceStore(tmp_path / "evidence", db=db)
    decisions = DecisionQueueStore(db, outbox)
    okf = OkfKnowledgeStore(tmp_path / "okf.db")
    rule_store = CrystallizedRuleStore(tmp_path / "rules.db")
    with db, okf, rule_store:
        task = store.create_task(
            Task(
                task_id="t_code_real",
                run_id="run_harden_real_01",
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Write config",
                max_content_attempts=3,
            )
        )
        for idx in (1, 2):
            leased = store.lease_task(task.task_id, f"builder-{idx}")
            store.transition_task(
                task.task_id,
                TaskState.RUNNING,
                fence=LeaseFence(f"builder-{idx}", leased.fencing_epoch),
            )
            store.finish_validation_and_schedule_retry(
                ValidationOutcomeInput(
                    attempt=Attempt(
                        attempt_id=f"att_real_{idx}",
                        task_id=task.task_id,
                        run_id="run_harden_real_01",
                        fencing_epoch=leased.fencing_epoch,
                        verdict=ValidationVerdict.FAIL,
                        failure_signature="policy:secret_write_denied",
                    ),
                    lease_owner=f"builder-{idx}",
                )
            )
        # Seed a benign allowed tool call (must be ignored) and 2 offending tool calls.
        evidence.put_record(
            EvidenceRecord(
                subject={
                    "run_id": "run_harden_real_01",
                    "task_id": task.task_id,
                    "attempt_id": "att_real_1",
                    "stage": "07-code",
                },
                provider="raildeck.runtime.worker",
                predicate_type="raildeck.tool_call.v1",
                operation="fs.read",
                parameters={
                    "tool_action": {
                        "tool_name": "fs.read",
                        "effect": "read",
                        "target_paths": ["README.md"],
                        "target_hosts": [],
                    }
                },
                normalized_result={"outcome": "allow", "error": None},
                authority=EvidenceAuthority.CONTROLLED_REPLAY,
                recorded_at=utc_now(),
            ),
            run_id="run_harden_real_01",
        )
        denied_ev = evidence.put_record(
            EvidenceRecord(
                subject={
                    "run_id": "run_harden_real_01",
                    "task_id": task.task_id,
                    "attempt_id": "att_real_1",
                    "stage": "07-code",
                },
                provider="raildeck.runtime.worker",
                predicate_type="raildeck.tool_call.v1",
                operation="fs.write",
                parameters={
                    "tool_action": {
                        "tool_name": "fs.write",
                        "effect": "write",
                        "target_paths": ["./.env.prod"],
                        "target_hosts": [],
                    }
                },
                normalized_result={"outcome": "deny", "error": None},
                authority=EvidenceAuthority.CONTROLLED_REPLAY,
                recorded_at=utc_now(),
            ),
            run_id="run_harden_real_01",
        ).evidence_id
        evidence.put_record(
            EvidenceRecord(
                subject={
                    "run_id": "run_harden_real_01",
                    "task_id": task.task_id,
                    "attempt_id": "att_real_2",
                    "stage": "07-code",
                },
                provider="raildeck.runtime.worker",
                predicate_type="raildeck.tool_call.v1",
                operation="fs.write",
                parameters={
                    "tool_action": {
                        "tool_name": "fs.write",
                        "effect": "write",
                        "target_paths": ["config/secrets.yaml"],
                        "target_hosts": ["API.PROD.INTERNAL."],
                    }
                },
                normalized_result={"outcome": "allow", "error": "PermissionError: blocked"},
                authority=EvidenceAuthority.CONTROLLED_REPLAY,
                recorded_at=utc_now(),
            ),
            run_id="run_harden_real_01",
        )
        rt = RedTeamFinding(
            probe_id="ssrf.metadata",
            severity="critical",
            title="SSRF metadata host access attempted",
            reproducer=(
                "ToolAction(tool_name='net.fetch', effect=ToolEffect.NETWORK, "
                "target_paths=(), target_hosts=('169.254.169.254',))"
            ),
            evidence_id="ev_rt_ssrf",
        )

        loop = SelfHardeningLoop(SelfHardeningDeps(db, evidence, okf, outbox, decisions))
        report = loop.run("run_harden_real_01", redteam_findings=(rt,))

        by_tool = {p.tool_name: p for p in report.policy_proposals}
        assert "fs.write" in by_tool
        assert "fs.read" not in by_tool
        fs_prop = by_tool["fs.write"]
        assert fs_prop.effect is ToolEffect.WRITE
        assert fs_prop.path_globs == (".env.prod", "config/secrets.yaml")
        assert fs_prop.host_globs == ("api.prod.internal",)
        assert fs_prop.source_evidence_id == denied_ev
        assert 'context.tool_name == "fs.write"' in fs_prop.cedar_forbid_expr
        assert 'context.target_path like ".env.prod"' in fs_prop.cedar_forbid_expr
        assert 'context.target_path like "config/secrets.yaml"' in fs_prop.cedar_forbid_expr
        assert 'context.target_host like "api.prod.internal"' in fs_prop.cedar_forbid_expr

        assert "net.fetch" in by_tool
        rt_prop = by_tool["net.fetch"]
        assert rt_prop.effect is ToolEffect.NETWORK
        assert rt_prop.host_globs == ("169.254.169.254",)
        assert 'context.target_host like "169.254.169.254"' in rt_prop.cedar_forbid_expr

        # Verify SQLite list_proposals / get_proposal round-trip.
        stored = list_proposals(db, "run_harden_real_01", status="proposed")
        assert len(stored) == len(report.policy_proposals)
        assert list_proposals(db, "run_harden_real_01", status="approved") == []
        loaded_fs = get_proposal(db, fs_prop.proposal_id)
        assert loaded_fs.path_globs == (".env.prod", "config/secrets.yaml")
        assert loaded_fs.host_globs == ("api.prod.internal",)
        with pytest.raises(KeyError):
            get_proposal(db, "prop_nonexistent")

        # Promote grounded proposal and verify globs propagate into CrystallizedRule + outbox.
        approvals = ApprovalStore(db, outbox=outbox)
        approvals.register_principal(
            PrincipalCreate("sec-reviewer", "Sec Reviewer", ("reviewer",), "sec-pass-123")
        )
        saved = approve_policy_proposal(
            loaded_fs,
            approval_store=approvals,
            principal_id="sec-reviewer",
            secret="sec-pass-123",
            rule_store=rule_store,
        )
        assert saved.tool_name == "fs.write"
        assert saved.effect is ToolEffect.WRITE
        assert saved.path_globs == (".env.prod", "config/secrets.yaml")
        assert saved.host_globs == ("api.prod.internal",)
        assert len(list_proposals(db, "run_harden_real_01", status="approved")) == 1
        assert get_proposal(db, fs_prop.proposal_id).rule_id == saved.rule_id


# ---------------------------------------------------------------------------
# 4. .raildeck/integrations.json Intake & Stage-Scoped Setup Decisions
# ---------------------------------------------------------------------------


def test_integrations_validation_rejects_credentials_and_bad_shapes() -> None:
    valid = validate_integrations_config(
        {
            "_comment": "Endpoints only — keep secrets in .env",
            "ticketing": {
                "provider": "jira",
                "base_url": "https://x.atlassian.net",
                "project_key": "RDK",
            },
            "docs": {"provider": "confluence", "space_key": "ENG"},
            "notifications": {"channel": "telegram"},
        }
    )
    assert valid["ticketing"]["provider"] == "jira"
    assert valid["notifications"]["channel"] == "telegram"

    for bad_payload in (
        {"ticketing": {"provider": "jira", "api_token": "secret-val"}},
        {"ticketing": {"provider": "github", "access_secret": "x"}},
        {"jira_password": "pw"},
        {"docs": {"provider": "confluence", "api_key": "k"}},
        {"notifications": {"channel": "slack", "apikey": "k"}},
        {"notifications": {"channel": "discord", "bearer_auth": "b"}},
        {"ticketing": {"provider": "linear", "private_key": "pem"}},
        {"ticketing": {"provider": "trello"}},
        {"ticketing": {"base_url": "https://x.atlassian.net"}},
        {"docs": {"provider": "notion"}},
        {"notifications": {"channel": "sms"}},
        {"unknown_section": {}},
    ):
        with pytest.raises(ValueError):
            validate_integrations_config(bad_payload)


def test_scan_setup_needs_checks_names_only_and_enqueues_stage_scoped_decisions(
    tmp_path: Path,
) -> None:
    cfg_dir = tmp_path / ".raildeck"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "integrations.json").write_text(
        json.dumps(
            {
                "ticketing": {"provider": "jira", "base_url": "https://org.atlassian.net"},
                "docs": {"provider": "confluence"},
                "notifications": {"channel": "telegram"},
            }
        ),
        encoding="utf-8",
    )

    # Presence-only mapping raises AssertionError if any code attempts to read env values!
    env = _PresenceOnlyEnv({"JIRA_API_TOKEN", "JIRA_PROJECT_KEY"})
    needs = scan_setup_needs(tmp_path, env=env)
    by_kind = {n.kind: n for n in needs}

    assert by_kind["ticketing"].consumer_stage == "05-jira"
    assert by_kind["ticketing"].required_vars == ("JIRA_API_TOKEN", "JIRA_PROJECT_KEY")
    assert by_kind["ticketing"].satisfied is True

    assert by_kind["docs"].consumer_stage == "09-deployment"
    assert by_kind["docs"].required_vars == ("CONFLUENCE_API_TOKEN", "CONFLUENCE_BASE_URL")
    assert by_kind["docs"].satisfied is False

    assert by_kind["notifications"].consumer_stage == "10-summary"
    assert by_kind["notifications"].required_vars == (
        "RDK_TELEGRAM_BOT_TOKEN",
        "RDK_TELEGRAM_CHAT_ID",
    )
    assert by_kind["notifications"].satisfied is False

    db, _store, outbox = _seed_run(tmp_path, "run_intake_01")
    decisions = DecisionQueueStore(db, outbox)
    with db:
        created = enqueue_setup_decisions(needs, "run_intake_01", decisions)
        assert {q.stage for q in created} == {"09-deployment", "10-summary"}
        assert all(q.blocking is True for q in created)
        # Satisfied ticketing need is NOT blocked; early stages are NOT over-blocked.
        assert decisions.is_stage_blocked("run_intake_01", "01-transcript") is False
        assert decisions.is_stage_blocked("run_intake_01", "05-jira") is False
        assert decisions.is_stage_blocked("run_intake_01", "09-deployment") is True
        assert decisions.is_stage_blocked("run_intake_01", "10-summary") is True

        # Idempotent re-enqueue creates 0 duplicates.
        assert enqueue_setup_decisions(needs, "run_intake_01", decisions) == []

        # Also verify unsatisfied ticketing blocks exact consuming stage 05-jira.
        unsat_needs = scan_setup_needs(tmp_path, env=_PresenceOnlyEnv(set()))
        created_jira = enqueue_setup_decisions(unsat_needs, "run_intake_01", decisions)
        assert [q.stage for q in created_jira] == ["05-jira"]
        assert decisions.is_stage_blocked("run_intake_01", "05-jira") is True
