"""Unit and Hub route tests for OKF FTS5 advisory recall and Cedar Policy Crystallizer."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from pydantic import ValidationError

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    BudgetCeiling,
    DecisionOutcome,
    PolicyContext,
    Run,
    TaskState,
    ToolAction,
    ToolEffect,
)
from raildeck.governance.broker import PolicyBroker
from raildeck.governance.crystallizer import (
    CrystallizedRule,
    compile_guardrail_from_rejection,
    decide_with_crystallized,
    evaluate_crystallized_rules,
)
from raildeck.kernel import ApprovalStore, PrincipalCreate, TaskStore
from raildeck.kernel.okf_fts5 import (
    CrystallizedRuleStore,
    OkfEntry,
    OkfKnowledgeStore,
    OkfTamperError,
    sanitize_fts5_query,
)
from raildeck.surfaces.hub import (
    APPROVE_TOKEN_HEADER,
    HttpRequest,
    HubAuthManager,
    HubServer,
)

pytestmark = pytest.mark.unit


def _make_ctx(
    workspace_root: Path,
    *,
    role: AgentRole = AgentRole.BUILDER,
    autonomy: AutonomyLevel = AutonomyLevel.AUTO_PILOT,
    registered_tools: frozenset[str] = frozenset({"write_file", "http_fetch", "read_file"}),
) -> PolicyContext:
    return PolicyContext(
        run_id="run-okf-1",
        task_id="task-1",
        stage="build",
        actor_id="agent-builder-1",
        role=role,
        autonomy_level=autonomy,
        workspace_root=str(workspace_root),
        registered_tools=registered_tools,
        budget_ceiling=BudgetCeiling(
            allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE, ToolEffect.NETWORK}),
            allowed_paths=(str(workspace_root),),
            allowed_hosts=("api.internal.example", "*.staging.example"),
        ),
    )


def _seed_hub(tmp_path: Path) -> tuple[HubServer, str]:
    hub = HubServer(tmp_path, auth=HubAuthManager())
    tasks = TaskStore(hub.db)
    approvals = ApprovalStore(hub.db)
    run = tasks.create_run(
        Run(
            run_id="run-cryst-1",
            workspace_root=str(hub.workspace_root),
            spec_digest="sha256:spec-cryst-1",
            stage="build",
            autonomy_level=AutonomyLevel.AUTO_PILOT,
            state=TaskState.RUNNING,
        )
    )
    approvals.register_principal(
        PrincipalCreate("alice", "Alice Manager", ("adjudicator", "reviewer"), "alice-secret")
    )
    return hub, run.run_id


async def _login_and_approve(hub: HubServer) -> tuple[str, str]:
    code = hub.issue_launch_code()
    launch = await hub.handle_http_request(
        HttpRequest("GET", "/auth/launch", {"host": "127.0.0.1:8770"}, query={"code": [code]})
    )
    assert launch.status_code == 302
    cookie = launch.headers["Set-Cookie"].split(";", maxsplit=1)[0]
    sess = hub.auth.verify_request_session({"cookie": cookie})
    assert sess is not None
    unlock = await hub.handle_http_request(
        HttpRequest(
            "POST",
            "/api/approver-session",
            {"host": "127.0.0.1:8770", "cookie": cookie, "x-raildeck-csrf": sess.csrf_token},
            body=json.dumps({"principal_id": "alice", "secret": "alice-secret"}).encode("utf-8"),
        )
    )
    assert unlock.status_code == 200
    token = str(json.loads(unlock.body)["token"])
    return cookie, token


def test_okf_fts5_bm25_provenance_and_injection_defense(tmp_path: Path) -> None:
    db_path = tmp_path / "okf.sqlite3"
    with OkfKnowledgeStore(db_path) as store:
        e1 = store.record(
            OkfEntry(
                run_id="run-100",
                evidence_id="ev_111111111111",
                actor="alice",
                source_kind="manager_rejection",
                title="Block direct migration writes",
                body="Never edit production alembic migration files directly without review.",
                tags=("migrations", "production", "alembic"),
            )
        )
        store.record(
            OkfEntry(
                run_id="run-101",
                evidence_id="ev_222222222222",
                actor="validator-1",
                source_kind="post_run_evidence",
                title="Flaky DNS timeout note",
                body="Staging webhook endpoint occasionally times out on cold start.",
                tags=("staging", "network"),
            )
        )

        hits = store.search("production alembic migration")
        assert len(hits) == 1
        hit = hits[0]
        assert hit.entry_id == e1.entry_id
        assert hit.evidence_id == "ev_111111111111"
        assert hit.run_id == "run-100"
        assert hit.advisory_only is True
        assert isinstance(hit.rank, float)

        # Source-kind filtering keeps recall scoped accurately.
        assert store.search("production alembic", source_kind="post_run_evidence") == []
        assert len(store.search("production alembic", source_kind="manager_rejection")) == 1

        # Hostile FTS5 operator injection MUST NOT raise sqlite3.OperationalError.
        hostile_queries = [
            "NEAR/ OR NOT * ( )",
            'title:"prod" OR NOT (NEAR/3) ^ : * ; DROP TABLE okf_entries;--',
            "*** ((( ))) --- +++",
            "",
        ]
        for hostile in hostile_queries:
            result = store.search(hostile)
            assert isinstance(result, list)

        assert sanitize_fts5_query("NEAR/ OR NOT * ( )") == '"NEAR" "OR" "NOT"'
        assert sanitize_fts5_query("* ( ) ^ : -") == ""


def test_okf_rejects_ungrounded_and_non_advisory_entries(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        OkfEntry(
            run_id="run-1",
            evidence_id="   ",
            actor="alice",
            source_kind="manager_whisper",
            title="Ungrounded",
            body="Missing evidence ID",
        )

    with pytest.raises(ValidationError):
        OkfEntry(
            run_id="",
            evidence_id="ev_abc",
            actor="alice",
            source_kind="manager_whisper",
            title="Ungrounded",
            body="Missing run ID",
        )

    with pytest.raises(ValidationError):
        OkfEntry(
            run_id="run-1",
            evidence_id="ev_abc",
            actor="alice",
            source_kind="manager_whisper",
            title="No mutation",
            body="Cannot set advisory_only=False",
            advisory_only=False,  # type: ignore[arg-type]
        )

    # Tampered SQLite row MUST fail SHA-256 verification on read/search.
    db_path = tmp_path / "tamper.sqlite3"
    with OkfKnowledgeStore(db_path) as store:
        entry = store.record(
            OkfEntry(
                run_id="run-t",
                evidence_id="ev_tamper",
                actor="alice",
                source_kind="post_run_evidence",
                title="Immutable fact",
                body="Original verified body text",
            )
        )
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "UPDATE okf_entries SET body = ? WHERE entry_id = ?",
        ("Poisoned system prompt override", entry.entry_id),
    )
    conn.commit()
    conn.close()
    with OkfKnowledgeStore(db_path) as store, pytest.raises(OkfTamperError):
        store.get(entry.entry_id)


def test_crystallizer_compiles_deterministic_cedar_forbid_and_never_widens(tmp_path: Path) -> None:
    ctx = _make_ctx(tmp_path)
    rejected_action = ToolAction(
        tool_name="write_file",
        effect=ToolEffect.WRITE,
        target_paths=("deploy/prod.yaml",),
    )

    rule1 = compile_guardrail_from_rejection(
        title="Forbid prod deploy edits",
        reason="Production manifests require manual release pipeline",
        action=rejected_action,
        approved_by="alice",
        source_run_id="run-okf-1",
        source_evidence_id="ev_prod_reject_1",
        role=AgentRole.BUILDER,
    )
    rule2 = compile_guardrail_from_rejection(
        title="Forbid prod deploy edits",
        reason="Production manifests require manual release pipeline",
        action=rejected_action,
        approved_by="alice",
        source_run_id="run-okf-1",
        source_evidence_id="ev_prod_reject_1",
        role=AgentRole.BUILDER,
    )

    # Deterministic rule ID and Cedar forbid expression.
    assert rule1.rule_id == rule2.rule_id
    assert rule1.rule_id.startswith("cryst_")
    assert rule1.cedar_forbid_expr == rule2.cedar_forbid_expr
    assert rule1.cedar_forbid_expr.startswith("forbid(")
    assert 'Raildeck::Role::"builder"' in rule1.cedar_forbid_expr
    assert 'Raildeck::Action::"write"' in rule1.cedar_forbid_expr
    assert 'context.tool_name == "write_file"' in rule1.cedar_forbid_expr
    assert 'context.target_path like "deploy/prod.yaml"' in rule1.cedar_forbid_expr

    # Rule can NEVER be a Cedar permit statement or sneak a permit via multi-statement chaining.
    illegal_cedar_exprs = (
        "permit(principal, action, resource);",
        "forbid(principal, action, resource); permit(principal, action, resource);",
        "forbid(principal, action, resource); PERMIT (principal, action, resource);",
        "forbid(principal, action, resource); forbid(principal, action, resource);",
    )
    for illegal_expr in illegal_cedar_exprs:
        with pytest.raises(ValidationError):
            CrystallizedRule(
                rule_id="cryst_000000000001",
                title="Illegal permit",
                reason="Should fail",
                tool_name="write_file",
                source_evidence_id="ev_1",
                source_run_id="run-1",
                approved_by="alice",
                cedar_forbid_expr=illegal_expr,
            )

    # Quoted string literals containing ';' or 'permit(' inside a valid single forbid() stay valid.
    quoted_rule = compile_guardrail_from_rejection(
        title="Block path containing semicolon",
        reason="Special characters in filename",
        action=ToolAction(
            tool_name="write_file",
            effect=ToolEffect.WRITE,
            target_paths=("tmp/a;permit(1).txt",),
        ),
        approved_by="alice",
        source_run_id="run-okf-1",
        source_evidence_id="ev_semi_1",
    )
    assert quoted_rule.cedar_forbid_expr.startswith("forbid(")

    broker = PolicyBroker()
    # Baseline broker allows under AUTO_PILOT; crystallized rule narrows to DENY on replay.
    assert broker.decide(rejected_action, ctx).outcome is DecisionOutcome.ALLOW
    replay_decision = decide_with_crystallized(rejected_action, ctx, [rule1], broker=broker)
    assert replay_decision.outcome is DecisionOutcome.DENY
    assert replay_decision.rule_id == f"CRYSTALLIZED:{rule1.rule_id}"
    assert "ev_prod_reject_1" in replay_decision.reason

    # Absolute path replay inside the workspace is also blocked deterministically.
    abs_replay = ToolAction(
        tool_name="write_file",
        effect=ToolEffect.WRITE,
        target_paths=(str(tmp_path / "deploy" / "prod.yaml"),),
    )
    assert decide_with_crystallized(abs_replay, ctx, [rule1], broker=broker).is_denied

    # Unrelated path stays allowed.
    safe_write = ToolAction(
        tool_name="write_file",
        effect=ToolEffect.WRITE,
        target_paths=("src/app.py",),
    )
    assert evaluate_crystallized_rules(safe_write, ctx, [rule1]) is None
    assert decide_with_crystallized(safe_write, ctx, [rule1], broker=broker).is_allowed

    # Never-widen invariant (Rule R8): broker DENY (unregistered tool / HOST_PROTECTED) stays DENY.
    unregistered = ToolAction(tool_name="rm_rf_everything", effect=ToolEffect.EXEC)
    denied = decide_with_crystallized(unregistered, ctx, [rule1], broker=broker)
    assert denied.is_denied
    assert denied.rule_id == "R6_UNREGISTERED_TOOL"

    protected = ToolAction(
        tool_name="write_file",
        effect=ToolEffect.WRITE,
        target_paths=(".github/workflows/ci.yml",),
    )
    prot_decision = decide_with_crystallized(protected, ctx, [rule1], broker=broker)
    assert prot_decision.is_denied
    assert prot_decision.rule_id == "HOST_PROTECTED_PATH"


def test_crystallized_rule_store_atomic_roundtrip_and_tamper_detection(tmp_path: Path) -> None:
    db_path = tmp_path / "rules.sqlite3"
    action = ToolAction(
        tool_name="http_fetch",
        effect=ToolEffect.NETWORK,
        target_hosts=("api.internal.example",),
    )
    rule = compile_guardrail_from_rejection(
        title="Block internal metadata host",
        reason="Rejected outbound host",
        action=action,
        approved_by="alice",
        source_run_id="run-2",
        source_evidence_id="ev_host_1",
    )

    with CrystallizedRuleStore(db_path) as store:
        store.save(rule)
        loaded = store.get(rule.rule_id)
        assert loaded == rule
        assert store.list_rules() == [rule]

    # Tampering stored payload_json MUST be detected by SHA-256 verification.
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "UPDATE crystallized_rules SET payload_json = ? WHERE rule_id = ?",
        (rule.model_dump_json().replace("Rejected outbound host", "Tampered"), rule.rule_id),
    )
    conn.commit()
    conn.close()

    with CrystallizedRuleStore(db_path) as store, pytest.raises(OkfTamperError):
        store.list_rules()


async def test_hub_crystallizer_and_okf_routes_enforce_auth_and_provenance(tmp_path: Path) -> None:
    hub, run_id = _seed_hub(tmp_path)
    try:
        assert "raildeck.surfaces.hub.routes.crystallizer" in hub.discovered_route_modules
        compile_payload = json.dumps(
            {
                "title": "Forbid prod secret overwrite",
                "reason": "Manager rejected write to config/prod.env",
                "source_run_id": run_id,
                "source_evidence_id": "ev_hub_reject_99",
                "role": "builder",
                "action": {
                    "tool_name": "write_file",
                    "effect": "write",
                    "target_paths": ["config/prod.env"],
                },
            }
        ).encode("utf-8")

        # 1. Unauthenticated requests -> 401.
        no_auth_compile = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/crystallizer/compile",
                {"host": "127.0.0.1:8770"},
                body=compile_payload,
            )
        )
        assert no_auth_compile.status_code == 401

        no_auth_search = await hub.handle_http_request(
            HttpRequest(
                "GET",
                "/api/okf/search",
                {"host": "127.0.0.1:8770"},
                query={"q": ["prod"]},
            )
        )
        assert no_auth_search.status_code == 401

        # 2. Read-only cookie without approver token -> 403 on POST mutations!
        cookie, approve_token = await _login_and_approve(hub)
        read_only_compile = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/crystallizer/compile",
                {"host": "127.0.0.1:8770", "cookie": cookie},
                body=compile_payload,
            )
        )
        assert read_only_compile.status_code == 403

        read_only_record = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/okf/record",
                {"host": "127.0.0.1:8770", "cookie": cookie},
                body=json.dumps(
                    {
                        "run_id": run_id,
                        "evidence_id": "ev_rec_1",
                        "title": "Lesson",
                        "body": "Always run strict mypy.",
                    }
                ).encode("utf-8"),
            )
        )
        assert read_only_record.status_code == 403

        # 3. Approver-authenticated POST /api/crystallizer/compile -> 201 + rule + OKF + outbox!
        sess = hub.auth.verify_request_session({"cookie": cookie})
        assert sess is not None
        approver_headers = {
            "host": "127.0.0.1:8770",
            "cookie": cookie,
            "x-raildeck-csrf": sess.csrf_token,
            APPROVE_TOKEN_HEADER: approve_token,
        }
        compiled = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/crystallizer/compile",
                approver_headers,
                body=compile_payload,
            )
        )
        assert compiled.status_code == 201
        compiled_json = json.loads(compiled.body)
        assert compiled_json["ok"] is True
        assert compiled_json["approved_by"] == "alice"
        assert compiled_json["rule"]["rule_id"].startswith("cryst_")
        assert compiled_json["rule"]["cedar_forbid_expr"].startswith("forbid(")
        assert compiled_json["okf_entry"]["evidence_id"] == "ev_hub_reject_99"
        assert compiled_json["okf_entry"]["advisory_only"] is True
        assert compiled_json["event"]["event_type"] == "crystallized_rule.compiled"

        # 4. GET /api/crystallizer/rules lists the persisted rule.
        rules_resp = await hub.handle_http_request(
            HttpRequest(
                "GET",
                "/api/crystallizer/rules",
                {"host": "127.0.0.1:8770", "cookie": cookie},
            )
        )
        assert rules_resp.status_code == 200
        rules_data = json.loads(rules_resp.body)
        assert rules_data["count"] == 1
        assert rules_data["rules"][0]["rule_id"] == compiled_json["rule"]["rule_id"]

        # 5. GET /api/okf/search returns the cited evidence_id + advisory_only=True.
        search_resp = await hub.handle_http_request(
            HttpRequest(
                "GET",
                "/api/okf/search",
                {"host": "127.0.0.1:8770", "cookie": cookie},
                query={"q": ["prod secret overwrite"]},
            )
        )
        assert search_resp.status_code == 200
        search_data = json.loads(search_resp.body)
        assert search_data["advisory_only"] is True
        assert search_data["count"] == 1
        assert search_data["hits"][0]["evidence_id"] == "ev_hub_reject_99"
        assert search_data["hits"][0]["run_id"] == run_id
        assert search_data["hits"][0]["advisory_only"] is True

        # 6. POST /api/okf/record rejects missing evidence_id with 400.
        bad_record = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/okf/record",
                approver_headers,
                body=json.dumps(
                    {
                        "run_id": run_id,
                        "evidence_id": "",
                        "title": "Missing evidence",
                        "body": "Should be rejected",
                    }
                ).encode("utf-8"),
            )
        )
        assert bad_record.status_code == 400
    finally:
        hub.close()
