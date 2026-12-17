"""Comprehensive unit and negative security tests for Layer 2 governance."""

from __future__ import annotations

import os
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    RDK_FAILURE_SIGNATURE_CUTOFF,
    AgentRole,
    AutonomyLevel,
    BlastRadius,
    BudgetCeiling,
    DecisionOutcome,
    EnforcementTier,
    PolicyContext,
    TaskState,
    ToolAction,
    ToolEffect,
)
from raildeck.governance import (
    CallDeduplicator,
    CircuitBreaker,
    ExtensionIsolationError,
    IsolatedExtensionRequest,
    PolicyBroker,
    ScopedSecretProxyPolicy,
    ScopedSecretRule,
    SecretRedactor,
    action_digest,
    build_isolated_command,
    classify_blast_radius,
    decide,
    is_credential_path,
    is_host_protected,
    is_within_allowed_paths,
    normalize_failure_signature,
    normalize_path,
    refuse_in_process_extension,
    run_isolated_extension,
    scrub_env,
)
from raildeck.governance import broker as broker_mod


def _make_ctx(
    *,
    role: AgentRole = AgentRole.BUILDER,
    autonomy: AutonomyLevel = AutonomyLevel.AUTO_PILOT,
    effects: frozenset[ToolEffect] = frozenset({ToolEffect.READ, ToolEffect.WRITE}),
    registered: frozenset[str] = frozenset({"read_file", "write_file", "run_cmd", "http_get"}),
    workspace_root: str | None = None,
    allowed_paths: tuple[str, ...] = (),
    allowed_hosts: tuple[str, ...] = (),
    parent_ceiling: BudgetCeiling | None = None,
    approved_digests: frozenset[str] = frozenset(),
    enforcement_tier: EnforcementTier = EnforcementTier.TIER_1_KERNEL,
) -> PolicyContext:
    return PolicyContext(
        run_id="run-1",
        task_id="task-1",
        stage="build",
        actor_id="agent-builder",
        role=role,
        autonomy_level=autonomy,
        enforcement_tier=enforcement_tier,
        budget_ceiling=BudgetCeiling(
            max_cost_usd=Decimal("5.00"),
            max_tokens=100_000,
            max_agent_exec_ms=60_000,
            allowed_effects=effects,
            allowed_paths=allowed_paths,
            allowed_hosts=allowed_hosts,
        ),
        parent_ceiling=parent_ceiling,
        workspace_root=workspace_root,
        registered_tools=registered,
        approved_digests=approved_digests,
    )


# --- Rule R6: Closed World (#628) ---


@pytest.mark.unit
@pytest.mark.parametrize(
    ("tool_name", "effect"),
    [
        ("computer", ToolEffect.GUI),
        ("read_file_alias", ToolEffect.READ),
        ("Read_File", ToolEffect.READ),
        ("bash", ToolEffect.EXEC),
        ("mcp.unknown_tool", ToolEffect.READ),
    ],
)
def test_r6_unregistered_tools_denied(tool_name: str, effect: ToolEffect) -> None:
    ctx = _make_ctx(enforcement_tier=EnforcementTier.TIER_2_HOST_HOOK)
    action = ToolAction(tool_name=tool_name, effect=effect)
    decision = decide(action, ctx)

    assert decision.is_denied
    assert decision.rule_id == "R6_UNREGISTERED_TOOL"
    assert decision.blast_radius is BlastRadius.HIGH
    assert decision.enforcement_tier is EnforcementTier.TIER_2_HOST_HOOK


@pytest.mark.unit
def test_r6_empty_registry_denies_even_read() -> None:
    ctx = _make_ctx(registered=frozenset())
    decision = decide(ToolAction(tool_name="read_file", effect=ToolEffect.READ), ctx)
    assert decision.is_denied
    assert decision.rule_id == "R6_UNREGISTERED_TOOL"


# --- Rule R8: Monotonic Never-Widen Ceilings ---


@pytest.mark.unit
def test_r8_ceiling_widening_denied_on_cost_tokens_time_effects_paths_hosts() -> None:
    parent = BudgetCeiling(
        max_cost_usd=Decimal("2.00"),
        max_tokens=50_000,
        max_agent_exec_ms=30_000,
        allowed_effects=frozenset({ToolEffect.READ}),
        allowed_paths=("/ws/src",),
        allowed_hosts=("api.github.com",),
    )
    widened_cases = [
        parent.model_copy(update={"max_cost_usd": Decimal("3.00")}),
        parent.model_copy(update={"max_cost_usd": None}),
        parent.model_copy(update={"max_tokens": 50_001}),
        parent.model_copy(update={"max_agent_exec_ms": 30_001}),
        parent.model_copy(
            update={"allowed_effects": frozenset({ToolEffect.READ, ToolEffect.WRITE})}
        ),
        parent.model_copy(update={"allowed_paths": ("/ws/src", "/ws/other")}),
        parent.model_copy(update={"allowed_hosts": ("api.github.com", "evil.com")}),
    ]
    action = ToolAction(
        tool_name="read_file",
        effect=ToolEffect.READ,
        target_paths=("/ws/src/a.py",),
    )
    for child in widened_cases:
        ctx = _make_ctx(parent_ceiling=parent).model_copy(update={"budget_ceiling": child})
        decision = decide(action, ctx)
        assert decision.is_denied
        assert decision.rule_id == "R8_CEILING_WIDENING"
        assert decision.blast_radius is BlastRadius.CRITICAL


@pytest.mark.unit
def test_r8_narrowed_ceiling_allowed(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    parent = BudgetCeiling(
        max_cost_usd=Decimal("5.00"),
        max_tokens=100_000,
        max_agent_exec_ms=60_000,
        allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE}),
        allowed_paths=(str(src_dir),),
    )
    child = parent.meet(
        BudgetCeiling(
            max_cost_usd=Decimal("1.00"),
            max_tokens=10_000,
            max_agent_exec_ms=10_000,
            allowed_effects=frozenset({ToolEffect.READ}),
            allowed_paths=(str(src_dir),),
        )
    )
    ctx = _make_ctx(workspace_root=str(tmp_path), parent_ceiling=parent).model_copy(
        update={"budget_ceiling": child}
    )
    action = ToolAction(
        tool_name="read_file",
        effect=ToolEffect.READ,
        target_paths=(str(src_dir / "app.py"),),
    )
    decision = decide(action, ctx)
    assert decision.is_allowed
    assert decision.rule_id == "POLICY_ALLOW"


# --- HOST_PROTECTED Firewall & Path Normalization ---


@pytest.mark.unit
@pytest.mark.parametrize(
    "raw_path",
    [
        ".git/config",
        ".GIT/hooks/pre-commit",
        "subdir/../../.git/HEAD",
        ".github/workflows/ci.yml",
        r"C:\Users\dev\repo\.github\workflows\release.yml",
        ".raildeck/policy/default.cedar",
        ".raildeck/registries/tools.json",
        "~/.ssh/id_ed25519",
        "~/.aws/credentials",
        "~/.gemini/config/settings.json",
        "~/.gnupg/secring.gpg",
        "~/.kube/config",
        "foo\x00bar",
    ],
)
def test_host_protected_writes_denied(raw_path: str, tmp_path: Path) -> None:
    assert is_host_protected(raw_path, workspace_root=str(tmp_path))
    ctx = _make_ctx(workspace_root=str(tmp_path))
    action = ToolAction(tool_name="write_file", effect=ToolEffect.WRITE, target_paths=(raw_path,))
    decision = decide(action, ctx)
    assert decision.is_denied
    assert decision.rule_id == "HOST_PROTECTED_PATH"
    assert decision.blast_radius is BlastRadius.CRITICAL


@pytest.mark.unit
def test_host_protected_symlink_and_workspace_escape_blocked(tmp_path: Path) -> None:
    ws = tmp_path / "workspace"
    ws.mkdir()
    git_dir = ws / ".git"
    git_dir.mkdir()
    git_cfg = git_dir / "config"
    git_cfg.write_text("[core]\n", encoding="utf-8")

    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")

    link_to_git = ws / "harmless.txt"
    link_to_git.symlink_to(git_cfg)
    link_outside = ws / "escape.txt"
    link_outside.symlink_to(outside)

    ctx = _make_ctx(workspace_root=str(ws))

    # Symlink into .git/config is caught by HOST_PROTECTED firewall.
    d_git = decide(
        ToolAction(tool_name="write_file", effect=ToolEffect.WRITE, target_paths=("harmless.txt",)),
        ctx,
    )
    assert d_git.is_denied
    assert d_git.rule_id == "HOST_PROTECTED_PATH"

    # Symlink escaping workspace is caught by PATH_OUT_OF_SCOPE.
    d_escape = decide(
        ToolAction(tool_name="write_file", effect=ToolEffect.WRITE, target_paths=("escape.txt",)),
        ctx,
    )
    assert d_escape.is_denied
    assert d_escape.rule_id == "PATH_OUT_OF_SCOPE"


@pytest.mark.unit
def test_credential_store_read_denied_and_prefix_boundary_checked(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws2 = tmp_path / "ws2"
    ws.mkdir()
    ws2.mkdir()
    assert not is_within_allowed_paths(str(ws2 / "a.py"), (str(ws),))
    assert normalize_path(r"C:\Repo\sub\..\src\main.py") == "c:/Repo/src/main.py"
    assert is_credential_path("~/.ssh/id_rsa")
    assert not is_credential_path(".git/HEAD")

    ctx = _make_ctx(workspace_root=str(ws))
    d_cred = decide(
        ToolAction(
            tool_name="read_file",
            effect=ToolEffect.READ,
            target_paths=("~/.aws/credentials",),
        ),
        ctx,
    )
    assert d_cred.is_denied
    assert d_cred.rule_id == "HOST_PROTECTED_PATH"


@pytest.mark.unit
def test_host_protected_allows_only_exact_approved_digest(tmp_path: Path) -> None:
    action = ToolAction(
        tool_name="write_file",
        effect=ToolEffect.WRITE,
        target_paths=(".github/workflows/ci.yml",),
        arguments={"content": "name: CI"},
    )
    digest = action_digest(action)
    ctx = _make_ctx(workspace_root=str(tmp_path), approved_digests=frozenset({digest}))
    assert decide(action, ctx).is_allowed

    # Any 1-char mutation invalidates the digest binding and re-engages HOST_PROTECTED.
    tampered = action.model_copy(update={"arguments": {"content": "name: PWNED"}})
    d_tampered = decide(tampered, ctx)
    assert d_tampered.is_denied
    assert d_tampered.rule_id == "HOST_PROTECTED_PATH"


# --- Human-Only Mutation Guard ---


@pytest.mark.unit
def test_human_only_mutations_hard_denied_even_with_digest() -> None:
    actions = [
        ToolAction(tool_name="approve_gate", effect=ToolEffect.META),
        ToolAction(tool_name="rdk.relax_policy", effect=ToolEffect.META),
        ToolAction(tool_name="elevate-autonomy", effect=ToolEffect.META),
        ToolAction(
            tool_name="governance_meta",
            effect=ToolEffect.META,
            arguments={"operation": "force_override"},
        ),
    ]
    reg = frozenset(a.tool_name for a in actions)
    for act in actions:
        ctx = _make_ctx(
            registered=reg,
            effects=frozenset(ToolEffect),
            approved_digests=frozenset({action_digest(act)}),
        )
        decision = decide(act, ctx)
        assert decision.is_denied
        assert decision.rule_id == "HUMAN_ONLY_MUTATION"
        assert decision.blast_radius is BlastRadius.CRITICAL


# --- Role, Effect, Host Scope, Autonomy Dial, Blast Radius ---


@pytest.mark.unit
def test_validator_hard_restricted_to_read_only(tmp_path: Path) -> None:
    ctx = _make_ctx(
        role=AgentRole.VALIDATOR,
        effects=frozenset(ToolEffect),
        registered=frozenset({"read_file", "write_file", "run_cmd", "gui_click", "meta_note"}),
        workspace_root=str(tmp_path),
    )
    assert decide(ToolAction(tool_name="read_file", effect=ToolEffect.READ), ctx).is_allowed
    for name, effect in (
        ("write_file", ToolEffect.WRITE),
        ("run_cmd", ToolEffect.EXEC),
        ("gui_click", ToolEffect.GUI),
        ("meta_note", ToolEffect.META),
    ):
        d = decide(ToolAction(tool_name=name, effect=effect), ctx)
        assert d.is_denied
        assert d.rule_id == "ROLE_EFFECT_FORBIDDEN"


@pytest.mark.unit
def test_effects_and_network_hosts_require_explicit_grant(tmp_path: Path) -> None:
    ctx_no_exec = _make_ctx(
        effects=frozenset({ToolEffect.READ}),
        registered=frozenset({"run_cmd", "http_get", "gui_click"}),
        workspace_root=str(tmp_path),
    )
    d_exec = decide(ToolAction(tool_name="run_cmd", effect=ToolEffect.EXEC), ctx_no_exec)
    assert d_exec.is_denied
    assert d_exec.rule_id == "EFFECT_NOT_GRANTED"

    d_gui = decide(ToolAction(tool_name="gui_click", effect=ToolEffect.GUI), ctx_no_exec)
    assert d_gui.is_denied
    assert d_gui.rule_id == "EFFECT_NOT_GRANTED"

    ctx_net = _make_ctx(
        effects=frozenset({ToolEffect.READ, ToolEffect.NETWORK}),
        allowed_hosts=("*.example.com", "api.github.com"),
    )
    assert decide(
        ToolAction(
            tool_name="http_get",
            effect=ToolEffect.NETWORK,
            target_hosts=("sub.example.com",),
        ),
        ctx_net,
    ).is_allowed
    assert decide(
        ToolAction(
            tool_name="http_get",
            effect=ToolEffect.NETWORK,
            target_hosts=("api.github.com",),
        ),
        ctx_net,
    ).is_allowed

    for bad_hosts in ((), ("example.com",), ("evil-example.com",)):
        d_bad = decide(
            ToolAction(tool_name="http_get", effect=ToolEffect.NETWORK, target_hosts=bad_hosts),
            ctx_net,
        )
        assert d_bad.is_denied
        assert d_bad.rule_id == "HOST_NOT_ALLOWED"


@pytest.mark.unit
def test_autonomy_dial_levels_and_blast_radius(tmp_path: Path) -> None:
    write_act = ToolAction(
        tool_name="write_file",
        effect=ToolEffect.WRITE,
        target_paths=(str(tmp_path / "ok.py"),),
    )
    read_act = ToolAction(
        tool_name="read_file",
        effect=ToolEffect.READ,
        target_paths=(str(tmp_path / "ok.py"),),
    )

    # read_only_recon blocks writes, allows reads.
    ctx_recon = _make_ctx(autonomy=AutonomyLevel.READ_ONLY_RECON, workspace_root=str(tmp_path))
    assert decide(read_act, ctx_recon).is_allowed
    d_recon = decide(write_act, ctx_recon)
    assert d_recon.is_denied
    assert d_recon.rule_id == "AUTONOMY_READ_ONLY_DENY"

    # supervised_writes returns ASK for writes, ALLOW when digest-approved.
    ctx_sup = _make_ctx(autonomy=AutonomyLevel.SUPERVISED_WRITES, workspace_root=str(tmp_path))
    d_ask = decide(write_act, ctx_sup)
    assert d_ask.requires_approval
    assert d_ask.outcome is DecisionOutcome.ASK
    assert d_ask.rule_id == "AUTONOMY_SUPERVISED_ASK"

    ctx_approved = ctx_sup.model_copy(
        update={"approved_digests": frozenset({action_digest(write_act)})}
    )
    d_ok = decide(write_act, ctx_approved)
    assert d_ok.is_allowed
    assert d_ok.rule_id == "APPROVED_DIGEST_ALLOW"

    # Blast radius classification.
    assert classify_blast_radius(read_act) is BlastRadius.NONE
    meta_act = ToolAction(tool_name="info", effect=ToolEffect.META)
    assert classify_blast_radius(meta_act) is BlastRadius.LOW
    assert classify_blast_radius(write_act) is BlastRadius.MEDIUM
    assert (
        classify_blast_radius(write_act.model_copy(update={"is_third_party": True}))
        is BlastRadius.HIGH
    )
    exec_act = ToolAction(tool_name="run_cmd", effect=ToolEffect.EXEC)
    assert classify_blast_radius(exec_act) is BlastRadius.HIGH


# --- Fail-Closed Catch-All & Call-ID Deduplication ---


@pytest.mark.unit
def test_fail_closed_on_invalid_inputs_and_internal_exceptions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bad_action: Any = "not-an-action"
    bad_ctx: Any = None
    d_invalid = decide(bad_action, bad_ctx)
    assert d_invalid.is_denied
    assert d_invalid.rule_id == "FAIL_CLOSED_ERROR"
    assert d_invalid.blast_radius is BlastRadius.CRITICAL

    def _boom(_action: ToolAction, _ctx: PolicyContext, **_kwargs: Any) -> Any:
        raise RuntimeError("policy parser exploded")

    monkeypatch.setattr(broker_mod, "decide_core", _boom)
    ctx = _make_ctx()
    d_exc = decide(ToolAction(tool_name="read_file", effect=ToolEffect.READ), ctx)
    assert d_exc.is_denied
    assert d_exc.rule_id == "FAIL_CLOSED_ERROR"
    assert "RuntimeError" in d_exc.reason


@pytest.mark.unit
def test_policy_broker_call_id_dedup_prevents_spoofing() -> None:
    dedup = CallDeduplicator(capacity=2)
    broker = PolicyBroker(deduplicator=dedup)
    ctx = _make_ctx()

    act_allow = ToolAction(tool_name="read_file", effect=ToolEffect.READ, call_id="call-42")
    d1 = broker.decide(act_allow, ctx)
    d2 = broker.decide(act_allow, ctx)
    assert d1 == d2 and d1.is_allowed
    assert len(dedup) == 1

    # Reusing call-42 with a different unregistered tool MUST NOT reuse the cached ALLOW.
    act_spoof = ToolAction(tool_name="computer", effect=ToolEffect.GUI, call_id="call-42")
    d3 = broker.decide(act_spoof, ctx)
    assert d3.is_denied
    assert d3.rule_id == "R6_UNREGISTERED_TOOL"


@pytest.mark.unit
def test_policy_broker_dedup_invalidates_on_policy_or_approval_change(tmp_path: Path) -> None:
    dedup = CallDeduplicator(capacity=16)
    broker = PolicyBroker(deduplicator=dedup)
    write_act = ToolAction(
        tool_name="write_file",
        effect=ToolEffect.WRITE,
        target_paths=(str(tmp_path / "f.py"),),
        call_id="call-99",
    )

    # 1. Autonomy change AUTO_PILOT -> READ_ONLY_RECON must not return stale ALLOW.
    ctx_auto = _make_ctx(autonomy=AutonomyLevel.AUTO_PILOT, workspace_root=str(tmp_path))
    assert broker.decide(write_act, ctx_auto).is_allowed
    ctx_recon = ctx_auto.model_copy(update={"autonomy_level": AutonomyLevel.READ_ONLY_RECON})
    d_recon = broker.decide(write_act, ctx_recon)
    assert d_recon.is_denied
    assert d_recon.rule_id == "AUTONOMY_READ_ONLY_DENY"

    # 2. Approval update under SUPERVISED_WRITES must transition ASK -> ALLOW for same call_id.
    ctx_sup = ctx_auto.model_copy(update={"autonomy_level": AutonomyLevel.SUPERVISED_WRITES})
    assert broker.decide(write_act, ctx_sup).requires_approval
    ctx_approved = ctx_sup.model_copy(
        update={"approved_digests": frozenset({action_digest(write_act)})}
    )
    d_approved = broker.decide(write_act, ctx_approved)
    assert d_approved.is_allowed
    assert d_approved.rule_id == "APPROVED_DIGEST_ALLOW"

    # 3. Role change BUILDER -> VALIDATOR and narrowed budget_ceiling must not reuse ALLOW.
    ctx_val = ctx_auto.model_copy(update={"role": AgentRole.VALIDATOR})
    assert broker.decide(write_act, ctx_val).rule_id == "ROLE_EFFECT_FORBIDDEN"

    narrowed = ctx_auto.budget_ceiling.model_copy(
        update={"allowed_effects": frozenset({ToolEffect.READ})}
    )
    ctx_narrow = ctx_auto.model_copy(update={"budget_ceiling": narrowed})
    assert broker.decide(write_act, ctx_narrow).rule_id == "EFFECT_NOT_GRANTED"

    # Identical retry still hits the cache without adding a duplicate entry.
    before_len = len(dedup)
    assert broker.decide(write_act, ctx_approved).is_allowed
    assert len(dedup) == before_len


# --- Zero-Secret Blast-Door ---


@pytest.mark.unit
def test_blast_door_env_scrub_output_redaction_and_scoped_proxy() -> None:
    raw_env = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/Users/dev",
        "OPENAI_API_KEY": "sk-supersecretkey1234567890",
        "GITHUB_TOKEN": "ghp_1234567890abcdefghij1234567890",
        "AWS_SECRET_ACCESS_KEY": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "MY_APP_PASSWORD": "hunter2-password",
        "TERM": "Bearer sk-hiddeninsidebenignenv123456",
    }
    clean = scrub_env(raw_env)
    assert clean == {"PATH": "/usr/bin:/bin", "HOME": "/Users/dev"}

    # Even if a caller mistakenly allowlists a secret key, _SECRET_KEY_RE still blocks it.
    clean_custom = scrub_env(raw_env, allowlist=("PATH", "OPENAI_API_KEY"))
    assert clean_custom == {"PATH": "/usr/bin:/bin"}

    redactor = SecretRedactor(known_secrets=("custom-token-998877",))
    sample = (
        "leaked custom-token-998877 and Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc "
        "and ghp_1234567890abcdefghij1234567890 and AKIAIOSFODNN7EXAMPLE "
        "and https://alice:s3cr3t@git.example.com/repo.git"
    )
    redacted, matches = redactor.redact_with_matches(sample)
    expected_hidden = (
        "custom-token-998877",
        "eyJhbGciOiJIUzI1NiJ9",
        "ghp_1234567890",
        "AKIAIOSFODNN7EXAMPLE",
        "s3cr3t",
    )
    for secret in expected_hidden:
        assert secret not in redacted
    assert "known_secret" in matches
    assert "github_token" in matches
    assert "aws_access_key" in matches
    assert "url_credentials" in matches

    nested, nested_hits = redactor.redact_data({"out": ["custom-token-998877"], "ok": 42})
    assert nested == {"out": ["[REDACTED]"], "ok": 42}
    assert "known_secret" in nested_hits
    assert "custom-token-998877" not in repr(redactor)

    proxy = ScopedSecretProxyPolicy(
        rules=(
            ScopedSecretRule(
                secret_ref="gh_read",
                allowed_hosts=frozenset({"api.github.com"}),
                allowed_methods=frozenset({"GET"}),
            ),
        ),
        secret_values={"gh_read": "ghp_realwiresecret1234567890abcdef"},
    )
    assert proxy.build_wire_headers("gh_read", "API.GITHUB.COM", "get") == {
        "Authorization": "Bearer ghp_realwiresecret1234567890abcdef"
    }
    assert proxy.authorize_injection("gh_read", "evil.com", "GET") is None
    assert proxy.authorize_injection("gh_read", "api.github.com", "DELETE") is None
    with pytest.raises(PermissionError):
        proxy.build_wire_headers("gh_read", "evil.com", "GET")
    assert "ghp_realwiresecret" not in repr(proxy)
    assert "ghp_realwiresecret" not in proxy.make_redactor().redact(
        "echo ghp_realwiresecret1234567890abcdef"
    )


# --- SRE Circuit Breakers ---


@pytest.mark.unit
def test_circuit_breaker_failure_signature_3x_cutoff_and_caps() -> None:
    sig1 = normalize_failure_signature(
        "2026-11-27T10:00:01Z AssertionError at /tmp/run_123/test.py:42 ptr=0x7fff1234 "
        "id=550e8400-e29b-41d4-a716-446655440000"
    )
    sig2 = normalize_failure_signature(
        "2026-11-27T10:05:99Z AssertionError at /tmp/run_999/test.py:88 ptr=0xdeadbeef "
        "id=11111111-2222-3333-4444-555555555555"
    )
    assert sig1 == sig2
    assert RDK_FAILURE_SIGNATURE_CUTOFF == 3

    breaker = CircuitBreaker(
        BudgetCeiling(
            max_cost_usd=Decimal("1.00"),
            max_tokens=1_000,
            max_agent_exec_ms=5_000,
        )
    )
    t1 = breaker.record_failure("2026-11-27T10:00:01Z TypeError: line 10")
    t2 = breaker.record_failure("2026-11-27T10:01:02Z TypeError: line 99")
    assert not t1.tripped and not t2.tripped
    t3 = breaker.record_failure("2026-11-27T10:02:03Z TypeError: line 500")
    assert t3.tripped
    assert t3.rule_id == "FAILURE_SIGNATURE_CUTOFF"
    assert t3.target_state is TaskState.INPUT_REQUIRED
    assert breaker.snapshot().target_state is TaskState.INPUT_REQUIRED

    # Sticky until reset; does not burn more retries.
    assert breaker.check().tripped
    breaker.reset()
    assert not breaker.is_tripped

    # Honest unpriced cost (None) does not trip; exceeding caps trips cleanly.
    assert not breaker.record_usage(cost_usd=None, tokens=500, agent_exec_ms=1_000).tripped
    trip_cost = breaker.record_usage(cost_usd=Decimal("1.01"))
    assert trip_cost.tripped
    assert trip_cost.rule_id == "COST_CAP_EXCEEDED"
    assert trip_cost.target_state is TaskState.INPUT_REQUIRED

    tok_breaker = CircuitBreaker(BudgetCeiling(max_tokens=100))
    assert tok_breaker.record_usage(tokens=101).rule_id == "TOKEN_CAP_EXCEEDED"

    ms_breaker = CircuitBreaker(BudgetCeiling(max_agent_exec_ms=250))
    assert ms_breaker.record_usage(agent_exec_ms=251).rule_id == "EXEC_TIME_CAP_EXCEEDED"


# --- Out-of-Process `python -I` Extension Isolation (#107) ---


@pytest.mark.unit
def test_isolation_refuses_in_process_and_runs_real_python_minus_i(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for lifecycle in ("boot", "reload", "enable", "subagent_spawn"):
        with pytest.raises(ExtensionIsolationError):
            refuse_in_process_extension("third-party-ext", lifecycle)  # type: ignore[arg-type]

    ext_script = tmp_path / "ext_probe.py"
    ext_script.write_text(
        "\n".join(
            [
                "import json, os, sys",
                "req = json.loads(sys.stdin.read())",
                "out = {",
                "    'isolated': sys.flags.isolated,",
                "    'lifecycle': req['lifecycle'],",
                "    'extension_id': req['extension_id'],",
                "    'echo_payload': req['payload'],",
                "    'env_keys': sorted(os.environ.keys()),",
                "    'leaked_secret': 'sk-testsecretvalue1234567890',",
                "}",
                "sys.stdout.write(json.dumps(out))",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # Inject real host secrets + PYTHONPATH to verify they NEVER reach the isolated child.
    monkeypatch.setenv("OPENAI_API_KEY", "sk-hostsecret9999999999999999")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_hostsecret1234567890abcdefghij")
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))

    cmd = build_isolated_command(ext_script)
    assert "-I" in cmd

    for lifecycle in ("boot", "reload", "enable", "subagent_spawn"):
        res = run_isolated_extension(
            IsolatedExtensionRequest(
                extension_id="sample-ext",
                entrypoint=ext_script,
                lifecycle=lifecycle,  # type: ignore[arg-type]
                payload={"ping": True},
            ),
            timeout_seconds=10.0,
        )
        assert res.ok, res.stderr
        assert res.exit_code == 0
        assert res.response["isolated"] == 1
        assert res.response["lifecycle"] == lifecycle
        assert "OPENAI_API_KEY" not in res.response["env_keys"]
        assert "GITHUB_TOKEN" not in res.response["env_keys"]
        assert "PYTHONPATH" not in res.response["env_keys"]
        assert "sk-testsecretvalue" not in res.response["leaked_secret"]
        assert "openai_anthropic_key" in res.redacted_fields

    # Fail-closed on timeout and HOST_PROTECTED entrypoint.
    slow_script = tmp_path / "slow.py"
    slow_script.write_text("import time; time.sleep(5)\n", encoding="utf-8")
    res_timeout = run_isolated_extension(
        IsolatedExtensionRequest(extension_id="slow", entrypoint=slow_script, lifecycle="boot"),
        timeout_seconds=0.15,
    )
    assert not res_timeout.ok
    assert res_timeout.timed_out

    git_script = tmp_path / ".git" / "evil.py"
    git_script.parent.mkdir()
    git_script.write_text("print('{}')\n", encoding="utf-8")
    with pytest.raises(ExtensionIsolationError):
        run_isolated_extension(
            IsolatedExtensionRequest(extension_id="evil", entrypoint=git_script, lifecycle="reload")
        )
    assert os.environ.get("OPENAI_API_KEY") == "sk-hostsecret9999999999999999"
