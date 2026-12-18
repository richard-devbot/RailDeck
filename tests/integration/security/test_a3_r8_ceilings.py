"""A3 (P1) Rule R8 ceiling unification & hook parent_ceiling regression tests."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    BlastRadius,
    BudgetCeiling,
    EnforcementTier,
    PolicyContext,
    ToolAction,
    ToolEffect,
)
from raildeck.contracts._policy_types import (
    HookBudgetCeiling,
    HookPolicyContext,
    HookToolAction,
    ceiling_fits_within,
)
from raildeck.governance.broker import PolicyBroker
from raildeck.surfaces.hooks import bridge as bridge_mod
from raildeck.surfaces.hooks.adapters import get_adapter

pytestmark = pytest.mark.integration


def _make_ctx(
    *,
    budget_ceiling: BudgetCeiling,
    parent_ceiling: BudgetCeiling,
    workspace_root: str | None = None,
) -> PolicyContext:
    return PolicyContext(
        run_id="run-a3",
        stage="build",
        actor_id="agent-builder",
        role=AgentRole.BUILDER,
        autonomy_level=AutonomyLevel.AUTO_PILOT,
        enforcement_tier=EnforcementTier.TIER_1_KERNEL,
        budget_ceiling=budget_ceiling,
        parent_ceiling=parent_ceiling,
        workspace_root=workspace_root,
        registered_tools=frozenset({"read", "write", "exec", "http_get"}),
    )


def test_a3_empty_parent_paths_rejects_root_and_external_child_paths(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    escape_link = ws / "escape_link"
    escape_link.symlink_to(outside)

    parent = BudgetCeiling(allowed_effects=frozenset({ToolEffect.READ}), allowed_paths=())
    hook_parent = HookBudgetCeiling(allowed_effects=frozenset({ToolEffect.READ}), allowed_paths=())
    broker = PolicyBroker()
    action = ToolAction(tool_name="read", effect=ToolEffect.READ, target_paths=("src/a.py",))

    bad_paths = (
        ("/",),
        ("/etc",),
        (str(outside),),
        ("../outside",),
        ("~/secret",),
        ("src/../../etc",),
        ("\uff0e\uff0e/outside",),
    )
    for paths in bad_paths:
        child = BudgetCeiling(allowed_effects=frozenset({ToolEffect.READ}), allowed_paths=paths)
        hook_child = HookBudgetCeiling(
            allowed_effects=frozenset({ToolEffect.READ}), allowed_paths=paths
        )
        assert not ceiling_fits_within(child, parent), f"missed widening {paths!r} (no ws)"
        assert not child.fits_within(parent), f"BudgetCeiling.fits_within missed {paths!r}"
        assert not hook_child.fits_within(hook_parent), f"HookBudgetCeiling missed {paths!r}"

        ctx = _make_ctx(budget_ceiling=child, parent_ceiling=parent, workspace_root=str(ws))
        dec = broker.decide(action, ctx)
        assert dec.is_denied, f"broker failed to deny {paths!r}"
        assert dec.rule_id == "R8_CEILING_WIDENING"
        assert dec.blast_radius is BlastRadius.CRITICAL

    # Symlink inside workspace resolving outside workspace MUST fail R8 when workspace_root is set
    sym_child = BudgetCeiling(
        allowed_effects=frozenset({ToolEffect.READ}), allowed_paths=("escape_link",)
    )
    sym_ctx = _make_ctx(budget_ceiling=sym_child, parent_ceiling=parent, workspace_root=str(ws))
    sym_dec = broker.decide(action, sym_ctx)
    assert sym_dec.is_denied
    assert sym_dec.rule_id == "R8_CEILING_WIDENING"


def test_a3_empty_parent_hosts_rejects_any_child_host() -> None:
    parent = BudgetCeiling(
        allowed_effects=frozenset({ToolEffect.READ, ToolEffect.NETWORK}),
        allowed_hosts=(),
    )
    hook_parent = HookBudgetCeiling(
        allowed_effects=frozenset({ToolEffect.READ, ToolEffect.NETWORK}),
        allowed_hosts=(),
    )
    broker = PolicyBroker()
    action = ToolAction(
        tool_name="http_get", effect=ToolEffect.NETWORK, target_hosts=("evil.com",)
    )

    for hosts in (("evil.com",), ("*.evil.com",), ("localhost",)):
        child = BudgetCeiling(
            allowed_effects=frozenset({ToolEffect.READ, ToolEffect.NETWORK}),
            allowed_hosts=hosts,
        )
        hook_child = HookBudgetCeiling(
            allowed_effects=frozenset({ToolEffect.READ, ToolEffect.NETWORK}),
            allowed_hosts=hosts,
        )
        assert not ceiling_fits_within(child, parent), f"missed host widening {hosts!r}"
        assert not child.fits_within(parent)
        assert not hook_child.fits_within(hook_parent)

        ctx = _make_ctx(budget_ceiling=child, parent_ceiling=parent)
        dec = broker.decide(action, ctx)
        assert dec.is_denied
        assert dec.rule_id == "R8_CEILING_WIDENING"

    # Wildcard narrowing rules (reject malformed/internal wildcards)
    wild_parent = BudgetCeiling(allowed_hosts=("*.example.com",))
    assert BudgetCeiling(allowed_hosts=()).fits_within(wild_parent)
    assert BudgetCeiling(allowed_hosts=("api.example.com",)).fits_within(wild_parent)
    assert BudgetCeiling(allowed_hosts=("*.sub.example.com",)).fits_within(wild_parent)
    assert not BudgetCeiling(allowed_hosts=("*.com",)).fits_within(wild_parent)
    assert not BudgetCeiling(allowed_hosts=("notexample.com",)).fits_within(wild_parent)
    for bad_host in ("*..example.com", "foo.*.example.com", "a*b.example.com", "foo..example.com"):
        assert not BudgetCeiling(allowed_hosts=(bad_host,)).fits_within(wild_parent), (
            f"accepted malformed wildcard {bad_host!r}"
        )


def test_a3_empty_parent_paths_allows_empty_or_workspace_subpath_child(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    src = ws / "src"
    src.mkdir(parents=True)
    (src / "app.py").write_text("x = 1\n", encoding="utf-8")

    broker = PolicyBroker()
    empty_parent = BudgetCeiling(allowed_effects=frozenset({ToolEffect.READ}), allowed_paths=())
    empty_child = BudgetCeiling(allowed_effects=frozenset({ToolEffect.READ}), allowed_paths=())
    rel_child = BudgetCeiling(allowed_effects=frozenset({ToolEffect.READ}), allowed_paths=("src/",))
    abs_sub_child = BudgetCeiling(
        allowed_effects=frozenset({ToolEffect.READ}), allowed_paths=(str(src),)
    )

    # Empty child under empty parent -> PASS
    assert empty_child.fits_within(empty_parent)
    # Safe relative subpath under empty parent -> PASS
    assert rel_child.fits_within(empty_parent)

    # Absolute workspace subpath under empty parent with workspace_root -> PASS in broker
    action = ToolAction(
        tool_name="read", effect=ToolEffect.READ, target_paths=(str(src / "app.py"),)
    )
    sub_ctx = _make_ctx(
        budget_ceiling=abs_sub_child, parent_ceiling=empty_parent, workspace_root=str(ws)
    )
    dec_sub = broker.decide(action, sub_ctx)
    assert dec_sub.is_allowed, f"expected ALLOW for workspace subpath, got {dec_sub}"

    # A2A node_ceiling parity: parent=(ws,) with child=() and workspace_root=ws -> PASS
    ws_parent = BudgetCeiling(
        allowed_effects=frozenset({ToolEffect.READ}), allowed_paths=(str(ws),)
    )
    a2a_ctx = _make_ctx(
        budget_ceiling=empty_child, parent_ceiling=ws_parent, workspace_root=str(ws)
    )
    dec_a2a = broker.decide(action, a2a_ctx)
    assert dec_a2a.is_allowed, f"expected ALLOW for A2A workspace root parity, got {dec_a2a}"

    # Empty child under narrowed parent=(ws/src,) -> MUST FAIL R8
    narrow_parent = BudgetCeiling(
        allowed_effects=frozenset({ToolEffect.READ}), allowed_paths=(str(src),)
    )
    dec_widen = broker.decide(
        action,
        _make_ctx(budget_ceiling=empty_child, parent_ceiling=narrow_parent, workspace_root=str(ws)),
    )
    assert dec_widen.is_denied
    assert dec_widen.rule_id == "R8_CEILING_WIDENING"


def test_a3_budget_ceiling_meet_never_widens_empty_paths_or_hosts(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "secret.py").write_text("SECRET = 1\n", encoding="utf-8")
    broker = PolicyBroker()
    action = ToolAction(tool_name="read", effect=ToolEffect.READ, target_paths=("secret.py",))

    ws_only = BudgetCeiling(
        allowed_effects=frozenset({ToolEffect.READ}), allowed_paths=(), allowed_hosts=()
    )
    ext_etc = BudgetCeiling(
        allowed_effects=frozenset({ToolEffect.READ}), allowed_paths=("/etc",), allowed_hosts=()
    )
    mixed = BudgetCeiling(
        allowed_effects=frozenset({ToolEffect.READ}),
        allowed_paths=("/", "/etc", "src/"),
        allowed_hosts=("evil.com",),
    )

    met_a = ws_only.meet(ext_etc)
    assert "/etc" not in met_a.allowed_paths
    assert met_a.allowed_effects == frozenset()
    assert met_a.fits_within(ws_only)
    dec_ext = broker.decide(
        action,
        _make_ctx(budget_ceiling=ext_etc, parent_ceiling=ext_etc, workspace_root=str(ws)),
    )
    assert dec_ext.is_denied
    dec_met = broker.decide(
        action,
        _make_ctx(budget_ceiling=met_a, parent_ceiling=ws_only, workspace_root=str(ws)),
    )
    assert dec_met.is_denied, f"disjoint meet widened ext_etc to allow workspace read: {dec_met}"

    met_b = ext_etc.meet(ws_only)
    assert "/etc" not in met_b.allowed_paths
    assert met_b.allowed_effects == frozenset()
    assert met_b.fits_within(ws_only)

    met_mixed = ws_only.meet(mixed)
    assert met_mixed.allowed_paths == ("src/",)
    assert met_mixed.allowed_hosts == ()
    assert met_mixed.fits_within(ws_only)
    assert met_mixed.fits_within(mixed)

    # Disjoint non-empty paths MUST NOT widen to () (workspace root)
    left = BudgetCeiling(
        allowed_effects=frozenset({ToolEffect.READ}), allowed_paths=("src/a.py",)
    )
    right = BudgetCeiling(
        allowed_effects=frozenset({ToolEffect.READ}), allowed_paths=("src/b.py",)
    )
    disjoint = left.meet(right)
    assert disjoint.allowed_paths != ()
    assert disjoint.allowed_effects == frozenset()


def test_a3_tilde_traversal_and_arena_parent_ceiling_preserved(tmp_path: Path) -> None:
    from raildeck.runtime.arena.runner import _narrow_ctx_for_worktree
    from raildeck.runtime.arena.worktree import ArenaWorktree

    # Tilde-traversal escape when workspace_root=None MUST be rejected
    src_parent = BudgetCeiling(allowed_paths=("src",))
    for tilde_escape in ("~/../src", "~root/../src", "\uff5e/../src", "~/a/../../src"):
        child = BudgetCeiling(allowed_paths=(tilde_escape,))
        assert not child.fits_within(src_parent), f"accepted tilde escape {tilde_escape!r}"
    # Valid tilde subpath under matching tilde root still allowed
    assert BudgetCeiling(allowed_paths=("~/ws/src",)).fits_within(
        BudgetCeiling(allowed_paths=("~/ws",))
    )
    assert not BudgetCeiling(allowed_paths=("~root/ws/src",)).fits_within(
        BudgetCeiling(allowed_paths=("~/ws",))
    )

    # Arena _narrow_ctx_for_worktree preserves tighter base_ctx.parent_ceiling
    wt_path = tmp_path / "wt-1"
    wt_path.mkdir()
    tight_parent = BudgetCeiling(
        max_tokens=1000,
        allowed_effects=frozenset({ToolEffect.READ}),
        allowed_hosts=(),
    )
    wider_child = BudgetCeiling(
        max_tokens=5000,
        allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE}),
        allowed_hosts=(),
    )
    base_ctx = _make_ctx(
        budget_ceiling=wider_child, parent_ceiling=tight_parent, workspace_root=str(tmp_path)
    )
    wt = ArenaWorktree(
        contender_id="c1",
        path=wt_path,
        mode="directory_copy",
        base_ref="HEAD",
    )
    narrowed_ctx = _narrow_ctx_for_worktree(base_ctx, wt)
    assert narrowed_ctx.parent_ceiling is not None
    assert narrowed_ctx.parent_ceiling.max_tokens == 1000
    assert narrowed_ctx.parent_ceiling.allowed_effects == frozenset({ToolEffect.READ})
    dec = PolicyBroker().decide(
        ToolAction(tool_name="read", effect=ToolEffect.READ, target_paths=("a.py",)),
        narrowed_ctx,
    )
    assert dec.is_denied
    assert dec.rule_id == "R8_CEILING_WIDENING"


def test_a3_hook_path_sets_parent_ceiling_and_enforces_r8(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "hello.txt").write_text("hi\n", encoding="utf-8")
    state = tmp_path / "state"

    adapter = get_adapter("claude-code")
    event = adapter.parse({
        "hook_event_name": "PreToolUse",
        "session_id": "s-a3",
        "tool_use_id": "tu-a3",
        "tool_name": "Read",
        "tool_input": {"file_path": "hello.txt"},
        "cwd": str(ws),
    })

    # 1. _build_context MUST set non-None parent_ceiling pinned to workspace & no hosts
    ctx = bridge_mod._build_context(event, adapter, ws)
    assert ctx.parent_ceiling is not None, "hook context must set parent_ceiling"
    assert ctx.parent_ceiling.allowed_hosts == ()
    assert ctx.parent_ceiling.allowed_paths == (str(ws),)

    # 2. _hook_cache_digest MUST include parent_ceiling
    action = HookToolAction(tool_name="read", effect=ToolEffect.READ, target_paths=("hello.txt",))
    d1 = bridge_mod._hook_cache_digest(action, ctx)
    narrower_parent = HookBudgetCeiling(
        allowed_effects=frozenset({ToolEffect.READ}),
        allowed_paths=(str(ws),),
        allowed_hosts=(),
    )
    ctx_alt_parent = HookPolicyContext(
        run_id=ctx.run_id, stage=ctx.stage, actor_id=ctx.actor_id, role=ctx.role,
        autonomy_level=ctx.autonomy_level, enforcement_tier=ctx.enforcement_tier,
        budget_ceiling=ctx.budget_ceiling, parent_ceiling=narrower_parent,
        workspace_root=ctx.workspace_root, registered_tools=ctx.registered_tools,
        approved_digests=ctx.approved_digests,
    )
    assert bridge_mod._hook_cache_digest(action, ctx_alt_parent) != d1

    # 3. Widening budget_ceiling on hook path MUST return R8_CEILING_WIDENING (exit_code=2)
    orig_build = bridge_mod._build_context
    for idx, widened in enumerate((
        HookBudgetCeiling(allowed_effects=frozenset({ToolEffect.READ}), allowed_paths=("/",)),
        HookBudgetCeiling(
            allowed_effects=frozenset({ToolEffect.READ}), allowed_hosts=("evil.com",)
        ),
        HookBudgetCeiling(
            allowed_effects=frozenset({ToolEffect.READ, ToolEffect.NETWORK})
        ),
    )):
        def _widened_build(
            ev: Any, ad: Any, w: Path, _c: HookBudgetCeiling = widened
        ) -> HookPolicyContext:
            base = orig_build(ev, ad, w)
            return HookPolicyContext(
                run_id=base.run_id, stage=base.stage, actor_id=base.actor_id, role=base.role,
                autonomy_level=base.autonomy_level, enforcement_tier=base.enforcement_tier,
                budget_ceiling=_c, parent_ceiling=base.parent_ceiling,
                workspace_root=base.workspace_root, registered_tools=base.registered_tools,
                approved_digests=base.approved_digests,
            )

        monkeypatch.setattr(bridge_mod, "_build_context", _widened_build)
        resp = bridge_mod.evaluate_hook_payload(
            "claude-code",
            {
                "hook_event_name": "PreToolUse",
                "session_id": "s-a3",
                "tool_use_id": f"tu-widen-{idx}",
                "tool_name": "Read",
                "tool_input": {"file_path": "hello.txt"},
                "cwd": str(ws),
            },
            workspace_root=ws,
            state_dir=state,
        )
        assert resp.exit_code == 2
        assert resp.decision.is_denied
        assert resp.decision.rule_id == "R8_CEILING_WIDENING"

    # 4. Normal safe read with real _build_context MUST still ALLOW with R8 active
    monkeypatch.setattr(bridge_mod, "_build_context", orig_build)
    ok_resp = bridge_mod.evaluate_hook_payload(
        "claude-code",
        {
            "hook_event_name": "PreToolUse",
            "session_id": "s-a3",
            "tool_use_id": "tu-ok",
            "tool_name": "Read",
            "tool_input": {"file_path": "hello.txt"},
            "cwd": str(ws),
        },
        workspace_root=ws,
        state_dir=state,
    )
    assert ok_resp.exit_code == 0
    assert ok_resp.decision.is_allowed
