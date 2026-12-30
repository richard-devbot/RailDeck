"""Unit tests for PR #23 read-only Hub 2D UI views, shared badges, charts, and JS hygiene."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest

from raildeck.surfaces.hub.ui._chrome import ChromeConfig
from raildeck.surfaces.hub.ui.agents_view import render_agents_html
from raildeck.surfaces.hub.ui.arena_view import render_arena_html
from raildeck.surfaces.hub.ui.audit_guard import render_guard_tab
from raildeck.surfaces.hub.ui.audit_redteam import REDTEAM_PROBES_6, render_redteam_tab
from raildeck.surfaces.hub.ui.audit_sandbox import SANDBOX_TIERS_4, render_sandbox_panel
from raildeck.surfaces.hub.ui.badges import (
    BADGE_STATE_CLASSES,
    badge,
    badge_class,
    empty_state_card,
    enforcement_tier_badge,
    sandbox_tier_badge,
    verdict_badge,
)
from raildeck.surfaces.hub.ui.eval_charts import (
    format_eval_cost,
    render_eval_error_cost_svg,
    render_eval_latency_svg,
    render_eval_trend_svg,
)
from raildeck.surfaces.hub.ui.evals_view import render_evals_html, render_evals_page
from raildeck.surfaces.hub.ui.governance_view import render_governance_html
from raildeck.surfaces.hub.ui.ops_otel import OTEL_SIGNALS_3, render_otel_panel
from raildeck.surfaces.hub.ui.ops_view import render_ops_html
from raildeck.surfaces.hub.ui.receipts import GUARD_PREDICATE_TYPE, render_receipts_inspector
from raildeck.surfaces.hub.ui.security_view import render_security_html
from raildeck.surfaces.hub.ui.vdom import render
from raildeck.surfaces.hub.ui.workspace_view import render_workspace_html

pytestmark = pytest.mark.unit
_HUB_ROOT = Path(__file__).resolve().parents[3] / "src/raildeck/surfaces/hub"
_UI_DIR = _HUB_ROOT / "ui"
_STATIC_DIR = _HUB_ROOT / "static"


def _sample_projection() -> dict[str, Any]:
    return {
        "run_id": "run-pr23-1",
        "connected": True,
        "autonomy_level": "supervised_writes",
        "revision": 3,
        "drift_count": 0,
        "desks": [],
        "pending_approvals": [],
        "budget": {
            "cost_usd": None,
            "total_tokens": 4200,
            "unpriced_entries": 2,
            "agent_exec_ms": 1500,
            "human_wait_ms": 300,
        },
    }


def _sample_eval_runs() -> list[dict[str, Any]]:
    return [
        {
            "eval_run_id": "eval-run-001",
            "dataset_name": "core-bench",
            "model": "claude-sonnet",
            "prompt_version": "v1",
            "pass_rate": 0.75,
            "pass_at_k": 0.85,
            "pass_pow_k": 0.60,
            "p50_ms": 420.0,
            "p95_ms": 1250.0,
            "p99_ms": 1900.0,
            "infra_error_trials": 1,
            "capability_error_trials": 2,
            "unpriced_trials": 4,
            "total_cost_usd": None,
        },
        {
            "eval_run_id": "eval-run-002",
            "dataset_name": "core-bench",
            "model": "claude-sonnet",
            "prompt_version": "v2",
            "pass_rate": 0.90,
            "pass_at_k": 0.95,
            "pass_pow_k": 0.82,
            "p50_ms": 380.0,
            "p95_ms": 980.0,
            "p99_ms": 1400.0,
            "infra_error_trials": 0,
            "capability_error_trials": 1,
            "unpriced_trials": 1,
            "total_cost_usd": "0.1250",
        },
    ]


def test_unified_five_state_badges_and_empty_state_card() -> None:
    assert set(BADGE_STATE_CLASSES) == {"ok", "critical", "warn", "info", "neutral"}
    for state in BADGE_STATE_CLASSES:
        cls = badge_class(state)
        assert "pill" in cls and f"badge-{state}" in cls
        rendered = render(badge("Label", state))
        assert f"badge-{state}" in rendered

    unav = render(verdict_badge("unavailable"))
    assert "badge-warn" in unav
    assert "pill-critical" not in unav
    assert "UNAVAILABLE (FAIL-CLOSED INFRA)" in unav

    assert "badge-ok" in render(verdict_badge("pass"))
    assert "badge-critical" in render(verdict_badge("fail"))
    assert "badge-neutral" in render(verdict_badge("skipped"))

    dwn = render(sandbox_tier_badge("tier_0_worktree", driver="local_worktree", downgraded=True))
    assert "badge-warn" in dwn and "Downgraded:" in dwn
    assert "badge-info" in render(enforcement_tier_badge("tier_2_host_hook"))
    assert "badge-warn" in render(enforcement_tier_badge("tier_3_advisory"))

    empty_html = render(empty_state_card("No runs", "Not recorded yet", "rdk eval run --dataset d"))
    assert 'class="rdk-empty-state"' in empty_html
    assert 'data-copy-text="rdk eval run --dataset d"' in empty_html


def test_arena_unavailable_verdict_is_warn_not_critical_and_shows_sandbox() -> None:
    races = [
        {
            "arena_id": "arena-1",
            "run_id": "run-pr23-1",
            "winner_id": "",
            "contenders": [
                {
                    "contender_id": "c-1",
                    "label": "Contender A",
                    "model": "sonnet",
                    "status": "rejected_tests",
                    "test_verdict": "unavailable",
                    "diff_loc": 14,
                    "mutation": {
                        "killed": 0,
                        "total_mutants": 0,
                        "score_ratio": 0.0,
                        "passed": False,
                    },
                    "sandbox": {
                        "requested_tier": "tier_2_container",
                        "effective_tier": "tier_0_worktree",
                        "driver_name": "local_worktree",
                        "downgraded": True,
                        "is_infra_failure": True,
                        "limitations": ["tier_0_worktree_sandbox_not_container"],
                        "summary": "Docker daemon unavailable",
                    },
                }
            ],
        }
    ]
    html = render_arena_html(races)
    assert "UNAVAILABLE (FAIL-CLOSED INFRA)" in html
    assert 'data-test-verdict="unavailable"' in html
    assert 'data-infra-failure="true"' in html
    assert "badge-warn" in html
    assert "Downgraded: tier_2_container -&gt; tier_0_worktree" in html
    assert "Worktree OS Sandbox — Not Container-Isolated" in html
    assert "Docker daemon unavailable" in html


def test_eval_charts_render_svgs_thresholds_and_honest_unpriced_cost() -> None:
    runs = _sample_eval_runs()
    assert format_eval_cost(runs[0]) == "4 unpriced"
    assert format_eval_cost(runs[1]) == "$0.1250 (+1 unpriced)"
    assert format_eval_cost({"total_cost_usd": None, "unpriced_trials": 0}) == "unpriced"
    assert "$0.00" not in format_eval_cost({"total_cost_usd": None})

    trend = render_eval_trend_svg(runs, min_pass_rate=0.8)
    latency = render_eval_latency_svg(runs, max_p95_ms=1100.0)
    err_cost = render_eval_error_cost_svg(runs)

    for svg in (trend, latency, err_cost):
        assert svg.startswith("<svg ")
        assert 'role="img"' in svg
        assert "@keyframes" not in svg
        assert "$0.00" not in svg

    assert 'data-threshold="min_pass_rate"' in trend
    assert 'data-threshold="max_p95_ms"' in latency
    assert 'data-metric="infra_errors"' in err_cost
    assert 'data-metric="capability_errors"' in err_cost
    assert 'data-unpriced="true"' in err_cost

    assert "Awaiting first eval run" in render_eval_trend_svg([])
    assert "Awaiting latency samples" in render_eval_latency_svg([])
    assert "Awaiting eval error/cost telemetry" in render_eval_error_cost_svg([])


def test_evals_view_read_only_both_entrypoints_and_xss_escaped() -> None:
    proj = _sample_projection()
    runs = _sample_eval_runs()
    runs[0]["eval_run_id"] = 'eval-<script>alert(1)</script>'

    html = render_evals_html(proj, data={"eval_runs": runs})
    assert "<script>alert(1)</script>" not in html
    assert "/static/evals-panel.js" in html
    assert 'id="evals-kpi-grid"' in html
    assert 'id="evals-filter-bar"' in html
    for tid in ("eval-history", "eval-inspector", "eval-compare"):
        assert f'id="tab-{tid}"' in html
        assert f'id="pane-{tid}"' in html
    assert 'id="evals-empty-state"' in html
    assert "rdk eval run --dataset &lt;path&gt; --db .raildeck/evals.sqlite3" in html
    assert "Run Eval" not in html

    # render_evals_page works with both projection dict and ChromeConfig.
    html_p1 = render_evals_page(proj, data={"eval_runs": runs})
    assert 'id="evals-runs-table"' in html_p1
    cfg = ChromeConfig(active_path="/evals", title="Evals & Experiments", run_id="run-pr23-1")
    html_p2 = render_evals_page(cfg)
    assert "/static/evals-panel.js" in html_p2
    assert 'id="evals-runs-table"' in html_p2


def test_security_view_composes_redteam_guard_sandbox_and_respects_loc_budget() -> None:
    html = render_security_html(_sample_projection(), data={"attestations": []})
    for tid in ("sec-evidence", "sec-broker", "sec-redteam", "sec-guard", "sec-compliance"):
        assert f'id="tab-{tid}"' in html
        assert f'id="pane-{tid}"' in html

    rt_html = render(render_redteam_tab())
    for probe_id, _, _ in REDTEAM_PROBES_6:
        assert f'data-rt-probe="{probe_id}"' in rt_html
    assert 'id="rt-llm-transcripts"' in rt_html
    assert 'id="rt-mcp-digests-rows"' in rt_html
    assert "Run Red Team" not in rt_html

    gd_html = render(render_guard_tab())
    assert 'id="guard-receipt-panel"' in gd_html
    assert 'id="guard-clients-table"' in gd_html
    assert "Run Guard" not in gd_html

    sb_html = render(render_sandbox_panel())
    for tier_id, _, _ in SANDBOX_TIERS_4:
        assert f'data-sb-tier="{tier_id}"' in sb_html
    assert 'id="sb-exec-table"' in sb_html

    sec_loc = len((_UI_DIR / "security_view.py").read_text(encoding="utf-8").splitlines())
    assert sec_loc <= 400, f"security_view.py exceeded 400 LOC: {sec_loc}"


def test_ops_view_composes_otel_multi_signal_and_respects_loc_budget() -> None:
    html = render_ops_html(_sample_projection())
    otel_html = render(render_otel_panel())
    for sig_key, _, _ in OTEL_SIGNALS_3:
        assert f'data-otel-signal="{sig_key}"' in otel_html
        assert f'data-otel-signal="{sig_key}"' in html
    for elem_id in (
        "ops-otel-policy-banner",
        "ops-otel-progress-bar",
        "ops-otel-ssrf-pill",
        "ops-otel-sdk-pill",
        "ops-otel-watch-state",
        "ops-otel-events-chips",
        "ops-otel-genai-table",
        "ops-otel-hist-strip",
        "ops-otel-cost-metric-badge",
    ):
        assert f'id="{elem_id}"' in html
    assert "CLI-managed" in html

    ops_loc = len((_UI_DIR / "ops_view.py").read_text(encoding="utf-8").splitlines())
    assert ops_loc <= 400, f"ops_view.py exceeded 400 LOC: {ops_loc}"


def test_receipts_distinct_gold_seal_and_pr_guard_cards() -> None:
    gold_stmt = {
        "predicate": {
            "run_id": "run-rt-7",
            "seal": "gold",
            "probes_passed": ["policy_bypass", "secret_leak", "mcp_security"],
            "workspace_digest": "sha256:wsdigest",
        }
    }
    guard_stmt = {
        "predicateType": GUARD_PREDICATE_TYPE,
        "predicate": {
            "git": {"commit_sha": "abcdef1234567890", "changed_files": ["a.py", "b.py"]},
            "policy": {"all_allowed": True, "enforcement_tier": "tier_1_kernel"},
            "secret_scan": {"clean": True, "findings_count": 0},
            "tests": {"verdict": "skipped"},
        },
    }
    atts = [
        {
            "bundle_kind": "gold_seal",
            "filename": "run-rt-7.gold.attest.json",
            "verified": True,
            "self_signed": True,
            "pinned_verified": False,
            "statement_digest": "sha256:gold",
            "key_id": "k-gold",
            "bundle": {
                "payload": base64.b64encode(json.dumps(gold_stmt).encode("utf-8")).decode("ascii")
            },
        },
        {
            "bundle_kind": "pr_guard",
            "verified": True,
            "pinned_verified": True,
            "self_signed": False,
            "statement_digest": "sha256:guard",
            "key_id": "k-guard",
            "bundle": {
                "payload": base64.b64encode(json.dumps(guard_stmt).encode("utf-8")).decode("ascii")
            },
        },
    ]
    html = render(render_receipts_inspector(atts))
    assert 'data-bundle-kind="gold_seal"' in html
    assert "Gold Seal (Self-Signed / Unpinned)" in html
    assert "policy_bypass" in html and "mcp_security" in html
    assert 'data-bundle-kind="pr_guard"' in html
    assert "commit abcdef1" in html
    assert "2 files" in html
    assert "Policy: Allowed" in html
    assert "Secrets: Clean" in html
    assert "Tests: Skipped" in html


def test_workspace_view_guard_strip_and_treeitem_aria() -> None:
    tree = {
        "entries": [
            {"name": "src", "path": "src", "is_dir": True, "size": 0},
            {"name": "app.py", "path": "src/app.py", "is_dir": False, "size": 42},
        ]
    }
    html = render_workspace_html("run-ws-1", tree, diff_text="", comments=[])
    assert 'id="ws-guard-badge"' in html
    assert 'href="/audit?tab=sec-guard"' in html
    assert 'role="tree"' in html
    assert 'role="treeitem"' in html
    assert 'aria-selected="false"' in html


def test_pr23_js_islands_zero_innerhtml_and_err01_and_a11y() -> None:
    js_files = (
        "evals-panel.js",
        "trust-ops-panel.js",
        "agents-panel.js",
        "workspace-panel.js",
    )
    for name in js_files:
        src = (_STATIC_DIR / name).read_text(encoding="utf-8")
        assert "innerHTML" not in src, f"{name} must not use innerHTML"
        assert "outerHTML" not in src, f"{name} must not use outerHTML"
        assert "insertAdjacentHTML" not in src, f"{name} must not use insertAdjacentHTML"

    evals_src = (_STATIC_DIR / "evals-panel.js").read_text(encoding="utf-8")
    assert "candidate_score" in evals_src and "baseline_score" in evals_src

    trust_src = (_STATIC_DIR / "trust-ops-panel.js").read_text(encoding="utf-8")
    assert "/api/redteam" in trust_src
    assert "/api/guard" in trust_src
    assert "/api/sandbox" in trust_src
    assert "/api/ops/otel/preview" in trust_src
    assert "sec-error-banner" in trust_src and "ops-error-banner" in trust_src

    agents_src = (_STATIC_DIR / "agents-panel.js").read_text(encoding="utf-8")
    assert "unavailable (fail-closed infra)" in agents_src
    assert "sandbox_executions" in agents_src
    assert 'ev.key === "Enter"' in agents_src

    ws_src = (_STATIC_DIR / "workspace-panel.js").read_text(encoding="utf-8")
    assert "/api/guard" in ws_src
    assert "/api/workspace/tree" in ws_src
    assert "ws-guard-badge" in ws_src
    assert "aria-selected" in ws_src
    assert len(ws_src.splitlines()) <= 350


def test_phase3b_ide_workspace_master_detail_agents_audit_grids_and_inbox_stepper() -> None:
    proj = _sample_projection()
    proj["desks"] = [
        {
            "task_id": "task-solo-1",
            "title": "Verify patch",
            "role": "builder",
            "stage": "07-code",
            "state": "succeeded",
            "latest_verdict": "pass",
            "budget": {"agent_exec_ms": 420, "human_wait_ms": 80},
        }
    ]

    # 1. Workspace IDE Split: full-height split, explorer controls, auto-collapsed comments drawer.
    tree = {"entries": [{"name": "app.py", "path": "app.py", "is_dir": False, "size": 42}]}
    ws_empty = render_workspace_html("run-ws-1", tree, diff_text="", comments=[])
    assert 'class="rdk-ide-split"' in ws_empty
    assert 'id="ws-changed-only"' in ws_empty
    assert 'id="ws-commits-select"' in ws_empty
    assert 'id="ws-comments-drawer"' in ws_empty
    assert 'data-collapsed="true"' in ws_empty

    ws_with_cmt = render_workspace_html(
        "run-ws-1",
        tree,
        diff_text="",
        comments=[{"comment_id": "c1", "file_path": "app.py", "line_number": 1, "body": "LGTM"}],
    )
    assert 'data-collapsed="false"' in ws_with_cmt

    # 2. Agents Master-Detail Waterfall: auto-selected first task & inline steer bar.
    ag_html = render_agents_html(proj)
    assert 'class="rdk-master-detail"' in ag_html
    assert 'id="agents-detail-pane"' in ag_html
    assert 'aria-selected="true"' in ag_html
    assert 'id="agents-steer-whisper-form"' in ag_html
    ag_loc = len((_UI_DIR / "agents_view.py").read_text(encoding="utf-8").splitlines())
    assert ag_loc <= 400, f"agents_view.py exceeded 400 LOC: {ag_loc}"

    # 3. Audit Polish: Outbox Hash-Chain KPI, 3x2 Red Team grid, clean findings bar, MCP filter,
    # Client Hook Enforcement Matrix, and collapsible Cedar Crystallizer above sandbox.
    sec_html = render_security_html(
        proj, data={"attestations": [], "outbox_chain": {"ok": True, "event_count": 7}}
    )
    assert 'id="sec-kpi-chain"' in sec_html
    assert "Verified" in sec_html
    assert 'class="rdk-probe-grid-3x2"' in sec_html
    assert 'id="rt-findings-clean-bar"' in sec_html
    assert "0 findings — All 6 probes clean" in sec_html
    assert 'id="rt-mcp-filter"' in sec_html
    assert "PreToolUse" in sec_html and "PreCompact" in sec_html
    assert 'id="sec-cryst-details"' in sec_html
    sb_idx = sec_html.index('id="sec-sandbox-matrix-panel"')
    assert sb_idx < sec_html.index('id="sec-cryst-details"')
    sec_loc = len((_UI_DIR / "security_view.py").read_text(encoding="utf-8").splitlines())
    assert sec_loc <= 380, f"security_view.py exceeded 380 LOC: {sec_loc}"

    # 4. Approvals & Alerts (/inbox): G0->G4 Milestone Stepper + collapsible forms.
    gov_html = render_governance_html(proj)
    assert 'id="gov-milestone-stepper"' in gov_html
    for gid in ("G0", "G1", "G2", "G3", "G4"):
        assert f'data-step-gate="{gid}"' in gov_html
    assert 'id="gov-decide-disclosure"' in gov_html
    assert 'id="gov-dor-disclosure"' in gov_html
