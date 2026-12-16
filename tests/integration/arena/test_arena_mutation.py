"""End-to-end integration tests for Speculative Parallel Arenas & Diff-Scoped Mutation Oracle."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

from raildeck.contracts import ValidationVerdict
from raildeck.kernel import (
    ApprovalStore,
    EvidenceStore,
    PrincipalCreate,
)
from raildeck.kernel.attestation import Ed25519KeyPair, verify_flight_recorder_bundle
from raildeck.runtime.arena import (
    ArenaConfig,
    ArenaDeps,
    ArenaWorkspaceManager,
    ContenderSpec,
    SpeculativeArenaRunner,
    load_arena_race,
    save_arena_race,
)
from raildeck.runtime.mutation_oracle import MutationOracleConfig, run_diff_mutation_oracle
from raildeck.surfaces.cli.app import main as cli_main
from raildeck.surfaces.hub import APPROVE_TOKEN_HEADER, HttpRequest, HubServer

pytestmark = pytest.mark.integration

_INITIAL_PRICING = (
    "def apply_discount(price: int, percent: int, vip: bool = False) -> int:\n"
    "    return price\n"
)
_INITIAL_TEST = (
    "from pricing import apply_discount\n\n"
    "def test_initial() -> None:\n"
    "    assert apply_discount(100, 0) == 100\n"
)
_REAL_PRICING = (
    "def apply_discount(price: int, percent: int, vip: bool = False) -> int:\n"
    "    if price <= 0 or percent <= 0:\n"
    "        return price\n"
    "    rate = percent + 5 if vip and percent < 50 else percent\n"
    "    discounted = price - (price * rate) // 100\n"
    "    return discounted if discounted > 0 else 0\n"
)
_HOLLOW_TEST = (
    "def test_hollow_tautology() -> None:\n"
    "    assert True\n"
)
_REAL_TEST = (
    "from pricing import apply_discount\n\n"
    "def test_apply_discount_assertions() -> None:\n"
    "    assert apply_discount(100, 0) == 100\n"
    "    assert apply_discount(-10, 20) == -10\n"
    "    assert apply_discount(100, 20) == 80\n"
    "    assert apply_discount(100, 20, vip=True) == 75\n"
    "    assert apply_discount(100, 60, vip=True) == 40\n"
    "    assert apply_discount(100, 120) == 0\n"
)


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "pricing.py").write_text(_INITIAL_PRICING, encoding="utf-8")
    tests_dir = repo / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_pricing.py").write_text(_INITIAL_TEST, encoding="utf-8")
    for cmd in (
        ("git", "init", "-q"),
        ("git", "config", "user.email", "arena-test@raildeck.local"),
        ("git", "config", "user.name", "Raildeck Arena Test"),
        ("git", "add", "."),
        ("git", "commit", "-q", "-m", "initial commit"),
    ):
        subprocess.run(cmd, cwd=repo, check=True, capture_output=True)


def _patch_contender(wt: Path, *, hollow: bool) -> str:
    (wt / "pricing.py").write_text(_REAL_PRICING, encoding="utf-8")
    test_body = _HOLLOW_TEST if hollow else _REAL_TEST
    (wt / "tests" / "test_pricing.py").write_text(test_body, encoding="utf-8")
    return "Hollow assert-True suite" if hollow else "Real assertion suite"


async def _login_cookie(hub: HubServer) -> str:
    code = hub.issue_launch_code()
    resp = await hub.handle_http_request(
        HttpRequest("GET", "/auth/launch", {"host": "127.0.0.1:8770"}, query={"code": [code]})
    )
    assert resp.status_code == 302
    return resp.headers["Set-Cookie"].split(";", maxsplit=1)[0]


async def _unlock_approver(hub: HubServer, cookie: str, principal_id: str, secret: str) -> str:
    sess = hub.auth.verify_request_session({"cookie": cookie})
    assert sess is not None
    resp = await hub.handle_http_request(
        HttpRequest(
            "POST",
            "/api/approver-session",
            {"host": "127.0.0.1:8770", "cookie": cookie, "x-raildeck-csrf": sess.csrf_token},
            body=json.dumps({"principal_id": principal_id, "secret": secret}).encode("utf-8"),
        )
    )
    assert resp.status_code == 200
    return str(json.loads(resp.body)["token"])


async def test_speculative_arena_rejects_hollow_tests_and_promotes_mutant_killer(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "demo_repo"
    _init_git_repo(repo)
    signing_key = Ed25519KeyPair.generate()
    runner = SpeculativeArenaRunner(repo, deps=ArenaDeps(signing_key=signing_key))
    config = ArenaConfig(
        arena_id="arena-pricing-01",
        run_id="run-arena-01",
        test_command=(sys.executable, "-m", "pytest", "-q"),
        mutation_threshold=0.8,
        mutant_count=20,
        timeout_seconds=20.0,
    )
    contenders = (
        ContenderSpec(
            contender_id="contender_a",
            label="Contender A (Hollow Tests)",
            builder=lambda wt: _patch_contender(wt, hollow=True),
            model="fast-hollow",
        ),
        ContenderSpec(
            contender_id="contender_b",
            label="Contender B (Real Assertions)",
            builder=lambda wt: _patch_contender(wt, hollow=False),
            model="verified-pro",
        ),
    )

    race = await runner.run_race(config, contenders)

    by_id = {c.contender_id: c for c in race.contenders}
    hollow = by_id["contender_a"]
    real = by_id["contender_b"]

    # Contender A: pytest passes, but diff-scoped AST mutation oracle scores 0% and rejects it.
    assert hollow.test_verdict is ValidationVerdict.PASS
    assert hollow.mutation.total_mutants > 0
    assert hollow.mutation.killed == 0
    assert hollow.mutation.score_ratio == 0.0
    assert hollow.mutation.passed is False
    assert hollow.status == "rejected_mutation"

    # Contender B: pytest passes AND mutation oracle kills >= 80% mutants and promotes it.
    assert real.test_verdict is ValidationVerdict.PASS
    assert real.mutation.total_mutants > 0
    assert real.mutation.score_ratio >= 0.8
    assert real.mutation.passed is True
    assert real.status == "promoted"
    assert race.winner_id == "contender_b"

    # Signed DSSE attestation verifies offline and detects 1-byte tampering.
    assert race.attestation_verified is True
    assert race.attestation_path is not None
    bundle = json.loads(Path(race.attestation_path).read_text(encoding="utf-8"))
    verified = verify_flight_recorder_bundle(bundle, public_key_hex=signing_key.public_key_hex)
    assert verified.ok is True
    assert verified.run_id == "run-arena-01"
    assert verified.statement_digest == race.attestation_digest

    tampered = dict(bundle)
    tampered["payload"] = "A" + str(bundle["payload"])[1:]
    assert verify_flight_recorder_bundle(tampered).ok is False

    # EvidenceStore blobs exist and pass SHA-256 tamper checks on read.
    evidence = EvidenceStore(repo / ".raildeck" / "evidence")
    for contender in race.contenders:
        assert contender.evidence_ids
        for eid in contender.evidence_ids:
            assert evidence.get_bytes(eid)

    # Persisted race summary exists under <state_dir>/arenas/.
    persisted = load_arena_race(repo / ".raildeck", "arena-pricing-01")
    assert persisted is not None
    assert persisted["winner_id"] == "contender_b"

    # Original git repo stays clean with zero mutated files or leaked worktrees.
    status_proc = subprocess.run(
        ("git", "status", "--porcelain"), cwd=repo, check=True, capture_output=True, text=True
    )
    assert status_proc.stdout.strip() == "?? .raildeck/"
    assert (repo / "pricing.py").read_text(encoding="utf-8") == _INITIAL_PRICING
    wt_proc = subprocess.run(
        ("git", "worktree", "list", "--porcelain"),
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )
    assert wt_proc.stdout.count("worktree ") == 1


async def test_arena_hub_routes_auth_promotion_and_xss_escaping(tmp_path: Path) -> None:
    repo = tmp_path / "hub_repo"
    _init_git_repo(repo)
    state_dir = repo / ".raildeck"
    save_arena_race(
        state_dir,
        {
            "arena_id": "arena-hub-1",
            "run_id": "run-hub-arena",
            "base_commit": "abc1234",
            "mutation_threshold": 0.8,
            "winner_id": "contender_b",
            "attestation_path": str(state_dir / "attestations" / "arena-hub-1.attest.json"),
            "attestation_digest": "deadbeef" * 8,
            "attestation_verified": True,
            "recorded_at": "2026-11-28T06:00:00Z",
            "promoted_by": "arena-oracle",
            "contenders": [
                {
                    "contender_id": "contender_a",
                    "label": "<script>alert('xss')</script> Hollow",
                    "model": "hollow-v1",
                    "status": "rejected_mutation",
                    "test_verdict": "pass",
                    "mutation": {
                        "total_mutants": 6,
                        "killed": 0,
                        "survived": 6,
                        "score_ratio": 0.0,
                        "threshold": 0.8,
                        "passed": False,
                    },
                    "diff_loc": 12,
                    "diff_sha256": "1111" * 16,
                    "changed_files": ["pricing.py"],
                    "summary": "Hollow test submission",
                    "rejection_reason": "Mutation kill score 0.0% below 80.0% (hollow tests)",
                },
                {
                    "contender_id": "contender_b",
                    "label": "Real Killer",
                    "model": "pro-v2",
                    "status": "promoted",
                    "test_verdict": "pass",
                    "mutation": {
                        "total_mutants": 6,
                        "killed": 6,
                        "survived": 0,
                        "score_ratio": 1.0,
                        "threshold": 0.8,
                        "passed": True,
                    },
                    "diff_loc": 10,
                    "diff_sha256": "2222" * 16,
                    "changed_files": ["pricing.py", "tests/test_pricing.py"],
                    "summary": "Real assertion suite",
                    "rejection_reason": None,
                },
            ],
        },
    )

    hub = HubServer(repo)
    try:
        assert "raildeck.surfaces.hub.routes.arena" in hub.discovered_route_modules
        ApprovalStore(hub.db).register_principal(
            PrincipalCreate("alice", "Alice Manager", ("adjudicator", "approver"), "alice-pass")
        )

        # Unauthenticated requests blocked with 401.
        unauth_html = await hub.handle_http_request(
            HttpRequest("GET", "/arena", {"host": "127.0.0.1:8770"})
        )
        unauth_api = await hub.handle_http_request(
            HttpRequest("GET", "/api/arena", {"host": "127.0.0.1:8770"})
        )
        assert unauth_html.status_code == 401
        assert unauth_api.status_code == 401

        cookie = await _login_cookie(hub)
        read_headers = {"host": "127.0.0.1:8770", "cookie": cookie}

        api_resp = await hub.handle_http_request(HttpRequest("GET", "/api/arena", read_headers))
        assert api_resp.status_code == 200
        api_data = json.loads(api_resp.body)
        assert api_data["count"] == 1
        assert api_data["races"][0]["winner_id"] == "contender_b"

        html_resp = await hub.handle_http_request(HttpRequest("GET", "/arena", read_headers))
        assert html_resp.status_code == 200
        html_body = html_resp.body.decode("utf-8")
        assert "REJECTED: HOLLOW TESTS" in html_body
        assert "PROMOTED WINNER" in html_body
        assert "Mutation Kill Score: 0/6 (0.0%" in html_body
        assert "Mutation Kill Score: 6/6 (100.0%" in html_body
        assert "/api/attestations" in html_body
        assert "<script>alert(" not in html_body
        assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in html_body
        # Verify CSS uses valid DECK_CSS theme tokens (no stale --bd/--fg/--mut).
        for stale_var in ("var(--bd)", "var(--fg)", "var(--mut)"):
            assert stale_var not in html_body
        assert "var(--b)" in html_body and "var(--c2)" in html_body

        # Read-only session cannot promote (403).
        promote_body = json.dumps(
            {"arena_id": "arena-hub-1", "contender_id": "contender_b"}
        ).encode("utf-8")
        denied = await hub.handle_http_request(
            HttpRequest("POST", "/api/arena/promote", read_headers, body=promote_body)
        )
        assert denied.status_code == 403

        token = await _unlock_approver(hub, cookie, "alice", "alice-pass")
        sess = hub.auth.verify_request_session({"cookie": cookie})
        assert sess is not None
        approver_headers = {
            **read_headers,
            "x-raildeck-csrf": sess.csrf_token,
            APPROVE_TOKEN_HEADER: token,
        }

        # Fail-dominant refusal when approver attempts to promote hollow-test contender.
        bad_promote = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/arena/promote",
                approver_headers,
                body=json.dumps(
                    {"arena_id": "arena-hub-1", "contender_id": "contender_a"}
                ).encode("utf-8"),
            )
        )
        assert bad_promote.status_code == 409

        # Promoting passing mutant-killing contender succeeds with actor attribution.
        ok_promote = await hub.handle_http_request(
            HttpRequest("POST", "/api/arena/promote", approver_headers, body=promote_body)
        )
        assert ok_promote.status_code == 200
        ok_data = json.loads(ok_promote.body)
        assert ok_data["ok"] is True
        assert ok_data["promoted_by"] == "alice"
    finally:
        hub.close()


def test_rdk_race_cli_autodiscovery_cold_start_and_subcommands(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Subprocess cold-start latency check: rdk race --help < 150 ms (best of 3 warm-disk runs).
    cmd = (sys.executable, "-m", "raildeck.surfaces.cli.app", "race", "--help")
    timings_ms: list[float] = []
    help_out = ""
    for _ in range(3):
        t0 = time.perf_counter()
        proc = subprocess.run(cmd, check=True, capture_output=True, text=True)
        timings_ms.append((time.perf_counter() - t0) * 1000.0)
        help_out = proc.stdout
    import os

    assert "list" in help_out and "inspect" in help_out and "demo" in help_out
    budget_ms = 250.0 if os.environ.get("CI") else 150.0
    assert min(timings_ms) < budget_ms, f"CLI cold start too slow: {timings_ms}"

    # Verify CLI list & inspect against persisted arena summary.
    state_dir = tmp_path / ".raildeck"
    save_arena_race(
        state_dir,
        {
            "arena_id": "cli-race-1",
            "run_id": "run-cli-1",
            "base_commit": "HEAD",
            "mutation_threshold": 0.8,
            "winner_id": "contender_b",
            "attestation_verified": True,
            "recorded_at": "2026-11-28T06:05:00Z",
            "contenders": [],
        },
    )
    rc_list = cli_main(["race", "list", "--state-dir", str(state_dir), "--json"])
    assert rc_list == 0
    listed = json.loads(capsys.readouterr().out)
    assert listed["count"] == 1
    assert listed["races"][0]["arena_id"] == "cli-race-1"

    rc_inspect = cli_main(
        ["race", "inspect", "cli-race-1", "--state-dir", str(state_dir), "--json"]
    )
    assert rc_inspect == 0
    inspected = json.loads(capsys.readouterr().out)
    assert inspected["winner_id"] == "contender_b"


async def test_mutation_oracle_and_worktree_edge_cases(tmp_path: Path) -> None:
    # 1. Comment-only diff has 0 executable mutants and fails closed.
    plain_dir = tmp_path / "plain_repo"
    plain_dir.mkdir()
    (plain_dir / "mod.py").write_text("# comment only\nx = 1\n", encoding="utf-8")
    score = await run_diff_mutation_oracle(
        plain_dir,
        MutationOracleConfig(test_command=(sys.executable, "-c", "pass")),
        changed_lines={"mod.py": {1}},
    )
    assert score.total_mutants == 0
    assert score.passed is False
    assert score.skipped_reason == "no_executable_mutants_in_diff"

    # 2. Non-git workspace falls back cleanly to directory_copy with diff extraction & cleanup.
    mgr = ArenaWorkspaceManager(plain_dir)
    wt = await mgr.create_worktree("contender_copy")
    try:
        assert wt.mode == "directory_copy"
        (wt.path / "mod.py").write_text("# comment only\nx = 2\n", encoding="utf-8")
        patch = await mgr.extract_patch(wt)
        assert patch.diff_loc == 2
        assert patch.changed_files == ("mod.py",)
    finally:
        await mgr.remove_worktree(wt)
        await mgr.cleanup_root()
    assert not wt.path.exists()

    # 3. Ponytail tie-breaker: equal 100% mutation score picks smallest diff LOC.
    tie_repo = tmp_path / "tie_repo"
    _init_git_repo(tie_repo)

    def _compact_patch(wt_path: Path) -> str:
        (wt_path / "pricing.py").write_text(
            "def apply_discount(price: int, percent: int, vip: bool = False) -> int:\n"
            "    return price - percent if percent > 0 else price\n",
            encoding="utf-8",
        )
        (wt_path / "tests" / "test_pricing.py").write_text(
            "from pricing import apply_discount\n\n"
            "def test_compact() -> None:\n"
            "    assert apply_discount(100, 10) == 90\n"
            "    assert apply_discount(100, 0) == 100\n",
            encoding="utf-8",
        )
        return "Compact patch"

    def _verbose_patch(wt_path: Path) -> str:
        (wt_path / "pricing.py").write_text(
            "def apply_discount(price: int, percent: int, vip: bool = False) -> int:\n"
            "    # extra explanatory comments inflating diff LOC\n"
            "    # second comment line\n"
            "    # third comment line\n"
            "    if percent > 0:\n"
            "        return price - percent\n"
            "    return price\n",
            encoding="utf-8",
        )
        (wt_path / "tests" / "test_pricing.py").write_text(
            "from pricing import apply_discount\n\n"
            "def test_verbose() -> None:\n"
            "    assert apply_discount(100, 10) == 90\n"
            "    assert apply_discount(100, 0) == 100\n",
            encoding="utf-8",
        )
        return "Verbose patch"

    runner = SpeculativeArenaRunner(tie_repo)
    tie_race = await runner.run_race(
        ArenaConfig(
            arena_id="arena-tie-01",
            run_id="run-tie-01",
            test_command=(sys.executable, "-m", "pytest", "-q"),
            mutation_threshold=0.8,
        ),
        (
            ContenderSpec("contender_verbose", "Verbose", _verbose_patch),
            ContenderSpec("contender_compact", "Compact", _compact_patch),
        ),
    )
    assert tie_race.winner_id == "contender_compact"


async def test_arena_cleans_up_worktrees_when_contender_raises(tmp_path: Path) -> None:
    repo = tmp_path / "crash_repo"
    _init_git_repo(repo)

    def _boom(_wt: Path) -> str:
        raise RuntimeError("simulated contender crash")

    runner = SpeculativeArenaRunner(repo)
    with pytest.raises(ExceptionGroup) as exc_info:
        await runner.run_race(
            ArenaConfig(
                arena_id="arena-crash-01",
                run_id="run-crash-01",
                test_command=(sys.executable, "-m", "pytest", "-q"),
            ),
            (
                ContenderSpec(
                    "contender_ok",
                    "Healthy Contender",
                    lambda wt: _patch_contender(wt, hollow=False),
                ),
                ContenderSpec("contender_boom", "Crashing Contender", _boom),
            ),
        )
    assert any(isinstance(e, RuntimeError) for e in exc_info.value.exceptions)

    # All created git worktrees must be removed and pruned even after TaskGroup failure.
    wt_proc = subprocess.run(
        ("git", "worktree", "list", "--porcelain"),
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )
    assert wt_proc.stdout.count("worktree ") == 1
    wt_meta = repo / ".git" / "worktrees"
    assert not wt_meta.exists() or not any(wt_meta.iterdir())

