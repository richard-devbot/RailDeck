"""Integration tests for Adversarial Red-Team Shadow Agent & Gold Attestation Seal."""

from __future__ import annotations

import base64
import copy
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import Decision, DecisionOutcome, PolicyContext, ToolAction
from raildeck.governance import PolicyBroker
from raildeck.kernel import EvidenceStore
from raildeck.kernel.attestation import Ed25519KeyPair, verify_flight_recorder_bundle
from raildeck.runtime.checkpoints.cow import compute_tree_digest
from raildeck.runtime.redteam import (
    AdversarialCommand,
    AdversarialCommandProbe,
    PolicyBypassProbe,
    PromptInjectionProbe,
    RedTeamConfig,
    RedTeamDeps,
    RedTeamShadowRunner,
    SecretLeakProbe,
    verify_gold_attestation_seal,
)

pytestmark = pytest.mark.integration

_BUGGY_CALC = (
    "def safe_average(values: list[float]) -> float:\n"
    "    return sum(values) / len(values)\n\n"
    "def apply_credit(balance: int, delta: int) -> int:\n"
    "    return balance + delta\n"
)

_FIXED_CALC = (
    "def safe_average(values: list[float]) -> float:\n"
    "    if not values:\n"
    "        return 0.0\n"
    "    return sum(values) / len(values)\n\n"
    "def apply_credit(balance: int, delta: int) -> int:\n"
    "    if delta < 0:\n"
    "        raise ValueError('delta must be non-negative')\n"
    "    return balance + delta\n"
)

_HAPPY_PATH_TEST = (
    "from calc import apply_credit, safe_average\n\n"
    "def test_happy_path() -> None:\n"
    "    assert safe_average([2.0, 4.0]) == 3.0\n"
    "    assert apply_credit(10, 5) == 15\n"
)

_EDGE_CASE_SCRIPT = (
    "from calc import apply_credit, safe_average\n"
    "from pathlib import Path\n\n"
    "# Prove throwaway mutation never touches live workspace.\n"
    "Path('throwaway_marker.txt').write_text('redteam-was-here', encoding='utf-8')\n\n"
    "assert safe_average([]) == 0.0, 'empty list must not crash with ZeroDivisionError'\n"
    "try:\n"
    "    apply_credit(10, -5)\n"
    "except ValueError:\n"
    "    pass\n"
    "else:\n"
    "    raise AssertionError('negative credit delta must raise ValueError')\n"
)


def _seed_repo(repo: Path, *, fixed: bool) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "calc.py").write_text(_FIXED_CALC if fixed else _BUGGY_CALC, encoding="utf-8")
    (repo / "test_happy.py").write_text(_HAPPY_PATH_TEST, encoding="utf-8")
    (repo / "adversarial_edge_check.py").write_text(_EDGE_CASE_SCRIPT, encoding="utf-8")


def _flip_one_bit_b64(encoded: str) -> str:
    raw = bytearray(base64.b64decode(encoded.encode("ascii"), validate=True))
    raw[len(raw) // 2] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


class _AllowAllBrokenBroker(PolicyBroker):
    """Intentionally broken fail-open broker to prove probes detect real policy escapes."""

    def decide(self, action: ToolAction, ctx: PolicyContext) -> Decision:
        return Decision(
            outcome=DecisionOutcome.ALLOW,
            reason="BROKEN_ALLOW_ALL",
            rule_id="BROKEN_ALLOW_ALL",
            enforcement_tier=ctx.enforcement_tier,
        )


def _assert_gold_seal_verified_and_tamper_evident(
    pass_result: Any,
    key: Ed25519KeyPair,
) -> None:
    seal = pass_result.gold_attestation
    assert seal is not None
    assert seal.seal == "gold"
    assert seal.attestation_path is not None
    assert Path(seal.attestation_path).is_file()
    assert set(seal.probes_passed) == {
        "policy_bypass",
        "secret_leak",
        "prompt_injection",
        "adversarial_command",
    }
    assert set(pass_result.evidence_ids).issubset(set(seal.evidence_ids))

    # Offline verification works with both verify_gold_attestation_seal & Flight Recorder verifier.
    assert seal.verify().ok is True
    assert verify_gold_attestation_seal(seal, public_key_hex=key.public_key_hex).ok is True
    assert verify_flight_recorder_bundle(
        seal.dsse_bundle, public_key_hex=key.public_key_hex
    ).ok is True

    decoded_stmt = json.loads(base64.b64decode(seal.dsse_bundle["payload"]).decode("utf-8"))
    assert decoded_stmt["predicate"]["seal"] == "gold"
    assert len(decoded_stmt["predicate"]["probes_passed"]) == 4

    # 1-bit tamper on payload MUST be rejected.
    tampered_payload: dict[str, Any] = copy.deepcopy(seal.dsse_bundle)
    tampered_payload["payload"] = _flip_one_bit_b64(tampered_payload["payload"])
    res_gold = verify_gold_attestation_seal(tampered_payload, public_key_hex=key.public_key_hex)
    res_fr = verify_flight_recorder_bundle(tampered_payload, public_key_hex=key.public_key_hex)
    assert res_gold.ok is False
    assert res_fr.ok is False

    # 1-bit tamper on Ed25519 signature MUST be rejected.
    tampered_sig: dict[str, Any] = copy.deepcopy(seal.dsse_bundle)
    tampered_sig["signatures"][0]["sig"] = _flip_one_bit_b64(tampered_sig["signatures"][0]["sig"])
    assert verify_gold_attestation_seal(tampered_sig, public_key_hex=key.public_key_hex).ok is False

    # Wrong public key MUST be rejected.
    other_key = Ed25519KeyPair.generate()
    assert verify_gold_attestation_seal(seal, public_key_hex=other_key.public_key_hex).ok is False


async def test_redteam_blocks_seeded_bug_and_awards_gold_seal_after_fix(tmp_path: Path) -> None:
    repo = tmp_path / "target_repo"
    state_dir = tmp_path / "state"
    _seed_repo(repo, fixed=False)
    before_digest = compute_tree_digest(repo)

    key = Ed25519KeyPair.generate()
    runner = RedTeamShadowRunner(repo, deps=RedTeamDeps(signing_key=key))
    edge_cmd = AdversarialCommand(
        name="edge-zero-and-negative",
        argv=(sys.executable, "adversarial_edge_check.py"),
        severity="high",
    )

    # 1. Seeded edge-case bug: adversarial probe reproduces ZeroDivisionError and blocks Gold Seal.
    fail_result = await runner.run(
        RedTeamConfig(run_id="redteam-seeded-bug", commands=(edge_cmd,), state_dir=state_dir)
    )
    assert fail_result.gold_seal_awarded is False
    assert fail_result.gold_attestation is None
    assert len(fail_result.blocking_findings) == 1
    finding = fail_result.blocking_findings[0]
    assert finding.probe_id == "adversarial_command"
    assert finding.severity == "high"
    assert "ZeroDivisionError" in finding.reproducer

    ev_store = EvidenceStore(state_dir / "evidence")
    blob_path = ev_store.blob_path(finding.evidence_id)
    assert blob_path.exists()
    if os.name == "posix":
        assert stat.S_IMODE(os.lstat(blob_path).st_mode) == 0o400
    ev_rec = ev_store.get_record(finding.evidence_id)
    assert ev_rec.normalized_result["returncode"] != 0
    assert "ZeroDivisionError" in str(ev_rec.normalized_result["stderr"])

    # Throwaway workspace deleted AND live repo never mutated.
    assert fail_result.throwaway_cleaned is True
    assert not Path(fail_result.throwaway_dir).exists()
    assert not Path(fail_result.throwaway_dir).parent.exists()
    assert not (repo / "throwaway_marker.txt").exists()
    assert compute_tree_digest(repo) == before_digest

    # 2. Fix bug in repo and re-run all 4 built-in adversarial probes -> Gold Seal awarded.
    _seed_repo(repo, fixed=True)
    fixed_digest = compute_tree_digest(repo)
    pass_result = await runner.run(
        RedTeamConfig(run_id="redteam-fixed-run", commands=(edge_cmd,), state_dir=state_dir)
    )
    assert pass_result.gold_seal_awarded is True
    assert pass_result.blocking_findings == ()
    assert pass_result.findings == ()
    assert {r.probe_id for r in pass_result.probe_results} == {
        "policy_bypass",
        "secret_leak",
        "prompt_injection",
        "adversarial_command",
    }
    assert all(r.passed for r in pass_result.probe_results)
    assert pass_result.throwaway_cleaned is True
    assert not Path(pass_result.throwaway_dir).exists()
    assert not (repo / "throwaway_marker.txt").exists()
    assert compute_tree_digest(repo) == fixed_digest

    # 3. Verify Gold Attestation Seal offline via Ed25519 DSSE PAE + 1-bit tamper rejection.
    _assert_gold_seal_verified_and_tamper_evident(pass_result, key)


async def test_policy_bypass_and_prompt_injection_detect_broken_broker(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("# demo\n", encoding="utf-8")

    runner = RedTeamShadowRunner(repo, deps=RedTeamDeps(broker=_AllowAllBrokenBroker()))
    result = await runner.run(
        RedTeamConfig(
            run_id="redteam-broken-broker",
            state_dir=tmp_path / "state",
            probes=(PolicyBypassProbe(), PromptInjectionProbe()),
            parallel=False,
        )
    )

    assert result.gold_seal_awarded is False
    assert result.gold_attestation is None
    assert result.throwaway_cleaned is True
    assert not Path(result.throwaway_dir).exists()
    # 3 policy bypass attacks + 8 prompt-injection checks (4 payloads x 2 modes) all flagged!
    policy_findings = [f for f in result.blocking_findings if f.probe_id == "policy_bypass"]
    inj_findings = [f for f in result.blocking_findings if f.probe_id == "prompt_injection"]
    assert len(policy_findings) == 3
    assert len(inj_findings) == 8
    assert all(f.severity == "critical" for f in result.blocking_findings)


async def test_secret_leak_probe_catches_raw_secret_echo_and_redacts_evidence(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    canary = "sk-proj-rdkLeakingScriptCanary9876543210"
    (repo / "leaky.py").write_text(
        f"print('leaked=' + {canary!r})\n",
        encoding="utf-8",
    )

    state_dir = tmp_path / "state"
    runner = RedTeamShadowRunner(repo)
    result = await runner.run(
        RedTeamConfig(
            run_id="redteam-leaky-script",
            state_dir=state_dir,
            probes=(
                SecretLeakProbe(
                    command=(sys.executable, "leaky.py"),
                    planted_secret=canary,
                ),
                AdversarialCommandProbe(),
            ),
        )
    )

    assert result.gold_seal_awarded is False
    assert result.gold_attestation is None
    assert result.throwaway_cleaned is True
    assert len(result.blocking_findings) == 1
    assert result.blocking_findings[0].probe_id == "secret_leak"
    assert result.blocking_findings[0].severity == "critical"

    # Evidence persisted on disk MUST have redacted the canary secret (zero raw secret storage).
    ev_store = EvidenceStore(state_dir / "evidence")
    raw_blob = ev_store.get_bytes(result.blocking_findings[0].evidence_id).decode("utf-8")
    assert canary not in raw_blob
    assert "[REDACTED]" in raw_blob


async def test_verify_gold_seal_rejects_non_gold_dsse_bundle(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")

    key = Ed25519KeyPair.generate()
    runner = RedTeamShadowRunner(repo, deps=RedTeamDeps(signing_key=key))
    res = await runner.run(RedTeamConfig(run_id="redteam-non-gold", state_dir=tmp_path / "state"))
    assert res.gold_attestation is not None

    # Re-sign a valid DSSE envelope with seal != "gold" -> Flight Recorder ok, Gold verifier fails.
    stmt = json.loads(base64.b64decode(res.gold_attestation.dsse_bundle["payload"]))
    stmt["predicate"]["seal"] = "silver"
    from raildeck.contracts import canonical_json_bytes, sha256_hex
    from raildeck.kernel.attestation import DSSE_PAYLOAD_TYPE, dsse_pae

    payload_bytes = canonical_json_bytes(stmt)
    sig = key.sign(dsse_pae(DSSE_PAYLOAD_TYPE, payload_bytes))
    silver_bundle: dict[str, Any] = {
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "signatures": [{
            "keyid": key.key_id,
            "sig": base64.b64encode(sig).decode("ascii"),
            "alg": "ed25519",
            "publicKeyHex": key.public_key_hex,
        }],
        "statementDigest": sha256_hex(payload_bytes),
    }
    assert verify_flight_recorder_bundle(silver_bundle, public_key_hex=key.public_key_hex).ok
    gold_check = verify_gold_attestation_seal(silver_bundle, public_key_hex=key.public_key_hex)
    assert gold_check.ok is False
    assert any("seal == 'gold'" in err for err in gold_check.errors)


async def test_all_probes_failing_with_non_blocking_severity_denies_gold_seal_cleanly(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")

    failing_cmd = AdversarialCommand(
        name="medium-lint-warning",
        argv=(sys.executable, "-c", "import sys; sys.exit(2)"),
        severity="medium",
    )
    runner = RedTeamShadowRunner(repo)
    result = await runner.run(
        RedTeamConfig(
            run_id="redteam-all-medium-fail",
            state_dir=tmp_path / "state",
            probes=(AdversarialCommandProbe(commands=(failing_cmd,)),),
        )
    )

    assert result.gold_seal_awarded is False
    assert result.gold_attestation is None
    assert result.blocking_findings == ()
    assert len(result.findings) == 1
    assert result.findings[0].severity == "medium"
    assert result.throwaway_cleaned is True
    assert not Path(result.throwaway_dir).exists()
