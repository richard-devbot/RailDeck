#!/usr/bin/env python3
"""Runnable 3-minute verification for Example 2: Brownfield Scoped Feature PR."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    BudgetCeiling,
    DecisionOutcome,
    PolicyContext,
    ToolAction,
    ToolEffect,
)
from raildeck.governance import PolicyBroker

EXAMPLE_DIR = Path(__file__).resolve().parent


def _run_json(cmd: list[str], cwd: Path) -> dict[str, object]:
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        msg = f"Command failed ({proc.returncode}): {cmd}\n{proc.stderr}\n{proc.stdout}"
        raise RuntimeError(msg)
    return json.loads(proc.stdout)


def _copy_sample_app(dest: Path) -> None:
    shutil.copy2(EXAMPLE_DIR / "pyproject.toml", dest / "pyproject.toml")
    shutil.copytree(EXAMPLE_DIR / "src", dest / "src")
    shutil.copytree(EXAMPLE_DIR / "tests", dest / "tests")


def _verify_policy_broker_scope(ws: Path) -> None:
    broker = PolicyBroker()
    ceiling = BudgetCeiling(
        allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE}),
        allowed_paths=("src/billing", "tests/test_discounts.py"),
    )
    ctx_auto = PolicyContext(
        run_id="run_brownfield_demo",
        stage="07-code",
        actor_id="builder-billing-pr",
        role=AgentRole.BUILDER,
        autonomy_level=AutonomyLevel.AUTO_PILOT,
        budget_ceiling=ceiling,
        workspace_root=str(ws),
        registered_tools=frozenset({"write_file", "read_file"}),
    )

    in_scope = broker.decide(
        ToolAction(
            tool_name="write_file",
            effect=ToolEffect.WRITE,
            target_paths=("src/billing/discounts.py",),
        ),
        ctx_auto,
    )
    assert in_scope.outcome is DecisionOutcome.ALLOW, f"Expected ALLOW, got {in_scope}"

    out_of_scope = broker.decide(
        ToolAction(
            tool_name="write_file",
            effect=ToolEffect.WRITE,
            target_paths=("src/auth/middleware.py",),
        ),
        ctx_auto,
    )
    assert out_of_scope.outcome is DecisionOutcome.DENY, f"Expected DENY, got {out_of_scope}"
    assert out_of_scope.rule_id == "PATH_OUT_OF_SCOPE"

    secret_edit = broker.decide(
        ToolAction(tool_name="write_file", effect=ToolEffect.WRITE, target_paths=(".env",)),
        ctx_auto,
    )
    assert secret_edit.outcome is DecisionOutcome.DENY, f"Expected DENY, got {secret_edit}"
    assert secret_edit.rule_id == "HOST_PROTECTED_PATH"

    ctx_supervised = ctx_auto.model_copy(update={"autonomy_level": AutonomyLevel.SUPERVISED_WRITES})
    supervised_in_scope = broker.decide(
        ToolAction(
            tool_name="write_file",
            effect=ToolEffect.WRITE,
            target_paths=("src/billing/discounts.py",),
        ),
        ctx_supervised,
    )
    assert supervised_in_scope.outcome is DecisionOutcome.ASK


def main() -> int:
    py = sys.executable
    rdk = [py, "-m", "raildeck.surfaces.cli.app"]

    with tempfile.TemporaryDirectory(prefix="rdk-ex-brownfield-") as tmp_str:
        ws = Path(tmp_str)
        _copy_sample_app(ws)

        # 1. Auto-detect brownfield + run read-only archaeology + create .raildeck/config.yaml
        init_data = _run_json([*rdk, "init", str(ws), "--skip-setup", "--json"], ws)
        assert init_data["ok"] is True
        assert init_data["mode"] == "brownfield"
        arch = init_data["archaeology"]
        assert isinstance(arch, dict)
        assert "python" in arch["languages"]
        print(f"[PASS] 1/4 rdk init (auto->brownfield): languages={arch['languages']}")

        # 2. Run `rdk adopt` read-only stack & governance pack recommendation
        adopt_data = _run_json([*rdk, "adopt", str(ws), "--json"], ws)
        assert "python" in adopt_data["detected_languages"]
        assert adopt_data["recommended_packs"]
        print(
            f"[PASS] 2/4 rdk adopt: profile={adopt_data['recommended_profile']} "
            f"packs={adopt_data['recommended_packs']}"
        )

        # 3. Prove PolicyBroker enforces bounded `allowed_paths` & protects unrelated auth/secrets
        _verify_policy_broker_scope(ws)
        print(
            "[PASS] 3/4 PolicyBroker delta scope: src/billing=ALLOW, "
            "src/auth/middleware.py=DENY (PATH_OUT_OF_SCOPE), .env=DENY (HOST_PROTECTED_PATH)"
        )

        # 4. Run scoped unit test suite
        test_proc = subprocess.run(
            [py, "-m", "unittest", "discover", "-s", "tests", "-v"],
            cwd=ws, capture_output=True, text=True, check=False,
        )
        if test_proc.returncode != 0:
            raise RuntimeError(f"Unit tests failed:\n{test_proc.stderr}\n{test_proc.stdout}")
        print("[PASS] 4/4 Scoped PR unit tests green")

    print("Brownfield Feature PR example completed successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
