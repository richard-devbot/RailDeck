#!/usr/bin/env python3
"""Runnable 3-minute verification for Example 1: Greenfield FastAPI-Style API."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

EXAMPLE_DIR = Path(__file__).resolve().parent


def _run_json(cmd: list[str], cwd: Path) -> dict[str, object]:
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        msg = f"Command failed ({proc.returncode}): {cmd}\n{proc.stderr}\n{proc.stdout}"
        raise RuntimeError(msg)
    return json.loads(proc.stdout)


def main() -> int:
    py = sys.executable
    rdk = [py, "-m", "raildeck.surfaces.cli.app"]

    with tempfile.TemporaryDirectory(prefix="rdk-ex-greenfield-") as tmp_str:
        ws = Path(tmp_str)
        shutil.copy2(EXAMPLE_DIR / "SPEC.md", ws / "SPEC.md")

        # 1. Auto-detect greenfield + initialize .raildeck/config.yaml (never writes outside ws)
        init_cmd = [*rdk, "init", str(ws), "--mode", "greenfield", "--skip-setup", "--json"]
        init_data = _run_json(init_cmd, ws)
        assert init_data["ok"] is True
        assert init_data["mode"] == "greenfield"
        assert (ws / ".raildeck" / "config.yaml").is_file()
        assert (ws / ".raildeck" / "skills").is_dir()
        print(f"[PASS] 1/4 rdk init: mode={init_data['mode']} config={init_data['config_action']}")

        # 2. Run express governed SDLC pipeline (dry-run G1/G2 -> testing stages)
        run_data = _run_json(
            [
                *rdk, "run", "start",
                "--workspace", str(ws),
                "--objective", "Implement Inventory Orders API per SPEC.md",
                "--express", "--mode", "dry-run", "--json",
            ],
            ws,
        )
        assert run_data["ok"] is True
        run_id = str(run_data["run_id"])
        print(
            f"[PASS] 2/4 rdk run start --express --mode dry-run: "
            f"run_id={run_id} tasks={run_data['task_count']}"
        )

        # 3. Copy generated API + TDD verification suite and run unittest
        shutil.copytree(EXAMPLE_DIR / "app", ws / "app")
        shutil.copytree(EXAMPLE_DIR / "tests", ws / "tests")
        tdd = subprocess.run(
            [py, "-m", "unittest", "discover", "-s", "tests", "-v"],
            cwd=ws, capture_output=True, text=True, check=False,
        )
        if tdd.returncode != 0:
            raise RuntimeError(f"TDD suite failed:\n{tdd.stderr}\n{tdd.stdout}")
        print("[PASS] 3/4 TDD verification (unittest): all API contract tests green")

        # 4. Export DSSE/in-toto attestation & verify offline with pinned Ed25519 key
        bundle_path = ws / ".raildeck" / "order-api.attest.json"
        key_path = ws / ".raildeck" / "signing-key.json"
        exp = subprocess.run(
            [
                *rdk, "attest", "export",
                "--run-id", run_id,
                "--db", str(ws / ".raildeck" / "kernel.sqlite3"),
                "--evidence-dir", str(ws / ".raildeck" / "evidence"),
                "--out", str(bundle_path),
                "--key", str(key_path),
            ],
            cwd=ws, capture_output=True, text=True, check=False,
        )
        if exp.returncode != 0:
            raise RuntimeError(f"attest export failed:\n{exp.stderr}\n{exp.stdout}")
        verify_data = _run_json(
            [*rdk, "attest", "verify", str(bundle_path), "--pubkey-file", str(key_path), "--json"],
            ws,
        )
        assert verify_data["ok"] is True
        print(f"[PASS] 4/4 DSSE attestation verified offline: key={verify_data['key_id']}")

    print("Greenfield FastAPI API example completed successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
