"""Integration tests for `.rstack/` quiescent importer, `--shadow` audit, and `rdk import`."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from raildeck.runtime.legacy import (
    ActiveRstackLockError,
    LegacyImportConfig,
    LegacyPathSecurityError,
    audit_legacy_db,
    import_and_shadow_audit,
    import_rstack_directory,
)

pytestmark = pytest.mark.integration

_DIGEST_A = "sha256:" + "a" * 64
_DIGEST_B = "sha256:" + "b" * 64
_DIGEST_C = "sha256:" + "c" * 64


def _write_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return path


def _make_clean_rstack(base: Path, run_id: str = "run-2026-01") -> Path:
    rstack = base / ".rstack"
    run_dir = rstack / "runs" / run_id
    _write_json(
        run_dir / "manifest.json",
        {
            "schema_version": 2,
            "run_id": run_id,
            "status": "DONE",
            "goal": "Ship governed checkout flow",
            "profile": "business-flex",
            "mode": "interactive",
            "created_at": "2026-07-12T09:00:00Z",
            "updated_at": "2026-07-12T10:30:00Z",
        },
    )
    stages = [
        ("00-environment", "t-env", _DIGEST_A, "env_probe"),
        ("07-code", "t-code", _DIGEST_B, "unit_tests"),
        ("09-deployment", "t-deploy", _DIGEST_C, "release_check"),
    ]
    for stage_id, task_id, digest, check_name in stages:
        _write_json(
            run_dir / "stages" / f"{stage_id}.json",
            {
                "run_id": run_id,
                "stage_id": stage_id,
                "task_id": task_id,
                "status": "PASS",
                "validation_status": "PASS",
                "artifact_digest": digest,
                "checks": [{"name": check_name, "status": "PASS"}],
            },
        )
    _write_json(
        run_dir / "approvals.json",
        [
            {
                "id": "app-g1",
                "run_id": run_id,
                "gate_id": "G1-planning",
                "principal_id": "alice",
                "decision": "APPROVED",
                "artifact_digest": _DIGEST_A,
                "approved_at": "2026-07-12T09:15:00Z",
            },
            {
                "id": "app-g3",
                "run_id": run_id,
                "gate_id": "G3-release",
                "principal_id": "bob",
                "decision": "APPROVED",
                "artifact_digest": _DIGEST_C,
                "approved_at": "2026-07-12T10:20:00Z",
            },
        ],
    )
    _write_json(
        run_dir / "artifacts" / "manifest.json",
        {"artifacts": [{"name": "code_report.json", "sha256": _DIGEST_B}]},
    )
    return rstack


def _rdk_cmd(*args: str) -> list[str]:
    rdk_bin = Path(sys.executable).parent / "rdk"
    if rdk_bin.is_file():
        return [str(rdk_bin), *args]
    return [sys.executable, "-m", "raildeck.surfaces.cli.app", *args]


@pytest.mark.parametrize("lock_rel", ["LOCK", ".lock", "runs/run-2026-01/tasks.json.lock"])
def test_refuses_import_when_active_lockfile_present(tmp_path: Path, lock_rel: str) -> None:
    rstack = _make_clean_rstack(tmp_path)
    lock_path = rstack / lock_rel
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path.write_text("pid=99999\n", encoding="utf-8")
    out_db = tmp_path / "out" / "legacy" / "rstack.db"

    with pytest.raises(ActiveRstackLockError):
        import_rstack_directory(rstack, out_db)

    assert not out_db.exists()


def test_rejects_symlink_escape_and_kernel_db_target(tmp_path: Path) -> None:
    outside = tmp_path / "secret.json"
    outside.write_text('{"secret": true}\n', encoding="utf-8")
    rstack = _make_clean_rstack(tmp_path)
    escape_link = rstack / "runs" / "run-2026-01" / "stages" / "escape.json"
    escape_link.symlink_to(outside)

    with pytest.raises(LegacyPathSecurityError):
        import_rstack_directory(rstack, tmp_path / "legacy" / "rstack.db")

    escape_link.unlink()
    root_link = tmp_path / "rstack-link"
    root_link.symlink_to(rstack)
    with pytest.raises(LegacyPathSecurityError):
        import_rstack_directory(root_link, tmp_path / "legacy" / "rstack.db")

    with pytest.raises(LegacyPathSecurityError):
        import_rstack_directory(rstack, tmp_path / ".raildeck" / "kernel.db")


def test_live_zero_sqlite_check_constraint_enforced(tmp_path: Path) -> None:
    rstack = _make_clean_rstack(tmp_path)
    out_db = tmp_path / "isolated" / "legacy" / "rstack.db"
    result = import_rstack_directory(rstack, out_db)

    assert result.runs_imported == 1
    assert result.stages_imported == 3
    assert result.approvals_imported == 2
    assert result.quarantined_count == 0
    assert out_db.is_file()
    assert not (tmp_path / "kernel.db").exists()

    conn = sqlite3.connect(str(out_db))
    try:
        journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert str(journal_mode).lower() == "wal"
        row = conn.execute("SELECT live FROM legacy_runs WHERE run_id = ?", ("run-2026-01",))
        assert row.fetchone()[0] == 0

        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE legacy_runs SET live = 1 WHERE run_id = ?", ("run-2026-01",))

        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO legacy_runs (run_id, import_id, live, status, goal, profile, mode, "
                "created_at, updated_at, manifest_digest, source_path, raw_json) "
                "VALUES (?, ?, 1, 'DONE', 'g', 'p', 'interactive', '', '', 'd', 's', '{}')",
                ("run-live-attempt", result.import_id),
            )
    finally:
        conn.close()


def test_quarantines_corrupt_contradictory_missing_digest_and_oversized_records(
    tmp_path: Path,
) -> None:
    rstack = _make_clean_rstack(tmp_path)
    run_dir = rstack / "runs" / "run-2026-01"

    (run_dir / "stages" / "08-testing.json").write_text("{corrupt json", encoding="utf-8")
    _write_json(
        run_dir / "stages" / "12-security.json",
        {
            "run_id": "other-run",
            "stage_id": "12-security",
            "status": "PASS",
            "validation_status": "PASS",
        },
    )
    _write_json(
        run_dir / "artifacts" / "manifest.json",
        {"artifacts": [{"name": "unsigned.bin"}]},
    )
    huge_payload = '{"pad": "' + ("x" * 2048) + '"}'
    (run_dir / "stages" / "14-huge.json").write_text(huge_payload, encoding="utf-8")
    # 5. Impossible run status in a second run directory
    _write_json(
        rstack / "runs" / "run-bad-status" / "manifest.json",
        {"run_id": "run-bad-status", "status": "QUANTUM_PASS", "goal": "Impossible"},
    )
    # 6. Falsy non-dict JSON (`[]`) in manifest.json and tasks.json must still be quarantined
    _write_json(rstack / "runs" / "run-empty-list-manifest" / "manifest.json", [])
    _write_json(run_dir / "tasks.json", [])

    out_db = tmp_path / "legacy" / "rstack.db"
    cfg = LegacyImportConfig(max_file_bytes=1024, max_total_bytes=65_536)
    res, report = import_and_shadow_audit(rstack, out_db, config=cfg)

    assert res.runs_imported == 1
    assert res.quarantined_count >= 7

    conn = sqlite3.connect(str(out_db))
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute("SELECT reason, source_path FROM legacy_quarantine").fetchall()
    finally:
        conn.close()
    reasons = {str(r["reason"]) for r in rows}
    assert "corrupt_json" in reasons
    assert "contradictory_run_id" in reasons
    assert "missing_digest" in reasons
    assert "file_size_exceeded" in reasons
    assert "impossible_run_status:QUANTUM_PASS" in reasons
    assert "invalid_manifest_shape" in reasons
    assert "malformed_tasks_file" in reasons
    assert all(str(r["source_path"]) for r in rows)
    assert report.would_pass_here is False
    assert any(b.rule == "quarantined_records" for b in report.blockers)


def test_shadow_audit_passes_on_clean_compliant_legacy_run(tmp_path: Path) -> None:
    rstack = _make_clean_rstack(tmp_path)
    _, report = import_and_shadow_audit(rstack, tmp_path / "legacy" / "rstack.db")

    assert report.would_pass_here is True
    assert report.blockers == ()
    assert report.quarantined_count == 0
    assert len(report.run_reports) == 1
    run_rep = report.run_reports[0]
    assert run_rep.would_pass_here is True
    assert len(run_rep.stage_comparisons) == 3
    assert all(c.matches and c.raildeck_verdict == "PASS" for c in run_rep.stage_comparisons)


def test_shadow_audit_flags_sod_unrun_validation_missing_digest_and_env_failure(
    tmp_path: Path,
) -> None:
    # 1. Separation of Duties violation (same principal approves G1 and G3)
    sod_root = tmp_path / "case_sod"
    sod_rstack = _make_clean_rstack(sod_root)
    _write_json(
        sod_rstack / "runs" / "run-2026-01" / "approvals.json",
        [
            {
                "id": "a1", "run_id": "run-2026-01", "gate_id": "G1-planning",
                "principal_id": "alice", "decision": "APPROVED", "artifact_digest": _DIGEST_A,
            },
            {
                "id": "a2", "run_id": "run-2026-01", "gate_id": "G3-release",
                "principal_id": "alice", "decision": "APPROVED", "artifact_digest": _DIGEST_C,
            },
        ],
    )
    _, sod_rep = import_and_shadow_audit(sod_rstack, sod_root / "legacy" / "rstack.db")
    assert sod_rep.would_pass_here is False
    assert {b.rule for b in sod_rep.blockers} == {"separation_of_duties"}

    # 2. Fail-dominant validation (skipped validation marked PASS)
    val_root = tmp_path / "case_val"
    val_rstack = _make_clean_rstack(val_root)
    _write_json(
        val_rstack / "runs" / "run-2026-01" / "stages" / "07-code.json",
        {
            "run_id": "run-2026-01", "stage_id": "07-code", "task_id": "t-code",
            "status": "PASS", "validation_status": "SKIPPED", "artifact_digest": _DIGEST_B,
        },
    )
    _, val_rep = import_and_shadow_audit(val_rstack, val_root / "legacy" / "rstack.db")
    assert val_rep.would_pass_here is False
    assert any(b.rule == "fail_dominant_validation" for b in val_rep.blockers)
    code_cmp = next(c for c in val_rep.run_reports[0].stage_comparisons if c.stage_id == "07-code")
    assert (code_cmp.legacy_verdict, code_cmp.raildeck_verdict, code_cmp.matches) == (
        "PASS", "FAIL", False,
    )

    # 3. Missing artifact digest on approval
    dig_root = tmp_path / "case_digest"
    dig_rstack = _make_clean_rstack(dig_root)
    _write_json(
        dig_rstack / "runs" / "run-2026-01" / "approvals.json",
        [
            {
                "id": "a1", "run_id": "run-2026-01", "gate_id": "G1-planning",
                "principal_id": "alice", "decision": "APPROVED", "artifact_digest": "",
            },
        ],
    )
    _, dig_rep = import_and_shadow_audit(dig_rstack, dig_root / "legacy" / "rstack.db")
    assert dig_rep.would_pass_here is False
    assert any(b.rule == "digest_bound_approval" for b in dig_rep.blockers)

    # 4. Downstream stage passed after 00-environment failed
    env_root = tmp_path / "case_env"
    env_rstack = _make_clean_rstack(env_root)
    _write_json(
        env_rstack / "runs" / "run-2026-01" / "stages" / "00-environment.json",
        {
            "run_id": "run-2026-01", "stage_id": "00-environment", "task_id": "t-env",
            "status": "FAIL", "validation_status": "FAIL", "artifact_digest": _DIGEST_A,
        },
    )
    env_db = env_root / "legacy" / "rstack.db"
    import_rstack_directory(env_rstack, env_db)
    env_rep = audit_legacy_db(env_db)
    assert env_rep.would_pass_here is False
    assert any(b.rule == "environment_readiness" for b in env_rep.blockers)
    cmp_07 = next(c for c in env_rep.run_reports[0].stage_comparisons if c.stage_id == "07-code")
    assert cmp_07.raildeck_verdict == "BLOCKED"


def test_cli_rdk_import_rstack_shadow_json_end_to_end(tmp_path: Path) -> None:
    clean_root = tmp_path / "cli_clean"
    clean_rstack = _make_clean_rstack(clean_root)
    clean_db = clean_root / "out" / "rstack.db"

    cmd_ok = _rdk_cmd(
        "import", "rstack", str(clean_rstack), "--out", str(clean_db), "--shadow", "--json"
    )
    proc_ok = subprocess.run(cmd_ok, capture_output=True, text=True, check=False)
    assert proc_ok.returncode == 0, f"stderr={proc_ok.stderr!r}"
    payload_ok = json.loads(proc_ok.stdout)
    assert payload_ok["import"]["runs_imported"] == 1
    assert payload_ok["shadow"]["would_pass_here"] is True
    assert payload_ok["shadow"]["blockers"] == []

    bad_root = tmp_path / "cli_bad"
    bad_rstack = _make_clean_rstack(bad_root)
    _write_json(
        bad_rstack / "runs" / "run-2026-01" / "approvals.json",
        [
            {
                "id": "a1", "run_id": "run-2026-01", "gate_id": "G2-architecture",
                "principal_id": "mallory", "decision": "APPROVED", "artifact_digest": _DIGEST_A,
            },
            {
                "id": "a2", "run_id": "run-2026-01", "gate_id": "G3-release",
                "principal_id": "mallory", "decision": "APPROVED", "artifact_digest": _DIGEST_C,
            },
        ],
    )
    cmd_bad = _rdk_cmd(
        "import", "rstack", str(bad_rstack),
        "--out", str(bad_root / "out" / "rstack.db"), "--shadow", "--json",
    )
    proc_bad = subprocess.run(cmd_bad, capture_output=True, text=True, check=False)
    assert proc_bad.returncode == 1
    payload_bad = json.loads(proc_bad.stdout)
    assert payload_bad["shadow"]["would_pass_here"] is False
    assert any(b["rule"] == "separation_of_duties" for b in payload_bad["shadow"]["blockers"])

    (clean_rstack / "active.lock").write_text("busy\n", encoding="utf-8")
    proc_lock = subprocess.run(
        _rdk_cmd("import", "rstack", str(clean_rstack), "--shadow", "--json"),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_lock.returncode == 2
    assert "Active lockfile" in proc_lock.stderr
