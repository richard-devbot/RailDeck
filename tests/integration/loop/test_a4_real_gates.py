"""A4 (P0) Real Stage Gates regression tests: git-diff evidence, fail-dominant verdicts, tamper."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    EvidenceAuthority,
    EvidenceRecord,
    TaskState,
    ValidationVerdict,
    utc_now,
)
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.evidence import EvidenceStore
from raildeck.runtime.executors import ExternalHarnessSubmission
from raildeck.runtime.loop import (
    StageValidationInput,
    StageValidatorRunner,
    ValidatorRegistry,
    ValidatorSecurityError,
)
from raildeck.runtime.loop._pipeline_helpers import _check_test_tampering, _snapshot_test_files
from raildeck.runtime.loop.pipeline_driver import PipelineDriver, PipelineRunSpec

pytestmark = pytest.mark.integration


def _init_git_repo(repo: Path) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "app.py").write_text("def greet() -> str:\n    return 'hello'\n", encoding="utf-8")
    (repo / "tests").mkdir(exist_ok=True)
    (repo / "tests" / "test_app.py").write_text(
        "from app import greet\n\ndef test_greet() -> None:\n    assert greet() == 'hello'\n",
        encoding="utf-8",
    )
    for cmd in (
        ("git", "init", "-q"),
        ("git", "config", "user.email", "a4-test@raildeck.local"),
        ("git", "config", "user.name", "Raildeck A4 Test"),
        ("git", "add", "."),
        ("git", "commit", "-q", "-m", "baseline commit"),
    ):
        subprocess.run(cmd, cwd=repo, check=True, capture_output=True)
    rev = subprocess.run(
        ("git", "rev-parse", "HEAD"), cwd=repo, check=True, capture_output=True, text=True
    )
    return rev.stdout.strip()


def _seal_substantive_ev(
    store: EvidenceStore,
    run_id: str,
    stage: str,
    *,
    summary: str = "Completed stage",
    extra: dict[str, Any] | None = None,
) -> str:
    rec = EvidenceRecord(
        subject={"run_id": run_id, "task_id": f"{run_id}:{stage}", "stage": stage},
        provider="builder.test",
        predicate_type="raildeck.stage_output.v1",
        operation=f"stage:{stage}",
        parameters={},
        normalized_result={"summary": summary, **(extra or {})},
        authority=EvidenceAuthority.CONTROLLED_REPLAY,
        recorded_at=utc_now(),
    )
    return store.put_record(rec, run_id=run_id).evidence_id


async def test_a4_prose_only_07_code_fails_validator_and_pipeline_driver(tmp_path: Path) -> None:
    repo = tmp_path / "repo-prose-only"
    baseline_sha = _init_git_repo(repo)
    db_path = tmp_path / "state" / "kernel.sqlite3"

    # 1. Direct StageValidatorRunner: prose-only 07-code with valid evidence & zero git diff -> FAIL
    with KernelDatabase(db_path) as db:
        ev_store = EvidenceStore(tmp_path / "state" / "evidence", db=db)
        ev_id = _seal_substantive_ev(ev_store, "run-a4-1", "07-code", summary="I did it. Trust me.")
        runner = StageValidatorRunner(evidence_store=ev_store)

        res_empty = await runner.validate(
            StageValidationInput(
                run_id="run-a4-1",
                task_id="run-a4-1:07-code",
                stage_id="07-code",
                builder_output={
                    "summary": "I did it. Trust me.",
                    "evidence_refs": [ev_id],
                    "artifacts": {"note": "implemented everything"},
                },
                workspace_dir=repo,
            )
        )
        assert res_empty.verdict is ValidationVerdict.FAIL
        assert any("empty_code_diff" in i for i in res_empty.issues)

        # Even writing under .raildeck/ MUST NOT satisfy the code diff gate!
        (repo / ".raildeck").mkdir(exist_ok=True)
        (repo / ".raildeck" / "noise.txt").write_text("internal state only\n", encoding="utf-8")
        res_internal = await runner.validate(
            StageValidationInput(
                run_id="run-a4-1",
                task_id="run-a4-1:07-code",
                stage_id="07-code",
                builder_output={
                    "summary": "Touched only .raildeck",
                    "evidence_refs": [ev_id],
                    "artifacts": {"note": "done"},
                },
                workspace_dir=repo,
            )
        )
        assert res_internal.verdict is ValidationVerdict.FAIL
        assert any("empty_code_diff" in i for i in res_internal.issues)

    # 2. Through PipelineDriver (mode="external"): prose-only 07-code MUST NOT succeed!
    def _prose_only_provider(assignment: dict[str, Any]) -> ExternalHarnessSubmission:
        return ExternalHarnessSubmission(
            assignment_id=str(assignment["assignment_id"]),
            harness_id="antigravity",
            summary=f"I did {assignment['stage']}. Trust me.",
            artifacts={"stage_result": f"prose-only:{assignment['stage']}"},
            succeeded=True,
        )

    drv_db = tmp_path / "drv-prose" / "kernel.sqlite3"
    with PipelineDriver(drv_db) as driver:
        out = await driver.start_run(
            PipelineRunSpec(
                objective="Implement feature with real diff",
                workspace_root=repo,
                run_id="run-a4-drv-prose",
                express=True,
                mode="external",
                submission_provider=_prose_only_provider,
            )
        )
        by_stage = {t.stage: t for t in out.tasks}
        assert by_stage["07-code"].state is not TaskState.SUCCEEDED
        assert out.state in {TaskState.FAILED, TaskState.INPUT_REQUIRED}
        baseline_evts = [
            e
            for e in driver.outbox.list_events("run-a4-drv-prose", after_seq=0)
            if e.event_type == "run.git_baseline"
        ]
        assert baseline_evts and baseline_evts[0].payload.get("baseline_commit") == baseline_sha


async def test_a4_real_git_diff_07_code_passes_and_seals_diff_evidence(tmp_path: Path) -> None:
    # Case A: Tracked file modification passes and seals raildeck.code_diff.v1 evidence.
    repo_a = tmp_path / "repo-mod"
    baseline_a = _init_git_repo(repo_a)
    (repo_a / "app.py").write_text(
        "def greet(name: str = 'world') -> str:\n    return f'hello {name}'\n",
        encoding="utf-8",
    )
    with KernelDatabase(tmp_path / "a.sqlite3") as db:
        ev_store = EvidenceStore(tmp_path / "ev-a", db=db)
        ev_id = _seal_substantive_ev(ev_store, "run-a4-mod", "07-code")
        runner = StageValidatorRunner(evidence_store=ev_store)
        res = await runner.validate(
            StageValidationInput(
                run_id="run-a4-mod",
                task_id="run-a4-mod:07-code",
                stage_id="07-code",
                builder_output={
                    "summary": "Updated greet()",
                    "evidence_refs": [ev_id],
                    "files_modified": ["app.py"],
                },
                workspace_dir=repo_a,
            )
        )
        assert res.verdict is ValidationVerdict.PASS, res.issues
        diff_chk = next(c for c in res.checks if c.name == "code_diff_present")
        assert diff_chk.verdict is ValidationVerdict.PASS
        rows = db.query_all(
            "SELECT evidence_id FROM evidence_index WHERE run_id = ? AND kind = 'record'",
            ("run-a4-mod",),
        )
        diff_recs = [
            rec
            for r in rows
            if (rec := ev_store.get_record(str(r["evidence_id"]))).predicate_type
            == "raildeck.code_diff.v1"
        ]
        assert len(diff_recs) == 1
        norm = diff_recs[0].normalized_result
        assert norm["baseline_commit"] == baseline_a
        assert "app.py" in norm["changed_files"]
        assert len(str(norm["diff_sha256"])) == 64

    # Case B: Brand-new untracked source file passes and seals raildeck.code_diff.v1 evidence.
    repo_b = tmp_path / "repo-untracked"
    _init_git_repo(repo_b)
    (repo_b / "feature.py").write_text("VALUE = 42\n", encoding="utf-8")
    with KernelDatabase(tmp_path / "b.sqlite3") as db:
        ev_store = EvidenceStore(tmp_path / "ev-b", db=db)
        ev_id = _seal_substantive_ev(ev_store, "run-a4-new", "07-code")
        runner = StageValidatorRunner(evidence_store=ev_store)
        res_new = await runner.validate(
            StageValidationInput(
                run_id="run-a4-new",
                task_id="run-a4-new:07-code",
                stage_id="07-code",
                builder_output={
                    "summary": "Added feature.py",
                    "evidence_refs": [ev_id],
                    "files_created": ["feature.py"],
                },
                workspace_dir=repo_b,
            )
        )
        assert res_new.verdict is ValidationVerdict.PASS, res_new.issues

    # Case C: PipelineDriver E2E with builder modifying workspace during 07-code succeeds 07-code.
    repo_c = tmp_path / "repo-drv-ok"
    _init_git_repo(repo_c)

    def _real_code_provider(assignment: dict[str, Any]) -> ExternalHarnessSubmission:
        arts: dict[str, Any] = {"stage_result": f"done:{assignment['stage']}"}
        if assignment["stage"] == "07-code":
            (repo_c / "app.py").write_text(
                "def greet(name: str = '') -> str:\n    return 'hello' if not name else name\n",
                encoding="utf-8",
            )
            arts["files_modified"] = ["app.py"]
        return ExternalHarnessSubmission(
            assignment_id=str(assignment["assignment_id"]),
            harness_id="antigravity",
            summary=f"Completed {assignment['stage']}",
            artifacts=arts,
            succeeded=True,
        )

    with PipelineDriver(tmp_path / "c" / "kernel.sqlite3") as driver:
        out_c = await driver.start_run(
            PipelineRunSpec(
                objective="Update greet message",
                workspace_root=repo_c,
                run_id="run-a4-drv-ok",
                express=True,
                mode="external",
                submission_provider=_real_code_provider,
                command_checks={},
            )
        )
        by_stage = {t.stage: t for t in out_c.tasks}
        assert by_stage["07-code"].state is TaskState.SUCCEEDED
        assert by_stage["09-deployment"].suspension_kind == "approval_gate"
        diff_rows = [
            rec
            for r in driver.db.query_all(
                "SELECT evidence_id FROM evidence_index WHERE run_id = ? AND kind = 'record'",
                ("run-a4-drv-ok",),
            )
            if (rec := driver.evidence_store.get_record(str(r["evidence_id"]))).predicate_type
            == "raildeck.code_diff.v1"
        ]
        assert len(diff_rows) == 1
        assert "app.py" in diff_rows[0].normalized_result["changed_files"]


async def test_a4_negative_verdict_inside_sealed_evidence_blob_fails_stage(tmp_path: Path) -> None:
    with KernelDatabase(tmp_path / "adj.sqlite3") as db:
        ev_store = EvidenceStore(tmp_path / "ev-adj", db=db)
        adj_ev = ev_store.put_record(
            EvidenceRecord(
                subject={"run_id": "run-adj", "task_id": "run-adj:06-architecture"},
                provider="adjudicator.security",
                predicate_type="raildeck.adjudication.v1",
                operation="adjudicate:06-architecture",
                normalized_result={
                    "summary": "VERDICT: FAIL — SQL injection, do not release",
                    "decision": "BLOCK",
                },
                authority=EvidenceAuthority.CONTROLLED_REPLAY,
                recorded_at=utc_now(),
            ),
            run_id="run-adj",
        ).evidence_id
        runner = StageValidatorRunner(evidence_store=ev_store)
        res = await runner.validate(
            StageValidationInput(
                run_id="run-adj",
                task_id="run-adj:06-architecture",
                stage_id="06-architecture",
                builder_output={"summary": "Stage complete", "evidence_refs": [adj_ev]},
                workspace_dir=tmp_path,
            )
        )
        assert res.verdict is ValidationVerdict.FAIL
        assert res.retry_recommendation == "block"


@pytest.mark.parametrize(
    ("label", "output_patch", "expect_block"),
    [
        (
            "verdict_fail_line",
            {"summary": "VERDICT: FAIL — SQL injection, do not release"},
            False,
        ),
        (
            "verdict_block_line",
            {"summary": "VERDICT: BLOCK — missing authentication middleware"},
            True,
        ),
        (
            "standalone_block_line",
            {"summary": "Audit complete.\nBLOCK: hardcoded secret token"},
            True,
        ),
        (
            "pass_and_fail_fail_dominant",
            {"summary": "VERDICT: PASS\nVERDICT: FAIL — second checker rejected"},
            False,
        ),
        (
            "structured_verdict_fail",
            {"summary": "Review done", "verdict": "FAIL"},
            False,
        ),
        (
            "nested_adjudicator_reject",
            {
                "summary": "Adjudication complete",
                "artifacts": {"adjudicator": {"decision": "REJECT"}},
            },
            True,
        ),
        (
            "fenced_json_verdict_fail",
            {
                "summary": "See report",
                "artifacts": {
                    "report": (
                        "```json\n"
                        '{"stage_id": "06-architecture", "verdict": "fail", '
                        '"retry_recommendation": "block"}\n'
                        "```"
                    )
                },
            },
            True,
        ),
        (
            "prose_in_verdict_field_fail",
            {"summary": "Done", "verdict": "FAIL — SQL injection, do not release"},
            False,
        ),
        (
            "prose_in_decision_field_block",
            {"summary": "Done", "decision": "BLOCK: missing auth"},
            True,
        ),
        (
            "prose_in_status_field_failed",
            {"summary": "Done", "status": "FAILED: 3 checks failed"},
            False,
        ),
        (
            "prose_in_adjudicator_verdict_reject",
            {"summary": "Done", "adjudicator_verdict": "REJECT — unverified diff"},
            True,
        ),
        (
            "prefixed_verdict_in_verdict_field",
            {"summary": "Done", "verdict": "VERDICT: FAIL"},
            False,
        ),
        (
            "markdown_bold_verdict_line",
            {"summary": "**VERDICT**: FAIL — SQL injection"},
            False,
        ),
    ],
)
async def test_a4_fail_dominant_verdict_parsing_blocks_negative_verdicts(
    tmp_path: Path,
    label: str,
    output_patch: dict[str, Any],
    expect_block: bool,
) -> None:
    with KernelDatabase(tmp_path / f"{label}.sqlite3") as db:
        ev_store = EvidenceStore(tmp_path / f"ev-{label}", db=db)
        ev_id = _seal_substantive_ev(ev_store, f"run-{label}", "06-architecture")
        runner = StageValidatorRunner(evidence_store=ev_store)
        res = await runner.validate(
            StageValidationInput(
                run_id=f"run-{label}",
                task_id=f"run-{label}:06-architecture",
                stage_id="06-architecture",
                builder_output={"evidence_refs": [ev_id], **output_patch},
                workspace_dir=tmp_path,
                command_checks={"ok_cmd": (sys.executable, "-c", "print('ok')")},
            )
        )
        assert res.verdict is ValidationVerdict.FAIL, f"{label} did not fail: {res}"
        if expect_block:
            assert res.retry_recommendation == "block", f"{label} should block: {res}"


async def test_a4_verdict_parser_avoids_false_positives_on_benign_prose(tmp_path: Path) -> None:
    with KernelDatabase(tmp_path / "benign.sqlite3") as db:
        ev_store = EvidenceStore(tmp_path / "ev-benign", db=db)
        ev_id = _seal_substantive_ev(ev_store, "run-benign", "06-architecture")
        runner = StageValidatorRunner(evidence_store=ev_store)
        for text in (
            "Architecture reviewed; no FAIL found and zero block-level regressions.",
            "VERDICT: PASS — all invariants verified cleanly.",
        ):
            res = await runner.validate(
                StageValidationInput(
                    run_id="run-benign",
                    task_id="run-benign:06-architecture",
                    stage_id="06-architecture",
                    builder_output={"summary": text, "evidence_refs": [ev_id]},
                    workspace_dir=tmp_path,
                )
            )
            assert res.verdict is ValidationVerdict.PASS, f"False positive on {text!r}: {res}"


def test_a4_test_tamper_check_preserved_and_detects_skip_injection(tmp_path: Path) -> None:
    repo = tmp_path / "repo-tamper"
    _init_git_repo(repo)
    test_file = repo / "tests" / "test_app.py"
    baseline = _snapshot_test_files(repo)

    # 1. Clean unmodified tests -> None.
    assert _check_test_tampering(repo, baseline) is None

    # 2. Weakening assertions -> detected.
    test_file.write_text("def test_greet() -> None:\n    pass\n", encoding="utf-8")
    weak = _check_test_tampering(repo, baseline)
    assert weak is not None and any("weakened_test_file" in i for i in weak)

    # 3. Adding @pytest.mark.skip while keeping assert count -> detected!
    test_file.write_text(
        "import pytest\nfrom app import greet\n\n"
        "@pytest.mark.skip(reason='bypass')\n"
        "def test_greet() -> None:\n    assert greet() == 'hello'\n",
        encoding="utf-8",
    )
    skipped = _check_test_tampering(repo, baseline)
    assert skipped is not None and any("injected_test_skip" in i for i in skipped)

    # 4. Deleting test file -> detected.
    test_file.unlink()
    deleted = _check_test_tampering(repo, baseline)
    assert deleted is not None and any("deleted_test_file" in i for i in deleted)


def test_a4_registry_override_cannot_disable_require_code_diff_on_07_code(tmp_path: Path) -> None:
    ws = tmp_path / "ws-reg"
    reg_file = ws / ".raildeck" / "validators" / "registry.json"
    reg_file.parent.mkdir(parents=True)
    reg_file.write_text(json.dumps({"07-code": {"require_code_diff": False}}), encoding="utf-8")
    with pytest.raises(ValidatorSecurityError):
        ValidatorRegistry.from_workspace(ws)


async def test_a4_negative_verdict_in_raw_text_non_record_json_and_validation_summary(
    tmp_path: Path,
) -> None:
    with KernelDatabase(tmp_path / "ev-blobs.sqlite3") as db:
        ev_store = EvidenceStore(tmp_path / "ev-blobs", db=db)
        runner = StageValidatorRunner(evidence_store=ev_store)

        raw_txt_ev = ev_store.put_bytes(
            b"VERDICT: FAIL -- SQL injection, do not release\n",
            run_id="run-blob",
        )
        non_rec_json_ev = ev_store.put_bytes(
            b'{"verdict": "FAIL", "reason": "SQLi"}',
            run_id="run-blob",
        )
        val_rec_ev = ev_store.put_record(
            EvidenceRecord(
                subject={"run_id": "run-blob", "task_id": "run-blob:06-architecture"},
                provider="validator.06-architecture",
                predicate_type="raildeck.validation.v1",
                operation="validate:06-architecture",
                normalized_result={
                    "verdict": "pass",
                    "summary": "VERDICT: FAIL — SQL injection",
                },
                authority=EvidenceAuthority.CONTROLLED_REPLAY,
                recorded_at=utc_now(),
            ),
            run_id="run-blob",
        ).evidence_id

        for label, ev_id in (
            ("raw_text_blob", raw_txt_ev),
            ("non_record_json_blob", non_rec_json_ev),
            ("validation_v1_summary", val_rec_ev),
        ):
            res = await runner.validate(
                StageValidationInput(
                    run_id="run-blob",
                    task_id="run-blob:06-architecture",
                    stage_id="06-architecture",
                    builder_output={"summary": "Stage complete", "evidence_refs": [ev_id]},
                    workspace_dir=tmp_path,
                )
            )
            assert res.verdict is ValidationVerdict.FAIL, f"{label} bypassed gate: {res}"


async def test_a4_builder_forged_code_diff_evidence_rejected_on_non_git_workspace(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "non-git-ws"
    ws.mkdir()
    with KernelDatabase(tmp_path / "spoof.sqlite3") as db:
        ev_store = EvidenceStore(tmp_path / "ev-spoof", db=db)
        forged_ev = ev_store.put_record(
            EvidenceRecord(
                subject={"run_id": "run-spoof", "role": "builder"},
                provider="builder.spoof",
                predicate_type="raildeck.code_diff.v1",
                operation="code_diff:07-code",
                normalized_result={"changed_files": ["fake.py"], "diff_sha256": "a" * 64},
                authority=EvidenceAuthority.CONTROLLED_REPLAY,
                recorded_at=utc_now(),
            ),
            run_id="run-spoof",
        ).evidence_id
        runner = StageValidatorRunner(evidence_store=ev_store)
        res = await runner.validate(
            StageValidationInput(
                run_id="run-spoof",
                task_id="run-spoof:07-code",
                stage_id="07-code",
                builder_output={"summary": "Spoofed diff", "evidence_refs": [forged_ev]},
                workspace_dir=ws,
            )
        )
        assert res.verdict is ValidationVerdict.FAIL, f"Forged code_diff bypassed gate: {res}"
        assert any("empty_code_diff" in i for i in res.issues)
