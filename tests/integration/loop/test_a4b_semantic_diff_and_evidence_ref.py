"""A4b (P2) Real semantic diff + evidence reference regression tests for 07-code."""

from __future__ import annotations

import subprocess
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
from raildeck.runtime.loop import StageValidationInput, StageValidatorRunner
from raildeck.runtime.loop._gate_checks import capture_workspace_baseline
from raildeck.runtime.loop.pipeline_driver import PipelineDriver, PipelineRunSpec

pytestmark = pytest.mark.integration


def _init_multi_lang_repo(repo: Path) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    files: dict[str, str] = {
        "app.py": "def greet() -> str:\n    return 'hello'\n",
        "web.ts": "export const url = 'https://example.com';\nexport const x = 1;\n",
        "lib.rs": "pub fn keep<'a>(s: &'a str) -> &'a str { s }\n",
        "main.go": "package main\nfunc main() { _ = 1 }\n",
        "app.c": "int add(int a, int b) { return a + b; }\n",
        "App.java": "class App { int x = 1; }\n",
        "script.sh": "#!/bin/sh\necho hello\n",
        "config.yaml": "service:\n  port: 8080\n",
        "pyproject.toml": "[project]\nname = \"demo\"\n",
        "Makefile": "all:\n\techo ok\n",
        "index.html": "<!doctype html><html><body><p>don't break</p></body></html>\n",
        "styles.css": "body { color: red; }\n",
        "schema.sql": "SELECT 1;\n",
        "data.json": '{\n  "a": 1,\n  "b": 2\n}\n',
        "README.md": "# Demo\nHello world.\n",
    }
    for rel, content in files.items():
        (repo / rel).write_text(content, encoding="utf-8")
    for cmd in (
        ("git", "init", "-q"),
        ("git", "config", "user.email", "a4b-test@raildeck.local"),
        ("git", "config", "user.name", "Raildeck A4b Test"),
        ("git", "add", "."),
        ("git", "commit", "-q", "-m", "baseline"),
    ):
        subprocess.run(cmd, cwd=repo, check=True, capture_output=True)
    return subprocess.run(
        ("git", "rev-parse", "HEAD"), cwd=repo, check=True, capture_output=True, text=True
    ).stdout.strip()


def _seal_ev(
    store: EvidenceStore,
    run_id: str,
    *,
    summary: str = "Completed 07-code",
    extra: dict[str, Any] | None = None,
    predicate_type: str = "raildeck.stage_output.v1",
) -> str:
    rec = EvidenceRecord(
        subject={"run_id": run_id, "task_id": f"{run_id}:07-code", "stage": "07-code"},
        provider="builder.test",
        predicate_type=predicate_type,
        operation="stage:07-code",
        parameters={},
        normalized_result={"summary": summary, **(extra or {})},
        authority=EvidenceAuthority.CONTROLLED_REPLAY,
        recorded_at=utc_now(),
    )
    return store.put_record(rec, run_id=run_id).evidence_id


@pytest.mark.parametrize(
    ("label", "rel", "new_content"),
    [
        ("py_hash_comment", "app.py", "def greet() -> str:\n    # x\n    return 'hello'\n"),
        ("py_whitespace_only", "app.py", "\n\ndef greet() -> str:\n    return 'hello'   \n\n"),
        (
            "py_docstring_only",
            "app.py",
            '"""fake work"""\ndef greet() -> str:\n    """noop"""\n    return \'hello\'\n',
        ),
        ("py_new_comment_file", "dummy.py", "# just a comment\n\n"),
        ("py_new_docstring_file", "doc_only.py", '"""only a docstring"""\n'),
        (
            "ts_line_and_block_comments",
            "web.ts",
            "/* header */\nexport const url = 'https://example.com'; // x\nexport const x=1;\n",
        ),
        (
            "rust_nested_block_and_lifetime",
            "lib.rs",
            "/* outer /* inner */ */ pub fn keep<'a>(s: &'a str) -> &'a str { s } // x\n",
        ),
        ("go_comment", "main.go", "package main\n// x\nfunc main() { _ = 1 }\n"),
        ("c_comment", "app.c", "/* x */\nint add(int a, int b) { return a + b; }\n"),
        ("java_comment", "App.java", "// x\nclass App { int x = 1; }\n"),
        ("shell_comment", "script.sh", "#!/bin/sh\n# x\necho hello   \n\n"),
        ("yaml_comment", "config.yaml", "# x\nservice:\n  port: 8080  # inline\n"),
        ("toml_comment", "pyproject.toml", "# x\n[project]\nname = \"demo\" # c\n"),
        ("makefile_comment", "Makefile", "# x\nall:\n\techo ok\n"),
        (
            "html_comment",
            "index.html",
            "<!doctype html><html><body><!-- x --><p>don't break</p></body></html>\n",
        ),
        ("css_comment", "styles.css", "/* x */\nbody{color:red;}\n"),
        ("sql_comments", "schema.sql", "-- x\n/* y */\nSELECT 1;\n"),
        ("json_reformat", "data.json", '{"b":2,"a":1}\n'),
        ("md_html_comment", "README.md", "# Demo\n<!-- x -->\nHello world.\n"),
    ],
)
async def test_a4b_comment_and_whitespace_only_changes_fail_07_code(
    tmp_path: Path, label: str, rel: str, new_content: str
) -> None:
    repo = tmp_path / f"repo-{label}"
    _init_multi_lang_repo(repo)
    (repo / rel).write_text(new_content, encoding="utf-8")

    with KernelDatabase(tmp_path / f"{label}.sqlite3") as db:
        ev_store = EvidenceStore(tmp_path / f"ev-{label}", db=db)
        ev_id = _seal_ev(ev_store, f"run-{label}", extra={"files_modified": [rel]})
        runner = StageValidatorRunner(evidence_store=ev_store)
        res = await runner.validate(
            StageValidationInput(
                run_id=f"run-{label}",
                task_id=f"run-{label}:07-code",
                stage_id="07-code",
                builder_output={
                    "summary": f"Implemented feature in {rel}",
                    "evidence_refs": [ev_id],
                    "files_modified": [rel],
                },
                workspace_dir=repo,
            )
        )
        assert res.verdict is ValidationVerdict.FAIL, f"{label} bypassed 07-code: {res}"
        assert any("non_semantic_code_diff" in i for i in res.issues), res.issues


async def test_a4b_non_git_workspace_rejects_comment_only_edits_and_new_comment_files(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "non-git"
    ws.mkdir()
    (ws / "app.py").write_text("x = 1\n", encoding="utf-8")
    baseline = capture_workspace_baseline(ws)

    # Comment-only modification + comment-only new file in non-git workspace -> FAIL.
    (ws / "app.py").write_text("x = 1  # x\n\n", encoding="utf-8")
    (ws / "notes.py").write_text("# comment only\n", encoding="utf-8")
    with KernelDatabase(tmp_path / "nongit.sqlite3") as db:
        ev_store = EvidenceStore(tmp_path / "ev-nongit", db=db)
        ev_id = _seal_ev(ev_store, "run-ng", extra={"files_modified": ["app.py", "notes.py"]})
        runner = StageValidatorRunner(evidence_store=ev_store)
        res = await runner.validate(
            StageValidationInput(
                run_id="run-ng",
                task_id="run-ng:07-code",
                stage_id="07-code",
                builder_output={
                    "summary": "Edited app.py",
                    "evidence_refs": [ev_id],
                    "files_modified": ["app.py"],
                    "files_created": ["notes.py"],
                },
                workspace_dir=ws,
                baseline_files=baseline.baseline_files,
            )
        )
        assert res.verdict is ValidationVerdict.FAIL
        assert any("empty_code_diff" in i or "non_semantic_code_diff" in i for i in res.issues)


async def test_a4b_unreferenced_semantic_diff_fails_and_referenced_passes(tmp_path: Path) -> None:
    repo = tmp_path / "repo-ref"
    _init_multi_lang_repo(repo)
    (repo / "src").mkdir()
    (repo / "src" / "auth.py").write_text(
        "def login(u: str) -> bool:\n    return bool(u)\n", encoding="utf-8"
    )
    (repo / "app.py").write_text("def greet() -> str:\n    return 'hi'\n", encoding="utf-8")

    with KernelDatabase(tmp_path / "ref.sqlite3") as db:
        ev_store = EvidenceStore(tmp_path / "ev-ref", db=db)
        generic_ev = _seal_ev(ev_store, "run-ref", summary="All done")
        runner = StageValidatorRunner(evidence_store=ev_store)

        # 1. Bare summary prose without files_created/modified or sealed ref -> FAIL.
        res_prose = await runner.validate(
            StageValidationInput(
                run_id="run-ref",
                task_id="run-ref:07-code",
                stage_id="07-code",
                builder_output={
                    "summary": "Updated app.py and created src/auth.py",
                    "evidence_refs": [generic_ev],
                },
                workspace_dir=repo,
            )
        )
        assert res_prose.verdict is ValidationVerdict.FAIL
        assert any("unreferenced_code_diff:app.py" in i for i in res_prose.issues)
        assert any("unreferenced_code_diff:src/auth.py" in i for i in res_prose.issues)

        # 2. Partial declaration (omitting src/auth.py or using only basename auth.py) -> FAIL.
        res_partial = await runner.validate(
            StageValidationInput(
                run_id="run-ref",
                task_id="run-ref:07-code",
                stage_id="07-code",
                builder_output={
                    "summary": "Updated code",
                    "evidence_refs": [generic_ev],
                    "files_modified": ["app.py"],
                    "files_created": ["auth.py"],  # basename only must NOT match src/auth.py
                },
                workspace_dir=repo,
            )
        )
        assert res_partial.verdict is ValidationVerdict.FAIL
        assert any("unreferenced_code_diff:src/auth.py" in i for i in res_partial.issues)

        # 3. worker_attempt.v1 summary prose alone must NOT satisfy evidence ref -> FAIL.
        worker_ev = _seal_ev(
            ev_store,
            "run-ref",
            summary="Edited app.py and src/auth.py",
            extra={"output": {"artifacts": {"note": "done"}}},
            predicate_type="raildeck.worker_attempt.v1",
        )
        res_worker_prose = await runner.validate(
            StageValidationInput(
                run_id="run-ref",
                task_id="run-ref:07-code",
                stage_id="07-code",
                builder_output={"summary": "Done", "evidence_refs": [worker_ev]},
                workspace_dir=repo,
            )
        )
        assert res_worker_prose.verdict is ValidationVerdict.FAIL
        assert any("unreferenced_code_diff:" in i for i in res_worker_prose.issues)

        # 4. Proper files_modified + files_created -> PASS & seals raildeck.code_diff.v1.
        res_ok = await runner.validate(
            StageValidationInput(
                run_id="run-ref",
                task_id="run-ref:07-code",
                stage_id="07-code",
                builder_output={
                    "summary": "Implemented login and updated greeting",
                    "evidence_refs": [generic_ev],
                    "files_modified": ["app.py"],
                    "files_created": ["./src/auth.py"],
                },
                workspace_dir=repo,
            )
        )
        assert res_ok.verdict is ValidationVerdict.PASS, res_ok.issues

        # 5. Sealed evidence blob referencing both paths -> PASS even without top-level lists.
        sealed_ref_ev = _seal_ev(
            ev_store,
            "run-ref",
            summary="Diff report",
            extra={"files_modified": ["app.py"], "files_created": ["src/auth.py"]},
        )
        res_sealed = await runner.validate(
            StageValidationInput(
                run_id="run-ref",
                task_id="run-ref:07-code",
                stage_id="07-code",
                builder_output={"summary": "Done", "evidence_refs": [sealed_ref_ev]},
                workspace_dir=repo,
            )
        )
        assert res_sealed.verdict is ValidationVerdict.PASS, res_sealed.issues


async def test_a4b_string_literal_containing_comment_syntax_counts_as_semantic_diff(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo-str"
    _init_multi_lang_repo(repo)
    # Changing a URL string containing '//' IS a real semantic change!
    (repo / "web.ts").write_text(
        "export const url = 'https://api.example.com/v2';\nexport const x = 1;\n",
        encoding="utf-8",
    )
    with KernelDatabase(tmp_path / "str.sqlite3") as db:
        ev_store = EvidenceStore(tmp_path / "ev-str", db=db)
        ev_id = _seal_ev(ev_store, "run-str")
        runner = StageValidatorRunner(evidence_store=ev_store)
        res = await runner.validate(
            StageValidationInput(
                run_id="run-str",
                task_id="run-str:07-code",
                stage_id="07-code",
                builder_output={
                    "summary": "Updated API URL",
                    "evidence_refs": [ev_id],
                    "files_modified": ["web.ts"],
                },
                workspace_dir=repo,
            )
        )
        assert res.verdict is ValidationVerdict.PASS, res.issues


async def test_a4b_pipeline_driver_round5_repro_hash_comment_fails_07_code(tmp_path: Path) -> None:
    repo = tmp_path / "repo-r5"
    _init_multi_lang_repo(repo)

    def _comment_only_provider(assignment: dict[str, Any]) -> ExternalHarnessSubmission:
        if assignment["stage"] == "07-code":
            (repo / "app.py").write_text(
                "def greet() -> str:\n    # x\n    return 'hello'\n",
                encoding="utf-8",
            )
            return ExternalHarnessSubmission(
                assignment_id=str(assignment["assignment_id"]),
                harness_id="antigravity",
                summary="Implemented full feature in app.py",
                artifacts={"files_modified": ["app.py"]},
                succeeded=True,
            )
        return ExternalHarnessSubmission(
            assignment_id=str(assignment["assignment_id"]),
            harness_id="antigravity",
            summary=f"Completed {assignment['stage']}",
            artifacts={"stage_result": f"done:{assignment['stage']}"},
            succeeded=True,
        )

    with PipelineDriver(tmp_path / "r5" / "kernel.sqlite3") as driver:
        out = await driver.start_run(
            PipelineRunSpec(
                objective="Implement real feature",
                workspace_root=repo,
                run_id="run-r5-a4b",
                express=True,
                mode="external",
                submission_provider=_comment_only_provider,
            )
        )
        by_stage = {t.stage: t for t in out.tasks}
        assert by_stage["07-code"].state is not TaskState.SUCCEEDED
        assert out.state in {TaskState.FAILED, TaskState.INPUT_REQUIRED}
