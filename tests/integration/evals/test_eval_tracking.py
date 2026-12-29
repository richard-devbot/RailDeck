"""Integration tests: SQLite WAL ledger, broker-gated subprocess, HTTP target, and CLI."""

from __future__ import annotations

import hashlib
import json
import shlex
import sys
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    BudgetCeiling,
    PolicyContext,
    ToolEffect,
)
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.evals import EvalLedger, HistoryFilter
from raildeck.runtime.evals.runner import (
    EvalRunConfig,
    LlmHttpTarget,
    LlmHttpTargetConfig,
    SubprocessTarget,
    SubprocessTargetConfig,
    load_dataset,
    run_eval,
)
from raildeck.runtime.executors._http_transport import OpenAICompatibleTransport, OpenAIConfig
from raildeck.surfaces.cli.app import main as cli_main

pytestmark = pytest.mark.integration


def _write_jsonl_dataset(path: Path) -> str:
    lines = [
        json.dumps({"case_id": "echo-1", "input": "hello", "expected": "hello"}),
        json.dumps({
            "case_id": "echo-2",
            "input": "world",
            "expected": "world",
            "grader": {"type": "contains"},
        }),
    ]
    raw = ("\n".join(lines) + "\n").encode("utf-8")
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


async def test_subprocess_target_broker_allow_and_deny_with_kernel_db(tmp_path: Path) -> None:
    ds_path = tmp_path / "suite.jsonl"
    expected_sha = _write_jsonl_dataset(ds_path)
    dataset = load_dataset(ds_path)
    assert dataset.sha256 == expected_sha
    assert len(dataset.cases) == 2

    db_path = tmp_path / "kernel.db"
    echo_argv = (sys.executable, "-c", "import sys; print(sys.argv[1])", "{input}")

    with KernelDatabase(db_path) as kdb, EvalLedger(kdb) as ledger:
        allow_ctx = PolicyContext(
            run_id="r-allow",
            stage="eval",
            actor_id="eval-runner",
            role=AgentRole.BUILDER,
            autonomy_level=AutonomyLevel.AUTO_PILOT,
            budget_ceiling=BudgetCeiling(
                allowed_effects=frozenset({ToolEffect.READ, ToolEffect.EXEC}),
                allowed_paths=(str(tmp_path),),
            ),
            workspace_root=str(tmp_path),
            registered_tools=frozenset({"eval.subprocess"}),
        )
        allow_target = SubprocessTarget(
            SubprocessTargetConfig(argv=echo_argv, policy_ctx=allow_ctx, cwd=tmp_path)
        )
        s_allow = await run_eval(
            dataset,
            allow_target,
            ledger,
            EvalRunConfig(model="py-echo", prompt_version="v1", eval_run_id="sub-allow"),
        )
        assert s_allow.pass_rate == 1.0
        assert s_allow.infra_error_trials == 0
        assert s_allow.total_cost_usd is None

        deny_ctx = PolicyContext(
            run_id="r-deny",
            stage="eval",
            actor_id="eval-runner",
            role=AgentRole.BUILDER,
            autonomy_level=AutonomyLevel.READ_ONLY_RECON,
            budget_ceiling=BudgetCeiling(
                allowed_effects=frozenset({ToolEffect.READ}),
                allowed_paths=(str(tmp_path),),
            ),
            workspace_root=str(tmp_path),
            registered_tools=frozenset({"eval.subprocess"}),
        )
        deny_target = SubprocessTarget(
            SubprocessTargetConfig(argv=echo_argv, policy_ctx=deny_ctx, cwd=tmp_path)
        )
        s_deny = await run_eval(
            dataset,
            deny_target,
            ledger,
            EvalRunConfig(model="py-echo", prompt_version="v1", eval_run_id="sub-deny"),
        )
        assert s_deny.pass_rate == 0.0
        assert s_deny.infra_error_trials == 2
        assert s_deny.capability_error_trials == 0

    with EvalLedger(db_path) as ledger2:
        hist = ledger2.list_history(HistoryFilter(dataset_name="suite"))
        assert {h.eval_run_id for h in hist} == {"sub-allow", "sub-deny"}


async def test_llm_http_target_end_to_end_openai_wire(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, Any] = {}

    class _FakeResp:
        def __init__(self, body: bytes) -> None:
            self._body = body

        def read(self, _limit: int = -1) -> bytes:
            return self._body

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

    def _fake_urlopen(req: urllib.request.Request, timeout: float = 0.0) -> _FakeResp:
        del timeout
        captured["url"] = req.full_url
        captured["auth"] = req.get_header("Authorization")
        body = json.loads((req.data or b"{}").decode("utf-8"))
        user_text = body["messages"][-1]["content"]
        payload = {
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": f"ans:{user_text}",
                        "tool_calls": [
                            {
                                "id": "call_1",
                                "type": "function",
                                "function": {
                                    "name": "lookup",
                                    "arguments": json.dumps({"q": user_text}),
                                },
                            }
                        ],
                    },
                    "finish_reason": "stop",
                }
            ],
            "usage": {"prompt_tokens": 12, "completion_tokens": 6},
        }
        return _FakeResp(json.dumps(payload).encode("utf-8"))

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)

    ds_path = tmp_path / "http_suite.json"
    ds_path.write_text(
        json.dumps({
            "name": "http-traj",
            "cases": [
                {
                    "case_id": "t1",
                    "input": "alpha",
                    "expected": [{"tool_name": "lookup", "arguments": {"q": "alpha"}}],
                    "grader": {"type": "trajectory", "mode": "exact"},
                }
            ],
        }),
        encoding="utf-8",
    )
    dataset = load_dataset(ds_path)
    transport = OpenAICompatibleTransport(
        OpenAIConfig(base_url="https://api.example.test/v1", api_key="test-key")
    )
    target = LlmHttpTarget(transport, LlmHttpTargetConfig(model="local-test"))
    with EvalLedger(tmp_path / "http.db") as ledger:
        summary = await run_eval(
            dataset,
            target,
            ledger,
            EvalRunConfig(model="local-test", prompt_version="v1", eval_run_id="http-1"),
        )
        assert captured["url"] == "https://api.example.test/v1/chat/completions"
        assert captured["auth"] == "Bearer test-key"
        assert summary.pass_rate == 1.0
        assert summary.total_input_tokens == 12
        assert summary.total_output_tokens == 6
        assert summary.total_cost_usd is None
        assert summary.unpriced_trials == 1


def test_cli_eval_run_history_and_compare_gates(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ds_path = tmp_path / "cli_ds.jsonl"
    _write_jsonl_dataset(ds_path)
    db_path = tmp_path / "cli_eval.db"

    base_cmd = f"{shlex.quote(sys.executable)} -c 'import sys; print(sys.argv[1])' {{input}}"
    rc = cli_main([
        "eval", "run",
        "--dataset", str(ds_path),
        "--db", str(db_path),
        "--model", "cli-model",
        "--prompt-version", "v1",
        "--run-id", "cli-base",
        "--cwd", str(tmp_path),
        "--cmd", base_cmd,
        "--json",
    ])
    assert rc == 0
    base_out = json.loads(capsys.readouterr().out)
    assert base_out["pass_rate"] == 1.0
    assert base_out["eval_run_id"] == "cli-base"

    cand_cmd = (
        f"{shlex.quote(sys.executable)} -c "
        "'import sys; v = sys.argv[1]; print(\"BROKEN\" if v == \"world\" else v)' {input}"
    )
    rc2 = cli_main([
        "eval", "run",
        "--dataset", str(ds_path),
        "--db", str(db_path),
        "--model", "cli-model",
        "--prompt-version", "v2",
        "--run-id", "cli-cand",
        "--cwd", str(tmp_path),
        "--cmd", cand_cmd,
        "--json",
    ])
    assert rc2 == 0
    cand_out = json.loads(capsys.readouterr().out)
    assert cand_out["pass_rate"] == 0.5

    rc_hist = cli_main([
        "eval", "history",
        "--db", str(db_path),
        "--model", "cli-model",
        "--json",
    ])
    assert rc_hist == 0
    hist_out = json.loads(capsys.readouterr().out)
    assert len(hist_out) == 2

    rc_cmp_fail = cli_main([
        "eval", "compare",
        "--db", str(db_path),
        "--baseline", "cli-base",
        "--candidate", "cli-cand",
        "--max-regressions", "0",
        "--format", "json",
    ])
    assert rc_cmp_fail == 1
    cmp_json = json.loads(capsys.readouterr().out)
    assert cmp_json["gate"]["passed"] is False
    assert [r["case_id"] for r in cmp_json["regressions"]] == ["echo-2"]

    rc_cmp_ok = cli_main([
        "eval", "compare",
        "--db", str(db_path),
        "--baseline", "cli-base",
        "--candidate", "cli-cand",
        "--max-regressions", "1",
        "--format", "md",
    ])
    assert rc_cmp_ok == 0
    md_out = capsys.readouterr().out
    assert "Eval Scorecard" in md_out
    assert "CI Gate: PASS" in md_out
