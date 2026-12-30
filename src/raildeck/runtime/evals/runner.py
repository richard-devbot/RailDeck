"""Dataset loader, response cache, bounded async runner, and target adapters (Layer 4)."""

from __future__ import annotations

import asyncio
import inspect
import json
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any, Protocol

from raildeck.contracts import (
    PolicyContext,
    ToolAction,
    ToolEffect,
    canonical_sha256,
    sha256_hex,
    utc_now,
)
from raildeck.governance.broker import PolicyBroker
from raildeck.kernel.evals import (
    ERROR_TYPE_CAPABILITY,
    ERROR_TYPE_INFRA,
    EvalCaseTrial,
    EvalLedger,
    EvalRunRecord,
    EvalRunSummary,
)
from raildeck.runtime.evals.graders import (
    EvalOutput,
    LlmJudgeGrader,
    ToolCallTrace,
    evaluate_grader,
)
from raildeck.runtime.executors._http_transport import (
    LlmMessage,
    LlmRequest,
    LlmTransport,
    LlmTransportError,
)
from raildeck.runtime.process_tree import run_process_tree


@dataclass(frozen=True)
class EvalCaseSpec:
    """Single evaluation dataset case."""

    case_id: str
    input: str
    expected: Any = None
    grader: dict[str, Any] = field(default_factory=lambda: {"type": "exact_match"})
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class EvalDataset:
    """Loaded evaluation dataset paired with its canonical SHA-256 content hash."""

    name: str
    sha256: str
    cases: tuple[EvalCaseSpec, ...]


@dataclass(frozen=True)
class TargetResult:
    """Output and honest telemetry produced by one target invocation."""

    output: EvalOutput
    duration_ms: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: Decimal | None = None
    error_type: str | None = None
    details: dict[str, Any] = field(default_factory=dict)
    cached: bool = False


class EvalTarget(Protocol):
    """Target adapter interface evaluated by `run_eval`."""

    async def invoke(self, case: EvalCaseSpec, trial_idx: int) -> TargetResult: ...


TargetCallable = Callable[[EvalCaseSpec, int], Awaitable[TargetResult] | TargetResult]


@dataclass(frozen=True)
class EvalRunConfig:
    """Execution settings for a single `run_eval` invocation."""

    model: str = "unknown"
    prompt_version: str = "v1"
    trials: int = 1
    concurrency: int = 4
    eval_run_id: str | None = None
    cache_dir: Path | None = None
    judge: LlmJudgeGrader | None = None
    extra_config: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class SubprocessTargetConfig:
    """Broker-governed subprocess target specification."""

    argv: tuple[str, ...]
    policy_ctx: PolicyContext
    broker: PolicyBroker | None = None
    cwd: Path | str | None = None
    timeout_seconds: float = 30.0


@dataclass(frozen=True)
class LlmHttpTargetConfig:
    """LLM HTTP target specification."""

    model: str
    system_prompt: str | None = None
    max_tokens: int | None = None
    temperature: float | None = None


def _parse_case(raw: Mapping[str, Any], idx: int) -> EvalCaseSpec:
    cid = str(raw.get("case_id", raw.get("id", f"case_{idx}")))
    prompt = raw.get("input", raw.get("prompt"))
    if prompt is None:
        raise ValueError(f"Case {cid!r} is missing required 'input' (or 'prompt') field")
    grader = raw.get("grader")
    meta = raw.get("metadata")
    return EvalCaseSpec(
        cid, str(prompt), raw.get("expected"),
        dict(grader) if isinstance(grader, Mapping) else {"type": "exact_match"},
        dict(meta) if isinstance(meta, Mapping) else {},
    )


def load_dataset(path: Path | str, *, name: str | None = None) -> EvalDataset:
    """Load a JSON or JSONL eval dataset and compute its exact SHA-256 digest."""
    file_path = Path(path)
    raw_bytes = file_path.read_bytes()
    digest, text = sha256_hex(raw_bytes), raw_bytes.decode("utf-8")
    ds_name = name or file_path.stem
    if file_path.suffix.lower() == ".jsonl":
        items = [json.loads(line) for line in text.splitlines() if line.strip()]
    else:
        loaded = json.loads(text)
        if isinstance(loaded, dict):
            ds_name = name or str(loaded.get("name", ds_name))
            items = loaded.get("cases", [])
        elif isinstance(loaded, list):
            items = loaded
        else:
            raise ValueError("JSON eval dataset must be a list or an object with 'cases'")
    return EvalDataset(ds_name, digest, tuple(_parse_case(item, i) for i, item in enumerate(items)))


class CallableTarget:
    """Adapter wrapping a sync or async Python callable as an `EvalTarget`."""

    def __init__(self, fn: TargetCallable) -> None:
        self._fn = fn

    async def invoke(self, case: EvalCaseSpec, trial_idx: int) -> TargetResult:
        started = time.monotonic()
        res = self._fn(case, trial_idx)
        result = await res if inspect.isawaitable(res) else res
        if result.duration_ms > 0:
            return result
        elapsed = max(0, int((time.monotonic() - started) * 1000))
        return TargetResult(
            result.output, elapsed, result.input_tokens, result.output_tokens,
            result.cost_usd, result.error_type, result.details, result.cached,
        )


class SubprocessTarget:
    """Governed subprocess target gated by `PolicyBroker` and `run_process_tree`."""

    def __init__(self, config: SubprocessTargetConfig) -> None:
        if not config.argv:
            raise ValueError("SubprocessTargetConfig.argv must not be empty")
        self._config = config
        self._broker = PolicyBroker() if config.broker is None else config.broker

    async def invoke(self, case: EvalCaseSpec, trial_idx: int) -> TargetResult:
        argv = tuple(arg.replace("{input}", case.input) for arg in self._config.argv)
        target_paths = () if self._config.cwd is None else (str(self._config.cwd),)
        action = ToolAction(
            tool_name="eval.subprocess",
            effect=ToolEffect.EXEC,
            arguments={"argv": list(argv), "case_id": case.case_id, "trial": trial_idx},
            target_paths=target_paths,
        )
        decision = self._broker.decide(action, self._config.policy_ctx)
        if not decision.is_allowed:
            return TargetResult(
                EvalOutput(""), 0, error_type=f"{ERROR_TYPE_INFRA}:broker_denied",
                details={"rule_id": decision.rule_id, "reason": decision.reason},
            )
        proc = await run_process_tree(
            argv, cwd=self._config.cwd, timeout_seconds=self._config.timeout_seconds
        )
        err = (
            f"{ERROR_TYPE_INFRA}:timeout"
            if proc.timed_out
            else (None if proc.returncode == 0 else f"{ERROR_TYPE_INFRA}:subprocess_exit")
        )
        return TargetResult(
            EvalOutput(proc.stdout), proc.elapsed_ms, error_type=err,
            details={"stderr": proc.stderr, "returncode": proc.returncode},
        )


class LlmHttpTarget:
    """Eval target backed by an `LlmTransport` (e.g. `OpenAICompatibleTransport`)."""

    def __init__(self, transport: LlmTransport, config: LlmHttpTargetConfig) -> None:
        self._transport, self._config = transport, config

    async def invoke(self, case: EvalCaseSpec, trial_idx: int) -> TargetResult:
        del trial_idx
        msgs = [LlmMessage("user", case.input)]
        if self._config.system_prompt:
            msgs.insert(0, LlmMessage("system", self._config.system_prompt))
        req = LlmRequest(
            self._config.model, tuple(msgs), max_tokens=self._config.max_tokens,
            temperature=self._config.temperature,
        )
        started = time.monotonic()
        try:
            resp = await self._transport.complete(req)
        except (LlmTransportError, TimeoutError, OSError) as exc:
            elapsed = max(0, int((time.monotonic() - started) * 1000))
            return TargetResult(
                EvalOutput(""), elapsed, error_type=f"{ERROR_TYPE_INFRA}:transport",
                details={"error": str(exc)},
            )
        elapsed = max(0, int((time.monotonic() - started) * 1000))
        calls = tuple(ToolCallTrace(c.tool_name, dict(c.arguments)) for c in resp.tool_calls)
        return TargetResult(
            EvalOutput(resp.content, calls), elapsed, resp.input_tokens, resp.output_tokens,
            resp.cost_usd, details={"finish_reason": resp.finish_reason},
        )


def _cache_key(case: EvalCaseSpec, trial_idx: int, config: EvalRunConfig) -> str:
    return canonical_sha256({
        "case_id": case.case_id,
        "input": case.input,
        "model": config.model,
        "prompt_version": config.prompt_version,
        "trial_idx": trial_idx,
    })


def _read_cache(cache_dir: Path, key: str) -> TargetResult | None:
    path = cache_dir / f"{key}.json"
    if not path.exists():
        return None
    raw = json.loads(path.read_text(encoding="utf-8"))
    calls = tuple(
        ToolCallTrace(str(c["tool_name"]), dict(c.get("arguments", {})))
        for c in raw.get("tool_calls", [])
    )
    cost = None if raw.get("cost_usd") is None else Decimal(str(raw["cost_usd"]))
    return TargetResult(
        EvalOutput(str(raw.get("text", "")), calls), int(raw.get("duration_ms", 0)),
        int(raw.get("input_tokens", 0)), int(raw.get("output_tokens", 0)), cost,
        raw.get("error_type"), dict(raw.get("details", {})), cached=True,
    )


def _write_cache(cache_dir: Path, key: str, result: TargetResult) -> None:
    cache_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "text": result.output.text,
        "tool_calls": [
            {"tool_name": c.tool_name, "arguments": c.arguments} for c in result.output.tool_calls
        ],
        "duration_ms": result.duration_ms,
        "input_tokens": result.input_tokens,
        "output_tokens": result.output_tokens,
        "cost_usd": None if result.cost_usd is None else format(result.cost_usd, "f"),
        "error_type": result.error_type,
        "details": result.details,
    }
    (cache_dir / f"{key}.json").write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")


async def _run_one_trial(
    work: tuple[EvalCaseSpec, int, str],
    target: EvalTarget,
    config: EvalRunConfig,
    sem: asyncio.Semaphore,
) -> EvalCaseTrial:
    case, trial_idx, eval_run_id = work
    key = _cache_key(case, trial_idx, config) if config.cache_dir is not None else ""
    async with sem:
        res = _read_cache(config.cache_dir, key) if config.cache_dir is not None else None
        if res is None:
            try:
                res = await target.invoke(case, trial_idx)
            except Exception as exc:  # noqa: BLE001
                res = TargetResult(
                    EvalOutput(""), 0, error_type=f"{ERROR_TYPE_INFRA}:exception",
                    details={"error": f"{type(exc).__name__}: {exc}"},
                )
            if config.cache_dir is not None and res.error_type is None:
                _write_cache(config.cache_dir, key, res)
    if res.error_type is not None:
        return EvalCaseTrial(
            eval_run_id, case.case_id, trial_idx, False, 0.0, "error", res.duration_ms,
            res.input_tokens, res.output_tokens, res.cost_usd, res.error_type,
            {**res.details, "cached": res.cached},
        )
    spec = {**case.grader, "prompt": case.grader.get("prompt", case.input)}
    grade = await evaluate_grader(res.output, spec, expected=case.expected, judge=config.judge)
    return EvalCaseTrial(
        eval_run_id, case.case_id, trial_idx, grade.passed, grade.score, grade.verdict,
        res.duration_ms, res.input_tokens, res.output_tokens, res.cost_usd,
        None if grade.passed else ERROR_TYPE_CAPABILITY,
        {
            "grader": grade.grader_name,
            "rationale": grade.rationale,
            "grade_details": grade.details,
            "cached": res.cached,
            **res.details,
        },
    )


async def run_eval(
    dataset: EvalDataset,
    target: EvalTarget | TargetCallable,
    ledger: EvalLedger,
    config: EvalRunConfig | None = None,
) -> EvalRunSummary:
    """Execute dataset cases across k trials with bounded concurrency and persist atomically."""
    cfg = EvalRunConfig() if config is None else config
    if cfg.trials < 1 or cfg.concurrency < 1:
        raise ValueError("EvalRunConfig.trials and concurrency must be >= 1")
    adapter: EvalTarget = CallableTarget(target) if callable(target) else target
    run_id = cfg.eval_run_id or f"eval_{uuid.uuid4().hex[:12]}"
    started_at = utc_now()
    sem = asyncio.Semaphore(cfg.concurrency)
    jobs = [(case, i, run_id) for case in dataset.cases for i in range(cfg.trials)]
    trials = list(await asyncio.gather(*(_run_one_trial(job, adapter, cfg, sem) for job in jobs)))
    run_rec = EvalRunRecord(
        run_id, dataset.name, dataset.sha256, cfg.model, cfg.prompt_version,
        started_at, utc_now(),
        {"trials": cfg.trials, "concurrency": cfg.concurrency, **cfg.extra_config},
    )
    ledger.record_run(run_rec, trials)
    return ledger.summarize_run(run_id, k=cfg.trials)
