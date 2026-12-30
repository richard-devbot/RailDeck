"""Deterministic, trajectory/tool-call, and LLM-as-judge eval graders (Layer 4)."""

from __future__ import annotations

import inspect
import json
import math
import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from raildeck.runtime.executors._http_transport import (
    LlmMessage,
    LlmRequest,
    LlmResponse,
    LlmTransport,
)

TrajectoryMode = Literal["exact", "in_order", "any_order", "subset"]
JudgeScale = Literal["binary", "pointwise"]
JudgeCallable = Callable[[LlmRequest], Awaitable[LlmResponse] | LlmResponse]
_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL | re.IGNORECASE)


@dataclass(frozen=True)
class ToolCallTrace:
    tool_name: str
    arguments: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class EvalOutput:
    text: str
    tool_calls: tuple[ToolCallTrace, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class GradeResult:
    passed: bool
    score: float
    verdict: str
    grader_name: str
    rationale: str = ""
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ExpectedToolCall:
    tool_name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    exact_arguments: bool = False


@dataclass(frozen=True)
class TrajectorySpec:
    expected: tuple[ExpectedToolCall, ...]
    mode: TrajectoryMode = "exact"


@dataclass(frozen=True)
class RubricConfig:
    rubric: str
    model: str = "judge"
    scale: JudgeScale = "binary"
    max_score: float = 1.0
    pass_threshold: float = 0.5
    temperature: float = 0.0


@dataclass(frozen=True)
class JudgeInput:
    prompt: str
    response: str
    reference: str | None = None


@dataclass(frozen=True)
class PairwiseInput:
    prompt: str
    candidate_a: str
    candidate_b: str
    reference: str | None = None


@dataclass(frozen=True)
class PairwiseResult:
    winner: Literal["A", "B", "tie", "inconsistent"]
    consistent: bool
    ab_winner: str
    ba_winner: str
    ab_rationale: str
    ba_rationale: str


def grade_exact_match(
    output: str, expected: str, *, case_sensitive: bool = True, strip: bool = True
) -> GradeResult:
    """Grade exact string equality with optional whitespace stripping and case folding."""
    actual = output.strip() if strip else output
    target = expected.strip() if strip else expected
    if not case_sensitive:
        actual, target = actual.lower(), target.lower()
    ok = actual == target
    return GradeResult(
        ok, 1.0 if ok else 0.0, "pass" if ok else "fail", "exact_match",
        "" if ok else f"Expected {target!r}, got {actual!r}",
    )


def grade_contains(
    output: str, expected: str | Sequence[str], *, case_sensitive: bool = True
) -> GradeResult:
    """Grade presence of one or more required substrings."""
    needles = (expected,) if isinstance(expected, str) else tuple(expected)
    haystack = output if case_sensitive else output.lower()
    matched = [n for n in needles if (n if case_sensitive else n.lower()) in haystack]
    missing = [n for n in needles if n not in matched]
    ok = not missing
    score = (len(matched) / len(needles)) if needles else 1.0
    return GradeResult(
        ok, score, "pass" if ok else "fail", "contains",
        "" if ok else f"Missing substrings: {missing!r}",
        {"matched": matched, "missing": missing},
    )


def grade_regex(output: str, pattern: str, *, flags: int = 0) -> GradeResult:
    """Grade output against a regular expression."""
    match = re.search(pattern, output, flags)
    ok = match is not None
    return GradeResult(
        ok, 1.0 if ok else 0.0, "pass" if ok else "fail", "regex",
        "" if ok else f"Pattern {pattern!r} did not match output",
        {"matched_text": match.group(0) if match else None},
    )


def _call_matches(actual: ToolCallTrace, expected: ExpectedToolCall) -> bool:
    if actual.tool_name != expected.tool_name:
        return False
    if expected.exact_arguments:
        return actual.arguments == expected.arguments
    return all(
        k in actual.arguments and actual.arguments[k] == v for k, v in expected.arguments.items()
    )


def _max_bipartite_match(
    expected: Sequence[ExpectedToolCall], actual: Sequence[ToolCallTrace]
) -> int:
    adj = [[j for j, act in enumerate(actual) if _call_matches(act, exp)] for exp in expected]
    matched_actual: dict[int, int] = {}

    def _augment(exp_idx: int, seen: set[int]) -> bool:
        for act_idx in adj[exp_idx]:
            if act_idx in seen:
                continue
            seen.add(act_idx)
            owner = matched_actual.get(act_idx)
            if owner is None or _augment(owner, seen):
                matched_actual[act_idx] = exp_idx
                return True
        return False

    return sum(1 for i in range(len(expected)) if _augment(i, set()))


def _match_in_order(
    expected: Sequence[ExpectedToolCall], actual: Sequence[ToolCallTrace]
) -> int:
    cursor = matched = 0
    for exp in expected:
        while cursor < len(actual):
            hit = _call_matches(actual[cursor], exp)
            cursor += 1
            if hit:
                matched += 1
                break
    return matched


def grade_trajectory(actual: Sequence[ToolCallTrace], spec: TrajectorySpec) -> GradeResult:
    """Grade observed tool calls under exact, in_order, any_order, or subset semantics."""
    exp, total = spec.expected, len(spec.expected)
    if spec.mode == "exact":
        hits = sum(1 for a, e in zip(actual, exp, strict=False) if _call_matches(a, e))
        denom = max(len(actual), total)
        ok, score = (len(actual) == total and hits == total), (hits / denom if denom else 1.0)
    elif spec.mode == "in_order":
        hits = _match_in_order(exp, actual)
        ok, score = (hits == total), (hits / total if total else 1.0)
    elif spec.mode == "any_order":
        hits, denom = _max_bipartite_match(exp, actual), max(len(actual), total)
        ok, score = (len(actual) == total and hits == total), (hits / denom if denom else 1.0)
    elif spec.mode == "subset":
        hits = _max_bipartite_match(exp, actual)
        ok, score = (hits == total), (hits / total if total else 1.0)
    else:
        raise ValueError(f"Unsupported trajectory mode: {spec.mode!r}")
    rat = "" if ok else f"Matched {hits}/{total} expected tool calls (actual={len(actual)})"
    return GradeResult(
        ok, score, "pass" if ok else "fail", f"trajectory:{spec.mode}", rat,
        {"mode": spec.mode, "matched": hits, "expected": total, "actual": len(actual)},
    )


async def _invoke_judge(
    transport: LlmTransport | JudgeCallable, request: LlmRequest
) -> LlmResponse:
    if callable(transport):
        res = transport(request)
        return await res if inspect.isawaitable(res) else res
    return await transport.complete(request)


def _extract_json_object(raw: str) -> dict[str, Any]:
    text = raw.strip()
    fence = _JSON_FENCE_RE.search(text)
    if fence is not None:
        text = fence.group(1)
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end == -1 or end < start:
        raise ValueError("No JSON object found in judge response")
    loaded = json.loads(text[start : end + 1])
    if not isinstance(loaded, dict):
        raise ValueError("Judge response must decode to a JSON object")
    return loaded


def _build_rubric_messages(config: RubricConfig, item: JudgeInput) -> tuple[LlmMessage, ...]:
    scale_hint = (
        "score must be 0 or 1 and passed must be true/false"
        if config.scale == "binary"
        else f"score must be in [0, {config.max_score}] and passed must be true/false"
    )
    sys_msg = (
        "You are an impartial evaluation judge. Write your reasoning BEFORE your verdict. "
        'Respond ONLY with JSON: {"rationale": "<analysis>", "score": <number>, '
        f'"passed": <boolean>}}. ({scale_hint})'
    )
    ref = f"\n\nReference answer:\n{item.reference}" if item.reference else ""
    user_msg = (
        f"Rubric:\n{config.rubric}\n\nTask prompt:\n{item.prompt}{ref}"
        f"\n\nCandidate response:\n{item.response}"
    )
    return (LlmMessage("system", sys_msg), LlmMessage("user", user_msg))


class LlmJudgeGrader:
    """Rationale-first structured JSON LLM-as-judge grader with pluggable transport."""

    def __init__(self, transport: LlmTransport | JudgeCallable, config: RubricConfig) -> None:
        if config.max_score <= 0:
            raise ValueError("RubricConfig.max_score must be > 0")
        self._transport, self._config = transport, config

    async def grade(self, item: JudgeInput) -> GradeResult:
        """Score a candidate response via the configured rubric and transport."""
        req = LlmRequest(
            model=self._config.model,
            messages=_build_rubric_messages(self._config, item),
            temperature=self._config.temperature,
        )
        resp = await _invoke_judge(self._transport, req)
        try:
            payload = _extract_json_object(resp.content)
            rationale = str(payload.get("rationale", "")).strip()
            raw_score = float(payload["score"])
            if not math.isfinite(raw_score) or raw_score < 0 or raw_score > self._config.max_score:
                raise ValueError(f"Judge score out of range: {raw_score!r}")
            norm_score = raw_score / self._config.max_score
            raw_passed = payload.get("passed")
            passed = (
                bool(raw_passed)
                if isinstance(raw_passed, bool)
                else norm_score >= self._config.pass_threshold
            )
        except (KeyError, TypeError, ValueError) as exc:
            return GradeResult(
                False, 0.0, "fail", "llm_judge", f"Judge parse error: {exc}",
                {"raw_content": resp.content, "parse_error": str(exc)},
            )
        return GradeResult(
            passed, norm_score, "pass" if passed else "fail", "llm_judge", rationale,
            {
                "raw_score": raw_score,
                "max_score": self._config.max_score,
                "scale": self._config.scale,
                "judge_input_tokens": resp.input_tokens,
                "judge_output_tokens": resp.output_tokens,
            },
        )


def _pairwise_request(
    config: RubricConfig, item: PairwiseInput, *, swapped: bool
) -> LlmRequest:
    first, second = (
        (item.candidate_b, item.candidate_a) if swapped else (item.candidate_a, item.candidate_b)
    )
    ref = f"\n\nReference answer:\n{item.reference}" if item.reference else ""
    sys_msg = (
        "You are an impartial pairwise evaluation judge. Write rationale BEFORE choosing winner. "
        'Respond ONLY with JSON: {"rationale": "<analysis>", "winner": "A"|"B"|"tie"}.'
    )
    user_msg = (
        f"Rubric:\n{config.rubric}\n\nTask prompt:\n{item.prompt}{ref}\n\n"
        f"Response A:\n{first}\n\nResponse B:\n{second}"
    )
    return LlmRequest(
        model=config.model,
        messages=(LlmMessage("system", sys_msg), LlmMessage("user", user_msg)),
        temperature=config.temperature,
    )


def _parse_winner(content: str) -> tuple[str, str]:
    payload = _extract_json_object(content)
    raw = str(payload.get("winner", "")).strip()
    winner = raw.upper() if raw.upper() in {"A", "B"} else ("tie" if raw.lower() == "tie" else "")
    if not winner:
        raise ValueError(f"Invalid pairwise winner: {raw!r}")
    return winner, str(payload.get("rationale", "")).strip()


async def judge_pairwise_swap(
    transport: LlmTransport | JudgeCallable, config: RubricConfig, item: PairwiseInput
) -> PairwiseResult:
    """Compare candidate A vs B in both AB and BA orders to detect position bias."""
    ab_resp = await _invoke_judge(transport, _pairwise_request(config, item, swapped=False))
    ba_resp = await _invoke_judge(transport, _pairwise_request(config, item, swapped=True))
    ab_raw, ab_rat = _parse_winner(ab_resp.content)
    ba_raw, ba_rat = _parse_winner(ba_resp.content)
    ba_mapped = {"A": "B", "B": "A", "tie": "tie"}[ba_raw]
    if ab_raw == ba_mapped:
        winner: Literal["A", "B", "tie", "inconsistent"] = ab_raw  # type: ignore[assignment]
        return PairwiseResult(winner, True, ab_raw, ba_mapped, ab_rat, ba_rat)
    return PairwiseResult("inconsistent", False, ab_raw, ba_mapped, ab_rat, ba_rat)


def _parse_expected_calls(raw_calls: Sequence[Mapping[str, Any]]) -> tuple[ExpectedToolCall, ...]:
    return tuple(
        ExpectedToolCall(
            str(e["tool_name"]), dict(e.get("arguments", {})), bool(e.get("exact_arguments", False))
        )
        for e in raw_calls
    )


async def evaluate_grader(
    output: EvalOutput,
    spec: Mapping[str, Any],
    *,
    expected: Any = None,
    judge: LlmJudgeGrader | None = None,
) -> GradeResult:
    """Dispatch a declarative dataset grader specification onto `output`."""
    kind = str(spec.get("type", "exact_match"))
    if kind == "exact_match":
        target = str(spec.get("expected", "" if expected is None else expected))
        return grade_exact_match(
            output.text, target,
            case_sensitive=bool(spec.get("case_sensitive", True)),
            strip=bool(spec.get("strip", True)),
        )
    if kind == "contains":
        raw = spec.get("expected", expected)
        seq: str | Sequence[str] = (
            [str(x) for x in raw] if isinstance(raw, list) else str(raw or "")
        )
        cs = bool(spec.get("case_sensitive", True))
        return grade_contains(output.text, seq, case_sensitive=cs)
    if kind == "regex":
        pat = str(spec.get("pattern", spec.get("expected", expected or "")))
        return grade_regex(output.text, pat)
    if kind == "trajectory":
        mode: TrajectoryMode = spec.get("mode", "exact")
        return grade_trajectory(
            output.tool_calls,
            TrajectorySpec(_parse_expected_calls(spec.get("expected", expected or [])), mode),
        )
    if kind == "llm_judge":
        if judge is None:
            raise ValueError("Dataset case requires 'llm_judge' grader but no judge was provided")
        ref = None if expected is None else str(expected)
        return await judge.grade(JudgeInput(str(spec.get("prompt", "")), output.text, ref))
    raise ValueError(f"Unsupported grader type: {kind!r}")
