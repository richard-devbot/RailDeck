"""Mode B optional stdlib LLM StepExecutor with compaction and broker gating (Layer 4)."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import time
import urllib.error
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any, Literal, Protocol
from urllib.parse import urlsplit

from raildeck.contracts import ToolAction, ToolEffect
from raildeck.runtime.context.budgeter import ContextBudgetConfig, ContextBudgeter
from raildeck.runtime.context.compiler import CompiledContextPack, ContextCompiler
from raildeck.runtime.executors.errors import ClassifiedError, ErrorClass, classify_error
from raildeck.runtime.executors.guards import PeerAntiLoopGuard
from raildeck.runtime.worker import StepResult, ToolCallResult, ToolHandler, WorkerStepContext

_MAX_ERROR_BODY_BYTES = 32_768
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
_STDLIB_URLOPEN = urllib.request.urlopen
_BLOCKED_LLM_HOSTS = frozenset({
    "metadata", "metadata.goog", "metadata.google.internal",
    "metadata.azure.internal", "instance-data", "instance-data.ec2.internal",
})
_COMPACT_HEADER = "[compacted earlier turns]"
_PLAYBOOK_BLOCK_KINDS = frozenset(
    {"operating_standard", "core_role", "stage_playbook", "validator_rubric"}
)


@dataclass(frozen=True)
class LlmToolCall:
    """Single model-requested tool call."""

    call_id: str
    tool_name: str
    arguments: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class LlmMessage:
    """Provider-neutral chat message."""

    role: Literal["system", "user", "assistant", "tool"]
    content: str
    tool_calls: tuple[LlmToolCall, ...] = ()
    tool_call_id: str | None = None
    name: str | None = None

    def to_openai_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"role": self.role, "content": self.content}
        if self.tool_calls:
            out["tool_calls"] = [
                {
                    "id": tc.call_id,
                    "type": "function",
                    "function": {"name": tc.tool_name, "arguments": json.dumps(tc.arguments)},
                }
                for tc in self.tool_calls
            ]
        if self.tool_call_id is not None:
            out["tool_call_id"] = self.tool_call_id
        if self.name is not None:
            out["name"] = self.name
        return out


@dataclass(frozen=True)
class LlmToolSpec:
    """Registered tool declaration exposed to the LLM and bound to a broker-gated handler."""

    tool_name: str
    description: str
    effect: ToolEffect
    parameters_schema: dict[str, Any] = field(
        default_factory=lambda: {"type": "object", "properties": {}}
    )
    handler: ToolHandler | None = None

    def to_openai_dict(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.tool_name, "description": self.description,
                "parameters": self.parameters_schema,
            },
        }


@dataclass(frozen=True)
class LlmRequest:
    """Single chat completion request dispatched to an `LlmTransport`."""
    model: str
    messages: tuple[LlmMessage, ...]
    tools: tuple[LlmToolSpec, ...] = ()
    max_tokens: int | None = None
    temperature: float | None = None


@dataclass(frozen=True)
class LlmResponse:
    """Normalized response returned by an `LlmTransport`."""
    content: str
    tool_calls: tuple[LlmToolCall, ...] = ()
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: Decimal | None = None
    finish_reason: str = "stop"


class LlmTransport(Protocol):
    """Protocol implemented by stdlib HTTP or deterministic test LLM transports."""
    async def complete(self, request: LlmRequest) -> LlmResponse: ...


class LlmTransportError(RuntimeError):
    """HTTP transport error carrying status code, body, and headers for `classify_error`."""

    def __init__(
        self, message: str, *, status_code: int | None = None,
        body: str = "", headers: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code, self.body, self.headers = status_code, body, dict(headers or {})


@dataclass(frozen=True)
class OpenAIConfig:
    """Connection config for `OpenAICompatibleTransport` (OpenAI/Anthropic/Gemini/Ollama/vLLM)."""
    base_url: str
    api_key: str = ""
    timeout_seconds: float = 60.0
    extra_headers: tuple[tuple[str, str], ...] = ()


def _parse_openai_tool_calls(raw_calls: Any) -> tuple[LlmToolCall, ...]:
    if not isinstance(raw_calls, list):
        return ()
    parsed: list[LlmToolCall] = []
    for idx, item in enumerate(raw_calls):
        if not isinstance(item, Mapping) or not isinstance(fn := item.get("function"), Mapping):
            continue
        raw_args = fn.get("arguments", {})
        if isinstance(raw_args, str):
            try:
                loaded = json.loads(raw_args) if raw_args.strip() else {}
            except ValueError:
                loaded = {"raw": raw_args}
            args = loaded if isinstance(loaded, dict) else {"value": loaded}
        else:
            args = dict(raw_args) if isinstance(raw_args, Mapping) else {}
        cid = str(item.get("id") or f"call_{idx}")
        parsed.append(LlmToolCall(cid, str(fn.get("name", "")), args))
    return tuple(parsed)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block HTTP 3xx redirects so `Authorization: Bearer` tokens are never leaked."""

    def _block(self, *args: Any, **kwargs: Any) -> Any:
        code = int(args[2]) if len(args) > 2 else 302
        raise LlmTransportError(f"LLM HTTP redirect blocked (status={code})", status_code=code)

    redirect_request = http_error_301 = http_error_302 = _block
    http_error_303 = http_error_307 = http_error_308 = _block


def _is_loopback_host(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _validate_llm_base_url(base_url: str) -> str:
    raw = base_url.strip()
    if not raw or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError("LLM base_url is empty or contains control characters")
    parsed = urlsplit(raw)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported LLM endpoint scheme: {scheme!r}")
    if "\\" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise ValueError("LLM base_url must not contain credentials or backslashes")
    if not parsed.hostname:
        raise ValueError(f"LLM endpoint missing hostname: {base_url!r}")
    host = parsed.hostname.strip().rstrip(".").lower()
    if host in _BLOCKED_LLM_HOSTS or host in {"169.254.169.254", "fd00:ec2::254"}:
        raise ValueError(f"Blocked metadata LLM endpoint host: {host!r}")
    if scheme == "http" and not _is_loopback_host(host):
        raise ValueError(f"Insecure non-loopback HTTP LLM endpoint forbidden: {host!r}")
    return raw.rstrip("/")


def _read_bounded(resp: Any, limit: int) -> bytes:
    try:
        raw: bytes = resp.read(limit + 1)
    except TypeError:
        raw = resp.read()
    if len(raw) > limit:
        raise LlmTransportError(f"Provider response exceeded {limit} bytes")
    return raw


def _post_openai_sync(
    url: str, headers: dict[str, str], body_bytes: bytes, timeout_seconds: float
) -> dict[str, Any]:
    req = urllib.request.Request(url, data=body_bytes, headers=headers, method="POST")
    try:
        opener = (
            urllib.request.build_opener(_NoRedirectHandler()).open
            if urllib.request.urlopen is _STDLIB_URLOPEN
            else urllib.request.urlopen
        )
        with opener(req, timeout=timeout_seconds) as resp:  # noqa: S310
            raw = _read_bounded(resp, MAX_RESPONSE_BYTES)
    except urllib.error.HTTPError as exc:
        err_body = exc.read(_MAX_ERROR_BODY_BYTES).decode("utf-8", errors="replace")
        hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        raise LlmTransportError(
            f"HTTP {exc.code}: {exc.reason}", status_code=exc.code, body=err_body, headers=hdrs
        ) from exc
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise LlmTransportError("Provider response must be a JSON object")
    return data


class OpenAICompatibleTransport:
    """Zero-dep stdlib transport for OpenAI-compatible chat endpoints via `asyncio.to_thread`."""

    def __init__(self, config: OpenAIConfig) -> None:
        base = _validate_llm_base_url(config.base_url)
        self._config = config
        self._url = f"{base}/chat/completions"

    async def complete(self, request: LlmRequest) -> LlmResponse:
        """Send chat completion request off the event loop via `asyncio.to_thread`."""
        payload: dict[str, Any] = {
            "model": request.model,
            "messages": [m.to_openai_dict() for m in request.messages],
        }
        if request.tools:
            payload["tools"] = [t.to_openai_dict() for t in request.tools]
        if request.max_tokens is not None:
            payload["max_tokens"] = request.max_tokens
        if request.temperature is not None:
            payload["temperature"] = request.temperature
        headers = {"Content-Type": "application/json", **dict(self._config.extra_headers)}
        if self._config.api_key:
            headers["Authorization"] = f"Bearer {self._config.api_key}"
        body = json.dumps(payload).encode("utf-8")
        data = await asyncio.to_thread(
            _post_openai_sync, self._url, headers, body, self._config.timeout_seconds
        )
        choices = data.get("choices") or [{}]
        first = choices[0] if isinstance(choices[0], Mapping) else {}
        msg = first.get("message", {}) if isinstance(first.get("message"), Mapping) else {}
        usage = data.get("usage", {}) if isinstance(data.get("usage"), Mapping) else {}
        return LlmResponse(
            content=str(msg.get("content") or ""),
            tool_calls=_parse_openai_tool_calls(msg.get("tool_calls")),
            input_tokens=int(usage.get("prompt_tokens", 0)),
            output_tokens=int(usage.get("completion_tokens", 0)),
            cost_usd=None,
            finish_reason=str(first.get("finish_reason") or "stop"),
        )


def _message_chars(msg: LlmMessage) -> int:
    return len(msg.content) + sum(
        len(tc.tool_name) + len(json.dumps(tc.arguments)) for tc in msg.tool_calls
    )


def compact_messages(messages: Sequence[LlmMessage], max_chars: int) -> list[LlmMessage]:
    """Deterministically compact message history to fit `max_chars` without orphaning tool pairs."""
    if max_chars <= 0:
        raise ValueError("max_chars must be > 0")
    items = list(messages)
    if sum(_message_chars(m) for m in items) <= max_chars:
        return items

    idx = 0
    while idx < len(items) and items[idx].role == "system":
        idx += 1
    sys_budget = max(1, max_chars // 2)
    kept_sys: list[LlmMessage] = []
    used = 0
    for msg in items[:idx]:
        text = msg.content[: max(1, sys_budget - used)]
        kept_sys.append(LlmMessage(role="system", content=text))
        used += len(text)
        if used >= sys_budget:
            break

    rest, remaining = items[idx:], max(0, max_chars - used)
    stub = f"{_COMPACT_HEADER} ({len(rest)} prior messages summarized)"
    tail: list[LlmMessage] = []
    tail_chars = 0
    for msg in reversed(rest):
        cost = _message_chars(msg)
        if tail and tail_chars + cost + len(stub) > remaining:
            break
        if not tail and cost + len(stub) > remaining:
            avail = max(1, remaining - len(stub) - 1)
            tail.append(LlmMessage(role=msg.role, content=msg.content[-avail:]))
            tail_chars += avail
            break
        tail.append(msg)
        tail_chars += cost
    tail.reverse()
    while tail and tail[0].role == "tool":
        tail.pop(0)

    dropped = len(rest) - len(tail)
    if dropped > 0 and remaining > len(_COMPACT_HEADER):
        note = f"{_COMPACT_HEADER} ({dropped} messages dropped)"[: max(1, remaining - tail_chars)]
        return [*kept_sys, LlmMessage(role="user", content=note), *tail]
    return [*kept_sys, *tail]


@dataclass(frozen=True)
class LlmExecutorConfig:
    """Runtime settings for Mode B `LlmStepExecutor`."""

    model: str
    system_prompt: str = ""
    max_turns: int = 8
    max_compactions: int = 2
    compaction_max_chars: int = 12_000
    max_infra_retries: int = 2
    retry_base_delay_seconds: float = 0.01
    anti_loop_max_duplicates: int = 3
    anti_loop_window_seconds: float = 60.0
    budget_config: ContextBudgetConfig | None = None
    context_compiler: ContextCompiler | None = None


@dataclass
class _LoopTotals:
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: Decimal | None = None
    infra_retries: int = 0
    compactions: int = 0
    deduped_call_ids: list[str] = field(default_factory=list)
    seen_call_ids: set[str] = field(default_factory=set)
    compacted_refs: list[str] = field(default_factory=list)
    playbook_uris: tuple[str, ...] = ()
    context_pack_sha256: str = ""

    def add_usage(self, resp: LlmResponse) -> None:
        self.input_tokens += resp.input_tokens
        self.output_tokens += resp.output_tokens
        if resp.cost_usd is not None:
            self.cost_usd = (self.cost_usd or Decimal("0")) + resp.cost_usd


def _extract_targets(arguments: Mapping[str, Any]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    paths: list[str] = []
    hosts: list[str] = []
    for key in ("path", "file_path", "target_path"):
        if isinstance(val := arguments.get(key), str) and val:
            paths.append(val)
    for key in ("paths", "target_paths"):
        if isinstance(val := arguments.get(key), (list, tuple)):
            paths.extend(str(p) for p in val if p)
    for key in ("host", "target_host"):
        if isinstance(val := arguments.get(key), str) and val:
            hosts.append(val)
    if (
        isinstance(url_val := arguments.get("url"), str)
        and url_val
        and (host := urlsplit(url_val).hostname)
    ):
        hosts.append(host)
    return tuple(paths), tuple(hosts)


def _missing_tool_handler(action: ToolAction) -> dict[str, Any]:
    raise KeyError(f"No handler registered for tool '{action.tool_name}'")


def _build_task_prompt(
    ctx: WorkerStepContext, pack: CompiledContextPack | None = None
) -> str:
    lines = [
        f"Stage: {ctx.task.stage}",
        f"Role: {ctx.task.role.value}",
        f"Task: {ctx.redactor.redact(ctx.task.title)}",
        f"Workspace: {ctx.run.workspace_root}",
    ]
    if pack is not None:
        for block in pack.context_blocks:
            if block.kind not in _PLAYBOOK_BLOCK_KINDS and block.kind != "task_objective":
                lines.append(block.text)
    else:
        for msg in ctx.unread_messages:
            lines.append(f"Inbox [{msg.kind}] from {msg.sender}: {ctx.redactor.redact(msg.body)}")
    return "\n\n".join(lines)


def _tool_result_message(call_id: str, res: ToolCallResult) -> LlmMessage:
    body = {
        "ok": res.executed and res.error is None, "outcome": res.decision.outcome.value,
        "rule_id": res.decision.rule_id, "output": res.output, "error": res.error,
    }
    return LlmMessage(
        role="tool", tool_call_id=call_id, name=res.action.tool_name,
        content=json.dumps(body, sort_keys=True),
    )


class LlmStepExecutor:
    """Mode B multi-turn LLM StepExecutor with compaction, call-id dedup, and broker gating."""

    def __init__(
        self, transport: LlmTransport, config: LlmExecutorConfig, *,
        tools: Sequence[LlmToolSpec] = (), anti_loop: PeerAntiLoopGuard | None = None,
    ) -> None:
        self._transport, self._config = transport, config
        self._tools = tuple(tools)
        self._tool_map = {spec.tool_name: spec for spec in self._tools}
        self._anti_loop = anti_loop or PeerAntiLoopGuard(
            max_duplicates=config.anti_loop_max_duplicates,
            window_seconds=config.anti_loop_window_seconds,
        )

    def _result(
        self, ctx: WorkerStepContext, totals: _LoopTotals, t0: float,
        outcome: tuple[str, bool, str | None, bool, bool],
    ) -> StepResult:
        summary, succeeded, error, is_infra, requires_input = outcome
        return StepResult(
            summary=ctx.redactor.redact(summary), succeeded=succeeded,
            output={
                "model": self._config.model, "infra_retries": totals.infra_retries,
                "compactions": totals.compactions,
                "deduped_call_ids": list(totals.deduped_call_ids),
                "compacted_refs": list(totals.compacted_refs),
                "playbook_uris": list(totals.playbook_uris),
                "context_pack_sha256": totals.context_pack_sha256,
            },
            cost_usd=totals.cost_usd, input_tokens=totals.input_tokens,
            output_tokens=totals.output_tokens,
            agent_exec_ms=max(0, int((time.monotonic() - t0) * 1000)),
            error=None if error is None else ctx.redactor.redact(error),
            is_infra_failure=is_infra, requires_input=requires_input,
        )

    async def _call_with_recovery(
        self, messages: list[LlmMessage], totals: _LoopTotals
    ) -> tuple[LlmResponse | None, list[LlmMessage], ClassifiedError | None]:
        current = messages
        while True:
            req = LlmRequest(model=self._config.model, messages=tuple(current), tools=self._tools)
            try:
                return await self._transport.complete(req), current, None
            except Exception as exc:  # noqa: BLE001
                err = classify_error(exc)
                if err.error_class is ErrorClass.CANCELLED:
                    raise
                if err.requires_compaction and totals.compactions < self._config.max_compactions:
                    totals.compactions += 1
                    limit = max(128, self._config.compaction_max_chars // totals.compactions)
                    current = compact_messages(current, limit)
                    continue
                if err.retryable_infra and totals.infra_retries < self._config.max_infra_retries:
                    totals.infra_retries += 1
                    base = self._config.retry_base_delay_seconds
                    backoff = base * (2 ** (totals.infra_retries - 1))
                    delay = (
                        err.retry_after_ms / 1000.0 if err.retry_after_ms is not None else backoff
                    )
                    await asyncio.sleep(min(delay, 5.0))
                    continue
                return None, current, err

    def _dedupe_calls(
        self, raw_calls: tuple[LlmToolCall, ...], totals: _LoopTotals, turn: int
    ) -> list[LlmToolCall]:
        unique: list[LlmToolCall] = []
        for idx, tc in enumerate(raw_calls):
            cid = tc.call_id or f"call_{turn}_{idx}"
            if cid in totals.seen_call_ids:
                totals.deduped_call_ids.append(cid)
                continue
            totals.seen_call_ids.add(cid)
            unique.append(LlmToolCall(cid, tc.tool_name, dict(tc.arguments)))
        return unique

    async def _run_tool_turn(
        self, ctx: WorkerStepContext, calls: list[LlmToolCall], messages: list[LlmMessage]
    ) -> tuple[str | None, bool]:
        for tc in calls:
            verdict = self._anti_loop.record_call(ctx.task.task_id, tc.tool_name, tc.arguments)
            if not verdict.allowed:
                return verdict.reason, True
            spec = self._tool_map.get(tc.tool_name)
            paths, hosts = _extract_targets(tc.arguments)
            action = ToolAction(
                tool_name=tc.tool_name,
                effect=spec.effect if spec is not None else ToolEffect.EXEC,
                arguments=tc.arguments,
                target_paths=paths,
                target_hosts=hosts,
                call_id=tc.call_id,
            )
            handler = spec.handler if (spec and spec.handler) else _missing_tool_handler
            res = await ctx.invoke_tool(action, handler)
            messages.append(_tool_result_message(tc.call_id, res))
            if res.decision.requires_approval:
                return res.error or f"Approval required for '{tc.tool_name}'", True
            if ctx.breaker.is_tripped:
                return ctx.breaker.check().reason, True
        return None, False

    def _compile_step_context(
        self, ctx: WorkerStepContext, totals: _LoopTotals
    ) -> tuple[str, CompiledContextPack | None]:
        compiler = self._config.context_compiler or ContextCompiler(
            budget_config=self._config.budget_config
        )
        try:
            pack = compiler.compile_for_step(ctx)
        except Exception:  # noqa: BLE001
            fb = self._config.system_prompt or "You are a governed Raildeck worker."
            return fb, None
        totals.playbook_uris = pack.playbook_uris
        totals.context_pack_sha256 = pack.pack_sha256
        totals.compacted_refs.extend(r.evidence_id for r in pack.compacted_refs)
        sys_prompt = pack.system_prompt
        if self._config.system_prompt:
            sys_prompt = f"{sys_prompt}\n\n## Executor Addendum\n{self._config.system_prompt}"
        return sys_prompt, pack

    async def execute(self, ctx: WorkerStepContext) -> StepResult:
        """Run bounded multi-turn LLM loop gating every tool call through `ctx.invoke_tool`."""
        t0, totals = time.monotonic(), _LoopTotals()
        sys_prompt, pack = self._compile_step_context(ctx, totals)
        budgeter = ContextBudgeter(
            self._config.budget_config,
            evidence_store=getattr(ctx.deps, "evidence_store", None),
            run_id=ctx.run.run_id,
        )
        messages = [
            LlmMessage(role="system", content=sys_prompt),
            LlmMessage(role="user", content=_build_task_prompt(ctx, pack)),
        ]
        for turn in range(self._config.max_turns):
            resp, messages, err = await self._call_with_recovery(messages, totals)
            if err is not None or resp is None:
                c = err or ClassifiedError(ErrorClass.CONTENT_ERROR, False, False, None, "No resp")
                need_in = c.error_class in {ErrorClass.BILLING_QUOTA, ErrorClass.AUTH_ERROR}
                return self._result(
                    ctx, totals, t0, (c.message, False, c.message, c.retryable_infra, need_in)
                )
            totals.add_usage(resp)
            trip = ctx.record_usage(
                cost_usd=resp.cost_usd, tokens=resp.input_tokens + resp.output_tokens
            )
            if trip.tripped:
                return self._result(ctx, totals, t0, (trip.reason, False, trip.reason, False, True))
            if not resp.tool_calls:
                return self._result(ctx, totals, t0, (resp.content, True, None, False, False))

            unique = self._dedupe_calls(resp.tool_calls, totals, turn)
            messages.append(
                LlmMessage(role="assistant", content=resp.content, tool_calls=tuple(unique))
            )
            stop, need_in = await self._run_tool_turn(ctx, unique, messages)
            if stop is not None:
                return self._result(ctx, totals, t0, (stop, False, stop, False, need_in))
            comp = budgeter.compact_messages(messages)
            if comp.pressure == "compacted" and comp.compacted_refs:
                messages = list(comp.messages)
                totals.compactions += 1
                totals.compacted_refs.extend(r.evidence_id for r in comp.compacted_refs)

        return self._result(
            ctx, totals, t0, ("Exceeded max LLM turns", False, "max_turns_exceeded", False, False)
        )
