"""Pure-stdlib token budgeter and progressive evidence-backed context compactor (Layer 4)."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, Protocol, cast

from raildeck.contracts import EvidenceRef, sha256_hex
from raildeck.kernel.evidence import EvidenceStore

PressureLevel = Literal["normal", "warn", "compacted"]

PINNED_INVARIANT_KINDS: frozenset[str] = frozenset({
    "operating_standard", "core_role", "stage_playbook", "validator_rubric",
    "task_objective", "constraints", "dor_decisions", "gate_digest",
})
EVICTABLE_PRIORITY_KINDS: frozenset[str] = frozenset({"tool_output", "log", "prior_turn"})
SECONDARY_EVICTION_KINDS: frozenset[str] = frozenset(
    {"domain_skill", "cognitive_lens", "advisory_okf"}
)
_COMPACTED_PREFIX = "[COMPACTED -> sha256:"


class ChatMessageLike(Protocol):
    """Structural protocol for chat messages compacted by `ContextBudgeter.compact_messages`."""

    @property
    def role(self) -> str: ...
    @property
    def content(self) -> str: ...
    @property
    def tool_calls(self) -> tuple[Any, ...]: ...
    @property
    def name(self) -> str | None: ...


def estimate_tokens(text: str) -> int:
    """Deterministic stdlib token estimator calibrated via char and word bounds."""
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4, (len(text.split()) * 4 + 2) // 3)


def _estimate_message_tokens(msg: ChatMessageLike) -> int:
    total = estimate_tokens(msg.content) + 4
    for tc in msg.tool_calls:
        name = getattr(tc, "tool_name", "")
        args = getattr(tc, "arguments", {})
        args_json = json.dumps(args, sort_keys=True) if isinstance(args, Mapping) else str(args)
        total += estimate_tokens(f"{name}:{args_json}")
    return total


@dataclass(frozen=True)
class ContextBudgetConfig:
    """Window and progressive compaction thresholds for prompt assembly."""

    max_window_tokens: int = 128_000
    warn_ratio: float = 0.70
    compact_ratio: float = 0.85
    max_item_tokens: int = 8_000

    def __post_init__(self) -> None:
        if self.max_window_tokens <= 0:
            raise ValueError("max_window_tokens must be > 0")
        if not (0.0 < self.warn_ratio < self.compact_ratio <= 1.0):
            raise ValueError("Require 0 < warn_ratio < compact_ratio <= 1.0")
        if self.max_item_tokens <= 0:
            raise ValueError("max_item_tokens must be > 0")

    @property
    def warn_threshold(self) -> int:
        return int(self.max_window_tokens * self.warn_ratio)

    @property
    def compact_threshold(self) -> int:
        return int(self.max_window_tokens * self.compact_ratio)


@dataclass(frozen=True)
class ContextItem:
    """Structured context block tracked by `ContextBudgeter`."""

    key: str
    kind: str
    text: str
    pinned: bool = False
    evidence_ref: EvidenceRef | None = None
    tokens: int = 0

    def __post_init__(self) -> None:
        if self.tokens <= 0 and self.text:
            object.__setattr__(self, "tokens", estimate_tokens(self.text))


@dataclass(frozen=True)
class CompactionResult:
    """Outcome of applying `ContextBudgeter` over structured `ContextItem` blocks."""

    items: tuple[ContextItem, ...]
    total_tokens: int
    original_tokens: int
    pressure: PressureLevel
    compacted_refs: tuple[EvidenceRef, ...] = ()
    compacted_keys: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class MessageCompactionResult[M]:
    """Outcome of compacting a multi-turn LLM message list."""

    messages: tuple[M, ...]
    total_tokens: int
    original_tokens: int
    pressure: PressureLevel
    compacted_refs: tuple[EvidenceRef, ...] = ()
    warnings: tuple[str, ...] = ()


def _preview_stub(text: str, meta: dict[str, str]) -> tuple[bytes, str, str, int]:
    raw_bytes = text.encode("utf-8")
    digest = sha256_hex(raw_bytes)
    uri_hint = f" | uri={meta['uri']}" if meta.get("uri") else ""
    stub = (
        f"{_COMPACTED_PREFIX}{digest} | {len(raw_bytes)}B"
        f"{uri_hint} | use get_evidence/inspect_evidence_view]"
    )
    return raw_bytes, digest, stub, estimate_tokens(stub)


def _persist_stub_evidence(
    payload: tuple[bytes, str, dict[str, str]],
    evidence_store: EvidenceStore | None,
    run_id: str | None,
) -> EvidenceRef:
    raw_bytes, digest, meta = payload
    if evidence_store is not None:
        evidence_id = evidence_store.put_bytes(
            raw_bytes, run_id=run_id, metadata={"kind": "compacted_context", **meta}
        )
    else:
        evidence_id = f"ev_{digest}"
    return EvidenceRef(kind="retained-evidence", evidence_id=evidence_id)


def _item_meta(item: ContextItem) -> dict[str, str]:
    meta = {"key": item.key, "item_kind": item.kind}
    if item.kind in {"cognitive_lens", "domain_skill"} and "[raildeck://" in item.text:
        start = item.text.index("[raildeck://") + 1
        end = item.text.find("]", start)
        if end > start:
            meta["uri"] = item.text[start:end]
    return meta


def _eviction_order(items: Sequence[ContextItem]) -> list[int]:
    primary: list[int] = []
    secondary: list[int] = []
    tertiary: list[int] = []
    for idx, item in enumerate(items):
        if item.pinned or item.text.startswith(_COMPACTED_PREFIX):
            continue
        if item.kind in EVICTABLE_PRIORITY_KINDS:
            primary.append(idx)
        elif item.kind in SECONDARY_EVICTION_KINDS:
            secondary.append(idx)
        else:
            tertiary.append(idx)
    return primary + secondary + tertiary


def compact_items(
    items: Sequence[ContextItem],
    config: ContextBudgetConfig | None = None,
    evidence_store: EvidenceStore | None = None,
    *,
    run_id: str | None = None,
) -> CompactionResult:
    """Evaluate budget pressure and progressively compact oldest non-pinned items."""
    cfg = config if config is not None else ContextBudgetConfig()
    working = list(items)
    original_tokens = sum(item.tokens for item in working)
    ratio = original_tokens / cfg.max_window_tokens
    over_compact_band = ratio >= cfg.compact_ratio

    current_tokens = original_tokens
    compacted_refs: list[EvidenceRef] = []
    compacted_keys: list[str] = []
    for idx in _eviction_order(working):
        item = working[idx]
        need_pressure_evict = over_compact_band and current_tokens >= cfg.compact_threshold
        if not need_pressure_evict and item.tokens <= cfg.max_item_tokens:
            continue
        meta = _item_meta(item)
        raw_bytes, digest, stub, stub_tokens = _preview_stub(item.text, meta)
        if stub_tokens >= item.tokens:
            continue
        ref = _persist_stub_evidence((raw_bytes, digest, meta), evidence_store, run_id)
        replacement = ContextItem(
            key=item.key, kind="compacted_stub", text=stub,
            pinned=False, evidence_ref=ref, tokens=stub_tokens,
        )
        current_tokens = current_tokens - item.tokens + replacement.tokens
        working[idx] = replacement
        compacted_refs.append(ref)
        compacted_keys.append(item.key)

    if not over_compact_band and not compacted_refs:
        if ratio < cfg.warn_ratio:
            return CompactionResult(tuple(working), original_tokens, original_tokens, "normal")
        warn = (
            f"Context pressure warning: {original_tokens}/{cfg.max_window_tokens} tokens "
            f"({ratio:.1%} >= {cfg.warn_ratio:.0%})"
        )
        return CompactionResult(
            tuple(working), original_tokens, original_tokens, "warn", warnings=(warn,)
        )

    warnings = (
        ("Pinned invariants alone reach or exceed compact_ratio; preserved without dropping",)
        if current_tokens >= cfg.compact_threshold
        else ()
    )
    return CompactionResult(
        tuple(working), current_tokens, original_tokens, "compacted",
        tuple(compacted_refs), tuple(compacted_keys), warnings,
    )


def _message_eviction_order(messages: Sequence[ChatMessageLike]) -> list[int]:
    pinned: set[int] = set()
    first_user_seen = False
    for idx, msg in enumerate(messages):
        if msg.role == "system":
            pinned.add(idx)
        elif msg.role == "user" and not first_user_seen:
            pinned.add(idx)
            first_user_seen = True

    last_idx = len(messages) - 1
    tool_idxs: list[int] = []
    other_idxs: list[int] = []
    last_tool: list[int] = []
    for idx, msg in enumerate(messages):
        if idx in pinned or not msg.content or msg.content.startswith(_COMPACTED_PREFIX):
            continue
        if idx == last_idx:
            if msg.role == "tool":
                last_tool.append(idx)
            continue
        (tool_idxs if msg.role == "tool" else other_idxs).append(idx)
    return tool_idxs + last_tool + other_idxs


class ContextBudgeter:
    """Stateful helper bundling `ContextBudgetConfig` with evidence-backed compaction."""

    def __init__(
        self,
        config: ContextBudgetConfig | None = None,
        *,
        evidence_store: EvidenceStore | None = None,
        run_id: str | None = None,
    ) -> None:
        self._config = config if config is not None else ContextBudgetConfig()
        self._evidence_store = evidence_store
        self._run_id = run_id

    @property
    def config(self) -> ContextBudgetConfig:
        return self._config

    def evaluate_pressure(self, total_tokens: int) -> PressureLevel:
        """Return `normal`, `warn`, or `compacted` for a given token count."""
        ratio = total_tokens / self._config.max_window_tokens
        if ratio < self._config.warn_ratio:
            return "normal"
        if ratio < self._config.compact_ratio:
            return "warn"
        return "compacted"

    def compact_items(
        self,
        items: Sequence[ContextItem],
        *,
        evidence_store: EvidenceStore | None = None,
        run_id: str | None = None,
    ) -> CompactionResult:
        """Compact structured `ContextItem` blocks under this budgeter's config."""
        store = evidence_store if evidence_store is not None else self._evidence_store
        effective_run = run_id if run_id is not None else self._run_id
        return compact_items(items, self._config, store, run_id=effective_run)

    def compact_messages[M: ChatMessageLike](
        self,
        messages: Sequence[M],
        *,
        evidence_store: EvidenceStore | None = None,
        run_id: str | None = None,
    ) -> MessageCompactionResult[M]:
        """Compact multi-turn messages in place while preserving system prompt and tool pairs."""
        working = list(messages)
        original_tokens = sum(_estimate_message_tokens(m) for m in working)
        pressure = self.evaluate_pressure(original_tokens)
        over_compact_band = pressure == "compacted"

        store = evidence_store if evidence_store is not None else self._evidence_store
        effective_run = run_id if run_id is not None else self._run_id
        current_tokens = original_tokens
        refs: list[EvidenceRef] = []
        for idx in _message_eviction_order(working):
            msg = working[idx]
            old_tokens = _estimate_message_tokens(msg)
            need_pressure_evict = (
                over_compact_band and current_tokens >= self._config.compact_threshold
            )
            if not need_pressure_evict and old_tokens <= self._config.max_item_tokens:
                continue
            meta = {"message_index": str(idx), "role": msg.role, "tool": msg.name or ""}
            raw_bytes, digest, stub, _ = _preview_stub(msg.content, meta)
            replaced = cast(M, dataclasses.replace(cast(Any, msg), content=stub))
            new_tokens = _estimate_message_tokens(replaced)
            if new_tokens >= old_tokens:
                continue
            ref = _persist_stub_evidence((raw_bytes, digest, meta), store, effective_run)
            current_tokens = current_tokens - old_tokens + new_tokens
            working[idx] = replaced
            refs.append(ref)

        if not over_compact_band and not refs:
            if pressure == "normal":
                return MessageCompactionResult(
                    tuple(working), original_tokens, original_tokens, "normal"
                )
            warn = (
                f"Message history pressure warning: {original_tokens}/"
                f"{self._config.max_window_tokens} tokens"
            )
            return MessageCompactionResult(
                tuple(working), original_tokens, original_tokens, "warn", warnings=(warn,)
            )

        warnings = (
            ("Pinned messages exceed compact_ratio after evicting prior turns",)
            if current_tokens >= self._config.compact_threshold
            else ()
        )
        return MessageCompactionResult(
            tuple(working), current_tokens, original_tokens, "compacted", tuple(refs), warnings
        )
