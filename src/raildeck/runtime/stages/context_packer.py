"""Bounded deterministic StageContext packer and scoped paged evidence reader (Layer 4)."""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from raildeck.contracts import (
    RDK_AGENT_RESULT_BUDGET_BYTES,
    AgentRole,
    DeliveryPage,
    EvidenceRecord,
    Task,
    canonical_json_bytes,
)
from raildeck.kernel.delivery import DeliveryBudgeter
from raildeck.kernel.evidence import EvidenceStore
from raildeck.runtime.context.budgeter import ContextItem
from raildeck.runtime.context.compiler import (
    CompiledContextPack,
    ContextCompiler,
    ContextCompileRequest,
)

_RUBRIC_TOKENS = ("rubric", "grading_rubric", "hidden_tests", "validator_rubric")
_RUBRIC_KEYS = frozenset(
    {"rubric", "validator_rubric", "grading_rubric", "hidden_tests", "hidden_rubric"}
)


class EvidenceScopeError(PermissionError):
    """Raised when a stage attempts to read evidence outside its allowed ancestor manifest."""


@dataclass(frozen=True)
class StageContext:
    """Bounded deterministic context envelope handed to a stage executor."""

    run_id: str
    stage: str
    role: AgentRole
    ancestor_stages: tuple[str, ...]
    allowed_evidence_ids: frozenset[str]
    artifacts: tuple[dict[str, Any], ...]
    delivery_page: DeliveryPage
    total_bytes: int
    truncated: bool
    compiled_pack: CompiledContextPack | None = None


def _is_validator_rubric_record(record: EvidenceRecord) -> bool:
    """Detect validator rubric records that MUST NOT leak into builder context (#483)."""
    haystack = " ".join(
        (
            record.predicate_type.lower(),
            record.provider.lower(),
            record.operation.lower(),
            str(record.subject.get("kind", "")).lower(),
            str(record.subject.get("visibility", "")).lower(),
        )
    )
    if any(token in haystack for token in _RUBRIC_TOKENS):
        return True
    if str(record.subject.get("visibility", "")).lower() == "validator_only":
        return True
    return str(record.subject.get("role", "")).lower() == AgentRole.VALIDATOR.value


def _sanitize_for_builder(value: Any) -> Any:
    """Strip any nested rubric keys from a record payload handed to a builder."""
    if isinstance(value, dict):
        return {
            str(k): _sanitize_for_builder(v)
            for k, v in value.items()
            if str(k).lower() not in _RUBRIC_KEYS
        }
    if isinstance(value, list):
        return [_sanitize_for_builder(item) for item in value]
    return value


def _record_summary(record: EvidenceRecord, role: AgentRole) -> dict[str, Any]:
    result_payload = (
        _sanitize_for_builder(record.normalized_result)
        if role is AgentRole.BUILDER
        else record.normalized_result
    )
    return {
        "evidence_id": record.evidence_id,
        "stage": str(record.subject.get("stage", "")),
        "task_id": str(record.subject.get("task_id", "")),
        "predicate_type": record.predicate_type,
        "operation": record.operation,
        "normalized_result": result_payload,
    }


def _artifacts_to_context_items(artifacts: Sequence[dict[str, Any]]) -> tuple[ContextItem, ...]:
    return tuple(
        ContextItem(
            key=f"ancestor:{art['evidence_id']}",
            kind="prior_turn",
            text=json.dumps(art, sort_keys=True),
            pinned=False,
        )
        for art in artifacts
    )


class StageContextPacker:
    """Packs bounded ancestor evidence for a stage and enforces scoped paged reads (#90)."""

    def __init__(
        self,
        evidence_store: EvidenceStore,
        delivery: DeliveryBudgeter,
        *,
        compiler: ContextCompiler | None = None,
    ) -> None:
        self._store = evidence_store
        self._delivery = delivery
        self._compiler = compiler

    def _compile_pack(
        self,
        task: Task,
        artifacts: Sequence[dict[str, Any]],
        compiler: ContextCompiler,
    ) -> CompiledContextPack:
        req = ContextCompileRequest(
            run_id=task.run_id,
            task_id=task.task_id,
            stage_id=task.stage,
            role=task.role,
            task_objective=task.title,
            extra_items=_artifacts_to_context_items(artifacts),
        )
        return compiler.compile_request(req, evidence_store=self._store)

    def pack(
        self,
        task: Task,
        ancestor_evidence_ids: Sequence[str],
        *,
        ancestor_stages: Sequence[str] = (),
        budget_bytes: int | None = None,
    ) -> StageContext:
        """Pack bounded deterministic `StageContext` strictly from sealed ancestor records."""
        effective_budget = min(
            self._delivery.default_budget_bytes if budget_bytes is None else budget_bytes,
            RDK_AGENT_RESULT_BUDGET_BYTES,
        )
        ordered_ids = sorted(set(ancestor_evidence_ids))
        kept_ids: list[str] = []
        artifacts: list[dict[str, Any]] = []
        for eid in ordered_ids:
            record = self._store.get_record(eid)
            rec_run = record.subject.get("run_id")
            if rec_run is not None and str(rec_run) != task.run_id:
                continue
            if task.role is AgentRole.BUILDER and _is_validator_rubric_record(record):
                continue
            kept_ids.append(record.evidence_id)
            artifacts.append(_record_summary(record, task.role))

        ordered_stages = tuple(dict.fromkeys(ancestor_stages))
        payload: dict[str, Any] = {
            "run_id": task.run_id,
            "task_id": task.task_id,
            "stage": task.stage,
            "role": task.role.value,
            "ancestor_stages": list(ordered_stages),
            "allowed_evidence_ids": kept_ids,
            "artifacts": artifacts,
        }
        page = self._delivery.deliver(payload, budget_bytes=effective_budget, run_id=task.run_id)
        wire_bytes = len(canonical_json_bytes(page.model_dump(mode="json")))
        compiled = (
            self._compile_pack(task, artifacts, self._compiler)
            if self._compiler is not None
            else None
        )
        return StageContext(
            run_id=task.run_id,
            stage=task.stage,
            role=task.role,
            ancestor_stages=ordered_stages,
            allowed_evidence_ids=frozenset(kept_ids),
            artifacts=tuple(artifacts),
            delivery_page=page,
            total_bytes=wire_bytes,
            truncated=page.truncated,
            compiled_pack=compiled,
        )

    def pack_compiled(
        self,
        task: Task,
        ancestor_evidence_ids: Sequence[str],
        *,
        ancestor_stages: Sequence[str] = (),
        compiler: ContextCompiler | None = None,
    ) -> StageContext:
        """Pack bounded `StageContext` with a JIT `CompiledContextPack` attached."""
        base = self.pack(task, ancestor_evidence_ids, ancestor_stages=ancestor_stages)
        if base.compiled_pack is not None and compiler is None:
            return base
        active = compiler or self._compiler or ContextCompiler(evidence_store=self._store)
        compiled = self._compile_pack(task, base.artifacts, active)
        return StageContext(
            base.run_id, base.stage, base.role, base.ancestor_stages, base.allowed_evidence_ids,
            base.artifacts, base.delivery_page, base.total_bytes, base.truncated, compiled,
        )

    def inspect_evidence_view(
        self,
        evidence_id: str,
        *,
        allowed_ids: frozenset[str],
        offset: int = 0,
        limit: int = 16_384,
    ) -> DeliveryPage:
        """Scoped paged evidence reader refusing digests outside the ancestor manifest (#90)."""
        if evidence_id not in allowed_ids:
            raise EvidenceScopeError(
                f"Evidence {evidence_id!r} is outside this stage's allowed ancestor manifest",
            )
        bounded_limit = max(1, min(limit, RDK_AGENT_RESULT_BUDGET_BYTES))
        return self._delivery.inspect_evidence_view(
            evidence_id,
            offset=offset,
            limit=bounded_limit,
        )

    def read_evidence(
        self,
        evidence_id: str,
        *,
        allowed_ids: frozenset[str],
        offset: int = 0,
        limit: int = 16_384,
    ) -> DeliveryPage:
        """Backwards-compatible alias for `inspect_evidence_view`."""
        return self.inspect_evidence_view(
            evidence_id,
            allowed_ids=allowed_ids,
            offset=offset,
            limit=limit,
        )
