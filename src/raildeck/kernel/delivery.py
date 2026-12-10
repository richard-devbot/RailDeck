"""Admission limits vs. 32 KiB never-refuse DeliveryBudgeter and evidence paging."""

from __future__ import annotations

from typing import Any

from raildeck.contracts import (
    DEFAULT_LIMIT_REGISTRY,
    DeliveryCursor,
    DeliveryPage,
    ResourceConstraintError,
    canonical_json_bytes,
)
from raildeck.kernel.evidence import EvidenceStore

_ENVELOPE_RESERVE_BYTES = 512


def enforce_admission_limit(
    budget_name: str,
    required_value: int,
    *,
    call_value: int | None = None,
    runtime_value: int | None = None,
) -> int:
    """Enforce a registered admission limit, raising ResourceConstraintError with details.limit."""
    budget = DEFAULT_LIMIT_REGISTRY.get(budget_name)
    effective = budget.resolve(call_value=call_value, runtime_value=runtime_value)
    if required_value > effective:
        details = budget.to_limit_details(
            effective_value=effective,
            required_value=required_value,
            applies_at="next_call",
        )
        raise ResourceConstraintError(
            f"Admission limit '{budget.name}' exceeded: required {required_value} {budget.unit}, "
            f"effective limit {effective} {budget.unit}",
            limit=details,
        )
    return effective


def _slice_utf8_prefix(data: bytes, start: int, byte_cap: int) -> tuple[bytes, str, int]:
    """Slice up to `byte_cap` bytes starting at `start` without splitting a UTF-8 character."""
    if byte_cap <= 0 or start >= len(data):
        return b"", "", min(start, len(data))
    end = min(len(data), start + byte_cap)
    if end < len(data):
        # Back up over trailing UTF-8 continuation bytes (10xxxxxx) to land on char start.
        backup = 0
        while end > start and (data[end] & 0xC0) == 0x80 and backup < 4:
            end -= 1
            backup += 1
        if end == start:
            end = min(len(data), start + byte_cap)
    chunk = data[start:end]
    return chunk, chunk.decode("utf-8", errors="replace"), end


def _payload_to_bytes(payload: dict[str, Any] | str | bytes) -> bytes:
    if isinstance(payload, bytes):
        return payload
    if isinstance(payload, str):
        return payload.encode("utf-8")
    return canonical_json_bytes(payload)


def _page_wire_size(page: DeliveryPage) -> int:
    return len(canonical_json_bytes(page.model_dump(mode="json")))


class DeliveryBudgeter:
    """Never-refuse 32 KiB delivery budgeter with full evidence retention and cursor paging."""

    def __init__(
        self,
        evidence_store: EvidenceStore,
        *,
        default_budget_bytes: int | None = None,
    ) -> None:
        self._store = evidence_store
        self._budget_spec = DEFAULT_LIMIT_REGISTRY.get("agent_result_budget_bytes")
        self._default_budget_bytes = self._budget_spec.resolve(call_value=default_budget_bytes)

    @property
    def default_budget_bytes(self) -> int:
        """Return the configured default delivery byte budget (default 32,768 B)."""
        return self._default_budget_bytes

    def _resolve_budget(self, budget_bytes: int | None) -> int:
        return self._budget_spec.resolve(
            call_value=budget_bytes,
            runtime_value=self._default_budget_bytes,
        )

    def _fit_truncated_page(
        self,
        raw: bytes,
        evidence_id: str,
        budget: int,
        *,
        base_fields: dict[str, Any] | None = None,
    ) -> DeliveryPage:
        """Build a truncated DeliveryPage strictly fitting inside `budget` UTF-8 bytes."""
        resource_link = f"raildeck://evidence/{evidence_id}"
        base = dict(base_fields) if base_fields is not None else {}
        base_bytes = len(canonical_json_bytes(base))
        candidate_cap = max(0, budget - base_bytes - _ENVELOPE_RESERVE_BYTES)

        for _ in range(8):
            chunk, preview, next_offset = _slice_utf8_prefix(raw, 0, candidate_cap)
            page_limit = max(1, min(candidate_cap, budget - _ENVELOPE_RESERVE_BYTES))
            content: dict[str, Any] = {
                **base,
                "preview": preview,
                "offset": 0,
                "next_offset": next_offset,
                "total_bytes": len(raw),
                "has_more": next_offset < len(raw),
            }
            cursor = (
                DeliveryCursor(
                    tool="inspect_evidence_view",
                    args={
                        "evidence_id": evidence_id,
                        "offset": next_offset,
                        "limit": page_limit,
                    },
                )
                if next_offset < len(raw)
                else None
            )
            page = DeliveryPage(
                structured_content=content,
                evidence_id=evidence_id,
                truncated=True,
                byte_length=len(chunk),
                budget_bytes=budget,
                next_cursor=cursor,
                resource_link=resource_link,
            )
            wire_size = _page_wire_size(page)
            if wire_size <= budget or candidate_cap == 0:
                return page
            overshoot = wire_size - budget
            candidate_cap = max(0, candidate_cap - overshoot - 64)
        return page

    def deliver(
        self,
        payload: dict[str, Any] | str | bytes,
        *,
        budget_bytes: int | None = None,
        run_id: str | None = None,
    ) -> DeliveryPage:
        """Retain complete payload in EvidenceStore and return a <=budget DeliveryPage."""
        budget = self._resolve_budget(budget_bytes)
        raw = _payload_to_bytes(payload)
        evidence_id = self._store.put_bytes(raw, run_id=run_id)
        resource_link = f"raildeck://evidence/{evidence_id}"

        inline_content: dict[str, Any] = (
            dict(payload)
            if isinstance(payload, dict)
            else {"text": raw.decode("utf-8", errors="replace")}
        )
        direct_page = DeliveryPage(
            structured_content=inline_content,
            evidence_id=evidence_id,
            truncated=False,
            byte_length=len(raw),
            budget_bytes=budget,
            next_cursor=None,
            resource_link=resource_link,
        )
        if _page_wire_size(direct_page) <= budget:
            return direct_page
        return self._fit_truncated_page(raw, evidence_id, budget)

    def deliver_error(
        self,
        error_envelope: dict[str, Any],
        partial_observation: str | bytes,
        *,
        budget_bytes: int | None = None,
        run_id: str | None = None,
    ) -> DeliveryPage:
        """Budget partial_observation after reserving failure envelope bytes so errors stay full."""
        budget = self._resolve_budget(budget_bytes)
        raw = _payload_to_bytes(partial_observation)
        evidence_id = self._store.put_bytes(raw, run_id=run_id)
        resource_link = f"raildeck://evidence/{evidence_id}"

        direct_content: dict[str, Any] = {
            "error": error_envelope,
            "partial_observation": raw.decode("utf-8", errors="replace"),
            "total_bytes": len(raw),
        }
        direct_page = DeliveryPage(
            structured_content=direct_content,
            evidence_id=evidence_id,
            truncated=False,
            byte_length=len(raw),
            budget_bytes=budget,
            next_cursor=None,
            resource_link=resource_link,
        )
        if _page_wire_size(direct_page) <= budget:
            return direct_page
        return self._fit_truncated_page(
            raw,
            evidence_id,
            budget,
            base_fields={"error": error_envelope},
        )

    def inspect_evidence_view(
        self,
        evidence_id: str,
        *,
        offset: int = 0,
        limit: int | None = None,
    ) -> DeliveryPage:
        """Page through retained evidence cleanly by UTF-8 byte offset under delivery budget."""
        if offset < 0:
            raise ValueError("offset must be non-negative")
        raw = self._store.get_bytes(evidence_id)
        budget = self._default_budget_bytes
        max_chunk = max(1, budget - _ENVELOPE_RESERVE_BYTES)
        requested = max_chunk if limit is None else max(1, min(limit, max_chunk))
        resource_link = f"raildeck://evidence/{evidence_id}"

        candidate = requested
        for _ in range(8):
            chunk, preview, next_offset = _slice_utf8_prefix(raw, offset, candidate)
            has_more = next_offset < len(raw)
            cursor = (
                DeliveryCursor(
                    tool="inspect_evidence_view",
                    args={
                        "evidence_id": evidence_id,
                        "offset": next_offset,
                        "limit": requested,
                    },
                )
                if has_more
                else None
            )
            page = DeliveryPage(
                structured_content={
                    "preview": preview,
                    "offset": offset,
                    "next_offset": next_offset,
                    "total_bytes": len(raw),
                    "has_more": has_more,
                },
                evidence_id=evidence_id,
                truncated=has_more,
                byte_length=len(chunk),
                budget_bytes=budget,
                next_cursor=cursor,
                resource_link=resource_link,
            )
            wire_size = _page_wire_size(page)
            if wire_size <= budget or candidate <= 1:
                return page
            candidate = max(1, candidate - (wire_size - budget) - 64)
        return page
