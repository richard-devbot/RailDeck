"""Unit tests for 0400 tamper-evident EvidenceStore, LRU cache, and 32 KiB DeliveryBudgeter."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from raildeck.contracts import (
    RDK_AGENT_RESULT_BUDGET_BYTES,
    EvidenceBundle,
    EvidenceRecord,
    EvidenceUnknown,
    ResourceConstraintError,
    canonical_json_bytes,
    utc_now,
)
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.delivery import DeliveryBudgeter, enforce_admission_limit
from raildeck.kernel.evidence import (
    CacheConfig,
    EvidenceStore,
    EvidenceTamperError,
    RetentionCache,
)
from raildeck.kernel.os_compat import (
    SecurityPathError,
    set_readonly_file,
    set_writable_for_replace,
)

pytestmark = pytest.mark.unit


def test_evidence_0400_and_one_byte_tamper_rejection(tmp_path: Path) -> None:
    with KernelDatabase(tmp_path / "k.db") as db:
        store = EvidenceStore(tmp_path / "evidence", db=db)
        payload = b"immutable-audit-payload-0123456789"
        ev_id = store.put_bytes(payload, run_id="run-1")
        assert ev_id.startswith("ev_")
        assert store.get_bytes(ev_id) == payload

        blob = store.blob_path(ev_id)
        if os.name == "posix":
            assert stat.S_IMODE(blob.stat().st_mode) == 0o400

        # Flip ONE single byte in the blob -> MUST raise EvidenceTamperError on read!
        set_writable_for_replace(blob)
        corrupted = bytearray(blob.read_bytes())
        corrupted[0] ^= 0x01
        blob.write_bytes(bytes(corrupted))
        set_readonly_file(blob)

        with pytest.raises(EvidenceTamperError):
            store.get_bytes(ev_id)


def test_semantic_evidence_id_invariance_and_bundle_unknowns(tmp_path: Path) -> None:
    with KernelDatabase(tmp_path / "k.db") as db:
        store = EvidenceStore(tmp_path / "evidence", db=db)
        rec_a = EvidenceRecord(
            subject={"file": "app.py"},
            provider="pytest",
            predicate_type="unit-test",
            operation="run",
            normalized_result={"passed": 12, "failed": 0},
            caller_input_path="/machine-a/repo/app.py",
            provider_selection={"host": "mac"},
            recorded_at=utc_now(),
        )
        rec_b = EvidenceRecord(
            subject={"file": "app.py"},
            provider="pytest",
            predicate_type="unit-test",
            operation="run",
            normalized_result={"passed": 12, "failed": 0},
            caller_input_path="/machine-b/ci/app.py",
            provider_selection={"host": "linux"},
        )
        assert rec_a.evidence_id == rec_b.evidence_id
        store.put_record(rec_a, run_id="run-1")
        store.put_record(rec_b, run_id="run-1")

        loaded = store.get_record(rec_a.evidence_id)
        assert loaded.evidence_id == rec_a.evidence_id
        assert loaded.normalized_result == {"passed": 12, "failed": 0}

        bundle = EvidenceBundle(
            run_id="run-1",
            artifacts=("app.py",),
            providers=("pytest",),
            records=(rec_a,),
            unknowns=(
                EvidenceUnknown(
                    unknown_id="u1",
                    question="Does integration pass?",
                    reason="Deferred to CI",
                    depends_on_evidence_ids=(rec_a.evidence_id,),
                ),
            ),
        )
        bundle_id, bundle_digest = store.store_bundle(bundle)
        assert bundle_id.startswith("ev_")
        assert len(bundle_digest) == 64

        bad_bundle = EvidenceBundle(
            run_id="run-1",
            records=(),
            unknowns=(
                EvidenceUnknown(
                    unknown_id="u2",
                    question="Missing ref",
                    reason="Broken pointer",
                    depends_on_evidence_ids=("ev_" + "0" * 64,),
                ),
            ),
        )
        with pytest.raises(ValueError, match="missing evidence"):
            store.store_bundle(bad_bundle)


def test_retention_cache_lru_cap_rechecked_on_cache_hit_reuse(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    cache = RetentionCache(cache_dir, config=CacheConfig(max_bytes=1_000, ttl_seconds=600))
    if os.name == "posix":
        assert stat.S_IMODE(cache_dir.stat().st_mode) == 0o700

    assert cache.put("item-1", b"a" * 300, now=1_000.0) is True
    assert cache.put("item-2", b"b" * 300, now=1_001.0) is True
    assert cache.put("item-3", b"c" * 300, now=1_002.0) is True
    assert cache.total_bytes() == 900

    # Lower cap and perform a CACHE-HIT reuse on item-3 -> MUST evict oldest entries to <= 400 B.
    tighter = RetentionCache(cache_dir, config=CacheConfig(max_bytes=400, ttl_seconds=600))
    reused = tighter.get("item-3", now=1_003.0)
    assert reused == b"c" * 300
    assert tighter.total_bytes() <= 400
    assert tighter.get("item-1", now=1_004.0) is None

    # Sensitive-literal keys and path traversal are rejected.
    with pytest.raises(SecurityPathError):
        tighter.put("../escape", b"x")
    with pytest.raises(SecurityPathError):
        tighter.put("prod.env", b"x")


def test_cardinal_split_admission_refusal_vs_never_refuse_delivery_paging(tmp_path: Path) -> None:
    # 1. Admission limits refuse with structured details.limit.
    with pytest.raises(ResourceConstraintError) as exc_info:
        enforce_admission_limit("max_concurrent_tasks", required_value=12, call_value=4)
    limit = exc_info.value.details["limit"]
    assert limit["name"] == "max_concurrent_tasks"
    assert limit["effective_value"] == 4
    assert limit["required_value"] == 12
    assert limit["applies_at"] == "next_call"

    # 2. Delivery budgets NEVER refuse >64 KiB payloads (including multi-byte UTF-8).
    store = EvidenceStore(tmp_path / "ev")
    budgeter = DeliveryBudgeter(store)
    big_text = ("rail-deck-🚀-日本語-" * 4_500) + "END_MARKER"
    assert len(big_text.encode("utf-8")) > 65_536

    first_page = budgeter.deliver(big_text)
    assert first_page.truncated is True
    assert first_page.resource_link == f"raildeck://evidence/{first_page.evidence_id}"
    assert first_page.next_cursor is not None
    assert first_page.next_cursor.tool == "inspect_evidence_view"
    wire_bytes = len(canonical_json_bytes(first_page.model_dump(mode="json")))
    assert wire_bytes <= RDK_AGENT_RESULT_BUDGET_BYTES

    # Page through the entire retained payload and reconstruct byte-for-byte!
    reconstructed = [str(first_page.structured_content["preview"])]
    cursor = first_page.next_cursor
    pages = 1
    while cursor is not None:
        nxt = budgeter.inspect_evidence_view(
            str(cursor.args["evidence_id"]),
            offset=int(cursor.args["offset"]),
            limit=int(cursor.args["limit"]),
        )
        assert len(canonical_json_bytes(nxt.model_dump(mode="json"))) <= (
            RDK_AGENT_RESULT_BUDGET_BYTES
        )
        reconstructed.append(str(nxt.structured_content["preview"]))
        cursor = nxt.next_cursor
        pages += 1
    assert pages >= 3
    assert "".join(reconstructed) == big_text

    # 3. Error delivery reserves failure envelope bytes so error metadata is NEVER truncated.
    err_env = {
        "code": "RESOURCE_CONSTRAINT",
        "remediation": "Narrow query scope or inspect retained evidence cursor",
        "details": {"limit": limit},
    }
    err_page = budgeter.deliver_error(err_env, "E" * 80_000)
    assert err_page.truncated is True
    assert err_page.structured_content["error"] == err_env
    assert len(canonical_json_bytes(err_page.model_dump(mode="json"))) <= (
        RDK_AGENT_RESULT_BUDGET_BYTES
    )


def test_evidence_put_bytes_preserves_kind_and_deliver_error_scopes_run_id(tmp_path: Path) -> None:
    with KernelDatabase(tmp_path / "k.db") as db:
        store = EvidenceStore(tmp_path / "ev", db=db)
        rel_id = store.put_bytes(
            b"attestation-payload",
            run_id="run-rel",
            metadata={"kind": "release_attestation"},
        )
        row = db.query_one(
            "SELECT kind, run_id FROM evidence_index WHERE evidence_id = ?",
            (rel_id,),
        )
        assert row is not None
        assert row["kind"] == "release_attestation"
        assert row["run_id"] == "run-rel"

        # Default kind stays "blob" when omitted.
        blob_id = store.put_bytes(b"plain-bytes", run_id="run-rel")
        blob_row = db.query_one("SELECT kind FROM evidence_index WHERE evidence_id = ?", (blob_id,))
        assert blob_row is not None and blob_row["kind"] == "blob"

        # deliver_error forwards run_id into evidence_index.
        budgeter = DeliveryBudgeter(store)
        err_page = budgeter.deliver_error({"code": "FAIL"}, "stderr output", run_id="run-err")
        err_row = db.query_one(
            "SELECT run_id FROM evidence_index WHERE evidence_id = ?",
            (err_page.evidence_id,),
        )
        assert err_row is not None and err_row["run_id"] == "run-err"
