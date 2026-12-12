"""Content-addressed 0400 SHA-256 EvidenceStore and cap-checked 0700/0600 LRU/TTL cache."""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from raildeck.contracts import (
    DEFAULT_LIMIT_REGISTRY,
    RDK_CLI_RETAINED_EVIDENCE_BYTES,
    RDK_EVIDENCE_TTL_SECONDS,
    VALID_VISIBILITIES,
    EvidenceBundle,
    EvidenceRecord,
    VisibilityScope,
    canonical_json_bytes,
    sha256_hex,
    utc_now,
)
from raildeck.kernel._migrations import UPSERT_EVIDENCE_INDEX_SQL
from raildeck.kernel.db import KernelDatabase, dt_to_iso, json_dumps_canonical
from raildeck.kernel.os_compat import (
    ExclusiveFileLock,
    SecurityPathError,
    atomic_write_bytes,
    reject_symlink_or_foreign_owner,
    set_private_dir,
    set_writable_for_replace,
)

_EVIDENCE_ID_RE = re.compile(r"^ev_[0-9a-f]{64}$")
_SAFE_CACHE_KEY_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_SENSITIVE_KEY_TOKENS = (".env", ".git", "id_rsa", "id_ed25519", "credentials", "secrets", "..")
_PRIVILEGED_ROLES: frozenset[str] = frozenset({"validator", "adjudicator", "redteam"})
_VALIDATOR_PROVIDER_PREFIXES = (
    "validator.", "raildeck.runtime.validator.", "raildeck.validator.",
    "adjudicator.", "raildeck.runtime.adjudicator.", "raildeck.adjudicator.",
    "redteam.", "raildeck.runtime.redteam.", "raildeck.redteam.",
)
_VALIDATOR_PREDICATES = frozenset({
    "raildeck.validation.v1", "raildeck.stage_validation.v1",
    "raildeck.rubric.v1", "raildeck.validator_rubric.v1",
    "raildeck.adjudication.v1", "raildeck.redteam.v1",
})
_RESTRICTED_PRED_MARKERS = ("validator", "rubric", "adjudicator", "adjudication", "redteam")
_VISIBILITY_RANK: dict[str, int] = {"public": 0, "validator_only": 1, "human_only": 2}


@dataclass(frozen=True)
class AccessScope:
    """Visibility and role-ownership ACL attached to persisted evidence."""
    visibility: VisibilityScope = "public"
    owner_role: str = "builder"
    def __post_init__(self) -> None:
        if self.visibility not in VALID_VISIBILITIES:
            raise ValueError(f"Invalid visibility scope: {self.visibility!r}")
        if not self.owner_role.strip():
            raise ValueError("owner_role must be non-empty")


@dataclass(frozen=True)
class _BlobIndexEntry:
    evidence_id: str
    target: Path
    byte_length: int
    metadata: dict[str, Any]
    scope: AccessScope


def _is_validator_hint(provider: str, predicate: str, kind: str = "") -> bool:
    prov, pred = provider.strip().lower(), predicate.strip().lower()
    if prov in _PRIVILEGED_ROLES or prov.startswith(_VALIDATOR_PROVIDER_PREFIXES):
        return True
    if pred and (
        pred in _VALIDATOR_PREDICATES or any(m in pred for m in _RESTRICTED_PRED_MARKERS)
    ):
        return True
    return "rubric" in kind.lower()


def _tighten_scope(inferred: AccessScope, requested: AccessScope | None) -> AccessScope:
    if requested is None:
        return inferred
    r_req, r_inf = _VISIBILITY_RANK[requested.visibility], _VISIBILITY_RANK[inferred.visibility]
    if r_req < r_inf:
        return inferred
    req_owner = requested.owner_role.strip()
    if r_req > r_inf:
        return AccessScope(requested.visibility, req_owner)
    if inferred.visibility == "validator_only" and req_owner.lower() not in _PRIVILEGED_ROLES:
        return inferred
    return AccessScope(inferred.visibility, req_owner)


def _derive_scope(
    vis_raw: str, role_raw: str, restricted_hint: bool, requested: AccessScope | None
) -> AccessScope:
    vis, role = vis_raw.strip().lower(), role_raw.strip().lower()
    if vis == "human_only":
        return _tighten_scope(AccessScope("human_only", role or "human"), requested)
    if vis == "validator_only" or role in _PRIVILEGED_ROLES or restricted_hint:
        owner = role if role in _PRIVILEGED_ROLES else "validator"
        return _tighten_scope(AccessScope("validator_only", owner), requested)
    return _tighten_scope(AccessScope("public", role or "builder"), requested)


def _derive_record_scope(rec: EvidenceRecord, requested: AccessScope | None = None) -> AccessScope:
    return _derive_scope(
        str(rec.subject.get("visibility") or ""), str(rec.subject.get("role") or ""),
        _is_validator_hint(rec.provider, rec.predicate_type), requested,
    )


def _derive_bytes_scope(meta: dict[str, Any], requested: AccessScope | None = None) -> AccessScope:
    hint = _is_validator_hint(
        str(meta.get("provider") or ""), str(meta.get("predicate_type") or ""),
        str(meta.get("kind") or ""),
    )
    return _derive_scope(
        str(meta.get("visibility") or ""),
        str(meta.get("owner_role") or meta.get("role") or ""),
        hint, requested,
    )


class EvidenceTamperError(RuntimeError):
    """Raised when an evidence blob fails SHA-256 integrity or index verification."""


class EvidenceNotFoundError(KeyError):
    """Raised when an evidence_id does not exist in the EvidenceStore."""


@dataclass(frozen=True)
class CacheConfig:
    """Retention bounds for the private 0700/0600 CLI/kernel evidence cache."""

    max_bytes: int = RDK_CLI_RETAINED_EVIDENCE_BYTES
    ttl_seconds: int = RDK_EVIDENCE_TTL_SECONDS


def _validate_evidence_id(evidence_id: str) -> str:
    if not _EVIDENCE_ID_RE.match(evidence_id):
        raise ValueError(f"Invalid evidence_id format: {evidence_id!r}")
    return evidence_id


def _validate_cache_key(key: str) -> str:
    if not _SAFE_CACHE_KEY_RE.match(key):
        raise SecurityPathError(f"Unsafe cache key rejected: {key!r}")
    lowered = key.lower()
    if any(token in lowered for token in _SENSITIVE_KEY_TOKENS):
        raise SecurityPathError(f"Sensitive literal cache key rejected: {key!r}")
    return key


def _safe_unlink(path: Path) -> None:
    if not path.exists() and not path.is_symlink():
        return
    if not path.is_symlink():
        set_writable_for_replace(path)
    path.unlink(missing_ok=True)


class RetentionCache:
    """Race-safe private 0700/0600 LRU/TTL cache that re-checks caps even on cache hits."""

    def __init__(self, cache_dir: Path, *, config: CacheConfig | None = None) -> None:
        cfg = config if config is not None else CacheConfig()
        resolved_bytes = DEFAULT_LIMIT_REGISTRY.get("cli_retained_evidence_bytes").resolve(
            call_value=cfg.max_bytes,
        )
        resolved_ttl = DEFAULT_LIMIT_REGISTRY.get("evidence_ttl_seconds").resolve(
            call_value=cfg.ttl_seconds,
        )
        self._dir = cache_dir
        set_private_dir(self._dir)
        self._max_bytes = resolved_bytes
        self._ttl_seconds = resolved_ttl
        self._lock = ExclusiveFileLock(self._dir / ".cache.lock")

    @property
    def max_bytes(self) -> int:
        """Return configured maximum total cached bytes (0 disables cache)."""
        return self._max_bytes

    @property
    def ttl_seconds(self) -> int:
        """Return configured cache entry TTL in seconds."""
        return self._ttl_seconds

    def _entry_path(self, key: str) -> Path:
        safe = _validate_cache_key(key)
        return self._dir / f"{safe}.cache"

    def _scan_entries(self) -> list[tuple[Path, int, int]]:
        entries: list[tuple[Path, int, int]] = []
        for child in self._dir.iterdir():
            if child.name.startswith(".") or child.suffix != ".cache":
                continue
            reject_symlink_or_foreign_owner(child)
            st = os.lstat(child)
            entries.append((child, st.st_mtime_ns, st.st_size))
        return entries

    def _evict_expired_and_over_cap(
        self,
        now_sec: float,
        protected: Path | None = None,
    ) -> int:
        evicted = 0
        cutoff_ns = int((now_sec - self._ttl_seconds) * 1_000_000_000)
        survivors: list[tuple[Path, int, int]] = []
        for path, mtime_ns, size in self._scan_entries():
            if self._max_bytes == 0 or mtime_ns < cutoff_ns:
                evicted += int(self._unlink_if_unchanged(path, mtime_ns))
            else:
                survivors.append((path, mtime_ns, size))

        total = sum(item[2] for item in survivors)
        if total <= self._max_bytes:
            return evicted
        # Evict oldest mtime entries first; protect active hit unless still over cap.
        survivors.sort(key=lambda item: (item[0] == protected, item[1]))
        for path, mtime_ns, size in survivors:
            if total <= self._max_bytes:
                break
            if self._unlink_if_unchanged(path, mtime_ns):
                total -= size
                evicted += 1
        return evicted

    @staticmethod
    def _unlink_if_unchanged(path: Path, expected_mtime_ns: int) -> bool:
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return False
        if st.st_mtime_ns != expected_mtime_ns:
            return False
        _safe_unlink(path)
        return True

    def put(self, key: str, data: bytes, *, now: float | None = None) -> bool:
        """Write a 0600 cache entry atomically and enforce TTL + LRU byte cap."""
        target = self._entry_path(key)
        check_now = time.time() if now is None else now
        with self._lock:
            if self._max_bytes == 0 or len(data) > self._max_bytes:
                self._evict_expired_and_over_cap(check_now)
                return False
            atomic_write_bytes(target, data, readonly=False)
            os.utime(target, (check_now, check_now))
            self._evict_expired_and_over_cap(check_now, protected=target)
            return target.exists()

    def get(self, key: str, *, now: float | None = None) -> bytes | None:
        """Read a cached entry, refreshing mtime and enforcing cap even on cache-hit reuse."""
        target = self._entry_path(key)
        check_now = time.time() if now is None else now
        with self._lock:
            reject_symlink_or_foreign_owner(target)
            if not target.exists():
                self._evict_expired_and_over_cap(check_now)
                return None
            st = os.lstat(target)
            expired = (check_now - st.st_mtime) > self._ttl_seconds
            if self._max_bytes == 0 or expired or st.st_size > self._max_bytes:
                _safe_unlink(target)
                self._evict_expired_and_over_cap(check_now)
                return None
            data = target.read_bytes()
            os.utime(target, (check_now, check_now))
            self._evict_expired_and_over_cap(check_now, protected=target)
            return data if target.exists() else None

    def total_bytes(self) -> int:
        """Return total bytes currently retained in the cache directory."""
        with self._lock:
            return sum(size for _, _, size in self._scan_entries())

    def prune(self, *, now: float | None = None) -> int:
        """Explicitly prune expired and over-cap cache entries."""
        check_now = time.time() if now is None else now
        with self._lock:
            return self._evict_expired_and_over_cap(check_now)


class EvidenceStore:
    """Immutable 0400 SHA-256 content-addressed store with tamper check on every read."""

    def __init__(
        self,
        root_dir: Path | str,
        *,
        db: KernelDatabase | None = None,
        cache_config: CacheConfig | None = None,
    ) -> None:
        self._root = Path(root_dir)
        set_private_dir(self._root)
        self._blobs_dir = self._root / "blobs"
        set_private_dir(self._blobs_dir)
        self._db = db
        self._cache = RetentionCache(self._root / "cache", config=cache_config)

    @property
    def root_dir(self) -> Path:
        """Return the EvidenceStore root directory."""
        return self._root

    @property
    def cache(self) -> RetentionCache:
        """Return the private 0700/0600 LRU/TTL retention cache."""
        return self._cache

    def blob_path(self, evidence_id: str) -> Path:
        """Resolve the immutable blob path for a validated evidence_id."""
        valid = _validate_evidence_id(evidence_id)
        json_path = self._blobs_dir / f"{valid}.json"
        if json_path.exists() or json_path.is_symlink():
            return json_path
        return self._blobs_dir / f"{valid}.blob"

    def exists(self, evidence_id: str) -> bool:
        """Return True if an immutable blob exists on disk for `evidence_id`."""
        valid = _validate_evidence_id(evidence_id)
        return (self._blobs_dir / f"{valid}.blob").exists() or (
            self._blobs_dir / f"{valid}.json"
        ).exists()

    def _write_immutable_blob(self, target: Path, data: bytes, expected_hex: str) -> None:
        reject_symlink_or_foreign_owner(target)
        if target.exists():
            existing = target.read_bytes()
            if sha256_hex(existing) != expected_hex:
                raise EvidenceTamperError(f"Existing blob at {target} failed SHA-256 check")
            return
        # Write temp + fsync + 0400 + atomic rename + dir fsync BEFORE DB index commit.
        atomic_write_bytes(target, data, readonly=True)

    def _index_blob(self, entry: _BlobIndexEntry) -> None:
        if self._db is None:
            return
        run_id = entry.metadata.get("run_id")
        params = (
            entry.evidence_id, run_id if isinstance(run_id, str) else None,
            str(entry.target), entry.evidence_id[3:], entry.byte_length,
            str(entry.metadata.get("kind", "blob")), json_dumps_canonical(entry.metadata),
            dt_to_iso(utc_now()), entry.scope.visibility, entry.scope.owner_role,
        )
        with self._db.transaction() as conn:
            conn.execute(UPSERT_EVIDENCE_INDEX_SQL, params)

    def get_index_acl(self, evidence_id: str) -> tuple[str, str] | None:
        """Return `(visibility, owner_role)` from `evidence_index`, or None if unindexed."""
        valid = _validate_evidence_id(evidence_id)
        if self._db is None:
            return None
        row = self._db.query_one(
            "SELECT visibility, owner_role FROM evidence_index WHERE evidence_id = ?", (valid,)
        )
        return None if row is None else (str(row["visibility"]), str(row["owner_role"]))

    def put_bytes(
        self, data: bytes, *, run_id: str | None = None,
        metadata: dict[str, Any] | None = None, scope: AccessScope | None = None,
    ) -> str:
        """Persist immutable 0400 bytes addressed by `ev_<sha256>` (fsync before DB commit)."""
        digest = sha256_hex(data)
        evidence_id = f"ev_{digest}"
        target = self._blobs_dir / f"{evidence_id}.blob"
        self._write_immutable_blob(target, data, digest)
        meta = dict(metadata) if metadata is not None else {}
        meta.setdefault("kind", "blob")
        if run_id is not None:
            meta["run_id"] = run_id
        eff_scope = _derive_bytes_scope(meta, scope)
        self._index_blob(_BlobIndexEntry(evidence_id, target, len(data), meta, eff_scope))
        return evidence_id

    def get_bytes(self, evidence_id: str) -> bytes:
        """Read an immutable blob and verify SHA-256 integrity on EVERY read."""
        valid = _validate_evidence_id(evidence_id)
        target = self.blob_path(valid)
        reject_symlink_or_foreign_owner(target)
        if not target.exists():
            raise EvidenceNotFoundError(f"Evidence not found: {valid}")
        data = target.read_bytes()
        actual = sha256_hex(data)
        expected = valid[3:]
        if actual != expected:
            raise EvidenceTamperError(
                f"Tampered evidence {valid}: expected sha256={expected}, got {actual}",
            )
        if self._db is not None:
            row = self._db.query_one(
                "SELECT sha256_hex, byte_length FROM evidence_index WHERE evidence_id = ?", (valid,)
            )
            if row is not None and (
                str(row["sha256_hex"]) != actual or int(row["byte_length"]) != len(data)
            ):
                raise EvidenceTamperError(f"Evidence index integrity mismatch for {valid}")
        return data

    def put_record(
        self, record: EvidenceRecord, *, run_id: str | None = None,
        scope: AccessScope | None = None,
    ) -> EvidenceRecord:
        """Persist semantic `EvidenceRecord` as 0400 canonical JSON deduplicated by semantic ID."""
        semantic_bytes = canonical_json_bytes(record.semantic_payload())
        digest = sha256_hex(semantic_bytes)
        expected_id = f"ev_{digest}"
        if record.evidence_id != expected_id:
            raise EvidenceTamperError(
                f"EvidenceRecord id {record.evidence_id} != semantic digest {expected_id}",
            )
        target = self._blobs_dir / f"{expected_id}.json"
        self._write_immutable_blob(target, semantic_bytes, digest)
        meta: dict[str, Any] = {
            "kind": "record", "provider": record.provider,
            "predicate_type": record.predicate_type, "operation": record.operation,
            "caller_input_path": record.caller_input_path,
            "provider_selection": record.provider_selection,
            "recorded_at": None if record.recorded_at is None else dt_to_iso(record.recorded_at),
        }
        if run_id is not None:
            meta["run_id"] = run_id
        eff_scope = _derive_record_scope(record, scope)
        self._index_blob(_BlobIndexEntry(expected_id, target, len(semantic_bytes), meta, eff_scope))
        return record

    def get_record(self, evidence_id: str) -> EvidenceRecord:
        """Load and tamper-verify a stored semantic `EvidenceRecord` (requires `.json` record)."""
        valid = _validate_evidence_id(evidence_id)
        json_path = self._blobs_dir / f"{valid}.json"
        reject_symlink_or_foreign_owner(json_path)
        if not json_path.exists():
            raise EvidenceNotFoundError(f"Evidence record not found: {valid}")
        if self._db is not None:
            row = self._db.query_one(
                "SELECT kind FROM evidence_index WHERE evidence_id = ?", (valid,)
            )
            if row is None or str(row["kind"]) != "record":
                raise EvidenceTamperError(
                    f"Evidence {valid} is not indexed as kind='record'"
                )
        raw = self.get_bytes(valid)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise EvidenceTamperError(f"Corrupt JSON in evidence record {valid}") from exc
        if not isinstance(payload, dict):
            raise EvidenceTamperError(f"Evidence record {valid} is not a JSON object")
        payload["evidence_id"] = valid
        return EvidenceRecord.model_validate(payload)

    def store_bundle(self, bundle: EvidenceBundle) -> tuple[str, str]:
        """Validate unknowns DAG & evidence refs, persist records + bundle, return (id, digest)."""
        bundle_record_ids = {rec.evidence_id for rec in bundle.records}
        for unknown in bundle.unknowns:
            for ref_id in unknown.depends_on_evidence_ids:
                if ref_id not in bundle_record_ids and not self.exists(ref_id):
                    raise ValueError(
                        f"Unknown {unknown.unknown_id} references missing evidence {ref_id}",
                    )
            res_id = unknown.resolution_evidence_id
            if res_id is not None and res_id not in bundle_record_ids and not self.exists(res_id):
                raise ValueError(
                    f"Unknown {unknown.unknown_id} resolution references missing evidence {res_id}",
                )
        for rec in bundle.records:
            self.put_record(rec, run_id=bundle.run_id)
        bundle_bytes = canonical_json_bytes(bundle.model_dump(mode="json"))
        bundle_meta = {"kind": "bundle", "bundle_digest": bundle.bundle_digest()}
        bundle_id = self.put_bytes(bundle_bytes, run_id=bundle.run_id, metadata=bundle_meta)
        return bundle_id, bundle.bundle_digest()
