"""Crash-safe fsynced JSONL EffectJournal with mandatory human reconciliation (Layer 4)."""

from __future__ import annotations

import json
import os
from pathlib import Path

from raildeck.contracts import (
    EffectJournalEntry,
    EffectJournalStatus,
    canonical_json_bytes,
    utc_now,
)
from raildeck.kernel.os_compat import (
    ExclusiveFileLock,
    fsync_directory,
    reject_symlink_or_foreign_owner,
    set_private_dir,
    set_private_file,
)


class AmbiguousEffectError(RuntimeError):
    """Raised when an unverified/ambiguous receipt blocks all further computer-use actions."""

    def __init__(self, entries: tuple[EffectJournalEntry, ...]) -> None:
        self.entries = entries
        ids = ", ".join(entry.entry_id for entry in entries)
        super().__init__(
            f"Computer-use blocked by {len(entries)} ambiguous effect receipt(s): {ids}. "
            "Explicit human reconciliation is required before continuing."
        )


def _fsync_append_line(path: Path, line_bytes: bytes) -> None:
    reject_symlink_or_foreign_owner(path)
    created = not path.exists()
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    fd = os.open(path, flags, 0o600)
    try:
        os.write(fd, line_bytes + b"\n")
        os.fsync(fd)
    finally:
        os.close(fd)
    if created:
        set_private_file(path)
        fsync_directory(path.parent)


class EffectJournal:
    """Append-only fsynced effect journal enforcing crash-safe ambiguous blocking."""

    def __init__(self, journal_path: Path | str) -> None:
        self._path = Path(journal_path).resolve()
        set_private_dir(self._path.parent)
        reject_symlink_or_foreign_owner(self._path)
        self._lock = ExclusiveFileLock(self._path.with_suffix(".jsonl.lock"))

    @property
    def path(self) -> Path:
        """Return the underlying append-only JSONL journal path."""
        return self._path

    def _read_history_unlocked(self) -> list[EffectJournalEntry]:
        if not self._path.exists():
            return []
        reject_symlink_or_foreign_owner(self._path)
        raw = self._path.read_text(encoding="utf-8")
        entries: list[EffectJournalEntry] = []
        for line in raw.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            entries.append(EffectJournalEntry.model_validate(json.loads(stripped)))
        return entries

    def _latest_by_id_unlocked(self) -> dict[str, EffectJournalEntry]:
        latest: dict[str, EffectJournalEntry] = {}
        for entry in self._read_history_unlocked():
            latest[entry.entry_id] = entry
        return latest

    def _append_unlocked(self, entry: EffectJournalEntry) -> EffectJournalEntry:
        payload = canonical_json_bytes(entry.model_dump(mode="json"))
        _fsync_append_line(self._path, payload)
        return entry

    def _ambiguous_unlocked(self) -> tuple[EffectJournalEntry, ...]:
        """Return all ambiguous receipts, treating stranded `dispatched` entries as ambiguous."""
        blocked: list[EffectJournalEntry] = []
        for entry in self._latest_by_id_unlocked().values():
            if entry.status is EffectJournalStatus.AMBIGUOUS:
                blocked.append(entry)
            elif entry.status is EffectJournalStatus.DISPATCHED:
                blocked.append(
                    entry.model_copy(
                        update={
                            "status": EffectJournalStatus.AMBIGUOUS,
                            "error": entry.error
                            or "Dispatched entry missing verification (crash recovery).",
                        }
                    )
                )
        return tuple(blocked)

    def history(self) -> tuple[EffectJournalEntry, ...]:
        """Return the full ordered append-only history from disk."""
        with self._lock:
            return tuple(self._read_history_unlocked())

    def latest_entries(self) -> dict[str, EffectJournalEntry]:
        """Return the latest persisted entry for each `entry_id`."""
        with self._lock:
            return self._latest_by_id_unlocked()

    def ambiguous_entries(self) -> tuple[EffectJournalEntry, ...]:
        """Return all ambiguous or crash-stranded dispatched entries blocking execution."""
        with self._lock:
            return self._ambiguous_unlocked()

    def has_ambiguous(self) -> bool:
        """Return True iff any ambiguous or unverified dispatched receipt exists."""
        return bool(self.ambiguous_entries())

    def assert_clear(self) -> None:
        """Fail closed if any ambiguous receipt requires human reconciliation."""
        blocked = self.ambiguous_entries()
        if blocked:
            raise AmbiguousEffectError(blocked)

    def recover_unfinished(self) -> tuple[EffectJournalEntry, ...]:
        """Persist explicit `ambiguous` transitions for any crash-stranded `dispatched` entries."""
        with self._lock:
            recovered: list[EffectJournalEntry] = []
            for entry in self._latest_by_id_unlocked().values():
                if entry.status is not EffectJournalStatus.DISPATCHED:
                    continue
                marked = EffectJournalEntry(
                    entry_id=entry.entry_id,
                    proposal_id=entry.proposal_id,
                    status=EffectJournalStatus.AMBIGUOUS,
                    pre_frame_sha256=entry.pre_frame_sha256,
                    post_frame_sha256=entry.post_frame_sha256,
                    error="Process crashed after dispatch before verification.",
                    updated_at=utc_now(),
                )
                self._append_unlocked(marked)
                recovered.append(marked)
            return tuple(recovered)

    def record_proposed(
        self,
        entry_id: str,
        proposal_id: str,
        pre_frame_sha256: str,
    ) -> EffectJournalEntry:
        """Append and fsync a `proposed` receipt after checking for ambiguous blockers."""
        with self._lock:
            blocked = self._ambiguous_unlocked()
            if blocked:
                raise AmbiguousEffectError(blocked)
            entry = EffectJournalEntry(
                entry_id=entry_id,
                proposal_id=proposal_id,
                status=EffectJournalStatus.PROPOSED,
                pre_frame_sha256=pre_frame_sha256,
                updated_at=utc_now(),
            )
            return self._append_unlocked(entry)

    def record_dispatched(
        self,
        entry_id: str,
        proposal_id: str,
        pre_frame_sha256: str,
    ) -> EffectJournalEntry:
        """Append and fsync a `dispatched` receipt BEFORE invoking the desktop backend."""
        with self._lock:
            blocked = self._ambiguous_unlocked()
            if blocked:
                raise AmbiguousEffectError(blocked)
            entry = EffectJournalEntry(
                entry_id=entry_id,
                proposal_id=proposal_id,
                status=EffectJournalStatus.DISPATCHED,
                pre_frame_sha256=pre_frame_sha256,
                updated_at=utc_now(),
            )
            return self._append_unlocked(entry)

    def record_verified(
        self,
        entry_id: str,
        post_frame_sha256: str,
    ) -> EffectJournalEntry:
        """Append and fsync a `verified` receipt AFTER post-action observation succeeds."""
        with self._lock:
            latest = self._latest_by_id_unlocked().get(entry_id)
            if latest is None:
                raise KeyError(f"Unknown effect journal entry_id: {entry_id!r}")
            entry = EffectJournalEntry(
                entry_id=latest.entry_id,
                proposal_id=latest.proposal_id,
                status=EffectJournalStatus.VERIFIED,
                pre_frame_sha256=latest.pre_frame_sha256,
                post_frame_sha256=post_frame_sha256,
                updated_at=utc_now(),
            )
            return self._append_unlocked(entry)

    def mark_ambiguous(self, entry_id: str, error: str) -> EffectJournalEntry:
        """Append and fsync an `ambiguous` receipt when act or verify fails mid-flight."""
        with self._lock:
            latest = self._latest_by_id_unlocked().get(entry_id)
            if latest is None:
                raise KeyError(f"Unknown effect journal entry_id: {entry_id!r}")
            entry = EffectJournalEntry(
                entry_id=latest.entry_id,
                proposal_id=latest.proposal_id,
                status=EffectJournalStatus.AMBIGUOUS,
                pre_frame_sha256=latest.pre_frame_sha256,
                post_frame_sha256=latest.post_frame_sha256,
                error=error.strip() or "Ambiguous desktop effect error",
                updated_at=utc_now(),
            )
            return self._append_unlocked(entry)

    def reconcile(
        self,
        entry_id: str,
        approver_id: str,
        resolution: str,
    ) -> EffectJournalEntry:
        """Resolve an ambiguous receipt with an explicit named human approver."""
        clean_approver = approver_id.strip()
        clean_res = resolution.strip()
        if not clean_approver:
            raise ValueError("approver_id is required to reconcile an ambiguous effect")
        if not clean_res:
            raise ValueError("resolution description is required to reconcile an ambiguous effect")
        with self._lock:
            latest = self._latest_by_id_unlocked().get(entry_id)
            if latest is None:
                raise KeyError(f"Unknown effect journal entry_id: {entry_id!r}")
            if latest.status not in {
                EffectJournalStatus.AMBIGUOUS,
                EffectJournalStatus.DISPATCHED,
            }:
                raise ValueError(
                    f"Entry {entry_id!r} has status {latest.status.value!r} and is not ambiguous"
                )
            reconciled = EffectJournalEntry(
                entry_id=latest.entry_id,
                proposal_id=latest.proposal_id,
                status=EffectJournalStatus.RECONCILED,
                pre_frame_sha256=latest.pre_frame_sha256,
                post_frame_sha256=latest.post_frame_sha256,
                error=clean_res,
                reconciled_by=clean_approver,
                updated_at=utc_now(),
            )
            return self._append_unlocked(reconciled)
