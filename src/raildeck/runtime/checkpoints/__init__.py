"""Cross-platform CoW workspace checkpoints, time-travel inspection, and timeline forking."""

from __future__ import annotations

from raildeck.runtime.checkpoints.cow import (
    DEFAULT_EXCLUDED_DIRS,
    CowSnapshotResult,
    CowStrategy,
    DiffStatus,
    FileDiffEntry,
    SymlinkEscapeError,
    compute_tree_digest,
    create_cow_snapshot,
    diff_trees,
    list_tree_files,
    try_git_write_tree,
    validate_workspace_tree,
)
from raildeck.runtime.checkpoints.graph import (
    CheckpointGraph,
    CheckpointInspection,
    CheckpointIntegrityError,
    CheckpointNode,
    CheckpointNotFoundError,
    ForkResult,
    ForkTimelineOptions,
    RecordCheckpointOptions,
)

__all__ = [
    "DEFAULT_EXCLUDED_DIRS",
    "CheckpointGraph",
    "CheckpointInspection",
    "CheckpointIntegrityError",
    "CheckpointNode",
    "CheckpointNotFoundError",
    "CowSnapshotResult",
    "CowStrategy",
    "DiffStatus",
    "FileDiffEntry",
    "ForkResult",
    "ForkTimelineOptions",
    "RecordCheckpointOptions",
    "SymlinkEscapeError",
    "compute_tree_digest",
    "create_cow_snapshot",
    "diff_trees",
    "list_tree_files",
    "try_git_write_tree",
    "validate_workspace_tree",
]
