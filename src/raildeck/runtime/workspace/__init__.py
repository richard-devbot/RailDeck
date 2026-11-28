"""Root-confined workspace inspection, async git diff, and inline diff review (Layer 4)."""

from __future__ import annotations

from raildeck.runtime.workspace.disk import (
    WorkspaceEntry,
    WorkspaceFileContent,
    WorkspacePathError,
    WorkspaceTree,
    list_tree,
    read_workspace_file,
    resolve_workspace_path,
)
from raildeck.runtime.workspace.git_diff import (
    GitCommit,
    GitDiffResult,
    GitStatusEntry,
    GitStatusResult,
    get_git_diff,
    get_git_status,
    list_recent_commits,
)
from raildeck.runtime.workspace.review import (
    CommentAction,
    DiffComment,
    DiffSide,
    DuplicateCommentError,
    WorkspaceReviewStore,
    format_review_whisper,
)

__all__ = [
    "CommentAction",
    "DiffComment",
    "DiffSide",
    "DuplicateCommentError",
    "GitCommit",
    "GitDiffResult",
    "GitStatusEntry",
    "GitStatusResult",
    "WorkspaceEntry",
    "WorkspaceFileContent",
    "WorkspacePathError",
    "WorkspaceReviewStore",
    "WorkspaceTree",
    "format_review_whisper",
    "get_git_diff",
    "get_git_status",
    "list_recent_commits",
    "list_tree",
    "read_workspace_file",
    "resolve_workspace_path",
]
