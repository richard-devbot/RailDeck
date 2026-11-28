"""Parallel `07-code` decomposition (8-child cap, R8 ceiling) and 3-way line merge (Layer 4)."""

from __future__ import annotations

import difflib
from collections.abc import Sequence
from dataclasses import dataclass

from raildeck.contracts import BudgetCeiling, Task

_PARALLEL_CHILD_CAP = 8


class CeilingWideningError(PermissionError):
    """Raised when a decomposed child task attempts to widen its parent BudgetCeiling (R8)."""


@dataclass(frozen=True)
class SubtaskSpec:
    """Specification for one parallel `07-code.<subtask_id>` child task."""

    subtask_id: str
    title: str
    depends_on: tuple[str, ...] = ()
    budget_ceiling: BudgetCeiling | None = None
    allowed_paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class MergeConflict:
    """Explicit structured conflict emitted on overlapping branch hunks (never silently dropped)."""

    path: str
    branches: tuple[str, ...]
    base_span: tuple[int, int]
    reason: str
    branch_snippets: dict[str, str]


@dataclass(frozen=True)
class MergeResult:
    """Deterministic 3-way merge result across parallel builder branches."""

    ok: bool
    merged_files: dict[str, str]
    conflicts: tuple[MergeConflict, ...]
    touched_paths: tuple[str, ...]


@dataclass(frozen=True)
class _EditHunk:
    start: int
    end: int
    replacement: tuple[str, ...]
    branch: str


def _resolve_child_ceiling(parent: BudgetCeiling, spec: SubtaskSpec) -> BudgetCeiling:
    candidate = spec.budget_ceiling
    if candidate is None:
        if not spec.allowed_paths:
            return parent
        candidate = parent.model_copy(update={"allowed_paths": spec.allowed_paths})
    elif spec.allowed_paths:
        candidate = candidate.model_copy(update={"allowed_paths": spec.allowed_paths})
    if not candidate.fits_within(parent):
        raise CeilingWideningError(
            f"Subtask {spec.subtask_id!r} budget ceiling widens parent ceiling (Rule R8 violation)",
        )
    return candidate.meet(parent)


def _resolve_child_deps(
    parent_deps: tuple[str, ...],
    spec: SubtaskSpec,
    sibling_ids: set[str],
    stage: str,
) -> tuple[str, ...]:
    merged: list[str] = list(parent_deps)
    own_id = f"{stage}.{spec.subtask_id}"
    for dep in spec.depends_on:
        target = f"{stage}.{dep}" if dep in sibling_ids else dep
        if target == own_id:
            raise ValueError(f"Subtask {own_id!r} cannot depend on itself")
        if target not in merged:
            merged.append(target)
    return tuple(merged)


def decompose_code_task(parent_task: Task, sub_specs: Sequence[SubtaskSpec]) -> list[Task]:
    """Decompose a `07-code` task into <=8 parallel children enforcing R8 `fits_within`."""
    if not sub_specs:
        raise ValueError("sub_specs must contain at least one SubtaskSpec")
    if len(sub_specs) > _PARALLEL_CHILD_CAP:
        raise ValueError(
            f"Cannot decompose {parent_task.stage} into {len(sub_specs)} children "
            f"(hard cap {_PARALLEL_CHILD_CAP})",
        )
    stage = parent_task.stage
    sibling_ids: set[str] = set()
    for spec in sub_specs:
        cleaned = spec.subtask_id.strip()
        if not cleaned or cleaned in sibling_ids:
            raise ValueError(f"Invalid or duplicate subtask_id: {spec.subtask_id!r}")
        sibling_ids.add(cleaned)

    children: list[Task] = []
    for spec in sub_specs:
        ceiling = _resolve_child_ceiling(parent_task.budget_ceiling, spec)
        deps = _resolve_child_deps(parent_task.depends_on, spec, sibling_ids, stage)
        children.append(
            Task(
                task_id=f"{stage}.{spec.subtask_id}",
                run_id=parent_task.run_id,
                stage=stage,
                role=parent_task.role,
                title=spec.title,
                depends_on=deps,
                budget_ceiling=ceiling,
                max_content_attempts=parent_task.max_content_attempts,
                max_infra_retries=parent_task.max_infra_retries,
            )
        )
    return children


def _extract_hunks(base_lines: list[str], branch_text: str, branch_name: str) -> list[_EditHunk]:
    branch_lines = branch_text.splitlines(keepends=True)
    matcher = difflib.SequenceMatcher(a=base_lines, b=branch_lines, autojunk=False)
    hunks: list[_EditHunk] = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag != "equal":
            hunks.append(_EditHunk(i1, i2, tuple(branch_lines[j1:j2]), branch_name))
    return hunks


def _hunks_overlap(first: _EditHunk, second: _EditHunk) -> bool:
    if first.start == first.end and second.start == second.end:
        return first.start == second.start
    if first.start == first.end:
        return second.start <= first.start <= second.end
    if second.start == second.end:
        return first.start <= second.start <= first.end
    return first.start < second.end and second.start < first.end


def _merge_new_file(
    path: str,
    branch_texts: list[tuple[str, str]],
) -> tuple[str | None, list[MergeConflict]]:
    unique_contents = {text for _, text in branch_texts}
    if len(unique_contents) == 1:
        return branch_texts[0][1], []
    conflict = MergeConflict(
        path=path,
        branches=tuple(name for name, _ in branch_texts),
        base_span=(0, 0),
        reason="Concurrent conflicting creation of new file",
        branch_snippets={name: text for name, text in branch_texts},
    )
    return None, [conflict]


def _group_overlapping_hunks(hunks: list[_EditHunk]) -> list[list[_EditHunk]]:
    ordered = sorted(hunks, key=lambda h: (h.start, h.end, h.branch))
    groups: list[list[_EditHunk]] = []
    for hunk in ordered:
        if not groups:
            groups.append([hunk])
            continue
        current = groups[-1]
        if any(_hunks_overlap(existing, hunk) for existing in current):
            current.append(hunk)
        else:
            groups.append([hunk])
    return groups


def _merge_existing_file(
    path: str,
    base_content: str,
    branch_texts: list[tuple[str, str]],
) -> tuple[str, list[MergeConflict]]:
    base_lines = base_content.splitlines(keepends=True)
    all_hunks: list[_EditHunk] = []
    for branch_name, text in branch_texts:
        all_hunks.extend(_extract_hunks(base_lines, text, branch_name))
    if not all_hunks:
        return base_content, []

    groups = _group_overlapping_hunks(all_hunks)
    accepted: list[_EditHunk] = []
    conflicts: list[MergeConflict] = []
    for group in groups:
        unique_edits = {(h.start, h.end, h.replacement) for h in group}
        if len(unique_edits) == 1:
            accepted.append(group[0])
            continue
        span_start = min(h.start for h in group)
        span_end = max(h.end for h in group)
        branches = tuple(dict.fromkeys(h.branch for h in group))
        snippets = {h.branch: "".join(h.replacement) for h in group}
        conflicts.append(
            MergeConflict(
                path=path,
                branches=branches,
                base_span=(span_start, span_end),
                reason="Overlapping line hunks modified differently across parallel branches",
                branch_snippets=snippets,
            )
        )
    if conflicts:
        return base_content, conflicts

    out_lines: list[str] = []
    cursor = 0
    for hunk in sorted(accepted, key=lambda h: (h.start, h.end)):
        out_lines.extend(base_lines[cursor : hunk.start])
        out_lines.extend(hunk.replacement)
        cursor = hunk.end
    out_lines.extend(base_lines[cursor:])
    return "".join(out_lines), []


def fold_change_three_way(
    base_files: dict[str, str],
    branch_changes: dict[str, dict[str, str]],
) -> MergeResult:
    """Deterministically 3-way merge parallel builder branch file changes line-by-line."""
    ordered_branches = sorted(branch_changes)
    all_paths = sorted(
        set(base_files) | {p for changes in branch_changes.values() for p in changes}
    )
    merged: dict[str, str] = {}
    conflicts: list[MergeConflict] = []
    touched: list[str] = []

    for path in all_paths:
        base_content = base_files.get(path)
        changed = [
            (branch, branch_changes[branch][path])
            for branch in ordered_branches
            if path in branch_changes[branch] and branch_changes[branch][path] != base_content
        ]
        if not changed:
            if base_content is not None:
                merged[path] = base_content
            continue
        touched.append(path)
        if base_content is None:
            created, file_conflicts = _merge_new_file(path, changed)
            if created is not None:
                merged[path] = created
            conflicts.extend(file_conflicts)
            continue
        merged_text, file_conflicts = _merge_existing_file(path, base_content, changed)
        merged[path] = merged_text
        conflicts.extend(file_conflicts)

    return MergeResult(
        ok=not conflicts,
        merged_files=merged,
        conflicts=tuple(conflicts),
        touched_paths=tuple(touched),
    )
