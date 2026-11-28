"""Speculative Parallel Arenas with isolated git worktrees and diff-scoped mutation oracles."""

from __future__ import annotations

from raildeck.runtime.arena.runner import (
    ArenaConfig,
    ArenaDeps,
    ArenaRaceResult,
    ContenderBuilder,
    ContenderResult,
    ContenderSpec,
    SpeculativeArenaRunner,
    arenas_dir,
    load_arena_race,
    load_arena_races,
    promote_arena_contender,
    save_arena_race,
)
from raildeck.runtime.arena.worktree import (
    ArenaPatch,
    ArenaWorkspaceManager,
    ArenaWorktree,
)

__all__ = [
    "ArenaConfig",
    "ArenaDeps",
    "ArenaPatch",
    "ArenaRaceResult",
    "ArenaWorkspaceManager",
    "ArenaWorktree",
    "ContenderBuilder",
    "ContenderResult",
    "ContenderSpec",
    "SpeculativeArenaRunner",
    "arenas_dir",
    "load_arena_race",
    "load_arena_races",
    "promote_arena_contender",
    "save_arena_race",
]
