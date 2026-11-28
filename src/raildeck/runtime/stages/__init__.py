"""Canonical 15-stage runtime engine: adopt probes, context packing, 3-way merge, release."""

from raildeck.runtime.stages.code_merge import (
    CeilingWideningError,
    MergeConflict,
    MergeResult,
    SubtaskSpec,
    decompose_code_task,
    fold_change_three_way,
)
from raildeck.runtime.stages.context_packer import (
    EvidenceScopeError,
    StageContext,
    StageContextPacker,
)
from raildeck.runtime.stages.env_adopt import probe_environment, recommend_packs
from raildeck.runtime.stages.orchestrator import (
    OrchestratorDeps,
    OrchestratorRunResult,
    RunLaunchSpec,
    SdlcStageOrchestrator,
)
from raildeck.runtime.stages.release import (
    ReleaseExecutionError,
    ReleaseExecutor,
    ReleaseRequest,
)

__all__ = [
    "CeilingWideningError",
    "EvidenceScopeError",
    "MergeConflict",
    "MergeResult",
    "OrchestratorDeps",
    "OrchestratorRunResult",
    "ReleaseExecutionError",
    "ReleaseExecutor",
    "ReleaseRequest",
    "RunLaunchSpec",
    "SdlcStageOrchestrator",
    "StageContext",
    "StageContextPacker",
    "SubtaskSpec",
    "decompose_code_task",
    "fold_change_three_way",
    "probe_environment",
    "recommend_packs",
]
