"""Layer 4 governed dynamic workspace skill synthesizer and AgentSkills interop."""

from raildeck.runtime.skills._drafter import SkillDraftRequest, draft_skill_markdown
from raildeck.runtime.skills.synthesizer import (
    WORKSPACE_SKILL_ADVISORY_BANNER,
    GapDetectionInput,
    SkillCollisionError,
    SkillLintRejectedError,
    SkillSprawlLimitError,
    SkillSynthesisError,
    SkillSynthesizer,
    SynthesisOutcome,
    SynthesizerDeps,
)

__all__ = [
    "WORKSPACE_SKILL_ADVISORY_BANNER",
    "GapDetectionInput",
    "SkillCollisionError",
    "SkillDraftRequest",
    "SkillLintRejectedError",
    "SkillSprawlLimitError",
    "SkillSynthesisError",
    "SkillSynthesizer",
    "SynthesisOutcome",
    "SynthesizerDeps",
    "draft_skill_markdown",
]
