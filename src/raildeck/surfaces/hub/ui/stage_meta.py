"""Canonical 15-stage SDLC, 8-mission business framing, and G0-G4 gate metadata."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class StageInfo:
    """Business and execution metadata for one canonical SDLC stage."""

    stage_id: str
    order: int
    short_label: str
    title: str
    persona: str
    tagline: str
    artifact: str
    default_role: str
    mission_id: str
    room_id: str
    gate: str | None = None
    anchor_room_title: str = ""


@dataclass(frozen=True)
class MissionInfo:
    """Business mission grouping one or more canonical SDLC stages."""

    mission_id: str
    title: str
    business_goal: str
    owner_role: str
    stage_ids: tuple[str, ...]


@dataclass(frozen=True)
class GateSpec:
    """Human-in-the-loop governance gate specification."""

    gate_id: str
    title: str
    stage_id: str
    summary: str
    sod_rule: str


STAGE_META_15: tuple[StageInfo, ...] = (
    StageInfo(
        "00-environment", 0, "00 Env", "Environment", "DevOps Engineer",
        "Prepare the Workshop", "environment_report.json", "orchestrator",
        "001-product-clarification", "plan", "G0", "",
    ),
    StageInfo(
        "01-transcript", 1, "01 Transcript", "Transcript", "Business Analyst",
        "Listen to the Customer", "transcript.json", "builder",
        "001-product-clarification", "plan", None, "",
    ),
    StageInfo(
        "02-requirements", 2, "02 Reqs", "Requirements", "Product Manager",
        "Define What to Build", "requirements.json", "builder",
        "002-requirements", "plan", "G1", "",
    ),
    StageInfo(
        "03-documentation", 3, "03 Docs", "Documentation", "Technical Writer",
        "Write It Down", "documentation.json", "builder",
        "007-documentation", "plan", None, "",
    ),
    StageInfo(
        "04-planning", 4, "04 Planning", "Planning", "Delivery Manager",
        "Plan the Work", "plan.json", "builder",
        "002-requirements", "plan", "G2", "Plan Desk",
    ),
    StageInfo(
        "05-jira", 5, "05 Jira", "Jira", "Scrum Master",
        "Create the Tickets", "jira_tickets.json", "builder",
        "002-requirements", "plan", None, "",
    ),
    StageInfo(
        "06-architecture", 6, "06 Arch", "Architecture", "Solution Architect",
        "Design the System", "system_design.json", "builder",
        "003-architecture", "plan", None, "",
    ),
    StageInfo(
        "07-code", 7, "07 Code", "Code", "Senior Developer",
        "Build the Software", "code_report.json", "builder",
        "004-implementation", "build", "G-action", "Build Bullpen",
    ),
    StageInfo(
        "08-testing", 8, "08 Testing", "Testing", "QA Engineer",
        "Prove It Works", "test_report.json", "validator",
        "005-testing", "validate", None, "Glass Validator Lab",
    ),
    StageInfo(
        "09-deployment", 9, "09 Deploy", "Deployment", "Release Engineer",
        "Ship It", "deployment_report.json", "adjudicator",
        "008-release-readiness", "release", "G3", "Release Bay",
    ),
    StageInfo(
        "10-summary", 10, "10 Summary", "Summary", "Program Manager",
        "Report the Outcome", "summary.json", "builder",
        "008-release-readiness", "release", None, "",
    ),
    StageInfo(
        "11-feedback-loop", 11, "11 Feedback", "Feedback loop", "Quality Coach",
        "Close the Loop", "feedback.json", "builder",
        "008-release-readiness", "release", "G4", "",
    ),
    StageInfo(
        "12-security-threat-model", 12, "12 Security", "Security threat model",
        "Security Engineer", "Find the Threats", "threat_model.json", "validator",
        "006-security-review", "govern", None, "",
    ),
    StageInfo(
        "13-compliance-checker", 13, "13 Compliance", "Compliance checker",
        "Compliance Officer", "Check the Rules", "compliance_report.json", "validator",
        "006-security-review", "govern", None, "Governance Room",
    ),
    StageInfo(
        "14-cost-estimation", 14, "14 FinOps", "Cost estimation", "FinOps Analyst",
        "Count the Cost", "cost_estimate.json", "builder",
        "003-architecture", "plan", None, "",
    ),
)

MISSION_META_8: tuple[MissionInfo, ...] = (
    MissionInfo(
        "001-product-clarification", "Product clarification",
        "Verify host readiness and capture customer goals, constraints, and open questions.",
        "orchestrator", ("00-environment", "01-transcript"),
    ),
    MissionInfo(
        "002-requirements", "Requirements and acceptance criteria",
        "Lock testable requirements, delivery plan, and traceable work tickets.",
        "orchestrator", ("02-requirements", "04-planning", "05-jira"),
    ),
    MissionInfo(
        "003-architecture", "Architecture and technical design",
        "Establish system design, rollback plan, and honest FinOps cost forecast.",
        "builder", ("06-architecture", "14-cost-estimation"),
    ),
    MissionInfo(
        "004-implementation", "Implementation",
        "Build bounded, reviewable patches within approved workspace paths.",
        "builder", ("07-code",),
    ),
    MissionInfo(
        "005-testing", "Testing and QA",
        "Run independent host verification tests and capture sealed evidence.",
        "validator", ("08-testing",),
    ),
    MissionInfo(
        "006-security-review", "Security review",
        "Assess threats and verify ISO/NIST/SSDF compliance controls before release.",
        "validator", ("12-security-threat-model", "13-compliance-checker"),
    ),
    MissionInfo(
        "007-documentation", "Documentation",
        "Keep architecture, operator docs, and handoff guidance synchronized.",
        "builder", ("03-documentation",),
    ),
    MissionInfo(
        "008-release-readiness", "Release readiness",
        "Execute SoD-approved release, handoff summary, and post-release learning loop.",
        "adjudicator", ("09-deployment", "10-summary", "11-feedback-loop"),
    ),
)

CANONICAL_GATE_SPECS: tuple[GateSpec, ...] = (
    GateSpec(
        "G0", "Environment & Capability Grant", "00-environment",
        "Confirm workspace root, isolation tier, and capability grants before execution.",
        "Requires operator sign-off.",
    ),
    GateSpec(
        "G1", "Requirements & Scope Sign-Off", "02-requirements",
        "Approve acceptance criteria and Definition-of-Ready scope boundaries.",
        "Product/owner role required.",
    ),
    GateSpec(
        "G2", "Plan, Architecture & Design Review", "04-planning",
        "Seal delivery plan, design, threat model, and cost forecast before coding.",
        "Builder self-approval forbidden; distinct from G3.",
    ),
    GateSpec(
        "G-action", "High-Risk Write / Action Gate", "07-code",
        "Authorize sensitive file edits, external tool actions, or privilege boundaries.",
        "Digest-bound human approval required.",
    ),
    GateSpec(
        "G3", "Release & Deployment Authorization", "09-deployment",
        "Authorize governed release after independent testing and final assurance pass.",
        "Cross-gate SoD: approver must differ from G2 approver.",
    ),
    GateSpec(
        "G4", "Post-Release Closure & Policy Learning", "11-feedback-loop",
        "Close feedback loop and approve any crystallized guardrails.",
        "Adjudicator/reviewer sign-off required.",
    ),
)

STAGE_BY_ID: dict[str, StageInfo] = {s.stage_id: s for s in STAGE_META_15}
MISSION_BY_ID: dict[str, MissionInfo] = {m.mission_id: m for m in MISSION_META_8}
GATE_BY_ID: dict[str, GateSpec] = {g.gate_id: g for g in CANONICAL_GATE_SPECS}

_LEGACY_STAGE_MAP: dict[str, str] = {
    "plan": "04-planning",
    "spec": "02-requirements",
    "design": "06-architecture",
    "intake": "01-transcript",
    "build": "07-code",
    "code": "07-code",
    "validate": "08-testing",
    "test": "08-testing",
    "govern": "13-compliance-checker",
    "review": "13-compliance-checker",
    "release": "09-deployment",
    "deploy": "09-deployment",
}
_ROLE_FALLBACK_STAGE: dict[str, str] = {
    "orchestrator": "04-planning",
    "builder": "07-code",
    "validator": "08-testing",
    "adjudicator": "09-deployment",
    "redteam": "12-security-threat-model",
}


def resolve_stage_info(stage: str | None, role: str = "") -> StageInfo:
    """Resolve any canonical, dotted, or legacy stage string into a `StageInfo`."""
    raw = str(stage or "").strip().lower()
    if raw in STAGE_BY_ID:
        return STAGE_BY_ID[raw]
    base = raw.split(".", maxsplit=1)[0]
    if base in STAGE_BY_ID:
        return STAGE_BY_ID[base]
    if raw in _LEGACY_STAGE_MAP:
        return STAGE_BY_ID[_LEGACY_STAGE_MAP[raw]]
    fallback = _ROLE_FALLBACK_STAGE.get(str(role or "").strip().lower(), "07-code")
    return STAGE_BY_ID[fallback]


def stage_to_dict(info: StageInfo) -> dict[str, Any]:
    """Serialize `StageInfo` into a JSON-safe dictionary."""
    return {
        "stage_id": info.stage_id,
        "order": info.order,
        "short_label": info.short_label,
        "title": info.title,
        "persona": info.persona,
        "tagline": info.tagline,
        "artifact": info.artifact,
        "default_role": info.default_role,
        "mission_id": info.mission_id,
        "room_id": info.room_id,
        "gate": info.gate,
    }


def mission_to_dict(info: MissionInfo) -> dict[str, Any]:
    """Serialize `MissionInfo` into a JSON-safe dictionary."""
    return {
        "mission_id": info.mission_id,
        "title": info.title,
        "business_goal": info.business_goal,
        "owner_role": info.owner_role,
        "stage_ids": list(info.stage_ids),
    }


__all__ = [
    "CANONICAL_GATE_SPECS",
    "GATE_BY_ID",
    "MISSION_BY_ID",
    "MISSION_META_8",
    "STAGE_BY_ID",
    "STAGE_META_15",
    "GateSpec",
    "MissionInfo",
    "StageInfo",
    "mission_to_dict",
    "resolve_stage_info",
    "stage_to_dict",
]
