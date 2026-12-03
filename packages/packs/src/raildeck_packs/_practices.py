"""Canonical F5/Infosys enterprise engineering practice taxonomy for raildeck-packs."""

from __future__ import annotations

from typing import Any, Final

VALID_ROLE_CLASSES: Final[frozenset[str]] = frozenset(
    {"orchestrator", "planner", "builder", "reviewer", "adjudicator", "redteam"}
)

CANONICAL_PRACTICES: Final[dict[str, dict[str, Any]]] = {
    "product-delivery": {
        "id": "product-delivery",
        "display_name": "Product, BA & Global Delivery",
        "org_equivalent": "F5 PM/PO | Infosys BA, Delivery Lead, PMO/Scrum",
        "authority_posture": "planner / orchestrator (DoR & G1 owner)",
        "stage_ids": ["01-transcript", "02-requirements", "04-planning", "05-jira", "10-summary"],
    },
    "architecture-design": {
        "id": "architecture-design",
        "display_name": "Architecture, Systems & UX Design",
        "org_equivalent": "F5 Principal/Distinguished Eng | Infosys Solution & Enterprise Arch",
        "authority_posture": "planner / reviewer (G2 design owner)",
        "stage_ids": ["04-planning", "06-architecture"],
    },
    "app-engineering": {
        "id": "app-engineering",
        "display_name": "Application, Data & AI Engineering",
        "org_equivalent": "F5 Core SDE/Data | Infosys Full-Stack, Java/Python, AI/Data Eng",
        "authority_posture": "builder (Maker - bounded writable_paths)",
        "stage_ids": ["07-code"],
    },
    "platform-infra-netsec": {
        "id": "platform-infra-netsec",
        "display_name": "Platform, Cloud Infra & Edge/NetSec",
        "org_equivalent": "F5 BIG-IP/NGINX/WAF/XC, Cloud Platform | Infosys Cloud & Infra",
        "authority_posture": "builder (Infra Maker - G-action gated)",
        "stage_ids": ["00-environment", "06-architecture", "09-deployment"],
    },
    "qa-sdet-verification": {
        "id": "qa-sdet-verification",
        "display_name": "QA, SDET & Independent Verification",
        "org_equivalent": "F5 SDET/Scale QA | Infosys Independent Validation Solutions (IVS)",
        "authority_posture": "validator (Read-Only Checker - #483 isolated)",
        "stage_ids": ["08-testing", "11-feedback-loop"],
    },
    "security-appsec-redteam": {
        "id": "security-appsec-redteam",
        "display_name": "Security, AppSec & Red-Team",
        "org_equivalent": "F5 SIRT/AppSec/Secure SDLC | Infosys Cyber Defense & Red Team",
        "authority_posture": "validator / redteam (Read-Only Checker - #483)",
        "stage_ids": ["06-architecture", "07-code", "12-security-threat-model"],
    },
    "grc-compliance-finops": {
        "id": "grc-compliance-finops",
        "display_name": "GRC, Compliance & FinOps",
        "org_equivalent": "Enterprise Risk, AI Governance, Cloud & LLM FinOps",
        "authority_posture": "validator / adjudicator (Audit & Cost Gate)",
        "stage_ids": ["04-planning", "13-compliance-checker", "14-cost-estimation"],
    },
    "release-sre-delivery": {
        "id": "release-sre-delivery",
        "display_name": "Release Engineering, SRE & Technical Docs",
        "org_equivalent": "F5 SaaS SRE/Release | Infosys Cloud Ops & Runbook Delivery",
        "authority_posture": "adjudicator / builder (G3 SoD Release Owner)",
        "stage_ids": ["03-documentation", "09-deployment", "10-summary", "11-feedback-loop"],
    },
}

CANONICAL_PRACTICE_IDS: Final[frozenset[str]] = frozenset(CANONICAL_PRACTICES)
