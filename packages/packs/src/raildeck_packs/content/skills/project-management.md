---
id: project-management
kind: skill
version: "2.1.0"
name: project-management
stage_ids: [02-requirements, 04-planning, 05-jira]
roles: [builder, validator]
visibility: all
stack_tags: [tailwind]
routing_tier: library
output_schema: requirements.json
token_budget: 800
license: MIT
collection: requirements-planning
description: "6 project management agent skills and plugins for the agent, the agent, Gemini CLI, Cursor, OpenClaw. Senior PM, scrum master, Jira expert (JQL), Confluence expert, Atlassian admin, template creator. MCP integration for live Jira/Confluence automation."
---

# Project Management Skills

6 production-ready project management skills with Atlassian MCP integration.

## Quick Start

### the agent
```
/read project-management/jira-expert/SKILL.md
```

### the agent CLI
```bash
npx agent-skills-cli add alirezarezvani/the agent-skills/project-management
```

## Skills Overview

| Skill | Folder | Focus |
|-------|--------|-------|
| Senior PM | `senior-pm/` | Portfolio management, risk analysis, resource planning |
| Scrum Master | `scrum-master/` | Velocity forecasting, sprint health, retrospectives |
| Jira Expert | `jira-expert/` | JQL queries, workflows, automation, dashboards |
| Confluence Expert | `confluence-expert/` | Knowledge bases, page layouts, macros |
| Atlassian Admin | `atlassian-admin/` | User management, permissions, integrations |
| Atlassian Templates | `atlassian-templates/` | Blueprints, custom layouts, reusable content |

## Python Tools

6 scripts, all stdlib-only:

```bash
python3 senior-pm/scripts/project_health_dashboard.py --help
python3 scrum-master/scripts/velocity_analyzer.py --help
```

## Rules

- Load only the specific skill SKILL.md you need
- Use MCP tools for live Jira/Confluence operations when available

## Stop & Escalation Conditions
- **Missing context or ambiguous requirements:** STOP (`NEEDS_CONTEXT`) and escalate via `inbox_send(kind="question")` (`DecisionQueueStore`) rather than guessing.
- **Blocked or unsafe change:** If required tools/tests fail to run or a change risks data loss or security regression, record `UNAVAILABLE`/`BLOCKED` and escalate via `DecisionQueueStore`.
- **3-strike rule:** After 3 failed attempts on the same normalized error signature, STOP and seal exact command outputs in `EvidenceStore`.
