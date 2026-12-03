---
id: mcp-server-builder
kind: skill
version: "2.2.0"
name: mcp-server-builder
practice: app-engineering
status: approved
role_class: builder
stage_ids: [06-architecture, 07-code, 08-testing]
roles: [builder, validator]
visibility: all
stack_tags: [python, typescript, rest, security]
not_for: [sql-migrations, css-theming, cloud-billing]
routing_tier: library
output_schema: code_report.json
token_budget: 1100
license: Apache-2.0
description: "Use when designing, implementing, or verifying Model Context Protocol (MCP) servers, typed tool schemas, MCP resources, transports, and evaluation tests."
---

# Skill: MCP Server Builder & Evaluation

## Mission & Activation
- Build compact, strongly typed MCP servers in Python (`FastMCP`/`mcp`) or TypeScript (`@modelcontextprotocol/sdk`) with narrow tool surfaces and MCP Resources for read-only docs.
- Enforce strict input schemas, accurate tool safety annotations, bounded pagination, and zero `stdout` log pollution on `stdio` transport.
- Seal handshake, schema validation, and tool evaluation transcripts via `store_evidence`.

## 1. MCP Design Standards
| Dimension | Standard | Anti-Pattern |
|---|---|---|
| **Naming** | Service-prefixed `snake_case` (`{service}_{action}_{resource}`) | Colliding generic verbs (`get`, `run`) |
| **Schemas** | Strict Pydantic (`extra="forbid"`) or `z.object(...).strict()` | Untyped `dict[str, Any]` inputs |
| **Annotations** | Set `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint` | Omitting safety hints on mutating tools |
| **Transport** | `stdio` (local) or authenticated Streamable HTTP (remote + Origin check) | Unauthenticated open HTTP listener |
| **Pagination** | Bounded `limit` (<= 50) + `{items, count, has_more, next_cursor}` | Returning multi-MB unbounded blobs |

## 2. Implementation & Verification Protocol
1. **Framing Safety:** Under `stdio`, route all logs strictly to `stderr`; any stray bytes on `stdout` corrupt JSON-RPC framing.
2. **Secret Hygiene:** Read credentials from env or OS keychain; never echo tokens in tool outputs or error messages.
3. **Handshake & Eval Suite:** Verify `initialize`, `tools/list`, `resources/list`, read-only idempotency, structured error recovery, and >= 5 deterministic end-to-end tool evaluation tasks.

## Stop & Escalation Conditions
- **Missing upstream API spec or auth scope:** STOP (`NEEDS_CONTEXT`) and ask via `inbox_send(kind="question")`.
- **Unauthenticated remote HTTP MCP exposure or `stdout` framing leak:** Mark `BLOCKED` in `DecisionQueueStore`.
- **3-strike rule:** After 3 failed JSON-RPC handshake or schema test runs, STOP and seal transcripts via `store_evidence`.
