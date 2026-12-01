---
id: mcp-builder
kind: skill
version: "2.1.0"
name: mcp-builder
stage_ids: [06-architecture, 07-code, 08-testing]
roles: [builder, validator]
visibility: all
stack_tags: [python, typescript, rest, security]
routing_tier: library
output_schema: code_report.json
token_budget: 1400
license: Apache-2.0
collection: general
description: "Use PROACTIVELY when designing, implementing, or evaluating Model Context Protocol (MCP) servers, tool schemas, resources, transports, and end-to-end tool evaluation harnesses."
---

# MCP Server Builder & Evaluation Guide

## Mission & Activation
- Use when building or reviewing an MCP server in Python (`FastMCP` / official `mcp` SDK) or TypeScript (`@modelcontextprotocol/sdk`), designing tool schemas/annotations, or writing MCP tool evaluations.
- Keep tool surfaces narrow, strongly typed, paginated, and budget-bounded; expose read-only reference data via MCP Resources (the inline reference patterns above) instead of bloating tool definitions.
- Seal server startup checks, schema validation, and evaluation test results in `EvidenceStore` via `store_evidence`.

## 1. MCP Naming, Transport & Tool Design Standards

| Dimension | Standard | Anti-Pattern |
|---|---|---|
| **Server name** | Python: `{service}_mcp`; TypeScript: `{service}-mcp-server` | Versioned or generic names (`server1`, `api_v2`) |
| **Tool names** | `snake_case` with service prefix (`{service}_{action}_{resource}`) | Generic colliding verbs (`search`, `get`, `run`) |
| **Annotations** | Set `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint` accurately | Omitting destructive/read-only safety hints |
| **Transport** | `stdio` for local CLI/editor integrations; **Streamable HTTP** for remote multi-client servers | Legacy SSE or unauthenticated open HTTP listeners |
| **Pagination** | Enforce `limit` (default `20–50`, hard max) and return `{items, total, count, has_more, next_cursor}` | Returning unbounded multi-MB payloads into model context |
| **Error handling** | Return actionable structured error messages (what failed + next valid parameter/action) | Raw stack traces or silent empty `[]` on auth/API errors |

## 2. Implementation Patterns (Python & TypeScript)

### Python (`FastMCP` + Pydantic)
```python
from pydantic import BaseModel, ConfigDict, Field
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("example_mcp")

class ListItemsInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(..., min_length=1, max_length=200)
    limit: int = Field(20, ge=1, le=50)
    offset: int = Field(0, ge=0)

@mcp.tool(
    name="example_list_items",
    annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
)
async def example_list_items(params: ListItemsInput) -> dict[str, object]:
    """Search example items with bounded pagination."""
    rows, total = await fetch_items(params.query, limit=params.limit, offset=params.offset)
    return {
        "items": rows,
        "total": total,
        "count": len(rows),
        "has_more": params.offset + len(rows) < total,
        "next_offset": params.offset + len(rows) if params.offset + len(rows) < total else None,
    }
```

### TypeScript (`@modelcontextprotocol/sdk` + Zod)
- Register tools with `server.registerTool(name, { title, description, inputSchema: z.object(...).strict(), annotations }, handler)`.
- Never write logs to `stdout` under `stdio` transport (corrupts JSON-RPC framing); log exclusively to `stderr`.
- Keep sensitive credentials in environment variables or OS keychain; never echo tokens in tool responses or error strings.

## 3. Build & Evaluation Verification Protocol

1. **Schema & framing check:** Start server over `stdio`, send `initialize`, `tools/list`, and the inline reference patterns above JSON-RPC calls, and verify every schema has explicit types, bounds, and annotations.
2. **Read-only vs write isolation:** Confirm every `readOnlyHint: true` tool makes zero persistent mutations and every mutating tool validates inputs and handles idempotency.
3. **10-task evaluation suite:** Author at least 5–10 realistic read-only verification tasks with deterministic ground-truth answers (requiring multi-tool discovery, pagination, and error recovery) and verify exact pass rate before release.

## Stop & Escalation Conditions

- **Missing upstream API spec or auth scope:** If target service endpoints, rate limits, or auth scopes are undocumented, STOP (`NEEDS_CONTEXT`) and escalate via `inbox_send(kind="question")`.
- **Unsafe remote exposure or `stdout` pollution:** If a remote Streamable HTTP server lacks authentication/Origin validation or a `stdio` server leaks non-JSON to `stdout`, mark `BLOCKED` and escalate via `DecisionQueueStore`.
- **3-strike rule:** After 3 failed JSON-RPC handshake or schema-validation attempts, STOP and seal transcripts in `EvidenceStore`.
