---
id: api-contract
kind: skill
version: "2.1.0"
name: api-contract
stage_ids: [03-documentation, 06-architecture, 07-code]
roles: [builder, validator]
visibility: all
stack_tags: [rest, typescript, fastapi]
routing_tier: library
output_schema: system_design.json
token_budget: 1200
license: MIT
collection: architecture-design
description: "Use PROACTIVELY when authoring machine-checkable API contract documents (`API.md`, TypeScript request/response interfaces, pagination envelopes, and error code tables) shared between frontend and backend."
---

# API Contract Specification

## Mission & Activation
- Use when documenting or freezing backend-to-frontend endpoint contracts with exact TypeScript interfaces, HTTP methods, auth headers, pagination rules, and deterministic error codes.
- Every endpoint entry MUST define URL, method, auth requirement, typed request params/body, typed success response, and all expected `4xx`/`5xx` error responses — zero hand-wavy `"returns user object"` prose.
- Seal finalized contract specs and diff checks in `EvidenceStore` via `store_evidence`.

## 1. Mandatory Endpoint Contract Template

For each endpoint group, document:
1. **Endpoint header:** `METHOD /api/v1/resource/{id}` + `Auth: Bearer JWT (role: member|admin)` + `Rate Limit: 60/min`.
2. **TypeScript Request & Response Interfaces:** Explicit optional (`?`) vs nullable (`| null`), ISO-8601 UTC timestamps (`string`), and string/enum discriminators (never untyped `any`).
3. **Pagination Envelope (all `GET` collections):**
   ```typescript
   export interface PageMeta {
     page: number;
     pageSize: number; // default 20, max 100
     totalItems: number;
     totalPages: number;
     nextCursor?: string | null;
   }
   export interface ListResponse<T> {
     data: T[];
     meta: PageMeta;
   }
   ```
4. **Canonical Error Envelope:**
   ```typescript
   export interface FieldError {
     field: string;
     code: string;
     message: string;
   }
   export interface ErrorResponse {
     error: {
       code: "VALIDATION_ERROR" | "UNAUTHORIZED" | "FORBIDDEN" | "NOT_FOUND" | "CONFLICT" | "RATE_LIMITED" | "INTERNAL_ERROR";
       message: string;
       requestId: string;
       fields?: FieldError[];
     };
   }
   ```

## 2. Example Concrete Endpoint Entry

```typescript
// POST /api/v1/projects
// Auth: Bearer JWT (scope: projects:write)
export interface CreateProjectRequest {
  name: string;         // 1..120 chars
  slug: string;         // ^[a-z0-9-]+$
  visibility: "private" | "internal";
}

export interface ProjectDto {
  id: string;           // UUIDv7
  name: string;
  slug: string;
  visibility: "private" | "internal";
  createdAt: string;    // ISO-8601 UTC
  updatedAt: string;
}
```
| Status | Condition | Error Code |
|---|---|---|
| `201` | Created (`Location: /api/v1/projects/{id}`) | — |
| `401` | Missing/expired Bearer token | `UNAUTHORIZED` |
| `403` | Missing `projects:write` scope | `FORBIDDEN` |
| `409` | `slug` already exists in tenant | `CONFLICT` |
| `422` | Schema validation failed | `VALIDATION_ERROR` |

## 3. Contract Verification Rules

- Cross-check every interface field against backend Pydantic/Zod/Go structs and frontend API clients (`0` field-name or nullability drift).
- Require explicit `401`, `403`, `404`, and `422` documentation on every protected resource endpoint.
- Mark deprecated fields with `@deprecated` + sunset date before removal in a subsequent major version.

## Stop & Escalation Conditions

- **Frontend/backend contract mismatch:** If backend implementation and frontend expectations disagree on payload shape or status codes, STOP (`NEEDS_CONTEXT`) and resolve via `inbox_send(kind="question")` before updating either side.
- **Unbounded or unauthenticated sensitive endpoint:** If a contract omits auth or pagination on sensitive collections, mark `BLOCKED` and escalate via `DecisionQueueStore`.
- **3-strike rule:** After 3 failed contract-sync checks, STOP and seal exact diffs in `EvidenceStore`.
