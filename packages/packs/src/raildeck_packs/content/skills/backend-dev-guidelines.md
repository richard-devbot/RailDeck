---
id: backend-dev-guidelines
kind: skill
version: "2.1.0"
name: backend-dev-guidelines
stage_ids: [06-architecture, 07-code]
roles: [builder, validator]
visibility: all
stack_tags: [typescript, express, prisma, postgres, rest]
routing_tier: daily
output_schema: code_report.json
token_budget: 1800
license: MIT
collection: architecture-design
description: "Use PROACTIVELY when building or reviewing Node.js, Express, TypeScript, or Prisma backend services requiring layered routing, Zod validation, typed errors, DI services, and repository isolation."
---

# Backend Development Guidelines (Node.js / Express / TypeScript)

## Mission & Activation
- Use when creating or refactoring Node.js/Express/TypeScript microservices, REST controllers, Prisma repositories, middleware, or Zod input validators.
- Enforce strict 4-layer separation (`Routes -> Controllers -> Services -> Repositories`), centralized config access (never direct `process.env` in handlers), Zod validation at every boundary, and structured async error propagation.
- Seal typecheck, lint, and integration test outputs in `EvidenceStore` via `store_evidence`.

## 1. Layered Request Architecture

```text
HTTP Request -> Security/Auth Middleware -> Route (wiring only) -> Controller (HTTP parse/format)
             -> Service (business rules, DI) -> Repository (Prisma/DB queries) -> Response / Error Middleware
```

| Layer | Responsibility | Forbidden |
|---|---|---|
| **Routes** (`*.routes.ts`) | Bind URL, HTTP verb, auth/rate-limit middleware, controller method | Business logic, direct DB queries, inline `try/catch` clutter |
| **Controllers** (`*.controller.ts`) | Validate `req.params`/`query`/`body` with Zod, call Service, return HTTP status + JSON | Raw Prisma calls, cross-service orchestration, `process.env` reads |
| **Services** (`*.service.ts`) | Domain invariants, transaction boundaries, external API calls via injected dependencies | Express `req`/`res` objects, HTTP status codes |
| **Repositories** (`*.repository.ts`) | Parameterized Prisma/SQL queries, explicit `select`, pagination, optimistic locking | Domain policy decisions, HTTP formatting |

## 2. Routing, BaseController & Typed Error Middleware

```typescript
// errors.ts
export class AppError extends Error {
  constructor(public readonly code: string, message: string, public readonly statusCode = 500, public readonly details?: unknown) {
    super(message);
  }
}
export class ValidationError extends AppError {
  constructor(details: unknown) { super("VALIDATION_ERROR", "Invalid request payload", 422, details); }
}
export class NotFoundError extends AppError {
  constructor(entity: string, id: string) { super("NOT_FOUND", `${entity} ${id} not found`, 404); }
}

// base.controller.ts
import type { NextFunction, Request, Response } from "express";
export abstract class BaseController {
  protected handle(fn: (req: Request, res: Response) => Promise<void>) {
    return (req: Request, res: Response, next: NextFunction): void => {
      Promise.resolve(fn(req, res)).catch(next);
    };
  }
  protected ok<T>(res: Response, data: T, status = 200): void { res.status(status).json({ data }); }
}

// error.middleware.ts (register LAST in app.ts)
export function errorBoundary(err: unknown, req: Request, res: Response, _next: NextFunction): void {
  const requestId = req.headers["x-request-id"] ?? "unknown";
  if (err instanceof AppError) {
    res.status(err.statusCode).json({ error: err.code, message: err.message, details: err.details, requestId });
    return;
  }
  logger.error({ err, requestId, path: req.path }, "Unhandled backend exception");
  res.status(500).json({ error: "INTERNAL_ERROR", message: "Unexpected server error", requestId });
}
```

## 3. Input Validation (Zod) & Unified Config

- Validate **every** request boundary (`body`, `query`, `params`) with `z.object(...).strict()` (reject unknown fields to stop mass-assignment).
- Centralize environment parsing once at boot in `config.ts` using a Zod schema; fail fast at startup if any required variable is missing. Never scatter `process.env.FOO` across services.

```typescript
import { z } from "zod";
export const CreateUserSchema = z.object({
  email: z.string().email().max(254),
  name: z.string().trim().min(1).max(120),
  role: z.enum(["member", "admin"]).default("member"),
}).strict();

export const ConfigSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]),
  PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  DATABASE_URL: z.string().url(),
  JWT_SECRET: z.string().min(32),
});
export const config = ConfigSchema.parse(process.env);
```

## 4. Service DI, Repository & Prisma Discipline

- Inject repositories and external clients via constructor parameters (`constructor(private readonly users: UserRepository)`) so unit tests swap fakes without module monkey-patching.
- Always bound `findMany` with `take <= 100`, explicit `orderBy`, and `select` (never leak `passwordHash` or internal tokens).
- Wrap multi-step writes in `prisma.$transaction(async (tx) => ...)`; avoid long external HTTP calls inside DB transactions.
- Use `AsyncLocalStorage` middleware to propagate `requestId` and `actorId` into structured JSON logs and error tracking (`captureException` with sanitized context — zero secrets/PII in breadcrumbs).

## 5. Testing Strategy

- **Unit tests (Services):** Inject in-memory/mock repositories; test every domain invariant, edge case, and thrown `AppError` subclass.
- **Integration tests (Routes + DB):** Exercise real Express middleware stack against an isolated test DB or transactional rollback; assert exact status codes (`200/201/401/403/404/422`) and response JSON shapes.
- **Async hygiene:** Never leave floating promises or empty `catch {}` blocks; handle `SIGINT`/`SIGTERM` by closing HTTP server and calling `prisma.$disconnect()`.

## Stop & Escalation Conditions

- **Missing schema or auth boundary:** If route authorization, tenant isolation, or DB migration ownership is unspecified, STOP (`NEEDS_CONTEXT`) and escalate via `inbox_send(kind="question")`.
- **Breaking DB migration or config secret gap:** If a change requires destructive column drops or undocumented production secrets, mark `BLOCKED` and request review via `DecisionQueueStore` (`inbox_send`).
- **3-strike rule:** After 3 failed typecheck/integration runs on the same error signature, STOP and escalate with sealed command logs in `EvidenceStore`.
