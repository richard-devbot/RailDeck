---
id: auth-implementation-patterns
kind: skill
version: "2.1.0"
name: auth-implementation-patterns
stage_ids: [06-architecture, 07-code, 12-security-threat-model]
roles: [builder, validator]
visibility: all
stack_tags: [security, rest, typescript, express, python, redis]
routing_tier: daily
output_schema: code_report.json
token_budget: 2000
license: MIT
collection: security-compliance
description: "Use PROACTIVELY when implementing or auditing JWT rotation, HttpOnly session cookies, OAuth2/OIDC with PKCE, password hashing, RBAC/PBAC, or resource ownership checks."
---

# Authentication & Authorization Implementation Patterns

## Mission & Activation
- Use when implementing login/session flows, JWT access + refresh token rotation, OAuth2/OIDC callbacks, RBAC/PBAC middleware, or IDOR/ownership checks.
- Enforce short-lived access tokens (`<= 15m`), hashed single-use rotating refresh tokens, `HttpOnly; Secure; SameSite=Strict` cookies, server-side ownership checks on every resource route, and rate-limited auth endpoints.
- Seal auth test outputs (`401`/`403`/rotation-replay) in `EvidenceStore` via `store_evidence`; never ship secrets, tokens in URLs, or client-only authorization.

## 1. Strategy Selection Matrix

| Mechanism | Best Fit | Mandatory Hardening |
|---|---|---|
| **Server Sessions (Redis)** | Web apps with first-party browser UI | `HttpOnly`, `Secure`, `SameSite=Strict`, rotate session ID on login, server-side `destroy()` on logout |
| **JWT + Rotating Refresh** | Stateless APIs, SPAs, mobile clients | Access TTL `<= 15m`, explicit `algorithms: ["HS256"]` or `RS256` allowlist, refresh token hashed (`SHA-256`) in DB + rotated on every refresh (revoke family on reuse!) |
| **OAuth2 / OIDC + PKCE** | SSO / federated login | Mandatory `state` + `PKCE (S256)` verifier; exchange authorization code server-side; **never** pass access tokens in redirect query parameters |

## 2. JWT Access & Single-Use Refresh Rotation

```typescript
import crypto from "node:crypto";
import jwt from "jsonwebtoken";
import type { NextFunction, Request, Response } from "express";

interface AccessClaims { sub: string; role: Role; jti: string; iat: number; exp: number; }

const sha256 = (raw: string): string => crypto.createHash("sha256").update(raw).digest("hex");

function issueAccessToken(user: { id: string; role: Role }): string {
  return jwt.sign({ sub: user.id, role: user.role, jti: crypto.randomUUID() }, process.env.JWT_SECRET!, {
    algorithm: "HS256",
    expiresIn: "15m",
    issuer: process.env.JWT_ISSUER!,
    audience: process.env.JWT_AUDIENCE!,
  });
}

function authenticate(req: Request, res: Response, next: NextFunction): void {
  const header = req.headers.authorization;
  if (!header?.startsWith("Bearer ")) {
    res.status(401).json({ error: "Unauthorized" });
    return;
  }
  try {
    req.user = jwt.verify(header.slice(7), process.env.JWT_SECRET!, {
      algorithms: ["HS256"],
      issuer: process.env.JWT_ISSUER!,
      audience: process.env.JWT_AUDIENCE!,
    }) as AccessClaims;
    next();
  } catch {
    res.status(401).json({ error: "Invalid or expired token" });
  }
}

async function rotateRefreshToken(rawToken: string): Promise<{ accessToken: string; refreshToken: string }> {
  const tokenHash = sha256(rawToken);
  const record = await db.refreshTokens.findByHash(tokenHash);
  if (!record || record.expiresAt <= new Date()) throw new Error("Invalid refresh token");
  if (record.revokedAt) {
    // Reuse detection: compromise suspected -> revoke entire token family
    await db.refreshTokens.revokeFamily(record.familyId);
    throw new Error("Refresh token reuse detected");
  }
  await db.refreshTokens.markRevoked(record.id);
  const nextRaw = crypto.randomBytes(48).toString("base64url");
  await db.refreshTokens.create({
    tokenHash: sha256(nextRaw), userId: record.userId, familyId: record.familyId,
    expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
  });
  const user = await db.users.findByIdOrThrow(record.userId);
  return { accessToken: issueAccessToken(user), refreshToken: nextRaw };
}
```

## 3. Session Hardening, Password Hashing & Rate Limiting

- **Session cookies (Redis store):** Set `resave: false`, `saveUninitialized: false`, `cookie: { secure: true, httpOnly: true, sameSite: "strict", maxAge: 86_400_000 }`, and call `req.session.regenerate()` immediately after credential verification to prevent session fixation.
- **Password storage:** Hash with `Argon2id` (preferred) or `bcrypt` (`cost >= 12`). Enforce `min_length >= 12` and constant-time comparison (`crypto.timingSafeEqual` for non-bcrypt secrets). Return generic `"Invalid credentials"` on both unknown email and bad password to prevent account enumeration.
- **Brute-force protection:** Apply a Redis-backed rate limiter (`5 attempts / 15m` per IP + account key) on `/auth/login`, `/auth/refresh`, and `/auth/reset-password`, emitting `429` + `Retry-After`.
- **OAuth2 callback safety:** Validate `state` against a signed `HttpOnly` cookie, verify PKCE `code_verifier`, and deliver the session via an `HttpOnly` cookie or one-time backend exchange code — never `?token=<jwt>` in browser history/referrer logs.

## 4. Authorization: RBAC, PBAC & Resource Ownership (Anti-IDOR)

```typescript
enum Role { USER = "user", MODERATOR = "moderator", ADMIN = "admin" }
enum Perm { READ_USERS = "read:users", WRITE_POSTS = "write:posts", DELETE_USERS = "delete:users" }

const ROLE_PERMS: Record<Role, readonly Perm[]> = {
  [Role.USER]: [Perm.WRITE_POSTS],
  [Role.MODERATOR]: [Perm.WRITE_POSTS, Perm.READ_USERS],
  [Role.ADMIN]: [Perm.WRITE_POSTS, Perm.READ_USERS, Perm.DELETE_USERS],
};

function requirePermission(...needed: Perm[]) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!req.user) { res.status(401).json({ error: "Unauthorized" }); return; }
    const granted = ROLE_PERMS[req.user.role] ?? [];
    if (!needed.every((p) => granted.includes(p))) {
      res.status(403).json({ error: "Forbidden" });
      return;
    }
    next();
  };
}

// Always scope DB queries by tenant/owner ID to block IDOR
async function requirePostOwnership(req: Request, res: Response, next: NextFunction): Promise<void> {
  if (!req.user) { res.status(401).json({ error: "Unauthorized" }); return; }
  const post = await db.posts.findById(req.params.id);
  if (!post) { res.status(404).json({ error: "Not found" }); return; }
  if (post.userId !== req.user.sub && req.user.role !== Role.ADMIN) {
    res.status(403).json({ error: "Forbidden" });
    return;
  }
  next();
}
```

## 5. Mandatory Verification Tests

- `401` on missing, tampered, wrong-algorithm (`alg: none`), wrong-audience, and expired tokens.
- `403` when an authenticated non-owner (`User B`) requests or mutates `User A`'s resource (IDOR check).
- Refresh-token replay test confirming reuse of an already-rotated token revokes the entire token family.
- Cookie flag assertion confirming `HttpOnly`, `Secure`, and `SameSite` attributes on `Set-Cookie`.

## Stop & Escalation Conditions

- **Missing secret management or KMS decision:** If signing keys or session secrets are absent or proposed as committed plaintext, STOP (`BLOCKED`) and escalate via `inbox_send(kind="escalation")` (`DecisionQueueStore`).
- **Ambiguous RBAC / multi-tenant policy:** If role-to-resource permissions or cross-tenant admin rules are unspecified in requirements, mark `NEEDS_CONTEXT` and request clarification via `inbox_send(kind="question")` before shipping default-allow routes.
- **Crypto / compliance boundary:** Never invent custom cryptography or disable TLS/signature verification; after 3 failed auth integration attempts, STOP and escalate with sealed command outputs in `EvidenceStore`.
