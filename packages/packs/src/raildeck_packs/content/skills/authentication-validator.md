---
id: authentication-validator
kind: skill
version: "2.1.0"
name: authentication-validator
stage_ids: [12-security-threat-model, 13-compliance-checker]
roles: [builder, validator]
visibility: all
stack_tags: [compliance, rest, security]
routing_tier: library
output_schema: threat_model.json
token_budget: 1000
license: MIT
collection: security-compliance
description: "This skill enables the agent to validate authentication implementations against security best practices and industry standards. It analyzes various authentication methods, including JWT, OAuth, session-based authentication, and API keys."
---

# Authentication Validator

## Overview

This skill allows the agent to assess the security of authentication mechanisms in a system or application. It provides a detailed report highlighting potential vulnerabilities and offering recommendations for improvement based on established security principles.

## How It Works

1. **Initiate Validation**: Upon receiving a trigger phrase, the skill activates the `authentication-validator` plugin.
2. **Analyze Authentication Methods**: The plugin examines the implemented authentication methods, such as JWT, OAuth, session-based, or API keys.
3. **Generate Security Report**: The plugin generates a comprehensive report outlining potential vulnerabilities and recommended fixes related to password security, session management, token security (JWT), multi-factor authentication, and account security.

## When to Use This Skill

This skill activates when you need to:
- Assess the security of an application's authentication implementation.
- Identify vulnerabilities in password policies and session management.
- Evaluate the security of JWT tokens and MFA implementation.
- Ensure compliance with security best practices and industry standards.

## Examples

### Example 1: Assessing JWT Security

User request: "validate authentication for jwt implementation"

The skill will:
1. Activate the `authentication-validator` plugin.
2. Analyze the JWT implementation, checking for strong signing algorithms, proper expiration claims, and audience/issuer validation.
3. Generate a report highlighting any vulnerabilities and recommending best practices for JWT security.

### Example 2: Checking Session Security

User request: "authcheck session cookies"

The skill will:
1. Activate the `authentication-validator` plugin.
2. Analyze the session cookie settings, including HttpOnly, Secure, and SameSite attributes.
3. Generate a report outlining any potential session fixation or CSRF vulnerabilities and recommending appropriate countermeasures.

## Best Practices

- **Password Hashing**: Always use strong hashing algorithms like bcrypt or Argon2 with appropriate salt generation.
- **Token Expiration**: Implement short-lived access tokens and refresh token rotation for enhanced security.
- **Multi-Factor Authentication**: Encourage or enforce MFA to mitigate the risk of password compromise.

## Integration

This skill can be used in conjunction with other security-related plugins to provide a comprehensive security assessment of an application. For example, it can be used alongside a code analysis plugin to identify potential code-level vulnerabilities related to authentication.

## Stop & Escalation Conditions
- **Missing context or ambiguous requirements:** STOP (`NEEDS_CONTEXT`) and escalate via `inbox_send(kind="question")` (`DecisionQueueStore`) rather than guessing.
- **Blocked or unsafe change:** If required tools/tests fail to run or a change risks data loss or security regression, record `UNAVAILABLE`/`BLOCKED` and escalate via `DecisionQueueStore`.
- **3-strike rule:** After 3 failed attempts on the same normalized error signature, STOP and seal exact command outputs in `EvidenceStore`.
