---
id: backup-strategy-implementor
kind: skill
version: "2.1.0"
name: backup-strategy-implementor
stage_ids: [06-architecture]
roles: [builder, validator]
visibility: all
stack_tags: [sql]
routing_tier: library
output_schema: system_design.json
token_budget: 1000
license: MIT
collection: architecture-design
description: "This skill implements backup strategies for databases and applications. It generates configuration files and setup code to ensure data protection and disaster recovery."
---

# Backup Strategy Implementor

## Overview

This skill empowers the agent to generate and implement robust backup strategies for databases and applications. It provides ready-to-use configurations and setup scripts, streamlining the process of data protection and disaster recovery.

## How It Works

1. **Analyzing Requirements**: The skill analyzes the user's specific requirements, including database type, application architecture, and desired backup frequency.
2. **Generating Configuration**: Based on the requirements, the skill generates optimized configuration files for the chosen backup solution.
3. **Creating Setup Code**: The skill creates setup code (e.g., scripts, commands) to automate the backup process and ensure its consistency.

## When to Use This Skill

This skill activates when you need to:
- Implement a new backup strategy for a database or application.
- Automate existing backup processes.
- Configure backups for disaster recovery purposes.

## Examples

### Example 1: Setting up daily backups for a PostgreSQL database.

User request: "Implement daily backups for my PostgreSQL database named 'users_db' to an AWS S3 bucket."

The skill will:
1. Generate a `pg_dump` script configured to backup the 'users_db' database and upload it to the specified S3 bucket.
2. Provide instructions for scheduling the script to run daily using `cron`.

### Example 2: Configuring application-level backups for a Dockerized application.

User request: "Configure application-level backups for my Dockerized application. I want to backup the application's data directory every hour."

The skill will:
1. Generate a Docker Compose configuration that includes a volume for the application's data directory.
2. Create a backup script to copy the volume's contents to a backup location.
3. Provide instructions for scheduling the backup script using a Docker container and `cron`.

## Best Practices

- **Security**: Always encrypt backup data, both in transit and at rest.
- **Retention**: Implement a well-defined backup retention policy to manage storage costs and meet compliance requirements.
- **Testing**: Regularly test backup and restore procedures to ensure their effectiveness.

## Integration

This skill can be integrated with other tools and plugins, such as infrastructure-as-code tools (e.g., Terraform, CloudFormation) to automate the deployment and configuration of backup infrastructure. It can also work with monitoring tools to provide alerts on backup failures.

## Stop & Escalation Conditions
- **Missing context or ambiguous requirements:** STOP (`NEEDS_CONTEXT`) and escalate via `inbox_send(kind="question")` (`DecisionQueueStore`) rather than guessing.
- **Blocked or unsafe change:** If required tools/tests fail to run or a change risks data loss or security regression, record `UNAVAILABLE`/`BLOCKED` and escalate via `DecisionQueueStore`.
- **3-strike rule:** After 3 failed attempts on the same normalized error signature, STOP and seal exact command outputs in `EvidenceStore`.
