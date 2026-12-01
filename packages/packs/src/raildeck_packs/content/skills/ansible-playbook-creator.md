---
id: ansible-playbook-creator
kind: skill
version: "2.1.0"
name: ansible-playbook-creator
stage_ids: [09-deployment]
roles: [builder, validator]
visibility: all
stack_tags: [ansible, security, tailwind]
routing_tier: library
output_schema: deployment_report.json
token_budget: 1000
license: MIT
collection: devops-deployment
description: "This skill creates Ansible playbooks for automating configuration management tasks. It generates production-ready, multi-platform playbooks based on user-defined requirements, incorporating best practices and a security-first approach."
---

# Ansible Playbook Creator

## Overview

This skill empowers the agent to generate Ansible playbooks, streamlining infrastructure automation. It takes your specifications and translates them into executable Ansible code, allowing for repeatable and reliable deployments.

## How It Works

1. **Receiving User Request**: the agent receives the user's request for an Ansible playbook, including details about the desired configuration.
2. **Generating Playbook**: Based on the user's input, the agent utilizes the `ansible-playbook-creator` plugin to generate a complete Ansible playbook.
3. **Presenting the Playbook**: the agent presents the generated Ansible playbook to the user for review and execution.

## When to Use This Skill

This skill activates when you need to:
- Automate server configuration management tasks.
- Deploy applications across multiple servers consistently.
- Create repeatable and reliable infrastructure setups.

## Examples

### Example 1: Setting up a web server

User request: "Create an Ansible playbook to install and configure Apache on Ubuntu servers."

The skill will:
1. Generate an Ansible playbook that installs the Apache web server and configures it with a default virtual host.
2. Present the playbook to the user, ready for execution against Ubuntu servers.

### Example 2: Deploying a Docker container

User request: "Generate an Ansible playbook to deploy a Docker container running Nginx on CentOS servers."

The skill will:
1. Generate an Ansible playbook that installs Docker, pulls the Nginx image, and runs it as a container on CentOS servers.
2. Provide the playbook to the user for immediate deployment.

## Best Practices

- **Specificity**: Provide detailed requirements for the desired configuration to generate accurate playbooks.
- **Security**: Review the generated playbooks for security best practices before deploying them in production.
- **Testing**: Always test generated playbooks in a staging environment before applying them to production servers.

## Integration

This skill integrates with the agent's core capabilities by providing a specialized tool for Ansible playbook creation. It enhances the agent's ability to assist with DevOps tasks and infrastructure automation.

## Stop & Escalation Conditions
- **Missing context or ambiguous requirements:** STOP (`NEEDS_CONTEXT`) and escalate via `inbox_send(kind="question")` (`DecisionQueueStore`) rather than guessing.
- **Blocked or unsafe change:** If required tools/tests fail to run or a change risks data loss or security regression, record `UNAVAILABLE`/`BLOCKED` and escalate via `DecisionQueueStore`.
- **3-strike rule:** After 3 failed attempts on the same normalized error signature, STOP and seal exact command outputs in `EvidenceStore`.
