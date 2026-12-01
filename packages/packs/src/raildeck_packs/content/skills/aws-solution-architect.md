---
id: aws-solution-architect
kind: skill
version: "2.1.0"
name: aws-solution-architect
stage_ids: [06-architecture, 09-deployment, 14-cost-estimation]
roles: [builder, validator]
visibility: all
stack_tags: [aws, terraform, docker, kubernetes, security]
routing_tier: library
output_schema: system_design.json
token_budget: 1400
license: MIT
collection: devops-deployment
description: "Use PROACTIVELY when designing AWS cloud architectures, selecting managed AWS compute/data/messaging services, enforcing Well-Architected guardrails, or estimating AWS workload costs."
---

# AWS Solution Architect

## Mission & Activation
- Use when selecting AWS services, designing VPC/IAM/multi-AZ topologies, authoring Terraform/CDK specs, or reviewing workloads against the 6 AWS Well-Architected pillars.
- Prefer managed, least-privilege, multi-AZ primitives over bespoke EC2 fleets; justify every service choice with concrete latency, throughput, RPO/RTO, and cost trade-offs.
- Seal architecture diagrams, IaC validation plans (`terraform plan`), and cost tables in `EvidenceStore` via `store_evidence`.

## 1. AWS Service Selection Decision Matrices

### Compute
| Workload Requirement | Recommended Service | Key Constraints / Guardrails |
|---|---|---|
| Event-driven, bursty, `< 15m` runtime | **AWS Lambda** | 128 MB–10 GB RAM, cold-start budget, SQS/DLQ for async retries |
| Containerized web/API services, predictable traffic | **ECS Fargate** | Zero EC2 patching, ALB + autoscaling, private subnets |
| Multi-team Kubernetes ecosystem / custom operators | **EKS** | Justify control-plane + cluster-ops overhead vs ECS Fargate |
| Simple container from repo with minimal networking | **App Runner** | Low ops overhead; limited custom VPC/ALB routing |
| GPU/ML training or specialized kernel tuning | **EC2 (ASG / Batch)** | Spot + On-Demand mix, IMDSv2 enforced, SSM Session Manager (no SSH) |

### Storage & Databases
| Data Pattern | Recommended Service | HA / Backup Guardrail |
|---|---|---|
| Transactional relational OLTP | **RDS PostgreSQL / Aurora** | Multi-AZ, automated backups + PITR, RDS Proxy for Lambda |
| Single-digit ms key-value / high-scale NoSQL | **DynamoDB** | On-demand or provisioned autoscaling, PITR enabled, explicit PK/SK access patterns |
| Object / static / archive blobs | **S3** | Block Public Access ON, SSE-KMS, versioning + lifecycle transitions (Glacier) |
| Sub-ms cache / rate limits / sessions | **ElastiCache (Valkey/Redis)** | Replication group across AZs, transit + at-rest encryption, AUTH token |
| Decoupling & fan-out messaging | **SQS + SNS / EventBridge** | Mandatory Dead-Letter Queue (DLQ) + CloudWatch alarm on DLQ depth `> 0` |

## 2. AWS Well-Architected Non-Negotiable Baseline

1. **Security (Zero-Trust):**
   - Private subnets for compute and databases; only ALB / CloudFront / API Gateway on public edge.
   - Least-privilege IAM roles (no `"Action": "*"` or `"Resource": "*"`); use OIDC federation for GitHub Actions (zero static IAM access keys).
   - Secrets exclusively in AWS Secrets Manager or SSM Parameter Store (`SecureString`), encrypted with KMS CMKs; S3 public access blocked account-wide.
2. **Reliability:**
   - Multi-AZ deployment for stateless compute and primary databases; explicit RPO/RTO targets and tested restore runbook.
   - Health checks, circuit breakers, exponential backoff with jitter, and SQS DLQs on every async consumer.
3. **Operational Excellence & Cost:**
   - 100% IaC (Terraform/CDK) with mandatory resource tags (`env`, `service`, `owner`, `cost-center`).
   - Structured JSON logs to CloudWatch with finite retention (`30–90d`, never infinite) + AWS Budgets alerts at `50%/80%/100%`.
   - Right-size compute first, adopt Graviton (`arm64`) where supported, and use Savings Plans / Spot for steady or fault-tolerant workloads.

## 3. Architecture Review Deliverable

- VPC & subnet layout (public edge vs private app vs isolated data subnets, NAT/VPC endpoints to cut NAT egress cost).
- Service selection table with explicit rejected alternatives and numeric reversal triggers.
- Monthly cost envelope (`low / expected / high`) breaking down compute, DB, storage, NAT/egress, and observability.

## Stop & Escalation Conditions

- **Missing compliance/region/budget constraints:** If data residency, HIPAA/PCI BAA requirements, or monthly budget ceiling are unspecified, STOP (`NEEDS_CONTEXT`) and escalate via `inbox_send(kind="question")`.
- **Wildcard IAM or public data store:** If a proposed IaC plan exposes RDS/S3 publicly or grants `*:*` IAM privileges, mark `BLOCKED` and escalate via `DecisionQueueStore`.
- **3-strike rule:** After 3 failed IaC validation or architecture trade-off cycles, STOP and seal exact plan outputs in `EvidenceStore`.
