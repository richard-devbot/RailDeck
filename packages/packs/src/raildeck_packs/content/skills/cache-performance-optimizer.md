---
id: cache-performance-optimizer
kind: skill
version: "2.1.0"
name: cache-performance-optimizer
stage_ids: [08-testing, 14-cost-estimation]
roles: [builder, validator]
visibility: all
stack_tags: ["*"]
routing_tier: library
output_schema: test_report.json
token_budget: 1000
license: MIT
collection: performance-monitoring
description: "This skill enables the agent to analyze and improve application caching strategies. It optimizes cache hit rates, TTL configurations, cache key design, and invalidation strategies."
---

# Cache Performance Optimizer

## Overview

This skill empowers the agent to diagnose and resolve caching-related performance issues. It guides users through a comprehensive optimization process, ensuring efficient use of caching resources.

## How It Works

1. **Identify Caching Implementation**: Locates the caching implementation within the project (e.g., Redis, Memcached, in-memory caches).
2. **Analyze Cache Configuration**: Examines the existing cache configuration, including TTL values, eviction policies, and key structures.
3. **Recommend Optimizations**: Suggests improvements to cache hit rates, TTLs, key design, invalidation strategies, and memory usage.

## When to Use This Skill

This skill activates when you need to:
- Improve application performance by optimizing caching mechanisms.
- Identify and resolve caching-related bottlenecks.
- Review and improve cache key design for better hit rates.

## Examples

### Example 1: Optimizing Redis Cache

User request: "Optimize Redis cache performance."

The skill will:
1. Analyze the Redis configuration, including TTLs and memory usage.
2. Recommend optimal TTL values based on data access patterns.

### Example 2: Improving Cache Hit Rate

User request: "Improve cache hit rate in my application."

The skill will:
1. Analyze cache key design and identify potential areas for improvement.
2. Suggest more effective cache key structures to increase hit rates.

## Best Practices

- **TTL Management**: Set appropriate TTL values to balance data freshness and cache hit rates.
- **Key Design**: Use consistent and well-structured cache keys for efficient retrieval.
- **Invalidation Strategies**: Implement proper cache invalidation strategies to avoid serving stale data.

## Integration

This skill can integrate with code analysis tools to automatically identify caching implementations and configuration. It can also work with monitoring tools to track cache hit rates and performance metrics.

## Stop & Escalation Conditions
- **Missing context or ambiguous requirements:** STOP (`NEEDS_CONTEXT`) and escalate via `inbox_send(kind="question")` (`DecisionQueueStore`) rather than guessing.
- **Blocked or unsafe change:** If required tools/tests fail to run or a change risks data loss or security regression, record `UNAVAILABLE`/`BLOCKED` and escalate via `DecisionQueueStore`.
- **3-strike rule:** After 3 failed attempts on the same normalized error signature, STOP and seal exact command outputs in `EvidenceStore`.
