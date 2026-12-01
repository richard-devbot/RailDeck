---
id: documentation-generation-doc-generate
kind: skill
version: "2.1.0"
name: documentation-generation-doc-generate
stage_ids: [03-documentation, 10-summary]
roles: [builder, validator]
visibility: all
stack_tags: [python, typescript, rest, github-actions]
routing_tier: library
output_schema: documentation.json
token_budget: 1200
license: MIT
collection: documentation-writing
description: "Use PROACTIVELY when generating or refreshing OpenAPI specs, AST-extracted API references, architecture diagrams, setup guides, or CI docs-verification checks directly from code."
---

# Automated Documentation Generation

## Mission & Activation
- Use when deriving API specs, module references, architecture docs, or runbooks directly from source code so documentation stays synchronized with shipped implementation.
- Extract endpoints, schemas, CLI flags, and env vars programmatically from code/AST rather than transcribing from memory; verify every command and link before finishing.
- Seal generated doc diffs and link/schema validation outputs in `EvidenceStore` via `store_evidence`.

## 1. Five-Pillar Code-to-Docs Pipeline

| Pillar | Source of Truth | Generated Artifact | Verification Check |
|---|---|---|---|
| **API Reference** | Route decorators, Pydantic/Zod schemas, OpenAPI export | `openapi.yaml` + endpoint examples | OpenAPI schema validation (`0` errors) |
| **Architecture** | Service manifests, module imports, DB schema | Mermaid C4 / sequence / ERD diagrams | All named services match repo directories |
| **Code & Config** | Docstrings, typed config schemas (`ConfigSchema`) | Env-var table + module reference | Every required env var listed with type/default |
| **User / Operator Guide** | CLI `--help`, `Makefile`/`pyproject.toml` scripts | Quickstart, install, troubleshooting | Every documented CLI command exits `0` |
| **CI Automation** | Docs lint & freshness scripts | CI `--check` gate in workflow | Fails PR if code/schema changes leave docs stale |

## 2. Programmatic Extraction Patterns

### Python AST Route & Schema Inspection
```python
import ast
from pathlib import Path

def extract_pydantic_models(path: Path) -> list[dict[str, object]]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    models: list[dict[str, object]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and any(
            getattr(base, "id", "") == "BaseModel" for base in node.bases
        ):
            fields = [
                {
                    "name": item.target.id,
                    "type": ast.unparse(item.annotation),
                    "required": item.value is None,
                }
                for item in node.body
                if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name)
            ]
            models.append({"name": node.name, "doc": ast.get_docstring(node) or "", "fields": fields})
    return models
```

### OpenAPI 3.1 Minimum Endpoint Contract
- Include `operationId`, `summary`, `tags`, explicit `security` scheme (`bearerAuth`), bounded pagination query params (`page`, `limit <= 100`), typed `200`/`201` responses, and `400`/`401`/`403`/`404`/`422`/`429` error responses referencing shared `ErrorEnvelope` component schema.

## 3. Documentation Quality Gate

- **Zero stale placeholders:** Reject `TBD`, `TODO`, `<INSERT_HERE>`, or broken relative links.
- **Exact command parity:** Every shell snippet in README/guides must match real scripts in `pyproject.toml`, `package.json`, or `Makefile`.
- **Accessibility & structure:** Use semantic headings (`#` -> `##` -> `###`), descriptive link text, and alt text/captions for every diagram or image.
- **CI freshness check:** Wire a deterministic `--check` command (e.g., schema export diff) so CI fails whenever public contracts drift from docs.

## Stop & Escalation Conditions

- **Undocumented public contract or conflicting sources:** If code and existing product specifications contradict each other on public behavior, STOP (`NEEDS_CONTEXT`) and ask via `inbox_send(kind="question")` instead of guessing.
- **Secret exposure risk:** Never copy real tokens, internal credentials, or customer PII from `.env` or logs into generated examples; halt (`BLOCKED`) if sensitive fixtures are found.
- **3-strike rule:** After 3 failed OpenAPI/doc build checks, STOP and record sealed stderr in `EvidenceStore`.
