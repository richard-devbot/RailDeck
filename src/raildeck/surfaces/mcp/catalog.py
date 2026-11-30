"""Build-recorded DeferredMcpCatalog and Hot/Cold ProgressiveCatalog (Layer 5)."""

from __future__ import annotations

import difflib
import hashlib
import importlib
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from raildeck.surfaces.mcp.registry import HUMAN_ONLY_FORBIDDEN_TOOLS

DEFAULT_CATALOG_PATH = Path(__file__).resolve().parent / "generated" / "mcp_catalog.json"
DEFAULT_DIGEST_PATH = Path(__file__).resolve().parent / "generated" / "mcp_catalog.sha256"
ENV_CATALOG_PROFILE = "RDK_MCP_TOOL_CATALOG_PROFILE"
ENV_TOOL_FAMILIES = "RDK_MCP_TOOL_FAMILIES"
ENV_OUTPUT_SCHEMA_PROFILE = "RDK_MCP_OUTPUT_SCHEMA_PROFILE"

DISCOVERY_REFRESH_GUIDANCE = (
    "Loaded tools are now enabled on this connection and a single batched "
    "notifications/tools/list_changed notification was queued. Hosts that cache "
    "tools/list statically should refresh tools/list after discovery or reconnect "
    "with RDK_MCP_TOOL_CATALOG_PROFILE=full (optionally scoped via RDK_MCP_TOOL_FAMILIES)."
)

_PREVIEW_CHARS = 240
_DEFAULT_DISCOVERY_COUNT = 3
_DISCOVERY_MIN_ITEMS = 1
_DISCOVERY_BATCH_BOUND = 20
_TYPO_SUGGESTION_COUNT = 5
_VALID_PROFILES = frozenset({"hot-cold", "full"})
_VALID_OUTPUT_PROFILES = frozenset({"off", "compact"})


class CatalogIntegrityError(RuntimeError):
    """Raised when the build-recorded MCP catalog fails SHA-256 verification."""


@dataclass(frozen=True)
class CatalogToolEntry:
    """Immutable build-recorded MCP tool metadata loaded without heavy runtime imports."""

    name: str
    family: str
    effect: str
    hot: bool
    description: str
    input_schema: dict[str, Any]
    output_schema: dict[str, Any]
    annotations: dict[str, Any]


@dataclass(frozen=True)
class CatalogConfig:
    """Configuration options for ProgressiveCatalog (env vars overrideable per instance)."""

    profile: str | None = None
    families: str | None = None
    output_schema_profile: str | None = None
    result_budget_bytes: int | None = None
    wire_list_max_bytes: int | None = None


@dataclass(frozen=True)
class DiscoveryResult:
    """Structured result returned by discover_tools with batched change indicator."""

    payload: dict[str, Any]
    newly_enabled: tuple[str, ...]
    list_changed: bool


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _abbreviate(text: str, chars: int = _PREVIEW_CHARS) -> str:
    compact = " ".join(text.split())
    return compact if len(compact) <= chars else compact[: chars - 3].rstrip() + "..."


def _pick_setting(override: str | None, env: Mapping[str, str], key: str, default: str) -> str:
    if override is not None and override.strip():
        return override.strip().lower()
    raw = env.get(key)
    return raw.strip().lower() if raw is not None and raw.strip() else default


def _resolve_limit(name: str, override: int | None, env: Mapping[str, str]) -> int:
    from raildeck.contracts.limits import DEFAULT_LIMIT_REGISTRY

    return DEFAULT_LIMIT_REGISTRY.get(name).resolve(call_value=override, env=env)


def _raise_budget_exceeded(required_bytes: int, effective_bytes: int, reason: str) -> None:
    from raildeck.contracts.limits import DEFAULT_LIMIT_REGISTRY, ResourceConstraintError

    budget = DEFAULT_LIMIT_REGISTRY.get("agent_result_budget_bytes")
    details = budget.to_limit_details(
        effective_value=effective_bytes,
        required_value=required_bytes,
        applies_at="next_call",
    )
    raise ResourceConstraintError(reason, limit=details, code="DISCOVERY_BUDGET_EXCEEDED")


def _parse_entries(raw_tools: Any) -> tuple[CatalogToolEntry, ...]:
    if not isinstance(raw_tools, list):
        raise CatalogIntegrityError("MCP catalog 'tools' must be a list")
    entries: list[CatalogToolEntry] = []
    for item in raw_tools:
        if not isinstance(item, dict):
            raise CatalogIntegrityError("MCP catalog tool entry must be an object")
        name = str(item["name"])
        if name in HUMAN_ONLY_FORBIDDEN_TOOLS:
            raise CatalogIntegrityError(f"Human-only mutation forbidden in MCP catalog: {name}")
        entries.append(
            CatalogToolEntry(
                name=name,
                family=str(item["family"]),
                effect=str(item["effect"]),
                hot=bool(item["hot"]),
                description=str(item["description"]),
                input_schema=dict(item["input_schema"]),
                output_schema=dict(item.get("output_schema", {})),
                annotations=dict(item.get("annotations", {})),
            )
        )
    return tuple(entries)


class DeferredMcpCatalog:
    """Build-recorded MCP catalog verified by SHA-256 without importing runtime/kernel."""

    def __init__(
        self,
        *,
        sha256: str,
        families: tuple[str, ...],
        hot_tools: tuple[str, ...],
        tools: tuple[CatalogToolEntry, ...],
    ) -> None:
        self.sha256 = sha256
        self.families = families
        self.hot_tools = hot_tools
        self._tools = tools
        self._by_name = {entry.name: entry for entry in tools}

    @classmethod
    def load(cls, catalog_path: Path | None = None) -> DeferredMcpCatalog:
        """Load and SHA-256 verify generated/mcp_catalog.json."""
        target = DEFAULT_CATALOG_PATH if catalog_path is None else catalog_path
        if not target.is_file():
            raise CatalogIntegrityError(f"Missing build-recorded MCP catalog: {target}")
        raw_bytes = target.read_bytes()
        digest_file = target.with_suffix(".sha256")
        if digest_file.is_file():
            expected_hex = digest_file.read_text(encoding="utf-8").strip().split()[0]
            if hashlib.sha256(raw_bytes).hexdigest() != expected_hex:
                raise CatalogIntegrityError("MCP catalog file SHA-256 mismatch")
        doc = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(doc, dict) or not isinstance(doc.get("sha256"), str):
            raise CatalogIntegrityError("Malformed MCP catalog JSON document")
        recorded_sha = doc["sha256"]
        body = {k: v for k, v in doc.items() if k != "sha256"}
        if hashlib.sha256(_canonical_bytes(body)).hexdigest() != recorded_sha:
            raise CatalogIntegrityError("MCP catalog payload SHA-256 mismatch")
        return cls(
            sha256=recorded_sha,
            families=tuple(str(item) for item in doc.get("families", [])),
            hot_tools=tuple(str(item) for item in doc.get("hot_tools", [])),
            tools=_parse_entries(doc.get("tools")),
        )

    def all_tools(self) -> tuple[CatalogToolEntry, ...]:
        return self._tools

    def get(self, name: str) -> CatalogToolEntry | None:
        return self._by_name.get(name)


def _parse_families(raw: str | None, valid: frozenset[str]) -> frozenset[str]:
    if raw is None or not raw.strip():
        return valid
    parsed = [part.strip().lower() for part in raw.split(",") if part.strip()]
    if not parsed:
        return valid
    unknown = sorted(set(parsed) - valid)
    if unknown:
        raise ValueError(f"Unknown RDK_MCP_TOOL_FAMILIES: {', '.join(unknown)}")
    return frozenset(parsed)


def _rank_tool(entry: CatalogToolEntry, tokens: list[str]) -> tuple[int, int, str]:
    if not tokens:
        return (0, 0 if not entry.hot else 1, entry.name)
    name_low = entry.name.lower()
    haystack = f"{name_low} {entry.family.lower()} {entry.description.lower()}"
    matched = sum(1 for tok in tokens if tok in haystack)
    name_hits = sum(2 if tok == name_low else 1 for tok in tokens if tok in name_low)
    return (-matched, -name_hits, entry.name)


def _parse_cursor(cursor: str | None, total: int) -> int:
    if cursor is None:
        return 0
    if not cursor.startswith("offset:"):
        raise ValueError(f"Invalid tools/list cursor: {cursor!r}")
    try:
        idx = int(cursor.removeprefix("offset:"))
    except ValueError as exc:
        raise ValueError(f"Invalid tools/list cursor: {cursor!r}") from exc
    if idx < 0 or idx > total:
        raise ValueError(f"tools/list cursor out of bounds: {cursor!r}")
    return idx


class ProgressiveCatalog:
    """Per-connection Hot/Cold MCP catalog with static family scoping and discover_tools."""

    def __init__(
        self,
        deferred: DeferredMcpCatalog,
        *,
        config: CatalogConfig | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        source_env = os.environ if env is None else env
        cfg = CatalogConfig() if config is None else config
        self.profile = _pick_setting(cfg.profile, source_env, ENV_CATALOG_PROFILE, "hot-cold")
        if self.profile not in _VALID_PROFILES:
            raise ValueError(f"Invalid {ENV_CATALOG_PROFILE}: {self.profile!r}")
        self._output_profile = _pick_setting(
            cfg.output_schema_profile, source_env, ENV_OUTPUT_SCHEMA_PROFILE, "off"
        )
        if self._output_profile not in _VALID_OUTPUT_PROFILES:
            raise ValueError(f"Invalid {ENV_OUTPUT_SCHEMA_PROFILE}: {self._output_profile!r}")
        fam_raw = cfg.families if cfg.families is not None else source_env.get(ENV_TOOL_FAMILIES)
        self._deferred = deferred
        self.allowed_families = _parse_families(fam_raw, frozenset(deferred.families))
        self.result_budget_bytes = _resolve_limit(
            "agent_result_budget_bytes", cfg.result_budget_bytes, source_env
        )
        self.wire_list_max_bytes = _resolve_limit(
            "wire_list_max_bytes", cfg.wire_list_max_bytes, source_env
        )
        scoped = [e for e in deferred.all_tools() if e.family in self.allowed_families]
        if self.profile == "hot-cold" and all(e.name != "discover_tools" for e in scoped):
            disc = deferred.get("discover_tools")
            if disc is not None:
                scoped.append(disc)
        self._in_scope = tuple(scoped)
        self._enabled: set[str] = set()
        self._pending_list_changed = False
        self.reset()

    def reset(self) -> None:
        """Reset connection visibility to initial hot (or full) in-scope inventory."""
        if self.profile == "full":
            self._enabled = {e.name for e in self._in_scope}
        else:
            self._enabled = {
                e.name for e in self._in_scope if e.hot or e.name == "discover_tools"
            }
        self._pending_list_changed = False

    def in_scope_tools(self) -> frozenset[str]:
        return frozenset(e.name for e in self._in_scope)

    def advertised_tools(self) -> list[CatalogToolEntry]:
        return [e for e in self._in_scope if e.name in self._enabled]

    def unloaded_cold_tools(self) -> frozenset[str]:
        return frozenset(e.name for e in self._in_scope if e.name not in self._enabled)

    def is_enabled(self, name: str) -> bool:
        return name in self._enabled

    def is_unloaded_cold(self, name: str) -> bool:
        return name in self.unloaded_cold_tools()

    def is_in_scope(self, name: str) -> bool:
        return name in self.in_scope_tools()

    def get_in_scope(self, name: str) -> CatalogToolEntry | None:
        return self._deferred.get(name) if self.is_in_scope(name) else None

    def consume_list_changed(self) -> bool:
        changed = self._pending_list_changed
        self._pending_list_changed = False
        return changed

    def _wire_tool_dict(self, entry: CatalogToolEntry) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": entry.name,
            "description": entry.description,
            "inputSchema": entry.input_schema,
        }
        if self._output_profile == "compact" and entry.output_schema:
            payload["outputSchema"] = entry.output_schema
        return payload

    def list_tools_page(
        self,
        cursor: str | None = None,
        *,
        wire_max_bytes: int | None = None,
    ) -> dict[str, Any]:
        """Return paginated tools/list response strictly under RDK_WIRE_LIST_MAX_BYTES."""
        budget = self.wire_list_max_bytes if wire_max_bytes is None else wire_max_bytes
        if budget < 1:
            raise ValueError("wire_max_bytes must be positive")
        advertised = self.advertised_tools()
        idx = _parse_cursor(cursor, len(advertised))
        page: list[dict[str, Any]] = []
        while idx < len(advertised):
            next_items = [*page, self._wire_tool_dict(advertised[idx])]
            env: dict[str, Any] = {"tools": next_items}
            if (idx + 1) < len(advertised):
                env["nextCursor"] = f"offset:{idx + 1}"
            if page and len(_canonical_bytes(env)) > budget:
                break
            page = next_items
            idx += 1
        result: dict[str, Any] = {"tools": page}
        if idx < len(advertised):
            result["nextCursor"] = f"offset:{idx}"
        return result

    def discover_tools(self, args: dict[str, Any]) -> DiscoveryResult:
        """Execute search/browse or atomic exact-name batch load with budget pre-check."""
        has_names = args.get("names") is not None
        has_search = any(args.get(k) is not None for k in ("query", "offset", "limit"))
        if has_names and has_search:
            raise ValueError(
                "discover_tools accepts either 'names' or 'query'/'offset'/'limit', not both."
            )
        return self._discover_by_names(args["names"]) if has_names else self._discover_search(args)

    def _discover_by_names(self, raw_names: Any) -> DiscoveryResult:
        if not isinstance(raw_names, list) or not (
            _DISCOVERY_MIN_ITEMS <= len(raw_names) <= _DISCOVERY_BATCH_BOUND
        ):
            raise ValueError("discover_tools 'names' must contain 1..20 tool names.")
        ordered: list[str] = []
        for item in raw_names:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("discover_tools 'names' entries must be non-empty strings.")
            if item.strip() not in ordered:
                ordered.append(item.strip())
        in_scope_map = {e.name: e for e in self._in_scope}
        missing = [n for n in ordered if n not in in_scope_map]
        if missing:
            raise ValueError(f"Unknown or out-of-scope MCP tool(s) rejected: {', '.join(missing)}")
        return self._commit_discovery(
            [in_scope_map[n] for n in ordered],
            mode="names",
            meta={"loaded_tools": ordered},
            abbreviate_desc=False,
        )

    def _discover_search(self, args: dict[str, Any]) -> DiscoveryResult:
        query_raw = "" if args.get("query") is None else args["query"]
        if not isinstance(query_raw, str):
            raise ValueError("discover_tools 'query' must be a string.")
        offset = args.get("offset", 0)
        limit = args.get("limit", _DEFAULT_DISCOVERY_COUNT)
        if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
            raise ValueError("discover_tools 'offset' must be a non-negative integer.")
        if (
            not isinstance(limit, int)
            or isinstance(limit, bool)
            or not (_DISCOVERY_MIN_ITEMS <= limit <= _DISCOVERY_BATCH_BOUND)
        ):
            raise ValueError("discover_tools 'limit' must be between 1 and 20.")
        tokens = [tok for tok in query_raw.lower().split() if tok]
        candidates = [e for e in self._in_scope if e.name != "discover_tools"]
        if tokens:
            candidates = [e for e in candidates if _rank_tool(e, tokens)[0] < 0]
        candidates.sort(key=lambda e: _rank_tool(e, tokens))
        selected = candidates[offset : offset + limit]
        return self._commit_discovery(
            selected,
            mode="search",
            meta={
                "query": query_raw,
                "offset": offset,
                "limit": limit,
                "total_matches": len(candidates),
                "has_more": (offset + len(selected)) < len(candidates),
            },
            abbreviate_desc=True,
        )

    def _commit_discovery(
        self,
        entries: list[CatalogToolEntry],
        *,
        mode: str,
        meta: dict[str, Any],
        abbreviate_desc: bool,
    ) -> DiscoveryResult:
        newly_enabled = tuple(e.name for e in entries if e.name not in self._enabled)
        reply: dict[str, Any] = {
            "mode": mode,
            **meta,
            "tools": [
                {
                    "name": e.name,
                    "family": e.family,
                    "effect": e.effect,
                    "description": _abbreviate(e.description) if abbreviate_desc else e.description,
                    "input_schema": e.input_schema,
                }
                for e in entries
            ],
            "newly_enabled": list(newly_enabled),
            "list_changed": bool(newly_enabled),
            "refresh_guidance": DISCOVERY_REFRESH_GUIDANCE,
        }
        encoded_size = len(_canonical_bytes(reply))
        if encoded_size > self.result_budget_bytes:
            _raise_budget_exceeded(
                encoded_size,
                self.result_budget_bytes,
                f"discover_tools reply ({encoded_size} B) exceeds budget "
                f"({self.result_budget_bytes} B); lower 'limit' or request fewer 'names'.",
            )
        if newly_enabled:
            self._enabled.update(newly_enabled)
            self._pending_list_changed = True
        return DiscoveryResult(reply, newly_enabled, bool(newly_enabled))

    def suggest_advertised_tools(self, unknown_name: str) -> list[str]:
        """Suggest up to 5 closest currently advertised tool names on typos."""
        probe = unknown_name.strip().lower()
        advertised = [e.name for e in self.advertised_tools()]
        if not advertised:
            return []
        probe_tokens = set(probe.replace("-", "_").split("_"))

        def score(name: str) -> tuple[float, str]:
            ratio = difflib.SequenceMatcher(None, probe, name.lower()).ratio()
            overlap = len(probe_tokens & set(name.lower().split("_"))) * 0.25
            return (-(ratio + overlap), name)

        return sorted(advertised, key=score)[:_TYPO_SUGGESTION_COUNT]


def load_optional_packs_catalog() -> Any | None:
    """Dynamically load optional `raildeck_packs.catalog` without a hard core dependency."""
    try:
        return importlib.import_module("raildeck_packs.catalog")
    except ImportError:
        return None


def playbook_resource_templates() -> list[dict[str, Any]]:
    """Return URI templates for Raildeck core playbooks, skills, and optional packs."""
    specs = (
        ("raildeck://playbook/stage/{stage_id}", "Stage Playbook"),
        ("raildeck://playbook/core/{role}", "Core Role Playbook"),
        ("raildeck://skill/{skill_id}", "Skill Playbook"),
        ("raildeck://playbook/specialist/{specialist_id}", "Specialist Playbook"),
        ("raildeck://playbook/compliance/{pack_id}", "Compliance Mapping"),
    )
    return [{"uriTemplate": u, "name": n, "mimeType": "text/markdown"} for u, n in specs]


def _md_res(uri: str, name: str, description: str) -> dict[str, Any]:
    return {"uri": uri, "name": name, "description": description, "mimeType": "text/markdown"}


def _pack_resources(packs_mod: Any, seen_uris: set[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for sk in packs_mod.list_skills():
        uri = f"raildeck://skill/{sk['id']}"
        if uri not in seen_uris:
            seen_uris.add(uri)
            desc = _abbreviate(str(sk.get("description") or ""))
            out.append(_md_res(uri, str(sk.get("name") or sk["id"]), desc))
    for sp in packs_mod.list_specialists():
        uri = f"raildeck://playbook/specialist/{sp['id']}"
        desc = _abbreviate(str(sp.get("description") or ""))
        out.append(_md_res(uri, str(sp.get("name") or sp["id"]), desc))
    for pk in packs_mod.list_packs():
        pid = str(pk.get("id") or "")
        if pid.startswith("compliance-"):
            desc = _abbreviate(str(pk.get("description") or ""))
            uri = f"raildeck://playbook/compliance/{pid}"
            out.append(_md_res(uri, str(pk.get("name") or pid), desc))
    return out


def list_playbook_resources() -> list[dict[str, Any]]:
    """Build lightweight MCP resources/list metadata for core playbooks + optional packs."""
    from raildeck.playbooks.loader import list_playbooks

    resources: list[dict[str, Any]] = []
    seen_uris: set[str] = set()
    for item in list_playbooks(include_rubrics=False, caller_role="builder"):
        uri = str(item["uri"])
        seen_uris.add(uri)
        desc = f"Raildeck {item['kind']} ({item['id']}, sha256={str(item['sha256'])[:12]})."
        resources.append(_md_res(uri, str(item["title"]), desc))
    packs_mod = load_optional_packs_catalog()
    if packs_mod is not None:
        resources.extend(_pack_resources(packs_mod, seen_uris))
    return resources


_CORE_SKILL_STAGES: dict[str, tuple[str, ...]] = {
    "plan-eng-review": ("04-planning", "06-architecture"),
    "code-review-pr": ("07-code",),
    "investigate": ("07-code", "08-testing", "11-feedback-loop"),
    "security-owasp": ("07-code", "12-security-threat-model", "13-compliance-checker"),
    "qa-only": ("08-testing",),
    "document-release": ("03-documentation", "09-deployment", "10-summary"),
}


def _append_pack_hits(
    packs_mod: Any,
    query: str,
    stage: str | None,
    state: tuple[list[dict[str, Any]], set[tuple[str, str]], int],
) -> None:
    results, seen, cap = state
    for hit in packs_mod.search_catalog(query, stage=stage, limit=cap + len(seen) + 8):
        raw_kind = str(hit.get("kind") or "skill")
        hid = str(hit.get("id") or "")
        if raw_kind == "pack" and not hid.startswith("compliance-"):
            continue
        kind = "compliance" if raw_kind == "pack" else raw_kind
        if (kind, hid) in seen:
            continue
        seen.add((kind, hid))
        uri = f"raildeck://skill/{hid}" if kind == "skill" else f"raildeck://playbook/{kind}/{hid}"
        results.append({
            "id": hid, "kind": kind, "source": "raildeck-packs", "uri": uri,
            "name": str(hit.get("name") or hid),
            "description": _abbreviate(str(hit.get("description") or "")),
            "stage_ids": list(hit.get("stage_ids") or []),
        })
        if len(results) >= cap:
            break


def search_skills_and_packs(
    query: str = "",
    *,
    stage: str | None = None,
    limit: int = 10,
) -> dict[str, Any]:
    """Search core playbooks skills plus optional raildeck-packs without dumping bodies."""
    from raildeck.playbooks.loader import CORE_SKILL_IDS, load_core_skill

    cleaned = query.strip()
    stage_key = stage.strip().lower() if isinstance(stage, str) and stage.strip() else None
    tokens = [tok for tok in cleaned.lower().split() if tok]
    cap = max(1, min(int(limit), 50))
    results: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for skill_id in CORE_SKILL_IDS:
        stages = _CORE_SKILL_STAGES.get(skill_id, ())
        if stage_key is not None and stage_key not in stages:
            continue
        doc = load_core_skill(skill_id)
        haystack = f"{doc.id} {doc.title} {doc.content[:400]}".lower()
        if tokens and not all(tok in haystack for tok in tokens):
            continue
        seen.add(("skill", doc.id))
        results.append({
            "id": doc.id, "kind": "skill", "source": "core", "uri": doc.uri,
            "name": doc.title, "sha256": doc.sha256, "stage_ids": list(stages),
        })
    packs_mod = load_optional_packs_catalog()
    if packs_mod is not None and len(results) < cap:
        _append_pack_hits(packs_mod, cleaned, stage_key, (results, seen, cap))
    trimmed = results[:cap]
    return {
        "query": cleaned, "stage": stage_key,
        "packs_installed": packs_mod is not None, "count": len(trimmed), "skills": trimmed,
    }
