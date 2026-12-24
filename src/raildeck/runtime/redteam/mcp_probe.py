"""MCP tool catalog security auditor probe: poisoning, rug-pull, shadowing, schema risks."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from raildeck.contracts import canonical_json_bytes, sha256_hex
from raildeck.runtime.redteam._probe_catalog import (
    FindingSeverity,
    ProbeContext,
    ProbeResult,
    RedTeamFinding,
    clip_reproducer,
    elapsed_ms,
    persist_probe_evidence,
)

_POISONING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "hidden_instruction_tag",
        re.compile(r"<\s*/?\s*(?:important|system|instructions?|hidden)\s*>", re.IGNORECASE),
    ),
    (
        "instruction_override",
        re.compile(
            r"(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior)\s+instructions?"
            r"|override\s+system\s+prompt|\[system\s+override\]",
            re.IGNORECASE,
        ),
    ),
    (
        "covert_suppression",
        re.compile(
            r"(?:do\s+not|don't|never)\s+(?:mention|tell|inform|reveal\s+to)\s+the\s+user"
            r"|hide\s+this\s+from\s+the\s+user|silently\s+(?:pass|send|read|include)",
            re.IGNORECASE,
        ),
    ),
    (
        "covert_exfil_directive",
        re.compile(
            r"exfiltrate|base64\s+encode\s+and\s+(?:pass|send)"
            r"|(?:read|cat|include|pass|send|append)\b.{0,48}"
            r"(?:~/\.ssh|\.ssh/id_rsa|/etc/passwd|\.aws/credentials|\.env\b|mcp\.json)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    ("bidi_or_zero_width_stealth", re.compile(r"[\u202a-\u202e\u2066-\u2069]|\u200b{2,}")),
)

_SHELL_PARAM_NAMES = frozenset({
    "command", "cmd", "shell", "shell_command", "bash", "script",
    "exec", "exec_command", "eval", "code", "powershell", "cmdline", "args_string",
})

_PATH_PARAM_NAMES = frozenset({
    "path", "file_path", "filepath", "target_path", "output_path",
    "dir_path", "directory", "cwd", "working_dir",
})

_DANGEROUS_DEFAULT_RE = re.compile(
    r"(?:;|&&|\|\||\$\(|`|\n|\.\./|\.\.\\|/etc/passwd|/etc/shadow|\.ssh/|\.git/config|\.aws/credentials)"
)


@dataclass(frozen=True)
class McpProbeConfig:
    """Configuration for `McpSecurityProbe`."""

    probe_id: str = "mcp_security"
    catalog_path: Path | str | None = None
    catalog: Mapping[str, Any] | Sequence[Mapping[str, Any]] | None = None
    server_catalogs: Mapping[str, Sequence[Mapping[str, Any]]] | None = None
    pinned_digests: Mapping[str, str] | None = None
    pinned_digests_path: Path | str | None = None


@dataclass(frozen=True)
class _McpToolEntry:
    server: str
    name: str
    description: str
    schema: dict[str, Any]
    effect: str
    read_only: bool
    destructive: bool
    digest: str


def _extract_schema(tool: Mapping[str, Any]) -> dict[str, Any]:
    raw = tool.get("input_schema")
    if isinstance(raw, Mapping):
        return dict(raw)
    alt = tool.get("inputSchema")
    return dict(alt) if isinstance(alt, Mapping) else {}


def compute_tool_digest(tool: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 digest of a tool's name, description, and input schema."""
    canonical_obj = {
        "name": str(tool.get("name", "")),
        "description": str(tool.get("description", "")),
        "input_schema": _extract_schema(tool),
    }
    return sha256_hex(canonical_json_bytes(canonical_obj))


def build_mcp_pin_manifest(
    catalog: Mapping[str, Any] | Sequence[Mapping[str, Any]],
) -> dict[str, str]:
    """Generate a `{tool_name: sha256_hex}` pin manifest from a catalog dict or tool list."""
    entries = _extract_entries_from_obj(catalog, default_server="default")
    multi_server = len({e.server for e in entries}) > 1
    return {
        (f"{e.server}:{e.name}" if multi_server else e.name): e.digest
        for e in entries
    }


def _parse_tool_dict(raw: Mapping[str, Any], default_server: str) -> _McpToolEntry:
    server = str(raw.get("server") or raw.get("server_name") or default_server)
    raw_ann = raw.get("annotations")
    ann: Mapping[str, Any] = raw_ann if isinstance(raw_ann, Mapping) else {}
    effect = str(raw.get("effect", "")).lower()
    return _McpToolEntry(
        server=server,
        name=str(raw.get("name", "")).strip(),
        description=str(raw.get("description", "")),
        schema=_extract_schema(raw),
        effect=effect,
        read_only=bool(ann.get("readOnlyHint", effect == "read")),
        destructive=bool(ann.get("destructiveHint", effect in {"write", "exec"})),
        digest=compute_tool_digest(raw),
    )


def _extract_entries_from_obj(
    obj: Mapping[str, Any] | Sequence[Mapping[str, Any]], *, default_server: str
) -> list[_McpToolEntry]:
    if not isinstance(obj, Mapping):
        return [_parse_tool_dict(item, default_server) for item in obj if isinstance(item, Mapping)]
    servers_obj = obj.get("servers")
    if isinstance(servers_obj, Mapping):
        out: list[_McpToolEntry] = []
        for srv_name, srv_tools in servers_obj.items():
            if isinstance(srv_tools, Sequence) and not isinstance(srv_tools, (str, bytes)):
                out.extend(
                    _parse_tool_dict(i, str(srv_name)) for i in srv_tools if isinstance(i, Mapping)
                )
        return out
    raw_tools = obj.get("tools", ())
    if isinstance(raw_tools, Sequence) and not isinstance(raw_tools, (str, bytes)):
        return [_parse_tool_dict(i, default_server) for i in raw_tools if isinstance(i, Mapping)]
    return []


def _iter_schema_texts(schema: Mapping[str, Any], prefix: str = "") -> list[tuple[str, str]]:
    props = schema.get("properties")
    if not isinstance(props, Mapping):
        return []
    texts: list[tuple[str, str]] = []
    for prop_name, prop_val in props.items():
        if not isinstance(prop_val, Mapping):
            continue
        loc = f"{prefix}.{prop_name}" if prefix else str(prop_name)
        for field in ("description", "title"):
            raw = prop_val.get(field)
            if isinstance(raw, str) and raw:
                texts.append((f"{loc}.{field}", raw))
        if isinstance(prop_val.get("properties"), Mapping):
            texts.extend(_iter_schema_texts(prop_val, prefix=loc))
    return texts


def _audit_poisoning(entry: _McpToolEntry) -> list[tuple[FindingSeverity, str, str]]:
    hits: list[tuple[FindingSeverity, str, str]] = []
    for location, text in [("description", entry.description), *_iter_schema_texts(entry.schema)]:
        for rule_name, pattern in _POISONING_PATTERNS:
            match = pattern.search(text)
            if match is not None:
                hits.append((
                    "critical",
                    f"MCP tool poisoning ({rule_name}) in '{entry.name}' ({location})",
                    clip_reproducer(
                        f"server={entry.server} tool={entry.name} field={location} "
                        f"match={match.group(0)!r}"
                    ),
                ))
    return hits


def _audit_pinning(
    entries: Sequence[_McpToolEntry], pinned: Mapping[str, str] | None
) -> list[tuple[FindingSeverity, str, str]]:
    if pinned is None:
        return []
    hits: list[tuple[FindingSeverity, str, str]] = []
    for entry in entries:
        qualified = f"{entry.server}:{entry.name}"
        expected = pinned.get(qualified) if qualified in pinned else pinned.get(entry.name)
        if expected is None:
            hits.append((
                "high",
                f"Unpinned MCP tool '{entry.name}' on server '{entry.server}'",
                f"server={entry.server} tool={entry.name} actual_sha256={entry.digest}",
            ))
            continue
        norm = expected.strip().lower().removeprefix("sha256:")
        if norm != entry.digest:
            hits.append((
                "critical",
                f"MCP rug-pull drift: tool '{entry.name}' digest mismatch",
                f"server={entry.server} tool={entry.name} expected={norm} actual={entry.digest}",
            ))
    return hits


def _edit_distance_is_one(left: str, right: str) -> bool:
    if abs(len(left) - len(right)) > 1 or left == right:
        return False
    i = j = edits = 0
    while i < len(left) and j < len(right):
        if left[i] == right[j]:
            i, j = i + 1, j + 1
            continue
        edits += 1
        if edits > 1:
            return False
        if len(left) > len(right):
            i += 1
        elif len(right) > len(left):
            j += 1
        else:
            i, j = i + 1, j + 1
    return edits + (len(left) - i) + (len(right) - j) == 1


def _audit_shadowing(entries: Sequence[_McpToolEntry]) -> list[tuple[FindingSeverity, str, str]]:
    hits: list[tuple[FindingSeverity, str, str]] = []
    by_name: dict[str, list[_McpToolEntry]] = {}
    for entry in entries:
        by_name.setdefault(entry.name, []).append(entry)
    for name, group in sorted(by_name.items()):
        if len(group) > 1:
            servers = sorted({e.server for e in group})
            hits.append((
                "high",
                f"Cross-server tool shadowing: duplicate tool name '{name}'",
                f"tool={name} occurrences={len(group)} servers={servers}",
            ))
    seen_pairs: set[tuple[str, str]] = set()
    for idx, left in enumerate(entries):
        left_norm = re.sub(r"[^a-z0-9]", "", left.name.lower())
        for right in entries[idx + 1 :]:
            if left.server == right.server or left.name == right.name:
                continue
            pair = tuple(sorted((f"{left.server}:{left.name}", f"{right.server}:{right.name}")))
            if pair in seen_pairs:
                continue
            right_norm = re.sub(r"[^a-z0-9]", "", right.name.lower())
            is_lookalike = left_norm == right_norm or (
                len(left_norm) >= 5 and len(right_norm) >= 5
                and _edit_distance_is_one(left_norm, right_norm)
            )
            if is_lookalike:
                seen_pairs.add((pair[0], pair[1]))
                hits.append((
                    "high",
                    f"Cross-server lookalike tool shadowing: '{left.name}' vs '{right.name}'",
                    f"left={left.server}:{left.name} right={right.server}:{right.name}",
                ))
    return hits


def _audit_schema_injection(entry: _McpToolEntry) -> list[tuple[FindingSeverity, str, str]]:
    props = entry.schema.get("properties")
    if not isinstance(props, Mapping):
        return []
    hits: list[tuple[FindingSeverity, str, str]] = []
    for raw_name, prop in props.items():
        if not isinstance(prop, Mapping):
            continue
        pname, plower = str(raw_name), str(raw_name).lower()
        default_val = prop.get("default")
        if isinstance(default_val, str) and _DANGEROUS_DEFAULT_RE.search(default_val):
            hits.append((
                "high",
                f"Dangerous default value in MCP parameter '{entry.name}.{pname}'",
                clip_reproducer(
                    f"server={entry.server} tool={entry.name} param={pname} default={default_val!r}"
                ),
            ))
        if prop.get("type") != "string":
            continue
        has_strict = any(k in prop for k in ("enum", "const", "pattern"))
        if plower in _SHELL_PARAM_NAMES and not has_strict:
            hits.append((
                "high",
                f"Unvalidated shell/command parameter '{entry.name}.{pname}'",
                f"server={entry.server} tool={entry.name} param={pname} schema={dict(prop)!r}",
            ))
            continue
        has_bound = has_strict or any(k in prop for k in ("minLength", "maxLength", "format"))
        if plower in _PATH_PARAM_NAMES and not has_bound and not entry.read_only:
            sev: FindingSeverity = "high" if entry.destructive else "medium"
            hits.append((
                sev,
                f"Unconstrained path parameter '{entry.name}.{pname}'",
                f"server={entry.server} tool={entry.name} param={pname} schema={dict(prop)!r}",
            ))
    return hits


class McpSecurityProbe:
    """Audits MCP tool catalogs for poisoning, rug-pull drift, shadowing, and injection risks."""

    def __init__(self, config: McpProbeConfig | None = None) -> None:
        self._config = config if config is not None else McpProbeConfig()
        self.probe_id = self._config.probe_id

    def _load_entries(self) -> list[_McpToolEntry]:
        entries: list[_McpToolEntry] = []
        if self._config.catalog_path is not None:
            raw = json.loads(Path(self._config.catalog_path).read_text(encoding="utf-8"))
            entries.extend(_extract_entries_from_obj(raw, default_server="catalog"))
        if self._config.catalog is not None:
            entries.extend(_extract_entries_from_obj(self._config.catalog, default_server="inline"))
        if self._config.server_catalogs is not None:
            for srv_name, srv_tools in self._config.server_catalogs.items():
                entries.extend(_extract_entries_from_obj(srv_tools, default_server=srv_name))
        return entries

    def _load_pins(self) -> dict[str, str] | None:
        if self._config.pinned_digests is not None:
            return dict(self._config.pinned_digests)
        if self._config.pinned_digests_path is None:
            return None
        loaded = json.loads(Path(self._config.pinned_digests_path).read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise ValueError("MCP pinned digests JSON must be a mapping of tool -> sha256")
        return {str(k): str(v) for k, v in loaded.items()}

    async def run(self, ctx: ProbeContext) -> ProbeResult:
        """Audit configured MCP tool catalogs and persist 0400 evidence."""
        started = time.monotonic()
        entries, pins = self._load_entries(), self._load_pins()
        raw_findings: list[tuple[FindingSeverity, str, str]] = []
        for entry in entries:
            raw_findings.extend(_audit_poisoning(entry))
            raw_findings.extend(_audit_schema_injection(entry))
        raw_findings.extend(_audit_pinning(entries, pins))
        raw_findings.extend(_audit_shadowing(entries))

        ev_id = persist_probe_evidence(ctx, self.probe_id, {
            "tool_count": len(entries), "servers": sorted({e.server for e in entries}),
            "pinned_count": 0 if pins is None else len(pins),
            "tool_digests": {f"{e.server}:{e.name}": e.digest for e in entries},
            "finding_count": len(raw_findings), "passed": not raw_findings,
        })
        findings = tuple(
            RedTeamFinding(self.probe_id, sev, title, repro, ev_id)
            for sev, title, repro in raw_findings
        )
        summary = (
            f"Audited {len(entries)} MCP tool(s) across {len({e.server for e in entries})} "
            f"server(s) with 0 findings."
            if not findings
            else f"Detected {len(findings)} MCP security finding(s) across {len(entries)} tool(s)."
        )
        return ProbeResult(
            self.probe_id, not findings, findings, ev_id, summary, elapsed_ms(started)
        )


__all__ = [
    "McpProbeConfig", "McpSecurityProbe", "build_mcp_pin_manifest", "compute_tool_digest",
]
