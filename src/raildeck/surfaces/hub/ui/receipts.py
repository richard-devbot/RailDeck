"""Flight Recorder DSSE / in-toto receipt inspector panel."""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping, Sequence
from typing import Any

from raildeck.surfaces.hub.ui.vdom import Node, el, safe_url


def _unwrap_bundle(entry: Mapping[str, Any]) -> Mapping[str, Any]:
    nested = entry.get("bundle")
    return nested if isinstance(nested, Mapping) else entry


def _decode_dsse_predicate(entry: Mapping[str, Any]) -> dict[str, Any]:
    bundle = _unwrap_bundle(entry)
    raw_payload = bundle.get("payload")
    if not isinstance(raw_payload, str) or not raw_payload:
        return {}
    try:
        decoded = base64.b64decode(raw_payload.encode("ascii"))
        statement = json.loads(decoded.decode("utf-8"))
        return statement if isinstance(statement, dict) else {}
    except Exception:
        return {}


def _submap(parent: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    val = parent.get(key)
    return val if isinstance(val, Mapping) else {}


def _extract_receipt_meta(entry: Mapping[str, Any]) -> dict[str, Any]:
    bundle = _unwrap_bundle(entry)
    statement = _decode_dsse_predicate(entry)
    predicate = _submap(statement, "predicate")
    gov = _submap(predicate, "governance")
    run_obj = _submap(predicate, "run")
    sigs = bundle.get("signatures") or entry.get("signatures")
    first_sig = sigs[0] if isinstance(sigs, list) and sigs and isinstance(sigs[0], Mapping) else {}
    run_id = str(
        entry.get("run_id") or predicate.get("run_id") or run_obj.get("run_id") or "unknown-run"
    )
    digest = str(
        entry.get("statement_digest")
        or entry.get("digest")
        or bundle.get("statementDigest")
        or "uncomputed"
    )
    key_id = str(entry.get("key_id") or first_sig.get("keyid") or "unsigned")
    verified = bool(entry.get("verified", entry.get("ok", False)))
    isolation = str(
        entry.get("isolation_tier")
        or gov.get("isolation_tier")
        or predicate.get("isolation_tier")
        or run_obj.get("isolation_tier")
        or "tier_0_worktree"
    )
    enforcement = str(
        entry.get("enforcement_tier")
        or gov.get("enforcement_tier")
        or predicate.get("enforcement_tier")
        or "tier_1_kernel"
    )
    download_url = safe_url(str(entry.get("download_url") or ""))
    return {
        "run_id": run_id,
        "statement_digest": digest,
        "key_id": key_id,
        "verified": verified,
        "isolation_tier": isolation,
        "enforcement_tier": enforcement,
        "download_url": download_url,
    }


def _receipt_card(entry: Mapping[str, Any]) -> Node:
    meta = _extract_receipt_meta(entry)
    verified = bool(meta["verified"])
    badge_cls = "pill pill-ok" if verified else "pill pill-warn"
    badge_text = "Verified DSSE" if verified else "Unverified"
    actions: list[Node] = [
        el(
            "button",
            {
                "type": "button",
                "class_": "btn btn-sm",
                "data-verify-run": meta["run_id"],
                "data-verify-digest": meta["statement_digest"],
                "aria-label": f"Verify attestation for {meta['run_id']}",
            },
            "Verify Receipt",
        )
    ]
    if meta["download_url"]:
        actions.append(
            el(
                "a",
                {
                    "href": meta["download_url"],
                    "download": f"{meta['run_id']}.attest.json",
                    "class_": "btn btn-sm btn-ghost",
                },
                "Download .attest.json",
            )
        )
    return el(
        "article",
        {
            "class_": "receipt-card",
            "data-run-id": meta["run_id"],
            "data-verified": "true" if verified else "false",
        },
        el(
            "div",
            {"class_": "receipt-top"},
            el("strong", {"class_": "mono"}, meta["run_id"]),
            el("span", {"class_": badge_cls}, badge_text),
        ),
        el(
            "dl",
            {"class_": "receipt-meta"},
            el("dt", None, "Statement Digest"),
            el("dd", {"class_": "mono truncate"}, meta["statement_digest"]),
            el("dt", None, "Key ID"),
            el("dd", {"class_": "mono"}, meta["key_id"]),
        ),
        el(
            "div",
            {"class_": "pill-row"},
            el("span", {"class_": "pill pill-tier"}, meta["isolation_tier"]),
            el("span", {"class_": "pill pill-tier"}, meta["enforcement_tier"]),
        ),
        el("div", {"class_": "action-row"}, *actions),
    )


def render_receipts_inspector(attestations: Sequence[Mapping[str, Any]]) -> Node:
    """Render the Flight Recorder Receipt Inspector panel for DSSE/in-toto bundles."""
    cards = [_receipt_card(item) for item in attestations]
    body: Node = (
        el("div", {"class_": "receipt-grid"}, *cards)
        if cards
        else el(
            "p",
            {"class_": "muted"},
            "No signed DSSE / in-toto attestations recorded yet. Export via `rdk attest export`.",
        )
    )
    return el(
        "section",
        {
            "id": "flight-recorder-inspector",
            "class_": "panel receipts-panel",
            "aria-label": "Flight Recorder Receipt Inspector",
        },
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "Flight Recorder Receipts"),
            el("span", {"class_": "pill pill-tier"}, f"{len(cards)} bundles"),
        ),
        body,
    )
