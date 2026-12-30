"""Flight Recorder, Gold Seal & PR Guard DSSE / in-toto receipt inspector panel (R2, G2)."""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping, Sequence
from typing import Any

from raildeck.surfaces.hub.ui.badges import badge, badge_class
from raildeck.surfaces.hub.ui.vdom import Node, el, safe_url

GUARD_PREDICATE_TYPE = "https://raildeck.dev/attestation/pr-guard/v1"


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


def _str_list(val: Any) -> list[str]:
    if not isinstance(val, Sequence) or isinstance(val, (str, bytes)):
        return []
    return [str(x) for x in val if x is not None]


def _detect_bundle_kind(entry: Mapping[str, Any], statement: Mapping[str, Any]) -> str:
    explicit = str(entry.get("bundle_kind") or "").strip().lower()
    if explicit in {"gold_seal", "pr_guard", "flight_recorder"}:
        return explicit
    pred_type = str(entry.get("predicate_type") or statement.get("predicateType") or "")
    predicate = _submap(statement, "predicate")
    fname = str(entry.get("filename") or "")
    if pred_type == GUARD_PREDICATE_TYPE:
        return "pr_guard"
    if str(entry.get("seal") or predicate.get("seal") or "").lower() == "gold" or fname.endswith(
        ".gold.attest.json"
    ):
        return "gold_seal"
    return "flight_recorder"


def _extract_receipt_meta(entry: Mapping[str, Any]) -> dict[str, Any]:
    bundle = _unwrap_bundle(entry)
    statement = _decode_dsse_predicate(entry)
    predicate = _submap(statement, "predicate")
    gov, run_obj = _submap(predicate, "governance"), _submap(predicate, "run")
    git_obj = _submap(predicate, "git")
    pol_obj = _submap(entry, "policy") or _submap(predicate, "policy")
    sec_obj = _submap(entry, "secret_scan") or _submap(predicate, "secret_scan")
    tst_obj = _submap(entry, "tests") or _submap(predicate, "tests")
    sigs = bundle.get("signatures") or entry.get("signatures")
    first_sig = sigs[0] if isinstance(sigs, list) and sigs and isinstance(sigs[0], Mapping) else {}
    kind = _detect_bundle_kind(entry, statement)
    commit_sha = str(entry.get("commit_sha") or git_obj.get("commit_sha") or "")
    changed = _str_list(entry.get("changed_files") or git_obj.get("changed_files"))
    probes = _str_list(entry.get("probes_passed") or predicate.get("probes_passed"))
    pinned = bool(entry.get("pinned_verified", False))
    self_signed = bool(entry.get("self_signed", entry.get("self_signed_only", not pinned)))
    run_id = str(
        entry.get("run_id") or predicate.get("run_id") or run_obj.get("run_id")
        or (f"pr-guard@{commit_sha[:7]}" if kind == "pr_guard" and commit_sha else "unknown-run")
    )
    return {
        "bundle_kind": kind,
        "run_id": run_id,
        "statement_digest": str(
            entry.get("statement_digest") or entry.get("digest")
            or bundle.get("statementDigest") or "uncomputed"
        ),
        "key_id": str(entry.get("key_id") or first_sig.get("keyid") or "unsigned"),
        "verified": bool(entry.get("verified", entry.get("ok", False))),
        "pinned_verified": pinned,
        "self_signed": self_signed,
        "isolation_tier": str(
            entry.get("isolation_tier") or gov.get("isolation_tier")
            or predicate.get("isolation_tier") or run_obj.get("isolation_tier") or "tier_0_worktree"
        ),
        "enforcement_tier": str(
            entry.get("enforcement_tier") or gov.get("enforcement_tier")
            or pol_obj.get("enforcement_tier") or predicate.get("enforcement_tier")
            or "tier_1_kernel"
        ),
        "download_url": safe_url(str(entry.get("download_url") or "")),
        "probes_passed": probes,
        "workspace_digest": str(
            entry.get("workspace_digest") or predicate.get("workspace_digest") or ""
        ),
        "commit_sha": commit_sha,
        "changed_files": changed,
        "changed_files_count": int(entry.get("changed_files_count", len(changed)) or len(changed)),
        "policy_all_allowed": entry.get("policy_all_allowed", pol_obj.get("all_allowed")),
        "secret_scan_clean": entry.get("secret_scan_clean", sec_obj.get("clean")),
        "tests_verdict": str(entry.get("tests_verdict") or tst_obj.get("verdict") or ""),
    }


def _kind_badge(meta: Mapping[str, Any]) -> tuple[str, str]:
    kind, verified = str(meta["bundle_kind"]), bool(meta["verified"])
    if kind == "gold_seal":
        if verified and meta["self_signed"] and not meta["pinned_verified"]:
            return badge_class("warn"), "Gold Seal (Self-Signed / Unpinned)"
        if verified:
            return badge_class("ok"), "Gold Seal"
        return badge_class("critical"), "Gold Seal Unverified"
    if kind == "pr_guard":
        if verified and meta["self_signed"] and not meta["pinned_verified"]:
            return badge_class("warn"), "PR Guard (Self-Signed)"
        if verified:
            return badge_class("ok"), "PR Guard"
        return badge_class("critical"), "PR Guard Unverified"
    return ("pill pill-ok", "Verified DSSE") if verified else ("pill pill-warn", "Unverified")


def _render_kind_extras(meta: Mapping[str, Any]) -> Node | None:
    kind = str(meta["bundle_kind"])
    if kind == "gold_seal":
        probes = [badge(p, "ok", attrs={"class_": "mono t-xs"}) for p in meta["probes_passed"][:8]]
        return el(
            "div",
            {"class_": "ops-stack", "data-receipt-kind": "gold_seal"},
            el("div", {"class_": "pill-row"},
               badge("Gold Seal", "ok" if meta["verified"] else "warn"),
               *probes)
            if probes
            else el("span", {"class_": "muted t-xs"}, "No passed probes listed."),
        )
    if kind == "pr_guard":
        sha7 = str(meta["commit_sha"])[:7] or "unknown"
        pol = meta["policy_all_allowed"]
        sec = meta["secret_scan_clean"]
        tst = str(meta["tests_verdict"] or "").lower()
        tst_state = "ok" if tst == "pass" else "critical" if tst == "fail" else "neutral"
        tst_lbl = "Tests: Skipped" if tst == "skipped" else f"Tests: {tst or 'unknown'}"
        return el(
            "div",
            {"class_": "pill-row", "data-receipt-kind": "pr_guard"},
            badge(f"commit {sha7}", "info", attrs={"class_": "mono t-xs"}),
            badge(
                f"{int(meta['changed_files_count'])} files",
                "neutral",
                attrs={"class_": "mono t-xs"},
            ),
            badge("Policy: Allowed" if pol else "Policy: Violations", "ok" if pol else "critical",
                  attrs={"class_": "t-xs"}),
            badge("Secrets: Clean" if sec else "Secrets: Findings", "ok" if sec else "critical",
                  attrs={"class_": "t-xs"}),
            badge(tst_lbl, tst_state, attrs={"class_": "t-xs"}),
        )
    return None


def _receipt_card(entry: Mapping[str, Any]) -> Node:
    meta = _extract_receipt_meta(entry)
    verified = bool(meta["verified"])
    badge_cls, badge_text = _kind_badge(meta)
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
            "data-bundle-kind": meta["bundle_kind"],
            "data-verified": "true" if verified else "false",
        },
        el(
            "div",
            {"class_": "receipt-top"},
            el("strong", {"class_": "mono"}, meta["run_id"]),
            el("span", {"class_": badge_cls}, badge_text),
        ),
        _render_kind_extras(meta),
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
    """Render the Flight Recorder / Gold Seal / PR Guard Receipt Inspector panel."""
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


__all__ = ["GUARD_PREDICATE_TYPE", "render_receipts_inspector"]
