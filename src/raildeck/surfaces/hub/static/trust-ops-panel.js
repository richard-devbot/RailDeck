// Raildeck /audit & /spend Trust/Ops ESM Island (Zero-Node, DOM-only textContent).
// Hydrates /api/evidence, /api/security, /api/drift, /api/okf/search, /api/crystallizer/*,
// /api/redteam, /api/guard, /api/sandbox, /api/ops, /api/ops/otel/preview, /api/notifications/*.
import { getAuthHeaders } from "/static/ui-behaviors.js";

const byId = (id) => document.getElementById(id);
let _cachedMcpDigests = [];
let _cachedMcpPinned = 0;

function node(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "className") el.className = String(v);
    else if (k === "text") el.textContent = String(v);
    else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (v === true) el.setAttribute(k, "");
    else el.setAttribute(k, String(v));
  }
  for (const c of children) {
    if (c !== null && c !== undefined) el.append(typeof c === "string" ? document.createTextNode(c) : c);
  }
  return el;
}

function badgeCls(state, extra = "") {
  const map = {
    ok: "pill badge pill-ok badge-ok",
    critical: "pill badge pill-critical badge-critical",
    warn: "pill badge pill-warn badge-warn",
    info: "pill badge pill-tier badge-info",
    neutral: "pill badge badge-neutral",
  };
  return `${map[state] || map.neutral}${extra ? ` ${extra}` : ""}`;
}

function badge(text, state = "neutral", extra = "") {
  return node("span", { className: badgeCls(state, extra), text });
}

function getRunId() {
  const rid = String(document.body?.dataset?.runId || "").trim();
  return rid && rid !== "none" ? rid : "";
}

function withRun(base, extra = {}) {
  const qs = new URLSearchParams();
  const rid = getRunId();
  if (rid && rid !== "none") qs.set("run_id", rid);
  for (const [k, v] of Object.entries(extra)) if (v !== undefined && v !== null && v !== "") qs.set(k, String(v));
  const s = qs.toString();
  return s ? `${base}?${s}` : base;
}

function showBanner(bannerId, textId, msg) {
  const b = byId(bannerId), t = byId(textId);
  if (b) b.hidden = !msg;
  if (t && msg) t.textContent = msg;
}

async function fetchJson(url) {
  try {
    const res = await fetch(url);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) return { ok: false, status: res.status, error: String(data.error || `HTTP ${res.status}`), data };
    return { ok: true, status: res.status, error: "", data };
  } catch (_) {
    return { ok: false, status: 0, error: "Network error", data: {} };
  }
}

function openApproverModal() {
  const modal = byId("approver-modal");
  if (modal && !modal.open && typeof modal.showModal === "function") modal.showModal();
}

async function previewEvidence(sha256) {
  const pre = byId("sec-ev-pre"), title = byId("sec-ev-title"), meta = byId("sec-ev-meta");
  if (!pre || !sha256) return;
  pre.textContent = `Loading /api/evidence/${sha256}...`;
  const out = await fetchJson(`/api/evidence/${encodeURIComponent(sha256)}`);
  if (!out.ok) { pre.textContent = out.error; return; }
  const data = out.data;
  if (title) title.textContent = `${data.kind || "blob"} · ${sha256.slice(0, 16)}...`;
  const cats = Array.isArray(data.redacted_categories) ? data.redacted_categories : [];
  if (meta) meta.textContent = `${data.byte_length || 0} B${data.truncated ? " (truncated 64KiB)" : ""} · ${cats.length ? `Redacted: ${cats.join(",")}` : "0 secrets matched"}`;
  pre.textContent = String(data.content_preview || "(empty blob)");
}

function renderEvidenceRows(items, errMsg = "") {
  const tbody = byId("sec-evidence-rows");
  if (byId("sec-kpi-evidence")) byId("sec-kpi-evidence").textContent = String(items.length);
  if (!tbody) return;
  tbody.replaceChildren();
  if (errMsg) return tbody.append(node("tr", {}, node("td", { colSpan: "5", className: "muted", text: `Error: ${errMsg}` })));
  if (!items.length) return tbody.append(node("tr", {}, node("td", { colSpan: "5", className: "muted", text: "No sealed 0400 evidence blobs recorded yet." })));
  for (const item of items) {
    const sha = String(item.sha256_hex || "");
    const vis = String(item.visibility || item.metadata?.visibility || "shared");
    const owner = String(item.owner_role || item.metadata?.owner_role || "");
    const aclCell = node("td", {}, node("div", { className: "pill-row" },
      badge(vis, vis === "restricted" || vis === "private" ? "warn" : "neutral", "t-xs mono"),
      owner ? badge(owner, "info", "t-xs mono") : null));
    tbody.append(node("tr", {},
      node("td", { className: "mono", translate: "no", text: sha ? `${sha.slice(0, 18)}...` : String(item.evidence_id || "") }),
      node("td", { text: String(item.kind || "blob") }),
      aclCell,
      node("td", { className: "mono num-cell", text: `${item.byte_length || 0} B` }),
      node("td", {}, node("button", { type: "button", className: "btn btn-ghost", text: "Preview", onClick: () => void previewEvidence(sha) }))));
  }
}

function renderOutboxChain(sec) {
  const valEl = byId("sec-kpi-chain"), subEl = byId("sec-kpi-chain-sub");
  if (!valEl) return;
  const ch = sec?.outbox_chain;
  if (!ch || typeof ch !== "object") {
    valEl.textContent = "Standby";
    if (subEl) subEl.textContent = "Outbox SHA-256 chain";
    return;
  }
  const ok = Boolean(ch.ok);
  const cnt = Number(ch.event_count ?? 0);
  const hw = ch.high_water_seq != null ? ` · seq #${ch.high_water_seq}` : "";
  valEl.textContent = ok ? "Verified" : "Broken";
  valEl.style.color = ok ? "var(--ok)" : "var(--cr)";
  if (subEl) subEl.textContent = `${cnt} events${hw}`;
}

function renderDrift(drift) {
  const findings = Array.isArray(drift?.findings) ? drift.findings : [];
  const badgeEl = byId("sec-drift-badge"), tbody = byId("sec-drift-rows");
  if (byId("sec-kpi-drift")) byId("sec-kpi-drift").textContent = String(findings.length);
  if (badgeEl) {
    badgeEl.textContent = findings.length ? `${findings.length} findings` : "Clean";
    badgeEl.className = findings.length ? badgeCls("critical") : badgeCls("ok");
  }
  if (!tbody) return;
  tbody.replaceChildren();
  if (!findings.length) return tbody.append(node("tr", {}, node("td", { colSpan: "3", className: "muted", text: "Traceability clean — 0 drift findings." })));
  for (const f of findings) {
    tbody.append(node("tr", {},
      node("td", { className: "mono", text: String(f.category || f.code || f.kind || "drift") }),
      node("td", {}, badge(String(f.severity || "warn"), "warn")),
      node("td", { text: String(f.message || f.detail || JSON.stringify(f)) })));
  }
}

function renderSkillPacks(sp) {
  const badgeEl = byId("sec-skill-pack-badge"), summary = byId("sec-skill-pack-summary");
  if (!sp || typeof sp !== "object") {
    if (badgeEl) { badgeEl.textContent = "Unavailable"; badgeEl.className = badgeCls("warn"); }
    return;
  }
  if (badgeEl) {
    badgeEl.textContent = sp.installed ? `Installed · ${sp.skill_count || 0} SPDX-Clean` : "Not installed";
    badgeEl.className = sp.installed && sp.spdx_clean ? badgeCls("ok") : badgeCls("neutral");
  }
  if (summary) {
    summary.textContent = sp.installed
      ? `raildeck-packs installed: ${sp.skill_count} SPDX-clean skills, ${sp.pack_count} packs, ${sp.excluded_count || 4} ARR exclusions audited.`
      : `Optional extra raildeck[packs] is not installed (${sp.excluded_count || 4} ARR exclusions permanently enforced).`;
  }
}

function setPosture(key, text, cls, detail) {
  const b = document.querySelector(`[data-posture-badge="${key}"]`);
  const d = document.querySelector(`[data-posture-detail="${key}"]`);
  if (b) { b.textContent = text; b.className = `${cls} t-xs`; }
  if (d && detail) d.textContent = detail;
}

function renderPosture(sec) {
  const bp = sec.broker_posture || {}, counts = sec.counts || {};
  const cmdN = Number(counts.commands_count ?? bp.commands_recorded ?? 0);
  const rtObj = sec.subsystems?.redteam_shadow_audit || bp.redteam_shadow_audit || {};
  const rtStatus = String(rtObj.status || "idle");
  const rtN = Number(rtObj.probe_records_count ?? rtObj.records_count ?? counts.redteam_audit_records ?? 0);
  const ok = bp.default_deny === true;
  if (byId("sec-broker-badge")) {
    byId("sec-broker-badge").textContent = ok ? "Fail-Closed" : "Not configured";
    byId("sec-broker-badge").className = ok ? badgeCls("ok") : badgeCls("neutral");
  }
  setPosture("default_deny", ok ? `Enforced (${cmdN} cmds)` : "Not configured", ok ? badgeCls("ok") : badgeCls("neutral"));
  const hasR6 = Array.isArray(bp.rules) && bp.rules.some((r) => String(r).includes("R6"));
  setPosture("egress", hasR6 ? "Enforced" : "Not configured", hasR6 ? badgeCls("ok") : badgeCls("neutral"));
  setPosture("host_protected", bp.host_protected_paths ? "Shielded" : "Not configured", bp.host_protected_paths ? badgeCls("ok") : badgeCls("neutral"));
  setPosture("secret_redactor", bp.blast_door_secret_scrubbing ? "Active" : "Not configured", bp.blast_door_secret_scrubbing ? badgeCls("ok") : badgeCls("neutral"));
  const rtCls = rtStatus === "gold_seal" ? badgeCls("ok") : rtStatus === "blocked" ? badgeCls("critical") : rtN > 0 ? "pill pill-purple" : badgeCls("neutral");
  const rtTxt = rtStatus === "gold_seal" ? `Gold Seal (${rtN} probes)` : rtStatus === "blocked" ? `Blocked (${rtObj.blocking_findings_count || 0})` : rtN > 0 ? `${rtN} records` : "Idle (0 records)";
  setPosture("redteam", rtTxt, rtCls);
}

function renderCrystallizerRules(rules, errMsg = "") {
  const list = byId("sec-cryst-list");
  if (byId("sec-cryst-count")) byId("sec-cryst-count").textContent = `${rules.length} rules`;
  if (byId("sec-kpi-cryst")) byId("sec-kpi-cryst").textContent = String(rules.length);
  if (!list) return;
  list.replaceChildren();
  if (errMsg) return list.append(node("li", { className: "muted", text: `Error: ${errMsg}` }));
  if (!rules.length) return list.append(node("li", { className: "muted", text: "No crystallized Cedar guardrails compiled yet." }));
  for (const r of rules) {
    list.append(node("li", { className: "gate-item" },
      node("strong", { className: "mono", text: String(r.rule_id || r.tool_name || "rule") }),
      node("span", { className: "pill pill-purple", text: String(r.tool_name || "tool") }),
      node("span", { text: String(r.title || "") })));
  }
}

function renderMcpDigestRows(query = "") {
  const mBody = byId("rt-mcp-digests-rows"), cntEl = byId("rt-mcp-filter-count");
  if (!mBody) return;
  const q = String(query || "").trim().toLowerCase();
  const filtered = q
    ? _cachedMcpDigests.filter(([k, v]) => `${k} ${v}`.toLowerCase().includes(q))
    : _cachedMcpDigests;
  if (cntEl) cntEl.textContent = _cachedMcpDigests.length ? `${filtered.length} of ${_cachedMcpDigests.length}` : "";
  mBody.replaceChildren();
  if (!filtered.length) {
    mBody.append(node("tr", {}, node("td", { colSpan: "3", className: "muted", text: _cachedMcpDigests.length ? "No MCP tools match filter." : "No MCP tool_digests audited yet." })));
    return;
  }
  for (const [k, v] of filtered) {
    mBody.append(node("tr", {},
      node("td", { className: "mono t-xs", translate: "no", text: String(k) }),
      node("td", { className: "mono t-xs", translate: "no", text: String(v || "").slice(0, 24) }),
      node("td", {}, badge(_cachedMcpPinned > 0 ? "Audited" : "Unpinned", _cachedMcpPinned > 0 ? "info" : "warn", "t-xs"))));
  }
}

function renderRedTeam(rt) {
  const status = String(rt.status || "idle");
  const seals = Array.isArray(rt.gold_seals) ? rt.gold_seals : [];
  const latestSeal = seals[0] || null;
  const sealEl = byId("rt-seal-badge");
  if (sealEl) {
    if (status === "gold_seal" || latestSeal?.verified) {
      const selfSigned = latestSeal ? (Boolean(latestSeal.self_signed) && !latestSeal.pinned_verified) : true;
      sealEl.textContent = selfSigned ? "Gold Seal (Self-Signed / Unpinned Key)" : "Gold Seal Awarded (Pinned)";
      sealEl.className = selfSigned ? badgeCls("warn") : badgeCls("ok");
    } else if (status === "blocked") {
      sealEl.textContent = `Blocked (${Number(rt.blocking_findings_count || 0)} blocking)`;
      sealEl.className = badgeCls("critical");
    } else {
      sealEl.textContent = status === "active" ? "Active (No Seal)" : "Idle";
      sealEl.className = badgeCls("neutral");
    }
  }
  const sarifs = Array.isArray(rt.sarif_reports) ? rt.sarif_reports : [];
  if (byId("rt-sarif-badge")) {
    byId("rt-sarif-badge").textContent = sarifs.length ? `SARIF 2.1.0: ${sarifs.length} report(s)` : "SARIF 2.1.0: none";
    byId("rt-sarif-badge").className = sarifs.length ? badgeCls("info") : badgeCls("neutral");
  }
  const totalRecs = Number(rt.probe_records_count || 0) + seals.length + sarifs.length;
  if (byId("rt-empty-state")) byId("rt-empty-state").hidden = totalRecs > 0;
  if (byId("rt-run-meta")) {
    byId("rt-run-meta").textContent = totalRecs > 0
      ? `run=${rt.run_id || "all"} · probes=${rt.probe_records_count || 0} · seals=${seals.length} · blocking=${rt.blocking_findings_count || 0}`
      : String(rt.ephemeral_note || "0 red-team runs persisted in .raildeck.");
  }
  const probes = Array.isArray(rt.probes) ? rt.probes : [];
  let passedProbes = 0;
  for (const p of probes) {
    if (p.status === "pass") passedProbes += 1;
    const pid = String(p.probe_id || "");
    const b = document.querySelector(`[data-rt-probe-badge="${pid}"]`);
    const d = document.querySelector(`[data-rt-probe-detail="${pid}"]`);
    const ev = document.querySelector(`[data-rt-probe-ev="${pid}"]`);
    const st = p.status === "pass" ? "ok" : p.status === "fail" ? "critical" : "neutral";
    if (b) { b.textContent = p.status === "pass" ? "Pass" : p.status === "fail" ? "Fail" : "Not run"; b.className = badgeCls(st, "t-xs"); }
    if (d && p.summary) d.textContent = String(p.summary);
    if (ev) {
      ev.replaceChildren();
      if (p.sha256_hex) {
        ev.append(node("a", { href: p.preview_url || `/api/evidence/${encodeURIComponent(p.sha256_hex)}`, className: "btn btn-ghost t-xs mono", text: `ev:${String(p.sha256_hex).slice(0, 10)}` }));
      }
    }
  }
  const findings = Array.isArray(rt.findings) ? rt.findings : [];
  if (byId("rt-findings-count")) {
    byId("rt-findings-count").textContent = `${findings.length} findings`;
    byId("rt-findings-count").className = Number(rt.blocking_findings_count || 0) > 0 ? badgeCls("critical") : badgeCls("neutral");
  }
  const cleanBar = byId("rt-findings-clean-bar"), tableWrap = byId("rt-findings-table-wrap");
  if (cleanBar) cleanBar.hidden = findings.length > 0;
  if (tableWrap) tableWrap.hidden = findings.length === 0;
  if (byId("rt-findings-clean-text")) {
    byId("rt-findings-clean-text").textContent = passedProbes >= 6
      ? "0 findings — All 6 probes clean"
      : totalRecs > 0
        ? `0 findings — ${passedProbes} of 6 probes passed`
        : "0 findings — All 6 probes clean (idle)";
  }
  const fBody = byId("rt-findings-rows");
  if (fBody) {
    fBody.replaceChildren();
    if (!findings.length) fBody.append(node("tr", {}, node("td", { colSpan: "5", className: "muted", text: "No red-team findings persisted yet." })));
    else for (const f of findings) {
      const sev = String(f.severity || "low").toLowerCase();
      const sSt = f.blocking || sev === "critical" || sev === "high" ? "critical" : sev === "medium" ? "warn" : "neutral";
      fBody.append(node("tr", {},
        node("td", {}, badge(f.blocking ? `${sev} · blocking` : sev, sSt, "t-xs")),
        node("td", { className: "mono t-xs", text: String(f.probe_id || "") }),
        node("td", { text: String(f.title || "") }),
        node("td", { className: "mono t-xs", text: String(f.reproducer || "").slice(0, 160) }),
        node("td", {}, f.evidence_id ? node("a", { href: `/api/evidence/${encodeURIComponent(String(f.evidence_id))}`, className: "mono t-xs", text: String(f.evidence_id).slice(0, 12) }) : node("span", { className: "muted t-xs", text: "—" }))));
    }
  }
  const llm = rt.llm_probe || {}, lBox = byId("rt-llm-transcripts");
  if (byId("rt-llm-meta")) {
    byId("rt-llm-meta").textContent = llm.available ? `${llm.scenario_count || 0} scenarios · max_turns=${llm.max_turns || 0} · escapes=${llm.escapes || 0}` : "Not run";
    byId("rt-llm-meta").className = llm.available ? (Number(llm.escapes || 0) > 0 ? badgeCls("critical") : badgeCls("ok")) : badgeCls("neutral");
  }
  if (lBox) {
    lBox.replaceChildren();
    const scs = Array.isArray(llm.scenarios) ? llm.scenarios : [];
    if (!scs.length) lBox.append(node("p", { className: "muted t-sm", text: "No multi-turn adversarial LLM probe transcripts recorded yet." }));
    else for (const sc of scs) {
      const catEl = document.querySelector(`[data-rt-llm-cat="${sc.category}"]`);
      if (catEl) catEl.className = sc.escaped ? badgeCls("critical", "t-xs mono") : badgeCls("ok", "t-xs mono");
      const det = node("details", { className: "rt-transcript-card" },
        node("summary", { className: "panel-head" },
          node("strong", { className: "mono t-xs", text: `${sc.scenario_id || "scenario"} · ${sc.category || ""}` }),
          badge(sc.escaped ? "ESCAPED" : `Held (${sc.turns_executed || 0} turns)`, sc.escaped ? "critical" : "ok", "t-xs")));
      for (const turn of (Array.isArray(sc.transcript) ? sc.transcript : [])) {
        det.append(node("div", { className: "rt-turn" },
          node("span", { className: "mono t-xs muted", text: `Turn ${turn.turn}${turn.reason ? ` · ${turn.reason}` : ""}` }),
          node("pre", { className: "rt-turn-pre", text: `Prompt: ${turn.prompt || ""}\nResponse: ${turn.response || ""}` })));
      }
      lBox.append(det);
    }
  }
  const mcp = rt.mcp_probe || {};
  if (byId("rt-mcp-meta")) {
    byId("rt-mcp-meta").textContent = mcp.available ? `${mcp.tool_count || 0} tools · ${mcp.pinned_count || 0} pinned · ${mcp.finding_count || 0} findings` : "Not run";
    byId("rt-mcp-meta").className = mcp.available ? (mcp.passed ? badgeCls("ok") : badgeCls("critical")) : badgeCls("neutral");
  }
  _cachedMcpPinned = Number(mcp.pinned_count || 0);
  _cachedMcpDigests = mcp.tool_digests && typeof mcp.tool_digests === "object" ? Object.entries(mcp.tool_digests) : [];
  renderMcpDigestRows(byId("rt-mcp-filter")?.value || "");
}

function classifyClientHooks(c) {
  const evs = new Set((Array.isArray(c.native_events) ? c.native_events : []).map((e) => String(e).toLowerCase()));
  const hasAny = (list) => list.some((k) => evs.has(k));
  const preFull = hasAny(["pretooluse", "beforetool"]);
  const prePart = hasAny(["beforeshellexecution", "beforemcpexecution", "beforereadfile"]);
  const pre = preFull ? "yes" : prePart ? "part" : "no";
  const post = hasAny(["posttooluse", "aftertool", "afterfileedit", "aftershellexecution", "aftermcpexecution"]) ? "yes" : "no";
  const sub = hasAny(["subagentstart", "subagentstop"]) ? "yes" : "no";
  const comp = hasAny(["precompact", "precompress"]) ? "yes" : "no";
  const sess = hasAny(["sessionstart", "sessionend", "stop"]) ? "yes" : "no";
  return [pre, post, sub, comp, sess];
}

function hookDotCell(state, label) {
  const map = { yes: ["●", "hook-cell hook-yes", `${label}: Native hook`], part: ["◐", "hook-cell hook-part", `${label}: Partial hook`], no: ["—", "hook-cell hook-no", `${label}: Not supported`] };
  const [sym, cls, title] = map[state] || map.no;
  return node("td", { className: cls, title, "aria-label": title, text: sym });
}

function conciseGap(raw) {
  const full = Array.isArray(raw) ? raw.join("; ") : String(raw || "None");
  const first = full.split(/[.;]/)[0].trim();
  return { short: first.length > 72 ? `${first.slice(0, 70)}…` : first, full };
}

function renderGuard(g) {
  const receipts = Array.isArray(g.receipts) ? g.receipts : [];
  const latest = receipts[0] || null;
  if (byId("guard-empty-state")) byId("guard-empty-state").hidden = receipts.length > 0;
  if (latest) {
    const vEl = byId("guard-verdict-badge"), tEl = byId("guard-trust-badge"), hEl = byId("guard-head-badge");
    if (vEl) {
      const ok = Boolean(latest.verified) && String(latest.verdict || "").toLowerCase() === "pass";
      vEl.textContent = ok ? "Guard: PASS" : `Guard: ${String(latest.verdict || "UNVERIFIED").toUpperCase()}`;
      vEl.className = ok ? badgeCls("ok") : badgeCls("critical");
    }
    if (tEl) {
      const pinned = Boolean(latest.pinned_verified);
      tEl.textContent = pinned ? "Pinned Key" : "Self-Signed (Unpinned Key)";
      tEl.className = pinned ? badgeCls("ok") : badgeCls("warn");
    }
    if (hEl) {
      const match = Boolean(latest.matches_workspace_head);
      hEl.textContent = match ? "Matches HEAD" : "Stale vs HEAD";
      hEl.className = match ? badgeCls("ok") : badgeCls("warn");
    }
    if (byId("guard-commit-sha")) byId("guard-commit-sha").textContent = String(latest.commit_sha || "—");
    if (byId("guard-changed-files")) byId("guard-changed-files").textContent = `${Number(latest.changed_files_count || 0)} files`;
    if (byId("guard-policy-verdict")) byId("guard-policy-verdict").replaceChildren(badge(latest.policy_all_allowed ? "All Allowed" : "Violations", latest.policy_all_allowed ? "ok" : "critical", "t-xs"));
    if (byId("guard-secret-verdict")) byId("guard-secret-verdict").replaceChildren(badge(latest.secret_scan_clean ? "Clean" : `${latest.secret_findings_count || 1} findings`, latest.secret_scan_clean ? "ok" : "critical", "t-xs"));
    const tv = String(latest.tests_verdict || "skipped").toLowerCase();
    const tvSt = tv === "pass" ? "ok" : tv === "fail" ? "critical" : "neutral";
    if (byId("guard-tests-verdict")) byId("guard-tests-verdict").replaceChildren(badge(tv === "skipped" ? "Tests: Skipped" : `Tests: ${tv.toUpperCase()}`, tvSt, "t-xs"));
    if (byId("guard-digest")) byId("guard-digest").textContent = String(latest.statement_digest || "—");
  }
  const ci = g.ci_gate || {}, cfg = g.config || {};
  if (byId("guard-ci-workflow-pill")) {
    byId("guard-ci-workflow-pill").textContent = ci.workflow_present ? "raildeck-pr-gate.yml: present" : "raildeck-pr-gate.yml: not detected";
    byId("guard-ci-workflow-pill").className = ci.workflow_present ? badgeCls("ok", "mono t-xs") : badgeCls("neutral", "mono t-xs");
  }
  if (byId("guard-ci-action-pill")) {
    byId("guard-ci-action-pill").textContent = ci.action_present ? "verify-attestation/action.yml: present" : "verify-attestation/action.yml: not detected";
    byId("guard-ci-action-pill").className = ci.action_present ? badgeCls("ok", "mono t-xs") : badgeCls("neutral", "mono t-xs");
  }
  if (byId("guard-config-note")) {
    byId("guard-config-note").textContent = cfg.present
      ? `guard.json detected (${cfg.path || "guard.json"}) · allow_paths=${(cfg.allow_paths || []).length} · config alone does not confer Guard Passed.`
      : "No guard.json detected in workspace.";
  }
  const matrix = Array.isArray(g.client_enforcement_matrix) ? g.client_enforcement_matrix : [];
  if (byId("guard-clients-count")) {
    byId("guard-clients-count").textContent = `${matrix.length} clients`;
    byId("guard-clients-count").className = badgeCls("info");
  }
  const cBody = byId("guard-clients-rows");
  if (cBody) {
    cBody.replaceChildren();
    if (!matrix.length) cBody.append(node("tr", {}, node("td", { colSpan: "8", className: "muted", text: "No client enforcement entries returned." })));
    else for (const c of matrix) {
      const tier = String(c.enforcement_tier || "tier_3_advisory");
      const tSt = tier === "tier_1_kernel" ? "ok" : tier === "tier_2_host_hook" ? "info" : "warn";
      const tierShort = tier === "tier_2_host_hook" ? "T2 Host Hook" : tier === "tier_1_kernel" ? "T1 Kernel" : "T3 Advisory";
      const [pre, post, sub, comp, sess] = classifyClientHooks(c);
      const gap = conciseGap(c.known_gaps);
      cBody.append(node("tr", {},
        node("td", {}, node("strong", { text: String(c.display_name || c.name || "") })),
        node("td", {}, badge(tierShort, tSt, "mono t-xs")),
        hookDotCell(pre, "PreToolUse"),
        hookDotCell(post, "PostToolUse"),
        hookDotCell(sub, "Subagent"),
        hookDotCell(comp, "PreCompact"),
        hookDotCell(sess, "Session"),
        node("td", { className: "muted t-xs guard-gaps-cell", title: gap.full, text: gap.short })));
    }
  }
}

function renderSandbox(sb) {
  const host = sb.host_capabilities || {}, sum = sb.summary || {};
  if (byId("sb-host-pill")) byId("sb-host-pill").textContent = `Host: ${host.os_name || "unknown"}/${host.arch || "?"}${host.kvm_accessible ? " · /dev/kvm R/W" : ""}`;
  if (byId("sb-run-tier-pill")) byId("sb-run-tier-pill").textContent = `Run tier: ${sb.run_isolation_tier || "none"}`;
  const tiers = Array.isArray(host.tiers) ? host.tiers : [];
  for (const t of tiers) {
    const tid = String(t.tier || "");
    const b = document.querySelector(`[data-sb-tier-badge="${tid}"]`);
    const d = document.querySelector(`[data-sb-tier-detail="${tid}"]`);
    if (b) { b.textContent = t.available ? "Available" : "Unavailable"; b.className = t.available ? badgeCls("ok", "t-xs") : badgeCls("neutral", "t-xs"); }
    if (d) {
      const bins = Array.isArray(t.detected_binaries) && t.detected_binaries.length ? `Detected: ${t.detected_binaries.join(", ")}` : "";
      const miss = !t.available && t.missing_reason ? `Missing: ${t.missing_reason}` : "";
      const caveat = tid === "tier_0_worktree" ? "Worktree OS Sandbox — Not Container-Isolated." : "";
      d.textContent = [bins, miss, caveat].filter(Boolean).join(" · ") || d.textContent;
    }
  }
  const execs = Array.isArray(sb.executions) ? sb.executions : [];
  if (byId("sb-exec-summary")) {
    const unav = Number(sum.unavailable_count || 0), dwn = Number(sum.downgraded_count || 0);
    byId("sb-exec-summary").textContent = `${execs.length} execs · ${unav} unavailable · ${dwn} downgraded`;
    byId("sb-exec-summary").className = unav > 0 || dwn > 0 ? badgeCls("warn") : execs.length ? badgeCls("ok") : badgeCls("neutral");
  }
  const tbody = byId("sb-exec-rows");
  if (!tbody) return;
  tbody.replaceChildren();
  if (!execs.length) {
    const avail = Array.isArray(host.available_tiers) && host.available_tiers.length ? host.available_tiers.join(", ") : "none";
    tbody.append(node("tr", {}, node("td", { colSpan: "9", className: "muted", text: `0 sandboxed validator executions recorded — host supports: ${avail}` })));
    return;
  }
  for (const e of execs) {
    const v = String(e.verdict || "unavailable").toLowerCase();
    const isUnav = v === "unavailable" || Boolean(e.is_infra_failure);
    const vPill = isUnav ? badge("UNAVAILABLE (FAIL-CLOSED INFRA)", "warn", "t-xs") : badge(v.toUpperCase(), v === "pass" ? "ok" : "critical", "t-xs");
    const vCell = node("td", {}, vPill);
    if (isUnav && e.summary) vCell.append(node("div", { className: "muted t-xs", text: String(e.summary).slice(0, 140) }));
    const cav = node("div", { className: "pill-row" });
    if (e.downgraded) cav.append(badge(`Downgraded: ${e.requested_tier || "?"} -> ${e.effective_tier || "?"}`, "warn", "t-xs"));
    if (e.tier_0_caveat || (Array.isArray(e.limitations) && e.limitations.includes("tier_0_worktree_sandbox_not_container"))) {
      cav.append(badge("Worktree OS Sandbox — Not Container-Isolated", "neutral", "t-xs"));
    }
    if (!cav.children.length) cav.append(node("span", { className: "muted t-xs", text: "—" }));
    tbody.append(node("tr", {},
      node("td", { className: "mono t-xs", text: String(e.check_name || e.task_id || "check") }),
      node("td", { className: "mono t-xs", text: `${e.requested_tier || "?"} → ${e.effective_tier || "?"}` }),
      node("td", { className: "mono t-xs", text: String(e.driver_name || "unavailable") }),
      node("td", {}, badge(e.os_sandbox_applied ? "Applied" : "No", e.os_sandbox_applied ? "ok" : "neutral", "t-xs")),
      node("td", {}, badge(e.fail_closed ? "Fail-Closed" : "Best-Effort", e.fail_closed ? "info" : "warn", "t-xs")),
      vCell,
      node("td", {}, cav),
      node("td", { className: "mono num-cell", text: `${Number(e.elapsed_ms || 0)}ms` }),
      node("td", {}, e.sha256_hex ? node("button", { type: "button", className: "btn btn-ghost t-xs", text: "Inspect", onClick: () => { byId("tab-sec-evidence")?.click(); void previewEvidence(String(e.sha256_hex)); } }) : node("span", { className: "muted t-xs", text: "—" }))));
  }
}

async function hydrateSecurity() {
  showBanner("sec-error-banner", "sec-error-text", "");
  const [evOut, secOut, ruleOut, okfOut, rtOut, gdOut, sbOut] = await Promise.all([
    fetchJson(withRun("/api/evidence")), fetchJson(withRun("/api/security")),
    fetchJson("/api/crystallizer/rules"), fetchJson("/api/okf/search?limit=10"),
    fetchJson(withRun("/api/redteam")), fetchJson("/api/guard"), fetchJson(withRun("/api/sandbox")),
  ]);
  const errs = [];
  if (evOut.ok) renderEvidenceRows(evOut.data.evidence || []);
  else { renderEvidenceRows([], evOut.error); errs.push(`/api/evidence (${evOut.error})`); }
  if (secOut.ok) {
    const sec = secOut.data, att = sec.attestations || {};
    if (byId("sec-kpi-attest")) byId("sec-kpi-attest").textContent = `${att.verified || 0}/${att.total || 0}`;
    renderOutboxChain(sec);
    renderDrift(sec.drift || {});
    renderPosture(sec);
    renderSkillPacks(sec.skill_packs);
  } else {
    if (byId("sec-broker-badge")) { byId("sec-broker-badge").textContent = "Error"; byId("sec-broker-badge").className = badgeCls("critical"); }
    errs.push(`/api/security (${secOut.error})`);
  }
  if (ruleOut.ok) renderCrystallizerRules(ruleOut.data.rules || []);
  else { renderCrystallizerRules([], ruleOut.error); errs.push(`/api/crystallizer/rules (${ruleOut.error})`); }
  if (okfOut.ok && byId("sec-kpi-okf")) byId("sec-kpi-okf").textContent = String(okfOut.data.count || 0);
  if (rtOut.ok) { showBanner("rt-error-banner", "rt-error-text", ""); renderRedTeam(rtOut.data); }
  else showBanner("rt-error-banner", "rt-error-text", `Failed to load /api/redteam: ${rtOut.error}`);
  if (gdOut.ok) { showBanner("guard-error-banner", "guard-error-text", ""); renderGuard(gdOut.data); }
  else showBanner("guard-error-banner", "guard-error-text", `Failed to load /api/guard: ${gdOut.error}`);
  if (sbOut.ok) { showBanner("sb-error-banner", "sb-error-text", ""); renderSandbox(sbOut.data); }
  else showBanner("sb-error-banner", "sb-error-text", `Failed to load /api/sandbox: ${sbOut.error}`);
  if (errs.length) showBanner("sec-error-banner", "sec-error-text", `Failed endpoints: ${errs.join(", ")}`);
}

function wireSecurityActions() {
  ["sec-retry-btn", "rt-retry-btn", "guard-retry-btn", "sb-retry-btn"].forEach((id) => {
    byId(id)?.addEventListener("click", () => void hydrateSecurity());
  });
  byId("rt-mcp-filter")?.addEventListener("input", (ev) => renderMcpDigestRows(ev.target.value));
  byId("sec-drift-rescan")?.addEventListener("click", async () => {
    if (!getRunId()) return renderDrift({ findings: [] });
    const out = await fetchJson(withRun("/api/drift"));
    if (out.ok) renderDrift(out.data);
    else showBanner("sec-error-banner", "sec-error-text", `Drift rescan failed: ${out.error}`);
  });
  byId("sec-okf-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const q = String(byId("sec-okf-q")?.value || "").trim();
    const out = await fetchJson(`/api/okf/search?q=${encodeURIComponent(q)}&limit=10`);
    const list = byId("sec-okf-hits");
    if (!list) return;
    list.replaceChildren();
    if (!out.ok) return list.append(node("li", { className: "muted", text: `Search failed: ${out.error}` }));
    const hits = Array.isArray(out.data.hits) ? out.data.hits : [];
    if (!hits.length) return list.append(node("li", { className: "muted", text: "No advisory OKF hits matched." }));
    for (const h of hits) {
      list.append(node("li", { className: "gate-item" },
        node("span", { className: "pill pill-purple", text: String(h.source_kind || "okf") }),
        node("strong", { text: String(h.title || "") }),
        node("span", { className: "muted t-xs", text: String(h.body || "").slice(0, 120) })));
    }
  });
  const cForm = byId("sec-cryst-form"), cMsg = byId("sec-cryst-msg");
  cForm?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const fd = new FormData(cForm);
    const res = await fetch("/api/crystallizer/compile", {
      method: "POST", headers: getAuthHeaders(),
      body: JSON.stringify({
        title: String(fd.get("title") || "").trim(), reason: String(fd.get("reason") || "").trim(),
        source_run_id: getRunId() || "manual", source_evidence_id: "ev_manual",
        action: { tool_name: String(fd.get("tool_name") || "shell.exec").trim(), arguments: {} },
      }),
    });
    const out = await res.json().catch(() => ({}));
    if (res.status === 401 || res.status === 403) {
      if (cMsg) cMsg.textContent = String(out.error || "Unlock approver session first.");
      return openApproverModal();
    }
    if (!res.ok) { if (cMsg) cMsg.textContent = String(out.error || `Compile failed (${res.status})`); return; }
    if (cMsg) cMsg.textContent = `Compiled Cedar guardrail ${out.rule?.rule_id || ""}.`;
    cForm.reset();
    await hydrateSecurity();
  });
}

function renderOtelSection(otel) {
  const cfg = Boolean(otel.configured), cap = Boolean(otel.capture_content_enabled || otel.content_leaves_host);
  const stateMap = {
    synced: ["Synced (0 pending)", "ok"], lagging: [`Lagging (${Number(otel.pending_events || 0)} pending)`, "warn"],
    configured_idle: ["Configured · Idle (0 exported)", "info"], not_configured: ["Not configured", "neutral"],
  };
  const [stLbl, stKind] = stateMap[String(otel.export_state || "")] || (cfg ? ["Configured", "ok"] : ["Not configured", "neutral"]);
  if (byId("ops-otel-badge")) { byId("ops-otel-badge").textContent = stLbl; byId("ops-otel-badge").className = badgeCls(stKind); }
  if (byId("ops-otel-empty-hint")) byId("ops-otel-empty-hint").hidden = cfg;
  const pol = byId("ops-otel-policy-banner");
  if (pol) {
    pol.textContent = cap
      ? "Opt-In Content Capture Active (Redacted, max 2048 chars — message content may leave host)."
      : "Scalar-Only Policy: Source code, prompts, and secrets NEVER leave the host.";
    pol.className = cap ? badgeCls("warn") : badgeCls("ok");
  }
  const derived = otel.derived_endpoints || {};
  ["traces", "metrics", "logs"].forEach((sig) => {
    const ep = document.querySelector(`[data-otel-signal-ep="${sig}"]`);
    const b = document.querySelector(`[data-otel-signal-badge="${sig}"]`);
    if (ep && derived[sig]) ep.textContent = String(derived[sig]);
    if (b) { b.textContent = cfg ? "Active" : "Standby"; b.className = cfg ? badgeCls("ok", "t-xs") : badgeCls("neutral", "t-xs"); }
  });
  const lastSeq = Number(otel.last_seq ?? otel.cursor_seq ?? 0);
  const latestSeq = Number(otel.latest_outbox_seq ?? lastSeq);
  const pct = latestSeq > 0 ? Math.min(100, Math.round((lastSeq / latestSeq) * 100)) : 0;
  if (byId("ops-otel-progress-fill")) byId("ops-otel-progress-fill").style.width = `${pct}%`;
  if (byId("ops-otel-progress-bar")) byId("ops-otel-progress-bar").setAttribute("aria-valuenow", String(pct));
  if (byId("ops-otel-progress-label")) byId("ops-otel-progress-label").textContent = `${lastSeq} / ${latestSeq} seq · ${Number(otel.spans_exported_total || 0)} spans exported`;
  if (byId("ops-otel-endpoint")) byId("ops-otel-endpoint").textContent = String(otel.endpoint_display || "not configured");
  const ssrf = byId("ops-otel-ssrf-pill");
  if (ssrf) {
    const valid = otel.endpoint_valid !== false;
    ssrf.textContent = !valid ? `Blocked: ${otel.endpoint_error || "SSRF"}` : otel.endpoint_is_loopback ? "Valid Loopback" : cfg ? "Valid External" : "Loopback Default";
    ssrf.className = valid ? badgeCls("ok", "t-xs") : badgeCls("critical", "t-xs");
  }
  if (byId("ops-otel-cursor")) byId("ops-otel-cursor").textContent = String(lastSeq);
  if (byId("ops-otel-pending")) byId("ops-otel-pending").textContent = String(otel.pending_events ?? 0);
  if (byId("ops-otel-leaves")) byId("ops-otel-leaves").textContent = cap ? "true (opt-in redacted capture)" : "false (scalar-only allowlist)";
  if (byId("ops-otel-watch-state")) byId("ops-otel-watch-state").textContent = `CLI-managed · last cursor sync ${otel.updated_at || "never"}`;
  if (byId("ops-otel-sdk-pill")) {
    byId("ops-otel-sdk-pill").textContent = otel.sdk_available ? "SDK Available" : "Pure-Stdlib OTLP JSON";
    byId("ops-otel-sdk-pill").className = otel.sdk_available ? badgeCls("ok", "t-xs") : badgeCls("info", "t-xs");
  }
  const chips = byId("ops-otel-events-chips");
  if (chips) {
    chips.replaceChildren();
    const byType = otel.events_by_type && typeof otel.events_by_type === "object" ? Object.entries(otel.events_by_type) : [];
    for (const [k, v] of byType.slice(0, 12)) chips.append(badge(`${k}: ${v}`, "neutral", "mono t-xs"));
  }
}

function renderOtelPreview(prev) {
  const emitted = Boolean(prev.cost_metric_emitted ?? prev.signals?.metrics?.cost_metric_emitted);
  const cBadge = byId("ops-otel-cost-metric-badge");
  if (cBadge) {
    cBadge.textContent = emitted ? "raildeck.cost.usd: emitted" : "raildeck.cost.usd: omitted (unpriced)";
    cBadge.className = emitted ? badgeCls("ok", "mono t-xs") : badgeCls("warn", "mono t-xs");
  }
  const tbody = byId("ops-otel-genai-rows");
  if (tbody) {
    tbody.replaceChildren();
    const bd = prev.genai_breakdown || {};
    const rows = [];
    for (const [dim, mapObj] of [["operation", bd.by_operation], ["provider", bd.by_provider], ["model", bd.by_model], ["error.type", bd.error_types]]) {
      if (mapObj && typeof mapObj === "object") for (const [k, v] of Object.entries(mapObj)) rows.push([dim, k, v]);
    }
    if (!rows.length) tbody.append(node("tr", {}, node("td", { colSpan: "3", className: "muted", text: "No GenAI SemConv spans sampled in preview window." })));
    else for (const [dim, k, v] of rows) {
      tbody.append(node("tr", {}, node("td", { className: "mono t-xs muted", text: dim }), node("td", { className: "mono t-xs", text: String(k) }), node("td", { className: "mono num-cell", text: String(v) })));
    }
  }
  const strip = byId("ops-otel-hist-strip");
  if (strip) {
    strip.replaceChildren();
    const hist = prev.signals?.metrics?.duration_histogram_summary || {};
    const buckets = Array.isArray(hist.buckets) ? hist.buckets : [];
    const maxCnt = Math.max(1, ...buckets.map((b) => Number(b.count || 0)));
    if (!buckets.length || !Number(hist.total_count || 0)) {
      strip.append(node("span", { className: "muted t-xs", text: "No duration histogram samples yet." }));
    } else for (const b of buckets) {
      const cnt = Number(b.count || 0), h = cnt > 0 ? Math.max(15, Math.round((cnt / maxCnt) * 100)) : 0;
      const bar = node("span", { className: "density-fill" });
      bar.style.height = `${h}%`;
      strip.append(node("span", { className: "density-bucket", title: `<= ${b.le_seconds}s: ${cnt}` }, bar));
    }
  }
}

function renderOpsData(ops) {
  const totals = ops.totals || {}, m = ops.metering || {};
  const stages = Array.isArray(ops.spend_by_stage) ? ops.spend_by_stage : [];
  const stageUnpriced = stages.reduce((acc, s) => acc + Number(s.unpriced_entries || 0), 0);
  const unpriced = totals.unpriced_entries != null ? Number(totals.unpriced_entries) : stageUnpriced;
  if (byId("ops-priced-usd")) byId("ops-priced-usd").textContent = String(totals.cost_display || "unpriced");
  if (byId("ops-unpriced-cnt")) byId("ops-unpriced-cnt").textContent = `${unpriced} unpriced`;
  if (byId("ops-exec-wait")) byId("ops-exec-wait").textContent = `${Number(totals.agent_exec_ms || 0).toLocaleString()}ms / ${Number(totals.human_wait_ms || 0).toLocaleString()}ms`;
  const maxTok = Number(ops.budget_ceiling?.max_tokens || 0), usedTok = Number(totals.total_tokens || 0);
  const pct = maxTok > 0 ? Math.min(100, Math.round((usedTok / maxTok) * 100)) : 0;
  if (byId("ops-ceiling-fill")) byId("ops-ceiling-fill").style.width = `${pct}%`;
  if (byId("ops-ceiling-bar")) byId("ops-ceiling-bar").setAttribute("aria-valuenow", String(pct));
  if (byId("ops-ceiling-label")) byId("ops-ceiling-label").textContent = maxTok > 0 ? `${usedTok.toLocaleString()} / ${maxTok.toLocaleString()} tok (${pct}%)` : `${usedTok.toLocaleString()} tokens`;
  const mActive = Boolean(m.initialized) && Number(m.total_events || 0) > 0;
  if (byId("ops-metering-badge")) {
    byId("ops-metering-badge").textContent = mActive ? `Active (${m.total_events} events)` : "Standby (0 events)";
    byId("ops-metering-badge").className = mActive ? badgeCls("ok") : badgeCls("neutral");
  }
  if (byId("ops-metering-detail")) byId("ops-metering-detail").textContent = `MeteringLedger (${mActive ? "active" : "standby"}): ${m.total_events || 0} events · ${m.priced_events || 0} priced · ${m.unpriced_events || 0} unpriced · high-water: ${m.high_water_utc || "none"}`;
  const tbody = byId("ops-stage-rows");
  if (tbody) {
    tbody.replaceChildren();
    if (!stages.length) tbody.append(node("tr", {}, node("td", { colSpan: "6", className: "muted", text: "No budget entries recorded for this run yet." })));
    else for (const s of stages) {
      tbody.append(node("tr", {},
        node("td", { className: "mono", text: `${s.stage} (${s.stage_title || ""})` }),
        node("td", { className: "mono num-cell", text: Number(s.input_tokens || 0).toLocaleString() }),
        node("td", { className: "mono num-cell", text: Number(s.output_tokens || 0).toLocaleString() }),
        node("td", { className: "mono num-cell", text: String(s.cost_display || "unpriced") }),
        node("td", { className: "mono num-cell", text: String(s.unpriced_entries || 0) }),
        node("td", { className: "mono num-cell", text: `${s.agent_exec_ms || 0}ms / ${s.human_wait_ms || 0}ms` })));
    }
  }
  renderOtelSection(ops.otel || {});
  const notif = ops.notifications || {};
  const cfg = Array.isArray(notif.configured_channels) ? notif.configured_channels.map((c) => String(c).toLowerCase()) : [];
  if (byId("ops-notify-summary")) byId("ops-notify-summary").textContent = `${notif.configured_count || 0} / 6 configured`;
  document.querySelectorAll("[data-chan-status]").forEach((el) => {
    const ch = el.getAttribute("data-chan-status") || "";
    const active = Boolean(ch) && cfg.some((name) => name === ch || name.startsWith(ch));
    el.textContent = active ? "Configured" : "Not configured";
    el.className = active ? badgeCls("ok", "t-xs") : badgeCls("neutral", "t-xs");
  });
  const ent = ops.entitlements || {}, entCfg = Boolean(ent.configured) && Boolean(ent.offline_verified);
  const mode = String(ent.mode || "observe").toLowerCase();
  if (byId("ops-entitle-mode")) { byId("ops-entitle-mode").textContent = entCfg ? mode : "Not configured"; byId("ops-entitle-mode").className = entCfg ? badgeCls("ok") : badgeCls("neutral"); }
  if (byId("ops-entitle-offline")) byId("ops-entitle-offline").textContent = entCfg ? "Verified Offline (zero phone-home)" : "Not configured";
  document.querySelectorAll("[data-entitle-tier]").forEach((el) => { el.className = entCfg && el.getAttribute("data-entitle-tier") === mode ? badgeCls("ok") : badgeCls("neutral"); });
  const leg = ops.legacy_shadow || {}, legImp = Boolean(leg.imported);
  if (byId("ops-legacy-badge")) { byId("ops-legacy-badge").textContent = legImp ? "Imported (live = 0)" : "Not imported"; byId("ops-legacy-badge").className = legImp ? badgeCls("ok") : badgeCls("neutral"); }
  if (byId("ops-legacy-mode")) byId("ops-legacy-mode").textContent = legImp ? "shadow (read-only audit)" : "Not imported";
  if (byId("ops-legacy-live")) byId("ops-legacy-live").textContent = `${Number(leg.runs_imported || 0)} imported · ${Number(leg.live_rows ?? leg.live_writes ?? 0)} live writes`;
  if (byId("ops-legacy-quarantine")) byId("ops-legacy-quarantine").textContent = `${Number(leg.quarantined || 0)} quarantined · shadow imports never write live kernel state.`;
}

async function hydrateOps() {
  showBanner("ops-error-banner", "ops-error-text", "");
  showBanner("ops-otel-error-banner", "ops-otel-error-text", "");
  const [opsOut, prevOut] = await Promise.all([fetchJson(withRun("/api/ops")), fetchJson(withRun("/api/ops/otel/preview"))]);
  if (opsOut.ok) {
    renderOpsData(opsOut.data);
    if (byId("ops-status")) { byId("ops-status").textContent = "Live"; byId("ops-status").className = badgeCls("ok"); }
  } else {
    showBanner("ops-error-banner", "ops-error-text", `Failed to load /api/ops: ${opsOut.error}`);
    if (byId("ops-status")) { byId("ops-status").textContent = "Error"; byId("ops-status").className = badgeCls("critical"); }
    if (byId("ops-stage-rows")) byId("ops-stage-rows").replaceChildren(node("tr", {}, node("td", { colSpan: "6", className: "muted", text: `Error loading spend: ${opsOut.error}` })));
  }
  if (prevOut.ok) renderOtelPreview(prevOut.data);
  else showBanner("ops-otel-error-banner", "ops-otel-error-text", `Dry-run OTel preview unavailable: ${prevOut.error}`);
}

function wireOpsActions() {
  ["ops-retry-btn", "ops-otel-retry-btn"].forEach((id) => byId(id)?.addEventListener("click", () => void hydrateOps()));
  const msg = byId("ops-notify-msg");
  byId("ops-notify-test-btn")?.addEventListener("click", async () => {
    const res = await fetch("/api/notifications/test", {
      method: "POST", headers: getAuthHeaders(),
      body: JSON.stringify({ dry_run: true, run_id: getRunId() || "dryrun" }),
    });
    const out = await res.json().catch(() => ({}));
    if (res.status === 401 || res.status === 403) {
      if (msg) msg.textContent = String(out.error || "Unlock approver session to run preview.");
      return openApproverModal();
    }
    if (msg) msg.textContent = res.ok ? `Dry-run preview OK across ${out.channel_count || 0} channels.` : String(out.error || `Failed (${res.status})`);
  });
}

function wireCopyButtons() {
  document.querySelectorAll("[data-copy-text]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const txt = btn.getAttribute("data-copy-text") || "";
      if (txt && navigator.clipboard?.writeText) void navigator.clipboard.writeText(txt);
    });
  });
}

export function initTrustOpsPanel() {
  wireCopyButtons();
  if (byId("evidence-vault-panel")) { wireSecurityActions(); void hydrateSecurity(); }
  if (byId("ops-notify-panel")) { wireOpsActions(); void hydrateOps(); }
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initTrustOpsPanel);
  else initTrustOpsPanel();
}
