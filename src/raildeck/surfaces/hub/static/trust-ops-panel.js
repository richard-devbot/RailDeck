// Raildeck /security & /ops Trust/Ops ESM Island (Zero-Node, DOM-only textContent, <=320L).
// Hydrates /api/evidence, /api/evidence/{sha256}, /api/security, /api/drift, /api/okf/search,
// /api/crystallizer/{rules,compile}, /api/ops, and /api/notifications/{status,test}.
import { getAuthHeaders } from "/static/ui-behaviors.js";

const byId = (id) => document.getElementById(id);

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

function openApproverModal() {
  const modal = byId("approver-modal");
  if (modal && !modal.open && typeof modal.showModal === "function") modal.showModal();
}

async function previewEvidence(sha256) {
  const pre = byId("sec-ev-pre"), title = byId("sec-ev-title"), meta = byId("sec-ev-meta");
  if (!pre) return;
  pre.textContent = `Loading /api/evidence/${sha256}...`;
  const res = await fetch(`/api/evidence/${encodeURIComponent(sha256)}`);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) { pre.textContent = String(data.error || `Error ${res.status}`); return; }
  if (title) title.textContent = `${data.kind || "blob"} · ${sha256.slice(0, 16)}...`;
  const cats = Array.isArray(data.redacted_categories) ? data.redacted_categories : [];
  if (meta) meta.textContent = `${data.byte_length || 0} B${data.truncated ? " (truncated 64KiB)" : ""} · ${cats.length ? `Redacted: ${cats.join(",")}` : "0 secrets matched"}`;
  pre.textContent = String(data.content_preview || "(empty blob)");
}

function renderEvidenceRows(items) {
  const tbody = byId("sec-evidence-rows");
  if (byId("sec-kpi-evidence")) byId("sec-kpi-evidence").textContent = String(items.length);
  if (!tbody) return;
  tbody.replaceChildren();
  if (!items.length) return tbody.append(node("tr", {}, node("td", { colSpan: "4", className: "muted", text: "No sealed 0400 evidence blobs recorded yet." })));
  for (const item of items) {
    const sha = String(item.sha256_hex || "");
    tbody.append(node("tr", {},
      node("td", { className: "mono", text: sha ? `${sha.slice(0, 18)}...` : String(item.evidence_id || "") }),
      node("td", { text: String(item.kind || "blob") }),
      node("td", { className: "mono", text: `${item.byte_length || 0} B` }),
      node("td", {}, node("button", { type: "button", className: "btn btn-ghost", text: "Preview", onClick: () => void previewEvidence(sha) }))));
  }
}

function renderDrift(drift) {
  const findings = Array.isArray(drift?.findings) ? drift.findings : [];
  const badge = byId("sec-drift-badge"), tbody = byId("sec-drift-rows");
  if (byId("sec-kpi-drift")) byId("sec-kpi-drift").textContent = String(findings.length);
  if (badge) {
    badge.textContent = findings.length ? `${findings.length} findings` : "Clean";
    badge.className = findings.length ? "pill pill-critical" : "pill pill-ok";
  }
  if (!tbody) return;
  tbody.replaceChildren();
  if (!findings.length) return tbody.append(node("tr", {}, node("td", { colSpan: "3", className: "muted", text: "Traceability clean — 0 drift findings." })));
  for (const f of findings) {
    tbody.append(node("tr", {},
      node("td", { className: "mono", text: String(f.category || f.code || f.kind || "drift") }),
      node("td", {}, node("span", { className: "pill pill-warn", text: String(f.severity || "warn") })),
      node("td", { text: String(f.message || f.detail || JSON.stringify(f)) })));
  }
}

function renderSkillPacks(sp) {
  if (!sp || typeof sp !== "object") return;
  const badge = byId("sec-skill-pack-badge"), summary = byId("sec-skill-pack-summary");
  if (badge) {
    badge.textContent = sp.installed ? `Installed · ${sp.skill_count || 0} SPDX-Clean` : "Not installed";
    badge.className = sp.installed && sp.spdx_clean ? "pill pill-ok" : "pill";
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
  const rtObj = bp.redteam_shadow_audit;
  const rtN = Number(counts.redteam_audit_records ?? (typeof rtObj === "object" ? rtObj?.records_count : 0) ?? 0);
  const ok = bp.default_deny === true;
  if (byId("sec-broker-badge")) {
    byId("sec-broker-badge").textContent = ok ? "Fail-Closed" : "Not configured";
    byId("sec-broker-badge").className = ok ? "pill pill-ok" : "pill";
  }
  setPosture("default_deny", ok ? `Enforced (${cmdN} cmds)` : "Not configured", ok ? "pill pill-ok" : "pill");
  const hasR6 = Array.isArray(bp.rules) && bp.rules.some((r) => String(r).includes("R6"));
  setPosture("egress", hasR6 ? "Enforced" : "Not configured", hasR6 ? "pill pill-ok" : "pill");
  setPosture("host_protected", bp.host_protected_paths ? "Shielded" : "Not configured", bp.host_protected_paths ? "pill pill-ok" : "pill");
  setPosture("secret_redactor", bp.blast_door_secret_scrubbing ? "Active" : "Not configured", bp.blast_door_secret_scrubbing ? "pill pill-ok" : "pill");
  const rtActive = rtN > 0;
  setPosture("redteam", rtActive ? `${rtN} records` : "Not configured (0 records)", rtActive ? "pill pill-purple" : "pill");
}

function renderCrystallizerRules(rules) {
  const list = byId("sec-cryst-list");
  if (byId("sec-cryst-count")) byId("sec-cryst-count").textContent = `${rules.length} rules`;
  if (byId("sec-kpi-cryst")) byId("sec-kpi-cryst").textContent = String(rules.length);
  if (!list) return;
  list.replaceChildren();
  if (!rules.length) return list.append(node("li", { className: "muted", text: "No crystallized Cedar guardrails compiled yet." }));
  for (const r of rules) {
    list.append(node("li", { className: "gate-item" },
      node("strong", { className: "mono", text: String(r.rule_id || r.tool_name || "rule") }),
      node("span", { className: "pill pill-purple", text: String(r.tool_name || "tool") }),
      node("span", { text: String(r.title || "") })));
  }
}

async function hydrateSecurity() {
  const [evRes, secRes, ruleRes, okfRes] = await Promise.all([
    fetch(withRun("/api/evidence")), fetch(withRun("/api/security")),
    fetch("/api/crystallizer/rules"), fetch("/api/okf/search?limit=10"),
  ]);
  if (evRes.ok) renderEvidenceRows((await evRes.json().catch(() => ({}))).evidence || []);
  if (secRes.ok) {
    const sec = await secRes.json().catch(() => ({})), att = sec.attestations || {};
    if (byId("sec-kpi-attest")) byId("sec-kpi-attest").textContent = `${att.verified || 0}/${att.total || 0}`;
    renderDrift(sec.drift || {});
    renderPosture(sec);
    renderSkillPacks(sec.skill_packs);
  }
  if (ruleRes.ok) renderCrystallizerRules((await ruleRes.json().catch(() => ({}))).rules || []);
  if (okfRes.ok && byId("sec-kpi-okf")) byId("sec-kpi-okf").textContent = String((await okfRes.json().catch(() => ({}))).count || 0);
}

function wireSecurityActions() {
  byId("sec-drift-rescan")?.addEventListener("click", async () => {
    if (!getRunId()) {
      renderDrift({ findings: [] });
      return;
    }
    const res = await fetch(withRun("/api/drift"));
    if (res.ok) renderDrift(await res.json().catch(() => ({})));
  });
  byId("sec-okf-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const q = String(byId("sec-okf-q")?.value || "").trim();
    const res = await fetch(`/api/okf/search?q=${encodeURIComponent(q)}&limit=10`);
    const data = await res.json().catch(() => ({})), list = byId("sec-okf-hits");
    if (!list) return;
    list.replaceChildren();
    const hits = Array.isArray(data.hits) ? data.hits : [];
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
    byId("ops-metering-badge").className = mActive ? "pill pill-ok" : "pill";
  }
  if (byId("ops-metering-detail")) byId("ops-metering-detail").textContent = `MeteringLedger (${mActive ? "active" : "standby"}): ${m.total_events || 0} events · ${m.priced_events || 0} priced · ${m.unpriced_events || 0} unpriced · high-water: ${m.high_water_utc || "none"}`;

  const tbody = byId("ops-stage-rows");
  if (tbody) {
    tbody.replaceChildren();
    if (!stages.length) tbody.append(node("tr", {}, node("td", { colSpan: "6", className: "muted", text: "No budget entries recorded for this run yet." })));
    else for (const s of stages) {
      tbody.append(node("tr", {},
        node("td", { className: "mono", text: `${s.stage} (${s.stage_title || ""})` }),
        node("td", { className: "mono t-num", text: Number(s.input_tokens || 0).toLocaleString() }),
        node("td", { className: "mono t-num", text: Number(s.output_tokens || 0).toLocaleString() }),
        node("td", { className: "mono t-num", text: String(s.cost_display || "unpriced") }),
        node("td", { className: "mono t-num", text: String(s.unpriced_entries || 0) }),
        node("td", { className: "mono t-num", text: `${s.agent_exec_ms || 0}ms / ${s.human_wait_ms || 0}ms` })));
    }
  }
  const otel = ops.otel || {}, notif = ops.notifications || {};
  const otelCfg = Boolean(otel.configured);
  if (byId("ops-otel-badge")) {
    byId("ops-otel-badge").textContent = otelCfg ? "Configured" : "Not configured";
    byId("ops-otel-badge").className = otelCfg ? "pill pill-ok" : "pill";
  }
  if (byId("ops-otel-cursor")) byId("ops-otel-cursor").textContent = String(otel.last_seq ?? otel.cursor_seq ?? otel.last_exported_seq ?? 0);
  if (byId("ops-otel-pending")) byId("ops-otel-pending").textContent = String(otel.pending_events ?? otel.pending_count ?? 0);
  if (byId("ops-otel-leaves")) byId("ops-otel-leaves").textContent = otel.content_leaves_host ? "WARNING" : "false (scalar-only allowlist)";

  const cfg = Array.isArray(notif.configured_channels) ? notif.configured_channels.map((c) => String(c).toLowerCase()) : [];
  if (byId("ops-notify-summary")) byId("ops-notify-summary").textContent = `${notif.configured_count || 0} / 6 configured`;
  document.querySelectorAll("[data-chan-status]").forEach((el) => {
    const ch = el.getAttribute("data-chan-status") || "";
    const active = Boolean(ch) && cfg.some((name) => name === ch || name.startsWith(ch));
    el.textContent = active ? "Configured" : "Not configured";
    el.className = active ? "pill pill-ok t-xs" : "pill t-xs";
  });
  const ent = ops.entitlements || {}, entCfg = Boolean(ent.configured) && Boolean(ent.offline_verified);
  const mode = String(ent.mode || "observe").toLowerCase();
  if (byId("ops-entitle-mode")) {
    byId("ops-entitle-mode").textContent = entCfg ? mode : "Not configured";
    byId("ops-entitle-mode").className = entCfg ? "pill pill-ok" : "pill";
  }
  if (byId("ops-entitle-offline")) byId("ops-entitle-offline").textContent = entCfg ? "Verified Offline (zero phone-home)" : "Not configured";
  document.querySelectorAll("[data-entitle-tier]").forEach((el) => {
    el.className = entCfg && el.getAttribute("data-entitle-tier") === mode ? "pill pill-ok" : "pill";
  });
  const leg = ops.legacy_shadow || {}, legImp = Boolean(leg.imported);
  if (byId("ops-legacy-badge")) {
    byId("ops-legacy-badge").textContent = legImp ? "Imported (live = 0)" : "Not imported";
    byId("ops-legacy-badge").className = legImp ? "pill pill-ok" : "pill";
  }
  if (byId("ops-legacy-mode")) byId("ops-legacy-mode").textContent = legImp ? "shadow (read-only audit)" : "Not imported";
  if (byId("ops-legacy-live")) byId("ops-legacy-live").textContent = `${Number(leg.runs_imported || 0)} imported · ${Number(leg.live_rows ?? leg.live_writes ?? 0)} live writes`;
  if (byId("ops-legacy-quarantine")) byId("ops-legacy-quarantine").textContent = `${Number(leg.quarantined || 0)} quarantined · shadow imports never write live kernel state.`;
}

function wireOpsActions() {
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

export function initTrustOpsPanel() {
  if (byId("evidence-vault-panel")) { wireSecurityActions(); void hydrateSecurity(); }
  if (byId("ops-notify-panel")) {
    wireOpsActions();
    void fetch(withRun("/api/ops")).then((r) => (r.ok ? r.json().catch(() => ({})) : null)).then((d) => d && renderOpsData(d));
  }
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initTrustOpsPanel);
  else initTrustOpsPanel();
}
