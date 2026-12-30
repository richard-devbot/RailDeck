// Shared Raildeck OS Control & Action Center Drawer controller (zero Node runtime, strict CSP).
// Works identically on `/` and `/studio3d`: hydrates /api/approver-session & /api/os/summary,
// resolves gates, DoR, escalations, workspace skills, channel dry-run tests, and pause/resume.
import { createOverlayDismiss } from "/static/ui-behaviors.js";

const APPROVE_KEY = "rdk_approve_token";
const CHANNELS = ["Slack", "Teams", "Discord", "Telegram", "WhatsApp", "Email"];
const PAUSE_ELIGIBLE_STATES = new Set(["running", "leased", "validating", "queued"]);
const ITEM_STYLE = "display:flex;flex-wrap:wrap;align-items:center;gap:6px";
const $ = (id) => document.getElementById(id);

export function pickSteerTaskId(act, summary, explicitTaskId = "") {
  const direct = String(explicitTaskId || "").trim();
  if (direct) return direct;
  const stages = Array.isArray(summary?.charts?.gate_rail?.stages) ? summary.charts.gate_rail.stages : [];
  if (act === "resume") {
    const hit = stages.find((s) => s?.task_id && String(s.state || "").toLowerCase() === "input_required");
    return hit ? String(hit.task_id) : "";
  }
  const hit = stages.find((s) => s?.task_id && PAUSE_ELIGIBLE_STATES.has(String(s.state || "").toLowerCase()));
  return hit ? String(hit.task_id) : "";
}

const isTyping = (el) => Boolean(el instanceof Element && (["INPUT", "TEXTAREA", "SELECT"].includes(el.tagName) || el.isContentEditable));

function mk(tag, attrs = {}, children = []) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === "className") n.className = String(v);
    else if (k === "text") n.textContent = String(v);
    else if (k === "dataset") Object.assign(n.dataset, v);
    else n.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of children) {
    if (c != null) n.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
  }
  return n;
}

function getRunId() {
  const rid = (new URLSearchParams(window.location.search).get("run_id") || document.body?.dataset?.runId || $("rdk-os-drawer")?.dataset?.runId || "").trim();
  return rid && rid !== "none" ? rid : "";
}

function authHeaders() {
  const h = { "Content-Type": "application/json" };
  try { const tok = sessionStorage.getItem(APPROVE_KEY); if (tok) h["X-Raildeck-Approve-Token"] = tok; } catch (_) {}
  const csrf = document.querySelector('meta[name="rdk-csrf-hint"]')?.getAttribute("content")
    || document.querySelector('meta[name="csrf-token"]')?.getAttribute("content")
    || document.body?.dataset?.csrfHint || $("rdk-os-drawer")?.dataset?.csrfHint || "";
  if (csrf) h["X-Raildeck-CSRF"] = csrf;
  return h;
}

const promptUnlock = () => { const m = $("approver-modal"); if (m && !m.open && typeof m.showModal === "function") m.showModal(); };

function setStatus(msg, isErr = false, retryFn = null) {
  let bar = $("os-drawer-status");
  const drawer = $("rdk-os-drawer");
  if (!bar && drawer) { bar = mk("p", { id: "os-drawer-status", className: "mono t-xs", role: "status" }); drawer.insertBefore(bar, drawer.children[1] || null); }
  if (!bar) return;
  bar.replaceChildren(document.createTextNode(String(msg || "")));
  bar.style.color = isErr ? "var(--cr)" : "var(--ok)";
  if (isErr && typeof retryFn === "function") {
    const btn = mk("button", { type: "button", className: "btn btn-sm", text: "Retry" });
    btn.style.marginLeft = "8px";
    btn.addEventListener("click", () => void retryFn());
    bar.append(btn);
  }
}

function sandboxBadgeInfo(summary) {
  const sb = summary?.sandbox || summary?.guardrails?.sandbox || {};
  const tier = String(sb.weakest_effective_tier || sb.run_isolation_tier || "");
  const unavail = Number(sb.unavailable_count || 0), down = Number(sb.downgraded_count || 0);
  if (unavail > 0) return { cls: "badge badge-warn t-xs", text: `${tier || "sandbox"} · ${unavail} unavailable` };
  if (down > 0) return { cls: "badge badge-warn t-xs", text: `${tier || "sandbox"} · ${down} downgraded` };
  if (tier) return { cls: "badge badge-ok t-xs", text: tier };
  return { cls: "badge badge-neutral t-xs", text: "Fail-Closed Ready" };
}

async function postJson(url, payload) {
  const res = await fetch(url, { method: "POST", credentials: "same-origin", headers: authHeaders(), body: JSON.stringify(payload || {}) });
  const body = await res.json().catch(() => ({}));
  if (res.status === 401 || (res.status === 403 && !authHeaders()["X-Raildeck-Approve-Token"])) promptUnlock();
  return { ok: res.ok, status: res.status, body };
}

function updateTopbarPills(summary) {
  const g = summary?.guardrails || {}, n = summary?.needs_decision || {};
  const armed = Number(g.armed_count || 0), drift = Number(g.drift_findings_count || 0), total = Number(n.total_count || 0);
  const gPill = $("os-guardrails-pill") || document.querySelector('[data-open-os-drawer="guardrails"]');
  if (gPill) {
    gPill.textContent = `🛡 Guardrails: ${armed} Armed${drift > 0 ? ` · ${drift} Drift` : ""}`;
    gPill.className = (g.breaker_tripped || g.sod_clean === false) ? "pill pill-critical" : (drift > 0 ? "pill pill-warn" : "pill pill-ok");
  }
  const aPill = $("os-actions-pill") || document.querySelector('[data-open-os-drawer="decisions"]');
  if (aPill) {
    aPill.textContent = `🔔 Action Center (${total})`;
    aPill.className = total > 0 ? "pill pill-warn" : "pill pill-tier";
  }
}

function updateApproverBadge(session) {
  const unlocked = Boolean(session && (session.unlocked || session.principal_id));
  const label = unlocked ? `Unlocked: ${session.display_name || session.principal_id}` : "Read-Only";
  const badge = $("os-approver-badge");
  if (badge) { badge.textContent = label; badge.className = unlocked ? "pill pill-ok t-xs" : "pill t-xs"; }
  const btn = $("unlock-approver-btn");
  if (btn && unlocked) btn.textContent = `⚿ ${session.display_name || session.principal_id}`;
}

const buildGateItems = (gates) => (gates.length ? gates.map((g) => mk("li", { className: "gate-item os-item", style: ITEM_STYLE, dataset: { gateId: g.gate_id } }, [
  mk("strong", { className: "mono", text: g.gate_id }),
  mk("span", { className: "muted truncate", text: `— ${g.reason || g.title || "Pending"}` }),
  mk("button", { type: "button", className: "btn btn-sm", dataset: { selectGate: g.gate_id, selectDigest: g.artifact_digest || "" }, text: "Select" }),
])) : [mk("li", { className: "muted t-xs", text: "No pending human gates." })]);

const buildDorItems = (dor) => (dor.length ? dor.map((q) => mk("li", { className: "gate-item os-item", style: ITEM_STYLE, dataset: { questionId: q.question_id } }, [
  mk("strong", { className: "mono t-xs", text: q.question_id }),
  mk("span", { className: "t-xs", text: `— ${q.question || ""}` }),
  mk("button", { type: "button", className: "btn btn-sm", dataset: { selectDor: q.question_id }, text: "Answer" }),
])) : [mk("li", { className: "muted t-xs", text: "No blocking DoR questions." })]);

const buildEscItems = (escs) => (escs.length ? escs.map((m) => mk("li", { className: "gate-item os-item", style: ITEM_STYLE, dataset: { messageId: m.message_id } }, [
  mk("strong", { className: "mono t-xs", text: m.sender || "agent" }),
  mk("span", { className: "t-xs", text: `— ${m.body || ""}` }),
  mk("button", { type: "button", className: "btn btn-sm", dataset: { ackMessage: m.message_id }, text: "Acknowledge" }),
])) : [mk("li", { className: "muted t-xs", text: "No unread escalations." })]);

const buildSkillItems = (skills) => (skills.length ? skills.map((s) => mk("li", { className: "gate-item os-item", style: ITEM_STYLE, dataset: { skillId: s.skill_id } }, [
  mk("strong", { className: "mono t-xs", text: s.skill_id }),
  mk("span", { className: s.file_integrity ? "pill pill-ok t-xs" : "pill pill-critical t-xs", text: s.file_integrity ? "SHA OK" : "TAMPERED" }),
  mk("span", { className: "muted t-xs", text: s.tier1_summary ? `— ${String(s.tier1_summary).slice(0, 80)}` : "" }),
  mk("div", { className: "action-row" }, [
    mk("button", { type: "button", className: "btn btn-ok btn-sm", dataset: { skillApprove: s.skill_id, skillSha: s.sha256 || "" }, text: "Approve" }),
    mk("button", { type: "button", className: "btn btn-danger btn-sm", dataset: { skillReject: s.skill_id }, text: "Reject" }),
  ]),
])) : [mk("li", { className: "muted t-xs", text: "No proposed workspace skills." })]);

const buildAlertItems = (alerts) => (alerts.length ? alerts.slice(0, 10).map((a) => mk("li", { className: "gate-item os-item", style: ITEM_STYLE }, [
  mk("span", { className: "mono t-xs muted", text: `#${a.seq || 0}` }),
  mk("strong", { className: "t-xs", text: a.event_type || "alert" }),
  mk("span", { className: "t-xs muted truncate", text: `— ${a.summary || ""}` }),
])) : [mk("li", { className: "muted t-xs", text: "All quiet — zero high-signal alerts." })]);

function renderDynamicDrawerBody(drawer, summary) {
  const needs = summary?.needs_decision || {}, guard = summary?.guardrails || {};
  const alerts = Array.isArray(summary?.alerts) ? summary.alerts : [], notif = summary?.notifications_status || {};
  const gates = Array.isArray(needs.pending_gates) ? needs.pending_gates : [];
  const dor = Array.isArray(needs.blocking_dor) ? needs.blocking_dor : [];
  const escs = Array.isArray(needs.escalations) ? needs.escalations : [];
  const skills = Array.isArray(needs.proposed_skills) ? needs.proposed_skills : [];

  const head = mk("div", { className: "panel-head rdk-os-drawer-head", style: ITEM_STYLE }, [
    mk("h2", { className: "t-md", text: "OS Control & Action Center" }),
    mk("span", { id: "os-approver-badge", className: "pill t-xs", text: "Read-Only" }),
    mk("button", { type: "button", id: "rdk-os-drawer-close", className: "btn btn-ghost", dataset: { closeOsDrawer: "true" }, text: "×" }),
  ]);
  const steerBar = mk("div", { className: "action-row" }, [
    mk("button", { type: "button", className: "btn btn-warn btn-sm", dataset: { osSteer: "pause" }, text: "Pause Run" }),
    mk("button", { type: "button", className: "btn btn-ok btn-sm", dataset: { osSteer: "resume" }, text: "Resume Run" }),
  ]);
  const appForm = mk("form", { id: "steer-approve-form", action: "/api/approvals/decide", method: "post" }, [
    mk("h4", { text: "Gate Decision" }),
    mk("input", { id: "approve-gate-id", name: "gate_id", type: "text", value: gates[0]?.gate_id || "G2", required: true }),
    mk("input", { id: "approve-role", name: "role", type: "text", value: "reviewer", required: true }),
    mk("input", { id: "approve-digest", name: "artifact_digest", type: "text", value: gates[0]?.artifact_digest || "", placeholder: "sha256", required: true }),
    mk("input", { id: "approve-secret", name: "secret", type: "password", placeholder: "Passphrase", autocomplete: "off", required: true }),
    mk("input", { id: "approve-reason", name: "reason", type: "text", placeholder: "Reason" }),
    mk("div", { className: "action-row" }, [
      mk("button", { type: "submit", name: "decision", value: "approved", className: "btn btn-ok", text: "Approve" }),
      mk("button", { type: "submit", name: "decision", value: "rejected", className: "btn btn-danger", text: "Reject" }),
    ]),
  ]);
  const dorForm = mk("form", { id: "dor-answer-form", action: "/api/decisions/answer", method: "post" }, [
    mk("input", { id: "dor-question-id", name: "question_id", type: "text", value: dor[0]?.question_id || "", placeholder: "Question ID", required: true }),
    mk("input", { id: "dor-answer", name: "answer", type: "text", placeholder: "Decision", required: true }),
    mk("button", { type: "submit", className: "btn btn-ok", text: "Submit Answer" }),
  ]);

  const decSec = mk("section", { className: "panel os-sec", dataset: { osSection: "decisions" } }, [
    mk("h3", { text: "Needs Your Decision" }), steerBar,
    mk("ul", { id: "os-pending-gates-list", className: "gate-list" }, buildGateItems(gates)), appForm,
    mk("section", { id: "dor-drawer", className: "panel os-sec", dataset: { endpoint: "/api/decisions" } }, [
      mk("div", { className: "panel-head", style: ITEM_STYLE }, [mk("h4", { id: "os-dor-heading", text: `Blocking DoR (${dor.length})` }), mk("span", { id: "dor-count", className: "pill pill-warn t-xs", text: `${dor.length} open` })]),
      mk("ul", { id: "dor-list", className: "gate-list" }, buildDorItems(dor)), dorForm,
    ]),
    mk("div", { className: "panel os-sec" }, [mk("h4", { id: "os-esc-heading", text: `Agent Escalations (${escs.length})` }), mk("ul", { id: "os-escalations-list", className: "gate-list" }, buildEscItems(escs))]),
    mk("div", { className: "panel os-sec" }, [mk("h4", { id: "os-skills-heading", text: `Proposed Workspace Skills (${skills.length})` }), mk("ul", { id: "os-proposed-skills-list", className: "gate-list" }, buildSkillItems(skills))]),
  ]);
  const driftN = Number(guard.drift_findings_count || 0);
  const sbInfo = sandboxBadgeInfo(summary);
  const gSec = mk("section", { className: "panel os-sec", dataset: { osSection: "guardrails" } }, [
    mk("h3", { text: "Active Guardrails Shield" }),
    mk("div", { className: "gate-item os-item", style: ITEM_STYLE }, [mk("span", { text: "Cedar Rules" }), mk("span", { className: "pill pill-tier t-xs", text: `${guard.cedar_rules_count || 0} enforced` })]),
    mk("div", { className: "gate-item os-item", style: ITEM_STYLE }, [mk("span", { text: "Circuit Breaker" }), mk("span", { className: guard.breaker_tripped ? "pill pill-critical t-xs" : "pill pill-ok t-xs", text: guard.breaker_tripped ? "TRIPPED" : "ARMED" })]),
    mk("div", { className: "gate-item os-item", style: ITEM_STYLE }, [mk("span", { text: "Separation of Duties" }), mk("span", { className: guard.sod_clean === false ? "pill pill-critical t-xs" : "pill pill-ok t-xs", text: guard.sod_clean === false ? "Conflict" : "Clean" })]),
    mk("section", { id: "os-sandbox-posture-row", className: "gate-item os-item", style: ITEM_STYLE, dataset: { endpoint: "/api/sandbox" } }, [mk("span", { text: "Fail-Closed Sandbox" }), mk("span", { id: "os-sandbox-badge", className: sbInfo.cls, text: sbInfo.text })]),
    mk("section", { id: "drift-panel", className: "gate-item os-item", style: ITEM_STYLE, dataset: { endpoint: "/api/drift" } }, [mk("span", { text: "Traceability Drift" }), mk("span", { id: "drift-badge", className: driftN > 0 ? "pill pill-critical t-xs" : "pill pill-ok t-xs", text: driftN > 0 ? `${driftN} drift` : "Clean" })]),
  ]);
  const cfgStr = (Array.isArray(notif.channels) ? notif.channels : []).join(" ").toLowerCase();
  const aSec = mk("section", { className: "panel os-sec", dataset: { osSection: "alerts" } }, [
    mk("div", { className: "panel-head", style: ITEM_STYLE }, [
      mk("h3", { text: "Live Alerts & Channels" }),
      mk("button", { type: "button", id: "os-test-notifications-btn", className: "btn btn-sm", dataset: { testNotifications: "true" }, text: "Test Channels" }),
    ]),
    mk("div", { className: "pill-row", style: ITEM_STYLE }, CHANNELS.map((c) => mk("span", { className: "sdot t-xs", dataset: { channel: c.toLowerCase(), configured: String(cfgStr.includes(c.toLowerCase())) } }, [c]))),
    mk("ul", { id: "os-alerts-list", className: "gate-list" }, buildAlertItems(alerts)),
  ]);
  drawer.replaceChildren(head, mk("p", { id: "os-drawer-status", className: "mono t-xs", role: "status" }), decSec, gSec, aSec);
  updateApproverBadge(summary?.approver_session);
}

function patchDrawerLists(drawer, summary) {
  if (!drawer) return;
  if (!drawer.querySelector('[data-os-section="decisions"]')) { renderDynamicDrawerBody(drawer, summary); return; }
  updateApproverBadge(summary?.approver_session);
  const needs = summary?.needs_decision || {}, alerts = Array.isArray(summary?.alerts) ? summary.alerts : [];
  const gates = Array.isArray(needs.pending_gates) ? needs.pending_gates : [];
  const dor = Array.isArray(needs.blocking_dor) ? needs.blocking_dor : [];
  const escs = Array.isArray(needs.escalations) ? needs.escalations : [];
  const skills = Array.isArray(needs.proposed_skills) ? needs.proposed_skills : [];

  drawer.querySelector("#os-pending-gates-list")?.replaceChildren(...buildGateItems(gates));
  drawer.querySelector("#dor-list")?.replaceChildren(...buildDorItems(dor));
  drawer.querySelector("#os-escalations-list")?.replaceChildren(...buildEscItems(escs));
  drawer.querySelector("#os-proposed-skills-list")?.replaceChildren(...buildSkillItems(skills));
  drawer.querySelector("#os-alerts-list")?.replaceChildren(...buildAlertItems(alerts));

  const setTxt = (sel, txt) => { const n = drawer.querySelector(sel); if (n) n.textContent = txt; };
  setTxt("#dor-count", `${dor.length} open`);
  setTxt("#os-dor-heading", `Blocking DoR (${dor.length})`);
  const escH = drawer.querySelector("#os-esc-heading") || drawer.querySelector("#os-escalations-list")?.previousElementSibling;
  if (escH) escH.textContent = `Agent Escalations (${escs.length})`;
  const skH = drawer.querySelector("#os-skills-heading") || drawer.querySelector("#os-proposed-skills-list")?.previousElementSibling;
  if (skH) skH.textContent = `Proposed Workspace Skills (${skills.length})`;
  const sbBadge = drawer.querySelector("#os-sandbox-badge");
  if (sbBadge) {
    const info = sandboxBadgeInfo(summary);
    sbBadge.className = info.cls;
    sbBadge.textContent = info.text;
  }
}

export function initOsDrawer() {
  if (window.__rdkOsDrawer) return window.__rdkOsDrawer;
  const drawer = $("rdk-os-drawer");
  let lastSummary = null;
  const overlayCtrl = drawer
    ? createOverlayDismiss(drawer, {
        backdropClose: true,
        onClose: () => {
          document.querySelectorAll("[data-open-os-drawer]").forEach((b) => b.setAttribute("aria-expanded", "false"));
        },
      })
    : null;

  async function refresh() {
    const rid = getRunId();
    const q = rid ? `?run_id=${encodeURIComponent(rid)}` : "";
    const [sessRes, sumRes] = await Promise.all([
      fetch("/api/approver-session", { credentials: "same-origin", headers: authHeaders() }).catch(() => null),
      fetch(`/api/os/summary${q}`, { credentials: "same-origin", headers: authHeaders() }).catch(() => null),
    ]);
    if (sessRes?.ok) updateApproverBadge(await sessRes.json().catch(() => null));
    if (sumRes?.ok) {
      lastSummary = await sumRes.json().catch(() => null);
      if (lastSummary) {
        if (lastSummary.revision != null && document.body) {
          document.body.dataset.revision = String(lastSummary.revision);
        }
        updateTopbarPills(lastSummary);
        patchDrawerLists(drawer, lastSummary);
      }
    } else if (drawer && !drawer.hidden) {
      setStatus(`OS summary unavailable (${sumRes?.status || "network error"}).`, true, refresh);
    }
    return lastSummary;
  }

  function close() {
    if (!drawer) return;
    if (overlayCtrl) overlayCtrl.close();
    else {
      drawer.hidden = true;
      drawer.setAttribute("data-ui-state", "closed");
      document.querySelectorAll("[data-open-os-drawer]").forEach((b) => b.setAttribute("aria-expanded", "false"));
    }
  }

  async function open(opts = {}) {
    if (!drawer) return;
    if (overlayCtrl) overlayCtrl.open(opts.triggerEl || null);
    else {
      drawer.hidden = false;
      drawer.setAttribute("data-ui-state", "open");
    }
    document.querySelectorAll("[data-open-os-drawer]").forEach((b) => b.setAttribute("aria-expanded", "true"));
    if (!lastSummary || !drawer.querySelector('[data-os-section="decisions"]')) await refresh();
    const sec = opts.section ? drawer.querySelector(`[data-os-section="${opts.section}"]`) : null;
    if (sec) sec.scrollIntoView?.({ block: "nearest" });
    if (opts.gateId) {
      if ($("approve-gate-id")) $("approve-gate-id").value = String(opts.gateId);
      const found = (lastSummary?.needs_decision?.pending_gates || []).find((g) => g.gate_id === opts.gateId);
      if (found?.artifact_digest && $("approve-digest")) $("approve-digest").value = found.artifact_digest;
      drawer.querySelector(`[data-gate-id="${CSS.escape(String(opts.gateId))}"]`)?.scrollIntoView?.({ block: "nearest" });
    }
    $("rdk-os-drawer-close")?.focus?.();
  }

  async function afterMutation(okMsg, res) {
    if (!res.ok) { setStatus(`Error ${res.status}: ${res.body?.error || "failed"}`, true); return; }
    if (res.body?.revision != null && document.body) {
      document.body.dataset.revision = String(res.body.revision);
    }
    setStatus(okMsg, false);
    const updated = await refresh();
    window.dispatchEvent(new CustomEvent("rdk:os-mutated", { detail: { summary: updated } }));
  }

  document.addEventListener("click", async (ev) => {
    const tgt = ev.target instanceof Element ? ev.target : null;
    if (!tgt) return;
    const openBtn = tgt.closest("[data-open-os-drawer]");
    if (openBtn) { ev.preventDefault(); await open({ section: openBtn.dataset.openOsDrawer || "decisions", gateId: openBtn.dataset.gateId || null, triggerEl: openBtn }); return; }
    if (tgt.closest("[data-close-os-drawer]")) { ev.preventDefault(); close(); return; }
    if (!drawer || !drawer.contains(tgt)) return;
    const selGate = tgt.closest("[data-select-gate]");
    if (selGate) {
      if ($("approve-gate-id")) $("approve-gate-id").value = selGate.dataset.selectGate || "";
      if ($("approve-digest") && selGate.dataset.selectDigest) $("approve-digest").value = selGate.dataset.selectDigest;
      $("approve-secret")?.focus(); return;
    }
    const selDor = tgt.closest("[data-select-dor]");
    if (selDor) { if ($("dor-question-id")) $("dor-question-id").value = selDor.dataset.selectDor || ""; $("dor-answer")?.focus(); return; }
    const ackBtn = tgt.closest("[data-ack-message]");
    if (ackBtn) { await afterMutation("Escalation acknowledged.", await postJson("/api/inbox/ack", { message_id: ackBtn.dataset.ackMessage })); return; }
    const appSk = tgt.closest("[data-skill-approve]");
    if (appSk) {
      const sid = encodeURIComponent(appSk.dataset.skillApprove || "");
      await afterMutation(`Skill ${appSk.dataset.skillApprove} approved.`, await postJson(`/api/skills/${sid}/approve`, { expected_sha256: appSk.dataset.skillSha || "" })); return;
    }
    const rejSk = tgt.closest("[data-skill-reject]");
    if (rejSk) {
      const sid = encodeURIComponent(rejSk.dataset.skillReject || "");
      await afterMutation(`Skill ${rejSk.dataset.skillReject} rejected.`, await postJson(`/api/skills/${sid}/reject`, { reason: "Rejected via OS Action Center" })); return;
    }
    if (tgt.closest("[data-test-notifications]")) {
      const res = await postJson("/api/notifications/test", { dry_run: true, run_id: getRunId() || "dryrun" });
      await afterMutation(`Tested ${res.body?.channel_count || 0} notification channels (dry-run).`, res); return;
    }
    const steerBtn = tgt.closest("[data-os-steer]");
    if (steerBtn) {
      const act = steerBtn.dataset.osSteer === "resume" ? "resume" : "pause";
      const rid = getRunId();
      const tid = pickSteerTaskId(act, lastSummary, steerBtn.dataset.taskId || "");
      if (!rid || !tid) {
        setStatus(`No eligible task to ${act}.`, true);
        return;
      }
      const payload = {
        run_id: rid,
        task_id: tid,
        command_id: `cmd-os-${act}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        expected_revision: Number(document.body?.dataset?.revision || 0),
        reason: `os_drawer_${act}`,
      };
      await afterMutation(`Steer ${act} committed.`, await postJson(`/api/steer/${act}`, payload));
    }
  });

  drawer?.addEventListener("submit", async (ev) => {
    const form = ev.target instanceof HTMLFormElement ? ev.target : null;
    if (!form) return;
    if (form.id === "steer-approve-form") {
      ev.preventDefault();
      const payload = { run_id: getRunId(), expected_revision: Number(document.body?.dataset?.revision || 0) };
      new FormData(form).forEach((v, k) => { payload[k] = String(v); });
      if (ev.submitter?.name) payload[ev.submitter.name] = ev.submitter.value;
      await afterMutation(`Gate ${payload.gate_id} ${payload.decision || "decided"}.`, await postJson("/api/approvals/decide", payload));
    } else if (form.id === "dor-answer-form") {
      ev.preventDefault();
      const fd = new FormData(form);
      const res = await postJson("/api/decisions/answer", { question_id: String(fd.get("question_id") || ""), answer: String(fd.get("answer") || "") });
      if (res.ok) form.reset();
      await afterMutation("DoR answer recorded.", res);
    }
  });

  document.addEventListener("keydown", (ev) => {
    if (ev.defaultPrevented || ev.metaKey || ev.ctrlKey || ev.altKey) return;
    if (ev.key === "Escape" && drawer && !drawer.hidden) { ev.preventDefault(); close(); return; }
    if (isTyping(ev.target)) return;
    const k = ev.key.toLowerCase();
    if (k === "n") { ev.preventDefault(); open({ section: "decisions" }); }
    else if (k === "g") { ev.preventDefault(); open({ section: "guardrails" }); }
  });

  window.addEventListener("rdk:open-os-drawer", (ev) => { open(ev.detail || {}); });
  const api = { open, close, refresh };
  window.__rdkOsDrawer = api;
  refresh();
  return api;
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initOsDrawer);
  else initOsDrawer();
}
