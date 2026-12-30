// Raildeck /inbox (/decisions) Approvals & Alerts ESM Island (Zero-Node, DOM-only textContent).
// Hydrates /api/approvals, /api/decisions, /api/inbox, /api/metrics/overview & /api/review,
// plus Milestone Stepper sync and POST /api/approvals/decide, /api/decisions/answer, /api/inbox/ack.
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

const getRunId = () => {
  const r = (document.body?.dataset?.runId || "").trim();
  return r && r !== "none" ? r : "";
};

function withRun(base, extra = {}) {
  const qs = new URLSearchParams();
  const rid = getRunId();
  if (rid && rid !== "none") qs.set("run_id", rid);
  for (const [k, v] of Object.entries(extra)) if (v) qs.set(k, String(v));
  const s = qs.toString();
  return s ? `${base}?${s}` : base;
}

function openApproverModal() {
  const modal = byId("approver-modal");
  if (modal && !modal.open && typeof modal.showModal === "function") modal.showModal();
}

function setGovStatus(text, isErr = false) {
  const el = byId("gov-status");
  if (!el) return;
  el.textContent = text;
  el.className = isErr ? "pill pill-critical" : "pill pill-ok";
}

function selectGateForDecision(gateId, digest) {
  const det = byId("gov-decide-disclosure");
  if (det) det.open = true;
  const gIn = byId("gov-gate-id"), dIn = byId("gov-digest"), sodIn = byId("gov-distinct");
  if (gIn && gateId) gIn.value = gateId;
  if (dIn && digest) dIn.value = digest;
  if (sodIn) sodIn.value = gateId === "G3" ? "G2" : "";
  gIn?.focus();
}

function openDorQuestion(qid) {
  const det = byId("gov-dor-disclosure");
  if (det) det.open = true;
  if (byId("gov-dor-qid")) byId("gov-dor-qid").value = String(qid || "");
  byId("gov-dor-answer")?.focus();
}

function renderReviewMaterial(data, label) {
  const panel = byId("inline-review-panel"), titleEl = byId("review-drawer-title"), bodyEl = byId("review-drawer-body");
  if (!panel || !bodyEl) return;
  panel.hidden = false;
  if (titleEl) titleEl.textContent = `Review Evidence — ${label}`;
  bodyEl.replaceChildren();
  if (data.task) {
    bodyEl.append(node("div", { className: "pill-row" },
      node("span", { className: "pill mono", text: `task: ${data.task.task_id || ""}` }),
      node("span", { className: "pill pill-tier", text: `stage: ${data.task.stage || ""}` }),
      node("span", { className: "pill", text: `state: ${data.task.state || ""}` })));
  }
  const sigs = Array.isArray(data.failure_signatures) ? data.failure_signatures : [];
  if (sigs.length) {
    bodyEl.append(node("div", { className: "pill-row" },
      node("span", { className: "muted t-xs", text: "Failure Signatures:" }),
      ...sigs.map((s) => node("span", { className: "pill pill-critical mono", text: `${s.signature} (${s.count})` }))));
  }
  const attempts = Array.isArray(data.attempts) ? data.attempts : [];
  if (attempts.length) {
    const tbody = node("tbody");
    for (const a of attempts) {
      const vCls = a.verdict === "pass" ? "pill pill-ok" : a.verdict ? "pill pill-critical" : "pill";
      tbody.append(node("tr", {},
        node("td", { className: "mono", text: String(a.attempt_id || "") }),
        node("td", {}, node("span", { className: vCls, text: String(a.verdict || "pending") })),
        node("td", { className: "mono", text: `${a.input_tokens || 0}/${a.output_tokens || 0}` }),
        node("td", { className: "mono", text: String(a.cost_display || "unpriced") }),
        node("td", { className: "mono", text: `${a.agent_exec_ms || 0}ms / ${a.human_wait_ms || 0}ms` })));
    }
    bodyEl.append(node("table", {},
      node("thead", {}, node("tr", {},
        node("th", { text: "Attempt" }), node("th", { text: "Verdict" }),
        node("th", { text: "In/Out Tok" }), node("th", { text: "Cost" }), node("th", { text: "Exec / Wait" }))),
      tbody));
  } else {
    bodyEl.append(node("p", { className: "muted t-xs", text: "No attempts recorded for this task yet." }));
  }
  const evList = Array.isArray(data.evidence) ? data.evidence : [];
  if (evList.length) {
    bodyEl.append(node("strong", { className: "t-sm", text: `Linked Evidence (${evList.length})` }));
    for (const ev of evList.slice(0, 4)) {
      bodyEl.append(node("article", {},
        node("div", { className: "panel-head" },
          node("span", { className: "mono t-xs", text: `${ev.kind || "blob"} · ${String(ev.sha256_hex || "").slice(0, 16)}...` }),
          node("span", { className: "muted mono t-xs", text: `${ev.byte_length || 0} B` })),
        ev.preview ? node("pre", { className: "review-pre mono t-xs", text: String(ev.preview) }) : null));
    }
  }
}

async function fetchReview(taskId, label) {
  setGovStatus("Loading review material...");
  const res = await fetch(withRun("/api/review", { task_id: taskId }));
  const data = await res.json().catch(() => ({}));
  if (!res.ok) return setGovStatus(String(data.error || `Review failed (${res.status})`), true);
  renderReviewMaterial(data, label || taskId || "Latest Task");
  setGovStatus("Review material loaded");
}

function gatePillCls(st, extra = "") {
  const base = st === "approved" || st === "consumed" ? "pill pill-ok" : st === "pending" ? "pill pill-warn" : st === "rejected" ? "pill pill-critical" : "pill";
  return extra ? `${base} ${extra}` : base;
}

function updateGateCards(data) {
  const board = Array.isArray(data.gate_board) ? data.gate_board : [];
  for (const g of board) {
    const gid = String(g.gate_id || "");
    const raw = String(g.state || "locked").toLowerCase();
    const st = raw === "unlocked" ? "approved" : raw;
    const gState = st === "approved" || st === "consumed" ? "unlocked" : st;
    const esc = CSS.escape(gid);
    const card = document.querySelector(`.gate-card[data-gate-id="${esc}"]`);
    if (card) {
      card.dataset.gateState = st;
      if (g.latest_digest) card.dataset.gateDigest = String(g.latest_digest);
      const badge = card.querySelector("[data-gate-badge]");
      if (badge) { badge.textContent = st; badge.className = gatePillCls(st); }
      const glyph = card.querySelector(".gate-lock-glyph");
      if (glyph) { glyph.className = `gate-lock-glyph gate-${gState}`; glyph.setAttribute("data-gate-lock", gState); }
    }
    const step = document.querySelector(`.gov-step[data-step-gate="${esc}"]`);
    if (step) {
      step.dataset.stepState = st;
      if (g.latest_digest) step.setAttribute("data-select-digest", String(g.latest_digest));
      const sb = step.querySelector("[data-step-badge]");
      if (sb) { sb.textContent = st; sb.className = gatePillCls(st, "t-xs"); }
      const sg = step.querySelector(".gate-lock-glyph");
      if (sg) { sg.className = `gate-lock-glyph gate-${gState}`; sg.setAttribute("data-gate-lock", gState); }
    }
  }
}

function renderApprovalsHistory(data) {
  updateGateCards(data);
  const list = byId("gov-approvals-history");
  if (!list) return;
  list.replaceChildren();
  const approvals = Array.isArray(data.approvals) ? data.approvals : [];
  const principals = Array.isArray(data.principals) ? data.principals : [];
  if (!approvals.length) {
    list.append(node("li", { className: "muted", text: "No recorded approvals for this run yet." }));
  } else {
    for (const a of approvals) {
      const cls = a.decision === "approved" ? "pill pill-ok" : "pill pill-critical";
      list.append(node("li", { className: "gate-item" },
        node("strong", { className: "mono", text: String(a.gate_id || "") }),
        node("span", { className: cls, text: String(a.decision || "") }),
        node("span", { className: "mono muted t-xs", text: String(a.principal_id || "") }),
        node("span", { className: "mono muted truncate t-xs", text: String(a.artifact_digest || "") })));
    }
  }
  if (principals.length) {
    list.append(node("li", { className: "muted t-xs", text: `Authorized principals (${principals.length}): ${principals.map((p) => p.principal_id).join(", ")}` }));
  }
  const first = Array.isArray(data.pending_gates) ? data.pending_gates[0] : null;
  if (first) {
    const gIn = byId("gov-gate-id"), dIn = byId("gov-digest");
    if (gIn && !gIn.value) gIn.value = String(first.gate_id || "G2");
    if (dIn && !dIn.value && first.artifact_digest) dIn.value = String(first.artifact_digest);
  }
}

function renderDorQueue(data) {
  const list = byId("gov-dor-list"), badge = byId("gov-dor-count");
  if (!list) return;
  const qs = Array.isArray(data.questions) ? data.questions : [];
  const openCount = Number(data.open_count || 0);
  if (badge) {
    badge.textContent = `${openCount} open`;
    badge.className = openCount > 0 ? "pill pill-warn t-xs" : "pill pill-ok t-xs";
  }
  list.replaceChildren();
  if (!qs.length) return list.append(node("li", { className: "muted", text: "No Definition-of-Ready questions recorded." }));
  for (const q of qs) {
    const answered = q.answer !== null && q.answer !== undefined && String(q.answer).trim() !== "";
    const statusCls = answered ? "pill pill-ok" : q.blocking ? "pill pill-critical" : "pill pill-warn";
    const pickBtn = answered ? null : node("button", {
      type: "button", className: "btn btn-ghost", text: "Answer",
      onClick: () => openDorQuestion(q.question_id || ""),
    });
    list.append(node("li", { className: "inbox-item" },
      node("div", {},
        node("div", { className: "pill-row" },
          node("span", { className: statusCls, text: answered ? "answered" : q.blocking ? "blocking" : "open" }),
          node("span", { className: "mono t-xs", text: String(q.stage || "plan") }),
          node("strong", { text: String(q.question || "") })),
        node("div", { className: "muted t-xs", text: answered ? `Answer: ${q.answer} (by ${q.answered_by || "approver"})` : `ID: ${q.question_id}` })),
      pickBtn));
  }
}

async function ackEscalation(messageId) {
  if (!messageId) return;
  const res = await fetch("/api/inbox/ack", {
    method: "POST", headers: getAuthHeaders(), body: JSON.stringify({ message_id: messageId }),
  });
  if (res.status === 401 || res.status === 403) { setGovStatus("Unlock approver session first.", true); return openApproverModal(); }
  if (!res.ok) { setGovStatus(`Ack failed (${res.status})`, true); return; }
  setGovStatus("Escalation acknowledged");
  await hydrateGovernance();
}

function renderActionInbox(appData, dorData, inboxData, overview) {
  const list = byId("gov-inbox-list");
  const items = [];
  const seenGates = new Set();
  const pendingGates = Array.isArray(appData?.pending_gates) ? appData.pending_gates : [];
  for (const g of pendingGates) {
    const gid = String(g.gate_id || "G2");
    seenGates.add(gid);
    items.push({ kind: "gate", severity: "warn", id: gid, title: `Gate ${gid}: ${g.title || "Human sign-off required"}`, detail: String(g.reason || g.artifact_digest || "Digest-bound approval required"), task_id: String(g.task_id || ""), digest: String(g.artifact_digest || "") });
  }
  const ovGates = Array.isArray(overview?.governance?.pending_gates) ? overview.governance.pending_gates : [];
  for (const g of ovGates) {
    const gid = String(typeof g === "string" ? g : g.gate_id || "");
    if (gid && !seenGates.has(gid)) {
      seenGates.add(gid);
      items.push({ kind: "gate", severity: "warn", id: gid, title: `Gate ${gid} awaiting human decision`, detail: "Digest-bound approval required", task_id: "", digest: "" });
    }
  }
  const rawMsgs = Array.isArray(inboxData?.escalations) ? inboxData.escalations : (Array.isArray(inboxData?.messages) ? inboxData.messages : []);
  for (const m of rawMsgs) {
    if (m.direction === "agent_to_manager" && !m.acked_at) {
      items.push({ kind: "escalation", severity: "warn", id: String(m.message_id || ""), title: `Escalation from ${m.sender || "agent"}`, detail: String(m.body || "Requires manager response"), task_id: String(m.sender || "") });
    }
  }
  const qs = Array.isArray(dorData?.questions) ? dorData.questions : [];
  for (const q of qs) {
    const answered = q.answer !== null && q.answer !== undefined && String(q.answer).trim() !== "";
    if (!answered && q.blocking !== false) {
      items.push({ kind: "dor", severity: "warn", id: String(q.question_id || ""), title: `Blocking DoR (${q.stage || "plan"}): ${q.question || ""}`, detail: `Asked by ${q.asked_by || "agent"}`, task_id: "" });
    }
  }
  const inboxCount = Number(overview?.governance?.action_inbox_count ?? items.length);
  const gateCount = Number(overview?.governance?.pending_gates_count ?? seenGates.size);
  const openDor = Number(overview?.governance?.open_decisions ?? dorData?.open_count ?? 0);
  const sodClean = overview?.governance?.sod_clean !== false;
  if (byId("gov-kpi-inbox")) byId("gov-kpi-inbox").textContent = String(inboxCount);
  if (byId("gov-kpi-inbox-sub")) {
    byId("gov-kpi-inbox-sub").textContent = inboxCount ? "Needs intervention" : "Inbox clear";
    byId("gov-kpi-inbox-sub").className = inboxCount ? "pill pill-warn t-xs" : "pill pill-ok t-xs";
  }
  if (byId("gov-kpi-gates")) byId("gov-kpi-gates").textContent = String(gateCount);
  if (byId("gov-kpi-gates-sub")) byId("gov-kpi-gates-sub").className = gateCount ? "pill pill-warn t-xs" : "pill pill-ok t-xs";
  if (byId("gov-kpi-dor")) byId("gov-kpi-dor").textContent = String(openDor);
  if (byId("gov-kpi-dor-sub")) byId("gov-kpi-dor-sub").className = openDor ? "pill pill-warn t-xs" : "pill pill-ok t-xs";
  if (byId("gov-kpi-sod")) byId("gov-kpi-sod").textContent = sodClean ? "Clean" : "Conflict";
  if (byId("gov-kpi-sod-sub")) byId("gov-kpi-sod-sub").className = sodClean ? "pill pill-ok t-xs" : "pill pill-critical t-xs";
  if (!list) return;
  list.replaceChildren();
  if (!items.length) return list.append(node("li", { className: "muted", text: "No pending gates, escalations, or blocking questions." }));
  for (const it of items) {
    const pCls = it.severity === "critical" ? "pill pill-critical" : "pill pill-warn";
    const lbl = it.kind === "escalation" ? "Acknowledge" : it.kind === "dor" ? "Answer" : "Decide";
    list.append(node("li", { className: "inbox-item", "data-inbox-kind": it.kind },
      node("div", {},
        node("div", { className: "pill-row" }, node("span", { className: pCls, text: it.kind }), node("strong", { text: it.title })),
        node("div", { className: "muted t-xs", text: it.detail })),
      node("button", { type: "button", className: "btn btn-ghost", "data-inbox-kind": it.kind, "data-inbox-id": it.id, "data-review-task": it.task_id, "data-select-digest": it.digest || "", text: lbl })));
  }
}

function renderListError(listEl, msg) {
  if (!listEl) return;
  listEl.replaceChildren(
    node("li", { className: "gate-item", role: "alert" },
      node("span", { className: "pill pill-critical", text: "Error" }),
      node("span", { className: "t-xs", text: msg }),
      node("button", { type: "button", className: "btn btn-sm", text: "Retry", onClick: () => void hydrateGovernance() })),
  );
}

async function hydrateGovernance() {
  setGovStatus("Loading...");
  const safeFetch = (url) => fetch(url, { credentials: "same-origin" }).catch(() => null);
  const [appRes, dorRes, inboxRes, ovRes] = await Promise.all([
    safeFetch(withRun("/api/approvals")), safeFetch(withRun("/api/decisions")),
    safeFetch(withRun("/api/inbox")), safeFetch(withRun("/api/metrics/overview")),
  ]);
  const failed = [];
  if (!appRes?.ok) {
    failed.push(`/api/approvals (${appRes?.status || "network"})`);
    renderListError(byId("gov-approvals-history"), `Failed to load approvals (${appRes?.status || "network error"}).`);
  }
  if (!dorRes?.ok) {
    failed.push(`/api/decisions (${dorRes?.status || "network"})`);
    renderListError(byId("gov-dor-list"), `Failed to load DoR questions (${dorRes?.status || "network error"}).`);
  }
  if (!inboxRes?.ok) failed.push(`/api/inbox (${inboxRes?.status || "network"})`);
  if (!ovRes?.ok) failed.push(`/api/metrics/overview (${ovRes?.status || "network"})`);

  const appData = appRes?.ok ? await appRes.json().catch(() => ({})) : {};
  const dorData = dorRes?.ok ? await dorRes.json().catch(() => ({})) : {};
  const inboxData = inboxRes?.ok ? await inboxRes.json().catch(() => ({})) : {};
  const ovData = ovRes?.ok ? await ovRes.json().catch(() => ({})) : {};
  if (appRes?.ok) renderApprovalsHistory(appData);
  if (dorRes?.ok) renderDorQueue(dorData);
  if (appRes?.ok || dorRes?.ok || inboxRes?.ok || ovRes?.ok) {
    renderActionInbox(appData, dorData, inboxData, ovData);
  } else {
    renderListError(byId("gov-inbox-list"), "Unable to load governance inbox.");
  }
  if (failed.length) {
    setGovStatus(`Partial error (${failed.length} failed)`, true);
    return;
  }
  setGovStatus("Live");
}

function wireForms() {
  const decideForm = byId("gov-decide-form"), decideMsg = byId("gov-decide-msg");
  decideForm?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const fd = new FormData(decideForm);
    const decision = ev.submitter?.value === "rejected" ? "rejected" : "approved";
    const distinct = String(fd.get("distinct_from_gates") || "").split(",").map((s) => s.trim()).filter(Boolean);
    const payload = {
      run_id: getRunId(), gate_id: String(fd.get("gate_id") || "").trim(),
      role: String(fd.get("role") || "reviewer").trim(), artifact_digest: String(fd.get("artifact_digest") || "").trim(),
      secret: String(fd.get("secret") || ""), reason: String(fd.get("reason") || "").trim(),
      decision, distinct_from_gates: distinct,
    };
    const res = await fetch("/api/approvals/decide", { method: "POST", headers: getAuthHeaders(), body: JSON.stringify(payload) });
    const out = await res.json().catch(() => ({}));
    if (res.status === 401 || res.status === 403) {
      if (decideMsg) decideMsg.textContent = String(out.error || "Unlock approver session first.");
      return openApproverModal();
    }
    if (!res.ok) { if (decideMsg) decideMsg.textContent = String(out.error || `Failed (${res.status})`); return; }
    if (decideMsg) decideMsg.textContent = `Recorded ${decision} for ${payload.gate_id}.`;
    await hydrateGovernance();
  });

  const dorForm = byId("gov-dor-form"), dorMsg = byId("gov-dor-msg");
  dorForm?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const fd = new FormData(dorForm);
    const payload = { question_id: String(fd.get("question_id") || "").trim(), answer: String(fd.get("answer") || "").trim() };
    const res = await fetch("/api/decisions/answer", { method: "POST", headers: getAuthHeaders(), body: JSON.stringify(payload) });
    const out = await res.json().catch(() => ({}));
    if (res.status === 401 || res.status === 403) {
      if (dorMsg) dorMsg.textContent = String(out.error || "Unlock approver session first.");
      return openApproverModal();
    }
    if (!res.ok) { if (dorMsg) dorMsg.textContent = String(out.error || `Failed (${res.status})`); return; }
    if (dorMsg) dorMsg.textContent = `Answered ${payload.question_id} by ${out.answered_by || "approver"}.`;
    dorForm.reset();
    await hydrateGovernance();
  });
}

export function initGovernancePanel() {
  if (!byId("gate-board-panel")) return;
  document.addEventListener("click", (ev) => {
    const target = ev.target instanceof Element ? ev.target : null;
    if (!target) return;
    const selBtn = target.closest("[data-select-gate]");
    if (selBtn) return selectGateForDecision(selBtn.getAttribute("data-select-gate") || "", selBtn.getAttribute("data-select-digest") || "");
    const revBtn = target.closest("[data-review-gate]");
    if (revBtn) return void fetchReview(revBtn.getAttribute("data-review-task") || "", revBtn.getAttribute("data-review-gate") || "");
    const inboxBtn = target.closest("button[data-inbox-kind]");
    if (!inboxBtn) return;
    const kind = inboxBtn.getAttribute("data-inbox-kind"), id = inboxBtn.getAttribute("data-inbox-id") || "";
    if (kind === "dor") openDorQuestion(id);
    else if (kind === "escalation") void ackEscalation(id);
    else if (kind === "gate") selectGateForDecision(id, inboxBtn.getAttribute("data-select-digest") || "");
    else void fetchReview(inboxBtn.getAttribute("data-review-task") || id, id);
  });
  byId("close-review-btn")?.addEventListener("click", () => { if (byId("inline-review-panel")) byId("inline-review-panel").hidden = true; });
  byId("gov-refresh-btn")?.addEventListener("click", () => void hydrateGovernance());
  wireForms();
  void hydrateGovernance();
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initGovernancePanel);
  else initGovernancePanel();
}
