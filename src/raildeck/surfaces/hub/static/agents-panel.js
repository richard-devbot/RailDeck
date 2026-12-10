// Raildeck v1.1 Agent Fleet & Execution Trace Island (<=280 LOC, Zero-Node, zero innerHTML).
// Live fetcher for /api/agents/trace & /api/metrics/overview with role/stage/state filters,
// expandable per-attempt detail rows, redacted evidence previews, and direct whisper.
import { getAuthHeaders } from "/static/ui-behaviors.js";

const $ = (id) => document.getElementById(id);
const mk = (tag, cls, text) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = String(text);
  return n;
};
const STATE_META = {
  running: ["Working", "var(--cy,#38bdf8)"], leased: ["Working", "var(--cy,#38bdf8)"],
  validating: ["Verifying", "var(--wn,#fbbf24)"], input_required: ["Needs Manager", "var(--hi,#fb923c)"],
  failed: ["Failed", "var(--cr,#f87171)"], succeeded: ["Complete", "var(--ok,#34d399)"],
  queued: ["Queued", "var(--m,#94a6be)"], cancelled: ["Cancelled", "var(--m,#94a6be)"],
};

function statusDot(state) {
  const [lbl, col] = STATE_META[String(state || "queued").toLowerCase()] || [String(state || "queued"), "var(--m,#94a6be)"];
  const wrap = mk("span", "sdot"), dot = mk("span", "sdot-b");
  dot.style.background = col;
  dot.setAttribute("aria-hidden", "true");
  wrap.append(dot, document.createTextNode(lbl));
  return wrap;
}

export function formatMs(ms) {
  const n = Number(ms || 0);
  return n >= 1000 ? `${(n / 1000).toFixed(2)}s` : `${n}ms`;
}

export function filterAgents(agents, filters) {
  const q = String(filters?.q || "").trim().toLowerCase();
  const role = String(filters?.role || "").trim().toLowerCase();
  const stage = String(filters?.stage || "").trim().toLowerCase();
  const state = String(filters?.state || "").trim().toLowerCase();
  return (agents || []).filter((a) => {
    if (role && String(a.role || "").toLowerCase() !== role) return false;
    if (stage && String(a.stage || "").toLowerCase() !== stage) return false;
    if (state && String(a.state || "").toLowerCase() !== state) return false;
    if (!q) return true;
    const hay = [a.task_id, a.title, a.stage, a.stage_title, a.persona, a.role, a.state, a.latest_verdict]
      .map((v) => String(v || "").toLowerCase()).join(" ");
    return hay.includes(q);
  });
}

function setStatus(text, isErr = false) {
  const pill = $("agents-status-pill");
  if (!pill) return;
  pill.textContent = text;
  pill.className = isErr ? "pill pill-critical" : "pill pill-ok";
}

function updateSummary(summary, overview) {
  const s = summary || {}, tc = overview?.tokens_and_cost || {};
  if ($("agents-kpi-tasks")) $("agents-kpi-tasks").textContent = `${Number(s.task_count || 0)} / ${Number(s.attempt_count || 0)}`;
  const inT = Number(s.total_input_tokens ?? tc.input_tokens ?? 0);
  const outT = Number(s.total_output_tokens ?? tc.output_tokens ?? 0);
  if ($("agents-kpi-tokens")) $("agents-kpi-tokens").textContent = `${inT.toLocaleString()} / ${outT.toLocaleString()}`;
  if ($("agents-kpi-cost")) $("agents-kpi-cost").textContent = String(s.cost_display || tc.cost_display || "unpriced");
  const ex = Number(s.agent_exec_ms ?? tc.agent_exec_ms ?? 0);
  const wt = Number(s.human_wait_ms ?? tc.human_wait_ms ?? 0);
  if ($("agents-kpi-timing")) $("agents-kpi-timing").textContent = `${formatMs(ex)} / ${formatMs(wt)}`;
}

async function openEvidencePreview(sha256) {
  const panel = $("agents-evidence-panel"), title = $("agents-evidence-title"), pre = $("agents-evidence-preview");
  if (!panel || !pre) return;
  panel.hidden = false;
  if (title) title.textContent = `Evidence sha256:${String(sha256).slice(0, 16)}...`;
  pre.textContent = "Loading secret-redacted evidence...";
  try {
    const res = await fetch(`/api/evidence/${encodeURIComponent(sha256)}`);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) { pre.textContent = `Error (${res.status}): ${data.error || "unavailable"}`; return; }
    const red = (data.redacted_categories || []).length ? ` [redacted: ${data.redacted_categories.join(", ")}]` : "";
    if (title) title.textContent = `${data.evidence_id || sha256} (${data.byte_length || 0} B)${red}`;
    pre.textContent = String(data.content_preview || "(empty evidence)");
  } catch (_) {
    pre.textContent = "Failed to load evidence preview.";
  }
}

function buildAttemptCard(att) {
  const card = mk("article", "attempt-card"), head = mk("div", "panel-head");
  const vCls = att.verdict === "pass" ? "pill pill-ok" : att.verdict === "fail" ? "pill pill-critical" : "pill";
  head.append(mk("strong", "mono", att.attempt_id || "attempt"), mk("span", vCls, att.verdict || "pending"));
  const dl = document.createElement("dl");
  [
    ["Tokens", `${Number(att.input_tokens || 0).toLocaleString()} in / ${Number(att.output_tokens || 0).toLocaleString()} out`],
    ["Honest Cost", String(att.cost_display || "unpriced")],
    ["Timing", `${formatMs(att.agent_exec_ms)} exec · ${formatMs(att.human_wait_ms)} wait`],
    ["Epoch / Retries", `e${Number(att.fencing_epoch || 0)} · infra ${Number(att.infra_retry_count || 0)} · content ${Number(att.content_attempt_count || 0)}`],
  ].forEach(([k, v]) => dl.append(mk("dt", "", k), mk("dd", "mono", v)));
  if (att.failure_signature) dl.append(mk("dt", "", "Failure Sig"), mk("dd", "mono pill pill-critical", att.failure_signature));
  card.append(head, dl);
  return card;
}

async function sendSteerAction(endpoint, payload, statusEl, ctx) {
  if (statusEl) statusEl.textContent = "Sending...";
  const res = await fetch(endpoint, {
    method: "POST",
    headers: getAuthHeaders(),
    body: JSON.stringify({
      run_id: ctx.runId,
      command_id: `cmd-ag-${Date.now()}`,
      expected_revision: Number(document.body?.dataset?.revision || 0),
      ...payload,
    }),
  });
  if (res.status === 401 || res.status === 403) {
    if (statusEl) statusEl.textContent = "Approver unlock required";
    $("approver-modal")?.showModal?.();
    return false;
  }
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (statusEl) statusEl.textContent = `Err ${res.status}: ${out.error || "failed"}`;
    return false;
  }
  if (out.revision != null && document.body) document.body.dataset.revision = String(out.revision);
  if (statusEl) statusEl.textContent = "Applied";
  void ctx.refresh();
  return true;
}

function openSteerDrawer(agent) {
  const drawer = $("agents-steer-drawer");
  if (!drawer) return;
  drawer.hidden = false;
  if ($("agents-steer-title")) $("agents-steer-title").textContent = `Steer ${agent.task_id} (${agent.stage_title || agent.stage || ""})`;
  if ($("agents-steer-task-id")) $("agents-steer-task-id").value = String(agent.task_id || "");
  if ($("agents-steer-status")) $("agents-steer-status").textContent = "";
  $("agents-steer-whisper-msg")?.focus();
}

function buildWhisperForm(agent, ctx) {
  const form = mk("form", "trace-whisper-form");
  const pauseBtn = mk("button", "btn btn-warn", "Pause");
  pauseBtn.type = "button";
  const resumeBtn = mk("button", "btn btn-ok", "Resume");
  resumeBtn.type = "button";
  const input = document.createElement("input");
  Object.assign(input, { type: "text", name: "message", required: true, placeholder: `Whisper directly to ${agent.task_id}...` });
  input.setAttribute("aria-label", `Whisper to ${agent.task_id}`);
  const btn = mk("button", "btn", "Whisper");
  btn.type = "submit";
  const status = mk("span", "muted t-xs", "");
  pauseBtn.addEventListener("click", () => void sendSteerAction("/api/steer/pause", { task_id: agent.task_id, reason: "Operator pause from Agents" }, status, ctx));
  resumeBtn.addEventListener("click", () => void sendSteerAction("/api/steer/resume", { task_id: agent.task_id, reason: "Operator resume from Agents" }, status, ctx));
  form.append(pauseBtn, resumeBtn, input, btn, status);
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const message = input.value.trim();
    if (!message) return;
    if (await sendSteerAction("/api/steer/whisper", { task_id: agent.task_id, message }, status, ctx)) input.value = "";
  });
  return form;
}

function buildDetailRow(agent, ctx) {
  const tr = mk("tr", "trace-detail-row"), td = mk("td", "trace-detail-cell"), wrap = mk("div", "trace-detail-grid");
  td.colSpan = 9;
  const atts = Array.isArray(agent.attempts) ? agent.attempts : [];
  if (atts.length) {
    const list = mk("div", "attempt-list");
    atts.forEach((a) => list.append(buildAttemptCard(a)));
    wrap.append(list);
  } else wrap.append(mk("p", "muted", "No attempts executed yet for this task."));
  const sub = mk("div", "trace-subcols"), evBox = mk("div", "panel"), evList = mk("div", "pill-row");
  evBox.append(mk("h4", "", `Linked Evidence (${(agent.evidence || []).length})`));
  (agent.evidence || []).forEach((e) => {
    const b = mk("button", "btn btn-ghost mono", `${String(e.sha256_hex || "").slice(0, 12)} (${e.byte_length || 0}B)`);
    b.type = "button";
    b.addEventListener("click", () => void openEvidencePreview(e.sha256_hex));
    evList.append(b);
  });
  if (!evList.children.length) evList.append(mk("span", "muted t-xs", "No task-linked evidence."));
  evBox.append(evList);
  const logBox = mk("div", "panel"), events = agent.outbox_events || [], whispers = agent.whispers || [], ul = document.createElement("ul");
  logBox.append(mk("h4", "", `Events (${events.length}) & Whispers (${whispers.length})`));
  events.slice(-5).forEach((e) => ul.append(mk("li", "mono t-xs", `#${e.seq} ${e.event_type} (${e.actor || ""})`)));
  whispers.slice(-5).forEach((w) => ul.append(mk("li", "t-xs", `[${w.kind}] ${w.sender}: ${w.body}`)));
  if (!ul.children.length) ul.append(mk("li", "muted t-xs", "No recent task events or whispers."));
  logBox.append(ul);
  sub.append(evBox, logBox);
  wrap.append(sub, buildWhisperForm(agent, ctx));
  td.append(wrap); tr.append(td);
  return tr;
}

function renderTable(ctx) {
  const tbody = $("agents-trace-rows");
  if (!tbody) return;
  const visible = filterAgents(ctx.agents, ctx.filters);
  if ($("agents-count-pill")) $("agents-count-pill").textContent = `${visible.length} of ${ctx.agents.length} agents`;
  tbody.replaceChildren();
  if (!visible.length) {
    const tr = document.createElement("tr"), td = mk("td", "muted", "No agent tasks match the active filters.");
    td.colSpan = 9; tr.append(td); tbody.append(tr);
    return;
  }
  for (const ag of visible) {
    const open = ctx.expanded.has(ag.task_id), tr = mk("tr", "trace-row"), b = ag.budget || {};
    Object.assign(tr.dataset, { taskId: ag.task_id || "", stage: ag.stage || "", role: ag.role || "", state: ag.state || "", expanded: String(open) });
    const stageTd = document.createElement("td"), taskTd = document.createElement("td"), roleTd = mk("td", "mono muted", ag.role || "builder"), stateTd = document.createElement("td"), actTd = document.createElement("td");
    stageTd.append(mk("strong", "", ag.stage_title || ag.stage || ""), mk("span", "muted", ` · ${ag.persona || ""}`));
    taskTd.append(mk("span", "mono", ag.task_id || ""), mk("span", "muted", ag.title ? ` ${ag.title}` : ""));
    stateTd.append(statusDot(ag.state));
    const toggle = mk("button", "btn btn-ghost", open ? "Hide" : "Inspect");
    toggle.type = "button"; toggle.setAttribute("aria-expanded", String(open));
    const steerBtn = mk("button", "btn btn-ghost", "Steer");
    steerBtn.type = "button";
    steerBtn.addEventListener("click", (ev) => { ev.stopPropagation(); openSteerDrawer(ag); });
    const onToggle = () => { if (ctx.expanded.has(ag.task_id)) ctx.expanded.delete(ag.task_id); else ctx.expanded.add(ag.task_id); renderTable(ctx); };
    toggle.addEventListener("click", (ev) => { ev.stopPropagation(); onToggle(); });
    tr.addEventListener("click", onToggle);
    actTd.append(toggle, steerBtn);
    tr.append(
      stageTd, taskTd, roleTd, stateTd,
      mk("td", "mono t-num", `${Number(ag.attempt_count || 0)} · ${ag.latest_verdict || "—"}`),
      mk("td", "mono t-num", `${Number(b.input_tokens || 0).toLocaleString()} / ${Number(b.output_tokens || 0).toLocaleString()}`),
      mk("td", "mono t-num", String(b.cost_display || "unpriced")),
      mk("td", "mono t-num", `${formatMs(b.agent_exec_ms)} / ${formatMs(b.human_wait_ms)}`),
      actTd,
    );
    tbody.append(tr);
    if (open) tbody.append(buildDetailRow(ag, ctx));
  }
}

export function initAgentsPanel() {
  if (!$("agents-trace-table") || window.__rdkAgentsWired) return;
  window.__rdkAgentsWired = true;
  const rawRid = (document.body?.dataset?.runId || "").trim();
  const runId = rawRid && rawRid !== "none" ? rawRid : "";
  const ctx = {
    runId, agents: [], expanded: new Set(), filters: { q: "", role: "", stage: "", state: "" },
    async refresh() {
      const q = runId ? `?run_id=${encodeURIComponent(runId)}` : "";
      setStatus("Syncing...");
      try {
        const [trRes, ovRes] = await Promise.all([fetch(`/api/agents/trace${q}`), fetch(`/api/metrics/overview${q}`)]);
        const trData = trRes.ok ? await trRes.json() : null, ovData = ovRes.ok ? await ovRes.json() : null;
        if (trData && Array.isArray(trData.agents)) {
          ctx.agents = trData.agents; updateSummary(trData.summary, ovData); renderTable(ctx); setStatus("Live");
        } else setStatus("Unavailable", true);
      } catch (_) { setStatus("Offline", true); }
    },
  };
  [["agent-filter-input", "q", "input"], ["agent-filter-role", "role", "change"], ["agent-filter-stage", "stage", "change"], ["agent-filter-state", "state", "change"]].forEach(([id, k, ev]) => {
    const el = $(id);
    if (el) el.addEventListener(ev, () => { ctx.filters[k] = el.value; renderTable(ctx); });
  });
  $("agents-refresh-btn")?.addEventListener("click", () => void ctx.refresh());
  $("agents-evidence-close")?.addEventListener("click", () => { if ($("agents-evidence-panel")) $("agents-evidence-panel").hidden = true; });
  $("agents-steer-close")?.addEventListener("click", () => { if ($("agents-steer-drawer")) $("agents-steer-drawer").hidden = true; });
  $("agents-steer-pause")?.addEventListener("click", () => {
    const tid = $("agents-steer-task-id")?.value || "";
    if (tid) void sendSteerAction("/api/steer/pause", { task_id: tid, reason: "Operator pause" }, $("agents-steer-status"), ctx);
  });
  $("agents-steer-resume")?.addEventListener("click", () => {
    const tid = $("agents-steer-task-id")?.value || "";
    if (tid) void sendSteerAction("/api/steer/resume", { task_id: tid, reason: "Operator resume" }, $("agents-steer-status"), ctx);
  });
  $("agents-steer-whisper-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const tid = $("agents-steer-task-id")?.value || "", msgEl = $("agents-steer-whisper-msg");
    const msg = String(msgEl?.value || "").trim();
    if (!tid || !msg) return;
    if (await sendSteerAction("/api/steer/whisper", { task_id: tid, message: msg }, $("agents-steer-status"), ctx) && msgEl) msgEl.value = "";
  });
  void ctx.refresh();
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initAgentsPanel, { once: true });
  else initAgentsPanel();
}
