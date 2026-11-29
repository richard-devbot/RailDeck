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
const STATE_COLOR = {
  running: "var(--cy,#38bdf8)", leased: "var(--cy,#38bdf8)", validating: "var(--wn,#fbbf24)",
  input_required: "var(--hi,#fb923c)", failed: "var(--cr,#f87171)", succeeded: "var(--ok,#34d399)",
  queued: "var(--m,#94a6be)", cancelled: "var(--m,#94a6be)",
};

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

function buildWhisperForm(agent, ctx) {
  const form = mk("form", "trace-whisper-form");
  const input = document.createElement("input");
  Object.assign(input, { type: "text", name: "message", required: true, placeholder: `Whisper directly to ${agent.task_id}...` });
  input.setAttribute("aria-label", `Whisper to ${agent.task_id}`);
  const btn = mk("button", "btn btn-ok", "Send Whisper");
  btn.type = "submit";
  const status = mk("span", "muted t-xs", "");
  form.append(input, btn, status);
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const message = input.value.trim();
    if (!message) return;
    const res = await fetch("/api/steer/whisper", {
      method: "POST",
      headers: getAuthHeaders(),
      body: JSON.stringify({
        run_id: ctx.runId, task_id: agent.task_id, message,
        command_id: `cmd-ag-${Date.now()}`, expected_revision: Number(document.body?.dataset?.revision || 0),
      }),
    });
    if (res.status === 401 || res.status === 403) { status.textContent = "Approver unlock required"; $("approver-modal")?.showModal?.(); return; }
    const out = await res.json().catch(() => ({}));
    if (!res.ok) { status.textContent = `Err ${res.status}: ${out.error || "failed"}`; return; }
    if (out.revision != null && document.body) document.body.dataset.revision = String(out.revision);
    input.value = ""; status.textContent = "Whisper queued";
    void ctx.refresh();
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
    const stageTd = document.createElement("td"), taskTd = document.createElement("td"), roleTd = document.createElement("td"), stateTd = document.createElement("td"), actTd = document.createElement("td");
    stageTd.append(mk("strong", "", ag.stage_title || ag.stage || ""), mk("span", "muted", ` · ${ag.persona || ""}`));
    taskTd.append(mk("span", "mono", ag.task_id || ""), mk("span", "muted", ag.title ? ` ${ag.title}` : ""));
    roleTd.append(mk("span", "pill pill-tier", ag.role || "builder"));
    const badge = mk("span", "pill", ag.state || "queued");
    badge.style.borderColor = badge.style.color = STATE_COLOR[String(ag.state || "").toLowerCase()] || "var(--m)";
    stateTd.append(badge);
    const toggle = mk("button", "btn btn-ghost", open ? "Hide" : "Inspect");
    toggle.type = "button"; toggle.setAttribute("aria-expanded", String(open));
    const onToggle = () => { if (ctx.expanded.has(ag.task_id)) ctx.expanded.delete(ag.task_id); else ctx.expanded.add(ag.task_id); renderTable(ctx); };
    toggle.addEventListener("click", (ev) => { ev.stopPropagation(); onToggle(); });
    tr.addEventListener("click", onToggle);
    actTd.append(toggle);
    tr.append(
      stageTd, taskTd, roleTd, stateTd,
      mk("td", "mono", `${Number(ag.attempt_count || 0)} · ${ag.latest_verdict || "—"}`),
      mk("td", "mono", `${Number(b.input_tokens || 0).toLocaleString()} / ${Number(b.output_tokens || 0).toLocaleString()}`),
      mk("td", "mono", String(b.cost_display || "unpriced")),
      mk("td", "mono", `${formatMs(b.agent_exec_ms)} / ${formatMs(b.human_wait_ms)}`),
      actTd,
    );
    tbody.append(tr);
    if (open) tbody.append(buildDetailRow(ag, ctx));
  }
}

export function initAgentsPanel() {
  if (!$("agents-trace-table") || window.__rdkAgentsWired) return;
  window.__rdkAgentsWired = true;
  const runId = document.body?.dataset?.runId || "";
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
  void ctx.refresh();
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initAgentsPanel, { once: true });
  else initAgentsPanel();
}
