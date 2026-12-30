// Raildeck Agent Fleet Master-Detail Execution Trace Island (Zero-Node, textContent only).
// Hydrates /api/agents/trace & /api/metrics/overview, auto-selects first task, renders
// attempt timing waterfall, fail-closed sandbox strip, split evidence/outbox/whispers & inline steer.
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
  pill.className = isErr ? "pill badge pill-critical badge-critical" : "pill badge pill-ok badge-ok";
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

function buildVerdictPill(verdictRaw, isInfra = false) {
  const v = String(verdictRaw || "pending").toLowerCase();
  if (v === "unavailable" || isInfra) {
    return mk("span", "pill badge pill-warn badge-warn t-xs", "unavailable (fail-closed infra)");
  }
  if (v === "pass") return mk("span", "pill badge pill-ok badge-ok t-xs", "pass");
  if (v === "fail") return mk("span", "pill badge pill-critical badge-critical t-xs", "fail");
  return mk("span", "pill badge badge-neutral t-xs", v);
}

function buildWaterfallSection(agent) {
  const sec = mk("div", "ag-section");
  const atts = Array.isArray(agent.attempts) ? agent.attempts : [];
  const head = mk("div", "panel-head");
  head.append(mk("h3", "", `Attempt Timing Waterfall (${atts.length})`),
    mk("span", "muted t-xs", "Cyan = agent exec · Amber = human wait"));
  sec.append(head);
  if (!atts.length) {
    sec.append(mk("p", "muted t-xs", "No attempts executed yet for this task."));
    return sec;
  }
  const maxTotal = Math.max(1, ...atts.map((a) => Number(a.agent_exec_ms || 0) + Number(a.human_wait_ms || 0)));
  const list = mk("div", "wf-list");
  for (const att of atts) {
    const execMs = Number(att.agent_exec_ms || 0), waitMs = Number(att.human_wait_ms || 0);
    const execPct = Math.round((execMs / maxTotal) * 100);
    const waitPct = Math.round((waitMs / maxTotal) * 100);
    const row = mk("div", "wf-row");
    const top = mk("div", "panel-head");
    const idSpan = mk("strong", "mono t-xs", att.attempt_id || "attempt");
    idSpan.setAttribute("translate", "no");
    top.append(idSpan, buildVerdictPill(att.verdict, Boolean(att.is_infra_failure)));
    const track = mk("div", "wf-bar-track");
    track.setAttribute("aria-label", `Exec ${formatMs(execMs)}, Wait ${formatMs(waitMs)}`);
    const exBar = mk("span", "wf-bar-exec"); exBar.style.width = `${execPct || (execMs > 0 ? 2 : 0)}%`;
    const wtBar = mk("span", "wf-bar-wait"); wtBar.style.width = `${waitPct || (waitMs > 0 ? 2 : 0)}%`;
    track.append(exBar, wtBar);
    const meta = mk("div", "pill-row");
    meta.append(
      mk("span", "mono t-xs t-num", `${formatMs(execMs)} exec · ${formatMs(waitMs)} wait`),
      mk("span", "mono t-xs t-num muted", `${Number(att.input_tokens || 0).toLocaleString()} in / ${Number(att.output_tokens || 0).toLocaleString()} out · ${String(att.cost_display || "unpriced")}`),
      mk("span", "mono t-xs muted", `epoch ${Number(att.fencing_epoch || 0)} · infra retries ${Number(att.infra_retry_count || 0)} · content ${Number(att.content_attempt_count || 0)}`),
    );
    if (att.failure_signature) meta.append(mk("span", "pill pill-critical mono t-xs", `sig: ${att.failure_signature}`));
    row.append(top, track, meta);
    list.append(row);
  }
  sec.append(list);
  return sec;
}

function buildSandboxStrip(agent) {
  const execs = Array.isArray(agent.sandbox_executions) ? agent.sandbox_executions : [];
  const sec = mk("div", "ag-section");
  const head = mk("div", "panel-head");
  head.append(mk("h3", "", `Sandbox Execution Strip (${execs.length})`));
  sec.append(head);
  const row = mk("div", "pill-row");
  if (!execs.length) {
    row.append(mk("span", "muted t-xs", "No sandboxed validator executions attached to this task."));
  } else for (const s of execs) {
    const isUnav = String(s.verdict || "").toLowerCase() === "unavailable" || Boolean(s.is_infra_failure);
    const cls = isUnav
      ? "pill badge pill-warn badge-warn t-xs mono"
      : s.verdict === "pass"
        ? "pill badge pill-ok badge-ok t-xs mono"
        : "pill badge pill-critical badge-critical t-xs mono";
    const verdictLbl = isUnav ? "UNAVAILABLE (fail-closed)" : String(s.verdict || "unknown");
    row.append(mk("span", cls, `${s.check_name || "check"} · ${s.effective_tier || "tier_0_worktree"} · ${s.driver_name || "unavailable"} · ${verdictLbl}`));
    if (s.downgraded) row.append(mk("span", "pill badge pill-warn badge-warn t-xs", `Downgraded: ${s.requested_tier || "?"} -> ${s.effective_tier || "?"}`));
    if (s.sha256_hex) {
      const btn = mk("button", "btn btn-ghost t-xs mono", `ev:${String(s.sha256_hex).slice(0, 10)}`);
      btn.type = "button";
      btn.addEventListener("click", () => void openEvidencePreview(s.sha256_hex));
      row.append(btn);
    }
  }
  sec.append(row);
  return sec;
}

function buildSplitEvidenceAndLogs(agent) {
  const sec = mk("div", "ag-section"), grid = mk("div", "ag-split-grid");
  const evWell = mk("div", "ag-well");
  const evItems = Array.isArray(agent.evidence) ? agent.evidence : [];
  evWell.append(mk("h4", "", `Linked Evidence (${evItems.length})`));
  const evRow = mk("div", "pill-row");
  for (const e of evItems) {
    const btn = mk("button", "btn btn-ghost mono t-xs", `${e.kind || "blob"} · ${String(e.sha256_hex || "").slice(0, 12)} (${e.byte_length || 0}B)`);
    btn.type = "button";
    btn.addEventListener("click", () => void openEvidencePreview(e.sha256_hex));
    evRow.append(btn);
  }
  if (!evItems.length) evRow.append(mk("span", "muted t-xs", "No task-linked evidence blobs."));
  evWell.append(evRow);

  const events = Array.isArray(agent.outbox_events) ? agent.outbox_events : [];
  const evUl = document.createElement("ul");
  evWell.append(mk("h4", "", `Outbox Events (${events.length})`));
  if (!events.length) evUl.append(mk("li", "muted t-xs", "No outbox events for this task."));
  else for (const e of events.slice(-8)) {
    evUl.append(mk("li", "mono t-xs", `#${e.seq} ${e.event_type} · ${e.actor || ""}`));
  }
  evWell.append(evUl);

  const whWell = mk("div", "ag-well");
  const whispers = Array.isArray(agent.whispers) ? agent.whispers : [];
  whWell.append(mk("h4", "", `Whispers & Escalations (${whispers.length})`));
  const whUl = document.createElement("ul");
  if (!whispers.length) whUl.append(mk("li", "muted t-xs", "No whispers or escalations recorded."));
  else for (const w of whispers.slice(-10)) {
    whUl.append(mk("li", "t-xs", `[${w.kind || "msg"}] ${w.sender || "agent"}: ${w.body || ""}`));
  }
  whWell.append(whUl);
  grid.append(evWell, whWell);
  sec.append(grid);
  return sec;
}

async function sendSteerAction(endpoint, payload, statusEl, ctx) {
  if (statusEl) statusEl.textContent = "Sending...";
  const res = await fetch(endpoint, {
    method: "POST", headers: getAuthHeaders(),
    body: JSON.stringify({
      run_id: ctx.runId, command_id: `cmd-ag-${Date.now()}`,
      expected_revision: Number(document.body?.dataset?.revision || 0), ...payload,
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

function renderDetail(agent) {
  const titleEl = $("agents-detail-title"), badgesEl = $("agents-detail-badges"), bodyEl = $("agents-detail-body");
  const tidInput = $("agents-steer-task-id");
  if (!bodyEl) return;
  bodyEl.replaceChildren();
  if (badgesEl) badgesEl.replaceChildren();
  if (!agent) {
    if (titleEl) titleEl.textContent = "Trace Inspector";
    if (tidInput) tidInput.value = "";
    bodyEl.append(mk("p", "muted t-sm", "No agent tasks match the active filters."));
    return;
  }
  const b = agent.budget || {};
  if (titleEl) titleEl.textContent = `${agent.task_id || ""} — ${agent.stage_title || agent.stage || ""}`;
  if (tidInput) tidInput.value = String(agent.task_id || "");
  if (badgesEl) {
    badgesEl.append(
      statusDot(agent.state),
      mk("span", "badge badge-neutral mono t-xs", agent.role || "builder"),
      mk("span", "badge badge-neutral mono t-xs t-num", String(b.cost_display || "unpriced")),
      buildVerdictPill(agent.latest_verdict || "pending"),
    );
  }
  const deps = Array.isArray(agent.depends_on) ? agent.depends_on : [];
  if (agent.title || deps.length) {
    const hdr = mk("div", "ag-section");
    if (agent.title) hdr.append(mk("div", "t-sm", String(agent.title)));
    if (deps.length) {
      const row = mk("div", "pill-row");
      row.append(mk("span", "muted t-xs", "Depends on:"));
      for (const d of deps) row.append(mk("span", "badge badge-neutral mono t-xs", String(d)));
      hdr.append(row);
    }
    bodyEl.append(hdr);
  }
  bodyEl.append(buildWaterfallSection(agent), buildSandboxStrip(agent), buildSplitEvidenceAndLogs(agent));
}

function renderMasterDetail(ctx) {
  const listEl = $("agents-trace-rows");
  if (!listEl) return;
  const visible = filterAgents(ctx.agents, ctx.filters);
  if ($("agents-count-pill")) $("agents-count-pill").textContent = `${visible.length} of ${ctx.agents.length} agents`;
  if (!visible.some((a) => a.task_id === ctx.selectedTaskId)) {
    ctx.selectedTaskId = visible.length ? String(visible[0].task_id || "") : "";
  }
  listEl.replaceChildren();
  if (!visible.length) {
    listEl.append(mk("p", "muted t-xs", "No agent tasks match the active filters."));
    renderDetail(null);
    return;
  }
  let selectedAgent = visible[0];
  visible.forEach((ag, idx) => {
    const selected = ag.task_id === ctx.selectedTaskId;
    if (selected) selectedAgent = ag;
    const b = ag.budget || {};
    const btn = mk("button", "ag-task-item");
    btn.type = "button";
    btn.setAttribute("role", "option");
    btn.setAttribute("aria-selected", String(selected));
    Object.assign(btn.dataset, { taskId: ag.task_id || "", stage: ag.stage || "", role: ag.role || "", state: ag.state || "" });
    const top = mk("div", "ag-task-top");
    top.append(mk("strong", "t-sm", `${ag.stage_title || ag.stage || ""} · ${ag.persona || ""}`),
      mk("span", "badge badge-neutral mono t-xs", ag.role || "builder"));
    const sub = mk("div", "mono t-xs muted", `${ag.task_id || ""}${ag.title ? ` · ${ag.title}` : ""}`);
    sub.setAttribute("translate", "no");
    const meta = mk("div", "ag-task-meta");
    meta.append(statusDot(ag.state),
      mk("span", "mono t-xs t-num muted", `${formatMs(b.agent_exec_ms)} / ${formatMs(b.human_wait_ms)}`),
      buildVerdictPill(ag.latest_verdict || "—"));
    btn.append(top, sub, meta);
    const selectThis = () => { ctx.selectedTaskId = ag.task_id; renderMasterDetail(ctx); };
    btn.addEventListener("click", selectThis);
    btn.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); selectThis(); }
      else if (ev.key === "ArrowDown" && idx + 1 < visible.length) {
        ev.preventDefault(); ctx.selectedTaskId = visible[idx + 1].task_id; renderMasterDetail(ctx);
      } else if (ev.key === "ArrowUp" && idx > 0) {
        ev.preventDefault(); ctx.selectedTaskId = visible[idx - 1].task_id; renderMasterDetail(ctx);
      }
    });
    listEl.append(btn);
  });
  renderDetail(selectedAgent);
}

export function initAgentsPanel() {
  if (!$("agents-trace-table") || window.__rdkAgentsWired) return;
  window.__rdkAgentsWired = true;
  const rawRid = (document.body?.dataset?.runId || "").trim();
  const runId = rawRid && rawRid !== "none" ? rawRid : "";
  const ctx = {
    runId, agents: [], selectedTaskId: "", filters: { q: "", role: "", stage: "", state: "" },
    async refresh() {
      const q = runId ? `?run_id=${encodeURIComponent(runId)}` : "";
      setStatus("Syncing...");
      try {
        const [trRes, ovRes] = await Promise.all([fetch(`/api/agents/trace${q}`), fetch(`/api/metrics/overview${q}`)]);
        const trData = trRes.ok ? await trRes.json() : null, ovData = ovRes.ok ? await ovRes.json() : null;
        if (trData && Array.isArray(trData.agents)) {
          ctx.agents = trData.agents; updateSummary(trData.summary, ovData); renderMasterDetail(ctx); setStatus("Live");
        } else setStatus("Unavailable", true);
      } catch (_) { setStatus("Offline", true); }
    },
  };
  [["agent-filter-input", "q", "input"], ["agent-filter-role", "role", "change"], ["agent-filter-stage", "stage", "change"], ["agent-filter-state", "state", "change"]].forEach(([id, k, ev]) => {
    const el = $(id);
    if (el) el.addEventListener(ev, () => { ctx.filters[k] = el.value; renderMasterDetail(ctx); });
  });
  $("agents-refresh-btn")?.addEventListener("click", () => void ctx.refresh());
  $("agents-evidence-close")?.addEventListener("click", () => { if ($("agents-evidence-panel")) $("agents-evidence-panel").hidden = true; });
  $("agents-steer-pause")?.addEventListener("click", () => {
    const tid = $("agents-steer-task-id")?.value || ctx.selectedTaskId;
    if (tid) void sendSteerAction("/api/steer/pause", { task_id: tid, reason: "Operator pause" }, $("agents-steer-status"), ctx);
  });
  $("agents-steer-resume")?.addEventListener("click", () => {
    const tid = $("agents-steer-task-id")?.value || ctx.selectedTaskId;
    if (tid) void sendSteerAction("/api/steer/resume", { task_id: tid, reason: "Operator resume" }, $("agents-steer-status"), ctx);
  });
  $("agents-steer-whisper-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const tid = $("agents-steer-task-id")?.value || ctx.selectedTaskId, msgEl = $("agents-steer-whisper-msg");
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
