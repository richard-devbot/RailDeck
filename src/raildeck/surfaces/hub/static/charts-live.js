// Live debounced patcher for Raildeck's 4 pure-SVG plots & Plot 4 interactive clicks (<=220 LOC).
const DEBOUNCE_MS = 400;
const $ = (id) => document.getElementById(id);

const STAGE_FILL = {
  succeeded: "var(--ok)", running: "var(--cy)", leased: "var(--cy)",
  validating: "var(--wn)", input_required: "var(--wn)", failed: "var(--cr)",
  queued: "var(--b)", cancelled: "var(--b)", idle: "var(--b)",
};
const GATE_COLOR = {
  approved: "var(--ok)", unlocked: "var(--ok)", pending: "var(--wn)",
  rejected: "var(--cr)", locked: "var(--m)",
};

function fmtMs(ms) {
  const val = Math.max(0, Math.round(Number(ms || 0)));
  if (val < 1000) return `${val}ms`;
  const secs = val / 1000;
  if (secs < 60) return `${secs.toFixed(1)}s`;
  const mins = Math.floor(Math.round(secs) / 60);
  const rem = Math.round(secs) % 60;
  return `${mins}m ${String(rem).padStart(2, "0")}s`;
}

function fmtTok(n) {
  const v = Math.max(0, Number(n || 0));
  if (v >= 1_000_000) return `${(v / 1_000_000).toFixed(1)}M`;
  return v >= 1000 ? `${(v / 1000).toFixed(1)}k` : String(v);
}

function getRunId() {
  const sp = new URLSearchParams(window.location.search).get("run_id");
  const fromBody = document.body?.dataset?.runId || "";
  const rid = (sp || fromBody || "").trim();
  return rid && rid !== "none" ? rid : "";
}

function normalizeGateLock(status) {
  const s = String(status || "locked").toLowerCase();
  if (s === "approved" || s === "unlocked") return "unlocked";
  return s === "pending" || s === "rejected" ? s : "locked";
}

function patchPlot4GateRail(gateRail) {
  const svg = $("plot-gate-rail");
  if (!svg || !gateRail) return;
  const byStage = new Map((gateRail.stages || []).map((s) => [s.stage_id, s]));
  svg.querySelectorAll(".rail-stage-node[data-stage]").forEach((node) => {
    const st = byStage.get(node.dataset.stage);
    if (!st) return;
    const state = String(st.state || "idle").toLowerCase();
    const fill = STAGE_FILL[state] || "var(--b)";
    node.dataset.state = state;
    if (st.task_id) node.dataset.taskId = st.task_id;
    node.querySelector("rect")?.setAttribute("stroke", fill);
    node.querySelector("circle")?.setAttribute("fill", fill);
  });
  const byGate = new Map((gateRail.gates || []).map((g) => [g.gate_id, g]));
  svg.querySelectorAll(".gate-milestone[data-gate-id]").forEach((node) => {
    const g = byGate.get(node.dataset.gateId);
    if (!g) return;
    const status = String(g.status || "locked").toLowerCase();
    const lock = normalizeGateLock(status);
    const color = GATE_COLOR[status] || "var(--m)";
    node.dataset.gateStatus = status;
    node.dataset.gateLock = lock;
    node.classList.remove("gate-locked", "gate-pending", "gate-unlocked", "gate-rejected");
    node.classList.add(`gate-${lock}`);
    node.querySelector("polygon")?.setAttribute("stroke", color);
    node.querySelector("text")?.setAttribute("fill", color);
  });
}

function patchPlotHeadersAndKpis(summary) {
  const charts = summary?.charts || {};
  const vel = Array.isArray(charts.stage_velocity) ? charts.stage_velocity : [];
  const totEx = vel.reduce((a, v) => a + Number(v.agent_exec_ms || 0), 0);
  const totWt = vel.reduce((a, v) => a + Number(v.human_wait_ms || 0), 0);
  const velTxt = $("plot-stage-velocity")?.querySelector('text[text-anchor="end"]');
  if (velTxt) velTxt.textContent = `Exec ${fmtMs(totEx)} · Human Wait ${fmtMs(totWt)}`;

  const burn = charts.token_burn || {};
  const costDisp = burn.cost_display || (burn.unpriced_count > 0 ? `${burn.unpriced_count} unpriced` : "unpriced");
  const burnTxt = $("plot-token-burn")?.querySelector('text[text-anchor="end"]');
  if (burnTxt) {
    burnTxt.textContent = `${fmtTok(burn.total_tokens || 0)} tok · ${costDisp}`;
    burnTxt.dataset.honestCost = costDisp;
  }

  const tr = charts.validation_trend || {};
  const rate = Math.round(Number(tr.first_pass_rate_pct || 0));
  const retries = Number(tr.total_retries || 0), blocks = Number(tr.total_blocks || 0);
  const trTxt = $("plot-validation-trend")?.querySelector('text[text-anchor="end"]');
  if (trTxt) {
    trTxt.textContent = `First-Pass Rate ${rate}% · ${retries} ${retries === 1 ? "Retry" : "Retries"} · ${blocks} Guardrail ${blocks === 1 ? "Block" : "Blocks"}`;
  }

  const kpiSpend = $("kpi-spend-val");
  if (kpiSpend && burn.cost_display) kpiSpend.textContent = burn.cost_display;
  const kpiGov = $("kpi-gov-val");
  const needs = summary?.needs_decision || {};
  if (kpiGov && Array.isArray(needs.pending_gates)) {
    const dorN = Array.isArray(needs.blocking_dor) ? needs.blocking_dor.length : 0;
    kpiGov.textContent = `${needs.pending_gates.length} gates · ${dorN} DoR`;
  }
}

async function openStageTrace(stageId, taskId) {
  const drawer = $("desk-trace-drawer");
  const body = $("desk-trace-body");
  const title = $("desk-trace-title");
  const badge = $("desk-trace-badge");
  const rid = getRunId();
  const q = rid ? `?run_id=${encodeURIComponent(rid)}` : "";
  if (!drawer || !body) {
    window.location.href = `/agents${q}`;
    return;
  }
  drawer.hidden = false;
  if (title) title.textContent = `Stage Trace · ${stageId}`;
  if (badge) badge.textContent = taskId || stageId;
  body.textContent = "Loading stage trace...";
  try {
    const res = await fetch(`/api/agents/trace${q}`, { credentials: "same-origin" });
    if (!res.ok) { body.textContent = `Trace unavailable (${res.status})`; return; }
    const data = await res.json();
    const agents = Array.isArray(data?.agents) ? data.agents : [];
    const match = agents.find((a) => (taskId && a.task_id === taskId) || a.stage === stageId);
    if (!match) { body.textContent = `No attempts recorded yet for ${stageId}.`; return; }
    const cost = match.budget?.cost_display || "unpriced";
    const info = document.createElement("p");
    info.className = "mono t-xs";
    info.textContent = `${match.task_id} (${match.state}) · ${match.attempt_count || 0} attempts · ${cost} · Exec ${fmtMs(match.budget?.agent_exec_ms)}`;
    body.replaceChildren(info);
  } catch (_) {
    body.textContent = "Trace fetch failed.";
  }
}

export function initChartsLive() {
  if (window.__rdkChartsLive) return window.__rdkChartsLive;
  let timer = 0;

  async function sync(preloadedSummary = null) {
    let summary = preloadedSummary;
    if (!summary) {
      const rid = getRunId();
      const q = rid ? `?run_id=${encodeURIComponent(rid)}` : "";
      const res = await fetch(`/api/os/summary${q}`, { credentials: "same-origin" }).catch(() => null);
      if (!res?.ok) return null;
      summary = await res.json().catch(() => null);
    }
    if (!summary) return null;
    patchPlot4GateRail(summary.charts?.gate_rail);
    patchPlotHeadersAndKpis(summary);
    return summary;
  }

  function scheduleSync() {
    if (timer) window.clearTimeout(timer);
    timer = window.setTimeout(() => { timer = 0; sync(); }, DEBOUNCE_MS);
  }

  const rail = $("plot-gate-rail");
  if (rail) {
    const activate = (ev) => {
      const tgt = ev.target instanceof Element ? ev.target : null;
      if (!tgt) return;
      const gateEl = tgt.closest(".gate-milestone[data-gate-id]");
      if (gateEl) {
        ev.preventDefault();
        window.dispatchEvent(new CustomEvent("rdk:open-os-drawer", {
          detail: { section: "decisions", gateId: gateEl.dataset.gateId },
        }));
        return;
      }
      const stageEl = tgt.closest(".rail-stage-node[data-stage]");
      if (stageEl) {
        ev.preventDefault();
        openStageTrace(stageEl.dataset.stage, stageEl.dataset.taskId || "");
      }
    };
    rail.addEventListener("click", activate);
    rail.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") activate(ev);
    });
  }

  $("desk-trace-close")?.addEventListener("click", () => {
    const drawer = $("desk-trace-drawer");
    if (drawer) drawer.hidden = true;
  });

  window.addEventListener("rdk:os-mutated", (ev) => { sync(ev.detail?.summary || null); });
  window.addEventListener("rdk:outbox-event", scheduleSync);
  const api = { sync, scheduleSync };
  window.__rdkChartsLive = api;
  return api;
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initChartsLive);
  else initChartsLive();
}
