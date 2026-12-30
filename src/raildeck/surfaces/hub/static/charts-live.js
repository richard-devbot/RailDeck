// Live debounced SVG geometry & KPI patcher for Raildeck's 4 pure-SVG plots (strict CSP, DOM-only).
const DEBOUNCE_MS = 400;
const SVG_NS = "http://www.w3.org/2000/svg";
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
const STAGE_ABBR = {
  "00-environment": "Env", "01-transcript": "Trans", "02-requirements": "Reqs",
  "03-documentation": "Docs", "04-planning": "Plan", "05-jira": "Jira",
  "06-architecture": "Arch", "07-code": "Code", "08-testing": "Test",
  "09-deployment": "Deploy", "10-summary": "Sum", "11-feedback-loop": "Feed",
  "12-security-threat-model": "Sec", "13-compliance-checker": "GRC",
  "14-cost-estimation": "FinOps",
};
const TREND_METRICS = [
  ["first_pass", "var(--ok)"], ["content_retries", "var(--wn)"],
  ["infra_retries", "var(--purple)"], ["guardrail_blocks", "var(--cr)"],
];

function svgEl(tag, attrs = {}, text = null) {
  const n = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v != null && v !== false) n.setAttribute(k, String(v));
  }
  if (text != null) n.textContent = String(text);
  return n;
}

function stageAbbr(sid, fallback) {
  return STAGE_ABBR[sid] || String(fallback || sid || "").slice(0, 8);
}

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

function intTicks(peak, maxSteps = 4) {
  const p = Math.max(1, Math.round(Number(peak || 1)));
  const cap = Math.max(2, maxSteps);
  if (p <= 1) return [0, 1];
  if (p === 2) return [0, 1, 2];
  if (p <= cap) return Array.from({ length: p + 1 }, (_, i) => i);
  const raw = p / Math.max(1, cap - 1);
  const mag = 10 ** Math.floor(Math.log10(raw));
  let step = Math.max(1, Math.ceil(raw));
  for (const mult of [1, 2, 2.5, 3, 5, 10]) {
    const cand = Math.round(mult * mag);
    if (cand >= raw && cand >= 1) { step = cand; break; }
  }
  const ticks = [0];
  for (let cur = step; cur < p; cur += step) ticks.push(cur);
  if (ticks[ticks.length - 1] !== p) {
    if (ticks.length > 1 && (p - ticks[ticks.length - 1]) < step * 0.35) ticks[ticks.length - 1] = p;
    else ticks.push(p);
  }
  return ticks;
}

function xTickAnchor(idx, total, x, width, padR = 36) {
  const safeX = Math.min(x, width - 8);
  if (total > 1 && (idx === total - 1 || safeX > width - Math.max(36, padR))) return [safeX, "end"];
  if (total > 1 && idx === 0 && safeX < 56) return [Math.max(safeX, 44), "start"];
  return [safeX, "middle"];
}

function toggleSparse(plotKey, isSparse, headline, detail) {
  const strip = $(`sparse-${plotKey}`);
  const wrap = document.querySelector(`[data-svg-wrap="${plotKey}"]`);
  if (strip) {
    strip.hidden = !isSparse;
    const valEl = strip.querySelector(`[data-sparse-val="${plotKey}"]`);
    const detEl = strip.querySelector(`[data-sparse-detail="${plotKey}"]`);
    if (valEl) valEl.textContent = headline;
    if (detEl) detEl.textContent = detail;
  }
  if (wrap) wrap.hidden = Boolean(isSparse);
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

function buildHead(title, summary, width = 560, extra = {}) {
  const xl = width >= 900 ? "16" : "12", xr = String(width >= 900 ? width - 16 : width - 14);
  return [
    svgEl("text", { x: xl, y: "18", fill: "var(--f)", "font-size": "11.5", "font-weight": "600" }, title),
    svgEl("text", { x: xr, y: "18", "text-anchor": "end", fill: "var(--m)", "font-size": "10", class: "mono t-num", ...extra }, summary),
  ];
}

function buildYGrid(yTop, yBot, xEnd, peak, fmtFn) {
  const hi = Math.max(1, Math.round(peak)), out = [];
  for (const val of intTicks(hi, 4)) {
    const frac = Math.min(1, val / hi), y = yBot - frac * (yBot - yTop);
    out.push(svgEl("line", { x1: "44", y1: y.toFixed(1), x2: String(xEnd), y2: y.toFixed(1), class: "pl-g" }));
    out.push(svgEl("text", { x: "38", y: (y + 3).toFixed(1), class: "pl-t t-num" }, fmtFn(val)));
  }
  return out;
}

function buildXGrid(xL, xR, yTop, yBot, peak, fmtFn, width = 560) {
  const hi = Math.max(1, Math.round(peak)), ticks = intTicks(hi, 4), out = [];
  ticks.forEach((val, idx) => {
    const x = xL + Math.min(1, val / hi) * (xR - xL);
    out.push(svgEl("line", { x1: x.toFixed(1), y1: yTop.toFixed(1), x2: x.toFixed(1), y2: yBot.toFixed(1), class: "pl-g" }));
    const [tx, anchor] = xTickAnchor(idx, ticks.length, x, width);
    out.push(svgEl("text", { x: tx.toFixed(1), y: (yBot + 14).toFixed(1), "text-anchor": anchor, fill: "var(--m)", "font-size": "9", class: "mono t-num" }, fmtFn(val)));
  });
  return out;
}

function buildEmpty(msg, xEnd = 546, yBase = 154) {
  return [
    svgEl("line", { x1: "44", y1: yBase.toFixed(1), x2: String(xEnd), y2: yBase.toFixed(1), stroke: "var(--b)", "stroke-dasharray": "4 4", "vector-effect": "non-scaling-stroke" }),
    svgEl("text", { x: ((44 + xEnd) / 2).toFixed(1), y: (yBase - 36).toFixed(1), "text-anchor": "middle", fill: "var(--m)", "font-size": "11.5" }, msg),
  ];
}

export function patchPlot1StageVelocity(vel) {
  const svg = $("plot-stage-velocity");
  if (!svg) return;
  const items = Array.isArray(vel) ? vel : [];
  const totEx = items.reduce((a, v) => a + Math.max(0, Number(v.agent_exec_ms || 0)), 0);
  const totWt = items.reduce((a, v) => a + Math.max(0, Number(v.human_wait_ms || 0)), 0);
  const summary = `Exec ${fmtMs(totEx)} · Human Wait ${fmtMs(totWt)}`;
  const isSparse = items.length <= 1 || (totEx + totWt) === 0;
  const sparseDet = !items.length || (totEx + totWt) === 0
    ? "Awaiting first stage attempt — waterfall unlocks once >=2 stages run."
    : `Single active stage (${stageAbbr(String(items[0].stage_id || ""), items[0].label)}) · compact execution strip (N=1).`;
  toggleSparse("stage-velocity", isSparse, items.length ? `Exec ${fmtMs(totEx)} · Wait ${fmtMs(totWt)}` : "0ms", sparseDet);
  const vbH = items.length <= 6 ? 190 : Math.min(340, 62 + items.length * 18);
  svg.setAttribute("viewBox", `0 0 560 ${vbH}`);
  svg.setAttribute("aria-label", `Pipeline Stage Velocity: ${summary}`);
  const nodes = buildHead("Stage Velocity", summary);
  if (!items.length || (totEx + totWt) === 0) {
    svg.replaceChildren(...nodes, ...buildEmpty("Awaiting first stage attempt"));
    return;
  }
  const peak = Math.max(1, ...items.map((s) => Math.max(0, Number(s.agent_exec_ms || 0)) + Math.max(0, Number(s.human_wait_ms || 0))));
  const yTop = 34, yBot = vbH - 28, rowH = (yBot - yTop) / items.length, barH = Math.min(14, Math.max(7, rowH * 0.54));
  const compact = items.length > 8, xL = 68, spanX = 412;
  nodes.push(...buildXGrid(xL, xL + spanX, yTop, yBot, peak, fmtMs, 560));
  items.forEach((it, i) => {
    const sid = String(it.stage_id || ""), lbl = stageAbbr(sid, it.label);
    const tick = compact && /^\d\d/.test(sid) ? sid.slice(0, 2) : lbl;
    const ex = Math.max(0, Number(it.agent_exec_ms || 0)), wt = Math.max(0, Number(it.human_wait_ms || 0));
    const rowY = yTop + i * rowH + rowH / 2, by = rowY - barH / 2;
    const g = svgEl("g", { "data-stage": sid, "data-exec-ms": ex, "data-wait-ms": wt });
    g.append(
      svgEl("title", {}, `${lbl}: Exec ${fmtMs(ex)}, Human Wait ${fmtMs(wt)}`),
      svgEl("text", { x: "60", y: (rowY + 3.2).toFixed(1), "text-anchor": "end", fill: "var(--f2)", "font-size": "9.5", class: "mono" }, tick),
      svgEl("rect", { x: xL.toFixed(1), y: by.toFixed(1), width: spanX.toFixed(1), height: barH.toFixed(1), rx: "2", fill: "var(--c2)" }),
    );
    let curX = xL;
    if (ex > 0) {
      const ew = Math.max(3, Math.min(spanX, (ex / peak) * spanX));
      g.append(svgEl("rect", { x: curX.toFixed(1), y: by.toFixed(1), width: ew.toFixed(1), height: barH.toFixed(1), rx: "2", fill: "var(--cy)" }));
      curX += ew + 1.5;
    }
    if (wt > 0) {
      const ww = Math.max(3, Math.min(xL + spanX - curX, (wt / peak) * spanX));
      g.append(svgEl("rect", { x: curX.toFixed(1), y: by.toFixed(1), width: ww.toFixed(1), height: barH.toFixed(1), rx: "2", fill: "var(--wn)" }));
    }
    g.append(svgEl("text", { x: "548", y: (rowY + 3.2).toFixed(1), "text-anchor": "end", fill: "var(--m)", "font-size": "9.5", class: "mono t-num" }, fmtMs(ex + wt)));
    nodes.push(g);
  });
  svg.replaceChildren(...nodes);
}

export function patchPlot2TokenBurn(burn) {
  const svg = $("plot-token-burn");
  if (!svg || !burn) return;
  const pts = Array.isArray(burn.points) ? burn.points : [];
  const costDisp = burn.cost_display || (burn.unpriced_count > 0 ? `${burn.unpriced_count} unpriced` : "unpriced");
  const totTok = Number(burn.total_tokens || 0) || (pts.length ? Number(pts[pts.length - 1].cumulative_tokens || 0) : 0);
  const isSparse = pts.length <= 1 || totTok === 0;
  toggleSparse("token-burn", isSparse, `${fmtTok(totTok)} tok · ${costDisp}`,
    totTok === 0 ? "0 tokens metered so far — cost stays honestly unpriced." : `${pts.length} metering sample · cumulative curve expands at >=2 samples.`);
  svg.setAttribute("aria-label", `Token and Honest Cost Burn: ${costDisp}`);
  const nodes = buildHead("Token & Honest Cost Burn", `${fmtTok(totTok)} tok · ${costDisp}`, 560, { "data-honest-cost": costDisp });
  if (!pts.length) {
    svg.replaceChildren(...nodes, ...buildEmpty("Awaiting first token usage"));
    return;
  }
  const maxCfg = Number(burn.budget_ceiling?.max_tokens || 0);
  const peak = Math.max(1, maxCfg, ...pts.map((p) => Number(p.cumulative_tokens || 0)));
  const yBot = 154, spanY = 120, xL = 48, xR = 522, n = pts.length;
  const coords = pts.map((p, i) => ({
    x: n > 1 ? xL + (i / (n - 1)) * (xR - xL) : (xL + xR) / 2,
    yt: yBot - (Number(p.cumulative_tokens || 0) / peak) * spanY,
    yo: yBot - (Number(p.cumulative_output_tokens || 0) / peak) * spanY,
    p,
  }));
  const lineD = coords.map((c, i) => `${i === 0 ? "M" : "L"}${c.x.toFixed(1)},${c.yt.toFixed(1)}`).join(" ");
  const areaD = `${lineD} L${coords[n - 1].x.toFixed(1)},${yBot.toFixed(1)} L${coords[0].x.toFixed(1)},${yBot.toFixed(1)} Z`;
  const outD = coords.map((c, i) => `${i === 0 ? "M" : "L"}${c.x.toFixed(1)},${c.yo.toFixed(1)}`).join(" ");
  const defs = svgEl("defs");
  const grad = svgEl("linearGradient", { id: "rdk-burn-grad", x1: "0", y1: "0", x2: "0", y2: "1" });
  grad.append(
    svgEl("stop", { offset: "0%", "stop-color": "var(--cy)", "stop-opacity": "0.20" }),
    svgEl("stop", { offset: "100%", "stop-color": "var(--cy)", "stop-opacity": "0" }),
  );
  defs.append(grad);
  nodes.push(
    defs, ...buildYGrid(34, yBot, 546, peak, fmtTok),
    svgEl("path", { d: areaD, fill: "url(#rdk-burn-grad)" }),
    svgEl("path", { d: lineD, fill: "none", stroke: "var(--cy)", "stroke-width": "1.6" }),
    svgEl("path", { d: outD, fill: "none", stroke: "var(--purple)", "stroke-width": "1.25", "stroke-dasharray": "4 3" }),
  );
  if (maxCfg > 0) {
    const cy = yBot - (maxCfg / peak) * spanY;
    nodes.push(svgEl("line", { x1: xL.toFixed(1), y1: cy.toFixed(1), x2: xR.toFixed(1), y2: cy.toFixed(1), stroke: "var(--cr)", "stroke-dasharray": "4 3", "vector-effect": "non-scaling-stroke" }));
  }
  coords.forEach(({ x, yt, p }) => {
    const numCost = p.unpriced || p.cost_usd == null || p.cost_usd === "" ? NaN : Number(p.cost_usd);
    const unpriced = !Number.isFinite(numCost);
    const c = svgEl("circle", unpriced
      ? { cx: x.toFixed(1), cy: yt.toFixed(1), r: "4.2", fill: "var(--c)", stroke: "var(--wn)", "stroke-width": "1.6", "data-unpriced": "true", "data-seq": p.seq || 0 }
      : { cx: x.toFixed(1), cy: yt.toFixed(1), r: "3", fill: "var(--cy)", "data-priced": "true", "data-seq": p.seq || 0 });
    c.append(svgEl("title", {}, `#${p.seq || 0} · ${Number(p.cumulative_tokens || 0).toLocaleString()} cumulative tok · ${unpriced ? "unpriced" : `$${numCost.toFixed(4)}`}`));
    nodes.push(c);
  });
  const tickIdxs = n > 1 ? [...new Set([0, Math.floor(n / 2), n - 1])] : [0];
  tickIdxs.forEach((ti, pos) => {
    const c = coords[ti];
    const [cxT, anchor] = xTickAnchor(pos, tickIdxs.length, c.x, 560);
    nodes.push(svgEl("text", { x: cxT.toFixed(1), y: "172", "text-anchor": anchor, fill: "var(--m)", "font-size": "9", class: "mono" }, `#${c.p.seq || ti + 1}`));
  });
  svg.replaceChildren(...nodes);
}

export function patchPlot3ValidationTrend(tr) {
  const svg = $("plot-validation-trend");
  if (!svg || !tr) return;
  const stages = Array.isArray(tr.stages) ? tr.stages : [];
  const rate = Math.round(Number(tr.first_pass_rate_pct || 0));
  const retries = Number(tr.total_retries || 0), blocks = Number(tr.total_blocks || 0);
  const headline = `First-Pass Rate ${rate}% · ${retries} ${retries === 1 ? "Retry" : "Retries"} · ${blocks} Guardrail ${blocks === 1 ? "Block" : "Blocks"}`;
  svg.setAttribute("aria-label", `Validation and Guardrail Trend: ${headline}`);
  const totals = stages.map((s) => TREND_METRICS.reduce((acc, [k]) => acc + Math.max(0, Number(s[k] || 0)), 0));
  const peak = Math.max(0, ...totals);
  const isSparse = stages.length <= 1 || peak === 0;
  toggleSparse("validation-trend", isSparse, `First-Pass ${rate}% · ${retries} Retries · ${blocks} Blocks`,
    peak === 0 ? "Awaiting first validation commit." : `Single validated stage (${stageAbbr(String(stages[0].stage_id || ""), stages[0].label)}) · trend expands across >=2 stages.`);
  const nodes = buildHead("Validation & Guardrail Trend", headline, 960);
  if (!stages.length || peak === 0) {
    svg.replaceChildren(...nodes, ...buildEmpty("Awaiting first validation commit", 944, 150));
    return;
  }
  nodes.push(...buildYGrid(34, 150, 944, peak, String));
  const slot = (920 - 52) / stages.length, barW = Math.min(36, Math.max(12, slot * 0.36));
  stages.forEach((st, i) => {
    const sid = String(st.stage_id || ""), lbl = stageAbbr(sid, st.label);
    const cx = 52 + i * slot + slot / 2, bx = cx - barW / 2;
    let curY = 150;
    const g = svgEl("g", { "data-stage": sid });
    g.append(svgEl("title", {}, `${lbl}: ${Number(st.first_pass || 0)} pass, ${Number(st.content_retries || 0)} content retries, ${Number(st.infra_retries || 0)} infra retries, ${Number(st.guardrail_blocks || 0)} blocks`));
    TREND_METRICS.forEach(([key, fill]) => {
      const cnt = Math.max(0, Number(st[key] || 0));
      if (cnt <= 0) return;
      const h = Math.max(3, (cnt / peak) * 116);
      curY = Math.max(34, curY - h);
      g.append(svgEl("rect", { x: bx.toFixed(1), y: curY.toFixed(1), width: barW.toFixed(1), height: h.toFixed(1), rx: "2", fill, "data-metric": key }));
    });
    g.append(svgEl("text", { x: cx.toFixed(1), y: "168", "text-anchor": "middle", fill: "var(--m)", "font-size": "9.5", class: "mono" }, lbl));
    nodes.push(g);
  });
  svg.replaceChildren(...nodes);
}

function patchPlot4GateRail(gateRail) {
  const svg = $("plot-gate-rail");
  if (!svg || !gateRail) return;
  const byStage = new Map((gateRail.stages || []).map((s) => [s.stage_id, s]));
  svg.querySelectorAll(".rail-stage-node[data-stage]").forEach((node) => {
    const st = byStage.get(node.dataset.stage);
    if (!st) return;
    const state = String(st.state || "idle").toLowerCase(), fill = STAGE_FILL[state] || "var(--b)";
    node.dataset.state = state;
    if (st.task_id) node.dataset.taskId = st.task_id;
    node.querySelector("rect")?.setAttribute("stroke", fill);
    node.querySelector("circle")?.setAttribute("fill", fill);
  });
  const byGate = new Map((gateRail.gates || []).map((g) => [g.gate_id, g]));
  svg.querySelectorAll(".gate-milestone[data-gate-id]").forEach((node) => {
    const g = byGate.get(node.dataset.gateId);
    if (!g) return;
    const status = String(g.status || "locked").toLowerCase(), lock = normalizeGateLock(status);
    const color = GATE_COLOR[status] || "var(--m)";
    node.dataset.gateStatus = status;
    node.dataset.gateLock = lock;
    node.classList.remove("gate-locked", "gate-pending", "gate-unlocked", "gate-rejected");
    node.classList.add(`gate-${lock}`);
    node.querySelector("polygon")?.setAttribute("stroke", color);
    node.querySelector("text")?.setAttribute("fill", color);
  });
}

function patchKpis(summary) {
  const burn = summary?.charts?.token_burn || {};
  const kpiSpend = $("kpi-spend-val");
  if (kpiSpend && burn.cost_display) kpiSpend.textContent = burn.cost_display;
  const kpiGov = $("kpi-gov-val"), needs = summary?.needs_decision || {};
  if (kpiGov && Array.isArray(needs.pending_gates)) {
    const dorN = Array.isArray(needs.blocking_dor) ? needs.blocking_dor.length : 0;
    kpiGov.textContent = `${needs.pending_gates.length} gates · ${dorN} DoR`;
  }
}

async function openStageTrace(stageId, taskId) {
  const drawer = $("desk-trace-drawer"), body = $("desk-trace-body");
  const title = $("desk-trace-title"), badge = $("desk-trace-badge");
  const rid = getRunId(), q = rid ? `?run_id=${encodeURIComponent(rid)}` : "";
  if (!drawer || !body) { window.location.href = `/agents${q}`; return; }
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
    const info = document.createElement("p");
    info.className = "mono t-xs";
    info.textContent = `${match.task_id} (${match.state}) · ${match.attempt_count || 0} attempts · ${match.budget?.cost_display || "unpriced"} · Exec ${fmtMs(match.budget?.agent_exec_ms)}`;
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
      const rid = getRunId(), q = rid ? `?run_id=${encodeURIComponent(rid)}` : "";
      const res = await fetch(`/api/os/summary${q}`, { credentials: "same-origin" }).catch(() => null);
      if (!res?.ok) return null;
      summary = await res.json().catch(() => null);
    }
    if (!summary) return null;
    const charts = summary.charts || {};
    patchPlot4GateRail(charts.gate_rail);
    if (charts.stage_velocity) patchPlot1StageVelocity(charts.stage_velocity);
    if (charts.token_burn) patchPlot2TokenBurn(charts.token_burn);
    if (charts.validation_trend) patchPlot3ValidationTrend(charts.validation_trend);
    patchKpis(summary);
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
    rail.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") activate(ev); });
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
