// Raildeck Read-Only Evals & Cross-Run Tracking ESM Island (Zero-Node, DOM textContent only).
// Hydrates /api/evals/runs, /api/evals/runs/{id}, and /api/evals/compare (read-only).

const $ = (id) => document.getElementById(id);
const SVG_NS = "http://www.w3.org/2000/svg";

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

function svgEl(tag, attrs = {}, ...children) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v !== null && v !== undefined && v !== false) el.setAttribute(k, String(v));
  }
  for (const c of children) {
    if (c !== null && c !== undefined) el.append(typeof c === "string" ? document.createTextNode(c) : c);
  }
  return el;
}

function badgeSpan(text, state = "neutral", extra = "") {
  const map = {
    ok: "pill badge pill-ok badge-ok",
    critical: "pill badge pill-critical badge-critical",
    warn: "pill badge pill-warn badge-warn",
    info: "pill badge pill-tier badge-info",
    neutral: "pill badge badge-neutral",
  };
  return node("span", { className: `${map[state] || map.neutral}${extra ? ` ${extra}` : ""}`, text });
}

function fmtPct(v) {
  return v == null || Number.isNaN(Number(v)) ? "—" : `${(Number(v) * 100).toFixed(1)}%`;
}

function fmtMs(v) {
  const n = Math.max(0, Number(v || 0));
  return n >= 1000 ? `${(n / 1000).toFixed(2)}s` : `${Math.round(n)}ms`;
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

function xTickAnchor(idx, total, x, width, padR = 38) {
  const safeX = Math.min(x, width - 8);
  if (total > 1 && (idx === total - 1 || safeX > width - Math.max(36, padR))) return [safeX, "end"];
  if (total > 1 && idx === 0 && safeX < 56) return [Math.max(safeX, 44), "start"];
  return [safeX, "middle"];
}

function appendLegend(svg, items, y = 34) {
  let x = 12;
  for (const [label, color, kind] of items) {
    if (kind === "ring") {
      svg.append(svgEl("circle", { cx: (x + 4).toFixed(1), cy: (y - 3).toFixed(1), r: "3.8", fill: "var(--c)", stroke: color, "stroke-width": "1.6" }));
    } else {
      svg.append(svgEl("rect", { x: x.toFixed(1), y: (y - 7).toFixed(1), width: "8", height: "8", rx: "2", fill: color }));
    }
    svg.append(svgEl("text", { x: (x + 13).toFixed(1), y: y.toFixed(1), fill: "var(--m)", "font-size": "9.5" }, label));
    x += 26 + label.length * 5.6;
  }
}

function appendIntGrid(svg, yTop, yBot, xEnd, peak, fmtFn) {
  const hi = Math.max(1, Math.round(peak));
  for (const val of intTicks(hi, 4)) {
    const y = yBot - Math.min(1, val / hi) * (yBot - yTop);
    svg.append(svgEl("line", { x1: 44, y1: y.toFixed(1), x2: xEnd, y2: y.toFixed(1), class: "pl-g" }),
      svgEl("text", { x: 38, y: (y + 3).toFixed(1), class: "pl-t t-num" }, fmtFn(val)));
  }
}

function honestCost(run) {
  if (!run) return "unpriced";
  const disp = String(run.cost_display || "").trim();
  if (disp && disp !== "$0.00") return disp;
  const unp = Number(run.unpriced_trials || 0);
  if (run.total_cost_usd == null || run.total_cost_usd === "") return unp > 0 ? `${unp} unpriced` : "unpriced";
  const num = Number(run.total_cost_usd);
  if (!Number.isFinite(num)) return "unpriced";
  return unp > 0 ? `$${num.toFixed(4)} (+${unp} unpriced)` : `$${num.toFixed(4)}`;
}

function shortId(run, i) {
  const rid = String(run?.eval_run_id || `run-${i + 1}`);
  return rid.length > 10 ? rid.slice(-8) : rid;
}

function setError(msg) {
  const banner = $("evals-error-banner"), txt = $("evals-error-text"), st = $("evals-status");
  if (banner) banner.hidden = !msg;
  if (txt && msg) txt.textContent = msg;
  if (st) {
    st.textContent = msg ? "Error" : "Read-Only";
    st.className = msg ? "pill badge pill-critical badge-critical" : "pill badge pill-ok badge-ok";
  }
}

function populateSelect(sel, values, placeholder, keepVal) {
  if (!sel) return;
  const prev = keepVal !== undefined ? keepVal : sel.value;
  sel.replaceChildren(node("option", { value: "", text: placeholder }));
  for (const val of values || []) {
    const v = typeof val === "object" ? String(val.value || "") : String(val);
    const l = typeof val === "object" ? String(val.label || v) : v;
    if (v) sel.append(node("option", { value: v, text: l }));
  }
  if (prev && Array.from(sel.options).some((o) => o.value === prev)) sel.value = prev;
}

function renderTrendSvg(runs) {
  const host = $("eval-chart-trend");
  if (!host) return;
  const items = [...runs].reverse();
  const latest = items[items.length - 1];
  const summary = items.length ? `Latest ${fmtPct(latest.pass_rate)} · ${items.length} runs` : "0 runs";
  const svg = svgEl("svg", { id: "plot-eval-trend", viewBox: "0 0 560 208", role: "img", "aria-label": `Eval Quality Trend: ${summary}`, class: "rdk-plot-svg" },
    svgEl("text", { x: "12", y: "16", fill: "var(--f)", "font-size": "11.5", "font-weight": "600" }, "Quality Trend (pass_rate · pass@k · pass^k)"),
    svgEl("text", { x: "548", y: "16", "text-anchor": "end", fill: "var(--m)", "font-size": "10", class: "mono t-num" }, summary));
  appendLegend(svg, [["pass_rate", "var(--ok)", "box"], ["pass@k", "var(--cy)", "box"], ["pass^k", "var(--purple)", "box"]]);
  if (!items.length) {
    svg.append(svgEl("line", { x1: 44, y1: 172, x2: 544, y2: 172, stroke: "var(--b)", "stroke-dasharray": "4 4" }),
      svgEl("text", { x: 294, y: 128, "text-anchor": "middle", fill: "var(--m)", "font-size": "11.5" }, "Awaiting first eval run"));
    host.replaceChildren(svg);
    return;
  }
  const yTop = 56, yBot = 172, xL = 52, xR = 522, n = items.length;
  ["0%", "33%", "67%", "100%"].forEach((lbl, idx) => {
    const y = yBot - (idx / 3) * (yBot - yTop);
    svg.append(svgEl("line", { x1: 44, y1: y.toFixed(1), x2: 546, y2: y.toFixed(1), class: "pl-g" }),
      svgEl("text", { x: 38, y: (y + 3).toFixed(1), class: "pl-t t-num" }, lbl));
  });
  [["pass_rate", "var(--ok)"], ["pass_at_k", "var(--cy)"], ["pass_pow_k", "var(--purple)"]].forEach(([key, col]) => {
    const pts = [];
    items.forEach((r, i) => {
      if (r[key] == null) return;
      const ratio = Math.max(0, Math.min(1, Number(r[key])));
      const x = n > 1 ? xL + (i / (n - 1)) * (xR - xL) : (xL + xR) / 2;
      const y = yBot - ratio * (yBot - yTop);
      pts.push([x, y, ratio, shortId(r, i)]);
    });
    if (pts.length > 1) {
      const d = pts.map(([x, y], i) => `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
      svg.append(svgEl("path", { d, fill: "none", stroke: col, "stroke-width": "1.8", "data-series": key }));
    }
    pts.forEach(([x, y, ratio, rid]) => {
      svg.append(svgEl("circle", { cx: x.toFixed(1), cy: y.toFixed(1), r: "3.2", fill: col },
        svgEl("title", {}, `${rid} · ${key}: ${(ratio * 100).toFixed(1)}%`)));
    });
  });
  items.forEach((r, i) => {
    if (n > 7 && i !== 0 && i !== n - 1 && i % 2 === 1) return;
    const x = n > 1 ? xL + (i / (n - 1)) * (xR - xL) : (xL + xR) / 2;
    const [tx, anchor] = xTickAnchor(i, n, x, 560, 38);
    svg.append(svgEl("text", { x: tx.toFixed(1), y: 192, "text-anchor": anchor, fill: "var(--m)", "font-size": "9", class: "mono" }, shortId(r, i)));
  });
  host.replaceChildren(svg);
}

function renderLatencySvg(runs) {
  const host = $("eval-chart-latency");
  if (!host) return;
  const items = [...runs].reverse();
  const summary = items.length ? `Latest p95 ${fmtMs(items[items.length - 1].p95_ms)}` : "0 runs";
  const svg = svgEl("svg", { id: "plot-eval-latency", viewBox: "0 0 560 208", role: "img", "aria-label": `Eval Latency Percentiles: ${summary}`, class: "rdk-plot-svg" },
    svgEl("text", { x: "12", y: "16", fill: "var(--f)", "font-size": "11.5", "font-weight": "600" }, "Latency Percentiles (p50 · p95 · p99)"),
    svgEl("text", { x: "548", y: "16", "text-anchor": "end", fill: "var(--m)", "font-size": "10", class: "mono t-num" }, summary));
  appendLegend(svg, [["p50", "var(--ok)", "box"], ["p95 band", "var(--cy)", "box"], ["p99 cap", "var(--cr)", "box"]]);
  if (!items.length) {
    svg.append(svgEl("line", { x1: 44, y1: 172, x2: 544, y2: 172, stroke: "var(--b)", "stroke-dasharray": "4 4" }),
      svgEl("text", { x: 294, y: 128, "text-anchor": "middle", fill: "var(--m)", "font-size": "11.5" }, "Awaiting latency samples"));
    host.replaceChildren(svg);
    return;
  }
  const peak = Math.max(1, Math.round(Math.max(...items.map((r) => Number(r.p99_ms || r.p95_ms || 0)))));
  const yTop = 56, yBot = 172, xL = 52, xR = 522;
  const toY = (v) => yBot - (v / peak) * (yBot - yTop);
  appendIntGrid(svg, yTop, yBot, 546, peak, fmtMs);
  const slot = (xR - xL) / Math.max(1, items.length);
  items.forEach((r, i) => {
    const cx = xL + i * slot + slot / 2;
    const p50 = Math.max(0, Number(r.p50_ms || 0));
    const p95 = Math.max(p50, Number(r.p95_ms || p50));
    const p99 = Math.max(p95, Number(r.p99_ms || p95));
    const rid = shortId(r, i);
    const [tx, anchor] = xTickAnchor(i, items.length, cx, 560, 38);
    svg.append(svgEl("g", {},
      svgEl("title", {}, `${rid} · p50 ${fmtMs(p50)} · p95 ${fmtMs(p95)} · p99 ${fmtMs(p99)}`),
      svgEl("line", { x1: cx.toFixed(1), y1: toY(p99).toFixed(1), x2: cx.toFixed(1), y2: toY(p50).toFixed(1), stroke: "var(--m)", "stroke-width": "1.6" }),
      svgEl("line", { x1: (cx - 7).toFixed(1), y1: toY(p99).toFixed(1), x2: (cx + 7).toFixed(1), y2: toY(p99).toFixed(1), stroke: "var(--cr)", "stroke-width": "2" }),
      svgEl("rect", { x: (cx - 8).toFixed(1), y: toY(p95).toFixed(1), width: "16", height: Math.max(3, toY(p50) - toY(p95)).toFixed(1), rx: "2", fill: "var(--cy)", "fill-opacity": "0.65", stroke: "var(--cy)" }),
      svgEl("circle", { cx: cx.toFixed(1), cy: toY(p50).toFixed(1), r: "3", fill: "var(--ok)" }),
      svgEl("text", { x: tx.toFixed(1), y: 192, "text-anchor": anchor, fill: "var(--m)", "font-size": "9", class: "mono" }, rid)));
  });
  host.replaceChildren(svg);
}

function renderErrorCostSvg(runs) {
  const host = $("eval-chart-errors");
  if (!host) return;
  const items = [...runs].reverse();
  const infTot = items.reduce((a, r) => a + Number(r.infra_error_trials || 0), 0);
  const capTot = items.reduce((a, r) => a + Number(r.capability_error_trials || 0), 0);
  const costLbl = items.length ? honestCost(items[items.length - 1]) : "unpriced";
  const summary = `Infra ${infTot} · Cap ${capTot} · Latest ${costLbl}`;
  const svg = svgEl("svg", { id: "plot-eval-errors", viewBox: "0 0 960 198", role: "img", "aria-label": `Eval Error Split and Honest Cost: ${summary}`, class: "rdk-plot-svg" },
    svgEl("text", { x: "12", y: "16", fill: "var(--f)", "font-size": "11.5", "font-weight": "600" }, "Infra vs Capability Error Split & Honest Cost"),
    svgEl("text", { x: "948", y: "16", "text-anchor": "end", fill: "var(--m)", "font-size": "10", class: "mono t-num" }, summary));
  appendLegend(svg, [
    ["Infra Error", "var(--wn)", "box"],
    ["Capability Fail", "var(--cr)", "box"],
    ["Unpriced Cost Marker", "var(--wn)", "ring"],
  ]);
  if (!items.length) {
    svg.append(svgEl("line", { x1: 44, y1: 164, x2: 944, y2: 164, stroke: "var(--b)", "stroke-dasharray": "4 4" }),
      svgEl("text", { x: 494, y: 120, "text-anchor": "middle", fill: "var(--m)", "font-size": "11.5" }, "Awaiting eval error/cost telemetry"));
    host.replaceChildren(svg);
    return;
  }
  const peak = Math.max(1, ...items.map((r) => Number(r.infra_error_trials || 0) + Number(r.capability_error_trials || 0)));
  const yTop = 56, yBot = 164, xL = 52, xR = 922;
  appendIntGrid(svg, yTop, yBot, 946, peak, String);
  const slot = (xR - xL) / Math.max(1, items.length);
  const barW = Math.min(32, Math.max(10, slot * 0.36));
  items.forEach((r, i) => {
    const cx = xL + i * slot + slot / 2, bx = cx - barW / 2;
    const inf = Math.max(0, Number(r.infra_error_trials || 0));
    const cap = Math.max(0, Number(r.capability_error_trials || 0));
    const g = svgEl("g", {}, svgEl("title", {}, `${shortId(r, i)} · infra ${inf} · cap ${cap} · ${honestCost(r)}`));
    let yCur = yBot;
    if (cap > 0) {
      const h = Math.max(3, (cap / peak) * (yBot - yTop));
      yCur -= h;
      g.append(svgEl("rect", { x: bx.toFixed(1), y: yCur.toFixed(1), width: barW.toFixed(1), height: h.toFixed(1), rx: "2", fill: "var(--cr)" }));
    }
    if (inf > 0) {
      const h = Math.max(3, (inf / peak) * (yBot - yTop));
      yCur = Math.max(yTop, yCur - h);
      g.append(svgEl("rect", { x: bx.toFixed(1), y: yCur.toFixed(1), width: barW.toFixed(1), height: h.toFixed(1), rx: "2", fill: "var(--wn)" }));
    }
    if (Number(r.unpriced_trials || 0) > 0 || r.total_cost_usd == null) {
      const ringY = (inf + cap) > 0 ? Math.max(yTop + 6, yCur - 9) : yBot - 12;
      g.append(svgEl("circle", { cx: cx.toFixed(1), cy: ringY.toFixed(1), r: "4", fill: "var(--c)", stroke: "var(--wn)", "stroke-width": "1.6" }));
    }
    const [tx, anchor] = xTickAnchor(i, items.length, cx, 960, 38);
    g.append(svgEl("text", { x: tx.toFixed(1), y: "182", "text-anchor": anchor, fill: "var(--m)", "font-size": "9", class: "mono" }, shortId(r, i)));
    svg.append(g);
  });
  host.replaceChildren(svg);
}

function updateKpis(runs) {
  const latest = runs[0] || null;
  if ($("evals-kpi-runs")) $("evals-kpi-runs").textContent = String(runs.length);
  if ($("evals-kpi-pass-rate")) $("evals-kpi-pass-rate").textContent = latest ? fmtPct(latest.pass_rate) : "—";
  if ($("evals-kpi-pass-k")) $("evals-kpi-pass-k").textContent = latest ? `${fmtPct(latest.pass_at_k)} / ${fmtPct(latest.pass_pow_k)}` : "—";
  if ($("evals-kpi-p95")) $("evals-kpi-p95").textContent = latest ? fmtMs(latest.p95_ms) : "—";
  if ($("evals-kpi-cost")) $("evals-kpi-cost").textContent = latest ? honestCost(latest) : "unpriced";
  if ($("evals-kpi-cost-sub")) {
    $("evals-kpi-cost-sub").textContent = latest?.cppt_display
      ? `CPPT ${latest.cppt_display} · never $0.00`
      : "CPPT n/a · never $0.00";
  }
}

function buildCaseRow(c) {
  const det = c.details || {};
  const errType = String(c.error_type || "");
  const isInfra = Boolean(c.is_infra_error) || errType.startsWith("infra:");
  const vState = c.passed ? "ok" : isInfra ? "warn" : "critical";
  const vLabel = c.passed ? "PASS" : isInfra ? `INFRA (${errType || "error"})` : String(c.verdict || "fail").toUpperCase();
  const ratText = String(det.rationale || det.error || det.stderr || "").trim();
  const ratCell = ratText
    ? node("details", {}, node("summary", { className: "t-xs", text: "Rationale" }), node("pre", { className: "eval-rationale", text: ratText }))
    : node("span", { className: "muted t-xs", text: "—" });
  const errWrap = node("div", { className: "pill-row" });
  if (errType) errWrap.append(badgeSpan(errType, isInfra ? "warn" : "critical", "mono t-xs"));
  if (det.cached) errWrap.append(badgeSpan("cached", "info", "t-xs"));
  if (!errWrap.children.length) errWrap.append(node("span", { className: "muted t-xs", text: "—" }));
  return node("tr", {},
    node("td", { className: "mono", text: String(c.case_id || "") }),
    node("td", { className: "mono num-cell", text: String(c.trial_idx ?? 0) }),
    node("td", {}, badgeSpan(vLabel, vState, "t-xs")),
    node("td", { className: "mono t-xs", text: String(det.grader || "—") }),
    node("td", { className: "mono num-cell", text: c.score != null ? Number(c.score).toFixed(2) : "—" }),
    node("td", { className: "mono num-cell", text: fmtMs(c.duration_ms) }),
    node("td", { className: "mono num-cell", text: `${Number(c.input_tokens || 0)}/${Number(c.output_tokens || 0)}` }),
    node("td", { className: "mono num-cell", text: String(c.cost_display || (c.cost_usd ? `$${Number(c.cost_usd).toFixed(4)}` : "unpriced")) }),
    node("td", {}, errWrap),
    node("td", {}, ratCell));
}

function renderSingleScorecard(run, cases = null) {
  const sc = $("evals-single-scorecard");
  if (!sc || !run) return;
  const pct = Math.max(0, Math.min(100, Number(run.pass_rate || 0) * 100));
  if ($("evals-sc-meta")) $("evals-sc-meta").textContent = `${run.eval_run_id || ""} · ${run.dataset_name || ""} · ${run.model || ""}`;
  if ($("evals-sc-pass-lbl")) $("evals-sc-pass-lbl").textContent = `Pass Rate: ${pct.toFixed(1)}% · pass@k ${fmtPct(run.pass_at_k)} · pass^k ${fmtPct(run.pass_pow_k)}`;
  if ($("evals-sc-pass-fill")) $("evals-sc-pass-fill").style.width = `${pct.toFixed(1)}%`;
  const pills = $("evals-sc-pills");
  if (pills) {
    const inf = Number(run.infra_error_trials || 0), cap = Number(run.capability_error_trials || 0);
    pills.replaceChildren(
      badgeSpan(`p50 ${fmtMs(run.p50_ms)} · p95 ${fmtMs(run.p95_ms)} · p99 ${fmtMs(run.p99_ms)}`, "info", "mono t-xs"),
      badgeSpan(`Infra ${inf} · Cap ${cap}`, inf > 0 ? "warn" : cap > 0 ? "critical" : "ok", "mono t-xs"),
      badgeSpan(honestCost(run), "neutral", "mono t-xs"),
    );
  }
  const wrap = $("evals-single-cases-wrap");
  if (wrap && Array.isArray(cases)) {
    const tbody = node("tbody", {});
    if (!cases.length) tbody.append(node("tr", {}, node("td", { colSpan: "10", className: "muted", text: "No case trials persisted for this run." })));
    else cases.forEach((c) => tbody.append(buildCaseRow(c)));
    const headRow = node("tr", {}, ...["Case ID", "Trial", "Verdict", "Grader", "Score", "Duration", "Tokens", "Honest Cost", "Error / Cache", "Rationale"].map((h) => node("th", { text: h })));
    wrap.replaceChildren(node("div", { className: "table-wrap" }, node("table", {}, node("thead", {}, headRow), tbody)));
  }
}

async function inspectRun(runId, mirrorSingle = false) {
  const tbody = $("eval-cases-rows"), sum = $("eval-inspect-summary");
  if (!tbody || !runId) return;
  tbody.replaceChildren(node("tr", {}, node("td", { colSpan: "10", className: "muted", text: `Loading ${runId}...` })));
  try {
    const res = await fetch(`/api/evals/runs/${encodeURIComponent(runId)}`);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      tbody.replaceChildren(node("tr", {}, node("td", { colSpan: "10", className: "muted", text: `Error (${res.status}): ${data.error || "unavailable"}` })));
      return;
    }
    const run = data.run || {}, cases = Array.isArray(data.cases) ? data.cases : [];
    if (sum) {
      sum.replaceChildren(
        badgeSpan(`${run.dataset_name || "dataset"} · ${run.model || "model"}`, "info", "mono t-xs"),
        badgeSpan(`Pass ${fmtPct(run.pass_rate)}`, Number(run.pass_rate || 0) >= 0.8 ? "ok" : "warn", "t-xs"),
        badgeSpan(`Infra ${Number(run.infra_error_trials || 0)} · Cap ${Number(run.capability_error_trials || 0)}`, Number(run.infra_error_trials || 0) > 0 ? "warn" : "neutral", "t-xs"),
        badgeSpan(honestCost(run), "neutral", "mono t-xs"),
      );
    }
    tbody.replaceChildren();
    if (!cases.length) tbody.append(node("tr", {}, node("td", { colSpan: "10", className: "muted", text: "No case trials persisted for this run." })));
    else cases.forEach((c) => tbody.append(buildCaseRow(c)));
    if (mirrorSingle) renderSingleScorecard(run, cases);
  } catch (_) {
    tbody.replaceChildren(node("tr", {}, node("td", { colSpan: "10", className: "muted", text: "Network error loading run details." })));
  }
}

async function loadCompare(baseId, candId) {
  const tbody = $("eval-cmp-rows"), dWrap = $("eval-cmp-deltas"), cnt = $("eval-cmp-counts"), gate = $("eval-cmp-gate");
  if (!tbody || !baseId || !candId) return;
  tbody.replaceChildren(node("tr", {}, node("td", { colSpan: "5", className: "muted", text: "Comparing runs..." })));
  try {
    const qs = new URLSearchParams({ baseline: baseId, candidate: candId });
    const res = await fetch(`/api/evals/compare?${qs.toString()}`);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      tbody.replaceChildren(node("tr", {}, node("td", { colSpan: "5", className: "muted", text: `Compare failed (${res.status}): ${data.error || "error"}` })));
      return;
    }
    const d = data.deltas || {};
    const diffs = Array.isArray(data.case_diffs) ? data.case_diffs : [];
    const regs = Array.isArray(data.regressions) ? data.regressions : diffs.filter((x) => x.transition === "PASS->FAIL");
    const imps = Array.isArray(data.improvements) ? data.improvements : diffs.filter((x) => x.transition === "FAIL->PASS");
    if (cnt) cnt.textContent = `${regs.length} regressions · ${imps.length} improvements`;
    if (gate) {
      const ok = data.gate ? Boolean(data.gate.passed) : regs.length === 0;
      gate.textContent = ok ? "0 Regressions" : `${regs.length} Regressions`;
      gate.className = ok ? "pill badge pill-ok badge-ok" : "pill badge pill-critical badge-critical";
    }
    if (dWrap) {
      const pp = (v) => (v == null ? "—" : `${Number(v) >= 0 ? "+" : ""}${(Number(v) * 100).toFixed(1)}pp`);
      const msD = (v) => (v == null ? "—" : `${Number(v) >= 0 ? "+" : ""}${Math.round(Number(v))}ms`);
      dWrap.replaceChildren(
        ...[["Pass Rate Δ", pp(d.pass_rate)], ["pass@k Δ", pp(d.pass_at_k)], ["pass^k Δ", pp(d.pass_pow_k)],
          ["p95 Latency Δ", msD(d.p95_ms)], ["Honest Cost Δ", String(d.cost_display || "unpriced")]].map(([k, v]) =>
          node("article", { className: "rdk-kpi-card" }, node("span", { className: "muted t-xs", text: k }), node("strong", { className: "t-md mono t-num", text: v }))));
    }
    tbody.replaceChildren();
    const sorted = [...diffs].sort((a, b) => (a.transition === "PASS->FAIL" ? -1 : b.transition === "PASS->FAIL" ? 1 : 0));
    if (!sorted.length) {
      tbody.append(node("tr", {}, node("td", { colSpan: "5", className: "muted", text: "No overlapping or differing cases found." })));
      return;
    }
    for (const row of sorted) {
      const tr = String(row.transition || "");
      const st = tr === "PASS->FAIL" ? "critical" : tr === "FAIL->PASS" ? "ok" : "neutral";
      const rawDelta = row.score_delta ?? (row.candidate_score != null && row.baseline_score != null ? Number(row.candidate_score) - Number(row.baseline_score) : null);
      const sDelta = rawDelta != null && Number.isFinite(Number(rawDelta)) ? `${Number(rawDelta) >= 0 ? "+" : ""}${Number(rawDelta).toFixed(2)}` : "—";
      tbody.append(node("tr", {},
        node("td", { className: "mono", text: String(row.case_id || "") }),
        node("td", {}, badgeSpan(tr, st, "mono t-xs")),
        node("td", { className: "mono t-xs", text: row.baseline_passed == null ? "—" : (row.baseline_passed ? "PASS" : "FAIL") }),
        node("td", { className: "mono t-xs", text: row.candidate_passed == null ? "—" : (row.candidate_passed ? "PASS" : "FAIL") }),
        node("td", { className: "mono num-cell", text: sDelta })));
    }
  } catch (_) {
    tbody.replaceChildren(node("tr", {}, node("td", { colSpan: "5", className: "muted", text: "Network error comparing runs." })));
  }
}

function renderRunsTable(runs) {
  const tbody = $("evals-runs-rows");
  if (!tbody) return;
  tbody.replaceChildren();
  if (!runs.length) {
    tbody.append(node("tr", {}, node("td", { colSpan: "10", className: "muted", text: "No eval runs match active filters." })));
    return;
  }
  for (const r of runs) {
    const inf = Number(r.infra_error_trials || 0), cap = Number(r.capability_error_trials || 0);
    const errPill = inf > 0 ? badgeSpan(`${inf} infra / ${cap} cap`, "warn", "mono t-xs") : badgeSpan(`${inf} / ${cap}`, cap > 0 ? "critical" : "neutral", "mono t-xs");
    const btn = node("button", {
      type: "button", className: "btn btn-ghost t-xs", text: "Inspect",
      onClick: () => {
        if ($("eval-inspect-select")) $("eval-inspect-select").value = String(r.eval_run_id || "");
        $("tab-eval-inspector")?.click();
        void inspectRun(String(r.eval_run_id || ""));
      },
    });
    tbody.append(node("tr", {},
      node("td", { className: "mono", text: String(r.eval_run_id || "") }),
      node("td", { text: String(r.dataset_name || "") }),
      node("td", { className: "mono t-xs", text: String(r.model || "") }),
      node("td", { className: "mono t-xs", text: String(r.prompt_version || "") }),
      node("td", { className: "mono num-cell", text: fmtPct(r.pass_rate) }),
      node("td", { className: "mono num-cell", text: `${fmtPct(r.pass_at_k)} / ${fmtPct(r.pass_pow_k)}` }),
      node("td", { className: "mono num-cell", text: `${fmtMs(r.p50_ms)} / ${fmtMs(r.p95_ms)} / ${fmtMs(r.p99_ms)}` }),
      node("td", { className: "num-cell" }, errPill),
      node("td", { className: "mono num-cell", text: honestCost(r) }),
      node("td", {}, btn)));
  }
}

export function initEvalsPanel() {
  if (!$("evals-runs-table") || window.__rdkEvalsWired) return;
  window.__rdkEvalsWired = true;
  async function refresh() {
    setError("");
    const qs = new URLSearchParams();
    if ($("eval-filter-dataset")?.value) qs.set("dataset", $("eval-filter-dataset").value);
    if ($("eval-filter-model")?.value) qs.set("model", $("eval-filter-model").value);
    if ($("eval-filter-prompt")?.value) qs.set("prompt_version", $("eval-filter-prompt").value);
    const hasFilter = Boolean(qs.toString());
    try {
      const res = await fetch(`/api/evals/runs${hasFilter ? `?${qs.toString()}` : ""}`);
      const data = await res.json().catch(() => ({}));
      if (!res.ok) return setError(`Failed to load /api/evals/runs (${res.status}): ${data.error || "error"}`);
      const runs = Array.isArray(data.runs) ? data.runs : [];
      if ($("evals-db-note")) $("evals-db-note").textContent = data.db_path ? String(data.db_path) : "No eval ledger found (read-only)";
      const isEmpty = runs.length === 0;
      const isSingle = runs.length === 1;
      if ($("evals-empty-state")) $("evals-empty-state").hidden = !isEmpty;
      if ($("evals-kpi-grid")) $("evals-kpi-grid").hidden = isEmpty;
      if ($("evals-filter-bar")) $("evals-filter-bar").hidden = isEmpty && !hasFilter;
      if ($("evals-tabs-bar")) $("evals-tabs-bar").hidden = isEmpty;
      if ($("evals-panes-wrap")) $("evals-panes-wrap").hidden = isEmpty;
      if ($("evals-single-scorecard")) $("evals-single-scorecard").hidden = !isSingle;
      if ($("evals-multi-charts")) $("evals-multi-charts").hidden = runs.length < 2;
      populateSelect($("eval-filter-dataset"), data.datasets, "All datasets");
      populateSelect($("eval-filter-model"), data.models, "All models");
      populateSelect($("eval-filter-prompt"), data.prompt_versions, "All versions");
      const opts = runs.map((r) => ({ value: r.eval_run_id, label: `${r.eval_run_id} (${r.dataset_name} · ${r.model})` }));
      populateSelect($("eval-inspect-select"), opts, "Select eval run...");
      populateSelect($("eval-cmp-baseline"), opts, "Select baseline run...");
      populateSelect($("eval-cmp-candidate"), opts, "Select candidate run...");
      updateKpis(runs);
      renderRunsTable(runs);
      if (isSingle) {
        renderSingleScorecard(runs[0]);
      } else if (runs.length >= 2) {
        renderTrendSvg(runs);
        renderLatencySvg(runs);
        renderErrorCostSvg(runs);
      }
      if (runs.length && $("eval-inspect-select")) {
        const targetId = $("eval-inspect-select").value || runs[0].eval_run_id;
        $("eval-inspect-select").value = targetId;
        void inspectRun(targetId, isSingle);
      }
      if (runs.length >= 2 && $("eval-cmp-baseline") && !$("eval-cmp-baseline").value) {
        $("eval-cmp-candidate").value = runs[0].eval_run_id;
        $("eval-cmp-baseline").value = runs[1].eval_run_id;
        void loadCompare(runs[1].eval_run_id, runs[0].eval_run_id);
      }
    } catch (_) {
      setError("Network error reaching /api/evals/runs.");
    }
  }
  ["eval-filter-dataset", "eval-filter-model", "eval-filter-prompt"].forEach((id) => {
    $(id)?.addEventListener("change", () => void refresh());
  });
  $("evals-refresh-btn")?.addEventListener("click", () => void refresh());
  $("evals-retry-btn")?.addEventListener("click", () => void refresh());
  $("eval-inspect-select")?.addEventListener("change", (ev) => void inspectRun(ev.target.value));
  const triggerCmp = () => {
    const b = $("eval-cmp-baseline")?.value, c = $("eval-cmp-candidate")?.value;
    if (b && c) void loadCompare(b, c);
  };
  $("eval-cmp-baseline")?.addEventListener("change", triggerCmp);
  $("eval-cmp-candidate")?.addEventListener("change", triggerCmp);
  document.querySelectorAll("[data-copy-text]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const txt = btn.getAttribute("data-copy-text") || "";
      if (txt && navigator.clipboard?.writeText) void navigator.clipboard.writeText(txt);
    });
  });
  void refresh();
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initEvalsPanel, { once: true });
  else initEvalsPanel();
}
