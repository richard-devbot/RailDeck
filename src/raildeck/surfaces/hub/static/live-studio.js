// Raildeck Vanilla ESM Live Studio Island (<=350 LOC, zero Node runtime).
// RFC 6455 WS DOM-patcher, 4-state gate locks, event density strip,
// live /api/metrics/overview KPIs, click-desk /api/agents/trace drawer & ui-behaviors integration.
import { createOverlayDismiss } from "/static/ui-behaviors.js";

const HEARTBEAT_STALE_MS = 30000;
const RECONNECT_BASE_MS = 1500;
const RECONNECT_MAX_MS = 10000;
const FEED_CAP = 80;
const DENSITY_MIN_BUCKET_PX = 26;
const DENSITY_MIN_BUCKETS = 6;
const DENSITY_MAX_BUCKETS = 16;
const GATE_STATES = new Set(["locked", "pending", "unlocked", "rejected"]);
const STATE_BEACON = {
  running: ["Working", "var(--cy,#38bdf8)"], leased: ["Working", "var(--cy,#38bdf8)"],
  validating: ["Verifying", "var(--wn,#fbbf24)"], input_required: ["Needs Manager", "var(--hi,#fb923c)"],
  failed: ["Breaker Tripped", "var(--cr,#f87171)"], succeeded: ["Complete", "var(--ok,#34d399)"],
  queued: ["Queued", "var(--m,#94a6be)"], cancelled: ["Cancelled", "var(--m,#94a6be)"],
};
const LEGACY_STAGE_MAP = {
  plan: "04-planning", build: "07-code", validate: "08-testing",
  govern: "13-compliance-checker", release: "09-deployment",
};
const $ = (id) => document.getElementById(id);
const mk = (tag, cls, text) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = String(text);
  return n;
};

export function beaconForDesk(desk) {
  if (desk?.breaker_tripped) return ["Breaker Tripped", "var(--cr,#f87171)"];
  return STATE_BEACON[String(desk?.state || "queued").trim().toLowerCase()] || ["Queued", "var(--m,#94a6be)"];
}

export function normalizeStageId(stage) {
  const s = String(stage || "").trim().toLowerCase();
  return LEGACY_STAGE_MAP[s] || s;
}

export function patchDeskElement(node, desk, frozen) {
  if (!node) return;
  const [label, rawColor] = desk ? beaconForDesk(desk) : ["Idle", "var(--m,#94a6be)"];
  const color = frozen ? "var(--m,#94a6be)" : rawColor;
  const taskId = desk ? String(desk.task_id || "") : "", attempt = desk ? Number(desk.active_attempt || 0) : 0;
  Object.assign(node.dataset, { taskId, beacon: label, attempt: String(attempt), frozen: String(frozen) });
  node.querySelector(".r-bg")?.setAttribute("stroke", color);
  node.querySelector(".desk-dot")?.setAttribute("fill", color);
  const sub = node.querySelector(".desk-sub"), att = node.querySelector(".desk-att");
  if (sub) sub.textContent = label;
  if (att) att.textContent = attempt > 0 ? `a${attempt}` : "";
}

export function setGateLockState(node, state, detail) {
  if (!node) return;
  const safe = GATE_STATES.has(state) ? state : "locked";
  node.dataset.gateLock = safe;
  node.classList.remove("gate-locked", "gate-pending", "gate-unlocked", "gate-rejected");
  node.classList.add(`gate-${safe}`);
  const label = `Gate ${node.dataset.gateId || "gate"}: ${detail || safe}`;
  node.setAttribute("aria-label", label);
  const titleEl = node.querySelector("title");
  if (titleEl) titleEl.textContent = label;
}

export function computeDensityModel(events, bucketCount) {
  const count = Math.max(DENSITY_MIN_BUCKETS, Math.min(DENSITY_MAX_BUCKETS, bucketCount || 12));
  const stamps = [];
  for (const ev of events || []) {
    const ms = Date.parse(ev && (ev.occurred_at || ev.ts || ev.received_at));
    if (Number.isFinite(ms)) stamps.push(ms);
  }
  if (stamps.length < 2) return null;
  const startMs = Math.min(...stamps), endMs = Math.max(...stamps);
  if (endMs <= startMs) return null;
  const span = (endMs - startMs) / count;
  const buckets = Array.from({ length: count }, (_, i) => ({ startMs: startMs + i * span, endMs: startMs + (i + 1) * span, count: 0 }));
  for (const ms of stamps) buckets[Math.min(count - 1, Math.floor((ms - startMs) / span))].count += 1;
  return { buckets, maxCount: buckets.reduce((a, b) => Math.max(a, b.count), 0), startMs, endMs };
}

function clockLabel(ms) {
  const d = new Date(ms);
  return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
}

function renderFeedList(listEl, events) {
  if (!listEl) return;
  listEl.replaceChildren(...events.slice(0, 20).map((ev) => {
    const seq = ev?.seq != null ? `#${ev.seq}` : "#?";
    return mk("li", "mono", `${seq} [${String(ev?.event_type || ev?.type || "event")}] ${String(ev?.actor || "")}`.trim());
  }));
}

export function renderDensityStrip(host, listEl, countEl, state) {
  const events = state.events || [];
  const nBuckets = Math.max(DENSITY_MIN_BUCKETS, Math.min(DENSITY_MAX_BUCKETS, Math.floor((host?.clientWidth || 320) / DENSITY_MIN_BUCKET_PX)));
  const model = computeDensityModel(events, nBuckets);
  if (state.selectedBucket !== null && !model?.buckets[state.selectedBucket]?.count) state.selectedBucket = null;
  if (host) {
    host.replaceChildren();
    model?.buckets.forEach((b, idx) => {
      if (!b.count) { const gap = mk("span", "density-gap"); gap.setAttribute("aria-hidden", "true"); host.append(gap); return; }
      const btn = mk("button", "density-bucket"), fill = mk("span", "density-fill");
      btn.type = "button"; btn.dataset.bucket = String(idx);
      btn.setAttribute("aria-pressed", state.selectedBucket === idx ? "true" : "false");
      const lbl = `${clockLabel(b.startMs)} — ${b.count} event${b.count === 1 ? "" : "s"}`;
      btn.setAttribute("aria-label", lbl); btn.title = lbl;
      fill.style.height = `${Math.max(12, Math.round((b.count / model.maxCount) * 100))}%`;
      btn.append(fill);
      btn.addEventListener("click", () => { state.selectedBucket = state.selectedBucket === idx ? null : idx; renderDensityStrip(host, listEl, countEl, state); });
      host.append(btn);
    });
  }
  let visible = events;
  if (model && state.selectedBucket !== null) {
    const b = model.buckets[state.selectedBucket], hi = state.selectedBucket === model.buckets.length - 1 ? b.endMs + 1 : b.endMs;
    visible = events.filter((ev) => { const ms = Date.parse(ev && (ev.occurred_at || ev.ts || ev.received_at)); return Number.isFinite(ms) && ms >= b.startMs && ms < hi; });
    if (countEl) countEl.textContent = `${visible.length} of ${events.length} events (filtered)`;
  } else if (countEl) countEl.textContent = `${events.length} events`;
  renderFeedList(listEl, visible);
}

function patchSemanticRows(tbody, desks) {
  if (!tbody || !Array.isArray(desks) || !desks.length) return;
  tbody.replaceChildren(...desks.map((desk) => {
    const [label, color] = beaconForDesk(desk), tr = document.createElement("tr");
    Object.assign(tr.dataset, { taskId: String(desk.task_id || ""), stage: String(desk.stage || ""), state: String(desk.state || "queued"), blastRadius: String(desk.blast_radius || "none") });
    [desk.stage || "build", desk.task_id || "", desk.role || "builder", label, desk.blast_radius || "none", desk.last_event_seq || 0].forEach((val, idx) => {
      const td = mk("td", idx === 1 || idx === 5 ? "mono" : "");
      if (idx === 3) { const pill = mk("span", "pill live-badge", val); pill.style.borderColor = pill.style.color = color; td.append(pill); }
      else td.textContent = String(val);
      tr.append(td);
    });
    return tr;
  }));
}

function applyProjection(proj, frozen) {
  if (!proj || typeof proj !== "object") return;
  const desks = Array.isArray(proj.desks) ? proj.desks : [], byStage = new Map();
  for (const d of desks) if (!byStage.has(normalizeStageId(d.stage))) byStage.set(normalizeStageId(d.stage), d);
  document.querySelectorAll("#studio-2d-svg [data-stage]").forEach((el) => patchDeskElement(el, byStage.get(el.dataset.stage || "") || null, frozen));
  document.querySelectorAll("#proof-subway [data-subway-stage]").forEach((btn) => {
    const d = byStage.get(btn.dataset.subwayStage || "") || null, [, color] = d ? beaconForDesk(d) : ["Idle", "var(--m)"];
    btn.dataset.taskId = d ? String(d.task_id || "") : "";
    btn.style.borderLeftColor = frozen ? "var(--m)" : color;
  });
  patchSemanticRows($("semantic-desk-rows"), desks);
  const pending = new Set((proj.pending_approvals || []).map((g) => String(typeof g === "string" ? g : g.gate_id || "")));
  setGateLockState(document.querySelector("#studio-2d-svg .gate-lock-glyph"), pending.size > 0 ? "locked" : "unlocked", pending.size > 0 ? `${pending.size} pending` : "unlocked");
  document.querySelectorAll("#humans-at-gates [data-gate-id]").forEach((el) => {
    const gid = el.dataset.gateId || "";
    if ([...pending].some((p) => p === gid || p.startsWith(`${gid}_`))) setGateLockState(el, "pending", "pending");
  });
  if ($("raildeck-app") && proj.revision != null) $("raildeck-app").dataset.revision = String(proj.revision);
  if ($("studio2d-status") && !frozen) $("studio2d-status").textContent = `Outbox seq #${Number(proj.last_outbox_seq || 0)}`;
}

function replaceList(listEl, rows, emptyText) {
  if (!listEl) return;
  listEl.replaceChildren(...(rows.length ? rows : [mk("li", "muted", emptyText)]));
}

async function refreshOverview(runId) {
  const q = runId ? `?run_id=${encodeURIComponent(runId)}` : "";
  try {
    const res = await fetch(`/api/metrics/overview${q}`);
    if (!res.ok) return;
    const d = await res.json(), p = d.pipeline || {}, tc = d.tokens_and_cost || {}, g = d.governance || {}, tr = d.trust || {};
    if ($("kpi-pipeline-val")) $("kpi-pipeline-val").textContent = `${Math.round(Number(p.completion_pct || 0))}%`;
    if ($("kpi-pipeline-sub")) $("kpi-pipeline-sub").textContent = `${Number(p.succeeded || 0)}/${Number(p.total || 0)} tasks succeeded`;
    if ($("kpi-spend-val")) $("kpi-spend-val").textContent = String(tc.cost_display || "unpriced");
    const unp = Number(tc.unpriced_entries || 0);
    const tokStr = `${Number(tc.total_tokens || 0).toLocaleString()} tokens`;
    if ($("kpi-spend-sub")) $("kpi-spend-sub").textContent = unp > 0 ? `${tokStr} · ${unp} unpriced` : `${tokStr} · ${Number(tc.agent_exec_ms || 0)}ms exec`;
    const pendN = Number(g.pending_gates_count ?? (Array.isArray(g.pending_gates) ? g.pending_gates.length : 0));
    if ($("kpi-gov-val")) $("kpi-gov-val").textContent = `${pendN} gates · ${Number(g.open_decisions || 0)} DoR`;
    if ($("kpi-trust-val")) $("kpi-trust-val").textContent = `${Number(tr.verified_attestations || 0)} DSSE · ${Number(tr.drift_findings_count || 0)} drift`;
    if ($("dial-delivery")) $("dial-delivery").textContent = `${Math.round(Number(p.completion_pct || 0))}%`;
    if ($("dial-delivery-sub")) $("dial-delivery-sub").textContent = `Stage: ${p.current_stage_title || p.current_stage || "plan"} · ${d.autonomy_level || "supervised"}`;
    if ($("dial-trust")) $("dial-trust").textContent = Number(tr.drift_findings_count || 0) === 0 ? "OK" : `!${tr.drift_findings_count}`;
    if ($("dial-trust-sub")) $("dial-trust-sub").textContent = `${Number(tr.evidence_count || 0)} evidence · ${Number(tr.attestation_count || 0)} receipts`;
  } catch (_) {}
}

async function refreshOps(runId) {
  const q = runId ? `?run_id=${encodeURIComponent(runId)}` : "";
  try {
    const res = await fetch(`/api/decisions${q ? `${q}&only_open=true` : "?only_open=true"}`);
    if (res.ok) {
      const data = await res.json();
      const items = Array.isArray(data.questions) ? data.questions : (Array.isArray(data.decisions) ? data.decisions : []);
      if ($("dor-count")) $("dor-count").textContent = `${items.length} open`;
      if ($("semantic-dor-badge")) $("semantic-dor-badge").textContent = `DoR: ${items.length}`;
      replaceList($("dor-list"), items.slice(0, 12).map((item) => {
        const li = mk("li", "gate-item");
        li.append(mk("strong", "mono", item.question_id || ""), mk("span", "", `[${item.stage || "plan"}] ${item.question || ""}`));
        return li;
      }), "No open DoR questions.");
    }
  } catch (_) {}
  if (runId) {
    try {
      const res = await fetch(`/api/drift${q}`);
      if (res.ok) {
        const data = await res.json(), findings = Array.isArray(data.findings) ? data.findings : [], badge = $("drift-badge");
        if (badge) { badge.textContent = findings.length ? `${findings.length} drift` : "Clean"; badge.className = findings.length ? "pill pill-critical live-badge" : "pill pill-ok live-badge"; }
        if ($("semantic-drift-badge")) $("semantic-drift-badge").textContent = `Drift: ${findings.length}`;
        replaceList($("drift-findings"), findings.slice(0, 10).map((f) => mk("li", "gate-item", `${f.category || f.kind || "drift"}: ${f.detail || f.message || ""}`)), "Traceability clean — 0 drift findings.");
      }
    } catch (_) {}
  } else {
    replaceList($("drift-findings"), [], "Traceability clean — 0 drift findings.");
  }
}

function wireDeskInspector(runId) {
  const drawer = $("desk-trace-drawer");
  if (!drawer) return;
  const ctrl = createOverlayDismiss(drawer, { backdropClose: false });
  $("desk-trace-close")?.addEventListener("click", () => ctrl.close());
  const openStage = async (stageId, taskId, triggerEl) => {
    if (taskId) { if ($("pause-task-id")) $("pause-task-id").value = taskId; if ($("whisper-task-id")) $("whisper-task-id").value = taskId; }
    ctrl.open(triggerEl);
    if ($("desk-trace-title")) $("desk-trace-title").textContent = `Stage ${stageId}`;
    if ($("desk-trace-badge")) $("desk-trace-badge").textContent = taskId || "Inspecting...";
    const body = $("desk-trace-body");
    if (!body) return;
    body.replaceChildren(mk("p", "muted", "Loading live agent execution trace..."));
    try {
      const qs = new URLSearchParams();
      if (runId) qs.set("run_id", runId);
      if (stageId) qs.set("stage", stageId);
      const res = await fetch(`/api/agents/trace?${qs.toString()}`), data = res.ok ? await res.json() : null;
      const agents = Array.isArray(data?.agents) ? data.agents : [];
      if (!agents.length) { body.replaceChildren(mk("p", "muted", `No tasks executed on stage ${stageId} yet.`)); return; }
      body.replaceChildren(...agents.map((ag) => {
        const card = mk("article", "panel"), b = ag.budget || {}, head = mk("div", "panel-head"), dl = document.createElement("dl");
        head.append(mk("strong", "mono", `${ag.task_id} · ${ag.persona || ag.role}`), mk("span", "pill pill-tier", ag.state || "queued"));
        dl.append(
          mk("dt", "", "Attempts"), mk("dd", "mono", `${ag.attempt_count || 0} (verdict: ${ag.latest_verdict || "—"})`),
          mk("dt", "", "Tokens / Cost"), mk("dd", "mono", `${Number(b.total_tokens || 0).toLocaleString()} tok · ${b.cost_display || "unpriced"}`),
          mk("dt", "", "Exec / Wait"), mk("dd", "mono", `${Number(b.agent_exec_ms || 0)}ms exec · ${Number(b.human_wait_ms || 0)}ms wait`),
        );
        const fail = (ag.attempts || []).find((a) => a.failure_signature);
        if (fail) dl.append(mk("dt", "", "Failure"), mk("dd", "mono pill pill-critical", fail.failure_signature));
        card.append(head, dl);
        return card;
      }));
    } catch (_) { body.replaceChildren(mk("p", "muted", "Unable to reach /api/agents/trace.")); }
  };
  document.querySelectorAll("#studio-2d-svg [data-stage], #proof-subway [data-subway-stage]").forEach((node) => {
    const trigger = () => void openStage(node.dataset.stage || node.dataset.subwayStage || "", node.dataset.taskId || "", node);
    node.addEventListener("click", trigger);
    node.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); trigger(); } });
  });
}

export function initLiveStudio() {
  const root = $("raildeck-app");
  if (!root || window.__RDK_LIVE_STUDIO__) return;
  window.__RDK_LIVE_STUDIO__ = true;
  window.__rdkLiveWsActive = true;
  const rawRid = (root.dataset.runId || "").trim();
  const runId = rawRid && rawRid !== "none" ? rawRid : "";
  const feedState = { events: [], selectedBucket: null };
  let lastBeat = Date.now(), ws = null, frozen = root.dataset.frozen === "true";
  let syncTimer = null, reconnectTimer = null, retryAttempt = 0;
  const setFrozen = (isFrozen, why) => {
    frozen = Boolean(isFrozen);
    const conn = frozen ? "disconnected" : "connected";
    [root, $("semantic-studio"), $("studio-2d"), $("studio-2d-svg")].forEach((n) => {
      if (!n) return;
      Object.assign(n.dataset, { connection: conn, frozen: String(frozen) });
      n.classList.toggle("frozen", frozen);
    });
    document.querySelectorAll(".live-badge,[data-stage]").forEach((b) => { b.dataset.frozen = String(frozen); });
    const statusEl = $("connection-status");
    if (statusEl) {
      statusEl.textContent = frozen ? `Disconnected (${why || "frozen"})` : "Connected";
      statusEl.classList.toggle("pill-critical", frozen);
      statusEl.classList.toggle("pill-ok", !frozen);
    }
    const bannerTxt = $("freeze-banner-text");
    if (bannerTxt) {
      bannerTxt.textContent = frozen
        ? `Connection lost (${why || "frozen"}) — Studio frozen.${retryAttempt > 0 ? ` Reconnecting (attempt ${retryAttempt})...` : ""}`
        : "Connection restored.";
    }
    if (frozen && $("studio2d-status")) $("studio2d-status").textContent = "Frozen — WebSocket disconnected";
  };
  const syncProjection = async () => {
    try { const res = await fetch(`/api/projection${runId ? `?run_id=${encodeURIComponent(runId)}` : ""}`); if (res.ok) applyProjection(await res.json(), frozen); } catch (_) {}
    refreshOps(runId); refreshOverview(runId);
  };
  const scheduleSync = () => { if (!syncTimer) syncTimer = setTimeout(() => { syncTimer = null; syncProjection(); }, 150); };
  const scheduleReconnect = () => {
    if (reconnectTimer) clearTimeout(reconnectTimer);
    const delay = Math.min(RECONNECT_MAX_MS, RECONNECT_BASE_MS * (2 ** Math.min(retryAttempt, 4)));
    retryAttempt += 1;
    reconnectTimer = setTimeout(() => { reconnectTimer = null; connect(); }, delay);
  };
  const connect = () => {
    if (typeof WebSocket === "undefined") { setFrozen(true, "no-ws"); return; }
    if (reconnectTimer) { clearTimeout(reconnectTimer); reconnectTimer = null; }
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = runId ? `${proto}//${location.host}/ws/events?run_id=${encodeURIComponent(runId)}` : `${proto}//${location.host}/ws/events`;
    try { ws = new WebSocket(wsUrl); }
    catch (_) { setFrozen(true, "offline"); scheduleReconnect(); return; }
    ws.onopen = () => { retryAttempt = 0; lastBeat = Date.now(); setFrozen(false, ""); syncProjection(); };
    ws.onmessage = (ev) => {
      lastBeat = Date.now(); setFrozen(false, "");
      try {
        const parsed = JSON.parse(ev.data);
        if (!parsed.occurred_at && !parsed.ts) parsed.received_at = new Date().toISOString();
        feedState.events.unshift(parsed);
        if (feedState.events.length > FEED_CAP) feedState.events.length = FEED_CAP;
        renderDensityStrip($("live-feed-density"), $("live-outbox-feed"), $("live-feed-count"), feedState);
        window.dispatchEvent(new CustomEvent("rdk:outbox-event", { detail: parsed }));
        scheduleSync();
      } catch (_) {}
    };
    ws.onerror = () => setFrozen(true, "error");
    ws.onclose = () => { scheduleReconnect(); setFrozen(true, "closed"); };
  };
  $("freeze-retry-btn")?.addEventListener("click", () => {
    retryAttempt = 0;
    try { ws?.close(); } catch (_) {}
    connect();
  });
  wireDeskInspector(runId);
  setInterval(() => { if (ws?.readyState === 1 && Date.now() - lastBeat > HEARTBEAT_STALE_MS) setFrozen(true, "stale"); }, 5000);
  connect();
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initLiveStudio, { once: true });
  else initLiveStudio();
}
