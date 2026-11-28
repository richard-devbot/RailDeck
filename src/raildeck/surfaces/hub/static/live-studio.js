// Raildeck Phase 7 Vanilla ESM Live Studio Island (<= 350 LOC, zero Node runtime).
// RFC 6455 WebSocket DOM-patcher for 15-stage desks, 4-state lock shackles (#544),
// Live Feed event-density strip (#546), #semantic-studio mirror, DoR drawer & Drift badge.
// Enforces the No-Fake-Activity Law: freezes all live badges on disconnect or stale heartbeat.

const HEARTBEAT_STALE_MS = 30000;
const RECONNECT_MS = 3000;
const FEED_CAP = 80;
const DENSITY_MIN_BUCKET_PX = 26;
const DENSITY_MIN_BUCKETS = 6;
const DENSITY_MAX_BUCKETS = 16;
const APPROVE_KEY = "rdk_approve_token";
const GATE_STATES = new Set(["locked", "pending", "unlocked", "rejected"]);

const STATE_BEACON = {
  running: ["Working", "var(--cy,#38bdf8)"],
  leased: ["Working", "var(--cy,#38bdf8)"],
  validating: ["Verifying", "var(--wn,#fbbf24)"],
  input_required: ["Needs Manager", "var(--hi,#fb923c)"],
  failed: ["Breaker Tripped", "var(--cr,#f87171)"],
  succeeded: ["Complete", "var(--ok,#34d399)"],
  queued: ["Queued", "var(--m,#94a6be)"],
  cancelled: ["Cancelled", "var(--m,#94a6be)"],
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
  const color = frozen ? "var(--m,#64748b)" : rawColor;
  const taskId = desk ? String(desk.task_id || "") : "";
  const attempt = desk ? Number(desk.active_attempt || 0) : 0;
  Object.assign(node.dataset, { taskId, beacon: label, attempt: String(attempt), frozen: String(frozen) });
  node.querySelector(".r-bg")?.setAttribute("stroke", color);
  node.querySelector(".desk-dot")?.setAttribute("fill", color);
  const sub = node.querySelector(".desk-sub");
  if (sub) sub.textContent = (taskId ? `${taskId} · ${label}` : label).slice(0, 22);
  const att = node.querySelector(".desk-att");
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
  const buckets = Array.from({ length: count }, (_, i) => ({
    startMs: startMs + i * span, endMs: startMs + (i + 1) * span, count: 0,
  }));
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
  const nBuckets = Math.max(
    DENSITY_MIN_BUCKETS,
    Math.min(DENSITY_MAX_BUCKETS, Math.floor((host?.clientWidth || 320) / DENSITY_MIN_BUCKET_PX)),
  );
  const model = computeDensityModel(events, nBuckets);
  if (state.selectedBucket !== null && !model?.buckets[state.selectedBucket]?.count) state.selectedBucket = null;
  if (host) {
    host.replaceChildren();
    model?.buckets.forEach((b, idx) => {
      if (!b.count) {
        const gap = mk("span", "density-gap");
        gap.setAttribute("aria-hidden", "true");
        host.append(gap);
        return;
      }
      const btn = mk("button", "density-bucket");
      btn.type = "button";
      btn.dataset.bucket = String(idx);
      btn.setAttribute("aria-pressed", state.selectedBucket === idx ? "true" : "false");
      const lbl = `${clockLabel(b.startMs)} — ${b.count} event${b.count === 1 ? "" : "s"}`;
      btn.setAttribute("aria-label", lbl);
      btn.title = lbl;
      const fill = mk("span", "density-fill");
      fill.style.height = `${Math.max(12, Math.round((b.count / model.maxCount) * 100))}%`;
      btn.append(fill);
      btn.addEventListener("click", () => {
        state.selectedBucket = state.selectedBucket === idx ? null : idx;
        renderDensityStrip(host, listEl, countEl, state);
      });
      host.append(btn);
    });
  }
  let visible = events;
  if (model && state.selectedBucket !== null) {
    const b = model.buckets[state.selectedBucket];
    const hi = state.selectedBucket === model.buckets.length - 1 ? b.endMs + 1 : b.endMs;
    visible = events.filter((ev) => {
      const ms = Date.parse(ev && (ev.occurred_at || ev.ts || ev.received_at));
      return Number.isFinite(ms) && ms >= b.startMs && ms < hi;
    });
    if (countEl) countEl.textContent = `${visible.length} of ${events.length} events (filtered)`;
  } else if (countEl) countEl.textContent = `${events.length} events`;
  renderFeedList(listEl, visible);
}

function patchSemanticRows(tbody, desks) {
  if (!tbody || !Array.isArray(desks) || !desks.length) return;
  tbody.replaceChildren(...desks.map((desk) => {
    const [label, color] = beaconForDesk(desk);
    const tr = document.createElement("tr");
    Object.assign(tr.dataset, {
      taskId: String(desk.task_id || ""), stage: String(desk.stage || ""),
      state: String(desk.state || "queued"), blastRadius: String(desk.blast_radius || "none"),
    });
    const vals = [desk.stage || "build", desk.task_id || "", desk.role || "builder", label, desk.blast_radius || "none", desk.last_event_seq || 0];
    vals.forEach((val, idx) => {
      const td = mk("td", idx === 1 || idx === 5 ? "mono" : "");
      if (idx === 3) {
        const pill = mk("span", "pill live-badge", val);
        pill.style.borderColor = pill.style.color = color;
        td.append(pill);
      } else td.textContent = String(val);
      tr.append(td);
    });
    return tr;
  }));
}

function applyProjection(proj, frozen) {
  if (!proj || typeof proj !== "object") return;
  const desks = Array.isArray(proj.desks) ? proj.desks : [];
  const byStage = new Map();
  for (const d of desks) if (!byStage.has(normalizeStageId(d.stage))) byStage.set(normalizeStageId(d.stage), d);
  document.querySelectorAll("#studio-2d-svg [data-stage]").forEach((el) => {
    patchDeskElement(el, byStage.get(el.dataset.stage || "") || null, frozen);
  });
  patchSemanticRows($("semantic-desk-rows"), desks);
  const pending = new Set((proj.pending_approvals || []).map((g) => String(typeof g === "string" ? g : g.gate_id || "")));
  setGateLockState(
    document.querySelector("#studio-2d-svg .gate-lock-glyph"),
    pending.size > 0 ? "locked" : "unlocked",
    pending.size > 0 ? `${pending.size} pending` : "unlocked",
  );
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
  try {
    const res = await fetch(`/api/drift${q}`);
    if (res.ok) {
      const data = await res.json();
      const findings = Array.isArray(data.findings) ? data.findings : [];
      const badge = $("drift-badge");
      if (badge) {
        badge.textContent = findings.length ? `${findings.length} drift` : "Clean";
        badge.className = findings.length ? "pill pill-critical live-badge" : "pill pill-ok live-badge";
      }
      if ($("semantic-drift-badge")) $("semantic-drift-badge").textContent = `Drift: ${findings.length}`;
      replaceList(
        $("drift-findings"),
        findings.slice(0, 10).map((f) => mk("li", "gate-item", `${f.category || f.kind || "drift"}: ${f.detail || f.message || ""}`)),
        "Traceability clean — 0 drift findings.",
      );
    }
  } catch (_) {}
}

function wireDorForm(runId, csrfHint) {
  const form = $("dor-answer-form");
  if (!form || form.dataset.wired) return;
  form.dataset.wired = "1";
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const fd = new FormData(form), headers = { "Content-Type": "application/json" };
    const tok = sessionStorage.getItem(APPROVE_KEY);
    if (tok) headers["X-Raildeck-Approve-Token"] = tok;
    if (csrfHint) headers["X-Raildeck-CSRF"] = csrfHint;
    const res = await fetch("/api/decisions/answer", {
      method: "POST",
      headers,
      body: JSON.stringify({ run_id: runId, question_id: String(fd.get("question_id") || ""), answer: String(fd.get("answer") || "") }),
    });
    if (res.status === 401 || res.status === 403) {
      if (res.status === 403) sessionStorage.removeItem(APPROVE_KEY);
      $("approver-modal")?.showModal();
      return;
    }
    if (res.ok) { form.reset(); refreshOps(runId); }
  });
}

export function initLiveStudio() {
  const root = $("raildeck-app");
  if (!root || window.__RDK_LIVE_STUDIO__) return;
  window.__RDK_LIVE_STUDIO__ = true;
  const runId = root.dataset.runId || "", feedState = { events: [], selectedBucket: null };
  let lastBeat = Date.now(), ws = null, frozen = root.dataset.frozen === "true", syncTimer = null;

  const setFrozen = (isFrozen, why) => {
    frozen = Boolean(isFrozen);
    const conn = frozen ? "disconnected" : "connected";
    [root, $("semantic-studio"), $("studio-2d"), $("studio-2d-svg")].forEach((n) => {
      if (!n) return;
      Object.assign(n.dataset, { connection: conn, frozen: String(frozen) });
      n.classList.toggle("frozen", frozen);
    });
    document.querySelectorAll(".live-badge,[data-stage]").forEach((b) => { b.dataset.frozen = String(frozen); });
    if ($("connection-status")) $("connection-status").textContent = frozen ? `Disconnected (${why || "frozen"})` : "Connected";
    if (frozen && $("studio2d-status")) $("studio2d-status").textContent = "Frozen — WebSocket disconnected";
  };

  const syncProjection = async () => {
    try {
      const res = await fetch(`/api/projection${runId ? `?run_id=${encodeURIComponent(runId)}` : ""}`);
      if (res.ok) applyProjection(await res.json(), frozen);
    } catch (_) {}
    refreshOps(runId);
  };

  const scheduleSync = () => {
    if (!syncTimer) syncTimer = setTimeout(() => { syncTimer = null; syncProjection(); }, 150);
  };

  const connect = () => {
    if (typeof WebSocket === "undefined") { setFrozen(true, "no-ws"); return; }
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    try { ws = new WebSocket(`${proto}//${location.host}/ws/events?run_id=${encodeURIComponent(runId)}`); }
    catch (_) { setFrozen(true, "offline"); return; }
    ws.onopen = () => { lastBeat = Date.now(); setFrozen(false, ""); syncProjection(); };
    ws.onmessage = (ev) => {
      lastBeat = Date.now();
      setFrozen(false, "");
      try {
        const parsed = JSON.parse(ev.data);
        if (!parsed.occurred_at && !parsed.ts) parsed.received_at = new Date().toISOString();
        feedState.events.unshift(parsed);
        if (feedState.events.length > FEED_CAP) feedState.events.length = FEED_CAP;
        renderDensityStrip($("live-feed-density"), $("live-outbox-feed"), $("live-feed-count"), feedState);
        scheduleSync();
      } catch (_) {}
    };
    ws.onerror = () => setFrozen(true, "error");
    ws.onclose = () => { setFrozen(true, "closed"); setTimeout(connect, RECONNECT_MS); };
  };

  wireDorForm(runId, root.dataset.csrfHint || "");
  setInterval(() => { if (ws?.readyState === 1 && Date.now() - lastBeat > HEARTBEAT_STALE_MS) setFrozen(true, "stale"); }, 5000);
  connect();
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initLiveStudio, { once: true });
  else initLiveStudio();
}
