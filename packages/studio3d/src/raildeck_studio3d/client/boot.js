// Raildeck Studio 3D Client Bootstrap: WebGL2 GLB Preloader, Live WS Outbox & Theme/Shortcut Sync.
import { loadAllGlbSlots } from "./glb-loader.js";
import { createOfficeScene, findCorridorRoute } from "./office-scene.js";
import { createHudInspector } from "./hud-inspector.js";

const $ = (id) => document.getElementById(id);
const THEME_KEY = "rdk_theme";

const STATE_MAP = {
  queued: ["Queued", "#64748b", false],
  leased: ["Working", "#38bdf8", true],
  running: ["Working", "#38bdf8", true],
  validating: ["Verifying", "#2dd4bf", true],
  input_required: ["Needs Manager", "#f59e0b", false],
  succeeded: ["Complete", "#34d399", false],
  failed: ["Breaker Tripped", "#ef4444", false],
  cancelled: ["Cancelled", "#6b7280", false],
};

const HALO_MAP = {
  none: [0, "#34d399"],
  low: [1.1, "#38bdf8"],
  medium: [1.6, "#f59e0b"],
  high: [2.2, "#fb7185"],
  critical: [2.8, "#ef4444"],
};

const LEGACY_ROOM = {
  plan: "orchestrator_hq",
  build: "builder_bullpen",
  validate: "validator_lab",
  govern: "governance",
  release: "evidence_vault",
};

function readJsonScript(id, fallback) {
  const node = $(id);
  if (!node?.textContent) return fallback;
  try { return JSON.parse(node.textContent); } catch { return fallback; }
}

function boot() {
  const canvas = $("studio3d-canvas");
  const labelCanvas = $("studio3d-labels");
  const scene = readJsonScript("studio3d-scene", null);
  if (!canvas || !labelCanvas || !scene) return;
  window.__STUDIO3D_BOOTED__ = true;

  const wsPath = readJsonScript("studio3d-ws-path", "/ws/events");
  const mirror = $("semantic-studio");
  const banner = $("freeze-banner");
  const stage = $("studio3d-stage");
  const modeEl = $("renderer-mode");
  const seqEl = $("studio3d-seq");
  const themeBtn = $("studio3d-theme-toggle");
  const resetBtn = $("studio3d-reset-view");
  const stageRoom = Object.fromEntries((scene.stages || []).map((s) => [s.id, s.home_room]));

  let hud = null;
  const sceneCtrl = createOfficeScene({
    canvas,
    labelCanvas,
    scene,
    onSelect: (hit) => hud?.openInspector(hit),
    onRendererMode: (label) => { if (modeEl) modeEl.textContent = label; },
  });
  hud = createHudInspector({ scene, sceneCtrl });

  function applyTheme(next) {
    const val = next === "light" ? "light" : "dark";
    document.documentElement.dataset.theme = val;
    try { window.sessionStorage.setItem(THEME_KEY, val); } catch {}
    if (themeBtn) {
      themeBtn.textContent = val === "light" ? "Dark" : "Light";
      themeBtn.setAttribute("aria-pressed", val === "light" ? "true" : "false");
    }
    sceneCtrl.renderFrame();
  }
  themeBtn?.addEventListener("click", () => {
    applyTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light");
  });
  try { applyTheme(window.sessionStorage.getItem(THEME_KEY) || "dark"); } catch { applyTheme("dark"); }

  function setFrozen(frozen) {
    scene.frozen = frozen;
    scene.connected = !frozen;
    if (mirror) {
      mirror.dataset.frozen = frozen ? "true" : "false";
      mirror.dataset.connection = frozen ? "disconnected" : "connected";
    }
    if (stage) stage.dataset.frozen = frozen ? "true" : "false";
    if (banner) banner.hidden = !frozen;
    sceneCtrl.syncLoop();
  }

  let kpiTimer = 0;
  async function refreshOverviewKpis() {
    if (!location.host || document.hidden) return;
    const q = scene.run_id && scene.run_id !== "none" && scene.run_id !== "unknown-run"
      ? `?run_id=${encodeURIComponent(scene.run_id)}` : "";
    try {
      const r = await fetch(`/api/metrics/overview${q}`, { credentials: "same-origin" });
      if (r.ok) {
        const data = await r.json();
        if (data?.revision != null) scene.revision = Number(data.revision);
        hud.updateKpiBar(data);
      }
    } catch {}
  }
  const scheduleKpiRefresh = () => {
    if (kpiTimer) return;
    kpiTimer = window.setTimeout(() => { kpiTimer = 0; refreshOverviewKpis(); }, 450);
  };

  function applyLiveEvent(msg) {
    if (!msg || typeof msg !== "object") return;
    if (typeof msg.seq === "number") {
      scene.last_outbox_seq = msg.seq;
      if (seqEl) seqEl.textContent = `Seq: ${msg.seq}`;
    }
    const pl = msg.payload || {}, et = String(msg.event_type || "");
    if (et === "approval.input_required" && pl.gate_id) {
      const gid = String(pl.gate_id);
      if (!(scene.shackles || []).some((s) => s.gate_id === gid)) {
        scene.shackles.push({
          gate_id: gid, room_id: "governance", locked: true,
          position: { x: 25.0, y: 1.8, z: 6.5 }, color: "#f59e0b",
          label: { text: `Gate ${gid}`, priority: 95 },
        });
        scene.human_approvers.push({
          id: `human-approver-${scene.human_approvers.length + 1}`, gate_id: gid,
          kind: "approval_gate", room_id: "orchestrator_hq", label: `Human Approver · ${gid}`,
          position: { x: 15.5, y: 0.65, z: 2.3 }, color: "#f59e0b",
          animated: false, frozen: scene.frozen, glb_slot: "human-approver",
        });
      }
      hud.renderMirrorRows(); scheduleKpiRefresh(); sceneCtrl.syncLoop(); return;
    }
    if (et === "approval.recorded" && pl.gate_id) {
      const gid = String(pl.gate_id);
      scene.shackles = (scene.shackles || []).filter((s) => s.gate_id !== gid);
      scene.human_approvers = (scene.human_approvers || []).filter((h) => h.gate_id !== gid);
      hud.renderMirrorRows(); scheduleKpiRefresh(); sceneCtrl.syncLoop(); return;
    }
    const tid = msg.task_id || pl.task_id;
    const d = tid ? scene.desks.find((x) => x.task_id === tid) : null;
    if (!d) { scheduleKpiRefresh(); return; }
    const prevRoom = d.room_id, prevPos = { ...d.avatar.position };
    if (pl.stage) {
      d.stage = String(pl.stage);
      const sk = d.stage.toLowerCase();
      const nextRoom = stageRoom[sk] || LEGACY_ROOM[sk];
      if (nextRoom && nextRoom !== prevRoom) {
        const rm = scene.rooms.find((r) => r.id === nextRoom);
        if (rm) {
          d.room_id = nextRoom;
          d.position = { x: rm.center.x, y: 0, z: rm.center.z };
          sceneCtrl.startWalk(d.task_id, findCorridorRoute(scene, prevRoom, nextRoom, prevPos, d.position));
        }
      }
    }
    const st = String(pl.state || pl.to_state || d.state).toLowerCase();
    const [lbl, col, anim] = STATE_MAP[st] || [st, "#64748b", false];
    d.state = st; d.status_label = lbl; d.avatar.pose = scene.frozen ? "frozen" : st;
    d.avatar.color = scene.frozen ? "#64748b" : col; d.avatar.animated = !scene.frozen && anim;
    d.label.text = `${d.task_id} · ${lbl}`;
    const stNode = (scene.stages || []).find((x) => x.id === d.stage.toLowerCase());
    if (stNode) { stNode.state = st; stNode.color = scene.frozen ? "#64748b" : col; }
    for (const m of scene.missions || []) {
      if ((m.stages || []).includes(d.stage.toLowerCase())) {
        m.status = (st === "failed" || st === "input_required") ? "blocked"
          : (anim ? "active" : (st === "succeeded" ? "complete" : m.status));
        m.color = scene.frozen ? "#64748b" : col;
      }
    }
    if (pl.blast_radius && HALO_MAP[pl.blast_radius]) {
      const [rad, hcol] = HALO_MAP[pl.blast_radius];
      d.blast_radius = pl.blast_radius;
      d.blast_halo = { severity: pl.blast_radius, radius: rad, color: hcol, visible: rad > 0 };
    }
    if (typeof msg.seq === "number") d.last_event_seq = msg.seq;
    hud.renderMirrorRows(); scheduleKpiRefresh(); sceneCtrl.syncLoop();
  }

  // Camera buttons + keyboard shortcuts (1-4 cameras, r reset, m semantic, t theme, Escape close)
  const camButtons = [...document.querySelectorAll("[data-camera-mode]")];
  function selectCamera(mode) {
    sceneCtrl.setCameraMode(mode);
    camButtons.forEach((b) => b.setAttribute("aria-pressed", b.dataset.cameraMode === mode ? "true" : "false"));
  }
  camButtons.forEach((btn) => btn.addEventListener("click", () => selectCamera(btn.dataset.cameraMode || "overview")));
  resetBtn?.addEventListener("click", () => sceneCtrl.resetCamera());

  document.addEventListener("keydown", (e) => {
    if (e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey) return;
    const tag = e.target?.tagName;
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || e.target?.isContentEditable) {
      if (e.key === "Escape") hud.closeInspector();
      return;
    }
    const camMap = { "1": "overview", "2": "follow", "3": "cinema", "4": "top-down" };
    if (camMap[e.key]) selectCamera(camMap[e.key]);
    else if (e.key === "r" || e.key === "R") sceneCtrl.resetCamera();
    else if (e.key === "m" || e.key === "M") hud.toggleSemantic();
    else if (e.key === "t" || e.key === "T") applyTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light");
    else if (e.key === "Escape") {
      hud.closeInspector();
      $("glb-attr-modal")?.close?.();
    }
  });

  document.addEventListener("visibilitychange", () => sceneCtrl.syncLoop());

  // Preload all available real GLB models in parallel (progressive 1/6 .. 6/6 updates)
  async function loadGlbs() {
    let manifest = scene.glb_manifest || null;
    if (location.host) {
      try {
        const res = await fetch("/api/studio3d/manifest", { credentials: "same-origin" });
        if (res.ok) manifest = await res.json();
      } catch {}
    }
    await loadAllGlbSlots(sceneCtrl.gl, manifest, ({ loaded, total, models }) => {
      hud.updateGlbStatus({ loaded, total, manifest });
      sceneCtrl.setGlbModels(models);
      if (loaded > 0 && modeEl) modeEl.textContent = `WebGL2 GLB (${loaded}/${total})`;
    });
  }

  // Live WebSocket outbox stream with reconnect backoff + No-Fake-Activity freeze on disconnect
  let wsDelay = 1500;
  function connectWs() {
    if (typeof WebSocket === "undefined" || !location.host) return;
    const proto = location.protocol === "https:" ? "wss://" : "ws://";
    const ws = new WebSocket(`${proto}${location.host}${wsPath}`);
    ws.onopen = () => {
      wsDelay = 1500;
      setFrozen(false);
      refreshOverviewKpis();
    };
    ws.onmessage = (ev) => {
      try { applyLiveEvent(JSON.parse(ev.data)); } catch {}
      if (scene.frozen) setFrozen(false);
    };
    ws.onerror = () => setFrozen(true);
    ws.onclose = () => {
      setFrozen(true);
      window.setTimeout(connectWs, wsDelay);
      wsDelay = Math.min(10000, Math.round(wsDelay * 1.6));
    };
  }

  loadGlbs();
  refreshOverviewKpis();
  connectWs();
  sceneCtrl.syncLoop();
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", boot, { once: true });
} else {
  boot();
}
