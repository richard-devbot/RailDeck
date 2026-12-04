/**
 * Raildeck Studio 3D Client Bootstrap:
 * - Three.js rigged GLB cast loader (zero T-pose) + articulated robot fallback
 * - Dynamic task.created workstation & worker instantiation
 * - Full kernel outbox event routing -> truth-bound company choreography
 * - Live WebSocket stream with No-Fake-Activity freeze on disconnect
 * - Optional dynamic loading of shared OS Action Center (/static/os-drawer.js)
 */
import { loadStudioCast } from './cast-assets.js';
import { createOfficeScene } from './office-scene.js';
import { createHudInspector } from './hud-inspector.js';

const $ = (id) => document.getElementById(id);
const THEME_KEY = 'rdk_theme';

const STATE_MAP = Object.freeze({
  queued: ['Queued', '#64748b', false],
  leased: ['Working', '#38bdf8', true],
  running: ['Working', '#38bdf8', true],
  validating: ['Verifying', '#2dd4bf', true],
  input_required: ['Needs Manager', '#f59e0b', false],
  succeeded: ['Complete', '#34d399', false],
  failed: ['Breaker Tripped', '#ef4444', false],
  cancelled: ['Cancelled', '#6b7280', false],
});

const HALO_MAP = Object.freeze({
  none: [0, '#34d399'],
  low: [1.1, '#38bdf8'],
  medium: [1.6, '#f59e0b'],
  high: [2.2, '#fb7185'],
  critical: [2.8, '#ef4444'],
});

const LEGACY_ROOM = Object.freeze({
  plan: 'orchestrator_hq',
  build: 'builder_bullpen',
  validate: 'validator_lab',
  govern: 'governance',
  release: 'evidence_vault',
});

function readJsonScript(id, fallback) {
  const node = $(id);
  if (!node?.textContent) return fallback;
  try { return JSON.parse(node.textContent); } catch { return fallback; }
}

function allocateSlotPosition(scene, roomId) {
  const room = (scene.rooms || []).find((r) => r.id === roomId) || (scene.rooms || [])[5];
  if (!room) return { x: 15.5, y: 0, z: 18.0 };
  const existing = (scene.desks || []).filter((d) => d.room_id === roomId).length;
  const b = room.bounds;
  const zOffset = roomId === 'builder_bullpen' ? 2.6 : 0.6;
  const cols = roomId === 'builder_bullpen' ? 3 : 2;
  const col = existing % cols;
  const row = Math.floor(existing / cols);
  const px = Number((b.x + (b.w / (cols + 1)) * (col + 1)).toFixed(2));
  const pz = Number(Math.min(b.z + b.d - 1.2, b.z + zOffset + 1.8 + row * 2.8).toFixed(2));
  return { x: px, y: 0, z: pz };
}

function boot() {
  const canvas = $('studio3d-canvas');
  const labelCanvas = $('studio3d-labels');
  const scene = readJsonScript('studio3d-scene', null);
  if (!canvas || !labelCanvas || !scene) return;
  window.__STUDIO3D_BOOTED__ = true;

  const wsPath = readJsonScript('studio3d-ws-path', '/ws/events');
  const mirror = $('semantic-studio');
  const banner = $('freeze-banner');
  const stage = $('studio3d-stage');
  const modeEl = $('renderer-mode');
  const seqEl = $('studio3d-seq');
  const themeBtn = $('studio3d-theme-toggle');
  const resetBtn = $('studio3d-reset-view');
  const stageRoom = Object.fromEntries((scene.stages || []).map((s) => [s.id, s.home_room]));

  // Gracefully attach shared OS drawer if hub-os-frontend ships /static/os-drawer.js.
  if (location.host) {
    import('/static/os-drawer.js').catch(() => null);
  }

  let hud = null;
  const sceneCtrl = createOfficeScene({
    canvas,
    labelCanvas,
    scene,
    onSelect: (hit) => hud?.openInspector(hit),
    onRendererMode: (label) => { if (modeEl) modeEl.textContent = label; },
  });

  function applyTheme(next) {
    const val = next === 'light' ? 'light' : 'dark';
    document.documentElement.dataset.theme = val;
    try { window.sessionStorage.setItem(THEME_KEY, val); } catch {}
    if (themeBtn) {
      themeBtn.textContent = val === 'light' ? 'Dark' : 'Light';
      themeBtn.setAttribute('aria-pressed', String(val === 'light'));
    }
    sceneCtrl.applyTheme(val);
  }
  themeBtn?.addEventListener('click', () => {
    applyTheme(document.documentElement.dataset.theme === 'light' ? 'dark' : 'light');
  });
  try { applyTheme(window.sessionStorage.getItem(THEME_KEY) || 'dark'); } catch { applyTheme('dark'); }

  function setFrozen(frozen) {
    scene.frozen = frozen;
    scene.connected = !frozen;
    if (mirror) {
      mirror.dataset.frozen = frozen ? 'true' : 'false';
      mirror.dataset.connection = frozen ? 'disconnected' : 'connected';
    }
    if (stage) stage.dataset.frozen = frozen ? 'true' : 'false';
    if (banner) banner.hidden = !frozen;
    sceneCtrl.setFrozen(frozen);
    sceneCtrl.syncLoop();
  }

  let kpiTimer = 0;
  async function refreshOverviewKpis() {
    if (!location.host || document.hidden) return;
    const q = scene.run_id && scene.run_id !== 'none' && scene.run_id !== 'unknown-run'
      ? `?run_id=${encodeURIComponent(scene.run_id)}` : '';
    try {
      const r = await fetch(`/api/metrics/overview${q}`, { credentials: 'same-origin' });
      if (r.ok) {
        const data = await r.json();
        if (data?.revision != null) scene.revision = Number(data.revision);
        hud?.updateKpiBar(data);
      }
    } catch {}
  }
  const scheduleKpiRefresh = () => {
    if (kpiTimer) return;
    kpiTimer = window.setTimeout(() => { kpiTimer = 0; refreshOverviewKpis(); }, 450);
  };

  function resolveRoom(stageId, role) {
    const sk = String(stageId || '').toLowerCase();
    if (stageRoom[sk]) return stageRoom[sk];
    if (LEGACY_ROOM[sk]) return LEGACY_ROOM[sk];
    if (role === 'validator' || role === 'redteam') return 'validator_lab';
    if (role === 'adjudicator') return 'governance';
    if (role === 'orchestrator') return 'orchestrator_hq';
    return 'builder_bullpen';
  }

  function ensureDynamicDesk(taskId, payload, seq) {
    let d = (scene.desks || []).find((x) => x.task_id === taskId);
    if (d) return { desk: d, created: false };
    const role = String(payload?.role || 'builder');
    const stageId = String(payload?.stage || '07-code');
    const roomId = resolveRoom(stageId, role);
    const pos = allocateSlotPosition(scene, roomId);
    const st = String(payload?.state || 'queued').toLowerCase();
    const [lbl, col, anim] = STATE_MAP[st] || ['Queued', '#64748b', false];
    d = {
      task_id: taskId,
      title: String(payload?.title || taskId),
      role,
      stage: stageId,
      room_id: roomId,
      state: st,
      status_label: lbl,
      active_attempt: 1,
      blast_radius: String(payload?.blast_radius || 'none'),
      last_event_seq: Number(seq || 0),
      position: pos,
      corridor_route: [],
      avatar: {
        id: `avatar-${taskId}`,
        position: { x: pos.x, y: 1.15, z: pos.z + 0.55 },
        pose: st,
        color: col,
        animated: anim,
        glb_slot: roomId === 'skills_library' ? 'librarian' : 'worker',
      },
      blast_halo: { severity: 'none', radius: 0, color: '#34d399', visible: false },
      label: { text: `${taskId} · ${lbl}`, priority: 65, room_id: roomId },
    };
    scene.desks.push(d);
    sceneCtrl.ensureDesk(d);
    return { desk: d, created: true };
  }

  function applyLiveEvent(rawMsg) {
    if (!rawMsg || typeof rawMsg !== 'object') return;
    const msg = rawMsg.event && typeof rawMsg.event === 'object'
      ? { ...rawMsg.event, ...rawMsg, payload: rawMsg.payload || rawMsg.event.payload || {} }
      : rawMsg;
    if (typeof msg.seq === 'number') {
      scene.last_outbox_seq = msg.seq;
      if (seqEl) seqEl.textContent = `Seq: ${msg.seq}`;
    }
    const pl = msg.payload || {};
    const et = String(msg.event_type || '');

    if (et === 'approval.input_required' && pl.gate_id) {
      const gid = String(pl.gate_id);
      if (!(scene.shackles || []).some((s) => s.gate_id === gid)) {
        scene.shackles.push({
          gate_id: gid, room_id: 'governance', locked: true,
          position: { x: 25.0, y: 1.8, z: 6.5 }, color: '#f59e0b',
          label: { text: `Gate ${gid}`, priority: 95 },
        });
        scene.human_approvers.push({
          id: `human-approver-${scene.human_approvers.length + 1}`, gate_id: gid,
          kind: 'approval_gate', room_id: 'orchestrator_hq', label: `Human Approver · ${gid}`,
          position: { x: 18.25, y: 0.65, z: 3.3 }, color: '#f59e0b',
          animated: false, frozen: scene.frozen, glb_slot: 'human-approver',
        });
      }
      sceneCtrl.animator?.routeOutboxEvent(msg);
      hud?.renderMirrorRows();
      scheduleKpiRefresh();
      return;
    }

    if (et === 'approval.recorded' && pl.gate_id) {
      const gid = String(pl.gate_id);
      scene.shackles = (scene.shackles || []).filter((s) => s.gate_id !== gid);
      scene.human_approvers = (scene.human_approvers || []).filter((h) => h.gate_id !== gid);
      sceneCtrl.animator?.routeOutboxEvent(msg);
      hud?.renderMirrorRows();
      scheduleKpiRefresh();
      return;
    }

    const tid = msg.task_id || pl.task_id;
    if (tid) {
      const { desk: d, created } = ensureDynamicDesk(String(tid), pl, msg.seq);
      const nextSt = String(pl.to || pl.to_state || pl.state || (et === 'task.leased' ? 'leased' : d.state)).toLowerCase();
      const [lbl, col, anim] = STATE_MAP[nextSt] || [nextSt, '#64748b', false];
      d.state = nextSt;
      d.status_label = lbl;
      d.avatar.pose = scene.frozen ? 'frozen' : nextSt;
      d.avatar.color = scene.frozen ? '#64748b' : col;
      d.avatar.animated = !scene.frozen && anim;
      d.label.text = `${d.task_id} · ${lbl}`;
      if (pl.blast_radius && HALO_MAP[pl.blast_radius]) {
        const [rad, hcol] = HALO_MAP[pl.blast_radius];
        d.blast_radius = pl.blast_radius;
        d.blast_halo = { severity: pl.blast_radius, radius: rad, color: hcol, visible: rad > 0 };
      }
      if (typeof msg.seq === 'number') d.last_event_seq = msg.seq;
      const stNode = (scene.stages || []).find((x) => x.id === d.stage.toLowerCase());
      if (stNode) { stNode.state = nextSt; stNode.color = scene.frozen ? '#64748b' : col; }
      for (const m of scene.missions || []) {
        if ((m.stages || []).includes(d.stage.toLowerCase())) {
          m.status = (nextSt === 'failed' || nextSt === 'input_required') ? 'blocked'
            : (anim ? 'active' : (nextSt === 'succeeded' ? 'complete' : m.status));
          m.color = scene.frozen ? '#64748b' : col;
        }
      }
      sceneCtrl.syncDeskVisual(d);
      if (created && et !== 'task.created') {
        sceneCtrl.animator?.startWorkerAction(d.task_id, 'enter');
      }
    }

    sceneCtrl.animator?.routeOutboxEvent(msg);
    hud?.renderMirrorRows();
    scheduleKpiRefresh();
  }

  hud = createHudInspector({ scene, sceneCtrl, onReplayEvent: (ev) => applyLiveEvent(ev) });

  const camButtons = [...document.querySelectorAll('[data-camera-mode]')];
  function selectCamera(mode) {
    sceneCtrl.setCameraMode(mode);
    camButtons.forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.cameraMode === mode)));
  }
  camButtons.forEach((btn) => btn.addEventListener('click', () => selectCamera(btn.dataset.cameraMode || 'overview')));
  resetBtn?.addEventListener('click', () => sceneCtrl.resetCamera());

  document.addEventListener('keydown', (e) => {
    if (e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey) return;
    const tag = e.target?.tagName;
    if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || e.target?.isContentEditable) {
      if (e.key === 'Escape') hud.closeInspector();
      return;
    }
    const camMap = { '1': 'overview', '2': 'follow', '3': 'cinema', '4': 'top-down' };
    if (camMap[e.key]) selectCamera(camMap[e.key]);
    else if (e.key === 'r' || e.key === 'R') sceneCtrl.resetCamera();
    else if (e.key === 'm' || e.key === 'M') hud.toggleSemantic();
    else if (e.key === 'n' || e.key === 'N' || e.key === 'g' || e.key === 'G') hud.openOsDrawer({ section: e.key.toLowerCase() === 'g' ? 'guardrails' : 'decisions' });
    else if (e.key === 't' || e.key === 'T') applyTheme(document.documentElement.dataset.theme === 'light' ? 'dark' : 'light');
    else if (e.key === 'Escape') {
      hud.closeInspector();
      $('glb-attr-modal')?.close?.();
    }
  });

  document.addEventListener('visibilitychange', () => sceneCtrl.syncLoop());

  async function loadCast() {
    let manifest = scene.glb_manifest || null;
    if (location.host) {
      try {
        const res = await fetch('/api/studio3d/manifest', { credentials: 'same-origin' });
        if (res.ok) manifest = await res.json();
      } catch {}
    }
    await loadStudioCast(manifest, ({ loaded, total, cast, done }) => {
      hud.updateGlbStatus({ loaded, total });
      if (done && loaded > 0) sceneCtrl.setCast(cast);
    });
  }

  let wsDelay = 1500;
  function connectWs() {
    if (typeof WebSocket === 'undefined' || !location.host) return;
    const proto = location.protocol === 'https:' ? 'wss://' : 'ws://';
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

  loadCast();
  refreshOverviewKpis();
  connectWs();
  sceneCtrl.syncLoop();
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', boot, { once: true });
} else {
  boot();
}
