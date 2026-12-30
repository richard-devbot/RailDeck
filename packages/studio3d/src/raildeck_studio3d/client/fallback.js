// Offline WebGL2 cutaway + 2D isometric fallback renderer + HTTP ESM boot watchdog.
window.__rdkStudio3dBootFallback = function (opts = {}) {
if (window.__STUDIO3D_FALLBACK_ACTIVE__) return;
window.__STUDIO3D_FALLBACK_ACTIVE__ = true;
(() => {
  const $ = (id) => document.getElementById(id), docEl = document.documentElement;
  const scene = JSON.parse($("studio3d-scene").textContent);
  const wsPath = JSON.parse($("studio3d-ws-path").textContent);
  const mirror = $("semantic-studio"), banner = $("freeze-banner"), stage = $("studio3d-stage");
  const modeEl = $("renderer-mode"), seqEl = $("studio3d-seq"), rowsEl = $("studio3d-desk-rows");
  const mStrip = $("studio3d-missions"), hList = $("studio3d-humans");
  const sList = $("studio3d-shackles"), canvas = $("studio3d-canvas");
  const labelCanvas = $("studio3d-labels"), labelCtx = labelCanvas.getContext("2d");
  const drawer = $("desk-inspector"), dTitle = $("inspector-title");
  const dBody = $("inspector-body"), dLinks = $("inspector-links");
  const tBtn = $("studio3d-theme-toggle"), rBtn = $("studio3d-reset-view"), TH = "rdk_theme";
  const PRESETS = {
    overview: { yaw: 0.785, pitch: 0.56, zoom: 1.0, panX: 0, panZ: 0 },
    follow: { yaw: 0.785, pitch: 0.54, zoom: 1.45, panX: 0, panZ: 0 },
    cinema: { yaw: 0.58, pitch: 0.44, zoom: 1.2, panX: 0, panZ: 0.6 },
    "top-down": { yaw: 0.0, pitch: 1.46, zoom: 0.96, panX: 0, panZ: 0 },
  };
  const ST_MAP = {
    queued: ["Queued", "#94a6be", false], leased: ["Working", "#38bdf8", true],
    running: ["Working", "#38bdf8", true], validating: ["Verifying", "#2dd4bf", true],
    input_required: ["Needs Manager", "#fbbf24", false], succeeded: ["Complete", "#34d399", false],
    failed: ["Breaker Tripped", "#f87171", false], cancelled: ["Cancelled", "#94a6be", false],
  };
  const HL_MAP = { none: [0, "#34d399"], low: [1.1, "#38bdf8"], medium: [1.6, "#fbbf24"],
    high: [2.2, "#fb7185"], critical: [2.8, "#f87171"] };
  const STAGE_ROOM = Object.fromEntries((scene.stages || []).map((s) => [s.id, s.home_room]));
  const walks = new Map();
  let cameraMode = "overview", animHandle = 0, pulse = 0, selTask = null, selRoom = null;
  let cam = { ...PRESETS.overview };
  const isLight = () => docEl.dataset.theme === "light";
  function applyTheme(t) {
    const v = t === "light" ? "light" : "dark"; docEl.dataset.theme = v;
    try { window.localStorage.setItem(TH, v); } catch {}
    try { window.sessionStorage.setItem(TH, v); } catch {}
    if (tBtn) { tBtn.textContent = v === "light" ? "Dark" : "Light";
      tBtn.setAttribute("aria-pressed", v === "light" ? "true" : "false"); }
    if (typeof renderFrame === "function") renderFrame();
  }
  function cullLabels(items) {
    const kept = [];
    for (const i of [...items].sort((a, b) => b.priority - a.priority)) {
      const hit = kept.some((k) =>
        i.x < k.x + k.w && i.x + i.w > k.x && i.y < k.y + k.h && i.y + i.h > k.y);
      if (!hit) kept.push(i);
    }
    return kept;
  }
  const hexRgba = (hex, a) => {
    const c = (hex || "#64748b").replace("#", ""), n = parseInt(c.length === 6 ? c : "64748b", 16);
    return [((n >> 16) & 255) / 255, ((n >> 8) & 255) / 255, (n & 255) / 255, a];
  };
  function camTarget() {
    let cx = scene.floor.width * 0.5, cz = scene.floor.depth * 0.5;
    if (cameraMode === "follow") {
      const d = scene.desks.find((x) => x.task_id === selTask)
        || scene.desks.find((x) => x.avatar.animated) || scene.desks[0];
      if (d) { cx = d.avatar.position.x; cz = d.avatar.position.z; }
    }
    return { cx: cx + cam.panX, cz: cz + cam.panZ, zoom: cam.zoom,
      cosY: Math.cos(cam.yaw), sinY: Math.sin(cam.yaw),
      sinP: Math.sin(cam.pitch), cosP: Math.cos(cam.pitch) };
  }
  function isoProject(x, y, z, w, h) {
    const t = camTarget(), sc = Math.min(w / 46, h / 30) * t.zoom, dx = x - t.cx, dz = z - t.cz;
    const rx = dx * t.cosY - dz * t.sinY, rz = dx * t.sinY + dz * t.cosY;
    return [w * 0.5 + rx * sc, h * 0.52 + rz * t.sinP * sc - y * t.cosP * sc * 1.15, sc, rz];
  }
  function pushBox(arr, [x, y, z, w, h, d], col) {
    const q = (pts, c) => { for (const i of [0, 1, 2, 0, 2, 3]) arr.push(...pts[i], ...c); };
    const s = (f) => col.map((v, i) => (i < 3 ? Math.min(1, v * f) : v));
    q([[x, y + h, z], [x + w, y + h, z], [x + w, y + h, z + d], [x, y + h, z + d]], s(1.14));
    q([[x, y, z + d], [x + w, y, z + d], [x + w, y + h, z + d], [x, y + h, z + d]], s(0.8));
    q([[x + w, y, z], [x + w, y, z + d], [x + w, y + h, z + d], [x + w, y + h, z]], s(0.9));
    q([[x, y, z], [x + w, y, z], [x + w, y + h, z], [x, y + h, z]], s(0.8));
    q([[x, y, z], [x, y, z + d], [x, y + h, z + d], [x, y + h, z]], s(0.9));
  }
  function buildGeometry() {
    const v = [], fl = scene.floor, lt = isLight();
    pushBox(v, [0, -0.35, 0, fl.width, 0.35, fl.depth],
      lt ? [0.95, 0.97, 0.99, 1] : [0.07, 0.11, 0.18, 1]);
    const grid = lt ? [0.8, 0.85, 0.92, 0.65] : [0.14, 0.21, 0.33, 0.55];
    const corr = lt ? [0.68, 0.77, 0.88, 0.6] : [0.2, 0.3, 0.45, 0.55];
    for (let gx = 4; gx < fl.width; gx += 4) pushBox(v, [gx, 0.005, 0, 0.05, 0.01, fl.depth], grid);
    for (let gz = 4; gz < fl.depth; gz += 4) pushBox(v, [0, 0.005, gz, fl.width, 0.01, 0.05], grid);
    for (const c of scene.corridors || []) {
      const wps = c.waypoints || [];
      for (let i = 0; i < wps.length - 1; i++) {
        const a = wps[i], b = wps[i + 1];
        pushBox(v, [Math.min(a.x, b.x) - 0.18, 0.02, Math.min(a.z, b.z) - 0.18,
          Math.abs(b.x - a.x) + 0.36, 0.02, Math.abs(b.z - a.z) + 0.36], corr);
      }
    }
    for (const r of scene.rooms) {
      const b = r.bounds, sel = selRoom === r.id, wh = r.wing === "spine" ? 0.55 : 2.1;
      const wall = hexRgba(r.color, sel ? 0.46 : (r.glass_partition ? 0.22 : 0.32));
      const rail = hexRgba(r.color, sel ? 0.9 : 0.62);
      pushBox(v, [b.x, 0.015, b.z, b.w, 0.06, b.d], hexRgba(r.color, lt ? 0.12 : 0.16));
      pushBox(v, [b.x, 0.07, b.z, b.w, wh, 0.1], wall);
      pushBox(v, [b.x, 0.07, b.z, 0.1, wh, b.d], wall);
      pushBox(v, [b.x, 0.07 + wh, b.z, b.w, 0.08, 0.12], rail);
      pushBox(v, [b.x, 0.07 + wh, b.z, 0.12, 0.08, b.d], rail);
    }
    const tblCol = lt ? [0.74, 0.56, 0.38, 1] : [0.46, 0.33, 0.22, 1];
    pushBox(v, [13.9, 0.08, 2.6, 3.2, 0.68, 1.4], tblCol);
    for (const st of scene.stages || []) {
      pushBox(v, [st.position.x - 0.55, 0.08, st.position.z - 0.45, 1.1, 0.38, 0.9],
        hexRgba(st.color, 0.82));
    }
    for (const m of scene.missions || []) {
      pushBox(v, [m.position.x - 0.65, 0.95, m.position.z - 0.12, 1.3, 0.85, 0.14],
        hexRgba(m.color, 0.9));
    }
    const ps = !scene.frozen && scene.connected ? (1 + Math.sin(pulse * 2.2) * 0.12) : 1.0;
    for (const d of scene.desks) {
      const p = d.position, ap = d.avatar.position, isSel = selTask === d.task_id;
      const lift = (d.avatar.animated || walks.has(d.task_id)) && !scene.frozen
        ? Math.sin(pulse * 2.5) * 0.14 : 0;
      const dc = isSel ? [0.22, 0.56, 0.88, 1]
        : (lt ? [0.76, 0.82, 0.9, 1] : [0.16, 0.24, 0.38, 1]);
      pushBox(v, [p.x - 0.85, 0.08, p.z - 0.5, 1.7, 0.65, 1.0], dc);
      pushBox(v, [p.x - 0.4, 0.73, p.z - 0.32, 0.8, 0.38, 0.1], hexRgba(d.avatar.color, 0.85));
      pushBox(v, [ap.x - 0.32, 0.78 + lift, ap.z - 0.32, 0.64, 1.0, 0.64],
        hexRgba(d.avatar.color, 0.95));
      if (d.blast_halo.visible) {
        const rad = d.blast_halo.radius * ps;
        pushBox(v, [p.x - rad, 0.04, p.z - rad, rad * 2, 0.04, rad * 2],
          hexRgba(d.blast_halo.color, 0.24));
      }
    }
    for (const h of scene.human_approvers || []) {
      const hp = h.position;
      pushBox(v, [hp.x - 0.34, 0.55, hp.z - 0.34, 0.68, 1.05, 0.68], hexRgba(h.color, 0.96));
    }
    for (const s of scene.shackles || []) pushBox(v, [s.position.x - 0.32, 0.9, s.position.z - 0.32,
      0.64, 0.85, 0.64], hexRgba(s.color, 0.95));
    return new Float32Array(v);
  }
  function initWebGL2() {
    const gl = canvas.getContext("webgl2", { antialias: true, alpha: false }); if (!gl) return null;
    const vsSrc = `#version 300 es
      in vec3 a_pos; in vec4 a_col;
      uniform vec2 u_res; uniform vec3 u_cam; uniform vec4 u_rot; uniform float u_frozen;
      out vec4 v_col;
      void main() {
        float sc = min(u_res.x / 46.0, u_res.y / 30.0) * u_cam.z;
        float dx = a_pos.x - u_cam.x; float dz = a_pos.z - u_cam.y;
        float rx = dx * u_rot.x - dz * u_rot.y; float rz = dx * u_rot.y + dz * u_rot.x;
        float sx = u_res.x * 0.5 + rx * sc;
        float sy = u_res.y * 0.52 + rz * u_rot.z * sc - a_pos.y * u_rot.w * sc * 1.15;
        vec2 clip = (vec2(sx, sy) / u_res) * 2.0 - 1.0;
        gl_Position = vec4(clip.x, -clip.y, clamp(rz / 64.0 - a_pos.y * 0.015, -0.95, 0.95), 1.0);
        float lum = dot(a_col.rgb, vec3(0.299, 0.587, 0.114));
        v_col = vec4(mix(a_col.rgb, vec3(lum), u_frozen * 0.85), a_col.a);
      }`;
    const fsSrc = `#version 300 es
      precision mediump float; in vec4 v_col; out vec4 outColor; void main() { outColor = v_col; }`;
    const mk = (t, s) => {
      const sh = gl.createShader(t); gl.shaderSource(sh, s); gl.compileShader(sh);
      return gl.getShaderParameter(sh, gl.COMPILE_STATUS) ? sh : null;
    };
    const vs = mk(gl.VERTEX_SHADER, vsSrc), fs = mk(gl.FRAGMENT_SHADER, fsSrc);
    if (!vs || !fs) return null;
    const prog = gl.createProgram();
    gl.attachShader(prog, vs); gl.attachShader(prog, fs); gl.linkProgram(prog);
    return gl.getProgramParameter(prog, gl.LINK_STATUS)
      ? { gl, prog, buf: gl.createBuffer() } : null;
  }
  function renderWebGL2({ gl, prog, buf }) {
    const data = buildGeometry(), t = camTarget();
    gl.viewport(0, 0, canvas.width, canvas.height);
    if (isLight()) gl.clearColor(0.92, 0.94, 0.97, 1); else gl.clearColor(0.03, 0.05, 0.1, 1);
    gl.enable(gl.DEPTH_TEST); gl.enable(gl.BLEND);
    gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);
    gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT); gl.useProgram(prog);
    gl.uniform2f(gl.getUniformLocation(prog, "u_res"), canvas.width, canvas.height);
    gl.uniform3f(gl.getUniformLocation(prog, "u_cam"), t.cx, t.cz, t.zoom);
    gl.uniform4f(gl.getUniformLocation(prog, "u_rot"), t.cosY, t.sinY, t.sinP, t.cosP);
    gl.uniform1f(gl.getUniformLocation(prog, "u_frozen"), scene.frozen ? 1 : 0);
    gl.bindBuffer(gl.ARRAY_BUFFER, buf); gl.bufferData(gl.ARRAY_BUFFER, data, gl.DYNAMIC_DRAW);
    const aP = gl.getAttribLocation(prog, "a_pos"), aC = gl.getAttribLocation(prog, "a_col");
    gl.enableVertexAttribArray(aP); gl.vertexAttribPointer(aP, 3, gl.FLOAT, false, 28, 0);
    gl.enableVertexAttribArray(aC); gl.vertexAttribPointer(aC, 4, gl.FLOAT, false, 28, 12);
    gl.drawArrays(gl.TRIANGLES, 0, data.length / 7);
  }
  function render2DIsometric(ctx) {
    const w = canvas.width, h = canvas.height, fl = scene.floor, lt = isLight();
    ctx.fillStyle = lt ? "#eaf0f7" : "#070d19"; ctx.fillRect(0, 0, w, h);
    const poly = (pts, fill, stroke, lw = 1) => {
      ctx.beginPath();
      pts.forEach(([x, y, z], i) => {
        const [sx, sy] = isoProject(x, y, z, w, h);
        if (i === 0) ctx.moveTo(sx, sy); else ctx.lineTo(sx, sy);
      });
      ctx.closePath();
      if (fill) { ctx.fillStyle = fill; ctx.fill(); }
      if (stroke) { ctx.strokeStyle = stroke; ctx.lineWidth = lw; ctx.stroke(); }
    };
    poly([[0, 0, 0], [fl.width, 0, 0], [fl.width, 0, fl.depth], [0, 0, fl.depth]],
      lt ? "#fff" : "#10192b", lt ? "#cbd5e1" : "#223149", 1.5);
    ctx.strokeStyle = lt ? "rgba(71,85,105,.45)" : "rgba(100,116,139,.5)";
    ctx.lineWidth = 2; ctx.setLineDash([5, 4]);
    for (const c of scene.corridors || []) {
      const wps = c.waypoints || []; if (wps.length < 2) continue; ctx.beginPath();
      wps.forEach((p, i) => { const [sx, sy] = isoProject(p.x, 0.05, p.z, w, h);
        if (i === 0) ctx.moveTo(sx, sy); else ctx.lineTo(sx, sy); });
      ctx.stroke();
    }
    ctx.setLineDash([]);
    for (const r of scene.rooms) {
      const b = r.bounds;
      poly([[b.x, 0, b.z], [b.x + b.w, 0, b.z], [b.x + b.w, 0, b.z + b.d], [b.x, 0, b.z + b.d]],
        lt ? "rgba(3,105,161,.06)" : "rgba(56,189,248,.08)",
        scene.frozen ? "#64748b" : r.color, selRoom === r.id ? 2.4 : 1.3);
    }
    for (const st of scene.stages || []) {
      const [sx, sy] = isoProject(st.position.x, 0.35, st.position.z, w, h);
      ctx.fillStyle = scene.frozen ? "#64748b" : st.color; ctx.fillRect(sx - 5, sy - 4, 10, 8);
    }
    for (const m of scene.missions || []) {
      const [sx, sy] = isoProject(m.position.x, m.position.y, m.position.z, w, h);
      ctx.fillStyle = scene.frozen ? "#64748b" : m.color; ctx.fillRect(sx - 8, sy - 6, 16, 10);
    }
    const ps = !scene.frozen && scene.connected ? (1 + Math.sin(pulse * 2.2) * 0.12) : 1.0;
    for (const d of scene.desks) {
      const lift = (d.avatar.animated || walks.has(d.task_id)) && !scene.frozen
        ? Math.sin(pulse * 2.5) * 0.14 : 0;
      const [sx, sy, sc] = isoProject(d.avatar.position.x, 0.8 + lift, d.avatar.position.z, w, h);
      if (d.blast_halo.visible) {
        const rx = d.blast_halo.radius * sc * 0.72 * ps;
        ctx.beginPath(); ctx.ellipse(sx, sy + 7, rx, rx * 0.5, 0, 0, Math.PI * 2);
        ctx.strokeStyle = scene.frozen ? "#64748b" : d.blast_halo.color; ctx.stroke();
      }
      ctx.fillStyle = scene.frozen ? "#64748b" : d.avatar.color;
      ctx.fillRect(sx - 8, sy - 13, 16, 16);
      if (selTask === d.task_id) {
        ctx.strokeStyle = lt ? "#0369a1" : "#fff"; ctx.strokeRect(sx - 11, sy - 16, 22, 22);
      }
    }
    for (const hm of scene.human_approvers || []) {
      const [sx, sy] = isoProject(hm.position.x, 1.0, hm.position.z, w, h);
      ctx.beginPath(); ctx.arc(sx, sy - 6, 7, 0, Math.PI * 2);
      ctx.fillStyle = scene.frozen ? "#64748b" : hm.color; ctx.fill();
    }
    for (const s of scene.shackles || []) {
      const [sx, sy] = isoProject(s.position.x, s.position.y, s.position.z, w, h);
      ctx.fillStyle = scene.frozen ? "#64748b" : s.color; ctx.fillRect(sx - 6, sy - 6, 12, 12);
    }
  }
  function drawLabels() {
    const w = labelCanvas.width, h = labelCanvas.height, list = [], lt = isLight();
    labelCtx.clearRect(0, 0, w, h); labelCtx.font = "600 11px system-ui,sans-serif";
    const add = (x, y, z, text, priority, color) => {
      const [sx, sy] = isoProject(x, y, z, w, h), tw = labelCtx.measureText(text).width + 14;
      list.push({ x: sx - tw / 2, y: sy - 10, w: tw, h: 19, text, priority, color });
    };
    scene.rooms.forEach((r) =>
      add(r.center.x, 2.35, r.center.z, r.name, r.label_priority, r.color));
    (scene.missions || []).forEach((m) =>
      add(m.position.x, 2.2, m.position.z, "M" + m.code, 42, m.color));
    scene.desks.forEach((d) =>
      add(d.avatar.position.x, 2.45, d.avatar.position.z, d.label.text, d.label.priority,
        d.avatar.color));
    (scene.human_approvers || []).forEach((hm) =>
      add(hm.position.x, 2.3, hm.position.z, hm.label, 96, hm.color));
    (scene.shackles || []).forEach((s) =>
      add(s.position.x, 2.65, s.position.z, s.label.text, s.label.priority, s.color));
    for (const l of cullLabels(list)) {
      labelCtx.fillStyle = lt ? "rgba(255,255,255,.92)" : "rgba(11,18,32,.88)";
      labelCtx.fillRect(l.x, l.y, l.w, l.h);
      labelCtx.strokeStyle = scene.frozen ? "#64748b" : l.color;
      labelCtx.strokeRect(l.x, l.y, l.w, l.h);
      labelCtx.fillStyle = lt ? "#0f172a" : "#e6edf7"; labelCtx.fillText(l.text, l.x + 7, l.y + 13);
    }
  }
function findCorridorRoute(fromRoom, toRoom, fromPos, toPos) {
    const cp = scene.corridor_paths || {}, nodes = cp.nodes || {}, doors = cp.room_doors || {};
    const start = doors[fromRoom], goal = doors[toRoom];
    if (!start || !goal || !nodes[start] || !nodes[goal]) return [];
    const adj = {};
    for (const [a, b] of cp.edges || []) { (adj[a] ||= []).push(b); (adj[b] ||= []).push(a); }
    const q = [[start]], seen = new Set([start]);
    let ids = start === goal ? [start] : [];
    while (q.length && !ids.length) {
      const path = q.shift(), cur = path[path.length - 1];
      for (const nxt of (adj[cur] || []).sort()) {
        if (seen.has(nxt)) continue;
        const cand = [...path, nxt];
        if (nxt === goal) { ids = cand; break; }
        seen.add(nxt); q.push(cand);
      }
    }
    const pts = ids.map((id) => ({ x: nodes[id].x, z: nodes[id].z }));
    if (fromPos) pts.unshift({ x: fromPos.x, z: fromPos.z });
    if (toPos) pts.push({ x: toPos.x, z: toPos.z });
    return pts;
  }
  function startWalk(taskId, waypoints) {
    if (scene.frozen || !scene.connected || !waypoints || waypoints.length < 2) return;
    walks.set(taskId, { waypoints, seg: 0, t: 0 });
  }
  function advanceWalks() {
    if (scene.frozen || !scene.connected) return;
    for (const [tid, w] of walks.entries()) {
      const d = scene.desks.find((x) => x.task_id === tid);
      if (!d || w.seg >= w.waypoints.length - 1) { walks.delete(tid); continue; }
      const a = w.waypoints[w.seg], b = w.waypoints[w.seg + 1];
      const dist = Math.max(0.1, Math.hypot(b.x - a.x, b.z - a.z));
      w.t += 0.22 / dist;
      if (w.t >= 1) { w.seg += 1; w.t = 0; }
      const cur = w.waypoints[Math.min(w.seg, w.waypoints.length - 1)];
      const nxt = w.waypoints[Math.min(w.seg + 1, w.waypoints.length - 1)];
      d.avatar.position.x = +(cur.x + (nxt.x - cur.x) * w.t).toFixed(2);
      d.avatar.position.z = +(cur.z + (nxt.z - cur.z) * w.t).toFixed(2);
      if (w.seg >= w.waypoints.length - 1) {
        d.avatar.position.x = d.position.x; d.avatar.position.z = +(d.position.z + 0.55).toFixed(2);
        walks.delete(tid);
      }
    }
  }
  const clr = (el) => { while (el && el.firstChild) el.removeChild(el.firstChild); };
  const lnk = (p, h, t) => { const a = document.createElement("a"); a.className = "btn-link";
    a.href = h; a.textContent = t; p.appendChild(a); };
  const runQ = () => (scene.run_id && scene.run_id !== "none"
    ? "?run_id=" + encodeURIComponent(scene.run_id) : "");
  function openDeskInspector(desk) {
    if (!drawer || !desk) return;
    selTask = desk.task_id; selRoom = desk.room_id; dTitle.textContent = desk.task_id;
    clr(dBody); clr(dLinks); const dl = document.createElement("dl");
    for (const [k, v] of [["Title", desk.title || desk.task_id], ["Role", desk.role],
      ["Stage", desk.stage], ["Room", desk.room_id], ["Status", desk.status_label],
      ["Attempts", desk.active_attempt], ["Blast", desk.blast_radius],
      ["Last Seq", desk.last_event_seq]]) {
      const dt = document.createElement("dt"), dd = document.createElement("dd");
      dt.textContent = k; dd.className = "mono"; dd.textContent = String(v);
      dl.appendChild(dt); dl.appendChild(dd);
    }
    dBody.appendChild(dl); const q = runQ();
    lnk(dLinks, "/" + q, "Steer in Deck"); lnk(dLinks, "/workspace" + q, "Workspace");
    lnk(dLinks, "/timeline" + q, "Time-Travel");
    drawer.hidden = false; renderFrame();
  }
  function openRoomInspector(room) {
    if (!drawer || !room) return;
    selTask = null; selRoom = room.id; dTitle.textContent = room.name; clr(dBody); clr(dLinks);
    const desks = scene.desks.filter((d) => d.room_id === room.id);
    const p = document.createElement("p"); p.className = "meta";
    p.textContent = "Room: " + room.id + " · Desks: " + desks.length
      + (room.read_only ? " · Read-Only" : "");
    dBody.appendChild(p);
    if (desks.length) {
      const ul = document.createElement("ul"); ul.className = "drawer-list";
      for (const d of desks) {
        const li = document.createElement("li"), b = document.createElement("button");
        b.type = "button"; b.textContent = d.task_id + " (" + d.status_label + ")";
        b.onclick = () => openDeskInspector(d); li.appendChild(b); ul.appendChild(li);
      }
      dBody.appendChild(ul);
    }
    lnk(dLinks, "/" + runQ(), "Command Deck"); drawer.hidden = false; renderFrame();
  }
  function openMissionInspector(m) {
    if (!drawer || !m) return;
    selTask = null; selRoom = "builder_bullpen"; dTitle.textContent = "Mission " + m.code;
    clr(dBody); clr(dLinks); const dl = document.createElement("dl");
    for (const [k, v] of [["ID", m.id], ["Title", m.title], ["Status", m.status],
      ["Stages", (m.stages || []).join(", ")]]) {
      const dt = document.createElement("dt"), dd = document.createElement("dd");
      dt.textContent = k; dd.className = "mono"; dd.textContent = String(v);
      dl.appendChild(dt); dl.appendChild(dd);
    }
    dBody.appendChild(dl); lnk(dLinks, "/" + runQ(), "Command Deck"); drawer.hidden = false;
  }
  function renderMirrorRows() {
    if (!rowsEl) return; clr(rowsEl);
    if (!scene.desks.length) {
      const tr = document.createElement("tr"), td = document.createElement("td");
      td.colSpan = 6; td.textContent = "No active desks projected.";
      tr.appendChild(td); rowsEl.appendChild(tr);
    } else {
      for (const d of scene.desks) {
        const tr = document.createElement("tr"); tr.dataset.taskId = d.task_id;
        for (const v of [d.task_id, d.role, d.room_id, d.status_label, d.blast_radius,
          d.last_event_seq]) {
          const td = document.createElement("td"); td.textContent = String(v); tr.appendChild(td);
        }
        tr.onclick = () => openDeskInspector(d); rowsEl.appendChild(tr);
      }
    }
    if (mStrip) {
      clr(mStrip);
      for (const m of scene.missions || []) {
        const b = document.createElement("button"); b.type = "button"; b.className = "m-chip";
        b.dataset.missionId = m.id; b.dataset.status = m.status;
        b.textContent = m.code + " · " + m.title; b.onclick = () => openMissionInspector(m);
        mStrip.appendChild(b);
      }
    }
    if (hList) {
      clr(hList);
      for (const hm of scene.human_approvers || []) {
        const li = document.createElement("li"); li.textContent = hm.label + " (Orchestrator HQ)";
        hList.appendChild(li);
      }
      hList.hidden = !(scene.human_approvers && scene.human_approvers.length);
    }
    if (sList) {
      clr(sList);
      for (const s of scene.shackles || []) {
        const li = document.createElement("li");
        li.textContent = "Locked Gate: " + s.gate_id + " (" + s.room_id + ")";
        sList.appendChild(li);
      }
      sList.hidden = !(scene.shackles && scene.shackles.length);
    }
  }
  function applyLiveEvent(msg) {
    if (!msg || typeof msg !== "object") return;
    if (typeof msg.seq === "number") {
      scene.last_outbox_seq = msg.seq; if (seqEl) seqEl.textContent = "Seq: " + msg.seq;
    }
    const pl = msg.payload || {}, et = String(msg.event_type || "");
    if (et === "approval.input_required" && pl.gate_id) {
      const gid = String(pl.gate_id);
      if (!(scene.shackles || []).some((s) => s.gate_id === gid)) {
        scene.shackles.push({ gate_id: gid, room_id: "governance", locked: true,
          position: { x: 25.0, y: 1.8, z: 6.5 }, color: "#f59e0b",
          label: { text: "Gate " + gid, priority: 95 } });
        scene.human_approvers.push({ id: "human-approver-" + (scene.human_approvers.length + 1),
          gate_id: gid, kind: "approval_gate", room_id: "orchestrator_hq",
          label: "Human Approver · " + gid, position: { x: 15.5, y: 0.65, z: 2.3 },
          color: "#f59e0b", animated: false, frozen: scene.frozen, glb_slot: "human-approver" });
      }
      renderMirrorRows(); syncLoop(); return;
    }
    if (et === "approval.recorded" && pl.gate_id) {
      const gid = String(pl.gate_id);
      scene.shackles = (scene.shackles || []).filter((s) => s.gate_id !== gid);
      scene.human_approvers = (scene.human_approvers || []).filter((h) => h.gate_id !== gid);
      renderMirrorRows(); syncLoop(); return;
    }
    const tid = msg.task_id || pl.task_id;
    const d = tid ? scene.desks.find((x) => x.task_id === tid) : null;
    if (!d) return;
    const prevRoom = d.room_id, prevPos = { ...d.avatar.position };
    const LEGACY_RM = { plan: "orchestrator_hq", build: "builder_bullpen",
      validate: "validator_lab", govern: "governance", release: "evidence_vault" };
    if (pl.stage) {
      d.stage = String(pl.stage);
      const sk = d.stage.toLowerCase();
      const nextRoom = STAGE_ROOM[sk] || LEGACY_RM[sk];
      if (nextRoom && nextRoom !== prevRoom) {
        const rm = scene.rooms.find((r) => r.id === nextRoom);
        if (rm) {
          d.room_id = nextRoom; d.position = { x: rm.center.x, y: 0, z: rm.center.z };
          startWalk(d.task_id, findCorridorRoute(prevRoom, nextRoom, prevPos, d.position));
        }
      }
    }
    const st = String(pl.state || pl.to_state || d.state).toLowerCase();
    const [lbl, col, anim] = ST_MAP[st] || [st, "#64748b", false];
    d.state = st; d.status_label = lbl; d.avatar.pose = scene.frozen ? "frozen" : st;
    d.avatar.color = scene.frozen ? "#64748b" : col; d.avatar.animated = !scene.frozen && anim;
    d.label.text = d.task_id + " · " + lbl;
    const stNode = (scene.stages || []).find((x) => x.id === d.stage.toLowerCase());
    if (stNode) { stNode.state = st; stNode.color = scene.frozen ? "#64748b" : col; }
    for (const m of scene.missions || []) {
      if ((m.stages || []).includes(d.stage.toLowerCase())) {
        m.status = (st === "failed" || st === "input_required") ? "blocked"
          : (anim ? "active" : (st === "succeeded" ? "complete" : m.status));
        m.color = scene.frozen ? "#64748b" : col;
      }
    }
    if (pl.blast_radius && HL_MAP[pl.blast_radius]) {
      const [rad, hcol] = HL_MAP[pl.blast_radius]; d.blast_radius = pl.blast_radius;
      d.blast_halo = { severity: pl.blast_radius, radius: rad, color: hcol, visible: rad > 0 };
    }
    if (typeof msg.seq === "number") d.last_event_seq = msg.seq;
    renderMirrorRows();
    if (selTask === d.task_id && drawer && !drawer.hidden) openDeskInspector(d);
    syncLoop();
  }
  const glCtx = initWebGL2(), ctx2d = glCtx ? null : canvas.getContext("2d");
  const reasonNote = opts && opts.reason ? " — " + String(opts.reason) : "";
  if (modeEl) modeEl.textContent = (glCtx ? "WebGL2 Cutaway" : "2D Isometric Fallback") + reasonNote;
  if (mirror && opts && opts.reason) mirror.dataset.collapsed = "false";
  const renderFrame = () => {
    if (glCtx) renderWebGL2(glCtx); else if (ctx2d) render2DIsometric(ctx2d); drawLabels();
  };
  const liveAnim = () => !scene.frozen && scene.connected
    && (walks.size > 0 || scene.desks.some((d) => d.avatar.animated || d.blast_halo.visible));
  function syncLoop() {
    if (animHandle) { cancelAnimationFrame(animHandle); animHandle = 0; }
    renderFrame(); if (!liveAnim()) return;
    const tick = () => {
      if (!liveAnim()) { animHandle = 0; return; }
      pulse += 0.04; advanceWalks(); renderFrame(); animHandle = requestAnimationFrame(tick);
    };
    animHandle = requestAnimationFrame(tick);
  }
  function setFrozen(frozen) {
    scene.frozen = frozen; scene.connected = !frozen;
    mirror.dataset.frozen = stage.dataset.frozen = frozen ? "true" : "false";
    mirror.dataset.connection = frozen ? "disconnected" : "connected";
    banner.hidden = !frozen; syncLoop();
  }
  function hitTest(cx, cy) {
    const r = canvas.getBoundingClientRect(), mx = (cx - r.left) * (canvas.width / r.width);
    const my = (cy - r.top) * (canvas.height / r.height);
    for (const d of scene.desks) {
      const [sx, sy] = isoProject(d.avatar.position.x, 1, d.avatar.position.z,
        canvas.width, canvas.height);
      if (Math.hypot(mx - sx, my - sy) < 26) { openDeskInspector(d); return; }
    }
    let best = null, bd = 72;
    for (const rm of scene.rooms) {
      const [sx, sy] = isoProject(rm.center.x, 0.2, rm.center.z, canvas.width, canvas.height);
      const dist = Math.hypot(mx - sx, my - sy); if (dist < bd) { bd = dist; best = rm; }
    }
    if (best) openRoomInspector(best);
  }
  let drag = null;
  canvas.addEventListener("contextmenu", (e) => e.preventDefault());
  canvas.addEventListener("pointerdown", (e) => {
    drag = { x: e.clientX, y: e.clientY, sx: e.clientX, sy: e.clientY,
      pan: e.shiftKey || e.button === 2 };
    canvas.classList.add("dragging");
  });
  window.addEventListener("pointermove", (e) => {
    if (!drag) return;
    const dx = e.clientX - drag.x, dy = e.clientY - drag.y; drag.x = e.clientX; drag.y = e.clientY;
    if (drag.pan) {
      const s = 0.055 / cam.zoom;
      cam.panX -= (dx * Math.cos(cam.yaw) + dy * Math.sin(cam.yaw)) * s;
      cam.panZ -= (-dx * Math.sin(cam.yaw) + dy * Math.cos(cam.yaw)) * s;
    } else {
      cam.yaw += dx * 0.008;
      cam.pitch = Math.max(0.24, Math.min(1.48, cam.pitch + dy * 0.006));
    }
    renderFrame();
  });
  window.addEventListener("pointerup", (e) => {
    if (!drag) return;
    const mv = Math.hypot(e.clientX - drag.sx, e.clientY - drag.sy);
    drag = null; canvas.classList.remove("dragging"); if (mv < 5) hitTest(e.clientX, e.clientY);
  });
  canvas.addEventListener("wheel", (e) => {
    e.preventDefault();
    cam.zoom = Math.max(0.45, Math.min(3.2, cam.zoom * (e.deltaY > 0 ? 0.92 : 1.09)));
    renderFrame();
  }, { passive: false });
  const btns = document.querySelectorAll("[data-camera-mode]");
  const resetCam = () => { cam = { ...(PRESETS[cameraMode] || PRESETS.overview) }; renderFrame(); };
  btns.forEach((btn) => btn.addEventListener("click", () => {
    cameraMode = btn.dataset.cameraMode || "overview";
    btns.forEach((b) => b.setAttribute("aria-pressed", b === btn ? "true" : "false")); resetCam();
  }));
  if (rBtn) rBtn.onclick = resetCam;
  if ($("inspector-close") && drawer) $("inspector-close").onclick = () => {
    drawer.hidden = true; selTask = null; selRoom = null; renderFrame();
  };
  if (tBtn) tBtn.onclick = () => applyTheme(isLight() ? "dark" : "light");
  try { applyTheme(window.localStorage.getItem(TH) || window.sessionStorage.getItem(TH) || "dark"); } catch { applyTheme("dark"); }
  renderMirrorRows();
  let wsDelay = 1500;
  function connectFallbackWs() {
    if (typeof WebSocket === "undefined" || !location.host) return;
    const ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://")
      + location.host + wsPath);
    ws.onopen = () => { wsDelay = 1500; if (!scene.frozen) setFrozen(false); };
    ws.onerror = () => setFrozen(true);
    ws.onclose = () => {
      setFrozen(true);
      window.setTimeout(connectFallbackWs, wsDelay);
      wsDelay = Math.min(10000, Math.round(wsDelay * 1.6));
    };
    ws.onmessage = (ev) => {
      try { applyLiveEvent(JSON.parse(ev.data)); } catch {} setFrozen(false);
    };
  }
  connectFallbackWs();
  syncLoop();
})();
};
(function wireBootWatchdog() {
  const triggerFallback = (reason) => {
    if (window.__STUDIO3D_BOOTED__ || window.__STUDIO3D_FALLBACK_ACTIVE__) return;
    const mirror = document.getElementById("semantic-studio");
    if (mirror) mirror.dataset.collapsed = "false";
    window.__rdkStudio3dBootFallback({ reason });
  };
  if (location.protocol === "file:" || !location.host) {
    window.__rdkStudio3dBootFallback();
    return;
  }
  const modScript = document.querySelector('script[data-studio3d-modular]');
  if (modScript) {
    modScript.addEventListener("error", () => triggerFallback("3D module load failed"));
  }
  window.addEventListener("load", () => {
    window.setTimeout(() => triggerFallback("3D boot timeout"), 2500);
  }, { once: true });
})();
