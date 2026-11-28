"""Offline CSS and WebGL2/2D cutaway geometry/render helpers for Raildeck Studio 3D."""

from __future__ import annotations

from typing import Final

STYLES: Final[str] = "".join(
    (
        ":root{--bg:#090d14;--surf:#0e141f;--panel:#121926;--p2:#0b111c;--ln:#1f2b3d;",
        "--lh:#2d3f59;--fg:#e8eef7;--mut:#94a6be;--ac:#38bdf8;--wn:#f59e0b;--sb:#070d19;",
        "--fb:#2f1719;--ff:#fecaca;--ok:#34d399}html[data-theme=\"light\"]{--bg:#f4f7fb;",
        "--surf:#fff;--panel:#fff;--p2:#f1f5f9;--ln:#d5dfec;--lh:#a9bdd6;--fg:#0f172a;",
        "--mut:#475569;--ac:#0369a1;--wn:#b45309;--sb:#eaf0f7;--fb:#fee2e2;--ff:#991b1b;",
        "--ok:#047857}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);",
        "font:14px/1.45 system-ui,sans-serif}a{color:var(--ac);text-decoration:none}",
        ".top-nav,.brand,.ws-nav,.bar,.meta,.controls,.drawer-head,.drawer-actions,.chips{",
        "display:flex;flex-wrap:wrap;gap:8px;align-items:center}.top-nav,.bar,.drawer-head{",
        "justify-content:space-between}.top-nav{position:sticky;top:0;z-index:20;",
        "padding:10px 16px;background:var(--surf);border-bottom:1px solid var(--ln)}",
        ".brand h1,.drawer-head h3{margin:0;font-size:15px}.ws-tab,button,.btn-link,.pill{",
        "display:inline-flex;align-items:center;justify-content:center;min-height:26px;",
        "padding:3px 9px;border-radius:7px;font:600 12px system-ui}.ws-tab{color:var(--mut);",
        "border:1px solid #0000}.ws-tab:hover,.ws-tab.active{color:var(--fg);",
        "background:var(--p2)}.ws-tab.active{border-color:var(--lh)}main{max-width:1360px;",
        "margin:0 auto;padding:14px 16px;display:grid;gap:14px}#semantic-studio{",
        "background:var(--panel);border:1px solid var(--ln);border-radius:12px;padding:13px}",
        '#semantic-studio[data-frozen="true"]{border-color:var(--wn);filter:saturate(.25)}',
        ".meta{color:var(--mut);font-size:12px}.pill{background:var(--p2);",
        "border:1px solid var(--ln);border-radius:999px;font-weight:500}.freeze{margin:9px 0 0;",
        "padding:8px 12px;border-radius:8px;background:var(--fb);border:1px solid var(--wn);",
        "color:var(--ff);font-weight:600}button,.btn-link{border:1px solid var(--ln);",
        "background:var(--p2);color:var(--fg);cursor:pointer}button:hover,.btn-link:hover{",
        'border-color:var(--lh)}button[aria-pressed="true"]{border-color:var(--ac);',
        "color:var(--ac)}:focus-visible{outline:2px solid var(--ac);outline-offset:2px}",
        ".table-wrap{overflow-x:auto}table{width:100%;border-collapse:collapse;margin-top:9px;",
        "font-size:12.5px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid ",
        "var(--ln)}th,.drawer dt{color:var(--mut);font-size:12px}tbody tr[data-task-id]{",
        "cursor:pointer}tbody tr[data-task-id]:hover{background:var(--p2)}.chips{margin-top:9px}",
        ".m-chip{padding:3px 8px;border-radius:7px;border:1px solid var(--ln);",
        "background:var(--p2);font-size:11.5px;cursor:pointer}",
        '.m-chip[data-status="active"]{border-color:var(--ac)}',
        '.m-chip[data-status="blocked"]{border-color:var(--wn);color:var(--wn)}',
        '.m-chip[data-status="complete"]{border-color:var(--ok);color:var(--ok)}.stage{',
        "position:relative;border:1px solid var(--ln);border-radius:12px;overflow:hidden;",
        'background:var(--sb);aspect-ratio:16/10;min-height:480px}.stage[data-frozen="true"]{',
        "filter:grayscale(.85) contrast(.9)}canvas{position:absolute;inset:0;width:100%;",
        "height:100%;display:block}#studio3d-canvas{cursor:grab}#studio3d-canvas.dragging{",
        "cursor:grabbing}#studio3d-labels{pointer-events:none}.stage-hint{position:absolute;",
        "left:12px;bottom:10px;z-index:4;padding:4px 9px;border-radius:6px;font-size:11.5px;",
        "background:rgba(9,13,20,.74);color:#cbd5e1;border:1px solid rgba(148,163,184,.25);",
        "pointer-events:none}.drawer{position:absolute;top:12px;right:12px;bottom:12px;",
        "width:304px;max-width:88%;z-index:8;background:var(--panel);",
        "border:1px solid var(--lh);border-radius:10px;padding:13px;display:flex;",
        "flex-direction:column;gap:9px;overflow-y:auto;box-shadow:0 12px 30px rgba(0,0,0,.3)}",
        ".drawer[hidden]{display:none}.drawer-head{border-bottom:1px solid var(--ln);",
        "padding-bottom:7px}.drawer dl{display:grid;grid-template-columns:auto 1fr;",
        "gap:5px 10px;margin:0;font-size:12px}.drawer dd{margin:0;word-break:break-word}",
        ".drawer-actions{margin-top:auto;padding-top:8px;border-top:1px solid var(--ln)}",
        ".drawer-list{list-style:none;margin:0;padding:0;display:grid;gap:6px}",
        ".mono{font-family:ui-monospace,monospace}.shackles,.humans{margin:8px 0 0;",
        "padding-left:18px;font-size:12px;color:var(--wn)}",
    )
)

RENDER_SCRIPT_HEAD: Final[str] = r"""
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
    queued: ["Queued", "#64748b", false], leased: ["Working", "#38bdf8", true],
    running: ["Working", "#38bdf8", true], validating: ["Verifying", "#2dd4bf", true],
    input_required: ["Needs Manager", "#f59e0b", false], succeeded: ["Complete", "#34d399", false],
    failed: ["Breaker Tripped", "#ef4444", false], cancelled: ["Cancelled", "#6b7280", false],
  };
  const HL_MAP = { none: [0, "#34d399"], low: [1.1, "#38bdf8"], medium: [1.6, "#f59e0b"],
    high: [2.2, "#fb7185"], critical: [2.8, "#ef4444"] };
  const STAGE_ROOM = Object.fromEntries((scene.stages || []).map((s) => [s.id, s.home_room]));
  const walks = new Map();
  let cameraMode = "overview", animHandle = 0, pulse = 0, selTask = null, selRoom = null;
  let cam = { ...PRESETS.overview };
  const isLight = () => docEl.dataset.theme === "light";
  function applyTheme(t) {
    const v = t === "light" ? "light" : "dark"; docEl.dataset.theme = v;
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
""".strip()
