"""Self-contained offline HTML5 renderer for Raildeck Studio 3D (WebGL2 + 2D fallback)."""

from __future__ import annotations

import html
import json
import re
from typing import Any, Final

from raildeck_studio3d.scene import build_scene_graph

_SAFE_WS_PATH_RE: Final[re.Pattern[str]] = re.compile(
    r"^/(?!/)[A-Za-z0-9._~/@:-]*(?:\?[A-Za-z0-9._~%=&+-]*)?$"
)

_STYLES: Final[str] = "".join(
    (
        ":root{--bg:#090d14;--surf:#0e141f;--panel:#121926;--p2:#0b111c;--ln:#1f2b3d;",
        "--lh:#2d3f59;--fg:#e8eef7;--mut:#94a6be;--ac:#38bdf8;--wn:#f59e0b;--sb:#070d19;",
        "--fb:#2f1719;--ff:#fecaca}html[data-theme=\"light\"]{--bg:#f4f7fb;--surf:#fff;",
        "--panel:#fff;--p2:#f1f5f9;--ln:#d5dfec;--lh:#a9bdd6;--fg:#0f172a;--mut:#475569;",
        "--ac:#0369a1;--wn:#b45309;--sb:#eaf0f7;--fb:#fee2e2;--ff:#991b1b}",
        "*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);",
        "font:14px/1.45 system-ui,sans-serif}a{color:var(--ac);text-decoration:none}",
        ".top-nav,.brand,.ws-nav,.bar,.meta,.controls,.drawer-head,.drawer-actions{",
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
        "cursor:pointer}tbody tr[data-task-id]:hover{background:var(--p2)}.stage{",
        "position:relative;border:1px solid var(--ln);border-radius:12px;overflow:hidden;",
        'background:var(--sb);aspect-ratio:16/10;min-height:460px}.stage[data-frozen="true"]{',
        "filter:grayscale(.85) contrast(.9)}canvas{position:absolute;inset:0;width:100%;",
        "height:100%;display:block}#studio3d-canvas{cursor:grab}#studio3d-canvas.dragging{",
        "cursor:grabbing}#studio3d-labels{pointer-events:none}.stage-hint{position:absolute;",
        "left:12px;bottom:10px;z-index:4;padding:4px 9px;border-radius:6px;font-size:11.5px;",
        "background:rgba(9,13,20,.74);color:#cbd5e1;border:1px solid rgba(148,163,184,.25);",
        "pointer-events:none}.drawer{position:absolute;top:12px;right:12px;bottom:12px;",
        "width:296px;max-width:88%;z-index:8;background:var(--panel);",
        "border:1px solid var(--lh);border-radius:10px;padding:13px;display:flex;",
        "flex-direction:column;gap:9px;overflow-y:auto;box-shadow:0 12px 30px rgba(0,0,0,.3)}",
        ".drawer[hidden]{display:none}.drawer-head{border-bottom:1px solid var(--ln);",
        "padding-bottom:7px}.drawer dl{display:grid;grid-template-columns:auto 1fr;",
        "gap:5px 10px;margin:0;font-size:12px}.drawer dd{margin:0;word-break:break-word}",
        ".drawer-actions{margin-top:auto;padding-top:8px;border-top:1px solid var(--ln)}",
        ".drawer-list{list-style:none;margin:0;padding:0;display:grid;gap:6px}",
        ".mono{font-family:ui-monospace,monospace}.shackles{margin:8px 0 0;padding-left:18px;",
        "font-size:12px;color:var(--wn)}",
    )
)

_CLIENT_SCRIPT: Final[str] = r"""
(() => {
  const $ = (id) => document.getElementById(id), docEl = document.documentElement;
  const scene = JSON.parse($("studio3d-scene").textContent);
  const wsPath = JSON.parse($("studio3d-ws-path").textContent);
  const mirror = $("semantic-studio"), banner = $("freeze-banner"), stage = $("studio3d-stage");
  const modeEl = $("renderer-mode"), seqEl = $("studio3d-seq"), rowsEl = $("studio3d-desk-rows");
  const canvas = $("studio3d-canvas"), labelCanvas = $("studio3d-labels");
  const labelCtx = labelCanvas.getContext("2d"), drawer = $("desk-inspector");
  const dTitle = $("inspector-title"), dBody = $("inspector-body"), dLinks = $("inspector-links");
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
      if (d) { cx = d.position.x; cz = d.position.z; }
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
      const b = r.bounds, sel = selRoom === r.id;
      const wall = hexRgba(r.color, sel ? 0.46 : 0.24), rail = hexRgba(r.color, sel ? 0.9 : 0.62);
      pushBox(v, [b.x, 0.015, b.z, b.w, 0.06, b.d], hexRgba(r.color, lt ? 0.12 : 0.16));
      pushBox(v, [b.x, 0.07, b.z, b.w, 2.1, 0.12], wall);
      pushBox(v, [b.x, 0.07, b.z, 0.12, 2.1, b.d], wall);
      pushBox(v, [b.x, 2.17, b.z, b.w, 0.09, 0.14], rail);
      pushBox(v, [b.x, 2.17, b.z, 0.14, 0.09, b.d], rail);
    }
    const ps = !scene.frozen && scene.connected ? (1 + Math.sin(pulse * 2.2) * 0.12) : 1.0;
    for (const d of scene.desks) {
      const p = d.position, isSel = selTask === d.task_id;
      const lift = d.avatar.animated && !scene.frozen ? Math.sin(pulse * 2.5) * 0.14 : 0;
      const dc = isSel ? [0.22, 0.56, 0.88, 1]
        : (lt ? [0.76, 0.82, 0.9, 1] : [0.16, 0.24, 0.38, 1]);
      pushBox(v, [p.x - 0.95, 0.08, p.z - 0.55, 1.9, 0.68, 1.1], dc);
      pushBox(v, [p.x - 0.45, 0.76, p.z - 0.35, 0.9, 0.42, 0.1], hexRgba(d.avatar.color, 0.85));
      pushBox(v, [p.x - 0.34, 0.78 + lift, p.z + 0.18, 0.68, 1.02, 0.68],
        hexRgba(d.avatar.color, 0.95));
      if (d.blast_halo.visible) {
        const rad = d.blast_halo.radius * ps;
        pushBox(v, [p.x - rad, 0.04, p.z - rad, rad * 2, 0.04, rad * 2],
          hexRgba(d.blast_halo.color, 0.24));
      }
    }
    for (const s of scene.shackles) pushBox(v, [s.position.x - 0.35, 0.9, s.position.z - 0.35,
      0.7, 0.9, 0.7], hexRgba(s.color, 0.95));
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
    ctx.strokeStyle = lt ? "rgba(148,163,184,.28)" : "rgba(51,65,85,.35)"; ctx.lineWidth = 1;
    for (let gx = 4; gx < fl.width; gx += 4) {
      const [x1, y1] = isoProject(gx, 0, 0, w, h), [x2, y2] = isoProject(gx, 0, fl.depth, w, h);
      ctx.beginPath(); ctx.moveTo(x1, y1); ctx.lineTo(x2, y2); ctx.stroke();
    }
    for (let gz = 4; gz < fl.depth; gz += 4) {
      const [x1, y1] = isoProject(0, 0, gz, w, h), [x2, y2] = isoProject(fl.width, 0, gz, w, h);
      ctx.beginPath(); ctx.moveTo(x1, y1); ctx.lineTo(x2, y2); ctx.stroke();
    }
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
      poly([[b.x, 0, b.z], [b.x + b.w, 0, b.z], [b.x + b.w, 2, b.z], [b.x, 2, b.z]],
        "rgba(148,163,184,.12)", "rgba(148,163,184,.42)");
    }
    const ps = !scene.frozen && scene.connected ? (1 + Math.sin(pulse * 2.2) * 0.12) : 1.0;
    for (const d of scene.desks) {
      const lift = d.avatar.animated && !scene.frozen ? Math.sin(pulse * 2.5) * 0.14 : 0;
      const [sx, sy, sc] = isoProject(d.position.x, 0.8 + lift, d.position.z, w, h);
      if (d.blast_halo.visible) {
        const rx = d.blast_halo.radius * sc * 0.72 * ps;
        ctx.beginPath(); ctx.ellipse(sx, sy + 7, rx, rx * 0.5, 0, 0, Math.PI * 2);
        ctx.strokeStyle = scene.frozen ? "#64748b" : d.blast_halo.color; ctx.stroke();
      }
      ctx.fillStyle = scene.frozen ? "#64748b" : d.avatar.color;
      ctx.fillRect(sx - 9, sy - 14, 18, 18);
      if (selTask === d.task_id) {
        ctx.strokeStyle = lt ? "#0369a1" : "#fff"; ctx.strokeRect(sx - 12, sy - 17, 24, 24);
      }
    }
    for (const s of scene.shackles) {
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
    scene.desks.forEach((d) =>
      add(d.position.x, 2.45, d.position.z, d.label.text, d.label.priority, d.avatar.color));
    scene.shackles.forEach((s) =>
      add(s.position.x, 2.65, s.position.z, s.label.text, s.label.priority, s.color));
    for (const l of cullLabels(list)) {
      labelCtx.fillStyle = lt ? "rgba(255,255,255,.92)" : "rgba(11,18,32,.88)";
      labelCtx.fillRect(l.x, l.y, l.w, l.h);
      labelCtx.strokeStyle = scene.frozen ? "#64748b" : l.color;
      labelCtx.strokeRect(l.x, l.y, l.w, l.h);
      labelCtx.fillStyle = lt ? "#0f172a" : "#e6edf7"; labelCtx.fillText(l.text, l.x + 7, l.y + 13);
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
    lnk(dLinks, "/" + q, "Steer in Deck"); lnk(dLinks, "/timeline" + q, "Time-Travel");
    drawer.hidden = false; renderFrame();
  }
  function openRoomInspector(room) {
    if (!drawer || !room) return;
    selTask = null; selRoom = room.id; dTitle.textContent = room.name; clr(dBody); clr(dLinks);
    const desks = scene.desks.filter((d) => d.room_id === room.id);
    const p = document.createElement("p"); p.className = "meta";
    p.textContent = "Room: " + room.id + " · Desks: " + desks.length; dBody.appendChild(p);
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
  function renderMirrorRows() {
    if (!rowsEl) return; clr(rowsEl);
    if (!scene.desks.length) {
      const tr = document.createElement("tr"), td = document.createElement("td");
      td.colSpan = 6; td.textContent = "No active desks projected.";
      tr.appendChild(td); rowsEl.appendChild(tr); return;
    }
    for (const d of scene.desks) {
      const tr = document.createElement("tr"); tr.dataset.taskId = d.task_id;
      const cols = [d.task_id, d.role, d.room_id, d.status_label, d.blast_radius, d.last_event_seq];
      for (const v of cols) {
        const td = document.createElement("td"); td.textContent = String(v); tr.appendChild(td);
      }
      tr.onclick = () => openDeskInspector(d); rowsEl.appendChild(tr);
    }
  }
  function applyLiveEvent(msg) {
    if (!msg || typeof msg !== "object") return;
    if (typeof msg.seq === "number") {
      scene.last_outbox_seq = msg.seq; if (seqEl) seqEl.textContent = "Seq: " + msg.seq;
    }
    const tid = msg.task_id || (msg.payload && msg.payload.task_id);
    const d = tid ? scene.desks.find((x) => x.task_id === tid) : null;
    if (!d) return;
    const pl = msg.payload || {}, st = String(pl.state || pl.to_state || d.state).toLowerCase();
    const [lbl, col, anim] = ST_MAP[st] || [st, "#64748b", false];
    d.state = st; d.status_label = lbl; d.avatar.pose = scene.frozen ? "frozen" : st;
    d.avatar.color = scene.frozen ? "#64748b" : col; d.avatar.animated = !scene.frozen && anim;
    d.label.text = d.task_id + " · " + lbl;
    if (pl.blast_radius && HL_MAP[pl.blast_radius]) {
      const [rad, hcol] = HL_MAP[pl.blast_radius]; d.blast_radius = pl.blast_radius;
      d.blast_halo = { severity: pl.blast_radius, radius: rad, color: hcol, visible: rad > 0 };
    }
    if (typeof msg.seq === "number") d.last_event_seq = msg.seq;
    renderMirrorRows();
    if (selTask === d.task_id && drawer && !drawer.hidden) openDeskInspector(d);
  }
  const glCtx = initWebGL2(), ctx2d = glCtx ? null : canvas.getContext("2d");
  modeEl.textContent = glCtx ? "WebGL2 Cutaway" : "2D Isometric Fallback";
  const renderFrame = () => {
    if (glCtx) renderWebGL2(glCtx); else if (ctx2d) render2DIsometric(ctx2d); drawLabels();
  };
  const liveAnim = () => !scene.frozen && scene.connected
    && scene.desks.some((d) => d.avatar.animated || d.blast_halo.visible);
  function syncLoop() {
    if (animHandle) { cancelAnimationFrame(animHandle); animHandle = 0; }
    renderFrame(); if (!liveAnim()) return;
    const tick = () => {
      if (!liveAnim()) { animHandle = 0; return; }
      pulse += 0.04; renderFrame(); animHandle = requestAnimationFrame(tick);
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
      const [sx, sy] = isoProject(d.position.x, 1, d.position.z, canvas.width, canvas.height);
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
  try { applyTheme(window.sessionStorage.getItem(TH) || "dark"); } catch { applyTheme("dark"); }
  renderMirrorRows();
  if (typeof WebSocket !== "undefined" && location.host) {
    const ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://")
      + location.host + wsPath);
    ws.onopen = () => { if (!scene.frozen) setFrozen(false); };
    ws.onclose = ws.onerror = () => setFrozen(true);
    ws.onmessage = (ev) => {
      try { applyLiveEvent(JSON.parse(ev.data)); } catch {} setFrozen(false);
    };
  }
  syncLoop();
})();
""".strip()


def _sanitize_ws_path(hub_ws_path: str) -> str:
    candidate = hub_ws_path.strip()
    return candidate if _SAFE_WS_PATH_RE.match(candidate) else "/ws/events"


def _safe_json_for_script(payload: Any) -> str:
    """Serialize JSON safely for inline <script> tags without breaking out of script context."""
    encoded = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    return (
        encoded.replace("</", r"<\/").replace("<", r"\u003c").replace(">", r"\u003e")
        .replace("&", r"\u0026").replace("\u2028", r"\u2028").replace("\u2029", r"\u2029")
    )


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _render_desk_rows(desks: list[dict[str, Any]]) -> str:
    if not desks:
        return '<tr><td colspan="6">No active desks projected.</td></tr>'
    cols = ("task_id", "role", "room_id", "status_label", "blast_radius")
    return "\n".join(
        f'<tr data-task-id="{_esc(d["task_id"])}">'
        + "".join(f"<td>{_esc(d[k])}</td>" for k in cols)
        + f"<td>{int(d['last_event_seq'])}</td></tr>"
        for d in desks
    )


def _render_shackles(shackles: list[dict[str, Any]]) -> str:
    if not shackles:
        return ""
    items = "".join(
        f"<li>Locked Gate: {_esc(s['gate_id'])} ({_esc(s['room_id'])})</li>" for s in shackles
    )
    return f'<ul class="shackles" aria-label="Pending Gate Shackles">{items}</ul>'


def _render_semantic_mirror(scene: dict[str, Any]) -> str:
    frozen = bool(scene["frozen"])
    conn_attr, frozen_attr = ("disconnected", "true") if frozen else ("connected", "false")
    banner_hidden = "" if frozen else " hidden"
    return (
        f'<section id="semantic-studio" role="region" '
        f'aria-label="Raildeck 3D Semantic Office Mirror" aria-live="polite" '
        f'data-connection="{conn_attr}" data-frozen="{frozen_attr}">\n'
        '  <div class="bar"><div class="meta">'
        f'<span class="pill mono">Run: {_esc(scene["run_id"])}</span>'
        f'<span class="pill">State: {_esc(scene["run_state"])}</span>'
        f'<span class="pill">Autonomy: {_esc(scene["autonomy_level"])}</span>'
        f'<span class="pill">Enforcement: {_esc(scene["enforcement_tier"])}</span>'
        f'<span class="pill mono" id="studio3d-seq">Seq: {int(scene["last_outbox_seq"])}</span>'
        '<span class="pill" id="renderer-mode">Initializing</span></div>'
        '<div class="controls" role="group" aria-label="Camera Mode">'
        '<button type="button" data-camera-mode="overview" aria-pressed="true">Overview</button>'
        '<button type="button" data-camera-mode="follow" aria-pressed="false">Follow</button>'
        '<button type="button" data-camera-mode="cinema" aria-pressed="false">Cinema</button>'
        '<button type="button" data-camera-mode="top-down" aria-pressed="false">Top-Down</button>'
        '<button type="button" id="studio3d-reset-view">Reset View</button></div></div>\n'
        f'  <div id="freeze-banner" class="freeze" role="status" '
        f'data-no-fake-activity="true"{banner_hidden}>'
        "DISCONNECTED — STUDIO FROZEN (No-Fake-Activity)</div>\n"
        '  <div class="table-wrap"><table aria-label="Office Workstations"><thead><tr>'
        "<th>Task</th><th>Role</th><th>Room</th><th>Status</th><th>Blast</th><th>Seq</th>"
        f'</tr></thead><tbody id="studio3d-desk-rows">{_render_desk_rows(scene["desks"])}'
        f"</tbody></table></div>\n  {_render_shackles(scene['shackles'])}\n</section>"
    )


def render_studio3d_html(
    *, projection: dict[str, Any], hub_ws_path: str = "/ws/events"
) -> str:
    """Render self-contained offline HTML5 cutaway office with Semantic Mirror + WebGL2/2D."""
    scene = build_scene_graph(projection)
    safe_ws = _sanitize_ws_path(hub_ws_path)
    frozen_attr = "true" if scene["frozen"] else "false"
    title_run = html.escape(str(scene["run_id"]), quote=True)
    scene_json, ws_json = _safe_json_for_script(scene), _safe_json_for_script(safe_ws)
    nav = (
        '<header class="top-nav"><div class="brand"><h1>Raildeck Studio 3D</h1>'
        '<nav class="ws-nav" aria-label="Workspace Navigation">'
        '<a class="ws-tab" href="/">Command Deck</a>'
        '<a class="ws-tab active" href="/studio3d" aria-current="page">3D Glass Office</a>'
        '<a class="ws-tab" href="/timeline">Time-Travel</a>'
        '<a class="ws-tab" href="/arena">Speculative Arena</a>'
        '<a class="ws-tab" href="/pip">Live PiP</a></nav></div><div class="controls">'
        '<button type="button" id="studio3d-theme-toggle" data-theme-toggle="true" '
        'aria-pressed="false" aria-label="Toggle Light/Dark Theme">Light</button></div></header>'
    )
    return (
        '<!DOCTYPE html>\n<html lang="en" data-theme="dark">\n<head><meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        'style-src \'unsafe-inline\'; script-src \'unsafe-inline\'; '
        'connect-src \'self\' ws: wss:;">\n'
        f"<title>Raildeck Studio 3D — {title_run}</title>\n<style>{_STYLES}</style></head>\n"
        f"<body>{nav}<main>\n{_render_semantic_mirror(scene)}\n"
        f'<div id="studio3d-stage" class="stage" data-frozen="{frozen_attr}">\n'
        '  <canvas id="studio3d-canvas" width="960" height="600" '
        'aria-label="Raildeck 3D Cutaway Glass Office"></canvas>\n'
        '  <canvas id="studio3d-labels" width="960" height="600" aria-hidden="true"></canvas>\n'
        '  <div class="stage-hint">Drag: orbit · Shift/Right-drag: pan · Scroll: zoom · '
        "Click desk/room: inspect</div>\n"
        '  <aside id="desk-inspector" class="drawer" aria-label="Desk and Room Inspector" hidden>'
        '<div class="drawer-head"><h3 id="inspector-title">Inspector</h3>'
        '<button type="button" id="inspector-close" aria-label="Close Inspector">Close</button>'
        '</div><div id="inspector-body"></div>'
        '<div id="inspector-links" class="drawer-actions"></div></aside>\n'
        "</div></main>\n"
        f'<script id="studio3d-scene" type="application/json">{scene_json}</script>\n'
        f'<script id="studio3d-ws-path" type="application/json">{ws_json}</script>\n'
        f"<script>{_CLIENT_SCRIPT}</script>\n</body></html>\n"
    )
