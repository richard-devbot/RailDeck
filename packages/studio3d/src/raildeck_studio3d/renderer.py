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

_STYLES: Final[str] = """
:root{--bg:#0b1220;--panel:#111c30;--line:#263752;--text:#e6edf7;--muted:#9fb2cc;
--accent:#38bdf8;--warn:#f59e0b}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.45 system-ui,sans-serif}
main{max-width:1180px;margin:0 auto;padding:16px;display:grid;gap:14px}
#semantic-studio{background:var(--panel);border:1px solid var(--line);
border-radius:10px;padding:14px}
#semantic-studio[data-frozen="true"]{border-color:var(--warn);filter:saturate(.25)}
.bar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between}
.meta,.controls{display:flex;flex-wrap:wrap;gap:8px;align-items:center;font-size:12px}
.meta{color:var(--muted)}
.pill{background:#182741;border:1px solid var(--line);border-radius:999px;padding:2px 9px}
.freeze{margin:10px 0 0;padding:8px 12px;border-radius:8px;background:#3b1f0b;
border:1px solid var(--warn);color:#fde68a;font-weight:600}
button{min-height:28px;padding:4px 10px;border-radius:6px;border:1px solid var(--line);
background:#16243d;color:var(--text);cursor:pointer;font-size:12px}
button[aria-pressed="true"]{border-color:var(--accent);background:#1b3556}
table{width:100%;border-collapse:collapse;margin-top:10px;font-size:12px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line)}
th{color:var(--muted);font-weight:600}
.stage{position:relative;border:1px solid var(--line);border-radius:10px;overflow:hidden;
background:#070d19;aspect-ratio:16/10;min-height:420px}
.stage[data-frozen="true"]{filter:grayscale(.85) contrast(.9)}
canvas{position:absolute;inset:0;width:100%;height:100%;display:block}
#studio3d-labels{pointer-events:none}
.shackles{margin:8px 0 0;padding-left:18px;font-size:12px;color:#fcd34d}
""".strip()

_CLIENT_SCRIPT: Final[str] = r"""
(() => {
  const $ = (id) => document.getElementById(id);
  const scene = JSON.parse($("studio3d-scene").textContent);
  const wsPath = JSON.parse($("studio3d-ws-path").textContent);
  const mirror = $("semantic-studio"), banner = $("freeze-banner"), stage = $("studio3d-stage");
  const modeEl = $("renderer-mode"), seqEl = $("studio3d-seq");
  const canvas = $("studio3d-canvas"), labelCanvas = $("studio3d-labels");
  const labelCtx = labelCanvas.getContext("2d");
  let cameraMode = "overview", animHandle = 0, pulse = 0;

  function cullLabels(items) {
    const kept = [];
    for (const item of [...items].sort((a, b) => b.priority - a.priority)) {
      const hit = kept.some((k) =>
        item.x < k.x + k.w && item.x + item.w > k.x &&
        item.y < k.y + k.h && item.y + item.h > k.y);
      if (!hit) kept.push(item);
    }
    return kept;
  }

  function hexRgba(hex, a) {
    const c = (hex || "#64748b").replace("#", "");
    const n = parseInt(c.length === 6 ? c : "64748b", 16);
    return [((n >> 16) & 255) / 255, ((n >> 8) & 255) / 255, (n & 255) / 255, a];
  }

  function camTarget() {
    if (cameraMode === "follow") {
      const d = scene.desks.find((x) => x.avatar.animated) || scene.desks[0];
      if (d) return { cx: d.position.x, cz: d.position.z, zoom: 1.45 };
    }
    const z = cameraMode === "cinema" ? 1.18 : 1.0;
    const cz = scene.floor.depth * (cameraMode === "cinema" ? 0.52 : 0.5);
    return { cx: scene.floor.width * 0.5, cz, zoom: z };
  }

  function isoProject(x, y, z, w, h) {
    const cam = camTarget(), sc = Math.min(w / 56, h / 34) * cam.zoom;
    const dx = x - cam.cx, dz = z - cam.cz;
    return [w * 0.5 + (dx - dz) * sc * 0.86, h * 0.54 + (dx + dz) * sc * 0.45 - y * sc * 0.95, sc];
  }

  function pushBox(arr, b, col) {
    const [x, y, z, w, h, d] = b;
    const quad = (pts, c) => {
      for (const i of [0, 1, 2, 0, 2, 3]) arr.push(pts[i][0], pts[i][1], pts[i][2], ...c);
    };
    const top = col.map((v, i) => (i < 3 ? Math.min(1, v * 1.15) : v));
    const side = col.map((v, i) => (i < 3 ? v * 0.78 : v));
    quad([[x, y + h, z], [x + w, y + h, z], [x + w, y + h, z + d], [x, y + h, z + d]], top);
    quad([[x, y, z + d], [x + w, y, z + d], [x + w, y + h, z + d], [x, y + h, z + d]], side);
    quad([[x + w, y, z], [x + w, y, z + d], [x + w, y + h, z + d], [x + w, y + h, z]], col);
  }

  function buildGeometry() {
    const v = [], fl = scene.floor;
    pushBox(v, [0, -0.35, 0, fl.width, 0.35, fl.depth], [0.08, 0.13, 0.22, 1.0]);
    for (const r of scene.rooms) {
      const b = r.bounds, wall = hexRgba(r.color, 0.34);
      pushBox(v, [b.x, 0.01, b.z, b.w, 0.08, b.d], hexRgba(r.color, 0.22));
      pushBox(v, [b.x, 0.08, b.z, b.w, 2.2, 0.14], wall);
      pushBox(v, [b.x, 0.08, b.z, 0.14, 2.2, b.d], wall);
    }
    for (const d of scene.desks) {
      const p = d.position;
      const lift = d.avatar.animated && !scene.frozen ? Math.sin(pulse * 2.5) * 0.14 : 0;
      pushBox(v, [p.x - 0.9, 0.08, p.z - 0.55, 1.8, 0.72, 1.1], [0.18, 0.27, 0.42, 1.0]);
      pushBox(v, [p.x - 0.35, 0.8 + lift, p.z + 0.15, 0.7, 1.05, 0.7],
        hexRgba(d.avatar.color, 0.95));
      if (d.blast_halo.visible) {
        const rad = d.blast_halo.radius;
        pushBox(v, [p.x - rad, 0.05, p.z - rad, rad * 2, 0.04, rad * 2],
          hexRgba(d.blast_halo.color, 0.28));
      }
    }
    for (const s of scene.shackles) {
      const p = s.position;
      pushBox(v, [p.x - 0.35, 0.9, p.z - 0.35, 0.7, 0.9, 0.7], hexRgba(s.color, 0.95));
    }
    return new Float32Array(v);
  }

  function initWebGL2() {
    const gl = canvas.getContext("webgl2", { antialias: true, alpha: false });
    if (!gl) return null;
    const vsSrc = `#version 300 es
      in vec3 a_pos; in vec4 a_col;
      uniform vec2 u_res; uniform vec3 u_cam; uniform float u_frozen;
      out vec4 v_col;
      void main() {
        float sc = min(u_res.x / 56.0, u_res.y / 34.0) * u_cam.z;
        float dx = a_pos.x - u_cam.x; float dz = a_pos.z - u_cam.y;
        float sx = u_res.x * 0.5 + (dx - dz) * sc * 0.86;
        float sy = u_res.y * 0.54 + (dx + dz) * sc * 0.45 - a_pos.y * sc * 0.95;
        vec2 clip = (vec2(sx, sy) / u_res) * 2.0 - 1.0;
        float depth = clamp((dx + dz) / 80.0 - a_pos.y * 0.015, -0.95, 0.95);
        gl_Position = vec4(clip.x, -clip.y, depth, 1.0);
        float lum = dot(a_col.rgb, vec3(0.299, 0.587, 0.114));
        v_col = vec4(mix(a_col.rgb, vec3(lum), u_frozen * 0.85), a_col.a);
      }`;
    const fsSrc = `#version 300 es
      precision mediump float; in vec4 v_col; out vec4 outColor;
      void main() { outColor = v_col; }`;
    const compile = (type, src) => {
      const sh = gl.createShader(type); gl.shaderSource(sh, src); gl.compileShader(sh);
      return gl.getShaderParameter(sh, gl.COMPILE_STATUS) ? sh : null;
    };
    const vs = compile(gl.VERTEX_SHADER, vsSrc), fs = compile(gl.FRAGMENT_SHADER, fsSrc);
    if (!vs || !fs) return null;
    const prog = gl.createProgram();
    gl.attachShader(prog, vs); gl.attachShader(prog, fs); gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) return null;
    return { gl, prog, buf: gl.createBuffer() };
  }

  function renderWebGL2({ gl, prog, buf }) {
    const data = buildGeometry(), cam = camTarget();
    gl.viewport(0, 0, canvas.width, canvas.height);
    gl.clearColor(0.03, 0.05, 0.10, 1.0);
    gl.enable(gl.DEPTH_TEST); gl.enable(gl.BLEND);
    gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);
    gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
    gl.useProgram(prog);
    gl.uniform2f(gl.getUniformLocation(prog, "u_res"), canvas.width, canvas.height);
    gl.uniform3f(gl.getUniformLocation(prog, "u_cam"), cam.cx, cam.cz, cam.zoom);
    gl.uniform1f(gl.getUniformLocation(prog, "u_frozen"), scene.frozen ? 1.0 : 0.0);
    gl.bindBuffer(gl.ARRAY_BUFFER, buf);
    gl.bufferData(gl.ARRAY_BUFFER, data, gl.DYNAMIC_DRAW);
    const aPos = gl.getAttribLocation(prog, "a_pos"), aCol = gl.getAttribLocation(prog, "a_col");
    gl.enableVertexAttribArray(aPos); gl.vertexAttribPointer(aPos, 3, gl.FLOAT, false, 28, 0);
    gl.enableVertexAttribArray(aCol); gl.vertexAttribPointer(aCol, 4, gl.FLOAT, false, 28, 12);
    gl.drawArrays(gl.TRIANGLES, 0, data.length / 7);
  }

  function render2DIsometric(ctx) {
    const w = canvas.width, h = canvas.height, fl = scene.floor;
    ctx.fillStyle = "#070d19"; ctx.fillRect(0, 0, w, h);
    const poly = (pts, fill, stroke) => {
      ctx.beginPath();
      pts.forEach(([x, y, z], i) => {
        const [sx, sy] = isoProject(x, y, z, w, h);
        if (i === 0) ctx.moveTo(sx, sy); else ctx.lineTo(sx, sy);
      });
      ctx.closePath();
      if (fill) { ctx.fillStyle = fill; ctx.fill(); }
      if (stroke) { ctx.strokeStyle = stroke; ctx.stroke(); }
    };
    const fp = [[0, 0, 0], [fl.width, 0, 0], [fl.width, 0, fl.depth], [0, 0, fl.depth]];
    poly(fp, "#111c30", "#263752");
    for (const r of scene.rooms) {
      const b = r.bounds;
      poly([[b.x, 0, b.z], [b.x + b.w, 0, b.z], [b.x + b.w, 0, b.z + b.d], [b.x, 0, b.z + b.d]],
        "rgba(56,189,248,0.10)", scene.frozen ? "#64748b" : r.color);
      poly([[b.x, 0, b.z], [b.x + b.w, 0, b.z], [b.x + b.w, 2.0, b.z], [b.x, 2.0, b.z]],
        "rgba(148,163,184,0.12)", "rgba(148,163,184,0.45)");
    }
    for (const d of scene.desks) {
      const [sx, sy, sc] = isoProject(d.position.x, 0.8, d.position.z, w, h);
      if (d.blast_halo.visible) {
        const rx = d.blast_halo.radius * sc * 0.7;
        ctx.beginPath(); ctx.ellipse(sx, sy + 6, rx, rx * 0.5, 0, 0, Math.PI * 2);
        ctx.strokeStyle = scene.frozen ? "#64748b" : d.blast_halo.color; ctx.stroke();
      }
      ctx.fillStyle = scene.frozen ? "#64748b" : d.avatar.color;
      ctx.fillRect(sx - 9, sy - 14, 18, 18);
    }
    for (const s of scene.shackles) {
      const [sx, sy] = isoProject(s.position.x, s.position.y, s.position.z, w, h);
      ctx.fillStyle = scene.frozen ? "#64748b" : s.color;
      ctx.fillRect(sx - 6, sy - 6, 12, 12);
    }
  }

  function drawLabels() {
    const w = labelCanvas.width, h = labelCanvas.height, list = [];
    labelCtx.clearRect(0, 0, w, h); labelCtx.font = "600 11px system-ui,sans-serif";
    const add = (x, y, z, text, priority, color) => {
      const [sx, sy] = isoProject(x, y, z, w, h), tw = labelCtx.measureText(text).width + 12;
      list.push({ x: sx - tw / 2, y: sy - 10, w: tw, h: 18, text, priority, color });
    };
    scene.rooms.forEach((r) =>
      add(r.center.x, 2.3, r.center.z, r.name, r.label_priority, "#cbd5e1"));
    scene.desks.forEach((d) =>
      add(d.position.x, 2.4, d.position.z, d.label.text, d.label.priority, d.avatar.color));
    scene.shackles.forEach((s) =>
      add(s.position.x, 2.6, s.position.z, s.label.text, s.label.priority, s.color));
    for (const l of cullLabels(list)) {
      labelCtx.fillStyle = "rgba(11,18,32,0.86)"; labelCtx.fillRect(l.x, l.y, l.w, l.h);
      labelCtx.strokeStyle = scene.frozen ? "#64748b" : l.color;
      labelCtx.strokeRect(l.x, l.y, l.w, l.h);
      labelCtx.fillStyle = "#e6edf7"; labelCtx.fillText(l.text, l.x + 6, l.y + 13);
    }
  }

  const glCtx = initWebGL2(), ctx2d = glCtx ? null : canvas.getContext("2d");
  modeEl.textContent = glCtx ? "WebGL2 Cutaway" : "2D Isometric Fallback";
  const renderFrame = () => {
    if (glCtx) renderWebGL2(glCtx); else if (ctx2d) render2DIsometric(ctx2d);
    drawLabels();
  };
  const liveAnim = () =>
    !scene.frozen && scene.connected && scene.desks.some((d) => d.avatar.animated);
  function syncLoop() {
    if (animHandle) { cancelAnimationFrame(animHandle); animHandle = 0; }
    renderFrame();
    if (!liveAnim()) return;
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
  const btns = document.querySelectorAll("[data-camera-mode]");
  btns.forEach((btn) => btn.addEventListener("click", () => {
    cameraMode = btn.dataset.cameraMode;
    btns.forEach((b) => b.setAttribute("aria-pressed", b === btn ? "true" : "false"));
    renderFrame();
  }));
  if (typeof WebSocket !== "undefined" && location.host) {
    const scheme = location.protocol === "https:" ? "wss://" : "ws://";
    const ws = new WebSocket(scheme + location.host + wsPath);
    ws.onopen = () => { if (!scene.frozen) setFrozen(false); };
    ws.onclose = ws.onerror = () => setFrozen(true);
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (typeof msg.seq === "number" && seqEl) seqEl.textContent = "Seq: " + msg.seq;
      } catch {}
      setFrozen(false);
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
        encoded.replace("</", r"<\/")
        .replace("<", r"\u003c")
        .replace(">", r"\u003e")
        .replace("&", r"\u0026")
        .replace("\u2028", r"\u2028")
        .replace("\u2029", r"\u2029")
    )


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _render_desk_rows(desks: list[dict[str, Any]]) -> str:
    if not desks:
        return '<tr><td colspan="6">No active desks projected.</td></tr>'
    rows = [
        "<tr>"
        + "".join(
            f"<td>{_esc(desk[k])}</td>"
            for k in ("task_id", "role", "room_id", "status_label", "blast_radius")
        )
        + f"<td>{int(desk['last_event_seq'])}</td></tr>"
        for desk in desks
    ]
    return "\n".join(rows)


def _render_shackles(shackles: list[dict[str, Any]]) -> str:
    if not shackles:
        return ""
    items = "".join(
        f"<li>Locked Gate: {_esc(sh['gate_id'])} ({_esc(sh['room_id'])})</li>"
        for sh in shackles
    )
    return f'<ul class="shackles" aria-label="Pending Gate Shackles">{items}</ul>'


def _render_semantic_mirror(scene: dict[str, Any]) -> str:
    frozen = bool(scene["frozen"])
    conn_attr, frozen_attr = ("disconnected", "true") if frozen else ("connected", "false")
    banner_hidden = "" if frozen else " hidden"
    rows_html = _render_desk_rows(scene["desks"])
    shackles_html = _render_shackles(scene["shackles"])
    return (
        f'<section id="semantic-studio" role="region" '
        f'aria-label="Raildeck 3D Semantic Office Mirror" aria-live="polite" '
        f'data-connection="{conn_attr}" data-frozen="{frozen_attr}">\n'
        '  <div class="bar"><div class="meta">\n'
        f'    <span class="pill">Run: {_esc(scene["run_id"])}</span>'
        f'<span class="pill">State: {_esc(scene["run_state"])}</span>'
        f'<span class="pill">Autonomy: {_esc(scene["autonomy_level"])}</span>'
        f'<span class="pill">Enforcement: {_esc(scene["enforcement_tier"])}</span>'
        f'<span class="pill" id="studio3d-seq">Seq: {int(scene["last_outbox_seq"])}</span>'
        '<span class="pill" id="renderer-mode">Initializing</span>\n'
        '  </div><div class="controls" role="group" aria-label="Camera Mode">\n'
        '    <button type="button" data-camera-mode="overview" aria-pressed="true">'
        "Overview</button>"
        '<button type="button" data-camera-mode="follow" aria-pressed="false">'
        "Follow</button>"
        '<button type="button" data-camera-mode="cinema" aria-pressed="false">'
        "Cinema</button>\n"
        "  </div></div>\n"
        f'  <div id="freeze-banner" class="freeze" role="status" '
        f'data-no-fake-activity="true"{banner_hidden}>'
        "DISCONNECTED — STUDIO FROZEN (No-Fake-Activity)</div>\n"
        '  <table aria-label="Office Workstations"><thead><tr><th>Task</th><th>Role</th>'
        "<th>Room</th><th>Status</th><th>Blast</th><th>Seq</th></tr></thead>\n"
        f"    <tbody>{rows_html}</tbody></table>\n"
        f"  {shackles_html}\n</section>"
    )


def render_studio3d_html(
    *,
    projection: dict[str, Any],
    hub_ws_path: str = "/ws/events",
) -> str:
    """Render self-contained offline HTML5 cutaway office with Semantic Mirror + WebGL2/2D."""
    scene = build_scene_graph(projection)
    safe_ws = _sanitize_ws_path(hub_ws_path)
    frozen_attr = "true" if scene["frozen"] else "false"
    mirror_html = _render_semantic_mirror(scene)
    scene_json = _safe_json_for_script(scene)
    ws_json = _safe_json_for_script(safe_ws)
    title_run = html.escape(str(scene["run_id"]), quote=True)
    return (
        '<!DOCTYPE html>\n<html lang="en">\n<head><meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        'style-src \'unsafe-inline\'; script-src \'unsafe-inline\'; '
        'connect-src \'self\' ws: wss:;">\n'
        f"<title>Raildeck Studio 3D — {title_run}</title>\n<style>{_STYLES}</style></head>\n"
        f'<body><main>\n{mirror_html}\n'
        f'<div id="studio3d-stage" class="stage" data-frozen="{frozen_attr}">\n'
        '  <canvas id="studio3d-canvas" width="960" height="600" '
        'aria-label="Raildeck 3D Cutaway Glass Office"></canvas>\n'
        '  <canvas id="studio3d-labels" width="960" height="600" aria-hidden="true"></canvas>\n'
        "</div></main>\n"
        f'<script id="studio3d-scene" type="application/json">{scene_json}</script>\n'
        f'<script id="studio3d-ws-path" type="application/json">{ws_json}</script>\n'
        f"<script>{_CLIENT_SCRIPT}</script>\n</body></html>\n"
    )
