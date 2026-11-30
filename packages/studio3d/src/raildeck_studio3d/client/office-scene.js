// 8-Room Cutaway Glass Office WebGL2 PBR-lite Renderer, Real GLB Cast & Corridor Locomotion.
const VS = `#version 300 es
layout(location=0) in vec3 a_pos; layout(location=1) in vec3 a_norm; layout(location=2) in vec2 a_uv;
uniform mat4 u_vp, u_model; uniform mat3 u_nmat;
out vec3 v_norm, v_world; out vec2 v_uv;
void main() { vec4 wp = u_model * vec4(a_pos, 1.0); v_world = wp.xyz; v_norm = normalize(u_nmat * a_norm); v_uv = a_uv; gl_Position = u_vp * wp; }`;

const FS = `#version 300 es
precision mediump float;
in vec3 v_norm, v_world; in vec2 v_uv;
uniform vec4 u_color; uniform vec3 u_emissive, u_eye; uniform int u_hasTex; uniform sampler2D u_tex; uniform float u_frozen, u_light;
out vec4 outColor;
void main() {
  vec4 base = u_hasTex == 1 ? u_color * texture(u_tex, v_uv) : u_color; if (base.a < 0.03) discard;
  vec3 N = normalize(v_norm); if (!gl_FrontFacing) N = -N;
  vec3 V = normalize(u_eye - v_world), L = normalize(vec3(0.52, 0.84, 0.44)), H = normalize(L + V);
  float diff = max(dot(N, L), 0.0), spec = pow(max(dot(N, H), 0.0), 32.0) * 0.22, rim = pow(1.0 - max(dot(N, V), 0.0), 3.0) * 0.18;
  vec3 sky = mix(vec3(0.28, 0.38, 0.56), vec3(0.68, 0.78, 0.92), u_light), gnd = mix(vec3(0.10, 0.13, 0.19), vec3(0.45, 0.48, 0.54), u_light);
  vec3 lit = base.rgb * (mix(gnd, sky, N.y * 0.5 + 0.5) * 0.62 + vec3(1.0, 0.97, 0.92) * diff * 0.78) + vec3(spec) + sky * rim + u_emissive;
  outColor = vec4(mix(lit, vec3(dot(lit, vec3(0.299, 0.587, 0.114))), u_frozen * 0.86), base.a);
}`;

const PRESETS = {
  overview: { yaw: 0.46, pitch: 0.72, dist: 46, tx: 18.2, tz: 17.4 },
  follow: { yaw: 0.68, pitch: 0.56, dist: 16, tx: 18, tz: 13 },
  cinema: { yaw: 0.45, pitch: 0.36, dist: 26, tx: 18.0, tz: 13.0 },
  "top-down": { yaw: 0.0, pitch: 1.48, dist: 43, tx: 18, tz: 13 },
};

const hexRgb = (hex, a = 1) => {
  const c = String(hex || "#64748b").replace("#", ""), n = parseInt(c.length === 6 ? c : "64748b", 16);
  return [((n >> 16) & 255) / 255, ((n >> 8) & 255) / 255, (n & 255) / 255, a];
};
function perspective(fov, asp, n, f) {
  const t = 1 / Math.tan(fov * 0.5), nf = 1 / (n - f), m = new Float32Array(16);
  m[0] = t / asp; m[5] = t; m[10] = (f + n) * nf; m[11] = -1; m[14] = 2 * f * n * nf; return m;
}
function lookAt(e, t) {
  let zx = e[0] - t[0], zy = e[1] - t[1], zz = e[2] - t[2], zl = Math.hypot(zx, zy, zz) || 1;
  zx /= zl; zy /= zl; zz /= zl;
  let xx = zz, xz = -zx, xl = Math.hypot(xx, xz); if (xl < 1e-4) { xx = 1; xz = 0; xl = 1; } xx /= xl; xz /= xl;
  const yx = zy * xz, yy = zz * xx - zx * xz, yz = -zy * xx, m = new Float32Array(16);
  m[0] = xx; m[1] = yx; m[2] = zx; m[5] = yy; m[6] = zy; m[8] = xz; m[9] = yz; m[10] = zz; m[15] = 1;
  m[12] = -(xx * e[0] + xz * e[2]); m[13] = -(yx * e[0] + yy * e[1] + yz * e[2]); m[14] = -(zx * e[0] + zy * e[1] + zz * e[2]);
  return m;
}
function mul4(a, b) {
  const o = new Float32Array(16);
  for (let c = 0; c < 4; c++) for (let r = 0; r < 4; r++) o[c * 4 + r] = a[r] * b[c * 4] + a[4 + r] * b[c * 4 + 1] + a[8 + r] * b[c * 4 + 2] + a[12 + r] * b[c * 4 + 3];
  return o;
}
function trsMat(x, y, z, ry, sx, sy, sz) {
  const c = Math.cos(ry), s = Math.sin(ry), m = new Float32Array(16);
  m[0] = c * sx; m[2] = -s * sx; m[5] = sy; m[8] = s * sz; m[10] = c * sz; m[12] = x; m[13] = y; m[14] = z; m[15] = 1; return m;
}
const rotY3 = (r) => { const c = Math.cos(r), s = Math.sin(r); return new Float32Array([c, 0, -s, 0, 1, 0, s, 0, c]); };
function project(vp, x, y, z, w, h) {
  const cx = vp[0] * x + vp[4] * y + vp[8] * z + vp[12], cy = vp[1] * x + vp[5] * y + vp[9] * z + vp[13];
  const cw = vp[3] * x + vp[7] * y + vp[11] * z + vp[15];
  return cw > 0.05 ? [(cx / cw * 0.5 + 0.5) * w, (0.5 - cy / cw * 0.5) * h, cw] : null;
}

function uploadVao(gl, pos, norm, uv, idx) {
  const vao = gl.createVertexArray(); gl.bindVertexArray(vao);
  [[0, pos, 3], [1, norm, 3], [2, uv, 2]].forEach(([l, d, s]) => {
    const b = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, b); gl.bufferData(gl.ARRAY_BUFFER, d, gl.STATIC_DRAW);
    gl.enableVertexAttribArray(l); gl.vertexAttribPointer(l, s, gl.FLOAT, false, 0, 0);
  });
  if (idx) { const ibo = gl.createBuffer(); gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, ibo); gl.bufferData(gl.ELEMENT_ARRAY_BUFFER, idx, gl.STATIC_DRAW); }
  gl.bindVertexArray(null);
  return { vao, count: idx ? idx.length : pos.length / 3, indexed: Boolean(idx), indexType: gl.UNSIGNED_SHORT };
}
function createPrimitives(gl) {
  const faces = [
    [[0,1,0],[-0.5,1,-0.5],[0.5,1,-0.5],[0.5,1,0.5],[-0.5,1,0.5]], [[0,-1,0],[-0.5,0,0.5],[0.5,0,0.5],[0.5,0,-0.5],[-0.5,0,-0.5]],
    [[0,0,1],[-0.5,0,0.5],[0.5,0,0.5],[0.5,1,0.5],[-0.5,1,0.5]], [[0,0,-1],[0.5,0,-0.5],[-0.5,0,-0.5],[-0.5,1,-0.5],[0.5,1,-0.5]],
    [[1,0,0],[0.5,0,0.5],[0.5,0,-0.5],[0.5,1,-0.5],[0.5,1,0.5]], [[-1,0,0],[-0.5,0,-0.5],[-0.5,0,0.5],[-0.5,1,0.5],[-0.5,1,-0.5]],
  ];
  const bp = [], bn = [], bu = [], bi = [], gp = [], gn = [], gu = [];
  faces.forEach(([n, ...pts], fi) => {
    const o = fi * 4; pts.forEach((p, pi) => { bp.push(...p); bn.push(...n); bu.push(pi === 1 || pi === 2 ? 1 : 0, pi >= 2 ? 1 : 0); });
    bi.push(o, o + 1, o + 2, o, o + 2, o + 3);
  });
  const ring = [[0.65, 0, 0], [0, 0, 0.65], [-0.65, 0, 0], [0, 0, -0.65]];
  const tri = (a, b, c) => {
    const ux = b[0] - a[0], uy = b[1] - a[1], uz = b[2] - a[2], vx = c[0] - a[0], vy = c[1] - a[1], vz = c[2] - a[2];
    const nx = uy * vz - uz * vy, ny = uz * vx - ux * vz, nz = ux * vy - uy * vx, l = Math.hypot(nx, ny, nz) || 1;
    for (const p of [a, b, c]) { gp.push(...p); gn.push(nx / l, ny / l, nz / l); gu.push(0, 0); }
  };
  for (let i = 0; i < 4; i++) { tri([0, 1, 0], ring[i], ring[(i + 1) % 4]); tri([0, -1, 0], ring[(i + 1) % 4], ring[i]); }
  return {
    box: uploadVao(gl, new Float32Array(bp), new Float32Array(bn), new Float32Array(bu), new Uint16Array(bi)),
    gem: uploadVao(gl, new Float32Array(gp), new Float32Array(gn), new Float32Array(gu), null),
  };
}
export function cullLabels(items) {
  const kept = [];
  for (const i of [...items].sort((a, b) => b.priority - a.priority)) {
    if (!kept.some((k) => i.x < k.x + k.w && i.x + i.w > k.x && i.y < k.y + k.h && i.y + i.h > k.y)) kept.push(i);
  }
  return kept;
}
export function findCorridorRoute(scene, fromRoom, toRoom, fromPos, toPos) {
  const cp = scene.corridor_paths || {}, nodes = cp.nodes || {}, doors = cp.room_doors || {};
  const start = doors[fromRoom], goal = doors[toRoom];
  if (!start || !goal || !nodes[start] || !nodes[goal]) return [];
  const adj = {};
  for (const [a, b] of cp.edges || []) { (adj[a] ||= []).push(b); (adj[b] ||= []).push(a); }
  const q = [[start]], seen = new Set([start]); let ids = start === goal ? [start] : [];
  while (q.length && !ids.length) {
    const path = q.shift(), cur = path[path.length - 1];
    for (const nxt of (adj[cur] || []).sort()) {
      if (seen.has(nxt)) continue;
      const cand = [...path, nxt]; if (nxt === goal) { ids = cand; break; }
      seen.add(nxt); q.push(cand);
    }
  }
  const pts = ids.map((id) => ({ x: nodes[id].x, z: nodes[id].z }));
  if (fromPos) pts.unshift({ x: fromPos.x, z: fromPos.z });
  if (toPos) pts.push({ x: toPos.x, z: toPos.z });
  return pts;
}
function initProgram(gl) {
  const mk = (t, s) => { const sh = gl.createShader(t); gl.shaderSource(sh, s); gl.compileShader(sh); return gl.getShaderParameter(sh, gl.COMPILE_STATUS) ? sh : null; };
  const vs = mk(gl.VERTEX_SHADER, VS), fs = mk(gl.FRAGMENT_SHADER, FS); if (!vs || !fs) return null;
  const prog = gl.createProgram(); gl.attachShader(prog, vs); gl.attachShader(prog, fs); gl.linkProgram(prog);
  if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) return null;
  const locs = Object.fromEntries(["u_vp", "u_model", "u_nmat", "u_color", "u_emissive", "u_eye", "u_hasTex", "u_tex", "u_frozen", "u_light"].map((u) => [u, gl.getUniformLocation(prog, u)]));
  return { prog, locs, ...createPrimitives(gl) };
}

export function createOfficeScene({ canvas, labelCanvas, scene, onSelect, onRendererMode }) {
  const gl = canvas.getContext("webgl2", { antialias: true, alpha: false });
  const gpu = gl ? initProgram(gl) : null, ctx2d = gpu ? null : canvas.getContext("2d"), labelCtx = labelCanvas.getContext("2d");
  onRendererMode?.(gpu ? "WebGL2 PBR-Lite" : "2D Isometric Fallback");

  let glbModels = {}, cameraMode = "overview", selKey = null, hoverKey = null;
  let cam = { ...PRESETS.overview }, tgt = { ...PRESETS.overview };
  let animId = 0, pulse = 0, lastTs = 0, lastVp = null, hitList = [];
  const walks = new Map(), isLight = () => document.documentElement.dataset.theme === "light";

  const resize = () => {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const w = Math.max(320, Math.round(canvas.clientWidth * dpr)), h = Math.max(240, Math.round(canvas.clientHeight * dpr));
    if (canvas.width !== w || canvas.height !== h) { canvas.width = labelCanvas.width = w; canvas.height = labelCanvas.height = h; }
  };
  function drawVao(mesh, mat, nmat, col, em = [0, 0, 0], tex = null) {
    const l = gpu.locs;
    gl.uniformMatrix4fv(l.u_model, false, mat); gl.uniformMatrix3fv(l.u_nmat, false, nmat);
    gl.uniform4fv(l.u_color, col); gl.uniform3fv(l.u_emissive, em);
    if (tex) { gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, tex); gl.uniform1i(l.u_tex, 0); gl.uniform1i(l.u_hasTex, 1); }
    else gl.uniform1i(l.u_hasTex, 0);
    gl.bindVertexArray(mesh.vao);
    if (mesh.indexed) gl.drawElements(gl.TRIANGLES, mesh.count, mesh.indexType, 0);
    else gl.drawArrays(gl.TRIANGLES, 0, mesh.count);
  }
  const drawBox = (x, y, z, w, h, d, col, em = [0, 0, 0], ry = 0) => drawVao(gpu.box, trsMat(x, y, z, ry, w, h, d), rotY3(ry), col, em);
  function drawGlb(slot, x, y, z, ry, sc, em) {
    const model = glbModels[slot]; if (!model) return false;
    const mat = trsMat(x, y, z, ry, sc, sc, sc), nmat = rotY3(ry);
    for (const d of model.drawables) drawVao(d, mat, nmat, d.baseColor, em, d.texture);
    return true;
  }
  const drawAvatar = (x, y, z, col, em) => { drawBox(x, y, z, 0.48, 0.96, 0.42, col, em); drawBox(x, y + 0.98, z, 0.36, 0.38, 0.36, [0.92, 0.84, 0.78, 1], em); };
  const addHit = (key, kind, data, x, y, z, r, pri) => hitList.push({ key, kind, data, x, y, z, r, pri });

  function computeCamera() {
    if (cameraMode === "follow") {
      const d = scene.desks.find((x) => `desk:${x.task_id}` === selKey) || scene.desks.find((x) => x.avatar.animated) || scene.desks[0];
      if (d) { tgt.tx = d.avatar.position.x; tgt.tz = d.avatar.position.z; }
    }
    const eye = [cam.tx + Math.sin(cam.yaw) * Math.cos(cam.pitch) * cam.dist, Math.max(1.2, Math.sin(cam.pitch) * cam.dist), cam.tz + Math.cos(cam.yaw) * Math.cos(cam.pitch) * cam.dist];
    return { eye, vp: mul4(perspective(0.72, canvas.width / canvas.height, 0.5, 160), lookAt(eye, [cam.tx, 0.8, cam.tz])) };
  }

  function renderWebGL2() {
    resize();
    const lt = isLight(), fl = scene.floor, { eye, vp } = computeCamera(), live = !scene.frozen && scene.connected;
    lastVp = vp; hitList = [];
    gl.viewport(0, 0, canvas.width, canvas.height);
    gl.clearColor(lt ? 0.90 : 0.03, lt ? 0.93 : 0.05, lt ? 0.97 : 0.09, 1);
    gl.enable(gl.DEPTH_TEST); gl.disable(gl.CULL_FACE); gl.enable(gl.BLEND); gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);
    gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT); gl.useProgram(gpu.prog);
    gl.uniformMatrix4fv(gpu.locs.u_vp, false, vp); gl.uniform3fv(gpu.locs.u_eye, eye);
    gl.uniform1f(gpu.locs.u_frozen, scene.frozen ? 1 : 0); gl.uniform1f(gpu.locs.u_light, lt ? 1 : 0);

    drawBox(fl.width * 0.5, -0.4, fl.depth * 0.5, fl.width, 0.4, fl.depth, lt ? [0.95, 0.97, 0.99, 1] : [0.08, 0.11, 0.18, 1]);
    const gCol = lt ? [0.80, 0.85, 0.91, 0.6] : [0.16, 0.24, 0.36, 0.55], cCol = lt ? [0.68, 0.78, 0.90, 0.65] : [0.22, 0.34, 0.52, 0.6];
    for (let gx = 4; gx < fl.width; gx += 4) drawBox(gx, 0.005, fl.depth * 0.5, 0.05, 0.01, fl.depth, gCol);
    for (let gz = 4; gz < fl.depth; gz += 4) drawBox(fl.width * 0.5, 0.005, gz, fl.width, 0.01, 0.05, gCol);
    for (const c of scene.corridors || []) for (let i = 0; i < (c.waypoints?.length || 0) - 1; i++) {
      const a = c.waypoints[i], b = c.waypoints[i + 1];
      drawBox((a.x + b.x) * 0.5, 0.015, (a.z + b.z) * 0.5, Math.abs(b.x - a.x) + 0.34, 0.02, Math.abs(b.z - a.z) + 0.34, cCol);
    }

    const walls = [];
    for (const r of scene.rooms) {
      const b = r.bounds, k = `room:${r.id}`, hl = selKey === k || hoverKey === k;
      drawBox(r.center.x, 0.02, r.center.z, b.w, 0.05, b.d, hexRgb(r.color, lt ? 0.14 : 0.18), hl ? [0.08, 0.12, 0.18] : [0, 0, 0]);
      addHit(k, "room", r, r.center.x, 0.4, r.center.z, 58, 10); walls.push({ r, hl });
    }
    for (const st of scene.stages || []) drawBox(st.position.x, 0.07, st.position.z, 1.05, 0.42, 0.85, hexRgb(st.color, 0.88));
    for (const m of scene.missions || []) {
      const k = `mission:${m.id}`, hl = selKey === k || hoverKey === k;
      drawBox(m.position.x, 1.0, m.position.z, 1.35, 0.86, 0.16, hexRgb(m.color, 0.94), hl ? [0.16, 0.16, 0.16] : [0, 0, 0]);
      addHit(k, "mission", m, m.position.x, 1.4, m.position.z, 22, 45);
    }

    // Manager HQ (manager.glb + manager-desk.glb + manager-chair.glb), Librarian & DSSE Gold Seal
    const activeRun = live && scene.desks.some((d) => d.avatar.animated);
    const bob = live ? Math.sin(pulse * 2.0) * 0.04 : 0, sealAngle = live ? pulse * 1.1 : 0.4;
    const mEm = selKey === "cast:manager" || hoverKey === "cast:manager" ? [0.16, 0.22, 0.30] : [0, 0, 0];
    if (!drawGlb("manager-desk", 15.2, 0.07, 4.1, 0, 1.0, [0, 0, 0])) drawBox(15.2, 0.07, 4.1, 2.8, 0.72, 1.2, lt ? [0.74, 0.56, 0.38, 1] : [0.42, 0.30, 0.20, 1]);
    if (!drawGlb("manager-chair", 15.2, 0.07, 2.7, 0, 1.0, [0, 0, 0])) drawBox(15.2, 0.07, 2.7, 0.65, 0.95, 0.65, [0.24, 0.30, 0.42, 1]);
    if (!drawGlb("manager", 15.2, 0.08 + (activeRun ? bob : 0), 3.05, 0, 1.0, mEm)) drawAvatar(15.2, 0.08, 3.05, [0.85, 0.62, 0.38, 1], mEm);
    addHit("cast:manager", "manager", { id: "manager", room_id: "orchestrator_hq" }, 15.2, 1.1, 3.1, 28, 75);

    const lEm = selKey === "cast:librarian" || hoverKey === "cast:librarian" ? [0.16, 0.24, 0.18] : [0, 0, 0];
    drawBox(3.0, 0.07, 2.0, 3.6, 1.5, 0.55, [0.22, 0.30, 0.26, 1]);
    if (!drawGlb("librarian", 5.8, 0.07, 3.6, 0, 1.0, lEm)) drawAvatar(5.8, 0.07, 3.6, [0.64, 0.74, 0.55, 1], lEm);
    addHit("cast:librarian", "librarian", { id: "librarian", room_id: "skills_library" }, 5.8, 1.0, 3.6, 26, 70);
    const vEm = selKey === "cast:vault" || hoverKey === "cast:vault" ? [0.35, 0.28, 0.08] : [0.24, 0.18, 0.04];
    drawBox(32.5, 0.07, 3.4, 1.4, 0.75, 1.4, [0.24, 0.19, 0.36, 1]);
    drawVao(gpu.gem, trsMat(32.5, 1.65 + bob, 3.4, sealAngle, 0.65, 0.75, 0.65), rotY3(sealAngle), [0.98, 0.78, 0.22, 1], vEm);
    addHit("cast:vault", "vault", scene.evidence_vault, 32.5, 1.5, 3.4, 28, 72);

    // Governance G0-G4 gate beacons + Human Approvers (human-approver.glb)
    (scene.governance?.gates || []).forEach((g, idx) => {
      const gx = 21.6 + idx * 1.25, gz = 2.0, pend = g.status === "pending";
      drawBox(gx, 0.07, gz, 0.55, 1.15, 0.55, [0.18, 0.22, 0.30, 1]);
      drawVao(gpu.gem, trsMat(gx, 1.55 + (pend ? bob : 0), gz, sealAngle * 0.7, 0.26, 0.32, 0.26), rotY3(sealAngle * 0.7), pend ? [0.96, 0.62, 0.04, 1] : [0.20, 0.83, 0.60, 1], pend ? [0.28, 0.18, 0.02] : [0.05, 0.18, 0.12]);
      addHit(`gate:${g.gate_id}`, "gate", g, gx, 1.4, gz, 20, 65);
    });
    const approvers = scene.human_approvers?.length ? scene.human_approvers
      : [{ id: "standby", gate_id: "G0-G4", room_id: "governance", label: "Human Approver · Mezzanine", position: { x: 24.8, y: 0.07, z: 4.3 }, color: "#f59e0b" }];
    for (const h of approvers) {
      const k = `approver:${h.id}`, em = selKey === k || hoverKey === k ? [0.24, 0.18, 0.06] : [0, 0, 0];
      if (!drawGlb("human-approver", h.position.x, 0.07, h.position.z, 0, 1.0, em)) drawAvatar(h.position.x, 0.07, h.position.z, hexRgb(h.color, 1), em);
      addHit(k, "approver", h, h.position.x, 1.0, h.position.z, 26, 85);
    }

    // Active Stage Desks + Worker GLB instances + Corridor Locomotion + Blast Halos
    const ps = live ? 1 + Math.sin(pulse * 2.4) * 0.1 : 1;
    for (const d of scene.desks) {
      const p = d.position, ap = d.avatar.position, k = `desk:${d.task_id}`, hl = selKey === k || hoverKey === k;
      const em = hl ? [0.18, 0.28, 0.38] : [0, 0, 0], lift = (d.avatar.animated || walks.has(d.task_id)) && live ? Math.abs(Math.sin(pulse * 3.0)) * 0.1 : 0;
      if (!glbModels.worker || walks.has(d.task_id)) {
        drawBox(p.x, 0.07, p.z, 1.65, 0.68, 0.95, hl ? [0.22, 0.56, 0.88, 1] : (lt ? [0.76, 0.82, 0.90, 1] : [0.16, 0.24, 0.38, 1]));
        drawBox(p.x, 0.75, p.z - 0.24, 0.78, 0.42, 0.1, hexRgb(d.avatar.color, 0.92), [0.06, 0.1, 0.14]);
      }
      const slot = d.avatar.glb_slot === "librarian" && glbModels.librarian ? "librarian" : "worker";
      if (!drawGlb(slot, ap.x, 0.08 + lift, ap.z, 0, 1.0, em)) drawAvatar(ap.x, 0.08 + lift, ap.z, hexRgb(d.avatar.color, 1), em);
      if (d.blast_halo?.visible) drawBox(p.x, 0.04, p.z, d.blast_halo.radius * 2 * ps, 0.04, d.blast_halo.radius * 2 * ps, hexRgb(d.blast_halo.color, 0.24));
      addHit(k, "desk", d, ap.x, 1.0, ap.z, 28, 90);
    }

    gl.depthMask(false);
    for (const { r, hl } of walls) {
      const b = r.bounds, wh = r.wing === "spine" ? 0.52 : 2.15;
      const wCol = hexRgb(r.color, hl ? 0.34 : (r.read_only ? 0.26 : 0.16)), rail = hexRgb(r.color, hl ? 0.92 : 0.68);
      drawBox(b.x + b.w * 0.5, 0.07, b.z + 0.05, b.w, wh, 0.08, wCol); drawBox(b.x + 0.05, 0.07, b.z + b.d * 0.5, 0.08, wh, b.d, wCol);
      drawBox(b.x + b.w * 0.5, 0.07 + wh, b.z + 0.05, b.w, 0.07, 0.1, rail); drawBox(b.x + 0.05, 0.07 + wh, b.z + b.d * 0.5, 0.1, 0.07, b.d, rail);
    }
    gl.depthMask(true);
  }
  function render2DFallback() {
    resize(); const w = canvas.width, h = canvas.height, lt = isLight(), { vp } = computeCamera();
    lastVp = vp; hitList = []; ctx2d.fillStyle = lt ? "#eaf0f7" : "#070d19"; ctx2d.fillRect(0, 0, w, h);
    for (const r of scene.rooms) {
      const p = project(vp, r.center.x, 0.1, r.center.z, w, h); if (!p) continue;
      ctx2d.fillStyle = lt ? "rgba(3,105,161,0.12)" : "rgba(56,189,248,0.14)"; ctx2d.strokeStyle = scene.frozen ? "#64748b" : r.color;
      ctx2d.fillRect(p[0] - 46, p[1] - 24, 92, 48); ctx2d.strokeRect(p[0] - 46, p[1] - 24, 92, 48);
      addHit(`room:${r.id}`, "room", r, r.center.x, 0.2, r.center.z, 48, 10);
    }
    for (const d of scene.desks) {
      const p = project(vp, d.avatar.position.x, 0.9, d.avatar.position.z, w, h); if (!p) continue;
      ctx2d.fillStyle = scene.frozen ? "#64748b" : d.avatar.color; ctx2d.beginPath(); ctx2d.arc(p[0], p[1], 10, 0, Math.PI * 2); ctx2d.fill();
      addHit(`desk:${d.task_id}`, "desk", d, d.avatar.position.x, 0.9, d.avatar.position.z, 22, 90);
    }
  }
  function drawLabels() {
    const w = labelCanvas.width, h = labelCanvas.height, lt = isLight(), list = [];
    labelCtx.clearRect(0, 0, w, h); if (!lastVp) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    labelCtx.font = `600 ${Math.round(11 * dpr)}px "Inter", system-ui, sans-serif`;
    const add = (x, y, z, text, priority, color) => {
      const p = project(lastVp, x, y, z, w, h); if (!p) return;
      const tw = labelCtx.measureText(text).width + 14 * dpr, lh = 20 * dpr;
      list.push({ x: p[0] - tw * 0.5, y: p[1] - lh * 0.5, w: tw, h: lh, text, priority, color });
    };
    scene.rooms.forEach((r) => add(r.center.x, 2.3, r.center.z, r.name, 50, r.color));
    scene.desks.forEach((d) => add(d.avatar.position.x, 2.25, d.avatar.position.z, d.label.text, d.label.priority, d.avatar.color));
    add(15.2, 2.4, 3.05, "Manager HQ", 62, "#d9a066"); add(32.5, 2.6, 3.4, "Ed25519 DSSE Seal", 58, "#f59e0b");
    (scene.shackles || []).forEach((s) => add(s.position.x, 2.4, s.position.z, s.label.text, 95, s.color));
    for (const l of cullLabels(list)) {
      labelCtx.fillStyle = lt ? "rgba(255,255,255,0.9)" : "rgba(11,17,28,0.86)"; labelCtx.fillRect(l.x, l.y, l.w, l.h);
      labelCtx.strokeStyle = scene.frozen ? "#64748b" : l.color; labelCtx.lineWidth = Math.max(1, dpr); labelCtx.strokeRect(l.x, l.y, l.w, l.h);
      labelCtx.fillStyle = lt ? "#0f172a" : "#e8eef7"; labelCtx.fillText(l.text, l.x + 7 * dpr, l.y + 13.5 * dpr);
    }
  }
  function advanceWalks(dt) {
    if (scene.frozen || !scene.connected) return;
    for (const [tid, w] of walks.entries()) {
      const d = scene.desks.find((x) => x.task_id === tid);
      if (!d || w.seg >= w.waypoints.length - 1) { walks.delete(tid); continue; }
      const a = w.waypoints[w.seg], b = w.waypoints[w.seg + 1];
      w.t += (dt * 4.5) / Math.max(0.1, Math.hypot(b.x - a.x, b.z - a.z));
      if (w.t >= 1) { w.seg += 1; w.t = 0; }
      const cur = w.waypoints[Math.min(w.seg, w.waypoints.length - 1)], nxt = w.waypoints[Math.min(w.seg + 1, w.waypoints.length - 1)];
      d.avatar.position.x = +(cur.x + (nxt.x - cur.x) * w.t).toFixed(2); d.avatar.position.z = +(cur.z + (nxt.z - cur.z) * w.t).toFixed(2);
      if (w.seg >= w.waypoints.length - 1) { d.avatar.position.x = d.position.x; d.avatar.position.z = +(d.position.z + 0.55).toFixed(2); walks.delete(tid); }
    }
  }
  const renderFrame = () => { if (gpu) renderWebGL2(); else if (ctx2d) render2DFallback(); drawLabels(); };
  const hasLiveMotion = () => !scene.frozen && scene.connected;
  function syncLoop() {
    if (animId) { cancelAnimationFrame(animId); animId = 0; }
    if (document.hidden) return;
    renderFrame();
    if (!hasLiveMotion() && !Object.keys(tgt).some((k) => Math.abs(tgt[k] - cam[k]) > 1e-3)) return;
    lastTs = performance.now();
    const tick = (now) => {
      if (document.hidden) { animId = 0; return; }
      const dt = Math.min(0.05, Math.max(0.004, (now - lastTs) / 1000)), k = Math.min(1, dt * 8.5); lastTs = now;
      let camMoving = false;
      for (const key of ["yaw", "pitch", "dist", "tx", "tz"]) {
        const df = tgt[key] - cam[key]; if (Math.abs(df) > 1e-3) { cam[key] += df * k; camMoving = true; } else cam[key] = tgt[key];
      }
      const live = hasLiveMotion(); if (live) { pulse += dt * 1.6; advanceWalks(dt); }
      renderFrame(); animId = (live || camMoving) ? requestAnimationFrame(tick) : 0;
    };
    animId = requestAnimationFrame(tick);
  }
  function pickAt(cx, cy) {
    if (!lastVp) return null;
    const rect = canvas.getBoundingClientRect(), dpr = Math.min(window.devicePixelRatio || 1, 2);
    const mx = (cx - rect.left) * (canvas.width / Math.max(1, rect.width)), my = (cy - rect.top) * (canvas.height / Math.max(1, rect.height));
    let best = null, bestScore = -Infinity;
    for (const h of hitList) {
      const p = project(lastVp, h.x, h.y, h.z, canvas.width, canvas.height); if (!p) continue;
      const d = Math.hypot(mx - p[0], my - p[1]);
      if (d <= h.r * dpr && h.pri - d * 0.25 > bestScore) { bestScore = h.pri - d * 0.25; best = h; }
    }
    return best;
  }
  let drag = null;
  canvas.addEventListener("contextmenu", (e) => e.preventDefault());
  canvas.addEventListener("pointerdown", (e) => { drag = { x: e.clientX, y: e.clientY, sx: e.clientX, sy: e.clientY, pan: e.shiftKey || e.button === 2 }; canvas.classList.add("dragging"); });
  window.addEventListener("pointermove", (e) => {
    if (!drag) {
      const hit = pickAt(e.clientX, e.clientY), nk = hit ? hit.key : null;
      if (nk !== hoverKey) { hoverKey = nk; canvas.classList.toggle("hovering", Boolean(nk)); if (!animId) renderFrame(); }
      return;
    }
    const dx = e.clientX - drag.x, dy = e.clientY - drag.y; drag.x = e.clientX; drag.y = e.clientY;
    if (drag.pan) {
      const s = 0.045 * (tgt.dist / 30);
      tgt.tx -= (dx * Math.cos(tgt.yaw) - dy * Math.sin(tgt.yaw)) * s; tgt.tz -= (dx * Math.sin(tgt.yaw) + dy * Math.cos(tgt.yaw)) * s;
    } else { tgt.yaw -= dx * 0.008; tgt.pitch = Math.max(0.20, Math.min(1.50, tgt.pitch + dy * 0.006)); }
    syncLoop();
  });
  window.addEventListener("pointerup", (e) => {
    if (!drag) return;
    const mv = Math.hypot(e.clientX - drag.sx, e.clientY - drag.sy); drag = null; canvas.classList.remove("dragging");
    if (mv < 5) { const hit = pickAt(e.clientX, e.clientY); if (hit) { selKey = hit.key; onSelect?.(hit); syncLoop(); } }
  });
  canvas.addEventListener("wheel", (e) => { e.preventDefault(); tgt.dist = Math.max(8, Math.min(72, tgt.dist * (e.deltaY > 0 ? 1.09 : 0.91))); syncLoop(); }, { passive: false });
  window.addEventListener("resize", () => syncLoop());
  return {
    gl, syncLoop, renderFrame,
    setGlbModels(m) { glbModels = m || {}; syncLoop(); },
    setCameraMode(mode) { cameraMode = PRESETS[mode] ? mode : "overview"; tgt = { ...PRESETS[cameraMode] }; syncLoop(); },
    resetCamera() { tgt = { ...(PRESETS[cameraMode] || PRESETS.overview) }; syncLoop(); },
    focusPoint(x, z, dist = 17) { tgt.tx = x; tgt.tz = z; tgt.dist = dist; syncLoop(); },
    selectKey(k) { selKey = k; syncLoop(); },
    startWalk(tid, wps) { if (!scene.frozen && scene.connected && wps?.length >= 2) { walks.set(tid, { waypoints: wps, seg: 0, t: 0 }); syncLoop(); } },
  };
}
