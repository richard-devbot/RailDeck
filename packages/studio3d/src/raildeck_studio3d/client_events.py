"""Corridor locomotion, inspector drawer, live WS sync, and camera controls JS."""

from __future__ import annotations

from typing import Final

RENDER_SCRIPT_TAIL: Final[str] = r"""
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
  modeEl.textContent = glCtx ? "WebGL2 Cutaway" : "2D Isometric Fallback";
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
