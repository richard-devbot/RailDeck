// Crisp Frosted-Glass 2D HTML HUD, Live KPIs, GLB Status/Attributions & Live Agent Trace Drawer.
const $ = (id) => document.getElementById(id);

function el(tag, props = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "className") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k === "dataset") Object.assign(node.dataset, v);
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2).toLowerCase(), v);
    else if (v != null) node.setAttribute(k, String(v));
  }
  for (const ch of children) {
    if (ch != null) node.appendChild(typeof ch === "string" ? document.createTextNode(ch) : ch);
  }
  return node;
}

const clear = (n) => { while (n?.firstChild) n.removeChild(n.firstChild); };
const fmtCost = (usd, unpriced = 0) => usd == null
  ? (unpriced > 0 ? `unpriced (${unpriced})` : "unpriced")
  : `$${Number(usd).toFixed(4)}${unpriced > 0 ? ` (+${unpriced} unpriced)` : ""}`;
const fmtNum = (n) => {
  const v = Number(n || 0);
  return v >= 1_000_000 ? `${(v / 1_000_000).toFixed(1)}M` : v >= 1_000 ? `${(v / 1_000).toFixed(1)}k` : String(v);
};

export function createHudInspector({ scene, sceneCtrl }) {
  const mirror = $("semantic-studio"), drawer = $("desk-inspector");
  const dTitle = $("inspector-title"), dBody = $("inspector-body"), dLinks = $("inspector-links");
  const rowsEl = $("studio3d-desk-rows"), mStrip = $("studio3d-missions");
  const hList = $("studio3d-humans"), sList = $("studio3d-shackles");

  let glbState = { loaded: 0, total: 6, mode: "procedural" };
  let overviewMetrics = null, fetchToken = 0;

  const runQ = () => (scene.run_id && scene.run_id !== "none" && scene.run_id !== "unknown-run"
    ? `?run_id=${encodeURIComponent(scene.run_id)}` : "");
  const csrfToken = () => document.querySelector('meta[name="csrf-token"]')?.getAttribute("content") || scene.csrf_hint || "";

  function ensureHudChrome() {
    const topNav = document.querySelector(".top-nav, .hud-topbar");
    if (!$("studio3d-kpi-bar") && topNav) {
      topNav.appendChild(el("div", { id: "studio3d-kpi-bar", className: "hud-kpis", "aria-label": "Live Run KPIs" }));
    }
    if (mirror && !mirror.dataset.collapsed) mirror.dataset.collapsed = sceneCtrl.gl ? "true" : "false";
    const ctrlHost = topNav?.querySelector(".controls") || topNav;
    let semBtn = $("semantic-toggle-btn");
    if (!semBtn && ctrlHost && mirror) {
      semBtn = el("button", { id: "semantic-toggle-btn", type: "button", text: "Semantic View" });
      ctrlHost.prepend(semBtn);
    }
    if (semBtn && mirror) {
      const open = mirror.dataset.collapsed !== "true";
      semBtn.setAttribute("aria-expanded", open ? "true" : "false");
      semBtn.setAttribute("aria-pressed", open ? "true" : "false");
      semBtn.addEventListener("click", () => toggleSemantic());
    }
    let bottom = document.querySelector(".hud-bottom");
    if (!bottom) {
      bottom = el("div", { className: "hud-bottom", role: "region", "aria-label": "Camera and GLB Cast" });
      for (const [m, lbl] of [["overview", "Overview"], ["follow", "Follow"], ["cinema", "Cinema"], ["top-down", "Top-Down"]]) {
        bottom.appendChild(el("button", { type: "button", "data-camera-mode": m, "aria-pressed": m === "overview" ? "true" : "false", text: lbl }));
      }
      bottom.appendChild(el("button", { type: "button", text: "Reset", onClick: () => sceneCtrl.resetCamera() }));
      document.body.appendChild(bottom);
    }
    let glbPill = $("glb-status-pill");
    if (!glbPill) {
      glbPill = el("button", { id: "glb-status-pill", type: "button", className: "pill pill-btn", text: "GLB 0/6 · Procedural" });
      bottom.appendChild(glbPill);
    }
    glbPill.addEventListener("click", () => openAttributionsModal());
  }

  function toggleSemantic(forceOpen) {
    if (!mirror) return;
    const collapsed = forceOpen == null ? mirror.dataset.collapsed !== "true" : !forceOpen;
    mirror.dataset.collapsed = collapsed ? "true" : "false";
    const btn = $("semantic-toggle-btn");
    if (btn) {
      btn.setAttribute("aria-expanded", collapsed ? "false" : "true");
      btn.setAttribute("aria-pressed", collapsed ? "false" : "true");
    }
  }

  function updateKpiBar(data) {
    overviewMetrics = data;
    const bar = $("studio3d-kpi-bar");
    if (!bar || !data) return;
    const glbPill = $("glb-status-pill");
    const keepGlbInBar = glbPill && glbPill.parentElement === bar;
    clear(bar);
    const t = data.tokens_and_cost || {}, g = data.governance || {}, tr = data.trust || {};
    const pendingGates = g.pending_gates_count
      ?? (Array.isArray(g.pending_gates) ? g.pending_gates.length : g.pending_gate_count ?? 0);
    const driftCount = tr.drift_findings_count ?? tr.drift_findings ?? 0;
    const totalTokens = t.total_tokens ?? ((t.input_tokens || 0) + (t.output_tokens || 0));
    const unpriced = Number(t.unpriced_entries || 0);
    const costLabel = fmtCost(t.priced_cost_usd, unpriced);
    const dsseCount = tr.verified_attestations ?? tr.attestation_count ?? 0;
    const pills = [
      ["gates", "Gates", String(pendingGates), pendingGates > 0 ? "pill-warn" : "pill-ok", `${pendingGates} pending human gates`],
      ["drift", "Drift", String(driftCount), driftCount > 0 ? "pill-crit" : "pill-ok", `${driftCount} traceability drift findings`],
      ["tokens", "Tokens", fmtNum(totalTokens), "", `${fmtNum(t.input_tokens)} in / ${fmtNum(t.output_tokens)} out`],
      ["cost", "Cost", costLabel, unpriced > 0 ? "pill-warn" : "", t.cost_display || costLabel],
      ["attestations", "DSSE", String(dsseCount), dsseCount > 0 ? "pill-ok" : "", `${dsseCount} verified DSSE attestations`],
    ];
    for (const [key, label, val, cls, tip] of pills) {
      bar.appendChild(el("span", { className: `pill mono ${cls}`.trim(), dataset: { kpi: key }, title: tip, text: `${label}: ${val}` }));
    }
    if (keepGlbInBar) bar.appendChild(glbPill);
  }

  function updateGlbStatus({ loaded, total }) {
    glbState = { loaded, total, mode: loaded > 0 ? "glb" : "procedural" };
    const pill = $("glb-status-pill");
    if (!pill) return;
    pill.textContent = loaded > 0 ? `GLB ${loaded}/${total}` : `Procedural 0/${total}`;
    pill.title = loaded > 0
      ? `GLB ${loaded}/${total} real models loaded · click for attributions`
      : "Procedural fallback · click for GLB import instructions";
    pill.className = `pill pill-btn ${loaded >= total ? "pill-ok" : loaded > 0 ? "pill-info" : "pill-warn"}`;
  }

  async function openAttributionsModal() {
    let dlg = $("glb-attr-modal");
    if (!dlg) {
      dlg = el("dialog", { id: "glb-attr-modal", className: "glb-modal", "aria-label": "Studio 3D GLB Cast & Attributions" });
      document.body.appendChild(dlg);
    }
    clear(dlg);
    const pre = el("pre", { className: "mono", text: "Loading attributions..." });
    dlg.appendChild(el("div", { className: "drawer-head" }, [
      el("h3", { text: `Studio 3D GLB Cast (${glbState.loaded}/${glbState.total})` }),
      el("button", { type: "button", text: "Close", onClick: () => dlg.close() }),
    ]));
    dlg.appendChild(el("p", { className: "mono", text: "Import local GLBs: rdk studio3d assets import <models-dir>" }));
    dlg.appendChild(pre);
    dlg.showModal?.();
    try {
      const r = await fetch("/api/studio3d/attributions", { credentials: "same-origin" });
      pre.textContent = r.ok ? await r.text() : "No local ATTRIBUTIONS.md found (procedural fallback active).";
    } catch { pre.textContent = "Unable to load /api/studio3d/attributions."; }
  }

  const addLink = (href, text) => dLinks?.appendChild(el("a", { className: "btn-link", href, text }));
  function appendDl(parent, pairs) {
    const dl = el("dl");
    for (const [k, v] of pairs) {
      dl.appendChild(el("dt", { text: k }));
      dl.appendChild(el("dd", { className: "mono", text: String(v ?? "—") }));
    }
    parent.appendChild(dl);
  }

  function renderWhisperForm(taskId) {
    const status = el("div", { className: "mono" });
    const input = el("textarea", { rows: "2", placeholder: `Whisper instruction to ${taskId}...`, "aria-label": "Whisper message" });
    const form = el("form", {
      className: "whisper-form",
      onSubmit: async (ev) => {
        ev.preventDefault();
        const message = input.value.trim();
        if (!message) return;
        status.textContent = "Sending whisper...";
        const headers = { "Content-Type": "application/json" };
        if (csrfToken()) headers["X-Raildeck-CSRF"] = csrfToken();
        try {
          const apprTok = window.sessionStorage.getItem("rdk_approve_token");
          if (apprTok) headers["X-Raildeck-Approve-Token"] = apprTok;
        } catch {}
        try {
          const r = await fetch("/api/steer/whisper", {
            method: "POST", credentials: "same-origin", headers,
            body: JSON.stringify({ run_id: scene.run_id, task_id: taskId, message, command_id: `w3d-${Date.now()}`, expected_revision: Number(scene.revision || 0) }),
          });
          const body = await r.json().catch(() => ({}));
          if (r.ok) {
            input.value = "";
            if (body.revision != null) scene.revision = body.revision;
            status.textContent = `Delivered (seq #${body.seq ?? "ack"})`;
          } else status.textContent = `Rejected (${r.status}): ${body.error || "auth/revision required"}`;
        } catch { status.textContent = "Network error sending whisper."; }
      },
    }, [input, el("button", { type: "submit", text: "Send Whisper" }), status]);
    return el("div", { className: "drawer-section" }, [el("h4", { text: "Direct Manager Whisper" }), form]);
  }

  async function hydrateDeskTrace(desk, traceBox, tok) {
    const q = runQ(), sep = q ? "&" : "?";
    try {
      const [trRes, revRes] = await Promise.all([
        fetch(`/api/agents/trace${q}`, { credentials: "same-origin" }).catch(() => null),
        fetch(`/api/review${q}${sep}task_id=${encodeURIComponent(desk.task_id)}`, { credentials: "same-origin" }).catch(() => null),
      ]);
      if (tok !== fetchToken) return;
      clear(traceBox);
      const trData = trRes?.ok ? await trRes.json().catch(() => null) : null;
      const revData = revRes?.ok ? await revRes.json().catch(() => null) : null;
      const rec = (trData?.tasks || trData?.agents || trData?.items || []).find((t) => t.task_id === desk.task_id) || null;
      const attempts = rec?.attempts || revData?.attempts || [];
      traceBox.appendChild(el("h4", { text: `Live Agent Trace (${attempts.length} attempts)` }));
      if (!attempts.length) {
        traceBox.appendChild(el("div", { className: "trace-card", text: "No attempt records yet." }));
      } else {
        for (const a of attempts.slice(-4).reverse()) {
          const card = el("div", { className: "trace-card mono" }, [
            el("strong", { text: `${a.attempt_id || "attempt"} · ${a.verdict || a.state || "running"}` }),
            el("span", { text: `Tokens: ${fmtNum(a.input_tokens)} in / ${fmtNum(a.output_tokens)} out · Cost: ${fmtCost(a.cost_usd)}` }),
            el("span", { text: `Exec: ${a.agent_exec_ms ?? 0}ms · Wait: ${a.human_wait_ms ?? 0}ms · Epoch: ${a.fencing_epoch ?? 0}` }),
          ]);
          if (a.failure_signature) card.appendChild(el("span", { text: `Failure: ${a.failure_signature}` }));
          traceBox.appendChild(card);
        }
      }
      const evList = rec?.evidence || revData?.evidence || [];
      if (evList.length) {
        traceBox.appendChild(el("h4", { text: `Evidence Receipts (${evList.length})` }));
        for (const ev of evList.slice(0, 4)) {
          const sha = String(ev.sha256_hex || ev.sha256 || ev.digest || "").slice(0, 16);
          traceBox.appendChild(el("div", { className: "trace-card mono", text: `${ev.kind || "artifact"} · sha256:${sha}...` }));
        }
      }
      const dor = (scene.governance?.dor_queue || []).filter((x) => !x.answer);
      if (dor.length) {
        traceBox.appendChild(el("h4", { text: `Open DoR Questions (${dor.length})` }));
        for (const qItem of dor.slice(0, 3)) {
          traceBox.appendChild(el("div", { className: "trace-card", text: `${qItem.question_id || "DoR"}: ${qItem.question || ""}` }));
        }
      }
    } catch { if (tok === fetchToken) traceBox.textContent = "Live trace endpoint unavailable."; }
  }

  function openInspector(hit) {
    if (!drawer || !hit) return;
    const tok = ++fetchToken, q = runQ();
    clear(dBody); clear(dLinks);
    if (hit.kind === "desk") {
      const d = hit.data; dTitle.textContent = d.task_id;
      appendDl(dBody, [["Title", d.title || d.task_id], ["Role", d.role], ["Stage", d.stage], ["Room", d.room_id], ["Status", d.status_label], ["Attempt", d.active_attempt], ["Blast", d.blast_radius], ["Last Seq", d.last_event_seq]]);
      const traceBox = el("div", { className: "drawer-section" }, [el("span", { className: "mono", text: "Loading live agent trace..." })]);
      dBody.appendChild(traceBox); dBody.appendChild(renderWhisperForm(d.task_id));
      hydrateDeskTrace(d, traceBox, tok);
      addLink(`/inbox${q}`, "Approvals & Alerts"); addLink(`/agents${q}`, "Agents");
      addLink(`/workspace${q}`, "Workspace"); addLink(`/audit${q}`, "Evidence & Audit");
    } else if (hit.kind === "room") {
      const r = hit.data, desks = scene.desks.filter((d) => d.room_id === r.id);
      dTitle.textContent = r.name;
      appendDl(dBody, [["Room ID", r.id], ["Wing", r.wing], ["Desks", desks.length], ["Access", r.read_only ? "Read-Only" : "Read/Write"]]);
      if (desks.length) {
        const ul = el("ul", { className: "drawer-list" }, desks.map((d) =>
          el("li", {}, [el("button", { type: "button", text: `${d.task_id} · ${d.status_label}`, onClick: () => openInspector({ kind: "desk", data: d }) })])));
        dBody.appendChild(el("div", { className: "drawer-section" }, [el("h4", { text: "Workstations" }), ul]));
      }
      addLink(`/${q}`, "Overview");
    } else if (hit.kind === "gate" || hit.kind === "approver") {
      dTitle.textContent = hit.kind === "gate" ? `Gate ${hit.data.gate_id}` : hit.data.label;
      appendDl(dBody, [["Gate", hit.data.gate_id || "G0–G4"], ["Status", hit.data.status || "Pending Review"], ["SoD", "Dual-Principal Enforced"], ["Blocking DoR", scene.governance?.blocking_dor_count ?? 0]]);
      addLink(`/inbox${q}`, "Approvals & Alerts"); addLink(`/${q}`, "Overview");
    } else if (hit.kind === "vault" || hit.kind === "librarian") {
      const v = scene.evidence_vault || {};
      dTitle.textContent = hit.kind === "vault" ? "Evidence Vault · DSSE Seal" : "Skills & Memory Library";
      appendDl(dBody, [["Sealed Blobs", v.blob_count ?? 0], ["Permissions", v.permissions || "0400"], ["Hash", v.hash_algorithm || "SHA-256"], ["Drift", `${v.drift_status || "clean"} (${v.drift_findings ?? 0})`], ["DSSE Verified", overviewMetrics?.trust?.verified_attestations ?? "—"]]);
      addLink(`/audit${q}`, "Evidence & Audit");
    } else if (hit.kind === "mission") {
      const m = hit.data; dTitle.textContent = `Mission ${m.code}`;
      appendDl(dBody, [["ID", m.id], ["Title", m.title], ["Status", m.status], ["Stages", (m.stages || []).join(", ")]]);
      addLink(`/${q}`, "Overview");
    } else {
      dTitle.textContent = "Orchestrator HQ · Manager";
      appendDl(dBody, [["Run", scene.run_id], ["State", scene.run_state], ["Autonomy", scene.autonomy_level], ["Tier", scene.enforcement_tier]]);
      addLink(`/${q}`, "Overview"); addLink(`/agents${q}`, "Agents"); addLink(`/spend${q}`, "Spend & Telemetry");
    }
    drawer.hidden = false;
  }

  function renderMirrorRows() {
    if (rowsEl) {
      clear(rowsEl);
      if (!scene.desks.length) rowsEl.appendChild(el("tr", {}, [el("td", { colspan: "6", text: "No active desks projected." })]));
      else for (const d of scene.desks) {
        rowsEl.appendChild(el("tr", { dataset: { taskId: d.task_id }, onClick: () => {
          sceneCtrl.selectKey(`desk:${d.task_id}`); sceneCtrl.focusPoint(d.avatar.position.x, d.avatar.position.z);
          openInspector({ kind: "desk", data: d });
        } }, [d.task_id, d.role, d.room_id, d.status_label, d.blast_radius, d.last_event_seq].map((v) => el("td", { text: String(v) }))));
      }
    }
    if (mStrip) {
      clear(mStrip);
      for (const m of scene.missions || []) {
        mStrip.appendChild(el("button", { type: "button", className: "m-chip", dataset: { missionId: m.id, status: m.status }, text: `${m.code} · ${m.title}`, onClick: () => openInspector({ kind: "mission", data: m }) }));
      }
    }
    if (hList) { clear(hList); (scene.human_approvers || []).forEach((h) => hList.appendChild(el("li", { text: `${h.label} (Orchestrator HQ)` }))); hList.hidden = !(scene.human_approvers?.length); }
    if (sList) { clear(sList); (scene.shackles || []).forEach((s) => sList.appendChild(el("li", { text: `Locked Gate: ${s.gate_id} (${s.room_id})` }))); sList.hidden = !(scene.shackles?.length); }
  }

  function closeInspector() { if (drawer) drawer.hidden = true; sceneCtrl.selectKey(null); }
  ensureHudChrome();
  $("inspector-close")?.addEventListener("click", closeInspector);
  renderMirrorRows();
  return { openInspector, closeInspector, renderMirrorRows, updateKpiBar, updateGlbStatus, toggleSemantic, openAttributionsModal };
}
