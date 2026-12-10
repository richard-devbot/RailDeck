/**
 * Interactive Frosted-Glass HUD, Desk Trace + Pause/Resume/Whisper Steering,
 * DSSE Evidence Vault Inspector, Shared OS Action Center Hook, and Outbox Event Replay.
 */
const $ = (id) => document.getElementById(id);

function el(tag, props = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'className') node.className = v;
    else if (k === 'text') node.textContent = v;
    else if (k === 'dataset') Object.assign(node.dataset, v);
    else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2).toLowerCase(), v);
    else if (v != null) node.setAttribute(k, String(v));
  }
  for (const ch of children) {
    if (ch != null) node.appendChild(typeof ch === 'string' ? document.createTextNode(ch) : ch);
  }
  return node;
}

const clear = (n) => { while (n?.firstChild) n.removeChild(n.firstChild); };
const fmtCost = (usd, unpriced = 0) => (usd == null
  ? (unpriced > 0 ? `unpriced (${unpriced})` : 'unpriced')
  : `$${Number(usd).toFixed(4)}${unpriced > 0 ? ` (+${unpriced} unpriced)` : ''}`);
const fmtNum = (n) => {
  const v = Number(n || 0);
  return v >= 1_000_000 ? `${(v / 1_000_000).toFixed(1)}M` : v >= 1_000 ? `${(v / 1_000).toFixed(1)}k` : String(v);
};

export function createHudInspector({ scene, sceneCtrl, onReplayEvent = () => {} }) {
  const mirror = $('semantic-studio');
  const drawer = $('desk-inspector');
  const dTitle = $('inspector-title');
  const dBody = $('inspector-body');
  const dLinks = $('inspector-links');
  const rowsEl = $('studio3d-desk-rows');
  const mStrip = $('studio3d-missions');
  const hList = $('studio3d-humans');
  const sList = $('studio3d-shackles');

  let glbState = { loaded: 0, total: 6, mode: 'procedural' };
  let overviewMetrics = null;
  let fetchToken = 0;
  let replayTimer = 0;

  const validRunId = () => {
    const r = String(scene.run_id || '').trim();
    return r && r !== 'none' && r !== 'unknown-run' ? r : '';
  };
  const runQ = () => {
    const rid = validRunId();
    return rid ? `?run_id=${encodeURIComponent(rid)}` : '';
  };

  function authHeaders() {
    const h = { 'Content-Type': 'application/json' };
    const csrf = document.querySelector('meta[name="rdk-csrf-hint"]')?.getAttribute('content')
      || document.querySelector('meta[name="csrf-token"]')?.getAttribute('content')
      || document.body?.dataset?.csrfHint || scene.csrf_hint || '';
    if (csrf) h['X-Raildeck-CSRF'] = csrf;
    try {
      const tok = window.sessionStorage.getItem('rdk_approve_token');
      if (tok) h['X-Raildeck-Approve-Token'] = tok;
    } catch {}
    return h;
  }

  function promptUnlockModal() {
    const modal = $('approver-modal');
    if (modal && !modal.open) modal.showModal?.();
  }

  function ensureHudChrome() {
    if (mirror && !mirror.dataset.collapsed) mirror.dataset.collapsed = sceneCtrl.gl ? 'true' : 'false';
    const semBtn = $('semantic-toggle-btn');
    if (semBtn && mirror) {
      const open = mirror.dataset.collapsed !== 'true';
      semBtn.setAttribute('aria-expanded', String(open));
      semBtn.setAttribute('aria-pressed', String(open));
      semBtn.addEventListener('click', () => toggleSemantic());
    }
    let bottom = document.querySelector('.hud-bottom');
    if (!bottom) {
      bottom = el('div', { className: 'hud-bottom', role: 'region', 'aria-label': 'Camera, Replay and GLB Cast' });
      for (const [m, lbl] of [['overview', 'Overview'], ['follow', 'Follow'], ['cinema', 'Cinema'], ['top-down', 'Top-Down']]) {
        bottom.appendChild(el('button', { type: 'button', 'data-camera-mode': m, 'aria-pressed': m === 'overview' ? 'true' : 'false', text: lbl }));
      }
      bottom.appendChild(el('button', { type: 'button', text: 'Reset', onClick: () => sceneCtrl.resetCamera() }));
      bottom.appendChild(el('button', { id: 'studio3d-replay-btn', type: 'button', text: 'Replay Outbox', onClick: () => toggleReplay() }));
      bottom.appendChild(el('span', { id: 'studio3d-replay-status', className: 'pill mono', text: 'Live' }));
      document.body.appendChild(bottom);
    }
    $('glb-status-pill')?.addEventListener('click', () => openAttributionsModal());

    // Wire shared OS Topbar pills to open #rdk-os-drawer only when os-drawer.js is absent.
    document.querySelectorAll('[data-open-os-drawer]').forEach((btn) => {
      btn.addEventListener('click', () => {
        if (window.__rdkOsDrawer) return;
        openOsDrawer({ section: btn.dataset.openOsDrawer || 'decisions' });
      });
    });
  }

  function stopReplay() {
    if (replayTimer) { window.clearInterval(replayTimer); replayTimer = 0; }
    const btn = $('studio3d-replay-btn');
    const st = $('studio3d-replay-status');
    if (btn) btn.textContent = 'Replay Outbox';
    if (st) st.textContent = 'Live';
  }

  async function toggleReplay() {
    if (replayTimer) { stopReplay(); return; }
    const btn = $('studio3d-replay-btn');
    const st = $('studio3d-replay-status');
    if (st) st.textContent = 'Loading events...';
    const q = runQ();
    const sep = q ? '&' : '?';
    try {
      const res = await fetch(`/api/events${q}${sep}after_seq=0&limit=500`, { credentials: 'same-origin' });
      if (!res.ok) { if (st) st.textContent = `Replay err (${res.status})`; return; }
      const data = await res.json();
      const events = Array.isArray(data?.events) ? data.events : Array.isArray(data) ? data : [];
      if (!events.length) { if (st) st.textContent = '0 persisted events'; return; }
      let idx = 0;
      if (btn) btn.textContent = 'Stop Replay';
      const step = () => {
        if (idx >= events.length) { stopReplay(); return; }
        const ev = events[idx];
        idx += 1;
        if (st) st.textContent = `Replay ${idx}/${events.length}`;
        onReplayEvent(ev);
      };
      step();
      replayTimer = window.setInterval(step, 700);
    } catch {
      if (st) st.textContent = 'Replay unavailable';
    }
  }

  function toggleSemantic(forceOpen) {
    if (!mirror) return;
    const collapsed = forceOpen == null ? mirror.dataset.collapsed !== 'true' : !forceOpen;
    mirror.dataset.collapsed = collapsed ? 'true' : 'false';
    const btn = $('semantic-toggle-btn');
    if (btn) {
      btn.setAttribute('aria-expanded', String(!collapsed));
      btn.setAttribute('aria-pressed', String(!collapsed));
    }
  }

  function updateKpiBar(data) {
    overviewMetrics = data;
    const bar = $('studio3d-kpi-bar');
    if (!bar || !data) return;
    const glbPill = $('glb-status-pill');
    const keepGlb = glbPill && glbPill.parentElement === bar;
    clear(bar);
    const t = data.tokens_and_cost || {};
    const g = data.governance || {};
    const tr = data.trust || {};
    const pendingGates = g.pending_gates_count ?? (Array.isArray(g.pending_gates) ? g.pending_gates.length : 0);
    const driftCount = tr.drift_findings_count ?? tr.drift_findings ?? 0;
    const totalTokens = t.total_tokens ?? ((t.input_tokens || 0) + (t.output_tokens || 0));
    const unpriced = Number(t.unpriced_entries || 0);
    const costLabel = fmtCost(t.priced_cost_usd, unpriced);
    const dsseCount = tr.verified_attestations ?? tr.attestation_count ?? 0;
    const pills = [
      ['gates', 'Gates', String(pendingGates), pendingGates > 0 ? 'pill-warn' : 'pill-ok'],
      ['drift', 'Drift', String(driftCount), driftCount > 0 ? 'pill-crit' : 'pill-ok'],
      ['tokens', 'Tokens', fmtNum(totalTokens), ''],
      ['cost', 'Cost', costLabel, unpriced > 0 ? 'pill-warn' : ''],
      ['attestations', 'DSSE', String(dsseCount), dsseCount > 0 ? 'pill-ok' : ''],
    ];
    for (const [key, label, val, cls] of pills) {
      bar.appendChild(el('span', { className: `pill mono ${cls}`.trim(), dataset: { kpi: key }, text: `${label}: ${val}` }));
    }
    if (keepGlb) bar.appendChild(glbPill);
    const actionBtn = $('os-action-pill');
    if (actionBtn) actionBtn.textContent = `Action Center (${pendingGates})`;
  }

  function updateGlbStatus({ loaded, total }) {
    glbState = { loaded, total, mode: loaded > 0 ? 'glb' : 'procedural' };
    const pill = $('glb-status-pill');
    if (!pill) return;
    pill.textContent = loaded > 0 ? `GLB ${loaded}/${total}` : `Procedural 0/${total}`;
    pill.className = `pill pill-btn ${loaded >= total ? 'pill-ok' : loaded > 0 ? 'pill-info' : 'pill-warn'}`;
  }

  async function openAttributionsModal() {
    let dlg = $('glb-attr-modal');
    if (!dlg) {
      dlg = el('dialog', { id: 'glb-attr-modal', className: 'glb-modal', 'aria-label': 'Studio 3D GLB Cast & Attributions' });
      document.body.appendChild(dlg);
    }
    clear(dlg);
    const pre = el('pre', { className: 'mono', text: 'Loading attributions...' });
    dlg.appendChild(el('div', { className: 'drawer-head' }, [
      el('h3', { text: `Studio 3D GLB Cast (${glbState.loaded}/${glbState.total})` }),
      el('button', { type: 'button', text: 'Close', onClick: () => dlg.close() }),
    ]));
    dlg.appendChild(el('p', { className: 'mono', text: 'Import local GLBs: rdk studio3d assets import <models-dir>' }));
    dlg.appendChild(pre);
    dlg.showModal?.();
    try {
      const r = await fetch('/api/studio3d/attributions', { credentials: 'same-origin' });
      pre.textContent = r.ok ? await r.text() : 'Procedural robot fallback active (0/6 local GLBs).';
    } catch { pre.textContent = 'Unable to load /api/studio3d/attributions.'; }
  }

  async function postSteer(endpoint, payload, statusEl) {
    const rid = validRunId();
    if (!rid) {
      statusEl.textContent = 'No active run to steer.';
      return false;
    }
    statusEl.textContent = 'Sending...';
    try {
      const res = await fetch(endpoint, {
        method: 'POST',
        credentials: 'same-origin',
        headers: authHeaders(),
        body: JSON.stringify({
          run_id: rid,
          command_id: `s3d-${Date.now()}`,
          expected_revision: Number(document.body?.dataset?.revision || scene.revision || 0),
          ...payload,
        }),
      });
      const body = await res.json().catch(() => ({}));
      if (res.ok) {
        if (body.revision != null) {
          scene.revision = Number(body.revision);
          if (document.body) document.body.dataset.revision = String(body.revision);
        }
        statusEl.textContent = `OK (seq #${body.seq ?? 'ack'})`;
        return true;
      }
      clear(statusEl);
      statusEl.appendChild(document.createTextNode(`Denied (${res.status}): ${body.error || 'approver unlock required'} `));
      if (res.status === 401 || res.status === 403) {
        statusEl.appendChild(el('button', { type: 'button', text: 'Unlock', onClick: () => promptUnlockModal() }));
      }
      return false;
    } catch {
      statusEl.textContent = 'Network error.';
      return false;
    }
  }

  function renderSteeringControls(taskId) {
    const status = el('div', { className: 'mono steer-status', role: 'status' });
    const actionsRow = el('div', { className: 'controls' }, [
      el('button', { type: 'button', text: 'Pause Run', onClick: () => postSteer('/api/steer/pause', { task_id: taskId, reason: 'studio3d_pause' }, status) }),
      el('button', { type: 'button', text: 'Resume Run', onClick: () => postSteer('/api/steer/resume', { task_id: taskId, reason: 'studio3d_resume' }, status) }),
    ]);
    const input = el('textarea', { rows: '2', placeholder: `Whisper instruction to ${taskId}...`, 'aria-label': 'Whisper message' });
    const form = el('form', {
      className: 'whisper-form',
      onSubmit: async (ev) => {
        ev.preventDefault();
        const message = input.value.trim();
        if (!message) return;
        const ok = await postSteer('/api/steer/whisper', { task_id: taskId, message }, status);
        if (ok) input.value = '';
      },
    }, [input, el('button', { type: 'submit', text: 'Send Whisper' }), status]);
    return el('div', { className: 'drawer-section' }, [el('h4', { text: 'Live Steering & Whisper' }), actionsRow, form]);
  }

  async function hydrateDeskTrace(desk, box, tok) {
    const q = runQ();
    const sep = q ? '&' : '?';
    try {
      const [trRes, revRes] = await Promise.all([
        fetch(`/api/agents/trace${q}`, { credentials: 'same-origin' }).catch(() => null),
        fetch(`/api/review${q}${sep}task_id=${encodeURIComponent(desk.task_id)}`, { credentials: 'same-origin' }).catch(() => null),
      ]);
      if (tok !== fetchToken) return;
      clear(box);
      const trData = trRes?.ok ? await trRes.json().catch(() => null) : null;
      const revData = revRes?.ok ? await revRes.json().catch(() => null) : null;
      const rec = (trData?.tasks || trData?.agents || trData?.items || []).find((t) => t.task_id === desk.task_id) || null;
      const attempts = rec?.attempts || revData?.attempts || [];
      box.appendChild(el('h4', { text: `Desk Trace (${attempts.length} attempts)` }));
      if (!attempts.length) box.appendChild(el('div', { className: 'trace-card', text: 'No attempts recorded yet.' }));
      for (const a of attempts.slice(-4).reverse()) {
        const card = el('div', { className: 'trace-card mono' }, [
          el('strong', { text: `${a.attempt_id || 'attempt'} · ${a.verdict || a.state || 'running'}` }),
          el('span', { text: `Tokens: ${fmtNum(a.input_tokens)} in / ${fmtNum(a.output_tokens)} out · Cost: ${fmtCost(a.cost_usd)}` }),
          el('span', { text: `Exec: ${a.agent_exec_ms ?? 0}ms · Wait: ${a.human_wait_ms ?? 0}ms` }),
        ]);
        if (a.failure_signature) card.appendChild(el('span', { text: `Failure: ${a.failure_signature}` }));
        box.appendChild(card);
      }
    } catch { if (tok === fetchToken) box.textContent = 'Desk trace unavailable.'; }
  }

  async function hydrateVaultReceipts(box, tok) {
    const q = runQ();
    try {
      const [attRes, evRes] = await Promise.all([
        fetch(`/api/attestations${q}`, { credentials: 'same-origin' }).catch(() => null),
        fetch(`/api/evidence${q}`, { credentials: 'same-origin' }).catch(() => null),
      ]);
      if (tok !== fetchToken) return;
      clear(box);
      const attData = attRes?.ok ? await attRes.json().catch(() => null) : null;
      const evData = evRes?.ok ? await evRes.json().catch(() => null) : null;
      const atts = Array.isArray(attData?.attestations) ? attData.attestations : Array.isArray(attData) ? attData : [];
      const blobs = Array.isArray(evData?.items) ? evData.items : Array.isArray(evData?.evidence) ? evData.evidence : [];
      box.appendChild(el('h4', { text: `Ed25519 DSSE Attestations (${atts.length})` }));
      if (!atts.length) box.appendChild(el('div', { className: 'trace-card', text: 'No DSSE attestations sealed yet.' }));
      for (const a of atts.slice(0, 5)) {
        box.appendChild(el('div', { className: 'trace-card mono' }, [
          el('strong', { text: `${a.subject || a.predicate_type || 'DSSE'} · ${a.verified || a.ok ? 'VERIFIED' : 'UNVERIFIED'}` }),
          el('span', { text: `sha256:${String(a.sha256 || a.digest || '').slice(0, 20)}...` }),
        ]));
      }
      box.appendChild(el('h4', { text: `Sealed Evidence Blobs (${blobs.length})` }));
      for (const b of blobs.slice(0, 6)) {
        const sha = String(b.sha256_hex || b.sha256 || '');
        box.appendChild(el('div', { className: 'trace-card mono', text: `${b.kind || 'blob'} · sha256:${sha.slice(0, 18)}...` }));
      }
    } catch { if (tok === fetchToken) box.textContent = 'Vault receipts unavailable.'; }
  }

  async function openOsDrawer({ section = 'decisions', gateId = null } = {}) {
    if (window.__rdkOsDrawer?.open) {
      window.__rdkOsDrawer.open({ section, gateId });
      return;
    }
    const osDrawer = $('rdk-os-drawer');
    if (!osDrawer) return;
    clear(osDrawer);
    osDrawer.hidden = false;
    osDrawer.appendChild(el('div', { className: 'drawer-head' }, [
      el('h3', { text: 'Raildeck OS Control & Action Center' }),
      el('button', { type: 'button', text: 'Close', onClick: () => { osDrawer.hidden = true; } }),
    ]));
    const body = el('div', { className: 'drawer-section' }, [el('span', { className: 'mono', text: 'Loading live gates & guardrails...' })]);
    osDrawer.appendChild(body);
    const q = runQ();
    try {
      const [appRes, secRes] = await Promise.all([
        fetch(`/api/approvals${q}`, { credentials: 'same-origin' }).catch(() => null),
        fetch(`/api/security${q}`, { credentials: 'same-origin' }).catch(() => null),
      ]);
      clear(body);
      const appData = appRes?.ok ? await appRes.json().catch(() => null) : null;
      const secData = secRes?.ok ? await secRes.json().catch(() => null) : null;
      const pending = appData?.pending_gates || [];
      body.appendChild(el('h4', { text: `Needs Your Decision (${pending.length} pending gates)` }));
      if (!pending.length) body.appendChild(el('div', { className: 'trace-card', text: 'All governance gates clear.' }));
      for (const g of pending) {
        const st = el('div', { className: 'mono' });
        const card = el('div', { className: 'trace-card', dataset: { gateId: g.gate_id } }, [
          el('strong', { text: `${g.gate_id} · ${g.stage || 'governance'}` }),
          el('span', { className: 'mono', text: `Digest: ${String(g.artifact_digest || 'n/a').slice(0, 18)}...` }),
          el('div', { className: 'controls' }, [
            el('button', { type: 'button', text: 'Unlock to Decide', onClick: () => promptUnlockModal() }),
            el('a', { className: 'btn-link', href: `/inbox${q}`, text: 'Open Gate Form' }),
          ]),
          st,
        ]);
        body.appendChild(card);
        if (gateId && g.gate_id === gateId) card.scrollIntoView?.({ block: 'nearest' });
      }
      const packs = secData?.governance_packs || [];
      body.appendChild(el('h4', { text: `Active Guardrails (${packs.length} packs)` }));
      body.appendChild(el('div', { className: 'trace-card mono', text: `Drift: ${scene.evidence_vault?.drift_status || 'clean'} (${scene.evidence_vault?.drift_findings ?? 0}) · SoD: Enforced` }));
    } catch { body.textContent = 'OS Action Center unavailable.'; }
  }

  const addLink = (href, text) => dLinks?.appendChild(el('a', { className: 'btn-link', href, text }));
  function appendDl(parent, pairs) {
    const dl = el('dl');
    for (const [k, v] of pairs) {
      dl.appendChild(el('dt', { text: k }));
      dl.appendChild(el('dd', { className: 'mono', text: String(v ?? '—') }));
    }
    parent.appendChild(dl);
  }

  function openInspector(hit) {
    if (!hit) return;
    if (hit.kind === 'gate' || hit.kind === 'approver') {
      openOsDrawer({ section: 'decisions', gateId: hit.data?.gate_id || null });
      return;
    }
    if (!drawer) return;
    const tok = ++fetchToken;
    const q = runQ();
    clear(dBody);
    clear(dLinks);
    if (hit.kind === 'desk') {
      const d = hit.data;
      dTitle.textContent = d.task_id;
      appendDl(dBody, [['Title', d.title || d.task_id], ['Role', d.role], ['Stage', d.stage], ['Room', d.room_id], ['Status', d.status_label], ['Attempt', d.active_attempt], ['Blast', d.blast_radius]]);
      const traceBox = el('div', { className: 'drawer-section' }, [el('span', { className: 'mono', text: 'Loading live desk trace...' })]);
      dBody.appendChild(traceBox);
      dBody.appendChild(renderSteeringControls(d.task_id));
      hydrateDeskTrace(d, traceBox, tok);
      addLink(`/agents${q}`, 'Agents');
      addLink(`/workspace${q}`, 'Workspace');
    } else if (hit.kind === 'vault') {
      const v = scene.evidence_vault || {};
      dTitle.textContent = 'Evidence Vault · DSSE Seal';
      appendDl(dBody, [['Permissions', v.permissions || '0400'], ['Hash', v.hash_algorithm || 'SHA-256'], ['Sealed Blobs', v.blob_count ?? 0], ['Drift', `${v.drift_status || 'clean'} (${v.drift_findings ?? 0})`]]);
      const box = el('div', { className: 'drawer-section' }, [el('span', { className: 'mono', text: 'Loading DSSE attestations...' })]);
      dBody.appendChild(box);
      hydrateVaultReceipts(box, tok);
      addLink(`/audit${q}`, 'Evidence & Audit');
    } else if (hit.kind === 'room') {
      const r = hit.data;
      const desks = scene.desks.filter((d) => d.room_id === r.id);
      dTitle.textContent = r.name;
      appendDl(dBody, [['Room ID', r.id], ['Wing', r.wing], ['Desks', desks.length], ['Access', r.read_only ? 'Read-Only' : 'Read/Write']]);
      if (desks.length) {
        dBody.appendChild(el('div', { className: 'drawer-section' }, [
          el('h4', { text: 'Workstations' }),
          el('ul', { className: 'drawer-list' }, desks.map((d) => el('li', {}, [
            el('button', { type: 'button', text: `${d.task_id} · ${d.status_label}`, onClick: () => openInspector({ kind: 'desk', data: d }) }),
          ]))),
        ]));
      }
      addLink(`/${q}`, 'Overview');
    } else if (hit.kind === 'mission') {
      const m = hit.data;
      dTitle.textContent = `Mission ${m.code}`;
      appendDl(dBody, [['ID', m.id], ['Title', m.title], ['Status', m.status], ['Stages', (m.stages || []).join(', ')]]);
      addLink(`/${q}`, 'Overview');
    } else if (hit.kind === 'librarian') {
      dTitle.textContent = 'Skills & Memory Library';
      appendDl(dBody, [['Room', 'skills_library'], ['Attendant', 'Librarian'], ['Role', 'Workspace Skills & Context']]);
      addLink(`/workspace${q}`, 'Workspace');
    } else {
      dTitle.textContent = 'Orchestrator HQ · Manager';
      appendDl(dBody, [['Run', scene.run_id], ['State', scene.run_state], ['Autonomy', scene.autonomy_level], ['Tier', scene.enforcement_tier]]);
      addLink(`/${q}`, 'Overview');
      addLink(`/spend${q}`, 'Spend & Telemetry');
    }
    drawer.hidden = false;
  }

  function renderMirrorRows() {
    if (rowsEl) {
      clear(rowsEl);
      if (!scene.desks.length) rowsEl.appendChild(el('tr', {}, [el('td', { colspan: '6', text: 'No active desks projected.' })]));
      else for (const d of scene.desks) {
        rowsEl.appendChild(el('tr', {
          dataset: { taskId: d.task_id },
          onClick: () => {
            sceneCtrl.selectKey(`desk:${d.task_id}`);
            sceneCtrl.focusPoint(d.position.x, d.position.z);
            openInspector({ kind: 'desk', data: d });
          },
        }, [d.task_id, d.role, d.room_id, d.status_label, d.blast_radius, d.last_event_seq].map((v) => el('td', { text: String(v) }))));
      }
    }
    if (mStrip) {
      clear(mStrip);
      for (const m of scene.missions || []) {
        mStrip.appendChild(el('button', { type: 'button', className: 'm-chip', dataset: { missionId: m.id, status: m.status }, text: `${m.code} · ${m.title}`, onClick: () => openInspector({ kind: 'mission', data: m }) }));
      }
    }
    if (hList) { clear(hList); (scene.human_approvers || []).forEach((h) => hList.appendChild(el('li', { text: `${h.label} (Orchestrator HQ)` }))); hList.hidden = !(scene.human_approvers?.length); }
    if (sList) { clear(sList); (scene.shackles || []).forEach((s) => sList.appendChild(el('li', { text: `Locked Gate: ${s.gate_id} (${s.room_id})` }))); sList.hidden = !(scene.shackles?.length); }
  }

  function closeInspector() {
    if (drawer) drawer.hidden = true;
    const osDrawer = $('rdk-os-drawer');
    if (osDrawer) osDrawer.hidden = true;
    sceneCtrl.selectKey(null);
  }

  ensureHudChrome();
  $('inspector-close')?.addEventListener('click', closeInspector);
  renderMirrorRows();
  return { openInspector, openOsDrawer, closeInspector, renderMirrorRows, updateKpiBar, updateGlbStatus, toggleSemantic, openAttributionsModal };
}
