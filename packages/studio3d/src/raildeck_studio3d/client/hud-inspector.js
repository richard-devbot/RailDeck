/**
 * Interactive Frosted-Glass HUD, Compact 36px Camera Dock + Labels Toggle,
 * Desk Trace + Pause/Resume/Whisper Steering, DSSE Evidence Vault + Read-Only
 * Room Inspectors (Evals, Red Team, OTel, PR Guard, Fail-Closed Sandbox),
 * Per-Slot GLB Error Diagnostics, and Outbox Replay.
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

  let glbState = { loaded: 0, total: 6, mode: 'procedural', errors: [] };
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
  const withTab = (basePath, tab) => {
    const rid = validRunId();
    const params = [];
    if (tab) params.push(`tab=${encodeURIComponent(tab)}`);
    if (rid) params.push(`run_id=${encodeURIComponent(rid)}`);
    return params.length ? `${basePath}?${params.join('&')}` : basePath;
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

  function toggleLabels(forceVisible) {
    const next = forceVisible == null ? !sceneCtrl.areLabelsVisible?.() : Boolean(forceVisible);
    sceneCtrl.setLabelsVisible?.(next);
    const btn = $('studio3d-labels-toggle');
    if (btn) btn.setAttribute('aria-pressed', String(next));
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
      bottom = el('div', { className: 'hud-bottom', role: 'region', 'aria-label': 'Camera, Labels and Replay' });
      const seg = el('div', { className: 'hud-bottom-seg', role: 'group', 'aria-label': 'Camera Presets' });
      for (const [m, lbl] of [['overview', 'Overview'], ['follow', 'Follow'], ['cinema', 'Cinema'], ['top-down', 'Top-Down']]) {
        seg.appendChild(el('button', { type: 'button', 'data-camera-mode': m, 'aria-pressed': m === 'overview' ? 'true' : 'false', text: lbl }));
      }
      bottom.appendChild(seg);
      bottom.appendChild(el('button', {
        id: 'studio3d-labels-toggle',
        type: 'button',
        'aria-pressed': 'true',
        title: 'Toggle Room & Actor Labels (L)',
        onClick: () => toggleLabels(),
      }, [el('span', { className: 's3d-ico', dataset: { ico: 'tag' }, 'aria-hidden': 'true' }), 'Labels']));
      bottom.appendChild(el('button', {
        id: 'studio3d-details-btn',
        type: 'button',
        text: 'Details',
        title: 'Open Run Assurance & Telemetry Details',
        onClick: () => openInspector({ kind: 'run_summary' }),
      }));
      bottom.appendChild(el('button', { type: 'button', text: 'Reset', title: 'Reset Camera (R)', onClick: () => sceneCtrl.resetCamera() }));
      bottom.appendChild(el('button', { id: 'studio3d-replay-btn', type: 'button', text: 'Replay', onClick: () => toggleReplay() }));
      bottom.appendChild(el('span', { id: 'studio3d-replay-status', className: 'hud-live-badge mono' }, [
        el('span', { className: 'hud-live-dot', 'aria-hidden': 'true' }),
        el('span', { id: 'studio3d-replay-txt', text: 'Live' }),
      ]));
      document.body.appendChild(bottom);
    }
    $('glb-status-pill')?.addEventListener('click', () => openAttributionsModal());

    // Wire shared OS Topbar triggers to open #rdk-os-drawer only when os-drawer.js is absent.
    document.querySelectorAll('[data-open-os-drawer]').forEach((btn) => {
      btn.addEventListener('click', () => {
        if (window.__rdkOsDrawer) return;
        openOsDrawer({ section: btn.dataset.openOsDrawer || 'decisions' });
      });
    });
  }

  function setReplayStatusText(txt) {
    const t = $('studio3d-replay-txt') || $('studio3d-replay-status');
    if (t) t.textContent = txt;
  }

  function stopReplay() {
    if (replayTimer) { window.clearInterval(replayTimer); replayTimer = 0; }
    const btn = $('studio3d-replay-btn');
    if (btn) btn.textContent = 'Replay';
    setReplayStatusText('Live');
  }

  async function toggleReplay() {
    if (replayTimer) { stopReplay(); return; }
    const btn = $('studio3d-replay-btn');
    setReplayStatusText('Loading...');
    const q = runQ();
    const sep = q ? '&' : '?';
    try {
      const res = await fetch(`/api/events${q}${sep}after_seq=0&limit=500`, { credentials: 'same-origin' });
      if (!res.ok) { setReplayStatusText(`Err (${res.status})`); return; }
      const data = await res.json();
      const events = Array.isArray(data?.events) ? data.events : Array.isArray(data) ? data : [];
      if (!events.length) { setReplayStatusText('0 events'); return; }
      let idx = 0;
      if (btn) btn.textContent = 'Stop';
      const step = () => {
        if (idx >= events.length) { stopReplay(); return; }
        const ev = events[idx];
        idx += 1;
        setReplayStatusText(`${idx}/${events.length}`);
        onReplayEvent(ev);
      };
      step();
      replayTimer = window.setInterval(step, 700);
    } catch {
      setReplayStatusText('Offline');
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
    const items = [
      ['gates', 'Gates', String(pendingGates), pendingGates > 0 ? 'is-warn' : '', false],
      ['drift', 'Drift', String(driftCount), driftCount > 0 ? 'is-crit' : '', false],
      ['tokens', 'Tokens', fmtNum(totalTokens), '', true],
      ['cost', 'Cost', costLabel, unpriced > 0 ? 'is-warn' : '', false],
      ['attestations', 'DSSE', String(dsseCount), dsseCount > 0 ? 'is-ok' : '', true],
    ];
    const evals = data.evals || scene.evals;
    if (evals?.available && evals.pass_rate != null) {
      items.push(['evals', 'Eval', `${Math.round(Number(evals.pass_rate) * 100)}%`, Number(evals.pass_rate) >= 0.8 ? 'is-ok' : 'is-warn', false]);
    }
    items.forEach(([key, label, val, cls, hideMd], idx) => {
      if (idx > 0) bar.appendChild(el('span', { className: `s3d-sep${hideMd ? ' s3d-hide-md' : ''}`, 'aria-hidden': 'true', text: '·' }));
      bar.appendChild(el('span', { className: `s3d-met ${cls}${hideMd ? ' s3d-hide-md' : ''}`.trim(), dataset: { kpi: key }, text: `${label}: ${val}` }));
    });
    if (keepGlb) {
      bar.appendChild(el('span', { className: 's3d-sep', 'aria-hidden': 'true', text: '·' }));
      bar.appendChild(glbPill);
    }
    const actionBtn = $('os-action-center-btn');
    if (actionBtn && !window.__rdkOsDrawer) {
      const span = actionBtn.querySelector('span:last-child');
      if (span) span.textContent = String(pendingGates);
    }
    sceneCtrl.refreshLabels?.();
  }

  function updateGlbStatus({ loaded, total, errors = [] }) {
    const errList = Array.isArray(errors) ? errors : [];
    glbState = { loaded, total, mode: loaded > 0 ? 'glb' : 'procedural', errors: errList };
    sceneCtrl.setGlbCount?.(loaded, total);
    const pill = $('glb-status-pill');
    if (!pill) return;
    const base = loaded > 0 ? `GLB ${loaded}/${total}` : `Proc 0/${total}`;
    pill.textContent = errList.length ? `${base} (${errList.length} err)` : base;
    pill.className = `s3d-glb-btn mono ${errList.length ? 'pill-critical' : (loaded >= total ? 'pill-ok' : loaded > 0 ? 'pill-info' : 'pill-warn')}`;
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
    if (glbState.errors.length) {
      const errBox = el('div', { className: 'drawer-section' }, [
        el('h4', { text: `GLB Load Errors (${glbState.errors.length})` }),
        ...glbState.errors.map((e) => el('div', { className: 'trace-card mono', text: `${e.slot}: ${e.message}` })),
      ]);
      dlg.appendChild(errBox);
    }
    dlg.appendChild(pre);
    dlg.showModal?.();
    try {
      const r = await fetch('/api/studio3d/attributions', { credentials: 'same-origin' });
      pre.textContent = r.ok ? await r.text() : 'Procedural robot fallback active (0/6 local GLBs).';
    } catch { pre.textContent = 'Unable to load /api/studio3d/attributions.'; }
  }

  async function postSteer(endpoint, payload, statusEl) {
    const rid = validRunId();
    if (!rid) { statusEl.textContent = 'No active run to steer.'; return false; }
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

  function appendDl(parent, pairs) {
    const dl = el('dl');
    for (const [k, v] of pairs) {
      dl.appendChild(el('dt', { text: k }));
      dl.appendChild(el('dd', { className: 'mono', text: String(v ?? '—') }));
    }
    parent.appendChild(dl);
  }

  function appendEvalsSection(parent) {
    const ev = scene.evals;
    const sec = el('div', { className: 'drawer-section' }, [el('h4', { text: 'Evals & Experiments (Read-Only)' })]);
    if (!ev || !ev.available) {
      sec.appendChild(el('div', { className: 'trace-card mono', text: 'No eval runs recorded. CLI: rdk eval run --dataset <path>' }));
    } else {
      const pr = ev.pass_rate != null ? `${(Number(ev.pass_rate) * 100).toFixed(1)}%` : 'n/a';
      appendDl(sec, [
        ['Runs', ev.run_count],
        ['Latest', `${ev.dataset_name || 'dataset'} · ${ev.model || 'model'}`],
        ['Pass Rate', pr],
        ['p95 Latency', ev.p95_ms != null ? `${ev.p95_ms} ms` : 'n/a'],
        ['Cost', ev.cost_display || 'unpriced'],
        ['Errors', `infra:${ev.infra_error_trials || 0} / cap:${ev.capability_error_trials || 0}`],
      ]);
    }
    parent.appendChild(sec);
  }

  function appendSandboxSection(parent) {
    const sb = scene.sandbox || {};
    const sec = el('div', { className: 'drawer-section' }, [el('h4', { text: 'Fail-Closed Sandbox Posture' })]);
    const tiers = Array.isArray(sb.available_tiers) && sb.available_tiers.length ? sb.available_tiers.join(', ') : 'none detected';
    appendDl(sec, [
      ['Run Tier', sb.run_isolation_tier || scene.isolation_tier || 'tier_0_worktree'],
      ['Host Tiers', tiers],
      ['Driver', sb.active_driver || 'n/a'],
      ['Unavailable', `${sb.unavailable_count ?? 0}${Number(sb.unavailable_count || 0) > 0 ? ' (fail-closed infra)' : ''}`],
      ['Downgraded', sb.downgraded_count ?? 0],
    ]);
    parent.appendChild(sec);
  }

  function appendRedteamSection(parent) {
    const rt = scene.redteam || {};
    const sec = el('div', { className: 'drawer-section' }, [el('h4', { text: 'Red Team & Gold Seal' })]);
    const sealText = rt.gold_seal_verified
      ? (rt.self_signed ? 'Gold Seal (Self-Signed / Unpinned)' : 'Gold Seal (Verified)')
      : (rt.status === 'blocked' ? 'BLOCKED (Findings)' : 'No Gold Seal');
    appendDl(sec, [
      ['Status', rt.status || 'idle'],
      ['Seal', sealText],
      ['Probe Records', rt.probe_records ?? 0],
      ['Blocking', rt.blocking_findings ?? 0],
      ['Probes Passed', Array.isArray(rt.probes_passed) && rt.probes_passed.length ? rt.probes_passed.join(', ') : 'none'],
    ]);
    parent.appendChild(sec);
  }

  function appendOtelSection(parent) {
    const ot = scene.otel || {};
    const sec = el('div', { className: 'drawer-section' }, [el('h4', { text: 'OTel Telemetry & Privacy' })]);
    const policy = ot.capture_content_enabled
      ? 'Opt-In Redacted Content (Leaves Host)'
      : 'Scalar-Only (No Prompt/Tool Content)';
    appendDl(sec, [
      ['Configured', ot.configured ? 'Yes' : 'Not configured'],
      ['Content Policy', policy],
      ['Endpoint', ot.endpoint_valid === false ? `Invalid (${ot.endpoint_error || 'error'})` : (ot.configured ? 'Valid' : '—')],
      ['Spans Exported', ot.spans_exported_total ?? 0],
      ['Cursor Seq', `${ot.last_seq ?? 0}${ot.updated_at ? ` · ${ot.updated_at}` : ''}`],
      ['Signals', Array.isArray(ot.supported_signals) ? ot.supported_signals.join(', ') : 'traces, metrics, logs'],
    ]);
    parent.appendChild(sec);
  }

  function appendGuardSection(parent) {
    const gd = scene.guard || {};
    const sec = el('div', { className: 'drawer-section' }, [el('h4', { text: 'PR Guard & CI Gate' })]);
    const verdict = gd.latest_verdict
      ? `${gd.latest_verdict}${gd.self_signed ? ' (Self-Signed)' : ''}`
      : 'No receipt';
    appendDl(sec, [
      ['Receipts', gd.receipt_count ?? 0],
      ['Latest Verdict', verdict],
      ['Commit', gd.latest_commit_sha || '—'],
      ['PR Gate Workflow', gd.ci_workflow_present ? 'Present' : 'Missing'],
      ['Verify Action', gd.ci_action_present ? 'Present' : 'Missing'],
    ]);
    const tier = String(scene.enforcement_tier || '');
    if (tier === 'tier_2_host_hook' || tier === 'tier_3_advisory') {
      sec.appendChild(el('div', {
        className: 'trace-card mono',
        text: `Caveat: ${tier} relies on host client hooks / advisory checks rather than kernel isolation.`,
      }));
    }
    parent.appendChild(sec);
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
        const card = el('div', { className: 'trace-card', dataset: { gateId: g.gate_id } }, [
          el('strong', { text: `${g.gate_id} · ${g.stage || 'governance'}` }),
          el('span', { className: 'mono', text: `Digest: ${String(g.artifact_digest || 'n/a').slice(0, 18)}...` }),
          el('div', { className: 'controls' }, [
            el('button', { type: 'button', text: 'Unlock to Decide', onClick: () => promptUnlockModal() }),
            el('a', { className: 'btn-link', href: `/inbox${q}`, text: 'Open Gate Form' }),
          ]),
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
      appendRedteamSection(dBody);
      appendGuardSection(dBody);
      const box = el('div', { className: 'drawer-section' }, [el('span', { className: 'mono', text: 'Loading DSSE attestations...' })]);
      dBody.appendChild(box);
      hydrateVaultReceipts(box, tok);
      addLink(withTab('/audit', 'sec-redteam'), 'Red Team');
      addLink(withTab('/audit', 'sec-guard'), 'PR Guard');
      addLink(`/audit${q}`, 'Audit');
    } else if (hit.kind === 'room') {
      const r = hit.data;
      const desks = scene.desks.filter((d) => d.room_id === r.id);
      dTitle.textContent = r.id === 'pipeline_spine' ? 'Handoff Dock · 15-Stage Spine' : r.name;
      appendDl(dBody, [['Room ID', r.id], ['Wing', r.wing], ['Desks', desks.length], ['Access', r.read_only ? 'Read-Only' : 'Read/Write']]);
      if (r.id === 'validator_lab') {
        appendEvalsSection(dBody);
        appendSandboxSection(dBody);
        appendRedteamSection(dBody);
        addLink(`/evals${q}`, 'Evals');
        addLink(withTab('/audit', 'sec-broker'), 'Sandbox');
        addLink(withTab('/audit', 'sec-redteam'), 'Red Team');
      } else if (r.id === 'evidence_vault') {
        appendRedteamSection(dBody);
        appendGuardSection(dBody);
        addLink(withTab('/audit', 'sec-redteam'), 'Red Team');
        addLink(withTab('/audit', 'sec-guard'), 'PR Guard');
      } else if (r.id === 'orchestrator_hq') {
        appendOtelSection(dBody);
        addLink(withTab('/spend', 'ops-notify'), 'OTel Telemetry');
      } else if (r.id === 'governance') {
        appendGuardSection(dBody);
        addLink(withTab('/audit', 'sec-guard'), 'PR Guard');
        addLink(`/inbox${q}`, 'Approvals');
      } else if (r.id === 'pipeline_spine') {
        const stages = scene.stages || [];
        const done = stages.filter((s) => s.state === 'succeeded' || s.state === 'complete').length;
        appendDl(dBody, [['Run State', scene.run_state || 'idle'], ['Stages Complete', `${done}/${stages.length}`]]);
      }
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
    } else if (hit.kind === 'run_summary') {
      const stages = scene.stages || [];
      const done = stages.filter((s) => s.state === 'succeeded' || s.state === 'complete').length;
      const desks = scene.desks || [];
      dTitle.textContent = `Run Details · ${scene.run_id || 'workspace'}`;
      appendDl(dBody, [
        ['Run ID', scene.run_id || 'none'],
        ['State', scene.run_state || 'idle'],
        ['Stages', `${done}/${stages.length || 15} complete`],
        ['Desks', `${desks.length} active/recorded`],
        ['Autonomy', scene.autonomy_level || 'supervised'],
        ['Isolation', scene.isolation_tier || 'tier_0_worktree'],
      ]);
      appendEvalsSection(dBody);
      appendRedteamSection(dBody);
      appendGuardSection(dBody);
      appendSandboxSection(dBody);
      appendOtelSection(dBody);
      if (desks.length) {
        dBody.appendChild(el('div', { className: 'drawer-section' }, [
          el('h4', { text: `Stage Tasks (${desks.length})` }),
          el('ul', { className: 'drawer-list' }, desks.slice(0, 12).map((d) => el('li', {}, [
            el('button', { type: 'button', text: `${d.stage || d.task_id} · ${d.status_label}`, onClick: () => openInspector({ kind: 'desk', data: d }) }),
          ]))),
        ]));
      }
      addLink(`/${q}`, 'Overview');
      addLink(`/evals${q}`, 'Evals');
      addLink(withTab('/audit', 'sec-redteam'), 'Red Team');
      addLink(withTab('/audit', 'sec-guard'), 'PR Guard');
      addLink(withTab('/spend', 'ops-notify'), 'OTel');
    } else if (hit.kind === 'librarian') {
      dTitle.textContent = 'Skills & Memory Library';
      appendDl(dBody, [['Room', 'skills_library'], ['Attendant', 'Librarian'], ['GLB Cast', `${glbState.loaded}/${glbState.total}`]]);
      addLink(`/workspace${q}`, 'Workspace');
    } else {
      dTitle.textContent = 'Orchestrator HQ · Manager';
      appendDl(dBody, [['Run', scene.run_id], ['State', scene.run_state], ['Autonomy', scene.autonomy_level], ['Tier', scene.enforcement_tier], ['Isolation', scene.isolation_tier || 'tier_0_worktree']]);
      appendOtelSection(dBody);
      addLink(`/${q}`, 'Overview');
      addLink(withTab('/spend', 'ops-notify'), 'OTel & Spend');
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
  return { openInspector, openOsDrawer, closeInspector, renderMirrorRows, updateKpiBar, updateGlbStatus, toggleSemantic, toggleLabels, openAttributionsModal };
}
