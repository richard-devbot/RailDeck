/**
 * 100% Truth-Bound Company Choreography Animator for Raildeck Studio 3D.
 *
 * Drives real company workflows strictly from persisted kernel outbox events:
 * - enter (Reception -> desk), work (seated typing, zero floating text spam)
 * - handoff (Builder stands up leaving desk behind -> Validator Lab -> converse)
 * - governance_wait (Governance Room review table + pulsing G0-G4 beacons)
 * - Strategy Table approval_walk / approval_return (Manager <-> Human Approver)
 * - return_evidence (Vault DSSE Gold Seal walk)
 * - manager_check_in (retry/escalation desk visit)
 * - manager_skill_run (workspace_skill.proposed / approved -> Skills Library!)
 * - MAX_CAPTIONS = 6 priority + AABB overlap culling
 * - No-Fake-Activity Law: freeze() pauses all mixers & walks on WS disconnect.
 */
import * as THREE from 'three';
import { setCastMotion } from './cast-assets.js';
import { STUDIO_ANCHORS, findCorridorWaypoints } from './office-architecture.js';

export const MAX_CAPTIONS = 6;
const STRIDE_MS = 420;
const APPROVAL_WALK_MS = 2000;
const CHECKIN_DURATION_MS = 4200;
const SKILL_RUN_DURATION_MS = 5200;

const ACTION_MS = Object.freeze({
  enter: 1700,
  collect_capabilities: 1800,
  work: 500,
  handoff: 2200,
  governance_wait: 1900,
  return_evidence: 2100,
  complete: 600,
  fail: 500,
});

function clamp01(v) {
  return Math.max(0, Math.min(1, Number.isFinite(v) ? v : 0));
}

export function sampleWaypoints(points, t) {
  if (!points?.length) return [15.5, 0, 8.0];
  const p = clamp01(t);
  if (points.length === 1 || p <= 0) return [...points[0]];
  if (p >= 1) return [...points[points.length - 1]];
  const lens = [];
  let total = 0;
  for (let i = 1; i < points.length; i += 1) {
    const d = Math.hypot(points[i][0] - points[i - 1][0], points[i][2] - points[i - 1][2]);
    lens.push(d);
    total += d;
  }
  if (total <= 1e-5) return [...points[points.length - 1]];
  let rem = p * total;
  for (let i = 0; i < lens.length; i += 1) {
    if (rem > lens[i]) { rem -= lens[i]; continue; }
    const r = lens[i] > 0 ? rem / lens[i] : 1;
    return [
      points[i][0] + (points[i + 1][0] - points[i][0]) * r,
      0,
      points[i][2] + (points[i + 1][2] - points[i][2]) * r,
    ];
  }
  return [...points[points.length - 1]];
}

function faceToward(obj, tx, tz) {
  if (!obj) return;
  const dx = tx - obj.position.x;
  const dz = tz - obj.position.z;
  if (Math.hypot(dx, dz) > 0.005) obj.rotation.y = Math.atan2(dx, dz);
}

/**
 * Priority + AABB overlap culling capping floating callouts strictly at MAX_CAPTIONS (6).
 */
export function selectVisibleCaptions(candidates, limit = MAX_CAPTIONS) {
  const sorted = (candidates || [])
    .filter((c) => c && c.text)
    .slice()
    .sort((a, b) => (b.priority - a.priority) || ((b.timestamp || 0) - (a.timestamp || 0)));
  const accepted = [];
  const boxes = [];
  for (const item of sorted) {
    if (accepted.length >= limit) break;
    const w = Math.max(80, Math.min(240, item.text.length * 6.8 + 20));
    const h = 24;
    const box = { x0: item.sx - w / 2, y0: item.sy - h / 2, x1: item.sx + w / 2, y1: item.sy + h / 2 };
    const overlaps = boxes.some((b) => !(box.x1 < b.x0 || box.x0 > b.x1 || box.y1 < b.y0 || box.y0 > b.y1));
    if (overlaps && item.priority < 105) continue;
    boxes.push(box);
    accepted.push({ ...item, w, h });
  }
  return accepted;
}

export function createCompanyAnimator({
  scene,
  threeScene,
  getWorker = () => null,
  getOrchestrator = () => null,
  getApprover = () => null,
  getWorkstation = () => null,
  createPacket = () => null,
}) {
  const active = [];
  const managerQueue = [];
  const transientCaptions = new Map();
  let managerItem = null;
  let managerState = 'seated'; // seated | approval-walk | approval | approval-return | event
  let approvalTarget = { active: false, gateId: null };
  let frozen = Boolean(scene?.frozen);
  let frozenAt = null;

  function setCaption(key, data, ttlMs = 3800) {
    transientCaptions.set(key, { ...data, expiresAt: ttlMs > 0 ? performance.now() + ttlMs : 0 });
  }

  function clearCaption(key) {
    transientCaptions.delete(key);
  }

  function seatWorkerAtDesk(worker, ws, role, timeSec = 0) {
    if (!worker || !ws) return;
    if (worker.seatedAtOrigin) {
      worker.object.position.copy(ws.deskOrigin);
      worker.object.rotation.set(0, 0, 0);
    } else {
      worker.object.position.set(ws.seatPosition.x, 0, ws.seatPosition.z);
      worker.object.rotation.set(0, Math.PI, 0);
    }
    worker.setMode(role === 'validator' || role === 'redteam' ? 'validating' : 'seated_work', 0, timeSec);
  }

  function isRunActive() {
    const st = String(scene?.run_state || '').toLowerCase();
    return st === 'running' || st === 'leased' || st === 'validating';
  }

  function seatManagerAtHq(mgr, timeSec = 0) {
    if (!mgr) return;
    mgr.object.position.fromArray(STUDIO_ANCHORS.managerSeat);
    mgr.object.rotation.set(0, STUDIO_ANCHORS.managerSeatRotY, 0);
    mgr.setMode(isRunActive() ? 'typing' : 'sitting', 0, timeSec);
    managerState = 'seated';
  }

  function standManagerAtStrategy(mgr, timeSec = 0) {
    if (!mgr) return;
    mgr.object.position.fromArray(STUDIO_ANCHORS.managerApprovalStand);
    mgr.object.rotation.set(0, STUDIO_ANCHORS.managerApprovalRotY, 0);
    mgr.setMode('converse', 0, timeSec, 0);
    managerState = 'approval';
  }

  function removePacket(item) {
    if (item?.packet) item.packet.removeFromParent();
  }

  function startManagerApprovalWalk(action, now) {
    const mgr = getOrchestrator();
    if (!mgr || managerItem || managerQueue.length) return false;
    const from = [mgr.object.position.x, 0, mgr.object.position.z];
    const to = action === 'approval_walk'
      ? STUDIO_ANCHORS.managerApprovalStand
      : STUDIO_ANCHORS.managerSeat;
    managerState = action === 'approval_walk' ? 'approval-walk' : 'approval-return';
    managerItem = {
      kind: 'manager',
      action,
      handle: mgr,
      route: [from, [to[0], 0, to[2]]],
      startedAt: now,
      duration: APPROVAL_WALK_MS,
      packet: null,
    };
    return true;
  }

  function startManagerRoundTrip(action, opts, now) {
    const mgr = getOrchestrator();
    if (!mgr) return false;
    const start = [mgr.object.position.x, 0, mgr.object.position.z];
    const home = [STUDIO_ANCHORS.managerSeat[0], 0, STUDIO_ANCHORS.managerSeat[2]];
    let dest = STUDIO_ANCHORS.libraryDoor;
    let faceTarget = STUDIO_ANCHORS.libraryShelf;
    let toRoom = 'skills_library';
    let captionText = opts?.label || 'Library skill run';

    if (action === 'manager_check_in') {
      const ws = opts?.taskId ? getWorkstation(opts.taskId) : null;
      const desk = opts?.taskId ? (scene.desks || []).find((d) => d.task_id === opts.taskId) : null;
      if (!ws || !desk) return false;
      toRoom = desk.room_id;
      dest = [ws.deskOrigin.x, 0, Math.min(24.5, ws.deskOrigin.z + 1.35)];
      faceTarget = [ws.deskOrigin.x, 0, ws.deskOrigin.z];
      captionText = opts?.label || `Manager check-in · ${opts.taskId}`;
    }

    const outbound = findCorridorWaypoints(scene, 'orchestrator_hq', toRoom, start, dest);
    const inbound = findCorridorWaypoints(scene, toRoom, 'orchestrator_hq', dest, home);
    managerState = 'event';
    const duration = action === 'manager_skill_run' ? SKILL_RUN_DURATION_MS : CHECKIN_DURATION_MS;
    setCaption('manager-trip', {
      ownerKind: 'orchestrator',
      ownerId: 'orchestrator',
      text: captionText,
      priority: 85,
      timestamp: now,
    }, duration + 400);
    managerItem = {
      kind: 'manager_roundtrip',
      action,
      handle: mgr,
      outbound,
      inbound,
      dwellPos: dest,
      faceTarget,
      startedAt: now,
      duration,
      packet: null,
    };
    return true;
  }

  function enqueueManagerAction(action, opts, now) {
    if (managerItem) {
      managerQueue.push({ action, opts });
      return;
    }
    startManagerRoundTrip(action, opts, now);
  }

  function settleManagerApproval(now) {
    if (managerItem || managerQueue.length || managerState === 'event') return;
    if (approvalTarget.active && managerState === 'seated') {
      startManagerApprovalWalk('approval_walk', now);
    } else if (!approvalTarget.active && managerState === 'approval') {
      startManagerApprovalWalk('approval_return', now);
    }
  }

  function reconcileApproval({ active: isActive, gateId = null }, now = performance.now()) {
    approvalTarget = { active: Boolean(isActive), gateId };
    const appr = getApprover();
    if (appr) {
      const visible = approvalTarget.active || (scene?.human_approvers?.length || 0) > 0;
      appr.object.visible = visible;
      appr.object.position.fromArray(STUDIO_ANCHORS.humanSeat);
      appr.object.rotation.set(0, STUDIO_ANCHORS.humanSeatRotY, 0);
      if (visible) appr.setMode(approvalTarget.active ? 'sitting_attentive' : 'sitting', 0, now / 1000);
    }
    settleManagerApproval(now);
  }

  function rebindHandles(now = performance.now()) {
    for (let i = active.length - 1; i >= 0; i -= 1) {
      const it = active[i];
      const freshWorker = getWorker(it.taskId);
      const freshWs = getWorkstation(it.taskId);
      if (!freshWorker) {
        removePacket(it);
        active.splice(i, 1);
        continue;
      }
      it.handle = freshWorker;
      if (freshWs) it.ws = freshWs;
    }
    if (managerItem) {
      const freshMgr = getOrchestrator();
      if (freshMgr) managerItem.handle = freshMgr;
      else managerItem = null;
    }
    reconcileApproval(approvalTarget, now);
  }

  function startWorkerAction(taskId, action, opts = {}, now = performance.now()) {
    const worker = getWorker(taskId);
    const ws = getWorkstation(taskId);
    const desk = (scene.desks || []).find((d) => d.task_id === taskId);
    if (!worker || !desk) return false;

    // Cancel prior active walk for this task cleanly.
    for (let i = active.length - 1; i >= 0; i -= 1) {
      if (active[i].taskId === taskId) {
        removePacket(active[i]);
        active.splice(i, 1);
      }
    }

    const from = [worker.object.position.x, 0, worker.object.position.z];
    let route = [from];
    let packetKind = null;
    let endMode = 'seated_work';
    let caption = null;

    if (action === 'enter') {
      const entry = STUDIO_ANCHORS.receptionEntry;
      worker.object.position.fromArray(entry);
      const target = ws ? [ws.deskOrigin.x, 0, ws.deskOrigin.z] : [desk.position.x, 0, desk.position.z];
      route = findCorridorWaypoints(scene, 'reception_inbox', desk.room_id, entry, target);
      endMode = 'seated_work';
      caption = `entering → ${desk.stage}`;
    } else if (action === 'handoff') {
      const dock = STUDIO_ANCHORS.handoffDock;
      route = findCorridorWaypoints(scene, desk.room_id, 'validator_lab', from, dock);
      packetKind = 'task';
      endMode = 'converse';
      caption = opts.label || 'handoff → Validator Lab';
    } else if (action === 'governance_wait') {
      const gov = STUDIO_ANCHORS.governanceEntry;
      route = findCorridorWaypoints(scene, desk.room_id, 'governance', from, gov);
      endMode = 'converse';
      caption = opts.label || 'Governance Review';
    } else if (action === 'return_evidence') {
      const vault = STUDIO_ANCHORS.vaultEntry;
      route = findCorridorWaypoints(scene, desk.room_id, 'evidence_vault', from, vault);
      packetKind = 'artifact';
      endMode = 'handoff';
      caption = opts.label || 'DSSE sealed';
    } else if (action === 'work') {
      if (ws) seatWorkerAtDesk(worker, ws, desk.role, now / 1000);
      clearCaption(`worker:${taskId}`);
      return true;
    } else if (action === 'fail') {
      worker.setMode('failed', 0, now / 1000);
      setCaption(`worker:${taskId}`, {
        ownerKind: 'desk', ownerId: taskId, text: opts.label || `Blocked · ${taskId}`, priority: 95, timestamp: now,
      }, 6000);
      return true;
    } else if (action === 'complete') {
      if (ws) seatWorkerAtDesk(worker, ws, desk.role, now / 1000);
      worker.setMode('complete', 0, now / 1000);
      clearCaption(`worker:${taskId}`);
      return true;
    }

    const duration = ACTION_MS[action] ?? 1800;
    const packet = packetKind ? createPacket(packetKind) : null;
    if (packet && threeScene) threeScene.add(packet);
    if (caption) {
      setCaption(`worker:${taskId}`, {
        ownerKind: 'desk',
        ownerId: taskId,
        text: caption,
        priority: action === 'governance_wait' ? 100 : 80,
        timestamp: now,
      }, duration + (action === 'handoff' ? 1800 : 800));
    }

    active.push({
      taskId,
      action,
      handle: worker,
      ws,
      role: desk.role,
      route,
      endMode,
      startedAt: now,
      duration,
      packet,
    });
    return true;
  }

  /**
   * Route real persisted Raildeck outbox events to company choreography.
   */
  function routeOutboxEvent(msg, now = performance.now()) {
    if (!msg || typeof msg !== 'object') return;
    const et = String(msg.event_type || '');
    const pl = msg.payload || {};
    const tid = msg.task_id || pl.task_id || null;

    if (et === 'approval.input_required') {
      reconcileApproval({ active: true, gateId: pl.gate_id || 'Gate' }, now);
      return;
    }
    if (et === 'approval.recorded') {
      const stillPending = (scene.shackles || []).length > 0;
      reconcileApproval({ active: stillPending, gateId: stillPending ? scene.shackles[0]?.gate_id : null }, now);
      return;
    }
    if (et === 'workspace_skill.proposed' || et === 'workspace_skill.approved') {
      const sname = pl.skill_id || pl.name || 'skill';
      enqueueManagerAction('manager_skill_run', { label: `Skills Library · ${sname}` }, now);
      return;
    }
    if (et === 'recovery.planned' || et === 'task.lease_reclaimed' || et === 'task.retry_scheduled') {
      if (tid) enqueueManagerAction('manager_check_in', { taskId: tid, label: `Manager check-in · ${tid}` }, now);
      return;
    }
    if (et === 'inbox.message_sent' && pl.direction === 'agent_to_manager') {
      if (tid) enqueueManagerAction('manager_check_in', { taskId: tid, label: `Escalation check-in · ${tid}` }, now);
      return;
    }
    if (et === 'hook.pre_tool_denied' || et === 'hook.pre_tool_approval' || et === 'breaker.tripped') {
      if (tid) startWorkerAction(tid, 'governance_wait', { label: `Guardrail · ${et.split('.').pop()}` }, now);
      return;
    }
    if (et === 'decision.asked' && pl.blocking !== false) {
      reconcileApproval({ active: true, gateId: pl.question_id || 'DoR' }, now);
      if (tid) startWorkerAction(tid, 'governance_wait', { label: 'DoR · Blocking Question' }, now);
      return;
    }
    if (et === 'decision.answered' || et === 'task.resumed') {
      if (tid) startWorkerAction(tid, 'work', {}, now);
      return;
    }
    if (et === 'evidence.sealed' || et === 'release.executed' || et === 'goal.verified') {
      if (tid) startWorkerAction(tid, 'return_evidence', { label: 'DSSE sealed' }, now);
      return;
    }
    if (et === 'task.created') {
      if (tid) startWorkerAction(tid, 'enter', {}, now);
      return;
    }
    if (et === 'task.leased') {
      if (tid) startWorkerAction(tid, 'work', {}, now);
      return;
    }
    if (et === 'task.validation_committed') {
      if (!tid) return;
      if (pl.breaker_tripped) {
        startWorkerAction(tid, 'governance_wait', { label: 'Circuit Breaker Tripped' }, now);
      } else if (pl.verdict === 'pass') {
        startWorkerAction(tid, 'return_evidence', { label: 'Validation Pass · Vault' }, now);
      } else if (pl.next_state === 'queued') {
        enqueueManagerAction('manager_check_in', { taskId: tid, label: `Manager check-in · retry` }, now);
      }
      return;
    }
    if (et === 'task.input_required') {
      if (tid) startWorkerAction(tid, 'governance_wait', { label: `Needs Manager · ${tid}` }, now);
      reconcileApproval({ active: true, gateId: pl.reason || tid }, now);
      return;
    }
    if (et === 'task.state_changed') {
      if (!tid) return;
      const to = String(pl.to || pl.to_state || pl.state || '').toLowerCase();
      if (to === 'validating') startWorkerAction(tid, 'handoff', { label: 'handoff → Validator Lab' }, now);
      else if (to === 'input_required') startWorkerAction(tid, 'governance_wait', { label: `Gate · ${tid}` }, now);
      else if (to === 'succeeded') startWorkerAction(tid, 'return_evidence', { label: 'DSSE sealed' }, now);
      else if (to === 'failed') startWorkerAction(tid, 'fail', { label: `Failed · ${tid}` }, now);
      else if (to === 'running' || to === 'leased') startWorkerAction(tid, 'work', {}, now);
    }
  }

  function update(now) {
    if (frozen) return false;
    const timeSec = now / 1000;

    // 1. Advance active worker corridor walks (dynamic handle lookup prevents stale references after setCast).
    for (let i = active.length - 1; i >= 0; i -= 1) {
      const it = active[i];
      const handle = getWorker(it.taskId) || it.handle;
      const ws = getWorkstation(it.taskId) || it.ws;
      if (!handle) {
        removePacket(it);
        active.splice(i, 1);
        continue;
      }
      it.handle = handle;
      it.ws = ws;
      const prog = clamp01((now - it.startedAt) / it.duration);
      const pos = sampleWaypoints(it.route, prog);
      faceToward(handle.object, pos[0], pos[2]);
      handle.object.position.set(pos[0], 0, pos[2]);
      handle.setMode('walking', (now - it.startedAt) / STRIDE_MS, timeSec);
      if (it.packet) it.packet.position.set(pos[0], 1.25, pos[2]);

      if (prog >= 1) {
        removePacket(it);
        if (it.endMode === 'seated_work' && ws) {
          seatWorkerAtDesk(handle, ws, it.role, timeSec);
        } else if (it.action === 'governance_wait') {
          faceToward(handle.object, STUDIO_ANCHORS.governanceTable[0], STUDIO_ANCHORS.governanceTable[2]);
          handle.setMode('converse', 0, timeSec);
        } else if (it.action === 'return_evidence') {
          faceToward(handle.object, STUDIO_ANCHORS.vaultPedestal[0], STUDIO_ANCHORS.vaultPedestal[2]);
          handle.setMode('handoff', 0, timeSec);
        } else {
          handle.setMode(it.endMode, 0, timeSec);
        }
        active.splice(i, 1);
      }
    }

    // 2. Advance Orchestrator (Manager) movement or seated typing/strategy posture.
    const mgr = getOrchestrator();
    if (managerItem) {
      if (mgr) managerItem.handle = mgr;
      const mHandle = managerItem.handle;
      const prog = clamp01((now - managerItem.startedAt) / managerItem.duration);
      if (managerItem.kind === 'manager_roundtrip') {
        if (prog < 1 / 3) {
          const p = sampleWaypoints(managerItem.outbound, prog * 3);
          faceToward(mHandle.object, p[0], p[2]);
          mHandle.object.position.set(p[0], 0, p[2]);
          mHandle.setMode('walking', (now - managerItem.startedAt) / STRIDE_MS, timeSec);
        } else if (prog < 2 / 3) {
          mHandle.object.position.fromArray(managerItem.dwellPos);
          faceToward(mHandle.object, managerItem.faceTarget[0], managerItem.faceTarget[2]);
          mHandle.setMode('converse', 0, timeSec);
        } else {
          const p = sampleWaypoints(managerItem.inbound, (prog - 2 / 3) * 3);
          faceToward(mHandle.object, p[0], p[2]);
          mHandle.object.position.set(p[0], 0, p[2]);
          mHandle.setMode('walking', (now - managerItem.startedAt) / STRIDE_MS, timeSec);
        }
      } else {
        const p = sampleWaypoints(managerItem.route, prog);
        faceToward(mHandle.object, p[0], p[2]);
        mHandle.object.position.set(p[0], 0, p[2]);
        mHandle.setMode('walking', (now - managerItem.startedAt) / STRIDE_MS, timeSec);
      }
      if (prog >= 1) {
        const done = managerItem;
        managerItem = null;
        if (done.action === 'approval_walk') standManagerAtStrategy(mHandle, timeSec);
        else seatManagerAtHq(mHandle, timeSec);
        const next = managerQueue.shift();
        if (next) startManagerRoundTrip(next.action, next.opts, now);
        else settleManagerApproval(now);
      }
    } else if (mgr) {
      if (managerState === 'approval') standManagerAtStrategy(mgr, timeSec);
      else seatManagerAtHq(mgr, timeSec);
    }

    // 3. Keep seated Human Approver visible ONLY when pending gates/approvers exist.
    const appr = getApprover();
    if (appr) {
      const visible = approvalTarget.active || (scene?.human_approvers?.length || 0) > 0;
      appr.object.visible = visible;
      if (visible) appr.setMode(approvalTarget.active ? 'sitting_attentive' : 'sitting', 0, timeSec);
    }

    // 4. Prune expired transient captions.
    for (const [k, v] of transientCaptions) {
      if (v.expiresAt > 0 && now > v.expiresAt) transientCaptions.delete(k);
    }
    return true;
  }

  function getActiveCaptionFacts(hoveredHit = null, selectedHit = null) {
    const facts = [];
    if (approvalTarget.active) {
      facts.push({
        id: 'mgr-approval',
        ownerKind: 'orchestrator',
        ownerId: 'orchestrator',
        text: `Requesting ${approvalTarget.gateId || 'Gate'}`,
        priority: 100,
        tone: 'warn',
      });
      facts.push({
        id: 'human-approval',
        ownerKind: 'approver',
        ownerId: 'human-approver',
        text: `Reviewing (${Math.max(1, (scene.shackles || []).length)})`,
        priority: 100,
        tone: 'warn',
      });
    }
    for (const d of scene.desks || []) {
      if (d.state === 'failed') {
        facts.push({
          id: `fail:${d.task_id}`,
          ownerKind: 'desk',
          ownerId: d.task_id,
          text: `${d.task_id} · Breaker Tripped`,
          priority: 95,
          tone: 'crit',
        });
      }
    }
    for (const [key, item] of transientCaptions) {
      facts.push({ id: key, ...item, tone: item.priority >= 100 ? 'warn' : 'info' });
    }
    for (const hit of [selectedHit, hoveredHit]) {
      if (!hit) continue;
      if (hit.kind === 'desk' && hit.data) {
        facts.push({
          id: `focus:${hit.data.task_id}`,
          ownerKind: 'desk',
          ownerId: hit.data.task_id,
          text: `${hit.data.task_id} · ${hit.data.status_label}`,
          priority: 110,
          tone: 'info',
        });
      } else if (hit.kind === 'vault') {
        facts.push({
          id: 'focus:vault',
          ownerKind: 'vault',
          ownerId: 'vault',
          text: `Evidence Vault · ${scene.evidence_vault?.blob_count ?? 0} sealed`,
          priority: 110,
          tone: 'info',
        });
      } else if (hit.kind === 'gate' && hit.data) {
        facts.push({
          id: `focus:gate:${hit.data.gate_id}`,
          ownerKind: 'gate',
          ownerId: hit.data.gate_id,
          text: `Gate ${hit.data.gate_id}`,
          priority: 110,
          tone: 'warn',
        });
      }
    }
    return facts;
  }

  function freeze(now = performance.now()) {
    if (frozen) return;
    frozen = true;
    frozenAt = now;
    setCastMotion('reduced');
  }

  function resume(now = performance.now()) {
    if (!frozen) return;
    if (frozenAt != null) {
      const pauseDelta = Math.max(0, now - frozenAt);
      active.forEach((it) => { it.startedAt += pauseDelta; });
      if (managerItem) managerItem.startedAt += pauseDelta;
    }
    frozen = false;
    frozenAt = null;
    setCastMotion('full');
  }

  return {
    routeOutboxEvent,
    startWorkerAction,
    reconcileApproval,
    rebindHandles,
    update,
    freeze,
    resume,
    getActiveCaptionFacts,
    isFrozen: () => frozen,
    managerState: () => managerState,
    activeCount: () => active.length + (managerItem ? 1 : 0),
  };
}
