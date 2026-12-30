/**
 * Three.js WebGLRenderer Cutaway Office Scene Controller for Raildeck Studio 3D.
 *
 * Manages throwaway WebGL2 probe + context-lost/restored resilience, bright procedural
 * PMREM softbox IBL (environmentIntensity=0.85), PCFShadowMap 3-point architectural
 * lighting, ACESFilmicToneMapping, 3/4 cutaway camera (FOV=36) with interruptible 420ms
 * cubic-out focus lerps, pooled GPU-composited projected 2D HTML room plaques & active
 * actor chips, prefers-reduced-motion + idle RAF pause, and dynamic setCast() rebinding.
 */
import * as THREE from 'three';
import { OrbitControls } from 'three/addons/OrbitControls.js';
import {
  createCastAgent,
  setCastMotion,
  updateCastMixers,
} from './cast-assets.js';
import {
  createRobotPool,
  createHumanoidRobot,
  createRobotFleetRenderer,
} from './robot.js';
import {
  STUDIO_ANCHORS,
  createOfficeArchitecture,
  findCorridorWaypoints,
} from './office-architecture.js';
import {
  MAX_CAPTIONS,
  createCompanyAnimator,
  selectVisibleCaptions,
} from './animator.js';

export { findCorridorWaypoints as findCorridorRoute };

const ACTIVE_RUN_STATES = new Set(['running', 'leased', 'validating']);
const OVERVIEW_POS = Object.freeze([29.5, 24.5, 38.5]);
const OVERVIEW_TARGET = Object.freeze([18.0, 0.5, 12.2]);
const FOCUS_LERP_MS = 420;

const ROOM_PLAQUE_SPECS = Object.freeze([
  Object.freeze({ id: 'skills_library', title: 'Skills Library', accent: '#a3be8c', anchor: [5.25, 2.75, 1.0], focus: [5.25, 3.3], offset: [4.6, 8.4, 8.6] }),
  Object.freeze({ id: 'orchestrator_hq', title: 'Orchestrator HQ', accent: '#d9a066', anchor: [15.25, 2.75, 1.0], focus: [15.25, 3.1], offset: [4.8, 8.4, 8.8] }),
  Object.freeze({ id: 'governance', title: 'Governance', accent: '#f59e0b', anchor: [24.75, 2.75, 1.0], focus: [24.75, 3.1], offset: [4.6, 8.4, 8.6] }),
  Object.freeze({ id: 'evidence_vault', title: 'Evidence Vault', accent: '#a78bfa', anchor: [32.5, 2.75, 1.0], focus: [32.5, 3.1], offset: [4.2, 8.0, 8.2] }),
  Object.freeze({ id: 'reception_inbox', title: 'Reception', accent: '#fbbf24', anchor: [3.75, 2.75, 14.5], focus: [3.75, 18.0], offset: [4.6, 8.4, 8.6] }),
  Object.freeze({ id: 'builder_bullpen', title: 'Engineering Floor', accent: '#60a5fa', anchor: [15.75, 2.75, 14.0], focus: [15.75, 19.5], offset: [6.4, 10.2, 10.8] }),
  Object.freeze({ id: 'validator_lab', title: 'Validator Lab', accent: '#2dd4bf', anchor: [30.0, 2.6, 18.5], focus: [30.0, 19.0], offset: [5.4, 9.2, 9.6] }),
  Object.freeze({ id: 'pipeline_spine', title: 'Handoff Dock', accent: '#38bdf8', anchor: [31.5, 1.35, 10.6], focus: [25.8, 11.25], offset: [6.2, 9.0, 10.2] }),
]);

export function deskStateToMode(desk) {
  const st = String(desk?.state || 'queued').toLowerCase();
  if (st === 'validating') return 'validating';
  if (st === 'running' || st === 'leased') {
    return desk?.role === 'validator' || desk?.role === 'redteam' ? 'validating' : 'seated_work';
  }
  if (st === 'input_required') return 'waiting';
  if (st === 'succeeded') return 'complete';
  if (st === 'failed') return 'failed';
  return 'sitting';
}

export function probeWebGL2() {
  try {
    const probe = document.createElement('canvas');
    const hw = probe.getContext('webgl2', { failIfMajorPerformanceCaveat: true });
    if (hw) {
      hw.getExtension('WEBGL_lose_context')?.loseContext();
      return { available: true, software: false };
    }
    const sw = probe.getContext('webgl2', { failIfMajorPerformanceCaveat: false });
    if (sw) {
      sw.getExtension('WEBGL_lose_context')?.loseContext();
      return { available: true, software: true };
    }
  } catch {}
  return { available: false, software: false };
}

function buildStudioEnvironment(renderer) {
  try {
    const pmrem = new THREE.PMREMGenerator(renderer);
    const envScene = new THREE.Scene();
    envScene.background = new THREE.Color(0x2d3f5e);
    const topGeom = new THREE.PlaneGeometry(18, 18);
    const sideGeom = new THREE.PlaneGeometry(14, 14);
    const topMat = new THREE.MeshBasicMaterial({ color: 0xffffff, side: THREE.DoubleSide });
    const topPanel = new THREE.Mesh(topGeom, topMat);
    topPanel.position.set(0, 9, 0);
    topPanel.rotation.x = Math.PI / 2;
    const warmMat = new THREE.MeshBasicMaterial({ color: 0xffe8cc, side: THREE.DoubleSide });
    const warmPanel = new THREE.Mesh(sideGeom, warmMat);
    warmPanel.position.set(10, 4.5, 7);
    warmPanel.lookAt(0, 0, 0);
    const coolMat = new THREE.MeshBasicMaterial({ color: 0x93c5fd, side: THREE.DoubleSide });
    const coolPanel = new THREE.Mesh(sideGeom, coolMat);
    coolPanel.position.set(-10, 4, -7);
    coolPanel.lookAt(0, 0, 0);
    const frontMat = new THREE.MeshBasicMaterial({ color: 0xdbeafe, side: THREE.DoubleSide });
    const frontPanel = new THREE.Mesh(sideGeom, frontMat);
    frontPanel.position.set(0, 3.5, 11);
    frontPanel.lookAt(0, 0, 0);
    envScene.add(topPanel, warmPanel, coolPanel, frontPanel);
    const target = pmrem.fromScene(envScene, 0.04);
    topGeom.dispose();
    sideGeom.dispose();
    topMat.dispose();
    warmMat.dispose();
    coolMat.dispose();
    frontMat.dispose();
    pmrem.dispose();
    return target;
  } catch {
    return null;
  }
}

function wrapCastActor(agent, pickHit) {
  agent.object.traverse((c) => { if (c.isMesh) c.userData.pickHit = pickHit; });
  return {
    kind: 'glb',
    object: agent.object,
    robot: null,
    pickHit,
    clipName: agent.clipName,
    rigFamily: agent.rigFamily,
    seatedAtOrigin: agent.seatedAtOrigin,
    zeroTPoseInitialized: Boolean(agent.zeroTPoseInitialized),
    getMode: () => agent.getMode(),
    setMode(mode, phase = 0, timeSec = 0, lookYaw = 0) {
      agent.setMode(mode, phase, timeSec, lookYaw);
    },
    updateStatus(desk) {
      agent.setMode(deskStateToMode(desk), 0, performance.now() / 1000);
    },
    dispose() { agent.dispose(); },
  };
}

function wrapRobotActor(robot, pickHit) {
  robot.object.traverse((c) => { if (c.isMesh) c.userData.pickHit = pickHit; });
  return {
    kind: 'robot',
    object: robot.object,
    robot,
    pickHit,
    clipName: null,
    rigFamily: 'procedural-robot',
    seatedAtOrigin: false,
    zeroTPoseInitialized: true,
    getMode: () => robot.pose,
    setMode(mode, phase = 0) {
      if (mode === 'walking') robot.setWalking(phase);
      else robot.setPose(mode, 1);
    },
    updateStatus(data) {
      robot.update(data);
      robot.setPose(deskStateToMode(data), 1);
    },
    dispose() { robot.dispose(); },
  };
}

function shortAutonomy(val) {
  const s = String(val || 'supervised');
  return s === 'supervised_writes' ? 'supervised' : s;
}

function shortTier(val) {
  const s = String(val || 'tier_0');
  if (s.includes('microvm')) return 'microVM';
  if (s.includes('container')) return 'container';
  return 'worktree';
}

function roomBadgeTelemetry(roomId, scene, glbCount) {
  if (roomId === 'skills_library') {
    const text = glbCount.loaded > 0 ? `GLB ${glbCount.loaded}/${glbCount.total}` : `Proc 0/${glbCount.total}`;
    return { text, tone: glbCount.loaded >= glbCount.total ? 'ok' : 'info' };
  }
  if (roomId === 'orchestrator_hq') {
    const otelTag = scene.otel?.configured ? 'OTel' : 'Local';
    return { text: `${shortAutonomy(scene.autonomy_level)} · ${otelTag}`, tone: 'info' };
  }
  if (roomId === 'governance') {
    const gates = (scene.shackles || []).length;
    const verdict = scene.guard?.latest_verdict;
    const gTxt = verdict ? `Guard ${verdict}` : 'SoD';
    return { text: gates > 0 ? `${gates} gate · ${gTxt}` : `0 gates · ${gTxt}`, tone: gates > 0 ? 'warn' : 'ok' };
  }
  if (roomId === 'evidence_vault') {
    const blobs = Number(scene.evidence_vault?.blob_count || 0);
    const rt = scene.redteam || {};
    if (rt.status === 'blocked' || Number(rt.blocking_findings || 0) > 0) {
      return { text: `${blobs} blobs · Blocked`, tone: 'crit' };
    }
    const seal = rt.gold_seal_verified ? 'Gold Seal' : 'DSSE';
    return { text: `${blobs} blobs · ${seal}`, tone: rt.gold_seal_verified ? 'ok' : 'info' };
  }
  if (roomId === 'reception_inbox') {
    const dor = Number(scene.governance?.blocking_dor_count || 0);
    return { text: dor > 0 ? `${dor} DoR` : 'Intake', tone: dor > 0 ? 'warn' : 'info' };
  }
  if (roomId === 'builder_bullpen') {
    const desks = (scene.desks || []).filter((d) => d.room_id === 'builder_bullpen');
    const active = desks.filter((d) => ACTIVE_RUN_STATES.has(String(d.state || '').toLowerCase())).length;
    const text = desks.length ? `${active}/${desks.length} desks` : '0 desks';
    return { text, tone: active > 0 ? 'ok' : 'info' };
  }
  if (roomId === 'validator_lab') {
    const ev = scene.evals;
    const pr = ev?.available && typeof ev.pass_rate === 'number' ? `Eval ${Math.round(ev.pass_rate * 100)}%` : 'Eval';
    const unavail = Number(scene.sandbox?.unavailable_count || 0);
    const tier = unavail > 0 ? `${unavail} unavail` : shortTier(scene.sandbox?.run_isolation_tier || scene.isolation_tier);
    return { text: `${pr} · ${tier}`, tone: unavail > 0 ? 'warn' : 'info' };
  }
  const stages = scene.stages || [];
  const done = stages.filter((s) => s.state === 'succeeded' || s.state === 'complete').length;
  const st = String(scene.run_state || 'idle');
  return { text: `${done}/${stages.length || 15} · ${st}`, tone: st === 'failed' ? 'crit' : 'info' };
}

export function createOfficeScene({
  canvas,
  labelCanvas,
  htmlLabels = null,
  scene,
  onSelect = () => {},
  onRendererMode = () => {},
  onCameraModeChange = () => {},
}) {
  const capability = probeWebGL2();
  let renderer = null;
  if (capability.available) {
    try {
      renderer = new THREE.WebGLRenderer({
        canvas,
        antialias: !capability.software,
        powerPreference: capability.software ? 'low-power' : 'high-performance',
      });
    } catch {
      renderer = null;
    }
  }
  if (!renderer) {
    onRendererMode('2D Fallback (WebGL2 unavailable)');
    return {
      gl: null,
      fallbackRequired: true,
      animator: null,
      setCast() {},
      setGlbCount() {},
      setLabelsVisible() {},
      areLabelsVisible: () => false,
      refreshLabels() {},
      applyTheme() {},
      setCameraMode() {},
      resetCamera() {},
      focusPoint() {},
      selectKey() {},
      ensureDesk() {},
      syncDeskVisual() {},
      syncCoreActors() {},
      setFrozen() {},
      renderFrame() {},
      syncLoop() {},
      dispose() {},
    };
  }

  const maxDpr = capability.software ? 1 : 2;
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, maxDpr));
  renderer.shadowMap.enabled = !capability.software;
  renderer.shadowMap.type = THREE.PCFShadowMap;
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.16;
  renderer.outputColorSpace = THREE.SRGBColorSpace;

  const threeScene = new THREE.Scene();
  threeScene.background = new THREE.Color(0x090d14);
  const envTarget = buildStudioEnvironment(renderer);
  if (envTarget?.texture) {
    threeScene.environment = envTarget.texture;
    if ('environmentIntensity' in threeScene) threeScene.environmentIntensity = 0.85;
  }

  // Classic 3/4 architectural cutaway diagonal camera (FOV=36, ~74% viewport coverage).
  const camera = new THREE.PerspectiveCamera(36, 16 / 9, 0.2, 180);
  camera.position.fromArray(OVERVIEW_POS);

  const controls = new OrbitControls(camera, canvas);
  controls.enableDamping = true;
  controls.dampingFactor = 0.07;
  controls.screenSpacePanning = true;
  controls.maxPolarAngle = 1.42;
  controls.minPolarAngle = 0.16;
  controls.minDistance = 6;
  controls.maxDistance = 58;
  controls.target.fromArray(OVERVIEW_TARGET);
  controls.update();

  // Architectural 3-point lighting rig (Hemisphere Fill + Warm Key + Cool Silhouette Rim).
  const hemi = new THREE.HemisphereLight(0xdbeafe, 0x1e293b, 1.05);
  threeScene.add(hemi);

  const sun = new THREE.DirectionalLight(0xfff4e0, 2.05);
  sun.position.set(30, 32, 26);
  sun.castShadow = !capability.software;
  sun.shadow.mapSize.set(capability.software ? 1024 : 2048, capability.software ? 1024 : 2048);
  sun.shadow.camera.left = -22;
  sun.shadow.camera.right = 22;
  sun.shadow.camera.top = 18;
  sun.shadow.camera.bottom = -18;
  sun.shadow.camera.near = 4;
  sun.shadow.camera.far = 90;
  sun.shadow.bias = -0.00025;
  sun.shadow.normalBias = 0.025;
  sun.target.position.set(18, 0.5, 12.5);
  threeScene.add(sun, sun.target);

  const rim = new THREE.DirectionalLight(0x93c5fd, 0.85);
  rim.position.set(-10, 18, -12);
  rim.castShadow = false;
  threeScene.add(rim);

  const arch = createOfficeArchitecture(scene);
  threeScene.add(arch.root);

  const robotPool = createRobotPool();
  const robotFleet = createRobotFleetRenderer(robotPool, { maxRobots: 28 });
  threeScene.add(robotFleet.object);

  const actorsRoot = new THREE.Group();
  actorsRoot.name = 'Living Company Cast';
  threeScene.add(actorsRoot);

  const desksRoot = new THREE.Group();
  desksRoot.name = 'Workstation Pods';
  threeScene.add(desksRoot);

  let currentCast = null;
  let orchestrator = null;
  let approver = null;
  const workers = new Map();
  const workstations = new Map();
  let cameraMode = 'overview';
  let cameraLerp = null;
  let selectedKey = null;
  let selectedHit = null;
  let hoveredHit = null;
  let rafId = 0;
  let onceRafId = 0;
  let lastFrameMs = performance.now();
  let frameCount = 0;
  let lastVisibleCaptions = [];
  let currentTheme = 'dark';
  let contextLost = false;
  let labelsVisible = true;
  let glbCount = {
    loaded: Number(scene.glb_manifest?.loaded_count || Object.keys(scene.glb_manifest?.assets || {}).length || 0),
    total: Number(scene.glb_manifest?.total_slots || 6),
  };
  let lastModeLabel = capability.software ? 'Three.js Software WebGL' : 'Three.js Articulated Robots';

  const motionQuery = window.matchMedia?.('(prefers-reduced-motion: reduce)') || null;
  let reducedMotion = Boolean(motionQuery?.matches);
  const applyMotionPolicy = () => {
    setCastMotion(scene.frozen || reducedMotion ? 'reduced' : 'full');
  };
  const onMotionChange = (ev) => {
    reducedMotion = Boolean(ev.matches);
    applyMotionPolicy();
    renderFrame();
    syncLoop();
  };
  motionQuery?.addEventListener?.('change', onMotionChange);

  function hasPendingApprovals() {
    return (scene.human_approvers || []).length > 0
      || (scene.shackles || []).length > 0
      || Number(scene.governance?.blocking_dor_count || 0) > 0;
  }

  function isRunActive() {
    return ACTIVE_RUN_STATES.has(String(scene.run_state || '').toLowerCase());
  }

  function createPacket(kind) {
    const col = kind === 'artifact' ? 0xfbbf24 : 0x38bdf8;
    const mat = new THREE.MeshStandardMaterial({
      color: col, emissive: col, emissiveIntensity: 0.65, roughness: 0.3,
    });
    return new THREE.Mesh(new THREE.OctahedronGeometry(0.22, 0), mat);
  }

  function reconcileRobotFleet() {
    const entries = [];
    if (orchestrator?.robot) entries.push(orchestrator);
    if (approver?.robot && approver.object.visible) entries.push(approver);
    for (const w of workers.values()) {
      if (w?.robot) entries.push(w);
    }
    robotFleet.reconcile(entries);
  }

  function spawnCoreCast(cast) {
    if (orchestrator) orchestrator.dispose();
    if (approver) approver.dispose();

    const mgrActive = isRunActive();
    const mgrHit = { kind: 'orchestrator', data: { room_id: 'orchestrator_hq' } };
    if (cast?.manager) {
      orchestrator = wrapCastActor(createCastAgent(cast.manager, { initialMode: mgrActive ? 'typing' : 'sitting' }), mgrHit);
    } else {
      orchestrator = wrapRobotActor(createHumanoidRobot(robotPool, {
        id: 'orchestrator', role: 'orchestrator',
        state: mgrActive ? 'running' : 'queued',
        initialPose: mgrActive ? 'seated_work' : 'sitting',
      }), mgrHit);
    }
    orchestrator.object.position.fromArray(STUDIO_ANCHORS.managerSeat);
    orchestrator.object.rotation.set(0, STUDIO_ANCHORS.managerSeatRotY, 0);
    actorsRoot.add(orchestrator.object);

    const apprHit = { kind: 'approver', data: (scene.human_approvers || [])[0] || { gate_id: 'Strategy Table', label: 'Human Approver' } };
    const showApprover = hasPendingApprovals();
    const initApprMode = showApprover ? 'sitting_attentive' : 'sitting';
    if (cast?.['human-approver']) {
      approver = wrapCastActor(createCastAgent(cast['human-approver'], { initialMode: initApprMode }), apprHit);
    } else {
      approver = wrapRobotActor(createHumanoidRobot(robotPool, {
        id: 'human-approver', role: 'approver',
        state: showApprover ? 'input_required' : 'queued',
        initialPose: showApprover ? 'waiting' : 'sitting',
      }), apprHit);
    }
    approver.object.position.fromArray(STUDIO_ANCHORS.humanSeat);
    approver.object.rotation.set(0, STUDIO_ANCHORS.humanSeatRotY, 0);
    approver.object.visible = showApprover;
    actorsRoot.add(approver.object);
  }

  function ensureDesk(desk) {
    if (!desk?.task_id) return null;
    if (!workstations.has(desk.task_id)) {
      const ws = arch.createWorkstation(desk, currentCast);
      workstations.set(desk.task_id, ws);
      desksRoot.add(ws.object);
    }
    if (!workers.has(desk.task_id)) {
      const ws = workstations.get(desk.task_id);
      const hit = { kind: 'desk', data: desk };
      const initMode = deskStateToMode(desk);
      let actor;
      if (currentCast?.workerMan) {
        actor = wrapCastActor(createCastAgent(currentCast.workerMan, { initialMode: initMode }), hit);
      } else {
        actor = wrapRobotActor(createHumanoidRobot(robotPool, { id: desk.task_id, role: desk.role, state: desk.state, initialPose: initMode }), hit);
      }
      if (actor.seatedAtOrigin) {
        actor.object.position.copy(ws.deskOrigin);
        actor.object.rotation.set(0, 0, 0);
      } else {
        actor.object.position.set(ws.seatPosition.x, 0, ws.seatPosition.z);
        actor.object.rotation.set(0, Math.PI, 0);
      }
      actorsRoot.add(actor.object);
      workers.set(desk.task_id, actor);
      reconcileRobotFleet();
    }
    return workers.get(desk.task_id);
  }

  function rebuildWorkstationsForCast() {
    for (const ws of workstations.values()) ws.dispose();
    workstations.clear();
    for (const w of workers.values()) w.dispose();
    workers.clear();
    for (const d of scene.desks || []) ensureDesk(d);
    reconcileRobotFleet();
  }

  spawnCoreCast(null);
  for (const d of scene.desks || []) ensureDesk(d);
  reconcileRobotFleet();

  const animator = createCompanyAnimator({
    scene,
    threeScene,
    getWorker: (tid) => workers.get(tid) || null,
    getOrchestrator: () => orchestrator,
    getApprover: () => approver,
    getWorkstation: (tid) => workstations.get(tid) || null,
    createPacket,
  });

  if (hasPendingApprovals()) {
    animator.reconcileApproval({ active: true, gateId: scene.shackles?.[0]?.gate_id || 'DoR' }, performance.now());
  }
  if (scene.frozen) animator.freeze(performance.now());
  applyMotionPolicy();

  // Interruptible 420ms cubic-out camera focus lerp (immediately cancelled on user drag).
  function cancelCameraLerp() {
    cameraLerp = null;
  }

  function startCameraLerp(toPos, toTarget, durationMs = FOCUS_LERP_MS) {
    if (reducedMotion || scene.frozen) {
      cancelCameraLerp();
      camera.position.copy(toPos);
      controls.target.copy(toTarget);
      controls.update();
      scheduleOnceRender();
      return;
    }
    cameraLerp = {
      startMs: performance.now(),
      durationMs,
      fromPos: camera.position.clone(),
      toPos: toPos.clone(),
      fromTarget: controls.target.clone(),
      toTarget: toTarget.clone(),
    };
    syncLoop();
  }

  function focusPoint(x, z, offset = [6.0, 8.8, 9.2]) {
    const tx = Number(x) || 18;
    const tz = Number(z) || 12.2;
    const [dx, dy, dz] = offset;
    if (cameraMode === 'cinema') {
      cameraMode = 'overview';
      onCameraModeChange('overview');
    }
    startCameraLerp(
      new THREE.Vector3(tx + dx, dy, tz + dz),
      new THREE.Vector3(tx, 0.7, tz),
      FOCUS_LERP_MS,
    );
  }

  function syncCoreActors() {
    if (approver) approver.object.visible = hasPendingApprovals();
    if (orchestrator && animator.managerState() === 'seated') {
      orchestrator.setMode(isRunActive() ? 'typing' : 'sitting', 0, performance.now() / 1000);
    }
    reconcileRobotFleet();
    scheduleOnceRender();
    syncLoop();
  }

  function setGlbCount(loaded, total) {
    glbCount = { loaded: Number(loaded || 0), total: Number(total || 6) };
    scheduleOnceRender();
  }

  function setCast(cast) {
    currentCast = cast;
    arch.applyCastProps(cast);
    spawnCoreCast(cast);
    rebuildWorkstationsForCast();
    animator.rebindHandles(performance.now());
    reconcileRobotFleet();
    const loadedCount = cast
      ? Object.keys(cast).filter((k) => !k.startsWith('worker') && Boolean(cast[k])).length + (cast.worker ? 1 : 0)
      : 0;
    glbCount = { loaded: loadedCount, total: glbCount.total || 6 };
    lastModeLabel = loadedCount > 0
      ? `Three.js Rigged GLB (${loadedCount}/6)${capability.software ? ' · SW' : ''}`
      : (capability.software ? 'Three.js Software WebGL' : 'Three.js Articulated Robots');
    onRendererMode(lastModeLabel);
    applyMotionPolicy();
    renderFrame();
    syncLoop();
  }

  function syncDeskVisual(desk) {
    if (!desk?.task_id) return;
    ensureDesk(desk);
    workstations.get(desk.task_id)?.update(desk);
    workers.get(desk.task_id)?.updateStatus(desk);
    reconcileRobotFleet();
    scheduleOnceRender();
    syncLoop();
  }

  function applyTheme(theme) {
    currentTheme = theme === 'light' ? 'light' : 'dark';
    const pal = arch.applyTheme(currentTheme);
    threeScene.background = new THREE.Color(pal.bg);
    hemi.color.setHex(pal.ambient);
    hemi.groundColor.setHex(pal.hemiGround);
    sun.color.setHex(pal.sun);
    rim.color.setHex(pal.rim);
    renderer.toneMappingExposure = currentTheme === 'light' ? 1.04 : 1.16;
    scheduleOnceRender();
  }

  function resolveFollowTarget() {
    const desk = (scene.desks || []).find((d) => `desk:${d.task_id}` === selectedKey)
      || (scene.desks || []).find((d) => d.state === 'running' || d.state === 'validating' || d.state === 'leased')
      || (scene.desks || [])[0];
    if (desk) {
      const actor = workers.get(desk.task_id);
      if (actor) return actor.object.position;
      return new THREE.Vector3(desk.position.x, 0, desk.position.z);
    }
    return new THREE.Vector3(STUDIO_ANCHORS.managerSeat[0], 0, STUDIO_ANCHORS.managerSeat[2]);
  }

  function setCameraMode(mode) {
    cameraMode = mode || 'overview';
    if (cameraMode === 'overview') {
      startCameraLerp(
        new THREE.Vector3(...OVERVIEW_POS),
        new THREE.Vector3(...OVERVIEW_TARGET),
        FOCUS_LERP_MS,
      );
    } else if (cameraMode === 'top-down') {
      startCameraLerp(
        new THREE.Vector3(18, 39, 13.01),
        new THREE.Vector3(18, 0, 13),
        FOCUS_LERP_MS,
      );
    } else if (cameraMode === 'follow') {
      const pos = resolveFollowTarget();
      startCameraLerp(
        new THREE.Vector3(pos.x + 5.5, 7.2, pos.z + 8.5),
        new THREE.Vector3(pos.x, 1.0, pos.z),
        FOCUS_LERP_MS,
      );
    } else {
      cancelCameraLerp();
    }
    scheduleOnceRender();
    syncLoop();
  }

  function resetCamera() {
    setCameraMode('overview');
    onCameraModeChange('overview');
  }

  // Immediately cancel focus lerp & yield cinema auto-orbit whenever user drags.
  controls.addEventListener('start', () => {
    cancelCameraLerp();
    if (cameraMode === 'cinema') {
      cameraMode = 'overview';
      onCameraModeChange('overview');
      syncLoop();
    }
  });
  controls.addEventListener('change', () => {
    if (!rafId && !contextLost) scheduleOnceRender();
  });

  // WebGL context-lost / context-restored resilience (GAP-D1).
  const onContextLost = (ev) => {
    ev.preventDefault();
    contextLost = true;
    cancelCameraLerp();
    if (rafId) { window.cancelAnimationFrame(rafId); rafId = 0; }
    onRendererMode('WebGL Context Lost');
  };
  const onContextRestored = () => {
    contextLost = false;
    onRendererMode(lastModeLabel);
    applyTheme(currentTheme);
    renderFrame();
    syncLoop();
  };
  canvas.addEventListener('webglcontextlost', onContextLost, false);
  canvas.addEventListener('webglcontextrestored', onContextRestored, false);

  // Keyboard orbit/zoom when #studio3d-canvas is focused (A11Y-02).
  const onCanvasKeyDown = (ev) => {
    const offset = camera.position.clone().sub(controls.target);
    const sph = new THREE.Spherical().setFromVector3(offset);
    let moved = false;
    if (ev.key === 'ArrowLeft') { sph.theta -= 0.14; moved = true; }
    else if (ev.key === 'ArrowRight') { sph.theta += 0.14; moved = true; }
    else if (ev.key === 'ArrowUp') { sph.phi = Math.max(0.18, sph.phi - 0.1); moved = true; }
    else if (ev.key === 'ArrowDown') { sph.phi = Math.min(1.4, sph.phi + 0.1); moved = true; }
    else if (ev.key === '+' || ev.key === '=') { sph.radius = Math.max(6, sph.radius * 0.88); moved = true; }
    else if (ev.key === '-' || ev.key === '_') { sph.radius = Math.min(58, sph.radius * 1.14); moved = true; }
    if (!moved) return;
    ev.preventDefault();
    cancelCameraLerp();
    if (cameraMode === 'cinema') { cameraMode = 'overview'; onCameraModeChange('overview'); }
    offset.setFromSpherical(sph);
    camera.position.copy(controls.target).add(offset);
    controls.update();
    scheduleOnceRender();
  };
  canvas.addEventListener('keydown', onCanvasKeyDown);

  // Raycast picking (distinguishing click vs orbit drag).
  const raycaster = new THREE.Raycaster();
  const pointer = new THREE.Vector2();
  let downX = 0;
  let downY = 0;

  function pickAtEvent(ev) {
    const rect = canvas.getBoundingClientRect();
    if (!rect.width || !rect.height) return null;
    pointer.x = ((ev.clientX - rect.left) / rect.width) * 2 - 1;
    pointer.y = -((ev.clientY - rect.top) / rect.height) * 2 + 1;
    raycaster.setFromCamera(pointer, camera);
    const hits = raycaster.intersectObjects([actorsRoot, robotFleet.object, desksRoot, arch.root], true);
    for (const h of hits) {
      if (h.instanceId != null && Array.isArray(h.object?.userData?.pickRefs)) {
        const ref = h.object.userData.pickRefs[h.instanceId];
        if (ref) return ref;
      }
      let cur = h.object;
      while (cur) {
        if (cur.userData?.pickHit) return cur.userData.pickHit;
        cur = cur.parent;
      }
    }
    return null;
  }

  canvas.addEventListener('pointerdown', (ev) => {
    downX = ev.clientX;
    downY = ev.clientY;
    canvas.classList.add('dragging');
  });
  canvas.addEventListener('pointerup', (ev) => {
    canvas.classList.remove('dragging');
    if (Math.hypot(ev.clientX - downX, ev.clientY - downY) > 6) return;
    const hit = pickAtEvent(ev);
    if (hit) {
      selectedHit = hit;
      selectedKey = hit.kind === 'desk' ? `desk:${hit.data?.task_id}` : `${hit.kind}`;
      onSelect(hit);
      scheduleOnceRender();
    }
  });
  canvas.addEventListener('pointermove', (ev) => {
    if (ev.buttons) return;
    const nextHover = pickAtEvent(ev);
    if (nextHover !== hoveredHit) {
      hoveredHit = nextHover;
      canvas.classList.toggle('hovering', Boolean(hoveredHit));
      if (!rafId) scheduleOnceRender();
    }
  });

  // Pooled GPU-composited projected 2D HTML labels (8 Room Plaques + MAX_CAPTIONS Actor Chips).
  const labelsHost = htmlLabels || document.getElementById('studio3d-html-labels');
  const ctx2d = labelCanvas.getContext('2d');
  const projVec = new THREE.Vector3();
  const roomPool = [];
  const actorPool = [];

  if (labelsHost) {
    while (labelsHost.firstChild) labelsHost.removeChild(labelsHost.firstChild);
    for (const spec of ROOM_PLAQUE_SPECS) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 's3d-room-label';
      btn.dataset.roomPlaque = spec.id;
      btn.style.setProperty('--room-accent', spec.accent);
      const titleSpan = document.createElement('span');
      titleSpan.className = 's3d-room-title';
      titleSpan.textContent = spec.title;
      const metaSpan = document.createElement('span');
      metaSpan.className = 's3d-room-meta';
      btn.appendChild(titleSpan);
      btn.appendChild(metaSpan);
      btn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        focusPoint(spec.focus[0], spec.focus[1], spec.offset);
        const roomData = (scene.rooms || []).find((r) => r.id === spec.id) || { id: spec.id, name: spec.title, wing: 'spine', read_only: false };
        const hit = { kind: 'room', data: roomData };
        selectedHit = hit;
        selectedKey = `room:${spec.id}`;
        onSelect(hit);
      });
      labelsHost.appendChild(btn);
      roomPool.push({ spec, el: btn, metaSpan, lastText: '', lastTone: '' });
    }
    for (let i = 0; i < MAX_CAPTIONS; i += 1) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 's3d-actor-label';
      btn.hidden = true;
      const dot = document.createElement('span');
      dot.className = 's3d-actor-dot';
      const txt = document.createElement('span');
      btn.appendChild(dot);
      btn.appendChild(txt);
      const slot = { el: btn, txt, lastText: '', lastTone: '', hit: null, focusPos: null };
      btn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        if (slot.focusPos) focusPoint(slot.focusPos[0], slot.focusPos[1], [4.6, 7.2, 7.4]);
        if (slot.hit) {
          selectedHit = slot.hit;
          selectedKey = slot.hit.kind === 'desk' ? `desk:${slot.hit.data?.task_id}` : `${slot.hit.kind}`;
          onSelect(slot.hit);
        }
      });
      labelsHost.appendChild(btn);
      actorPool.push(slot);
    }
  }

  function toneForState(st) {
    const s = String(st || '').toLowerCase();
    if (s === 'failed') return 'crit';
    if (s === 'input_required') return 'warn';
    if (s === 'succeeded' || s === 'running' || s === 'validating' || s === 'leased') return 'ok';
    return 'info';
  }

  function buildActorLabelCandidates() {
    const candidates = [];
    const seen = new Set();

    // Waiting Human Approver (highest priority).
    if (approver && approver.object.visible) {
      const h = (scene.human_approvers || [])[0] || { gate_id: 'Gate', label: 'Human Approver' };
      seen.add('approver:human');
      candidates.push({
        key: 'approver:human',
        text: `Approver · ${h.gate_id || 'Gate'}`,
        tone: 'warn',
        priority: 98,
        world: [approver.object.position.x, 2.25, approver.object.position.z],
        hit: { kind: 'approver', data: h },
      });
    }

    // Active/hovered/selected captions from animator.
    for (const f of animator.getActiveCaptionFacts(hoveredHit, selectedHit)) {
      const k = `${f.ownerKind}:${f.ownerId}`;
      if (seen.has(k)) continue;
      let world = null;
      let hit = null;
      if (f.ownerKind === 'desk') {
        const w = workers.get(f.ownerId);
        const d = (scene.desks || []).find((x) => x.task_id === f.ownerId);
        if (w && d) {
          world = [w.object.position.x, 2.3, w.object.position.z];
          hit = { kind: 'desk', data: d };
        }
      } else if (f.ownerKind === 'orchestrator' && orchestrator) {
        world = [orchestrator.object.position.x, 2.35, orchestrator.object.position.z];
        hit = { kind: 'orchestrator', data: { room_id: 'orchestrator_hq' } };
      }
      if (world && hit) {
        seen.add(k);
        candidates.push({ key: k, text: f.text, tone: f.tone || 'info', priority: f.priority || 80, world, hit });
      }
    }

    // Occupied workstations at rest (so active/completed workers are clearly identified).
    for (const d of scene.desks || []) {
      const k = `desk:${d.task_id}`;
      if (seen.has(k)) continue;
      const w = workers.get(d.task_id);
      if (!w) continue;
      const execMs = Number(d.trace?.exec_ms || 0);
      const msTag = execMs > 0 ? ` · ${execMs}ms` : '';
      const prio = d.state === 'failed' ? 92 : (d.state === 'input_required' ? 90 : (ACTIVE_RUN_STATES.has(d.state) ? 84 : 70));
      seen.add(k);
      candidates.push({
        key: k,
        text: `${d.role} · ${d.status_label}${msTag}`,
        tone: toneForState(d.state),
        priority: prio,
        world: [w.object.position.x, 2.3, w.object.position.z],
        hit: { kind: 'desk', data: d },
      });
    }

    // Orchestrator chip at rest.
    if (orchestrator && !seen.has('orchestrator:manager')) {
      candidates.push({
        key: 'orchestrator:manager',
        text: `Orchestrator · ${scene.run_state || 'idle'}`,
        tone: toneForState(scene.run_state),
        priority: 62,
        world: [orchestrator.object.position.x, 2.35, orchestrator.object.position.z],
        hit: { kind: 'orchestrator', data: { room_id: 'orchestrator_hq' } },
      });
    }
    return candidates;
  }

  function renderProjectedLabels(width, height) {
    if (ctx2d) ctx2d.clearRect(0, 0, width, height);
    if (!labelsHost) return;
    if (!labelsVisible) {
      for (const item of roomPool) item.el.hidden = true;
      for (const slot of actorPool) slot.el.hidden = true;
      lastVisibleCaptions = [];
      return;
    }

    // Project 8 architectural room plaques.
    for (const item of roomPool) {
      const { spec, el, metaSpan } = item;
      const badge = roomBadgeTelemetry(spec.id, scene, glbCount);
      if (badge.text !== item.lastText) {
        metaSpan.textContent = badge.text;
        item.lastText = badge.text;
      }
      if (badge.tone !== item.lastTone) {
        el.dataset.tone = badge.tone;
        item.lastTone = badge.tone;
      }
      projVec.set(spec.anchor[0], spec.anchor[1], spec.anchor[2]).project(camera);
      if (projVec.z < -1 || projVec.z > 1) {
        el.hidden = true;
        continue;
      }
      const rawSx = Math.round((projVec.x * 0.5 + 0.5) * width);
      const sy = Math.round((-projVec.y * 0.5 + 0.5) * height);
      if (rawSx < 40 || rawSx > width - 40 || sy < 58 || sy > height - 48) {
        el.hidden = true;
        continue;
      }
      const halfW = Math.ceil((el.offsetWidth || 180) / 2) + 12;
      const sx = Math.max(halfW, Math.min(width - halfW, rawSx));
      el.hidden = false;
      el.style.transform = `translate3d(${sx}px, ${sy}px, 0) translate(-50%, -50%)`;
    }

    // Project & priority-cull active actor chips (capped at MAX_CAPTIONS = 6).
    const projectedActors = [];
    for (const c of buildActorLabelCandidates()) {
      projVec.set(c.world[0], c.world[1], c.world[2]).project(camera);
      if (projVec.z < -1 || projVec.z > 1) continue;
      const sx = Math.round((projVec.x * 0.5 + 0.5) * width);
      const sy = Math.round((-projVec.y * 0.5 + 0.5) * height);
      if (sx < 30 || sx > width - 30 || sy < 58 || sy > height - 48) continue;
      projectedActors.push({ ...c, sx, sy });
    }
    const visible = selectVisibleCaptions(projectedActors, MAX_CAPTIONS);
    lastVisibleCaptions = visible;
    for (let i = 0; i < actorPool.length; i += 1) {
      const slot = actorPool[i];
      const item = visible[i];
      if (!item) {
        slot.el.hidden = true;
        slot.hit = null;
        continue;
      }
      if (item.text !== slot.lastText) {
        slot.txt.textContent = item.text;
        slot.lastText = item.text;
      }
      if (item.tone !== slot.lastTone) {
        slot.el.dataset.tone = item.tone;
        slot.lastTone = item.tone;
      }
      slot.hit = item.hit;
      slot.focusPos = [item.world[0], item.world[2]];
      slot.el.hidden = false;
      slot.el.style.transform = `translate3d(${item.sx}px, ${item.sy}px, 0) translate(-50%, -50%)`;
    }
  }

  function setLabelsVisible(next) {
    labelsVisible = Boolean(next);
    scheduleOnceRender();
  }

  function resizeIfNeeded() {
    const w = Math.max(300, Math.floor(canvas.clientWidth || window.innerWidth));
    const h = Math.max(200, Math.floor(canvas.clientHeight || window.innerHeight));
    const dpr = Math.min(window.devicePixelRatio || 1, maxDpr);
    if (canvas.width !== Math.floor(w * dpr) || canvas.height !== Math.floor(h * dpr)) {
      renderer.setSize(w, h, false);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
    }
    if (labelCanvas.width !== w || labelCanvas.height !== h) {
      labelCanvas.width = w;
      labelCanvas.height = h;
    }
    return { w, h };
  }

  function needsContinuousLoop() {
    if (document.hidden || contextLost) return false;
    if (cameraLerp) return true;
    if (scene.frozen || reducedMotion) return false;
    if (cameraMode === 'cinema' || cameraMode === 'follow') return true;
    if (animator.activeCount() > 0) return true;
    if (hasPendingApprovals()) return true;
    if (Number(scene.sandbox?.unavailable_count || 0) > 0) return true;
    if (isRunActive()) return true;
    return (scene.desks || []).some((d) => ACTIVE_RUN_STATES.has(String(d.state || '').toLowerCase()));
  }

  function scheduleOnceRender() {
    if (rafId || onceRafId || contextLost) return;
    onceRafId = window.requestAnimationFrame((now) => {
      onceRafId = 0;
      renderFrame(now);
    });
  }

  function renderFrame(now = performance.now()) {
    if (contextLost) return;
    const dt = Math.min(0.1, Math.max(0, (now - lastFrameMs) / 1000));
    lastFrameMs = now;
    const { w, h } = resizeIfNeeded();

    if (cameraLerp) {
      const t = Math.min(1, (now - cameraLerp.startMs) / cameraLerp.durationMs);
      const ease = 1 - Math.pow(1 - t, 3);
      camera.position.lerpVectors(cameraLerp.fromPos, cameraLerp.toPos, ease);
      controls.target.lerpVectors(cameraLerp.fromTarget, cameraLerp.toTarget, ease);
      if (t >= 1) cameraLerp = null;
    }

    if (!scene.frozen && !reducedMotion) {
      updateCastMixers(now);
      animator.update(now);
      if (!cameraLerp && cameraMode === 'follow') {
        const tgt = resolveFollowTarget();
        controls.target.lerp(new THREE.Vector3(tgt.x, 1.0, tgt.z), Math.min(1, dt * 4.5));
      } else if (!cameraLerp && cameraMode === 'cinema') {
        const ang = now * 0.00018;
        const focusX = hasPendingApprovals() ? STUDIO_ANCHORS.strategyTable[0] : 18;
        const focusZ = hasPendingApprovals() ? STUDIO_ANCHORS.strategyTable[2] : 12.2;
        const rad = hasPendingApprovals() ? 11 : 22;
        camera.position.set(focusX + Math.sin(ang) * rad, hasPendingApprovals() ? 10.5 : 17.5, focusZ + Math.cos(ang) * rad);
        controls.target.set(focusX, 0.7, focusZ);
      }
    }
    arch.updateDynamicProps(scene, dt, now / 1000, Boolean(scene.frozen), reducedMotion);
    robotFleet.update();
    controls.update();
    renderer.render(threeScene, camera);
    renderProjectedLabels(w, h);
    frameCount += 1;
  }

  function tick(now) {
    rafId = 0;
    if (!needsContinuousLoop()) return;
    renderFrame(now);
    if (needsContinuousLoop()) rafId = window.requestAnimationFrame(tick);
  }

  function syncLoop() {
    if (!needsContinuousLoop()) {
      if (rafId) { window.cancelAnimationFrame(rafId); rafId = 0; }
      return;
    }
    if (!rafId) rafId = window.requestAnimationFrame(tick);
  }

  function setFrozen(isFrozen) {
    if (isFrozen) animator.freeze(performance.now());
    else animator.resume(performance.now());
    applyMotionPolicy();
    renderFrame();
    syncLoop();
  }

  function getDebugSnapshot() {
    const actors = [];
    if (orchestrator) actors.push({ id: 'orchestrator', kind: orchestrator.kind, mode: orchestrator.getMode(), clipName: orchestrator.clipName, zeroTPoseInitialized: orchestrator.zeroTPoseInitialized });
    if (approver && approver.object.visible) actors.push({ id: 'human-approver', kind: approver.kind, mode: approver.getMode(), clipName: approver.clipName, zeroTPoseInitialized: approver.zeroTPoseInitialized });
    for (const [tid, w] of workers) {
      actors.push({ id: tid, kind: w.kind, mode: w.getMode(), clipName: w.clipName, zeroTPoseInitialized: w.zeroTPoseInitialized });
    }
    return {
      engine: 'three',
      softwareWebGL: capability.software,
      reducedMotion,
      frameCount,
      frozen: Boolean(scene.frozen),
      managerState: animator.managerState(),
      labelsVisible,
      roomLabelCount: roomPool.filter((r) => !r.el.hidden).length,
      activeCaptions: lastVisibleCaptions.length,
      maxCaptions: MAX_CAPTIONS,
      zeroTPoseVerified: actors.length > 0 && actors.every((a) => a.zeroTPoseInitialized),
      actors,
    };
  }

  window.__rdkStudio3dDebug = { snapshot: getDebugSnapshot };
  const onResize = () => scheduleOnceRender();
  window.addEventListener('resize', onResize);
  onRendererMode(lastModeLabel);
  renderFrame();

  return {
    gl: renderer.getContext(),
    fallbackRequired: false,
    animator,
    setCast,
    setGlbCount,
    setLabelsVisible,
    areLabelsVisible: () => labelsVisible,
    refreshLabels: () => scheduleOnceRender(),
    applyTheme,
    setCameraMode,
    resetCamera,
    focusPoint,
    selectKey: (k) => { selectedKey = k; if (!k) selectedHit = null; scheduleOnceRender(); },
    ensureDesk,
    syncDeskVisual,
    syncCoreActors,
    setFrozen,
    renderFrame,
    syncLoop,
    dispose() {
      cancelCameraLerp();
      if (rafId) window.cancelAnimationFrame(rafId);
      if (onceRafId) window.cancelAnimationFrame(onceRafId);
      window.removeEventListener('resize', onResize);
      motionQuery?.removeEventListener?.('change', onMotionChange);
      canvas.removeEventListener('webglcontextlost', onContextLost);
      canvas.removeEventListener('webglcontextrestored', onContextRestored);
      canvas.removeEventListener('keydown', onCanvasKeyDown);
      for (const ws of workstations.values()) ws.dispose();
      controls.dispose();
      envTarget?.dispose?.();
      robotFleet.dispose();
      arch.dispose();
      renderer.dispose();
    },
  };
}
