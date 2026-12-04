/**
 * Three.js WebGLRenderer Cutaway Office Scene Controller for Raildeck Studio 3D.
 *
 * Manages PCFShadowMap lighting, ACESFilmicToneMapping, OrbitControls, raycast
 * picking, GLB cast vs. instanced robot actors, zero-T-pose Frame-0 guarantee,
 * priority-culled 2D captions (MAX_CAPTIONS = 6), theme sync, and headless QA debug hooks.
 */
import * as THREE from 'three';
import { OrbitControls } from 'three/addons/OrbitControls.js';
import {
  createCastAgent,
  setCastMotion,
  updateCastMixers,
  disposeStudioCast,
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
    updateStatus() {},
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
    updateStatus(data) { robot.update(data); },
    dispose() { robot.dispose(); },
  };
}

export function createOfficeScene({
  canvas,
  labelCanvas,
  scene,
  onSelect = () => {},
  onRendererMode = () => {},
}) {
  let renderer = null;
  try {
    renderer = new THREE.WebGLRenderer({ canvas, antialias: true, powerPreference: 'high-performance' });
  } catch {
    renderer = null;
  }
  if (!renderer) {
    onRendererMode('2D Fallback');
    window.__rdkStudio3dBootFallback?.();
    return {
      gl: null,
      animator: null,
      setCast() {},
      applyTheme() {},
      setCameraMode() {},
      resetCamera() {},
      focusPoint() {},
      selectKey() {},
      ensureDesk() {},
      syncDeskVisual() {},
      setFrozen() {},
      renderFrame() {},
      syncLoop() {},
      dispose() {},
    };
  }

  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
  renderer.shadowMap.enabled = true;
  renderer.shadowMap.type = THREE.PCFShadowMap;
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.08;
  renderer.outputColorSpace = THREE.SRGBColorSpace;

  const threeScene = new THREE.Scene();
  threeScene.background = new THREE.Color(0x090f1a);

  const camera = new THREE.PerspectiveCamera(42, 16 / 9, 0.2, 180);
  camera.position.set(18, 22, 34);

  const controls = new OrbitControls(camera, canvas);
  controls.enableDamping = true;
  controls.dampingFactor = 0.07;
  controls.screenSpacePanning = true;
  controls.maxPolarAngle = 1.42;
  controls.minPolarAngle = 0.16;
  controls.minDistance = 6;
  controls.maxDistance = 58;
  controls.target.set(18, 0.5, 13);
  controls.update();

  // Architectural three-point lighting.
  const hemi = new THREE.HemisphereLight(0x9ec5f0, 0x162032, 0.85);
  threeScene.add(hemi);
  const sun = new THREE.DirectionalLight(0xfff3e0, 1.45);
  sun.position.set(28, 34, 24);
  sun.castShadow = true;
  sun.shadow.mapSize.set(2048, 2048);
  sun.shadow.camera.left = -24;
  sun.shadow.camera.right = 24;
  sun.shadow.camera.top = 20;
  sun.shadow.camera.bottom = -20;
  sun.shadow.camera.near = 4;
  sun.shadow.camera.far = 90;
  sun.shadow.bias = -0.0005;
  sun.target.position.set(18, 0, 13);
  threeScene.add(sun, sun.target);
  const fill = new THREE.DirectionalLight(0x60a5fa, 0.4);
  fill.position.set(-10, 16, -6);
  threeScene.add(fill);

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
  let selectedKey = null;
  let selectedHit = null;
  let hoveredHit = null;
  let rafId = 0;
  let lastFrameMs = performance.now();
  let frameCount = 0;
  let lastVisibleCaptions = [];
  let currentTheme = 'dark';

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
    if (approver?.robot) entries.push(approver);
    for (const w of workers.values()) {
      if (w?.robot) entries.push(w);
    }
    robotFleet.reconcile(entries);
  }

  function spawnCoreCast(cast) {
    if (orchestrator) orchestrator.dispose();
    if (approver) approver.dispose();

    const mgrHit = { kind: 'orchestrator', data: { room_id: 'orchestrator_hq' } };
    if (cast?.manager) {
      orchestrator = wrapCastActor(createCastAgent(cast.manager, { initialMode: 'typing' }), mgrHit);
    } else {
      orchestrator = wrapRobotActor(createHumanoidRobot(robotPool, { id: 'orchestrator', role: 'orchestrator', state: 'running', initialPose: 'seated_work' }), mgrHit);
    }
    orchestrator.object.position.fromArray(STUDIO_ANCHORS.managerSeat);
    orchestrator.object.rotation.set(0, STUDIO_ANCHORS.managerSeatRotY, 0);
    actorsRoot.add(orchestrator.object);

    const apprHit = { kind: 'approver', data: (scene.human_approvers || [])[0] || { gate_id: 'Strategy Table', label: 'Human Approver' } };
    const hasPending = (scene.shackles || []).length > 0 || (scene.governance?.blocking_dor_count || 0) > 0;
    const initApprMode = hasPending ? 'sitting_attentive' : 'sitting';
    if (cast?.['human-approver']) {
      approver = wrapCastActor(createCastAgent(cast['human-approver'], { initialMode: initApprMode }), apprHit);
    } else {
      approver = wrapRobotActor(createHumanoidRobot(robotPool, { id: 'human-approver', role: 'approver', state: hasPending ? 'input_required' : 'queued', initialPose: 'seated_work' }), apprHit);
    }
    approver.object.position.fromArray(STUDIO_ANCHORS.humanSeat);
    approver.object.rotation.set(0, STUDIO_ANCHORS.humanSeatRotY, 0);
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
      const initMode = desk.role === 'validator' || desk.role === 'redteam' ? 'validating' : 'seated_work';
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

  function rebuildWorkstationsForCast(cast) {
    for (const ws of workstations.values()) ws.object.removeFromParent();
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

  // Initial approval collaboration reconciliation (Manager walks to Strategy Table if gates pending!).
  const initPending = (scene.shackles || []).length > 0 || (scene.governance?.blocking_dor_count || 0) > 0;
  if (initPending) {
    animator.reconcileApproval({ active: true, gateId: scene.shackles?.[0]?.gate_id || 'DoR' }, performance.now());
  }
  if (scene.frozen) {
    animator.freeze(performance.now());
    setCastMotion('reduced');
  }

  function setCast(cast) {
    currentCast = cast;
    arch.applyCastProps(cast);
    spawnCoreCast(cast);
    rebuildWorkstationsForCast(cast);
    const loadedCount = cast ? Object.keys(cast).filter((k) => !k.startsWith('worker') && Boolean(cast[k])).length + (cast.worker ? 1 : 0) : 0;
    onRendererMode(loadedCount > 0 ? `Three.js Rigged GLB (${loadedCount}/6)` : 'Three.js Articulated Robots');
    renderFrame();
  }

  function syncDeskVisual(desk) {
    if (!desk?.task_id) return;
    ensureDesk(desk);
    workstations.get(desk.task_id)?.update(desk);
    workers.get(desk.task_id)?.updateStatus(desk);
  }

  function applyTheme(theme) {
    currentTheme = theme === 'light' ? 'light' : 'dark';
    const pal = arch.applyTheme(currentTheme);
    threeScene.background = new THREE.Color(pal.bg);
    hemi.color.setHex(pal.ambient);
    sun.color.setHex(pal.sun);
    renderFrame();
  }

  function setCameraMode(mode) {
    cameraMode = mode || 'overview';
    if (cameraMode === 'overview') {
      camera.position.set(18, 22, 34);
      controls.target.set(18, 0.5, 13);
    } else if (cameraMode === 'top-down') {
      camera.position.set(18, 37, 13.01);
      controls.target.set(18, 0, 13);
    } else if (cameraMode === 'follow') {
      const targetDesk = (scene.desks || []).find((d) => `desk:${d.task_id}` === selectedKey)
        || (scene.desks || []).find((d) => d.state === 'running' || d.state === 'validating')
        || (scene.desks || [])[0];
      const tx = targetDesk ? targetDesk.position.x : STUDIO_ANCHORS.managerSeat[0];
      const tz = targetDesk ? targetDesk.position.z : STUDIO_ANCHORS.managerSeat[2];
      controls.target.set(tx, 1.0, tz);
      camera.position.set(tx + 5.5, 7.2, tz + 8.5);
    }
    controls.update();
  }

  function resetCamera() {
    setCameraMode('overview');
  }

  function focusPoint(x, z) {
    controls.target.set(Number(x) || 18, 0.8, Number(z) || 13);
    camera.position.set((Number(x) || 18) + 6, 9, (Number(z) || 13) + 9);
    controls.update();
  }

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
    }
  });
  canvas.addEventListener('pointermove', (ev) => {
    if (ev.buttons) return;
    hoveredHit = pickAtEvent(ev);
    canvas.classList.toggle('hovering', Boolean(hoveredHit));
  });

  // 2D priority-culled overhead captions (strictly capped at MAX_CAPTIONS = 6).
  const ctx2d = labelCanvas.getContext('2d');
  const projVec = new THREE.Vector3();

  function anchorWorldForCaption(fact) {
    if (fact.ownerKind === 'orchestrator' && orchestrator) {
      return projVec.set(orchestrator.object.position.x, 2.2, orchestrator.object.position.z);
    }
    if (fact.ownerKind === 'approver' && approver) {
      return projVec.set(approver.object.position.x, 2.1, approver.object.position.z);
    }
    if (fact.ownerKind === 'desk') {
      const w = workers.get(fact.ownerId);
      if (w) return projVec.set(w.object.position.x, 2.2, w.object.position.z);
    }
    if (fact.ownerKind === 'vault') {
      return projVec.set(STUDIO_ANCHORS.vaultPedestal[0], 2.5, STUDIO_ANCHORS.vaultPedestal[2]);
    }
    if (fact.ownerKind === 'gate') {
      return projVec.set(STUDIO_ANCHORS.strategyTable[0], 2.3, STUDIO_ANCHORS.strategyTable[2]);
    }
    return null;
  }

  function renderCaptions(width, height) {
    if (!ctx2d) return;
    ctx2d.clearRect(0, 0, width, height);
    const rawFacts = animator.getActiveCaptionFacts(hoveredHit, selectedHit);
    const projected = [];
    for (const f of rawFacts) {
      const world = anchorWorldForCaption(f);
      if (!world) continue;
      const ndc = world.clone().project(camera);
      if (ndc.z < -1 || ndc.z > 1) continue;
      projected.push({
        ...f,
        sx: (ndc.x * 0.5 + 0.5) * width,
        sy: (-ndc.y * 0.5 + 0.5) * height,
      });
    }
    const visible = selectVisibleCaptions(projected, MAX_CAPTIONS);
    lastVisibleCaptions = visible;
    const isLight = currentTheme === 'light';
    ctx2d.font = '600 11.5px "Inter", system-ui, sans-serif';
    ctx2d.textAlign = 'center';
    ctx2d.textBaseline = 'middle';
    for (const item of visible) {
      const stroke = item.tone === 'crit' ? '#ef4444' : item.tone === 'warn' ? '#f59e0b' : '#38bdf8';
      ctx2d.fillStyle = isLight ? 'rgba(255,255,255,0.92)' : 'rgba(13,20,33,0.88)';
      ctx2d.strokeStyle = stroke;
      ctx2d.lineWidth = 1.25;
      const x = Math.round(item.sx - item.w / 2);
      const y = Math.round(item.sy - item.h / 2);
      ctx2d.beginPath();
      ctx2d.roundRect?.(x, y, item.w, item.h, 8) ?? ctx2d.rect(x, y, item.w, item.h);
      ctx2d.fill();
      ctx2d.stroke();
      ctx2d.fillStyle = isLight ? '#0f172a' : '#e8eef7';
      ctx2d.fillText(item.text, item.sx, item.sy + 0.5);
    }
  }

  function resizeIfNeeded() {
    const w = Math.max(300, Math.floor(canvas.clientWidth || window.innerWidth));
    const h = Math.max(200, Math.floor(canvas.clientHeight || window.innerHeight));
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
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

  function renderFrame(now = performance.now()) {
    const dt = Math.min(0.1, Math.max(0, (now - lastFrameMs) / 1000));
    lastFrameMs = now;
    const { w, h } = resizeIfNeeded();

    if (!scene.frozen) {
      updateCastMixers(now);
      animator.update(now);
      if (cameraMode === 'cinema') {
        const ang = now * 0.00018;
        camera.position.set(18 + Math.sin(ang) * 20, 17, 13 + Math.cos(ang) * 22);
        controls.target.set(18, 0.8, 13);
      }
    }
    arch.updateDynamicProps(scene, dt, now / 1000, Boolean(scene.frozen));
    robotFleet.update();
    controls.update();
    renderer.render(threeScene, camera);
    renderCaptions(w, h);
    frameCount += 1;
  }

  function tick(now) {
    rafId = 0;
    if (document.hidden) return;
    renderFrame(now);
    rafId = window.requestAnimationFrame(tick);
  }

  function syncLoop() {
    if (document.hidden) {
      if (rafId) { window.cancelAnimationFrame(rafId); rafId = 0; }
      return;
    }
    if (!rafId) rafId = window.requestAnimationFrame(tick);
  }

  function setFrozen(isFrozen) {
    if (isFrozen) animator.freeze(performance.now());
    else animator.resume(performance.now());
    renderFrame();
  }

  function getDebugSnapshot() {
    const actors = [];
    if (orchestrator) actors.push({ id: 'orchestrator', kind: orchestrator.kind, mode: orchestrator.getMode(), clipName: orchestrator.clipName, zeroTPoseInitialized: orchestrator.zeroTPoseInitialized });
    if (approver) actors.push({ id: 'human-approver', kind: approver.kind, mode: approver.getMode(), clipName: approver.clipName, zeroTPoseInitialized: approver.zeroTPoseInitialized });
    for (const [tid, w] of workers) {
      actors.push({ id: tid, kind: w.kind, mode: w.getMode(), clipName: w.clipName, zeroTPoseInitialized: w.zeroTPoseInitialized });
    }
    return {
      engine: 'three',
      frameCount,
      frozen: Boolean(scene.frozen),
      managerState: animator.managerState(),
      activeCaptions: lastVisibleCaptions.length,
      maxCaptions: MAX_CAPTIONS,
      zeroTPoseVerified: actors.length > 0 && actors.every((a) => a.zeroTPoseInitialized),
      actors,
    };
  }

  window.__rdkStudio3dDebug = { snapshot: getDebugSnapshot };
  window.addEventListener('resize', () => renderFrame());
  onRendererMode('Three.js Articulated Robots');
  renderFrame();

  return {
    gl: renderer.getContext(),
    animator,
    setCast,
    applyTheme,
    setCameraMode,
    resetCamera,
    focusPoint,
    selectKey: (k) => { selectedKey = k; if (!k) selectedHit = null; },
    ensureDesk,
    syncDeskVisual,
    setFrozen,
    renderFrame,
    syncLoop,
    dispose() {
      if (rafId) window.cancelAnimationFrame(rafId);
      controls.dispose();
      robotFleet.dispose();
      robotPool.dispose();
      arch.dispose();
      disposeStudioCast();
      renderer.dispose();
    },
  };
}
