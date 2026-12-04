/**
 * Articulated 17-joint instanced humanoid robot fallback for Raildeck Studio 3D.
 * Renders cleanly out of the box when optional local GLBs are not yet imported.
 */
import * as THREE from 'three';
import { ROBOT_POSES } from './robot-poses.js';

export const ROBOT_PELVIS_HEIGHT = 1.34;

const FACE_COLORS = Object.freeze({
  neutral: 0x8b96a6,
  focused: 0x38bdf8,
  attentive: 0x2dd4bf,
  waiting: 0xf59e0b,
  alert: 0xef4444,
  complete: 0x34d399,
});

const STATUS_FACES = Object.freeze({
  queued: 'neutral',
  leased: 'focused',
  running: 'focused',
  validating: 'attentive',
  input_required: 'waiting',
  failed: 'alert',
  succeeded: 'complete',
  cancelled: 'neutral',
});

const FLEET_BUCKETS = Object.freeze([
  Object.freeze({ id: 'shellSlab', geometry: 'slab', material: 'robotShell', partsPerRobot: 4 }),
  Object.freeze({ id: 'shellCylinder', geometry: 'cylinder', material: 'robotShell', partsPerRobot: 10 }),
  Object.freeze({ id: 'jointSphere', geometry: 'sphere', material: 'robotJoint', partsPerRobot: 14 }),
  Object.freeze({ id: 'jointSlab', geometry: 'slab', material: 'robotJoint', partsPerRobot: 1 }),
  Object.freeze({ id: 'jointCylinder', geometry: 'cylinder', material: 'robotJoint', partsPerRobot: 2 }),
  Object.freeze({ id: 'screen', geometry: 'slab', material: 'robotScreen', partsPerRobot: 1 }),
  Object.freeze({ id: 'face', geometry: 'sphere', material: 'face', partsPerRobot: 4 }),
  Object.freeze({ id: 'roleBand', geometry: 'slab', material: 'roleBand', partsPerRobot: 1 }),
]);

export function createRobotPool() {
  return {
    geometries: {
      slab: new THREE.BoxGeometry(1, 1, 1),
      cylinder: new THREE.CylinderGeometry(0.5, 0.5, 1, 10),
      sphere: new THREE.SphereGeometry(0.5, 12, 10),
    },
    materials: {
      robotShell: new THREE.MeshStandardMaterial({ color: 0xdce6f2, roughness: 0.42, metalness: 0.25 }),
      robotJoint: new THREE.MeshStandardMaterial({ color: 0x475569, roughness: 0.5, metalness: 0.45 }),
      robotScreen: new THREE.MeshStandardMaterial({ color: 0x0f172a, roughness: 0.25, metalness: 0.3 }),
      robotFace: new THREE.MeshStandardMaterial({ color: 0x38bdf8, emissive: 0x38bdf8, emissiveIntensity: 0.5, roughness: 0.3 }),
      builder: new THREE.MeshStandardMaterial({ color: 0xf59e0b, roughness: 0.45, metalness: 0.2 }),
      validator: new THREE.MeshStandardMaterial({ color: 0x2dd4bf, roughness: 0.45, metalness: 0.2 }),
      orchestrator: new THREE.MeshStandardMaterial({ color: 0xd9a066, roughness: 0.4, metalness: 0.3 }),
      approver: new THREE.MeshStandardMaterial({ color: 0xa78bfa, roughness: 0.4, metalness: 0.25 }),
    },
    dispose() {
      Object.values(this.geometries).forEach((g) => g.dispose());
      Object.values(this.materials).forEach((m) => m.dispose());
    },
  };
}

function partMesh(geometry, material, scale, position = [0, 0, 0], name = '') {
  const m = new THREE.Mesh(geometry, material);
  m.scale.set(...scale);
  m.position.set(...position);
  m.name = name;
  return m;
}

function pivot(name, parent, position) {
  const g = new THREE.Group();
  g.name = name;
  g.position.set(...position);
  parent.add(g);
  return g;
}

export function applyRobotPose(handle, poseName, weight = 1) {
  const key = Object.hasOwn(ROBOT_POSES, poseName) ? poseName : 'standing';
  const targetPose = ROBOT_POSES[key];
  const amount = THREE.MathUtils.clamp(Number(weight) || 0, 0, 1);
  for (const [name, value] of Object.entries(targetPose)) {
    const joint = handle.joints[name];
    if (!joint) continue;
    joint.rotation.x = THREE.MathUtils.lerp(joint.rotation.x, value[0], amount);
    joint.rotation.y = THREE.MathUtils.lerp(joint.rotation.y, value[1], amount);
    joint.rotation.z = THREE.MathUtils.lerp(joint.rotation.z, value[2], amount);
  }
  handle.pose = key;
}

export function setRobotFace(handle, state) {
  const key = Object.hasOwn(FACE_COLORS, state) ? state : 'neutral';
  const hex = FACE_COLORS[key];
  handle.faceMaterial.color.setHex(hex);
  handle.faceMaterial.emissive.setHex(hex);
  handle.faceState = key;
}

function buildArm(side, sign, torso, joints, pool) {
  const sh = joints[`shoulder${side}`] = pivot(`shoulder${side}`, torso, [0.53 * sign, 0.34, 0]);
  sh.add(partMesh(pool.geometries.sphere, pool.materials.robotJoint, [0.14, 0.14, 0.14], [0, 0, 0], `shoulderShell${side}`));
  sh.add(partMesh(pool.geometries.cylinder, pool.materials.robotShell, [0.11, 0.38, 0.11], [0, -0.25, 0], `upperArm${side}`));
  const el = joints[`elbow${side}`] = pivot(`elbow${side}`, sh, [0, -0.5, 0]);
  el.add(partMesh(pool.geometries.sphere, pool.materials.robotJoint, [0.13, 0.13, 0.13], [0, 0, 0], `elbowShell${side}`));
  el.add(partMesh(pool.geometries.cylinder, pool.materials.robotShell, [0.095, 0.34, 0.095], [0, -0.23, 0], `forearm${side}`));
  const wr = joints[`wrist${side}`] = pivot(`wrist${side}`, el, [0, -0.46, 0]);
  wr.add(partMesh(pool.geometries.sphere, pool.materials.robotJoint, [0.1, 0.1, 0.1], [0, 0, 0], `wristShell${side}`));
  const hd = joints[`hand${side}`] = pivot(`hand${side}`, wr, [0, -0.12, 0.02]);
  hd.add(partMesh(pool.geometries.slab, pool.materials.robotShell, [0.13, 0.17, 0.08], [0, -0.07, 0.04], `handShell${side}`));
}

function buildLeg(side, sign, pelvis, joints, pool) {
  const hip = joints[`hip${side}`] = pivot(`hip${side}`, pelvis, [0.23 * sign, -0.06, 0]);
  hip.add(partMesh(pool.geometries.sphere, pool.materials.robotJoint, [0.16, 0.16, 0.16], [0, 0, 0], `hipShell${side}`));
  hip.add(partMesh(pool.geometries.cylinder, pool.materials.robotShell, [0.15, 0.48, 0.15], [0, -0.32, 0], `thigh${side}`));
  const kn = joints[`knee${side}`] = pivot(`knee${side}`, hip, [0, -0.64, 0]);
  kn.add(partMesh(pool.geometries.sphere, pool.materials.robotJoint, [0.145, 0.145, 0.145], [0, 0, 0], `kneeShell${side}`));
  kn.add(partMesh(pool.geometries.cylinder, pool.materials.robotShell, [0.13, 0.44, 0.13], [0, -0.3, 0], `shin${side}`));
  const an = joints[`ankle${side}`] = pivot(`ankle${side}`, kn, [0, -0.6, 0]);
  an.add(partMesh(pool.geometries.sphere, pool.materials.robotJoint, [0.11, 0.11, 0.11], [0, 0, 0], `ankleShell${side}`));
  const ft = joints[`foot${side}`] = pivot(`foot${side}`, an, [0, -0.1, 0.12]);
  ft.add(partMesh(pool.geometries.slab, pool.materials.robotShell, [0.19, 0.1, 0.34], [0, -0.02, 0.13], `footShell${side}`));
}

function roleMat(pool, role) {
  if (role === 'validator' || role === 'redteam') return pool.materials.validator;
  if (role === 'orchestrator') return pool.materials.orchestrator;
  if (role === 'approver' || role === 'adjudicator') return pool.materials.approver;
  return pool.materials.builder;
}

export function createHumanoidRobot(pool, data = {}) {
  const object = new THREE.Group();
  object.scale.setScalar(0.62); // ~1.6m standing height in Raildeck meters
  object.name = `Robot · ${data.id ?? data.role ?? 'agent'}`;
  const joints = {};

  const pelvis = joints.pelvis = pivot('pelvis', object, [0, ROBOT_PELVIS_HEIGHT, 0]);
  pelvis.add(partMesh(pool.geometries.slab, pool.materials.robotJoint, [0.35, 0.22, 0.24], [0, 0.03, 0], 'pelvisShell'));
  const torso = joints.torso = pivot('torso', pelvis, [0, 0.48, 0]);
  torso.add(partMesh(pool.geometries.sphere, pool.materials.robotShell, [0.58, 0.68, 0.5], [0, 0.18, 0], 'torsoShell'));
  const roleBand = partMesh(pool.geometries.slab, roleMat(pool, data.role), [0.4, 0.06, 0.34], [0, 0.02, 0], 'roleBand');
  torso.add(roleBand);

  const neck = joints.neck = pivot('neck', torso, [0, 0.52, 0]);
  neck.add(partMesh(pool.geometries.cylinder, pool.materials.robotJoint, [0.1, 0.14, 0.1], [0, 0.05, 0], 'neckShell'));
  const head = joints.head = pivot('head', neck, [0, 0.2, 0]);
  const faceMaterial = pool.materials.robotFace.clone();
  head.add(partMesh(pool.geometries.sphere, pool.materials.robotShell, [0.54, 0.46, 0.5], [0, 0.08, 0], 'headShell'));
  head.add(partMesh(pool.geometries.sphere, pool.materials.robotJoint, [0.14, 0.18, 0.18], [-0.27, 0.07, 0], 'earPodLeft'));
  head.add(partMesh(pool.geometries.sphere, pool.materials.robotJoint, [0.14, 0.18, 0.18], [0.27, 0.07, 0], 'earPodRight'));
  head.add(partMesh(pool.geometries.cylinder, pool.materials.robotJoint, [0.02, 0.2, 0.02], [0, 0.38, 0], 'antenna'));
  head.add(partMesh(pool.geometries.sphere, faceMaterial, [0.08, 0.08, 0.08], [0, 0.5, 0], 'antennaTip'));

  const faceDisplay = new THREE.Group();
  faceDisplay.position.set(0, 0.06, 0.2);
  faceDisplay.add(partMesh(pool.geometries.slab, pool.materials.robotScreen, [0.32, 0.18, 0.055], [0, 0, 0], 'faceScreen'));
  faceDisplay.add(partMesh(pool.geometries.sphere, faceMaterial, [0.12, 0.14, 0.06], [-0.09, 0.01, 0.035], 'eyeLeft'));
  faceDisplay.add(partMesh(pool.geometries.sphere, faceMaterial, [0.12, 0.14, 0.06], [0.09, 0.01, 0.035], 'eyeRight'));
  head.add(faceDisplay);

  torso.add(partMesh(pool.geometries.sphere, faceMaterial, [0.11, 0.11, 0.05], [0, 0.24, 0.24], 'chestLight'));
  buildArm('Left', -1, torso, joints, pool);
  buildArm('Right', 1, torso, joints, pool);
  buildLeg('Left', -1, pelvis, joints, pool);
  buildLeg('Right', 1, pelvis, joints, pool);

  const handle = {
    object,
    joints,
    faceMaterial,
    faceState: 'neutral',
    pose: 'standing',
    zeroTPoseInitialized: true,
    setPose(name, weight = 1) {
      const mapped = name === 'sitting' || name === 'sitting_attentive' || name === 'typing'
        ? 'seated_work'
        : name === 'converse' ? 'waiting' : name;
      applyRobotPose(handle, mapped, weight);
    },
    setWalking(phase) {
      applyRobotPose(handle, (phase % 1) < 0.5 ? 'walkA' : 'walkB', 0.45);
    },
    setFace(state) {
      setRobotFace(handle, state);
    },
    update(next = {}) {
      roleBand.material = roleMat(pool, next.role);
      setRobotFace(handle, STATUS_FACES[next.state] ?? 'neutral');
    },
    dispose() {
      faceMaterial.dispose();
      object.removeFromParent();
    },
  };

  handle.update(data);
  handle.setPose(data.initialPose || 'standing', 1);
  return handle;
}

function fleetBucketFor(meshObj, robot, pool) {
  if (meshObj.name === 'roleBand') return 'roleBand';
  if (meshObj.material === robot.faceMaterial) return 'face';
  if (meshObj.material === pool.materials.robotScreen) return 'screen';
  if (meshObj.material === pool.materials.robotShell) {
    return meshObj.geometry === pool.geometries.slab ? 'shellSlab' : 'shellCylinder';
  }
  if (meshObj.material === pool.materials.robotJoint) {
    if (meshObj.geometry === pool.geometries.sphere) return 'jointSphere';
    return meshObj.geometry === pool.geometries.slab ? 'jointSlab' : 'jointCylinder';
  }
  return null;
}

export function createRobotFleetRenderer(pool, { maxRobots = 24 } = {}) {
  const object = new THREE.Group();
  object.name = 'Batched articulated robot fleet';
  const dynamicMaterials = [];
  const hiddenSources = new Set();
  const buckets = new Map();

  for (const def of FLEET_BUCKETS) {
    let mat = pool.materials[def.material];
    if (def.material === 'face' || def.material === 'roleBand') {
      mat = new THREE.MeshStandardMaterial({
        color: 0xffffff,
        metalness: 0.28,
        roughness: 0.4,
        emissive: def.material === 'face' ? 0xffffff : 0x000000,
        emissiveIntensity: def.material === 'face' ? 0.35 : 0,
      });
      dynamicMaterials.push(mat);
    }
    const inst = new THREE.InstancedMesh(pool.geometries[def.geometry], mat, maxRobots * def.partsPerRobot);
    inst.count = 0;
    inst.frustumCulled = false;
    inst.castShadow = true;
    inst.instanceMatrix.setUsage(THREE.DynamicDrawUsage);
    inst.userData.pickRefs = [];
    object.add(inst);
    buckets.set(def.id, { inst, items: [], useColor: def.material === 'face' || def.material === 'roleBand' });
  }

  function update() {
    const roots = new Set();
    for (const b of buckets.values()) b.items.forEach((it) => roots.add(it.robot.object));
    roots.forEach((r) => r.updateMatrixWorld(true));
    for (const b of buckets.values()) {
      b.items.forEach((it, idx) => {
        b.inst.setMatrixAt(idx, it.source.matrixWorld);
        if (b.useColor) b.inst.setColorAt(idx, it.source.material.color);
      });
      b.inst.instanceMatrix.needsUpdate = true;
      if (b.inst.instanceColor) b.inst.instanceColor.needsUpdate = true;
    }
  }

  function reconcile(robotEntries) {
    hiddenSources.forEach((s) => { s.visible = true; });
    hiddenSources.clear();
    for (const b of buckets.values()) {
      b.items.length = 0;
      b.inst.userData.pickRefs = [];
    }
    for (const entry of robotEntries.slice(0, maxRobots)) {
      if (!entry?.robot) continue;
      entry.robot.object.traverse((src) => {
        if (!src.isMesh) return;
        const bid = fleetBucketFor(src, entry.robot, pool);
        const b = buckets.get(bid);
        if (!b || b.items.length >= b.inst.instanceMatrix.count) return;
        src.visible = false;
        hiddenSources.add(src);
        b.items.push({ source: src, robot: entry.robot });
        b.inst.userData.pickRefs.push(entry.pickHit || null);
      });
    }
    for (const b of buckets.values()) b.inst.count = b.items.length;
    update();
  }

  function dispose() {
    hiddenSources.forEach((s) => { s.visible = true; });
    hiddenSources.clear();
    for (const b of buckets.values()) b.inst.dispose();
    dynamicMaterials.forEach((m) => m.dispose());
    object.removeFromParent();
  }

  return { object, reconcile, update, dispose };
}
