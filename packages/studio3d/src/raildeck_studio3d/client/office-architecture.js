/**
 * Instanced 8-Room Cutaway Glass Office mapped strictly to Raildeck's [0..36, 0..26]
 * floorplan (CORRIDOR_Z = 8.0, SOUTH_HALL_Z = 13.25), grounded on a beveled matte studio
 * plinth with radial AO shadow plane, Engineering Floor desk-bay footprints, 15-stage spine,
 * 8 mission boards, Orchestrator HQ battlestation + Strategy Table (decoupled GLB slots),
 * Governance G0-G4 beacons, Evidence Vault DSSE Gold Seal pedestal, Validator Lab sandbox
 * unavailable spatial pulse, Skills Library, and Reception Nook.
 */
import * as THREE from 'three';
import { createCastProp } from './cast-assets.js';

export const CORRIDOR_Z = 8.0;
export const SOUTH_HALL_Z = 13.25;
export const GLASS_HEIGHT = 2.45;

export const STUDIO_ANCHORS = Object.freeze({
  managerDesk: Object.freeze([12.6, 0, 2.25]),
  managerSeat: Object.freeze([12.6, 0, 3.05]),
  managerSeatRotY: Math.PI,
  strategyTable: Object.freeze([17.3, 0, 3.3]),
  humanSeat: Object.freeze([18.25, 0, 3.3]),
  humanSeatRotY: -Math.PI / 2,
  managerApprovalStand: Object.freeze([16.2, 0, 3.3]),
  managerApprovalRotY: Math.PI / 2,
  receptionEntry: Object.freeze([1.2, 0, 19.5]),
  receptionDesk: Object.freeze([3.6, 0, 17.6]),
  libraryDoor: Object.freeze([8.5, 0, 5.2]),
  libraryShelf: Object.freeze([4.8, 0, 3.1]),
  governanceEntry: Object.freeze([25.0, 0, 5.0]),
  governanceTable: Object.freeze([24.8, 0, 3.2]),
  vaultEntry: Object.freeze([32.5, 0, 5.0]),
  vaultPedestal: Object.freeze([32.5, 0, 3.1]),
  handoffDock: Object.freeze([25.8, 0, 16.5]),
});

const PALETTES = Object.freeze({
  dark: Object.freeze({
    bg: 0x090a0d,
    floor: 0x161922,
    corridor: 0x1d222e,
    grid: 0x2c3345,
    glass: 0x7dd3fc,
    glassOpacity: 0.14,
    mullion: 0x647084,
    wood: 0x555e6e,
    deskTop: 0x252b38,
    metal: 0xa1abbc,
    plinth: 0x0d1016,
    plinthBase: 0x08090d,
    plinthTrim: 0x343c4e,
    bayFill: 0x1a1f2b,
    bayEdge: 0x353e52,
    aoOpacity: 0.76,
    ambient: 0xe6ecf5,
    hemiGround: 0x1b1f2a,
    sun: 0xfff5e6,
    rim: 0x9ec5f8,
  }),
  light: Object.freeze({
    bg: 0xf7f8fa,
    floor: 0xfafbfc,
    corridor: 0xebeff5,
    grid: 0xd4dbe6,
    glass: 0x38bdf8,
    glassOpacity: 0.17,
    mullion: 0x64748b,
    wood: 0x9ca3af,
    deskTop: 0xe8ecf2,
    metal: 0x4b5563,
    plinth: 0xe5e9f0,
    plinthBase: 0xd6dce6,
    plinthTrim: 0x9aa4b2,
    bayFill: 0xf1f3f7,
    bayEdge: 0xc2cbd8,
    aoOpacity: 0.22,
    ambient: 0xffffff,
    hemiGround: 0xd6dce6,
    sun: 0xfff9ef,
    rim: 0xc7e2fc,
  }),
});

function parseHex(color, fallback = 0x94a6be) {
  if (typeof color === 'number') return color;
  if (typeof color === 'string' && color.startsWith('#')) {
    const parsed = Number.parseInt(color.slice(1), 16);
    if (Number.isFinite(parsed)) return parsed;
  }
  return fallback;
}

function disposeGroupMeshes(group) {
  const seen = new Set();
  group.traverse((child) => {
    if (!child.isMesh) return;
    if (child.geometry && !seen.has(child.geometry)) {
      seen.add(child.geometry);
      child.geometry.dispose?.();
    }
    const mats = Array.isArray(child.material) ? child.material : [child.material];
    for (const mat of mats) {
      if (mat && !seen.has(mat)) {
        seen.add(mat);
        mat.dispose?.();
      }
    }
  });
}

function buildRadialAoTexture() {
  try {
    const size = 256;
    const c = document.createElement('canvas');
    c.width = size;
    c.height = size;
    const ctx = c.getContext('2d');
    if (!ctx) return null;
    const g = ctx.createRadialGradient(size / 2, size / 2, size * 0.14, size / 2, size / 2, size * 0.5);
    g.addColorStop(0, 'rgba(4, 5, 9, 0.86)');
    g.addColorStop(0.55, 'rgba(4, 5, 9, 0.42)');
    g.addColorStop(0.82, 'rgba(4, 5, 9, 0.12)');
    g.addColorStop(1, 'rgba(4, 5, 9, 0)');
    ctx.fillStyle = g;
    ctx.fillRect(0, 0, size, size);
    const tex = new THREE.CanvasTexture(c);
    tex.needsUpdate = true;
    return tex;
  } catch {
    return null;
  }
}

/**
 * Compute corridor waypoints threading room doorways so characters never clip glass walls.
 */
export function findCorridorWaypoints(scene, fromRoom, toRoom, fromPos, toPos) {
  const pts = [];
  if (fromPos) pts.push([Number(fromPos.x ?? fromPos[0] ?? 15.5), 0, Number(fromPos.z ?? fromPos[2] ?? CORRIDOR_Z)]);
  const cp = scene?.corridor_paths;
  if (cp?.nodes && cp?.edges && fromRoom && toRoom && fromRoom !== toRoom) {
    const start = cp.room_doors?.[fromRoom] || `door_${fromRoom}`;
    const goal = cp.room_doors?.[toRoom] || `door_${toRoom}`;
    if (cp.nodes[start] && cp.nodes[goal]) {
      const adj = new Map();
      for (const [a, b] of cp.edges) {
        if (!adj.has(a)) adj.set(a, []);
        if (!adj.has(b)) adj.set(b, []);
        adj.get(a).push(b);
        adj.get(b).push(a);
      }
      const q = [[start]];
      const seen = new Set([start]);
      while (q.length) {
        const path = q.shift();
        const cur = path[path.length - 1];
        if (cur === goal) {
          for (const nid of path) {
            const n = cp.nodes[nid];
            if (n) pts.push([n.x, 0, n.z]);
          }
          break;
        }
        for (const nxt of adj.get(cur) || []) {
          if (!seen.has(nxt)) {
            seen.add(nxt);
            q.push([...path, nxt]);
          }
        }
      }
    }
  }
  if (toPos) pts.push([Number(toPos.x ?? toPos[0] ?? 15.5), 0, Number(toPos.z ?? toPos[2] ?? CORRIDOR_Z)]);
  return pts.length ? pts : [[15.5, 0, CORRIDOR_Z]];
}

function addWallSegments(group, x0, z0, x1, z1, door, wallMat, mullionPositions, track) {
  const horiz = Math.abs(z1 - z0) < 0.01;
  const len = horiz ? Math.abs(x1 - x0) : Math.abs(z1 - z0);
  const doorGap = 2.1;
  let segments = [[0, len]];
  if (door) {
    const onWall = horiz
      ? Math.abs(door.z - z0) < 0.35 && door.x >= Math.min(x0, x1) && door.x <= Math.max(x0, x1)
      : Math.abs(door.x - x0) < 0.35 && door.z >= Math.min(z0, z1) && door.z <= Math.max(z0, z1);
    if (onWall) {
      const dist = horiz ? Math.abs(door.x - x0) : Math.abs(door.z - z0);
      const a = Math.max(0, dist - doorGap / 2);
      const b = Math.min(len, dist + doorGap / 2);
      segments = [];
      if (a > 0.2) segments.push([0, a]);
      if (len - b > 0.2) segments.push([b, len]);
    }
  }
  const dx = horiz ? Math.sign(x1 - x0) : 0;
  const dz = horiz ? 0 : Math.sign(z1 - z0);
  for (const [s, e] of segments) {
    const segLen = e - s;
    const mid = (s + e) / 2;
    const cx = x0 + dx * mid;
    const cz = z0 + dz * mid;
    const geom = track(horiz
      ? new THREE.BoxGeometry(segLen, GLASS_HEIGHT, 0.08)
      : new THREE.BoxGeometry(0.08, GLASS_HEIGHT, segLen));
    const panel = new THREE.Mesh(geom, wallMat);
    panel.position.set(cx, GLASS_HEIGHT / 2, cz);
    group.add(panel);
    mullionPositions.push([x0 + dx * s, z0 + dz * s], [x0 + dx * e, z0 + dz * e]);
  }
}

function buildGridLines(fw, fd, gridMat, track) {
  const verts = [];
  for (let x = 0; x <= fw; x += 1) {
    verts.push(x, 0.012, 0, x, 0.012, fd);
  }
  for (let z = 0; z <= fd; z += 1) {
    verts.push(0, 0.012, z, fw, 0.012, z);
  }
  const geom = track(new THREE.BufferGeometry());
  geom.setAttribute('position', new THREE.Float32BufferAttribute(verts, 3));
  return new THREE.LineSegments(geom, gridMat);
}

function buildEngineeringFloorBays(root, bayFillMat, bayEdgeMat, track) {
  // 3x3 recessed desk-bay footprints aligned to Builder Bullpen workstation slots ([7.5..24, 13.5..25.5]).
  const bayCols = [11.625, 15.75, 19.875];
  const bayRows = [17.9, 20.7, 23.5];
  const bayW = 2.65;
  const bayD = 1.9;
  const bayGeom = track(new THREE.PlaneGeometry(bayW, bayD));
  const tickVerts = [];
  const corner = 0.34;
  for (const bx of bayCols) {
    for (const bz of bayRows) {
      const matMesh = new THREE.Mesh(bayGeom, bayFillMat);
      matMesh.rotation.x = -Math.PI / 2;
      matMesh.position.set(bx, 0.043, bz);
      matMesh.receiveShadow = true;
      root.add(matMesh);
      const x0 = bx - bayW / 2;
      const x1 = bx + bayW / 2;
      const z0 = bz - bayD / 2;
      const z1 = bz + bayD / 2;
      const y = 0.047;
      // Subtle architectural corner brackets + perimeter frame.
      tickVerts.push(
        x0, y, z0, x0 + corner, y, z0, x0, y, z0, x0, y, z0 + corner,
        x1, y, z0, x1 - corner, y, z0, x1, y, z0, x1, y, z0 + corner,
        x0, y, z1, x0 + corner, y, z1, x0, y, z1, x0, y, z1 - corner,
        x1, y, z1, x1 - corner, y, z1, x1, y, z1, x1, y, z1 - corner,
        // Subtle front desk alignment mark.
        bx - 0.55, y, z0 + 0.32, bx + 0.55, y, z0 + 0.32,
      );
    }
  }
  // Quiet vertical aisle guide lines between the 3 engineering bay columns.
  for (const ax of [13.69, 17.81]) {
    tickVerts.push(ax, 0.046, 16.4, ax, 0.046, 24.7);
  }
  const edgeGeom = track(new THREE.BufferGeometry());
  edgeGeom.setAttribute('position', new THREE.Float32BufferAttribute(tickVerts, 3));
  root.add(new THREE.LineSegments(edgeGeom, bayEdgeMat));
}

export function createOfficeArchitecture(sceneData) {
  const root = new THREE.Group();
  root.name = 'Raildeck Cutaway Glass Office';
  const disposables = [];
  const track = (item) => { disposables.push(item); return item; };

  const fw = Number(sceneData?.floor?.width || 36);
  const fd = Number(sceneData?.floor?.depth || 26);

  const floorMat = track(new THREE.MeshStandardMaterial({ color: PALETTES.dark.floor, roughness: 0.86, metalness: 0.08 }));
  const corridorMat = track(new THREE.MeshStandardMaterial({ color: PALETTES.dark.corridor, roughness: 0.82, metalness: 0.1 }));
  const gridMat = track(new THREE.LineBasicMaterial({ color: PALETTES.dark.grid, transparent: true, opacity: 0.26 }));
  const plinthMat = track(new THREE.MeshStandardMaterial({ color: PALETTES.dark.plinth, roughness: 0.85, metalness: 0.16 }));
  const plinthBaseMat = track(new THREE.MeshStandardMaterial({ color: PALETTES.dark.plinthBase, roughness: 0.9, metalness: 0.12 }));
  const plinthTrimMat = track(new THREE.MeshStandardMaterial({ color: PALETTES.dark.plinthTrim, roughness: 0.45, metalness: 0.55 }));
  const bayFillMat = track(new THREE.MeshStandardMaterial({ color: PALETTES.dark.bayFill, roughness: 0.9, metalness: 0.05 }));
  const bayEdgeMat = track(new THREE.LineBasicMaterial({ color: PALETTES.dark.bayEdge, transparent: true, opacity: 0.55 }));
  const glassMat = track(new THREE.MeshStandardMaterial({
    color: PALETTES.dark.glass,
    transparent: true,
    opacity: PALETTES.dark.glassOpacity,
    roughness: 0.14,
    metalness: 0.15,
    depthWrite: false,
  }));
  const vaultGlassMat = track(new THREE.MeshStandardMaterial({
    color: 0xa78bfa,
    transparent: true,
    opacity: 0.2,
    roughness: 0.14,
    metalness: 0.2,
    depthWrite: false,
  }));
  const mullionMat = track(new THREE.MeshStandardMaterial({ color: PALETTES.dark.mullion, roughness: 0.42, metalness: 0.62 }));
  const deskMat = track(new THREE.MeshStandardMaterial({ color: PALETTES.dark.deskTop, roughness: 0.52, metalness: 0.2 }));
  const metalMat = track(new THREE.MeshStandardMaterial({ color: PALETTES.dark.metal, roughness: 0.38, metalness: 0.66 }));
  const woodMat = track(new THREE.MeshStandardMaterial({ color: PALETTES.dark.wood, roughness: 0.62, metalness: 0.1 }));
  const goldMat = track(new THREE.MeshStandardMaterial({
    color: 0xfbbf24,
    emissive: 0xd97706,
    emissiveIntensity: 0.48,
    roughness: 0.24,
    metalness: 0.85,
  }));

  // Beveled matte obsidian architectural studio plinth + procedural radial floor AO shadow plane.
  const plinthUpper = new THREE.Mesh(track(new THREE.BoxGeometry(fw + 2.2, 0.26, fd + 2.2)), plinthMat);
  plinthUpper.position.set(fw / 2, -0.35, fd / 2);
  plinthUpper.receiveShadow = true;
  root.add(plinthUpper);

  const plinthLower = new THREE.Mesh(track(new THREE.BoxGeometry(fw + 3.0, 0.18, fd + 3.0)), plinthBaseMat);
  plinthLower.position.set(fw / 2, -0.57, fd / 2);
  plinthLower.receiveShadow = true;
  root.add(plinthLower);

  const plinthChamfer = new THREE.Mesh(track(new THREE.BoxGeometry(fw + 1.5, 0.04, fd + 1.5)), plinthTrimMat);
  plinthChamfer.position.set(fw / 2, -0.22, fd / 2);
  root.add(plinthChamfer);

  const aoTex = buildRadialAoTexture();
  let aoMat = null;
  if (aoTex) {
    track(aoTex);
    aoMat = track(new THREE.MeshBasicMaterial({
      map: aoTex,
      transparent: true,
      opacity: PALETTES.dark.aoOpacity,
      depthWrite: false,
    }));
    const aoPlane = new THREE.Mesh(track(new THREE.PlaneGeometry(fw + 14, fd + 14)), aoMat);
    aoPlane.rotation.x = -Math.PI / 2;
    aoPlane.position.set(fw / 2, -0.665, fd / 2);
    root.add(aoPlane);
  }

  // Base floor slab + architectural corridor bands + theme-aware grid.
  const floorSlab = new THREE.Mesh(track(new THREE.BoxGeometry(fw + 1.2, 0.22, fd + 1.2)), floorMat);
  floorSlab.position.set(fw / 2, -0.11, fd / 2);
  floorSlab.receiveShadow = true;
  root.add(floorSlab);

  const northCorr = new THREE.Mesh(track(new THREE.PlaneGeometry(fw - 1, 2.6)), corridorMat);
  northCorr.rotation.x = -Math.PI / 2;
  northCorr.position.set(fw / 2, 0.008, CORRIDOR_Z);
  northCorr.receiveShadow = true;
  root.add(northCorr);

  const southCorr = new THREE.Mesh(track(new THREE.PlaneGeometry(fw - 1, 1.1)), corridorMat);
  southCorr.rotation.x = -Math.PI / 2;
  southCorr.position.set(fw / 2, 0.008, SOUTH_HALL_Z);
  southCorr.receiveShadow = true;
  root.add(southCorr);

  const grid = buildGridLines(fw, fd, gridMat, track);
  root.add(grid);

  // Build 8 rooms with floor tints, etched edge borders, and doorway-aware glass walls.
  const mullionPositions = [];
  const roomMeshes = new Map();
  const roomEdgeMats = new Map();
  let validatorPadMat = null;
  let validatorEdgeMat = null;
  for (const room of sceneData?.rooms || []) {
    const b = room.bounds;
    const accent = parseHex(room.color, 0x38bdf8);
    const padMat = track(new THREE.MeshStandardMaterial({
      color: accent,
      transparent: true,
      opacity: room.id === 'pipeline_spine' ? 0.1 : 0.14,
      roughness: 0.82,
      metalness: 0.05,
    }));
    const pad = new THREE.Mesh(track(new THREE.BoxGeometry(b.w, 0.04, b.d)), padMat);
    pad.position.set(b.x + b.w / 2, 0.02, b.z + b.d / 2);
    pad.receiveShadow = true;
    pad.userData.pickHit = { kind: 'room', data: room };
    root.add(pad);
    roomMeshes.set(room.id, pad);

    const edgeMat = track(new THREE.MeshStandardMaterial({
      color: accent,
      emissive: accent,
      emissiveIntensity: 0.25,
      roughness: 0.4,
    }));
    const edgeZ = room.wing === 'north' ? b.z + b.d : b.z;
    const edge = new THREE.Mesh(track(new THREE.BoxGeometry(b.w, 0.04, 0.08)), edgeMat);
    edge.position.set(b.x + b.w / 2, 0.03, edgeZ);
    root.add(edge);
    roomEdgeMats.set(room.id, edgeMat);

    if (room.id === 'validator_lab') {
      validatorPadMat = padMat;
      validatorEdgeMat = edgeMat;
    }

    if (room.glass_partition) {
      const mat = room.id === 'evidence_vault' ? vaultGlassMat : glassMat;
      addWallSegments(root, b.x, b.z, b.x + b.w, b.z, room.door, mat, mullionPositions, track);
      addWallSegments(root, b.x, b.z + b.d, b.x + b.w, b.z + b.d, room.door, mat, mullionPositions, track);
      addWallSegments(root, b.x, b.z, b.x, b.z + b.d, room.door, mat, mullionPositions, track);
      addWallSegments(root, b.x + b.w, b.z, b.x + b.w, b.z + b.d, room.door, mat, mullionPositions, track);
    }
  }

  // Recessed Engineering Floor desk-bay footprints & aisle markings (Builder Bullpen).
  buildEngineeringFloorBays(root, bayFillMat, bayEdgeMat, track);

  // Instanced metallic mullions for all glass partition corners & doorframes.
  const uniq = [];
  const seenKey = new Set();
  for (const [mx, mz] of mullionPositions) {
    const k = `${mx.toFixed(1)},${mz.toFixed(1)}`;
    if (!seenKey.has(k)) { seenKey.add(k); uniq.push([mx, mz]); }
  }
  const mullionGeom = track(new THREE.BoxGeometry(0.11, GLASS_HEIGHT + 0.06, 0.11));
  const mullions = new THREE.InstancedMesh(mullionGeom, mullionMat, Math.max(1, uniq.length));
  const dummy = new THREE.Object3D();
  uniq.forEach(([mx, mz], idx) => {
    dummy.position.set(mx, (GLASS_HEIGHT + 0.06) / 2, mz);
    dummy.updateMatrix();
    mullions.setMatrixAt(idx, dummy.matrix);
  });
  mullions.instanceMatrix.needsUpdate = true;
  mullions.castShadow = true;
  root.add(mullions);

  // 15-Stage Pipeline Spine nodes along z = 11.25.
  const spineRail = new THREE.Mesh(track(new THREE.BoxGeometry(32.0, 0.08, 0.22)), metalMat);
  spineRail.position.set(18.0, 0.12, 11.25);
  root.add(spineRail);
  const stageNodes = new Map();
  for (const st of sceneData?.stages || []) {
    const col = parseHex(st.color, 0x94a6be);
    const mat = track(new THREE.MeshStandardMaterial({
      color: col,
      emissive: col,
      emissiveIntensity: st.state === 'running' ? 0.55 : 0.2,
      roughness: 0.35,
    }));
    const pillar = new THREE.Mesh(track(new THREE.CylinderGeometry(0.32, 0.38, 0.42, 16)), mat);
    pillar.position.set(st.position.x, 0.22, st.position.z);
    pillar.castShadow = true;
    pillar.userData.pickHit = { kind: 'stage', data: st };
    root.add(pillar);
    stageNodes.set(st.id, { mesh: pillar, material: mat, data: st });
  }

  // 8 Mission Boards mounted on Builder Bullpen's north wall (z = 14.3).
  const missionBoards = new Map();
  for (const m of sceneData?.missions || []) {
    const col = parseHex(m.color, 0x94a6be);
    const mat = track(new THREE.MeshStandardMaterial({
      color: col,
      emissive: col,
      emissiveIntensity: m.status === 'active' ? 0.45 : 0.18,
      roughness: 0.35,
    }));
    const board = new THREE.Mesh(track(new THREE.BoxGeometry(1.45, 0.95, 0.1)), mat);
    board.position.set(m.position.x, 1.45, m.position.z);
    board.castShadow = true;
    board.userData.pickHit = { kind: 'mission', data: m };
    root.add(board);
    missionBoards.set(m.id, { mesh: board, material: mat, data: m });
  }

  // Orchestrator HQ: decoupled hqDeskGroup (only replaced by manager-desk.glb, which has its own chair).
  const hqDeskGroup = new THREE.Group();
  hqDeskGroup.name = 'Orchestrator HQ Desk';
  root.add(hqDeskGroup);

  function buildProceduralHqDesk() {
    const g = new THREE.Group();
    const top = new THREE.Mesh(track(new THREE.BoxGeometry(2.1, 0.1, 1.0)), deskMat);
    top.position.set(STUDIO_ANCHORS.managerDesk[0], 0.78, STUDIO_ANCHORS.managerDesk[2]);
    top.castShadow = true;
    top.receiveShadow = true;
    top.userData.pickHit = { kind: 'orchestrator', data: { room_id: 'orchestrator_hq' } };
    g.add(top);
    const screenMat = track(new THREE.MeshStandardMaterial({
      color: 0x38bdf8, emissive: 0x0284c7, emissiveIntensity: 0.5, roughness: 0.25,
    }));
    for (const dx of [-0.45, 0.45]) {
      const mon = new THREE.Mesh(track(new THREE.BoxGeometry(0.75, 0.46, 0.06)), screenMat);
      mon.position.set(STUDIO_ANCHORS.managerDesk[0] + dx, 1.12, STUDIO_ANCHORS.managerDesk[2] - 0.18);
      mon.rotation.y = dx < 0 ? 0.18 : -0.18;
      g.add(mon);
    }
    const chair = new THREE.Mesh(track(new THREE.BoxGeometry(0.65, 0.95, 0.65)), woodMat);
    chair.position.set(STUDIO_ANCHORS.managerSeat[0], 0.48, STUDIO_ANCHORS.managerSeat[2] + 0.18);
    g.add(chair);
    return g;
  }
  hqDeskGroup.add(buildProceduralHqDesk());

  // Strategy Table (Orchestrator HQ east side — Manager <-> Human Approver collaboration).
  // Decoupled strategyChairGroup so manager-chair.glb mounts at humanSeat without wiping hqDeskGroup.
  const strategyGroup = new THREE.Group();
  const stratTop = new THREE.Mesh(track(new THREE.CylinderGeometry(1.1, 1.1, 0.09, 24)), deskMat);
  stratTop.position.set(STUDIO_ANCHORS.strategyTable[0], 0.78, STUDIO_ANCHORS.strategyTable[2]);
  stratTop.castShadow = true;
  stratTop.receiveShadow = true;
  stratTop.userData.pickHit = { kind: 'gate', data: { gate_id: 'Strategy Table', status: 'Review' } };
  strategyGroup.add(stratTop);
  const stratPed = new THREE.Mesh(track(new THREE.CylinderGeometry(0.18, 0.34, 0.76, 12)), metalMat);
  stratPed.position.set(STUDIO_ANCHORS.strategyTable[0], 0.38, STUDIO_ANCHORS.strategyTable[2]);
  strategyGroup.add(stratPed);

  const strategyChairGroup = new THREE.Group();
  strategyChairGroup.name = 'Strategy Table Chair';
  const approverChair = new THREE.Mesh(track(new THREE.BoxGeometry(0.58, 0.85, 0.58)), woodMat);
  approverChair.position.set(STUDIO_ANCHORS.humanSeat[0] + 0.18, 0.44, STUDIO_ANCHORS.humanSeat[2]);
  strategyChairGroup.add(approverChair);
  strategyGroup.add(strategyChairGroup);
  root.add(strategyGroup);

  // Governance Room: review table + 6 pulsing G0-G4/G-action gate beacons.
  const govTable = new THREE.Mesh(track(new THREE.BoxGeometry(3.4, 0.12, 1.5)), deskMat);
  govTable.position.set(STUDIO_ANCHORS.governanceTable[0], 0.78, STUDIO_ANCHORS.governanceTable[2]);
  govTable.castShadow = true;
  govTable.userData.pickHit = { kind: 'gate', data: { gate_id: 'G0–G4', status: 'Governance Room' } };
  root.add(govTable);

  const gateBeacons = new Map();
  const gatesList = sceneData?.governance?.gates || [];
  gatesList.forEach((g, idx) => {
    const gx = 21.6 + idx * 1.25;
    const mat = track(new THREE.MeshStandardMaterial({
      color: g.status === 'pending' ? 0xfbbf24 : 0x34d399,
      emissive: g.status === 'pending' ? 0xfbbf24 : 0x059669,
      emissiveIntensity: g.status === 'pending' ? 0.85 : 0.2,
      roughness: 0.3,
    }));
    const beacon = new THREE.Mesh(track(new THREE.OctahedronGeometry(0.28, 0)), mat);
    beacon.position.set(gx, 1.45, 1.35);
    beacon.userData.pickHit = { kind: 'gate', data: g };
    root.add(beacon);
    gateBeacons.set(g.gate_id, { mesh: beacon, material: mat, pending: g.status === 'pending' });
  });

  // Evidence Vault: 0400 pedestal + rotating Ed25519 DSSE Gold Seal.
  const vaultBase = new THREE.Mesh(track(new THREE.CylinderGeometry(0.65, 0.82, 0.95, 16)), metalMat);
  vaultBase.position.set(STUDIO_ANCHORS.vaultPedestal[0], 0.48, STUDIO_ANCHORS.vaultPedestal[2]);
  vaultBase.castShadow = true;
  vaultBase.userData.pickHit = { kind: 'vault', data: sceneData?.evidence_vault || {} };
  root.add(vaultBase);

  const dsseSeal = new THREE.Mesh(track(new THREE.OctahedronGeometry(0.46, 0)), goldMat);
  dsseSeal.position.set(STUDIO_ANCHORS.vaultPedestal[0], 1.55, STUDIO_ANCHORS.vaultPedestal[2]);
  dsseSeal.castShadow = true;
  dsseSeal.userData.pickHit = { kind: 'vault', data: sceneData?.evidence_vault || {} };
  root.add(dsseSeal);

  // Skills Library: architectural bookshelves + librarian container.
  for (let i = 0; i < 3; i += 1) {
    const shelf = new THREE.Mesh(track(new THREE.BoxGeometry(2.1, 1.85, 0.48)), woodMat);
    shelf.position.set(2.2 + i * 2.5, 0.92, 1.45);
    shelf.castShadow = true;
    shelf.userData.pickHit = { kind: 'librarian', data: { room_id: 'skills_library' } };
    root.add(shelf);
  }
  const librarianAnchor = new THREE.Group();
  librarianAnchor.position.set(STUDIO_ANCHORS.libraryShelf[0], 0, STUDIO_ANCHORS.libraryShelf[2]);
  root.add(librarianAnchor);

  // Reception desk in Reception / Inbox Nook.
  const recDesk = new THREE.Mesh(track(new THREE.BoxGeometry(2.6, 0.92, 0.8)), deskMat);
  recDesk.position.set(STUDIO_ANCHORS.receptionDesk[0], 0.46, STUDIO_ANCHORS.receptionDesk[2]);
  recDesk.castShadow = true;
  recDesk.userData.pickHit = { kind: 'room', data: (sceneData?.rooms || []).find((r) => r.id === 'reception_inbox') || { id: 'reception_inbox', name: 'Reception / Inbox Nook' } };
  root.add(recDesk);

  // Swap HQ desk, Strategy Table chair, and Librarian independently when real GLBs load.
  function applyCastProps(cast) {
    if (!cast) return;
    if (cast['manager-desk']) {
      while (hqDeskGroup.children.length) hqDeskGroup.remove(hqDeskGroup.children[0]);
      const desk = createCastProp(cast['manager-desk']);
      desk.position.set(STUDIO_ANCHORS.managerDesk[0], 0, STUDIO_ANCHORS.managerDesk[2]);
      desk.traverse((c) => { if (c.isMesh) c.userData.pickHit = { kind: 'orchestrator', data: { room_id: 'orchestrator_hq' } }; });
      hqDeskGroup.add(desk);
    }
    if (cast['manager-chair']) {
      while (strategyChairGroup.children.length) strategyChairGroup.remove(strategyChairGroup.children[0]);
      const chair = createCastProp(cast['manager-chair']);
      chair.position.set(STUDIO_ANCHORS.humanSeat[0] + 0.12, 0, STUDIO_ANCHORS.humanSeat[2]);
      chair.rotation.y = STUDIO_ANCHORS.humanSeatRotY;
      chair.traverse((c) => { if (c.isMesh) c.userData.pickHit = { kind: 'gate', data: { gate_id: 'Strategy Table', status: 'Review' } }; });
      strategyChairGroup.add(chair);
    }
    if (cast.librarian) {
      while (librarianAnchor.children.length) librarianAnchor.remove(librarianAnchor.children[0]);
      const lib = createCastProp(cast.librarian);
      lib.traverse((c) => { if (c.isMesh) c.userData.pickHit = { kind: 'librarian', data: { room_id: 'skills_library' } }; });
      librarianAnchor.add(lib);
    }
  }

  /**
   * Create a parked workstation pod with workstation-scoped disposal on cast swap.
   */
  function createWorkstation(desk, cast) {
    const group = new THREE.Group();
    group.name = `Workstation · ${desk.task_id}`;
    group.position.set(desk.position.x, 0, desk.position.z);
    const pickHit = { kind: 'desk', data: desk };
    const localDisposables = [];
    const trackLocal = (item) => { localDisposables.push(item); return item; };

    if (cast?.workerDesk) {
      const glbDesk = createCastProp(cast.workerDesk);
      glbDesk.traverse((c) => { if (c.isMesh) c.userData.pickHit = pickHit; });
      group.add(glbDesk);
    } else {
      const top = new THREE.Mesh(trackLocal(new THREE.BoxGeometry(1.55, 0.08, 0.85)), deskMat);
      top.position.set(0, 0.74, -0.18);
      top.castShadow = true;
      top.receiveShadow = true;
      top.userData.pickHit = pickHit;
      group.add(top);
      const monMat = trackLocal(new THREE.MeshStandardMaterial({
        color: 0x38bdf8, emissive: 0x0284c7, emissiveIntensity: 0.45, roughness: 0.25,
      }));
      const mon = new THREE.Mesh(trackLocal(new THREE.BoxGeometry(0.68, 0.42, 0.05)), monMat);
      mon.position.set(0, 1.05, -0.35);
      mon.userData.pickHit = pickHit;
      group.add(mon);
      const chair = new THREE.Mesh(trackLocal(new THREE.BoxGeometry(0.52, 0.6, 0.52)), woodMat);
      chair.position.set(0, 0.3, 0.48);
      group.add(chair);
    }

    const roleHex = desk.role === 'validator' || desk.role === 'redteam' ? 0x2dd4bf : 0xfbbf24;
    const ringMat = trackLocal(new THREE.MeshBasicMaterial({ color: roleHex, transparent: true, opacity: 0.45, side: THREE.DoubleSide }));
    const ring = new THREE.Mesh(trackLocal(new THREE.RingGeometry(0.86, 0.98, 28)), ringMat);
    ring.rotation.x = -Math.PI / 2;
    ring.position.y = 0.052;
    group.add(ring);

    const pipHex = parseHex(desk.avatar?.color, 0x38bdf8);
    const pipMat = trackLocal(new THREE.MeshStandardMaterial({
      color: pipHex, emissive: pipHex, emissiveIntensity: 0.65, roughness: 0.3,
    }));
    const pip = new THREE.Mesh(trackLocal(new THREE.SphereGeometry(0.11, 12, 10)), pipMat);
    pip.position.set(0, 1.95, 0);
    pip.userData.pickHit = pickHit;
    group.add(pip);

    const haloMat = trackLocal(new THREE.MeshBasicMaterial({
      color: parseHex(desk.blast_halo?.color, 0xfbbf24),
      transparent: true,
      opacity: 0.32,
      side: THREE.DoubleSide,
    }));
    const halo = new THREE.Mesh(trackLocal(new THREE.RingGeometry(1.15, 1.32, 32)), haloMat);
    halo.rotation.x = -Math.PI / 2;
    halo.position.y = 0.05;
    halo.visible = Boolean(desk.blast_halo?.visible);
    group.add(halo);

    return {
      object: group,
      seatPosition: new THREE.Vector3(desk.position.x, 0, desk.position.z + 0.35),
      deskOrigin: new THREE.Vector3(desk.position.x, 0, desk.position.z),
      pipMat,
      halo,
      haloMat,
      update(nextDesk) {
        const col = parseHex(nextDesk.avatar?.color, 0x94a6be);
        pipMat.color.setHex(col);
        pipMat.emissive.setHex(col);
        halo.visible = Boolean(nextDesk.blast_halo?.visible);
        if (nextDesk.blast_halo?.color) haloMat.color.setHex(parseHex(nextDesk.blast_halo.color, 0xfbbf24));
      },
      dispose() {
        group.removeFromParent();
        localDisposables.forEach((d) => d?.dispose?.());
        localDisposables.length = 0;
      },
    };
  }

  function applyTheme(theme) {
    const p = theme === 'light' ? PALETTES.light : PALETTES.dark;
    floorMat.color.setHex(p.floor);
    corridorMat.color.setHex(p.corridor);
    gridMat.color.setHex(p.grid);
    plinthMat.color.setHex(p.plinth);
    plinthBaseMat.color.setHex(p.plinthBase);
    plinthTrimMat.color.setHex(p.plinthTrim);
    bayFillMat.color.setHex(p.bayFill);
    bayEdgeMat.color.setHex(p.bayEdge);
    if (aoMat) aoMat.opacity = p.aoOpacity;
    glassMat.color.setHex(p.glass);
    glassMat.opacity = p.glassOpacity;
    mullionMat.color.setHex(p.mullion);
    deskMat.color.setHex(p.deskTop);
    metalMat.color.setHex(p.metal);
    woodMat.color.setHex(p.wood);
    return p;
  }

  function updateDynamicProps(sceneState, dt, elapsedSec, frozen, reducedMotion = false) {
    const calm = Boolean(frozen || reducedMotion);
    if (!calm) dsseSeal.rotation.y += dt * 0.9;

    // R6: Modulate Evidence Vault DSSE Gold Seal visual state from redteam projection.
    const rt = sceneState?.redteam;
    if (rt && (rt.status === 'blocked' || Number(rt.blocking_findings || 0) > 0)) {
      goldMat.color.setHex(0xf87171);
      goldMat.emissive.setHex(0xb91c1c);
      goldMat.emissiveIntensity = calm ? 0.55 : 0.65 + Math.sin(elapsedSec * 4.2) * 0.25;
    } else if (rt && rt.gold_seal_verified && !rt.self_signed) {
      goldMat.color.setHex(0xfbbf24);
      goldMat.emissive.setHex(0xd97706);
      goldMat.emissiveIntensity = 0.5;
    } else if (rt && (rt.gold_seal_present || rt.self_signed)) {
      goldMat.color.setHex(0xf59e0b);
      goldMat.emissive.setHex(0xb45309);
      goldMat.emissiveIntensity = 0.42;
    } else {
      goldMat.color.setHex(0xfbbf24);
      goldMat.emissive.setHex(0xd97706);
      goldMat.emissiveIntensity = 0.48;
    }

    // Subtle floor-edge spotlight on occupied rooms (especially single-desk runs).
    const desks = sceneState?.desks || [];
    const occupiedRooms = new Set(desks.map((d) => d.room_id));
    for (const [rid, edgeMat] of roomEdgeMats) {
      if (rid === 'validator_lab') continue;
      if (occupiedRooms.has(rid)) {
        edgeMat.emissiveIntensity = calm ? 0.45 : (0.42 + 0.14 * Math.sin(elapsedSec * 2.1));
      } else {
        edgeMat.emissiveIntensity = 0.22;
      }
    }

    // S5: Distinct amber/violet Validator Lab spatial pulse when fail-closed sandbox unavailable > 0.
    const unavail = Number(sceneState?.sandbox?.unavailable_count || 0);
    if (validatorPadMat && validatorEdgeMat) {
      if (unavail > 0) {
        const wave = calm ? 0.5 : (0.5 + 0.5 * Math.sin(elapsedSec * 3.4));
        const pulseHex = wave > 0.5 ? 0xfbbf24 : 0xa78bfa;
        validatorPadMat.color.setHex(pulseHex);
        validatorPadMat.opacity = 0.16 + wave * 0.1;
        validatorEdgeMat.color.setHex(pulseHex);
        validatorEdgeMat.emissive.setHex(pulseHex);
        validatorEdgeMat.emissiveIntensity = 0.45 + wave * 0.4;
      } else {
        validatorPadMat.color.setHex(0x2dd4bf);
        validatorPadMat.opacity = 0.14;
        validatorEdgeMat.color.setHex(0x2dd4bf);
        validatorEdgeMat.emissive.setHex(0x2dd4bf);
        validatorEdgeMat.emissiveIntensity = occupiedRooms.has('validator_lab') ? 0.46 : 0.25;
      }
    }

    // GAP-A4: Subtle freeze/reduced-motion-aware patrol ambience for Skills Library attendant.
    if (librarianAnchor.children.length && !calm) {
      librarianAnchor.position.x = STUDIO_ANCHORS.libraryShelf[0] + Math.sin(elapsedSec * 0.45) * 0.45;
      librarianAnchor.rotation.y = Math.sin(elapsedSec * 0.45) * 0.22;
    }

    const pendingSet = new Set((sceneState?.shackles || []).map((s) => String(s.gate_id)));
    for (const [gid, entry] of gateBeacons) {
      const pending = [...pendingSet].some((p) => p.startsWith(gid));
      entry.pending = pending;
      entry.material.color.setHex(pending ? 0xfbbf24 : 0x34d399);
      entry.material.emissive.setHex(pending ? 0xfbbf24 : 0x059669);
      entry.material.emissiveIntensity = pending
        ? (calm ? 0.6 : 0.65 + Math.sin(elapsedSec * 4.0) * 0.35)
        : 0.2;
      if (!calm && pending) entry.mesh.rotation.y += dt * 1.6;
    }

    for (const st of sceneState?.stages || []) {
      const entry = stageNodes.get(st.id);
      if (!entry) continue;
      const col = parseHex(st.color, 0x94a6be);
      entry.material.color.setHex(col);
      entry.material.emissive.setHex(col);
      entry.material.emissiveIntensity = st.state === 'running' ? 0.55 : 0.2;
    }
    for (const m of sceneState?.missions || []) {
      const entry = missionBoards.get(m.id);
      if (!entry) continue;
      const col = parseHex(m.color, 0x94a6be);
      entry.material.color.setHex(col);
      entry.material.emissive.setHex(col);
      entry.material.emissiveIntensity = m.status === 'active' ? 0.45 : 0.18;
    }
  }

  function dispose() {
    disposeGroupMeshes(hqDeskGroup);
    disposeGroupMeshes(strategyChairGroup);
    disposables.forEach((d) => d?.dispose?.());
  }

  return {
    root,
    applyTheme,
    applyCastProps,
    createWorkstation,
    updateDynamicProps,
    dispose,
  };
}
