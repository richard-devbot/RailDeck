/**
 * Instanced 8-Room Cutaway Glass Office mapped strictly to Raildeck's [0..36, 0..26]
 * floorplan (CORRIDOR_Z = 8.0, SOUTH_HALL_Z = 13.25), 15-stage spine, 8 mission boards,
 * Orchestrator HQ battlestation + Strategy Table, Governance G0-G4 beacons, Evidence
 * Vault DSSE Gold Seal pedestal, Skills Library, and Reception Nook.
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
    bg: 0x090f1a,
    floor: 0x111a2a,
    corridor: 0x162236,
    grid: 0x22324c,
    glass: 0x67b8f7,
    glassOpacity: 0.16,
    mullion: 0x4b6280,
    wood: 0x334155,
    deskTop: 0x1e293b,
    metal: 0x64748b,
    ambient: 0x8fb4d9,
    sun: 0xfff3e0,
  }),
  light: Object.freeze({
    bg: 0xe6eef8,
    floor: 0xf8fafc,
    corridor: 0xe2e8f0,
    grid: 0xcbd5e1,
    glass: 0x38bdf8,
    glassOpacity: 0.2,
    mullion: 0x64748b,
    wood: 0x94a3b8,
    deskTop: 0xe2e8f0,
    metal: 0x475569,
    ambient: 0xffffff,
    sun: 0xfff8eb,
  }),
});

function parseHex(color, fallback = 0x64748b) {
  if (typeof color === 'number') return color;
  if (typeof color === 'string' && color.startsWith('#')) {
    const parsed = Number.parseInt(color.slice(1), 16);
    if (Number.isFinite(parsed)) return parsed;
  }
  return fallback;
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

function addWallSegments(group, x0, z0, x1, z1, door, wallMat, mullionPositions) {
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
    const geom = horiz
      ? new THREE.BoxGeometry(segLen, GLASS_HEIGHT, 0.08)
      : new THREE.BoxGeometry(0.08, GLASS_HEIGHT, segLen);
    const panel = new THREE.Mesh(geom, wallMat);
    panel.position.set(cx, GLASS_HEIGHT / 2, cz);
    group.add(panel);
    mullionPositions.push([x0 + dx * s, z0 + dz * s], [x0 + dx * e, z0 + dz * e]);
  }
}

export function createOfficeArchitecture(sceneData) {
  const root = new THREE.Group();
  root.name = 'Raildeck Cutaway Glass Office';
  const disposables = [];
  const track = (item) => { disposables.push(item); return item; };

  const fw = Number(sceneData?.floor?.width || 36);
  const fd = Number(sceneData?.floor?.depth || 26);

  const floorMat = track(new THREE.MeshStandardMaterial({ color: PALETTES.dark.floor, roughness: 0.88, metalness: 0.08 }));
  const corridorMat = track(new THREE.MeshStandardMaterial({ color: PALETTES.dark.corridor, roughness: 0.84, metalness: 0.1 }));
  const glassMat = track(new THREE.MeshStandardMaterial({
    color: PALETTES.dark.glass,
    transparent: true,
    opacity: PALETTES.dark.glassOpacity,
    roughness: 0.15,
    metalness: 0.15,
    depthWrite: false,
  }));
  const vaultGlassMat = track(new THREE.MeshStandardMaterial({
    color: 0xa78bfa,
    transparent: true,
    opacity: 0.22,
    roughness: 0.14,
    metalness: 0.2,
    depthWrite: false,
  }));
  const mullionMat = track(new THREE.MeshStandardMaterial({ color: PALETTES.dark.mullion, roughness: 0.45, metalness: 0.6 }));
  const deskMat = track(new THREE.MeshStandardMaterial({ color: PALETTES.dark.deskTop, roughness: 0.55, metalness: 0.2 }));
  const metalMat = track(new THREE.MeshStandardMaterial({ color: PALETTES.dark.metal, roughness: 0.4, metalness: 0.65 }));
  const woodMat = track(new THREE.MeshStandardMaterial({ color: 0x475569, roughness: 0.65, metalness: 0.1 }));
  const goldMat = track(new THREE.MeshStandardMaterial({
    color: 0xfbbf24,
    emissive: 0xd97706,
    emissiveIntensity: 0.45,
    roughness: 0.25,
    metalness: 0.85,
  }));

  // Base floor slab + subtle architectural corridor bands.
  const floorSlab = new THREE.Mesh(track(new THREE.BoxGeometry(fw + 1.2, 0.24, fd + 1.2)), floorMat);
  floorSlab.position.set(fw / 2, -0.12, fd / 2);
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

  // Subtle architectural grid helper aligned to [0..36, 0..26].
  const grid = new THREE.GridHelper(36, 36, PALETTES.dark.grid, PALETTES.dark.grid);
  grid.position.set(fw / 2, 0.012, fd / 2);
  grid.scale.set(1, 1, fd / fw);
  grid.material.opacity = 0.22;
  grid.material.transparent = true;
  root.add(grid);

  // Build 8 rooms with floor tints, etched edge borders, and doorway-aware glass walls.
  const mullionPositions = [];
  const roomMeshes = new Map();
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

    // Thin etched floor-edge accent strip along corridor-facing edge.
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

    if (room.glass_partition) {
      const mat = room.id === 'evidence_vault' ? vaultGlassMat : glassMat;
      addWallSegments(root, b.x, b.z, b.x + b.w, b.z, room.door, mat, mullionPositions);
      addWallSegments(root, b.x, b.z + b.d, b.x + b.w, b.z + b.d, room.door, mat, mullionPositions);
      addWallSegments(root, b.x, b.z, b.x, b.z + b.d, room.door, mat, mullionPositions);
      addWallSegments(root, b.x + b.w, b.z, b.x + b.w, b.z + b.d, room.door, mat, mullionPositions);
    }
  }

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
    const col = parseHex(st.color, 0x64748b);
    const mat = track(new THREE.MeshStandardMaterial({
      color: col,
      emissive: col,
      emissiveIntensity: st.state === 'running' ? 0.55 : 0.18,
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
    const col = parseHex(m.color, 0x64748b);
    const mat = track(new THREE.MeshStandardMaterial({
      color: col,
      emissive: col,
      emissiveIntensity: m.status === 'active' ? 0.45 : 0.15,
      roughness: 0.35,
    }));
    const board = new THREE.Mesh(track(new THREE.BoxGeometry(1.45, 0.95, 0.1)), mat);
    board.position.set(m.position.x, 1.45, m.position.z);
    board.castShadow = true;
    board.userData.pickHit = { kind: 'mission', data: m };
    root.add(board);
    missionBoards.set(m.id, { mesh: board, material: mat, data: m });
  }

  // Orchestrator HQ: Battlestation container (swaps to GLB when loaded) + Strategy Table.
  const hqBattlestation = new THREE.Group();
  hqBattlestation.name = 'Orchestrator HQ Battlestation';
  root.add(hqBattlestation);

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
  hqBattlestation.add(buildProceduralHqDesk());

  // Strategy Table (Orchestrator HQ east side — Manager <-> Human Approver collaboration).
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
  const approverChair = new THREE.Mesh(track(new THREE.BoxGeometry(0.58, 0.85, 0.58)), woodMat);
  approverChair.position.set(STUDIO_ANCHORS.humanSeat[0] + 0.18, 0.44, STUDIO_ANCHORS.humanSeat[2]);
  strategyGroup.add(approverChair);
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
      color: g.status === 'pending' ? 0xf59e0b : 0x34d399,
      emissive: g.status === 'pending' ? 0xf59e0b : 0x059669,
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

  // Swap HQ battlestation + librarian meshes when real GLBs finish loading.
  function applyCastProps(cast) {
    if (!cast) return;
    if (cast['manager-desk'] || cast['manager-chair']) {
      while (hqBattlestation.children.length) hqBattlestation.remove(hqBattlestation.children[0]);
      if (cast['manager-desk']) {
        const desk = createCastProp(cast['manager-desk']);
        desk.position.set(STUDIO_ANCHORS.managerDesk[0], 0, STUDIO_ANCHORS.managerDesk[2]);
        desk.traverse((c) => { if (c.isMesh) c.userData.pickHit = { kind: 'orchestrator', data: { room_id: 'orchestrator_hq' } }; });
        hqBattlestation.add(desk);
      }
      if (cast['manager-chair']) {
        const chair = createCastProp(cast['manager-chair']);
        chair.position.set(STUDIO_ANCHORS.managerSeat[0], 0, STUDIO_ANCHORS.managerSeat[2] + 0.18);
        chair.rotation.y = Math.PI;
        hqBattlestation.add(chair);
      }
    }
    if (cast.librarian) {
      while (librarianAnchor.children.length) librarianAnchor.remove(librarianAnchor.children[0]);
      const lib = createCastProp(cast.librarian);
      lib.traverse((c) => { if (c.isMesh) c.userData.pickHit = { kind: 'librarian', data: { room_id: 'skills_library' } }; });
      librarianAnchor.add(lib);
    }
  }

  /**
   * Create a parked workstation pod (static workerDesk GLB or procedural desk/monitor)
   * with a role floor ring and tiny status pip. Workers stand up leaving this parked!
   */
  function createWorkstation(desk, cast) {
    const group = new THREE.Group();
    group.name = `Workstation · ${desk.task_id}`;
    group.position.set(desk.position.x, 0, desk.position.z);
    const pickHit = { kind: 'desk', data: desk };

    if (cast?.workerDesk) {
      const glbDesk = createCastProp(cast.workerDesk);
      glbDesk.traverse((c) => { if (c.isMesh) c.userData.pickHit = pickHit; });
      group.add(glbDesk);
    } else {
      const top = new THREE.Mesh(track(new THREE.BoxGeometry(1.55, 0.08, 0.85)), deskMat);
      top.position.set(0, 0.74, -0.18);
      top.castShadow = true;
      top.receiveShadow = true;
      top.userData.pickHit = pickHit;
      group.add(top);
      const monMat = track(new THREE.MeshStandardMaterial({
        color: 0x38bdf8, emissive: 0x0284c7, emissiveIntensity: 0.45, roughness: 0.25,
      }));
      const mon = new THREE.Mesh(track(new THREE.BoxGeometry(0.68, 0.42, 0.05)), monMat);
      mon.position.set(0, 1.05, -0.35);
      mon.userData.pickHit = pickHit;
      group.add(mon);
      const chair = new THREE.Mesh(track(new THREE.BoxGeometry(0.52, 0.6, 0.52)), woodMat);
      chair.position.set(0, 0.3, 0.48);
      group.add(chair);
    }

    // Subtle floor role ring (amber Builder / teal Validator).
    const roleHex = desk.role === 'validator' || desk.role === 'redteam' ? 0x2dd4bf : 0xf59e0b;
    const ringMat = track(new THREE.MeshBasicMaterial({ color: roleHex, transparent: true, opacity: 0.45, side: THREE.DoubleSide }));
    const ring = new THREE.Mesh(track(new THREE.RingGeometry(0.86, 0.98, 28)), ringMat);
    ring.rotation.x = -Math.PI / 2;
    ring.position.y = 0.035;
    group.add(ring);

    // Subtle status pip orb above workstation (replaces noisy permanent text boxes).
    const pipHex = parseHex(desk.avatar?.color, 0x38bdf8);
    const pipMat = track(new THREE.MeshStandardMaterial({
      color: pipHex, emissive: pipHex, emissiveIntensity: 0.65, roughness: 0.3,
    }));
    const pip = new THREE.Mesh(track(new THREE.SphereGeometry(0.11, 12, 10)), pipMat);
    pip.position.set(0, 1.95, 0);
    pip.userData.pickHit = pickHit;
    group.add(pip);

    // Optional blast-radius halo ring when blast_radius != none.
    const haloMat = track(new THREE.MeshBasicMaterial({
      color: parseHex(desk.blast_halo?.color, 0xf59e0b),
      transparent: true,
      opacity: 0.32,
      side: THREE.DoubleSide,
    }));
    const halo = new THREE.Mesh(track(new THREE.RingGeometry(1.15, 1.32, 32)), haloMat);
    halo.rotation.x = -Math.PI / 2;
    halo.position.y = 0.03;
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
        const col = parseHex(nextDesk.avatar?.color, 0x64748b);
        pipMat.color.setHex(col);
        pipMat.emissive.setHex(col);
        halo.visible = Boolean(nextDesk.blast_halo?.visible);
        if (nextDesk.blast_halo?.color) haloMat.color.setHex(parseHex(nextDesk.blast_halo.color, 0xf59e0b));
      },
    };
  }

  function applyTheme(theme) {
    const p = theme === 'light' ? PALETTES.light : PALETTES.dark;
    floorMat.color.setHex(p.floor);
    corridorMat.color.setHex(p.corridor);
    glassMat.color.setHex(p.glass);
    glassMat.opacity = p.glassOpacity;
    mullionMat.color.setHex(p.mullion);
    deskMat.color.setHex(p.deskTop);
    metalMat.color.setHex(p.metal);
    return p;
  }

  function updateDynamicProps(sceneState, dt, elapsedSec, frozen) {
    // Rotate Ed25519 DSSE Gold Seal smoothly when connected; freeze on disconnect.
    if (!frozen) dsseSeal.rotation.y += dt * 0.9;

    const pendingSet = new Set((sceneState?.shackles || []).map((s) => String(s.gate_id)));
    for (const [gid, entry] of gateBeacons) {
      const pending = [...pendingSet].some((p) => p.startsWith(gid));
      entry.pending = pending;
      entry.material.color.setHex(pending ? 0xf59e0b : 0x34d399);
      entry.material.emissive.setHex(pending ? 0xf59e0b : 0x059669);
      entry.material.emissiveIntensity = pending
        ? (frozen ? 0.6 : 0.65 + Math.sin(elapsedSec * 4.0) * 0.35)
        : 0.2;
      if (!frozen && pending) entry.mesh.rotation.y += dt * 1.6;
    }

    for (const st of sceneState?.stages || []) {
      const entry = stageNodes.get(st.id);
      if (!entry) continue;
      const col = parseHex(st.color, 0x64748b);
      entry.material.color.setHex(col);
      entry.material.emissive.setHex(col);
      entry.material.emissiveIntensity = st.state === 'running' ? 0.55 : 0.18;
    }
    for (const m of sceneState?.missions || []) {
      const entry = missionBoards.get(m.id);
      if (!entry) continue;
      const col = parseHex(m.color, 0x64748b);
      entry.material.color.setHex(col);
      entry.material.emissive.setHex(col);
      entry.material.emissiveIntensity = m.status === 'active' ? 0.45 : 0.15;
    }
  }

  function dispose() {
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
