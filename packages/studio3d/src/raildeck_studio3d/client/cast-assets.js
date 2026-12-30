/**
 * Three.js GLB Cast Loader & Skeletal Animation Pipeline for Raildeck Studio 3D.
 *
 * Guarantees Zero T-Pose on Frame 0, splits worker.glb into walkable workerMan
 * (5 skinned meshes + 76-joint rig + 9.0s 'Animation' typing clip) and parked
 * workerDesk (10 static meshes merged by material), selects explicit clips
 * (NEVER 'TURN_ANIM' on human-approver.glb), and strips floor shadow planes.
 */
import * as THREE from 'three';
import { GLTFLoader } from 'three/addons/GLTFLoader.js';
import { mergeGeometries } from 'three/addons/BufferGeometryUtils.js';
import { clone as cloneWithSkeleton } from 'three/addons/SkeletonUtils.js';
import { createLocomotion } from './locomotion.js';

export const STUDIO_CAST_MANIFEST = Object.freeze({
  manager: Object.freeze({
    url: '/api/studio3d/assets/manager.glb',
    height: 1.78,
    clipNames: Object.freeze(['mixamo.com']),
    forbiddenClips: Object.freeze([]),
    clipPose: 'standing',
    captureStandingRest: true,
  }),
  worker: Object.freeze({
    url: '/api/studio3d/assets/worker.glb',
    height: 1.42,
    maxWidth: 1.72,
    clipNames: Object.freeze(['Animation']),
    forbiddenClips: Object.freeze([]),
    clipPose: 'seated_work',
    captureStandingRest: false,
  }),
  'human-approver': Object.freeze({
    url: '/api/studio3d/assets/human-approver.glb',
    height: 1.66,
    clipNames: Object.freeze(['IDLE_SASSY', 'STATIC_IDLE']),
    forbiddenClips: Object.freeze(['TURN_ANIM']),
    clipPose: 'standing',
    captureStandingRest: true,
  }),
  librarian: Object.freeze({
    url: '/api/studio3d/assets/librarian.glb',
    height: 1.52,
    stripFloorPlanes: true,
    stripMeshNames: Object.freeze(['Plane.005_ground_0']),
  }),
  'manager-desk': Object.freeze({
    url: '/api/studio3d/assets/manager-desk.glb',
    height: 1.25,
  }),
  'manager-chair': Object.freeze({
    url: '/api/studio3d/assets/manager-chair.glb',
    height: 1.02,
  }),
});

const activeMixers = new Set();
let castMotion = 'full';
let lastMixerTick = 0;
let cachedTemplates = null;

/**
 * Select the explicitly preferred clip for a cast slot, strictly forbidding
 * turntable/bad clips (e.g. 'TURN_ANIM' on human-approver.glb).
 */
export function selectPreferredClip(clips, spec) {
  if (!Array.isArray(clips) || !clips.length) return null;
  const forbidden = new Set((spec?.forbiddenClips || []).map((n) => String(n).toLowerCase()));
  const allowed = clips.filter((c) => !forbidden.has(String(c?.name || '').toLowerCase()));
  if (!allowed.length) return null;
  const preferred = spec?.clipNames || [];
  for (const name of preferred) {
    const exact = allowed.find((c) => c.name === name);
    if (exact) return exact;
    const ci = allowed.find((c) => String(c.name || '').toLowerCase() === name.toLowerCase());
    if (ci) return ci;
  }
  return allowed[0] ?? null;
}

/**
 * Merge static (non-skinned) meshes sharing a material into one draw call per
 * material while preserving SkinnedMeshes and skeletons untouched.
 */
export function mergeStaticMeshes(root) {
  root.updateMatrixWorld(true);
  const byMaterial = new Map();
  const doomed = [];
  root.traverse((child) => {
    if (!child.isMesh || child.isSkinnedMesh) return;
    const geom = child.geometry.index ? child.geometry.toNonIndexed() : child.geometry.clone();
    geom.applyMatrix4(child.matrixWorld);
    const list = byMaterial.get(child.material) ?? [];
    list.push(geom);
    byMaterial.set(child.material, list);
    doomed.push(child);
  });
  if (doomed.length <= byMaterial.size) return;
  const merged = [];
  for (const [material, geometries] of byMaterial) {
    let geometry = null;
    try {
      geometry = geometries.length === 1 ? geometries[0] : mergeGeometries(geometries, false);
    } catch {
      geometry = null;
    }
    if (!geometry) {
      geometries.forEach((g) => g.dispose());
      return;
    }
    const mesh = new THREE.Mesh(geometry, material);
    mesh.castShadow = true;
    mesh.receiveShadow = true;
    merged.push(mesh);
  }
  doomed.forEach((child) => child.removeFromParent());
  merged.forEach((child) => root.add(child));
}

function prepTemplate(gltf, slot, spec) {
  const root = gltf.scene;
  const stripNames = new Set(spec.stripMeshNames || []);
  if (stripNames.size) {
    const namedDoomed = [];
    root.traverse((child) => {
      if (child.isMesh && stripNames.has(child.name)) namedDoomed.push(child);
    });
    namedDoomed.forEach((child) => child.removeFromParent());
  }

  mergeStaticMeshes(root);
  root.updateMatrixWorld(true);
  const box = new THREE.Box3().setFromObject(root);
  const size = box.getSize(new THREE.Vector3());
  let scale = spec.height / (size.y || 1);
  if (spec.maxWidth) scale = Math.min(scale, spec.maxWidth / (Math.max(size.x, size.z) || 1));
  root.scale.setScalar(scale);
  root.updateMatrixWorld(true);

  const scaled = new THREE.Box3().setFromObject(root);
  const center = scaled.getCenter(new THREE.Vector3());
  root.position.x -= center.x;
  root.position.z -= center.z;
  root.position.y -= scaled.min.y;

  const height = scaled.max.y - scaled.min.y;
  const flatDoomed = [];
  root.traverse((child) => {
    if (!child.isMesh) return;
    child.castShadow = true;
    child.receiveShadow = true;
    if (!spec.stripFloorPlanes) return;
    const meshBox = new THREE.Box3().setFromObject(child);
    const meshHeight = meshBox.max.y - meshBox.min.y;
    if (meshHeight < height * 0.03 && meshBox.min.y - scaled.min.y < height * 0.05) {
      flatDoomed.push(child);
    }
  });
  flatDoomed.forEach((child) => child.removeFromParent());

  const template = new THREE.Group();
  template.name = `Cast template · ${slot}`;
  template.add(root);
  const selectedClip = selectPreferredClip(gltf.animations ?? [], spec);
  return {
    slot,
    template,
    clips: gltf.animations ?? [],
    selectedClip,
    selectedClipName: selectedClip?.name ?? null,
    height: spec.height,
    clipPose: spec.clipPose ?? 'standing',
    captureStandingRest: Boolean(spec.captureStandingRest),
  };
}

/**
 * Split worker.glb into walkable skinned workerMan and static parked workerDesk.
 */
export function splitWorker(entry) {
  const keepOnly = (wanted) => {
    const clone = cloneWithSkeleton(entry.template);
    const doomed = [];
    clone.traverse((child) => {
      if (child.isMesh && (child.isSkinnedMesh ? wanted !== 'skinned' : wanted !== 'static')) {
        doomed.push(child);
      }
    });
    doomed.forEach((child) => child.removeFromParent());
    let kept = 0;
    clone.traverse((child) => { if (child.isMesh) kept += 1; });
    return kept ? clone : null;
  };
  const man = keepOnly('skinned');
  const desk = keepOnly('static');
  if (!man || !desk) return { man: null, desk: null };
  return {
    man: {
      ...entry,
      slot: 'workerMan',
      template: man,
      clipPose: 'seated_work',
    },
    desk: {
      slot: 'workerDesk',
      template: desk,
      clips: [],
      selectedClip: null,
      selectedClipName: null,
      height: entry.height,
      clipPose: 'static',
      captureStandingRest: false,
    },
  };
}

/**
 * Load all available local GLB cast models listed in the hub manifest.
 * Never fetches unavailable slots (zero 404 console noise).
 */
export async function loadStudioCast(manifest = null, onProgress = null) {
  const loader = new GLTFLoader();
  const slots = Object.entries(STUDIO_CAST_MANIFEST);
  const total = slots.length;
  const cast = {};
  const errors = [];
  let loaded = 0;

  const isAvailable = (slot) => {
    if (!manifest) return false;
    if (manifest.assets && manifest.assets[slot]) return true;
    if (manifest.slots && manifest.slots[slot]?.available) return true;
    return false;
  };

  await Promise.all(slots.map(async ([slot, spec]) => {
    if (!isAvailable(slot)) {
      cast[slot] = null;
      return;
    }
    const url = manifest?.assets?.[slot]?.url || manifest?.slots?.[slot]?.url || spec.url;
    try {
      const gltf = await loader.loadAsync(url);
      cast[slot] = prepTemplate(gltf, slot, spec);
      if (slot === 'worker' && cast.worker) {
        const { man, desk } = splitWorker(cast.worker);
        cast.workerMan = man;
        cast.workerDesk = desk;
      }
      loaded += 1;
      onProgress?.({ loaded, total, cast, errors: [...errors], slot });
    } catch (err) {
      cast[slot] = null;
      errors.push({ slot, url, message: String(err?.message || err || 'GLB load failed') });
      onProgress?.({ loaded, total, cast, errors: [...errors], slot });
    }
  }));

  cachedTemplates = cast;
  onProgress?.({ loaded, total, cast, errors: [...errors], done: true });
  return loaded > 0 ? cast : null;
}

/**
 * Instantiate an animated GLB character with guaranteed Frame-0 Zero-T-Pose.
 */
export function createCastAgent(entry, { initialMode = null } = {}) {
  const object = cloneWithSkeleton(entry.template);
  let mixer = null;
  let action = null;
  if (entry.selectedClip) {
    mixer = new THREE.AnimationMixer(object);
    action = mixer.clipAction(entry.selectedClip);
    action.play();
    activeMixers.add(mixer);
  }

  // For standing-clip Mixamo models (manager, human-approver), sample frame 0
  // BEFORE capturing locomotion rest transforms so arms start naturally relaxed.
  if (entry.captureStandingRest && mixer && action) {
    action.paused = false;
    mixer.update(0);
  }

  const locomotion = createLocomotion(object);
  const clipPose = entry.clipPose ?? 'standing';
  let currentMode = initialMode || clipPose;

  function setMode(mode, phase = 0, timeSec = 0, lookYaw = 0) {
    currentMode = mode || clipPose;
    const clipMatches = Boolean(action) && (
      currentMode === clipPose
      || (clipPose === 'seated_work' && currentMode === 'validating')
    );
    if (action) action.paused = !clipMatches;
    if (clipMatches) {
      if (mixer) mixer.update(0);
      return;
    }
    if (!locomotion) return;
    if (currentMode === 'walking') locomotion.walk(phase);
    else if (currentMode === 'typing' || currentMode === 'seated_work' || currentMode === 'validating') {
      locomotion.typeAtDesk(timeSec);
    } else if (currentMode === 'sitting') locomotion.sit(timeSec, false);
    else if (currentMode === 'sitting_attentive') locomotion.sit(timeSec, true);
    else if (currentMode === 'converse' || currentMode === 'handoff' || currentMode === 'waiting') {
      locomotion.converse(timeSec, lookYaw);
    } else locomotion.stand(timeSec);
  }

  // Hard Frame-0 Zero-T-Pose Invariant: apply valid pose + evaluate mixer before first render.
  setMode(currentMode, 0, 0, 0);
  object.updateMatrixWorld(true);

  return {
    object,
    slot: entry.slot,
    height: entry.height,
    clipName: entry.selectedClipName,
    rigFamily: locomotion?.family ?? null,
    walkable: Boolean(locomotion),
    seatedAtOrigin: entry.slot === 'workerMan',
    zeroTPoseInitialized: true,
    getMode: () => currentMode,
    setMode,
    dispose() {
      if (mixer) {
        mixer.stopAllAction();
        activeMixers.delete(mixer);
      }
      object.removeFromParent();
    },
  };
}

/** Clone a loaded template as a static office prop (desks, chairs, librarian). */
export function createCastProp(entry) {
  return cloneWithSkeleton(entry.template);
}

/** Freeze or resume all active AnimationMixers (No-Fake-Activity on disconnect). */
export function setCastMotion(mode) {
  castMotion = mode === 'reduced' ? 'reduced' : 'full';
}

export function getCastMotion() {
  return castMotion;
}

export function updateCastMixers(now) {
  const delta = lastMixerTick ? Math.min(0.1, Math.max(0, (now - lastMixerTick) / 1000)) : 0;
  lastMixerTick = now;
  if (!activeMixers.size || castMotion === 'reduced') return false;
  activeMixers.forEach((mixer) => mixer.update(delta));
  return true;
}

export function disposeStudioCast() {
  activeMixers.clear();
  if (!cachedTemplates) return;
  for (const entry of Object.values(cachedTemplates)) {
    entry?.template?.traverse((child) => {
      if (!child.isMesh) return;
      child.geometry?.dispose();
      const mats = Array.isArray(child.material) ? child.material : [child.material];
      mats.forEach((mat) => {
        if (!mat) return;
        for (const val of Object.values(mat)) {
          if (val?.isTexture) val.dispose();
        }
        mat.dispose();
      });
    });
  }
  cachedTemplates = null;
}
