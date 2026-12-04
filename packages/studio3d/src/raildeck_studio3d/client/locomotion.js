/**
 * Dual-rig procedural locomotion, seated typing, and face-to-face conversation
 * driver for Raildeck Studio 3D GLB characters (Mixamo + lowpoly-worker).
 */
import * as THREE from 'three';

const AXIS_X = new THREE.Vector3(1, 0, 0);
const AXIS_Y = new THREE.Vector3(0, 1, 0);
const AXIS_Z = new THREE.Vector3(0, 0, 1);

const RIG_FAMILIES = Object.freeze([
  {
    id: 'mixamo',
    detect: /^mixamorig:Hips/,
    bones: {
      hips: /^mixamorig:Hips/,
      spine: /^mixamorig:Spine(?:_\d|$)/,
      head: /^mixamorig:Head(?:_\d|$)/,
      thighL: /^mixamorig:LeftUpLeg/,
      thighR: /^mixamorig:RightUpLeg/,
      kneeL: /^mixamorig:LeftLeg(?:_\d|$)/,
      kneeR: /^mixamorig:RightLeg(?:_\d|$)/,
      armL: /^mixamorig:LeftArm(?:_\d|$)/,
      armR: /^mixamorig:RightArm(?:_\d|$)/,
      forearmL: /^mixamorig:LeftForeArm/,
      forearmR: /^mixamorig:RightForeArm/,
    },
    thighSwing: 0.48,
    kneeBend: 0.78,
    armSwing: 0.32,
    tPoseArmDropZ: 0.0,
    sit: Object.freeze({
      hipsDrop: 0.42,
      thighPitch: -Math.PI / 2,
      kneePitch: Math.PI / 2,
      armPitch: -0.46,
      forearmPitch: -0.62,
    }),
  },
  {
    id: 'lowpoly-worker',
    detect: /^Thigh\.L/,
    bones: {
      hips: /^base_/,
      spine: /^Torso1_/,
      head: /^Head_/,
      thighL: /^Thigh\.L/,
      thighR: /^Thigh\.R/,
      kneeL: /^Calf\.L/,
      kneeR: /^Calf\.R/,
      armL: /^Shoulder\.L/,
      armR: /^Shoulder\.R/,
      forearmL: /^Forearm\.L/,
      forearmR: /^Forearm\.R/,
    },
    thighSwing: 0.5,
    kneeBend: 0.8,
    armSwing: 0.28,
    // lowpoly-worker bind pose has horizontal T-pose arms; drop them cleanly.
    tPoseArmDropZ: 1.18,
    sit: Object.freeze({
      hipsDrop: 0.34,
      thighPitch: -Math.PI / 2,
      kneePitch: Math.PI / 2,
      armPitch: -0.44,
      forearmPitch: -0.78,
    }),
  },
]);

/**
 * Create a procedural skeletal driver for a cloned cast character, or null
 * when no supported bone family is present.
 */
export function createLocomotion(object) {
  const bones = [];
  object.traverse((child) => {
    if (child.isBone) bones.push(child);
  });
  if (!bones.length) return null;

  const family = RIG_FAMILIES.find((spec) => bones.some((b) => spec.detect.test(b.name)));
  if (!family) return null;

  const rig = {};
  const rest = new Map();
  for (const [key, pattern] of Object.entries(family.bones)) {
    const bone = bones.find((candidate) => pattern.test(candidate.name)) ?? null;
    rig[key] = bone;
    if (bone) {
      rest.set(bone, {
        quaternion: bone.quaternion.clone(),
        position: bone.position.clone(),
      });
    }
  }
  if (!rig.thighL || !rig.thighR) return null;

  const qx = new THREE.Quaternion();
  const qy = new THREE.Quaternion();
  const qz = new THREE.Quaternion();

  // Measure actual thigh bone length so cm-scale (manager.glb) and m-scale
  // (human-approver.glb) rigs drop onto chair height proportionally.
  const legLengths = [rig.kneeL, rig.kneeR]
    .filter(Boolean)
    .map((bone) => rest.get(bone).position.length());
  const upperLegLength = legLengths.length
    ? legLengths.reduce((sum, len) => sum + len, 0) / legLengths.length
    : 0;
  const seatedHipDrop = Math.max(family.sit.hipsDrop, upperLegLength * 1.1);
  const strideBounce = Math.max(0.015, upperLegLength * 0.032);
  const armDrop = family.tPoseArmDropZ;

  function pose(key, rx = 0, ry = 0, rz = 0) {
    const bone = rig[key];
    if (!bone) return;
    bone.quaternion.copy(rest.get(bone).quaternion);
    if (rx) bone.quaternion.multiply(qx.setFromAxisAngle(AXIS_X, rx));
    if (ry) bone.quaternion.multiply(qy.setFromAxisAngle(AXIS_Y, ry));
    if (rz) bone.quaternion.multiply(qz.setFromAxisAngle(AXIS_Z, rz));
  }

  function resetAll() {
    for (const key of Object.keys(rig)) pose(key, 0, 0, 0);
    if (rig.hips) rig.hips.position.copy(rest.get(rig.hips).position);
  }

  function applySeatedBase() {
    resetAll();
    pose('thighL', family.sit.thighPitch);
    pose('thighR', family.sit.thighPitch);
    pose('kneeL', family.sit.kneePitch);
    pose('kneeR', family.sit.kneePitch);
    if (rig.hips) {
      rig.hips.position.copy(rest.get(rig.hips).position);
      rig.hips.position.y -= seatedHipDrop;
    }
  }

  return {
    family: family.id,
    upperLegLength,
    seatedHipDrop,

    /** Full bipedal walk cycle; phase advances 1.0 per stride. */
    walk(phase = 0) {
      resetAll();
      const stride = Math.sin(phase * Math.PI * 2);
      pose('thighL', -stride * family.thighSwing);
      pose('thighR', stride * family.thighSwing);
      pose('kneeL', Math.max(0, stride) * family.kneeBend);
      pose('kneeR', Math.max(0, -stride) * family.kneeBend);
      pose('armL', stride * family.armSwing, 0, armDrop);
      pose('armR', -stride * family.armSwing, 0, -armDrop);
      pose('forearmL', -0.22 - Math.max(0, stride) * 0.25);
      pose('forearmR', -0.22 - Math.max(0, -stride) * 0.25);
      pose('spine', 0.06, -stride * 0.04, 0);
      if (rig.hips) {
        rig.hips.position.copy(rest.get(rig.hips).position);
        rig.hips.position.y += Math.abs(Math.cos(phase * Math.PI * 2)) * strideBounce;
      }
    },

    /** Seated posture with optional subtle breathing/attentive head nod. */
    sit(t = 0, attentive = false) {
      applySeatedBase();
      const breath = Math.sin(t * 1.4) * 0.025;
      const nod = attentive ? 0.08 + Math.sin(t * 1.9) * 0.055 : Math.sin(t * 0.7) * 0.03;
      pose('spine', (attentive ? 0.08 : 0.02) + breath);
      pose('head', nod, attentive ? Math.sin(t * 0.55) * 0.1 : 0);
      pose('armL', family.sit.armPitch, 0, armDrop * 0.85);
      pose('armR', family.sit.armPitch, 0, -armDrop * 0.85);
      pose('forearmL', family.sit.forearmPitch);
      pose('forearmR', family.sit.forearmPitch);
    },

    /**
     * Seated keyboard typing for Mixamo & lowpoly rigs (3.2 Hz alternating
     * forearm motion + 0.4 Hz dual-monitor head glances).
     */
    typeAtDesk(t = 0) {
      applySeatedBase();
      const typeWave = Math.sin(t * 3.2 * Math.PI * 2);
      const glanceYaw = Math.sin(t * 0.4 * Math.PI * 2) * 0.16;
      pose('spine', 0.08 + Math.sin(t * 1.3) * 0.02);
      pose('head', 0.12 + Math.sin(t * 0.9) * 0.03, glanceYaw);
      pose('armL', -0.56, 0.12, armDrop * 0.75);
      pose('armR', -0.56, -0.12, -armDrop * 0.75);
      pose('forearmL', -0.85 + typeWave * 0.09);
      pose('forearmR', -0.85 - typeWave * 0.09);
    },

    /** Face-to-face collaboration posture with relaxed arms & subtle gesturing. */
    converse(t = 0, lookYaw = 0) {
      resetAll();
      const gesture = Math.sin(t * 0.7 * Math.PI * 2);
      const clampedYaw = THREE.MathUtils.clamp(Number(lookYaw) || 0, -0.5, 0.5);
      pose('spine', 0.03 + Math.sin(t * 1.1) * 0.02, clampedYaw * 0.25);
      pose('head', Math.sin(t * 1.2) * 0.05, clampedYaw * 0.75);
      pose('armL', -0.14 + Math.max(0, gesture) * 0.14, 0, armDrop);
      pose('armR', -0.14 + Math.max(0, -gesture) * 0.14, 0, -armDrop);
      pose('forearmL', -0.36 - Math.max(0, gesture) * 0.26);
      pose('forearmR', -0.36 - Math.max(0, -gesture) * 0.26);
    },

    /** Relaxed standing posture (never leaves arms stuck in horizontal T-pose). */
    stand(t = 0) {
      resetAll();
      const sway = Math.sin(t * 1.2) * 0.02;
      pose('spine', sway);
      pose('head', Math.sin(t * 0.65) * 0.03, Math.sin(t * 0.35) * 0.06);
      pose('armL', -0.08, 0, armDrop);
      pose('armR', -0.08, 0, -armDrop);
      pose('forearmL', -0.18);
      pose('forearmR', -0.18);
    },
  };
}
