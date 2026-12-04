/**
 * Authored 17-joint humanoid poses for the procedural robot fallback.
 */
export const ROBOT_JOINT_NAMES = Object.freeze([
  'pelvis',
  'torso',
  'neck',
  'head',
  'shoulderLeft',
  'elbowLeft',
  'wristLeft',
  'handLeft',
  'shoulderRight',
  'elbowRight',
  'wristRight',
  'handRight',
  'hipLeft',
  'kneeLeft',
  'ankleLeft',
  'footLeft',
  'hipRight',
  'kneeRight',
  'ankleRight',
  'footRight',
]);

function rot(x = 0, y = 0, z = 0) {
  return Object.freeze([x, y, z]);
}

function pose(overrides = {}) {
  return Object.freeze(Object.fromEntries(
    ROBOT_JOINT_NAMES.map((name) => [name, overrides[name] ?? rot()]),
  ));
}

export const ROBOT_POSES = Object.freeze({
  standing: pose({
    shoulderLeft: rot(0, 0, 0.08),
    shoulderRight: rot(0, 0, -0.08),
  }),
  walkA: pose({
    torso: rot(0, 0.05),
    shoulderLeft: rot(-0.48, 0, 0.08),
    shoulderRight: rot(0.48, 0, -0.08),
    hipLeft: rot(0.55),
    hipRight: rot(-0.55),
    kneeLeft: rot(0.22),
    kneeRight: rot(0.7),
    ankleLeft: rot(-0.12),
    ankleRight: rot(-0.28),
  }),
  walkB: pose({
    torso: rot(0, -0.05),
    shoulderLeft: rot(0.48, 0, 0.08),
    shoulderRight: rot(-0.48, 0, -0.08),
    hipLeft: rot(-0.55),
    hipRight: rot(0.55),
    kneeLeft: rot(0.7),
    kneeRight: rot(0.22),
    ankleLeft: rot(-0.28),
    ankleRight: rot(-0.12),
  }),
  seated_work: pose({
    torso: rot(-0.08),
    head: rot(-0.08),
    shoulderLeft: rot(-0.62, 0.12, 0.12),
    shoulderRight: rot(-0.62, -0.12, -0.12),
    elbowLeft: rot(-1.05),
    elbowRight: rot(-1.05),
    wristLeft: rot(0.18),
    wristRight: rot(0.18),
    hipLeft: rot(-1.48),
    hipRight: rot(-1.48),
    kneeLeft: rot(1.45),
    kneeRight: rot(1.45),
    ankleLeft: rot(0.08),
    ankleRight: rot(0.08),
  }),
  validating: pose({
    torso: rot(-0.05, 0.08),
    head: rot(-0.14, 0.18),
    shoulderLeft: rot(-0.45, 0.08, 0.08),
    shoulderRight: rot(-0.8, -0.08, -0.08),
    elbowLeft: rot(-0.9),
    elbowRight: rot(-1.12),
    wristLeft: rot(0.1),
    wristRight: rot(0.22),
    hipLeft: rot(-1.48),
    hipRight: rot(-1.48),
    kneeLeft: rot(1.45),
    kneeRight: rot(1.45),
    ankleLeft: rot(0.08),
    ankleRight: rot(0.08),
  }),
  waiting: pose({
    torso: rot(0, 0.18),
    head: rot(0, 0.36),
    shoulderLeft: rot(-0.15, 0, 0.08),
    shoulderRight: rot(-0.15, 0, -0.08),
    elbowLeft: rot(-0.45),
    elbowRight: rot(-0.45),
  }),
  handoff: pose({
    torso: rot(-0.06),
    head: rot(-0.04),
    shoulderLeft: rot(-0.88, 0.15, 0.08),
    shoulderRight: rot(-0.88, -0.15, -0.08),
    elbowLeft: rot(-0.52),
    elbowRight: rot(-0.52),
    wristLeft: rot(0.1),
    wristRight: rot(0.1),
  }),
  complete: pose({
    head: rot(-0.05),
    shoulderLeft: rot(0, 0, 0.08),
    shoulderRight: rot(-1.08, 0, -0.35),
    elbowRight: rot(-0.68),
  }),
  failed: pose({
    torso: rot(0.12),
    head: rot(0.28),
    shoulderLeft: rot(0.15, 0, 0.14),
    shoulderRight: rot(0.15, 0, -0.14),
  }),
});
