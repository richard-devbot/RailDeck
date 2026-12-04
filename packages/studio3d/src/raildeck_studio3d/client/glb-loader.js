/**
 * Deprecation compatibility shim re-exporting cast-assets.js (Three.js GLB pipeline).
 */
export {
  STUDIO_CAST_MANIFEST,
  selectPreferredClip,
  mergeStaticMeshes,
  splitWorker,
  loadStudioCast,
  createCastAgent,
  createCastProp,
  setCastMotion,
  getCastMotion,
  updateCastMixers,
  disposeStudioCast,
} from './cast-assets.js';
