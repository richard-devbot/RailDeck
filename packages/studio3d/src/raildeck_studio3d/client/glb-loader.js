// Pure Zero-Dep WebGL2 Binary glTF 2.0 (.glb) Parser & GPU Mesh Loader.
const GLB_MAGIC = 0x46546c67; // "glTF"
const CHUNK_JSON = 0x4e4f534a;
const CHUNK_BIN = 0x004e4942;
const COMP_SIZES = { 5120: 1, 5121: 1, 5122: 2, 5123: 2, 5125: 4, 5126: 4 };
const TYPE_COUNTS = { SCALAR: 1, VEC2: 2, VEC3: 3, VEC4: 4, MAT4: 16 };

function mat4Identity() {
  const m = new Float32Array(16); m[0] = m[5] = m[10] = m[15] = 1; return m;
}
function mat4Mul(a, b) {
  const o = new Float32Array(16);
  for (let c = 0; c < 4; c++) {
    const c4 = c * 4;
    for (let r = 0; r < 4; r++) {
      o[c4 + r] = a[r] * b[c4] + a[4 + r] * b[c4 + 1] + a[8 + r] * b[c4 + 2] + a[12 + r] * b[c4 + 3];
    }
  }
  return o;
}
function mat4FromTRS(t = [0, 0, 0], q = [0, 0, 0, 1], s = [1, 1, 1]) {
  const [x, y, z, w] = q, x2 = x + x, y2 = y + y, z2 = z + z;
  const xx = x * x2, xy = x * y2, xz = x * z2, yy = y * y2, yz = y * z2, zz = z * z2;
  const wx = w * x2, wy = w * y2, wz = w * z2, [sx, sy, sz] = s;
  const m = new Float32Array(16);
  m[0] = (1 - (yy + zz)) * sx; m[1] = (xy + wz) * sx; m[2] = (xz - wy) * sx;
  m[4] = (xy - wz) * sy; m[5] = (1 - (xx + zz)) * sy; m[6] = (yz + wx) * sy;
  m[8] = (xz + wy) * sz; m[9] = (yz - wx) * sz; m[10] = (1 - (xx + yy)) * sz;
  m[12] = t[0]; m[13] = t[1]; m[14] = t[2]; m[15] = 1;
  return m;
}
function normalMatrix3(m) {
  const a00 = m[0], a01 = m[1], a02 = m[2], a10 = m[4], a11 = m[5], a12 = m[6], a20 = m[8], a21 = m[9], a22 = m[10];
  const b01 = a22 * a11 - a12 * a21, b11 = -a22 * a10 + a12 * a20, b21 = a21 * a10 - a11 * a20;
  let det = a00 * b01 + a01 * b11 + a02 * b21;
  if (Math.abs(det) < 1e-8) return new Float32Array([1, 0, 0, 0, 1, 0, 0, 0, 1]);
  det = 1 / det;
  return new Float32Array([
    b01 * det, (-a22 * a01 + a02 * a21) * det, (a12 * a01 - a02 * a11) * det,
    b11 * det, (a22 * a00 - a02 * a20) * det, (-a12 * a00 + a02 * a10) * det,
    b21 * det, (-a21 * a00 + a01 * a20) * det, (a11 * a00 - a01 * a10) * det,
  ]);
}

function readAccessorFloats(doc, binView, accIdx) {
  const acc = doc.accessors?.[accIdx];
  if (!acc || acc.bufferView == null) return null;
  const bv = doc.bufferViews[acc.bufferView];
  const nComp = TYPE_COUNTS[acc.type] || 1, cSize = COMP_SIZES[acc.componentType] || 4;
  const stride = bv.byteStride || nComp * cSize;
  const base = (bv.byteOffset || 0) + (acc.byteOffset || 0);
  const out = new Float32Array(acc.count * nComp), ct = acc.componentType;
  for (let i = 0; i < acc.count; i++) {
    const row = base + i * stride;
    for (let k = 0; k < nComp; k++) {
      const off = row + k * cSize;
      out[i * nComp + k] = ct === 5126 ? binView.getFloat32(off, true)
        : ct === 5123 ? binView.getUint16(off, true)
        : ct === 5122 ? binView.getInt16(off, true)
        : ct === 5121 ? binView.getUint8(off)
        : ct === 5120 ? binView.getInt8(off) : binView.getUint32(off, true);
    }
  }
  return out;
}

function readIndices(doc, binBytes, accIdx) {
  const acc = doc.accessors?.[accIdx];
  if (!acc || acc.bufferView == null) return null;
  const bv = doc.bufferViews[acc.bufferView], cSize = COMP_SIZES[acc.componentType] || 2;
  const stride = bv.byteStride || cSize, base = (bv.byteOffset || 0) + (acc.byteOffset || 0);
  const dv = new DataView(binBytes.buffer, binBytes.byteOffset, binBytes.byteLength);
  if (acc.componentType === 5121) {
    const out = new Uint8Array(acc.count);
    for (let i = 0; i < acc.count; i++) out[i] = dv.getUint8(base + i * stride);
    return { data: out, type: 5121 };
  }
  if (acc.componentType === 5125) {
    const out = new Uint32Array(acc.count);
    for (let i = 0; i < acc.count; i++) out[i] = dv.getUint32(base + i * stride, true);
    return { data: out, type: 5125 };
  }
  const out = new Uint16Array(acc.count);
  for (let i = 0; i < acc.count; i++) out[i] = dv.getUint16(base + i * stride, true);
  return { data: out, type: 5123 };
}

function computeNormals(positions, indices) {
  const norms = new Float32Array(positions.length);
  const count = indices ? indices.length : positions.length / 3;
  for (let i = 0; i + 2 < count; i += 3) {
    const ia = (indices ? indices[i] : i) * 3;
    const ib = (indices ? indices[i + 1] : i + 1) * 3;
    const ic = (indices ? indices[i + 2] : i + 2) * 3;
    const ax = positions[ia], ay = positions[ia + 1], az = positions[ia + 2];
    const ux = positions[ib] - ax, uy = positions[ib + 1] - ay, uz = positions[ib + 2] - az;
    const vx = positions[ic] - ax, vy = positions[ic + 1] - ay, vz = positions[ic + 2] - az;
    const nx = uy * vz - uz * vy, ny = uz * vx - ux * vz, nz = ux * vy - uy * vx;
    norms[ia] += nx; norms[ia + 1] += ny; norms[ia + 2] += nz;
    norms[ib] += nx; norms[ib + 1] += ny; norms[ib + 2] += nz;
    norms[ic] += nx; norms[ic + 1] += ny; norms[ic + 2] += nz;
  }
  for (let i = 0; i < norms.length; i += 3) {
    const l = Math.hypot(norms[i], norms[i + 1], norms[i + 2]);
    if (l > 1e-6) { norms[i] /= l; norms[i + 1] /= l; norms[i + 2] /= l; }
    else { norms[i] = 0; norms[i + 1] = 1; norms[i + 2] = 0; }
  }
  return norms;
}

function extractImages(doc, binBytes) {
  return (doc.images || []).map((img) => {
    if (img.bufferView == null) return null;
    const bv = doc.bufferViews?.[img.bufferView];
    if (!bv) return null;
    const start = bv.byteOffset || 0;
    return { bytes: binBytes.subarray(start, start + (bv.byteLength || 0)), mimeType: img.mimeType || "image/png" };
  });
}

function extractMaterial(doc, matIdx) {
  const mat = matIdx != null ? doc.materials?.[matIdx] : null;
  const pbr = mat?.pbrMetallicRoughness || {};
  const bcf = Array.isArray(pbr.baseColorFactor) ? pbr.baseColorFactor : [1, 1, 1, 1];
  const texIdx = pbr.baseColorTexture?.index;
  return {
    baseColor: [bcf[0] ?? 1, bcf[1] ?? 1, bcf[2] ?? 1, bcf[3] ?? 1],
    imageIndex: texIdx != null ? (doc.textures?.[texIdx]?.source ?? null) : null,
    alphaMode: mat?.alphaMode || "OPAQUE",
  };
}

function extractPrimitive(doc, binView, binBytes, prim, world, stripFloorPlanes, skinned = false) {
  if (prim.mode != null && prim.mode !== 4) return null;
  const pos = readAccessorFloats(doc, binView, prim.attributes?.POSITION);
  if (!pos || pos.length < 9) return null;
  const vCount = pos.length / 3, tPos = new Float32Array(pos.length);
  let minX = Infinity, minY = Infinity, minZ = Infinity, maxX = -Infinity, maxY = -Infinity, maxZ = -Infinity;
  for (let i = 0; i < pos.length; i += 3) {
    const x = pos[i], y = pos[i + 1], z = pos[i + 2];
    const wx = world[0] * x + world[4] * y + world[8] * z + world[12];
    const wy = world[1] * x + world[5] * y + world[9] * z + world[13];
    const wz = world[2] * x + world[6] * y + world[10] * z + world[14];
    tPos[i] = wx; tPos[i + 1] = wy; tPos[i + 2] = wz;
    if (wx < minX) minX = wx; if (wx > maxX) maxX = wx;
    if (wy < minY) minY = wy; if (wy > maxY) maxY = wy;
    if (wz < minZ) minZ = wz; if (wz > maxZ) maxZ = wz;
  }
  const ySpan = maxY - minY, xzSpan = Math.max(maxX - minX, maxZ - minZ);
  if (stripFloorPlanes && ySpan < 0.02 && xzSpan > 4 * Math.max(ySpan, 1e-4)) return null;
  const idxInfo = prim.indices != null ? readIndices(doc, binBytes, prim.indices) : null;
  let tNorm = readAccessorFloats(doc, binView, prim.attributes?.NORMAL);
  if (tNorm && tNorm.length === pos.length) {
    const nMat = normalMatrix3(world), outN = new Float32Array(tNorm.length);
    for (let i = 0; i < tNorm.length; i += 3) {
      const x = tNorm[i], y = tNorm[i + 1], z = tNorm[i + 2];
      const nx = nMat[0] * x + nMat[3] * y + nMat[6] * z;
      const ny = nMat[1] * x + nMat[4] * y + nMat[7] * z;
      const nz = nMat[2] * x + nMat[5] * y + nMat[8] * z;
      const l = Math.hypot(nx, ny, nz) || 1;
      outN[i] = nx / l; outN[i + 1] = ny / l; outN[i + 2] = nz / l;
    }
    tNorm = outN;
  } else {
    tNorm = computeNormals(tPos, idxInfo?.data || null);
  }
  return {
    positions: tPos, normals: tNorm,
    uvs: readAccessorFloats(doc, binView, prim.attributes?.TEXCOORD_0) || new Float32Array(vCount * 2),
    indices: idxInfo?.data || null, indexType: idxInfo?.type || 0, vertexCount: vCount,
    material: extractMaterial(doc, prim.material),
    bounds: { minX, minY, minZ, maxX, maxY, maxZ },
    skinned,
  };
}

function relaxHumanoidArms(primitives) {
  const skinned = primitives.filter((p) => p.skinned);
  const targets = skinned.length ? skinned : primitives;
  let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
  for (const p of targets) {
    for (let i = 0; i < p.positions.length; i += 3) {
      const x = p.positions[i], y = p.positions[i + 1];
      if (x < minX) minX = x; if (x > maxX) maxX = x;
      if (y < minY) minY = y; if (y > maxY) maxY = y;
    }
  }
  const h = Math.max(maxY - minY, 1e-4), cx = (minX + maxX) * 0.5;
  let maxArm = 0;
  for (const p of targets) {
    for (let i = 0; i < p.positions.length; i += 3) {
      if (p.positions[i + 1] >= minY + 0.35 * h) maxArm = Math.max(maxArm, Math.abs(p.positions[i] - cx));
    }
  }
  const armRatio = maxArm / h;
  if (armRatio <= 0.21) return;
  const isTPose = armRatio > 0.30;
  const shX = (isTPose ? 0.13 : 0.14) * h, shY = minY + 0.78 * h;
  const minArmY = minY + (isTPose ? 0.48 : 0.35) * h, maxAng = isTPose ? 1.18 : 0.28, span = 0.08 * h;
  for (const p of targets) {
    let touched = false;
    for (let i = 0; i < p.positions.length; i += 3) {
      const dx = p.positions[i] - cx, ax = Math.abs(dx), y = p.positions[i + 1];
      if (ax <= shX || y < minArmY) continue;
      const over = ax - shX, t = Math.min(1, over / span), ang = maxAng * t * t * (3 - 2 * t);
      const c = Math.cos(ang), s = Math.sin(ang), ry = y - shY;
      p.positions[i] = cx + Math.sign(dx) * (shX + Math.max(0, over * c + ry * s));
      p.positions[i + 1] = shY + (-over * s + ry * c);
      touched = true;
    }
    if (touched) p.normals = computeNormals(p.positions, p.indices);
  }
}

export function parseGlb(buffer, options = {}) {
  const { targetHeight = 1.65, stripFloorPlanes = false, skinOnly = false, relaxArms = false } = options;
  if (!(buffer instanceof ArrayBuffer) || buffer.byteLength < 20) throw new Error("Invalid GLB buffer");
  const dv = new DataView(buffer);
  if (dv.getUint32(0, true) !== GLB_MAGIC || dv.getUint32(4, true) !== 2) throw new Error("Unsupported glTF header");
  let offset = 12, doc = null, binBytes = new Uint8Array(0);
  while (offset + 8 <= buffer.byteLength) {
    const len = dv.getUint32(offset, true), type = dv.getUint32(offset + 4, true);
    const start = offset + 8, end = Math.min(start + len, buffer.byteLength);
    if (type === CHUNK_JSON) doc = JSON.parse(new TextDecoder("utf-8").decode(new Uint8Array(buffer, start, end - start)));
    else if (type === CHUNK_BIN) binBytes = new Uint8Array(buffer, start, end - start);
    offset = start + len;
  }
  if (!doc) throw new Error("GLB missing JSON chunk");
  const binView = new DataView(binBytes.buffer, binBytes.byteOffset, binBytes.byteLength);
  const images = extractImages(doc, binBytes), primitives = [], nodes = doc.nodes || [];
  const rootIds = doc.scenes?.[doc.scene ?? 0]?.nodes || (nodes.length ? [0] : []);
  const visit = (idx, parentMat) => {
    const node = nodes[idx];
    if (!node) return;
    const local = node.matrix ? new Float32Array(node.matrix) : mat4FromTRS(node.translation, node.rotation, node.scale);
    const world = mat4Mul(parentMat, local);
    if (node.mesh != null && (!skinOnly || node.skin != null)) {
      for (const prim of doc.meshes?.[node.mesh]?.primitives || []) {
        const ex = extractPrimitive(doc, binView, binBytes, prim, world, stripFloorPlanes, node.skin != null);
        if (ex) primitives.push(ex);
      }
    }
    for (const c of node.children || []) visit(c, world);
  };
  for (const rid of rootIds) visit(rid, mat4Identity());
  if (!primitives.length) throw new Error("GLB contained no renderable primitives");

  let minX = Infinity, minY = Infinity, minZ = Infinity, maxX = -Infinity, maxY = -Infinity, maxZ = -Infinity;
  for (const p of primitives) {
    if (p.bounds.minX < minX) minX = p.bounds.minX; if (p.bounds.maxX > maxX) maxX = p.bounds.maxX;
    if (p.bounds.minY < minY) minY = p.bounds.minY; if (p.bounds.maxY > maxY) maxY = p.bounds.maxY;
    if (p.bounds.minZ < minZ) minZ = p.bounds.minZ; if (p.bounds.maxZ > maxZ) maxZ = p.bounds.maxZ;
  }
  const cx = (minX + maxX) * 0.5, cz = (minZ + maxZ) * 0.5, scale = targetHeight / Math.max(maxY - minY, 1e-4);
  let triangles = 0, vertices = 0;
  for (const p of primitives) {
    for (let i = 0; i < p.positions.length; i += 3) {
      p.positions[i] = (p.positions[i] - cx) * scale;
      p.positions[i + 1] = (p.positions[i + 1] - minY) * scale;
      p.positions[i + 2] = (p.positions[i + 2] - cz) * scale;
    }
    vertices += p.vertexCount;
    triangles += Math.floor((p.indices ? p.indices.length : p.vertexCount) / 3);
  }
  if (relaxArms) relaxHumanoidArms(primitives);
  let bMinX = Infinity, bMaxX = -Infinity, bMinY = Infinity, bMaxY = -Infinity, bMinZ = Infinity, bMaxZ = -Infinity;
  for (const p of primitives) {
    for (let i = 0; i < p.positions.length; i += 3) {
      const x = p.positions[i], y = p.positions[i + 1], z = p.positions[i + 2];
      if (x < bMinX) bMinX = x; if (x > bMaxX) bMaxX = x;
      if (y < bMinY) bMinY = y; if (y > bMaxY) bMaxY = y;
      if (z < bMinZ) bMinZ = z; if (z > bMaxZ) bMaxZ = z;
    }
  }
  return {
    primitives, images,
    bounds: { width: bMaxX - bMinX, height: bMaxY - bMinY, depth: bMaxZ - bMinZ },
    stats: { primitives: primitives.length, triangles, vertices, images: images.length },
  };
}

async function decodeTexture(gl, imgRec) {
  if (!imgRec || typeof createImageBitmap !== "function" || typeof Blob !== "function") return null;
  try {
    const bmp = await createImageBitmap(new Blob([imgRec.bytes], { type: imgRec.mimeType }));
    const tex = gl.createTexture();
    gl.bindTexture(gl.TEXTURE_2D, tex);
    gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL, 0);
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, bmp);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.REPEAT);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.REPEAT);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
    gl.generateMipmap(gl.TEXTURE_2D);
    bmp.close?.();
    return tex;
  } catch { return null; }
}

export async function uploadGlbToWebGL2(gl, parsed) {
  const textures = new Map();
  const needed = new Set(parsed.primitives.map((p) => p.material.imageIndex).filter((i) => i != null));
  await Promise.all([...needed].map(async (idx) => {
    const tex = await decodeTexture(gl, parsed.images[idx]);
    if (tex) textures.set(idx, tex);
  }));
  const drawables = parsed.primitives.map((p) => {
    const vao = gl.createVertexArray(), buffers = [];
    gl.bindVertexArray(vao);
    const bindAttr = (loc, data, size) => {
      const b = gl.createBuffer(); buffers.push(b);
      gl.bindBuffer(gl.ARRAY_BUFFER, b); gl.bufferData(gl.ARRAY_BUFFER, data, gl.STATIC_DRAW);
      gl.enableVertexAttribArray(loc); gl.vertexAttribPointer(loc, size, gl.FLOAT, false, 0, 0);
    };
    bindAttr(0, p.positions, 3); bindAttr(1, p.normals, 3); bindAttr(2, p.uvs, 2);
    if (p.indices) {
      const ibo = gl.createBuffer(); buffers.push(ibo);
      gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, ibo); gl.bufferData(gl.ELEMENT_ARRAY_BUFFER, p.indices, gl.STATIC_DRAW);
    }
    gl.bindVertexArray(null);
    return {
      vao, buffers, count: p.indices ? p.indices.length : p.vertexCount, indexed: Boolean(p.indices),
      indexType: p.indexType, baseColor: p.material.baseColor,
      texture: p.material.imageIndex != null ? (textures.get(p.material.imageIndex) || null) : null,
    };
  });
  return {
    drawables, bounds: parsed.bounds, stats: parsed.stats,
    dispose() {
      for (const d of drawables) { gl.deleteVertexArray(d.vao); d.buffers.forEach((b) => gl.deleteBuffer(b)); }
      textures.forEach((t) => gl.deleteTexture(t));
    },
  };
}

export async function fetchAndLoadGlb(gl, url, options = {}) {
  if (!gl || !url) return null;
  try {
    const res = await fetch(url, { credentials: "same-origin", signal: options.signal });
    if (!res.ok) return null;
    return await uploadGlbToWebGL2(gl, parseGlb(await res.arrayBuffer(), options));
  } catch { return null; }
}

export const SLOT_DEFAULTS = {
  manager: { targetHeight: 1.78, stripFloorPlanes: false, relaxArms: true },
  worker: { targetHeight: 1.55, stripFloorPlanes: false, relaxArms: true },
  librarian: { targetHeight: 1.72, stripFloorPlanes: true, relaxArms: false },
  "human-approver": { targetHeight: 1.74, stripFloorPlanes: false, relaxArms: true },
  "manager-desk": { targetHeight: 1.15, stripFloorPlanes: false, relaxArms: false },
  "manager-chair": { targetHeight: 1.12, stripFloorPlanes: false, relaxArms: false },
};

function normalizeManifestSlots(manifest) {
  const raw = manifest?.slots;
  if (Array.isArray(raw)) {
    return raw.map((s) => ({
      slot: s.slot,
      url: s.url || s.asset_url || (s.local_available ? `/api/studio3d/assets/${s.slot}.glb` : null),
      available: s.available ?? s.local_available ?? Boolean(s.url || s.asset_url),
    }));
  }
  if (raw && typeof raw === "object") {
    return Object.entries(raw).map(([slot, info]) => ({
      slot,
      url: info?.url || info?.asset_url || (info?.available ? `/api/studio3d/assets/${slot}.glb` : null),
      available: info?.available ?? info?.local_available ?? Boolean(info?.url),
    }));
  }
  return [];
}

export async function loadAllGlbSlots(gl, manifest, onProgress) {
  const models = {}, allSlots = normalizeManifestSlots(manifest);
  const avail = allSlots.filter((s) => s.available && s.url);
  const total = manifest?.total_slots || allSlots.length || 6;
  let loaded = 0;
  onProgress?.({ loaded, total, models });
  if (!gl || !avail.length) return models;
  await Promise.all(avail.map(async (entry) => {
    const gpuModel = await fetchAndLoadGlb(gl, entry.url, SLOT_DEFAULTS[entry.slot] || { targetHeight: 1.65 });
    if (gpuModel) {
      models[entry.slot] = gpuModel; loaded += 1;
      onProgress?.({ loaded, total, slot: entry.slot, models });
    }
  }));
  return models;
}
