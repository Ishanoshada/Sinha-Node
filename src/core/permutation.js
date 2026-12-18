// SinhaPerm 512-bit wide-trail SPN: S-box, Cauchy MDS matrix, and T-tables.
//
// The wire format works on eight little-endian 64-bit columns. JavaScript's
// bitwise operators are 32-bit, so each 64-bit table entry is stored as a pair
// of unsigned 32-bit tables (low / high halves). XOR is bitwise and therefore
// identical across the two halves; results match the Python reference exactly.
import { ROUNDS } from "./constants.js";
import { EXP, ginv, gmul } from "./gf.js";

const BASE = 0xcb;
const C = 0x9d;

function rotl8(v, k) {
  return ((v << k) | (v >>> (8 - k))) & 255;
}

function bitParity(v) {
  let p = 0;
  while (v) {
    p ^= v & 1;
    v >>>= 1;
  }
  return p;
}

export const SBOX = new Uint8Array(256);
for (let x = 0; x < 256; x++) {
  let value = 0;
  const inv = ginv(x);
  for (let i = 0; i < 8; i++) {
    value |= bitParity(rotl8(BASE, i) & inv) << i;
  }
  SBOX[x] = value ^ C;
}

export const MDS = Array.from({ length: 8 }, (_, i) =>
  Array.from({ length: 8 }, (_, j) => ginv(i ^ (8 + j))),
);

// 64-bit T-tables split into low/high 32-bit halves.
const T_LO = Array.from({ length: 8 }, () => new Uint32Array(256));
const T_HI = Array.from({ length: 8 }, () => new Uint32Array(256));

for (let r = 0; r < 8; r++) {
  for (let x = 0; x < 256; x++) {
    let lo = 0;
    let hi = 0;
    const s = SBOX[x];
    for (let i = 0; i < 4; i++) {
      lo |= gmul(MDS[i][r], s) << (8 * i);
    }
    for (let i = 0; i < 4; i++) {
      hi |= gmul(MDS[i + 4][r], s) << (8 * i);
    }
    T_LO[r][x] = lo >>> 0;
    T_HI[r][x] = hi >>> 0;
  }
}

// Round constants (12 rounds x 8 columns), also split into 32-bit halves.
const RC_LO = Array.from({ length: ROUNDS }, () => new Uint32Array(8));
const RC_HI = Array.from({ length: ROUNDS }, () => new Uint32Array(8));
for (let r = 0; r < ROUNDS; r++) {
  for (let c = 0; c < 8; c++) {
    let lo = 0;
    let hi = 0;
    for (let i = 0; i < 8; i++) {
      const byte = SBOX[(67 * r + 31 * i + 8 * c + 1) & 255] ^ EXP[(r * 64 + 8 * c + i) % 255];
      if (i < 4) lo |= byte << (8 * i);
      else hi |= byte << (8 * (i - 4));
    }
    RC_LO[r][c] = lo >>> 0;
    RC_HI[r][c] = hi >>> 0;
  }
}

// 64-bit BigInt views, exposed for parity with the Python module (T0..T7, _RC).
export const T = T_LO.map((lo, r) =>
  Array.from({ length: 256 }, (_, x) => (BigInt(T_HI[r][x]) << 32n) | BigInt(T_LO[r][x])),
);
export const T0 = T[0];
export const T1 = T[1];
export const T2 = T[2];
export const T3 = T[3];
export const T4 = T[4];
export const T5 = T[5];
export const T6 = T[6];
export const T7 = T[7];

export const RC = Array.from({ length: ROUNDS }, (_, r) =>
  Array.from({ length: 8 }, (_, c) => (BigInt(RC_HI[r][c]) << 32n) | BigInt(RC_LO[r][c])),
);

/**
 * Permute a 64-byte state into `out`. `scratch` must be a third, distinct
 * 64-byte buffer. `out` may alias `input` (round 0 reads input into scratch
 * before output is written).
 */
export function permuteBytesInto(input, out, scratch) {
  let src = input;
  let dst = scratch;
  for (let r = 0; r < ROUNDS; r++) {
    const t0 = T_LO[0];
    const t1 = T_LO[1];
    const t2 = T_LO[2];
    const t3 = T_LO[3];
    const t4 = T_LO[4];
    const t5 = T_LO[5];
    const t6 = T_LO[6];
    const t7 = T_LO[7];
    const u0 = T_HI[0];
    const u1 = T_HI[1];
    const u2 = T_HI[2];
    const u3 = T_HI[3];
    const u4 = T_HI[4];
    const u5 = T_HI[5];
    const u6 = T_HI[6];
    const u7 = T_HI[7];
    const rcl = RC_LO[r];
    const rch = RC_HI[r];
    for (let k = 0; k < 8; k++) {
      const b0 = k * 8;
      const b1 = ((k + 1) & 7) * 8 + 1;
      const b2 = ((k + 2) & 7) * 8 + 2;
      const b3 = ((k + 3) & 7) * 8 + 3;
      const b4 = ((k + 4) & 7) * 8 + 4;
      const b5 = ((k + 5) & 7) * 8 + 5;
      const b6 = ((k + 6) & 7) * 8 + 6;
      const b7 = ((k + 7) & 7) * 8 + 7;
      const x0 = src[b0];
      const x1 = src[b1];
      const x2 = src[b2];
      const x3 = src[b3];
      const x4 = src[b4];
      const x5 = src[b5];
      const x6 = src[b6];
      const x7 = src[b7];
      const lo = (t0[x0] ^ t1[x1] ^ t2[x2] ^ t3[x3] ^ t4[x4] ^ t5[x5] ^ t6[x6] ^ t7[x7] ^ rcl[k]) >>> 0;
      const hi = (u0[x0] ^ u1[x1] ^ u2[x2] ^ u3[x3] ^ u4[x4] ^ u5[x5] ^ u6[x6] ^ u7[x7] ^ rch[k]) >>> 0;
      dst[b0] = lo & 255;
      dst[b0 + 1] = (lo >>> 8) & 255;
      dst[b0 + 2] = (lo >>> 16) & 255;
      dst[b0 + 3] = (lo >>> 24) & 255;
      dst[b0 + 4] = hi & 255;
      dst[b0 + 5] = (hi >>> 8) & 255;
      dst[b0 + 6] = (hi >>> 16) & 255;
      dst[b0 + 7] = (hi >>> 24) & 255;
    }
    src = dst;
    dst = dst === out ? scratch : out;
  }
  // ROUNDS is even and the first round writes to scratch, so the final result
  // lands in `out`; copy only if called with an unexpected round count.
  if (src !== out) out.set(src);
  return out;
}

/** Return a new 64-byte permuted state. */
export function permBytes(input) {
  const out = new Uint8Array(64);
  const scratch = new Uint8Array(64);
  return permuteBytesInto(input, out, scratch);
}

/** Apply the permutation in place to a 64-byte state. */
export function _p(state) {
  const scratch = new Uint8Array(64);
  permuteBytesInto(state, state, scratch);
  return state;
}

/** In-place XOR of `data` into `state` at `offset` (bytewise, no carry). */
export function _xorInto(state, offset, data) {
  const n = data.length;
  for (let i = 0; i < n; i++) state[offset + i] ^= data[i];
}

function readU64LE(buf, offset) {
  const lo = BigInt(
    (buf[offset] | (buf[offset + 1] << 8) | (buf[offset + 2] << 16) | (buf[offset + 3] << 24)) >>> 0,
  );
  const hi = BigInt(
    (buf[offset + 4] | (buf[offset + 5] << 8) | (buf[offset + 6] << 16) | (buf[offset + 7] << 24)) >>> 0,
  );
  return (hi << 32n) | lo;
}

function writeU64LE(buf, offset, value) {
  const v = BigInt.asUintN(64, value);
  buf[offset] = Number(v & 0xffn);
  buf[offset + 1] = Number((v >> 8n) & 0xffn);
  buf[offset + 2] = Number((v >> 16n) & 0xffn);
  buf[offset + 3] = Number((v >> 24n) & 0xffn);
  buf[offset + 4] = Number((v >> 32n) & 0xffn);
  buf[offset + 5] = Number((v >> 40n) & 0xffn);
  buf[offset + 6] = Number((v >> 48n) & 0xffn);
  buf[offset + 7] = Number((v >> 56n) & 0xffn);
}

/** Apply the 12-round 512-bit permutation to eight 64-bit BigInt columns. */
export function perm(cols) {
  if (cols.length !== 8) throw new RangeError("perm expects exactly 8 columns");
  const input = new Uint8Array(64);
  for (let i = 0; i < 8; i++) writeU64LE(input, i * 8, cols[i]);
  const output = permBytes(input);
  const result = new Array(8);
  for (let i = 0; i < 8; i++) result[i] = readU64LE(output, i * 8);
  return result;
}

export { writeU64LE, readU64LE };
