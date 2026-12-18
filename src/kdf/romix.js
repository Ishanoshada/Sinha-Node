// Memory-hard key derivation (ROMix) over the Sinha permutation.
import { performance } from "node:perf_hooks";
import { perm, _p } from "../core/permutation.js";
import { xof } from "../core/sponge.js";
import { u32be } from "../util.js";

export const MIN_LOGN = 20;
export const MAX_LOGN = 22;
export const MAX_PASSES = 8;

function xorCols(a, b) {
  return [a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3], a[4] ^ b[4], a[5] ^ b[5], a[6] ^ b[6], a[7] ^ b[7]];
}

/** Derive a 32-byte key from `password` and `salt` using ROMix. */
export function deriveKey(password, salt, logn = MIN_LOGN, passes = 1) {
  const passBytes = Buffer.isBuffer(password) ? password : Buffer.from(password);
  const saltBytes = Buffer.isBuffer(salt) ? salt : Buffer.from(salt);
  if (!Number.isInteger(logn) || logn < 0 || logn > 30) throw new RangeError("logn out of range");
  if (!Number.isInteger(passes) || passes < 1) throw new RangeError("passes must be a positive integer");
  const n = 2 ** logn;
  const seed = xof(
    Buffer.concat([u32be(passBytes.length), passBytes, saltBytes, Buffer.from([logn & 255, passes & 255])]),
    64,
    5,
  );
  // Eight little-endian 64-bit columns, stored compactly as low/high pairs (16 x uint32 per state).
  // A Uint32Array of 16 * n words uses 64 bytes per state, avoiding millions of JS objects/BigInts.
  const memory = new Uint32Array(n * 16);
  let cols = new Array(8);
  for (let i = 0; i < 8; i++) cols[i] = seed.readBigUInt64LE(i * 8);
  const store = (index, columns) => {
    const base = index * 16;
    for (let c = 0; c < 8; c++) {
      const v = columns[c];
      memory[base + c * 2] = Number(v & 0xffffffffn);
      memory[base + c * 2 + 1] = Number(v >> 32n);
    }
  };
  const load = (index) => {
    const base = index * 16;
    const columns = new Array(8);
    for (let c = 0; c < 8; c++) {
      columns[c] = BigInt(memory[base + c * 2]) | (BigInt(memory[base + c * 2 + 1]) << 32n);
    }
    return columns;
  };
  for (let pass = 0; pass < passes; pass++) {
    let cur = cols;
    for (let i = 0; i < n; i++) {
      store(i, cur);
      cur = perm(cur);
    }
    for (let i = 0; i < n; i++) {
      const block = load(Number(cur[0] & BigInt(n - 1)));
      cur = perm(xorCols(cur, block));
    }
    cols = cur;
  }
  const stateBytes = Buffer.alloc(64);
  for (let i = 0; i < 8; i++) stateBytes.writeBigUInt64LE(cols[i] & 0xffffffffffffffffn, i * 8);
  return xof(Buffer.concat([stateBytes, saltBytes]), 32, 6);
}

/** Choose a KDF cost near the requested runtime for this machine. Returns [logn, passes]. */
export function calibrate(seconds = 2.0) {
  let state = [1n, 2n, 3n, 4n, 5n, 6n, 7n, 8n];
  const started = performance.now();
  for (let i = 0; i < 1000; i++) state = perm(state);
  const elapsed = (performance.now() - started) / 1000;
  const rate = 1000 / elapsed;
  const budget = Math.max(2, Math.trunc(seconds * rate));
  const logn = Math.min(MAX_LOGN, Math.max(MIN_LOGN, Math.trunc(Math.log2(budget / 2))));
  const passes = Math.min(MAX_PASSES, Math.max(1, Math.round(budget / (2 * 2 ** logn))));
  return [logn, passes];
}
