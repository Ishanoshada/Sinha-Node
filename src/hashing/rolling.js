// Non-cryptographic universal polynomial rolling hash mod (2^61 - 1).
import { randomBytes } from "node:crypto";
import { M64, xof } from "../core/index.js";
import { toBytes } from "../util.js";

export const DOM_ROLL = 10;
export const P61 = (1n << 61n) - 1n;
const A64 = 0x9e3779b97f4a7c15n;

function bytesToBigIntBE(buf) {
  return buf.length === 0 ? 0n : BigInt("0x" + Buffer.from(buf).toString("hex"));
}

function mod(value, modulus) {
  const r = value % modulus;
  return r < 0n ? r + modulus : r;
}

/** Non-cryptographic polynomial hash for hash tables and text search. */
export class SinhaRoll {
  constructor(seed = null, options = {}) {
    const opts = typeof options === "boolean" ? { normalize: options } : options ?? {};
    const raw = seed === null || seed === undefined ? randomBytes(16) : toBytes(seed, false);
    this.base = (bytesToBigIntBE(xof(raw, 8, DOM_ROLL)) % (P61 - 1024n)) + 512n;
    this._norm = opts.normalize ?? true;
  }

  _vals(value) {
    if (typeof value === "string") {
      const text = this._norm ? value.normalize("NFC") : value;
      return Array.from(text, (ch) => BigInt(ch.codePointAt(0) + 1));
    }
    const buf = toBytes(value, this._norm);
    return Array.from(buf, (b) => BigInt(b + 1));
  }

  /** Hash a string or bytes-like value to an integer in [0, 2^61 - 2] (BigInt). */
  hash(value) {
    let result = 0n;
    for (const item of this._vals(value)) {
      result = (result * this.base + item) % P61;
    }
    return result;
  }

  static bucketOf(value, count) {
    if (!Number.isInteger(count) || count <= 0) throw new RangeError("count must be a positive integer");
    const scaled = (BigInt(value) * A64) & M64;
    return Number((scaled * BigInt(count)) >> 64n);
  }

  bucket(value, count) {
    return SinhaRoll.bucketOf(this.hash(value), count);
  }

  /** Return every (possibly overlapping) index where `pattern` occurs in `text`. */
  findAll(text, pattern) {
    if (typeof text !== "string" || typeof pattern !== "string") throw new TypeError("text and pattern must be strings");
    const textValues = Array.from(text, (ch) => BigInt(ch.codePointAt(0) + 1));
    const patternValues = Array.from(pattern, (ch) => BigInt(ch.codePointAt(0) + 1));
    const textSize = textValues.length;
    const patternSize = patternValues.length;
    if (patternSize === 0 || patternSize > textSize) return [];
    let patternHash = 0n;
    let windowHash = 0n;
    for (let i = 0; i < patternSize; i++) {
      patternHash = (patternHash * this.base + patternValues[i]) % P61;
      windowHash = (windowHash * this.base + textValues[i]) % P61;
    }
    let leading = 1n;
    let b = this.base % P61;
    let e = BigInt(patternSize - 1);
    while (e > 0n) {
      if (e & 1n) leading = (leading * b) % P61;
      b = (b * b) % P61;
      e >>= 1n;
    }
    const hits = [];
    for (let i = 0; i <= textSize - patternSize; i++) {
      if (windowHash === patternHash) {
        let match = true;
        for (let j = 0; j < patternSize; j++) {
          if (textValues[i + j] !== patternValues[j]) {
            match = false;
            break;
          }
        }
        if (match) hits.push(i);
      }
      if (i + patternSize < textSize) {
        windowHash = mod((windowHash - textValues[i] * leading) * this.base + textValues[i + patternSize], P61);
      }
    }
    return hits;
  }
}
