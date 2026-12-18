// Shared low-level helpers. Zero external dependencies: Node built-ins only.
import { randomBytes, timingSafeEqual } from "node:crypto";

export const EMPTY = Buffer.alloc(0);

export function randomBytesBuffer(length) {
  return randomBytes(length);
}

export function hasOwn(obj, key) {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

export function isPlainObject(value) {
  if (value === null || typeof value !== "object") return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/** True for Buffer, Uint8Array, other typed arrays, DataView, or ArrayBuffer. */
export function isBytesLike(value) {
  return Buffer.isBuffer(value) || value instanceof ArrayBuffer || ArrayBuffer.isView(value);
}

/**
 * Convert text/bytes-like input to a Buffer. Strings are UTF-8 encoded and,
 * unless normalize is false, NFC-normalized (mirrors the Python reference).
 */
export function toBytes(data, normalize = true) {
  if (typeof data === "string") {
    return Buffer.from(normalize ? data.normalize("NFC") : data, "utf8");
  }
  if (Buffer.isBuffer(data)) return data;
  if (data instanceof ArrayBuffer) return Buffer.from(data);
  if (ArrayBuffer.isView(data)) {
    return Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  }
  throw new TypeError("expected a string, Buffer, TypedArray, DataView or ArrayBuffer");
}

/** Always return an independent Buffer copy. */
export function copyBytes(data, normalize = true) {
  return Buffer.from(toBytes(data, normalize));
}

export function concatBytes(...parts) {
  const buffers = parts.map((p) => (Buffer.isBuffer(p) ? p : Buffer.from(p)));
  return Buffer.concat(buffers);
}

export function xorBytes(a, b) {
  const out = Buffer.allocUnsafe(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
  return out;
}

export function u32be(value) {
  const out = Buffer.allocUnsafe(4);
  out.writeUInt32BE(value >>> 0, 0);
  return out;
}

export function readU32be(buf, offset = 0) {
  return buf.readUInt32BE(offset);
}

/** Constant-time comparison for byte sequences (length mismatch returns false). */
export function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  if (a.length === 0) return true;
  return timingSafeEqual(a, b);
}

/** Constant-time comparison for strings (UTF-8 bytes). */
export function constantTimeEqualStrings(a, b) {
  return constantTimeEqual(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

export function allZero(buf, start = 0, end = buf.length) {
  for (let i = start; i < end; i++) if (buf[i] !== 0) return false;
  return true;
}

export function decodeUtf8Strict(buf) {
  return new TextDecoder("utf-8", { fatal: true }).decode(buf);
}

// ---------------------------------------------------------------------------
// BigInt helpers (RSA, rolling hash)
// ---------------------------------------------------------------------------

export function gcdBig(a, b) {
  a = a < 0n ? -a : a;
  b = b < 0n ? -b : b;
  while (b) {
    const t = a % b;
    a = b;
    b = t;
  }
  return a;
}

export function modPow(base, exponent, modulus) {
  if (modulus <= 0n) throw new RangeError("modulus must be positive");
  if (exponent < 0n) throw new RangeError("negative exponent");
  let result = 1n % modulus;
  let b = ((base % modulus) + modulus) % modulus;
  let e = exponent;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % modulus;
    e >>= 1n;
    if (e > 0n) b = (b * b) % modulus;
  }
  return result;
}

/** Modular inverse of a modulo m (positive m), via the extended Euclidean algorithm. */
export function modInverse(a, m) {
  if (m <= 0n) throw new RangeError("modulus must be positive");
  let oldR = ((a % m) + m) % m;
  let r = m;
  let oldS = 1n;
  let s = 0n;
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }
  if (oldR !== 1n) throw new RangeError("inverse does not exist");
  return ((oldS % m) + m) % m;
}

export function bitLength(value) {
  if (value < 0n) value = -value;
  return value === 0n ? 0 : value.toString(2).length;
}

export function bytesToBigIntBE(buf) {
  return buf.length === 0 ? 0n : BigInt("0x" + Buffer.from(buf).toString("hex"));
}

export function bigIntToBytesBE(value, length = null) {
  if (value < 0n) throw new RangeError("negative BigInt");
  if (value === 0n) return Buffer.alloc(length ?? 1, 0);
  let hex = value.toString(16);
  if (hex.length & 1) hex = "0" + hex;
  let buf = Buffer.from(hex, "hex");
  if (length !== null) {
    if (buf.length > length) throw new RangeError("integer too large for requested length");
    if (buf.length < length) {
      buf = Buffer.concat([Buffer.alloc(length - buf.length, 0), buf]);
    }
  }
  return buf;
}

export function normalizeGroupOption(value, fallback = 0) {
  if (value === undefined || value === null) return fallback;
  if (typeof value === "number") return value;
  if (typeof value === "object" && typeof value.group === "number") return value.group;
  return fallback;
}

export function normalizeLettersOption(value, fallback) {
  if (value === undefined || value === null) return fallback;
  if (typeof value === "number") return value;
  if (typeof value === "object" && typeof value.letters === "number") return value.letters;
  return fallback;
}

/** Random integer in [0, n) using unbiased rejection sampling on bytes. */
export function randomBelow(n) {
  if (!Number.isInteger(n) || n <= 0 || n > 256) {
    throw new RangeError("randomBelow expects 1 <= n <= 256");
  }
  if (n === 256) return randomBytes(1)[0];
  const limit = 256 - (256 % n);
  for (;;) {
    const byte = randomBytes(1)[0];
    if (byte < limit) return byte % n;
  }
}
