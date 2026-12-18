// Sinhala alphabet encoding, constant-time comparison, and key-string helpers.
import { randomBytes } from "node:crypto";
import { xof } from "../core/sponge.js";
import { constantTimeEqual, normalizeGroupOption } from "../util.js";

/**
 * The 64-letter Sinhala alphabet used as 6-bit symbols, in codepoint order.
 * Computed in Python via `unicodedata.category(chr(c)) == "Lo"` over
 * U+0D85..U+0DC6 plus U+0DE6..U+0DEA; hard-coded here and verified against
 * the reference package.
 */
export const ALPHABET = Object.freeze([
  "\u0D85", "\u0D86", "\u0D87", "\u0D88", "\u0D89", "\u0D8A", "\u0D8B", "\u0D8C",
  "\u0D8D", "\u0D8E", "\u0D8F", "\u0D90", "\u0D91", "\u0D92", "\u0D93", "\u0D94",
  "\u0D95", "\u0D96", "\u0D9A", "\u0D9B", "\u0D9C", "\u0D9D", "\u0D9E", "\u0D9F",
  "\u0DA0", "\u0DA1", "\u0DA2", "\u0DA3", "\u0DA4", "\u0DA5", "\u0DA6", "\u0DA7",
  "\u0DA8", "\u0DA9", "\u0DAA", "\u0DAB", "\u0DAC", "\u0DAD", "\u0DAE", "\u0DAF",
  "\u0DB0", "\u0DB1", "\u0DB3", "\u0DB4", "\u0DB5", "\u0DB6", "\u0DB7", "\u0DB8",
  "\u0DB9", "\u0DBA", "\u0DBB", "\u0DBD", "\u0DC0", "\u0DC1", "\u0DC2", "\u0DC3",
  "\u0DC4", "\u0DC5", "\u0DC6", "\u0DE6", "\u0DE7", "\u0DE8", "\u0DE9", "\u0DEA",
]);

/** Map from letter to 6-bit symbol index. */
export const _INDEX = new Map(ALPHABET.map((ch, i) => [ch, i]));

const INDEX_BMP = new Int16Array(65536).fill(-1);
for (let i = 0; i < ALPHABET.length; i++) INDEX_BMP[ALPHABET[i].charCodeAt(0)] = i;

export function symbolIndex(ch) {
  const cp = ch.codePointAt(0);
  return cp < 65536 ? INDEX_BMP[cp] : -1;
}

/** Python's str.isspace(), covering the whitespace characters used in practice. */
export function isSpace(ch) {
  return /[\s\u001c-\u001f\u0085]/u.test(ch);
}

/** Encode bytes (length must be a multiple of 3) as Sinhala letters. */
export function _toLetters(data) {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
  if (buf.length % 3 !== 0) throw new RangeError("encoded data length must be divisible by 3");
  let out = "";
  for (let i = 0; i < buf.length; i += 3) {
    const value = (buf[i] << 16) | (buf[i + 1] << 8) | buf[i + 2];
    out += ALPHABET[(value >>> 18) & 63];
    out += ALPHABET[(value >>> 12) & 63];
    out += ALPHABET[(value >>> 6) & 63];
    out += ALPHABET[value & 63];
  }
  return out;
}

/** Decode Sinhala letters back into bytes (whitespace is ignored). */
export function _fromLetters(text) {
  if (typeof text !== "string") throw new TypeError("key/ciphertext must be a string");
  const symbols = [];
  for (const ch of text) {
    if (isSpace(ch)) continue;
    const idx = symbolIndex(ch);
    if (idx < 0) throw new Error(`character outside the Sinha alphabet: ${JSON.stringify(ch)}`);
    symbols.push(idx);
  }
  if (symbols.length % 4 !== 0) throw new Error("wrong number of Sinhala letters");
  const out = Buffer.allocUnsafe((symbols.length / 4) * 3);
  let p = 0;
  for (let i = 0; i < symbols.length; i += 4) {
    const value = (symbols[i] << 18) | (symbols[i + 1] << 12) | (symbols[i + 2] << 6) | symbols[i + 3];
    out[p++] = (value >>> 16) & 255;
    out[p++] = (value >>> 8) & 255;
    out[p++] = value & 255;
  }
  return out;
}

/** Group letters with spaces every `size` characters. */
export function _group(text, size = 0) {
  if (!size || size <= 0) return text;
  const chars = Array.from(text);
  const parts = [];
  for (let i = 0; i < chars.length; i += size) parts.push(chars.slice(i, i + size).join(""));
  return parts.join(" ");
}

/** Generate a 256-bit key encoded as 44 Sinhala letters. */
export function generateKey(group = 11) {
  const size = normalizeGroupOption(group, 11);
  const key = randomBytes(32);
  return _group(_toLetters(Buffer.concat([key, xof(key, 1, 4)])), size);
}

export function _ctEq(a, b) {
  return constantTimeEqual(a, b);
}

/** Parse and verify a 44-letter Sinhala key; returns the raw 32-byte key. */
export function _parseKey(text) {
  const raw = _fromLetters(text);
  if (raw.length !== 33 || !_ctEq(raw.subarray(32), xof(raw.subarray(0, 32), 1, 4))) {
    throw new Error("invalid key (checksum mismatch)");
  }
  return raw.subarray(0, 32);
}
