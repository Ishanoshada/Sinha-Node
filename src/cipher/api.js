// Public authenticated encryption functions and SinhaCipher class.
import { randomBytes } from "node:crypto";
import { TAG_LEN } from "../core/constants.js";
import { _ctEq, _fromLetters, _group, _toLetters } from "../encoding/index.js";
import { MIN_LOGN } from "../kdf/index.js";
import { MIN_PAYLOAD, _ad, _checkCost, _payloadLen, _secret, _wrap } from "./aead.js";
import { decodeUtf8Strict, u32be } from "../util.js";

function opt(options, camel, snake, fallback) {
  if (options == null) return fallback;
  if (camel in options && options[camel] !== undefined) return options[camel];
  if (snake in options && options[snake] !== undefined) return options[snake];
  return fallback;
}

function normalizeSecretArgs(password, options) {
  // Also accept encrypt(data, { password, key, ... }) for ergonomic JS usage.
  if (password !== null && typeof password === "object" && !ArrayBuffer.isView(password)) {
    return { password: password.password ?? null, options: password };
  }
  return { password: password ?? null, options: options ?? {} };
}

/**
 * Encrypt text or bytes, returning a grouped Sinhala-letter ciphertext.
 * @param {string|Uint8Array|Buffer} plaintext
 * @param {string|null} [password]
 * @param {object} [options]
 */
export function encrypt(plaintext, password = null, options = {}) {
  const args = normalizeSecretArgs(password, options);
  password = args.password;
  options = args.options;
  const key = opt(options, "key", "key", null);
  const logn = opt(options, "logn", "logn", MIN_LOGN);
  const passes = opt(options, "passes", "passes", 1);
  const group = opt(options, "group", "group", 8);
  const allowWeak = opt(options, "allowWeak", "allow_weak", false);
  const unsafeLowCost = opt(options, "unsafeLowCost", "unsafe_low_cost", false);
  _checkCost(password, logn, passes, unsafeLowCost);
  const data = typeof plaintext === "string" ? Buffer.from(plaintext, "utf8") : Buffer.from(plaintext);
  const salt = randomBytes(16);
  const nonce = randomBytes(16);
  const secret = _secret(password, key, salt, logn, passes, true, allowWeak);
  const header = u32be(data.length);
  const payload = Buffer.alloc(_payloadLen(data.length), 0);
  header.copy(payload, 0);
  data.copy(payload, 4);
  const [ciphertext, tag] = _wrap(secret, nonce, _ad(password, key, logn, passes, salt, nonce), payload, false);
  return _group(_toLetters(Buffer.concat([salt, nonce, ciphertext, tag])), group);
}

/**
 * Authenticate and decrypt a Sinhala-letter ciphertext.
 * Returns a UTF-8 string by default; pass `{ asStr: false }` for a Buffer.
 */
export function decrypt(text, password = null, options = {}) {
  const args = normalizeSecretArgs(password, options);
  password = args.password;
  options = args.options;
  const key = opt(options, "key", "key", null);
  const logn = opt(options, "logn", "logn", MIN_LOGN);
  const passes = opt(options, "passes", "passes", 1);
  const asStr = opt(options, "asStr", "as_str", true);
  const unsafeLowCost = opt(options, "unsafeLowCost", "unsafe_low_cost", false);
  _checkCost(password, logn, passes, unsafeLowCost);
  const raw = _fromLetters(text);
  if (raw.length < 48 + MIN_PAYLOAD) {
    throw new Error("Sinha ciphertext එකක් නොවේ (දිග)");
  }
  const salt = raw.subarray(0, 16);
  const nonce = raw.subarray(16, 32);
  const ciphertext = raw.subarray(32, raw.length - TAG_LEN);
  const tag = raw.subarray(raw.length - TAG_LEN);
  const secret = _secret(password, key, salt, logn, passes, false, true);
  const [payload, expectedTag] = _wrap(
    secret,
    nonce,
    _ad(password, key, logn, passes, salt, nonce),
    ciphertext,
    true,
  );
  if (!_ctEq(tag, expectedTag)) {
    throw new Error("Decryption fail - password/key/cost වැරදියි හෝ data වෙනස් කර ඇත");
  }
  const size = payload.readUInt32BE(0);
  if (
    4 + size > payload.length ||
    payload.subarray(4 + size).some((b) => b !== 0) ||
    raw.length !== 48 + _payloadLen(size)
  ) {
    throw new Error("Decryption fail - payload format වැරදියි");
  }
  const plaintext = payload.subarray(4, 4 + size);
  return asStr ? decodeUtf8Strict(plaintext) : Buffer.from(plaintext);
}

/** Convenience object that reuses the same password/key configuration. */
export class SinhaCipher {
  constructor(password = null, options = {}) {
    const args = normalizeSecretArgs(password, options);
    const pw = args.password;
    const opts = args.options;
    this.password = pw;
    this.key = opt(opts, "key", "key", null);
    this.logn = opt(opts, "logn", "logn", MIN_LOGN);
    this.passes = opt(opts, "passes", "passes", 1);
    this.allowWeak = opt(opts, "allowWeak", "allow_weak", false);
    this.unsafeLowCost = opt(opts, "unsafeLowCost", "unsafe_low_cost", false);
  }

  encrypt(plaintext, options = {}) {
    const group = opt(options, "group", "group", 8);
    return encrypt(plaintext, this.password, {
      key: this.key,
      logn: this.logn,
      passes: this.passes,
      group,
      allowWeak: this.allowWeak,
      unsafeLowCost: this.unsafeLowCost,
    });
  }

  decrypt(ciphertext, options = {}) {
    const asStr = opt(options, "asStr", "as_str", true);
    return decrypt(ciphertext, this.password, {
      key: this.key,
      logn: this.logn,
      passes: this.passes,
      asStr,
      unsafeLowCost: this.unsafeLowCost,
    });
  }
}
