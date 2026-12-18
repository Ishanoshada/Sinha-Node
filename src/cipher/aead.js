// Duplex AEAD wrap, Padme length bucketing, and key/password secret helpers.
import { RATE, TAG_LEN } from "../core/constants.js";
import { _p } from "../core/permutation.js";
import { xof } from "../core/sponge.js";
import { _parseKey } from "../encoding/codec.js";
import { MAX_LOGN, MAX_PASSES, MIN_LOGN, WeakPasswordError, deriveKey, estimateEntropy } from "../kdf/index.js";

export const LABEL = Buffer.from("SINHA3.1", "ascii");
export const MIN_BITS = 64;
export const MIN_PAYLOAD = 64;
export const _IV = Buffer.from("SINHA-WRAP-v2\x00\x00\x00", "ascii");

function xorInto(state, offset, data) {
  for (let i = 0; i < data.length; i++) state[offset + i] ^= data[i];
}

/**
 * Duplex AEAD wrap. Returns [outputBytes, tag] where tag is 16 bytes.
 * When decrypt is true, `data` is ciphertext and outputBytes is plaintext.
 */
export function _wrap(key, nonce, ad, data, decrypt = false) {
  const state = new Uint8Array(64);
  state.set(nonce, 0);
  state.set(key, 16);
  state.set(_IV, 48);
  _p(state);
  xorInto(state, 32, key);

  const adPadded = Buffer.concat([ad, Buffer.from([0x80])]);
  const adPad = (RATE - (adPadded.length % RATE)) % RATE;
  const adFull = adPad ? Buffer.concat([adPadded, Buffer.alloc(adPad)]) : adPadded;
  for (let i = 0; i < adFull.length; i += RATE) {
    for (let j = 0; j < RATE; j++) state[j] ^= adFull[i + j];
    _p(state);
  }
  state[63] ^= 1;

  const out = Buffer.alloc(data.length);
  const full = data.length - (data.length % RATE);
  for (let i = 0; i < full; i += RATE) {
    for (let j = 0; j < RATE; j++) {
      const block = data[i + j];
      const encrypted = block ^ state[j];
      out[i + j] = encrypted;
      state[j] = decrypt ? block : encrypted;
    }
    _p(state);
  }
  const size = data.length - full;
  for (let j = 0; j < size; j++) {
    const block = data[full + j];
    const encrypted = block ^ state[j];
    out[full + j] = encrypted;
    state[j] = decrypt ? block : encrypted;
  }
  state[size] ^= 0x80;
  xorInto(state, 16, key);
  _p(state);
  const tag = Buffer.alloc(TAG_LEN);
  for (let i = 0; i < TAG_LEN; i++) tag[i] = state[48 + i] ^ key[16 + i];
  return [out, tag];
}

/** Padme length bucketing. */
export function _padme(length) {
  if (length < 2) return length;
  const L = BigInt(length);
  const exponent = BigInt(L.toString(2).length - 1);
  const significant = exponent === 0n ? 0n : BigInt(exponent.toString(2).length);
  const mask = (1n << (exponent - significant)) - 1n;
  return Number((L + mask) & ~mask);
}

export function _payloadLen(plaintextLength) {
  const payload = Math.max(MIN_PAYLOAD, _padme(4 + plaintextLength));
  return payload + ((3 - (payload % 3)) % 3);
}

export function _checkCost(password, logn, passes, unsafeLowCost = false) {
  if (password === null || password === undefined) return;
  const minimum = unsafeLowCost ? 8 : MIN_LOGN;
  if (!(minimum <= logn && logn <= MAX_LOGN && 1 <= passes && passes <= MAX_PASSES)) {
    throw new RangeError(
      `KDF cost පරාසයෙන් පිටත: logn ${minimum}..${MAX_LOGN}, passes 1..${MAX_PASSES} ` +
        "(floor සඳහා unsafe_low_cost=True tests වලට පමණි)",
    );
  }
}

export function _secret(password, key, salt, logn, passes, enforce = true, allowWeak = false) {
  const hasPassword = password !== null && password !== undefined;
  const hasKey = key !== null && key !== undefined;
  if (!hasPassword && !hasKey) {
    throw new Error("password හෝ key (හෝ දෙකම) දෙන්න");
  }
  const keyfile = hasKey ? _parseKey(key) : null;
  if (!hasPassword) return keyfile;
  if (keyfile === null && enforce && !allowWeak) {
    const bits = estimateEntropy(password);
    if (bits < MIN_BITS) {
      throw new WeakPasswordError(
        `Password එක දුර්වලයි (≈${Math.round(bits)} bits < ${MIN_BITS}). ` +
          "generate_passphrase() හෝ key mode / dual mode (key= ද දෙන්න).",
      );
    }
  }
  const derived = deriveKey(Buffer.from(password, "utf8"), salt, logn, passes);
  if (keyfile === null) return derived;
  return xof(Buffer.concat([derived, keyfile]), 32, 7);
}

export function _ad(password, key, logn, passes, salt, nonce) {
  const mode = (password !== null && password !== undefined ? 1 : 0) + (key !== null && key !== undefined ? 2 : 0);
  const hasPassword = password !== null && password !== undefined;
  const costLog = hasPassword ? logn : 0;
  const costPasses = hasPassword ? passes : 0;
  return Buffer.concat([
    LABEL,
    Buffer.from([mode, costLog & 255, costPasses & 255]),
    salt,
    nonce,
  ]);
}
