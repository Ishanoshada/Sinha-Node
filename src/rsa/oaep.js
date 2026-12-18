// RSA-OAEP using the Sinha sponge as hash (domain 11) and mask function (domain 12).
import { randomBytes } from "node:crypto";
import { xof } from "../core/index.js";
import { _ctEq } from "../encoding/index.js";
import { bigIntToBytesBE, bytesToBigIntBE, modPow } from "../util.js";
import { D_LABEL, D_MASK, HLEN } from "./constants.js";

export function _xor(a, b) {
  const out = Buffer.allocUnsafe(Math.min(a.length, b.length));
  for (let i = 0; i < out.length; i++) out[i] = a[i] ^ b[i];
  return out;
}

/** EME-OAEP encode `message` into a `k`-byte block. */
export function oaepEncode(message, k, label = Buffer.alloc(0)) {
  const msg = Buffer.isBuffer(message) ? message : Buffer.from(message);
  const lbl = Buffer.isBuffer(label) ? label : Buffer.from(label);
  if (msg.length > k - 2 * HLEN - 2) throw new Error("message too long for OAEP");
  const db = Buffer.concat([
    xof(lbl, HLEN, D_LABEL),
    Buffer.alloc(k - msg.length - 2 * HLEN - 2, 0),
    Buffer.from([0x01]),
    msg,
  ]);
  const seed = randomBytes(HLEN);
  const maskedDb = _xor(db, xof(seed, db.length, D_MASK));
  const maskedSeed = _xor(seed, xof(maskedDb, HLEN, D_MASK));
  return Buffer.concat([Buffer.from([0x00]), maskedSeed, maskedDb]);
}

/** Return the message, or null. All checks are folded into one flag (no early exit). */
export function oaepDecode(block, label = Buffer.alloc(0)) {
  const lbl = Buffer.isBuffer(label) ? label : Buffer.from(label);
  if (block.length < 1 + 2 * HLEN) return null;
  const first = block[0];
  const maskedSeed = block.subarray(1, 1 + HLEN);
  const maskedDb = block.subarray(1 + HLEN);
  const seed = _xor(maskedSeed, xof(maskedDb, HLEN, D_MASK));
  const db = _xor(maskedDb, xof(seed, maskedDb.length, D_MASK));
  let ok = first === 0 && _ctEq(db.subarray(0, HLEN), xof(lbl, HLEN, D_LABEL));
  const rest = db.subarray(HLEN);
  let index = 0;
  let found = false;
  for (let i = 0; i < rest.length; i++) {
    const byte = rest[i];
    const isOne = byte === 1 && !found;
    if (isOne) index = i;
    if (isOne) found = true;
    if (!found && byte !== 0) ok = false;
  }
  ok = ok && found;
  return ok ? Buffer.from(rest.subarray(index + 1)) : null;
}

/** Textbook RSA over an OAEP block (internal; used only to wrap a session key). */
export function rsaEncryptKey(publicKey, message, label = Buffer.alloc(0)) {
  const block = oaepEncode(message, publicKey.size, label);
  return bigIntToBytesBE(modPow(bytesToBigIntBE(block), publicKey.e, publicKey.n), publicKey.size);
}

/** Inverse of `rsaEncryptKey`; returns null on any failure. */
export function rsaDecryptKey(privateKey, ciphertext, label = Buffer.alloc(0)) {
  const size = privateKey.public.size;
  const value = bytesToBigIntBE(ciphertext);
  if (ciphertext.length !== size || value >= privateKey.public.n) return null;
  const block = bigIntToBytesBE(privateKey._raw(value), size);
  return oaepDecode(block, label);
}
