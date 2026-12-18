// RSA-PSS signatures using the Sinha sponge (hash dom 13, H dom 14, mask dom 12).
import { randomBytes } from "node:crypto";
import { xof } from "../core/index.js";
import { _ctEq, _fromLetters, _group, _toLetters } from "../encoding/index.js";
import { bigIntToBytesBE, bytesToBigIntBE, modPow } from "../util.js";
import { D_MASK, D_MSG, D_PSS, HLEN, SALT_LEN } from "./constants.js";
import { _xor } from "./oaep.js";

function messageHash(message) {
  const data = typeof message === "string" ? Buffer.from(message, "utf8") : Buffer.from(message);
  return xof(data, HLEN, D_MSG);
}

/** Sign `message` (text or bytes); returns the signature as Sinhala letters. */
export function sign(message, privateKey, options = {}) {
  const group = typeof options === "number" ? options : options?.group ?? 8;
  const pub = privateKey.public;
  const emLen = pub.size;
  const salt = randomBytes(SALT_LEN);
  const h = xof(Buffer.concat([Buffer.alloc(8, 0), messageHash(message), salt]), HLEN, D_PSS);
  const db = Buffer.concat([
    Buffer.alloc(emLen - SALT_LEN - HLEN - 2, 0),
    Buffer.from([0x01]),
    salt,
  ]);
  const masked = Buffer.from(_xor(db, xof(h, db.length, D_MASK)));
  masked[0] &= 0x7f; // emBits = bits - 1
  const block = Buffer.concat([masked, h, Buffer.from([0xbc])]);
  const sig = bigIntToBytesBE(privateKey._raw(bytesToBigIntBE(block)), pub.size);
  const pad = (3 - (sig.length % 3)) % 3;
  return _group(_toLetters(pad ? Buffer.concat([sig, Buffer.alloc(pad)]) : sig), group);
}

/** Return true / false; never throws on malformed input. */
export function verify(message, signature, publicKey) {
  try {
    if (typeof signature !== "string") return false;
    const raw = _fromLetters(signature);
    const k = publicKey.size;
    const expectedLen = k + ((3 - (k % 3)) % 3);
    if (raw.length !== expectedLen) return false;
    for (let i = k; i < raw.length; i++) if (raw[i] !== 0) return false;
    const value = bytesToBigIntBE(raw.subarray(0, k));
    if (value >= publicKey.n) return false;
    const block = bigIntToBytesBE(modPow(value, publicKey.e, publicKey.n), k);
    if (block[block.length - 1] !== 0xbc || (block[0] & 0x80) !== 0) return false;
    const masked = block.subarray(0, k - HLEN - 1);
    const h = block.subarray(k - HLEN - 1, k - 1);
    const db = Buffer.from(_xor(masked, xof(h, masked.length, D_MASK)));
    db[0] &= 0x7f;
    const zeros = k - SALT_LEN - HLEN - 2;
    for (let i = 0; i < zeros; i++) if (db[i] !== 0) return false;
    if (db[zeros] !== 1) return false;
    const salt = Buffer.from(db.subarray(zeros + 1));
    return _ctEq(h, xof(Buffer.concat([Buffer.alloc(8, 0), messageHash(message), salt]), HLEN, D_PSS));
  } catch {
    return false;
  }
}
