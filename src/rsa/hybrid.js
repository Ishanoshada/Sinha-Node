// Hybrid public-key encryption: RSA-OAEP(session key) || nonce || Sinha AEAD || tag.
import { randomBytes } from "node:crypto";
import { MIN_PAYLOAD, _padme, _wrap } from "../cipher/index.js";
import { TAG_LEN } from "../core/index.js";
import { _ctEq, _fromLetters, _group, _toLetters } from "../encoding/index.js";
import { decodeUtf8Strict, u32be } from "../util.js";
import { SinhaRSAError, WIRE } from "./constants.js";
import { rsaDecryptKey, rsaEncryptKey } from "./oaep.js";

export function _pkPayloadLen(plaintextLength, keySize) {
  const payload = Math.max(MIN_PAYLOAD, _padme(4 + plaintextLength));
  return payload + ((3 - ((keySize + 16 + payload + TAG_LEN) % 3)) % 3);
}

/** Encrypt text/bytes to `publicKey`; only the matching private key can decrypt. */
export function encryptPk(plaintext, publicKey, options = {}) {
  const group = typeof options === "number" ? options : options?.group ?? 8;
  const data = typeof plaintext === "string" ? Buffer.from(plaintext, "utf8") : Buffer.from(plaintext);
  const sessionKey = randomBytes(32);
  const nonce = randomBytes(16);
  const wrapped = rsaEncryptKey(publicKey, sessionKey, WIRE);
  const payload = Buffer.alloc(_pkPayloadLen(data.length, publicKey.size), 0);
  u32be(data.length).copy(payload, 0);
  data.copy(payload, 4);
  const [ciphertext, tag] = _wrap(
    sessionKey,
    nonce,
    Buffer.concat([WIRE, wrapped, nonce]),
    payload,
    false,
  );
  return _group(_toLetters(Buffer.concat([wrapped, nonce, ciphertext, tag])), group);
}

/** Authenticate and decrypt; every failure raises the same SinhaRSAError. */
export function decryptPk(text, privateKey, options = {}) {
  const opts = typeof options === "boolean" ? { asStr: options } : options ?? {};
  const asStr = opts.asStr ?? opts.as_str ?? true;
  const size = privateKey.public.size;
  let raw;
  try {
    raw = _fromLetters(text);
  } catch {
    throw new SinhaRSAError("Decryption fail");
  }
  if (raw.length < size + 16 + MIN_PAYLOAD + TAG_LEN) throw new SinhaRSAError("Decryption fail");
  const wrapped = raw.subarray(0, size);
  const nonce = raw.subarray(size, size + 16);
  const ciphertext = raw.subarray(size + 16, raw.length - TAG_LEN);
  const tag = raw.subarray(raw.length - TAG_LEN);
  let sessionKey = rsaDecryptKey(privateKey, wrapped, WIRE);
  let bad = sessionKey === null || sessionKey.length !== 32;
  if (bad) sessionKey = randomBytes(32); // same failure path as a bad tag
  const [payload, expected] = _wrap(
    sessionKey,
    nonce,
    Buffer.concat([WIRE, wrapped, nonce]),
    ciphertext,
    true,
  );
  if (bad || !_ctEq(tag, expected)) throw new SinhaRSAError("Decryption fail");
  const length = payload.readUInt32BE(0);
  if (
    4 + length > payload.length ||
    payload.subarray(4 + length).some((b) => b !== 0) ||
    raw.length !== size + 16 + _pkPayloadLen(length, size) + TAG_LEN
  ) {
    throw new SinhaRSAError("Decryption fail");
  }
  const plaintext = payload.subarray(4, 4 + length);
  return asStr ? decodeUtf8Strict(plaintext) : Buffer.from(plaintext);
}
