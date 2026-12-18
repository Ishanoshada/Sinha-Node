// RSA key objects, key generation, and Sinhala-letter key import/export.
import { generateKeyPairSync, randomBytes, scryptSync } from "node:crypto";
import { MIN_BITS as PASSWORD_MIN_BITS, _wrap, decrypt, encrypt } from "../cipher/index.js";
import { TAG_LEN, xof } from "../core/index.js";
import { _ctEq, _fromLetters, _group, _toLetters } from "../encoding/index.js";
import { sinhaHash } from "../hashing/index.js";
import { MIN_LOGN, WeakPasswordError, estimateEntropy } from "../kdf/index.js";
import { D_KEYCHK, E, HARD_MIN_BITS, MIN_BITS, SinhaRSAError } from "./constants.js";
import { gcdBig, modInverse, modPow, bigIntToBytesBE, bytesToBigIntBE, bitLength } from "../util.js";
import { gcd, genPrime, isPrime } from "./primes.js";
import { decodeUtf8Strict, u32be } from "../util.js";

/** RSA public key (n, e). */
export class PublicKey {
  constructor(n, e = E) {
    this.n = BigInt(n);
    this.e = BigInt(e);
    this.size = Math.ceil(bitLength(this.n) / 8);
  }

  get bits() {
    return bitLength(this.n);
  }

  toString() {
    return `<SinhaRSA PublicKey ${this.bits} bits>`;
  }
}

/** RSA private key with CRT parameters. Raw operations are blinded and fault-checked. */
export class PrivateKey {
  constructor(p, q, e = E) {
    p = BigInt(p);
    q = BigInt(q);
    e = BigInt(e);
    if (p < q) {
      const t = p;
      p = q;
      q = t;
    }
    this.p = p;
    this.q = q;
    const lam = ((p - 1n) * (q - 1n)) / gcdBig(p - 1n, q - 1n);
    this.d = modInverse(e, lam);
    this.dp = this.d % (p - 1n);
    this.dq = this.d % (q - 1n);
    this.qinv = modInverse(q, p);
    this.public = new PublicKey(p * q, e);
  }

  toString() {
    return `<SinhaRSA PrivateKey ${this.public.bits} bits (secret hidden)>`;
  }

  /** Compute c^d mod n via CRT, with base blinding and a Bellcore fault check. */
  _raw(c) {
    const n = this.public.n;
    const e = this.public.e;
    let r;
    for (;;) {
      r = bytesToBigIntBE(randomBytes(this.public.size)) % n;
      if (r > 1n && gcdBig(r, n) === 1n) break;
    }
    const blinded = (c * modPow(r, e, n)) % n;
    const m1 = modPow(blinded % this.p, this.dp, this.p);
    const m2 = modPow(blinded % this.q, this.dq, this.q);
    const h = (((this.qinv * (m1 - m2)) % this.p) + this.p) % this.p;
    const m = (m2 + h * this.q) % n;
    if (modPow(m, e, n) !== blinded) {
      throw new SinhaRSAError("internal fault");
    }
    return (m * modInverse(r, n)) % n;
  }
}

function jwkToBigInt(value) {
  return bytesToBigIntBE(Buffer.from(value, "base64url"));
}

/**
 * Return [PublicKey, PrivateKey]. `bits` must be a multiple of 16.
 * Key generation delegates prime search to OpenSSL via node:crypto; prime
 * generation and Miller-Rabin helpers remain available internally.
 */
export function generateKeypair(bits = MIN_BITS, options = {}) {
  const opts = typeof options === "boolean" ? { unsafeSmall: options } : options ?? {};
  const unsafeSmall = opts.unsafeSmall ?? opts.unsafe_small ?? false;
  bits = Number(bits);
  if (!Number.isInteger(bits) || bits % 16 !== 0) throw new RangeError("bits must be a multiple of 16");
  if (bits < HARD_MIN_BITS || (bits < MIN_BITS && !unsafeSmall)) {
    throw new RangeError(
      `bits must be >= ${MIN_BITS} (unsafe_small=True allows >= ${HARD_MIN_BITS}, tests only)`,
    );
  }
  for (;;) {
    const { privateKey } = generateKeyPairSync("rsa", {
      modulusLength: bits,
      publicExponent: Number(E),
    });
    const jwk = privateKey.export({ format: "jwk" });
    const p = jwkToBigInt(jwk.p);
    const q = jwkToBigInt(jwk.q);
    if (p === q) continue;
    const priv = new PrivateKey(p, q, E);
    if (priv.public.bits !== bits) continue;
    // Guard against any surprising provider output: p/q must satisfy the same invariant as import.
    if (gcdBig(p - 1n, E) !== 1n || gcdBig(q - 1n, E) !== 1n) continue;
    return [priv.public, priv];
  }
}

// -- key text encoding: Sinhala letters, length-prefixed, with 4-byte checksum ---------------

function i2b(value) {
  value = BigInt(value);
  const raw = bigIntToBytesBE(value, Math.ceil(bitLength(value) / 8) || 1);
  const out = Buffer.alloc(2 + raw.length);
  out.writeUInt16BE(raw.length, 0);
  raw.copy(out, 2);
  return out;
}

export function _pack(tag, ...ints) {
  if (typeof tag === "string") tag = Buffer.from(tag, "ascii");
  const body = Buffer.concat([tag, ...ints.map((i) => i2b(i))]);
  const raw = Buffer.concat([u32be(body.length), body, xof(body, 4, D_KEYCHK)]);
  const pad = (3 - (raw.length % 3)) % 3;
  return pad ? Buffer.concat([raw, Buffer.alloc(pad)]) : raw;
}

export function _unpack(raw, tag) {
  if (typeof tag === "string") tag = Buffer.from(tag, "ascii");
  try {
    if (raw.length < 4) throw new Error();
    const length = raw.readUInt32BE(0);
    const body = raw.subarray(4, 4 + length);
    const check = raw.subarray(4 + length, 8 + length);
    const tail = raw.subarray(8 + length);
    if (
      check.length !== 4 ||
      tail.some((b) => b !== 0) ||
      !_ctEq(check, xof(body, 4, D_KEYCHK)) ||
      body.length < tag.length ||
      !body.subarray(0, tag.length).equals(tag)
    ) {
      throw new Error();
    }
    const ints = [];
    let i = tag.length;
    while (i < body.length) {
      if (i + 2 > body.length) throw new Error();
      const size = body.readUInt16BE(i);
      if (i + 2 + size > body.length) throw new Error();
      ints.push(bytesToBigIntBE(body.subarray(i + 2, i + 2 + size)));
      i += 2 + size;
    }
    return ints;
  } catch {
    throw new Error("Key එක වැරදියි (format/checksum)");
  }
}

/** Encode a public key as grouped Sinhala letters. */
export function exportPublic(publicKey, group = 8) {
  const g = group && typeof group === "object" ? group.group ?? 8 : group;
  return _group(_toLetters(_pack(Buffer.from("SPUB1", "ascii"), publicKey.n, publicKey.e)), g);
}

/** Parse a public key produced by `exportPublic`. */
export function importPublic(text) {
  const ints = _unpack(_fromLetters(text), Buffer.from("SPUB1", "ascii"));
  if (ints.length !== 2) throw new Error("Public key එක වැරදියි");
  const [n, e] = ints;
  const bits = bitLength(n);
  if (e !== E || bits % 16 !== 0 || bits < HARD_MIN_BITS || n % 2n === 0n) {
    throw new Error("Public key එක වැරදියි");
  }
  return new PublicKey(n, e);
}

// -- private key sealing ---------------------------------------------------------------------
//  kdf="scrypt": scrypt (OpenSSL, fast) -> Sinha duplex AEAD. Format:
//                "SKS1" | log2N (1 byte) | salt(16) | nonce(16) | AEAD(key blob) | tag(16)
//  kdf="sinha" : pure ROMix via encrypt()/decrypt() (slow at the logn >= 20 floor).

export const SCRYPT_AVAILABLE = true;
export const SEAL_TAG = Buffer.from("SKS1", "ascii");
export const SCRYPT_LOGN = 17;
export const SCRYPT_MIN_LOGN = 15;
export const SCRYPT_MAX_LOGN = 22;
const SCRYPT_R = 8;

export function _scryptKey(password, salt, logN) {
  const n = 2 ** logN;
  return scryptSync(Buffer.from(password, "utf8"), salt, 32, {
    cost: n,
    blockSize: SCRYPT_R,
    parallelization: 1,
    maxmem: 256 * n * SCRYPT_R,
  });
}

export function _resolveKdf(kdf) {
  if (kdf === "auto") return SCRYPT_AVAILABLE ? "scrypt" : "sinha";
  if (kdf !== "scrypt" && kdf !== "sinha") throw new Error("kdf must be 'auto', 'scrypt' or 'sinha'");
  if (kdf === "scrypt" && !SCRYPT_AVAILABLE) {
    throw new Error("hashlib.scrypt is not available in this Python/OpenSSL build");
  }
  return kdf;
}

export function _checkScryptLogn(logN) {
  if (!(Number.isInteger(logN) && SCRYPT_MIN_LOGN <= logN && logN <= SCRYPT_MAX_LOGN)) {
    throw new Error(`scrypt logn must be ${SCRYPT_MIN_LOGN}..${SCRYPT_MAX_LOGN}`);
  }
}

export function _sealScrypt(raw, password, logN, allowWeak = false) {
  _checkScryptLogn(logN);
  if (!allowWeak) {
    const bits = estimateEntropy(password);
    if (bits < PASSWORD_MIN_BITS) {
      throw new WeakPasswordError(
        `Password එක දුර්වලයි (≈${Math.round(bits)} bits < ${PASSWORD_MIN_BITS}). ` +
          "generate_passphrase() භාවිතා කරන්න.",
      );
    }
  }
  const head = Buffer.concat([SEAL_TAG, Buffer.from([logN & 255])]);
  const salt = randomBytes(16);
  const nonce = randomBytes(16);
  const pad = (3 - ((head.length + 32 + raw.length + TAG_LEN) % 3)) % 3;
  const padded = pad ? Buffer.concat([raw, Buffer.alloc(pad)]) : raw;
  const [ciphertext, tag] = _wrap(
    _scryptKey(password, salt, logN),
    nonce,
    Buffer.concat([head, salt, nonce]),
    padded,
    false,
  );
  return Buffer.concat([head, salt, nonce, ciphertext, tag]);
}

export function _unsealScrypt(blob, password) {
  if (blob.length < 5 + 32 + TAG_LEN + 3) throw new Error("Private key එක වැරදියි");
  const head = blob.subarray(0, 5);
  const salt = blob.subarray(5, 21);
  const nonce = blob.subarray(21, 37);
  const ciphertext = blob.subarray(37, blob.length - TAG_LEN);
  const tag = blob.subarray(blob.length - TAG_LEN);
  const logN = head[4];
  _checkScryptLogn(logN);
  const [plain, expected] = _wrap(
    _scryptKey(password, salt, logN),
    nonce,
    Buffer.concat([head, salt, nonce]),
    ciphertext,
    true,
  );
  if (!_ctEq(tag, expected)) {
    throw new Error("Decryption fail - password වැරදියි හෝ key file වෙනස් කර ඇත");
  }
  return plain;
}

function keyOpt(options, camel, snake, fallback) {
  if (options == null) return fallback;
  if (camel in options && options[camel] !== undefined) return options[camel];
  if (snake in options && options[snake] !== undefined) return options[snake];
  return fallback;
}

/** Encode a private key; with `password` it is sealed. */
export function exportPrivate(privateKey, password = null, options = {}) {
  const opts = options ?? {};
  const group = keyOpt(opts, "group", "group", 8);
  const kdf = keyOpt(opts, "kdf", "kdf", "auto");
  const scryptLogn = keyOpt(opts, "scryptLogn", "scrypt_logn", SCRYPT_LOGN);
  const logn = keyOpt(opts, "logn", "logn", MIN_LOGN);
  const passes = keyOpt(opts, "passes", "passes", 1);
  const allowWeak = keyOpt(opts, "allowWeak", "allow_weak", false);
  const unsafeLowCost = keyOpt(opts, "unsafeLowCost", "unsafe_low_cost", false);
  const raw = _pack(Buffer.from("SPRV1", "ascii"), privateKey.p, privateKey.q);
  if (password === null || password === undefined) return _group(_toLetters(raw), group);
  if (_resolveKdf(kdf) === "scrypt") {
    return _group(_toLetters(_sealScrypt(raw, password, scryptLogn, allowWeak)), group);
  }
  return encrypt(raw, password, {
    logn,
    passes,
    group,
    allowWeak,
    unsafeLowCost,
  });
}

/** Parse a private key produced by `exportPrivate`. */
export function importPrivate(text, password = null, options = {}) {
  const opts = options ?? {};
  const kdf = keyOpt(opts, "kdf", "kdf", "auto");
  const logn = keyOpt(opts, "logn", "logn", MIN_LOGN);
  const passes = keyOpt(opts, "passes", "passes", 1);
  const unsafeLowCost = keyOpt(opts, "unsafeLowCost", "unsafe_low_cost", false);
  if (kdf !== "auto" && kdf !== "scrypt" && kdf !== "sinha") {
    throw new Error("kdf must be 'auto', 'scrypt' or 'sinha'");
  }
  const blob = _fromLetters(text);
  const sealed = blob.length >= 4 && blob.subarray(0, 4).equals(SEAL_TAG);
  let raw;
  if (password === null || password === undefined) {
    if (sealed) throw new Error("Private key එක password-protected (password දෙන්න)");
    raw = blob;
  } else if (kdf === "scrypt" || (kdf === "auto" && sealed)) {
    raw = _unsealScrypt(blob, password);
  } else {
    if (kdf === "auto") {
      try {
        _unpack(blob, Buffer.from("SPRV1", "ascii"));
      } catch {
        throw new Error(
          "scrypt-sealed key එකක් නොවේ (header වැරදියි / file වෙනස් වී ඇත). " +
            "Sinha ROMix වලින් seal කළ key එකක් නම් kdf='sinha' (--kdf sinha) සහ " +
            "එම logn/passes දෙන්න.",
        );
      }
      throw new Error("Key file එක password-protected නොවේ (-p ඉවත් කරන්න)");
    }
    raw = decrypt(text, password, { logn, passes, asStr: false, unsafeLowCost });
  }
  const ints = _unpack(raw, Buffer.from("SPRV1", "ascii"));
  if (ints.length !== 2) throw new Error("Private key එක වැරදියි");
  const [p, q] = ints;
  const bits = bitLength(p * q);
  if (
    p === q ||
    bits % 16 !== 0 ||
    bits < HARD_MIN_BITS ||
    gcd(p - 1n, E) !== 1n ||
    gcd(q - 1n, E) !== 1n ||
    !(isPrime(p, 8) && isPrime(q, 8))
  ) {
    throw new Error("Private key එක වැරදියි");
  }
  return new PrivateKey(p, q, E);
}

/** Short Sinhala fingerprint of a public key; compare out-of-band to authenticate it. */
export function keyFingerprint(publicKey, letters = 16, group = 4) {
  if (letters && typeof letters === "object") {
    group = letters.group ?? 4;
    letters = letters.letters ?? 16;
  }
  return _group(
    sinhaHash(_pack(Buffer.from("SPUB1", "ascii"), publicKey.n, publicKey.e), letters),
    group,
  );
}

export { genPrime, isPrime, gcd, decodeUtf8Strict };
