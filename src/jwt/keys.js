// Key objects and key rings (rotation) for Sinhala-JWT.
import { randomBytes, timingSafeEqual } from "node:crypto";
import { xof } from "../core/index.js";
import {
  _group,
  _parseKey,
  _toLetters,
  generateKey as generateTextKey,
} from "../encoding/index.js";
import { DOM_MAC, SinhaHash, sinhaHash } from "../hashing/index.js";
import { MIN_LOGN, deriveKey } from "../kdf/index.js";
import { InvalidKeyError, UnknownKeyIdError } from "./errors.js";
import { constantTimeEqual, isBytesLike, isPlainObject, u32be } from "../util.js";

export const DOM_JWT_MAC = 16;
export const DOM_JWT_ENC = 17;
export const DOM_JWT_EXPAND = 18;
export const DOM_JWT_KID = 19;
export const DOM_JWT_DERIVE = 20;
export const MIN_RAW_KEY = 32;

function distinctByteCount(buf) {
  const seen = new Set();
  for (const b of buf) seen.add(b);
  return seen.size;
}

function pyRepr(value) {
  if (value === null || value === undefined) return "None";
  if (typeof value === "string") return `'${value.replace(/\\/g, "\\\\").replace(/'/g, "\\'")}'`;
  return String(value);
}

/** One master secret plus an optional public key id (`kid`). */
export class SinhaKey {
  constructor(master, kid = null) {
    if (kid === undefined) kid = null;
    if (!(master instanceof Uint8Array)) {
      throw new InvalidKeyError("master secret must be exactly 32 bytes");
    }
    const raw = Buffer.from(master);
    if (raw.length !== 32) throw new InvalidKeyError("master secret must be exactly 32 bytes");
    if (kid !== null && (typeof kid !== "string" || !kid || kid.includes(".") || [...kid].length > 64)) {
      throw new InvalidKeyError("kid must be a non-empty string without '.', max 64 chars");
    }
    if (distinctByteCount(raw) < 8) throw new InvalidKeyError("key material has far too little entropy");
    this._master = Buffer.from(raw);
    this.kid = kid;
    this._mac = null;
    this._enc = null;
    this._prefix = new Map();
  }

  static generate(kid = null) {
    return new SinhaKey(randomBytes(32), kid);
  }

  static fromSinhaKey(text, kid = null) {
    try {
      return new SinhaKey(_parseKey(text), kid);
    } catch (err) {
      if (err instanceof InvalidKeyError) throw err;
      throw new InvalidKeyError(err.message);
    }
  }

  static from_sinha_key(text, kid = null) {
    return SinhaKey.fromSinhaKey(text, kid);
  }

  static fromBytes(raw, kid = null) {
    if (!isBytesLike(raw)) throw new InvalidKeyError("raw key material must be bytes");
    const buf = Buffer.from(raw);
    if (buf.length < MIN_RAW_KEY) throw new InvalidKeyError(`raw key material must be at least ${MIN_RAW_KEY} bytes`);
    if (distinctByteCount(buf) < 8) throw new InvalidKeyError("key material has far too little entropy");
    return new SinhaKey(buf.length === 32 ? buf : xof(buf, 32, DOM_JWT_EXPAND), kid);
  }

  static from_bytes(raw, kid = null) {
    return SinhaKey.fromBytes(raw, kid);
  }

  static fromPassword(password, salt, options = {}) {
    const opts = options ?? {};
    const logn = opts.logn ?? MIN_LOGN;
    const passes = opts.passes ?? 1;
    const kid = opts.kid ?? null;
    const unsafeLowCost = opts.unsafeLowCost ?? opts.unsafe_low_cost ?? false;
    if (!isBytesLike(salt) || Buffer.from(salt).length < 16) {
      throw new InvalidKeyError("salt must be at least 16 bytes");
    }
    if (logn < (unsafeLowCost ? 8 : MIN_LOGN)) {
      throw new InvalidKeyError(
        `KDF cost logn=${logn} is below the safe minimum ${MIN_LOGN} ` +
          "(unsafe_low_cost=True is for tests only)",
      );
    }
    return new SinhaKey(deriveKey(Buffer.from(password, "utf8"), Buffer.from(salt), logn, passes), kid);
  }

  static from_password(password, salt, options = {}) {
    return SinhaKey.fromPassword(password, salt, options);
  }

  /** Application-bound sub-key (tokens under one context never verify under another). */
  derive(context, kid = null) {
    const ctx = typeof context === "string" ? Buffer.from(context, "utf8") : Buffer.from(context);
    if (!ctx.length) throw new InvalidKeyError("context must not be empty");
    return new SinhaKey(xof(Buffer.concat([u32be(ctx.length), ctx, this._master]), 32, DOM_JWT_DERIVE), kid);
  }

  get macKey() {
    if (this._mac === null) this._mac = xof(this._master, 32, DOM_JWT_MAC);
    return this._mac;
  }

  get mac_key() {
    return this.macKey;
  }

  /** Keyed sponge-MAC state with `label` already absorbed (cached; copy() it). */
  macPrefix(label) {
    const labelBuf = Buffer.isBuffer(label) ? label : Buffer.from(label);
    const key = labelBuf.toString("hex");
    let base = this._prefix.get(key);
    if (base === undefined) {
      base = new SinhaHash(Buffer.concat([u32be(this.macKey.length), this.macKey]), {
        domain: DOM_MAC,
        normalize: false,
      });
      base.update(labelBuf);
      this._prefix.set(key, base);
    }
    return base;
  }

  mac_prefix(label) {
    return this.macPrefix(label);
  }

  get encKey() {
    if (this._enc === null) this._enc = xof(this._master, 32, DOM_JWT_ENC);
    return this._enc;
  }

  get enc_key() {
    return this.encKey;
  }

  /** Public, non-reversible 8-letter id (safe to show/log). */
  get fingerprint() {
    return sinhaHash(xof(this._master, 16, DOM_JWT_KID), 8);
  }

  get keyId() {
    return this.kid || this.fingerprint;
  }

  get key_id() {
    return this.keyId;
  }

  /** Export as the standard 44-letter Sinhala key text (SECRET!). */
  toSinhaKey(group = 11) {
    const g = group && typeof group === "object" ? group.group ?? 11 : group;
    return _group(_toLetters(Buffer.concat([this._master, xof(this._master, 1, 4)])), g);
  }

  to_sinha_key(group = 11) {
    return this.toSinhaKey(group);
  }

  toString() {
    return `SinhaKey(kid=${pyRepr(this.kid)}, fingerprint=${pyRepr(this.fingerprint)})`;
  }

  equals(other) {
    return other instanceof SinhaKey && constantTimeEqual(this._master, other._master);
  }
}

function keyNotFound(kid) {
  const err = new Error(`Key ${JSON.stringify(kid)} not found`);
  err.name = "KeyError";
  return err;
}

/** A set of keys addressed by `kid` with one primary signing key. */
export class KeyRing {
  constructor(...args) {
    let options = {};
    let keys = [];
    if (args.length && isPlainObject(args[args.length - 1])) {
      const maybe = args.pop();
      if ("primary" in maybe || "keys" in maybe) {
        options = maybe;
        if (Array.isArray(maybe.keys)) keys.push(...maybe.keys);
      } else {
        args.push(maybe);
      }
    }
    for (const arg of args) {
      if (Array.isArray(arg)) keys.push(...arg);
      else keys.push(arg);
    }
    this._keys = new Map();
    this._primary = null;
    for (const key of keys) this.add(key);
    if (options.primary !== undefined && options.primary !== null) this.setPrimary(options.primary);
  }

  add(key, options = {}) {
    key = coerceKey(key);
    const primary = typeof options === "boolean" ? options : options?.primary ?? false;
    const kid = key.keyId;
    const existing = this._keys.get(kid);
    if (existing !== undefined && !existing.equals(key)) {
      throw new InvalidKeyError(`a different key already uses kid ${pyRepr(kid)}`);
    }
    this._keys.set(kid, key);
    if (primary || this._primary === null) this._primary = kid;
    return kid;
  }

  remove(kid) {
    if (!this._keys.has(kid)) throw keyNotFound(kid);
    if (kid === this._primary && this._keys.size > 1) {
      throw new InvalidKeyError("cannot remove the primary key; set another primary first");
    }
    this._keys.delete(kid);
    if (this._keys.size === 0) this._primary = null;
  }

  setPrimary(kid) {
    if (!this._keys.has(kid)) throw keyNotFound(kid);
    this._primary = kid;
  }

  set_primary(kid) {
    this.setPrimary(kid);
  }

  get primary() {
    if (this._primary === null) throw new InvalidKeyError("key ring is empty");
    return this._keys.get(this._primary);
  }

  get(kid) {
    return this._keys.has(kid) ? this._keys.get(kid) : null;
  }

  all() {
    const ordered = this._primary !== null ? [this._keys.get(this._primary)] : [];
    for (const [kid, key] of this._keys) {
      if (kid !== this._primary) ordered.push(key);
    }
    return ordered;
  }

  get size() {
    return this._keys.size;
  }

  has(kid) {
    return this._keys.has(kid);
  }

  [Symbol.iterator]() {
    return this.all()[Symbol.iterator]();
  }

  toString() {
    return `KeyRing(kids=${pyRepr([...this._keys.keys()])}, primary=${pyRepr(this._primary)})`;
  }
}

/** Turn a user-supplied key into one SinhaKey (signing/encrypting). */
export function coerceKey(key) {
  if (key instanceof SinhaKey) return key;
  if (key instanceof KeyRing) return key.primary;
  if (typeof key === "string") return SinhaKey.fromSinhaKey(key);
  if (isBytesLike(key)) return SinhaKey.fromBytes(Buffer.from(key));
  const name = key === null ? "NoneType" : typeof key === "object" ? key.constructor?.name ?? "object" : typeof key;
  throw new InvalidKeyError(`unsupported key type ${name}`);
}

/** Candidate verification keys for a parsed header (kid-aware). */
export function resolveKeys(key, header) {
  if (typeof key === "function" && !(key instanceof SinhaKey) && !(key instanceof KeyRing)) {
    return [coerceKey(key(header))];
  }
  if (key instanceof KeyRing) {
    const kid = header.kid;
    if (kid !== undefined && kid !== null) {
      const found = typeof kid === "string" ? key.get(kid) : null;
      if (found === null || found === undefined) throw new UnknownKeyIdError("token key id is not trusted");
      return [found];
    }
    return key.all();
  }
  return [coerceKey(key)];
}

/** Alias for SinhaKey.generate. */
export function generateKey(kid = null) {
  return SinhaKey.generate(kid);
}

export { generateTextKey };
