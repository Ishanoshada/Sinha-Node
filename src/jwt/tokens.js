// Sinhala-JWT core: signed (SJWT), encrypted (SJWE) and nested tokens.
//
// Wire formats ('.' separated; every segment uses the chosen encoding):
//   signed     SJWT   header . payload . mac
//   encrypted  SJWE   header . nonce . ciphertext . tag
//   nested     SJWE whose plaintext is a complete SJWT (header cty = "SJWT")
import { randomBytes } from "node:crypto";
import { _payloadLen, _wrap } from "../cipher/index.js";
import { _toLetters } from "../encoding/index.js";
import { decodeUtf8Strict, constantTimeEqual, hasOwn, u32be } from "../util.js";
import { parseDuration, validateClaims } from "./claims.js";
import {
  checkEncoding,
  detectEncoding,
  jsonDumps,
  jsonLoadsObject,
  segDecode,
  segEncode,
} from "./codec.js";
import {
  DecodeError,
  DecryptionError,
  InvalidClaimError,
  InvalidSignatureError,
  InvalidTokenError,
  RevokedTokenError,
  UnsupportedAlgorithmError,
} from "./errors.js";
import { coerceKey, resolveKeys } from "./keys.js";
import { isRevokedIn } from "./revocation.js";

export const TYP_SIGNED = "SJWT";
export const TYP_ENCRYPTED = "SJWE";
export const ENC_ALG = "SAEAD";
/** MAC algorithms -> tag length in Sinhala letters (4 letters = 3 bytes). */
export const MAC_ALGS = Object.freeze({ SMAC144: 24, SMAC240: 40 });
export const DEFAULT_ALG = "SMAC144";
export const MAX_TOKEN_SIZE = 64 * 1024;
export const MAX_HEADER_SIZE = 4 * 1024;
const RESERVED = new Set(["alg", "typ", "enc", "kid", "cty"]);
const MAC_LABEL = Buffer.from("SINHA-JWT-v1\x00", "ascii");
const AD_LABEL = Buffer.from("SINHA-JWE-v1\x00", "ascii");

/** Result of decodeComplete. */
export class Token {
  constructor(kind, header, claims, innerHeader = null, keyId = null, extra = {}) {
    this.kind = kind;
    this.header = header;
    this.claims = claims;
    this.innerHeader = innerHeader;
    this.keyId = keyId;
    this.extra = extra;
    Object.freeze(this);
  }

  get inner_header() {
    return this.innerHeader;
  }

  get key_id() {
    return this.keyId;
  }
}

// --------------------------------------------------------------------------
// helpers
// --------------------------------------------------------------------------
function clock(now) {
  return now === null || now === undefined ? Date.now() / 1000 : Number(now);
}

function buildHeader(base, key, headers) {
  let extra = {};
  if (headers) {
    const bad = Object.keys(headers).filter((name) => RESERVED.has(name));
    if (bad.length) {
      bad.sort();
      throw new Error(`custom headers may not set reserved names: [${bad.map((x) => `'${x}'`).join(", ")}]`);
    }
    extra = { ...headers };
  }
  if (key.kid !== null && key.kid !== undefined) base.kid = key.kid;
  Object.assign(base, extra);
  return base;
}

export function _payloadBytes(payload) {
  if (typeof payload === "string") return Buffer.from(payload, "utf8");
  if (payload instanceof Uint8Array || Buffer.isBuffer(payload) || ArrayBuffer.isView(payload)) {
    return Buffer.from(payload);
  }
  if (payload !== null && typeof payload === "object" && !Array.isArray(payload)) {
    return jsonDumps({ ...payload });
  }
  return Buffer.from(payload);
}

function macTag(key, alg, headerRaw, payloadRaw) {
  const h = key
    .macPrefix(Buffer.concat([MAC_LABEL, Buffer.from(alg, "ascii"), Buffer.from([0])]))
    .copy();
  h.update(u32be(headerRaw.length));
  h.update(headerRaw);
  h.update(payloadRaw);
  return h.digest((3 * MAC_ALGS[alg]) / 4);
}

function split(token, count, maxSize) {
  if (typeof token !== "string") throw new DecodeError("token must be a str");
  if (token.length > maxSize) throw new DecodeError("token exceeds maximum size");
  const enc = detectEncoding(token);
  const parts = token.split(".");
  const counts = Array.isArray(count) ? count : [count];
  if (!counts.includes(parts.length)) {
    throw new DecodeError(`expected ${counts.join(" or ")} segments, got ${parts.length}`);
  }
  if (parts.some((p) => p.length === 0)) throw new DecodeError("empty token segment");
  return [enc, parts];
}

function parseHeader(seg, enc) {
  return parseHeaderRaw(segDecode(seg, enc));
}

function parseHeaderRaw(raw) {
  if (raw.length > MAX_HEADER_SIZE) throw new DecodeError("header too large");
  const header = jsonLoadsObject(raw, "header");
  if (hasOwn(header, "crit")) {
    throw new UnsupportedAlgorithmError("critical header extensions are not supported");
  }
  return header;
}

function names(value) {
  return typeof value === "string" ? new Set([value]) : new Set(value);
}

/** Strictly pull the token out of an `Authorization: Bearer <token>` value. */
export function extractBearer(headerValue) {
  if (typeof headerValue !== "string") throw new DecodeError("missing Authorization header");
  const parts = headerValue.split(" ");
  if (parts.length !== 2 || parts[0].toLowerCase() !== "bearer" || !parts[1]) {
    throw new DecodeError("malformed Authorization header");
  }
  return parts[1];
}

/** `"signed"` (3 segments) or `"encrypted"` (4) without any crypto. */
export function tokenType(token) {
  if (typeof token !== "string") throw new DecodeError("token must be a str");
  const count = token.split(".").length;
  if (count === 3) return "signed";
  if (count === 4) return "encrypted";
  throw new DecodeError("not a Sinhala-JWT (segment count)");
}

// --------------------------------------------------------------------------
// signed tokens
// --------------------------------------------------------------------------
/** Create a signed token header.payload.mac (payload is readable). */
export function sign(payload, key, options = {}) {
  const opts = options ?? {};
  const alg = opts.alg ?? DEFAULT_ALG;
  const headers = opts.headers ?? null;
  const encoding = opts.encoding ?? "sinhala";
  const cty = opts._cty ?? opts.cty ?? null;
  if (!hasOwn(MAC_ALGS, alg)) throw new UnsupportedAlgorithmError(`unknown MAC algorithm '${alg}'`);
  checkEncoding(encoding);
  const k = coerceKey(key);
  if (!_payloadBytes(payload).length) throw new Error("payload must not be empty");
  const header = buildHeader({ alg, typ: TYP_SIGNED }, k, headers);
  if (cty) header.cty = cty;
  const headerRaw = jsonDumps(header);
  const payloadRaw = _payloadBytes(payload);
  const tag = macTag(k, alg, headerRaw, payloadRaw);
  return [
    segEncode(headerRaw, encoding),
    segEncode(payloadRaw, encoding),
    segEncode(tag, encoding, { exact: true }),
  ].join(".");
}

/** Verify the MAC of a signed token and return `[header, payloadBytes]`. */
export function verifySignature(token, key, options = {}) {
  const opts = options ?? {};
  const algorithms = opts.algorithms ?? Object.keys(MAC_ALGS);
  const maxSize = opts.maxSize ?? opts.max_size ?? MAX_TOKEN_SIZE;
  const [enc, parts] = split(token, 3, maxSize);
  const [h, p, t] = parts;
  const headerRaw = segDecode(h, enc);
  const header = parseHeaderRaw(headerRaw);
  if (header.typ !== TYP_SIGNED) throw new UnsupportedAlgorithmError("not a signed Sinhala-JWT (typ)");
  const alg = header.alg;
  const allowed = names(algorithms);
  if (typeof alg !== "string" || !hasOwn(MAC_ALGS, alg) || !allowed.has(alg)) {
    throw new UnsupportedAlgorithmError("algorithm not accepted");
  }
  const tag = segDecode(t, enc, { exact: true });
  if (tag.length !== (3 * MAC_ALGS[alg]) / 4) throw new InvalidSignatureError("bad tag length");
  const payloadRaw = segDecode(p, enc);
  let ok = false;
  for (const candidate of resolveKeys(key, header)) {
    const expected = macTag(candidate, alg, headerRaw, payloadRaw);
    if (constantTimeEqual(expected, tag)) ok = true;
  }
  if (!ok) throw new InvalidSignatureError("signature verification failed");
  return [header, payloadRaw];
}

// --------------------------------------------------------------------------
// encrypted tokens
// --------------------------------------------------------------------------
/** Create an encrypted token header.nonce.ciphertext.tag (payload is secret). */
export function encrypt(payload, key, options = {}) {
  const opts = options ?? {};
  const headers = opts.headers ?? null;
  const encoding = opts.encoding ?? "sinhala";
  const cty = opts._cty ?? opts.cty ?? null;
  checkEncoding(encoding);
  const k = coerceKey(key);
  const header = buildHeader({ alg: "dir", enc: ENC_ALG, typ: TYP_ENCRYPTED }, k, headers);
  if (cty) header.cty = cty;
  const headerRaw = jsonDumps(header);
  const data = _payloadBytes(payload);
  const framed = Buffer.alloc(_payloadLen(data.length), 0);
  u32be(data.length).copy(framed, 0);
  data.copy(framed, 4);
  const nonce = randomBytes(16);
  const [ct, tag] = _wrap(k.encKey, nonce, Buffer.concat([AD_LABEL, headerRaw]), framed, false);
  return [
    segEncode(headerRaw, encoding),
    segEncode(nonce, encoding),
    segEncode(ct, encoding, { exact: true }),
    segEncode(tag, encoding),
  ].join(".");
}

/** Authenticate+decrypt an encrypted token; return `[header, plaintext]`. */
export function decrypt(token, key, options = {}) {
  const opts = options ?? {};
  const maxSize = opts.maxSize ?? opts.max_size ?? MAX_TOKEN_SIZE;
  const [enc, parts] = split(token, 4, maxSize);
  const [h, n, c, t] = parts;
  const headerRaw = segDecode(h, enc);
  const header = parseHeaderRaw(headerRaw);
  if (header.typ !== TYP_ENCRYPTED || header.enc !== ENC_ALG || header.alg !== "dir") {
    throw new UnsupportedAlgorithmError("not an encrypted Sinhala-JWT (typ/enc/alg)");
  }
  const nonce = segDecode(n, enc);
  const ct = segDecode(c, enc, { exact: true });
  const tag = segDecode(t, enc);
  if (nonce.length !== 16 || tag.length !== 16 || ct.length < 64 || ct.length % 3 !== 0) {
    throw new DecodeError("bad nonce/tag/ciphertext length");
  }
  const ad = Buffer.concat([AD_LABEL, headerRaw]);
  let result = null;
  let ok = false;
  for (const candidate of resolveKeys(key, header)) {
    const [plain, expect] = _wrap(candidate.encKey, nonce, ad, ct, true);
    if (constantTimeEqual(tag, expect)) {
      ok = true;
      result = plain;
      break;
    }
  }
  if (!ok || result === null) {
    throw new DecryptionError("decryption failed (wrong key or tampered token)");
  }
  const size = result.readUInt32BE(0);
  if (
    4 + size > result.length ||
    result.subarray(4 + size).some((b) => b !== 0) ||
    ct.length !== _payloadLen(size)
  ) {
    throw new DecryptionError("malformed plaintext frame");
  }
  return [header, result.subarray(4, 4 + size)];
}

// --------------------------------------------------------------------------
// high-level API
// --------------------------------------------------------------------------
function newJti() {
  return _toLetters(randomBytes(12)); // 96 bits -> 16 Sinhala letters
}

/** Merge registered claims into `claims` (explicit entries always win). */
export function buildClaims(claims, options = {}) {
  const opts = options ?? {};
  const expiresIn =
    opts.expiresIn ?? opts.expires_in ?? (opts.expiresIn === null || opts.expires_in === null ? null : 3600);
  const notBefore = opts.notBefore ?? opts.not_before ?? null;
  const issuedAt = opts.issuedAt ?? opts.issued_at ?? true;
  const issuer = opts.issuer ?? null;
  const audience = opts.audience ?? null;
  const subject = opts.subject ?? null;
  const jti = opts.jti ?? false;
  const now = opts.now ?? null;
  const out = { ...(claims ?? {}) };
  const t = clock(now);
  if (issuedAt && !hasOwn(out, "iat")) out.iat = Math.trunc(t);
  if (expiresIn !== null && !hasOwn(out, "exp")) out.exp = Math.trunc(t + parseDuration(expiresIn));
  if (notBefore !== null && !hasOwn(out, "nbf")) out.nbf = Math.trunc(t + parseDuration(notBefore));
  if (issuer !== null && !hasOwn(out, "iss")) out.iss = issuer;
  if (audience !== null && !hasOwn(out, "aud")) out.aud = audience;
  if (subject !== null && !hasOwn(out, "sub")) out.sub = subject;
  if (jti && !hasOwn(out, "jti")) out.jti = typeof jti === "string" ? jti : newJti();
  return out;
}

/**
 * Issue a token. `mode` is "sign" (readable + MAC), "encrypt" (AEAD, opaque)
 * or "nested" (sign, then encrypt with encryptionKey or key).
 */
export function encode(claims, key, options = {}) {
  const opts = options ?? {};
  const mode = opts.mode ?? "sign";
  const encryptionKey = opts.encryptionKey ?? opts.encryption_key ?? null;
  const headers = opts.headers ?? null;
  const alg = opts.alg ?? DEFAULT_ALG;
  const encoding = opts.encoding ?? "sinhala";
  const now = opts.now ?? null;
  if (mode !== "sign" && mode !== "encrypt" && mode !== "nested") {
    throw new Error("mode must be 'sign', 'encrypt' or 'nested'");
  }
  const body = buildClaims(claims, {
    expiresIn:
      opts.expiresIn ?? opts.expires_in ?? (opts.expiresIn === null || opts.expires_in === null ? null : 3600),
    notBefore: opts.notBefore ?? opts.not_before ?? null,
    issuedAt: opts.issuedAt ?? opts.issued_at ?? true,
    issuer: opts.issuer ?? null,
    audience: opts.audience ?? null,
    subject: opts.subject ?? null,
    jti: opts.jti ?? false,
    now,
  });
  if (mode === "sign") return sign(body, key, { alg, headers, encoding });
  if (mode === "encrypt") return encrypt(body, key, { headers, encoding });
  const inner = sign(body, key, { alg, encoding: "b64" });
  return encrypt(inner, encryptionKey ?? key, { headers, encoding, _cty: TYP_SIGNED });
}

/**
 * Verify/decrypt `token`, validate claims, and return a Token. Any failure
 * raises a JWTError subclass; unauthenticated claims are never returned.
 */
export function decodeComplete(token, key, options = {}) {
  const opts = options ?? {};
  const encryptionKey = opts.encryptionKey ?? opts.encryption_key ?? null;
  const allowed = names(opts.accept ?? ["signed", "encrypted", "nested"]);
  const algorithms = names(opts.algorithms ?? Object.keys(MAC_ALGS));
  const issuer = opts.issuer ?? null;
  const audience = opts.audience ?? null;
  const subject = opts.subject ?? null;
  const required = opts.required ?? [];
  const requireExp = opts.requireExp ?? opts.require_exp ?? true;
  const leeway = opts.leeway ?? 0;
  const maxAge = opts.maxAge ?? opts.max_age ?? null;
  const now = opts.now ?? null;
  const revocations = opts.revocations ?? null;
  const maxSize = opts.maxSize ?? opts.max_size ?? MAX_TOKEN_SIZE;

  if (typeof token !== "string") throw new DecodeError("token must be a str");
  const kindGuess = tokenType(token);
  let innerHeader = null;
  let header;
  let raw;
  let kind;
  if (kindGuess === "signed") {
    if (!allowed.has("signed")) throw new UnsupportedAlgorithmError("signed tokens are not accepted here");
    [header, raw] = verifySignature(token, key, { algorithms, maxSize });
    kind = "signed";
  } else {
    let hasEncrypted = false;
    for (const a of allowed) if (a === "encrypted" || a === "nested") hasEncrypted = true;
    if (!hasEncrypted) throw new UnsupportedAlgorithmError("encrypted tokens are not accepted here");
    const [outer, plain] = decrypt(token, encryptionKey ?? key, { maxSize });
    if (outer.cty === TYP_SIGNED) {
      if (!allowed.has("nested")) throw new UnsupportedAlgorithmError("nested tokens are not accepted here");
      let innerToken;
      try {
        innerToken = decodeUtf8Strict(plain);
      } catch (err) {
        throw new DecodeError("nested token is not UTF-8");
      }
      [innerHeader, raw] = verifySignature(innerToken, key, { algorithms, maxSize });
      header = outer;
      kind = "nested";
    } else {
      if (!allowed.has("encrypted")) throw new UnsupportedAlgorithmError("encrypted-only tokens are not accepted here");
      header = outer;
      raw = plain;
      kind = "encrypted";
    }
  }

  const claims = jsonLoadsObject(raw, "claims");
  validateClaims(claims, {
    now: clock(now),
    leeway: parseDuration(leeway),
    issuer,
    audience,
    subject,
    required,
    maxAge: maxAge === null ? null : parseDuration(maxAge),
    requireExp,
  });
  if (revocations !== null) {
    for (const ident of [claims.jti, claims.fam]) {
      if (typeof ident === "string" && isRevokedIn(revocations, ident)) {
        throw new RevokedTokenError("token has been revoked");
      }
    }
  }
  const kid = (innerHeader ?? header).kid;
  return new Token(kind, header, claims, innerHeader, typeof kid === "string" ? kid : null);
}

/** Like decodeComplete but returns just the claims object. */
export function decode(token, key, options = {}) {
  return decodeComplete(token, key, options).claims;
}

/** Peek at header (and, for signed tokens, claims) WITHOUT trusting them. */
export function inspectUnverified(token) {
  const [enc, parts] = split(token, [3, 4], MAX_TOKEN_SIZE);
  const info = { encoding: enc, header: parseHeader(parts[0], enc), verified: false };
  if (parts.length === 3) {
    try {
      info.claims = jsonLoadsObject(segDecode(parts[1], enc), "claims");
    } catch (err) {
      if (!(err instanceof DecodeError)) throw err;
      info.claims = null;
    }
  }
  return info;
}

/**
 * Re-encode a token as "sinhala" or "b64" without any key. The MAC/AEAD cover
 * the canonical decoded bytes, so protection is unchanged.
 */
export function recode(token, encoding) {
  checkEncoding(encoding);
  const [enc, parts] = split(token, [3, 4], MAX_TOKEN_SIZE);
  if (enc === encoding) return token;
  const exact = parts.length === 3 ? [false, false, true] : [false, false, true, false];
  const raws = parts.map((p, i) => segDecode(p, enc, { exact: exact[i] }));
  return raws.map((r, i) => segEncode(r, encoding, { exact: exact[i] })).join(".");
}

// Re-exported so the jwt module can share the same error types.
export { InvalidClaimError, InvalidTokenError, macTag as _mac };
