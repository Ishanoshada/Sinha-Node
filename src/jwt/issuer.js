// High-level issuer: access/refresh pairs, rotation, and reuse detection.
import { randomBytes } from "node:crypto";
import { _toLetters } from "../encoding/index.js";
import { parseDuration } from "./claims.js";
import { ExpiredTokenError, InvalidClaimError, ReplayError, RevokedTokenError } from "./errors.js";
import { coerceKey } from "./keys.js";
import { isRevokedIn, RevocationList } from "./revocation.js";
import { DEFAULT_ALG, decodeComplete, encode, inspectUnverified } from "./tokens.js";
import { hasOwn } from "../util.js";

/** Result of SinhaJWT.issuePair / refresh. */
export class TokenPair {
  constructor(access, refresh, family, accessExpiresAt, refreshExpiresAt) {
    this.access = access;
    this.refresh = refresh;
    this.family = family;
    this.accessExpiresAt = accessExpiresAt;
    this.refreshExpiresAt = refreshExpiresAt;
    Object.freeze(this);
  }

  get access_expires_at() {
    return this.accessExpiresAt;
  }

  get refresh_expires_at() {
    return this.refreshExpiresAt;
  }
}

function opt(options, camel, snake, fallback) {
  if (options == null) return fallback;
  if (camel in options && options[camel] !== undefined) return options[camel];
  if (snake in options && options[snake] !== undefined) return options[snake];
  return fallback;
}

function pyRepr(value) {
  return typeof value === "string" ? `'${value}'` : String(value);
}

/** Configure once, then issue / verify / refresh / revoke. */
export class SinhaJWT {
  constructor(key, options = {}) {
    const opts = options ?? {};
    coerceKey(key); // fail fast on a bad key
    this.key = key;
    this.encryptionKey = opt(opts, "encryptionKey", "encryption_key", null);
    this.mode = opts.mode ?? "sign";
    this.issuer = opts.issuer ?? null;
    this.audience = opts.audience ?? null;
    this.leeway = opts.leeway ?? 0;
    this.accessTtl = opt(opts, "accessTtl", "access_ttl", "15m");
    this.refreshTtl = opt(opts, "refreshTtl", "refresh_ttl", "7d");
    this.familyTtl = opt(opts, "familyTtl", "family_ttl", "30d");
    this.algorithm = opts.algorithm ?? DEFAULT_ALG;
    this.encoding = opts.encoding ?? "sinhala";
    this.clock = opts.clock ?? (() => Date.now() / 1000);
    this.revocations = opts.revocations ?? new RevocationList({ clock: this.clock });
  }

  get encryption_key() {
    return this.encryptionKey;
  }

  get access_ttl() {
    return this.accessTtl;
  }

  get refresh_ttl() {
    return this.refreshTtl;
  }

  get family_ttl() {
    return this.familyTtl;
  }

  // -- issue -----------------------------------------------------------------
  issue(subject = null, claims = null, options = {}) {
    const opts = options ?? {};
    const body = { ...(claims ?? {}) };
    const tokenUse = opt(opts, "tokenUse", "token_use", null);
    if (tokenUse !== null && !hasOwn(body, "use")) body.use = tokenUse;
    const ttl = opts.ttl ?? null;
    return encode(body, this.key, {
      mode: this.mode,
      encryptionKey: this.encryptionKey,
      expiresIn: ttl === null ? this.accessTtl : ttl,
      notBefore: opt(opts, "notBefore", "not_before", null),
      issuer: this.issuer,
      audience: opts.audience ?? this.audience,
      subject,
      jti: opts.jti ?? true,
      headers: opts.headers ?? null,
      alg: this.algorithm,
      encoding: this.encoding,
      now: this.clock(),
    });
  }

  issuePair(subject, claims = null, options = {}) {
    const opts = options ?? {};
    const family = opts.family || _toLetters(randomBytes(12));
    const now = Math.trunc(this.clock());
    const familyStart = opt(opts, "familyStart", "family_start", null);
    const base = { ...(claims ?? {}) };
    base.fam = family;
    base.fiat = Math.trunc(familyStart !== null ? familyStart : now);
    const access = this.issue(subject, base, { ttl: this.accessTtl, tokenUse: "access" });
    const refresh = this.issue(subject, base, { ttl: this.refreshTtl, tokenUse: "refresh" });
    return new TokenPair(
      access,
      refresh,
      family,
      now + Math.trunc(parseDuration(this.accessTtl)),
      now + Math.trunc(parseDuration(this.refreshTtl)),
    );
  }

  issue_pair(subject, claims = null, options = {}) {
    return this.issuePair(subject, claims, options);
  }

  // -- verify ----------------------------------------------------------------
  verifyComplete(token, options = {}) {
    const opts = options ?? {};
    const accept = opts.accept ?? (
      { sign: ["signed"], encrypt: ["encrypted"], nested: ["nested"] }[this.mode] ??
      ["signed", "encrypted", "nested"]
    );
    const once = opts.once ?? false;
    const checkRevocation = opt(opts, "checkRevocation", "check_revocation", true);
    const required = opts.required ?? [];
    const tok = decodeComplete(token, this.key, {
      encryptionKey: this.encryptionKey,
      accept,
      issuer: this.issuer,
      audience: opts.audience ?? this.audience,
      subject: opts.subject ?? null,
      required: once ? [...required, "jti"] : [...required],
      leeway: this.leeway,
      maxAge: opt(opts, "maxAge", "max_age", null),
      now: this.clock(),
      revocations: checkRevocation ? this.revocations : null,
    });
    if (once && checkRevocation) {
      const fam = tok.claims.fam;
      if (typeof fam === "string" && isRevokedIn(this.revocations, fam)) {
        throw new RevokedTokenError("token has been revoked");
      }
    }
    const use = tok.claims.use;
    const tokenUse = opt(opts, "tokenUse", "token_use", null);
    if (tokenUse === null) {
      if (use === "refresh") throw new InvalidClaimError("refresh tokens cannot be used here");
    } else if (tokenUse !== "any" && use !== tokenUse) {
      throw new InvalidClaimError(`token is not a ${pyRepr(tokenUse)} token`);
    }
    if (once) {
      const exp = tok.claims.exp;
      const until = typeof exp === "number" ? exp : null;
      if (!this.revocations.consume("once:" + tok.claims.jti, until)) {
        throw new ReplayError("one-time token was already used");
      }
    }
    return tok;
  }

  verify(token, options = {}) {
    return this.verifyComplete(token, options).claims;
  }

  verify_complete(token, options = {}) {
    return this.verifyComplete(token, options);
  }

  // -- revoke / refresh --------------------------------------------------------
  /** Revoke a token (verified first) by jti, or its whole family. */
  revoke(tokenOrJti, options = {}) {
    const family = typeof options === "boolean" ? options : options?.family ?? false;
    if (typeof tokenOrJti === "string" && tokenOrJti.includes(".")) {
      const claims = this.verifyComplete(tokenOrJti, { tokenUse: "any", checkRevocation: false }).claims;
      const ident = claims[family ? "fam" : "jti"];
      if (typeof ident !== "string") throw new InvalidClaimError("token has no jti/fam to revoke");
      if (family) {
        this.revocations.revoke(ident, this._familyUntil(claims));
      } else {
        const exp = claims.exp;
        this.revocations.revoke(ident, typeof exp === "number" ? exp : null);
      }
    } else {
      this.revocations.revoke(tokenOrJti);
    }
  }

  /** Revoke every token of a family (kept until the family lifetime is over). */
  revokeFamily(family) {
    this.revocations.revoke(
      family,
      this.clock() + parseDuration(this.familyTtl) + parseDuration(this.refreshTtl) + parseDuration(this.leeway),
    );
  }

  revoke_family(family) {
    this.revokeFamily(family);
  }

  _familyUntil(claims) {
    const fiat = claims.fiat;
    if (typeof fiat !== "number" || !Number.isFinite(fiat)) return null;
    return (
      fiat +
      parseDuration(this.familyTtl) +
      parseDuration(this.refreshTtl) +
      parseDuration(this.accessTtl) +
      parseDuration(this.leeway)
    );
  }

  /**
   * Rotate: consume the refresh token, return a fresh pair in the same family.
   * Presenting an already-used refresh token revokes the whole family and throws ReplayError.
   */
  refresh(refreshToken, claims = null) {
    const tok = this.verifyComplete(refreshToken, { tokenUse: "refresh", checkRevocation: false });
    const c = tok.claims;
    const jti = c.jti;
    const fam = c.fam;
    const sub = c.sub;
    if (typeof jti !== "string" || typeof fam !== "string" || typeof sub !== "string") {
      throw new InvalidClaimError("refresh token lacks jti/fam/sub");
    }
    if (isRevokedIn(this.revocations, fam)) throw new RevokedTokenError("token family has been revoked");
    const fiat = c.fiat;
    if (typeof fiat !== "number" || !Number.isFinite(fiat)) {
      throw new InvalidClaimError("refresh token lacks 'fiat'");
    }
    if (this.clock() - fiat >= parseDuration(this.familyTtl)) {
      throw new ExpiredTokenError("session lifetime exceeded; log in again");
    }
    const exp = c.exp;
    const until = typeof exp === "number" ? exp : null;
    if (!this.revocations.consume(jti, until)) {
      this.revocations.revoke(fam, this._familyUntil(c));
      throw new ReplayError("refresh token reuse detected; family revoked");
    }
    const excluded = new Set(["iat", "exp", "nbf", "iss", "aud", "sub", "jti", "use", "fam", "fiat"]);
    const carry = {};
    for (const [k, v] of Object.entries(c)) {
      if (!excluded.has(k)) carry[k] = v;
    }
    Object.assign(carry, claims ?? {});
    return this.issuePair(sub, carry, { family: fam, familyStart: fiat });
  }

  /** Unverified header/claims (debugging only). */
  static peek(token) {
    return inspectUnverified(token);
  }
}
