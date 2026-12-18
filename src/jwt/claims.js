// Registered-claim handling: durations and validation (RFC 7519 §4.1 style).
import {
  ExpiredTokenError,
  ImmatureTokenError,
  InvalidAudienceError,
  InvalidClaimError,
  InvalidIssuerError,
  InvalidSubjectError,
  MissingClaimError,
} from "./errors.js";
import { hasOwn } from "../util.js";

const UNITS = { s: 1, m: 60, h: 3600, d: 86400, w: 604800 };
const PART = /(\d+(?:\.\d+)?)([smhdw]?)/y;

/** Seconds from `900`, `"15m"`, `"1h30m"`, `"7d"`, or a numeric value. */
export function parseDuration(value) {
  if (typeof value === "boolean") throw new TypeError("duration must not be a bool");
  let seconds;
  if (typeof value === "number") {
    seconds = value;
  } else if (typeof value === "bigint") {
    seconds = Number(value);
  } else if (typeof value === "string") {
    const text = value.trim().toLowerCase().replace(/ /g, "");
    if (!text) throw new Error(`invalid duration ${JSON.stringify(value)}`);
    let total = 0;
    let pos = 0;
    PART.lastIndex = 0;
    while (pos < text.length) {
      PART.lastIndex = pos;
      const m = PART.exec(text);
      if (!m) throw new Error(`invalid duration ${JSON.stringify(value)}`);
      total += parseFloat(m[1]) * (UNITS[m[2] || "s"] ?? 1);
      pos = PART.lastIndex;
    }
    seconds = total;
  } else {
    throw new TypeError(`unsupported duration type ${value === null ? "null" : typeof value}`);
  }
  if (!Number.isFinite(seconds) || seconds < 0) {
    throw new Error("duration must be a finite, non-negative number");
  }
  return seconds;
}

function numberClaim(claims, name) {
  if (!hasOwn(claims, name)) return null;
  const value = claims[name];
  if (typeof value === "boolean" || typeof value !== "number" || !Number.isFinite(value)) {
    throw new InvalidClaimError(`claim '${name}' must be a finite NumericDate`);
  }
  return value;
}

function stringClaim(claims, name) {
  if (!hasOwn(claims, name)) return null;
  const value = claims[name];
  if (typeof value !== "string") throw new InvalidClaimError(`claim '${name}' must be a string`);
  return value;
}

function asSet(value) {
  if (typeof value === "string") return new Set([value]);
  return new Set(value);
}

/**
 * Validate registered claims, throwing a specific InvalidClaimError subclass on failure.
 * Required keyword options: `now`.
 */
export function validateClaims(claims, options = {}) {
  const now = options.now;
  if (typeof now !== "number" || !Number.isFinite(now)) {
    throw new TypeError("validateClaims requires a finite numeric `now`");
  }
  const leeway = options.leeway ?? 0;
  const issuer = options.issuer ?? null;
  const audience = options.audience ?? null;
  const subject = options.subject ?? null;
  const required = options.required ?? [];
  const maxAge = options.maxAge ?? options.max_age ?? null;
  const requireExp = options.requireExp ?? options.require_exp ?? false;
  const needed = new Set(required);
  if (requireExp) needed.add("exp");
  for (const name of [...needed].sort()) {
    if (!hasOwn(claims, name)) throw new MissingClaimError(`missing required claim '${name}'`);
  }

  const exp = numberClaim(claims, "exp");
  const nbf = numberClaim(claims, "nbf");
  const iat = numberClaim(claims, "iat");
  if (exp !== null && now - leeway >= exp) throw new ExpiredTokenError("token has expired");
  if (nbf !== null && now + leeway < nbf) throw new ImmatureTokenError("token is not valid yet (nbf)");
  if (iat !== null && now + leeway < iat) throw new ImmatureTokenError("token was issued in the future (iat)");
  if (maxAge !== null) {
    if (iat === null) throw new MissingClaimError("max_age check requires an 'iat' claim");
    if (now - leeway > iat + maxAge) throw new ExpiredTokenError("token is older than max_age");
  }

  const iss = stringClaim(claims, "iss");
  stringClaim(claims, "jti");
  const sub = stringClaim(claims, "sub");
  if (issuer !== null) {
    const allowed = asSet(issuer);
    if (iss === null) throw new MissingClaimError("missing required claim 'iss'");
    if (!allowed.has(iss)) throw new InvalidIssuerError("unexpected issuer");
  }
  if (subject !== null) {
    if (sub === null) throw new MissingClaimError("missing required claim 'sub'");
    if (sub !== subject) throw new InvalidSubjectError("unexpected subject");
  }

  if (hasOwn(claims, "aud")) {
    const aud = claims.aud;
    let audSet;
    if (typeof aud === "string") audSet = new Set([aud]);
    else if (Array.isArray(aud) && aud.every((a) => typeof a === "string")) audSet = new Set(aud);
    else throw new InvalidClaimError("claim 'aud' must be a string or list of strings");
    if (audience === null) throw new InvalidAudienceError("token has an audience but none was expected");
    const wanted = asSet(audience);
    let intersects = false;
    for (const a of audSet) {
      if (wanted.has(a)) {
        intersects = true;
        break;
      }
    }
    if (!intersects) throw new InvalidAudienceError("unexpected audience");
  } else if (audience !== null) {
    throw new MissingClaimError("missing required claim 'aud'");
  }
}
