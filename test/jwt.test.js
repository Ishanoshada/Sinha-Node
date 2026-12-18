// Sinhala-JWT tests. Ported from the Python reference tests/test_jwt.py.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { generate_key } from "../index.js";
import {
  DecodeError,
  DecryptionError,
  ExpiredTokenError,
  ImmatureTokenError,
  InvalidAudienceError,
  InvalidClaimError,
  InvalidIssuerError,
  InvalidKeyError,
  InvalidSignatureError,
  InvalidSubjectError,
  InvalidTokenError,
  JWTError,
  KeyRing,
  MissingClaimError,
  ReplayError,
  RevocationList,
  RevokedTokenError,
  SinhaJWT,
  SinhaKey,
  UnknownKeyIdError,
  UnsupportedAlgorithmError,
  decode,
  decodeComplete,
  decrypt,
  encode,
  encrypt,
  extractBearer,
  inspectUnverified,
  parseDuration,
  recode,
  sign,
  verifySignature,
} from "../src/jwt/index.js";
import { segDecode, segEncode } from "../src/jwt/codec.js";
import { _mac } from "../src/jwt/tokens.js";
import { makeRng, popcountBytes, runCli, runCliTrimmed } from "./helpers.js";

const NOW = 1_800_000_000;
const KEY = SinhaKey.fromBytes(Buffer.from(Array.from({ length: 32 }, (_, i) => i)));
const KEY2 = SinhaKey.fromBytes(Buffer.from(Array.from({ length: 32 }, (_, i) => i + 1)));
const MODES = ["sign", "encrypt", "nested"];
const ENCS = ["sinhala", "b64"];

function isAscii(text) {
  return /^[\x00-\x7f]*$/.test(text);
}

function mutate(token, idx, enc) {
  const alphabet = enc === "sinhala" ? [..."අආඇඈඉ"] : [..."ABCabc012-_"];
  const ch = token[idx];
  const repl = alphabet.find((c) => c !== ch);
  return token.slice(0, idx) + repl + token.slice(idx + 1);
}

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sinha-jwt-"));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------
// Codec
// ---------------------------------------------------------------------------
test("codec roundtrip all lengths", () => {
  const rnd = makeRng(12345);
  for (const enc of ENCS) {
    for (let n = 0; n < 40; n++) {
      const data = rnd.bytes(n);
      assert.ok(segDecode(segEncode(data, enc), enc).equals(data));
    }
  }
});

test("codec exact requires multiple of three", () => {
  assert.ok(segDecode(segEncode(Buffer.from("abc"), "sinhala", { exact: true }), "sinhala", { exact: true }).equals(Buffer.from("abc")));
  assert.throws(() => segEncode(Buffer.from("ab"), "sinhala", { exact: true }));
});

test("codec strict rejections", () => {
  for (const bad of ["ABC", "A", "ab cd", "ab=="]) {
    assert.throws(() => segDecode(bad, "b64"), DecodeError);
  }
  assert.throws(() => segDecode("අආඇ", "sinhala"), DecodeError);
  assert.throws(() => segDecode("hello world", "sinhala"), DecodeError);
});

test("codec b64 noncanonical trailing bits", () => {
  assert.throws(() => segDecode("QR", "b64"), DecodeError);
});

// ---------------------------------------------------------------------------
// Sign
// ---------------------------------------------------------------------------
test("sign roundtrip both encodings", () => {
  for (const enc of ENCS) {
    const tok = encode({ a: 1, name: "ශ්‍රී ලංකා" }, KEY, { encoding: enc, now: NOW });
    const claims = decode(tok, KEY, { now: NOW + 5 });
    assert.equal(claims.name, "ශ්‍රී ලංකා");
    assert.equal(claims.iat, NOW);
    assert.equal(claims.exp, NOW + 3600);
  }
});

test("sign ascii token is ascii", () => {
  assert.ok(isAscii(encode({ x: 1 }, KEY, { encoding: "b64" })));
});

test("sign payload is readable but unforgeable", () => {
  const tok = encode({ role: "user" }, KEY, { now: NOW });
  const info = inspectUnverified(tok);
  assert.equal(info.claims.role, "user");
  assert.equal(info.verified, false);
});

test("sign wrong key", () => {
  const tok = encode({}, KEY, { now: NOW });
  assert.throws(() => decode(tok, KEY2, { now: NOW }), InvalidSignatureError);
});

test("sign every position tamper detected", () => {
  for (const enc of ENCS) {
    const tok = encode({ r: "u" }, KEY, { encoding: enc, now: NOW });
    for (let i = 0; i < tok.length; i++) {
      if (tok[i] === ".") continue;
      assert.throws(() => decode(mutate(tok, i, enc), KEY, { now: NOW }), JWTError, `${enc}@${i}`);
    }
  }
});

test("sign segment swap and truncate", () => {
  const a = encode({ u: "a" }, KEY, { now: NOW });
  const b = encode({ u: "b" }, KEY, { now: NOW });
  const [ha, pa, ta] = a.split(".");
  const hb = b.split(".")[0];
  assert.throws(() => decode(`${ha}.${b.split(".")[1]}.${ta}`, KEY, { now: NOW }), InvalidSignatureError);
  for (const bad of [a.slice(0, -4), a + "x", a.slice(0, a.lastIndexOf(".")), a + ".extra", "", ".", ".."]) {
    assert.throws(() => decode(bad, KEY, { now: NOW }), JWTError);
  }
});

test("sign alg confusion and none", () => {
  const tok = encode({}, KEY, { now: NOW });
  assert.throws(() => decode(tok, KEY, { algorithms: ["SMAC240"], now: NOW }), UnsupportedAlgorithmError);
  const h = segEncode(Buffer.from(JSON.stringify({ alg: "none", typ: "SJWT" })), "b64");
  const p = segEncode(Buffer.from('{"exp":9999999999}'), "b64");
  assert.throws(() => decode(`${h}.${p}.AAAA`, KEY, { now: NOW }), UnsupportedAlgorithmError);
});

test("sign alg 240", () => {
  const tok = encode({}, KEY, { alg: "SMAC240", now: NOW });
  assert.equal(decode(tok, KEY, { now: NOW }).iat, NOW);
  assert.throws(() => decode(tok, KEY, { algorithms: ["SMAC144"], now: NOW }), UnsupportedAlgorithmError);
});

test("sign reserved headers blocked and custom header survives", () => {
  assert.throws(() => sign({}, KEY, { headers: { alg: "none" } }), Error);
  const tok = sign({ exp: NOW + 9 }, KEY, { headers: { ver: 3 } });
  const [hdr] = verifySignature(tok, KEY);
  assert.equal(hdr.ver, 3);
});

test("sign mac and enc subkeys differ", () => {
  assert.ok(!KEY.macKey.equals(KEY.encKey));
  const raw = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
  assert.ok(!raw.equals(KEY.macKey));
  assert.ok(!raw.equals(KEY.encKey));
});

// ---------------------------------------------------------------------------
// Encrypt
// ---------------------------------------------------------------------------
test("encrypt roundtrip and opaque", () => {
  for (const enc of ENCS) {
    const tok = encode({ secret: "SECRET-VALUE-123" }, KEY, { mode: "encrypt", encoding: enc, now: NOW });
    assert.ok(!tok.includes("SECRET-VALUE"));
    assert.equal(decode(tok, KEY, { now: NOW }).secret, "SECRET-VALUE-123");
    assert.ok(!("claims" in inspectUnverified(tok)));
  }
});

test("encrypt wrong key", () => {
  const tok = encode({}, KEY, { mode: "encrypt", now: NOW });
  assert.throws(() => decode(tok, KEY2, { now: NOW }), DecryptionError);
});

test("encrypt every position tamper detected", () => {
  for (const enc of ENCS) {
    const tok = encode({ k: "v" }, KEY, { mode: "encrypt", encoding: enc, now: NOW });
    for (let i = 0; i < tok.length; i++) {
      if (tok[i] === ".") continue;
      assert.throws(() => decode(mutate(tok, i, enc), KEY, { now: NOW }), JWTError, `${enc}@${i}`);
    }
  }
});

test("encrypt nonce randomised", () => {
  const a = encode({ k: 1 }, KEY, { mode: "encrypt", now: NOW });
  const b = encode({ k: 1 }, KEY, { mode: "encrypt", now: NOW });
  assert.notEqual(a, b);
});

test("encrypt header bound as ad", () => {
  const tok = encode({}, KEY, { mode: "encrypt", headers: { x: 1 }, now: NOW });
  const rest = tok.slice(tok.indexOf(".") + 1);
  const other = encode({}, KEY, { mode: "encrypt", headers: { x: 2 }, now: NOW }).split(".")[0];
  assert.throws(() => decode(`${other}.${rest}`, KEY, { now: NOW }), DecryptionError);
});

test("encrypt raw bytes and big payload", () => {
  const rnd = makeRng(777);
  const blob = rnd.bytes(5000);
  const tok = encrypt(blob, KEY, { encoding: "b64" });
  const [, plain] = decrypt(tok, KEY);
  assert.ok(plain.equals(blob));
});

test("encrypt padme hides exact length", () => {
  const lens = new Set();
  for (let n = 1; n < 40; n++) lens.add(encrypt(Buffer.alloc(n, "x"), KEY, { encoding: "b64" }).length);
  assert.ok(lens.size <= 3, `distinct lengths: ${lens.size}`);
});

test("encrypt accept filters", () => {
  const signed = encode({}, KEY, { now: NOW });
  assert.throws(() => decode(signed, KEY, { accept: ["encrypted"], now: NOW }), UnsupportedAlgorithmError);
  const enc = encode({}, KEY, { mode: "encrypt", now: NOW });
  assert.throws(() => decode(enc, KEY, { accept: ["signed", "nested"], now: NOW }), UnsupportedAlgorithmError);
});

// ---------------------------------------------------------------------------
// Nested
// ---------------------------------------------------------------------------
test("nested roundtrip separate keys", () => {
  const tok = encode({ a: 1 }, KEY, { mode: "nested", encryptionKey: KEY2, now: NOW });
  const tc = decodeComplete(tok, KEY, { encryptionKey: KEY2, now: NOW });
  assert.equal(tc.kind, "nested");
  assert.equal(tc.innerHeader.typ, "SJWT");
  assert.throws(() => decode(tok, KEY, { now: NOW }), DecryptionError);
});

test("nested inner signed with other key rejected", () => {
  const inner = sign({ exp: NOW + 99 }, KEY2, { encoding: "b64" });
  const outer = encrypt(inner, KEY, { headers: null, _cty: "SJWT" });
  assert.throws(() => decode(outer, KEY, { now: NOW }), InvalidSignatureError);
});

test("nested inner ascii keeps it small", () => {
  const tok = encode({ a: 1 }, KEY, { mode: "nested", now: NOW });
  assert.ok(tok.length < 700);
});

// ---------------------------------------------------------------------------
// Claims
// ---------------------------------------------------------------------------
function make(kw = {}) {
  const { claims = {}, ...rest } = kw;
  return encode(claims, KEY, { now: NOW, ...rest });
}

test("claims expiry and leeway", () => {
  const tok = make({ expiresIn: 60 });
  decode(tok, KEY, { now: NOW + 59 });
  assert.throws(() => decode(tok, KEY, { now: NOW + 60 }), ExpiredTokenError);
  decode(tok, KEY, { now: NOW + 70, leeway: 15 });
});

test("claims nbf and iat future", () => {
  const tok = make({ notBefore: "1m" });
  assert.throws(() => decode(tok, KEY, { now: NOW + 10 }), ImmatureTokenError);
  decode(tok, KEY, { now: NOW + 61 });
  assert.throws(() => decode(tok, KEY, { now: NOW - 100 }), ImmatureTokenError);
});

test("claims require exp default", () => {
  const tok = make({ expiresIn: null });
  assert.throws(() => decode(tok, KEY, { now: NOW }), MissingClaimError);
  assert.ok("iat" in decode(tok, KEY, { now: NOW, requireExp: false }));
});

test("claims issuer audience subject", () => {
  const tok = make({ issuer: "api", audience: ["web", "ios"], subject: "u1" });
  decode(tok, KEY, { now: NOW, issuer: "api", audience: "ios", subject: "u1" });
  assert.throws(() => decode(tok, KEY, { now: NOW, issuer: "other", audience: "web" }), InvalidIssuerError);
  assert.throws(() => decode(tok, KEY, { now: NOW, issuer: "api", audience: "android" }), InvalidAudienceError);
  assert.throws(() => decode(tok, KEY, { now: NOW }), InvalidAudienceError);
  assert.throws(() => decode(tok, KEY, { now: NOW, audience: "web", subject: "u2" }), InvalidSubjectError);
  assert.throws(() => decode(make(), KEY, { now: NOW, audience: "web" }), MissingClaimError);
});

test("claims max_age and required", () => {
  const tok = make({ expiresIn: "1d" });
  assert.throws(() => decode(tok, KEY, { now: NOW + 120, maxAge: 60 }), ExpiredTokenError);
  assert.throws(() => decode(tok, KEY, { now: NOW, required: ["role"] }), MissingClaimError);
});

test("claims malformed claim types", () => {
  for (const bad of [{ exp: "soon" }, { exp: true }, { nbf: null }, { aud: 5 }, { iss: 3 }]) {
    const tok = sign(bad, KEY);
    assert.throws(
      () => decode(tok, KEY, { now: NOW, requireExp: false, audience: "x" }),
      InvalidClaimError,
      JSON.stringify(bad),
    );
  }
});

test("claims json hardening", () => {
  for (const raw of [Buffer.from('{"a":1,"a":2}'), Buffer.from('{"exp":NaN}'), Buffer.from("[1]"), Buffer.from([0xff, 0xfe]), Buffer.from("nope")]) {
    const tok = sign(raw, KEY);
    assert.throws(() => decode(tok, KEY, { now: NOW, requireExp: false }), DecodeError);
  }
});

test("claims explicit claims win", () => {
  const tok = encode({ exp: NOW + 5, iss: "mine" }, KEY, { issuer: "x", expiresIn: 999, now: NOW });
  const c = decode(tok, KEY, { now: NOW });
  assert.equal(c.exp, NOW + 5);
  assert.equal(c.iss, "mine");
});

test("claims duration parser", () => {
  assert.equal(parseDuration("1h30m"), 5400);
  assert.equal(parseDuration("2d"), 172800);
  assert.equal(parseDuration(90), 90);
  for (const bad of ["", "abc", "-5", "5x", true, Number.NaN]) {
    assert.throws(() => parseDuration(bad), Error);
  }
});

test("claims size limit", () => {
  assert.throws(() => decode("A".repeat(100), KEY, { maxSize: 50 }), DecodeError);
});

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------
test("key sinha text roundtrip and plain string key", () => {
  const text = generate_key();
  const k = SinhaKey.fromSinhaKey(text);
  assert.ok(SinhaKey.fromSinhaKey(k.toSinhaKey()).equals(k));
  const tok = encode({}, text, { now: NOW });
  decode(tok, text, { now: NOW });
});

test("key bad keys rejected", () => {
  for (const bad of ["not a key", Buffer.from("short"), 12, null]) {
    assert.throws(() => encode({}, bad), InvalidKeyError);
  }
  // Flip the final letter (part of the 1-byte key checksum) so the failure is deterministic.
  const clean = generate_key().replace(/\s+/gu, "");
  const badKey = clean.slice(0, -1) + (clean.endsWith("අ") ? "ආ" : "අ");
  assert.throws(() => SinhaKey.fromSinhaKey(badKey), InvalidKeyError);
});

test("key password key", () => {
  const k = SinhaKey.fromPassword("correct horse battery staple", Buffer.alloc(16, "s"), { logn: 8, unsafeLowCost: true });
  const k2 = SinhaKey.fromPassword("correct horse battery staple", Buffer.alloc(16, "s"), { logn: 8, unsafeLowCost: true });
  assert.ok(k.equals(k2));
});

test("key repr hides secret", () => {
  const text = String(KEY);
  assert.ok(!text.includes(Buffer.from(Array.from({ length: 32 }, (_, i) => i)).toString("hex")));
  assert.ok(text.includes("fingerprint"));
});

test("keyring rotation", () => {
  const old = SinhaKey.generate("2026-01");
  const ring = new KeyRing(old);
  const tokOld = encode({}, ring);
  const next = SinhaKey.generate("2026-06");
  ring.add(next, { primary: true });
  const tokNew = encode({}, ring);
  assert.equal(inspectUnverified(tokOld).header.kid, "2026-01");
  assert.equal(inspectUnverified(tokNew).header.kid, "2026-06");
  decode(tokOld, ring);
  decode(tokNew, ring);
  ring.remove("2026-01");
  assert.throws(() => decode(tokOld, ring), UnknownKeyIdError);
});

test("key kid cannot redirect to wrong key", () => {
  const a = SinhaKey.generate("a");
  const b = SinhaKey.generate("b");
  const ring = new KeyRing(a, b);
  const tok = encode({}, a);
  const [, p, t] = tok.split(".");
  const forgedH = segEncode(Buffer.from(JSON.stringify({ alg: "SMAC144", typ: "SJWT", kid: "b" })), "sinhala");
  assert.throws(() => decode(`${forgedH}.${p}.${t}`, ring), JWTError);
});

test("key callable resolver and ring without kid tries all", () => {
  const tok = encode({}, KEY, { now: NOW });
  assert.equal(decode(tok, () => KEY, { now: NOW }).iat, NOW);
  const tok2 = encode({}, KEY2, { now: NOW });
  decode(tok2, new KeyRing(KEY, KEY2), { now: NOW });
});

// ---------------------------------------------------------------------------
// Revocation
// ---------------------------------------------------------------------------
test("revocation revoke and expire", () => {
  const t = [100.0];
  const rl = new RevocationList({ clock: () => t[0] });
  rl.revoke("x", 150);
  assert.equal(rl.isRevoked("x"), true);
  t[0] = 151;
  assert.equal(rl.isRevoked("x"), false);
});

test("revocation consume is one-winner", async () => {
  const rl = new RevocationList();
  const wins = [];
  const results = await Promise.all(
    Array.from({ length: 32 }, async () => {
      await Promise.resolve();
      if (rl.consume("one")) wins.push(1);
    }),
  );
  assert.equal(wins.length, 1);
  assert.equal(results.length, 32);
});

test("revocation decode honours revocations", () => {
  const rl = new RevocationList();
  const tok = encode({}, KEY, { jti: "abc", now: NOW });
  decode(tok, KEY, { now: NOW, revocations: rl });
  rl.revoke("abc");
  assert.throws(() => decode(tok, KEY, { now: NOW, revocations: rl }), RevokedTokenError);
});

// ---------------------------------------------------------------------------
// Issuer
// ---------------------------------------------------------------------------
function makeIssuer(extra = {}) {
  const t = [NOW];
  const jwt = new SinhaJWT(KEY, { issuer: "api", audience: "web", clock: () => t[0], ...extra });
  return { t, jwt };
}

test("issuer pair and verify", () => {
  const { jwt } = makeIssuer();
  const pair = jwt.issuePair("u1", { role: "admin" });
  const c = jwt.verify(pair.access, { tokenUse: "access" });
  assert.equal(c.sub, "u1");
  assert.equal(c.role, "admin");
  assert.equal(c.fam, pair.family);
  assert.throws(() => jwt.verify(pair.refresh, { tokenUse: "access" }), InvalidClaimError);
});

test("issuer expiry via clock", () => {
  const { t, jwt } = makeIssuer();
  const pair = jwt.issuePair("u1");
  t[0] += 16 * 60;
  assert.throws(() => jwt.verify(pair.access), ExpiredTokenError);
  jwt.verify(pair.refresh, { tokenUse: "refresh" });
});

test("issuer refresh rotation and reuse detection", () => {
  const { jwt } = makeIssuer();
  const p1 = jwt.issuePair("u1", { role: "admin" });
  const p2 = jwt.refresh(p1.refresh);
  assert.equal(jwt.verify(p2.access).role, "admin");
  assert.equal(p2.family, p1.family);
  assert.throws(() => jwt.refresh(p1.refresh), ReplayError);
  assert.throws(() => jwt.verify(p2.access), RevokedTokenError);
  assert.throws(() => jwt.refresh(p2.refresh), RevokedTokenError);
});

test("issuer revoke token and family", () => {
  const { jwt } = makeIssuer();
  const p = jwt.issuePair("u1");
  jwt.revoke(p.access);
  assert.throws(() => jwt.verify(p.access), RevokedTokenError);
  jwt.verify(p.refresh, { tokenUse: "refresh" });
  jwt.revoke(p.refresh, { family: true });
  assert.throws(() => jwt.verify(p.refresh, { tokenUse: "refresh" }), RevokedTokenError);
});

test("issuer one-time token", () => {
  const { jwt } = makeIssuer();
  const tok = jwt.issue("u1", null, { ttl: "5m" });
  jwt.verify(tok, { once: true });
  assert.throws(() => jwt.verify(tok, { once: true }), ReplayError);
});

test("issuer wrong audience issuer", () => {
  const { t, jwt } = makeIssuer();
  const other = new SinhaJWT(KEY, { issuer: "evil", audience: "web", clock: () => t[0] });
  assert.throws(() => jwt.verify(other.issue("u")), InvalidIssuerError);
});

test("issuer encrypted and nested modes", () => {
  const { t, jwt } = makeIssuer();
  for (const mode of ["encrypt", "nested"]) {
    const j = new SinhaJWT(KEY, {
      mode,
      issuer: "api",
      clock: () => t[0],
      encryptionKey: mode === "nested" ? KEY2 : null,
    });
    const pair = j.issuePair("u1", { pii: "x" });
    assert.equal(j.verify(pair.access).pii, "x");
    assert.equal(j.refresh(pair.refresh).family, pair.family);
  }
  const j = new SinhaJWT(KEY, { clock: () => t[0], issuer: "api", audience: "web" });
  assert.throws(
    () => j.verify(encode({}, KEY, { mode: "encrypt", now: NOW }), { accept: ["signed"] }),
    UnsupportedAlgorithmError,
  );
});

// ---------------------------------------------------------------------------
// Security
// ---------------------------------------------------------------------------
test("security refresh token cannot be used as access", () => {
  const { jwt } = makeIssuer();
  const pair = jwt.issuePair("u1");
  assert.throws(() => jwt.verify(pair.refresh), InvalidClaimError);
  jwt.verify(pair.access);
});

test("security family revocation outlives the reused token", () => {
  const { t, jwt } = makeIssuer();
  const day = 86400;
  const p1 = jwt.issuePair("u1");
  t[0] += 6 * day;
  const p2 = jwt.refresh(p1.refresh);
  t[0] += day / 2;
  assert.throws(() => jwt.refresh(p1.refresh), ReplayError);
  t[0] = NOW + 8 * day;
  assert.throws(() => jwt.refresh(p2.refresh), RevokedTokenError);
});

test("security absolute session lifetime", () => {
  const { t, jwt } = makeIssuer();
  let pair = jwt.issuePair("u1");
  for (let i = 0; i < 5; i++) {
    t[0] += 5 * 86400;
    pair = jwt.refresh(pair.refresh);
  }
  t[0] += 6 * 86400;
  assert.throws(() => jwt.refresh(pair.refresh), ExpiredTokenError);
});

test("security crit header rejected", () => {
  assert.throws(
    () => decode(sign({ exp: NOW + 9 }, KEY, { headers: { crit: ["x"], x: 1 } }), KEY, { now: NOW }),
    UnsupportedAlgorithmError,
  );
});

test("security weak keys rejected", () => {
  for (const raw of [Buffer.alloc(32, 0), Buffer.alloc(32, 0x41), Buffer.from("ab".repeat(16)), Buffer.from("abc".repeat(12))]) {
    assert.throws(() => SinhaKey.fromBytes(raw), InvalidKeyError);
  }
});

test("security password kdf floor", () => {
  assert.throws(() => SinhaKey.fromPassword("pw", Buffer.alloc(16, "s"), { logn: 8 }), InvalidKeyError);
  assert.throws(() => SinhaKey.fromPassword("pw", Buffer.from("short")), InvalidKeyError);
});

test("security context derived keys are isolated", () => {
  const a = KEY.derive("billing");
  const b = KEY.derive("search");
  const tok = encode({}, a, { now: NOW });
  decode(tok, a, { now: NOW });
  for (const other of [b, KEY]) {
    assert.throws(() => decode(tok, other, { now: NOW }), InvalidSignatureError);
  }
  assert.throws(() => KEY.derive(""), InvalidKeyError);
});

test("security bare string accept and algorithms", () => {
  const tok = encode({}, KEY, { now: NOW });
  decode(tok, KEY, { accept: "signed", algorithms: "SMAC144", now: NOW });
  assert.throws(() => decode(tok, KEY, { accept: "encrypted", now: NOW }), UnsupportedAlgorithmError);
});

test("security unknown kid is a token error", () => {
  const tok = encode({}, SinhaKey.generate("zzz"), { now: NOW });
  assert.throws(() => decode(tok, new KeyRing(SinhaKey.generate("a")), { now: NOW }), InvalidTokenError);
});

test("security bearer extraction", () => {
  assert.equal(extractBearer("Bearer abc.def.ghi"), "abc.def.ghi");
  for (const bad of [null, "", "Bearer", "Bearer a b", "Basic abc", "Bearer  x", "bearer"]) {
    assert.throws(() => extractBearer(bad), DecodeError);
  }
});

test("security unserialisable claims raise jwt error", () => {
  assert.throws(() => encode({ x: Number.NaN }, KEY), JWTError);
  assert.throws(() => encode({ x: () => {} }, KEY), JWTError);
});

test("security empty payload rejected", () => {
  assert.throws(() => sign(Buffer.alloc(0), KEY), Error);
});

test("security decrypt never returns unauthenticated data", () => {
  const tok = encrypt(Buffer.from("top secret payload"), KEY, { encoding: "b64" });
  const [h, n, c] = tok.split(".");
  const forged = [h, n, c, segEncode(Buffer.alloc(16), "b64")].join(".");
  assert.throws(() => decrypt(forged, KEY), DecryptionError);
});

// ---------------------------------------------------------------------------
// Recode
// ---------------------------------------------------------------------------
test("recode preserves validity all modes", () => {
  for (const mode of MODES) {
    for (const [src, dst] of [["sinhala", "b64"], ["b64", "sinhala"]]) {
      const tok = encode({ name: "ශ්‍රී ලංකා", n: 1 }, KEY, { mode, encoding: src, now: NOW });
      const other = recode(tok, dst);
      assert.notEqual(tok, other);
      assert.equal(decode(other, KEY, { now: NOW }).name, "ශ්‍රී ලංකා");
      assert.equal(recode(other, src), tok);
    }
  }
  assert.ok(isAscii(recode(encode({}, KEY), "b64")));
});

test("recode does not launder forgeries", () => {
  const tok = encode({ r: "user" }, KEY, { encoding: "b64", now: NOW });
  const [h, , t] = tok.split(".");
  const forgedPayload = Buffer.from('{"r":"root"}');
  const encodedForged = segEncode(forgedPayload, "b64");
  const forged = recode(`${h}.${encodedForged}.${t}`, "sinhala");
  assert.throws(() => decode(forged, KEY, { now: NOW, requireExp: false }), InvalidSignatureError);
  assert.throws(() => recode("not.a.token!", "sinhala"), DecodeError);
  assert.throws(() => recode(tok, "latin1"), Error);
});

test("recode mac is over decoded bytes with length prefix", () => {
  const a = sign({ exp: NOW + 9 }, KEY, { encoding: "b64" });
  const [h, p, t] = a.split(".");
  const hr = segDecode(h, "b64");
  const pr = segDecode(p, "b64");
  const moved = [
    segEncode(hr.subarray(0, hr.length - 1), "b64"),
    segEncode(Buffer.concat([hr.subarray(hr.length - 1), pr]), "b64"),
    t,
  ].join(".");
  assert.throws(() => decode(moved, KEY, { now: NOW }), JWTError);
});

// ---------------------------------------------------------------------------
// Fuzz
// ---------------------------------------------------------------------------
test("fuzz random corruption never accepted", () => {
  const rnd = makeRng(99);
  for (const mode of MODES) {
    for (const enc of ENCS) {
      const tok = encode({ u: "x".repeat(20) }, KEY, { mode, encoding: enc, now: NOW });
      const chars = [...new Set([...tok].filter((c) => c !== "."))].sort();
      for (let iter = 0; iter < 150; iter++) {
        const t = [...tok];
        const ops = rnd.randint(1, 5);
        for (let k = 0; k < ops; k++) {
          const op = rnd.random();
          const i = rnd.randrange(t.length);
          if (op < 0.5 && t[i] !== ".") t[i] = rnd.choice(chars);
          else if (op < 0.75) t.splice(i, 1);
          else t.splice(i, 0, rnd.choice(chars));
        }
        const bad = t.join("");
        if (bad === tok) continue;
        assert.throws(() => decode(bad, KEY, { now: NOW }), JWTError, `${mode}/${enc}/${iter}`);
      }
    }
  }
});

test("fuzz mac avalanche", () => {
  const base = Buffer.alloc(64, "x");
  const ref = _mac(KEY, "SMAC144", Buffer.from("{}"), base);
  const diffs = [];
  for (let i = 0; i < 64; i++) {
    for (const bit of [0, 7]) {
      const m = Buffer.from(base);
      m[i] ^= 1 << bit;
      const other = _mac(KEY, "SMAC144", Buffer.from("{}"), m);
      diffs.push(popcountBytes(Buffer.from(ref.map((b, j) => b ^ other[j]))));
    }
  }
  const mean = diffs.reduce((a, b) => a + b, 0) / diffs.length;
  assert.ok(mean > 0.4 * 144, `mean ${mean}`);
  assert.ok(mean < 0.6 * 144, `mean ${mean}`);
  assert.ok(Math.min(...diffs) > 40, `min ${Math.min(...diffs)}`);
});

test("fuzz tags unique per key and message", () => {
  const tags = new Set();
  for (const k of [KEY, KEY2]) {
    for (let i = 0; i < 100; i++) {
      tags.add(_mac(k, "SMAC144", Buffer.from("h"), Buffer.from(`p${i}`)).toString("hex"));
    }
  }
  assert.equal(tags.size, 200);
});

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------
test("jwt cli encode decode inspect", () => {
  const kg = runCliTrimmed(["jwt", "keygen"]);
  assert.equal(kg.code, 0, kg.stderr);
  const key = kg.stdout;
  for (const extra of [[], ["--ascii"], ["--mode", "encrypt"], ["--mode", "nested", "--ascii"]]) {
    const encRes = runCliTrimmed(["jwt", "encode", "-k", key, "--claims", '{"r":"x"}', "--sub", "u", ...extra]);
    assert.equal(encRes.code, 0, encRes.stderr);
    const decRes = runCliTrimmed(["jwt", "decode", "-k", key, encRes.stdout]);
    assert.equal(decRes.code, 0, decRes.stderr);
    assert.equal(JSON.parse(decRes.stdout).claims.r, "x");
  }
  const last = runCliTrimmed(["jwt", "encode", "-k", key, "--claims", '{"r":"x"}', "--sub", "u", "--mode", "nested", "--ascii"]);
  const insp = runCliTrimmed(["jwt", "inspect", last.stdout]);
  assert.equal(insp.code, 0, insp.stderr);
});

test("jwt cli sign verify encrypt decrypt commands", () => {
  withTempDir((dir) => {
    const key = runCliTrimmed(["jwt", "keygen"]).stdout;
    const kf = path.join(dir, "k");
    fs.writeFileSync(kf, key + "\n", "utf8");
    try {
      fs.chmodSync(kf, 0o600);
    } catch {}
    const signed = runCliTrimmed(["jwt", "sign", "--key-file", kf, "--claims", '{"a":1}', "--ascii"]);
    assert.equal(signed.code, 0, signed.stderr);
    assert.equal(runCliTrimmed(["jwt", "verify", "--key-file", kf, "-q", signed.stdout]).code, 0);
    assert.equal(runCliTrimmed(["jwt", "decrypt", "--key-file", kf, "-q", signed.stdout]).code, 1);
    const enc = runCliTrimmed(["jwt", "encrypt", "--key-file", kf, "--claims", '{"a":2}', "--ascii"]);
    assert.equal(enc.code, 0, enc.stderr);
    assert.equal(runCliTrimmed(["jwt", "decrypt", "--key-file", kf, "-q", enc.stdout]).code, 0);
    assert.equal(runCliTrimmed(["jwt", "verify", "--key-file", kf, "-q", enc.stdout]).code, 1);
    const dec = runCliTrimmed(["jwt", "decode", "--key-file", kf, "--claims-only", enc.stdout]);
    assert.equal(dec.code, 0, dec.stderr);
    assert.equal(JSON.parse(dec.stdout).a, 2);
    const info = runCliTrimmed(["jwt", "keyinfo", "--key-file", kf]);
    assert.equal(info.code, 0, info.stderr);
    assert.ok(!info.stdout.includes(key));
  });
});

test("jwt cli keygen out is private and never overwrites", () => {
  withTempDir((dir) => {
    const kf = path.join(dir, "k");
    assert.equal(runCliTrimmed(["jwt", "keygen", "--out", kf]).code, 0);
    if (process.platform !== "win32") {
      assert.equal(fs.statSync(kf).mode & 0o777, 0o600);
    }
    assert.equal(runCliTrimmed(["jwt", "keygen", "--out", kf]).code, 1);
  });
});

test("jwt cli rekey and pair", () => {
  withTempDir((dir) => {
    const a = path.join(dir, "a");
    const b = path.join(dir, "b");
    assert.equal(runCliTrimmed(["jwt", "keygen", "--out", a]).code, 0);
    assert.equal(runCliTrimmed(["jwt", "keygen", "--out", b]).code, 0);
    for (const mode of ["sign", "encrypt", "nested"]) {
      const enc = runCliTrimmed(["jwt", "encode", "--key-file", a, "--mode", mode, "--claims", '{"r":1}']);
      assert.equal(enc.code, 0, enc.stderr);
      const rekeyed = runCliTrimmed(["jwt", "rekey", "--old-key-file", a, "--new-key-file", b, enc.stdout]);
      assert.equal(rekeyed.code, 0, rekeyed.stderr);
      assert.equal(runCliTrimmed(["jwt", "decode", "--key-file", b, "-q", rekeyed.stdout]).code, 0);
      assert.equal(runCliTrimmed(["jwt", "decode", "--key-file", a, "-q", rekeyed.stdout]).code, 1);
    }
    const pair = runCliTrimmed(["jwt", "pair", "--key-file", a, "--sub", "u1", "--ascii"]);
    assert.equal(pair.code, 0, pair.stderr);
    const parsed = JSON.parse(pair.stdout);
    assert.equal(runCliTrimmed(["jwt", "decode", "--key-file", a, "-q", parsed.access]).code, 0);
  });
});

test("jwt cli recode command", () => {
  const key = runCliTrimmed(["jwt", "keygen"]).stdout;
  const enc = runCliTrimmed(["jwt", "encode", "-k", key, "--claims", '{"a":1}']);
  assert.equal(enc.code, 0, enc.stderr);
  const asc = runCliTrimmed(["jwt", "recode", enc.stdout]);
  assert.equal(asc.code, 0, asc.stderr);
  assert.ok(isAscii(asc.stdout));
  assert.equal(runCliTrimmed(["jwt", "decode", "-k", key, "-q", asc.stdout]).code, 0);
  const back = runCliTrimmed(["jwt", "recode", "--sinhala", asc.stdout]);
  assert.equal(back.code, 0, back.stderr);
  assert.equal(back.stdout, enc.stdout);
});

test("jwt cli key from env and stdin", () => {
  const key = runCliTrimmed(["jwt", "keygen"]).stdout;
  process.env.TEST_SINHA_KEY = key;
  try {
    assert.equal(runCliTrimmed(["jwt", "keyinfo", "--key-env", "TEST_SINHA_KEY"]).code, 0);
    assert.equal(runCliTrimmed(["jwt", "keyinfo", "--key-env", "NOPE_UNSET_VAR"]).code, 1);
  } finally {
    delete process.env.TEST_SINHA_KEY;
  }
  const stdinRes = runCli(["jwt", "keyinfo", "--key-stdin"], { stdin: key + "\n" });
  assert.equal(stdinRes.code, 0, stdinRes.stderr);
});

test("jwt cli output escapes terminal attacks", () => {
  const key = runCliTrimmed(["jwt", "keygen"]).stdout;
  const evil = { name: "a\u202eb\u001b[31mred\u0085" };
  const enc = runCliTrimmed(["jwt", "encode", "-k", key, "--claims", JSON.stringify(evil)]);
  assert.equal(enc.code, 0, enc.stderr);
  const dec = runCliTrimmed(["jwt", "decode", "-k", key, enc.stdout]);
  assert.equal(dec.code, 0, dec.stderr);
  for (const bad of ["\u202e", "\x1b", "\u0085"]) {
    assert.ok(!dec.stdout.includes(bad), `contains ${JSON.stringify(bad)}`);
  }
  assert.ok(dec.stdout.includes("\\u202e"));
});

test("jwt cli invalid exit code", () => {
  const k1 = runCliTrimmed(["jwt", "keygen"]).stdout;
  const k2 = runCliTrimmed(["jwt", "keygen"]).stdout;
  const enc = runCliTrimmed(["jwt", "encode", "-k", k1]);
  assert.equal(enc.code, 0, enc.stderr);
  const dec = runCliTrimmed(["jwt", "decode", "-k", k2, enc.stdout]);
  assert.equal(dec.code, 1);
  assert.ok(dec.stderr.includes("INVALID"), dec.stderr);
});
