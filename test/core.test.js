// Core, KAT, structural, encoding, KDF, cipher and hashing tests.
// Ported from the Python reference test suite (tests/test_core.py).
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import {
  ALPHABET,
  DOM_HASH,
  DOM_MAC,
  DOM_ROLL,
  HASH_LETTERS,
  LABEL,
  M64,
  MAX_LOGN,
  MAX_PASSES,
  MDS,
  MIN_BITS,
  MIN_LOGN,
  MIN_PAYLOAD,
  P61,
  RATE,
  ROUNDS,
  RC,
  SBOX,
  T0,
  T1,
  T2,
  T3,
  T4,
  T5,
  T6,
  T7,
  TAG_LEN,
  SinhaCipher,
  SinhaHash,
  SinhaRoll,
  WeakPasswordError,
  _check_cost,
  _from_letters,
  _fromLetters,
  _p,
  _to_letters,
  _wrap,
  _xor_into,
  _parseKey,
  calibrate,
  check_letters,
  correct_check,
  crack_time,
  decrypt,
  derive_key,
  encrypt,
  estimate_entropy,
  fingerprint,
  generate_key,
  generate_passphrase,
  ginv,
  gmul,
  mac_verify,
  perm,
  permuteBytesInto,
  sinha_hash,
  sinha_mac,
  verify_check,
  with_check,
  xof,
} from "../index.js";
import { _letters } from "../src/hashing/sponge_hash.js";
import {
  _fromLetters as encFromLetters,
  _toLetters as encToLetters,
  isSpace,
  symbolIndex,
} from "../src/encoding/index.js";
import { makeRng, popcountBytes, flipLetter } from "./helpers.js";

const katRaw = fs.readFileSync(new URL("./core_kat.json", import.meta.url), "utf8");
const KAT = JSON.parse(katRaw);
const permBlock = /"perm":\s*\[([\s\S]*?)\]/.exec(katRaw)[1];
const KAT_PERM = [...permBlock.matchAll(/\d+/g)].map((m) => BigInt(m[0]));
const FAST = { logn: 8, unsafeLowCost: true };

// ---------------------------------------------------------------------------
// structural analysis helpers (ported from the Python reference tests)
// ---------------------------------------------------------------------------
const _PARITY8 = new Uint8Array(256);
for (let x = 0; x < 256; x++) {
  let v = x;
  let parity = 0;
  while (v) {
    parity ^= v & 1;
    v >>>= 1;
  }
  _PARITY8[x] = parity;
}

function diffUniformity(sbox) {
  let worst = 0;
  for (let a = 1; a < 256; a++) {
    const counts = new Int32Array(256);
    for (let x = 0; x < 256; x++) counts[sbox[x] ^ sbox[x ^ a]]++;
    let local = 0;
    for (let i = 0; i < 256; i++) if (counts[i] > local) local = counts[i];
    if (local > worst) worst = local;
  }
  return worst;
}

function nonlinearity(sbox) {
  let worst = 0;
  for (let a = 1; a < 256; a++) {
    const fw = new Int32Array(256);
    for (let x = 0; x < 256; x++) fw[x] = _PARITY8[a & sbox[x]] === 0 ? 1 : -1;
    let h = 1;
    while (h < 256) {
      for (let i = 0; i < 256; i += h * 2) {
        for (let j = i; j < i + h; j++) {
          const x = fw[j];
          const y = fw[j + h];
          fw[j] = x + y;
          fw[j + h] = x - y;
        }
      }
      h *= 2;
    }
    let local = 0;
    for (let i = 0; i < 256; i++) local = Math.max(local, Math.abs(fw[i]));
    worst = Math.max(worst, local);
  }
  return 128 - Math.floor(worst / 2);
}

function algebraicDegree(sbox) {
  let maxDeg = 0;
  for (let bit = 0; bit < 8; bit++) {
    const anf = new Uint8Array(256);
    for (let x = 0; x < 256; x++) anf[x] = (sbox[x] >> bit) & 1;
    for (let i = 0; i < 8; i++) {
      for (let x = 0; x < 256; x++) {
        if (x & (1 << i)) anf[x] ^= anf[x ^ (1 << i)];
      }
    }
    for (let x = 0; x < 256; x++) {
      if (anf[x]) {
        let v = x;
        let count = 0;
        while (v) {
          v &= v - 1;
          count++;
        }
        if (count > maxDeg) maxDeg = count;
      }
    }
  }
  return maxDeg;
}

function matrixRankGf(mat) {
  const m = mat.map((row) => row.slice());
  const rows = m.length;
  const cols = m[0].length;
  let rank = 0;
  for (let c = 0; c < cols; c++) {
    let pivot = -1;
    for (let i = rank; i < rows; i++) {
      if (m[i][c]) {
        pivot = i;
        break;
      }
    }
    if (pivot === -1) continue;
    [m[rank], m[pivot]] = [m[pivot], m[rank]];
    const inv = ginv(m[rank][c]);
    m[rank] = m[rank].map((v) => gmul(inv, v));
    for (let i = 0; i < rows; i++) {
      if (i !== rank && m[i][c]) {
        const factor = m[i][c];
        m[i] = m[i].map((v, j) => v ^ gmul(factor, m[rank][j]));
      }
    }
    rank++;
  }
  return rank;
}

function branchNumber(mat) {
  const n = mat.length;
  let worst = 99;
  for (let i = 0; i < n; i++) {
    for (let v = 1; v < 256; v++) {
      const y = Array.from({ length: n }, (_, r) => gmul(mat[r][i], v));
      worst = Math.min(worst, 1 + y.filter((z) => z).length);
    }
  }
  for (let i = 0; i < n; i++) {
    for (let j = i + 1; j < n; j++) {
      for (const v of [1, 0x55, 0xaa]) {
        const y = Array.from({ length: n }, (_, r) => gmul(mat[r][i], v) ^ gmul(mat[r][j], 1));
        worst = Math.min(worst, 2 + y.filter((z) => z).length);
      }
    }
  }
  return worst;
}

function* combinations(items, k) {
  const n = items.length;
  const idx = Array.from({ length: k }, (_, i) => i);
  if (k > n) return;
  for (;;) {
    yield idx.map((i) => items[i]);
    let pos = k - 1;
    while (pos >= 0 && idx[pos] === n - k + pos) pos--;
    if (pos < 0) return;
    idx[pos]++;
    for (let j = pos + 1; j < k; j++) idx[j] = idx[j - 1] + 1;
  }
}

function bytesAsPermuted(bs) {
  const out = Buffer.alloc(64);
  const cols = new Array(8);
  for (let i = 0; i < 8; i++) cols[i] = bs.readBigUInt64LE(i * 8);
  const permuted = perm(cols);
  for (let i = 0; i < 8; i++) out.writeBigUInt64LE(BigInt.asUintN(64, permuted[i]), i * 8);
  return out;
}

function oneRound(cols, rc) {
  const T = [T0, T1, T2, T3, T4, T5, T6, T7];
  const out = new Array(8);
  const byte = (v, shift) => Number((v >> BigInt(shift)) & 255n);
  for (let k = 0; k < 8; k++) {
    let value = 0n;
    for (let i = 0; i < 8; i++) {
      const col = cols[(k + i) % 8];
      value ^= T[i][byte(col, (i * 8) % 64)];
    }
    out[k] = BigInt.asUintN(64, value ^ rc[k]);
  }
  return out;
}

function permReference(cols) {
  let state = cols.map((v) => BigInt.asUintN(64, BigInt(v)));
  for (const rc of RC) state = oneRound(state, rc);
  return state;
}

// ---------------------------------------------------------------------------
// Core & KATs
// ---------------------------------------------------------------------------
test("constants, tables and GF axioms", () => {
  assert.equal(ROUNDS, 12);
  assert.equal(RATE, 16);
  assert.equal(TAG_LEN, 16);
  assert.equal(M64, (1n << 64n) - 1n);
  assert.equal(SBOX.length, 256);
  assert.equal(MDS.length, 8);
  for (const table of [T0, T1, T2, T3, T4, T5, T6, T7]) assert.equal(table.length, 256);

  assert.equal(ginv(0), 0);
  for (let a = 1; a < 256; a++) {
    const inv = ginv(a);
    assert.equal(gmul(a, inv), 1);
    assert.equal(gmul(inv, a), 1);
    assert.equal(gmul(a, 0), 0);
    assert.equal(gmul(0, a), 0);
    assert.equal(gmul(a, 1), a);
  }
  assert.equal(gmul(0x57, 0x83), gmul(0x83, 0x57));
});

test("KAT vectors and wrap roundtrip", () => {
  const cols = Array.from({ length: 8 }, (_, i) => ((0x0123456789abcdefn * BigInt(i + 1)) & M64));
  assert.deepEqual(perm(cols), KAT_PERM);
  assert.equal(sinha_hash("abc"), KAT.hash_abc);
  assert.equal(sinha_hash("ශ්‍රී ලංකා".repeat(40)), KAT.hash_long);
  assert.equal(sinha_mac(Buffer.alloc(32, "k"), Buffer.from("data".repeat(50)), 24), KAT.mac);
  assert.equal(xof(Buffer.from("x".repeat(37)), 70, 12).toString("hex"), KAT.xof);

  const key = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
  const nonce = Buffer.from(Array.from({ length: 16 }, (_, i) => 100 + i));
  for (const n of [0, 1, 15, 16, 17, 64, 100]) {
    const data = Buffer.from(Array.from({ length: n }, (_, i) => (i * 7) % 256));
    const ad = Buffer.from("ad".repeat(n));
    const [ct, tag] = _wrap(key, nonce, ad, data, false);
    assert.deepEqual([ct.toString("hex"), tag.toString("hex")], KAT[`wrap${n}`]);
    assert.ok(_wrap(key, nonce, ad, ct, true)[0].equals(data));
  }
});

test("fast permutation matches reference and _xor_into", () => {
  const cols = [0n, 1n, 2n, 3n, 4n, 5n, 6n, 7n];
  const out1 = perm(cols);
  assert.equal(out1.length, 8);
  assert.deepEqual(out1, perm(cols));
  assert.notDeepEqual(out1, cols);

  const rnd = makeRng(1234);
  for (let i = 0; i < 500; i++) {
    const rcols = Array.from({ length: 8 }, () => rnd.getrandbits(64));
    assert.deepEqual(perm(rcols), permReference(rcols));
  }

  const st = Uint8Array.from({ length: 64 }, (_, i) => i);
  const ref = Uint8Array.from(st);
  for (const [off, data] of [[0, Buffer.alloc(0)], [0, Buffer.from([0xff])], [5, Buffer.from("abc".repeat(5))], [48, Buffer.from(Array.from({ length: 16 }, (_, i) => i))]]) {
    _xor_into(st, off, data);
    for (let i = 0; i < data.length; i++) ref[off + i] ^= data[i];
    assert.deepEqual(Array.from(st), Array.from(ref));
  }
  assert.equal(st.length, 64);
});

// ---------------------------------------------------------------------------
// Structural properties
// ---------------------------------------------------------------------------
test("S-box and MDS properties", () => {
  assert.equal(new Set(SBOX).size, 256);
  assert.equal(Array.from(SBOX).filter((v, x) => v === x).length, 0);
  assert.equal(Array.from(SBOX).filter((v, x) => v === (x ^ 255)).length, 0);
  assert.equal(diffUniformity(SBOX), 4);
  assert.equal(nonlinearity(SBOX), 112);
  assert.equal(algebraicDegree(SBOX), 7);

  assert.equal(matrixRankGf(MDS), 8);
  const indexes = [0, 1, 2, 3, 4, 5, 6, 7];
  for (const k of [2, 3, 4]) {
    for (const rs of combinations(indexes, k)) {
      for (const cs of combinations(indexes, k)) {
        const sub = rs.map((r) => cs.map((c) => MDS[r][c]));
        assert.equal(matrixRankGf(sub), k);
      }
    }
  }
  assert.equal(branchNumber(MDS), 9);
});

test("permutation diffusion and avalanche", () => {
  let rng = makeRng(0);
  const seen = new Set();
  for (let i = 0; i < 500; i++) seen.add(bytesAsPermuted(rng.bytes(64)).toString("hex"));
  assert.equal(seen.size, 500);

  rng = makeRng(1234);
  let flips = 0;
  for (let i = 0; i < 48; i++) {
    const pt = rng.bytes(64);
    const ct = bytesAsPermuted(pt);
    const bit = rng.randrange(512);
    const pt2 = Buffer.from(pt);
    pt2[bit >> 3] ^= 1 << (bit & 7);
    const ct2 = bytesAsPermuted(pt2);
    flips += popcountBytes(Buffer.from(ct.map((b, j) => b ^ ct2[j])));
  }
  const avalanche = flips / 48;
  assert.ok(avalanche >= 240, `avalanche ${avalanche} < 240`);
  assert.ok(avalanche <= 272, `avalanche ${avalanche} > 272`);

  rng = makeRng(99);
  let byteFlips = 0;
  for (let i = 0; i < 24; i++) {
    const pt = rng.bytes(64);
    const bit = rng.randrange(512);
    const pt2 = Buffer.from(pt);
    pt2[bit >> 3] ^= 1 << (bit & 7);
    let c1 = new Array(8);
    let c2 = new Array(8);
    for (let j = 0; j < 8; j++) {
      c1[j] = pt.readBigUInt64LE(j * 8);
      c2[j] = pt2.readBigUInt64LE(j * 8);
    }
    for (let ri = 0; ri < ROUNDS; ri++) {
      c1 = oneRound(c1, RC[ri]);
      c2 = oneRound(c2, RC[ri]);
    }
    const b1 = Buffer.alloc(64);
    const b2 = Buffer.alloc(64);
    for (let j = 0; j < 8; j++) {
      b1.writeBigUInt64LE(BigInt.asUintN(64, c1[j]), j * 8);
      b2.writeBigUInt64LE(BigInt.asUintN(64, c2[j]), j * 8);
    }
    for (let j = 0; j < 64; j++) if (b1[j] !== b2[j]) byteFlips++;
  }
  assert.ok(byteFlips / 24 >= 63.0, `byte flips ${byteFlips / 24} < 63.0`);
  assert.equal(new Set(RC.map((rc) => Number(rc[0] & 0xffn))).size, ROUNDS);
});

test("sponge XOF and AEAD duplex wrap", () => {
  assert.ok(xof(Buffer.alloc(0), 0, 8).equals(Buffer.alloc(0)));
  assert.equal(xof(Buffer.from("abc"), 40, 8).length, 40);
  assert.ok(xof(Buffer.from("t"), 32, DOM_HASH).equals(xof(Buffer.from("t"), 32, DOM_HASH)));
  const a = xof(Buffer.from("hello world"), 32, DOM_HASH);
  const b = xof(Buffer.from("hello worle"), 32, DOM_HASH);
  const flips = popcountBytes(Buffer.from(a.map((v, i) => v ^ b[i])));
  assert.ok(flips >= 110 && flips <= 146, `xof flips ${flips}`);
  assert.ok(!xof(Buffer.from("x"), 32, DOM_HASH).equals(xof(Buffer.from("x"), 32, DOM_MAC)));
  assert.ok(!xof(Buffer.from("x"), 32, DOM_HASH).equals(xof(Buffer.from("x"), 32, DOM_ROLL)));
  assert.ok(!xof(Buffer.from("x"), 32, DOM_HASH).equals(xof(Buffer.from("x"), 32, 5)));
  assert.ok(!xof(Buffer.from("a"), 32, DOM_HASH).equals(xof(Buffer.from("a\x00"), 32, DOM_HASH)));
  assert.ok(!xof(Buffer.from("a"), 32, DOM_HASH).equals(xof(Buffer.from("a" + "\x00".repeat(16)), 32, DOM_HASH)));

  const key = Buffer.alloc(32, 0x42);
  const nonce = Buffer.alloc(16, 0x00);
  const ad = Buffer.from("header");
  const [ct, tag] = _wrap(key, nonce, ad, Buffer.from("secret"), false);
  assert.equal(tag.length, TAG_LEN);
  assert.ok(_wrap(key, nonce, ad, ct, true)[0].equals(Buffer.from("secret")));
  assert.notEqual(tag.toString("hex"), _wrap(key, nonce, ad, Buffer.from("secreu"), false)[1].toString("hex"));
  assert.notEqual(tag.toString("hex"), _wrap(key, Buffer.from([...nonce.subarray(0, 15), 1]), ad, Buffer.from("secret"), false)[1].toString("hex"));
  assert.notEqual(tag.toString("hex"), _wrap(key, nonce, Buffer.from("HEADER"), Buffer.from("secret"), false)[1].toString("hex"));
  assert.notEqual(tag.toString("hex"), _wrap(Buffer.alloc(32, 0x43), nonce, ad, Buffer.from("secret"), false)[1].toString("hex"));
  const [ctEmpty] = _wrap(key, nonce, Buffer.alloc(0), Buffer.from("x"), false);
  assert.ok(_wrap(key, nonce, Buffer.alloc(0), ctEmpty, true)[0].equals(Buffer.from("x")));
});

// ---------------------------------------------------------------------------
// Encoding, KDF, cipher and hashing
// ---------------------------------------------------------------------------
test("alphabet, key generation and check codes", () => {
  assert.equal(ALPHABET.length, 64);
  assert.equal(new Set(ALPHABET).size, 64);
  assert.equal(symbolIndex(ALPHABET[0]), 0);
  assert.equal(symbolIndex(ALPHABET[63]), 63);
  assert.equal(isSpace(" "), true);
  assert.ok(encFromLetters(encToLetters(Buffer.from("abc"))).equals(Buffer.from("abc")));

  const k11 = generate_key(11);
  assert.equal(k11.split(" ").length, 4);
  assert.equal(k11.replaceAll(" ", "").length, 44);
  const k0 = generate_key(0);
  assert.ok(!k0.includes(" "));
  assert.equal(k0.length, 44);

  const demo = "කඛගඝඞඅආ";
  const chk = check_letters(demo);
  assert.equal(chk.length, 2);
  const coded = with_check(demo);
  assert.equal(coded, demo + chk);
  assert.equal(verify_check(coded), true);
  assert.deepEqual(correct_check(coded), [coded, "ok"]);

  const flippedCheck0 = flipLetter(coded, coded.length - 2, ALPHABET);
  assert.deepEqual(correct_check(flippedCheck0), [coded, "corrected@check0"]);
  const flippedCheck1 = flipLetter(coded, coded.length - 1, ALPHABET);
  assert.deepEqual(correct_check(flippedCheck1), [coded, "corrected@check1"]);
  assert.equal(correct_check(coded.slice(0, 2))[1], "uncorrectable");
  assert.equal(verify_check(coded.slice(0, 1)), false);
  assert.throws(() => check_letters("not-sinhala-abc"));

  for (let i = 0; i < demo.length; i++) {
    for (let delta = 1; delta < 64; delta++) {
      const corrupted = Array.from(demo);
      corrupted[i] = ALPHABET[(ALPHABET.indexOf(corrupted[i]) + delta) % 64];
      const [fixed, status] = correct_check(corrupted.join("") + coded.slice(-2));
      assert.equal(fixed, coded);
      assert.equal(status, `corrected@${i}`);
    }
  }
});

test("KDF, entropy, passphrase and crack time", () => {
  assert.equal(MIN_LOGN, 20);
  assert.equal(MAX_LOGN, 22);
  assert.equal(MAX_PASSES, 8);
  assert.ok((1n << BigInt(MIN_LOGN)) * 64n >= 64n * 1024n * 1024n);

  const salt = Buffer.from("salt123456789012");
  const k1 = derive_key(Buffer.from("pw"), salt, 10, 1);
  assert.equal(k1.length, 32);
  assert.ok(k1.equals(derive_key(Buffer.from("pw"), salt, 10, 1)));
  assert.ok(!k1.equals(derive_key(Buffer.from("pw"), Buffer.from("salt123456789013"), 10, 1)));
  assert.ok(!k1.equals(derive_key(Buffer.from("pw"), salt, 10, 2)));

  _check_cost("pw", MIN_LOGN, 1, false);
  assert.throws(() => _check_cost("pw", 14, 1, false));

  const [logn, passes] = calibrate(0.05);
  assert.ok(logn >= MIN_LOGN && logn <= MAX_LOGN);
  assert.ok(passes >= 1 && passes <= MAX_PASSES);

  assert.equal(estimate_entropy(""), 0.0);
  const phrase = generate_passphrase(128, 3);
  for (const word of phrase.split(" ")) assert.ok(word.length <= 6, `word too long: ${word}`);
  for (const [pw, lo, hi] of [
    ["a", 0, 10],
    ["password", 0, 15],
    ["password123", 0, 64],
    ["MySecret123!", 20, 60],
    ["correct horse battery staple", 30, 60],
    [phrase, 100, 200],
  ]) {
    const bits = estimate_entropy(pw);
    assert.ok(bits >= lo, `${pw}: ${bits} < ${lo}`);
    assert.ok(bits <= hi, `${pw}: ${bits} > ${hi}`);
  }

  assert.match(crack_time(10, 1e6), /seconds/);
  assert.match(crack_time(28, 1e6), /minutes/);
  assert.match(crack_time(34, 1e6), /hours/);
  assert.match(crack_time(39, 1e6), /days/);
  assert.match(crack_time(128, 1e6), /years/);
});

test("encrypt/decrypt modes, padme buckets and tamper rejection", () => {
  assert.ok(LABEL.equals(Buffer.from("SINHA3.1")));
  assert.equal(MIN_BITS, 64);
  assert.equal(MIN_PAYLOAD, 64);

  const key = generate_key();
  const phrase = generate_passphrase(128);

  assert.equal(decrypt(encrypt("", { key }), { key }), "");
  const ctStr = encrypt("ආයුබෝවන්", { key, group: 4 });
  assert.equal(decrypt(ctStr, { key }), "ආයුබෝවන්");

  const raw = Buffer.from([0x00, 0x01, 0x02, ...Buffer.from("hello")]);
  const ctBytes = encrypt(raw, { key });
  assert.ok(decrypt(ctBytes, { key, asStr: false }).equals(raw));

  assert.throws(() => encrypt("secret", "password123", FAST), WeakPasswordError);
  const ctWeak = encrypt("x", "1234", { allowWeak: true, ...FAST });
  assert.equal(decrypt(ctWeak, "1234", FAST), "x");
  const ctPw = encrypt("hello", phrase, FAST);
  assert.equal(decrypt(ctPw, phrase, FAST), "hello");
  assert.throws(() => decrypt(ctPw, generate_passphrase(128), FAST));
  assert.throws(() => encrypt("x"));
  assert.throws(() => encrypt("x", phrase, { logn: 8, unsafeLowCost: false }));

  const cipher = new SinhaCipher(phrase, { key, passes: 1, ...FAST });
  const ctDual = cipher.encrypt("dual-msg", { group: 0 });
  assert.ok(!ctDual.includes(" "));
  assert.equal(cipher.decrypt(ctDual), "dual-msg");
  assert.ok(cipher.decrypt(ctDual, { asStr: false }).equals(Buffer.from("dual-msg")));
  assert.throws(() => cipher.decrypt(flipLetter(ctDual, ctDual.length - 1, ALPHABET)));

  const ctKey = encrypt("hello", { key });
  assert.throws(() => decrypt(flipLetter(ctKey, ctKey.length - 1, ALPHABET), { key }));

  const lens = {};
  for (const n of [0, 10, 50, 100, 500]) {
    lens[n] = _from_letters(encrypt(Buffer.alloc(n, 0x78), { key, group: 0 })).length;
  }
  assert.equal(lens[0], lens[10]);
  assert.equal(lens[10], lens[50]);
  assert.ok(lens[100] > lens[50]);
  assert.ok(lens[500] > lens[100]);
});

test("hashing, MAC, fingerprint and rolling hash", () => {
  assert.equal(DOM_HASH, 8);
  assert.equal(DOM_MAC, 9);
  assert.equal(DOM_ROLL, 10);
  assert.equal(HASH_LETTERS, 43);
  assert.equal(P61, (1n << 61n) - 1n);

  const h1 = new SinhaHash(Buffer.from("hello "));
  const h2 = h1.copy();
  h1.update(Buffer.from("world"));
  h2.update(Buffer.from("planet"));
  assert.ok(!h1.digest().equals(h2.digest()));
  assert.equal(h1.digest(64).length, 64);
  assert.equal(h1.letters(43, 0), sinha_hash("hello world"));
  assert.notEqual(sinha_hash(""), sinha_hash("a"));
  assert.notEqual(sinha_hash("abc"), sinha_hash("abd"));
  assert.equal(sinha_hash(new Uint8Array([97, 98, 99]), { letters: 16, group: 4 }).split(" ").length, 4);

  const stream = new SinhaHash();
  for (const ch of "hello") stream.update(ch);
  assert.equal(stream.letters(), sinha_hash("hello"));

  const nfd = "é".normalize("NFD");
  const nfc = "é".normalize("NFC");
  assert.equal(sinha_hash(nfd), sinha_hash(nfc));
  assert.notEqual(sinha_hash(nfd, { normalize: false }), sinha_hash(nfc, { normalize: false }));

  assert.equal(fingerprint("ishan", 8).length, 8);
  assert.equal(fingerprint("ishan", 10).length, 10);
  assert.equal(new Set(Array.from({ length: 200 }, (_, i) => fingerprint(`user${i}`))).size, 200);

  const tag = sinha_mac("k", "msg", 22);
  assert.equal(tag.length, 22);
  assert.equal(mac_verify("k", "msg", tag, 22), true);
  assert.equal(mac_verify("k", "msg", tag.slice(0, -1), 22), false);
  assert.equal(mac_verify("k2", "msg", tag, 22), false);
  assert.equal(mac_verify("k", "other", tag, 22), false);

  const r1 = new SinhaRoll("fixed");
  const r2 = new SinhaRoll("fixed");
  const rRand = new SinhaRoll();
  assert.equal(r1.base, r2.base);
  assert.equal(r1.hash("item"), r2.hash("item"));
  assert.equal(r1.hash(Buffer.from("item")), r2.hash(new Uint8Array(Buffer.from("item"))));
  assert.equal(SinhaRoll.bucketOf(r1.hash("item"), 128), r1.bucket("item", 128));
  assert.ok(rRand.bucket("item", 64) < 64);
  assert.deepEqual(r1.findAll("abababa", "aba"), [0, 2, 4]);
  assert.deepEqual(r1.findAll("aaaa", "aa"), [0, 1, 2]);
  assert.deepEqual(r1.findAll("abc", ""), []);
  assert.deepEqual(r1.findAll("abc", "abcd"), []);
  assert.equal(new Set(Array.from({ length: 5000 }, (_, i) => r1.hash(`item${i}`))).size, 5000);
  const buckets = new Map();
  for (let i = 0; i < 10000; i++) {
    const b = r1.bucket(`k${i}`, 16);
    buckets.set(b, (buckets.get(b) ?? 0) + 1);
  }
  const counts = [...buckets.values()];
  assert.ok(Math.max(...counts) - Math.min(...counts) < 300);
});

// Extra internal helpers smoke checks (matching encoded helpers used by the port).
test("internal letter helpers", () => {
  assert.equal(_letters(Buffer.from("abc"), 4).length, 4);
  assert.equal(_to_letters(Buffer.from("abc")), encToLetters(Buffer.from("abc")));
  assert.ok(encFromLetters(encToLetters(Buffer.from("abc"))).equals(Buffer.from("abc")));
  const key = generate_key();
  const rawKey = _parseKey(key);
  assert.equal(rawKey.length, 32);
});
