// RSA public-key crypto tests. Ported from the Python reference tests/test_rsa.py.
import test from "node:test";
import assert from "node:assert/strict";

import * as sinha from "../index.js";
import {
  ALPHABET,
  PrivateKey,
  PublicKey,
  SCRYPT_AVAILABLE,
  SinhaRSAError,
  WeakPasswordError,
  _from_letters,
  _to_letters,
  decrypt_pk,
  encrypt_pk,
  export_private,
  export_public,
  generate_keypair,
  generate_passphrase,
  import_private,
  import_public,
  key_fingerprint,
  sign,
  verify,
} from "../index.js";
import { modPow } from "../src/util.js";
import { flipLetter } from "./helpers.js";

const FAST = { logn: 8, unsafeLowCost: true };
const [pub, prv] = generate_keypair(1024, { unsafeSmall: true });
const [pub2, prv2] = generate_keypair(1024, { unsafeSmall: true });

test("version and exports", () => {
  assert.equal(sinha.__version__, "1.2.0");
  for (const name of ["generateKeypair", "encryptPk", "decryptPk", "sign", "verify"]) {
    assert.equal(typeof sinha[name], "function", name);
  }
  for (const name of ["generate_keypair", "encrypt_pk", "decrypt_pk", "sign", "verify"]) {
    assert.equal(typeof sinha[name], "function", name);
  }
});

test("key classes and policy", () => {
  assert.equal(pub.bits, 1024);
  assert.equal(pub.size, 128);
  assert.match(String(pub), /1024 bits/);
  assert.match(String(prv), /secret hidden/);
  assert.ok(!String(prv).includes(String(prv.d)));
  assert.equal(prv.public.n, pub.n);
  assert.equal(prv._raw(modPow(42n, pub.e, pub.n)), 42n);

  assert.throws(() => generate_keypair(1024)); // below default floor
  assert.throws(() => generate_keypair(512, { unsafeSmall: true })); // below hard floor
  assert.throws(() => generate_keypair(1025, { unsafeSmall: true })); // not multiple of 16
  assert.throws(() => generate_keypair(2050));
});

test("roundtrip sizes and types", () => {
  const cases = [
    ["", true],
    ["a", true],
    ["ආයුබෝවන් 🔐", true],
    ["x".repeat(500), true],
    [Buffer.concat(Array.from({ length: 100 }, () => Buffer.from([0x00, 0x01, 0xff]))), false],
  ];
  for (const [msg, isText] of cases) {
    const c = encrypt_pk(msg, pub);
    const plain = decrypt_pk(c, prv, { asStr: isText });
    if (isText) assert.equal(plain, msg);
    else assert.ok(plain.equals(msg));
  }
});

test("probabilistic encryption", () => {
  assert.notEqual(encrypt_pk("same", pub), encrypt_pk("same", pub));
});

test("wrong key and tamper rejected", () => {
  const c = encrypt_pk("secret", pub);
  assert.throws(() => decrypt_pk(c, prv2), SinhaRSAError);
  const flat = c.replaceAll(" ", "");
  for (const i of [0, 10, Math.floor(flat.length / 2), flat.length - 1]) {
    assert.throws(() => decrypt_pk(flipLetter(flat, i, ALPHABET), prv), SinhaRSAError);
  }
  assert.throws(() => decrypt_pk("abc", prv), SinhaRSAError);
  assert.throws(() => decrypt_pk(flat.slice(0, -4), prv), SinhaRSAError);
});

test("sign/verify", () => {
  const sig = sign("pay 100", prv);
  assert.equal(verify("pay 100", sig, pub), true);
  assert.equal(verify("pay 900", sig, pub), false);
  assert.equal(verify("pay 100", sig, new pub2.constructor(pub2.n)), false);
  const flat = sig.replaceAll(" ", "");
  assert.equal(verify("pay 100", flipLetter(flat, Math.floor(flat.length / 2), ALPHABET), pub), false);
  assert.equal(verify("pay 100", flat.slice(0, -4), pub), false);
  assert.equal(verify("pay 100", "not letters", pub), false);
  assert.notEqual(sign("m", prv), sign("m", prv));
  const sigB = sign(Buffer.from([0x00, 0x01, ...Buffer.from("contract-v1")]), prv);
  assert.equal(verify(Buffer.from([0x00, 0x01, ...Buffer.from("contract-v1")]), sigB, pub), true);
  assert.equal(verify(Buffer.from([0x00, 0x01, ...Buffer.from("contract-v2")]), sigB, pub), false);
});

test("key text sealing and fingerprint", () => {
  const pubTxt = export_public(pub, 8);
  const pubParsed = import_public(pubTxt);
  const prvParsed = import_private(export_private(prv, null, { group: 8 }));
  assert.deepEqual([pubParsed.n, prvParsed.d], [pub.n, prv.d]);
  assert.equal(key_fingerprint(pub), key_fingerprint(pubParsed));
  assert.notEqual(key_fingerprint(pub), key_fingerprint(pub2));

  assert.throws(() => import_public(flipLetter(pubTxt.replaceAll(" ", ""), 7, ALPHABET)));
  assert.throws(() => import_private(pubTxt));
  assert.throws(() => export_private(prv, "pw", { kdf: "invalid" }));
  assert.throws(() => import_private(export_private(prv), null, { kdf: "invalid" }));
});

test("sinha kdf sealed private key", () => {
  const pw = generate_passphrase(128);
  const sealed = export_private(prv, pw, { kdf: "sinha", ...FAST });
  assert.equal(import_private(sealed, pw, { kdf: "sinha", ...FAST }).d, prv.d);
  assert.throws(() => import_private(sealed, pw, FAST));
  assert.throws(() => import_private(sealed, "wrong " + pw, { kdf: "sinha", ...FAST }));
  assert.throws(() => import_private(export_private(prv), pw, FAST));
});

test("scrypt sealed private key", { skip: !SCRYPT_AVAILABLE }, () => {
  const pw = generate_passphrase(128);
  const sealed = export_private(prv, pw, { scryptLogn: 15 });
  assert.equal(import_private(sealed, pw).d, prv.d);
  assert.throws(() => import_private(sealed, "wrong " + pw));
  assert.throws(() => import_private(sealed));
  assert.throws(() => export_private(prv, "password123", { scryptLogn: 15 }), WeakPasswordError);
  const flat = sealed.replaceAll(" ", "");
  for (const i of [4, 8, 30, Math.floor(flat.length / 2), flat.length - 1]) {
    assert.throws(() => import_private(flipLetter(flat, i, ALPHABET), pw));
  }
  const blob = Buffer.from(_from_letters(flat));
  blob[4] = 40;
  assert.throws(() => import_private(_to_letters(blob), pw));
});

// Keep direct class imports covered for parity with the Python key-class tests.
test("PublicKey and PrivateKey constructors", () => {
  const pubAgain = new PublicKey(pub.n);
  assert.equal(pubAgain.bits, 1024);
  const prvAgain = new PrivateKey(prv.p, prv.q);
  assert.equal(prvAgain.public.n, pub.n);
  assert.equal(prvAgain.d, prv.d);
});
