// Package exports, types declaration and version tests.
// Ported from the Python reference tests/test_package.py.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import sinha, * as pkg from "../index.js";
import * as core from "../src/core/index.js";
import * as encoding from "../src/encoding/index.js";
import * as cipher from "../src/cipher/index.js";
import * as hashing from "../src/hashing/index.js";
import * as kdf from "../src/kdf/index.js";
import * as rsa from "../src/rsa/index.js";
import * as jwt from "../src/jwt/index.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkgJson = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));

test("version and exports match top-level", () => {
  assert.equal(pkg.__version__, "1.2.0");
  assert.equal(pkgJson.version, "1.2.0");
  assert.equal(core.perm, pkg.perm);
  assert.equal(encoding.generateKey, pkg.generateKey);
  assert.equal(encoding.generate_key, pkg.generateKey);
  assert.equal(encoding.generate_key, pkg.generate_key);
  assert.equal(kdf.deriveKey, pkg.deriveKey);
  assert.equal(kdf.derive_key, pkg.deriveKey);
  assert.equal(cipher.SinhaCipher, pkg.SinhaCipher);
  assert.equal(hashing.SinhaHash, pkg.SinhaHash);
  assert.equal(pkg.M64, (1n << 64n) - 1n);

  // snake_case aliases match Python
  assert.equal(pkg.sinha_hash, pkg.sinhaHash);
  assert.equal(pkg.sinha_mac, pkg.sinhaMac);
  assert.equal(pkg.mac_verify, pkg.macVerify);
  assert.equal(pkg.derive_key, pkg.deriveKey);
  assert.equal(pkg.encrypt_pk, pkg.encryptPk);
  assert.equal(pkg.key_fingerprint, pkg.keyFingerprint);
  assert.equal(pkg._payload_len, cipher._payloadLen);
  assert.equal(pkg._RC, core.RC);
  assert.equal(pkg._xor_into, core._xorInto);

  const excluded = new Set(["SCRYPT_AVAILABLE", "MIN_BITS"]);
  const rsaPublic = [
    "PrivateKey", "PublicKey", "SinhaRSAError", "decrypt_pk", "encrypt_pk",
    "export_private", "export_public", "generate_keypair", "import_private",
    "import_public", "key_fingerprint", "sign", "verify",
  ];
  for (const name of rsaPublic) {
    assert.ok(!excluded.has(name));
    assert.ok(name in pkg, `missing package export ${name}`);
    assert.equal(pkg[name], rsa[name], name);
  }
  assert.ok(pkg.SCRYPT_AVAILABLE === rsa.SCRYPT_AVAILABLE);
  assert.ok(pkg.SCRYPT_LOGN === rsa.SCRYPT_LOGN);

  assert.equal(pkg.MIN_BITS, 64);
  assert.equal(rsa.MIN_BITS, 2048);
  assert.equal(typeof jwt.encode, "function");
  assert.equal(typeof jwt.decode, "function");
  assert.equal(typeof pkg.jwt.encode, "function");
  assert.equal(typeof pkg.jwt.decode, "function");
  assert.equal(jwt.decode_complete, jwt.decodeComplete);
  assert.equal(jwt.verify_signature, jwt.verifySignature);
  assert.equal(jwt.extract_bearer, jwt.extractBearer);
  assert.equal(jwt.inspect_unverified, jwt.inspectUnverified);
  assert.equal(jwt.parse_duration, jwt.parseDuration);
  assert.equal(jwt.validate_claims, jwt.validateClaims);
  assert.equal(jwt.generate_key, jwt.generateKey);
});

test("default export contains the full public surface", () => {
  assert.equal(sinha.__version__, "1.2.0");
  assert.equal(sinha.perm, pkg.perm);
  assert.equal(sinha.encrypt, pkg.encrypt);
  assert.equal(sinha.decrypt, pkg.decrypt);
  assert.equal(sinha.SinhaCipher, pkg.SinhaCipher);
  assert.equal(sinha.SinhaKey, undefined); // JWT key lives on sinha.jwt
  assert.equal(sinha.jwt.SinhaKey, jwt.SinhaKey);
  const expected = [
    "ROUNDS", "RATE", "TAG_LEN", "M64", "gmul", "ginv", "EXP", "LOG", "SBOX", "MDS",
    "T0", "T1", "T2", "T3", "T4", "T5", "T6", "T7", "RC", "perm", "permBytes",
    "permuteBytesInto", "xof", "_bytes", "ALPHABET", "_INDEX", "_toLetters",
    "_fromLetters", "_group", "_ctEq", "_parseKey", "generateKey", "symbolIndex",
    "isSpace", "checkLetters", "withCheck", "verifyCheck", "correctCheck",
    "LABEL", "MIN_BITS", "MIN_PAYLOAD", "_wrap", "_padme", "_payloadLen",
    "_checkCost", "_secret", "_ad", "encrypt", "decrypt", "SinhaCipher",
    "DOM_HASH", "DOM_MAC", "DOM_ROLL", "HASH_LETTERS", "P61", "SinhaHash",
    "SinhaRoll", "_letters", "sinhaHash", "fingerprint", "sinhaMac", "macVerify",
    "MIN_LOGN", "MAX_LOGN", "MAX_PASSES", "WeakPasswordError", "deriveKey",
    "calibrate", "estimateEntropy", "crackTime", "generatePassphrase",
    "PublicKey", "PrivateKey", "SinhaRSAError", "generateKeypair", "exportPublic",
    "importPublic", "exportPrivate", "importPrivate", "keyFingerprint", "encryptPk",
    "decryptPk", "sign", "verify", "oaepEncode", "oaepDecode", "rsaEncryptKey",
    "rsaDecryptKey", "SCRYPT_AVAILABLE", "SCRYPT_LOGN",
    "sinha_hash", "sinha_mac", "mac_verify", "derive_key", "estimate_entropy",
    "crack_time", "generate_passphrase", "generate_key", "generate_keypair",
    "export_public", "import_public", "export_private", "import_private",
    "key_fingerprint", "encrypt_pk", "decrypt_pk", "check_letters", "with_check",
    "verify_check", "correct_check", "core", "encoding", "cipher", "hashing",
    "kdf", "rsa", "jwt",
  ];
  for (const name of expected) {
    assert.ok(name in sinha, `default export missing ${name}`);
  }
});

test("types declaration and package metadata", () => {
  const dts = fs.readFileSync(path.join(root, "index.d.ts"), "utf8");
  for (const name of [
    "encrypt", "decrypt", "sinhaHash", "generateKeypair", "jwt",
    "SinhaCipher", "SinhaHash", "SinhaKey", "encode", "decode",
  ]) {
    assert.ok(dts.includes(name), `index.d.ts missing ${name}`);
  }
  assert.ok(pkgJson.name === "@ishanoshada/sinha");
  assert.ok(pkgJson.types === "./index.d.ts");
  assert.ok(pkgJson.exports["."].types === "./index.d.ts");
  assert.ok(pkgJson.exports["./jwt"]);
  assert.ok(pkgJson.bin.sinha);
  assert.equal(pkgJson.dependencies, undefined);
});

test("cli bin is executable entry point", () => {
  const bin = fs.readFileSync(path.join(root, "bin", "sinha.js"), "utf8");
  assert.ok(bin.startsWith("#!/usr/bin/env node"));
  const text = fs.readFileSync(path.join(root, "src", "cli.js"), "utf8");
  assert.ok(text.includes("smoke"));
});
