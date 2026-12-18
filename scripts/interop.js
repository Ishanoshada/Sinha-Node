// Optional cross-language interoperability check against the Python reference.
//
// Run with:  npm run test:interop
// The Python reference is located at SINHA_PYTHON_PATH, or ../sinha next to
// this repository. If Python or the reference is missing, the check is skipped.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  SinhaRoll,
  checkLetters,
  correctCheck,
  crackTime,
  decrypt,
  decryptPk,
  deriveKey,
  encrypt,
  encryptPk,
  estimateEntropy,
  exportPrivate,
  exportPublic,
  fingerprint,
  generateKey,
  generateKeypair,
  importPrivate,
  importPublic,
  jwt,
  keyFingerprint,
  sign,
  sinhaHash,
  sinhaMac,
  verify,
  verifyCheck,
  withCheck,
} from "../index.js";

const { SinhaKey } = jwt;

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const REF = process.env.SINHA_PYTHON_PATH || path.resolve(ROOT, "..", "sinha");
const PYTHON = process.env.PYTHON || (process.platform === "win32" ? "python" : "python3");

let checks = 0;
function eq(actual, expected, label) {
  assert.deepEqual(actual, expected, label);
  checks++;
}
function ok(value, label) {
  assert.ok(value, label);
  checks++;
}

const PY_PRELUDE = `import sys, json\nsys.path.insert(0, ${JSON.stringify(REF)})\nP = json.load(sys.stdin)\n`;

function runPy(code, payload = {}) {
  const res = spawnSync(PYTHON, ["-c", PY_PRELUDE + code], {
    input: JSON.stringify(payload),
    encoding: "utf8",
    env: { ...process.env, PYTHONIOENCODING: "utf-8", PYTHONUTF8: "1" },
    maxBuffer: 32 * 1024 * 1024,
  });
  if (res.error) throw res.error;
  if (res.status !== 0) {
    throw new Error(`python reference failed (exit ${res.status}):\n${res.stderr}\n${res.stdout}`);
  }
  return res.stdout.replace(/\r\n/g, "\n").trim();
}

function pyAvailable() {
  const probe = `import sys\nsys.path.insert(0, ${JSON.stringify(REF)})\nimport sinha\nprint(sinha.__version__)\n`;
  const res = spawnSync(PYTHON, ["-c", probe], {
    encoding: "utf8",
    env: { ...process.env, PYTHONIOENCODING: "utf-8", PYTHONUTF8: "1" },
    timeout: 30000,
  });
  return res.status === 0 && res.stdout.trim() === "1.2.0";
}

async function primitives() {
  const messages = ["", "hello world", "ශ්‍රී ලංකා", "ආයුබෝවන්", "Sinha v1.2.0 — test"];
  const out = JSON.parse(runPy(`
import sinha
from sinha import SinhaRoll
msgs = P["messages"]
roll = SinhaRoll(seed="demo")
print(json.dumps({
  "hashes": [sinha.sinha_hash(m, letters=43, group=8) for m in msgs],
  "hashes_raw": [sinha.sinha_hash(m, letters=43, group=0, normalize=False) for m in msgs],
  "mac": sinha.sinha_mac("secret-key", "hello world", letters=22),
  "fingerprint": sinha.fingerprint("ishan"),
  "with_check": sinha.with_check("කඛගඝඞඅආ"),
  "check_letters": sinha.check_letters("කඛගඝඞඅආ"),
  "verify_check": sinha.verify_check(sinha.with_check("කඛගඝඞඅආ")),
  "correct": list(sinha.correct_check(sinha.with_check("කඛගඝඞඅආ")[:3] + "අ" + sinha.with_check("කඛගඝඞඅආ")[4:])),
  "roll_hash": str(roll.hash("abc")),
  "roll_bucket": roll.bucket("key-1", 1024),
  "find_all": roll.find_all("ශ්‍රී ලංකාව ශ්‍රී ලංකා", "ශ්‍රී ලංකා"),
  "derive": sinha.derive_key(b"password", b"salt", 10, 1).hex(),
  "entropy": sinha.estimate_entropy("MySecret123!"),
  "crack": sinha.crack_time(50, 1e10),
}, ensure_ascii=False))
`, { messages }));

  eq(messages.map((m) => sinhaHash(m, { letters: 43, group: 8 })), out.hashes, "sinhaHash grouped");
  eq(messages.map((m) => sinhaHash(m, { letters: 43, group: 0, normalize: false })), out.hashes_raw, "sinhaHash raw");
  eq(sinhaMac("secret-key", "hello world", 22), out.mac, "sinhaMac");
  eq(fingerprint("ishan"), out.fingerprint, "fingerprint");
  eq(withCheck("කඛගඝඞඅආ"), out.with_check, "withCheck");
  eq(checkLetters("කඛගඝඞඅආ"), out.check_letters, "checkLetters");
  eq(verifyCheck(out.with_check), out.verify_check, "verifyCheck");
  const coded = withCheck("කඛගඝඞඅආ");
  const typo = coded.slice(0, 3) + "අ" + coded.slice(4);
  eq(correctCheck(typo), out.correct, "correctCheck");

  const roll = new SinhaRoll("demo");
  eq(roll.hash("abc").toString(), out.roll_hash, "SinhaRoll.hash");
  eq(roll.bucket("key-1", 1024), out.roll_bucket, "SinhaRoll.bucket");
  eq(roll.findAll("ශ්‍රී ලංකාව ශ්‍රී ලංකා", "ශ්‍රී ලංකා"), out.find_all, "SinhaRoll.findAll");
  eq(deriveKey(Buffer.from("password"), Buffer.from("salt"), 10, 1).toString("hex"), out.derive, "deriveKey");
  assert.ok(Math.abs(estimateEntropy("MySecret123!") - out.entropy) < 1e-9, "estimateEntropy");
  checks++;
  eq(String(crackTime(50, 1e10)), out.crack, "crackTime");
  console.log("  primitives: hash/MAC/check/roll/KDF match Python");
}

async function cipherInterop() {
  const key = generateKey();
  const text = "ආයුබෝවන්, Hello! 🔐";

  // Python encrypts -> Node decrypts (key mode)
  const pyCt = runPy(`
import sinha
print(sinha.encrypt(P["text"], key=P["key"], group=8))
`, { text, key });
  eq(decrypt(pyCt, { key }), text, "Node decrypts Python key-mode ciphertext");

  // Node encrypts -> Python decrypts (key mode)
  const nodeCt = encrypt(text, { key });
  const pyPlain = JSON.parse(runPy(`
import sinha
print(json.dumps(sinha.decrypt(P["ct"], key=P["key"]), ensure_ascii=False))
`, { ct: nodeCt, key }));
  eq(pyPlain, text, "Python decrypts Node key-mode ciphertext");

  // Raw bytes both ways
  const bytes = Buffer.from([0x00, 0x01, 0x02, 0xfe, 0xff, 0x10, 0x20]);
  const pyBytesCt = runPy(`
import sinha
print(sinha.encrypt(bytes.fromhex(P["hex"]), key=P["key"], group=8))
`, { hex: bytes.toString("hex"), key });
  eq(decrypt(pyBytesCt, { key, asStr: false }), bytes, "Node decrypts Python raw-byte ciphertext");
  const nodeBytesCt = encrypt(bytes, { key });
  const pyBytes = runPy(`
import sinha
print(sinha.decrypt(P["ct"], key=P["key"], as_str=False).hex())
`, { ct: nodeBytesCt, key });
  eq(pyBytes, bytes.toString("hex"), "Python decrypts Node raw-byte ciphertext");

  // Password mode (low cost for the test only)
  const passphrase = "Vatu-lomi-kora-pale-dina-selu-mira-toka";
  const pwText = "password-protected secret";
  const pyPwCt = runPy(`
import sinha
print(sinha.encrypt(P["text"], P["pw"], logn=8, passes=1, group=8, allow_weak=True, unsafe_low_cost=True))
`, { text: pwText, pw: passphrase });
  eq(decrypt(pyPwCt, passphrase, { logn: 8, passes: 1, unsafeLowCost: true }), pwText, "Node decrypts Python password ciphertext");

  const nodePwCt = encrypt(pwText, passphrase, { logn: 8, passes: 1, allowWeak: true, unsafeLowCost: true });
  const pyPwOut = JSON.parse(runPy(`
import sinha
print(json.dumps(sinha.decrypt(P["ct"], P["pw"], logn=8, passes=1, unsafe_low_cost=True), ensure_ascii=False))
`, { ct: nodePwCt, pw: passphrase }));
  eq(pyPwOut, pwText, "Python decrypts Node password ciphertext");

  console.log("  cipher: key/password/raw-byte cross-decryption succeeds");
}

async function rsaInterop() {
  const [pub, priv] = generateKeypair(1024, { unsafeSmall: true });
  const pubText = exportPublic(pub, 8);
  const privText = exportPrivate(priv, null, { group: 8 });
  const nodeSig = sign("pay 100 LKR", priv, { group: 8 });
  const nodeCt = encryptPk("from node 🔐", pub, { group: 8 });

  const out = JSON.parse(runPy(`
import sinha
pub = sinha.import_public(P["pub"])
priv = sinha.import_private(P["priv"])
print(json.dumps({
  "fingerprint": sinha.key_fingerprint(pub, letters=16, group=4),
  "node_ct_plain": sinha.decrypt_pk(P["node_ct"], priv),
  "py_ct": sinha.encrypt_pk("from python ආයුබෝවන්", pub, group=8),
  "py_sig": sinha.sign("pay 100 LKR", priv, group=8),
  "verify_node_sig": sinha.verify("pay 100 LKR", P["node_sig"], pub),
  "verify_forged": sinha.verify("pay 900 LKR", P["node_sig"], pub),
  "pub_reexport": sinha.export_public(pub, group=8),
  "priv_reexport": sinha.export_private(priv, None, group=8),
  "priv_d": str(priv.d),
}, ensure_ascii=False))
`, { pub: pubText, priv: privText, node_ct: nodeCt, node_sig: nodeSig }));

  eq(keyFingerprint(pub, { letters: 16, group: 4 }), out.fingerprint, "RSA key fingerprint");
  eq(out.node_ct_plain, "from node 🔐", "Python decrypts Node hybrid ciphertext");
  eq(decryptPk(out.py_ct, priv), "from python ආයුබෝවන්", "Node decrypts Python hybrid ciphertext");
  eq(out.verify_node_sig, true, "Python verifies Node signature");
  eq(out.verify_forged, false, "Python rejects forged message");
  ok(verify("pay 100 LKR", out.py_sig, pub), "Node verifies Python signature");

  const pyPub = importPublic(out.pub_reexport);
  eq(keyFingerprint(pyPub, { letters: 16, group: 4 }), out.fingerprint, "Node imports Python-exported public key");
  const pyPriv = importPrivate(out.priv_reexport);
  eq(pyPriv.d.toString(), out.priv_d, "Node imports Python-exported private key");

  console.log("  rsa: public/private text, hybrid encryption and signatures interoperate");
}

async function jwtInterop() {
  const raw = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
  const key = SinhaKey.fromBytes(raw);
  const pyKeyOut = JSON.parse(runPy(`
from sinha.jwt import SinhaKey
k = SinhaKey.from_bytes(bytes(range(32)))
print(json.dumps({
  "text": k.to_sinha_key(11),
  "fingerprint": k.fingerprint,
  "key_id": k.key_id,
  "mac_key": k.mac_key.hex(),
  "enc_key": k.enc_key.hex(),
  "signed": __import__("sinha.jwt", fromlist=["encode"]).encode(
      {"role": "admin"}, k, expires_in=3600, issued_at=True, now=1700000000, encoding="sinhala"),
  "signed_b64": __import__("sinha.jwt", fromlist=["encode"]).encode(
      {"role": "admin"}, k, expires_in=3600, issued_at=True, now=1700000000, encoding="b64"),
  "encrypted": __import__("sinha.jwt", fromlist=["encode"]).encode(
      {"role": "admin"}, k, mode="encrypt", expires_in=3600, issued_at=True, now=1700000000, encoding="b64"),
  "nested": __import__("sinha.jwt", fromlist=["encode"]).encode(
      {"role": "admin"}, k, mode="nested", expires_in=3600, issued_at=True, now=1700000000, encoding="b64"),
}, ensure_ascii=False))
`));

  eq(key.toSinhaKey(11), pyKeyOut.text, "SinhaKey Sinhala text");
  eq(key.fingerprint, pyKeyOut.fingerprint, "SinhaKey fingerprint");
  eq(key.keyId, pyKeyOut.key_id, "SinhaKey key_id");
  eq(key.macKey.toString("hex"), pyKeyOut.mac_key, "SinhaKey mac_key");
  eq(key.encKey.toString("hex"), pyKeyOut.enc_key, "SinhaKey enc_key");

  const nodeSigned = jwt.encode({ role: "admin" }, key, {
    expiresIn: 3600, issuedAt: true, now: 1700000000, encoding: "sinhala",
  });
  eq(nodeSigned, pyKeyOut.signed, "deterministic Sinhala signed token");
  const nodeSignedB64 = jwt.encode({ role: "admin" }, key, {
    expiresIn: 3600, issuedAt: true, now: 1700000000, encoding: "b64",
  });
  eq(nodeSignedB64, pyKeyOut.signed_b64, "deterministic b64 signed token");

  // Cross-decode signed tokens
  const pyDecoded = JSON.parse(runPy(`
import sinha.jwt as s
k = s.SinhaKey.from_bytes(bytes(range(32)))
print(json.dumps({
  "claims": s.decode(P["token"], k, now=1700000001),
  "claims_b64": s.decode(P["token_b64"], k, now=1700000001),
  "other_claims": s.decode(P["py_token"], k, now=1700000001),
  "enc_claims": s.decode(P["enc_token"], k, now=1700000001),
  "nested_claims": s.decode(P["nested_token"], k, now=1700000001),
}, ensure_ascii=False))
`, {
    token: nodeSigned,
    token_b64: nodeSignedB64,
    py_token: pyKeyOut.signed_b64,
    enc_token: pyKeyOut.encrypted,
    nested_token: pyKeyOut.nested,
  }));
  eq(pyDecoded.claims, { role: "admin", iat: 1700000000, exp: 1700003600 }, "Python decodes Node Sinhala token");
  eq(pyDecoded.claims_b64, { role: "admin", iat: 1700000000, exp: 1700003600 }, "Python decodes Node b64 token");
  eq(pyDecoded.other_claims, { role: "admin", iat: 1700000000, exp: 1700003600 }, "Node decodes Python token");

  eq(
    jwt.decode(nodeSigned, key, { now: 1700000001 }),
    { role: "admin", iat: 1700000000, exp: 1700003600 },
    "Node decodes own Sinhala token",
  );
  eq(
    jwt.decode(pyKeyOut.signed_b64, key, { now: 1700000001 }),
    { role: "admin", iat: 1700000000, exp: 1700003600 },
    "Node decodes Python b64 token",
  );
  eq(
    jwt.decode(pyKeyOut.encrypted, key, { now: 1700000001 }),
    { role: "admin", iat: 1700000000, exp: 1700003600 },
    "Node decrypts Python encrypted token",
  );
  eq(
    jwt.decode(pyKeyOut.nested, key, { now: 1700000001 }),
    { role: "admin", iat: 1700000000, exp: 1700003600 },
    "Node decrypts+verifies Python nested token",
  );
  eq(pyDecoded.enc_claims, { role: "admin", iat: 1700000000, exp: 1700003600 }, "Python decrypts own encrypted token");
  eq(pyDecoded.nested_claims, { role: "admin", iat: 1700000000, exp: 1700003600 }, "Python decrypts own nested token");

  // Node-issued encrypted and nested tokens decoded by Python
  const nodeEnc = jwt.encode({ role: "admin" }, key, {
    mode: "encrypt", expiresIn: 3600, issuedAt: true, now: 1700000000, encoding: "sinhala",
  });
  const nodeNested = jwt.encode({ role: "admin" }, key, {
    mode: "nested", expiresIn: 3600, issuedAt: true, now: 1700000000, encoding: "b64",
  });
  const pyDecodedNode = JSON.parse(runPy(`
import sinha.jwt as s
k = s.SinhaKey.from_bytes(bytes(range(32)))
print(json.dumps({
  "enc": s.decode(P["enc"], k, now=1700000001),
  "nested": s.decode(P["nested"], k, now=1700000001),
}, ensure_ascii=False))
`, { enc: nodeEnc, nested: nodeNested }));
  eq(pyDecodedNode.enc, { role: "admin", iat: 1700000000, exp: 1700003600 }, "Python decrypts Node encrypted token");
  eq(pyDecodedNode.nested, { role: "admin", iat: 1700000000, exp: 1700003600 }, "Python decrypts Node nested token");

  console.log("  jwt: keys, signed/encrypted/nested tokens interoperate");
}

async function main() {
  if (!pyAvailable()) {
    console.log(`SKIP: Python reference not available at ${REF} (set SINHA_PYTHON_PATH to enable)`);
    return;
  }
  console.log(`Interop against Python reference at ${REF}`);
  await primitives();
  await cipherInterop();
  await rsaInterop();
  await jwtInterop();
  console.log(`Interop OK ✔ (${checks} checks)`);
}

if (!process.env.NODE_TEST_CONTEXT) {
  main().catch((err) => {
    console.error(err?.stack ?? err);
    process.exit(1);
  });
}
