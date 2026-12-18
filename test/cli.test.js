// Top-level CLI tests. Ported from the Python reference tests/test_cli.py.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { SCRYPT_AVAILABLE, generate_passphrase } from "../index.js";
import { runCliTrimmed } from "./helpers.js";

const POSIX = process.platform !== "win32";

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sinha-cli-"));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("cli help, version and errors", () => {
  const none = runCliTrimmed([]);
  assert.equal(none.code, 0);
  assert.ok(none.stdout.includes("sinha"));

  const ver = runCliTrimmed(["--version"]);
  assert.equal(ver.code, 0);
  assert.ok(ver.stdout.includes("1.2.0"));

  const bad = runCliTrimmed(["hash-file", path.join(os.tmpdir(), "no_such_sinha_file.bin")]);
  assert.equal(bad.code, 1);
  assert.ok(bad.stderr.includes("error:"));
});

test("cli keygen and encrypt decrypt key mode", () => {
  const kg = runCliTrimmed(["keygen"]);
  assert.equal(kg.code, 0, kg.stderr);
  const key = kg.stdout;
  assert.equal(key.replaceAll(" ", "").length, 44);

  const enc = runCliTrimmed(["encrypt", "ආයුබෝවන්", "-k", key]);
  assert.equal(enc.code, 0, enc.stderr);
  const dec = runCliTrimmed(["decrypt", enc.stdout, "-k", key]);
  assert.equal(dec.code, 0, dec.stderr);
  assert.equal(dec.stdout, "ආයුබෝවන්");
});

test("cli passphrase and password mode", () => {
  const ppRes = runCliTrimmed(["passphrase", "--bits", "128"]);
  assert.equal(ppRes.code, 0, ppRes.stderr);
  const pp = ppRes.stdout;

  const weak = runCliTrimmed(["encrypt", "hello", "-p", "weak", "--logn", "8", "--unsafe-low-cost"]);
  assert.equal(weak.code, 1);
  assert.ok(weak.stderr.includes("error:"));

  const enc = runCliTrimmed(["encrypt", "hello", "-p", pp, "--logn", "8", "--unsafe-low-cost"]);
  assert.equal(enc.code, 0, enc.stderr);
  const dec = runCliTrimmed(["decrypt", enc.stdout, "-p", pp, "--logn", "8", "--unsafe-low-cost"]);
  assert.equal(dec.code, 0, dec.stderr);
  assert.equal(dec.stdout, "hello");
});

test("cli file encrypt decrypt and key file", () => {
  const key = runCliTrimmed(["keygen"]).stdout;
  withTempDir((tmp) => {
    const keyPath = path.join(tmp, "key.txt");
    const srcPath = path.join(tmp, "plain.bin");
    const ctPath = path.join(tmp, "cipher.txt");
    const outPath = path.join(tmp, "out.bin");
    fs.writeFileSync(keyPath, key, "utf8");
    fs.writeFileSync(srcPath, Buffer.concat([Buffer.from([0x00, 0x01]), Buffer.from("sinha-bytes")]));

    const enc = runCliTrimmed(["encrypt", "-f", srcPath, "--key-file", keyPath, "-o", ctPath]);
    assert.equal(enc.code, 0, enc.stderr);

    const dec = runCliTrimmed(["decrypt", "-f", ctPath, "--key-file", keyPath, "--bytes", "-o", outPath]);
    assert.equal(dec.code, 0, dec.stderr);
    assert.deepEqual(
      fs.readFileSync(outPath),
      Buffer.concat([Buffer.from([0x00, 0x01]), Buffer.from("sinha-bytes")]),
    );
  });
});

test("cli hash fingerprint mac and verify", () => {
  const hash = runCliTrimmed(["hash", "hello", "--group", "8"]);
  assert.equal(hash.code, 0, hash.stderr);
  assert.equal(hash.stdout.replaceAll(" ", "").length, 43);

  const fp = runCliTrimmed(["fingerprint", "ishan"]);
  assert.equal(fp.code, 0, fp.stderr);
  assert.equal(fp.stdout.length, 8);

  const mac = runCliTrimmed(["mac", "k1", "msg"]);
  assert.equal(mac.code, 0, mac.stderr);
  const tag = mac.stdout;

  const v1 = runCliTrimmed(["mac-verify", "k1", tag, "msg"]);
  assert.equal(v1.code, 0);
  assert.equal(v1.stdout, "True");

  const v2 = runCliTrimmed(["mac-verify", "k2", tag, "msg"]);
  assert.equal(v2.code, 1);
  assert.equal(v2.stdout, "False");
});

test("cli hash auto file, hash-file and hash-verify", () => {
  withTempDir((tmp) => {
    const sample = path.join(tmp, "sample.py");
    fs.writeFileSync(sample, "print('sinha')\n", "utf8");

    const flag = runCliTrimmed(["hash", "-f", sample, "--group", "8"]);
    assert.equal(flag.code, 0, flag.stderr);
    const digestFlag = flag.stdout;

    const pos = runCliTrimmed(["hash", sample, "--group", "8"]);
    assert.equal(pos.code, 0, pos.stderr);
    assert.equal(pos.stdout, digestFlag);

    const hf = runCliTrimmed(["hash-file", sample, "--group", "8"]);
    assert.equal(hf.code, 0, hf.stderr);
    assert.equal(hf.stdout, digestFlag);

    const text = runCliTrimmed(["hash", "--text", sample, "--group", "8"]);
    assert.equal(text.code, 0, text.stderr);
    assert.notEqual(text.stdout, digestFlag);

    const miss = runCliTrimmed(["hash-file", sample + "missing"]);
    assert.equal(miss.code, 1);
    assert.ok(miss.stderr.includes("error:"));

    const v1 = runCliTrimmed(["hash-verify", digestFlag, sample]);
    assert.equal(v1.code, 0);
    assert.equal(v1.stdout, "True");

    const v2 = runCliTrimmed(["hash-verify", digestFlag.replaceAll(" ", ""), "-f", sample]);
    assert.equal(v2.code, 0);
    assert.equal(v2.stdout, "True");

    const bad = runCliTrimmed(["hash-verify", digestFlag, "wrong text"]);
    assert.equal(bad.code, 1);
    assert.equal(bad.stdout, "False");
  });
});

test("cli roll check password kdf and smoke", () => {
  const rollHash = runCliTrimmed(["roll", "--seed", "demo", "hash", "abc"]);
  assert.equal(rollHash.code, 0, rollHash.stderr);
  assert.match(rollHash.stdout, /^\d+$/);

  const bucket = runCliTrimmed(["roll", "--seed", "demo", "bucket", "abc", "--buckets", "16"]);
  assert.equal(bucket.code, 0, bucket.stderr);
  assert.ok(Number(bucket.stdout) < 16);

  const find = runCliTrimmed(["roll", "--seed", "demo", "find", "abcabc", "abc"]);
  assert.equal(find.code, 0, find.stderr);
  assert.equal(find.stdout, "[0, 3]");

  const codedRes = runCliTrimmed(["check", "encode", "කඛගඝඞඅආ"]);
  assert.equal(codedRes.code, 0, codedRes.stderr);
  const coded = codedRes.stdout;
  const verify = runCliTrimmed(["check", "verify", coded]);
  assert.equal(verify.code, 0);
  assert.equal(verify.stdout, "True");

  const typo = coded.slice(0, 2) + (coded[2] !== "අ" ? "අ" : "ආ") + coded.slice(3);
  const fixed = runCliTrimmed(["check", "correct", typo]);
  assert.equal(fixed.code, 0, fixed.stderr);
  assert.ok(fixed.stdout.includes(coded));

  const pwInfo = runCliTrimmed(["password", "check", "MySecret123!"]);
  assert.equal(pwInfo.code, 0, pwInfo.stderr);
  assert.ok(pwInfo.stdout.includes("entropy:"));

  const cal = runCliTrimmed(["kdf", "calibrate", "--seconds", "0.1"]);
  assert.equal(cal.code, 0, cal.stderr);
  assert.ok(cal.stdout.includes("logn="));

  const derived = runCliTrimmed(["kdf", "derive", "pw", "salt", "--logn", "8", "--passes", "1"]);
  assert.equal(derived.code, 0, derived.stderr);
  assert.equal(derived.stdout.length, 64);

  const smoke = runCliTrimmed(["smoke"]);
  assert.equal(smoke.code, 0, smoke.stderr);
  assert.ok(smoke.stdout.includes("All functions OK"));
});

test("cli rsa full flow", () => {
  withTempDir((d) => {
    const pub = path.join(d, "a.pub");
    const prv = path.join(d, "a.key");
    const kg = runCliTrimmed(["rsa", "keygen", "--bits", "1024", "--unsafe-small", "--pub-out", pub, "--priv-out", prv]);
    assert.equal(kg.code, 0, kg.stderr);
    assert.ok(kg.stderr.includes("UNENCRYPTED"));
    if (POSIX) assert.equal(fs.statSync(prv).mode & 0o777, 0o600);

    const kg2 = runCliTrimmed(["rsa", "keygen", "--bits", "1024", "--unsafe-small", "--pub-out", pub, "--priv-out", prv]);
    assert.equal(kg2.code, 1);

    const enc = runCliTrimmed(["rsa", "encrypt", "--pub", pub, "--text", "hello සිංහල"]);
    assert.equal(enc.code, 0, enc.stderr);
    const dec = runCliTrimmed(["rsa", "decrypt", "--priv", prv, "--text", enc.stdout]);
    assert.equal(dec.code, 0, dec.stderr);
    assert.equal(dec.stdout, "hello සිංහල");

    const sig = runCliTrimmed(["rsa", "sign", "--priv", prv, "--text", "msg"]);
    assert.equal(sig.code, 0, sig.stderr);
    const v1 = runCliTrimmed(["rsa", "verify", "--pub", pub, "--sig", sig.stdout, "--text", "msg"]);
    assert.equal(v1.code, 0);
    assert.equal(v1.stdout, "True");
    const v2 = runCliTrimmed(["rsa", "verify", "--pub", pub, "--sig", sig.stdout, "--text", "other"]);
    assert.equal(v2.code, 1);
    assert.equal(v2.stdout, "False");
    assert.equal(runCliTrimmed(["rsa", "fingerprint", "--pub", pub]).code, 0);
  });
});

function protectedRsaFlow(name, extra, use = []) {
  withTempDir((d) => {
    const pub = path.join(d, `${name}.pub`);
    const prv = path.join(d, `${name}.key`);
    const pw = generate_passphrase(128);
    const kg = runCliTrimmed(["rsa", "keygen", "--bits", "1024", "--unsafe-small", "--pub-out", pub, "--priv-out", prv, "-p", pw, ...extra]);
    assert.equal(kg.code, 0, kg.stderr);
    assert.ok(!kg.stderr.includes("UNENCRYPTED"));

    const enc = runCliTrimmed(["rsa", "encrypt", "--pub", pub, "--text", "hi"]);
    assert.equal(enc.code, 0, enc.stderr);
    const dec = runCliTrimmed(["rsa", "decrypt", "--priv", prv, "--text", enc.stdout, "-p", pw, ...use]);
    assert.equal(dec.code, 0, dec.stderr);
    assert.equal(dec.stdout, "hi");

    const sig = runCliTrimmed(["rsa", "sign", "--priv", prv, "--text", "m", "-p", pw, ...use]);
    assert.equal(sig.code, 0, sig.stderr);
    assert.equal(runCliTrimmed(["rsa", "verify", "--pub", pub, "--sig", sig.stdout, "--text", "m"]).code, 0);

    const wrong = runCliTrimmed(["rsa", "decrypt", "--priv", prv, "--text", enc.stdout, "-p", "nope", ...use]);
    assert.equal(wrong.code, 1);
  });
}

test("cli protected rsa key via scrypt", { skip: !SCRYPT_AVAILABLE }, () => {
  protectedRsaFlow("s", ["--scrypt-logn", "15"]);
});

test("cli protected rsa key via sinha kdf", () => {
  const cost = ["--kdf", "sinha", "--logn", "8", "--unsafe-low-cost"];
  protectedRsaFlow("k", cost, cost);
});
