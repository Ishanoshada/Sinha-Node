// Key-mode AEAD encryption of raw file bytes.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { decrypt, encrypt, generateKey } from "@ishanoshada/sinha";

function main() {
  console.log("== Sinha File Lock: key-mode binary encryption ==");

  const key = generateKey(11);
  console.log(`Sinhala key: ${key}`);

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sinha-file-lock-"));
  try {
    const plain = Buffer.from("Confidential file contents.\nLine 2.\n", "utf8");
    const plainPath = path.join(dir, "secret.txt");
    const encPath = path.join(dir, "secret.sinha");
    const decPath = path.join(dir, "secret.out");
    fs.writeFileSync(plainPath, plain, { mode: 0o600 });

    const data = fs.readFileSync(plainPath);
    const token = encrypt(data, { key, group: 8 });
    fs.writeFileSync(encPath, token, { mode: 0o600 });

    const encText = fs.readFileSync(encPath, "utf8");
    const out = decrypt(encText, { key, asStr: false });
    fs.writeFileSync(decPath, out, { mode: 0o600 });

    const restored = fs.readFileSync(decPath);
    if (!plain.equals(restored)) throw new Error("file round-trip mismatch");
    console.log(`Plaintext bytes : ${plain.length}`);
    console.log(`Ciphertext chars: ${[...token].length}`);
    console.log("Round-trip match: true");

    const wrongKey = generateKey(11);
    let rejected = false;
    try {
      decrypt(encText, { key: wrongKey });
    } catch {
      rejected = true;
    }
    if (!rejected) throw new Error("wrong key unexpectedly decrypted the file");
    console.log("Wrong key rejected: true");
    console.log("File lock demo OK");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

try {
  main();
} catch (err) {
  console.error("error:", err.message);
  process.exitCode = 1;
}
