// RSA-OAEP hybrid encryption, RSA-PSS signatures, Sinhala key export/import,
// and sealed private keys.
import {
  decryptPk,
  encryptPk,
  exportPrivate,
  exportPublic,
  generateKeypair,
  generatePassphrase,
  importPrivate,
  importPublic,
  keyFingerprint,
  sign,
  verify,
} from "@ishanoshada/sinha";

function main() {
  console.log("== Sinha Doc Sign: RSA-OAEP encryption + RSA-PSS signatures ==");

  // 1024-bit keys are for fast demos only. Use >= 2048 bits in production.
  const [publicKey, privateKey] = generateKeypair(1024, { unsafeSmall: true });
  console.log(`Public fingerprint: ${keyFingerprint(publicKey)}`);

  const pubText = exportPublic(publicKey);
  const importedPub = importPublic(pubText);
  console.log("Public key export/import: true");

  const doc = "Agreement: pay 100 LKR to Alice.";
  const sig = sign(doc, privateKey);
  if (!verify(doc, sig, importedPub)) throw new Error("valid signature rejected");
  if (verify(`${doc} (tampered)`, sig, importedPub)) throw new Error("tampered document accepted");
  console.log("Signature valid  : true");
  console.log("Tampered rejected: true");

  const sealed = encryptPk(doc, importedPub);
  const opened = decryptPk(sealed, privateKey);
  if (opened !== doc) throw new Error("hybrid decrypt mismatch");
  console.log("Hybrid encrypted/decrypted: true");

  const passphrase = generatePassphrase(128, 3);
  // Fast Sinha-KDF sealing for the demo. The default export uses scrypt.
  const privText = exportPrivate(privateKey, passphrase, {
    kdf: "sinha",
    logn: 8,
    unsafeLowCost: true,
  });
  const restored = importPrivate(privText, passphrase, {
    kdf: "sinha",
    logn: 8,
    unsafeLowCost: true,
  });
  if (!verify(doc, sig, restored.public)) throw new Error("restored private key mismatch");
  console.log("Sealed private key re-import: true");
  console.log("Doc sign demo OK");
}

try {
  main();
} catch (err) {
  console.error("error:", err.message);
  process.exitCode = 1;
}
