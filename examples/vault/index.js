// Password-protected text encryption with the Sinha AEAD cipher and ROMix KDF.
import {
  decrypt,
  encrypt,
  generatePassphrase,
} from "@ishanoshada/sinha";

function preview(value, max) {
  const chars = [...value];
  return chars.length > max ? `${chars.slice(0, max).join("")}...` : value;
}

function main() {
  console.log("== Sinha Vault: password-protected secrets ==");

  const passphrase = generatePassphrase(128, 3);
  console.log(`Generated passphrase: ${passphrase}`);

  // Fast demo parameters. Use the production defaults (logn=20, no
  // unsafeLowCost) for real data.
  const cfg = { logn: 8, unsafeLowCost: true };
  const secret = "Meet at 19:00 near the library.";
  const ciphertext = encrypt(secret, passphrase, cfg);
  console.log(`Ciphertext: ${preview(ciphertext, 56)}`);

  const plaintext = decrypt(ciphertext, passphrase, cfg);
  if (plaintext !== secret) throw new Error("round-trip mismatch");
  console.log(`Decrypted : ${plaintext}`);

  const wrongPassphrase = generatePassphrase(128, 3);
  let rejected = false;
  try {
    decrypt(ciphertext, wrongPassphrase, cfg);
  } catch {
    rejected = true;
  }
  if (!rejected) throw new Error("wrong passphrase unexpectedly decrypted the vault");
  console.log("Wrong passphrase rejected: true");
  console.log("Vault demo OK");
}

try {
  main();
} catch (err) {
  console.error("error:", err.message);
  process.exitCode = 1;
}
