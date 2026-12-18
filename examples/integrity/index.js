// Sponge hashing, keyed MAC verification, GF(2^6) check-code correction,
// and rolling-hash search.
import {
  ALPHABET,
  SinhaRoll,
  correctCheck,
  fingerprint,
  macVerify,
  sinhaHash,
  sinhaMac,
  verifyCheck,
  withCheck,
} from "@ishanoshada/sinha";

function main() {
  console.log("== Sinha Integrity: hash, MAC, typo correction, rolling hash ==");

  const message = "Sinha integrity check demo";
  const digest = sinhaHash(message, { group: 8 });
  const fp = fingerprint(message, 8);
  console.log(`Hash        : ${digest}`);
  console.log(`Fingerprint : ${fp}`);

  const tag = sinhaMac("demo-mac-key", message, 22);
  const ok = macVerify("demo-mac-key", message, tag, 22);
  const bad = macVerify("demo-mac-key", `${message}!`, tag, 22);
  if (!ok || bad) throw new Error("MAC verification mismatch");
  console.log(`MAC tag     : ${tag}`);
  console.log("MAC valid   : true | tampered rejected: true");

  // GF(2^6) single-symbol correction over the Sinhala alphabet.
  const checkInput = "\u0d9a\u0d9b\u0d9c\u0d9d\u0d9e\u0d85\u0d86";
  const coded = withCheck(checkInput);
  const valid = verifyCheck(coded);
  const chars = [...coded];
  chars[3] = chars[3] === ALPHABET[0] ? ALPHABET[1] : ALPHABET[0]; // single-symbol typo
  const [fixed, status] = correctCheck(chars.join(""));
  if (!valid || fixed !== coded) throw new Error("check correction failed");
  console.log(`Check coded : ${coded} (valid=${valid})`);
  console.log(`Corrected   : ${fixed} [${status}]`);

  const roll = new SinhaRoll("demo-seed", { normalize: true });
  const hash = roll.hash("sinha");
  const bucket = roll.bucket("key-1", 1024);
  const matches = roll.findAll("sinha golang sinha toolkit", "sinha");
  console.log(`Roll hash   : ${hash} | bucket: ${bucket} | matches: [${matches.join(", ")}]`);
  console.log("Integrity demo OK");
}

try {
  main();
} catch (err) {
  console.error("error:", err.message);
  process.exitCode = 1;
}
