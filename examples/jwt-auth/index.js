// Signed and encrypted Sinhala-JWT tokens with issuer and audience validation.
import { SinhaJWT, SinhaKey } from "@ishanoshada/sinha/jwt";

function preview(value, max) {
  const chars = [...value];
  return chars.length > max ? `${chars.slice(0, max).join("")}...` : value;
}

function main() {
  console.log("== Sinha JWT Auth: signed and encrypted tokens ==");

  const key = SinhaKey.generate();
  const issuer = "sinha-demo-api";
  const audience = "sinha-demo-web";
  const service = new SinhaJWT(key, { issuer, audience });

  const signed = service.issue("user-42", { role: "admin", scope: "notes:read" });
  const claims = service.verify(signed);
  console.log(`Signed token preview: ${preview(signed, 36)}`);
  console.log(`Verified subject    : ${claims.sub}`);
  console.log(`Verified role       : ${claims.role}`);

  const otherService = new SinhaJWT(key, { issuer, audience: "other-app" });
  let rejected = false;
  try {
    otherService.verify(signed);
  } catch {
    rejected = true;
  }
  if (!rejected) throw new Error("wrong audience unexpectedly accepted");
  console.log("Wrong audience rejected: true");

  const encService = new SinhaJWT(key, {
    issuer,
    audience,
    mode: "encrypt",
    encoding: "b64",
  });
  const secretToken = encService.issue("user-42", { secret: "launch-code-7" });
  const secretClaims = encService.verify(secretToken);
  console.log(`Encrypted (b64) token: ${preview(secretToken, 40)}`);
  console.log(`Decrypted claim     : ${secretClaims.secret}`);
  console.log("JWT auth demo OK");
}

try {
  main();
} catch (err) {
  console.error("error:", err.message);
  process.exitCode = 1;
}
