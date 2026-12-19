# sinha (Node.js)

**Sinha (`v1.2.0`)** is a zero-dependency Node.js port of the Sinha cryptographic and encoding toolkit, built around a custom **512-bit wide-trail SPN (`SinhaPerm`)** and **sponge XOF**, encoding keys, ciphertexts, hashes, and MAC tags into a **64-letter Sinhala alphabet**.

It is a full JavaScript port of the upstream Python package `sinha` v1.2.0 and produces the same wire format (ciphertexts, hashes, MACs, Sinhala key text, RSA key text/signatures and Sinhala-JWT tokens). It mirrors the API surface as closely as practical using plain modern ESM and Node built-ins only.

> **Experimental:** Sinha has not received independent cryptanalysis. Use a vetted cryptographic library for real secrets.

## Highlights

- **Authenticated Encryption (`SinhaCipher`, `encrypt`, `decrypt`):** Duplex sponge AEAD with a 128-bit authentication tag, Padme length bucketing, and support for **Key**, **Password** (memory-hard `ROMix` KDF, 64 MiB default), and **Dual (Password + Key)** modes.
- **Public-Key Crypto (`generateKeypair`, `encryptPk`, `decryptPk`, `sign`, `verify`):** RSA-OAEP hybrid encryption and RSA-PSS signatures built on the Sinha sponge, with Sinhala-letter key text, checksums, and `scrypt`-sealed private keys by default.
- **Hashing & Authentication (`SinhaHash`, `sinhaHash`, `sinhaMac`, `macVerify`):** NFC-normalized 258-bit streaming sponge hash, 132-bit keyed MAC with constant-time verification, and 48-bit human-comparable fingerprints.
- **Fast Search & Typo Recovery (`SinhaRoll`, `withCheck`, `verifyCheck`, `correctCheck`):** Non-cryptographic 61-bit universal polynomial rolling hash and GF(2⁶) single-symbol error-correcting / double-error-detecting check codes.
- **Sinhala-JWT (`@ishanoshada/sinha/jwt` or `sinha.jwt` namespace):** signed (MAC), encrypted (AEAD), and nested JSON Web Tokens with key rotation, revocation, claim validation, and refresh-token reuse detection.
- **Full CLI:** Integrated `sinha` command covering encrypt/decrypt, hash/MAC, rolling hash, check codes, KDF/password tools, RSA, and JWT.
- **Zero runtime dependencies:** Node.js built-ins only (`node:crypto`, `node:fs`, etc.), Node `>= 18.17`.

## Install

```shell
npm install @ishanoshada/sinha
```

Or from a local checkout:

```shell
cd sinha-nodejs
npm install
npm link        # exposes the `sinha` command
```

Run the built-in smoke check:

```shell
sinha smoke
# or directly:
node bin/sinha.js smoke
```

## Quick Start

```js
import {
  encrypt, decrypt, generateKey, generatePassphrase,
  sinhaHash, sinhaMac, macVerify, SinhaCipher,
  generateKeypair, encryptPk, decryptPk, exportPublic, exportPrivate,
  sign, verify,
} from "@ishanoshada/sinha";

// Sinhala key mode (camelCase primary API)
const key = generateKey();
const token = encrypt("ආයුබෝවන්, Hello!", { key });
console.log(decrypt(token, { key }));

// Password mode (fast-test parameters; production default is logn=20)
const passphrase = generatePassphrase(128);
const secret = encrypt("secret message", passphrase, { logn: 8, unsafeLowCost: true });
console.log(decrypt(secret, passphrase, { logn: 8, unsafeLowCost: true }));

// Hashing / MAC
const digest = sinhaHash("ශ්‍රී ලංකා", { group: 8 });
const tag = sinhaMac("secret-key", "hello world");
console.log(macVerify("secret-key", "hello world", tag)); // true

// JWT (subpath import or top-level namespace)
const { SinhaKey, encode, decode, SinhaJWT } = await import("@ishanoshada/sinha/jwt");
const jwtKey = SinhaKey.generate();
const jwtToken = encode({ role: "admin" }, jwtKey, { subject: "user-42", expiresIn: "15m" });
console.log(decode(jwtToken, jwtKey));
```

Python-style snake_case names are also exported (`sinha_hash`, `generate_key`, `encrypt_pk`, `generate_keypair`, `derive_key`, `jwt.decode_complete`, etc.), and option objects accept snake_case aliases such as `unsafe_low_cost`, `as_str`, `expires_in`, `token_use`, `encryption_key`.

### Import paths

```js
import * as sinha from "@ishanoshada/sinha";        // everything
import * as core from "@ishanoshada/sinha/core";
import * as encoding from "@ishanoshada/sinha/encoding";
import * as cipher from "@ishanoshada/sinha/cipher";
import * as hashing from "@ishanoshada/sinha/hashing";
import * as kdf from "@ishanoshada/sinha/kdf";
import * as rsa from "@ishanoshada/sinha/rsa";
import * as jwt from "@ishanoshada/sinha/jwt";
```

## CLI Commands

Installing the package exposes the `sinha` command (or run `node bin/sinha.js ...`):

```shell
# Keys & passphrases
sinha keygen
sinha passphrase --bits 128

# Encrypt & decrypt (key, password, dual, or file mode)
sinha encrypt "ආයුබෝවන්, Hello!" -k "<44-letter-key>"
sinha decrypt "<ciphertext>" -k "<44-letter-key>"
sinha encrypt -f secret.bin -k "<44-letter-key>" -o secret.enc
sinha decrypt -f secret.enc -k "<44-letter-key>" --bytes -o secret.bin
sinha encrypt "secret" -p "<passphrase>" --logn 8 --unsafe-low-cost
sinha decrypt "<ciphertext>" -p "<passphrase>" --logn 8 --unsafe-low-cost

# Hash, fingerprint & MAC verification
sinha hash "ශ්‍රී ලංකා" --group 8
sinha hash README.md
sinha hash-file README.md
sinha hash-verify "<hash>" README.md
sinha fingerprint "ishan"
sinha mac "secret-key" "hello world"
sinha mac-verify "secret-key" "<mac-tag>" "hello world"

# Rolling hash & GF(2^6) check codes
sinha roll --seed demo hash "abc"
sinha roll --seed demo bucket "key-1" --buckets 1024
sinha roll --seed demo find "ශ්‍රී ලංකාව ශ්‍රී ලංකා" "ශ්‍රී ලංකා"
sinha check encode "කඛගඝඞඅආ"
sinha check verify "<encoded>"
sinha check correct "<typo>"

# Password strength & KDF utilities
sinha password check "MySecret123!"
sinha kdf calibrate --seconds 2.0
sinha kdf derive "password" "salt" --logn 10 --passes 1

# RSA public-key crypto
sinha rsa keygen  --pub-out alice.pub --priv-out alice.key -p "<passphrase>"
sinha rsa fingerprint --pub alice.pub
sinha rsa encrypt --pub alice.pub --text "ආයුබෝවන්" > msg.txt
sinha rsa decrypt --priv alice.key -p "<passphrase>" --text "$(cat msg.txt)"
sinha rsa sign    --priv alice.key -p "<passphrase>" --text "pay 100 LKR" > sig.txt
sinha rsa verify  --pub alice.pub --sig "$(cat sig.txt)" --text "pay 100 LKR"    # exit 0 or 1

# Sinhala-JWT
sinha jwt keygen --out alice.jwt.key
sinha jwt keyinfo --key-file alice.jwt.key
sinha jwt encode --key-file alice.jwt.key --claims '{"role":"admin"}' --sub user-42 --exp 15m
sinha jwt decode --key-file alice.jwt.key "<token>"
sinha jwt inspect "<token>"
sinha jwt recode "<token>" --sinhala
```

> **Private-key sealing:** `rsa keygen -p …` seals the key with **`scrypt`** (128 MiB, N=2¹⁷, r=8) by default. Use `--kdf sinha` for the pure-Sinha `ROMix` KDF (requires `--logn`/`--unsafe-low-cost` on every open). Tune with `--scrypt-logn` (15–22).

---

## Encrypt & Decrypt

All encryption functions authenticate ciphertext with a 128-bit AEAD tag, apply Padme length bucketing, and encode output as Sinhala-alphabet letter groups.

### 1. Key Mode (`SinhaCipher` and functional API)

```js
import { SinhaCipher, decrypt, encrypt, generateKey } from "@ishanoshada/sinha";

const key = generateKey(); // 256-bit key encoded as 44 Sinhala letters
console.log("Key       :", key);

// Object-oriented facade
const cipher = new SinhaCipher(key);
const token = cipher.encrypt("ආයුබෝවන්, Hello!");
console.log("Encrypted :", token.slice(0, 40) + "...");
console.log("Decrypted :", cipher.decrypt(token));

// Function API (strings and raw bytes)
const rawToken = encrypt(Buffer.from([0x00, 0x01, 0x62, 0x69, 0x6e]), { key });
const rawOut = decrypt(rawToken, { key, asStr: false });
console.log("Bytes out :", rawOut);
```

`encrypt`/`decrypt` accept either positional password plus options (`encrypt(data, password, options)`) or an options object in the password slot (`encrypt(data, { key })`).

### 2. Password Mode (Memory-hard KDF)

Password mode uses the ROMix KDF (`MIN_LOGN = 20`, 64 MiB default) and rejects weak passwords (`< 64` estimated bits) with `WeakPasswordError`.

```js
import { WeakPasswordError, decrypt, encrypt, generatePassphrase } from "@ishanoshada/sinha";

try {
  encrypt("secret", "password123");
} catch (err) {
  if (err instanceof WeakPasswordError) console.log("Rejected  :", err.message);
}

const passphrase = generatePassphrase(128);
console.log("Passphrase:", passphrase);

// Production default uses logn=20 (64 MiB); unsafeLowCost is for fast tests ONLY
const token = encrypt("secret message", passphrase, { logn: 8, unsafeLowCost: true });
console.log("Encrypted :", token.slice(0, 40) + "...");
console.log("Decrypted :", decrypt(token, passphrase, { logn: 8, unsafeLowCost: true }));
```

Use `calibrate(2.0)` to select `[logn, passes]` for your machine. Never use `unsafeLowCost: true` (or `unsafe_low_cost: true`) to protect real data.

### 3. Dual Mode (Password + Key) & Tamper Rejection

```js
import { ALPHABET, SinhaCipher, generateKey, generatePassphrase } from "@ishanoshada/sinha";

const key = generateKey();
const passphrase = generatePassphrase(128);
const dual = new SinhaCipher(passphrase, { key, logn: 8, unsafeLowCost: true });
const token = dual.encrypt("dual-protected data");
console.log("Decrypted :", dual.decrypt(token));

// Any modification or wrong credential throws
const chars = [...token];
const idx = ALPHABET.indexOf(chars[chars.length - 1]);
chars[chars.length - 1] = ALPHABET[(idx + 1) % 64];
try {
  dual.decrypt(chars.join(""));
} catch (err) {
  console.log("Tamper detected:", err.message);
}
```

### 4. RSA Public-Key Mode

A hybrid construction: a random **256-bit session key** is wrapped with **RSA-OAEP**, and the message itself is encrypted with the Sinha duplex AEAD. Signatures use **RSA-PSS**. Both OAEP and PSS use `xof()` as the hash and mask function on domains 11–15.

```js
import {
  generateKeypair, exportPublic, exportPrivate, importPublic,
  encryptPk, decryptPk, sign, verify, keyFingerprint, generatePassphrase,
} from "@ishanoshada/sinha";

const [publicKey, privateKey] = generateKeypair(2048);

const pubText = exportPublic(publicKey);
const privText = exportPrivate(privateKey, generatePassphrase(128));
console.log("Fingerprint:", keyFingerprint(publicKey));

const token = encryptPk("ආයුබෝවන්", publicKey);
console.log("Decrypted :", decryptPk(token, privateKey));

const sig = sign("pay 100 LKR", privateKey);
console.log("Valid     :", verify("pay 100 LKR", sig, publicKey));
console.log("Forged    :", verify("pay 900 LKR", sig, publicKey));

const same = importPublic(pubText);
console.log("Same key  :", keyFingerprint(same) === keyFingerprint(publicKey));
```

**Key-file password KDF:**

- **Default:** `scrypt` via Node/OpenSSL (128 MiB, N=2¹⁷). About 0.4 s per open on a typical laptop.
- **Pure-Sinha option:** `kdf: "sinha"` (ROMix; use `--logn`/`--unsafe-low-cost` for tests).
- **Detection on load:** auto-detected from the key file header, so no `kdf` flag is needed to *open* a key. For a Sinha-KDF key, pass the same `logn`/`unsafeLowCost` used to create it.
- **Safety floor:** moduli below **1024 bits** are rejected even with `unsafeSmall: true`; the default floor is 2048 bits. Damaged headers fail fast.
- **Failure oracle:** every decrypt failure raises the same `SinhaRSAError`.

---

## Sinhala-JWT

`@ishanoshada/sinha/jwt` is a zero-dependency JSON Web Token implementation signed with the Sinha **MAC** and encrypted with the Sinha **AEAD** (signed `SJWT`, encrypted `SJWE`, or nested). Tokens are Sinhala letters by default, or ASCII (`encoding: "b64"`) for HTTP headers/cookies.

```js
import { SinhaKey, SinhaJWT, encode, decode, KeyRing } from "@ishanoshada/sinha/jwt";

const key = SinhaKey.generate();
const token = encode({ role: "admin" }, key, { subject: "user-42", expiresIn: "15m" });
console.log(decode(token, key));

const secret = encode({ ssn: "..." }, key, { mode: "encrypt" });
const nested = encode({ x: 1 }, key, { mode: "nested", encoding: "b64" });

const issuer = new SinhaJWT(key, { issuer: "api", audience: "web" });
const pair = issuer.issuePair("user-42");
const pair2 = issuer.refresh(pair.refresh);
```

Highlights: key separation (MAC/AEAD sub-keys), strict canonical decoding, algorithm allow-lists, `exp` required by default, `kid` key rotation (`KeyRing`), revocation + one-time tokens, `recode` (Sinhala ↔ ASCII, no key), refresh-token reuse detection, and a full `sinha jwt` CLI (keygen, keyinfo, encode/sign/encrypt, decode/verify/decrypt, inspect, recode, rekey, pair).

Python snake_case JWT names are available as aliases (`decode_complete`, `verify_signature`, `extract_bearer`, `inspect_unverified`, `parse_duration`, `validate_claims`, `seg_encode`, `seg_decode`, `SinhaKey.from_bytes`, `SinhaKey.from_sinha_key`, `SinhaKey.to_sinha_key`, `sinhaKey.mac_key`, `sinhaKey.enc_key`, etc.).

---

## Hash & Hash Check

### 1. Sponge Hash, Streaming (`SinhaHash`), and Fingerprint

```js
import { SinhaHash, fingerprint, sinhaHash } from "@ishanoshada/sinha";

const digestLetters = sinhaHash("ශ්‍රී ලංකා", { group: 8 }); // 43 letters = 258 bits
console.log("Hash      :", digestLetters);

const h = new SinhaHash(Buffer.from("hello "));
const copy = h.copy();
h.update("world");
copy.update("world");
console.log("Streaming :", h.letters());
console.log("Matches   :", h.digest().equals(copy.digest()), h.letters() === sinhaHash("hello world"));

console.log("Fingerpr. :", fingerprint("ishan")); // 8 letters / 48-bit, not collision-resistant
```

### 2. Keyed MAC Verification (`sinhaMac` & `macVerify`)

```js
import { macVerify, sinhaHash, sinhaMac } from "@ishanoshada/sinha";

const storedHash = sinhaHash("my-message");
console.log("Hash match:", sinhaHash("my-message") === storedHash);
console.log("Tampered  :", sinhaHash("tampered") === storedHash);

const macTag = sinhaMac("secret-key", "hello world");
console.log("MAC tag   :", macTag);
console.log("Valid key :", macVerify("secret-key", "hello world", macTag));
console.log("Wrong key :", macVerify("wrong-key", "hello world", macTag));
console.log("Wrong msg :", macVerify("secret-key", "altered", macTag));
```

### 3. Rolling Hash (`SinhaRoll`, non-cryptographic)

```js
import { SinhaRoll } from "@ishanoshada/sinha";

const roll = new SinhaRoll("demo");
console.log("Roll hash :", roll.hash("abc").toString()); // BigInt
console.log("Bucket    :", roll.bucket("key-1", 1024));
console.log("Find all  :", roll.findAll("ශ්‍රී ලංකාව ශ්‍රී ලංකා", "ශ්‍රී ලංකා"));
```

### 4. Sinhala-Letter Error Check & Correction (`GF(2^6)`)

Detects double-symbol errors and corrects any single-symbol typo for strings made exclusively of characters from `ALPHABET`:

```js
import { ALPHABET, correctCheck, verifyCheck, withCheck } from "@ishanoshada/sinha";

const coded = withCheck("කඛගඝඞඅආ");
console.log("With check:", coded, "| valid:", verifyCheck(coded));

const chars = [...coded];
chars[3] = chars[3] !== ALPHABET[0] ? ALPHABET[0] : ALPHABET[1];
const typo = chars.join("");
const [fixed, status] = correctCheck(typo);
console.log("Corrected :", fixed, `[${status}]`, "| restored:", fixed === coded);
```

---

## Compatibility with the Python Reference

This port targets the Python `sinha` v1.2.0 wire format and was validated against the upstream known-answer tests (`tests/core_kat.json`) and cross-language interop checks:

- Deterministic hashes, MACs, keys, ciphertext framing, RSA key text/signatures, and JWT tokens decode across Python and Node.js in both directions.
- CLI flags, output, and exit codes follow the Python reference (`0` success, `1` operational/invalid token, `2` usage errors).

Try Sinha in the browser at **<https://sinha.ishanoshada.com>**; the web app source lives at <https://github.com/ishanoshada/Sinha-Web>.

**Known differences (JavaScript ergonomics):**

- Primary JavaScript names are camelCase; snake_case aliases are provided for Python parity. Option objects accept both `camelCase` and `snake_case`.
- `SinhaRoll.hash()` returns a `BigInt` (values reach 61 bits); use `.toString()` for JSON CLI-style output.
- RSA prime search/key generation delegates to OpenSSL through `node:crypto.generateKeyPairSync`; pure-JS Miller–Rabin and prime helpers remain available in `src/rsa/primes.js`.
- `scrypt` uses `node:crypto.scryptSync` with `N=2^logn`, `r=8`, `p=1`.
- JS byte APIs use `Buffer`/`Uint8Array`; Python `bytes` parameters map to either `Uint8Array`/`Buffer` or UTF-8 strings where the reference accepts text.
- No dependency on Python or any npm package at runtime.

---

## Example Apps

Five runnable example apps live under `examples/` and show end-to-end usage of the library. Each app is a standalone ES module with no external dependencies:

| App | What it demonstrates | Run |
|---|---|---|
| `examples/vault` | Password-mode AEAD with ROMix KDF, passphrase generation, round-trip decryption, and wrong-passphrase rejection | `node examples/vault/index.js` |
| `examples/file-lock` | Key-mode encryption of raw file bytes, encrypted file write/read, round-trip verification, and wrong-key rejection | `node examples/file-lock/index.js` |
| `examples/jwt-auth` | Signed and encrypted Sinhala-JWT tokens, issuer/audience validation, and audience mismatch rejection | `node examples/jwt-auth/index.js` |
| `examples/doc-sign` | RSA-OAEP hybrid encryption, RSA-PSS signing/verification, Sinhala key export/import, and sealed private-key reload | `node examples/doc-sign/index.js` |
| `examples/integrity` | Sponge hash, fingerprint, keyed MAC verification, GF(2^6) typo correction, and rolling-hash search | `node examples/integrity/index.js` |

Run all five:

```shell
for app in vault file-lock jwt-auth doc-sign integrity; do
  node "examples/$app/index.js"
done
```

> The examples use fast demo parameters (`logn=8`, `unsafeLowCost: true`, 1024-bit RSA). For real data, use the default costs and at least 2048-bit RSA keys.

---

## Modules

- `@ishanoshada/sinha/core`: constants (`ROUNDS`, `RATE`, `TAG_LEN`, `M64`), GF(2⁸) arithmetic, `SinhaPerm` SPN, sponge XOF
- `@ishanoshada/sinha/encoding`: Sinhala 6-bit alphabet encoding / key helpers and GF(2⁶) single-symbol error detection/correction
- `@ishanoshada/sinha/kdf`: memory-hard ROMix derivation, password strength, `calibrate`, `crackTime`, `generatePassphrase`
- `@ishanoshada/sinha/cipher`: duplex AEAD wrap, Padme padding, `encrypt`, `decrypt`, `SinhaCipher`
- `@ishanoshada/sinha/hashing`: streaming sponge hash, MAC, fingerprint, `SinhaRoll`
- `@ishanoshada/sinha/rsa`: `PublicKey`/`PrivateKey`, keygen, Sinhala-letter import/export, `scrypt`/Sinha password sealing, OAEP hybrid encryption, PSS signatures
- `@ishanoshada/sinha/jwt`: Sinhala-JWT — `sign`/`encode`/`encrypt` (signed, encrypted, nested), `SinhaKey`/`KeyRing`, claims, codec, revocation, `SinhaJWT`, CLI
- `bin/sinha.js`, `src/cli.js`: command-line interface entry point for `sinha`

## Benchmarks

```shell
npm run benchmark                     # full run, GitHub-flavoured Markdown to stdout
npm run benchmark:quick               # CI smoke run (skips 1 MB, fewer repeats)
node scripts/benchmark.js --only rsa jwt
node scripts/benchmark.js --json benchmark_results.json > benchmark_results.md
```

`scripts/benchmark.js` mirrors the Python reference's `scripts/benchmark.py` (`aead`, `kdf`, `rsa`, and `jwt` sections). On publish, the `benchmark` workflow job runs the suite against the packed npm tarball, uploads the Markdown/JSON results as an artifact, and appends or updates them in the GitHub Release notes between `<!-- benchmark:start -->` and `<!-- benchmark:end -->` markers.

## Tests

```shell
npm test                 # node:test suite (core KATs, RSA, JWT, CLI, package exports)
npm run test:interop     # optional cross-language interop against D:\github\sinha (Python)
npm run benchmark:quick  # benchmark smoke run
npm run smoke            # built-in smoke self-test
node bin/sinha.js --version
```

## Companion Projects

`sinha` ships in multiple languages against the same wire format:

| Project | Install | Source |
|---|---|---|
| **Website** | — | <https://sinha.ishanoshada.com> |
| **Web app** | — | <https://github.com/ishanoshada/Sinha-Web> |
| **Python** | `pip install Sinha` | <https://github.com/Ishanoshada/Sinha> |
| **Rust** | `cargo add sinha` | <https://github.com/Ishanoshada/Sinha-Rust> |
| **Node.js** (this package) | `npm install @ishanoshada/sinha` | <https://github.com/Ishanoshada/Sinha-Node> |
| **Go** | `go get github.com/Ishanoshada/Sinha-GoLang` | <https://github.com/Ishanoshada/Sinha-GoLang> |
| **C++** | Release ZIPs (`sinha.exe` / `sinha`, headers, DLL / `.so`) | <https://github.com/Ishanoshada/Sinha-C-plus-plus> |

## Open Cryptanalysis Challenge

Think you can crack `SinhaPerm`, recover a key, forge a 128-bit AEAD / MAC / RSA-PSS tag, or collide `sinhaHash` faster than brute force? Please try. If you find a flaw, send a short PoC or write-up to **ishan.kodithuwakku.official@gmail.com**.

## Credits

- **Author:** Ishan Oshada — [ishanoshada.com](https://ishanoshada.com)
- **Upstream Python reference:** [github.com/ishanoshada/Sinha](https://github.com/ishanoshada/Sinha)
- **Node.js port:** this repository (`sinha-nodejs`)
- **C++ port:** [github.com/Ishanoshada/Sinha-C-plus-plus](https://github.com/Ishanoshada/Sinha-C-plus-plus)

  ![Views](https://dynamic-repo-badges.vercel.app/svg/count/7/Repository%20Views/sinha)

