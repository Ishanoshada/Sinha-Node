// Type declarations for sinha (Node.js port of the Sinha toolkit v1.2.0).
//
// Named exports use camelCase as the primary JavaScript API, with Python-style
// snake_case aliases. Submodules are available as namespaces (`core`,
// `encoding`, `cipher`, `hashing`, `kdf`, `rsa`, `jwt`). JWT types and functions
// such as `SinhaKey`, `SinhaJWT`, `encode` and `decode` live under `jwt` (and
// are also available from the "sinha/jwt" entry point).

export const __version__: "1.2.0";
export const version: "1.2.0";

export {
  ROUNDS, RATE, TAG_LEN, M64, gmul, ginv, EXP, LOG, _EXP, _LOG,
  SBOX, MDS, T, T0, T1, T2, T3, T4, T5, T6, T7, RC, _RC,
  _p, _xorInto, _xor_into, perm, permBytes, permuteBytesInto, xof, _bytes,
} from "./src/core/index.js";
export * as core from "./src/core/index.js";

export {
  ALPHABET, _INDEX, _toLetters, _to_letters, _fromLetters, _from_letters,
  _group, _ctEq, _ct_eq, _parseKey, _parse_key, generateKey, generate_key,
  symbolIndex, isSpace, checkLetters, check_letters, withCheck, with_check,
  verifyCheck, verify_check, correctCheck, correct_check,
} from "./src/encoding/index.js";
export * as encoding from "./src/encoding/index.js";

export {
  LABEL, MIN_BITS, MIN_PAYLOAD, _IV, _wrap, _padme, _payloadLen, _payload_len,
  _checkCost, _check_cost, _secret, _ad, encrypt, decrypt, SinhaCipher,
} from "./src/cipher/index.js";
export * as cipher from "./src/cipher/index.js";

export {
  DOM_HASH, DOM_MAC, DOM_ROLL, HASH_LETTERS, P61, SinhaHash, _letters,
  sinhaHash, sinha_hash, fingerprint, sinhaMac, sinha_mac, macVerify,
  mac_verify, SinhaRoll,
} from "./src/hashing/index.js";
export * as hashing from "./src/hashing/index.js";

export {
  MIN_LOGN, MAX_LOGN, MAX_PASSES, WeakPasswordError, deriveKey, derive_key,
  calibrate, estimateEntropy, estimate_entropy, crackTime, crack_time,
  generatePassphrase, generate_passphrase,
} from "./src/kdf/index.js";
export * as kdf from "./src/kdf/index.js";

export {
  PublicKey, PrivateKey, SinhaRSAError, generateKeypair, generate_keypair,
  exportPublic, export_public, importPublic, import_public, exportPrivate,
  export_private, importPrivate, import_private, keyFingerprint,
  key_fingerprint, encryptPk, encrypt_pk, decryptPk, decrypt_pk, sign, verify,
  oaepEncode, oaepDecode, rsaEncryptKey, rsaDecryptKey, SCRYPT_AVAILABLE,
  SCRYPT_LOGN,
} from "./src/rsa/index.js";
export * as rsa from "./src/rsa/index.js";

export * as jwt from "./src/jwt/index.js";

declare const sinha: {
  __version__: typeof __version__;
  version: typeof version;
  core: typeof import("./src/core/index.js");
  encoding: typeof import("./src/encoding/index.js");
  cipher: typeof import("./src/cipher/index.js");
  hashing: typeof import("./src/hashing/index.js");
  kdf: typeof import("./src/kdf/index.js");
  rsa: typeof import("./src/rsa/index.js");
  jwt: typeof import("./src/jwt/index.js");
  [key: string]: any;
};

export default sinha;
