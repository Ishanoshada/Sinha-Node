// Sinha v1.2.0 experimental cryptographic toolkit (zero-dependency Node.js port).
//
// This package is a research prototype and has not received independent
// cryptanalysis. Use a standard, reviewed cryptographic library for real secrets.
//
// The primary JavaScript API uses camelCase names; Python-compatible snake_case
// aliases are exported alongside them where practical.
import * as core from "./src/core/index.js";
import * as encoding from "./src/encoding/index.js";
import * as cipher from "./src/cipher/index.js";
import * as hashing from "./src/hashing/index.js";
import * as kdf from "./src/kdf/index.js";
import * as rsa from "./src/rsa/index.js";
import * as jwt from "./src/jwt/index.js";

export const __version__ = "1.2.0";
export const version = __version__;

// core
export const {
  ROUNDS,
  RATE,
  TAG_LEN,
  M64,
  gmul,
  ginv,
  EXP,
  LOG,
  SBOX,
  MDS,
  T,
  T0,
  T1,
  T2,
  T3,
  T4,
  T5,
  T6,
  T7,
  RC,
  _p,
  _xorInto,
  perm,
  permBytes,
  permuteBytesInto,
  xof,
  _bytes,
} = core;

// encoding
export const {
  ALPHABET,
  _INDEX,
  _toLetters,
  _fromLetters,
  _group,
  _ctEq,
  _parseKey,
  generateKey,
  symbolIndex,
  isSpace,
  checkLetters,
  withCheck,
  verifyCheck,
  correctCheck,
} = encoding;

// cipher
export const {
  LABEL,
  MIN_BITS,
  MIN_PAYLOAD,
  _IV,
  _wrap,
  _padme,
  _payloadLen,
  _checkCost,
  _secret,
  _ad,
  encrypt,
  decrypt,
  SinhaCipher,
} = cipher;

// hashing
export const {
  DOM_HASH,
  DOM_MAC,
  HASH_LETTERS,
  SinhaHash,
  _letters,
  sinhaHash,
  fingerprint,
  sinhaMac,
  macVerify,
  SinhaRoll,
  DOM_ROLL,
  P61,
} = hashing;

// kdf
export const {
  MIN_LOGN,
  MAX_LOGN,
  MAX_PASSES,
  WeakPasswordError,
  deriveKey,
  calibrate,
  estimateEntropy,
  crackTime,
  generatePassphrase,
} = kdf;

// rsa
export const {
  PublicKey,
  PrivateKey,
  SinhaRSAError,
  generateKeypair,
  exportPublic,
  importPublic,
  exportPrivate,
  importPrivate,
  keyFingerprint,
  encryptPk,
  decryptPk,
  sign,
  verify,
  oaepEncode,
  oaepDecode,
  rsaEncryptKey,
  rsaDecryptKey,
  SCRYPT_AVAILABLE,
  SCRYPT_LOGN,
} = rsa;

// sinhala-jwt subpackage, mirroring `from sinha import jwt`
export { jwt, core, encoding, cipher, hashing, kdf, rsa };

// ---------------------------------------------------------------------------
// Python-compatible snake_case aliases
// ---------------------------------------------------------------------------
export const _RC = RC;
export const _EXP = EXP;
export const _LOG = LOG;
export const _xor_into = _xorInto;
export const _ct_eq = _ctEq;
export const _from_letters = _fromLetters;
export const _to_letters = _toLetters;
export const _parse_key = _parseKey;
export const generate_key = generateKey;
export const check_letters = checkLetters;
export const with_check = withCheck;
export const verify_check = verifyCheck;
export const correct_check = correctCheck;
export const _payload_len = _payloadLen;
export const _check_cost = _checkCost;
export const sinha_hash = sinhaHash;
export const sinha_mac = sinhaMac;
export const mac_verify = macVerify;
export const derive_key = deriveKey;
export const estimate_entropy = estimateEntropy;
export const crack_time = crackTime;
export const generate_passphrase = generatePassphrase;
export const generate_keypair = generateKeypair;
export const export_public = exportPublic;
export const import_public = importPublic;
export const export_private = exportPrivate;
export const import_private = importPrivate;
export const key_fingerprint = keyFingerprint;
export const encrypt_pk = encryptPk;
export const decrypt_pk = decryptPk;

export default {
  __version__,
  version,
  core,
  encoding,
  cipher,
  hashing,
  kdf,
  rsa,
  jwt,
  // core
  ROUNDS,
  RATE,
  TAG_LEN,
  M64,
  gmul,
  ginv,
  EXP,
  LOG,
  _EXP,
  _LOG,
  SBOX,
  MDS,
  T,
  T0,
  T1,
  T2,
  T3,
  T4,
  T5,
  T6,
  T7,
  RC,
  _RC,
  _p,
  _xorInto,
  _xor_into,
  perm,
  permBytes,
  permuteBytesInto,
  xof,
  _bytes,
  // encoding
  ALPHABET,
  _INDEX,
  _toLetters,
  _to_letters,
  _fromLetters,
  _from_letters,
  _group,
  _ctEq,
  _ct_eq,
  _parseKey,
  _parse_key,
  generateKey,
  generate_key,
  symbolIndex,
  isSpace,
  checkLetters,
  check_letters,
  withCheck,
  with_check,
  verifyCheck,
  verify_check,
  correctCheck,
  correct_check,
  // cipher
  LABEL,
  MIN_BITS,
  MIN_PAYLOAD,
  _IV,
  _wrap,
  _padme,
  _payloadLen,
  _payload_len,
  _checkCost,
  _check_cost,
  _secret,
  _ad,
  encrypt,
  decrypt,
  SinhaCipher,
  // hashing
  DOM_HASH,
  DOM_MAC,
  DOM_ROLL,
  HASH_LETTERS,
  P61,
  SinhaHash,
  SinhaRoll,
  _letters,
  sinhaHash,
  sinha_hash,
  fingerprint,
  sinhaMac,
  sinha_mac,
  macVerify,
  mac_verify,
  // kdf
  MIN_LOGN,
  MAX_LOGN,
  MAX_PASSES,
  WeakPasswordError,
  deriveKey,
  derive_key,
  calibrate,
  estimateEntropy,
  estimate_entropy,
  crackTime,
  crack_time,
  generatePassphrase,
  generate_passphrase,
  // rsa
  PublicKey,
  PrivateKey,
  SinhaRSAError,
  generateKeypair,
  generate_keypair,
  exportPublic,
  export_public,
  importPublic,
  import_public,
  exportPrivate,
  export_private,
  importPrivate,
  import_private,
  keyFingerprint,
  key_fingerprint,
  encryptPk,
  encrypt_pk,
  decryptPk,
  decrypt_pk,
  sign,
  verify,
  oaepEncode,
  oaepDecode,
  rsaEncryptKey,
  rsaDecryptKey,
  SCRYPT_AVAILABLE,
  SCRYPT_LOGN,
};
