// Type declarations for sinha/rsa.
import type { Buffer } from "node:buffer";
export type BytesLike = Uint8Array | ArrayBuffer | ArrayBufferView;

export const D_LABEL: 11;
export const D_MASK: 12;
export const D_MSG: 13;
export const D_PSS: 14;
export const D_KEYCHK: 15;
export const HLEN: 32;
export const SALT_LEN: 32;
export const E: bigint;
export const MIN_BITS: 2048;
export const HARD_MIN_BITS: 1024;
export const WIRE: Buffer;
export const SCRYPT_AVAILABLE: boolean;
export const SEAL_TAG: Buffer;
export const SCRYPT_LOGN: 17;
export const SCRYPT_MIN_LOGN: 15;
export const SCRYPT_MAX_LOGN: 22;

export class SinhaRSAError extends Error {}

export class PublicKey {
  constructor(n: bigint | number, e?: bigint | number);
  n: bigint;
  e: bigint;
  readonly size: number;
  readonly bits: number;
  toString(): string;
}

export class PrivateKey {
  constructor(p: bigint | number, q: bigint | number, e?: bigint | number);
  p: bigint;
  q: bigint;
  d: bigint;
  dp: bigint;
  dq: bigint;
  qinv: bigint;
  public: PublicKey;
  toString(): string;
  _raw(c: bigint): bigint;
}

export function generateKeypair(
  bits?: number,
  options?: boolean | { unsafeSmall?: boolean; unsafe_small?: boolean },
): [PublicKey, PrivateKey];
export const generate_keypair: typeof generateKeypair;

export function exportPublic(publicKey: PublicKey, group?: number | { group?: number }): string;
export const export_public: typeof exportPublic;
export function importPublic(text: string): PublicKey;
export const import_public: typeof importPublic;

export interface ExportPrivateOptions {
  group?: number;
  kdf?: "auto" | "scrypt" | "sinha";
  scryptLogn?: number;
  scrypt_logn?: number;
  logn?: number;
  passes?: number;
  allowWeak?: boolean;
  allow_weak?: boolean;
  unsafeLowCost?: boolean;
  unsafe_low_cost?: boolean;
}

export interface ImportPrivateOptions {
  kdf?: "auto" | "scrypt" | "sinha";
  logn?: number;
  passes?: number;
  unsafeLowCost?: boolean;
  unsafe_low_cost?: boolean;
}

export function exportPrivate(
  privateKey: PrivateKey,
  password?: string | null,
  options?: ExportPrivateOptions,
): string;
export const export_private: typeof exportPrivate;
export function importPrivate(
  text: string,
  password?: string | null,
  options?: ImportPrivateOptions,
): PrivateKey;
export const import_private: typeof importPrivate;

export function keyFingerprint(
  publicKey: PublicKey,
  lettersOrOptions?: number | { letters?: number; group?: number },
  group?: number,
): string;
export const key_fingerprint: typeof keyFingerprint;

export function oaepEncode(message: BytesLike, k: number, label?: BytesLike): Buffer;
export function oaepDecode(block: BytesLike, label?: BytesLike): Buffer | null;
export function rsaEncryptKey(publicKey: PublicKey, message: BytesLike, label?: BytesLike): Buffer;
export function rsaDecryptKey(privateKey: PrivateKey, ciphertext: BytesLike, label?: BytesLike): Buffer | null;

export function encryptPk(
  plaintext: string | Uint8Array,
  publicKey: PublicKey,
  options?: number | { group?: number },
): string;
export const encrypt_pk: typeof encryptPk;
export function decryptPk(
  text: string,
  privateKey: PrivateKey,
  options?: boolean | { asStr?: true; as_str?: true },
): string;
export function decryptPk(
  text: string,
  privateKey: PrivateKey,
  options: { asStr: false } | { as_str: false },
): Buffer;
export function decryptPk(
  text: string,
  privateKey: PrivateKey,
  options?: boolean | { asStr?: boolean; as_str?: boolean },
): string | Buffer;
export const decrypt_pk: typeof decryptPk;

export function sign(
  message: string | Uint8Array,
  privateKey: PrivateKey,
  options?: number | { group?: number },
): string;
export function verify(message: string | Uint8Array, signature: string, publicKey: PublicKey): boolean;
