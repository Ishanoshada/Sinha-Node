// Type declarations for sinha/cipher.
import type { Buffer } from "node:buffer";
export type BytesLike = Uint8Array | ArrayBuffer | ArrayBufferView;
export type Secret = string | Uint8Array | null | undefined;

export const LABEL: Buffer;
export const MIN_BITS: 64;
export const MIN_PAYLOAD: 64;
export const _IV: Buffer;

export interface EncryptOptions {
  key?: string | null;
  logn?: number;
  passes?: number;
  group?: number;
  allowWeak?: boolean;
  allow_weak?: boolean;
  unsafeLowCost?: boolean;
  unsafe_low_cost?: boolean;
}

export interface DecryptOptions {
  key?: string | null;
  logn?: number;
  passes?: number;
  asStr?: boolean;
  as_str?: boolean;
  unsafeLowCost?: boolean;
  unsafe_low_cost?: boolean;
}

export function _wrap(
  key: BytesLike,
  nonce: BytesLike,
  ad: BytesLike,
  data: BytesLike,
  decrypt?: boolean,
): [Buffer, Buffer];
export function _padme(length: number): number;
export function _payloadLen(plaintextLength: number): number;
export const _payload_len: typeof _payloadLen;
export function _checkCost(password: Secret, logn: number, passes: number, unsafeLowCost?: boolean): void;
export const _check_cost: typeof _checkCost;
export function _secret(
  password: Secret,
  key: string | null | undefined,
  salt: BytesLike,
  logn: number,
  passes: number,
  enforce?: boolean,
  allowWeak?: boolean,
): Buffer;
export function _ad(
  password: Secret,
  key: string | null | undefined,
  logn: number,
  passes: number,
  salt: BytesLike,
  nonce: BytesLike,
): Buffer;

export function encrypt(
  plaintext: string | Uint8Array,
  passwordOrOptions?: Secret | EncryptOptions,
  options?: EncryptOptions,
): string;

export function decrypt(
  text: string,
  passwordOrOptions?: Secret | DecryptOptions,
  options?: DecryptOptions & { asStr?: true; as_str?: true },
): string;
export function decrypt(
  text: string,
  passwordOrOptions: Secret | DecryptOptions,
  options: DecryptOptions & ({ asStr: false } | { as_str: false }),
): Buffer;
export function decrypt(
  text: string,
  passwordOrOptions?: Secret | DecryptOptions,
  options?: DecryptOptions,
): string | Buffer;

export class SinhaCipher {
  constructor(passwordOrOptions?: Secret | EncryptOptions, options?: EncryptOptions);
  password: string | null;
  key: string | null;
  logn: number;
  passes: number;
  allowWeak: boolean;
  unsafeLowCost: boolean;
  encrypt(plaintext: string | Uint8Array, options?: { group?: number }): string;
  decrypt(ciphertext: string, options?: { asStr?: true; as_str?: true }): string;
  decrypt(ciphertext: string, options: { asStr: false } | { as_str: false }): Buffer;
  decrypt(ciphertext: string, options?: { asStr?: boolean; as_str?: boolean }): string | Buffer;
}
