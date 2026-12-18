// Type declarations for sinha/hashing.
import type { Buffer } from "node:buffer";
export type BytesLike = Uint8Array | ArrayBuffer | ArrayBufferView;

export const DOM_HASH: 8;
export const DOM_MAC: 9;
export const DOM_ROLL: 10;
export const HASH_LETTERS: 43;
export const P61: bigint;

export interface SinhaHashOptions {
  domain?: number;
  normalize?: boolean;
}

export class SinhaHash {
  constructor(data?: string | BytesLike, options?: number | SinhaHashOptions);
  update(data: string | BytesLike): this;
  copy(): SinhaHash;
  digest(nbytes?: number): Buffer;
  letters(n?: number, group?: number | { group?: number }): string;
}

export function _letters(raw: BytesLike, count: number): string;
export function sinhaHash(
  data: string | BytesLike,
  lettersOrOptions?: number | { letters?: number; group?: number; normalize?: boolean },
  group?: number,
  normalize?: boolean,
): string;
export const sinha_hash: typeof sinhaHash;
export function fingerprint(data: string | BytesLike, letters?: number | { letters?: number }): string;
export function sinhaMac(key: string | BytesLike, data: string | BytesLike, letters?: number): string;
export const sinha_mac: typeof sinhaMac;
export function macVerify(key: string | BytesLike, data: string | BytesLike, tag: string, letters?: number): boolean;
export const mac_verify: typeof macVerify;

export class SinhaRoll {
  constructor(seed?: string | BytesLike | null, options?: boolean | { normalize?: boolean });
  base: bigint;
  hash(value: string | BytesLike): bigint;
  static bucketOf(value: bigint | number, count: number): number;
  bucket(value: string | BytesLike, count: number): number;
  findAll(text: string, pattern: string): number[];
}
