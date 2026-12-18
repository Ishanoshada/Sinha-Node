// Type declarations for sinha/core.
export type BytesLike = Uint8Array | ArrayBuffer | ArrayBufferView;

export const ROUNDS: 12;
export const RATE: 16;
export const TAG_LEN: 16;
export const M64: bigint;

export const EXP: number[];
export const LOG: number[];
export const _EXP: number[];
export const _LOG: number[];

export function gmul(a: number, b: number): number;
export function ginv(a: number): number;

export const SBOX: readonly number[];
export const MDS: readonly (readonly number[])[];
export const T: readonly (readonly bigint[])[];
export const T0: readonly bigint[];
export const T1: readonly bigint[];
export const T2: readonly bigint[];
export const T3: readonly bigint[];
export const T4: readonly bigint[];
export const T5: readonly bigint[];
export const T6: readonly bigint[];
export const T7: readonly bigint[];
export const RC: readonly (readonly bigint[])[];
export const _RC: typeof RC;

export function _p(state: Uint8Array): Uint8Array;
export function _xorInto(state: Uint8Array, offset: number, data: ArrayLike<number>): void;
export const _xor_into: typeof _xorInto;
export function perm(cols: readonly bigint[]): bigint[];
export function permBytes(input: BytesLike): Uint8Array;
export function permuteBytesInto(input: BytesLike, out: Uint8Array, scratch?: Uint8Array): Uint8Array;
export function xof(data: BytesLike, outlen: number, domain: number): Buffer;
export function _bytes(data: string | BytesLike, normalize?: boolean): Buffer;
