// Type declarations for sinha/kdf.
import type { Buffer } from "node:buffer";
export type BytesLike = Uint8Array | ArrayBuffer | ArrayBufferView;

export const MIN_LOGN: 20;
export const MAX_LOGN: 22;
export const MAX_PASSES: 8;

export function deriveKey(password: string | BytesLike, salt: BytesLike, logn?: number, passes?: number): Buffer;
export const derive_key: typeof deriveKey;
export function calibrate(seconds?: number): [number, number];

export class WeakPasswordError extends Error {}

export function estimateEntropy(password: string): number;
export const estimate_entropy: typeof estimateEntropy;
export function crackTime(bits: number, guessesPerSec: number): string;
export const crack_time: typeof crackTime;
export function generatePassphrase(bits?: number, perWord?: number): string;
export const generate_passphrase: typeof generatePassphrase;
