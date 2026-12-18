// Type declarations for sinha/encoding.
import type { Buffer } from "node:buffer";
export type BytesLike = Uint8Array | ArrayBuffer | ArrayBufferView;

export const ALPHABET: readonly string[];
export const _INDEX: Map<string, number>;

export function _toLetters(data: BytesLike): string;
export const _to_letters: typeof _toLetters;
export function _fromLetters(text: string): Buffer;
export const _from_letters: typeof _fromLetters;
export function _group(text: string, size?: number): string;
export function _ctEq(a: BytesLike, b: BytesLike): boolean;
export const _ct_eq: typeof _ctEq;
export function _parseKey(text: string): Buffer;
export const _parse_key: typeof _parseKey;
export function generateKey(group?: number | { group?: number }): string;
export const generate_key: typeof generateKey;
export function symbolIndex(ch: string): number;
export function isSpace(ch: string): boolean;

export function checkLetters(text: string): string;
export const check_letters: typeof checkLetters;
export function withCheck(text: string): string;
export const with_check: typeof withCheck;
export function verifyCheck(text: string): boolean;
export const verify_check: typeof verifyCheck;
export function correctCheck(text: string): [string, string];
export const correct_check: typeof correctCheck;
