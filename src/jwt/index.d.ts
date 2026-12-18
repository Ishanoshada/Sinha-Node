// Type declarations for sinha/jwt.
import type { Buffer } from "node:buffer";
import type { SinhaHash } from "../hashing/index.js";

export type BytesLike = Uint8Array | ArrayBuffer | ArrayBufferView;
export type Encoding = "sinhala" | "b64";
export type TokenKind = "signed" | "encrypted" | "nested";
export type Claims = Record<string, any>;
export type Headers = Record<string, any>;
export type KeyResolver = (header: Headers) => KeyLike;
export type KeyLike = SinhaKey | KeyRing | string | Uint8Array | KeyResolver;

export const DEFAULT_ALG: "SMAC144";
export const ENC_ALG: "SAEAD";
export const MAC_ALGS: Readonly<{ SMAC144: 24; SMAC240: 40 }>;
export const MAX_HEADER_SIZE: 4096;
export const MAX_TOKEN_SIZE: 65536;
export const TYP_ENCRYPTED: "SJWE";
export const TYP_SIGNED: "SJWT";
export const ENCODINGS: readonly Encoding[];
export const DOM_JWT_MAC: 16;
export const DOM_JWT_ENC: 17;
export const DOM_JWT_EXPAND: 18;
export const DOM_JWT_KID: 19;
export const DOM_JWT_DERIVE: 20;
export const MIN_RAW_KEY: 32;

// -- errors -----------------------------------------------------------------
export class JWTError extends Error {}
export class InvalidKeyError extends JWTError {}
export class InvalidTokenError extends JWTError {}
export class DecodeError extends InvalidTokenError {}
export class UnknownKeyIdError extends InvalidTokenError {}
export class UnsupportedAlgorithmError extends InvalidTokenError {}
export class InvalidSignatureError extends InvalidTokenError {}
export class DecryptionError extends InvalidTokenError {}
export class InvalidClaimError extends InvalidTokenError {}
export class MissingClaimError extends InvalidClaimError {}
export class ExpiredTokenError extends InvalidClaimError {}
export class ImmatureTokenError extends InvalidClaimError {}
export class InvalidIssuerError extends InvalidClaimError {}
export class InvalidAudienceError extends InvalidClaimError {}
export class InvalidSubjectError extends InvalidClaimError {}
export class RevokedTokenError extends InvalidTokenError {}
export class ReplayError extends RevokedTokenError {}

// -- codec ------------------------------------------------------------------
export function segEncode(data: BytesLike, encoding: Encoding, options?: boolean | { exact?: boolean }): string;
export const seg_encode: typeof segEncode;
export function segDecode(segment: string, encoding: Encoding, options?: boolean | { exact?: boolean }): Buffer;
export const seg_decode: typeof segDecode;
export function checkEncoding(name: string): Encoding;
export const check_encoding: typeof checkEncoding;
export function detectEncoding(token: string): Encoding;
export const detect_encoding: typeof detectEncoding;
export function jsonDumps(obj: unknown): Buffer;
export const json_dumps: typeof jsonDumps;
export function jsonLoadsObject(raw: BytesLike, what?: string): Headers;
export const json_loads_object: typeof jsonLoadsObject;

// -- claims -----------------------------------------------------------------
export function parseDuration(value: number | string | bigint): number;
export const parse_duration: typeof parseDuration;
export interface ValidateClaimsOptions {
  now: number;
  leeway?: number | string;
  issuer?: string | string[] | null;
  audience?: string | string[] | null;
  subject?: string | null;
  required?: string[];
  maxAge?: number | string | null;
  max_age?: number | string | null;
  requireExp?: boolean;
  require_exp?: boolean;
}
export function validateClaims(claims: Claims, options: ValidateClaimsOptions): void;
export const validate_claims: typeof validateClaims;

// -- keys -------------------------------------------------------------------
export interface FromPasswordOptions {
  logn?: number;
  passes?: number;
  kid?: string | null;
  unsafeLowCost?: boolean;
  unsafe_low_cost?: boolean;
}

export class SinhaKey {
  constructor(master: Uint8Array, kid?: string | null);
  static generate(kid?: string | null): SinhaKey;
  static fromSinhaKey(text: string, kid?: string | null): SinhaKey;
  static from_sinha_key(text: string, kid?: string | null): SinhaKey;
  static fromBytes(raw: BytesLike, kid?: string | null): SinhaKey;
  static from_bytes(raw: BytesLike, kid?: string | null): SinhaKey;
  static fromPassword(password: string, salt: BytesLike, options?: FromPasswordOptions): SinhaKey;
  static from_password(password: string, salt: BytesLike, options?: FromPasswordOptions): SinhaKey;
  readonly kid: string | null;
  derive(context: string | BytesLike, kid?: string | null): SinhaKey;
  readonly macKey: Buffer;
  readonly mac_key: Buffer;
  readonly encKey: Buffer;
  readonly enc_key: Buffer;
  readonly fingerprint: string;
  readonly keyId: string;
  readonly key_id: string;
  macPrefix(label: string | BytesLike): SinhaHash;
  mac_prefix(label: string | BytesLike): SinhaHash;
  toSinhaKey(group?: number | { group?: number }): string;
  to_sinha_key(group?: number | { group?: number }): string;
  equals(other: unknown): boolean;
  toString(): string;
}

export class KeyRing {
  constructor(...keys: Array<SinhaKey | KeyLike | SinhaKey[] | { keys?: SinhaKey[]; primary?: SinhaKey | string | null }>);
  add(key: KeyLike, options?: boolean | { primary?: boolean }): string;
  remove(kid: string): void;
  setPrimary(kid: string): void;
  set_primary(kid: string): void;
  readonly primary: SinhaKey;
  get(kid: string): SinhaKey | null;
  all(): SinhaKey[];
  readonly size: number;
  has(kid: string): boolean;
  [Symbol.iterator](): Iterator<SinhaKey>;
  toString(): string;
}

export function generateKey(kid?: string | null): SinhaKey;
export const generate_key: typeof generateKey;
export function coerceKey(key: KeyLike): SinhaKey;
export function resolveKeys(key: KeyLike, header: Headers): SinhaKey[];

// -- revocation -------------------------------------------------------------
export class RevocationList {
  constructor(options?: { clock?: () => number; maxEntries?: number; max_entries?: number });
  revoke(ident: string, until?: number | null): void;
  consume(ident: string, until?: number | null): boolean;
  isRevoked(ident: string): boolean;
  is_revoked(ident: string): boolean;
  purge(): number;
  readonly size: number;
  has(ident: string): boolean;
}

// -- tokens -----------------------------------------------------------------
export class Token {
  constructor(
    kind: TokenKind,
    header: Headers,
    claims: Claims,
    innerHeader?: Headers | null,
    keyId?: string | null,
    extra?: Record<string, any>,
  );
  readonly kind: TokenKind;
  readonly header: Headers;
  readonly claims: Claims;
  readonly innerHeader: Headers | null;
  readonly inner_header: Headers | null;
  readonly keyId: string | null;
  readonly key_id: string | null;
  readonly extra: Record<string, any>;
}

export interface SignOptions {
  alg?: "SMAC144" | "SMAC240";
  headers?: Headers | null;
  encoding?: Encoding;
  cty?: string | null;
  _cty?: string | null;
}

export interface EncryptOptions {
  headers?: Headers | null;
  encoding?: Encoding;
  cty?: string | null;
  _cty?: string | null;
}

export interface VerifySignatureOptions {
  algorithms?: string | string[];
  maxSize?: number;
  max_size?: number;
}

export interface DecryptOptions {
  maxSize?: number;
  max_size?: number;
}

export function sign(payload: unknown, key: KeyLike, options?: SignOptions): string;
export function verifySignature(
  token: string,
  key: KeyLike,
  options?: VerifySignatureOptions,
): [Headers, Buffer];
export const verify_signature: typeof verifySignature;
export function encrypt(payload: unknown, key: KeyLike, options?: EncryptOptions): string;
export function decrypt(token: string, key: KeyLike, options?: DecryptOptions): [Headers, Buffer];
export function extractBearer(headerValue: unknown): string;
export const extract_bearer: typeof extractBearer;
export function tokenType(token: string): "signed" | "encrypted";
export const token_type: typeof tokenType;

export interface BuildClaimsOptions {
  expiresIn?: number | string | null;
  expires_in?: number | string | null;
  notBefore?: number | string | null;
  not_before?: number | string | null;
  issuedAt?: boolean;
  issued_at?: boolean;
  issuer?: string | null;
  audience?: string | string[] | null;
  subject?: string | null;
  jti?: string | boolean;
  now?: number | null;
}
export function buildClaims(claims?: Claims | null, options?: BuildClaimsOptions): Claims;
export const build_claims: typeof buildClaims;

export interface EncodeOptions extends BuildClaimsOptions {
  mode?: "sign" | "encrypt" | "nested";
  encryptionKey?: KeyLike | null;
  encryption_key?: KeyLike | null;
  headers?: Headers | null;
  alg?: "SMAC144" | "SMAC240";
  encoding?: Encoding;
}
export function encode(claims: Claims, key: KeyLike, options?: EncodeOptions): string;

export interface DecodeOptions {
  encryptionKey?: KeyLike | null;
  encryption_key?: KeyLike | null;
  accept?: string | string[];
  algorithms?: string | string[];
  issuer?: string | string[] | null;
  audience?: string | string[] | null;
  subject?: string | null;
  required?: string[];
  requireExp?: boolean;
  require_exp?: boolean;
  leeway?: number | string;
  maxAge?: number | string | null;
  max_age?: number | string | null;
  now?: number | null;
  revocations?: Pick<RevocationList, "isRevoked"> | { is_revoked(ident: string): boolean } | null;
  maxSize?: number;
  max_size?: number;
}
export function decodeComplete(token: string, key: KeyLike, options?: DecodeOptions): Token;
export const decode_complete: typeof decodeComplete;
export function decode(token: string, key: KeyLike, options?: DecodeOptions): Claims;

export interface UnverifiedInfo {
  encoding: Encoding;
  header: Headers;
  verified: false;
  claims?: Claims | null;
}
export function inspectUnverified(token: string): UnverifiedInfo;
export const inspect_unverified: typeof inspectUnverified;
export function recode(token: string, encoding: Encoding): string;

// -- issuer -----------------------------------------------------------------
export class TokenPair {
  constructor(
    access: string,
    refresh: string,
    family: string,
    accessExpiresAt: number,
    refreshExpiresAt: number,
  );
  readonly access: string;
  readonly refresh: string;
  readonly family: string;
  readonly accessExpiresAt: number;
  readonly refreshExpiresAt: number;
  readonly access_expires_at: number;
  readonly refresh_expires_at: number;
}

export interface SinhaJWTOptions {
  encryptionKey?: KeyLike | null;
  encryption_key?: KeyLike | null;
  mode?: "sign" | "encrypt" | "nested";
  issuer?: string | null;
  audience?: string | string[] | null;
  leeway?: number;
  accessTtl?: number | string;
  access_ttl?: number | string;
  refreshTtl?: number | string;
  refresh_ttl?: number | string;
  familyTtl?: number | string;
  family_ttl?: number | string;
  algorithm?: "SMAC144" | "SMAC240";
  encoding?: Encoding;
  clock?: () => number;
  revocations?: RevocationList;
}

export interface IssueOptions {
  ttl?: number | string | null;
  tokenUse?: string | null;
  token_use?: string | null;
  notBefore?: number | string | null;
  not_before?: number | string | null;
  audience?: string | string[] | null;
  jti?: string | boolean;
  headers?: Headers | null;
}

export interface IssuePairOptions {
  family?: string;
  familyStart?: number | null;
  family_start?: number | null;
}

export interface VerifyOptions {
  accept?: string | string[];
  once?: boolean;
  checkRevocation?: boolean;
  check_revocation?: boolean;
  required?: string[];
  audience?: string | string[] | null;
  subject?: string | null;
  maxAge?: number | string | null;
  max_age?: number | string | null;
  tokenUse?: string | null;
  token_use?: string | null;
}

export class SinhaJWT {
  constructor(key: KeyLike, options?: SinhaJWTOptions);
  key: KeyLike;
  encryptionKey: KeyLike | null;
  readonly encryption_key: KeyLike | null;
  mode: "sign" | "encrypt" | "nested";
  issuer: string | null;
  audience: string | string[] | null;
  leeway: number;
  accessTtl: number | string;
  readonly access_ttl: number | string;
  refreshTtl: number | string;
  readonly refresh_ttl: number | string;
  familyTtl: number | string;
  readonly family_ttl: number | string;
  algorithm: "SMAC144" | "SMAC240";
  encoding: Encoding;
  clock: () => number;
  revocations: RevocationList;
  issue(subject?: string | null, claims?: Claims | null, options?: IssueOptions): string;
  issuePair(subject: string, claims?: Claims | null, options?: IssuePairOptions): TokenPair;
  issue_pair(subject: string, claims?: Claims | null, options?: IssuePairOptions): TokenPair;
  verifyComplete(token: string, options?: VerifyOptions): Token;
  verify_complete(token: string, options?: VerifyOptions): Token;
  verify(token: string, options?: VerifyOptions): Claims;
  revoke(tokenOrJti: string, options?: boolean | { family?: boolean }): void;
  revokeFamily(family: string): void;
  revoke_family(family: string): void;
  refresh(refreshToken: string, claims?: Claims | null): TokenPair;
  static peek(token: string): UnverifiedInfo;
}
