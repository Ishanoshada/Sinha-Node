// Exception hierarchy for Sinhala-JWT. Every error derives from JWTError.
export class JWTError extends Error {
  constructor(message) {
    super(message);
    this.name = new.target.name;
  }
}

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
