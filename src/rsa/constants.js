// Constants and error type for SinhaRSA (public-key add-on).
export const D_LABEL = 11;
export const D_MASK = 12;
export const D_MSG = 13;
export const D_PSS = 14;
export const D_KEYCHK = 15;
export const HLEN = 32;
export const SALT_LEN = 32;
export const E = 65537n;
export const MIN_BITS = 2048;
export const HARD_MIN_BITS = 1024;
export const WIRE = Buffer.from("SINHA-PK1", "ascii");

/** Single, uniform error for every decrypt/verify failure (no oracle). */
export class SinhaRSAError extends Error {
  constructor(message) {
    super(message);
    this.name = "SinhaRSAError";
  }
}
