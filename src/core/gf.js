// GF(2^8) arithmetic with irreducible polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
export const EXP = new Array(510).fill(0);
export const LOG = new Array(256).fill(0);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    x <<= 1;
    if (x & 256) x ^= 0x11d;
  }
  for (let i = 255; i < 510; i++) EXP[i] = EXP[i - 255];
}

/** Multiply two bytes in GF(2^8). */
export function gmul(a, b) {
  return a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]];
}

/** Multiplicative inverse in GF(2^8), with ginv(0) == 0. */
export function ginv(a) {
  return a === 0 ? 0 : EXP[255 - LOG[a]];
}
