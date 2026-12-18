// Miller-Rabin primality testing and prime generation (crypto.randomBytes based).
import { randomBytes } from "node:crypto";
import { bigIntToBytesBE, bytesToBigIntBE, gcdBig, modPow } from "../util.js";
import { E, SinhaRSAError } from "./constants.js";

const SMALL = [];
for (let p = 3; p < 2000; p += 2) {
  let prime = true;
  for (let q = 3; q * q <= p; q += 2) {
    if (p % q === 0) {
      prime = false;
      break;
    }
  }
  if (prime) SMALL.push(BigInt(p));
}

/** Greatest common divisor. */
export function gcd(a, b) {
  return gcdBig(BigInt(a), BigInt(b));
}

/** Uniform random integer in [0, 2**bits). */
export function randBits(bits) {
  const raw = randomBytes(Math.ceil(bits / 8));
  return bytesToBigIntBE(raw) & ((1n << BigInt(bits)) - 1n);
}

/** Trial division by small primes followed by Miller-Rabin. */
export function isPrime(n, rounds = 40) {
  n = BigInt(n);
  if (n < 2n) return false;
  if (n % 2n === 0n) return n === 2n;
  for (const p of SMALL) {
    if (n === p) return true;
    if (n % p === 0n) return false;
  }
  let d = n - 1n;
  let s = 0;
  while (d % 2n === 0n) {
    d /= 2n;
    s++;
  }
  const nMinus3 = n - 3n;
  const nMinus1 = n - 1n;
  for (let round = 0; round < rounds; round++) {
    const random = bytesToBigIntBE(randomBytes(Math.ceil(bitLengthBig(n) / 8)));
    const a = 2n + (random % nMinus3);
    let x = modPow(a, d, n);
    if (x === 1n || x === nMinus1) continue;
    let witness = true;
    for (let j = 0; j < s - 1; j++) {
      x = (x * x) % n;
      if (x === nMinus1) {
        witness = false;
        break;
      }
    }
    if (witness) return false;
  }
  return true;
}

function bitLengthBig(value) {
  return value === 0n ? 0 : value.toString(2).length;
}

/** Prime with the top two bits set and gcd(p-1, E) == 1. */
export function genPrime(bits) {
  for (;;) {
    const candidate = randBits(bits) | (3n << BigInt(bits - 2)) | 1n;
    if (gcdBig(candidate - 1n, E) === 1n && isPrime(candidate)) return candidate;
  }
}

export { SinhaRSAError };
