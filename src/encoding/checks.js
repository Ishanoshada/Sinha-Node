// Single-symbol error detection and correction over GF(2^6) for Sinhala letters.
import { ALPHABET, isSpace, symbolIndex } from "./codec.js";

const EXP6 = new Array(126).fill(0);
const LOG6 = new Array(64).fill(0);
{
  let x = 1;
  for (let i = 0; i < 63; i++) {
    EXP6[i] = x;
    LOG6[x] = i;
    x <<= 1;
    if (x & 64) x ^= 0x43;
  }
  for (let i = 63; i < 126; i++) EXP6[i] = EXP6[i - 63];
}

function gm(a, b) {
  return a === 0 || b === 0 ? 0 : EXP6[LOG6[a] + LOG6[b]];
}

function symbolsOf(text) {
  if (typeof text !== "string") throw new TypeError("expected a Sinhala-alphabet string");
  const symbols = [];
  for (const ch of text) {
    if (isSpace(ch)) continue;
    const idx = symbolIndex(ch);
    if (idx < 0) throw new Error(`character outside the Sinha alphabet: ${JSON.stringify(ch)}`);
    symbols.push(idx);
  }
  return symbols;
}

function parity(symbols) {
  let p0 = 0;
  let p1 = 0;
  for (let i = 0; i < symbols.length; i++) {
    const value = symbols[i];
    p0 ^= value;
    p1 ^= gm(value, EXP6[i % 63]);
  }
  return [p0, p1];
}

/** Compute the 2-letter GF(2^6) check code for a Sinhala-alphabet string. */
export function checkLetters(text) {
  const [p0, p1] = parity(symbolsOf(text));
  return ALPHABET[p0] + ALPHABET[p1];
}

/** Append the 2-letter GF(2^6) check code to `text`. */
export function withCheck(text) {
  return text + checkLetters(text);
}

/** Return true if `text` has a valid 2-letter check suffix. */
export function verifyCheck(text) {
  const symbols = symbolsOf(text);
  if (symbols.length < 2) return false;
  const [p0, p1] = parity(symbols.slice(0, -2));
  return p0 === symbols[symbols.length - 2] && p1 === symbols[symbols.length - 1];
}

/** Return `[fixedText, status]` for a single-symbol correction attempt. */
export function correctCheck(text) {
  const symbols = symbolsOf(text);
  if (symbols.length < 3 || symbols.length - 2 > 63) return [text, "uncorrectable"];
  const data = symbols.slice(0, -2);
  const check0 = symbols[symbols.length - 2];
  const check1 = symbols[symbols.length - 1];
  const [p0, p1] = parity(data);
  const syndrome0 = p0 ^ check0;
  const syndrome1 = p1 ^ check1;
  if (syndrome0 === 0 && syndrome1 === 0) return [text, "ok"];
  const fixed = symbols.slice();
  let location;
  if (syndrome1 === 0) {
    fixed[fixed.length - 2] ^= syndrome0;
    location = "check0";
  } else if (syndrome0 === 0) {
    fixed[fixed.length - 1] ^= syndrome1;
    location = "check1";
  } else {
    const index = (LOG6[syndrome1] - LOG6[syndrome0] + 63) % 63;
    if (index >= data.length) return [text, "uncorrectable"];
    fixed[index] ^= syndrome0;
    location = String(index);
  }
  return [fixed.map((v) => ALPHABET[v]).join(""), `corrected@${location}`];
}
