// Password strength estimates and pronounceable passphrase generation.
const COMMON = [
  "password", "passw0rd", "qwerty", "letmein", "admin", "welcome", "login", "iloveyou",
  "monkey", "dragon", "master", "sinha", "sinhala", "ishan", "srilanka", "colombo",
  "kandy", "hello", "world", "secret", "krishto", "abc", "test", "user", "root",
  "troubador", "correct", "horse", "battery", "staple", "football", "cricket",
  "freedom", "whatever", "shadow", "sunshine", "princess",
  "1234", "0000", "1111", "2024", "2025", "2026", "love", "asdf", "zxcv",
];
const LEET_FROM = "013457@$!";
const LEET_TO = "oleastasi";
const ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"];
const CONS = "bdghjklmnprstvyz";
const VOW = "aeiou";
const SYL = [];
for (const consonant of CONS) for (const vowel of VOW) SYL.push(consonant + vowel);
const SYL_BITS = Math.log2(SYL.length);

/** Raised when a password is below the package's configured strength floor. */
export class WeakPasswordError extends Error {
  constructor(message) {
    super(message);
    this.name = "WeakPasswordError";
  }
}

function leetTranslate(text) {
  let out = "";
  for (const ch of text) {
    const idx = LEET_FROM.indexOf(ch);
    out += idx >= 0 ? LEET_TO[idx] : ch;
  }
  return out;
}

function kbdAdjacent(a, b) {
  for (const row of ROWS) {
    const ia = row.indexOf(a);
    const ib = row.indexOf(b);
    if (ia >= 0 && ib >= 0 && Math.abs(ia - ib) === 1) return true;
  }
  return false;
}

/** Estimate password entropy in bits using a conservative heuristic. */
export function estimateEntropy(password) {
  if (typeof password !== "string") throw new TypeError("password must be a string");
  if (!password) return 0.0;
  const flat = password.toLowerCase().replace(/[\s\-]/gu, "");
  if (flat.length >= 6 && flat.length % 2 === 0 && /^(?:[bdghjklmnprstvyz][aeiou])+$/u.test(flat)) {
    const syllables = [];
    for (let i = 0; i < flat.length; i += 2) syllables.push(flat.slice(i, i + 2));
    const distinct = new Set(syllables).size;
    return distinct * SYL_BITS + (syllables.length - distinct) * 0.5;
  }
  let low = leetTranslate(password.toLowerCase());
  let bits = 0.0;
  // Stable sort by descending word length (Array.prototype.sort is stable in modern JS).
  for (const word of [...COMMON].sort((a, b) => b.length - a.length)) {
    while (low.includes(word)) {
      const at = low.indexOf(word);
      low = low.slice(0, at) + "\x00".repeat(word.length) + low.slice(at + word.length);
      bits += 7;
    }
  }
  const chars = Array.from(password);
  const lowChars = Array.from(low);
  let pool = 0;
  if (chars.some((c) => c >= "a" && c <= "z")) pool += 26;
  if (chars.some((c) => c >= "A" && c <= "Z")) pool += 26;
  if (chars.some((c) => c >= "0" && c <= "9")) pool += 10;
  if (chars.some((c) => c.codePointAt(0) < 128 && !/[A-Za-z0-9]/.test(c))) pool += 33;
  if (chars.some((c) => c.codePointAt(0) > 127)) pool += 64;
  const base = Math.log2(Math.max(pool, 2));
  const seen = new Set();
  for (let i = 0; i < chars.length; i++) {
    if (lowChars[i] === "\x00") continue;
    const char = chars[i];
    let bitsPerChar = base;
    const previous = i ? chars[i - 1].toLowerCase() : "";
    const lowered = char.toLowerCase();
    if (i && lowered === previous) {
      bitsPerChar = 0.3;
    } else if (
      i &&
      (Math.abs(lowered.codePointAt(0) - previous.codePointAt(0)) === 1 || kbdAdjacent(lowered, previous))
    ) {
      bitsPerChar = 1.5;
    } else if (seen.has(char)) {
      bitsPerChar = base * 0.5;
    }
    seen.add(char);
    bits += bitsPerChar;
  }
  return bits;
}

/** Format Python-style `,.3g` for amounts below 1e12 (with grouping commas). */
function formatAmount3g(amount) {
  // Use exponential notation if the exponent is >= precision or < -4, matching Python's g.
  const exp = Math.floor(Math.log10(amount));
  if (exp >= 3 || exp < -4) {
    const [mantissa, e] = amount.toExponential(2).split("e");
    const sign = e[0] === "-" ? "-" : "+";
    const digits = Math.abs(Number(e)).toString().padStart(2, "0");
    return `${mantissa}e${sign}${digits}`;
  }
  const decimals = Math.max(0, 3 - (exp + 1));
  const fixed = amount.toFixed(decimals);
  const [whole, frac] = fixed.split(".");
  const grouped = whole.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  if (!frac) return grouped;
  // Strip trailing zeros from the fraction part, as Python's %g does.
  const trimmed = frac.replace(/0+$/, "");
  return trimmed ? `${grouped}.${trimmed}` : grouped;
}

/** Format expected brute-force crack time for `bits` at `guessesPerSec`. */
export function crackTime(bits, guessesPerSec) {
  const seconds = 2 ** Math.max(bits - 1, 0) / guessesPerSec;
  for (const [unit, size] of [["years", 31557600], ["days", 86400], ["hours", 3600], ["minutes", 60]]) {
    if (seconds >= size) {
      const amount = seconds / size;
      if (amount < 1e12) return `${formatAmount3g(amount)} ${unit}`;
      return `${amount.toExponential(1).replace("e+", "e+")} ${unit}`;
    }
  }
  return `${formatAmount3g(seconds)} seconds`;
}

function randBelow(n) {
  const limit = 256 - (256 % n);
  for (;;) {
    const byte = randomByte();
    if (byte < limit) return byte % n;
  }
}

import { randomBytes } from "node:crypto";
function randomByte() {
  return randomBytes(1)[0];
}

/** Generate a pronounceable passphrase with at least `bits` of entropy. */
export function generatePassphrase(bits = 128, perWord = 3) {
  const b = bits && typeof bits === "object" ? bits.bits ?? 128 : bits;
  const pw = bits && typeof bits === "object" ? bits.perWord ?? bits.per_word ?? 3 : perWord;
  if (!Number.isInteger(pw) || pw < 1) throw new RangeError("perWord must be a positive integer");
  const count = Math.ceil(b / SYL_BITS);
  const syllables = Array.from({ length: count }, () => SYL[randBelow(SYL.length)]);
  const words = [];
  for (let i = 0; i < syllables.length; i += pw) words.push(syllables.slice(i, i + pw).join(""));
  return words.join(" ");
}
