// Sinha sponge hash, MAC, and human-comparable fingerprint.
import { RATE } from "../core/constants.js";
import { _p, _xorInto } from "../core/permutation.js";
import { toBytes, u32be } from "../util.js";
import { _group, _toLetters } from "../encoding/codec.js";

export const DOM_HASH = 8;
export const DOM_MAC = 9;
export const HASH_LETTERS = 43;

/** Encode the first `count` letters of `raw` (zero-padded to a 3-byte multiple). */
export function _letters(raw, count) {
  const pad = (3 - (raw.length % 3)) % 3;
  const padded = pad ? Buffer.concat([raw, Buffer.alloc(pad)]) : raw;
  return _toLetters(padded).slice(0, count);
}

/** Streaming sponge hash; domain 8 is hash and domain 9 is MAC. */
export class SinhaHash {
  constructor(data = Buffer.alloc(0), options = {}) {
    // Allow SinhaHash(data, domain) as well as SinhaHash(data, { domain, normalize }).
    const opts = typeof options === "number" ? { domain: options } : options ?? {};
    const domain = opts.domain ?? DOM_HASH;
    const normalize = opts.normalize ?? true;
    const state = new Uint8Array(64);
    state.set(Buffer.from("SINHA-v2", "ascii"), 48);
    state[56] = domain & 255;
    state[57] = RATE;
    _p(state);
    this._st = state;
    this._buf = Buffer.alloc(0);
    this._norm = normalize;
    if (data && (typeof data !== "string" || data.length > 0) && data.length !== 0) {
      this.update(data);
    }
  }

  update(data) {
    const incoming = toBytes(data, this._norm);
    if (incoming.length === 0) return this;
    this._buf = this._buf.length ? Buffer.concat([this._buf, incoming]) : Buffer.from(incoming);
    const size = this._buf.length - (this._buf.length % RATE);
    for (let i = 0; i < size; i += RATE) {
      _xorInto(this._st, 0, this._buf.subarray(i, i + RATE));
      _p(this._st);
    }
    this._buf = Buffer.from(this._buf.subarray(size));
    return this;
  }

  copy() {
    const result = Object.create(SinhaHash.prototype);
    result._st = new Uint8Array(this._st);
    result._buf = Buffer.from(this._buf);
    result._norm = this._norm;
    return result;
  }

  digest(nbytes = 32) {
    if (!Number.isInteger(nbytes) || nbytes < 0) throw new RangeError("nbytes must be a non-negative integer");
    const state = new Uint8Array(this._st);
    const last = Buffer.concat([this._buf, Buffer.from([0x80])]);
    const pad = (RATE - (last.length % RATE)) % RATE;
    const padded = pad ? Buffer.concat([last, Buffer.alloc(pad)]) : last;
    for (let i = 0; i < padded.length; i += RATE) {
      _xorInto(state, 0, padded.subarray(i, i + RATE));
      _p(state);
    }
    const out = Buffer.alloc(nbytes);
    let offset = 0;
    while (offset < nbytes) {
      const take = Math.min(RATE, nbytes - offset);
      out.set(state.subarray(0, take), offset);
      offset += take;
      _p(state);
    }
    return out;
  }

  letters(n = HASH_LETTERS, group = 0) {
    if (!Number.isInteger(n) || n < 0) throw new RangeError("n must be a non-negative integer");
    const size = group && typeof group === "object" ? group.group : group;
    const need = 3 * Math.ceil(n / 4);
    return _group(_letters(this.digest(need), n), size || 0);
  }
}

/** Hash `data` into `letters` Sinhala characters. */
export function sinhaHash(data, lettersOrOptions = HASH_LETTERS, group = 0, normalize = true) {
  let letters = HASH_LETTERS;
  let grouping = group;
  let norm = normalize;
  if (lettersOrOptions && typeof lettersOrOptions === "object") {
    letters = lettersOrOptions.letters ?? HASH_LETTERS;
    grouping = lettersOrOptions.group ?? 0;
    norm = lettersOrOptions.normalize ?? true;
  } else {
    letters = lettersOrOptions ?? HASH_LETTERS;
  }
  return new SinhaHash(Buffer.alloc(0), { normalize: norm }).update(data).letters(letters, grouping);
}

/** Return a short human-comparable fingerprint (not collision-resistant). */
export function fingerprint(data, letters = 8) {
  const n = letters && typeof letters === "object" ? letters.letters ?? 8 : letters;
  return sinhaHash(data, n);
}

/** Compute a sponge-based MAC tag in Sinhala letters. */
export function sinhaMac(key, data, letters = 22) {
  const keyBytes = toBytes(key, false);
  const hasher = new SinhaHash(Buffer.concat([u32be(keyBytes.length), keyBytes]), {
    domain: DOM_MAC,
    normalize: false,
  });
  hasher.update(toBytes(data));
  return hasher.letters(letters);
}

/** Verify a MAC tag in constant time. */
export function macVerify(key, data, tag, letters = 22) {
  const expected = sinhaMac(key, data, letters);
  if (expected.length !== tag.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) diff |= expected.charCodeAt(i) ^ tag.charCodeAt(i);
  return diff === 0;
}
