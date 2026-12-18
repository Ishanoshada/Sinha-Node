// Sinha sponge extendable-output function (rate 128 / capacity 384).
import { RATE } from "./constants.js";
import { _p, _xorInto } from "./permutation.js";
import { toBytes } from "../util.js";

/**
 * Squeeze `outlen` bytes from the Sinha sponge under `domain`.
 * @param {Uint8Array|Buffer} data
 * @param {number} outlen
 * @param {number} domain
 * @returns {Buffer}
 */
export function xof(data, outlen, domain) {
  if (!Number.isInteger(outlen) || outlen < 0) throw new RangeError("outlen must be a non-negative integer");
  const input = Buffer.isBuffer(data) ? data : Buffer.from(data);
  const state = new Uint8Array(64);
  state.set(Buffer.from("SINHA-v2", "ascii"), 48);
  state[56] = domain & 255;
  state[57] = RATE;
  _p(state);

  const total = input.length + 1;
  const pad = (RATE - (total % RATE)) % RATE;
  const padded = Buffer.alloc(total + pad, 0);
  input.copy(padded, 0);
  padded[input.length] = 0x80;
  for (let i = 0; i < padded.length; i += RATE) {
    _xorInto(state, 0, padded.subarray(i, i + RATE));
    _p(state);
  }

  const out = Buffer.alloc(outlen);
  let offset = 0;
  while (offset < outlen) {
    const take = Math.min(RATE, outlen - offset);
    out.set(state.subarray(0, take), offset);
    offset += take;
    if (offset < outlen) _p(state);
  }
  return out;
}

/** Convert a string (NFC normalized by default) or bytes-like input to bytes. */
export function _bytes(data, normalize = true) {
  return toBytes(data, normalize);
}
