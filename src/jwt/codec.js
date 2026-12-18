// Segment codec and strict JSON helpers for Sinhala-JWT.
//
// Two wire encodings share one token grammar (seg.seg.seg[.seg]):
//   "sinhala" - 6-bit Sinhala letters; non-exact segments carry a 1-byte pad counter.
//   "b64"     - unpadded base64url (RFC 4648 §5).
// Decoding is strict and canonical: exactly one string maps to each byte sequence.
import { ALPHABET, _INDEX, _toLetters, symbolIndex } from "../encoding/index.js";
import { toBytes } from "../util.js";
import { DecodeError, JWTError } from "./errors.js";

export const ENCODINGS = Object.freeze(["sinhala", "b64"]);

const B64_CHARS = /^[A-Za-z0-9_-]*$/;

/** Encode bytes (length must be a multiple of 3) using the Sinha alphabet. */
export function _bytesToLetters(data) {
  return _toLetters(data);
}

/** Strictly decode a Sinhala segment (no whitespace or other characters allowed). */
export function _lettersToBytes(text) {
  if (typeof text !== "string" || text.length % 4 !== 0) {
    throw new DecodeError("invalid Sinhala segment length");
  }
  const out = Buffer.allocUnsafe((text.length / 4) * 3);
  let p = 0;
  for (let i = 0; i < text.length; i += 4) {
    const a = symbolIndex(text[i]);
    const b = symbolIndex(text[i + 1]);
    const c = symbolIndex(text[i + 2]);
    const d = symbolIndex(text[i + 3]);
    if (a < 0 || b < 0 || c < 0 || d < 0) {
      throw new DecodeError("invalid Sinhala segment");
    }
    const value = (a << 18) | (b << 12) | (c << 6) | d;
    out[p++] = (value >>> 16) & 255;
    out[p++] = (value >>> 8) & 255;
    out[p++] = value & 255;
  }
  return out;
}

export function checkEncoding(name) {
  if (!ENCODINGS.includes(name)) {
    throw new Error(`encoding must be one of ${JSON.stringify(ENCODINGS)}, got ${JSON.stringify(name)}`);
  }
  return name;
}

/** Infer the wire encoding from the first character of a token. */
export function detectEncoding(token) {
  if (!token) throw new DecodeError("empty token");
  const first = String.fromCodePoint(token.codePointAt(0));
  if (_INDEX.has(first)) return "sinhala";
  if (/^[A-Za-z0-9_-]$/.test(first)) return "b64";
  throw new DecodeError("token does not start with a Sinha or base64url character");
}

export function _b64e(data) {
  return Buffer.from(data).toString("base64url");
}

/**
 * Encode one segment. `exact` requires len(data) % 3 == 0 and omits the
 * Sinhala pad counter (used where the length is fixed by construction).
 */
export function segEncode(data, encoding, options = {}) {
  const exact = typeof options === "boolean" ? options : options?.exact ?? false;
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
  if (encoding === "b64") return _b64e(buf);
  if (encoding !== "sinhala") checkEncoding(encoding);
  if (exact) {
    if (buf.length % 3 !== 0) throw new Error("exact segment length must be a multiple of 3");
    return _bytesToLetters(buf);
  }
  const pad = (3 - ((1 + buf.length) % 3)) % 3;
  const framed = Buffer.alloc(1 + buf.length + pad, 0);
  framed[0] = pad;
  buf.copy(framed, 1);
  return _bytesToLetters(framed);
}

/** Strictly decode one segment; throws DecodeError on anything odd. */
export function segDecode(segment, encoding, options = {}) {
  const exact = typeof options === "boolean" ? options : options?.exact ?? false;
  if (encoding === "b64") {
    if (typeof segment !== "string" || !B64_CHARS.test(segment) || segment.length % 4 === 1) {
      throw new DecodeError("invalid base64url segment");
    }
    const raw = Buffer.from(segment, "base64url");
    if (_b64e(raw) !== segment) throw new DecodeError("non-canonical base64url segment");
    return raw;
  }
  if (encoding !== "sinhala") checkEncoding(encoding);
  if (!segment) throw new DecodeError("empty Sinhala segment");
  const raw = _lettersToBytes(segment);
  if (exact) return raw;
  const pad = raw[0];
  if (pad > 2 || raw.length < 1 + pad) throw new DecodeError("invalid Sinhala segment padding");
  if (pad) {
    for (let i = raw.length - pad; i < raw.length; i++) {
      if (raw[i] !== 0) throw new DecodeError("invalid Sinhala segment padding");
    }
  }
  return raw.subarray(1, raw.length - pad);
}

// ---------------------------------------------------------------------------
// Strict JSON (duplicate keys and non-finite constants rejected)
// ---------------------------------------------------------------------------

function parseJsonText(text) {
  let i = 0;
  const len = text.length;
  const fail = (message) => {
    throw new SyntaxError(`${message} at position ${i}`);
  };
  const skipWs = () => {
    while (i < len) {
      const c = text.charCodeAt(i);
      if (c === 0x20 || c === 0x0a || c === 0x0d || c === 0x09) i++;
      else break;
    }
  };
  const parseString = () => {
    if (text[i] !== '"') fail("expected string");
    i++;
    let out = "";
    while (i < len) {
      const ch = text[i++];
      const code = ch.charCodeAt(0);
      if (ch === '"') return out;
      if (code < 0x20) fail("invalid control character in string");
      if (ch === "\\") {
        if (i >= len) fail("unterminated escape");
        const esc = text[i++];
        switch (esc) {
          case '"': out += '"'; break;
          case "\\": out += "\\"; break;
          case "/": out += "/"; break;
          case "b": out += "\b"; break;
          case "f": out += "\f"; break;
          case "n": out += "\n"; break;
          case "r": out += "\r"; break;
          case "t": out += "\t"; break;
          case "u": {
            const hex = text.slice(i, i + 4);
            if (hex.length !== 4 || !/^[0-9a-fA-F]{4}$/.test(hex)) fail("invalid unicode escape");
            out += String.fromCharCode(parseInt(hex, 16));
            i += 4;
            break;
          }
          default: fail("invalid escape character");
        }
      } else {
        out += ch;
      }
    }
    fail("unterminated string");
  };
  const parseNumber = () => {
    const rest = text.slice(i);
    const m = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(rest);
    if (!m) fail("invalid number");
    i += m[0].length;
    const value = Number(m[0]);
    if (!Number.isFinite(value)) {
      throw new SyntaxError(`non-finite JSON number ${m[0]} is not allowed`);
    }
    return value;
  };
  const parseValue = (depth) => {
    if (depth > 512) fail("maximum recursion depth exceeded");
    skipWs();
    if (i >= len) fail("unexpected end of JSON");
    const ch = text[i];
    if (ch === '"') return parseString();
    if (ch === "{") {
      i++;
      const out = {};
      skipWs();
      if (text[i] === "}") {
        i++;
        return out;
      }
      const seen = new Set();
      for (;;) {
        skipWs();
        if (text[i] !== '"') fail("expected object key string");
        const key = parseString();
        if (seen.has(key)) throw new SyntaxError(`duplicate JSON key ${JSON.stringify(key)}`);
        seen.add(key);
        skipWs();
        if (text[i] !== ":") fail("expected ':'");
        i++;
        const value = parseValue(depth + 1);
        Object.defineProperty(out, key, { value, writable: true, enumerable: true, configurable: true });
        skipWs();
        if (text[i] === ",") {
          i++;
          continue;
        }
        if (text[i] === "}") {
          i++;
          return out;
        }
        fail("expected ',' or '}'");
      }
    }
    if (ch === "[") {
      i++;
      const out = [];
      skipWs();
      if (text[i] === "]") {
        i++;
        return out;
      }
      for (;;) {
        out.push(parseValue(depth + 1));
        skipWs();
        if (text[i] === ",") {
          i++;
          continue;
        }
        if (text[i] === "]") {
          i++;
          return out;
        }
        fail("expected ',' or ']'");
      }
    }
    if (text.startsWith("true", i)) {
      i += 4;
      return true;
    }
    if (text.startsWith("false", i)) {
      i += 5;
      return false;
    }
    if (text.startsWith("null", i)) {
      i += 4;
      return null;
    }
    if (ch === "-" || (ch >= "0" && ch <= "9")) return parseNumber();
    fail("unexpected character");
  };
  const value = parseValue(0);
  skipWs();
  if (i !== len) fail("extra data");
  return value;
}

function quoteJsonString(value) {
  let out = '"';
  for (let i = 0; i < value.length; i++) {
    const ch = value[i];
    const code = value.charCodeAt(i);
    if (ch === '"') out += '\\"';
    else if (ch === "\\") out += "\\\\";
    else if (ch === "\b") out += "\\b";
    else if (ch === "\f") out += "\\f";
    else if (ch === "\n") out += "\\n";
    else if (ch === "\r") out += "\\r";
    else if (ch === "\t") out += "\\t";
    else if (code < 0x20) out += "\\u" + code.toString(16).padStart(4, "0");
    else out += ch;
  }
  return out + '"';
}

function serializeJson(value, seen) {
  if (value === null) return "null";
  const type = typeof value;
  if (type === "boolean") return value ? "true" : "false";
  if (type === "string") return quoteJsonString(value);
  if (type === "number") {
    if (!Number.isFinite(value)) throw new RangeError("Out of range float values are not JSON compliant");
    if (Number.isInteger(value)) {
      if (Object.is(value, -0)) return "0";
      if (Math.abs(value) < 1e21) return String(value);
      return BigInt(value).toString();
    }
    return String(value);
  }
  if (type === "bigint") return value.toString();
  if (type !== "object") throw new TypeError(`Object of type ${type} is not JSON serializable`);
  if (Buffer.isBuffer(value) || ArrayBuffer.isView(value) || value instanceof ArrayBuffer) {
    throw new TypeError("Object of type bytes is not JSON serializable");
  }
  if (seen.has(value)) throw new TypeError("Circular reference detected");
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      const parts = [];
      for (const item of value) {
        if (item === undefined || typeof item === "function" || typeof item === "symbol") {
          throw new TypeError("Array element is not JSON serializable");
        }
        parts.push(serializeJson(item, seen));
      }
      return "[" + parts.join(",") + "]";
    }
    const parts = [];
    for (const key of Object.keys(value)) {
      const item = value[key];
      if (item === undefined || typeof item === "function" || typeof item === "symbol") {
        throw new TypeError(`Object of type ${typeof item} is not JSON serializable`);
      }
      parts.push(quoteJsonString(key) + ":" + serializeJson(item, seen));
    }
    return "{" + parts.join(",") + "}";
  } finally {
    seen.delete(value);
  }
}

/** Compact, UTF-8, NaN-free JSON matching Python's separators/ensure_ascii settings. */
export function jsonDumps(obj) {
  try {
    return Buffer.from(serializeJson(obj, new Set()), "utf8");
  } catch (err) {
    throw new JWTError(`claims are not JSON serialisable: ${err.message}`);
  }
}

/** Parse a JSON object, rejecting duplicate keys, NaN/Infinity and non-UTF-8. */
export function jsonLoadsObject(raw, what) {
  let text;
  try {
    text = toBytes(raw, false).toString("utf8");
    if (typeof TextDecoder !== "undefined") {
      text = new TextDecoder("utf-8", { fatal: true }).decode(toBytes(raw, false));
    }
  } catch (err) {
    throw new DecodeError(`${what} is not valid JSON: ${err.message}`);
  }
  let value;
  try {
    value = parseJsonText(text);
  } catch (err) {
    throw new DecodeError(`${what} is not valid JSON: ${err.message}`);
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new DecodeError(`${what} must be a JSON object`);
  }
  return value;
}

export { ALPHABET };
