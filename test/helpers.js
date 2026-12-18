// Shared helpers for the Node.js test suite.
import { IOContext, main } from "../src/cli.js";

class MemoryStream {
  constructor() {
    this.chunks = [];
  }

  write(chunk) {
    if (typeof chunk === "string") this.chunks.push(Buffer.from(chunk, "utf8"));
    else this.chunks.push(Buffer.from(chunk));
    return true;
  }

  toBuffer() {
    return Buffer.concat(this.chunks);
  }

  toString() {
    return this.toBuffer().toString("utf8");
  }
}

/**
 * Run the CLI in-process with captured stdout/stderr and optional stdin text.
 * Returns `{ code, stdout, stderr, stdoutBytes, stderrBytes }` with raw output.
 */
export function runCli(args, options = {}) {
  const stdout = new MemoryStream();
  const stderr = new MemoryStream();
  const ctx = new IOContext({ stdout, stderr });
  const stdin = options.stdin ?? "";
  ctx._stdinBuf = Buffer.isBuffer(stdin) ? Buffer.from(stdin) : Buffer.from(String(stdin), "utf8");
  ctx._stdinPos = 0;
  const code = main(Array.from(args), ctx);
  return {
    code,
    stdout: stdout.toString(),
    stderr: stderr.toString(),
    stdoutBytes: stdout.toBuffer(),
    stderrBytes: stderr.toBuffer(),
  };
}

/** Like runCli but trims stdout/stderr (mirroring the Python test helper). */
export function runCliTrimmed(args, options = {}) {
  const result = runCli(args, options);
  return { ...result, stdout: result.stdout.trim(), stderr: result.stderr.trim() };
}

/** Flip one Sinhala letter to a different one. */
export function flipLetter(text, index, alphabet) {
  const other = text[index] !== alphabet[0] ? alphabet[0] : alphabet[1];
  return text.slice(0, index) + other + text.slice(index + 1);
}

/** Small deterministic PRNG (mulberry32) for reproducible randomized tests. */
export function makeRng(seed) {
  let state = seed >>> 0;
  function random() {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }
  return {
    random,
    randint(lo, hi) {
      return lo + Math.floor(random() * (hi - lo));
    },
    randrange(n) {
      return Math.floor(random() * n);
    },
    getrandbits(bits) {
      let value = 0n;
      for (let i = 0; i < bits; i += 1) {
        value = (value << 1n) | (random() < 0.5 ? 0n : 1n);
      }
      return value;
    },
    choice(items) {
      return items[Math.floor(random() * items.length)];
    },
    bytes(n) {
      const out = Buffer.allocUnsafe(n);
      for (let i = 0; i < n; i++) out[i] = Math.floor(random() * 256);
      return out;
    },
  };
}

/** Count 1-bits in a Buffer. */
export function popcountBytes(buf) {
  let count = 0;
  for (const b of buf) {
    let v = b;
    while (v) {
      v &= v - 1;
      count += 1;
    }
  }
  return count;
}
