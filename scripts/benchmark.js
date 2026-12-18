#!/usr/bin/env node
// Sinha benchmark suite (Node.js port of scripts/benchmark.py).
//
// Prints GitHub-flavoured Markdown (used for release notes).
//
//     node scripts/benchmark.js                  # full run, Markdown to stdout
//     node scripts/benchmark.js --quick          # CI smoke run (skips 1 MB, fewer repeats)
//     node scripts/benchmark.js --json out.json  # also write machine-readable results
//     node scripts/benchmark.js --only jwt rsa   # sections: aead kdf rsa jwt
//
// Method: each operation is warmed up, the loop count is auto-scaled so a timing
// sample lasts >= ~0.2 s, and several samples are taken. The *median* is reported
// (robust against noisy CI machines) together with the best sample. Slow
// operations (>0.5 s each) are run once or twice instead of being repeated.
import fs from "node:fs";
import os from "node:os";
import { performance } from "node:perf_hooks";

// Package self-reference resolves to this repository's index.js, and to the
// installed `@ishanoshada/sinha` package when this script is copied next to
// an npm install.
import * as sinha from "@ishanoshada/sinha";

const SECTIONS = ["aead", "kdf", "rsa", "jwt"];
const MB = 1024 * 1024;

function median(values) {
  const sorted = values.slice().sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

function measure(fn, { quick = false, name = fn.name || "op" } = {}) {
  fn(); // warm-up (imports, caches, lazy sub-keys)
  let t0 = performance.now();
  fn();
  const single = Math.max((performance.now() - t0) / 1000, 1e-9);

  const target = quick ? 0.05 : 0.2;
  let loops;
  let samples;
  if (single >= 3.0) {
    loops = 1;
    samples = 1;
  } else if (single >= 0.5) {
    loops = 1;
    samples = 2;
  } else {
    loops = Math.max(1, Math.min(Math.trunc(target / single), 200000));
    samples = quick ? 3 : 7;
  }

  const perOp = [];
  for (let s = 0; s < samples; s++) {
    const start = performance.now();
    for (let i = 0; i < loops; i++) fn();
    perOp.push((performance.now() - start) / 1000 / loops);
  }

  const med = median(perOp);
  return {
    name,
    median_ms: med * 1e3,
    best_ms: Math.min(...perOp) * 1e3,
    ops_per_sec: 1.0 / med,
    loops,
    samples,
  };
}

function fmtNumber(value, digits = 0) {
  return value.toLocaleString("en-US", {
    minimumFractionDigits: digits,
    maximumFractionDigits: digits,
  });
}

function fmtMs(ms) {
  if (ms >= 100) return `${fmtNumber(ms, 0)} ms`;
  if (ms >= 1) return `${ms.toFixed(2)} ms`;
  return `${ms.toFixed(3)} ms`;
}

function table(headers, rows) {
  console.log("| " + headers.join(" | ") + " |");
  console.log("| " + headers.map(() => ":---").join(" | ") + " |");
  for (const row of rows) console.log("| " + row.join(" | ") + " |");
  console.log("");
}

function mbps(size, ms) {
  if (!size || ms <= 0) return "-";
  return `${fmtNumber(size / MB / (ms / 1e3), 2)} MB/s`;
}

function systemInfo() {
  const cpu = os.cpus?.()[0]?.model?.trim();
  return {
    platform: `${os.type()} ${os.release()} (${os.arch()})`,
    node: `${process.version} (v8 ${process.versions.v8})`,
    cpu: cpu || process.env.RUNNER_NAME || "virtual CPU (CI)",
    sinha: sinha.__version__ ?? "unknown",
  };
}

// --------------------------------------------------------------------------
function benchAead(quick, out) {
  console.log("### 1. Symmetric Crypto & Hashing (AEAD)\n");
  const key = sinha.generateKey();
  const sizes = new Map([
    ["Empty", 0],
    ["1 KB", 1024],
    ["100 KB", 100 * 1024],
  ]);
  if (!quick) sizes.set("1 MB", MB);

  const rows = [];
  for (const [label, size] of sizes) {
    const data = Buffer.alloc(size, 0x78); // "x" repeated
    const ct = sinha.encrypt(data, { key });
    const jobs = [
      ["`encrypt` (Key Mode)", () => sinha.encrypt(data, { key }), "encrypt", "Sponge AEAD"],
      ["`decrypt` (Key Mode)", () => sinha.decrypt(ct, { key }), "decrypt", "Sponge AEAD"],
      ["`sinha_hash`", () => sinha.sinhaHash(data), "sinha_hash", "Streaming sponge"],
    ];
    for (const [op, fn, name, note] of jobs) {
      const r = measure(fn, { quick, name });
      out[`aead/${op}/${label}`] = r;
      rows.push([
        op,
        label,
        fmtMs(r.median_ms),
        fmtNumber(r.ops_per_sec, 0),
        mbps(size, r.median_ms),
        note,
      ]);
    }
  }
  table(["Operation", "Data Size", "Median / Op", "Ops / Sec", "Throughput", "Notes"], rows);
}

function benchKdf(quick, out) {
  console.log("### 2. KDFs, Rolling Hash & Check Codes\n");
  const rows = [];

  let r = measure(
    () => sinha.deriveKey(Buffer.from("password"), Buffer.from("salt123456789012"), 8, 1),
    { quick, name: "derive_key" },
  );
  out["kdf/derive_key"] = r;
  rows.push([
    "`derive_key` (ROMix)",
    "logn=8, passes=1",
    fmtMs(r.median_ms),
    fmtNumber(r.ops_per_sec, 1),
    "Memory-hard KDF",
  ]);

  const roller = new sinha.SinhaRoll();
  r = measure(() => roller.hash("benchmark-test-string"), { quick, name: "hash" });
  out["kdf/roll"] = r;
  rows.push([
    "`SinhaRoll.hash`",
    "21-char string",
    fmtMs(r.median_ms),
    fmtNumber(r.ops_per_sec, 0),
    "61-bit polynomial hash",
  ]);

  const coded = sinha.withCheck("කඛගඝඞඅආ");
  r = measure(() => sinha.correctCheck(coded), { quick, name: "correct_check" });
  out["kdf/check"] = r;
  rows.push([
    "`correct_check`",
    "GF(2^6)",
    fmtMs(r.median_ms),
    fmtNumber(r.ops_per_sec, 0),
    "Single-error correction",
  ]);

  table(["Operation", "Parameters", "Median / Op", "Ops / Sec", "Notes"], rows);
  console.log("> KDF uses `logn=8` so the benchmark stays fast; the production default is `logn=20`.\n");
}

function benchRsa(quick, out) {
  console.log("### 3. RSA Public-Key Crypto (1024-bit, demo size)\n");
  const [pub, prv] = sinha.generateKeypair(1024, { unsafeSmall: true });
  const ct = sinha.encryptPk("Hello RSA", pub);
  const sig = sinha.sign("Hello RSA", prv);
  const jobs = [
    [
      "`generate_keypair`",
      () => sinha.generateKeypair(1024, { unsafeSmall: true }),
      "generate_keypair",
      "Random prime search (high variance)",
    ],
    ["`encrypt_pk` (Hybrid)", () => sinha.encryptPk("Hello RSA", pub), "encrypt_pk", "OAEP + Sponge AEAD"],
    ["`decrypt_pk` (Hybrid)", () => sinha.decryptPk(ct, prv), "decrypt_pk", "OAEP + Sponge AEAD"],
    ["`sign` (RSA-PSS)", () => sinha.sign("Hello RSA", prv), "sign", "Signature generation"],
    ["`verify` (RSA-PSS)", () => sinha.verify("Hello RSA", sig, pub), "verify", "Signature verification"],
  ];
  const rows = [];
  for (const [label, fn, name, note] of jobs) {
    const r = measure(fn, { quick, name });
    out[`rsa/${label}`] = r;
    rows.push([label, fmtMs(r.median_ms), fmtNumber(r.ops_per_sec, 1), note]);
  }
  table(["Operation", "Median / Op", "Ops / Sec", "Notes"], rows);
}

function benchJwt(quick, out) {
  console.log("### 4. Sinhala-JWT\n");
  const { SinhaJWT, SinhaKey, decode, encode, recode } = sinha.jwt;
  const key = SinhaKey.generate();
  const claims = { sub: "user-42", role: "admin" };
  const rows = [];

  const modes = [
    ["sign", "MAC authenticated", "MAC verified"],
    ["encrypt", "AEAD encrypted", "AEAD verified & decrypted"],
    ["nested", "Sign, then encrypt", "Decrypt, then verify"],
  ];
  for (const [mode, encNote, decNote] of modes) {
    for (const encoding of ["sinhala", "b64"]) {
      const tok = encode(claims, key, { mode, encoding });
      const e = measure(() => encode(claims, key, { mode, encoding }), { quick, name: "encode" });
      const d = measure(() => decode(tok, key), { quick, name: "decode" });
      out[`jwt/encode/${mode}/${encoding}`] = e;
      out[`jwt/decode/${mode}/${encoding}`] = d;
      const label = `${mode[0].toUpperCase()}${mode.slice(1)} / ${encoding}`;
      rows.push([
        "`jwt.encode`",
        label,
        fmtMs(e.median_ms),
        fmtNumber(e.ops_per_sec, 0),
        `${tok.length} chars; ${encNote}`,
      ]);
      rows.push([
        "`jwt.decode`",
        label,
        fmtMs(d.median_ms),
        fmtNumber(d.ops_per_sec, 0),
        decNote,
      ]);
    }
  }

  const tok = encode(claims, key, { encoding: "sinhala" });
  const r = measure(() => recode(tok, "b64"), { quick, name: "recode" });
  out["jwt/recode"] = r;
  rows.push([
    "`jwt.recode`",
    "Sinhala → ASCII",
    fmtMs(r.median_ms),
    fmtNumber(r.ops_per_sec, 0),
    "No key needed",
  ]);

  const issuer = new SinhaJWT(key, { issuer: "bench", audience: "web" });
  const pair = issuer.issuePair("user-42");
  const v = measure(() => issuer.verify(pair.access), { quick, name: "verify" });
  out["jwt/verify_full"] = v;
  rows.push([
    "`SinhaJWT.verify`",
    "iss + aud + revocation",
    fmtMs(v.median_ms),
    fmtNumber(v.ops_per_sec, 0),
    "Full policy check",
  ]);
  table(["Operation", "Mode / Encoding", "Median / Op", "Ops / Sec", "Notes"], rows);
}

// --------------------------------------------------------------------------
function parseArgs(argv) {
  const opts = { quick: false, only: null, json: null };
  const addOnly = (values) => {
    for (const value of values) {
      if (!SECTIONS.includes(value)) {
        console.error(
          `error: argument --only: invalid choice: '${value}' (choose from ${SECTIONS.map((s) => `'${s}'`).join(", ")})`,
        );
        process.exit(2);
      }
    }
    opts.only = (opts.only ?? []).concat(values);
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--quick") {
      opts.quick = true;
    } else if (arg === "--json") {
      if (i + 1 >= argv.length) {
        console.error("error: argument --json: expected one argument");
        process.exit(2);
      }
      opts.json = argv[++i];
    } else if (arg.startsWith("--json=")) {
      opts.json = arg.slice("--json=".length);
    } else if (arg === "--only") {
      const values = [];
      while (i + 1 < argv.length && !argv[i + 1].startsWith("-")) values.push(argv[++i]);
      if (values.length === 0) {
        console.error("error: argument --only: expected at least one argument");
        process.exit(2);
      }
      addOnly(values);
    } else if (arg.startsWith("--only=")) {
      addOnly([arg.slice("--only=".length)]);
    } else if (arg === "-h" || arg === "--help") {
      console.log(
        "usage: benchmark.js [-h] [--quick] [--only {aead,kdf,rsa,jwt} [{aead,kdf,rsa,jwt} ...]] [--json FILE]",
      );
      process.exit(0);
    } else {
      console.error(`error: unrecognized arguments: ${arg}`);
      process.exit(2);
    }
  }
  return opts;
}

function main(argv = process.argv.slice(2)) {
  const args = parseArgs(argv);
  const info = systemInfo();
  console.log("## 📊 Sinha Benchmark Results\n");
  console.log(`- **Sinha:** ${info.sinha}`);
  console.log(`- **Platform:** ${info.platform}`);
  console.log(`- **Node.js:** ${info.node}`);
  console.log(`- **Processor:** ${info.cpu}`);
  console.log(`- **Mode:** ${args.quick ? "quick" : "full"}\n`);

  const results = {};
  let failures = 0;
  const started = performance.now();
  for (const [name, fn] of [
    ["aead", benchAead],
    ["kdf", benchKdf],
    ["rsa", benchRsa],
    ["jwt", benchJwt],
  ]) {
    if (args.only && !args.only.includes(name)) continue;
    try {
      fn(args.quick, results);
    } catch (err) {
      // Keep going: one broken section must not hide the rest.
      failures += 1;
      console.log(`> ⚠️ Section \`${name}\` failed: \`${err?.name ?? "Error"}: ${err?.message ?? err}\`\n`);
      console.error(`section ${name} failed:`, err);
    }
  }

  const elapsed = ((performance.now() - started) / 1000).toFixed(0);
  console.log(
    "> *Measured with `performance.now()` in Node.js (median of several samples). " +
      `Results vary by hardware. Total benchmark time: ${elapsed} s.*`,
  );

  if (args.json) {
    fs.writeFileSync(
      args.json,
      JSON.stringify({ system: info, results }, null, 2) + "\n",
      "utf8",
    );
  }
  return failures ? 1 : 0;
}

process.exitCode = main();
