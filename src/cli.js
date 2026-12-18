// Command-line interface for the Sinha v1.2.0 cryptographic toolkit (Node.js port).
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import {
  MIN_LOGN,
  SinhaCipher,
  SinhaHash,
  SinhaRoll,
  WeakPasswordError,
  __version__,
  _parseKey,
  calibrate,
  checkLetters,
  correctCheck,
  crackTime,
  decrypt,
  decryptPk,
  deriveKey,
  encrypt,
  encryptPk,
  estimateEntropy,
  exportPrivate,
  exportPublic,
  fingerprint,
  generateKey as generateEncodingKey,
  generateKeypair,
  generatePassphrase,
  importPrivate,
  importPublic,
  keyFingerprint,
  macVerify,
  sign as rsaSign,
  sinhaHash,
  sinhaMac,
  verify as rsaVerify,
  verifyCheck,
  withCheck,
  SCRYPT_AVAILABLE,
  SCRYPT_LOGN,
} from "../index.js";
import * as jwt from "./jwt/index.js";
import { decodeUtf8Strict, constantTimeEqual } from "./util.js";

const VERSION = "1.2.0";

class UsageError extends Error {}

function pyBool(value) {
  return value ? "True" : "False";
}

function pyRepr(value) {
  if (typeof value === "string") return `'${value.replace(/\\/g, "\\\\").replace(/'/g, "\\'")}'`;
  return String(value);
}

// ---------------------------------------------------------------------------
// Argument parser (small, deterministic, argparse-like)
// ---------------------------------------------------------------------------
function parseCommand(argv, spec) {
  const specs = spec.options ?? {};
  const longMap = new Map();
  const shortMap = new Map();
  const values = {};
  for (const [key, def] of Object.entries(specs)) {
    if (def.long) longMap.set(def.long, key);
    if (def.short) shortMap.set(def.short, key);
    if (def.default !== undefined) {
      values[key] = Array.isArray(def.default) ? [...def.default] : def.default;
    } else if (def.type === "boolean") {
      values[key] = false;
    } else if (def.type === "multiple") {
      values[key] = [];
    } else {
      values[key] = undefined;
    }
  }
  const positionals = [];

  function setValue(key, def, raw, flag) {
    let value = raw;
    if (def.type === "int") {
      if (!/^[+-]?\d+$/.test(String(raw).trim())) {
        throw new UsageError(`argument ${flag}: invalid int value: '${raw}'`);
      }
      value = parseInt(raw, 10);
    } else if (def.type === "float") {
      value = Number(raw);
      if (String(raw).trim() === "" || !Number.isFinite(value)) {
        throw new UsageError(`argument ${flag}: invalid float value: '${raw}'`);
      }
    }
    if (def.choices && !def.choices.includes(value)) {
      throw new UsageError(
        `argument ${flag}: invalid choice: '${raw}' (choose from ${def.choices.map((c) => `'${c}'`).join(", ")})`,
      );
    }
    if (def.type === "multiple") values[key].push(value);
    else values[key] = value;
  }

  let i = 0;
  while (i < argv.length) {
    const arg = argv[i++];
    if (arg === "--") {
      positionals.push(...argv.slice(i));
      break;
    }
    if (arg === "-" || !arg.startsWith("-")) {
      positionals.push(arg);
      continue;
    }
    if (arg.startsWith("--")) {
      let name = arg;
      let inline = null;
      const eq = name.indexOf("=");
      if (eq >= 0) {
        inline = name.slice(eq + 1);
        name = name.slice(0, eq);
      }
      const key = longMap.get(name);
      if (key === undefined) throw new UsageError(`unrecognized arguments: ${arg}`);
      const def = specs[key];
      if (def.type === "boolean") {
        if (inline !== null) throw new UsageError(`argument ${name}: ignored explicit argument '${inline}'`);
        values[key] = true;
      } else {
        let raw;
        if (inline !== null) raw = inline;
        else {
          if (i >= argv.length) throw new UsageError(`argument ${name}: expected one argument`);
          raw = argv[i++];
        }
        setValue(key, def, raw, name);
      }
      continue;
    }
    let key = shortMap.get(arg);
    let flag = arg;
    let attached = null;
    if (key === undefined) {
      const prefix = arg.slice(0, 2);
      const k2 = shortMap.get(prefix);
      if (k2 !== undefined && specs[k2].type !== "boolean") {
        key = k2;
        flag = prefix;
        attached = arg.slice(2);
      } else {
        throw new UsageError(`unrecognized arguments: ${arg}`);
      }
    }
    const def = specs[key];
    if (def.type === "boolean") {
      values[key] = true;
    } else {
      let raw;
      if (attached !== null) raw = attached;
      else {
        if (i >= argv.length) throw new UsageError(`argument ${flag}: expected one argument`);
        raw = argv[i++];
      }
      setValue(key, def, raw, flag);
    }
  }

  for (const [key, def] of Object.entries(specs)) {
    if (def.required && (values[key] === undefined || values[key] === null)) {
      throw new UsageError(`the following arguments are required: ${def.long ?? key}`);
    }
  }
  const minPos = spec.minPos ?? 0;
  const maxPos = spec.maxPos ?? Infinity;
  const posNames = spec.positionalNames ?? [];
  if (positionals.length < minPos) {
    const missing = posNames.slice(positionals.length).join(", ") || "positional arguments";
    throw new UsageError(`the following arguments are required: ${missing}`);
  }
  if (positionals.length > maxPos) {
    throw new UsageError(`unrecognized arguments: ${positionals.slice(maxPos).join(" ")}`);
  }
  return { values, positionals };
}

// ---------------------------------------------------------------------------
// I/O helpers
// ---------------------------------------------------------------------------
class IOContext {
  constructor(options = {}) {
    this.stdout = options.stdout ?? process.stdout;
    this.stderr = options.stderr ?? process.stderr;
    this._stdinBuf = null;
    this._stdinPos = 0;
  }

  print(text = "") {
    this.stdout.write(String(text) + "\n");
  }

  printErr(text = "") {
    this.stderr.write(String(text) + "\n");
  }

  writeRaw(data) {
    this.stdout.write(data);
  }

  _loadStdin() {
    if (this._stdinBuf === null) this._stdinBuf = fs.readFileSync(0);
    return this._stdinBuf;
  }

  readStdinBytes() {
    const buf = this._loadStdin();
    const rest = buf.subarray(this._stdinPos);
    this._stdinPos = buf.length;
    return Buffer.from(rest);
  }

  readStdinText() {
    return this.readStdinBytes().toString("utf8");
  }

  readStdinLine() {
    const buf = this._loadStdin();
    let end = buf.indexOf(0x0a, this._stdinPos);
    if (end < 0) end = buf.length;
    const line = buf.subarray(this._stdinPos, end).toString("utf8").replace(/\r$/, "");
    this._stdinPos = Math.min(buf.length, end + 1);
    return line;
  }

  prompt(label) {
    this.stderr.write(label);
    return this.readStdinLine().trim();
  }
}

function validatePath(path, label = "path") {
  if (String(path).includes("\x00")) throw new Error(`Invalid ${label}: contains null byte`);
  return path;
}

function isFile(path) {
  try {
    return fs.statSync(path).isFile();
  } catch {
    return false;
  }
}

function readInput(ctx, text, filePath, options = {}) {
  const { binary = false, forceText = false, fileBinary = null } = options;
  if (text !== undefined && filePath !== undefined) {
    throw new Error("Provide either positional text or --file, not both");
  }
  const readBytes = fileBinary === null ? binary : fileBinary;
  if (filePath !== undefined) {
    validatePath(filePath, "file path");
    const data = fs.readFileSync(filePath);
    return readBytes ? data : decodeUtf8Strict(data);
  }
  if (text !== undefined) {
    if (!forceText && !text.includes("\x00") && isFile(text)) {
      const data = fs.readFileSync(text);
      return readBytes ? data : decodeUtf8Strict(data);
    }
    return binary ? Buffer.from(text, "utf8") : text;
  }
  if (binary) return ctx.readStdinBytes();
  return ctx.readStdinText();
}

function resolvePassword(args, ctx) {
  if (args.password !== undefined) return args.password;
  if (args.passwordEnv) {
    const value = process.env[args.passwordEnv];
    if (value === undefined) throw new Error(`Environment variable '${args.passwordEnv}' is not set`);
    return value;
  }
  if (args.promptPassword) return ctx.prompt("Password: ");
  return null;
}

function resolveKeyText(args) {
  if (args.key !== undefined) return args.key;
  if (args.keyFile !== undefined) {
    validatePath(args.keyFile, "key file path");
    return fs.readFileSync(args.keyFile, "utf8").trim();
  }
  return null;
}

function writeOutput(ctx, output, outPath = undefined) {
  if (outPath !== undefined) validatePath(outPath, "output path");
  if (Buffer.isBuffer(output) || output instanceof Uint8Array) {
    const buf = Buffer.isBuffer(output) ? output : Buffer.from(output);
    if (outPath !== undefined) {
      fs.writeFileSync(outPath, buf);
      return;
    }
    ctx.writeRaw(buf);
    return;
  }
  if (outPath !== undefined) {
    fs.writeFileSync(outPath, String(output), "utf8");
    return;
  }
  ctx.print(output);
}

function loadTextArg(value, label) {
  if (value === undefined || value === null) throw new Error(`--${label} is required`);
  if (!value.includes("\x00") && isFile(value)) {
    return fs.readFileSync(value, "utf8").trim();
  }
  return value.trim();
}

function ensureWritable(path, force) {
  validatePath(path, "output path");
  if (fs.existsSync(path) && !force) {
    throw new Error(`${path} already exists (use --force to overwrite)`);
  }
}

function writeKeyFile(path, text, { secret = false, force = false } = {}) {
  ensureWritable(path, force);
  fs.writeFileSync(path, text + "\n", { encoding: "utf8", mode: secret ? 0o600 : 0o644 });
  try {
    fs.chmodSync(path, secret ? 0o600 : 0o644);
  } catch {
    // chmod is a no-op on some platforms (e.g. Windows).
  }
}

// ---------------------------------------------------------------------------
// Shared option definitions
// ---------------------------------------------------------------------------
function addInputOptions(options) {
  options.file = { long: "--file", short: "-f", type: "value" };
  options.asText = { long: "--text", type: "boolean" };
  return options;
}

function inputSpec(extraOptions = {}, extraSpec = {}) {
  const options = addInputOptions({ ...extraOptions });
  return { options, minPos: 0, maxPos: 1, positionalNames: ["text"], ...extraSpec };
}

function addCredentialOptions(options) {
  Object.assign(options, {
    password: { long: "--password", short: "-p", type: "value" },
    passwordEnv: { long: "--password-env", type: "value" },
    promptPassword: { long: "--prompt-password", type: "boolean" },
    key: { long: "--key", short: "-k", type: "value" },
    keyFile: { long: "--key-file", type: "value" },
    logn: { long: "--logn", type: "int", default: MIN_LOGN },
    passes: { long: "--passes", type: "int", default: 1 },
    unsafeLowCost: { long: "--unsafe-low-cost", type: "boolean" },
  });
  return options;
}

function addPasswordOptions(options) {
  Object.assign(options, {
    password: { long: "--password", short: "-p", type: "value" },
    passwordEnv: { long: "--password-env", type: "value" },
    promptPassword: { long: "--prompt-password", type: "boolean" },
    kdf: { long: "--kdf", default: "auto", choices: ["auto", "scrypt", "sinha"] },
    scryptLogn: { long: "--scrypt-logn", type: "int", default: SCRYPT_LOGN },
    logn: { long: "--logn", type: "int", default: MIN_LOGN },
    passes: { long: "--passes", type: "int", default: 1 },
    unsafeLowCost: { long: "--unsafe-low-cost", type: "boolean" },
  });
  return options;
}

function addJwtKeyOptions(options, prefix = "") {
  const flagBase = prefix ? `${prefix}-` : "";
  const keyBase = prefix ? `${prefix}Key` : "key";
  options[`${keyBase}File`] = { long: `--${flagBase}key-file`, type: "value" };
  options[`${keyBase}Env`] = { long: `--${flagBase}key-env`, type: "value" };
  if (!prefix) {
    options.keyStdin = { long: "--key-stdin", type: "boolean" };
    options.key = { long: "--key", short: "-k", type: "value" };
  } else {
    options[keyBase] = { long: `--${flagBase}key`, type: "value" };
  }
  return options;
}

function addJwtClaimOptions(options) {
  Object.assign(options, {
    claims: { long: "--claims", type: "value" },
    claimsFile: { long: "--claims-file", type: "value" },
    mode: { long: "--mode", default: "sign", choices: ["sign", "encrypt", "nested"] },
    exp: { long: "--exp", default: "1h" },
    noExp: { long: "--no-exp", type: "boolean" },
    nbf: { long: "--nbf", type: "value" },
    iss: { long: "--iss", type: "value" },
    aud: { long: "--aud", type: "value" },
    sub: { long: "--sub", type: "value" },
    jti: { long: "--jti", type: "boolean" },
    alg: { long: "--alg", default: "SMAC144", choices: ["SMAC144", "SMAC240"] },
    ascii: { long: "--ascii", type: "boolean" },
  });
  return options;
}

// ---------------------------------------------------------------------------
// Core command handlers
// ---------------------------------------------------------------------------
function cmdKeygen(argv, ctx) {
  const { values } = parseCommand(argv, {
    options: { group: { long: "--group", type: "int", default: 11 } },
    maxPos: 0,
  });
  ctx.print(generateEncodingKey(values.group));
  return 0;
}

function cmdPassphrase(argv, ctx) {
  const { values } = parseCommand(argv, {
    options: {
      bits: { long: "--bits", type: "int", default: 128 },
      perWord: { long: "--per-word", type: "int", default: 3 },
    },
    maxPos: 0,
  });
  ctx.print(generatePassphrase(values.bits, values.perWord));
  return 0;
}

function cmdEncrypt(argv, ctx) {
  const options = addCredentialOptions({
    out: { long: "--out", short: "-o", type: "value" },
    group: { long: "--group", type: "int", default: 8 },
    allowWeak: { long: "--allow-weak", type: "boolean" },
  });
  const { values, positionals } = parseCommand(argv, inputSpec(options));
  const text = positionals[0];
  const data = readInput(ctx, text, values.file, {
    binary: Boolean(values.file),
    forceText: values.asText,
    fileBinary: true,
  });
  const password = resolvePassword(values, ctx);
  const key = resolveKeyText(values);
  const token = encrypt(data, password, {
    key,
    logn: values.logn,
    passes: values.passes,
    group: values.group,
    allowWeak: values.allowWeak,
    unsafeLowCost: values.unsafeLowCost,
  });
  writeOutput(ctx, token, values.out);
  return 0;
}

function cmdDecrypt(argv, ctx) {
  const options = addCredentialOptions({
    out: { long: "--out", short: "-o", type: "value" },
    bytes: { long: "--bytes", type: "boolean" },
  });
  const { values, positionals } = parseCommand(argv, inputSpec(options));
  const text = positionals[0];
  const token = readInput(ctx, text, values.file, {
    binary: false,
    forceText: values.asText,
    fileBinary: false,
  });
  const password = resolvePassword(values, ctx);
  const key = resolveKeyText(values);
  const plaintext = decrypt(token, password, {
    key,
    logn: values.logn,
    passes: values.passes,
    asStr: !values.bytes,
    unsafeLowCost: values.unsafeLowCost,
  });
  writeOutput(ctx, plaintext, values.out);
  return 0;
}

function cmdHash(argv, ctx) {
  const options = addInputOptions({
    letters: { long: "--letters", type: "int", default: 43 },
    group: { long: "--group", type: "int", default: 0 },
    noNormalize: { long: "--no-normalize", type: "boolean" },
  });
  const { values, positionals } = parseCommand(argv, inputSpec(options));
  const data = readInput(ctx, positionals[0], values.file, {
    binary: Boolean(values.file),
    forceText: values.asText,
    fileBinary: true,
  });
  ctx.print(sinhaHash(data, { letters: values.letters, group: values.group, normalize: !values.noNormalize }));
  return 0;
}

function cmdHashFile(argv, ctx) {
  const { values, positionals } = parseCommand(argv, {
    options: {
      letters: { long: "--letters", type: "int", default: 43 },
      group: { long: "--group", type: "int", default: 0 },
      noNormalize: { long: "--no-normalize", type: "boolean" },
    },
    minPos: 1,
    maxPos: 1,
    positionalNames: ["file"],
  });
  const data = readInput(ctx, undefined, positionals[0], { binary: true });
  ctx.print(sinhaHash(data, { letters: values.letters, group: values.group, normalize: !values.noNormalize }));
  return 0;
}

function cmdHashVerify(argv, ctx) {
  const options = addInputOptions({
    letters: { long: "--letters", type: "int" },
    noNormalize: { long: "--no-normalize", type: "boolean" },
  });
  const { values, positionals } = parseCommand(argv, {
    options,
    minPos: 1,
    maxPos: 2,
    positionalNames: ["expected_hash", "text"],
  });
  const expected = positionals[0];
  const text = positionals[1];
  const data = readInput(ctx, text, values.file, {
    binary: Boolean(values.file),
    forceText: values.asText,
    fileBinary: true,
  });
  const cleanExpected = expected.replace(/\s+/gu, "");
  const letters = values.letters !== undefined ? values.letters : cleanExpected.length || 43;
  const computed = sinhaHash(data, { letters, group: 0, normalize: !values.noNormalize });
  const ok =
    cleanExpected.length > 0 &&
    constantTimeEqual(Buffer.from(computed, "utf8"), Buffer.from(cleanExpected, "utf8"));
  ctx.print(pyBool(ok));
  return ok ? 0 : 1;
}

function cmdFingerprint(argv, ctx) {
  const options = addInputOptions({ letters: { long: "--letters", type: "int", default: 8 } });
  const { values, positionals } = parseCommand(argv, inputSpec(options));
  const data = readInput(ctx, positionals[0], values.file, {
    binary: Boolean(values.file),
    forceText: values.asText,
    fileBinary: true,
  });
  ctx.print(fingerprint(data, values.letters));
  return 0;
}

function cmdMac(argv, ctx) {
  const options = addInputOptions({ letters: { long: "--letters", type: "int", default: 22 } });
  const { values, positionals } = parseCommand(argv, {
    options,
    minPos: 1,
    maxPos: 2,
    positionalNames: ["key", "text"],
  });
  const key = positionals[0];
  const data = readInput(ctx, positionals[1], values.file, {
    binary: Boolean(values.file),
    forceText: values.asText,
    fileBinary: true,
  });
  ctx.print(sinhaMac(key, data, values.letters));
  return 0;
}

function cmdMacVerify(argv, ctx) {
  const options = addInputOptions({ letters: { long: "--letters", type: "int", default: 22 } });
  const { values, positionals } = parseCommand(argv, {
    options,
    minPos: 2,
    maxPos: 3,
    positionalNames: ["key", "tag", "text"],
  });
  const [key, tag] = positionals;
  const data = readInput(ctx, positionals[2], values.file, {
    binary: Boolean(values.file),
    forceText: values.asText,
    fileBinary: true,
  });
  const ok = macVerify(key, data, tag, values.letters);
  ctx.print(pyBool(ok));
  return ok ? 0 : 1;
}

function cmdRoll(argv, ctx) {
  // Roll accepts --seed before the subcommand.
  let seed;
  let i = 0;
  while (i < argv.length) {
    const arg = argv[i];
    if (arg === "--seed") {
      if (i + 1 >= argv.length) throw new UsageError("argument --seed: expected one argument");
      seed = argv[i + 1];
      i += 2;
      continue;
    }
    if (arg.startsWith("--seed=")) {
      seed = arg.slice("--seed=".length);
      i++;
      continue;
    }
    break;
  }
  const rest = argv.slice(i);
  const sub = rest[0];
  const subArgs = rest.slice(1);
  if (sub === "hash") {
    const options = addInputOptions({});
    const { values, positionals } = parseCommand(subArgs, inputSpec(options));
    const roller = new SinhaRoll(seed === undefined ? null : seed);
    const data = readInput(ctx, positionals[0], values.file, {
      binary: Boolean(values.file),
      forceText: values.asText,
      fileBinary: true,
    });
    ctx.print(roller.hash(data).toString());
    return 0;
  }
  if (sub === "bucket") {
    const options = addInputOptions({ buckets: { long: "--buckets", type: "int", required: true } });
    const { values, positionals } = parseCommand(subArgs, inputSpec(options));
    const roller = new SinhaRoll(seed === undefined ? null : seed);
    const data = readInput(ctx, positionals[0], values.file, {
      binary: Boolean(values.file),
      forceText: values.asText,
      fileBinary: true,
    });
    ctx.print(roller.bucket(data, values.buckets));
    return 0;
  }
  if (sub === "find") {
    const { positionals } = parseCommand(subArgs, {
      options: {},
      minPos: 2,
      maxPos: 2,
      positionalNames: ["text", "pattern"],
    });
    const roller = new SinhaRoll(seed === undefined ? null : seed);
    const hits = roller.findAll(positionals[0], positionals[1]);
    ctx.print(`[${hits.join(", ")}]`);
    return 0;
  }
  throw new UsageError("roll requires a subcommand: hash, bucket or find");
}

function cmdCheck(argv, ctx) {
  const sub = argv[0];
  if (!["encode", "verify", "correct"].includes(sub)) {
    throw new UsageError("check requires a subcommand: encode, verify or correct");
  }
  const { positionals } = parseCommand(argv.slice(1), {
    options: {},
    minPos: 1,
    maxPos: 1,
    positionalNames: ["text"],
  });
  const text = positionals[0];
  if (sub === "encode") {
    ctx.print(withCheck(text));
    return 0;
  }
  if (sub === "verify") {
    const ok = verifyCheck(text);
    ctx.print(pyBool(ok));
    return ok ? 0 : 1;
  }
  const [fixed, status] = correctCheck(text);
  ctx.print(`${fixed} [${status}]`);
  return status !== "uncorrectable" ? 0 : 1;
}

function cmdPassword(argv, ctx) {
  if (argv[0] !== "check") throw new UsageError("password requires the 'check' subcommand");
  const { positionals } = parseCommand(argv.slice(1), {
    options: {},
    minPos: 1,
    maxPos: 1,
    positionalNames: ["password"],
  });
  const bits = estimateEntropy(positionals[0]);
  const offline = crackTime(bits, 1e10);
  const online = crackTime(bits, 100);
  ctx.print(`entropy: ${bits.toFixed(1)} bits | offline(1e10/s): ${offline} | online(100/s): ${online}`);
  return 0;
}

function cmdKdf(argv, ctx) {
  const sub = argv[0];
  if (sub === "calibrate") {
    const { values } = parseCommand(argv.slice(1), {
      options: { seconds: { long: "--seconds", type: "float", default: 2.0 } },
      maxPos: 0,
    });
    const [logn, passes] = calibrate(values.seconds);
    ctx.print(`logn=${logn} passes=${passes}`);
    return 0;
  }
  if (sub === "derive") {
    const { values, positionals } = parseCommand(argv.slice(1), {
      options: {
        logn: { long: "--logn", type: "int", default: 10 },
        passes: { long: "--passes", type: "int", default: 1 },
      },
      minPos: 2,
      maxPos: 2,
      positionalNames: ["password", "salt"],
    });
    const key = deriveKey(
      Buffer.from(positionals[0], "utf8"),
      Buffer.from(positionals[1], "utf8"),
      values.logn,
      values.passes,
    );
    ctx.print(key.toString("hex"));
    return 0;
  }
  throw new UsageError("kdf requires a subcommand: calibrate or derive");
}

// ---------------------------------------------------------------------------
// RSA commands
// ---------------------------------------------------------------------------
function loadPrivate(args, ctx) {
  const text = loadTextArg(args.priv, "priv");
  return importPrivate(text, resolvePassword(args, ctx), {
    kdf: args.kdf,
    logn: args.logn,
    passes: args.passes,
    unsafeLowCost: args.unsafeLowCost,
  });
}

function cmdRsa(argv, ctx) {
  const sub = argv[0];
  const rest = argv.slice(1);
  if (sub === "keygen") {
    const options = addPasswordOptions({
      bits: { long: "--bits", type: "int", default: 2048 },
      unsafeSmall: { long: "--unsafe-small", type: "boolean" },
      pubOut: { long: "--pub-out", type: "value", required: true },
      privOut: { long: "--priv-out", type: "value", required: true },
      group: { long: "--group", type: "int", default: 8 },
      allowWeak: { long: "--allow-weak", type: "boolean" },
      force: { long: "--force", type: "boolean" },
    });
    const { values } = parseCommand(rest, { options, maxPos: 0 });
    ensureWritable(values.pubOut, values.force);
    ensureWritable(values.privOut, values.force);
    let password = resolvePassword(values, ctx);
    if (values.promptPassword && values.password === undefined && !values.passwordEnv) {
      // Confirmation is only needed for an interactively typed password. If stdin is a pipe we
      // cannot prompt a second time without consuming the next line, so ask once more.
      const confirm = ctx.prompt("Confirm password: ");
      if (confirm !== password) throw new Error("Passwords do not match");
      password = confirm;
    }
    const [publicKey, privateKey] = generateKeypair(values.bits, { unsafeSmall: values.unsafeSmall });
    const pubText = exportPublic(publicKey, values.group);
    if (password !== null && (values.kdf === "sinha" || !SCRYPT_AVAILABLE)) {
      ctx.printErr(
        `sealing private key with Sinha ROMix (logn=${values.logn}, passes=${values.passes}); ` +
          "pure Python, this can take minutes (use --kdf scrypt for speed)...",
      );
    }
    const privText = exportPrivate(privateKey, password, {
      group: values.group,
      kdf: values.kdf,
      scryptLogn: values.scryptLogn,
      logn: values.logn,
      passes: values.passes,
      allowWeak: values.allowWeak,
      unsafeLowCost: values.unsafeLowCost,
    });
    writeKeyFile(values.pubOut, pubText, { secret: false, force: values.force });
    writeKeyFile(values.privOut, privText, { secret: true, force: values.force });
    if (password === null) {
      ctx.printErr("warning: private key stored UNENCRYPTED (use -p / --prompt-password)");
    }
    ctx.print(`public key  -> ${values.pubOut}`);
    ctx.print(`private key -> ${values.privOut}`);
    ctx.print(`fingerprint : ${keyFingerprint(publicKey)}`);
    return 0;
  }
  if (sub === "fingerprint") {
    const { values } = parseCommand(rest, {
      options: {
        pub: { long: "--pub", type: "value", required: true },
        letters: { long: "--letters", type: "int", default: 16 },
        group: { long: "--group", type: "int", default: 4 },
      },
      maxPos: 0,
    });
    const publicKey = importPublic(loadTextArg(values.pub, "pub"));
    ctx.print(keyFingerprint(publicKey, { letters: values.letters, group: values.group }));
    return 0;
  }
  if (sub === "encrypt") {
    const options = addInputOptions({
      pub: { long: "--pub", type: "value", required: true },
      out: { long: "--out", short: "-o", type: "value" },
      group: { long: "--group", type: "int", default: 8 },
    });
    const { values, positionals } = parseCommand(rest, inputSpec(options));
    const publicKey = importPublic(loadTextArg(values.pub, "pub"));
    const data = readInput(ctx, positionals[0], values.file, {
      binary: Boolean(values.file),
      forceText: values.asText,
      fileBinary: true,
    });
    writeOutput(ctx, encryptPk(data, publicKey, { group: values.group }), values.out);
    return 0;
  }
  if (sub === "decrypt") {
    const options = addPasswordOptions(
      addInputOptions({
        priv: { long: "--priv", type: "value", required: true },
        out: { long: "--out", short: "-o", type: "value" },
        bytes: { long: "--bytes", type: "boolean" },
      }),
    );
    const { values, positionals } = parseCommand(rest, inputSpec(options));
    const token = readInput(ctx, positionals[0], values.file, {
      binary: false,
      forceText: values.asText,
      fileBinary: false,
    });
    const plaintext = decryptPk(token, loadPrivate(values, ctx), { asStr: !values.bytes });
    writeOutput(ctx, plaintext, values.out);
    return 0;
  }
  if (sub === "sign") {
    const options = addPasswordOptions(
      addInputOptions({
        priv: { long: "--priv", type: "value", required: true },
        out: { long: "--out", short: "-o", type: "value" },
        group: { long: "--group", type: "int", default: 8 },
      }),
    );
    const { values, positionals } = parseCommand(rest, inputSpec(options));
    const data = readInput(ctx, positionals[0], values.file, {
      binary: Boolean(values.file),
      forceText: values.asText,
      fileBinary: true,
    });
    writeOutput(ctx, rsaSign(data, loadPrivate(values, ctx), { group: values.group }), values.out);
    return 0;
  }
  if (sub === "verify") {
    const options = addInputOptions({
      pub: { long: "--pub", type: "value", required: true },
      sig: { long: "--sig", type: "value", required: true },
    });
    const { values, positionals } = parseCommand(rest, inputSpec(options));
    const publicKey = importPublic(loadTextArg(values.pub, "pub"));
    const data = readInput(ctx, positionals[0], values.file, {
      binary: Boolean(values.file),
      forceText: values.asText,
      fileBinary: true,
    });
    const ok = rsaVerify(data, loadTextArg(values.sig, "sig"), publicKey);
    ctx.print(pyBool(ok));
    return ok ? 0 : 1;
  }
  throw new UsageError("rsa requires a subcommand: keygen, fingerprint, encrypt, decrypt, sign or verify");
}

// ---------------------------------------------------------------------------
// JWT commands
// ---------------------------------------------------------------------------
const SAFE_KEEP = new Set(["\n", "\u200c", "\u200d"]);
const PRINTABLE = /^[\p{L}\p{M}\p{N}\p{P}\p{S} ]$/u;

function safeText(text) {
  let out = "";
  for (const ch of String(text)) {
    if (SAFE_KEEP.has(ch) || PRINTABLE.test(ch)) {
      out += ch;
    } else {
      const cp = ch.codePointAt(0);
      out += cp <= 0xffff ? `\\u${cp.toString(16).padStart(4, "0")}` : `\\U${cp.toString(16).padStart(8, "0")}`;
    }
  }
  return out;
}

function dumpJson(ctx, obj) {
  ctx.print(safeText(JSON.stringify(obj, null, 2)));
}

function readJwtKeyFile(path, ctx) {
  if (path.includes("\x00")) throw new jwt.JWTError("invalid key file path");
  try {
    const st = fs.statSync(path);
    if (process.platform !== "win32" && (st.mode & 0o077) !== 0) {
      ctx.printErr(`warning: key file ${path} is accessible by other users; run: chmod 600 ${path}`);
    }
  } catch {
    // let the read below report a missing/unreadable file
  }
  return fs.readFileSync(path, "utf8").trim();
}

function resolveJwtKey(values, ctx, prefix = "") {
  const keyName = prefix ? `${prefix}Key` : "key";
  const label = prefix ? `${prefix} ` : "";
  let text = null;
  if (values[`${keyName}File`] !== undefined) {
    text = readJwtKeyFile(values[`${keyName}File`], ctx);
  } else if (values[`${keyName}Env`]) {
    const value = process.env[values[`${keyName}Env`]];
    if (value === undefined) {
      throw new jwt.JWTError(`environment variable '${values[`${keyName}Env`]}' is not set`);
    }
    text = value;
  } else if (!prefix && values.keyStdin) {
    text = ctx.readStdinLine().trim();
  } else if (values[keyName] !== undefined) {
    text = values[keyName];
    if (!values.quiet) {
      ctx.printErr("warning: -k/--key exposes the key in the process list and shell history; prefer --key-file");
    }
  } else if (!prefix) {
    text = process.env.SINHA_JWT_KEY;
  }
  if (!text) {
    throw new jwt.JWTError(`no ${label}key given: use --key-file, --key-env, --key-stdin (or SINHA_JWT_KEY)`);
  }
  return jwt.SinhaKey.fromSinhaKey(text);
}

function readJwtClaims(values, ctx) {
  let raw;
  if (values.claimsFile !== undefined) raw = fs.readFileSync(values.claimsFile, "utf8");
  else if (values.claims === "-") raw = ctx.readStdinText();
  else raw = values.claims ?? "{}";
  let value;
  try {
    value = JSON.parse(raw);
  } catch (err) {
    throw new jwt.JWTError(`claims are not valid JSON: ${err.message}`);
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new jwt.JWTError("claims must be a JSON object");
  }
  return value;
}

function tokenArg(values, positionals, ctx) {
  const token = positionals[0];
  return token === "-" ? ctx.readStdinLine().trim() : token;
}

function cmdJwtKeygen(argv, ctx) {
  const { values } = parseCommand(argv, {
    options: {
      group: { long: "--group", type: "int", default: 11 },
      out: { long: "--out", type: "value" },
    },
    maxPos: 0,
  });
  const text = generateEncodingKey(values.group);
  if (values.out !== undefined) {
    if (values.out.includes("\x00")) throw new jwt.JWTError("invalid key file path");
    fs.writeFileSync(values.out, text + "\n", { encoding: "utf8", flag: "wx", mode: 0o600 });
    const fp = jwt.SinhaKey.fromSinhaKey(text).fingerprint;
    ctx.printErr(`key written to ${values.out} (mode 0600); fingerprint ${fp}`);
  } else {
    ctx.print(text);
  }
  return 0;
}

function cmdJwtKeyinfo(argv, ctx) {
  const options = addJwtKeyOptions({});
  const { values } = parseCommand(argv, { options, maxPos: 0 });
  const key = resolveJwtKey(values, ctx);
  dumpJson(ctx, {
    fingerprint: key.fingerprint,
    bits: 256,
    note: "fingerprint is safe to share; the key is not",
  });
  return 0;
}

function makeJwtEncodeHandler(forcedMode) {
  return (argv, ctx) => {
    const options = addJwtKeyOptions(addJwtKeyOptions(addJwtClaimOptions({}), "enc"));
    const { values } = parseCommand(argv, { options, maxPos: 0 });
    const key = resolveJwtKey(values, ctx);
    const encKey =
      values.encKeyFile !== undefined || values.encKeyEnv !== undefined || values.encKey !== undefined
        ? resolveJwtKey(values, ctx, "enc")
        : null;
    const mode = forcedMode || values.mode;
    const token = jwt.encode(readJwtClaims(values, ctx), key, {
      mode,
      encryptionKey: encKey,
      expiresIn: values.noExp ? null : values.exp,
      notBefore: values.nbf ?? null,
      issuer: values.iss ?? null,
      audience: values.aud ?? null,
      subject: values.sub ?? null,
      jti: values.jti,
      alg: values.alg,
      encoding: values.ascii ? "b64" : "sinhala",
    });
    ctx.print(token);
    return 0;
  };
}

function makeJwtDecodeHandler(forcedAccept) {
  return (argv, ctx) => {
    const options = addJwtKeyOptions(addJwtKeyOptions({}, "enc"));
    Object.assign(options, {
      iss: { long: "--iss", type: "value" },
      aud: { long: "--aud", type: "value" },
      sub: { long: "--sub", type: "value" },
      require: { long: "--require", type: "multiple" },
      maxAge: { long: "--max-age", type: "value" },
      leeway: { long: "--leeway", default: "0" },
      allowNoExp: { long: "--allow-no-exp", type: "boolean" },
      claimsOnly: { long: "--claims-only", type: "boolean" },
      quiet: { long: "--quiet", short: "-q", type: "boolean" },
    });
    const { values, positionals } = parseCommand(argv, {
      options,
      minPos: 1,
      maxPos: 1,
      positionalNames: ["token"],
    });
    const key = resolveJwtKey(values, ctx);
    const encKey =
      values.encKeyFile !== undefined || values.encKeyEnv !== undefined || values.encKey !== undefined
        ? resolveJwtKey(values, ctx, "enc")
        : null;
    const accept = forcedAccept ?? ["signed", "encrypted", "nested"];
    const token = tokenArg(values, positionals, ctx);
    let tok;
    try {
      tok = jwt.decodeComplete(token, key, {
        encryptionKey: encKey,
        accept,
        issuer: values.iss ?? null,
        audience: values.aud ?? null,
        subject: values.sub ?? null,
        required: values.require ?? [],
        maxAge: values.maxAge ?? null,
        requireExp: !values.allowNoExp,
        leeway: values.leeway,
      });
    } catch (err) {
      if (err instanceof jwt.JWTError) {
        if (!values.quiet) ctx.printErr(`INVALID: ${err.name}: ${err.message}`);
        return 1;
      }
      throw err;
    }
    if (values.quiet) return 0;
    dumpJson(ctx, values.claimsOnly ? tok.claims : { kind: tok.kind, header: tok.header, claims: tok.claims });
    return 0;
  };
}

function cmdJwtInspect(argv, ctx) {
  const { positionals } = parseCommand(argv, {
    options: {},
    minPos: 1,
    maxPos: 1,
    positionalNames: ["token"],
  });
  const token = positionals[0] === "-" ? ctx.readStdinLine().trim() : positionals[0];
  dumpJson(ctx, jwt.inspectUnverified(token));
  ctx.printErr("# UNVERIFIED - do not trust");
  return 0;
}

function cmdJwtRekey(argv, ctx) {
  const options = addJwtKeyOptions(addJwtKeyOptions({ ascii: { long: "--ascii", type: "boolean" } }, "old"), "new");
  const { values, positionals } = parseCommand(argv, {
    options,
    minPos: 1,
    maxPos: 1,
    positionalNames: ["token"],
  });
  const oldKey = resolveJwtKey(values, ctx, "old");
  const newKey = resolveJwtKey(values, ctx, "new");
  const token = tokenArg(values, positionals, ctx);
  const tok = jwt.decodeComplete(token, oldKey);
  const mode = { signed: "sign", encrypted: "encrypt", nested: "nested" }[tok.kind];
  ctx.print(
    jwt.encode(tok.claims, newKey, {
      mode,
      expiresIn: null,
      issuedAt: false,
      encoding: values.ascii ? "b64" : "sinhala",
    }),
  );
  return 0;
}

function cmdJwtRecode(argv, ctx) {
  const { values, positionals } = parseCommand(argv, {
    options: { sinhala: { long: "--sinhala", type: "boolean" } },
    minPos: 1,
    maxPos: 1,
    positionalNames: ["token"],
  });
  const token = tokenArg(values, positionals, ctx);
  ctx.print(jwt.recode(token, values.sinhala ? "sinhala" : "b64"));
  return 0;
}

function cmdJwtPair(argv, ctx) {
  const options = addJwtKeyOptions(
    addJwtClaimOptions({
      sub: { long: "--sub", type: "value", required: true },
      mode: { long: "--mode", default: "sign", choices: ["sign", "encrypt", "nested"] },
      accessTtl: { long: "--access-ttl", default: "15m" },
      refreshTtl: { long: "--refresh-ttl", default: "7d" },
    }),
  );
  // Pair only understands the claim flags above (not --exp/--nbf/--jti/--alg).
  for (const name of ["exp", "noExp", "nbf", "jti", "alg"]) delete options[name];
  const { values } = parseCommand(argv, { options, maxPos: 0 });
  const key = resolveJwtKey(values, ctx);
  const issuer = jwt.SinhaJWT ? new jwt.SinhaJWT(key, {
    mode: values.mode,
    issuer: values.iss ?? null,
    audience: values.aud ?? null,
    accessTtl: values.accessTtl,
    refreshTtl: values.refreshTtl,
    encoding: values.ascii ? "b64" : "sinhala",
  }) : null;
  const pair = issuer.issuePair(values.sub, readJwtClaims(values, ctx));
  dumpJson(ctx, {
    access: pair.access,
    refresh: pair.refresh,
    family: pair.family,
    access_expires_at: pair.accessExpiresAt,
    refresh_expires_at: pair.refreshExpiresAt,
  });
  return 0;
}

function cmdJwt(argv, ctx) {
  const sub = argv[0];
  const rest = argv.slice(1);
  switch (sub) {
    case "keygen":
      return cmdJwtKeygen(rest, ctx);
    case "keyinfo":
      return cmdJwtKeyinfo(rest, ctx);
    case "encode":
      return makeJwtEncodeHandler(null)(rest, ctx);
    case "sign":
      return makeJwtEncodeHandler("sign")(rest, ctx);
    case "encrypt":
      return makeJwtEncodeHandler("encrypt")(rest, ctx);
    case "decode":
      return makeJwtDecodeHandler(null)(rest, ctx);
    case "verify":
      return makeJwtDecodeHandler(["signed"])(rest, ctx);
    case "decrypt":
      return makeJwtDecodeHandler(["encrypted", "nested"])(rest, ctx);
    case "inspect":
      return cmdJwtInspect(rest, ctx);
    case "rekey":
      return cmdJwtRekey(rest, ctx);
    case "recode":
      return cmdJwtRecode(rest, ctx);
    case "pair":
      return cmdJwtPair(rest, ctx);
    default:
      throw new UsageError("jwt requires a subcommand");
  }
}

// ---------------------------------------------------------------------------
// Smoke self-test
// ---------------------------------------------------------------------------
export function runSmokeTest(ctx = new IOContext()) {
  ctx.print("== hash ==");
  for (const msg of ["hello world", "ishan", "ශ්‍රී ලංකා", "ආයුබෝවන්"]) {
    ctx.print(`${msg.padEnd(14)} -> ${sinhaHash(msg, { group: 8 })}`);
  }
  ctx.print(`fingerprint(ishan): ${fingerprint("ishan")}`);
  const tag = sinhaMac("key", "hello");
  ctx.print(
    `mac verify: ${pyBool(macVerify("key", "hello", tag))} | wrong key: ${pyBool(macVerify("x", "hello", tag))}`,
  );

  ctx.print("\n== encrypt/decrypt ==");
  const key = generateEncodingKey();
  let cipher = encrypt("hello world", null, { key });
  ctx.print(`key mode  : ${decrypt(cipher, null, { key })}`);
  const passphrase = generatePassphrase(128);
  ctx.print(`passphrase: ${passphrase}`);
  cipher = encrypt("ආයුබෝවන්", passphrase, { logn: 8, unsafeLowCost: true });
  ctx.print(`password  : ${decrypt(cipher, passphrase, { logn: 8, unsafeLowCost: true })}`);

  ctx.print("\n== roll & check ==");
  const roller = new SinhaRoll("demo");
  ctx.print(`roll bucket: ${roller.bucket("කතාවස්", 1009)}`);
  ctx.print(`find_all   : [${roller.findAll("ශ්‍රී ලංකාව ශ්‍රී ලංකා", "ශ්‍රී ලංකා").join(", ")}]`);

  const demo = "කඛගඝඞඅආ";
  const coded = withCheck(demo);
  const [fixedCheck, checkStatus] = correctCheck(coded);
  ctx.print(`check ok   : ${pyBool(verifyCheck(coded))} | correct    : (${pyRepr(fixedCheck)}, ${pyRepr(checkStatus)})`);
  ctx.print(`demo       : ${demo}  ->  ${coded}  (2 check letters)`);

  const typo = coded.slice(0, 3) + (coded[3] !== "අ" ? "අ" : "ආ") + coded.slice(4);
  const [fixed, status] = correctCheck(typo);
  ctx.print(`with typo  : ${typo}`);
  ctx.print(`corrected  : ${fixed}  [${status}]  restored: ${pyBool(fixed === coded)}`);

  try {
    withCheck("ආයුබෝවන්");
  } catch (err) {
    ctx.print(`outside alphabet (expected): ${err.message}`);
  }

  ctx.print("\n== rsa (public key) ==");
  const [publicKey, privateKey] = generateKeypair(2048);
  ctx.print(`fingerprint: ${keyFingerprint(publicKey)}`);
  const token = encryptPk("ආයුබෝවන්", publicKey);
  ctx.print(`pk decrypt : ${decryptPk(token, privateKey)}`);
  const signature = rsaSign("pay 100", privateKey);
  ctx.print(
    `sig verify : ${pyBool(rsaVerify("pay 100", signature, publicKey))} | forged: ${pyBool(rsaVerify("pay 900", signature, publicKey))}`,
  );
  const demoPw = generatePassphrase(128);
  const sealed = exportPrivate(privateKey, demoPw);
  const restored = importPrivate(sealed, demoPw);
  ctx.print(`key export : ${pyBool(restored.d === privateKey.d)}`);

  ctx.print("\nAll functions OK ✔");
  return 0;
}

// ---------------------------------------------------------------------------
// Top-level help and dispatch
// ---------------------------------------------------------------------------
function topHelp() {
  return `usage: sinha [-h] [--version] COMMAND ...

Sinha experimental Sinhala-encoded cryptographic toolkit CLI (Node.js port of v${VERSION}).

commands:
  keygen        Generate a 256-bit Sinhala key
  passphrase    Generate a pronounceable passphrase
  encrypt       Encrypt text or file into Sinhala ciphertext
  decrypt       Decrypt and verify Sinhala ciphertext
  hash          Compute sponge hash in Sinhala letters
  hash-file     Compute sponge hash of a file
  hash-verify   Verify text or file against an expected Sinhala hash
  fingerprint   Compute 8-letter human-comparable fingerprint
  mac           Compute keyed MAC tag
  mac-verify    Verify keyed MAC tag
  roll          Non-cryptographic rolling hash utilities (hash, bucket, find)
  check         GF(2^6) Sinhala-alphabet error check/correction (encode, verify, correct)
  password      Estimate password entropy and crack time (check)
  kdf           Memory-hard KDF utilities (calibrate, derive)
  rsa           Public-key encryption and signatures (keygen, fingerprint, encrypt, decrypt, sign, verify)
  jwt           Sinhala-JWT: signed / encrypted tokens (keygen, keyinfo, encode, decode, inspect, rekey, recode, pair, ...)
  smoke         Run built-in smoke self-test

Run 'sinha COMMAND --help' for command-specific help.`;
}

/** CLI entry point for `sinha`. Returns the process exit code. */
export function main(argv = process.argv.slice(2), options = {}) {
  const ctx = options instanceof IOContext ? options : new IOContext(options);
  try {
    return dispatch(Array.from(argv), ctx);
  } catch (err) {
    if (err instanceof UsageError) {
      ctx.printErr(`error: ${err.message}`);
      return 2;
    }
    ctx.printErr(`error: ${err?.message ?? String(err)}`);
    return 1;
  }
}

function dispatch(argv, ctx) {
  if (argv.length === 0) {
    ctx.print(topHelp());
    return 0;
  }
  if (argv[0] === "--version") {
    ctx.print(`sinha ${VERSION}`);
    return 0;
  }
  if (argv[0] === "-h" || argv[0] === "--help") {
    ctx.print(topHelp());
    return 0;
  }
  const command = argv[0];
  const rest = argv.slice(1);
  if (rest.includes("-h") || rest.includes("--help")) {
    ctx.print(topHelp());
    return 0;
  }
  switch (command) {
    case "keygen":
      return cmdKeygen(rest, ctx);
    case "passphrase":
      return cmdPassphrase(rest, ctx);
    case "encrypt":
      return cmdEncrypt(rest, ctx);
    case "decrypt":
      return cmdDecrypt(rest, ctx);
    case "hash":
      return cmdHash(rest, ctx);
    case "hash-file":
      return cmdHashFile(rest, ctx);
    case "hash-verify":
      return cmdHashVerify(rest, ctx);
    case "fingerprint":
      return cmdFingerprint(rest, ctx);
    case "mac":
      return cmdMac(rest, ctx);
    case "mac-verify":
      return cmdMacVerify(rest, ctx);
    case "roll":
      return cmdRoll(rest, ctx);
    case "check":
      return cmdCheck(rest, ctx);
    case "password":
      return cmdPassword(rest, ctx);
    case "kdf":
      return cmdKdf(rest, ctx);
    case "rsa":
      return cmdRsa(rest, ctx);
    case "jwt":
      return cmdJwt(rest, ctx);
    case "smoke":
      return runSmokeTest(ctx);
    default:
      throw new UsageError(`unrecognized arguments: ${command}`);
  }
}

export { IOContext, VERSION };
