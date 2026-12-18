#!/usr/bin/env node
// `sinha` command-line entry point.
import { main } from "../src/cli.js";

const code = main(process.argv.slice(2));
if (typeof code === "number") process.exitCode = code;
