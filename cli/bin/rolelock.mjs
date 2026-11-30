#!/usr/bin/env node
// rolelock [dir] [--json | --sarif] [--fail-on low|medium|high|critical] [--no-default-grants] [--version] [--help]
// rolelock mcp     runs the stdio MCP server (src/mcp.mjs). To scan a folder named "mcp", run: rolelock ./mcp
//
// Exit codes:
//   0  CLEAR or FINDINGS (nothing blocks at the --fail-on level)
//   1  BLOCKED (a likely or confirmed finding at or above --fail-on)
//   2  NOT CHECKED (part of the project couldn't be read, or Rolelock failed)
//   3  usage error (unknown flag, bad --fail-on value, two folders)
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { scanDir, render, toJson, toSarif, VERSION } from "../src/io/index.mjs";
import { serve } from "../src/mcp.mjs";

// The GitHub Action runner and the demo report (scripts/) import the engine from the bundle, dist/rolelock.mjs, built
// from this file. These re-exports are that surface; the CLI itself doesn't use them.
export { scanDir, parseIgnore, render, toJson, toSarif, IGNORE_FILE, VERSION } from "../src/io/index.mjs";
export { NC_TEXT, TOUCH_TEXT, dispositionText, touchHint } from "../src/io/output.mjs";
export { readBoundedFile, readBoundedBytes } from "../src/io/read-file.mjs";
export { decodeIgnoreBytes } from "../src/io/ignore.mjs";

const HELP = `rolelock ${VERSION}: finds two holes in Supabase apps.

  1. A signed-in user can raise their own role, admin flag, plan, credits or approval.
  2. An edge function uses the secret key with an id taken from the request.

Usage: rolelock [folder] [options]
       rolelock mcp     Run as an MCP server on stdio (one read-only tool, rolelock_scan).

  --json                 Print the full result as JSON.
  --sarif                Print SARIF 2.1.0 (for GitHub code scanning).
  --fail-on <level>      Block at this severity or above: low, medium, high (default) or critical.
  --no-default-grants    Don't assume Supabase's old default table grants.
  --version              Print the version.
  --help                 Print this help.

Exit codes: 0 clear or findings, 1 blocked, 2 not checked, 3 usage error.
Rolelock only reads files. It never runs your code and sends nothing anywhere.
`;

export function parseArgs(argv) {
  const out = { dir: null, format: "text", failOn: "high", defaultGrants: true, help: false, version: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--json") out.format = out.format === "sarif" ? fail("Use --json or --sarif, not both.") : "json";
    else if (a === "--sarif") out.format = out.format === "json" ? fail("Use --json or --sarif, not both.") : "sarif";
    else if (a === "--no-default-grants") out.defaultGrants = false;
    else if (a === "--help" || a === "-h") out.help = true;
    else if (a === "--version" || a === "-v") out.version = true;
    else if (a === "--fail-on" || a.startsWith("--fail-on=")) {
      const v = a.includes("=") ? a.slice(a.indexOf("=") + 1) : argv[++i];
      if (!["low", "medium", "high", "critical"].includes(v)) fail("--fail-on takes low, medium, high or critical.");
      out.failOn = v;
    } else if (a === "--") {
      if (i + 1 < argv.length) setDir(out, argv[++i]);
    } else if (a.startsWith("-")) fail(`Unknown option: ${a.replace(/[^\x20-\x7e]/g, "?").slice(0, 40)}`);
    else setDir(out, a);
  }
  return out;
}

function setDir(out, d) {
  if (out.dir !== null) fail("Give one folder.");
  out.dir = d;
}

class UsageError extends Error {}
function fail(msg) {
  throw new UsageError(msg);
}

// A copy of Rolelock installed inside the folder it scans could have been changed by that project (SR-11).
function installedInside(root) {
  if (!root) return false;
  const self = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const rel = path.relative(root, self);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

export async function main(argv, { stdout = process.stdout, stderr = process.stderr, stdin = process.stdin, cwd = process.cwd() } = {}) {
  if (argv[0] === "mcp") {
    if (argv.length > 1) {
      stderr.write("rolelock mcp takes no options. The folder it may read is the one you start it in.\nRun rolelock --help for usage.\n");
      return 3;
    }
    if (stdin.isTTY) stderr.write("Rolelock MCP server: waiting for JSON-RPC on stdin. To scan a folder named mcp, run rolelock ./mcp\n");
    await serve({ input: stdin, output: stdout, startDir: cwd, version: VERSION });
    return 0;
  }
  let args;
  try {
    args = parseArgs(argv);
  } catch (e) {
    if (!(e instanceof UsageError)) throw e;
    stderr.write(`${e.message}\nRun rolelock --help for usage.\n`);
    return 3;
  }
  if (args.help) {
    stdout.write(HELP);
    return 0;
  }
  if (args.version) {
    stdout.write(`${VERSION}\n`);
    return 0;
  }
  const dir = path.resolve(cwd, args.dir ?? ".");
  let result;
  try {
    result = await scanDir(dir, { defaultGrants: args.defaultGrants, failOn: args.failOn, displayDir: args.dir ?? "." });
  } catch {
    stderr.write("NOT CHECKED: Rolelock hit an internal error. Nothing was cleared.\n");
    return 2;
  }
  if (installedInside(result.root)) stderr.write("Warning: this copy of Rolelock is inside the folder it scans, so the project could have changed it. Run it with npx from outside the project.\n");
  if (args.format === "json") stdout.write(`${toJson(result)}\n`);
  else if (args.format === "sarif") stdout.write(`${toSarif(result)}\n`);
  else stdout.write(`${render(result, { color: Boolean(stdout.isTTY) && !process.env.NO_COLOR })}\n`);
  return result.exitCode;
}

// Run only when this file is the program (npm's bin link resolves to it), not when a test imports it.
const isMain = (() => {
  try {
    return Boolean(process.argv[1]) && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();
if (isMain) {
  main(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    () => {
      process.stderr.write("NOT CHECKED: Rolelock hit an internal error. Nothing was cleared.\n");
      process.exitCode = 2;
    },
  );
}
