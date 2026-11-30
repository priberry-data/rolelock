#!/usr/bin/env node
// Proves dist/ is what src/ builds to, and that it runs with nothing installed (THREAT-MODEL SR-15, SR-16):
//   1. Rebuild into a temp folder and compare with dist/: the same three files, the same bytes. Line endings in the
//      two text files are compared as LF, because Windows checkouts may turn them into CRLF; the .wasm must match
//      exactly.
//   2. dist/libpg-query.wasm has the SHA-256 that src/core/sql/parse.mjs pins.
//   3. Copy dist/ into an empty temp folder (no node_modules anywhere above it) and run that copy on every fixture
//      and demo with --json. stdout, stderr and the exit code must equal `node bin/rolelock.mjs` (src/) on the same
//      folder, and the known-quiet fixture must still be NOTHING FOUND with every touch point cleared, so "both broken the
//      same way" can't pass.
//
//   npm run check:dist
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { builtinModules } from "node:module";
import { fileURLToPath } from "node:url";
import { build, CLI, DIST, DIST_FILES, BUNDLE, WASM } from "./build.mjs";

const TEXT = /\.(mjs|txt)$/;
const lf = (b) => b.toString("utf8").replace(/\r\n/g, "\n");
const sha256 = (b) => crypto.createHash("sha256").update(b).digest("hex");

// Every fixture and demo folder: the inputs the bundle and src/ must agree on.
export function targets() {
  const out = [];
  for (const base of [path.join(CLI, "test", "fixtures"), path.join(CLI, "..", "demo")]) {
    if (!fs.existsSync(base)) continue;
    for (const d of fs.readdirSync(base, { withFileTypes: true })) if (d.isDirectory()) out.push(path.join(base, d.name));
  }
  return out.sort();
}
// A fixture that must stay CLEAR in both.
export const CLEAR_TARGET = path.join(CLI, "test", "fixtures", "c-safe-app");

export function compareDist(distDir, freshDir) {
  const problems = [];
  const have = fs.existsSync(distDir) ? fs.readdirSync(distDir).sort() : [];
  for (const f of DIST_FILES) if (!have.includes(f)) problems.push(`dist/${f} is missing: run npm run build`);
  for (const f of have) if (!DIST_FILES.includes(f)) problems.push(`dist/${f} isn't something the build makes: remove it`);
  for (const f of DIST_FILES) {
    if (!have.includes(f)) continue;
    const a = fs.readFileSync(path.join(distDir, f));
    const b = fs.readFileSync(path.join(freshDir, f));
    const same = TEXT.test(f) ? lf(a) === lf(b) : a.equals(b);
    if (!same) problems.push(`dist/${f} differs from a fresh build of src/: run npm run build`);
  }
  return problems;
}

export async function checkWasm(distDir) {
  const { WASM_SHA256 } = await import("../src/core/sql/parse.mjs");
  const file = path.join(distDir, WASM);
  if (!fs.existsSync(file)) return [`dist/${WASM} is missing`];
  return sha256(fs.readFileSync(file)) === WASM_SHA256 ? [] : [`dist/${WASM} doesn't match WASM_SHA256 in src/core/sql/parse.mjs`];
}

// Every module the bundle loads at run time (static imports, require() and import() with a literal name) must be a
// Node built-in. A require or import of anything computed at run time counts as a problem too.
const BUILTINS = new Set(builtinModules.flatMap((m) => [m, `node:${m}`]));
export function bundleImports(text) {
  const specs = new Set();
  for (const m of text.matchAll(/^import\s[^;]*?\sfrom\s+"([^"]+)"/gm)) specs.add(m[1]);
  for (const m of text.matchAll(/^import\s+"([^"]+)"/gm)) specs.add(m[1]);
  for (const m of text.matchAll(/(?<![\w$.])(?:__require|require|import)\(\s*"([^"]+)"\s*\)/g)) specs.add(m[1]);
  return [...specs].sort();
}
export function checkBundleImports(text) {
  return bundleImports(text)
    .filter((s) => !BUILTINS.has(s))
    .map((s) => `dist/${BUNDLE} loads ${s} at run time; only Node built-ins are allowed`);
}

// A copy of dist/ in a new empty temp folder.
export function isolatedCopy(distDir, prefix = "rolelock-dist-run-") {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  for (const f of DIST_FILES) fs.copyFileSync(path.join(distDir, f), path.join(dir, f));
  return dir;
}

export function runCli(entry, args, cwd = CLI) {
  const r = spawnSync(process.execPath, [entry, ...args], { cwd, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

export function compareRuns(bundleEntry, dirs = targets(), args = ["--json"]) {
  const problems = [];
  const srcEntry = path.join(CLI, "bin", "rolelock.mjs");
  for (const dir of dirs) {
    const rel = path.relative(CLI, dir);
    const a = runCli(srcEntry, [...args, rel]);
    const b = runCli(bundleEntry, [...args, rel]);
    if (a.status !== b.status) problems.push(`${rel}: exit ${b.status} from the bundle, ${a.status} from src/`);
    if (a.stdout !== b.stdout) problems.push(`${rel}: the bundle's ${args.join(" ")} output differs from src/`);
    if (a.stderr !== b.stderr) problems.push(`${rel}: the bundle's stderr differs from src/`);
    if (args.includes("--json") && !a.stdout.trim()) problems.push(`${rel}: src/ printed no JSON`);
    if (dir === CLEAR_TARGET && args.includes("--json")) {
      // Round 11 (decision 27): the safe app has a secret-key function, so its quiet verdict is NOTHING FOUND with every
      // touch point cleared (CLEAR is only for a project with nothing privileged to check).
      let verdict = null;
      let allCleared = false;
      try {
        const j = JSON.parse(b.stdout);
        verdict = j.verdict;
        allCleared = j.touchPointCount > 0 && j.touchPoints.every((t) => t.disposition.startsWith("cleared:"));
      } catch {}
      if (verdict !== "NOTHING FOUND" || !allCleared) problems.push(`${rel}: the bundle says ${verdict}, expected NOTHING FOUND with every touch point cleared`);
    }
  }
  return problems;
}

export async function checkDist({ log = () => {} } = {}) {
  const problems = [];
  const fresh = fs.mkdtempSync(path.join(os.tmpdir(), "rolelock-dist-build-"));
  try {
    await build(fresh);
    problems.push(...compareDist(DIST, fresh));
    log(`rebuild compared: ${DIST_FILES.join(", ")}`);
  } finally {
    fs.rmSync(fresh, { recursive: true, force: true });
  }
  problems.push(...(await checkWasm(DIST)));
  if (fs.existsSync(path.join(DIST, BUNDLE))) problems.push(...checkBundleImports(fs.readFileSync(path.join(DIST, BUNDLE), "utf8")));
  if (problems.length) return problems;
  const iso = isolatedCopy(DIST);
  try {
    const dirs = targets();
    problems.push(...compareRuns(path.join(iso, BUNDLE), dirs));
    log(`isolated copy run on ${dirs.length} fixtures and demos`);
  } finally {
    fs.rmSync(iso, { recursive: true, force: true });
  }
  return problems;
}

const isMain = (() => {
  try {
    return Boolean(process.argv[1]) && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();
if (isMain) {
  checkDist({ log: (m) => process.stdout.write(`${m}\n`) }).then(
    (problems) => {
      for (const p of problems) process.stderr.write(`${p}\n`);
      process.stdout.write(`dist check: ${problems.length} problems\n`);
      process.exitCode = problems.length ? 1 : 0;
    },
    (e) => {
      process.stderr.write(`dist check failed: ${e.message}\n`);
      process.exitCode = 1;
    },
  );
}
