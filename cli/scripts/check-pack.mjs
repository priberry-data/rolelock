#!/usr/bin/env node
// Release hygiene (THREAT-MODEL SR-15, SR-20, SR-21): the packed file list matches an allowlist, the package has no
// runtime dependencies (the parsers are bundled into dist/rolelock.mjs), no install-time scripts, and its bin is the
// bundle. Nothing is resolved from the registry when someone installs Rolelock, so no lockfile ships with it.
// package-lock.json still pins the build and test tools (dev only) to one exact registry version each.
// Reads `npm pack --dry-run --json` on stdin.
//   npm pack --dry-run --json | node scripts/check-pack.mjs
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const REQUIRED = ["dist/rolelock.mjs", "dist/libpg-query.wasm", "dist/THIRD-PARTY-NOTICES.txt", "docs/CONTRACT.md", "README.md", "LICENSE", "package.json"];
const EXACT = /^\d+\.\d+\.\d+$/;
const LIFECYCLE = ["preinstall", "install", "postinstall", "prepare", "prepack", "postpack", "prepublish", "prepublishOnly", "preversion", "version", "postversion"];
const RUNTIME_DEPS = ["dependencies", "optionalDependencies", "peerDependencies", "bundleDependencies", "bundledDependencies"];

export function checkPack(packJson, pkg) {
  const problems = [];
  const files = (JSON.parse(packJson)[0]?.files ?? []).map((f) => f.path);
  if (!files.length) problems.push("npm pack listed no files");
  for (const f of files) if (!REQUIRED.includes(f)) problems.push(`unexpected file in the package: ${f}`);
  for (const f of REQUIRED) if (files.length && !files.includes(f)) problems.push(`${f} is not in the package`);
  for (const k of RUNTIME_DEPS) {
    const v = pkg[k];
    if (v && (Array.isArray(v) ? v.length : Object.keys(v).length)) problems.push(`package.json has ${k}; the parsers belong in the bundle, so installs resolve nothing`);
  }
  if (pkg.bin?.rolelock !== "dist/rolelock.mjs" || Object.keys(pkg.bin ?? {}).length !== 1) problems.push("package.json bin must be { rolelock: dist/rolelock.mjs }");
  for (const k of LIFECYCLE) if (pkg.scripts?.[k]) problems.push(`package.json has a ${k} script`);
  for (const [n, v] of Object.entries({ ...pkg.devDependencies, ...pkg.overrides })) if (!EXACT.test(String(v))) problems.push(`${n} is not an exact version`);
  return { files, problems };
}

// package-lock.json: every package is a dev package (nothing reaches people who install Rolelock), one exact version
// from the npm registry with a sha512 integrity hash, and every dependency it declares resolves to a package in the
// lockfile. esbuild has an install script; CI and the publish job always run npm ci --ignore-scripts.
export function checkLockfile(lock, pkg) {
  const problems = [];
  const packages = lock?.packages ?? {};
  const root = packages[""] ?? {};
  for (const k of RUNTIME_DEPS) if (root[k] && Object.keys(root[k]).length) problems.push(`package-lock.json lists ${k} for the package itself`);
  for (const [n, v] of Object.entries(pkg.devDependencies ?? {})) if (root.devDependencies?.[n] !== v) problems.push(`package-lock.json doesn't match package.json for ${n}`);
  const has = (from, name) => {
    // Node's lookup: node_modules next to the package, then each parent's, up to the top.
    let base = from;
    for (;;) {
      if (packages[`${base ? `${base}/` : ""}node_modules/${name}`]) return true;
      if (!base) return false;
      const i = base.lastIndexOf("/node_modules/");
      base = i >= 0 ? base.slice(0, i) : "";
    }
  };
  for (const [key, entry] of Object.entries(packages)) {
    if (key === "") continue;
    if (!entry.dev) problems.push(`${key} isn't a dev package, so it would be installed for users`);
    if (!EXACT.test(String(entry.version ?? ""))) problems.push(`${key} is not one exact version`);
    if (!String(entry.integrity ?? "").startsWith("sha512-")) problems.push(`${key} has no sha512 integrity`);
    if (!String(entry.resolved ?? "").startsWith("https://registry.npmjs.org/")) problems.push(`${key} doesn't come from the npm registry`);
    for (const dep of Object.keys(entry.dependencies ?? {})) if (!has(key, dep)) problems.push(`${key} needs ${dep}, which the lockfile doesn't pin`);
  }
  for (const dep of Object.keys(root.devDependencies ?? {})) if (!has("", dep)) problems.push(`${dep} is missing from the lockfile`);
  return problems;
}

const isMain = process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
if (isMain) {
  const input = fs.readFileSync(0, "utf8");
  const dir = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
  const pkg = JSON.parse(fs.readFileSync(path.join(dir, "package.json"), "utf8"));
  const { files, problems } = checkPack(input, pkg);
  if (fs.existsSync(path.join(dir, "npm-shrinkwrap.json"))) problems.push("npm-shrinkwrap.json exists: the package resolves nothing at install, so package-lock.json is the only lockfile");
  try {
    problems.push(...checkLockfile(JSON.parse(fs.readFileSync(path.join(dir, "package-lock.json"), "utf8")), pkg));
  } catch {
    problems.push("package-lock.json is missing or unreadable");
  }
  for (const p of problems) process.stderr.write(`${p}\n`);
  process.stdout.write(`${files.length} files packed, ${problems.length} problems\n`);
  process.exitCode = problems.length ? 1 : 0;
}
