#!/usr/bin/env node
// Builds dist/, the only code the npm package ships (THREAT-MODEL SR-15, SR-16):
//   dist/rolelock.mjs              one ESM file: bin/rolelock.mjs, src/ and the three parsers, bundled by esbuild
//   dist/libpg-query.wasm          the Postgres parser, copied byte for byte after its SHA-256 is checked
//   dist/THIRD-PARTY-NOTICES.txt   the license of every package bundled into dist/rolelock.mjs
// src/ is the source of truth. dist/ is generated, kept in git (the GitHub Action runs it with no install), and must
// match a fresh build: `npm run check:dist` rebuilds it into a temp folder and compares (scripts/check-dist.mjs).
//
//   node scripts/build.mjs            writes dist/
//   node scripts/build.mjs <folder>   writes the same three files into <folder>
import crypto from "node:crypto";
import fs from "node:fs";
import { builtinModules, createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const DIST = path.join(CLI, "dist");
export const BUNDLE = "rolelock.mjs";
export const WASM = "libpg-query.wasm";
export const NOTICES = "THIRD-PARTY-NOTICES.txt";
export const DIST_FILES = [BUNDLE, NOTICES, WASM].sort();
// The lowest Node the package supports (package.json engines).
export const TARGET = "node22.18";

// Code the bundle may contain: ours, and the three parsers with the packages they import.
const ALLOWED_INPUTS = [/^bin\/rolelock\.mjs$/, /^src\/[A-Za-z0-9_./-]+\.(mjs|json)$/, /^node_modules\/@babel\/(parser|types|helper-string-parser|helper-validator-identifier)\//, /^node_modules\/libpg-query\/wasm\//, /^node_modules\/@pgsql\/types\//, /^node_modules\/smol-toml\//];
const BUILTINS = new Set(builtinModules.flatMap((m) => [m, `node:${m}`]));

// The bundle's ESM output keeps CommonJS code working: libpg-query's Emscripten glue calls require("node:fs") and
// needs __dirname to know it runs under Node. These are plain Node built-ins; nothing outside the bundle is loaded.
const BANNER = [
  'import { createRequire as __rolelockCreateRequire } from "node:module";',
  'import { fileURLToPath as __rolelockFileURLToPath } from "node:url";',
  'import { dirname as __rolelockDirname } from "node:path";',
  "const require = __rolelockCreateRequire(import.meta.url);",
  "const __filename = __rolelockFileURLToPath(import.meta.url);",
  "const __dirname = __rolelockDirname(__filename);",
].join("\n");

// In the bundle, src/io/index.mjs gets load-bundle.mjs (reads dist/libpg-query.wasm only) instead of load.mjs (reads
// the libpg-query dev dependency).
const BUNDLE_LOADER = {
  name: "rolelock-bundle-loader",
  setup(b) {
    b.onResolve({ filter: /^\.\/load\.mjs$/ }, (args) => (args.importer.replace(/\\/g, "/").endsWith("/src/io/index.mjs") ? { path: path.join(CLI, "src", "io", "load-bundle.mjs") } : undefined));
  },
};

const sha256 = (b) => crypto.createHash("sha256").update(b).digest("hex");

export async function build(outDir = DIST) {
  const esbuild = await import("esbuild");
  const { WASM_SHA256 } = await import("../src/core/sql/parse.mjs");
  fs.mkdirSync(outDir, { recursive: true });
  for (const f of DIST_FILES) fs.rmSync(path.join(outDir, f), { force: true });

  const result = await esbuild.build({
    absWorkingDir: CLI,
    entryPoints: ["bin/rolelock.mjs"],
    outfile: path.join(outDir, BUNDLE),
    bundle: true,
    platform: "node",
    format: "esm",
    target: TARGET,
    plugins: [BUNDLE_LOADER],
    banner: { js: BANNER },
    legalComments: "none", // the full license texts go to THIRD-PARTY-NOTICES.txt instead
    sourcemap: false,
    minify: false,
    metafile: true,
    logLevel: "silent",
    write: true,
  });
  if (result.errors.length || result.warnings.length) throw new Error(`esbuild reported ${result.errors.length} errors and ${result.warnings.length} warnings`);

  const problems = [];
  const inputs = Object.keys(result.metafile.inputs).map((p) => p.replace(/\\/g, "/"));
  for (const p of inputs) if (!ALLOWED_INPUTS.some((re) => re.test(p))) problems.push(`unexpected input bundled: ${p}`);
  for (const out of Object.values(result.metafile.outputs)) {
    for (const imp of out.imports ?? []) if (imp.external && !BUILTINS.has(imp.path)) problems.push(`the bundle imports ${imp.path} at run time`);
  }
  if (inputs.includes("src/io/load.mjs") || !inputs.includes("src/io/load-bundle.mjs")) problems.push("the bundle must load the parser through src/io/load-bundle.mjs only");
  if (problems.length) throw new Error(problems.join("\n"));

  // The parser: the dependency's own file, refused unless it is the exact build Rolelock pins.
  const require = createRequire(path.join(CLI, "package.json"));
  const wasm = fs.readFileSync(require.resolve(`libpg-query/wasm/${WASM}`));
  if (sha256(wasm) !== WASM_SHA256) throw new Error(`node_modules/libpg-query/wasm/${WASM} doesn't match WASM_SHA256 in src/core/sql/parse.mjs`);
  fs.writeFileSync(path.join(outDir, WASM), wasm);

  fs.writeFileSync(path.join(outDir, NOTICES), notices(inputs));
  return { files: DIST_FILES.map((f) => path.join(outDir, f)), inputs };
}

// One section per bundled package, sorted by name, with its license file as published.
function notices(inputs) {
  const pkgs = new Set();
  for (const p of inputs) {
    const m = /^node_modules\/((?:@[^/]+\/)?[^/]+)\//.exec(p);
    if (m) pkgs.add(m[1]);
  }
  // The .wasm isn't an esbuild input, but it ships too.
  pkgs.add("libpg-query");
  const parts = ["Rolelock's npm package bundles the packages below into dist/rolelock.mjs and dist/libpg-query.wasm.", "Each one's license follows, as published in that package.", ""];
  for (const name of [...pkgs].sort()) {
    const dir = path.join(CLI, "node_modules", ...name.split("/"));
    const meta = JSON.parse(fs.readFileSync(path.join(dir, "package.json"), "utf8"));
    const file = fs.readdirSync(dir).filter((f) => /^(licen[cs]e|copying)(\.(md|txt))?$/i.test(f)).sort()[0];
    if (!file) throw new Error(`${name} has no license file to include in ${NOTICES}`);
    const text = fs.readFileSync(path.join(dir, file), "utf8").replace(/\r\n/g, "\n").trimEnd();
    parts.push("=".repeat(78), `${name}@${meta.version} (${meta.license})`, "=".repeat(78), "", text, "");
  }
  return `${parts.join("\n")}\n`;
}

const isMain = (() => {
  try {
    return Boolean(process.argv[1]) && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();
if (isMain) {
  const out = process.argv[2] ? path.resolve(process.argv[2]) : DIST;
  build(out).then(
    ({ files }) => {
      for (const f of files) process.stdout.write(`${path.relative(process.cwd(), f) || f}  ${fs.statSync(f).size} bytes\n`);
    },
    (e) => {
      process.stderr.write(`build failed: ${e.message}\n`);
      process.exitCode = 1;
    },
  );
}
