// The engine must never run, import or eval anything from a scanned project, and never touch the network.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { HERE } from "./helpers.mjs";

const SRC = path.join(HERE, "..", "src");
const list = (dir) => fs.readdirSync(dir, { withFileTypes: true }).flatMap((d) => (d.isDirectory() ? list(path.join(dir, d.name)) : d.name.endsWith(".mjs") ? [path.join(dir, d.name)] : []));

const BANNED = [
  ["child_process", /child_process/],
  ["eval", /\beval\s*\(/],
  ["new Function", /new\s+Function\s*\(/],
  ["dynamic import", /\bimport\s*\(/],
  ["require of a variable", /require\s*\(\s*[^"'\s)]/],
  ["network", /\b(fetch|XMLHttpRequest|WebSocket)\s*\(|node:(http|https|net|tls|dgram|dns)\b/],
  ["vm", /node:vm\b|from\s+["']vm["']/],
  ["worker eval", /eval\s*:\s*true/],
];

test("src has no code execution, dynamic import or network", () => {
  for (const file of list(SRC)) {
    const text = fs.readFileSync(file, "utf8").split("\n").filter((l) => !l.trim().startsWith("//")).join("\n");
    for (const [name, re] of BANNED) assert.ok(!re.test(text), `${path.relative(SRC, file)} uses ${name}`);
  }
});

test("src/core never touches the file system", () => {
  for (const file of list(path.join(SRC, "core"))) {
    const text = fs.readFileSync(file, "utf8").split("\n").filter((l) => !l.trim().startsWith("//")).join("\n");
    assert.ok(!/node:fs|from\s+["']fs["']/.test(text), `${path.relative(SRC, file)} imports fs`);
  }
});

test("module scope holds no mutable state besides the parser handle", () => {
  for (const file of list(path.join(SRC, "core"))) {
    const text = fs.readFileSync(file, "utf8");
    for (const m of text.matchAll(/^(let|var)\s+(\w+)/gm)) assert.fail(`${path.relative(SRC, file)} has module-level ${m[1]} ${m[2]}`);
  }
});

test("package.json pins exact versions, has no install scripts and ships only what it needs", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(HERE, "..", "package.json"), "utf8"));
  for (const [n, v] of Object.entries({ ...pkg.devDependencies, ...pkg.overrides })) assert.match(v, /^\d+\.\d+\.\d+$/, n);
  // Zero runtime dependencies: the parsers are bundled into dist/rolelock.mjs, so an install resolves nothing.
  assert.equal(pkg.dependencies, undefined);
  assert.equal(pkg.optionalDependencies, undefined);
  assert.equal(pkg.peerDependencies, undefined);
  for (const k of ["preinstall", "install", "postinstall", "prepare"]) assert.equal(pkg.scripts?.[k], undefined);
  assert.deepEqual(pkg.files, ["dist", "docs/CONTRACT.md", "README.md", "LICENSE"]);
  assert.deepEqual(pkg.bin, { rolelock: "dist/rolelock.mjs" });
  assert.equal(pkg.exports, undefined, "src/ doesn't ship, so nothing may point into it");
  assert.equal(pkg.license, "Apache-2.0");
});
