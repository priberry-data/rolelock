// The parser can start from a precompiled WebAssembly.Module, for runtimes that forbid compiling WebAssembly from
// bytes (Cloudflare Workers). There the .wasm file is checked against the pinned hash when it is bundled, with
// wasmMatchesPin. Each run starts its own process, because the loaded parser is module state.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { HERE, wasm } from "../helpers.mjs";
import * as core from "../../src/core/index.mjs";
import { WASM_SHA256 } from "../../src/core/sql/parse.mjs";

const CLI = path.join(HERE, "..");

test("the build-time check: the parser files match the pinned hash, and one changed byte doesn't", () => {
  assert.equal(core.WASM_SHA256, WASM_SHA256);
  assert.match(core.WASM_SHA256, /^[0-9a-f]{64}$/);
  assert.equal(core.wasmMatchesPin(wasm()), true, "node_modules/libpg-query/wasm/libpg-query.wasm");
  assert.equal(core.wasmMatchesPin(fs.readFileSync(path.join(CLI, "dist", "libpg-query.wasm"))), true, "dist/libpg-query.wasm");
  const changed = new Uint8Array(wasm());
  changed[changed.length - 1] ^= 1;
  assert.equal(core.wasmMatchesPin(changed), false);
  assert.equal(core.wasmMatchesPin(changed.buffer), false, "an ArrayBuffer works too");
});

// Scans every fixture and demo with the parser started one way, in a fresh process, and prints the results.
// "module" first takes away compiling from bytes, the way a Worker does, so a hidden compile call fails the run.
const run = (mode) => {
  const code = `
    import fs from "node:fs";
    import path from "node:path";
    import { createRequire } from "node:module";
    const bytes = fs.readFileSync(createRequire(path.join(process.cwd(), "x.js")).resolve("libpg-query/wasm/libpg-query.wasm"));
    let wasm = bytes;
    if (${JSON.stringify(mode)} === "module") {
      wasm = await WebAssembly.compile(bytes);
      const refuse = () => Promise.reject(new Error("Wasm code generation disallowed by embedder"));
      const instantiate = WebAssembly.instantiate;
      WebAssembly.compile = refuse;
      WebAssembly.compileStreaming = refuse;
      WebAssembly.instantiateStreaming = refuse;
      WebAssembly.instantiate = (src, imports) => (src instanceof WebAssembly.Module ? instantiate.call(WebAssembly, src, imports) : refuse());
      WebAssembly.Module = new Proxy(WebAssembly.Module, { construct() { throw new Error("Wasm code generation disallowed by embedder"); } });
    }
    const { initParser } = await import("./src/core/index.mjs");
    const { scanDir } = await import("./src/io/index.mjs");
    const { targets } = await import("./scripts/check-dist.mjs");
    await initParser({ wasm });
    const out = {};
    for (const t of targets()) out[path.relative(process.cwd(), t).split(path.sep).join("/")] = await scanDir(t);
    process.stdout.write("\\nRESULT" + JSON.stringify(out));
  `;
  const text = execFileSync(process.execPath, ["--input-type=module", "-e", code], { cwd: CLI, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"] });
  return JSON.parse(text.slice(text.indexOf("\nRESULT") + 7));
};

test("a precompiled WebAssembly.Module starts the parser with no compiling from bytes, and every fixture scans the same as from bytes", () => {
  const bytes = run("bytes");
  const module = run("module");
  assert.ok(Object.keys(bytes).length >= 8, "fixtures and demos found");
  assert.deepEqual(module, bytes);
  assert.ok(Object.values(bytes).some((r) => r.findings.length > 0), "the fixtures exercise the parser");
});

test("a hash passed with a precompiled module is refused, since a module can't be checked against it", () => {
  const code = `
    import fs from "node:fs";
    import path from "node:path";
    import { createRequire } from "node:module";
    const bytes = fs.readFileSync(createRequire(path.join(process.cwd(), "x.js")).resolve("libpg-query/wasm/libpg-query.wasm"));
    const { initParser, WASM_SHA256 } = await import("./src/core/index.mjs");
    const { parserReady } = await import("./src/core/sql/parse.mjs");
    const mod = await WebAssembly.compile(bytes);
    const out = [];
    for (const expectedSha256 of [WASM_SHA256, "0".repeat(64), null]) {
      try { await initParser({ wasm: mod, expectedSha256 }); out.push("loaded"); } catch (e) { out.push(e.code); }
    }
    out.push(parserReady());
    await initParser({ wasm: mod });
    out.push(parserReady());
    // Once loaded, the same call is still refused rather than passed over.
    try { await initParser({ wasm: mod, expectedSha256: WASM_SHA256 }); out.push("loaded"); } catch (e) { out.push(e.code); }
    // Bytes with a hash are checked as before.
    await initParser({ wasm: bytes, expectedSha256: WASM_SHA256 });
    out.push("bytes ok");
    process.stdout.write("\\nRESULT" + JSON.stringify(out));
  `;
  const text = execFileSync(process.execPath, ["--input-type=module", "-e", code], { cwd: CLI, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
  assert.deepEqual(JSON.parse(text.slice(text.indexOf("\nRESULT") + 7)), ["wasm-hash-uncheckable", "wasm-hash-uncheckable", "wasm-hash-uncheckable", false, true, "wasm-hash-uncheckable", "bytes ok"]);
});
