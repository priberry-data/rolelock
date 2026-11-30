// Read the Postgres parser's WebAssembly bytes from this package's own libpg-query dev dependency (never from the
// scanned project). This is the loader for src/ (development and tests). The published bundle uses
// load-bundle.mjs instead (scripts/build.mjs swaps it in), which reads only dist/libpg-query.wasm next to the bundle.
// Either way the core checks the bytes' SHA-256 before loading them (src/core/sql/parse.mjs), and a missing or
// changed file becomes NOT CHECKED, never CLEAR.
import fs from "node:fs";
import { createRequire } from "node:module";

export const WASM_FILE = "libpg-query.wasm";

export function parserWasmPath() {
  return createRequire(import.meta.url).resolve(`libpg-query/wasm/${WASM_FILE}`);
}

export function loadParserWasm() {
  const file = parserWasmPath();
  return { file, bytes: fs.readFileSync(file) };
}
