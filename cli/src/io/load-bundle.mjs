// The bundle's parser loader. scripts/build.mjs puts this file in place of load.mjs when it builds dist/rolelock.mjs.
// It reads dist/libpg-query.wasm, the file next to the bundle, and nothing else: no node_modules folder, never the
// scanned project. The core checks the bytes' SHA-256 before loading them (src/core/sql/parse.mjs), so a missing or
// changed file becomes NOT CHECKED, never CLEAR. Same exports as load.mjs.
import fs from "node:fs";
import { fileURLToPath } from "node:url";

export const WASM_FILE = "libpg-query.wasm";

export function parserWasmPath() {
  return fileURLToPath(new URL(`./${WASM_FILE}`, import.meta.url));
}

export function loadParserWasm() {
  const file = parserWasmPath();
  return { file, bytes: fs.readFileSync(file) };
}
