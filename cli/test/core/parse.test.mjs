import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import path from "node:path";
import { ready, wasm, HERE, fakeSecretKey } from "../helpers.mjs";
import { parseSqlFile, preParseCheck, tryParse, tryScan, parseExpression, initParser, ParserLoadError, WASM_SHA256, SQL_LIMITS } from "../../src/core/sql/parse.mjs";
import { sha256Hex } from "../../src/core/util.mjs";

await ready();

test("the bundled parser WASM matches the pinned hash", () => {
  assert.equal(sha256Hex(wasm()), WASM_SHA256);
});

test("a wrong hash or missing bytes refuse to load (separate process, so the parser starts unloaded)", () => {
  const code = `import("./src/core/sql/parse.mjs").then(async (m) => {
    const out = [];
    for (const opts of [{ wasm: new Uint8Array([1, 2, 3]) }, {}]) {
      try { await m.initParser(opts); out.push("loaded"); } catch (e) { out.push(e instanceof m.ParserLoadError ? e.code : "other"); }
    }
    out.push(m.parserReady());
    process.stdout.write(JSON.stringify(out));
  });`;
  const out = execFileSync(process.execPath, ["--input-type=module", "-e", code], { cwd: path.join(HERE, ".."), encoding: "utf8" });
  assert.deepEqual(JSON.parse(out), ["wasm-hash-mismatch", "wasm-missing", false]);
});

test("initParser is idempotent once loaded", async () => {
  await initParser({ wasm: wasm() });
  assert.ok(ParserLoadError);
});

test("statements get file lines, with UTF-8 text before them", () => {
  const sql = "-- héllo wörld ✓\ncreate table a (id int);\n\n-- ünïcode\ncreate table b (id int);";
  const p = parseSqlFile("m.sql", sql);
  assert.equal(p.unparsed.length, 0);
  assert.deepEqual(p.statements.map((s) => [s.kind, s.line]), [["CreateStmt", 2], ["CreateStmt", 5]]);
  assert.ok(p.statements[1].text.startsWith("create table b"));
});

test("a broken statement is recorded and the rest still parse", () => {
  const sql = "create table a (id int);\ncreate tabel oops;\ncreate table c (id int);";
  const p = parseSqlFile("m.sql", sql);
  assert.equal(p.recovered, true);
  assert.deepEqual(p.statements.map((s) => s.line), [1, 3]);
  assert.equal(p.unparsed.length, 1);
  assert.equal(p.unparsed[0].line, 2);
  assert.equal(typeof p.unparsed[0].code, "string");
});

test("psql meta-commands are skipped and recorded", () => {
  const sql = "\\set ON_ERROR_STOP on\ncreate table a (id int);\n\\i other.sql\n";
  const p = parseSqlFile("m.sql", sql);
  assert.deepEqual(p.meta.map((m) => [m.line, m.command]), [[1, "set"], [3, "i"]]);
  assert.equal(p.statements.length, 1);
});

test("too-deep and oversized input is refused before parsing", () => {
  const deep = `select ${"(".repeat(5000)}1${")".repeat(5000)};`;
  const p = parseSqlFile("deep.sql", deep);
  assert.equal(p.statements.length, 0);
  assert.ok(p.unparsed[0].whole);
  assert.ok(preParseCheck("x".repeat(10), { ...SQL_LIMITS, maxBytes: 5 }));
  assert.equal(preParseCheck("select 1;"), null);
});

test("parser errors never echo source text", () => {
  const secret = fakeSecretKey();
  const r = tryParse(`select '${secret}' from`);
  assert.equal(r.ok, false);
  assert.ok(!JSON.stringify(r).includes(secret));
  const s = tryScan("select 1");
  assert.equal(s.ok, true);
});

test("parseExpression wraps an expression in SELECT", () => {
  const r = parseExpression("auth.uid() = id");
  assert.equal(r.ok, true);
  assert.equal(parseExpression("((").ok, false);
});
