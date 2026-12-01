// libpg-query wrapper: the real Postgres 18 grammar compiled to WebAssembly (ARCHITECTURE A.2).
//
// - initParser({ wasm }) loads the parser once from what the caller supplies, and never reads the disk itself
//   (src/io/load.mjs reads the file for the CLI):
//   - bytes: their SHA-256 must equal WASM_SHA256 before they load;
//   - a precompiled WebAssembly.Module, for runtimes that forbid compiling WebAssembly from bytes (Cloudflare Workers
//     compile it when the code is uploaded). A module can't be hashed, so the build that bundles the .wasm file checks
//     it first with wasmMatchesPin(bytes) and stops if it doesn't match.
// - parseSqlFile() parses a whole file; if that fails it splits the file into statements with the parser's own
//   scanner, parses each, and records every statement that still fails. psql meta-commands are skipped and recorded.
// - Parser messages echo source text ("syntax error at or near ..."), so they never leave this file: every error
//   becomes a code plus file:line:col (THREAT-MODEL SR-03).
//
// Updating the parser: bump the exact version in package.json, run `npm install --ignore-scripts`, then
//   node -e "const c=require('node:crypto'),f=require('node:fs');console.log(c.createHash('sha256').update(f.readFileSync(require.resolve('libpg-query/wasm/libpg-query.wasm'))).digest('hex'))"
// and paste the result into WASM_SHA256 below. Cross-check it against `x-publish.wasmSha256` in the package's
// package.json and against the npm tarball's integrity before committing.
import * as pg from "libpg-query";
import { ByteText, sha256Hex } from "../util.mjs";

export const PARSER_VERSION = "libpg-query@18.2.4";
export const WASM_SHA256 = "355c489d8b0bf2bac28b48408f656e818852d7000e1e66a67503ad2bc7cc6062";

// The only module-scope state in src/core: the loaded parser. It holds no data from any scanned repo.
const PARSER = { ready: false, loading: null, failure: null };

export class ParserLoadError extends Error {
  constructor(code) {
    super(`parser could not be loaded (${code})`);
    this.code = code;
  }
}

// The build-time check: whether these bytes are the exact parser Rolelock pins.
export const wasmMatchesPin = (bytes, expectedSha256 = WASM_SHA256) => sha256Hex(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)) === expectedSha256;

const isModule = (w) => typeof WebAssembly !== "undefined" && w instanceof WebAssembly.Module;

// A precompiled module can't be hashed, so a hash passed with one would check nothing: that is refused, not ignored.
export async function initParser({ wasm, expectedSha256 } = {}) {
  if (expectedSha256 !== undefined && isModule(wasm)) throw new ParserLoadError("wasm-hash-uncheckable");
  expectedSha256 ??= WASM_SHA256;
  if (PARSER.ready) return;
  if (PARSER.loading) return PARSER.loading;
  if (!wasm) throw new ParserLoadError("wasm-missing");
  let source = wasm; // a precompiled module, checked when it was built (wasmMatchesPin)
  if (!isModule(wasm)) {
    source = wasm instanceof Uint8Array ? wasm : new Uint8Array(wasm);
    if (!wasmMatchesPin(source, expectedSha256)) throw new ParserLoadError("wasm-hash-mismatch");
  }
  PARSER.loading = pg
    .loadModule({ wasm: source })
    .then(() => {
      PARSER.ready = true;
    })
    .catch(() => {
      PARSER.loading = null;
      throw new ParserLoadError("wasm-load-failed");
    });
  return PARSER.loading;
}

export const parserReady = () => PARSER.ready;

function requireParser() {
  if (!PARSER.ready) throw new ParserLoadError("not-initialised");
}

// Map any parser failure to a code. The message is dropped on purpose.
function errorCode(e) {
  if (e instanceof RangeError) return "parser-crash";
  if (typeof WebAssembly !== "undefined" && e instanceof WebAssembly.RuntimeError) return "parser-crash";
  if (e && e.name === "SqlError") {
    // "memory exhausted" is Postgres's own stack guard; it is a depth problem, not a syntax one.
    return /memory exhausted/.test(String(e.message).slice(0, 40)) ? "too-deep" : "syntax";
  }
  return "parser-error";
}

function cursorOf(e) {
  const p = e?.sqlDetails?.cursorPosition;
  return Number.isInteger(p) && p > 0 ? p : 0;
}

// Safe wrappers used by the rest of the core. Each returns { ok, value } or { ok: false, code, cursor }.
export function tryParse(sql) {
  requireParser();
  try {
    return { ok: true, value: pg.parseSync(sql) };
  } catch (e) {
    return { ok: false, code: errorCode(e), cursor: cursorOf(e) };
  }
}

export function tryParsePlpgsql(sql) {
  requireParser();
  try {
    return { ok: true, value: pg.parsePlPgSQLSync(sql) };
  } catch (e) {
    return { ok: false, code: errorCode(e), cursor: cursorOf(e) };
  }
}

export function tryScan(sql) {
  requireParser();
  try {
    return { ok: true, value: pg.scanSync(sql).tokens };
  } catch (e) {
    // scan() can throw a JS SyntaxError whose message quotes source text: drop it.
    return { ok: false, code: e instanceof RangeError ? "parser-crash" : "scan-failed", cursor: 0 };
  }
}

// Parse one expression by wrapping it in SELECT. Returns the expression node or null.
export function parseExpression(text) {
  const r = tryParse(`SELECT ${text}`);
  if (!r.ok) return { ok: false, code: r.code };
  const sel = r.value.stmts?.[0]?.stmt?.SelectStmt;
  const val = sel?.targetList?.[0]?.ResTarget?.val;
  if (!val || r.value.stmts.length !== 1 || sel.targetList.length !== 1) return { ok: false, code: "not-an-expression" };
  return { ok: true, value: val };
}

// maxChunks caps how many statements one file is re-parsed as when it doesn't parse as a whole (THREAT-MODEL SR-04).
export const SQL_LIMITS = Object.freeze({ maxBytes: 4 * 1024 * 1024, maxDepth: 1000, maxTokens: 400000, maxChunks: 20000 });

// Cheap linear checks before the parser sees a file (ARCHITECTURE A.2). Bracket depth is counted on raw text,
// so brackets inside strings count too: conservative, and a real migration never comes near the cap.
export function preParseCheck(text, limits = SQL_LIMITS) {
  const bytes = Buffer.byteLength(text, "utf8");
  if (bytes > limits.maxBytes) return { code: "too-large", line: 1 };
  let depth = 0, tokens = 0, inWord = false, line = 1;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 10) line++;
    if (c === 40 || c === 91 || c === 123) {
      if (++depth > limits.maxDepth) return { code: "too-deep", line };
    } else if (c === 41 || c === 93 || c === 125) {
      if (depth > 0) depth--;
    }
    const space = c === 32 || c === 9 || c === 10 || c === 13;
    if (!space && !inWord && ++tokens > limits.maxTokens) return { code: "too-many-tokens", line };
    inWord = !space;
  }
  return null;
}

const kindOf = (stmt) => (stmt && typeof stmt === "object" ? Object.keys(stmt)[0] : "Unknown");

function pushStatements(out, stmts, base, chunkEnd) {
  for (const s of stmts ?? []) {
    const rel = s.stmt_location ?? 0;
    const start = out.bt.skipSpaceAndComments(base + rel, chunkEnd);
    const end = s.stmt_len ? base + rel + s.stmt_len : chunkEnd;
    const kind = kindOf(s.stmt);
    out.statements.push({
      index: out.statements.length,
      kind,
      base,
      node: s.stmt[kind],
      start,
      end,
      line: out.bt.lineOf(start),
      endLine: out.bt.lineOf(Math.max(start, end - 1)),
      text: out.bt.slice(start, end),
    });
  }
}

const isComment = (t) => t.tokenName === "SQL_COMMENT" || t.tokenName === "C_COMMENT";
const META_NAME = /^[a-z!?]{1,12}/;

// Parse one SQL file. Result:
//   { path, bt, statements: [{ index, kind, node, base, start, end, line, endLine, text }],
//   (node locations are byte offsets relative to `base`)
//     unparsed: [{ path, line, col, code, whole? }], meta: [{ path, line, command }], recovered: boolean }
export function parseSqlFile(path, text, limits = SQL_LIMITS) {
  const bt = new ByteText(text);
  const out = { path, bt, statements: [], unparsed: [], meta: [], recovered: false };
  // An empty file (what `supabase migration new` writes; older `supabase init` wrote an empty seed.sql), or one that
  // holds only a byte-order mark, has zero statements. libpg-query's scanner throws on "", so it never gets there
  // (Hunt round 1, H1-6).
  if (typeof text === "string" && text.replace(/^\uFEFF/, "") === "") return out;
  const pre = preParseCheck(text, limits);
  if (pre) {
    out.unparsed.push({ path, line: pre.line, col: 1, code: pre.code, whole: true });
    return out;
  }
  const whole = tryParse(text);
  if (whole.ok) {
    pushStatements(out, whole.value.stmts, 0, bt.length);
    return out;
  }
  if (whole.code === "parser-crash") {
    out.unparsed.push({ path, line: 1, col: 1, code: whole.code, whole: true });
    return out;
  }
  out.recovered = true;
  const scanned = tryScan(text);
  if (!scanned.ok) {
    out.unparsed.push({ path, line: 1, col: 1, code: scanned.code, whole: true });
    return out;
  }
  const tokens = scanned.value;
  const chunks = [];
  let chunkStart = -1;
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (isComment(t)) continue;
    if (chunkStart < 0) {
      if (t.text === ";") continue;
      if (t.text.startsWith("\\")) {
        // psql meta-command (\c, \set, \i ...): runs to the end of its line, not to a semicolon.
        let lineEnd = bt.buf.indexOf(10, t.start);
        if (lineEnd < 0) lineEnd = bt.length;
        const word = bt.slice(t.start + 1, Math.min(lineEnd, t.start + 14)).toLowerCase();
        out.meta.push({ path, line: bt.lineOf(t.start), command: (word.match(META_NAME) || ["?"])[0] });
        while (i + 1 < tokens.length && tokens[i + 1].start < lineEnd) i++;
        continue;
      }
      chunkStart = t.start;
    }
    if (t.text === ";") {
      chunks.push([chunkStart, t.end]);
      chunkStart = -1;
    }
  }
  if (chunkStart >= 0) chunks.push([chunkStart, bt.length]);
  // A file that fails to parse is re-parsed one statement at a time. Past the cap that costs too long, so the whole
  // file counts as unread instead (NOT CHECKED).
  if (chunks.length > (limits.maxChunks ?? SQL_LIMITS.maxChunks)) {
    out.unparsed.push({ path, line: 1, col: 1, code: "too-many-statements", whole: true });
    return out;
  }
  for (const [a, b] of chunks) {
    const sql = bt.slice(a, b);
    const r = tryParse(sql);
    if (r.ok) {
      pushStatements(out, r.value.stmts, a, b);
    } else {
      const cursorByte = r.cursor ? Buffer.byteLength(sql.slice(0, r.cursor - 1), "utf8") : 0;
      out.unparsed.push({ path, line: bt.lineOf(a + cursorByte), col: bt.colOf(a + cursorByte), code: r.code, statementLine: bt.lineOf(a) });
    }
  }
  return out;
}
