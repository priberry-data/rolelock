// Babel parser wrapper for edge functions (ARCHITECTURE A.5). TypeScript syntax without type checking.
// errorRecovery is OFF: any syntax error makes the file unparsed (a silently partial tree is never used).
// Errors become a code plus line:col; Babel's message (which can quote code) is dropped.
import { parse } from "@babel/parser";
import { preParseCheck } from "../sql/parse.mjs";

export const TS_LIMITS = Object.freeze({ maxBytes: 1024 * 1024, maxDepth: 300, maxTokens: 300000 });
export const CODE_EXTENSIONS = [".ts", ".tsx", ".js", ".mjs", ".jsx", ".mts"];

export function pluginsFor(path) {
  const ext = path.slice(path.lastIndexOf(".")).toLowerCase();
  if (ext === ".tsx") return ["typescript", "jsx"];
  if (ext === ".ts" || ext === ".mts" || ext === ".cts") return ["typescript"];
  return ["jsx"];
}

// { ok: true, ast } | { ok: false, code, line, col }
export function parseTs(path, text, limits = TS_LIMITS) {
  const pre = preParseCheck(text, limits);
  if (pre) return { ok: false, code: pre.code, line: pre.line, col: 1 };
  try {
    const ast = parse(text, { sourceType: "module", plugins: pluginsFor(path), errorRecovery: false, attachComment: false });
    if (ast.errors && ast.errors.length) {
      const e = ast.errors[0];
      return { ok: false, code: "syntax", line: e.loc?.line ?? 1, col: (e.loc?.column ?? 0) + 1 };
    }
    return { ok: true, ast };
  } catch (e) {
    if (e instanceof RangeError) return { ok: false, code: "too-deep", line: 1, col: 1 };
    return { ok: false, code: "syntax", line: e?.loc?.line ?? 1, col: (e?.loc?.column ?? 0) + 1 };
  }
}
