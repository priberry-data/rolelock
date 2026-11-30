// Small pure helpers shared by the core. No fs, no network, no module-scope mutable state.
import { createHash } from "node:crypto";

export const sha256Hex = (data) => createHash("sha256").update(data).digest("hex");

// Every structure keyed by a string from the scanned repo is a Map or one of these (THREAT-MODEL SR-35).
export const dict = () => Object.create(null);

// CRLF and a UTF-8 BOM must not change results (PRD §11). Lone CR is treated as a line break too.
export function normalizeText(text) {
  let t = String(text ?? "");
  if (t.charCodeAt(0) === 0xfeff) t = t.slice(1);
  if (t.indexOf("\r") !== -1) t = t.replace(/\r\n?/g, "\n");
  return t;
}

// Git for Windows (core.symlinks=false, its default) checks a symlink out as a small file whose whole text is the
// link's target. A symlinked index.ts -> handler.ts becomes the text "handler.ts", which still parses as code (the
// expression `handler.ts`). True when the (normalised) text is one short bare relative path: only path characters,
// at least one "." or "/", and no space, quote, bracket or line break, which real code always has (W-3).
export function looksLikeLinkTarget(text) {
  const t = text.endsWith("\n") ? text.slice(0, -1) : text; // one trailing line break (an editor may add it)
  return t.length > 0 && t.length <= 4096 && /^[\w.~@+%=,/-]+$/.test(t) && /[./]/.test(t);
}

// A placeholder in a spot where Rolelock reads no file (a dotted name such as lib.v2 under a supabase/ folder): the
// target may also hold spaces and letters outside ASCII ("../../shared libs/v2", 29 Nov 2026). One line, at most 4096
// bytes, no leading or trailing space, at least one "/", and only letters, digits, marks, spaces and _.~@+%=,()'&-/.
// No ":", "<", quote or brace, so a URL, a one-line HTML template or JSON is never one.
const WIDE_TARGET = /^[\p{L}\p{M}\p{N}_.~@+%=,()'& /-]+$/u;
export function looksLikeLinkTargetWide(text) {
  const t = text.endsWith("\n") ? text.slice(0, -1) : text;
  if (looksLikeLinkTarget(text)) return true;
  return t.length > 0 && Buffer.byteLength(t, "utf8") <= 4096 && t === t.trim() && t.includes("/") && WIDE_TARGET.test(t);
}
// One short line with no line break or NUL: what a symlink's target looks like as file text, in a spot where only a
// folder or a file Rolelock doesn't read could be.
export const oneLine = (t) => t.length > 0 && t.length <= 4096 && !/[\r\n\0]/.test(t);

// Strip control characters (C0 except tab/newline, DEL, C1), line/paragraph separators, bidi controls, zero-width
// and invisible format characters and Unicode tag characters ("ASCII smuggling": text an agent reads but a person
// doesn't see) from any repo-derived string before it is printed (THREAT-MODEL SR-07). Linear: one character class.
// eslint-disable-next-line no-control-regex
const UNSAFE_RANGES = [[0x00, 0x08], [0x0b, 0x1f], [0x7f, 0x9f], [0x61c, 0x61c], [0x180e, 0x180e], [0x200b, 0x200f], [0x2028, 0x2029], [0x202a, 0x202e], [0x2060, 0x2064], [0x2066, 0x2069], [0xfeff, 0xfeff], [0xe0000, 0xe007f]];
const esc = (c) => "\\u{" + c.toString(16) + "}";
const UNSAFE = new RegExp(`[${UNSAFE_RANGES.map(([a, b]) => (a === b ? esc(a) : `${esc(a)}-${esc(b)}`)).join("")}]`, "gu");
export const stripUnsafe = (s) => String(s ?? "").replace(UNSAFE, "?");
export function deepStrip(value) {
  if (typeof value === "string") return stripUnsafe(value);
  if (Array.isArray(value)) return value.map(deepStrip);
  if (value && typeof value === "object") {
    const out = {};
    for (const k of Object.keys(value)) out[stripUnsafe(k)] = deepStrip(value[k]);
    return out;
  }
  return value;
}

// Bidi controls hide code from a human reader ("Trojan Source"). A plain loop, so it is linear on any input.
// Also hidden: zero-width space, word joiner and invisible operators, Mongolian vowel separator, a byte-order mark
// inside a file, and Unicode tag characters. Not flagged (deliberately): zero-width joiner and non-joiner (U+200C,
// U+200D), which Persian and Indic text and emoji sequences need, and tag characters right after the black flag
// U+1F3F4 (the England / Scotland / Wales flag emoji). Output strips all of them either way.
const BIDI = new Set([0x061c, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069]);
const INVISIBLE = new Set([0x180e, 0x200b, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xfeff]);
const BLACK_FLAG = 0x1f3f4;
const isTag = (cp) => cp >= 0xe0000 && cp <= 0xe007f;
export function findBidi(text) {
  let line = 1;
  let inFlag = false; // inside a flag emoji's tag sequence
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 10) {
      line++;
      inFlag = false;
      continue;
    }
    if (c < 0x61c) {
      inFlag = false;
      continue;
    }
    if (BIDI.has(c) || INVISIBLE.has(c)) return line;
    if (c >= 0xd800 && c <= 0xdbff) {
      const cp = text.codePointAt(i);
      i++; // the low surrogate
      if (cp === BLACK_FLAG) inFlag = true;
      else if (isTag(cp)) {
        if (!inFlag) return line;
        if (cp === 0xe007f) inFlag = false; // CANCEL TAG ends the sequence
      } else inFlag = false;
      continue;
    }
    inFlag = false;
  }
  return 0;
}

// Mixed-script identifier: Latin letters mixed with a confusable script in one name (homoglyph trick).
// Only ever run on bounded identifiers (callers cap the length first), never on whole files.
const CONFUSABLE = /[\p{Script=Cyrillic}\p{Script=Greek}\p{Script=Armenian}\p{Script=Cherokee}]/u;
const LATIN = /[A-Za-z\p{Script=Latin}]/u;
export function isMixedScript(name) {
  const s = String(name ?? "");
  if (s.length > 256) return false;
  let ascii = true;
  for (let i = 0; i < s.length; i++) if (s.charCodeAt(i) > 127) { ascii = false; break; }
  if (ascii) return false;
  return LATIN.test(s) && CONFUSABLE.test(s);
}

// Byte-order compare, the same on every OS (never localeCompare; PRD §11).
export function compareBytes(a, b) {
  return Buffer.compare(Buffer.from(String(a), "utf8"), Buffer.from(String(b), "utf8"));
}

// libpg-query reports byte offsets into the UTF-8 text. This maps them to lines and slices text by bytes.
export class ByteText {
  constructor(text) {
    this.text = text;
    this.buf = Buffer.from(text, "utf8");
    const starts = [0];
    for (let i = 0; i < this.buf.length; i++) if (this.buf[i] === 10) starts.push(i + 1);
    this.lineStarts = starts;
  }
  get length() {
    return this.buf.length;
  }
  lineOf(byteOffset) {
    const s = this.lineStarts;
    let lo = 0, hi = s.length - 1;
    const off = Math.max(0, Math.min(byteOffset | 0, this.buf.length));
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (s[mid] <= off) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  }
  colOf(byteOffset) {
    const line = this.lineOf(byteOffset);
    return Math.max(0, (byteOffset | 0) - this.lineStarts[line - 1]) + 1;
  }
  slice(start, end) {
    return this.buf.subarray(Math.max(0, start), Math.min(this.buf.length, end ?? this.buf.length)).toString("utf8");
  }
  // First byte at or after `from` that is not whitespace or inside a SQL comment.
  skipSpaceAndComments(from, to = this.buf.length) {
    const b = this.buf;
    let i = from;
    while (i < to) {
      const c = b[i];
      if (c === 32 || c === 9 || c === 10 || c === 13 || c === 12) { i++; continue; }
      if (c === 45 && b[i + 1] === 45) { while (i < to && b[i] !== 10) i++; continue; }
      if (c === 47 && b[i + 1] === 42) {
        let depth = 1;
        i += 2;
        while (i < to && depth > 0) {
          if (b[i] === 47 && b[i + 1] === 42) { depth++; i += 2; }
          else if (b[i] === 42 && b[i + 1] === 47) { depth--; i += 2; }
          else i++;
        }
        continue;
      }
      break;
    }
    return i;
  }
}

export const where = (file, line) => (file ? `${file}${line ? `:${line}` : ""}` : null);

export function uniqBy(items, key) {
  const seen = new Set();
  const out = [];
  for (const it of items) {
    const k = key(it);
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(it);
  }
  return out;
}

export const SEVERITIES = ["low", "medium", "high", "critical"];
export const CONFIDENCES = ["possible", "likely", "confirmed"];
export const sevRank = (s) => SEVERITIES.indexOf(s);
export const confRank = (c) => CONFIDENCES.indexOf(c);

// Copy rule output into plain data: primitives, arrays and plain objects only, bounded depth, no syntax-tree nodes.
const DROP_KEYS = new Set(["node", "env", "ast", "loc", "start", "end", "tokens", "using", "withCheck", "query", "body"]);
export function plain(value, depth = 0) {
  if (value == null || typeof value === "string" || typeof value === "number" || typeof value === "boolean") return value;
  if (depth > 5) return null;
  if (Array.isArray(value)) return value.slice(0, 200).map((v) => plain(v, depth + 1));
  if (value instanceof Map) return [...value.entries()].slice(0, 200).map(([k, v]) => [String(k), plain(v, depth + 1)]);
  if (value instanceof Set) return [...value].slice(0, 200).map((v) => plain(v, depth + 1));
  if (typeof value === "object") {
    if (typeof value.type === "string" && "loc" in value) return null; // a Babel node
    const out = {};
    for (const k of Object.keys(value).slice(0, 50)) if (!DROP_KEYS.has(k)) out[k] = plain(value[k], depth + 1);
    return out;
  }
  return null;
}
