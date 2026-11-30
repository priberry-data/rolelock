// .launch-blockers-ignore (PRD §6, THREAT-MODEL SR-13), shared with Launch Blockers:
//   one finding id, then a written reason, per line. '#' starts a comment line.
// Only lines whose id starts with "rolelock:" are Rolelock's; other tools' lines are left alone.
// A line with no real reason is itself ignored (listed as a problem). Wildcards are refused.
// No regex runs on a whole line: lines are capped and split by hand.
import { ID_PATTERN } from "../core/ids.mjs";

const MAX_LINE = 1000;

// The ignore file's bytes -> { text } or { skip: "not-utf8" }. One decoder for every reader (walker, the Action's
// base-branch file and the pull request's own file), so they agree. UTF-8 (a leading BOM is dropped) and UTF-16 with
// a byte-order mark: Windows PowerShell 5.1 writes UTF-16LE with a BOM for `>` and Out-File, and Notepad offers it
// as "Unicode". Decoding is strict, and text with NUL characters (UTF-16 without a BOM) is refused, never read as
// nothing.
export function decodeIgnoreBytes(bytes) {
  const b = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes ?? []);
  let text;
  try {
    if (b[0] === 0xff && b[1] === 0xfe) text = new TextDecoder("utf-16le", { fatal: true }).decode(b.subarray(2));
    else if (b[0] === 0xfe && b[1] === 0xff) text = new TextDecoder("utf-16be", { fatal: true }).decode(b.subarray(2));
    else text = new TextDecoder("utf-8", { fatal: true }).decode(b);
  } catch {
    return { skip: "not-utf8" };
  }
  if (text.includes("\0")) return { skip: "not-utf8" };
  return { text };
}

export function parseIgnore(text) {
  const entries = [];
  const problems = [];
  if (typeof text !== "string" || !text) return { entries, problems };
  const lines = text.replace(/\r\n?/g, "\n").split("\n");
  lines.forEach((raw, i) => {
    const line = raw.trim();
    if (!line || line.startsWith("#")) return;
    if (!line.startsWith("rolelock:")) return;
    if (line.length > MAX_LINE) return problems.push({ line: i + 1, code: "line-too-long" });
    let cut = line.length;
    for (let j = 0; j < line.length; j++) if (line[j] === " " || line[j] === "\t") { cut = j; break; }
    const id = line.slice(0, cut);
    const reason = line.slice(cut).trim();
    if (id.includes("*") || id.includes("?") || id.endsWith(":")) return problems.push({ line: i + 1, code: "wildcard-refused" });
    if (!ID_PATTERN.test(id)) return problems.push({ line: i + 1, code: "unknown-id-format" });
    let meaningful = 0;
    for (const ch of reason) if (/[A-Za-z0-9]/.test(ch)) meaningful++;
    if (meaningful < 8) return problems.push({ line: i + 1, code: "no-reason", id });
    entries.push({ id, reason, line: i + 1 });
  });
  return { entries, problems };
}
