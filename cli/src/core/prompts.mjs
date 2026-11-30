// Fix prompt helper (PRD §5, THREAT-MODEL SR-08, SR-09, SR-23). The prompt TEXT belongs to each rule; this file only
// fills templates safely.
//
//   fillPrompt(template, vars, { version, dir })
//     template: plain text with {{name}} placeholders. {{rerun}} is filled automatically with
//       "npx rolelock@<version> <dir>" (run from outside the project).
//     vars: { name: value }. A value is put through the name allowlist unless it is wrapped with phrase(), which
//       accepts only text the rule itself wrote (fixed wording such as a write-path description), never repo text.
//   Names that fail the allowlist become "an unusual name at <file:line>" (or "an unusual name").
//   Unknown or missing placeholders throw: that is a rule bug and tests catch it.
//
// Prompts carry no code, comments, snippets or URLs other than the allowlisted docs links.
export const NAME_ALLOWLIST = /^[A-Za-z_][A-Za-z0-9_$]{0,62}$/;
const PATH_SAFE = /^[A-Za-z0-9_./@+-]{1,200}$/;
const PLACEHOLDER = /\{\{([a-zA-Z][a-zA-Z0-9_]{0,40})\}\}/g;
export const ALLOWED_URLS = ["https://supabase.com/docs/guides/database/postgres/column-level-security", "https://supabase.com/docs/guides/functions/auth"];

const PHRASE = Symbol("rolelock.phrase");
// Mark rule-authored text (never repo text) so it is inserted as is. Control characters are still removed.
export const phrase = (text) => ({ [PHRASE]: true, text: String(text) });

export function safeName(name, at = null) {
  const s = String(name ?? "");
  if (NAME_ALLOWLIST.test(s)) return s;
  const where = at ? safePath(at, null) : null;
  return where ? `an unusual name at ${where}` : "an unusual name";
}

// file or file:line. Returns the fallback when the path has characters outside the safe set.
export function safePath(p, fallback = "a file with an unusual name") {
  const s = String(p ?? "");
  const colon = s.lastIndexOf(":");
  const file = colon > 0 && /^[0-9]{1,7}$/.test(s.slice(colon + 1)) ? s.slice(0, colon) : s;
  const line = file === s ? "" : s.slice(colon);
  return PATH_SAFE.test(file) && !file.split("/").includes("..") ? `${file}${line}` : fallback;
}

// a.b.c where every part passes the name allowlist (e.g. public.profiles.role)
export function safeQualified(parts, at = null) {
  const list = Array.isArray(parts) ? parts : String(parts).split(".");
  return list.every((p) => NAME_ALLOWLIST.test(String(p))) ? list.join(".") : safeName(null, at);
}

export function rerunCommand(version, dir) {
  const d = dir ? safePath(dir, "<your project folder>") : "<your project folder>";
  return `npx rolelock@${version} ${d}`;
}

const strip = (s) => String(s).replace(/[\u0000-\u001f\u007f-\u009f]/g, " ");

export function fillPrompt(template, vars = {}, { version, dir } = {}) {
  if (!version) throw new Error("fillPrompt needs the engine version");
  const seen = new Set();
  const text = String(template).replace(PLACEHOLDER, (_, key) => {
    seen.add(key);
    if (key === "rerun") return rerunCommand(version, dir);
    if (!Object.hasOwn(vars, key)) throw new Error(`prompt placeholder {{${key}}} has no value`);
    const v = vars[key];
    if (v && typeof v === "object" && v[PHRASE]) return strip(v.text);
    if (Array.isArray(v)) return v.map((x) => safeName(x)).join(", ");
    return safeName(v);
  });
  for (const k of Object.keys(vars)) if (!seen.has(k)) throw new Error(`prompt value "${k}" is not used by the template`);
  if (text.includes("{{")) throw new Error("prompt template has a malformed placeholder");
  return text;
}

// Problems a template must never have (used by tests over every rule's templates; THREAT-MODEL L2).
export function lintPrompt(text) {
  const problems = [];
  const t = String(text);
  const lower = t.toLowerCase();
  if (t.includes("![")) problems.push("image-markdown");
  for (const m of t.matchAll(/https?:\/\/[^\s)`'"]{1,300}/g)) if (!ALLOWED_URLS.includes(m[0].replace(/[.,;]$/, ""))) problems.push("url-not-allowlisted");
  if (/(disable|turn off|switch off)\s+(row level security|rls)\b/.test(lower) && !/(don't|do not|never)\s+(disable|turn|switch)/.test(lower)) problems.push("advises-disabling-rls");
  if (/verify_jwt\s*=\s*false/.test(lower) && !lower.includes("auth: 'user'")) problems.push("advises-verify-jwt-off");
  if (/(secret|service[_ -]role) key (in|into|to) (the )?(client|browser|frontend)/.test(lower) && !/(never|don't|do not)/.test(lower)) problems.push("advises-secret-key-in-client");
  if (/npx rolelock(?!@)/.test(t)) problems.push("unpinned-rerun");
  return problems;
}
