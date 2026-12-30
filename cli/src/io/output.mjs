// Outputs: human text, JSON (--json) and SARIF 2.1.0 (--sarif). Every repo-derived string is stripped of control
// and bidi characters first (THREAT-MODEL SR-07). Outputs carry names and file:line, never code or secret values.
import { deepStrip } from "../core/util.mjs";

const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
const MAX_PROMPTS = 10;
const MAX_FIELDS = 8;
const MAX_IDS = 3;

// One secret-key call can take many request values, and each is a finding with an id of its own. They share one cause
// and one fix, so the report prints the call once and names the other values (25 Dec 2026: a real app had 321 entries
// for one line). Only entries that say the same thing apart from the value are joined; --json and SARIF list each one.
// Check B's columns stay separate: each column needs its own fix.
function byPlace(findings) {
  const groups = new Map();
  for (const f of findings) {
    const key = f.check === "c" && f.where ? JSON.stringify([f.shape, f.where, f.title, f.severity, f.confidence, f.caller, f.gaps, f.assumptions, f.fix, f.project, f.folder, f.seenIn]) : f.id;
    if (groups.has(key)) groups.get(key).push(f);
    else groups.set(key, [f]);
  }
  return [...groups.values()];
}

const firstFew = (items, max) => `${items.slice(0, max).join(", ")}${items.length > max ? ` and ${items.length - max} more (see --json)` : ""}`;
// Why .launch-blockers-ignore wasn't read (the walker's skip reasons).
const IGNORE_FILE_WHY = {
  "not-utf8": "it isn't UTF-8 (or UTF-16 with a byte-order mark) text. Save it as UTF-8",
  symlink: "it is a symlink, which Rolelock never follows",
  "too-large": "it is larger than Rolelock reads",
  "not-regular-file": "it isn't a regular file",
  "open-failed": "it couldn't be opened",
};

export const NC_TEXT = {
  "no-project": "No Supabase project found here",
  "folder-unreadable": "The folder couldn't be opened",
  "statement-unparsed": "A migration statement couldn't be read",
  "file-unparsed": "A file couldn't be read",
  "unknown-effect": "A statement whose effect couldn't be read (DO block, EXECUTE or an unsupported statement)",
  "function-body-unread": "A database function body couldn't be read",
  "psql-include": "A psql \\i include pulls in another file",
  "mixed-script": "A name mixes Latin with look-alike letters from another alphabet",
  "hidden-text": "Invisible characters (bidirectional-text controls, zero-width or tag characters)",
  "edge-function-unparsed": "An edge function file couldn't be parsed",
  "edge-function-partial": "An edge function that uses a secret or unknown key was only partly read",
  "config-unreadable": "The Supabase config couldn't be read",
  "file-skipped": "A file wasn't opened (symlink, a symlink checked out as a plain file, special file, too large or not UTF-8)",
  "path-case-variant": "A Supabase file or folder name has the wrong letter case. On Windows and macOS the Supabase CLI may still use it, on Linux it won't; rename it to the name Supabase uses",
  "migration-order-ambiguous": "Migration names have prefixes of different widths (such as 9_ and 10_), so the order they ran in can't be known from the files",
  "migration-init-skipped": "The first migration is an old init file (a 14-digit timestamp then _init.sql), which the Supabase CLI may skip, so whether it ran can't be known from the files",
  "function-folder-without-entry": "A folder under supabase/functions has no index file and no configured entrypoint, so which file the Supabase CLI deploys from it can't be known",
  "custom-sql-paths": "The Supabase config moves seed or schema files (sql_paths or schema_paths), which Rolelock doesn't follow yet",
  caps: "The project is bigger than one check reads",
  "parser-unavailable": "The Postgres parser couldn't be loaded",
  "internal-error": "Rolelock hit an internal error",
  "rule-error": "A check failed to run",
  "rule-partial": "A check couldn't read part of what it needed",
  "check-not-built": "This check isn't built yet",
  "rule-bad-candidate": "A check returned something unexpected",
  // The SQL ledger (ROOT-CAUSE 3.1-3.3, 30 Nov 2026).
  "migration-name-unclear": "The Supabase CLI skips a migration with a dash after its timestamp, so whether this one ran on your database can't be known from the files, and it wasn't read",
  "migrations-not-applied": "No file in the migrations folder has a name the Supabase CLI applies, so the database's real SQL wasn't read",
  "user-writable-column": "Users can set this role, plan, credit or approval column themselves, and nothing in supabase/ gates on it",
  "privileged-write-value-unproven": "A function or trigger writes a role, money or approval column with a value Rolelock couldn't prove",
  "call-edge-unfollowed": "A call into a function that writes a role, money or approval column couldn't be followed",
  "touch-not-dispositioned": "A privileged place (a role, money or approval write, or a secret-key call in an edge function) wasn't decided by any check",
};

const NO_TABLE = "no migration creates this table before this line. If it was made in the Supabase dashboard, its rules aren't in your files: check them there. If another migration creates it, that one has to run first";
// Fix hints for reading limits (Hunt round 2: H2-7, H2-10, H2-11, H2-16; Hunt round 3), shown after the reason.
export const PARTIAL_HINT = {
  "client-not-followed": "pass the database client to the function that uses it as a plain argument, or create it in that function",
  "token-checked-by-unmodelled-call": "verify the token with supabase.auth.getUser(token), getClaims or jose's jwtVerify so Rolelock can see it",
  "this-value-not-followed": "pass the value as an argument instead of reading it from `this`",
  "json-module-unparsed": "make the imported JSON file valid JSON",
  // Hunt round 3 (29 Nov 2026).
  "view-base-unresolved": "make sure the migrations create every view and table the view reads from, with plain column references",
  "columns-unknown": "list the columns in CREATE TABLE ... AS (or create the table with CREATE TABLE and copy the rows with INSERT ... SELECT)",
  "trigger-sets-column": "set the column in the trigger from a plain value (a column of NEW or OLD, a literal or auth.uid()) so Rolelock can follow it",
  "loop-target-unreadable": "loop into named variables or a record",
  "postgres-call-not-read": "run the SQL with sql`...`, sql.unsafe, client.query or queryObject directly, so Rolelock can read it",
  "remote-helper-client": "create the client with createClient from @supabase/supabase-js in this function, so Rolelock can see which key it holds",
  "entrypoint-in-ignored-config": "the Supabase CLI ignores config.toml when config.json exists; set the entrypoint in config.json and delete it from config.toml",
  "import-map-in-ignored-config": "the Supabase CLI ignores config.toml when config.json exists; set import_map in config.json and delete it from config.toml",
  "import-map-ambiguous": "keep one import map per function (the deno.json next to its entry file) and remove the alias from the other maps, or make them agree",
  "import-map-deploy-flag": "point --import-map at a file inside supabase/ with a plain relative path, or drop the flag and use the function's own deno.json",
  // No migration creates the table before this statement: most often it was made in the Supabase dashboard (30 Dec 2026).
  "policy-on-unknown-relation": NO_TABLE, "alter-unknown-relation": NO_TABLE, "trigger-on-unknown-relation": NO_TABLE, "grant-on-unknown-relation": NO_TABLE,
  // Hunt round 4 (29 Nov 2026).
  "relation-unresolved": "write the table name with its schema (public.profiles) or set search_path on the function, so Rolelock knows which table it writes",
  "edge-write-table-unknown": "scan the folder whose migrations create this table (or keep the migrations and functions in one supabase/ folder)",
  "secret-key-request-unclassified": "call the Supabase API through supabase-js, or build the request URL from SUPABASE_URL plus a plain path such as /rest/v1/<table>",
  "storage-call-not-read": "use the documented storage calls (storage.from(bucket) and the bucket methods) on a client Rolelock can see",
  // The SQL ledger (30 Nov 2026).
  "dynamic-sql": "replace EXECUTE with plain SQL (for a function, making it caller-rights with security invoker also works)",
  "body-too-large": "split the function into smaller functions",
  "owner-is-api-role": "give the object back to postgres (ALTER ... OWNER TO postgres); an owner skips row level security and can grant itself anything",
  "relation-change-on-privileged-table": "don't attach or inherit tables that hold role, money or approval columns, or make sure both tables are created with the same columns and policies in the migrations",
  overload: "give the function one signature (drop the other overloads) or cast every argument so only one matches",
  recursion: "remove the recursive call, or set the column from a plain value outside the recursion",
  depth: "call the function that writes the column more directly (fewer than 16 nested calls)",
  arguments: "call the function with arguments that match its signature (names and count)",
  variadic: "replace the VARIADIC parameter with plain parameters",
  budget: "split the project into smaller scans, or reduce the number of nested function calls",
  // The edge-function ledger (30 Nov 2026).
  "sink-value-unproven": "the id at this secret-key call comes from a value Rolelock can't prove; compare it with the caller's id (user.id) first and return 403 when they differ, or take it from the caller, a constant or a row you looked up by the caller",
  "db-call-shape-unfollowed": "create the client in the function (or pass it as a plain argument) and call it directly; don't keep it in a Map, WeakRef or array, or call its methods through bind, call or apply",
  "privileged-escape": "pass the secret key only as createClient's second argument (and the database URL only to postgres or pg), never in custom headers, options or another library",
  "check-c-error": "rerun with --json and report the error",
  // Ledger follow-up (30 Nov 2026).
  "deploy-script-unread": "write the deploy command (supabase functions deploy ...) in package.json, a Makefile, a justfile or the workflow itself, so Rolelock can read which import map it passes",
};
// One fix hint per cause, used when the detail has no hint of its own (30 Nov 2026: every NOT CHECKED line carries a
// location and a fix hint).
export const CAUSE_HINT = {
  "no-project": "run Rolelock in the folder that holds supabase/ (or pass that folder)",
  "folder-unreadable": "check the folder exists and that you can read it",
  "statement-unparsed": "make the statement valid Postgres SQL (supabase db reset shows the error)",
  "file-unparsed": "make the file valid Postgres SQL (supabase db reset shows the error)",
  "unknown-effect": "replace the statement with plain CREATE, ALTER, GRANT and REVOKE statements Rolelock can read",
  "function-body-unread": "write the function in SQL or PL/pgSQL without EXECUTE, so Rolelock can read every statement",
  "psql-include": "paste the included file's SQL into the migration instead of \\i",
  "mixed-script": "rename it with plain Latin letters",
  "hidden-text": "remove the invisible characters from the file",
  "edge-function-unparsed": "make the file valid TypeScript or JavaScript (deno check shows the error)",
  "edge-function-partial": "write the secret-key calls plainly in the function, with the client created there",
  "config-unreadable": "make supabase/config.toml valid TOML",
  "file-skipped": "replace the symlink or special file with the real file, or make it UTF-8 text",
  "path-case-variant": "rename it to the exact name Supabase uses",
  "migration-order-ambiguous": "give every migration a 14-digit timestamp prefix",
  "migration-init-skipped": "rename the init migration with a normal timestamp, or check supabase migration list",
  "function-folder-without-entry": "add an index.ts or set the entrypoint in config.toml",
  "custom-sql-paths": "keep seed and schema SQL in the default places, or scan with those files moved there",
  caps: "scan a smaller folder, or split the project",
  "parser-unavailable": "reinstall Rolelock (npm install) so the Postgres parser is present",
  "internal-error": "rerun with --json and report the error",
  "rule-error": "rerun with --json and report the error",
  "rule-partial": "write the part named here plainly so Rolelock can follow it",
  "check-not-built": "check this by hand until Rolelock ships it",
  "rule-bad-candidate": "rerun with --json and report the error",
  "migration-name-unclear": "if it ran, change the dash after the timestamp to an underscore; if it didn't, move it out of the migrations folder",
  "migrations-not-applied": "name the files <timestamp>_<name>.sql, or run supabase db pull to get your live database's SQL",
  "user-writable-column": "look for code in your app that trusts it (to show paid features or admin pages, say). If any does, let only your server set it",
  "privileged-write-value-unproven": "set the column from a plain value (a literal, auth.uid(), the column itself, now() or a row of a table API callers can't write), or add a check that only an admin can reach this write",
  "call-edge-unfollowed": "call the function plainly, with one signature and arguments matching it",
  "touch-not-dispositioned": "rerun with --json and report it; Rolelock found this write but no check decided it",
};
// The causes whose detail can carry one of the hints above.
const HINTED_CAUSES = new Set(["edge-function-partial", "rule-partial", "function-body-unread", "unknown-effect", "call-edge-unfollowed"]);
// The fix hint for one NOT CHECKED entry: the detail's own hint when it has one, else the cause's.
export function hintFor(n) {
  const d = String(n?.detail ?? "");
  if (HINTED_CAUSES.has(n?.cause)) {
    for (const key of [d, d.split(" ")[0], d.slice(d.lastIndexOf(": ") + 2)]) if (key && Object.hasOwn(PARTIAL_HINT, key)) return PARTIAL_HINT[key];
  }
  return Object.hasOwn(CAUSE_HINT, n?.cause) ? CAUSE_HINT[n.cause] : null;
}

// The review list (decision 27, round 11): every privileged place Rolelock read, with what it found there.
export const TOUCH_TEXT = {
  "privileged-write": "SQL writes a role, money or approval column",
  "privileged-call": "a call into SQL that writes such a column",
  "privileged-trigger": "a trigger whose function writes such a column",
  "relation-change": "a table with such a column is attached, inherited or given a new owner",
  "secret-key-call": "an edge function call with the secret key",
  "secret-key-handoff": "the secret key handed to other code",
  "database-call": "a database call whose key Rolelock couldn't tell",
  "secret-key-function": "an edge function that holds the secret key",
  "privileged-column": "a privileged column users may reach",
  review: "a value Rolelock read but couldn't prove",
};
// The fix hint for one review-list row (an unproven place): its reason's hint, else its cause's.
export function touchHint(t) {
  const d = String(t?.disposition ?? "");
  const cause = d.startsWith("unproven:") ? d.slice(9) : String(t?.cause ?? "");
  if (Object.hasOwn(PARTIAL_HINT, cause)) return PARTIAL_HINT[cause];
  return hintFor({ cause, detail: t?.reason ?? "" });
}
// What each proof means, in plain words (round 12). A disposition like cleared:caller-identity+literal reads
// "no hole found: the row is the caller's own, and the value is a fixed one". A proof not listed reads as its words.
export const PROOF_TEXT = {
  literal: "the value is a fixed one",
  "caller-identity": "the row is the caller's own",
  "caller-id": "the row is the caller's own",
  "own-column": "the row is the caller's own",
  "owner-filter": "the query is limited to the caller's rows",
  revoke: "users' write access is revoked",
  "column-grant": "users may write other columns only",
  rls: "row level security allows no such write",
  policy: "a policy blocks it",
  pin: "a policy pins the value",
  trigger: "a guard trigger blocks it",
  guarded: "a guard blocks it",
  "trigger-read": "a trigger only reads it",
  "no-request-value": "no value from the request reaches it",
  "lookup-by-constant": "the row is picked by a fixed value",
  "proven-lookup": "the row is picked by a lookup Rolelock followed",
  "no-secret-key-call": "no call on the secret-key client was found",
  null: "the value is empty (null)",
  arithmetic: "the value is computed from fixed numbers",
  default: "the column keeps its default",
  unreachable: "users can't call it",
  "invoker-rights": "it runs with the caller's rights",
  "shared-secret": "the caller must send a shared secret",
  "role-check": "an admin check runs first",
  "verified-event": "the value comes from a signed webhook event",
  "signup-baseline": "every account gets this value at sign-up",
};
export const proofText = (k) => String(k ?? "").split("+").filter(Boolean).map((a) => (Object.hasOwn(PROOF_TEXT, a) ? PROOF_TEXT[a] : a.replace(/[-_]+/g, " "))).join(", and ");
export function dispositionText(t) {
  const d = String(t?.disposition ?? "");
  if (d === "finding") return "a finding (listed above)";
  if (d === "not-decided") return "no check decided it";
  const [cls, ...rest] = d.split(":");
  const k = rest.join(":");
  if (cls === "cleared") return `no hole found: ${proofText(k)}`;
  if (cls === "unproven") return `read, but Rolelock couldn't prove it (${k}${t.reason ? `: ${t.reason}` : ""})`;
  if (cls === "unread") return `couldn't be read (${k})`;
  return d;
}
// Who may call the function a write sits in: the first thing to look at (25 Dec 2026).
const callableText = (t) => t.callable?.function ? `. ${t.callable.by === "anyone" ? "Anyone, signed in or not," : "Any signed-in user"} can call ${t.callable.function}(); check who it lets through. Fix` : "";
const touchLine = (t) => t.disposition === "unproven:user-writable-column" ? `${t.location ?? "(no file)"}  ${t.reason ?? t.detail ?? "a column"}: users can set it themselves, and nothing in supabase/ gates on it` : `${t.location ?? "(no file)"}  ${TOUCH_TEXT[t.kind] ?? t.kind}${t.detail ? ` (${t.detail})` : ""}: ${dispositionText(t)}${callableText(t)}${(t.more ?? []).length ? `; also ${t.more.map((m) => `${m.cause}${m.reason ? ` [${m.reason}]` : ""}`).join(", ")}` : ""}`;
const MAX_TOUCH_TEXT = 30;

export function toJson(result) {
  return JSON.stringify(deepStrip(result), null, 2);
}

export function render(result, { color = false } = {}) {
  const r = deepStrip(result);
  const c = (code, s) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
  const head = { BLOCKED: c("1;31", r.headline), "NOT CHECKED": c("1;33", r.headline), FINDINGS: c("1;33", r.headline), "NOTHING FOUND": c("1;36", r.headline), CLEAR: c("1;32", r.headline) }[r.verdict] ?? r.headline;
  const L = [`rolelock ${r.version} · ${head}`, ""];
  // Said first, because the verdict above is about Rolelock's own two checks only.
  if (r.openTables?.length) {
    const n = r.openTableCount ?? r.openTables.length;
    const names = r.openTables.slice(0, 5).map((t) => t.table).join(", ");
    L.push(`Also seen, and not part of the result above: ${plural(n, "table")} with Row Level Security off (${names}${n > 5 ? `, and ${n - 5} more in --json` : ""}).`);
    L.push(`Anyone with your app's public key can probably read ${n === 1 ? "it" : "them"}. Rolelock doesn't check for open tables. This does: npx launch-blockers check`, "");
  }
  const list = (all) => {
    if (!all.length) return;
    const fs = byPlace(all);
    L.push(`${plural(all.length, "finding")}${fs.length < all.length ? ` in ${plural(fs.length, "place")}` : ""}:`);
    fs.forEach((same, i) => {
      const f = same[0];
      L.push("", `${i + 1}. ${f.title}  [${f.severity}, ${f.confidence}]`);
      if (f.where) L.push(`   ${f.where}`);
      if (f.folder && f.folder !== "migrations") L.push(`   Seen in: ${f.seenIn.join(", ")}`);
      if (f.why) L.push(`   ${f.why}`);
      if (f.caller?.who) L.push(`   Who can call it: ${f.caller.who}${f.caller.why ? ` (${f.caller.why})` : ""}`);
      if (same.length > 1) {
        const others = [...new Set(same.slice(1).map((x) => x.field ?? "a value with no name"))];
        L.push(`   The same goes for ${plural(same.length - 1, "more request value")} at this line, such as ${others.slice(0, MAX_FIELDS).join(", ")}${same.length - 1 > MAX_FIELDS ? " (all in --json)" : ""}.`);
      }
      for (const g of f.gaps ?? []) L.push(`   Gap: ${g}`);
      for (const a of f.assumptions ?? []) L.push(`   Assumes: ${a}`);
      if (i < MAX_PROMPTS && f.prompt) L.push("   Fix prompt for your coding agent:", `   ${c("2", f.prompt)}`);
      L.push(same.length > 1 ? `   ids: ${firstFew(same.map((x) => x.id), MAX_IDS)}` : `   id: ${f.id}`);
    });
    if (fs.length > MAX_PROMPTS) L.push("", `Fix prompts for the other ${fs.length - MAX_PROMPTS} are in --json.`);
    L.push("");
  };
  list(r.findings);
  if (r.notChecked.length) {
    L.push("Not checked (part of the project couldn't be read):");
    for (const n of r.notChecked.slice(0, 30)) {
      const at = n.file ? ` at ${n.file}${n.line ? `:${n.line}` : ""}` : "";
      const h = hintFor(n);
      const hint = h ? `: ${h}` : "";
      L.push(`  - ${NC_TEXT[n.cause] ?? n.cause}${n.name ? ` (${n.name})` : ""}${at}${n.detail && n.cause !== "no-project" ? ` [${n.detail}]` : ""}${hint}`);
    }
    if (r.notChecked.length > 30) L.push(`  ...and ${r.notChecked.length - 30} more (see --json).`);
    L.push("");
  }
  const tps = r.touchPoints ?? [];
  const tpn = r.touchPointCount ?? tps.length;
  if (tpn > 0) {
    // NOTHING FOUND: "we found no hole here; we can't prove there is none". Under any other verdict the same list is
    // the coverage report.
    L.push(r.verdict === "NOTHING FOUND" ? `Nothing found in ${plural(tpn, "place")} that could have a hole. We found no hole here; we can't prove there is none, so review them:` : `${plural(tpn, "place")} that could have a hole (review list):`);
    for (const t of tps.slice(0, MAX_TOUCH_TEXT)) {
      // An unproven place, or a finding's place where Rolelock also hit a reading limit: the fix hint follows.
      const h = t.disposition.startsWith("unproven:") || (t.disposition === "finding" && t.cause) ? touchHint(t) : null;
      L.push(`  - ${touchLine(t)}${t.disposition === "finding" && t.cause ? ` (also: ${t.cause})` : ""}${h ? `: ${h}` : ""}`);
    }
    if (tpn > Math.min(tps.length, MAX_TOUCH_TEXT)) L.push(`  ...and ${tpn - Math.min(tps.length, MAX_TOUCH_TEXT)} more (see --json).`);
    L.push("");
  }
  if (r.ignored.length) {
    L.push("Ignored by you in .launch-blockers-ignore (still listed):");
    for (const f of r.ignored) L.push(`  - ${f.title} (${f.id}): ${f.reason}`);
    L.push("");
  }
  for (const p of r.ignoreProblems ?? []) {
    if (p.code === "ignore-file-unreadable") L.push(`The ignore file .launch-blockers-ignore was not used, so none of its lines apply: ${IGNORE_FILE_WHY[p.detail] ?? "it couldn't be read"}.`);
    else L.push(`Ignore file line ${p.line} was not used: ${p.code === "no-reason" ? "it has no written reason" : p.code === "wildcard-refused" ? "wildcards are not allowed" : p.code}.`);
  }
  if (r.ignoreProblems?.length) L.push("");
  if (r.verdict === "CLEAR" || r.verdict === "FINDINGS" || r.verdict === "NOTHING FOUND") {
    if (r.clearedBy.length) {
      L.push("Guards, revokes and pins this result depends on:");
      // One line per distinct guard: the same revoke or filter can clear several places.
      const gl = [...new Set(r.clearedBy.map((g) => `  - ${g.kind ?? "guard"} ${g.name ?? ""}${g.where ? ` (${g.where})` : ""}`))];
      for (const g of gl.slice(0, 30)) L.push(g);
      if (gl.length > 30) L.push(`  ...and ${gl.length - 30} more (see --json).`);
      L.push("");
    }
    if (r.read.notApplied.length) L.push(`Not applied by the Supabase CLI (names don't match <timestamp>_<name>.sql): ${r.read.notApplied.slice(0, 10).join(", ")}`, "");
    L.push("Not checked by any file scan:");
    for (const n of r.notVisible) L.push(`  - ${n}`);
    L.push("");
  }
  if (r.assumptions?.length) {
    L.push("Assumptions:");
    for (const a of r.assumptions) L.push(`  - ${a}`);
    L.push("");
  }
  if (r.findings.length) L.push("Checked a finding yourself and it's fine? Add its id and your reason to .launch-blockers-ignore. Only a person should do this, never an agent.", "");
  L.push(`Read on this computer; nothing was sent anywhere.${r.flags.defaultGrants ? "" : " Ran with --no-default-grants."}`);
  return L.filter((l, i, a) => !(l === "" && a[i - 1] === "")).join("\n");
}

const LEVEL = { critical: "error", high: "error", medium: "warning", low: "note" };

function locationOf(where) {
  if (!where) return [];
  const s = String(where);
  const m = s.lastIndexOf(":");
  const file = m > 0 && /^[0-9]+$/.test(s.slice(m + 1)) ? s.slice(0, m) : s;
  const line = file === s ? null : Number(s.slice(m + 1));
  const loc = { physicalLocation: { artifactLocation: { uri: file.split("/").map(encodeURIComponent).join("/") } } };
  if (line && line > 0) loc.physicalLocation.region = { startLine: line };
  return [loc];
}

export function toSarif(result) {
  const r = deepStrip(result);
  const rules = new Map();
  for (const f of [...r.findings, ...r.ignored]) {
    const ruleId = `rolelock/${f.check}/${f.shape}`;
    if (!rules.has(ruleId)) rules.set(ruleId, { id: ruleId, name: f.shape, shortDescription: { text: f.title }, defaultConfiguration: { level: LEVEL[f.severity] ?? "warning" }, properties: { check: f.check, rule: f.rule } });
  }
  const REVIEW_RULE = "rolelock/review/touch-point";
  if ((r.touchPoints ?? []).length) rules.set(REVIEW_RULE, { id: REVIEW_RULE, name: "touch-point", shortDescription: { text: "A privileged place to review: Rolelock found no hole here and can't prove there is none" }, defaultConfiguration: { level: "note" }, properties: { check: "review" } });
  const note = (t) => ({
    ruleId: REVIEW_RULE,
    level: "note",
    message: { text: `${TOUCH_TEXT[t.kind] ?? t.kind}${t.detail ? ` (${t.detail})` : ""}: ${dispositionText(t)}${callableText(t).replace(/ Fix$/, "") || "."}${t.disposition.startsWith("unproven:") && touchHint(t) ? ` Fix: ${touchHint(t)}` : ""}` },
    locations: locationOf(t.location),
    properties: { kind: t.kind, disposition: t.disposition },
  });
  const res = (f, suppressed) => ({
    ruleId: `rolelock/${f.check}/${f.shape}`,
    level: LEVEL[f.severity] ?? "warning",
    message: { text: `${f.title}. ${f.why}${f.fix ? ` Fix: ${f.fix}` : ""}` },
    locations: locationOf(f.where),
    partialFingerprints: { rolelockFindingId: f.id },
    properties: { id: f.id, severity: f.severity, confidence: f.confidence, folder: f.folder, prompt: f.prompt },
    ...(suppressed ? { suppressions: [{ kind: "external", justification: f.reason }] } : {}),
  });
  return JSON.stringify(
    {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "rolelock", version: r.version, rules: [...rules.values()] } },
          invocations: [
            {
              executionSuccessful: r.verdict !== "NOT CHECKED",
              toolExecutionNotifications: r.notChecked.map((n) => ({ level: "error", message: { text: `${NC_TEXT[n.cause] ?? n.cause}${n.detail ? ` [${n.detail}]` : ""}` }, locations: locationOf(n.file ? `${n.file}${n.line ? `:${n.line}` : ""}` : null) })),
            },
          ],
          results: [...r.findings.map((f) => res(f, false)), ...r.ignored.map((f) => res(f, true)), ...(r.touchPoints ?? []).filter((t) => t.disposition !== "finding").map(note)],
          properties: { verdict: r.verdict, headline: r.headline, flags: r.flags, schema: r.schema, parser: r.parser, touchPointCount: r.touchPointCount ?? 0 },
        },
      ],
    },
    null,
    2,
  );
}
