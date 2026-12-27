// Rolelock core: scan(files, options) -> result. Pure: an in-memory list of { path, text } in, a result out.
// No disk, no network, nothing executed or imported from the scanned project (ARCHITECTURE A.1, A.10).
//
// Engine guarantees (rule authors rely on these; see docs/CONTRACT.md):
//   - "Add, never clear": rules run on every model view (migrations; migrations before the first file that would
//     fail live; migrations + seed.sql; schemas/). A finding from any view is reported; a guard that exists only in
//     a later-failing file, in seed.sql or in schemas/ can never hide a finding from migrations/.
//   - Ids are computed here from the rule's idParts; severity and confidence are clamped to the rule's shape table,
//     so a rule can't block by accident; --no-default-grants keeps affected findings at possible.
//   - Any partial read (unparsed statement or file, unknown DO/EXECUTE effect, unread function body, partially read
//     edge function that touches a privileged client, bidi or mixed-script names, caps, unreadable config, a rule
//     that throws) makes the verdict NOT CHECKED. Never CLEAR.
import { initParser, parseSqlFile, parserReady, PARSER_VERSION } from "./sql/parse.mjs";
import { buildModel, hasPrivilege } from "./sql/state.mjs";
import { deriveMaps } from "./sql/derive.mjs";
import { colKey, displayKey } from "./sql/ast.mjs";
import { readConfig } from "./config.mjs";
import { CASE_EXPECTED, PLACEHOLDER_TEST, discoverProjects, findCaseVariants, foldCase, placeholderSpot } from "./projects.mjs";
import { analyzeFunctions } from "./ts/flow.mjs";
import { CODE_EXTENSIONS } from "./ts/parse.mjs";
import { RULES, shapeFor } from "./rules/index.mjs";
import { findingId } from "./ids.mjs";
import { decideVerdict } from "./verdict.mjs";
import { LEDGER_KINDS, dispositionLabel, mergeDisposition, sqlTouchPoints, tsTouchPoints } from "./ledger.mjs";
import { dispositionClass, readClass } from "./readclass.mjs";
import { fillPrompt, phrase, safeName, safePath, safeQualified } from "./prompts.mjs";
import { CONFIDENCES, SEVERITIES, compareBytes, confRank, findBidi, normalizeText, plain, sevRank, sha256Hex } from "./util.mjs";
import { RESULT_SCHEMA, TOOL, VERSION } from "./version.mjs";

export { VERSION } from "./version.mjs";
export { initParser, WASM_SHA256, wasmMatchesPin } from "./sql/parse.mjs";

export const NOT_VISIBLE = Object.freeze([
  "Whether your tables are open to strangers. That isn't one of Rolelock's two checks (raising your own role; edge functions that trust an id). For that: npx launch-blockers check.",
  "Changes made in the Supabase dashboard, including which schemas are exposed and whether sign-up is on. Check the live app with greenlit --mine for open tables.",
  "Client-side code (your web or mobile app).",
  "Code outside the supabase/ folder.",
  "Whether these migrations are applied: confirm with `supabase migration list`.",
]);

const CHECKS = new Set(["b", "c", "input"]);
const DEFAULT_TIME_BUDGET_MS = 60000;
const RULE_NC_CAUSES = new Set(["function-body-unread", "edge-function-partial", "rule-partial", "privileged-write-value-unproven", "user-writable-column"]);
// Causes a ledger disposition may carry (core/ledger.mjs, rules' dispositions). Anything else becomes rule-partial.
const LEDGER_NC_CAUSES = new Set(["privileged-write-value-unproven", "call-edge-unfollowed", "function-body-unread", "unknown-effect", "touch-not-dispositioned"]);
const MAX_LEDGER_LIST = 100;
// The review list (decision 27): every privileged touch point is listed up to this many; touchPointCount counts all.
const MAX_TOUCH_LIST = 500;

function badPath(p) {
  return typeof p !== "string" || !p || p.length > 1024 || p.startsWith("/") || p.includes("\\") || p.split("/").some((s) => s === ".." || s === "") || /^[A-Za-z]:/.test(p);
}

function nc(cause, extra = {}) {
  return { cause, file: extra.file ?? null, line: extra.line ?? null, detail: extra.detail ?? null, ...(extra.name ? { name: extra.name } : {}) };
}

// Build every model view for one folder (migrations or schemas).
function modelViews(parsedList, label, opts) {
  const views = [];
  const full = buildModel(parsedList, { label, defaultGrants: opts.defaultGrants });
  views.push({ label, model: full, role: "primary" });
  const firstErr = full.wouldErrors.reduce((m, w) => (w.fileIndex >= 0 && (m < 0 || w.fileIndex < m) ? w.fileIndex : m), -1);
  if (firstErr >= 0) {
    // `supabase db push` stops at the first failing migration and rolls that file back, so the live database may
    // look like everything before it. Findings in that state are reported too.
    const before = buildModel(parsedList.slice(0, firstErr), { label: `${label} (before ${parsedList[firstErr].path})`, defaultGrants: opts.defaultGrants });
    views.push({ label: before.label, model: before, role: "before-would-error" });
  }
  return views;
}

// Repo-derived names in structured output (column, field, trustedBy) are capped, so a table or field "name" can't
// carry a long message to an agent reading the JSON or MCP result (THREAT-MODEL SR-08). Ids use the raw idParts.
const MAX_NAME_CHARS = 200;
const MAX_WHERE_CHARS = 1024;
const cap = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
function capDeep(v, n) {
  if (typeof v === "string") return cap(v, n);
  if (Array.isArray(v)) return v.map((x) => capDeep(x, n));
  if (v && typeof v === "object") {
    const out = {};
    for (const k of Object.keys(v)) out[k] = capDeep(v[k], n);
    return out;
  }
  return v;
}

function sanitizeCandidate(c, rule, view, project, options, problems) {
  if (!c || typeof c !== "object") {
    problems.push(nc("rule-bad-candidate", { detail: rule.id }));
    return null;
  }
  const shapeEntry = shapeFor(rule, c.shape);
  const maxSev = shapeEntry?.severity ?? "medium";
  const maxConf = shapeEntry?.confidence ?? "possible";
  let severity = SEVERITIES.includes(c.severity) ? c.severity : maxSev;
  let confidence = CONFIDENCES.includes(c.confidence) ? c.confidence : "possible";
  if (confidence === "confirmed") confidence = maxConf === "confirmed" ? "confirmed" : maxConf; // only replay confirms
  if (confRank(confidence) > confRank(maxConf)) confidence = maxConf;
  if (sevRank(severity) > sevRank(maxSev)) severity = maxSev;
  if (confidence === "possible" && sevRank(severity) > sevRank("medium")) severity = "medium";
  const assumptions = Array.isArray(c.assumptions) ? [...c.assumptions] : [];
  if (c.dependsOnDefaultGrants && options.defaultGrants === false) {
    confidence = "possible";
    if (sevRank(severity) > sevRank("medium")) severity = "medium";
    assumptions.push("Assumes your project has no default grants. Projects created before Supabase's 2026 grant change do have them, so this finding stays.");
  }
  const check = CHECKS.has(c.check) ? c.check : rule.check;
  const rawParts = c.idParts && typeof c.idParts === "object" ? c.idParts : { object: c.where ?? "" };
  // Two projects in one repo (apps/web and apps/admin) can have the same table and function names, so a project
  // other than the root supabase/ adds its folder to the id (Hunt round 1, H1-14); otherwise an ignore line written
  // for one project's finding hid the same hole in the other. Root-level ids are unchanged.
  const idParts = project.root === "supabase" ? rawParts
    : [...(Array.isArray(rawParts) ? rawParts : [rawParts.object, rawParts.field, rawParts.sink]), `project:${project.root}`];
  return {
    id: findingId(check, rule.id, idParts),
    check,
    rule: rule.id,
    shape: String(c.shape ?? "unknown"),
    severity,
    confidence,
    title: String(c.title ?? shapeEntry?.title ?? "Finding"),
    why: String(c.why ?? ""),
    fix: String(c.fix ?? ""),
    first: null,
    prompt: String(c.prompt ?? ""),
    where: c.where ? cap(String(c.where), MAX_WHERE_CHARS) : null,
    caller: plain(c.caller ?? null),
    trustedBy: Array.isArray(c.trustedBy) ? capDeep(plain(c.trustedBy), MAX_NAME_CHARS) : [],
    writePath: plain(c.writePath ?? null),
    column: capDeep(plain(c.column ?? null), MAX_NAME_CHARS),
    field: c.field == null ? null : cap(String(c.field), MAX_NAME_CHARS),
    assumptions: plain(assumptions).map(String),
    clearedBy: Array.isArray(c.clearedBy) ? plain(c.clearedBy) : [],
    gaps: Array.isArray(c.gaps) ? plain(c.gaps).map(String) : [],
    folder: view.label,
    seenIn: [view.label],
    project: project.root,
    ...(shapeEntry ? {} : { engineNote: "shape not in the rule's shape table; held at possible" }),
  };
}

// A folder under functions/ with no index file and no configured entrypoint (Hunt round 1, H1-17). Which file, if
// any, the Supabase CLI deploys from it can't be known from the files, so it was a partial read that the report
// called "an edge function that uses a secret or unknown key". Now: a folder of test files only (Deno's *test.ts
// naming, plus *-test.ts), or one with no code at all, isn't a function and stays quiet; so is a folder whose every
// other code file another function imports (read as part of that function); anything else is NOT CHECKED with its
// own cause and a fix hint.
// Extensions compare in any letter case (Hunt round 2, H2-18): on a case-insensitive disk index.TS is the file the
// Supabase CLI opens as index.ts, so it is code, and a folder whose entry differs only in case is NOT CHECKED.
const TEST_FILE = /^(.*[._-])?test\.(ts|tsx|mts|js|mjs|jsx)$/i;
const ENTRY_VARIANT = /^index(\.(ts|tsx|mts|js|mjs|jsx))$/i;
function noEntryFolders(project, fns, notChecked) {
  const imported = new Set();
  for (const fa of fns) for (const f of fa.files ?? []) if (!f.startsWith(`${fa.dir}/`)) imported.add(f);
  for (const fa of fns) {
    if (fa.entry || fa.partial.length !== 1 || fa.partial[0].reason !== "no-entry-file") continue;
    fa.partial = [];
    const own = (project.files ?? []).filter((f) => f.startsWith(`${fa.dir}/`));
    const code = own.filter((f) => CODE_EXTENSIONS.some((e) => f.toLowerCase().endsWith(e)));
    const variants = own.filter((f) => f.lastIndexOf("/") === fa.dir.length && ENTRY_VARIANT.test(f.slice(f.lastIndexOf("/") + 1)));
    if (variants.length) {
      for (const v of variants) notChecked.push(nc("path-case-variant", { file: v, detail: `rename to index${v.slice(v.lastIndexOf(".")).toLowerCase()}` }));
      continue;
    }
    // Quiet only when every code file is a test or is read as part of a function that imports it: one imported
    // helper must not hide an unimported main.ts next to it.
    if (code.every((f) => TEST_FILE.test(f.slice(f.lastIndexOf("/") + 1)) || imported.has(f))) continue;
    notChecked.push(nc("function-folder-without-entry", { file: fa.dir, name: fa.name, detail: `add an index.ts or set [functions.${fa.name}] entrypoint in config.toml, or rename the folder to _${fa.name} if it isn't a function` }));
  }
}

export async function scan(files, options = {}) {
  try {
    return await scanInner(files, options);
  } catch (e) {
    // Never crash into a CLEAR. The message is dropped: it could quote scanned text.
    const code = e?.code && /^[a-z-]{1,40}$/.test(e.code) ? e.code : e instanceof RangeError ? "too-deep" : "internal-error";
    return finish({ options, findings: [], ignored: [], notChecked: [nc(code === "wasm-hash-mismatch" || code === "wasm-load-failed" || code === "wasm-missing" ? "parser-unavailable" : "internal-error", { detail: code })], assumptions: [], clearedBy: [], projects: [], read: emptyRead(), ignoreProblems: [], touchRows: [] });
  }
}

function emptyRead() {
  return { files: [], skipped: [], unparsed: [], partiallyRead: [], notApplied: [], wouldErrors: [], meta: [], models: [], ledger: emptyLedger() };
}

// read.ledger: how many privileged touch points (core/ledger.mjs) the run read, and the ones it couldn't.
function emptyLedger() {
  return { total: 0, read: 0, notChecked: 0, missing: 0, byDisposition: {}, unread: [] };
}

async function scanInner(inputFiles, options) {
  const opts = { defaultGrants: options.defaultGrants !== false, failOn: options.failOn ?? "high", dir: options.dir ?? null };
  if (!parserReady()) await initParser({ wasm: options.wasm });
  const read = emptyRead();
  const notChecked = [];
  const assumptions = [];
  const clearedBy = [];
  // Time budget (THREAT-MODEL SR-04): with a clock (options.now, passed by the io layer so the core stays pure), a
  // scan that runs past options.timeBudgetMs stops reading and is NOT CHECKED ("caps", detail "time").
  const clock = typeof options.now === "function" ? options.now : null;
  const deadline = clock ? clock() + (Number.isFinite(options.timeBudgetMs) && options.timeBudgetMs >= 0 ? options.timeBudgetMs : DEFAULT_TIME_BUDGET_MS) : Infinity;
  let timedOut = false;
  const outOfTime = () => {
    if (!timedOut && clock && clock() > deadline) {
      timedOut = true;
      notChecked.push(nc("caps", { detail: "time" }));
    }
    return timedOut;
  };
  const files = new Map();
  for (const f of inputFiles ?? []) {
    if (badPath(f?.path)) {
      read.skipped.push({ path: String(f?.path ?? "").slice(0, 200), reason: "bad-path" });
      notChecked.push(nc("file-skipped", { file: null, detail: "bad-path" }));
      continue;
    }
    const text = normalizeText(f.text);
    // A symlink checked out as a plain file (Git for Windows) inside a supabase/ folder: not read, as the real
    // symlink isn't on Mac and Linux. Never analysed as code that happens to parse.
    // Same spots and tests as the walker (placeholderSpot), so scan() and scanDir() agree (29 Nov 2026).
    const spot = placeholderSpot(f.path);
    if (spot && PLACEHOLDER_TEST[spot](text)) {
      read.skipped.push({ path: f.path, reason: "possible-symlink-placeholder" });
      notChecked.push(nc("file-skipped", { file: f.path, detail: "possible-symlink-placeholder" }));
      continue;
    }
    files.set(f.path, text);
    read.files.push({ path: f.path, bytes: Buffer.byteLength(text, "utf8"), sha256: sha256Hex(text) });
  }
  for (const s of options.skipped ?? []) {
    read.skipped.push({ path: s.path, reason: s.reason });
    const p = String(s.path ?? "");
    // Any path segment named supabase in any letter case (29 Nov 2026): a skipped Supabase/ folder could be a project.
    if (s.inProject || p.split("/").some((seg) => foldCase(seg) === "supabase")) notChecked.push(nc("file-skipped", { file: p || null, detail: s.reason }));
  }
  if (options.capped) notChecked.push(nc("caps", { detail: String(options.capped.reason ?? "limit") }));

  const paths = [...files.keys()];
  const projects = discoverProjects(paths);

  // A Supabase path in the wrong letter case (supabase/Migrations, Supabase/, Package.json...): on a case-insensitive
  // disk the Supabase CLI may use it, on Linux it won't. Never folded and read, never dropped: NOT CHECKED, one entry
  // per path, with the name to rename it to. The io layer adds the ones it saw but didn't read (options.caseVariants).
  const caseVariants = new Map(findCaseVariants(paths).map((v) => [v.path, v]));
  for (const v of options.caseVariants ?? []) {
    if (!badPath(v?.path) && CASE_EXPECTED.has(v?.expected) && !caseVariants.has(v.path)) caseVariants.set(v.path, { path: v.path, expected: v.expected });
  }
  for (const v of [...caseVariants.values()].sort((a, b) => compareBytes(a.path, b.path))) notChecked.push(nc("path-case-variant", { file: v.path, detail: `rename to ${v.expected}` }));
  if (!projects.length) notChecked.push(nc("no-project", { detail: "No Supabase project found here (no supabase/ folder with config, migrations or functions)." }));

  // Hidden text: bidi controls, zero-width or tag characters anywhere in a file the analysis reads.
  const hiddenText = [];
  for (const p of projects) {
    for (const file of p.files) {
      const line = findBidi(files.get(file) ?? "");
      if (line) {
        notChecked.push(nc("hidden-text", { file, line }));
        hiddenText.push({ file, line, project: p.root });
      }
    }
  }

  const findingsById = new Map();
  const addFinding = (f) => {
    const prev = findingsById.get(f.id);
    if (!prev) findingsById.set(f.id, f);
    else for (const l of f.seenIn) if (!prev.seenIn.includes(l)) prev.seenIn.push(l);
  };
  for (const h of hiddenText) {
    addFinding({
      id: findingId("input", "hidden-text", { object: h.file, field: String(h.line) }),
      check: "input", rule: "hidden-text", shape: "hidden-text", severity: "medium", confidence: "possible",
      title: "Hidden text in a scanned file", why: "This file has invisible characters (bidirectional-text controls, zero-width or tag characters). They can make code read differently to a person than to the computer or to an AI agent, so Rolelock can't vouch for it.",
      fix: "Remove the invisible characters, or check the file in an editor that shows them.", first: null,
      prompt: fillPrompt("The file {{file}} contains invisible characters (bidirectional-text controls, zero-width or tag characters) near line {{line}}. Show me where they are and remove them unless they are needed in a string. Then run `{{rerun}}` again from outside the project.", { file: phrase(safePath(h.file)), line: phrase(String(h.line)) }, { version: VERSION, dir: opts.dir }),
      where: `${h.file}:${h.line}`, caller: null, trustedBy: [], writePath: null, column: null, field: null, assumptions: [], clearedBy: [], gaps: [], folder: "input", seenIn: ["input"], project: h.project,
    });
  }

  const projectSummaries = [];
  const ledgerAll = new Map();
  const touchRows = [];
  // A privileged column check B evaluated and cleared by a guard (a pin, a revoke, RLS with no write policy) is a
  // place that could have a hole: users may reach it through the API, and only a proof says they can't. It is a
  // touch point, so CLEAR never rests on a check B proof (round 11).
  const bRows = new Map();
  // Round 12: every row has a file and a line. A clear that names no place (or line 0) is listed at the column's
  // definition, else at the table's.
  const columnPlace = (model, col) => {
    if (!model || typeof col !== "string") return null;
    const dot = col.lastIndexOf(".");
    const tk = dot > 0 ? col.slice(0, dot) : null;
    const cn = dot > 0 ? col.slice(dot + 1) : null;
    for (const t of model.tables?.values?.() ?? []) {
      if (t.key !== tk && displayKey(t.key) !== tk) continue;
      const w = t.columns?.get?.(cn)?.where ?? t.where;
      if (w?.file && w.line > 0) return { file: w.file, line: w.line };
    }
    return null;
  };
  const placeOf = (where) => {
    const m = typeof where === "string" ? /^(.*):(\d+)$/.exec(where) : null;
    return m && Number(m[2]) > 0 ? { file: m[1], line: Number(m[2]) } : null;
  };
  const bClearedRow = (cl, model) => {
    const col = cl?.column?.table && cl?.column?.column ? `${cl.column.table}.${cl.column.column}` : typeof cl?.column === "string" ? cl.column : null;
    if (!col) return;
    const at = placeOf(cl.where) ?? columnPlace(model, col);
    const file = at?.file ?? null;
    const line = at?.line ?? null;
    const key = `${col}|${file}|${line}|${cl.kind}`;
    if (bRows.has(key)) return;
    bRows.set(key, { kind: "privileged-column", file, line, disposition: `cleared:${String(cl.kind ?? "guard")}`, detail: capName(col) });
  };
  // Round 12: a check B finding's place is a touch point, like a check C finding's (its T2 row). A finding at a place
  // that already has a row marks that row; otherwise it is a privileged-column row with disposition finding.
  const bFindingRows = new Map();
  const bFindingRow = (c, f, model) => {
    const col = c?.column?.table && c?.column?.column ? `${c.column.table}.${c.column.column}` : null;
    const at = placeOf(f?.where) ?? (col ? columnPlace(model, col) : null);
    if (!at) return;
    const key = `${at.file}|${at.line}`;
    if (!bFindingRows.has(key)) bFindingRows.set(key, { kind: "privileged-column", file: at.file, line: at.line, disposition: "finding", detail: capName(col ?? "a privileged column") });
  };
  const parsedCache = new Map();
  const parse = (path, seed = false) => {
    if (!parsedCache.has(path)) {
      if (outOfTime()) {
        const skipped = parseSqlFile(path, "");
        skipped.unparsed.push({ path, line: 1, col: 1, code: "time-budget", whole: true });
        return skipped;
      }
      parsedCache.set(path, parseSqlFile(path, files.get(path)));
    }
    const p = parsedCache.get(path);
    return seed ? { ...p, seed: true } : p;
  };

  const openTables = [];
  for (const project of projects) {
    if (outOfTime()) break;
    const migs = project.migrations.map((p) => parse(p));
    const views = modelViews(migs, "migrations", opts);
    if (project.seed) {
      const withSeed = buildModel([...migs, parse(project.seed, true)], { label: "migrations + seed.sql", defaultGrants: opts.defaultGrants });
      views.push({ label: withSeed.label, model: withSeed, role: "with-seed" });
    }
    if (project.schemas.length) views.push(...modelViews(project.schemas.map((p) => parse(p)), "schemas", opts));
    for (const v of views) {
      v.model.derived = deriveMaps(v.model);
      v.model.ledger = sqlTouchPoints(v.model);
    }
    openTables.push(...tablesOpenToAnyone(views.find((v) => v.label === (migs.length ? "migrations" : "schemas"))?.model, project.root));
    read.notApplied.push(...project.notApplied);
    // SQL in the migrations folder, and not one file the CLI would apply: the database came from SQL Rolelock never put
    // in the model, so nothing it says about the database holds (25 Dec 2026: this used to be CLEAR).
    if (project.notApplied.length && !project.migrations.length) notChecked.push(nc("migrations-not-applied", { file: project.notApplied[0], detail: `${project.notApplied.length} SQL file${project.notApplied.length === 1 ? "" : "s"}, none named <timestamp>_<name>.sql` }));
    // Some files read, and others dated with a dash and a typed name (20260201000000-ai-tables.sql). The CLI skips them, but
    // people and coding agents write them beside Lovable's older files and run them by hand (28 Dec 2026).
    if (project.migrations.length && project.unclearNames.length) notChecked.push(nc("migration-name-unclear", { file: project.unclearNames[0], detail: `${project.unclearNames.length} SQL file${project.unclearNames.length === 1 ? "" : "s"} with a dash after the timestamp` }));
    // Migration names whose prefixes differ in width (9_ and 10_): the CLI's order (byte order of the name) and the
    // numeric order disagree, and which one the live database used can't be known from the files (29 Nov 2026).
    // A first <14 digits>_init.sql older than 2021-12-09: the Supabase CLI skips it when it is the first entry of the
    // folder, which depends on files the core never sees (a .gitkeep stops the skip). Never guessed (29 Nov 2026).
    if (project.initMaybeSkipped) notChecked.push(nc("migration-init-skipped", { file: project.initMaybeSkipped, detail: "the Supabase CLI skips a first migration named with a 14-digit timestamp and _init.sql, dated before 2021-12-09, when nothing sorts before it; check with supabase migration list" }));
    if (project.migrationOrderAmbiguous) notChecked.push(nc("migration-order-ambiguous", { file: `${project.root}/migrations`, detail: "give every migration a timestamp of the same width (supabase migration new uses 14 digits)" }));

    // Read problems from every view (deduplicated by file:line:code).
    const seen = new Set();
    const once = (key, entry) => {
      if (seen.has(key)) return;
      seen.add(key);
      notChecked.push(entry);
    };
    for (const v of views) {
      const m = v.model;
      for (const u of m.unparsed) {
        once(`u|${u.path}|${u.line}|${u.code}`, nc(u.whole ? "file-unparsed" : "statement-unparsed", { file: u.path, line: u.line, detail: u.code }));
        read.unparsed.push({ file: u.path, line: u.line, code: u.code });
      }
      for (const e of m.unknownEffects) once(`e|${e.file}|${e.line}|${e.code}|${e.kind}`, nc("unknown-effect", { file: e.file, line: e.line, detail: `${e.code}${e.kind ? ` (${e.kind})` : ""}` }));
      for (const mt of m.meta) {
        read.meta.push(mt);
        if (mt.command === "i" || mt.command === "ir" || mt.command === "include" || mt.command === "include_relative") once(`m|${mt.path}|${mt.line}`, nc("psql-include", { file: mt.path, line: mt.line }));
      }
      for (const ms of m.mixedScript) once(`x|${ms.file}|${ms.line}`, nc("mixed-script", { file: ms.file, line: ms.line }));
      for (const f of m.functions.values()) {
        if (f.body && f.body.read !== "full") for (const u of f.body.unparsed) once(`f|${f.where.file}|${u.line}|${u.code}`, nc("function-body-unread", { file: f.where.file, line: u.line, detail: u.code, name: f.name }));
      }
      for (const t of m.derived?.truncated ?? []) {
        const cause = t.kind === "function" ? "function-body-unread" : "statement-unparsed";
        once(`t|${t.kind}|${t.file}|${t.line}|${t.name}`, nc(cause, { file: t.file, line: t.line, detail: "too-large", name: t.kind === "function" ? t.name : undefined }));
      }
      for (const w of m.wouldErrors) read.wouldErrors.push({ file: w.file, line: w.line, code: w.code, model: v.label });
      read.models.push({ project: project.root, label: v.label, files: m.files.length });
    }

    const config = readConfig(project, files);
    for (const p of config.problems) notChecked.push(nc("config-unreadable", { file: p.file, detail: p.code }));
    for (const c of config.customSqlPaths) notChecked.push(nc("custom-sql-paths", { file: c.file, detail: c.key }));
    const fns = outOfTime() ? [] : analyzeFunctions(project, files, config);
    // Edge-function touch points (T1-T3), enumerated once: every model view reads the same functions.
    const tsLedger = tsTouchPoints(fns);
    noEntryFolders(project, fns, notChecked);
    const partialSeen = new Map(); // fa -> how many of its partial entries are already reported
    const reportPartial = () => {
      for (const fa of fns) {
        const from = partialSeen.get(fa) ?? 0;
        for (const p of fa.partial.slice(from)) {
          notChecked.push(nc("edge-function-partial", { file: p.file, line: p.line, detail: p.reason, name: fa.name }));
          read.partiallyRead.push({ function: fa.name, reason: p.reason, file: p.file, line: p.line });
        }
        partialSeen.set(fa, fa.partial.length);
      }
    };
    for (const fa of fns) for (const u of fa.unparsed) notChecked.push(nc("edge-function-unparsed", { file: u.file, line: u.line, detail: u.code, name: fa.name }));
    reportPartial();

    // Rules: B over every view, then C (with B's candidates by column).
    // Every table or view any model view of this project creates (Hunt round 4, H4-13): a rule asking "does the project
    // create this table?" must not answer no just because a "before <file>" view stops early.
    const knownRelations = new Set(views.flatMap((v) => [...v.model.tables.keys(), ...v.model.views.keys()]));
    const ctxBase = { project, options: { defaultGrants: opts.defaultGrants }, version: VERSION, dir: opts.dir, knownRelations, prompts: { fillPrompt, phrase, safeName, safePath, safeQualified } };
    const bIndex = new Map();
    const ruleNcSeen = new Set();
    // Ledger dispositions per model view, and the touch-point kinds a rule that ran on that view owns.
    const viewDisp = new Map(views.map((v) => [v, new Map()]));
    const viewOwned = new Map(views.map((v) => [v, new Set()]));
    const rules = options.rules ?? RULES;
    for (const rule of rules) {
      if (outOfTime()) break;
      // A rule that isn't built yet can't clear anything: its check is NOT CHECKED until it sets ready = true.
      if (rule.ready !== true) {
        notChecked.push(nc("check-not-built", { detail: String(rule.id ?? "rule"), name: String(rule.check ?? "") }));
        continue;
      }
      for (const view of views) {
        if (outOfTime()) break;
        let out;
        try {
          out = rule.run(view.model, fns, config, { ...ctxBase, view: view.label, bFindings: bIndex });
        } catch (e) {
          notChecked.push(nc("rule-error", { detail: rule.id }));
          continue;
        }
        if (Array.isArray(rule.ledger)) for (const k of rule.ledger) if (LEDGER_KINDS.includes(k)) viewOwned.get(view).add(k);
        if (out?.dispositions instanceof Map) {
          const into = viewDisp.get(view);
          for (const [key, d] of out.dispositions) {
            if (typeof key !== "string" || !d || !["finding", "cleared", "not-checked"].includes(d.d)) continue;
            mergeDisposition(into, key, d);
          }
        }
        const list = Array.isArray(out) ? out : Array.isArray(out?.candidates) ? out.candidates : [];
        // A rule can report a part it had to read but couldn't (dynamic SQL in an owner-rights function, a value too
        // deep to follow). Only known causes are kept; each is listed once across views.
        if (out && Array.isArray(out.notChecked)) {
          for (const u of out.notChecked) {
            const cause = RULE_NC_CAUSES.has(u?.cause) ? u.cause : "rule-partial";
            const entry = nc(cause, { file: typeof u?.file === "string" ? u.file : null, line: Number.isInteger(u?.line) ? u.line : null, detail: typeof u?.detail === "string" ? u.detail.slice(0, 80) : rule.id, name: typeof u?.name === "string" ? u.name : undefined });
            const key = `r|${rule.id}|${entry.cause}|${entry.file}|${entry.line}|${entry.detail}|${entry.name ?? ""}`;
            if (ruleNcSeen.has(key)) continue;
            ruleNcSeen.add(key);
            notChecked.push(entry);
          }
        }
        if (out && Array.isArray(out.cleared)) for (const cl of out.cleared) {
          clearedBy.push({ ...plain(cl), rule: rule.id, folder: view.label });
          if (rule.check === "b") bClearedRow(cl, view.model);
        }
        for (const c of list) {
          const f = sanitizeCandidate(c, rule, view, project, opts, notChecked);
          if (!f) continue;
          addFinding(f);
          if (rule.check === "b") bFindingRow(c, f, view.model);
          if (rule.check === "b" && c.column?.table && c.column?.column) {
            const k = `${c.column.table}.${c.column.column}`;
            if (!bIndex.has(k)) bIndex.set(k, []);
            bIndex.get(k).push(f);
          }
        }
      }
    }

    checkLedger(project, views, viewDisp, viewOwned, notChecked, ledgerAll, tsLedger);
    const projectRows = projectTouchRows(project, views, viewDisp, viewOwned, tsLedger, fns);
    const byPlace = new Map();
    for (const r of projectRows) if (r.file && r.line) byPlace.set(`${r.file}|${r.line}`, r);
    for (const [k, r] of bFindingRows) {
      const at = byPlace.get(k);
      if (at) {
        if (at.disposition !== "finding") {
          const was = at.disposition;
          at.disposition = "finding";
          if (was.startsWith("unread:") || was.startsWith("unproven:")) at.cause = at.cause ?? was.slice(was.indexOf(":") + 1);
        }
      } else projectRows.push(r);
    }
    bFindingRows.clear();
    touchRows.push(...projectRows);
    touchRows.push(...bRows.values());
    bRows.clear();

    // A rule may hit a reading limit in one edge function (rule C spends the same analysis budget). That function
    // is added to its partial list and reported here, so the verdict is NOT CHECKED while the other functions'
    // findings stay.
    reportPartial();

    projectSummaries.push({
      root: project.root,
      migrations: project.migrations.length,
      notApplied: project.notApplied.length,
      schemas: project.schemas.length,
      seed: !!project.seed,
      functions: fns.map((f) => ({ name: f.name, entry: f.entry, files: f.files.length, verifyJwt: f.verifyJwt.value, verifyJwtSource: f.verifyJwt.source, touchesPrivileged: f.touchesPrivileged, partiallyRead: f.partial.length > 0 })),
      models: views.map((v) => v.label),
      tables: views[0].model.tables.size,
    });
  }

  read.ledger = summariseLedger(ledgerAll);

  if (projects.length) {
    assumptions.push("Rolelock read the migrations in the order the Supabase CLI applies them. Confirm they are applied with `supabase migration list`.");
    const lovable = projects.reduce((n, p) => n + p.lovableNamed, 0);
    if (lovable) assumptions.push(`Read ${lovable} migration${lovable === 1 ? "" : "s"} named <timestamp>-<id>.sql, Lovable's older style, as applied in the order of ${lovable === 1 ? "its" : "their"} time. The Supabase CLI skips files with these names, so a database set up with \`supabase db push\` doesn't have them.`);
    assumptions.push(opts.defaultGrants ? "Assumes Supabase's old default grants (anon and authenticated get every privilege on new public tables) unless a migration revokes them." : "Run with --no-default-grants: findings that depend only on default grants are kept, at possible.");
    assumptions.push("The sign-up setting is not visible in files, so \"any signed-in user\" means anyone who can sign up.");
  }

  const ignore = options.ignore ?? { entries: [], problems: [] };
  const ignoreMap = new Map((ignore.entries ?? []).map((e) => [e.id, e]));
  const findings = [];
  const ignored = [];
  for (const f of findingsById.values()) {
    const e = ignoreMap.get(f.id);
    if (e) ignored.push({ ...f, reason: e.reason });
    else findings.push(f);
  }
  return finish({ options: opts, findings, ignored, notChecked, assumptions, clearedBy, projects: projectSummaries, read, ignoreProblems: ignore.problems ?? [], touchRows, openTables });
}

// The ledger rule (ROOT-CAUSE 3.1, 30 Nov 2026): every privileged touch point the enumerator found in a model view
// needs a disposition from a rule that owns its kind. A not-checked disposition is NOT CHECKED with its location;
// a touch point no rule disposed of is NOT CHECKED (touch-not-dispositioned:<kind>). Dispositions are merged across
// views by touch key (finding > not-checked > cleared).
// Edge-function touch points (T1-T3) are the same in every view; a not-checked disposition whose reading limit is
// already in the function's partial list (viaPartial) is listed once, as edge-function-partial, not here again.
function checkLedger(project, views, viewDisp, viewOwned, notChecked, ledgerAll, tsLedger = null) {
  const seen = new Set(notChecked.map((e) => `${e.cause}|${e.file}|${e.line}`));
  const push = (entry) => {
    const k = `${entry.cause}|${entry.file}|${entry.line}`;
    if (seen.has(k)) return;
    seen.add(k);
    notChecked.push(entry);
  };
  for (const v of views) {
    const led = v.model.ledger ?? { touches: [], truncated: false };
    const owned = viewOwned.get(v);
    if (!owned.size) continue;
    if (led.truncated || (tsLedger?.truncated && ["T1", "T2", "T3"].some((k) => owned.has(k)))) push(nc("caps", { detail: "ledger" }));
    const disp = viewDisp.get(v);
    for (const t of [...led.touches, ...(tsLedger?.touches ?? [])]) {
      if (!owned.has(t.kind)) continue;
      const d = disp.get(t.key) ?? { d: "missing", k: `touch-not-dispositioned`, detail: t.kind, file: t.file, line: t.line };
      const key = `${project.root}|${t.key}`;
      const cur = ledgerAll.get(key);
      const entry = { kind: t.kind, file: t.file, line: t.line, d };
      if (!cur || rankOf(d) > rankOf(cur.d)) ledgerAll.set(key, entry);
      if (d.d === "missing") push(nc("touch-not-dispositioned", { file: t.file, line: t.line, detail: t.kind }));
      else if (d.d === "not-checked" && d.viaPartial !== true) {
        const cause = LEDGER_NC_CAUSES.has(d.k) ? d.k : "rule-partial";
        push(nc(cause, { file: typeof d.file === "string" ? d.file : t.file, line: Number.isInteger(d.line) ? d.line : t.line, detail: typeof d.detail === "string" ? d.detail.slice(0, 200) : d.k }));
      }
    }
  }
}
const rankOf = (d) => ({ finding: 4, missing: 3, "not-checked": 2, cleared: 1 })[d?.d] ?? 0;

// The privileged touch points of one project (decision 27, round 11, 30 Nov 2026), counted from the enumerators
// (core/ledger.mjs), never from the proofs: a touch point a check cleared is still one, so CLEAR can only mean that
// there was nothing privileged to check. Kinds:
//   privileged-write     S1  SQL that writes a role, money or approval column (a sign-up trigger's write included)
//   privileged-call      S2  a call to a function that does, transitively
//   privileged-trigger   S3  a trigger whose function does
//   relation-change      S4  ATTACH PARTITION, INHERIT or OWNER TO on a table with such a column
//   secret-key-call      T2  a call on a secret-key (or unknown-key) client in an edge function
//   secret-key-handoff   T3  the secret key handed to code Rolelock doesn't model
//   database-call        T1  a database-shaped call Rolelock couldn't attribute to a client (only when not cleared:
//                            a call on a public or user-token client, or plainly not a client, isn't privileged)
//   secret-key-function  an edge function that holds a secret or unknown key but has no T2/T3 row
//   privileged-column    a privileged column check B evaluated: a finding with no row of its own (round 12), or cleared
//                        by a guard (pin, revoke, column grant, RLS with no write policy)
//   review               a read-but-unproven reading limit with no row of its own (added in finish)
// disposition: "finding", "cleared:<proof>", "unproven:<cause>" (read, couldn't prove: the review list), "unread:<cause>"
// (couldn't read: NOT CHECKED), or "not-decided" (no check that ran owns the kind).
export const TOUCH_KIND = Object.freeze({ S1: "privileged-write", S2: "privileged-call", S3: "privileged-trigger", S4: "relation-change", T1: "database-call", T2: "secret-key-call", T3: "secret-key-handoff" });
const T1_NOT_PRIVILEGED = new Set(["rls-client", "not-a-client", "api-path-without-key", "followed"]);
const ROW_RANK = (disp) => (disp === "finding" ? 4 : disp.startsWith("unread:") ? 3 : disp.startsWith("unproven:") ? 2 : disp.startsWith("cleared:") ? 1 : 0);
const capName = (s) => (typeof s === "string" ? cap(s, MAX_NAME_CHARS) : null);
function rowDisposition(d, owned) {
  if (!owned) return { disposition: "not-decided" };
  if (!d) return { disposition: "unread:touch-not-dispositioned", cause: "touch-not-dispositioned" };
  if (d.d === "finding") return { disposition: "finding" };
  if (d.d === "cleared") return { disposition: `cleared:${String(d.k ?? "proven").slice(0, 80)}` };
  const cls = dispositionClass(d) ?? "unread";
  return { disposition: `${cls}:${String(d.k ?? "unknown").slice(0, 80)}`, cause: String(d.k ?? ""), dispFile: typeof d.file === "string" ? d.file : null, dispLine: Number.isInteger(d.line) ? d.line : null, ...(typeof d.detail === "string" ? { reason: d.detail.slice(0, 200) } : {}), ...(typeof d.callable?.function === "string" ? { callable: d.callable } : {}) };
}
function projectTouchRows(project, views, viewDisp, viewOwned, tsLedger, fns) {
  const rows = new Map();
  const put = (key, row) => {
    const cur = rows.get(key);
    if (!cur || ROW_RANK(row.disposition) > ROW_RANK(cur.disposition)) rows.set(key, row);
  };
  for (const v of views) {
    const owned = viewOwned.get(v) ?? new Set();
    const disp = viewDisp.get(v) ?? new Map();
    for (const t of v.model.ledger?.touches ?? []) {
      put(`${project.root}|${t.key}`, { kind: TOUCH_KIND[t.kind], ledgerKind: t.kind, file: t.file ?? null, line: t.line ?? null, detail: capName(t.detail), project: project.root, ...rowDisposition(disp.get(t.key), owned.has(t.kind)) });
    }
    for (const t of tsLedger?.touches ?? []) {
      const d = disp.get(t.key);
      if (t.kind === "T1" && d?.d === "cleared" && T1_NOT_PRIVILEGED.has(d.k)) continue;
      put(`${project.root}|${t.key}`, { kind: TOUCH_KIND[t.kind], ledgerKind: t.kind, file: t.file ?? null, line: t.line ?? null, detail: capName(t.detail), project: project.root, ...rowDisposition(d, owned.has(t.kind)) });
    }
  }
  // Every view reads the same edge functions; with no view (no migrations), T rows are still touch points.
  if (!views.length) for (const t of tsLedger?.touches ?? []) if (t.kind !== "T1") put(`${project.root}|${t.key}`, { kind: TOUCH_KIND[t.kind], ledgerKind: t.kind, file: t.file ?? null, line: t.line ?? null, detail: capName(t.detail), project: project.root, disposition: "not-decided" });
  for (const fa of fns ?? []) {
    if (!fa?.touchesPrivileged) continue;
    if ((tsLedger?.touches ?? []).some((t) => (t.kind === "T2" || t.kind === "T3") && t.fnName === fa.name)) continue;
    // Round 12: listed at the line that makes the secret-key client (else line 1 of the entry file), never without one.
    const cl = (fa.clients ?? []).find((c) => (c.privilege === "secret" || c.privilege === "unknown") && typeof c.where === "string");
    const cm = cl ? /^(.*):(\d+)$/.exec(cl.where) : null;
    const at = cm && Number(cm[2]) > 0 ? { file: cm[1], line: Number(cm[2]) } : { file: fa.entry ?? fa.dir ?? null, line: 1 };
    put(`${project.root}|E|${fa.name}`, { kind: "secret-key-function", ledgerKind: null, file: at.file, line: at.line, detail: capName(`${fa.name}: holds a secret or unknown key; no call on it was read`), project: project.root, disposition: "cleared:no-secret-key-call" });
  }
  return [...rows.values()];
}

// Split the run's NOT CHECKED entries by readClass: "unread" stays NOT CHECKED; "unproven" (read, couldn't prove) goes
// on the review list at its place: onto the touch-point row at that file and line, or as a row of its own. An unproven
// entry with no file can't be pointed at, so it stays NOT CHECKED.
function splitNotChecked(notChecked, rows) {
  const unread = [];
  const at = (f, l) => `${f}\u0000${l}`;
  const byPlace = new Map();
  for (const r of rows) {
    for (const k of [at(r.file, r.line), r.dispFile ? at(r.dispFile, r.dispLine) : null]) if (k && !byPlace.has(k)) byPlace.set(k, r);
  }
  for (const n of notChecked) {
    if (readClass(n) !== "unproven" || !n.file) {
      unread.push(n);
      continue;
    }
    const row = byPlace.get(at(n.file, n.line));
    // An edge function's reading limit is named by its reason (unproven:sink-value-unproven); a SQL one by its cause,
    // with the detail as the reason (unproven:privileged-write-value-unproven, reason "public.profiles.role").
    const edge = n.cause === "edge-function-partial";
    const cause = edge ? String(n.detail ?? "edge-function-partial") : n.cause;
    const reason = edge ? null : n.detail ?? null;
    const disposition = `unproven:${cause}`;
    if (row) {
      if (ROW_RANK(row.disposition) < ROW_RANK(disposition)) Object.assign(row, { disposition, cause, reason: reason ?? row.reason ?? null });
      else if (row.disposition.startsWith("unproven:") && !row.reason && reason && row.cause === cause) row.reason = reason;
      // A finding at the same place is shown; the reading limit there is kept as the row's cause.
      else if (row.disposition === "finding" && !row.cause) Object.assign(row, { cause, ...(reason ? { reason } : {}) });
      // Any other limit at the same place is kept beside it (more), so none is lost from the review list.
      else if ((row.disposition.startsWith("unproven:") ? row.disposition.slice(9) : row.cause) !== cause || (reason && reason !== row.reason)) {
        row.more ??= [];
        const m = { cause, ...(reason ? { reason: capName(reason) } : {}) };
        if (row.more.length < 5 && !row.more.some((x) => x.cause === m.cause && x.reason === m.reason)) row.more.push(m);
      }
      continue;
    }
    const r = { kind: "review", ledgerKind: null, file: n.file, line: n.line ?? null, detail: capName(n.name ? `${n.name}` : null), project: null, disposition, cause, reason };
    rows.push(r);
    byPlace.set(at(n.file, n.line), r);
  }
  return unread;
}
const touchOut = (r) => ({ kind: r.kind, file: r.file, line: r.line, location: r.file ? `${r.file}${r.line ? `:${r.line}` : ""}` : null, disposition: r.disposition, detail: r.detail ?? null, ...(r.cause ? { cause: r.cause } : {}), ...(r.reason ? { reason: capName(r.reason) } : {}), ...(r.callable && r.disposition.startsWith("unproven:") ? { callable: { function: capName(r.callable.function), by: r.callable.by } } : {}), ...(r.more?.length ? { more: r.more } : {}), ...(r.ledgerKind ? { ledgerKind: r.ledgerKind } : {}) });

function summariseLedger(all) {
  const out = emptyLedger();
  for (const e of [...all.values()].sort((a, b) => compareBytes(`${a.file}:${String(a.line).padStart(8, "0")}`, `${b.file}:${String(b.line).padStart(8, "0")}`))) {
    out.total++;
    const label = e.d.d === "missing" ? `missing:${e.kind}` : dispositionLabel(e.d);
    out.byDisposition[label] = (out.byDisposition[label] ?? 0) + 1;
    if (e.d.d === "finding" || e.d.d === "cleared") out.read++;
    else {
      if (e.d.d === "missing") out.missing++;
      else out.notChecked++;
      if (out.unread.length < MAX_LEDGER_LIST) out.unread.push({ kind: e.kind, file: e.file ?? null, line: e.line ?? null, cause: e.d.d === "missing" ? "touch-not-dispositioned" : e.d.k, detail: typeof e.d.detail === "string" ? e.d.detail.slice(0, 200) : null });
    }
  }
  return out;
}

// Tables with Row Level Security off that the public key may read. Whether a table is open is not one of Rolelock's two
// checks and never changes the verdict, but it has read the file that says so: a CLEAR above an open table, with no word
// about it, reads as "your app is fine" (27 Dec 2026).
function tablesOpenToAnyone(model, project) {
  if (!model) return [];
  return [...model.tables.values()]
    .filter((t) => !t.external && !t.rls.enabled && model.schemas.get(t.schema)?.exposure === "exposed" && hasPrivilege(t, "anon", "select").granted)
    .map((t) => ({ table: safeQualified([t.schema, t.name]), file: t.where?.file ?? null, line: t.where?.line ?? null, project }))
    .sort((a, b) => compareBytes(a.table, b.table));
}

function finish({ options, findings, ignored, notChecked: allNotChecked, assumptions, clearedBy, projects, read, ignoreProblems, touchRows = [], openTables = [] }) {
  const order = (a, b) => sevRank(b.severity) - sevRank(a.severity) || confRank(b.confidence) - confRank(a.confidence) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
  findings.sort(order);
  ignored.sort(order);
  const failOn = SEVERITIES.includes(options?.failOn) ? options.failOn : "high";
  const rows = [...touchRows];
  const notChecked = splitNotChecked(allNotChecked, rows);
  rows.sort((a, b) => compareBytes(`${a.file ?? ""}:${String(a.line ?? 0).padStart(8, "0")}:${a.kind}:${a.detail ?? ""}`, `${b.file ?? ""}:${String(b.line ?? 0).padStart(8, "0")}:${b.kind}:${b.detail ?? ""}`));
  const touchPoints = rows.slice(0, MAX_TOUCH_LIST).map(touchOut);
  const v = decideVerdict({ findings, notChecked, touchPointCount: rows.length, failOn });
  return {
    schema: RESULT_SCHEMA,
    tool: TOOL,
    version: VERSION,
    parser: PARSER_VERSION,
    verdict: v.verdict,
    exitCode: v.exitCode,
    headline: v.headline,
    flags: { defaultGrants: options?.defaultGrants !== false, failOn },
    findings,
    ignored,
    ignoreProblems,
    notChecked,
    touchPointCount: rows.length,
    touchPoints,
    assumptions,
    clearedBy,
    openTables: openTables.slice(0, MAX_TOUCH_LIST),
    openTableCount: openTables.length,
    notVisible: [...NOT_VISIBLE],
    projects,
    read,
  };
}

export { colKey, displayKey };
