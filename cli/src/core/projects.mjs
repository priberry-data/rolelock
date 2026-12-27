// Find Supabase projects in a list of paths and sort their files the way the Supabase CLI applies them
// (ARCHITECTURE A.3). Pure: works on path strings only.
//
// A project is a folder named `supabase` that holds config.toml / config.jsonc, a migrations/ folder or a
// functions/ folder, at the root or nested (monorepos). Every project found is analysed separately.
//
// Migrations: only files directly in migrations/ named <digits>_<name>.sql are applied, and Lovable's older names (see
// LOVABLE_NAME). _Assumption_: this matches
// the Supabase CLI's rule (its pattern is `^([0-9]+)_(.*)\.sql$`); verify against the CLI source before release.
// Other files are listed as "not applied by the Supabase CLI" and never feed the model.
//
// Order (changed 29 Nov 2026): the Supabase CLI sorts migration file names by their UTF-8 bytes (compareUtf8Bytes in
// the TS CLI, the sorted directory listing in the Go CLI; read from the CLI's code, not observed by running it), not
// by the number in the prefix. Rolelock sorts by the byte order of the file name too. When that order differs from numeric order or from JavaScript's default string order
// (prefixes of unequal width such as 9_ and 10_), which order the live database used can't be known from the files,
// so the project is marked `migrationOrderAmbiguous` and the core reports it as NOT CHECKED.
//
// Deprecated init (added 29 Nov 2026): both CLIs skip the FIRST entry of the migrations folder when it matches
// /([0-9]{14})_init\.sql/ (unanchored) with a timestamp below 20211209000000. Whether it is first depends on the whole
// directory listing (a .gitkeep or a subfolder sorts before it and stops the skip; the TS and Go listers differ on
// folders), which the core never sees. So Rolelock never copies the skip: when the byte-first applied migration
// matches, the project is marked `initMaybeSkipped` and the core reports it as NOT CHECKED.
//
// Letter case (added 29 Nov 2026): every name here is matched byte for byte. On a case-insensitive disk (Windows,
// default macOS) the Supabase CLI may still open supabase/Migrations as supabase/migrations, while on Linux it won't.
// Rolelock never guesses which: findCaseVariants() lists each name that matches a known Supabase path only when case
// is ignored, and the core reports it as NOT CHECKED with the lowercase name to rename it to.
import { compareBytes, looksLikeLinkTarget, looksLikeLinkTargetWide, oneLine } from "./util.mjs";

// The CLI's own pattern, with no length caps: a name longer than a cap we chose would otherwise be read as "not
// applied" while the CLI applies it (a silent false CLEAR). Only ever run on a base name, which the walker and the
// file system already bound, and linear: one greedy group before a fixed suffix.
const MIGRATION_NAME = /^([0-9]+)_(.*)\.sql$/;
// Lovable's names until 30 July 2025: <14 digits>-<uuid>.sql, or nothing after the dash. The Supabase CLI skips them, but Lovable ran
// each one on the project's database when it wrote it, so they are read as applied, in the order of their time (28 Dec
// 2026: leaving them out gave a CLEAR over tables and policies Rolelock never read). A name someone typed after
// the dash is not matched (TYPED_DASH_NAME).
const LOVABLE_NAME = /^([0-9]{14})-(?:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})?\.sql$/;
// The same shape with a name someone typed: whether it ran can't be known from the files, so it is reported (NOT CHECKED).
const TYPED_DASH_NAME = /^[0-9]{14}-.*\.sql$/;
const migrationPrefix = (name) => (MIGRATION_NAME.exec(name) ?? LOVABLE_NAME.exec(name))[1];
// The CLI's deprecated-init rule, copied as is (unanchored, so a 14-digit run inside a longer prefix counts).
const INIT_SCHEMA_PATTERN = /([0-9]{14})_init\.sql/;
const INIT_SCHEMA_CUTOFF = 20211209000000;

// Compare digit strings as numbers without parsing (no precision loss): shorter (after leading zeros) is smaller.
function compareDigits(a, b) {
  const x = a.replace(/^0+/, ""), y = b.replace(/^0+/, "");
  if (x.length !== y.length) return x.length - y.length;
  return x < y ? -1 : x > y ? 1 : 0;
}

const baseName = (p) => p.slice(p.lastIndexOf("/") + 1);

// Letter-case fold close to what case-insensitive disks do: upper then lower, so the long s (U+017F) in "ſupabase"
// folds to "supabase" as APFS opens it (checked on macOS, 29 Nov 2026), and the Kelvin sign to "k". Folding more than
// the disk does only adds NOT CHECKED entries.
export const foldCase = (s) => String(s).toUpperCase().toLowerCase();

// The Supabase CLI's order: the file names as plain strings, compared byte by byte (identical on every OS).
export function sortMigrations(names) {
  return [...names].sort((a, b) => compareBytes(baseName(a), baseName(b)) || compareBytes(a, b));
}

// True when the order the CLI uses could be read another way: numeric order of the prefix, or JavaScript's default
// sort (UTF-16 code units, which differs from bytes only for unusual characters after the prefix).
function orderAmbiguous(sorted) {
  const numeric = [...sorted].sort((a, b) => compareDigits(migrationPrefix(baseName(a)), migrationPrefix(baseName(b))) || compareBytes(a, b));
  const utf16 = [...sorted].sort((a, b) => { const x = baseName(a), y = baseName(b); return x < y ? -1 : x > y ? 1 : compareBytes(a, b); });
  return numeric.some((p, i) => p !== sorted[i]) || utf16.some((p, i) => p !== sorted[i]);
}

// Names the Supabase CLI looks for directly inside a supabase/ folder, and the deploy files Rolelock reads.
const PROJECT_DIRS = new Set(["migrations", "functions", "schemas"]);
const PROJECT_FILES = new Set(["config.toml", "config.jsonc", "config.json", "seed.sql"]);
const MARKER_FILES = new Set(["config.toml", "config.jsonc", "config.json"]);
// Lowercased deploy-file name -> the spelling to rename to. `Makefile` and `makefile` are both exact (make reads both).
// GNUmakefile (added 29 Nov 2026): GNU make reads it before makefile and Makefile, and only in that spelling.
const DEPLOY_SPELLING = new Map([["package.json", "package.json"], ["makefile", "Makefile"], ["gnumakefile", "GNUmakefile"], ["deno.json", "deno.json"], ["deno.jsonc", "deno.jsonc"]]);
// Read only inside a supabase/ project folder (import maps, ts/modules.mjs).
const IN_ROOT_SPELLING = new Map([["import_map.json", "import_map.json"]]);
export const DEPLOY_NAMES = new Set(["package.json", "GNUmakefile", "Makefile", "makefile", "deno.json", "deno.jsonc", "justfile", "Justfile", ".justfile", "Taskfile.yml", "Taskfile.yaml", "taskfile.yml", "taskfile.yaml"]);
// Every name findCaseVariants() can suggest (the core checks entries handed in by the io layer against it).
export const CASE_EXPECTED = new Set(["supabase", ...PROJECT_DIRS, ...PROJECT_FILES, ...DEPLOY_SPELLING.values(), ...IN_ROOT_SPELLING.values()]);

// Paths whose name matches a known Supabase path only when letter case is ignored -> [{ path, expected }], one entry
// per wrongly-cased folder or file (not per file inside it), sorted by path. Checked positions only:
//   - a direct child of a folder named supabase (any case): migrations/, functions/, schemas/, config.toml,
//     config.jsonc, config.json, seed.sql;
//   - a folder whose name folds to supabase but isn't `supabase`, when it holds one of those markers (any case), so
//     it could itself be a project. src/integrations/Supabase/client.ts is not one;
//   - package.json, Makefile, deno.json(c) where Rolelock reads deploy scripts for a project: the repo root, next to
//     a supabase/ project folder, or inside it; import_map.json inside it.
// Anything deeper (a function folder named Migrations, functions/migrations-helper/) is an ordinary name.
export function findCaseVariants(paths) {
  const out = new Map();
  const add = (p, expected) => {
    if (!out.has(p)) out.set(p, { path: p, expected });
  };
  const roots = new Set();
  for (const p of paths) {
    if (typeof p !== "string") continue;
    const segs = p.split("/");
    for (let i = 0; i < segs.length - 1; i++) {
      if (foldCase(segs[i]) !== "supabase") continue;
      const next = segs[i + 1];
      const lower = foldCase(next);
      const last = i + 1 === segs.length - 1;
      const known = last ? PROJECT_FILES.has(lower) : PROJECT_DIRS.has(lower);
      if (!known) continue;
      const marker = last ? MARKER_FILES.has(lower) : true;
      if (segs[i] !== "supabase" && !marker) continue; // Supabase/Seed.sql alone: not a project folder
      if (segs[i] !== "supabase" && marker) add(segs.slice(0, i + 1).join("/"), "supabase");
      if (segs[i] === "supabase" && marker && next === lower) roots.add(segs.slice(0, i + 1).join("/"));
      if (next !== lower) add(segs.slice(0, i + 2).join("/"), lower);
    }
  }
  dropUnread(paths, out);
  const bases = new Set([""]);
  for (const r of roots) bases.add(r === "supabase" ? "" : r.slice(0, -"/supabase".length));
  for (const p of paths) {
    if (typeof p !== "string") continue;
    const name = baseName(p);
    const folded = foldCase(name);
    const deploy = DEPLOY_SPELLING.get(folded);
    const inRoot = IN_ROOT_SPELLING.get(folded);
    if ((!deploy && !inRoot) || DEPLOY_NAMES.has(name) || name === inRoot) continue;
    const dir = p.length > name.length ? p.slice(0, p.length - name.length - 1) : "";
    const insideRoot = [...roots].some((r) => dir === r || dir.startsWith(`${r}/`));
    if (deploy && (bases.has(dir) || insideRoot)) add(p, deploy);
    else if (inRoot && insideRoot) add(p, inRoot);
  }
  return [...out.values()].sort((a, b) => compareBytes(a.path, b.path));
}

// A code file the edge-function loader can open (ts/parse.mjs CODE_EXTENSIONS).
const CODE_FILE = /\.(ts|tsx|mts|js|jsx|mjs)$/i;

// Keep a wrongly-cased folder or file only when its lowercase spelling would give Rolelock something to read (29 Nov
// 2026): an applied migration, a schema .sql file, seed.sql, or a code file in a function folder (any code file, not
// only index.*, since an entrypoint in the config can name it). A config file counts only in a project that has one
// of those. Judged on the whole project after folding, so Supabase/Config.toml stays flagged next to
// Supabase/functions/x/index.ts, while an app's Supabase/Functions/EdgeClient.swift or Supabase/Migrations/Init.cs
// is an ordinary folder. Path-only, so the walker and the core agree.
function dropUnread(paths, out) {
  if (!out.size) return;
  const fold = (p) => {
    const segs = p.split("/");
    const o = segs.slice();
    for (let i = 1; i <= segs.length; i++) {
      const v = out.get(segs.slice(0, i).join("/"));
      if (v) o[i - 1] = v.expected;
    }
    return o.join("/");
  };
  const original = new Map(); // folded path -> the paths as written (a lowercase twin folds to the same path)
  for (const p of paths) {
    if (typeof p !== "string") continue;
    const f = fold(p);
    if (!original.has(f)) original.set(f, []);
    original.get(f).push(p);
  }
  const readable = [];
  for (const pr of discoverProjects([...original.keys()])) {
    const fnDir = `${pr.functionsDir}/`;
    const names = new Set(pr.functionNames);
    const code = pr.files.filter((f) => f.startsWith(fnDir) && names.has(f.slice(fnDir.length).split("/")[0]) && CODE_FILE.test(f));
    const used = [...pr.migrations, ...pr.schemas, ...(pr.seed ? [pr.seed] : []), ...code];
    if (!used.length) continue;
    for (const m of MARKER_FILES) if (original.has(`${pr.root}/${m}`)) used.push(`${pr.root}/${m}`);
    for (const f of used) readable.push(...original.get(f));
  }
  // Judged on the paths as written: supabase/Migrations/Init.cs next to supabase/migrations/<ts>_a.sql is not read.
  for (const v of [...out.values()]) if (!readable.some((f) => f === v.path || f.startsWith(`${v.path}/`))) out.delete(v.path);
}

// Extensions Rolelock reads under a supabase/ folder (the walker reads these, plus the deploy files).
export const SUPABASE_EXT = new Set([".sql", ".ts", ".tsx", ".js", ".mjs", ".jsx", ".mts", ".json", ".jsonc", ".toml"]);
const extOf = (name) => {
  const i = name.lastIndexOf(".");
  return i > 0 ? name.slice(i).toLowerCase() : "";
};

// Where a symlink checked out as a plain file (Git for Windows, core.symlinks=false) could sit, and how to test its
// text. Shared by the walker and the core so scan() in memory and scanDir() agree (29 Nov 2026):
//   "read"   a file Rolelock reads (code, SQL, config, deploy file) under a supabase/ folder: looksLikeLinkTarget;
//   "link"   a dotted name Rolelock doesn't read (lib.v2): looksLikeLinkTargetWide;
//   "always" a file named migrations, schemas or functions directly in a supabase/ folder: only a folder goes there;
//   "sniff"  another name with no extension under a supabase/ folder, or a file named supabase in any case: one line;
//   null     anything else, and every file Rolelock doesn't read below a dot-folder (.temp/, .branches/) or named
//            with a leading dot. The walker reads code below a dot-folder (functions/x/.lib/admin.ts), so that stays "read".
export function placeholderSpot(rel) {
  const segs = rel.split("/");
  const name = segs[segs.length - 1];
  const i = segs.indexOf("supabase");
  const dotted = extOf(name) !== "";
  if (i >= 0 && i < segs.length - 1) {
    if (SUPABASE_EXT.has(extOf(name)) || DEPLOY_NAMES.has(name)) return "read";
    const after = segs.slice(i + 1);
    if (after.some((s) => s.startsWith("."))) return null;
    if (dotted) return "link";
    return after.length === 1 && PROJECT_DIRS.has(name) ? "always" : "sniff";
  }
  return !dotted && !name.startsWith(".") && foldCase(name) === "supabase" ? "sniff" : null;
}
// The walker tests the text after normalizeText (CRLF -> LF, no BOM), as the core sees it, so an LF and a CRLF
// checkout of the same file get the same answer.
export const PLACEHOLDER_TEST = { read: looksLikeLinkTarget, link: looksLikeLinkTargetWide, sniff: oneLine, always: () => true };

export function isMigrationName(file) {
  const name = file.slice(file.lastIndexOf("/") + 1);
  return MIGRATION_NAME.test(name) || LOVABLE_NAME.test(name);
}

export function discoverProjects(paths) {
  const roots = new Set();
  for (const p of paths) {
    const segs = p.split("/");
    for (let i = 0; i < segs.length - 1; i++) {
      if (segs[i] !== "supabase") continue;
      const next = segs[i + 1];
      const last = i + 1 === segs.length - 1;
      if ((last && (next === "config.toml" || next === "config.jsonc" || next === "config.json")) || (!last && (next === "migrations" || next === "functions" || next === "schemas"))) {
        roots.add(segs.slice(0, i + 1).join("/"));
        break;
      }
    }
  }
  // A supabase/ folder inside another one is a project of its own (Hunt round 1, H1-13): a client package named
  // supabase (packages/supabase/schemas/*.ts) often holds the real project one level down, and folding it into the
  // outer folder hid every migration and function in it. Each file belongs to the deepest project that holds it.
  const kept = [...roots].sort((a, b) => a.length - b.length || compareBytes(a, b));

  return kept.map((root) => {
    const base = root === "supabase" ? "" : root.slice(0, -"/supabase".length);
    const mine = paths.filter((p) => p.startsWith(`${root}/`) && !kept.some((k) => k !== root && k.length > root.length && p.startsWith(`${k}/`)));
    const migDir = `${root}/migrations/`;
    const inMig = mine.filter((p) => p.startsWith(migDir));
    const direct = inMig.filter((p) => !p.slice(migDir.length).includes("/"));
    const applied = direct.filter((p) => isMigrationName(p));
    const notApplied = inMig.filter((p) => !applied.includes(p) && (p.endsWith(".sql") || p.endsWith(".SQL")));
    const schemas = mine.filter((p) => p.startsWith(`${root}/schemas/`) && p.endsWith(".sql")).sort(compareBytes);
    const seed = mine.includes(`${root}/seed.sql`) ? `${root}/seed.sql` : null;
    const fnDir = `${root}/functions/`;
    const functionNames = [...new Set(mine.filter((p) => p.startsWith(fnDir) && p.slice(fnDir.length).includes("/")).map((p) => p.slice(fnDir.length).split("/")[0]))]
      .filter((n) => !n.startsWith("_") && !n.startsWith("."))
      .sort(compareBytes);
    const migrations = sortMigrations(applied);
    const init = migrations.length ? INIT_SCHEMA_PATTERN.exec(baseName(migrations[0])) : null;
    const initMaybeSkipped = init && Number(init[1]) < INIT_SCHEMA_CUTOFF ? migrations[0] : null;
    return { root, base, migrations, lovableNamed: migrations.filter((p) => LOVABLE_NAME.test(baseName(p))).length, unclearNames: direct.filter((p) => !isMigrationName(p) && TYPED_DASH_NAME.test(baseName(p))).sort(compareBytes), migrationOrderAmbiguous: orderAmbiguous(migrations), initMaybeSkipped, notApplied: notApplied.sort(compareBytes), schemas, seed, functionsDir: `${root}/functions`, functionNames, files: mine };
  });
}
