// Supabase project config: supabase/config.toml and supabase/config.jsonc (ARCHITECTURE A.5 step 9, PRD §4.2 step 5).
// Read: verify_jwt, entrypoint and import_map per function, auth.enable_signup, api.schemas. Also the deploy-time `--no-verify-jwt` flag in
// package.json scripts, .github/workflows/*, Makefile and deno.json tasks, which overrides the config.
//
// Rules: an unreadable config is a read problem (NOT CHECKED), never "default on". When TOML and JSONC disagree,
// the less protected value wins. Function names come from the repo, so they live in a Map.
import { parse as parseToml } from "smol-toml";
import { preParseCheck } from "./sql/parse.mjs";
import { DEPLOY_NAMES } from "./projects.mjs";

// Spellings of the default schema folder (supabase/schemas, which Rolelock reads in full).
const SCHEMA_DEFAULTS = new Set(["./schemas", "schemas", "./schemas/", "schemas/"]);
const CONFIG_LIMITS = { maxBytes: 1024 * 1024, maxDepth: 64, maxTokens: 200000 };

// JSON with comments and trailing commas -> JSON, in two linear passes. Strings are copied untouched. Pass 1 drops
// // and /* */ comments; pass 2 drops a comma whose next character outside whitespace is } or ]. Two passes, so a
// comment between the comma and the bracket (", // note\n}", Deno and JSONC allow it) no longer keeps the comma
// (Hunt round 2, H2-17).
export function stripJsonc(text) {
  return dropTrailingCommas(dropComments(text));
}
// The end of the string that starts at i (text[i] is '"'): the index after its closing quote.
function stringEnd(text, i) {
  let j = i + 1;
  while (j < text.length && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
  return Math.min(j + 1, text.length);
}
function dropComments(text) {
  let out = "";
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text[i];
    if (c === '"') {
      const j = stringEnd(text, i);
      out += text.slice(i, j);
      i = j;
      continue;
    }
    if (c === "/" && text[i + 1] === "/") {
      while (i < n && text[i] !== "\n") i++;
      continue;
    }
    if (c === "/" && text[i + 1] === "*") {
      const e = text.indexOf("*/", i + 2);
      i = e < 0 ? n : e + 2;
      out += " ";
      continue;
    }
    out += c;
    i++;
  }
  return out;
}
function dropTrailingCommas(text) {
  let out = "";
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text[i];
    if (c === '"') {
      const j = stringEnd(text, i);
      out += text.slice(i, j);
      i = j;
      continue;
    }
    if (c === ",") {
      let j = i + 1;
      while (j < n && (text[j] === " " || text[j] === "\t" || text[j] === "\n" || text[j] === "\r")) j++;
      if (text[j] === "}" || text[j] === "]") {
        i++;
        continue;
      }
    }
    out += c;
    i++;
  }
  return out;
}

const own = (o, k) => o != null && typeof o === "object" && Object.hasOwn(o, k);

function readOne(path, text, kind) {
  const pre = preParseCheck(text, CONFIG_LIMITS);
  if (pre) return { ok: false, code: pre.code };
  try {
    const value = kind === "toml" ? parseToml(text) : JSON.parse(stripJsonc(text));
    if (!value || typeof value !== "object" || Array.isArray(value)) return { ok: false, code: "config-not-an-object" };
    return { ok: true, value };
  } catch (e) {
    return { ok: false, code: e instanceof RangeError ? "config-too-deep" : "config-unparsed" };
  }
}

// Find `--no-verify-jwt` in deploy scripts. Returns [{ file, line, functions: [name] | ['*'] }].
// Plain string scanning per line, no regex over file text.
export function findNoVerifyJwt(path, text) {
  const hits = [];
  if (text.indexOf("--no-verify-jwt") < 0) return hits;
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.indexOf("--no-verify-jwt") < 0) continue;
    const words = line.length > 20000 ? [] : line.split(/[\s"'`;&|()]+/).filter(Boolean);
    const fns = [];
    for (let w = 0; w < words.length - 2; w++) {
      if (words[w] === "functions" && words[w + 1] === "deploy") {
        for (let k = w + 2; k < words.length && !words[k].startsWith("-") && words[k] !== "supabase" && words[k] !== "npx"; k++) {
          if (/^[A-Za-z0-9_-]{1,128}$/.test(words[k])) fns.push(words[k]);
        }
      }
    }
    hits.push({ file: path, line: i + 1, functions: fns.length ? fns : ["*"] });
  }
  return hits;
}

// `supabase functions deploy [names] --import-map <file>` (or --import-map=<file>) in a deploy file (Hunt round 3,
// H3-15). Lines ending in a backslash are joined first. An --import-map that can't be tied to a deploy command on its
// line (a YAML folded block, a line too long to split) counts for every function with no path, so it is NOT
// CHECKED, never ignored; one on a `functions serve` or `deno` command is local tooling and is skipped.
// -> [{ file, line, functions: [names] or ["*"], path: string or null (not a plain path, or not tied to a command) }]
export function findImportMapFlag(path, text) {
  const hits = [];
  if (typeof text !== "string" || text.indexOf("--import-map") < 0) return hits;
  const physical = text.split("\n");
  // Logical lines are built in one pass (Hunt round 4, H4-17): the pieces are collected and joined once, and the
  // trailing backslash is found by scanning back from the end. Before, every continuation re-tested and re-copied the
  // growing line, which was quadratic. A logical line longer than MAX_LOGICAL that mentions --import-map counts for
  // every function with no path (NOT CHECKED), like a line too long to split.
  const MAX_LOGICAL = 20000;
  const strip = (s) => (s.endsWith("\r") ? s.slice(0, -1) : s);
  // Index of the continuation backslash (a backslash followed only by spaces), or -1.
  const contAt = (s) => {
    let j = s.length;
    while (j > 0 && (s[j - 1] === " " || s[j - 1] === "\t" || s[j - 1] === "\r" || s[j - 1] === "\f" || s[j - 1] === "\v")) j--;
    return j > 0 && s[j - 1] === "\\" ? j - 1 : -1;
  };
  const logical = [];
  for (let i = 0; i < physical.length; i++) {
    const start = i;
    let cur = strip(physical[i]);
    const pieces = [];
    let len = 0;
    let capped = false;
    let mentions = false;
    for (let b = contAt(cur); b >= 0 && i + 1 < physical.length; b = contAt(cur)) {
      const piece = `${cur.slice(0, b)} `;
      if (piece.includes("--import-map")) mentions = true;
      len += piece.length;
      if (len > MAX_LOGICAL) capped = true;
      else pieces.push(piece);
      cur = strip(physical[++i]);
    }
    if (cur.includes("--import-map")) mentions = true;
    if (capped || len + cur.length > MAX_LOGICAL) {
      if (mentions) logical.push({ line: null, at: start + 1 });
      continue;
    }
    pieces.push(cur);
    logical.push({ line: pieces.join(""), at: start + 1 });
  }
  for (const { line, at } of logical) {
    if (line === null) {
      hits.push({ file: path, line: at, functions: ["*"], path: null });
      continue;
    }
    if (line.indexOf("--import-map") < 0) continue;
    const words = line.length > 20000 ? null : line.split(/[\s"'`;&|()]+/).filter(Boolean);
    if (!words) {
      hits.push({ file: path, line: at, functions: ["*"], path: null });
      continue;
    }
    let deploy = -1;
    for (let w = 0; w < words.length - 1; w++) if (words[w] === "functions" && words[w + 1] === "deploy") deploy = w;
    if (deploy < 0) {
      const tooling = words.some((w, k) => (w === "functions" && words[k + 1] === "serve") || w === "deno" || w.endsWith("/deno"));
      if (!tooling) hits.push({ file: path, line: at, functions: ["*"], path: null });
      continue;
    }
    const fns = [];
    for (let k = deploy + 2; k < words.length && !words[k].startsWith("-") && words[k] !== "supabase" && words[k] !== "npx"; k++) {
      if (/^[A-Za-z0-9_-]{1,128}$/.test(words[k])) fns.push(words[k]);
    }
    for (let w = deploy + 2; w < words.length; w++) {
      let value = null;
      if (words[w] === "--import-map") value = words[w + 1] ?? null;
      else if (words[w].startsWith("--import-map=")) value = words[w].slice("--import-map=".length);
      else continue;
      // A variable, a home-relative path or anything else that isn't a plain relative path can't be followed.
      const plain = typeof value === "string" && value.length <= 1024 && /^[A-Za-z0-9._/\\-]+$/.test(value) && !value.startsWith("-");
      hits.push({ file: path, line: at, functions: fns.length ? fns : ["*"], path: plain ? value.replace(/\\/g, "/") : null });
    }
  }
  return hits;
}

// project: { root: 'supabase' path prefix, base: folder that holds supabase/ ('' at the repo root) }
// files: Map<path, text> of everything the walker read.
export function readConfig(project, files) {
  const cfg = {
    sources: [],
    verifyJwt: new Map(),
    functions: new Map(), // name -> { entrypoints: [{ value, source }], importMaps: [{ value, source }] }
    noVerifyJwt: [],
    auth: { enableSignup: null, source: null },
    api: { schemas: null, source: null, extraSearchPath: null },
    problems: [],
    customSqlPaths: [], // [{ key, file }]: seed or schema files moved away from where Rolelock reads them
  };
  const set = (name, value, source) => {
    const prev = cfg.verifyJwt.get(name);
    // Disagreement between files: the less protected value (false) wins.
    if (!prev || (prev.value && !value)) cfg.verifyJwt.set(name, { value, source });
  };
  // One block of settings: the top level of a config file, or one [remotes.<name>] block in it.
  function applyBlock(v, file, remote) {
    if (own(v, "functions") && v.functions && typeof v.functions === "object") {
      for (const name of Object.keys(v.functions)) {
        const fn = v.functions[name];
        // `entrypoint` and `import_map` change which files the Supabase CLI deploys for this function. Every value
        // is kept (raw, with the file it came from); ts/modules.mjs resolves them and reports anything it can't
        // follow as a partial read, so a configured file is never swapped for a leftover index.ts.
        for (const [key, field] of [["entrypoint", "entrypoints"], ["import_map", "importMaps"]]) {
          if (!own(fn, key)) continue;
          if (!cfg.functions.has(name)) cfg.functions.set(name, { entrypoints: [], importMaps: [] });
          cfg.functions.get(name)[field].push(remote ? { value: fn[key], source: file, remote } : { value: fn[key], source: file });
        }
        if (!own(fn, "verify_jwt")) continue;
        const val = fn.verify_jwt;
        // Anything but a real `true` counts as off: a typo must not read as protected.
        set(name, val === true, file);
      }
    }
    if (own(v, "auth") && own(v.auth, "enable_signup")) {
      const val = v.auth.enable_signup;
      if (cfg.auth.enableSignup === null || val !== false) cfg.auth = { enableSignup: val === false ? false : true, source: file };
    }
    // [db.seed] sql_paths and [db.migrations] schema_paths (and the experimental declarative schema folder) move the
    // seed and schema files the Supabase CLI uses. Rolelock reads only supabase/seed.sql and supabase/schemas/, so
    // any other value is NOT CHECKED (29 Nov 2026), never a silent CLEAR over files nobody analysed. The stock
    // `supabase init` values (sql_paths = ["./seed.sql"], schema_paths = []) stay quiet.
    for (const [key, val, ok] of [
      ["db.seed.sql_paths", own(v, "db") && own(v.db, "seed") ? v.db.seed : undefined, (x) => Array.isArray(x) && x.every((e) => e === "./seed.sql" || e === "seed.sql")],
      ["db.migrations.schema_paths", own(v, "db") && own(v.db, "migrations") ? v.db.migrations : undefined, (x) => Array.isArray(x) && x.every((e) => SCHEMA_DEFAULTS.has(e))],
    ]) {
      const field = key.slice(key.lastIndexOf(".") + 1);
      if (own(val, field) && !ok(val[field])) cfg.customSqlPaths.push({ key, file });
    }
    if (own(v, "experimental") && own(v.experimental, "pgdelta") && own(v.experimental.pgdelta, "declarative_schema_path")) {
      const d = v.experimental.pgdelta.declarative_schema_path;
      if (!(d === "" || SCHEMA_DEFAULTS.has(d))) cfg.customSqlPaths.push({ key: "experimental.pgdelta.declarative_schema_path", file });
    }
    if (own(v, "api") && own(v.api, "schemas") && Array.isArray(v.api.schemas)) {
      const list = v.api.schemas.filter((s) => typeof s === "string");
      cfg.api = { ...cfg.api, schemas: [...new Set([...(cfg.api.schemas ?? []), ...list])], source: file };
    }
    // [api] extra_search_path: PostgREST puts these schemas after the request's schema on every API request, so an
    // owner-rights function without SET search_path resolves unqualified names through them (Hunt round 4, H4-14).
    if (own(v, "api") && own(v.api, "extra_search_path") && Array.isArray(v.api.extra_search_path)) {
      const list = v.api.extra_search_path.filter((s) => typeof s === "string");
      cfg.api = { ...cfg.api, extraSearchPath: [...new Set([...(cfg.api.extraSearchPath ?? []), ...list])] };
    }
  }
  for (const [file, kind] of [[`${project.root}/config.toml`, "toml"], [`${project.root}/config.jsonc`, "jsonc"], [`${project.root}/config.json`, "jsonc"]]) {
    if (!files.has(file)) continue;
    cfg.sources.push(file);
    const r = readOne(file, files.get(file), kind);
    if (!r.ok) {
      cfg.problems.push({ file, code: r.code });
      continue;
    }
    const v = r.value;
    applyBlock(v, file, null);
    // [remotes.<name>] blocks override the config for the project they deploy to (a branch or production), with
    // the same keys as the top level (Hunt round 1, H1-15). Each is read like the top level, so the less protected
    // value still wins, and an entrypoint or import map set only for a remote counts as a second, different value
    // (the base deploy still uses the default), which the function loader reports as a conflict, never a CLEAR.
    if (own(v, "remotes")) {
      const rem = v.remotes;
      if (!rem || typeof rem !== "object" || Array.isArray(rem)) cfg.problems.push({ file, code: "config-remotes-unreadable" });
      else {
        for (const name of Object.keys(rem)) {
          const b = rem[name];
          if (!b || typeof b !== "object" || Array.isArray(b)) {
            cfg.problems.push({ file, code: "config-remotes-unreadable" });
            continue;
          }
          applyBlock(b, file, name);
        }
      }
    }
  }
  // The Supabase CLI loads supabase/config.json when it exists and then ignores config.toml (read from the CLI's own
  // loader, 2.108.0). An entrypoint or import_map left in the ignored config.toml names a file the CLI doesn't
  // deploy, so it is dropped here and the loader reports it as a reading limit (Hunt round 3, H3-13). config.jsonc's
  // precedence is inferred, not read: a value set in both files is kept from both (two different files are a
  // conflict), and one set only in config.toml is dropped and reported the same way.
  const tomlFile = `${project.root}/config.toml`;
  const jsonFile = `${project.root}/config.json`;
  const jsoncFile = `${project.root}/config.jsonc`;
  if (files.has(tomlFile) && (files.has(jsonFile) || files.has(jsoncFile))) {
    for (const fc of cfg.functions.values()) {
      for (const field of ["entrypoints", "importMaps"]) {
        if (!fc[field].some((e) => e.source === tomlFile)) continue;
        if (!files.has(jsonFile) && fc[field].some((e) => e.source === jsoncFile)) continue;
        // The same file named in config.json too: dropping the config.toml copy changes nothing.
        const norm = (v) => (typeof v === "string" ? v.replace(/\\/g, "/").replace(/^(\.\/)+/, "") : null);
        const kept = new Set(fc[field].filter((e) => e.source !== tomlFile).map((e) => norm(e.value)));
        const same = fc[field].filter((e) => e.source === tomlFile).every((e) => norm(e.value) !== null && kept.has(norm(e.value)));
        fc[field] = fc[field].filter((e) => e.source !== tomlFile);
        if (!same) (fc.ignored ??= []).push({ field, source: tomlFile });
      }
    }
  }
  // Function settings set only under a remote: the base deploy still uses the default entry point and import map.
  for (const [name, fc] of cfg.functions) {
    if (fc.entrypoints.length && fc.entrypoints.every((e) => e.remote)) fc.entrypoints.push({ value: `./functions/${name}/index.ts`, source: fc.entrypoints[0].source, implied: true });
    if (fc.importMaps.length && fc.importMaps.every((e) => e.remote)) fc.importMaps.push({ value: `./functions/${name}/deno.json`, source: fc.importMaps[0].source, implied: true });
  }
  // Deploy scripts that pass --no-verify-jwt (they override the config at deploy time).
  for (const [file, text] of files) if (isDeployFile(project, file)) for (const h of findNoVerifyJwt(file, text)) cfg.noVerifyJwt.push(h);
  // Deploy commands that pass --import-map (it wins over every per-function import map) (H3-15).
  cfg.importMapFlags = [];
  for (const [file, text] of files) if (isDeployFile(project, file)) for (const h of findImportMapFlag(file, text)) cfg.importMapFlags.push(h);
  // A deploy step that runs a script Rolelock wasn't given (bash scripts/deploy-functions.sh, just deploy) may pass
  // --import-map to a map anywhere in the repo (verifier r4 H415): which map the bundler gets is unknown, so every
  // function's imports are a partial read until that script is in the files or the step is written out.
  for (const [file, text] of files) if (isDeployFile(project, file)) {
    const wf = file.startsWith(".github/") || file.includes("/.github/");
    const bases = wf ? [...new Set(["", project.base ?? ""])] : null;
    for (const h of findHiddenDeployScript(file, text, (f) => files.has(f) && isDeployFile(project, f), bases)) cfg.importMapFlags.push(h);
  }
  return cfg;
}

const SCRIPT_EXT = /\.(sh|bash|zsh|ps1|mjs|cjs|js|ts|py|rb)$/;
const RUNNERS = new Set(["bash", "sh", "zsh", "source", ".", "node", "tsx", "ts-node", "bun", "python", "python3", "ruby", "pwsh"]);
// Package runners that start another tool: npx tsx scripts/x.ts, bunx tsx ..., pnpm dlx / exec, yarn dlx / exec.
const PKG_RUNNERS = new Set(["npx", "bunx", "pnpx"]);
const TASK_RUNNERS = new Map([["just", ["justfile", "Justfile", ".justfile"]], ["task", ["Taskfile.yml", "Taskfile.yaml", "taskfile.yml", "taskfile.yaml"]]]);
// The commands a deploy file holds, as text: package.json "scripts" and deno.json "tasks" values, Makefile recipe
// lines, justfile recipe lines, and workflow or action `run:` values (one line or a block). -> [{ text, line }]
function deployCommands(path, text) {
  const name = path.slice(path.lastIndexOf("/") + 1);
  const out = [];
  if (/\.jsonc?$/.test(name)) {
    let v = null;
    try {
      v = JSON.parse(stripJsonc(text));
    } catch {
      return out;
    }
    for (const key of ["scripts", "tasks"]) {
      const o = v?.[key];
      if (!o || typeof o !== "object") continue;
      for (const [k, c] of Object.entries(o)) {
        const cmd = typeof c === "string" ? c : typeof c?.command === "string" ? c.command : null;
        if (cmd === null) continue;
        const at = text.indexOf(cmd);
        out.push({ text: cmd, key: k, line: at < 0 ? 1 : text.slice(0, at).split("\n").length });
      }
    }
    return out;
  }
  const lines = text.split("\n").map((l) => (l.endsWith("\r") ? l.slice(0, -1) : l));
  if (/\.ya?ml$/.test(name)) {
    for (let i = 0; i < lines.length; i++) {
      const m = /^(\s*)(?:-\s+)?run:\s*(.*)$/.exec(lines[i]);
      if (!m) continue;
      const v = m[2].trim();
      if (v && !/^[|>][-+]?$/.test(v)) {
        out.push({ text: v, line: i + 1 });
        continue;
      }
      const ind = m[1].length;
      for (let j = i + 1; j < lines.length; j++) {
        if (lines[j].trim() === "") continue;
        if (lines[j].length - lines[j].trimStart().length <= ind) break;
        out.push({ text: lines[j].trim(), line: j + 1 });
      }
    }
    return out;
  }
  const make = /akefile$/i.test(name);
  lines.forEach((l, i) => {
    if (make ? l.startsWith("\t") : /^\s+\S/.test(l)) out.push({ text: l.trim().replace(/^@/, ""), line: i + 1 });
  });
  return out;
}
// A deploy step that runs a script or task file Rolelock doesn't read. Only words in command position count: the
// first word of a command (after VAR=value prefixes), or a runner's first argument that isn't a flag (bash x.sh,
// deno run x.ts). Redirect targets and plain arguments (> types.ts, deno check x.ts) are not commands.
// readable(path): is that file one whose commands Rolelock reads (a deploy file it was given)? A script that is merely
// present (scan() may be handed the whole tree) is not read, so scan() and scanDir() agree. bases: the folders a
// relative path in this file is read from.
// -> [{ file, line, functions: ["*"], path: null, reason: "deploy-script-unread" }]
export function findHiddenDeployScript(path, text, readable, bases = null) {
  const hits = [];
  if (typeof text !== "string" || text.length > 4 * 1024 * 1024) return hits;
  const dirs = bases ?? [path.includes("/") ? path.slice(0, path.lastIndexOf("/")) : ""];
  const join = (dir, p) => {
    const parts = (dir ? `${dir}/${p}` : p).replace(/\\/g, "/").split("/");
    const out = [];
    for (const seg of parts) {
      if (seg === "" || seg === ".") continue;
      if (seg === "..") {
        if (!out.length) return null;
        out.pop();
      } else out.push(seg);
    }
    return out.join("/");
  };
  const anyReadable = (p) => dirs.some((d) => {
    const j = join(d, p);
    return j !== null && readable(j);
  });
  const fileLike = (w) => w.length <= 512 && /^[A-Za-z0-9._/\\-]+$/.test(w) && !w.startsWith("-") && (w.includes("/") || SCRIPT_EXT.test(w));
  for (const c of deployCommands(path, text)) {
    if (hits.length >= 20) break;
    if (c.text.length > 20000 || !/deploy|functions|supabase/i.test(`${c.key ?? ""} ${c.text}`)) continue;
    let hidden = false;
    for (const seg of c.text.split(/&&|\|\||[;|]/)) {
      const words = seg.trim().split(/\s+/).map((w) => w.replace(/^["'`(]+|["'`)]+$/g, "")).filter(Boolean);
      let k = 0;
      while (k < words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[k])) k++;
      if (["sudo", "exec", "time", "env"].includes(words[k])) k++;
      // (30 Nov 2026) npx tsx scripts/x.ts, pnpm exec tsx ...: the tool after the package runner is the command.
      if (PKG_RUNNERS.has(words[k])) {
        k++;
        while (k < words.length && words[k].startsWith("-")) k++;
      } else if ((words[k] === "pnpm" || words[k] === "yarn") && (words[k + 1] === "dlx" || words[k + 1] === "exec")) k += 2;
      const cmd = words[k];
      if (!cmd) continue;
      const args = words.slice(k + 1);
      const firstArg = (from = 0) => args.slice(from).find((w) => !w.startsWith("-")) ?? null;
      let cand = null;
      if (fileLike(cmd) && (cmd.startsWith("./") || cmd.startsWith("../") || cmd.includes("/")) && !/^(npm|jsr|https?|node):/.test(cmd)) cand = cmd;
      else if (cmd === "bun" && args[0] === "run") cand = firstArg(1);
      else if (RUNNERS.has(cmd)) cand = firstArg();
      else if (cmd === "deno" && args[0] === "run") cand = firstArg(1);
      if (cand && fileLike(cand) && !anyReadable(cand)) hidden = true;
      if (TASK_RUNNERS.has(cmd) && !TASK_RUNNERS.get(cmd).some((n) => anyReadable(n))) hidden = true;
      if (hidden) break;
    }
    if (hidden) hits.push({ file: path, line: c.line, functions: ["*"], path: null, reason: "deploy-script-unread" });
  }
  return hits;
}


// Files that can carry a deploy command for this project: workflows anywhere, and package.json, Makefile and
// deno.json at the repo root, next to the supabase/ folder, or inside it.
export function isDeployFile(project, file) {
  const name = file.slice(file.lastIndexOf("/") + 1);
  if (file.startsWith(".github/workflows/") || file.includes("/.github/workflows/")) return name.endsWith(".yml") || name.endsWith(".yaml");
  // Composite actions (.github/actions/<name>/action.yml), where a deploy step usually lives (Hunt round 4, H4-15).
  if (file.startsWith(".github/actions/") || file.includes("/.github/actions/")) return name === "action.yml" || name === "action.yaml";
  if (!DEPLOY_NAMES.has(name)) return false;
  const dir = file.length > name.length ? file.slice(0, file.length - name.length - 1) : "";
  return dir === "" || dir === project.base || dir === project.root || dir.startsWith(`${project.root}/`);
}

// What protects function `name` at deploy time: { value, source, overriddenBy }.
// value true = verify_jwt on (the default): any holder of the public key can still call it (FACTS-platform 1.4).
export function verifyJwtFor(cfg, name) {
  const c = cfg.verifyJwt.get(name);
  const overriddenBy = cfg.noVerifyJwt.filter((h) => h.functions.includes("*") || h.functions.includes(name));
  if (overriddenBy.length) return { value: false, source: "deploy-flag", overriddenBy };
  if (c) return { value: c.value, source: c.source, overriddenBy: [] };
  return { value: true, source: "default", overriddenBy: [] };
}
