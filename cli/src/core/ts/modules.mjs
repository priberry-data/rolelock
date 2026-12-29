// Load one edge function's files: the entry point plus the files it imports, inside supabase/ only, up to 3 levels
// (ARCHITECTURE A.5 step 2). The entry point is `entrypoint` from [functions.<name>] in the config when set (the
// Supabase CLI resolves it from the supabase/ folder: _Assumption_, see docs SECURITY-REVIEW "Windows hunt"), else
// functions/<name>/index.*. Import-map aliases come from the one map the Supabase CLI passes (a deploy command's
// --import-map, the configured `import_map`, deno.json / deno.jsonc / import_map.json next to the entry file, or
// supabase/functions/import_map.json); another visible map that sends an imported alias elsewhere is a partial read
// (Hunt round 3, H3-14, H3-15). Remote specifiers (npm:, jsr:, https:) are never followed; they are recognised by
// name in flow.mjs.
//
// Every reading limit is recorded as a "partial" reason; flow.mjs decides whether it matters (it does whenever the
// function touches a secret-key or unknown-privilege client).
import { CODE_EXTENSIONS, parseTs } from "./parse.mjs";
import { stripJsonc } from "../config.mjs";
import { buildScopes } from "./scope.mjs";
import { compareBytes } from "../util.mjs";

export const MAX_IMPORT_DEPTH = 3;

// posix join + normalise; returns null when the path climbs above the repo root.
export function joinPath(dir, rel) {
  const parts = dir ? dir.split("/") : [];
  for (const seg of rel.split("/")) {
    if (seg === "" || seg === ".") continue;
    if (seg === "..") {
      if (!parts.length) return null;
      parts.pop();
    } else parts.push(seg);
  }
  return parts.join("/");
}
const dirOf = (p) => (p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : "");

const isRemote = (s) => /^(npm:|jsr:|https?:|node:|data:|blob:)/.test(s);
// Bare specifiers that look like local aliases (not package names).
const looksLocalAlias = (s) => s.startsWith("@/") || s.startsWith("~/") || s.startsWith("#") || s.startsWith("$") || /\.(ts|tsx|js|mjs|jsx|mts)$/.test(s);

// A path from [functions.<name>] (entrypoint or import_map), relative to the supabase/ folder. Backslashes count as
// "/" (a Windows-style value means the same file). -> { path, source } or { reason, source } when it can't be
// followed: "unreadable" (not a string), "unresolved" (absolute, a drive letter or a URL), "outside" (above
// supabase/), "conflict" (the config files name different files).
export function configuredPath(project, list) {
  let found = null;
  for (const { value, source } of list) {
    if (typeof value !== "string" || !value || value.length > 1024) return { reason: "unreadable", source };
    const s = value.replace(/\\/g, "/");
    if (s.startsWith("/") || /^[A-Za-z][A-Za-z0-9+.-]*:/.test(s)) return { reason: "unresolved", source };
    const p = joinPath(project.root, s);
    if (!p || !p.startsWith(`${project.root}/`)) return { reason: "outside", source };
    if (found && found.path !== p) return { reason: "conflict", source };
    found = { path: p, source };
  }
  return found;
}

const MAP_NAMES = ["deno.json", "deno.jsonc", "import_map.json"];
const hasKey = (o, k) => o != null && typeof o === "object" && Object.hasOwn(o, k);

// Which import map Rolelock follows: an --import-map flag on the deploy command wins over everything, then the
// function's configured import_map, then the first of deno.json, deno.jsonc and import_map.json next to the ENTRY FILE,
// then supabase/functions/import_map.json. Only that map (and the map its "importMap" field names) resolves aliases.
// That order is what the deploy code of Supabase CLI 2.108.0 reads (Hunt round 3, H3-14 and H3-15); it is NOT what the
// local runtime does. Runtime check C3.2 (30 Nov 2026, `supabase start`, edge runtime v1.74.2) saw the function
// folder's deno.json win over the configured import_map. Whether `supabase functions deploy` agrees is unverified.
// So the order alone must never decide a result. It doesn't (test/ledger-r12.test.mjs, C3.2): when the two maps send
// an imported alias to different places, or only the map Rolelock didn't follow names it, the read is partial
// ("import-map-ambiguous", couldn't read: NOT CHECKED) whichever map the runtime uses. When only the followed map names
// the alias, the other map should run nothing there (under it the import should not resolve and the function should
// not start: inferred from C3.2, not run per layout), so following it hides nothing.
// Every other map Rolelock can see (the function folder's own map when the entry file lives elsewhere, a second map
// next to the entry file, supabase/functions/deno.json, supabase/import_map.json, supabase/deno.json) is kept as an
// "other" map: an alias the function imports that another map sends somewhere else is a partial read
// ("import-map-ambiguous"), so a leftover map can't decide the result either way.
// flags: readConfig().importMapFlags.
function readImportMaps(project, fnName, files, fnConfig, entry, flags) {
  const problems = [];
  let chosen = null;
  let decided = false; // a flag or the config named the map: never fall back to the folder's own map
  const fnFlags = (flags ?? []).filter((h) => h.functions.includes("*") || h.functions.includes(fnName));
  if (fnFlags.length) {
    decided = true;
    const paths = new Set();
    let bad = null;
    for (const h of fnFlags) {
      const p = flagPath(project, files, h);
      if (!p) {
        bad = h;
        break;
      }
      paths.add(p);
    }
    const at = bad ?? fnFlags[0];
    if (bad || paths.size !== 1) problems.push({ reason: at.reason ?? "import-map-deploy-flag", file: at.file, line: at.line });
    else chosen = [...paths][0];
  } else if (fnConfig?.importMaps?.length) {
    decided = true;
    const c = configuredPath(project, fnConfig.importMaps);
    if (c?.reason) problems.push({ reason: c.reason === "outside" ? "import-map-outside-supabase" : c.reason === "conflict" ? "import-map-conflict" : "import-map-unresolved", file: c.source, line: 0 });
    else if (c && !files.has(c.path)) problems.push({ reason: "import-map-not-found", file: c.source, line: 0 });
    else if (c) chosen = c.path;
  }
  const fnDir = `${project.root}/functions/${fnName}`;
  const entryDir = entry ? dirOf(entry) : fnDir;
  const present = (dir) => MAP_NAMES.map((n) => `${dir}/${n}`).filter((f) => files.has(f));
  if (!decided) chosen = present(entryDir)[0] ?? (files.has(`${project.root}/functions/import_map.json`) ? `${project.root}/functions/import_map.json` : null);
  const load = (file) => {
    if (!files.has(file)) return null;
    try {
      const v = JSON.parse(stripJsonc(files.get(file)));
      return v && typeof v === "object" ? v : null;
    } catch {
      problems.push({ reason: "import-map-unreadable", file, line: 1 });
      return null;
    }
  };
  // Deno also remaps specifiers that are paths or URLs ("./x.ts", "../dir/", "/x", "npm:x", "https://..."), and
  // "scopes" remap by the importing file's folder (29 Nov 2026: Deno 2.8.3 ran a secret-key helper this way while
  // Rolelock read the harmless file the path named). Rolelock resolves those specifiers by path and ignores scopes, so
  // a map that has either makes the read partial: never a guess about which file runs.
  const urlLike = (map) => {
    if (hasKey(map, "scopes") && map.scopes != null && (typeof map.scopes !== "object" || Object.keys(map.scopes).length)) return true;
    if (!map.imports || typeof map.imports !== "object") return false;
    return Object.keys(map.imports).some((k) => k.startsWith("./") || k.startsWith("../") || k.startsWith("/") || k === "." || k === ".." || /^[A-Za-z][A-Za-z0-9+.-]*:/.test(k));
  };
  // One map and the map its "importMap" field names: [{ file, imports }].
  const group = (file, checkUrl) => {
    const out = [];
    const add = (f, v) => {
      if (checkUrl && urlLike(v)) problems.push({ reason: "import-map-url-key", file: f, line: 1 });
      if (v.imports && typeof v.imports === "object") out.push({ file: f, imports: v.imports });
    };
    const v = load(file);
    if (!v) return out;
    add(file, v);
    if (typeof v.importMap === "string") {
      const target = joinPath(dirOf(file), v.importMap);
      if (target && !target.startsWith(`${project.root}/`)) {
        if (checkUrl) problems.push({ reason: "import-map-outside-supabase", file, line: 1 });
      } else if (target) {
        const m = load(target);
        if (m) add(target, m);
      }
    }
    return out;
  };
  const maps = chosen ? group(chosen, true) : [];
  const otherFiles = [
    ...present(entryDir),
    ...present(fnDir),
    `${project.root}/functions/deno.json`,
    `${project.root}/functions/deno.jsonc`,
    `${project.root}/functions/import_map.json`,
    `${project.root}/import_map.json`,
    `${project.root}/deno.json`,
    `${project.root}/deno.jsonc`,
  ];
  const others = [];
  for (const f of new Set(otherFiles)) {
    if (f === chosen || !files.has(f)) continue;
    // Path and URL keys count in every map Rolelock can see: whether Deno also finds one of these maps on its own is
    // not verified, and such a key remaps files Rolelock reads by path.
    const g = group(f, true);
    if (g.length) others.push(g);
  }
  // Any other JSON file in the project's supabase/ folder shaped like an import map (a top-level "imports" or
  // "scopes" object), such as import_map.prod.json, may be the map a deploy command hands over with --import-map,
  // wherever that command lives (deploy.sh, a justfile, CI config Rolelock doesn't read). It is compared like the
  // others (Hunt round 4, H4-15). A file that isn't valid JSON isn't a map anyone can use, so it is passed over, and
  // so is another function's own deno.json (supabase/functions/<other>/deno.json): it applies only to that function,
  // and one deno.json per function is the layout the fix hint asks for.
  const seenOther = new Set([chosen, ...otherFiles]);
  const fnsDir = `${project.root}/functions/`;
  const siblingOwnMap = (f) => {
    if (!f.startsWith(fnsDir)) return false;
    const parts = f.slice(fnsDir.length).split("/");
    return parts.length === 2 && parts[0] !== fnName && !parts[0].startsWith("_") && /^deno\.jsonc?$/i.test(parts[1]);
  };
  for (const [f, text] of files) {
    if (seenOther.has(f) || !f.startsWith(`${project.root}/`) || !/\.jsonc?$/i.test(f) || typeof text !== "string" || siblingOwnMap(f)) continue;
    if (!text.includes('"imports"') && !text.includes('"scopes"')) continue;
    let v = null;
    try {
      v = JSON.parse(stripJsonc(text));
    } catch {
      continue;
    }
    if (!v || typeof v !== "object" || Array.isArray(v)) continue;
    const isMap = (hasKey(v, "imports") && v.imports && typeof v.imports === "object") || (hasKey(v, "scopes") && v.scopes && typeof v.scopes === "object");
    if (!isMap) continue;
    const g = group(f, true);
    if (g.length) others.push(g);
    else if (urlLike(v)) problems.push({ reason: "import-map-url-key", file: f, line: 1 });
  }
  return { maps, others, problems };
}

// The file an --import-map flag names (H3-15): relative to the deploy file's folder (a package.json, Makefile or
// deno.json runs its commands there) or to the repo root (a workflow's default working directory), and inside
// supabase/. Null when it isn't a plain path, isn't found, or the two readings name different files.
function flagPath(project, files, h) {
  if (!h.path) return null;
  const inWorkflow = h.file.startsWith(".github/workflows/") || h.file.includes("/.github/workflows/");
  const bases = new Set(inWorkflow ? ["", project.base] : [dirOf(h.file)]);
  const found = new Set();
  for (const b of bases) {
    const p = joinPath(b, h.path);
    if (p && p.startsWith(`${project.root}/`) && files.has(p)) found.add(p);
  }
  return found.size === 1 ? [...found][0] : null;
}

// What an alias resolves to under one list of maps, as a comparable key: "l:<path>" for a local file, "r:<package>"
// for a remote package, or null when the maps don't name it.
function aliasKey(ms, spec) {
  const a = resolveAlias(ms, spec);
  if (!a) return null;
  if (isRemote(a.target) && !/^(npm|jsr):/.test(a.target)) return `r:${a.target}`;
  if (/^(npm|jsr):/.test(a.target)) return `r:${packageNameOf(a.target)}`;
  return `l:${a.target.startsWith("/") ? a.target : joinPath(a.base, a.target)}`;
}

// Packages that live in this repo (Hunt round 1, H1-16): the `name` of any deno.json or package.json Rolelock read,
// and every package.json dependency given as workspace:, file: or link:. Deno resolves a workspace member imported
// by that name (bare, jsr: or npm:) to the local folder; Rolelock doesn't follow workspaces, so such an import makes
// the read partial instead of passing as an outside package nobody needs to read.
// Only manifests the walker reads count (inside a supabase/ folder, at the repo root, or next to a supabase/
// folder), so scan() over a whole tree and scanDir() agree. A workspace member whose manifest isn't among them (or a
// glob) is unknown, and then every bare import that no import map resolves is partial too.
const PKG_FILES = new Set(["deno.json", "deno.jsonc", "package.json"]);
const localNamesCache = new WeakMap();
function localPackageNames(files) {
  if (localNamesCache.has(files)) return localNamesCache.get(files);
  const bases = new Set();
  for (const f of files.keys()) {
    const segs = f.split("/");
    for (let i = 0; i < segs.length - 1; i++) if (segs[i] === "supabase") bases.add(segs.slice(0, i).join("/"));
  }
  const dirOfFile = (f) => (f.includes("/") ? f.slice(0, f.lastIndexOf("/")) : "");
  const walkerReads = (f) => /(^|\/)supabase\//.test(f) || dirOfFile(f) === "" || bases.has(dirOfFile(f));
  const names = new Set();
  let unknownMembers = false;
  let linkedUnknown = false;
  for (const [file, text] of files) {
    if (!PKG_FILES.has(file.slice(file.lastIndexOf("/") + 1)) || !walkerReads(file) || typeof text !== "string" || text.length > 1024 * 1024) continue;
    let v = null;
    try {
      v = JSON.parse(stripJsonc(text));
    } catch {
      continue;
    }
    if (!v || typeof v !== "object") continue;
    if (typeof v.name === "string" && v.name) names.add(v.name);
    for (const k of ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"]) {
      const d = v[k];
      if (!d || typeof d !== "object") continue;
      for (const [n, ver] of Object.entries(d)) if (typeof ver === "string" && /^(workspace|file|link):/.test(ver)) names.add(n);
    }
    // "links" (Deno 2.x, formerly "patch") points jsr:/npm: names at local folders. A linked folder whose manifest
    // isn't read leaves every jsr:/npm: import unknown (verifier h1-16.f).
    for (const key of ["links", "patch"]) {
      if (v[key] == null) continue;
      if (!Array.isArray(v[key])) {
        linkedUnknown = true;
        continue;
      }
      for (const m of v[key]) {
        const dir = typeof m === "string" && !/[*?[{!]/.test(m) ? joinPath(dirOfFile(file), m.replace(/\/+$/, "")) ?? null : null;
        const man = dir === null ? null : PKG_FILES_LIST.map((n) => (dir ? `${dir}/${n}` : n)).find((f) => files.has(f) && walkerReads(f));
        if (!man) {
          linkedUnknown = true;
          continue;
        }
        try {
          const mv = JSON.parse(stripJsonc(files.get(man)));
          if (typeof mv?.name === "string" && mv.name) names.add(mv.name);
          else linkedUnknown = true;
        } catch {
          linkedUnknown = true;
        }
      }
    }
    const ws = Array.isArray(v.workspace) ? v.workspace : Array.isArray(v.workspaces) ? v.workspaces : Array.isArray(v.workspaces?.packages) ? v.workspaces.packages : v.workspace != null || v.workspaces != null ? [null] : [];
    for (const m of ws) {
      if (typeof m !== "string" || /[*?[{!]/.test(m)) {
        unknownMembers = true;
        continue;
      }
      const dir = joinPath(dirOfFile(file), m.replace(/\/+$/, "")) ?? null;
      if (dir === null || !PKG_FILES_LIST.some((n) => files.has(dir ? `${dir}/${n}` : n) && walkerReads(dir ? `${dir}/${n}` : n))) unknownMembers = true;
    }
  }
  const out = { names, unknownMembers, linkedUnknown };
  localNamesCache.set(files, out);
  return out;
}
const PKG_FILES_LIST = [...PKG_FILES];
// "@scope/name/sub@1" or "jsr:@scope/name@^1/sub" -> "@scope/name"; "pkg/x" -> "pkg".
function packageNameOf(spec) {
  const s = spec.replace(/^(npm|jsr):\/?/, "");
  const parts = s.split("/");
  const strip = (x) => (x.lastIndexOf("@") > 0 ? x.slice(0, x.lastIndexOf("@")) : x);
  return s.startsWith("@") ? (parts.length > 1 ? `${parts[0]}/${strip(parts[1])}` : null) : strip(parts[0]);
}

function resolveAlias(maps, spec) {
  for (const m of maps) {
    if (Object.hasOwn(m.imports, spec) && typeof m.imports[spec] === "string") return { target: m.imports[spec], base: dirOf(m.file) };
    let best = null;
    for (const k of Object.keys(m.imports)) {
      if (k.endsWith("/") && spec.startsWith(k) && typeof m.imports[k] === "string" && (!best || k.length > best.length)) best = k;
    }
    if (best) return { target: m.imports[best] + spec.slice(best.length), base: dirOf(m.file) };
  }
  return null;
}

// A shared file (_shared/cors.ts) is parsed once per scan, not once for every function that imports it. The tree and its
// scopes are only read after this, so functions can share them.
const parsedFiles = new WeakMap(); // files of one scan -> Map<path, parse result>
function parsedOnce(files, path) {
  let known = parsedFiles.get(files);
  if (!known) parsedFiles.set(files, (known = new Map()));
  let r = known.get(path);
  if (!r) known.set(path, (r = parseTs(path, files.get(path))));
  return r;
}

function findFile(files, path) {
  if (files.has(path)) return path;
  for (const ext of CODE_EXTENSIONS) if (files.has(path + ext)) return path + ext;
  for (const ext of CODE_EXTENSIONS) if (files.has(`${path}/index${ext}`)) return `${path}/index${ext}`;
  return null;
}

// The default entry point (no `entrypoint` in the config).
export function findEntry(project, fnName, files) {
  for (const ext of CODE_EXTENSIONS) {
    const p = `${project.root}/functions/${fnName}/index${ext}`;
    if (files.has(p)) return p;
  }
  return null;
}

// Specifiers in a parsed module: static imports, re-exports, dynamic import() and require().
function specifiersOf(ast) {
  const out = [];
  for (const s of ast.program.body) {
    if ((s.type === "ImportDeclaration" || s.type === "ExportAllDeclaration" || (s.type === "ExportNamedDeclaration" && s.source)) && s.source) {
      if (s.importKind === "type" || s.exportKind === "type") continue;
      // with { type: "json" } (or the older assert { type: "json" }): a JSON module, data rather than code.
      const json = [...(s.attributes ?? []), ...(s.assertions ?? [])].some((a) => (a.key?.name ?? a.key?.value) === "type" && a.value?.value === "json");
      out.push({ spec: s.source.value, line: s.loc?.start.line ?? 1, node: s, json });
    }
  }
  return out;
}

// Load a function: { name, entry, modules: Map<path, Module>, partial: [{reason, file, line}], unparsed: [...] }
// Module: { path, ast, scopes, imports: Map<spec, {kind:'local', path}|{kind:'remote', spec}|{kind:'unresolved'}> , depth }
// fnConfig: this function's entry in readConfig().functions ({ entrypoints, importMaps }), or undefined.
export function loadFunction(project, fnName, files, fnConfig, importMapFlags = []) {
  const fn = { name: fnName, dir: `${project.root}/functions/${fnName}`, entry: null, modules: new Map(), partial: [], unparsed: [], remote: new Set() };
  if (fnConfig?.entrypoints?.length) {
    // A configured entry point is the only one: never fall back to index.* (that file may be a harmless leftover).
    const c = configuredPath(project, fnConfig.entrypoints);
    if (c?.reason) {
      fn.partial.push({ reason: c.reason === "outside" ? "entrypoint-outside-supabase" : `entrypoint-${c.reason}`, file: c.source, line: 0 });
      return fn;
    }
    if (!files.has(c.path)) {
      fn.partial.push({ reason: "entrypoint-not-found", file: c.source, line: 0 });
      return fn;
    }
    fn.entry = c.path;
  } else fn.entry = findEntry(project, fnName, files);
  if (!fn.entry) {
    fn.partial.push({ reason: "no-entry-file", file: fn.dir, line: 0 });
    return fn;
  }
  // An entrypoint or import_map left in a config.toml the CLI ignores (config.json wins): a reading limit (H3-13).
  for (const ig of fnConfig?.ignored ?? []) fn.partial.push({ reason: ig.field === "entrypoints" ? "entrypoint-in-ignored-config" : "import-map-in-ignored-config", file: ig.source, line: 0 });
  const { maps, others, problems } = readImportMaps(project, fnName, files, fnConfig, fn.entry, importMapFlags);
  for (const p of problems) fn.partial.push(p);
  const queue = [{ path: fn.entry, depth: 0 }];
  const seen = new Set();
  while (queue.length) {
    const { path, depth } = queue.shift();
    if (seen.has(path)) continue;
    seen.add(path);
    const r = parsedOnce(files, path);
    if (!r.ok) {
      fn.unparsed.push({ file: path, line: r.line, col: r.col, code: r.code });
      continue;
    }
    const scopes = (r.scopes ??= buildScopes(r.ast));
    if (scopes.truncated) fn.partial.push({ reason: "file-too-complex", file: path, line: 1 });
    const mod = { path, ast: r.ast, scopes, imports: new Map(), depth };
    fn.modules.set(path, mod);
    const local = localPackageNames(files);
    for (const { spec, line, json } of specifiersOf(r.ast)) {
      const relative = spec.startsWith(".") || spec.startsWith("/");
      const named = !relative && (!isRemote(spec) || /^(npm|jsr):/.test(spec)) && local.names.has(packageNameOf(spec));
      const bareUnknown = (local.unknownMembers && !relative && !isRemote(spec) && !looksLocalAlias(spec)) || (local.linkedUnknown && /^(npm|jsr):/.test(spec));
      if ((named || bareUnknown) && !resolveAlias(maps, spec)) {
        fn.partial.push({ reason: "workspace-package-unresolved", file: path, line });
        mod.imports.set(spec, { kind: "unresolved", spec });
        continue;
      }
      if (isRemote(spec)) {
        mod.imports.set(spec, { kind: "remote", spec });
        fn.remote.add(spec);
        continue;
      }
      let target = null;
      let viaAlias = false;
      if (spec.startsWith("./") || spec.startsWith("../") || spec.startsWith("/")) {
        target = spec.startsWith("/") ? null : joinPath(dirOf(path), spec);
        if (spec.startsWith("/")) fn.partial.push({ reason: "absolute-import", file: path, line });
      } else {
        // Another map Rolelock can see sends this alias somewhere else: which file runs depends on which map the
        // bundler gets, so the read is partial (H3-14).
        const mine = aliasKey(maps, spec) ?? (looksLocalAlias(spec) ? "u" : `r:${packageNameOf(spec)}`);
        if (others.some((o) => {
          const k = aliasKey(o, spec);
          return k !== null && k !== mine;
        })) fn.partial.push({ reason: "import-map-ambiguous", file: path, line });
        const a = resolveAlias(maps, spec);
        if (a) {
          viaAlias = true;
          if (isRemote(a.target)) {
            mod.imports.set(spec, { kind: "remote", spec: a.target, alias: spec });
            fn.remote.add(a.target);
            continue;
          }
          target = a.target.startsWith("/") ? null : joinPath(a.base, a.target);
        } else if (looksLocalAlias(spec)) {
          fn.partial.push({ reason: "alias-unresolved", file: path, line });
          mod.imports.set(spec, { kind: "unresolved", spec });
          continue;
        } else {
          // A bare package name (resolved by Deno from package.json or the npm registry).
          mod.imports.set(spec, { kind: "remote", spec });
          fn.remote.add(spec);
          continue;
        }
      }
      if (!target || !target.startsWith(`${project.root}/`)) {
        fn.partial.push({ reason: viaAlias ? "alias-outside-supabase" : "import-outside-supabase", file: path, line });
        mod.imports.set(spec, { kind: "unresolved", spec });
        continue;
      }
      const found = findFile(files, target);
      if (!found) {
        fn.partial.push({ reason: "import-not-found", file: path, line });
        mod.imports.set(spec, { kind: "unresolved", spec });
        continue;
      }
      // A JSON module (Hunt round 2, H2-16): data, never code, and it can't make a client. It is checked as JSON and
      // never sent to the TypeScript parser.
      if (json || /\.jsonc?$/i.test(found)) {
        mod.imports.set(spec, { kind: "data", path: found });
        try {
          JSON.parse(files.get(found));
        } catch {
          fn.partial.push({ reason: "json-module-unparsed", file: found, line: 1 });
        }
        continue;
      }
      mod.imports.set(spec, { kind: "local", path: found });
      if (depth + 1 > MAX_IMPORT_DEPTH) {
        fn.partial.push({ reason: "import-depth", file: path, line });
        continue;
      }
      queue.push({ path: found, depth: depth + 1 });
    }
  }
  return fn;
}

export const _sorted = (s) => [...s].sort(compareBytes);
