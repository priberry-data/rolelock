// Read a project folder safely (ARCHITECTURE A.10, THREAT-MODEL SR-01, SR-02, SR-04).
// - Symlinks and junctions are never followed; only regular files are opened, with O_NOFOLLOW and O_NONBLOCK where
//   the OS has them, and each opened file must still be the same regular file and sit under the root.
// - node_modules and .git are skipped. Caps on entries, files, per-file and total bytes.
// - Only the files Rolelock analyses are read: code, SQL and config under any supabase/ folder, plus deploy scripts
//   (package.json, Makefile, deno.json, .github/workflows/*) next to it, and .launch-blockers-ignore at the root.
//   Deploy files inside a supabase/ folder are read too (29 Nov 2026: a Makefile there was read by scan() in memory
//   but never from disk).
// - Letter case (29 Nov 2026): names are matched byte for byte, as before. Every file path seen (read or not) is also
//   checked with the core's findCaseVariants(), so supabase/Migrations, a Supabase/ project folder or Package.json is
//   reported (caseVariants) and the core makes it NOT CHECKED. Nothing is folded and read as if correctly named.
// Errors never carry file contents.
import fs from "node:fs";
import path from "node:path";
import { decodeIgnoreBytes } from "./ignore.mjs";
import { normalizeText } from "../core/util.mjs";
import { DEPLOY_NAMES, PLACEHOLDER_TEST, SUPABASE_EXT, findCaseVariants, foldCase, placeholderSpot } from "../core/projects.mjs";

export const WALK_LIMITS = Object.freeze({ maxEntries: 200000, maxFiles: 5000, maxFileBytes: 4 * 1024 * 1024, maxTotalBytes: 64 * 1024 * 1024, maxDepth: 40 });
const SKIP_DIRS = new Set(["node_modules", ".git"]);
const WIN_RESERVED = /^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$/i;
export const IGNORE_FILE = ".launch-blockers-ignore";

export class WalkError extends Error {
  constructor(code) {
    super(`cannot read the folder (${code})`);
    this.code = code;
  }
}

// UNC and device paths are refused (\\host\share, \\?\..., \\.\...), and Windows reserved names.
export function refuseRoot(p) {
  const s = String(p ?? "");
  if (!s) return "empty-path";
  if (s.startsWith("\\\\") || s.startsWith("//")) return "unc-or-device-path";
  if (WIN_RESERVED.test(path.win32.basename(s)) || WIN_RESERVED.test(path.posix.basename(s))) return "reserved-name";
  if (s.includes(String.fromCharCode(0))) return "bad-path";
  return null;
}

const extOf = (name) => {
  const i = name.lastIndexOf(".");
  return i > 0 ? name.slice(i).toLowerCase() : "";
};

function isRelevant(rel, supabaseRoots) {
  const name = rel.slice(rel.lastIndexOf("/") + 1);
  const dir = rel.includes("/") ? rel.slice(0, rel.lastIndexOf("/")) : "";
  for (const r of supabaseRoots) {
    if (rel.startsWith(`${r}/`)) return SUPABASE_EXT.has(extOf(name)) || DEPLOY_NAMES.has(name);
  }
  if (dir === "" && name === IGNORE_FILE) return true;
  const bases = new Set(["", ...[...supabaseRoots].map((r) => (r === "supabase" ? "" : r.slice(0, -"/supabase".length)))]);
  if (DEPLOY_NAMES.has(name) && bases.has(dir)) return true;
  for (const b of bases) {
    const wf = b ? `${b}/.github/workflows` : ".github/workflows";
    if (dir === wf && (name.endsWith(".yml") || name.endsWith(".yaml"))) return true;
    // Composite actions, the usual home of a deploy step (Hunt round 4, H4-15).
    const ac = b ? `${b}/.github/actions/` : ".github/actions/";
    if (dir.startsWith(ac) && (name === "action.yml" || name === "action.yaml")) return true;
  }
  return false;
}
// Files read only for the commands in them (deploy files): plain ASCII command words are all that is scanned, so a
// Windows-1252 comment (a maintainer's name) must not cost the read (H4-16). Code, SQL and anything under a supabase/
// folder (a function's own deno.json is an import map) stay strict UTF-8.
const isDeployName = (rel) => {
  if (rel === "supabase" || rel.startsWith("supabase/") || rel.includes("/supabase/")) return false;
  const name = rel.slice(rel.lastIndexOf("/") + 1);
  return DEPLOY_NAMES.has(name) || name.endsWith(".yml") || name.endsWith(".yaml");
};

// A skipped path counts against the read when it is in a project, or could itself be (or hide) one. A segment named
// supabase in any letter case counts (a Supabase/ folder is a project to the Supabase CLI on Windows and macOS).
const inProject = (rel, supabaseRoots) => rel.split("/").some((s) => foldCase(s) === "supabase") || [...supabaseRoots].some((r) => rel === r || rel.startsWith(`${r}/`));

const decodeDeploy = (buf) => {
  const r = decodeUtf8(buf);
  // latin1 never throws (a Node build without full ICU has no windows-1252 decoder) and is the same for ASCII words.
  return r.skip === "not-utf8" ? { text: Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength).toString("latin1") } : r;
};
const decodeUtf8 = (buf) => {
  try {
    return { text: new TextDecoder("utf-8", { fatal: true }).decode(buf) };
  } catch {
    return { skip: "not-utf8" };
  }
};

// Git for Windows checks a symlink out as a small regular file holding the link's target (core.symlinks=false, its
// default). On Mac and Linux the same commit has a real symlink, which is skipped and counted as not read. The core's
// placeholderSpot() says where such a file could be and how to test its text (shared with scan() in memory, so both
// agree); the walker applies it to the files it doesn't read.
const PLACEHOLDER_MAX = 4096;

function readRegularFile(abs, lst, realRoot, limits, decode = decodeUtf8) {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0);
  let fd;
  try {
    fd = fs.openSync(abs, flags);
  } catch {
    return { skip: "open-failed" };
  }
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) return { skip: "not-regular-file" };
    if (lst.ino && st.ino && (lst.ino !== st.ino || lst.dev !== st.dev)) return { skip: "changed-while-reading" };
    if (st.size > limits.maxFileBytes) return { skip: "too-large", size: st.size };
    let real;
    try {
      real = fs.realpathSync.native(abs);
    } catch {
      return { skip: "open-failed" };
    }
    if (real !== realRoot && !real.startsWith(realRoot.endsWith(path.sep) ? realRoot : realRoot + path.sep)) return { skip: "outside-root" };
    const buf = Buffer.alloc(st.size);
    let off = 0;
    while (off < st.size) {
      const n = fs.readSync(fd, buf, off, st.size - off, off);
      if (n <= 0) break;
      off += n;
    }
    const d = decode(buf.subarray(0, off));
    if (d.skip) return { skip: d.skip };
    return { text: d.text, bytes: off };
  } finally {
    fs.closeSync(fd);
  }
}

const ENTRY_FILE = /^index\.(ts|tsx|js|jsx|mjs|mts)$/;
function hasEntryFile(dir) {
  try {
    return fs.readdirSync(dir, { withFileTypes: true }).some((d) => ENTRY_FILE.test(d.name) && (d.isFile() || d.isSymbolicLink()));
  } catch {
    return true; // can't tell: count it as not read
  }
}

// A small file in a placeholder spot: read it (same safe open) and test its text. Can't read it: count it as one.
function isPlaceholder(abs, realRoot, limits, test) {
  let lst;
  try {
    lst = fs.lstatSync(abs);
  } catch {
    return true;
  }
  if (!lst.isFile()) return true;
  if (lst.size === 0 || lst.size > PLACEHOLDER_MAX) return false;
  const r = readRegularFile(abs, lst, realRoot, limits);
  if (r.skip === "not-utf8") return false;
  return r.skip ? true : test(normalizeText(r.text)); // as the core sees it, so LF and CRLF checkouts agree
}

// -> { root, files: [{ path, text }], ignoreText, ignoreSkipped, skipped: [{ path, reason, inProject }], capped,
//      caseVariants: [{ path, expected }] }
// ignoreSkipped: why .launch-blockers-ignore exists but wasn't read (symlink, not-utf8, too-large...), else null.
export function walkProject(rootArg, limits = WALK_LIMITS) {
  const refused = refuseRoot(rootArg);
  if (refused) throw new WalkError(refused);
  const root = path.resolve(String(rootArg));
  let realRoot;
  try {
    realRoot = fs.realpathSync.native(root);
  } catch {
    throw new WalkError("not-found");
  }
  if (refuseRoot(realRoot)) throw new WalkError("unc-or-device-path");
  let rootStat;
  try {
    rootStat = fs.statSync(realRoot);
  } catch {
    throw new WalkError("not-found");
  }
  if (!rootStat.isDirectory()) throw new WalkError("not-a-folder");

  const skipped = [];
  const oddEntries = [];
  const candidates = [];
  const supabaseRoots = new Set();
  let entries = 0;
  let capped = null;
  const stack = [[realRoot, "", 0]];
  while (stack.length && !capped) {
    const [abs, rel, depth] = stack.pop();
    let list;
    try {
      list = fs.readdirSync(abs, { withFileTypes: true });
    } catch {
      skipped.push({ path: rel || ".", reason: "unreadable-folder", inProject: true });
      continue;
    }
    list.sort((a, b) => Buffer.compare(Buffer.from(a.name), Buffer.from(b.name)));
    for (const d of list) {
      if (++entries > limits.maxEntries) {
        capped = { reason: "too-many-entries" };
        break;
      }
      const name = d.name;
      const r = rel ? `${rel}/${name}` : name;
      if (d.isSymbolicLink()) {
        const e = { path: r, reason: "symlink" };
        skipped.push(e);
        oddEntries.push(e);
        continue;
      }
      if (d.isDirectory()) {
        if (SKIP_DIRS.has(name)) {
          // supabase/functions/node_modules with an entry file would be an edge function named node_modules: say it
          // wasn't read instead of skipping it silently. A dependency folder (no index.* at its top) stays skipped.
          if (name === "node_modules" && (rel === "supabase/functions" || rel.endsWith("/supabase/functions")) && hasEntryFile(path.join(abs, name))) {
            skipped.push({ path: r, reason: "skipped-dir", inProject: true });
          }
          continue;
        }
        if (depth + 1 > limits.maxDepth) {
          skipped.push({ path: r, reason: "too-deep", inProject: true });
          continue;
        }
        if (name === "supabase") supabaseRoots.add(r);
        stack.push([path.join(abs, name), r, depth + 1]);
      } else if (d.isFile()) {
        candidates.push({ rel: r, abs: path.join(abs, name) });
      } else {
        const e = { path: r, reason: "not-regular-file" };
        skipped.push(e);
        oddEntries.push(e);
      }
    }
  }
  // A symlink or special file at a path Rolelock would have read (a Makefile or package.json at a read base, a
  // workflow) counts against the read wherever it sits (Hunt round 4, H4-16). The supabase/ folders are only all
  // known once the walk is done, so this is settled here. The root ignore file keeps its own handling.
  for (const e of oddEntries) if (e.path !== IGNORE_FILE && isRelevant(e.path, supabaseRoots)) e.inProject = true;
  // A supabase/ folder nested inside another is read too; the core treats it as a project of its own (H1-13).
  const files = [];
  let total = 0;
  let ignoreText = null;
  for (const c of candidates) {
    if (!isRelevant(c.rel, supabaseRoots)) {
      const spot = placeholderSpot(c.rel);
      if (spot && spot !== "read" && (spot === "always" || isPlaceholder(c.abs, realRoot, limits, PLACEHOLDER_TEST[spot]))) skipped.push({ path: c.rel, reason: "possible-symlink-placeholder", inProject: true });
      continue;
    }
    if (files.length >= limits.maxFiles) {
      capped = capped ?? { reason: "too-many-files" };
      break;
    }
    // A file Rolelock would have read but can't (a deploy file at a read base, a workflow, a symlinked root
    // package.json) counts against the read wherever it sits (Hunt round 4, H4-16): scan() in memory reads its text, so
    // scanDir() must not quietly do without it. The root ignore file has its own handling.
    const counts = c.rel === IGNORE_FILE ? inProject(c.rel, supabaseRoots) : true;
    let lst;
    try {
      lst = fs.lstatSync(c.abs);
    } catch {
      skipped.push({ path: c.rel, reason: "open-failed", inProject: counts });
      continue;
    }
    if (!lst.isFile()) {
      skipped.push({ path: c.rel, reason: lst.isSymbolicLink() ? "symlink" : "not-regular-file", inProject: counts });
      continue;
    }
    const r = readRegularFile(c.abs, lst, realRoot, limits, c.rel === IGNORE_FILE ? decodeIgnoreBytes : isDeployName(c.rel) ? decodeDeploy : decodeUtf8);
    if (r.skip) {
      skipped.push({ path: c.rel, reason: r.skip, inProject: counts });
      continue;
    }
    total += r.bytes;
    if (total > limits.maxTotalBytes) {
      capped = capped ?? { reason: "too-many-bytes" };
      break;
    }
    if (c.rel === IGNORE_FILE) ignoreText = r.text;
    else files.push({ path: c.rel, text: r.text });
  }
  for (const s of skipped) if (s.inProject == null) s.inProject = inProject(s.path, supabaseRoots);
  const ignoreSkipped = skipped.find((s) => s.path === IGNORE_FILE)?.reason ?? null;
  // Every file path seen, read or not: a Supabase/ folder's files and a root Package.json are never read.
  const caseVariants = findCaseVariants([...candidates.map((c) => c.rel), ...skipped.map((s) => s.path)]);
  return { root: realRoot, files, ignoreText, ignoreSkipped, skipped, capped, caseVariants };
}
