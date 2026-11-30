// The file-system side of Rolelock: walk a folder safely, read the ignore file, load the parser and run the core.
// The core never touches the disk; this layer never interprets SQL or code.
import { scan, VERSION } from "../core/index.mjs";
import { walkProject, WalkError, WALK_LIMITS, IGNORE_FILE, refuseRoot } from "./walk.mjs";
import { parseIgnore } from "./ignore.mjs";
import { loadParserWasm } from "./load.mjs";
import { render, toJson, toSarif } from "./output.mjs";

export { walkProject, WalkError, WALK_LIMITS, IGNORE_FILE, refuseRoot, parseIgnore, loadParserWasm, render, toJson, toSarif, VERSION };

// scanDir(dir, { defaultGrants, failOn, limits, ignoreText }) -> the core scan result plus { root }.
// A folder that can't be walked becomes NOT CHECKED, never a crash.
// ignoreText, when given (a string, or null for "no ignore file"), replaces the folder's own .launch-blockers-ignore.
// The GitHub Action uses it to apply the base branch's ignore file only (THREAT-MODEL SR-13).
export async function scanDir(dir, options = {}) {
  let walked;
  try {
    walked = walkProject(dir, options.limits ?? WALK_LIMITS);
  } catch (e) {
    const code = e instanceof WalkError ? e.code : "walk-failed";
    const r = await scan([], { wasm: safeWasm(), defaultGrants: options.defaultGrants, failOn: options.failOn, dir: String(dir) });
    r.notChecked.unshift({ cause: "folder-unreadable", file: null, line: null, detail: code });
    if (r.verdict !== "NOT CHECKED") Object.assign(r, { verdict: "NOT CHECKED", exitCode: 2 });
    r.root = null;
    return r;
  }
  const ownIgnore = options.ignoreText === undefined;
  const ignore = parseIgnore(ownIgnore ? walked.ignoreText : options.ignoreText);
  // An ignore file that exists but couldn't be read is said out loud: its lines silently doing nothing looks like a
  // broken ignore file (W-2). Not when the caller's ignoreText replaces the folder's file.
  if (ownIgnore && walked.ignoreSkipped) ignore.problems.unshift({ line: 0, code: "ignore-file-unreadable", detail: walked.ignoreSkipped });
  const result = await scan(walked.files, {
    wasm: safeWasm(),
    defaultGrants: options.defaultGrants,
    failOn: options.failOn,
    ignore,
    skipped: walked.skipped,
    capped: walked.capped,
    caseVariants: walked.caseVariants,
    dir: options.displayDir ?? String(dir),
    now: options.now ?? Date.now,
    timeBudgetMs: options.timeBudgetMs,
  });
  result.root = walked.root;
  return result;
}

function safeWasm() {
  try {
    return loadParserWasm().bytes;
  } catch {
    return undefined; // initParser reports wasm-missing -> NOT CHECKED
  }
}
