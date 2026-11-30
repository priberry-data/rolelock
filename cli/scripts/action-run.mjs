#!/usr/bin/env node
// The GitHub Action's one step (../action.yml). Runs Rolelock in this process on the checked-out repo and decides
// what may be shown where (PRD §6, THREAT-MODEL T-ACT-*, SR-13, SR-24, SR-31):
// - Public repos (or unknown visibility, which counts as public): the log and summary carry counts and finding ids
//   only. Pull-request runs upload no SARIF and make no per-finding annotations unless public-repo-details is true.
// - NOT CHECKED fails the job by default (exit 2) with its own annotation. fail-on-not-checked: false turns that off,
//   and the log says so.
// - On pull requests (every PR event, merge queues included), only the base branch's .launch-blockers-ignore
//   applies. The base branch comes from the event payload; when it can't be found, no ignore lines apply. Lines the
//   pull request adds are listed as proposed suppressions and suppress nothing.
// - workflow_run (Hunt round 2, H2-15): when the run that triggered it came from a pull request (or from any event
//   other than a push, a schedule or a manual run), it is treated as a pull-request run, because such workflows often
//   check out the pull request's head. The base branch comes from workflow_run.pull_requests; a fork's pull request
//   has none, and then no ignore lines apply.
// - Every other event (Hunt round 3, H3-12) also counts as a pull request: only push, schedule and
//   workflow_dispatch use the checked-out ignore file. issue_comment ("/rolelock" chat-ops), check_suite, check_run
//   and repository_dispatch often check out a pull request's head; their base branch comes from the payload's one
//   pull request when there is one, otherwise no ignore lines apply.
// - On pushes, the pushed branch's own ignore file applies. On a branch other than the default one, anyone who can
//   push there controls that file, so treat a green push run on a feature branch accordingly.
// - Refuses pull_request_target: that event runs with the base repo's token, so it must never scan a PR's code.
// This step always exits 0 so the SARIF upload can run; the action's last step exits with the real code.
// Inputs come only from environment variables set in action.yml, never from text spliced into a shell command.
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
// The engine comes from the bundle (built from bin/ and src/ by scripts/build.mjs), so the Action installs nothing.
import { scanDir, parseIgnore, render, toJson, toSarif, IGNORE_FILE, VERSION, readBoundedBytes, decodeIgnoreBytes } from "../dist/rolelock.mjs";

const PR_EVENTS = new Set(["pull_request", "pull_request_review", "pull_request_review_comment", "merge_group"]);
// Events whose checkout is a branch of this repo that only people who can push control.
const TRUSTED_RUN_EVENTS = new Set(["push", "schedule", "workflow_dispatch"]);

// Does this run scan code a pull request may control? An allow-list (Hunt round 3, H3-12): only a push, a schedule or
// a manual run checks out a branch that only people who can push control. Every other event counts as a pull
// request: the PR events and merge queues, a workflow_run triggered by anything else (its triggering event unknown
// counts too), and events that often check out a pull request's head, such as issue_comment chat-ops, check_suite,
// check_run and repository_dispatch. An unknown or missing event name counts as a pull request.
export function prLike(eventName, event) {
  if (PR_EVENTS.has(eventName)) return true;
  if (eventName === "workflow_run") {
    const inner = event?.workflow_run?.event;
    return !(typeof inner === "string" && TRUSTED_RUN_EVENTS.has(inner));
  }
  return !(typeof eventName === "string" && TRUSTED_RUN_EVENTS.has(eventName));
}
const FAIL_ON = new Set(["low", "medium", "high", "critical"]);
const MAX_IGNORE_BYTES = 256 * 1024;

const truthy = (v) => String(v ?? "").trim().toLowerCase() === "true";
const falsy = (v) => String(v ?? "").trim().toLowerCase() === "false";

// Unknown visibility counts as public (SR-24).
export function visibilityOf(event) {
  const repo = event?.repository;
  const v = typeof repo?.visibility === "string" ? repo.visibility.toLowerCase() : null;
  if (v === "private" || v === "internal") return v;
  if (v === "public") return "public";
  if (repo?.private === true) return "private";
  return "public";
}

export function plan({ eventName, visibility, publicDetails, sarif, event = null }) {
  const isPr = prLike(eventName, event);
  const quiet = visibility === "public" && !publicDetails;
  let uploadSarif;
  if (sarif === "false") uploadSarif = false;
  else if (visibility !== "public") uploadSarif = true;
  else uploadSarif = isPr ? publicDetails : true; // default-branch pushes: the alert list needs write access to read
  return { isPr, quiet, uploadSarif, annotate: !quiet };
}

export function decideExit(result, failOnNotChecked) {
  if (result.verdict === "BLOCKED") return 1;
  if (result.verdict === "NOT CHECKED") return failOnNotChecked ? 2 : 0;
  return 0;
}

// Workflow-command escaping (GitHub's own rules for data and properties).
export const escapeData = (s) => String(s).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
export const escapeProperty = (s) => escapeData(s).replace(/:/g, "%3A").replace(/,/g, "%2C");

function annotation(level, { file, line, title, message }) {
  const props = [];
  if (file) props.push(`file=${escapeProperty(file)}`);
  if (line) props.push(`line=${escapeProperty(line)}`);
  if (title) props.push(`title=${escapeProperty(title)}`);
  return `::${level}${props.length ? ` ${props.join(",")}` : ""}::${escapeData(message)}`;
}

// Ids an ignore file in the pull request adds over the base branch's file.
export function proposedSuppressions(headText, baseText) {
  const base = new Set(parseIgnore(baseText).entries.map((e) => e.id));
  return parseIgnore(headText).entries.filter((e) => !base.has(e.id)).map((e) => e.id);
}

// SARIF paths are relative to the scanned folder; code scanning wants them relative to the repo root.
export function rebaseSarif(sarifText, prefix) {
  if (!prefix || prefix === ".") return sarifText;
  const pre = prefix.split(/[\\/]/).filter(Boolean).map(encodeURIComponent).join("/");
  const s = JSON.parse(sarifText);
  const fix = (loc) => {
    const a = loc?.physicalLocation?.artifactLocation;
    if (a && typeof a.uri === "string") a.uri = `${pre}/${a.uri}`;
  };
  for (const run of s.runs ?? []) {
    for (const r of run.results ?? []) (r.locations ?? []).forEach(fix);
    for (const inv of run.invocations ?? []) for (const n of inv.toolExecutionNotifications ?? []) (n.locations ?? []).forEach(fix);
  }
  return JSON.stringify(s, null, 2);
}

// Repo text in the step summary (Markdown): a code span can't be broken out of once it holds no backtick, and plain
// text has every Markdown character escaped, so a file name can't become a link or an image.
export const mdCode = (s) => `\`${String(s ?? "").replace(/[`\r\n]/g, "'")}\``;
export const mdText = (s) => String(s ?? "").replace(/[\r\n]/g, " ").replace(/[\\`*_[\]()<>|!#~]/g, (c) => `\\${c}`);

const relFile = (prefix, file) => (prefix && prefix !== "." ? `${prefix.replace(/\\/g, "/").replace(/\/$/, "")}/${file}` : file);

// -> { log: string[] (may hold names unless quiet), summary: markdown, annotations: string[] }
export function report(result, { quiet, annotate, failOnNotChecked, isPr = false, proposed = [], baseIgnoreNote = null, prefix = "." }) {
  const findings = result.findings ?? [];
  const nc = result.notChecked ?? [];
  const ignored = result.ignored ?? [];
  const tpn = result.touchPointCount ?? 0;
  const counts = `${findings.length} finding${findings.length === 1 ? "" : "s"}, ${ignored.length} ignored, ${nc.length} not checked, ${tpn} place${tpn === 1 ? "" : "s"} to review`;
  const log = [`Rolelock ${result.version ?? VERSION}: ${result.verdict}. ${counts}.`];
  const md = [`### Rolelock: ${result.verdict}`, "", counts, ""];
  const ann = [];
  if (quiet) {
    log.push("This repo is public (or its visibility is unknown), so finding names stay out of the log. Anyone signed in to GitHub can read it.");
    if (findings.length) log.push(`Finding ids: ${findings.map((f) => f.id).join(", ")}`);
    if (findings.length) md.push(`Finding ids: ${findings.map((f) => `\`${f.id}\``).join(", ")}`, "");
    log.push("For details, run Rolelock on your own machine, or set public-repo-details: true (that makes them public).");
    md.push("This repo is public, so names stay out of this page. Run Rolelock on your own machine for details.", "");
  } else {
    log.push(...render(result).split("\n"));
    for (const f of findings) md.push(`- **${mdText(f.title)}** (${f.severity}, ${f.confidence}) at ${mdCode(f.where ?? "?")}, id ${mdCode(f.id)}`);
    for (const n of nc) md.push(`- Not checked: ${mdText(n.cause)}${n.file ? ` at ${mdCode(`${n.file}${n.line ? `:${n.line}` : ""}`)}` : ""}`);
    if (findings.length || nc.length) md.push("");
    // The review list (decision 27): places that could have a hole, with what Rolelock found there.
    const tps = (result.touchPoints ?? []).slice(0, 30);
    if (tps.length) {
      md.push(result.verdict === "NOTHING FOUND" ? `Nothing found in ${tpn} place${tpn === 1 ? "" : "s"} that could have a hole. Rolelock found no hole here and can't prove there is none, so review them:` : "Places that could have a hole (review list):", "");
      for (const t of tps) md.push(`- ${mdCode(t.location ?? "?")} ${mdText(t.kind)}: ${mdText(t.disposition)}`);
      if (tpn > tps.length) md.push(`- ...and ${tpn - tps.length} more in the JSON result.`);
      md.push("");
    }
  }
  if (annotate) {
    for (const f of findings) {
      const at = String(f.where ?? "");
      const i = at.lastIndexOf(":");
      const line = i > 0 && /^[0-9]+$/.test(at.slice(i + 1)) ? at.slice(i + 1) : null;
      const file = line ? at.slice(0, i) : at || null;
      ann.push(annotation(f.severity === "high" || f.severity === "critical" ? "error" : "warning", { file: file ? relFile(prefix, file) : null, line, title: `Rolelock: ${f.title}`, message: `${f.why ?? ""} Finding id: ${f.id}` }));
    }
  }
  if (result.verdict === "NOT CHECKED") {
    // Generic text, no names. Still, a quiet pull-request run makes no annotations at all (SR-24): the log line and
    // the failed job carry it instead.
    const say = (level, message) => (quiet && isPr ? log.push(`NOT CHECKED: ${message}`) : ann.push(annotation(level, { title: "Rolelock: NOT CHECKED", message })));
    if (failOnNotChecked) say("error", "Part of the project couldn't be read, so nothing was cleared. The job fails. Set fail-on-not-checked: false to let it pass.");
    else {
      say("warning", "Part of the project couldn't be read, so nothing was cleared. fail-on-not-checked is off, so the job passes anyway.");
      log.push("fail-on-not-checked is off: this NOT CHECKED result does not fail the job.");
      md.push("**fail-on-not-checked is off**: this NOT CHECKED result does not fail the job.", "");
    }
  }
  if (proposed.length) {
    log.push(`Proposed suppressions (added by this pull request, not applied): ${proposed.join(", ")}`);
    md.push(`Proposed suppressions (added by this pull request, not applied): ${proposed.map((id) => `\`${id}\``).join(", ")}`, "");
  }
  const unreadableIgnore = (result.ignoreProblems ?? []).find((p) => p.code === "ignore-file-unreadable");
  if (unreadableIgnore) {
    // Fixed text only (the detail is one of the walker's own reason codes, never repo text).
    const note = `The ignore file .launch-blockers-ignore couldn't be read (${/^[a-z0-9-]{1,40}$/.test(String(unreadableIgnore.detail)) ? unreadableIgnore.detail : "unreadable"}), so no ignore lines were applied. Save it as UTF-8.`;
    if (quiet) log.push(note);
    md.push(note, "");
  }
  if (baseIgnoreNote) {
    log.push(baseIgnoreNote);
    md.push(baseIgnoreNote, "");
  }
  md.push("Read on the runner; nothing was sent anywhere.");
  return { log, summary: `${md.join("\n")}\n`, annotations: ann };
}

const SAFE_REF = /^[A-Za-z0-9._/-]{1,200}$/;

// The branch a pull-request event targets. GITHUB_BASE_REF is set only for pull_request (and pull_request_target), so
// the payload is read first: pull_request.base.ref for the PR and review events, merge_group.base_ref for merge
// queues. Null when none is found; the caller then applies no ignore lines.
export function prBaseRef(event, env = {}) {
  const pr = event?.pull_request?.base?.ref;
  if (typeof pr === "string" && pr) return pr;
  const mg = event?.merge_group?.base_ref;
  if (typeof mg === "string" && mg) return mg.replace(/^refs\/heads\//, "");
  // workflow_run, check_suite and check_run: the one pull request they ran for (empty for a fork's pull request, so
  // no ignore lines apply). issue_comment carries no base branch, so no ignore lines apply there either (H3-12).
  for (const key of ["workflow_run", "check_suite", "check_run"]) {
    if (!event?.[key]) continue;
    const prs = event[key].pull_requests;
    const ref = Array.isArray(prs) && prs.length === 1 ? prs[0]?.base?.ref : null;
    return typeof ref === "string" && ref ? ref : null;
  }
  if (event?.issue || event?.client_payload !== undefined) return null;
  return typeof env.GITHUB_BASE_REF === "string" && env.GITHUB_BASE_REF ? env.GITHUB_BASE_REF : null;
}

// The base branch's ignore file, or null when there is none or it can't be read (then nothing is suppressed).
function baseIgnoreText(workspace, baseRef, relPath) {
  if (!SAFE_REF.test(baseRef) || baseRef.startsWith("-") || baseRef.includes("..")) return { text: null, ok: false };
  const git = (args) => execFileSync("git", args, { cwd: workspace, encoding: "buffer", stdio: ["ignore", "pipe", "ignore"], maxBuffer: MAX_IGNORE_BYTES, timeout: 60000 });
  try {
    git(["fetch", "--no-tags", "--depth=1", "origin", `refs/heads/${baseRef}`]);
  } catch {
    return { text: null, ok: false };
  }
  let bytes;
  try {
    bytes = git(["show", `FETCH_HEAD:${relPath}`]);
  } catch {
    return { text: null, ok: true }; // no ignore file on the base branch
  }
  // Same decoder as the walker (UTF-8, or UTF-16 with a BOM as Windows PowerShell 5.1 writes it). A file that can't
  // be decoded is reported as unreadable instead of being mangled into lines that silently match nothing.
  const d = decodeIgnoreBytes(bytes);
  return d.skip ? { text: null, ok: false } : { text: d.text, ok: true };
}

function readSmall(file) {
  const bytes = readBoundedBytes(file, MAX_IGNORE_BYTES);
  return bytes ? (decodeIgnoreBytes(bytes).text ?? null) : null;
}

function setOutputs(env, values) {
  if (!env.GITHUB_OUTPUT) return;
  fs.appendFileSync(env.GITHUB_OUTPUT, Object.entries(values).map(([k, v]) => `${k}=${String(v).replace(/[\r\n]/g, " ")}\n`).join(""));
}

export async function main(env = process.env, out = process.stdout) {
  const say = (line) => out.write(`${line}\n`);
  const workspace = path.resolve(env.GITHUB_WORKSPACE || process.cwd());
  const temp = env.RUNNER_TEMP || workspace;
  const fail = (code, message) => {
    say(annotation("error", { title: "Rolelock", message }));
    setOutputs(env, { verdict: code === 3 ? "USAGE ERROR" : "NOT CHECKED", "exit-code": code, "upload-sarif": "false" });
    return code;
  };
  if (env.GITHUB_EVENT_NAME === "pull_request_target") return fail(2, "Rolelock doesn't run on pull_request_target, which gives a pull request's code the base repo's token. Use pull_request.");
  const failOn = (env.ROLELOCK_FAIL_ON || "high").trim().toLowerCase();
  if (!FAIL_ON.has(failOn)) return fail(3, "fail-on takes low, medium, high or critical.");
  const rawPath = (env.ROLELOCK_PATH || ".").trim() || ".";
  const outside = (rel) => rel === ".." || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel);
  let dir = path.resolve(workspace, rawPath);
  let prefix = path.relative(workspace, dir) || ".";
  if (outside(prefix)) return fail(3, "path must be a folder inside the checked-out repo.");
  // The check above is lexical. A symlinked folder in the checkout could still point outside it, so compare the
  // real paths too (both sides: the workspace itself may sit under a symlink, as /tmp does on macOS).
  try {
    const realWorkspace = fs.realpathSync.native(workspace);
    const realDir = fs.realpathSync.native(dir);
    const realPrefix = path.relative(realWorkspace, realDir) || ".";
    if (outside(realPrefix)) return fail(3, "path must be a folder inside the checked-out repo.");
    dir = realDir;
    prefix = realPrefix;
  } catch {
    // A folder that doesn't exist is reported by the scan itself (NOT CHECKED).
  }
  const failOnNotChecked = !falsy(env.ROLELOCK_FAIL_ON_NOT_CHECKED);
  const publicDetails = truthy(env.ROLELOCK_PUBLIC_DETAILS);
  const sarif = falsy(env.ROLELOCK_SARIF) ? "false" : "auto";

  let event = null;
  try {
    if (env.GITHUB_EVENT_PATH) event = JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH, "utf8"));
  } catch {
    event = null; // unknown visibility -> public
  }
  const visibility = visibilityOf(event);
  const p = plan({ eventName: env.GITHUB_EVENT_NAME, visibility, publicDetails, sarif, event });

  // Suppressions: on pull requests, only the base branch's ignore file counts (SR-13).
  let ignoreText;
  let proposed = [];
  let baseIgnoreNote = null;
  if (p.isPr) {
    const baseRef = prBaseRef(event, env);
    if (baseRef) {
      const rel = prefix === "." ? IGNORE_FILE : `${prefix.split(path.sep).join("/")}/${IGNORE_FILE}`;
      const base = baseIgnoreText(workspace, baseRef, rel);
      ignoreText = base.text;
      if (!base.ok) baseIgnoreNote = "Couldn't read the base branch's ignore file, so no ignore lines were applied.";
      proposed = proposedSuppressions(readSmall(path.join(dir, IGNORE_FILE)), base.text);
    } else {
      // Never fall back to the checked-out (pull request) ignore file.
      ignoreText = null;
      baseIgnoreNote = "Couldn't tell which branch this pull request targets, so no ignore lines were applied.";
      proposed = proposedSuppressions(readSmall(path.join(dir, IGNORE_FILE)), null);
    }
  }

  let result;
  try {
    result = await scanDir(dir, { failOn, ignoreText, displayDir: prefix });
  } catch {
    return fail(2, "NOT CHECKED: Rolelock hit an internal error. Nothing was cleared.");
  }
  const exitCode = decideExit(result, failOnNotChecked);
  const jsonFile = path.join(temp, "rolelock.json");
  fs.writeFileSync(jsonFile, `${toJson(result)}\n`);
  let sarifFile = "";
  if (p.uploadSarif) {
    sarifFile = path.join(temp, "rolelock.sarif");
    fs.writeFileSync(sarifFile, rebaseSarif(toSarif(result), prefix));
  }

  const r = report(result, { quiet: p.quiet, annotate: p.annotate, failOnNotChecked, isPr: p.isPr, proposed, baseIgnoreNote, prefix });
  // Stop GitHub from reading workflow commands inside text that came from the repo.
  const token = crypto.randomBytes(16).toString("hex");
  say(`::stop-commands::${token}`);
  for (const line of r.log) say(line);
  say(`::${token}::`);
  for (const a of r.annotations) say(a);
  if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, r.summary);
  setOutputs(env, { verdict: result.verdict, "exit-code": exitCode, "upload-sarif": String(p.uploadSarif), "sarif-file": sarifFile, "json-file": jsonFile, findings: (result.findings ?? []).length });
  return exitCode;
}

const isMain = (() => {
  try {
    return Boolean(process.argv[1]) && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();
if (isMain) {
  main().then(
    () => {
      process.exitCode = 0;
    },
    () => {
      process.stdout.write("::error title=Rolelock::NOT CHECKED: Rolelock hit an internal error. Nothing was cleared.\n");
      if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, "verdict=NOT CHECKED\nexit-code=2\nupload-sarif=false\n");
      process.exitCode = 0;
    },
  );
}
