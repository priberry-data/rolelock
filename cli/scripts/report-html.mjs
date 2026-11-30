#!/usr/bin/env node
// A small static HTML report from Rolelock's JSON output, for the demo (docker compose up) and for people who want
// one page to hand around. Not part of the npm package.
//
//   node scripts/report-html.mjs [--out report.html] [--serve PORT] [--host 127.0.0.1] <folder or result.json>...
//
// Each argument is either a project folder (scanned in this process, exactly as `rolelock <folder> --json` would)
// or a file holding the output of `rolelock --json`. Scans that end NOT CHECKED (exit 2) still go in the report.
// The page has no scripts and no outside assets. Every value from a result is HTML-escaped.
// --serve keeps the page in memory and answers GET / only, so it works on a read-only file system.
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
// The engine comes from the bundle (built from bin/ and src/ by scripts/build.mjs), so the demo image needs no
// node_modules.
import { scanDir, toJson, VERSION, NC_TEXT, TOUCH_TEXT, dispositionText, touchHint, readBoundedFile } from "../dist/rolelock.mjs";

export const CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const MAX_JSON_BYTES = 32 * 1024 * 1024;

export function esc(v) {
  return String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

const VERDICT_CLASS = { BLOCKED: "blocked", "NOT CHECKED": "notchecked", FINDINGS: "findings", "NOTHING FOUND": "nothingfound", CLEAR: "clear" };
const MAX_TOUCH_HTML = 100;
const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
const arr = (v) => (Array.isArray(v) ? v : []);

function findingHtml(f) {
  const rows = [];
  if (f.where) rows.push(`<div class="where">${esc(f.where)}</div>`);
  if (f.why) rows.push(`<p>${esc(f.why)}</p>`);
  if (f.caller?.who) rows.push(`<p><b>Who can call it:</b> ${esc(f.caller.who)}${f.caller.why ? ` (${esc(f.caller.why)})` : ""}</p>`);
  for (const g of arr(f.gaps)) rows.push(`<p class="muted">Gap: ${esc(g)}</p>`);
  for (const a of arr(f.assumptions)) rows.push(`<p class="muted">Assumes: ${esc(a)}</p>`);
  if (f.prompt) rows.push(`<details><summary>Fix prompt for your coding agent</summary><pre>${esc(f.prompt)}</pre></details>`);
  rows.push(`<div class="id">id: <code>${esc(f.id)}</code></div>`);
  return `<li class="finding"><div class="ftitle">${esc(f.title)} <span class="tag">${esc(f.severity)}, ${esc(f.confidence)}</span></div>${rows.join("")}</li>`;
}

function notCheckedHtml(n) {
  const at = n.file ? ` at <code>${esc(n.file)}${n.line ? `:${esc(n.line)}` : ""}</code>` : "";
  const detail = n.detail && n.cause !== "no-project" ? ` <span class="muted">[${esc(n.detail)}]</span>` : "";
  return `<li>${esc(NC_TEXT[n.cause] ?? n.cause)}${n.name ? ` (${esc(n.name)})` : ""}${at}${detail}</li>`;
}

// One row of the review list: a place that could have a hole, and what Rolelock found there.
function touchHtml(t) {
  const at = t.location ? `<code>${esc(t.location)}</code> ` : "";
  const what = `${esc(TOUCH_TEXT[t.kind] ?? t.kind)}${t.detail ? ` <span class="muted">(${esc(t.detail)})</span>` : ""}`;
  const unproven = String(t.disposition ?? "").startsWith("unproven:");
  const hint = unproven ? touchHint(t) : "";
  return `<li>${at}${what}: ${esc(dispositionText(t))}${hint ? `<div class="muted">${esc(hint)}</div>` : ""}</li>`;
}

function appHtml({ name, result: r }) {
  const cls = VERDICT_CLASS[r.verdict] ?? "notchecked";
  const findings = arr(r.findings);
  const notChecked = arr(r.notChecked);
  const ignored = arr(r.ignored);
  const touch = arr(r.touchPoints);
  const touchCount = Number.isInteger(r.touchPointCount) ? r.touchPointCount : touch.length;
  const parts = [`<section class="app"><h2>${esc(name)}</h2><div class="verdict ${cls}">${esc(r.headline ?? r.verdict)}</div>`];
  parts.push(`<p class="counts">${esc(plural(findings.length, "finding"))} · ${esc(plural(ignored.length, "ignored finding"))} · ${esc(plural(notChecked.length, "thing"))} not checked · ${esc(plural(touchCount, "place"))} to review · exit code ${esc(r.exitCode)}</p>`);
  if (findings.length) parts.push(`<h3>Findings</h3><ol class="findings">${findings.map(findingHtml).join("")}</ol>`);
  if (notChecked.length) parts.push(`<h3>Not checked (part of the project couldn't be read)</h3><ul>${notChecked.map(notCheckedHtml).join("")}</ul>`);
  if (touch.length) {
    const head = r.verdict === "NOTHING FOUND" ? `Nothing found in ${plural(touchCount, "place")} that could have a hole. We found no hole here; we can't prove there is none, so review them:` : `${plural(touchCount, "place")} that could have a hole (review list):`;
    const more = touch.length > MAX_TOUCH_HTML ? `<li class="muted">and ${esc(touch.length - MAX_TOUCH_HTML)} more (see the JSON)</li>` : "";
    parts.push(`<h3>${esc(head)}</h3><ul>${touch.slice(0, MAX_TOUCH_HTML).map(touchHtml).join("")}${more}</ul>`);
  }
  if (ignored.length) parts.push(`<h3>Ignored in .launch-blockers-ignore (still listed)</h3><ul>${ignored.map((f) => `<li>${esc(f.title)} <code>${esc(f.id)}</code>: ${esc(f.reason)}</li>`).join("")}</ul>`);
  if ((r.verdict === "CLEAR" || r.verdict === "NOTHING FOUND" || r.verdict === "FINDINGS") && arr(r.clearedBy).length) {
    parts.push(`<h3>Guards, revokes and pins this result depends on</h3><ul>${arr(r.clearedBy).map((g) => `<li>${esc(g.kind ?? "guard")} ${esc(g.name ?? "")}${g.where ? ` <code>${esc(g.where)}</code>` : ""}</li>`).join("")}</ul>`);
  }
  const read = r.read ?? {};
  parts.push(`<details><summary>What was read (${esc(plural(arr(read.files).length, "file"))})</summary><ul>${arr(read.files).map((f) => `<li><code>${esc(f.path)}</code> <span class="muted">${esc(f.bytes)} bytes</span></li>`).join("")}</ul>`);
  if (arr(r.assumptions).length) parts.push(`<p><b>Assumptions</b></p><ul>${arr(r.assumptions).map((a) => `<li>${esc(a)}</li>`).join("")}</ul>`);
  if (arr(r.notVisible).length) parts.push(`<p><b>No file scan can see</b></p><ul>${arr(r.notVisible).map((a) => `<li>${esc(a)}</li>`).join("")}</ul>`);
  parts.push("</details></section>");
  return parts.join("");
}

// entries: [{ name, result }] where result is the parsed output of `rolelock --json`.
export function renderReport(entries, { generatedAt = new Date().toISOString(), version = VERSION } = {}) {
  const notBuilt = entries.some((e) => arr(e.result?.notChecked).some((n) => n.cause === "check-not-built"));
  const banner = notBuilt
    ? `<p class="note">Some checks are not switched on in this build yet, so those apps show NOT CHECKED (Rolelock never says CLEAR for a check that isn't built). See <code>demo/README.md</code> for what each app shows once they are.</p>`
    : "";
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${esc(CSP)}">
<meta name="referrer" content="no-referrer">
<title>Rolelock demo report</title>
<style>
:root { --bg: #fbfaf7; --fg: #1d1d1b; --muted: #6b6a66; --card: #ffffff; --line: #e4e1da; --red: #b42318; --amber: #a15c07; --green: #1f7a3a; --grey: #55534e; --blue: #1d5fb8; }
@media (prefers-color-scheme: dark) { :root { --bg: #161614; --fg: #ecebe6; --muted: #a3a19a; --card: #1f1f1c; --line: #34332f; --red: #ff7b6e; --amber: #f2b552; --green: #6fcf8b; --grey: #c9c7c0; --blue: #7fb2ff; } }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--fg); font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }
main { max-width: 920px; margin: 0 auto; padding: 24px 16px 48px; }
h1 { font-size: 24px; margin: 0 0 4px; }
h2 { font-size: 19px; margin: 0 0 8px; }
h3 { font-size: 15px; margin: 18px 0 6px; }
.lede, .muted, .counts { color: var(--muted); }
.note { border-left: 3px solid var(--amber); padding: 6px 12px; background: var(--card); }
.app { background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 16px; margin: 16px 0; overflow-wrap: anywhere; }
.verdict { display: inline-block; font-weight: 700; padding: 4px 10px; border-radius: 6px; border: 2px solid currentColor; }
.blocked { color: var(--red); } .notchecked { color: var(--grey); } .findings { color: var(--amber); } .nothingfound { color: var(--blue); } .clear { color: var(--green); }
ol.findings { padding-left: 20px; } .finding { margin: 10px 0; } .ftitle { font-weight: 600; }
.tag { font-weight: 400; color: var(--muted); font-size: 13px; }
.where, .id { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; color: var(--muted); }
pre { white-space: pre-wrap; background: var(--bg); border: 1px solid var(--line); border-radius: 6px; padding: 10px; font-size: 13px; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; }
summary { cursor: pointer; margin-top: 8px; }
footer { color: var(--muted); font-size: 13px; margin-top: 24px; }
</style>
</head>
<body>
<main>
<h1>Rolelock demo report</h1>
<p class="lede">Three made-up Supabase apps, read by Rolelock ${esc(version)}. Rolelock looks for two holes: a signed-in user who can raise their own role, and an edge function that uses the secret key with an id from the request.</p>
${banner}
${entries.map(appHtml).join("\n")}
<footer>All data in these apps is fake. Read on this computer; nothing was sent anywhere. Generated ${esc(generatedAt)}.</footer>
</main>
</body>
</html>
`;
}

// Scan a folder, or read a saved `rolelock --json` file. -> { name, result }
export async function loadEntry(arg) {
  if (arg.toLowerCase().endsWith(".json")) {
    const text = readBoundedFile(arg, MAX_JSON_BYTES);
    if (text === null) throw new Error("result file is not usable");
    const result = JSON.parse(text);
    return { name: path.basename(arg, ".json"), result };
  }
  let result;
  try {
    result = JSON.parse(toJson(await scanDir(arg, {})));
  } catch {
    result = { verdict: "NOT CHECKED", exitCode: 2, headline: "NOT CHECKED: Rolelock hit an internal error. Nothing was cleared.", findings: [], notChecked: [{ cause: "internal-error" }] };
  }
  delete result.root; // the absolute path on this machine adds nothing to the page
  return { name: path.basename(path.resolve(arg)), result };
}

export function startServer(html, { port, host }) {
  const headers = {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
  };
  const server = http.createServer((req, res) => {
    const url = (req.url ?? "/").split("?")[0];
    if (req.method !== "GET" && req.method !== "HEAD") {
      res.writeHead(405, { Allow: "GET, HEAD", "Content-Type": "text/plain; charset=utf-8" });
      return res.end("Method not allowed\n");
    }
    if (url === "/healthz") {
      res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" });
      return res.end(req.method === "HEAD" ? undefined : "ok\n");
    }
    if (url !== "/" && url !== "/index.html") {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      return res.end("Not found\n");
    }
    res.writeHead(200, headers);
    res.end(req.method === "HEAD" ? undefined : html);
  });
  server.requestTimeout = 10000;
  server.headersTimeout = 5000;
  server.keepAliveTimeout = 5000;
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => resolve(server));
  });
}

export function parseReportArgs(argv) {
  const out = { inputs: [], out: null, serve: null, host: "127.0.0.1" };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--out") out.out = argv[++i];
    else if (a === "--serve") out.serve = Number(argv[++i]);
    else if (a === "--host") out.host = argv[++i];
    else if (a.startsWith("-")) throw new Error(`Unknown option: ${a.replace(/[^\x20-\x7e]/g, "?").slice(0, 40)}`);
    else out.inputs.push(a);
  }
  if (!out.inputs.length) throw new Error("Give at least one folder or result file.");
  if (out.serve !== null && !(Number.isInteger(out.serve) && out.serve > 0 && out.serve < 65536)) throw new Error("--serve takes a port number.");
  if (out.out === undefined || out.host === undefined) throw new Error("--out and --host take a value.");
  return out;
}

async function cli(argv) {
  let args;
  try {
    args = parseReportArgs(argv);
  } catch (e) {
    process.stderr.write(`${e.message}\nUsage: node scripts/report-html.mjs [--out file.html] [--serve PORT] [--host 127.0.0.1] <folder or result.json>...\n`);
    return 3;
  }
  const entries = [];
  for (const input of args.inputs) entries.push(await loadEntry(input));
  const html = renderReport(entries);
  for (const e of entries) process.stdout.write(`${e.name}: ${e.result.headline ?? e.result.verdict}\n`);
  if (args.out) fs.writeFileSync(args.out, html);
  if (args.serve === null) {
    if (!args.out) process.stdout.write(html);
    return 0;
  }
  const server = await startServer(html, { port: args.serve, host: args.host });
  process.stdout.write(`Report at http://${args.host === "0.0.0.0" ? "127.0.0.1" : args.host}:${args.serve}/\n`);
  const stop = () => server.close(() => process.exit(0));
  process.on("SIGTERM", stop);
  process.on("SIGINT", stop);
  return null;
}

const isMain = (() => {
  try {
    return Boolean(process.argv[1]) && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();
if (isMain) {
  cli(process.argv.slice(2)).then(
    (code) => {
      if (code !== null) process.exitCode = code;
    },
    () => {
      process.stderr.write("The report couldn't be made.\n");
      process.exitCode = 1;
    },
  );
}
