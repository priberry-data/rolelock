// Regression tests for the Windows hunt of 29 Nov 2026 (products/rolelock/docs/SECURITY-REVIEW.md, "Windows hunt").
// Each test is named after the issue it pins: W-1 (configured entrypoint), W-2 (UTF-16 or unreadable ignore file),
// W-3 (a symlink checked out as a plain file). All data is fake. Trees are built from plain files only, so these
// tests run the same on Mac, Linux and Windows.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { scanObj, tmpDir, writeTree, oldVerdict } from "./helpers.mjs";
import { scanDir, render } from "../src/io/index.mjs";
import { decodeIgnoreBytes } from "../src/io/ignore.mjs";
import { main, report } from "../scripts/action-run.mjs";

const UNSAFE = `import { createClient } from "npm:@supabase/supabase-js@2";
const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
Deno.serve(async (req) => {
  const { userId } = await req.json();
  await admin.auth.admin.deleteUser(userId);
  return new Response("ok");
});
`;
const HARMLESS = `Deno.serve(() => new Response("hello"));\n`;
const cfg = (extra = "") => `project_id = "demo-fake"\n\n[functions.wipe]\nverify_jwt = false\n${extra}`;
const cFindings = (r) => r.findings.filter((f) => f.check === "c");
const partials = (r) => r.notChecked.filter((n) => n.cause === "edge-function-partial").map((n) => n.detail);

// ---------------------------------------------------------------------------------------------------------------
// W-1: [functions.x] entrypoint (and import_map) in config.toml.

test("W-1: a configured entrypoint is analysed instead of a leftover index.ts", async () => {
  const r = await scanObj({ "supabase/config.toml": cfg(`entrypoint = "./functions/wipe/main.ts"\n`), "supabase/functions/wipe/index.ts": HARMLESS, "supabase/functions/wipe/main.ts": UNSAFE });
  assert.notEqual(oldVerdict(r), "CLEAR");
  assert.equal(cFindings(r).length, 1, JSON.stringify(r.findings.map((f) => f.where)));
  assert.ok(cFindings(r)[0].where.startsWith("supabase/functions/wipe/main.ts:"), cFindings(r)[0].where);
  assert.equal(r.projects[0].functions[0].entry, "supabase/functions/wipe/main.ts");
});

test("W-1: a Windows-style entrypoint (backslashes) gives the same result", async () => {
  const fwd = await scanObj({ "supabase/config.toml": cfg(`entrypoint = "./functions/wipe/main.ts"\n`), "supabase/functions/wipe/index.ts": HARMLESS, "supabase/functions/wipe/main.ts": UNSAFE });
  const win = await scanObj({ "supabase/config.toml": cfg(`entrypoint = '.\\functions\\wipe\\main.ts'\n`), "supabase/functions/wipe/index.ts": HARMLESS, "supabase/functions/wipe/main.ts": UNSAFE });
  assert.equal(win.verdict, fwd.verdict);
  assert.deepEqual(win.findings.map((f) => f.id), fwd.findings.map((f) => f.id));
  assert.deepEqual(win.notChecked, fwd.notChecked);
});

test("W-1: a function declared only in config (entrypoint outside its own folder) is analysed", async () => {
  const r = await scanObj({ "supabase/config.toml": cfg(`entrypoint = "./functions/_handlers/wipe.ts"\n`), "supabase/functions/_handlers/wipe.ts": UNSAFE });
  assert.notEqual(oldVerdict(r), "CLEAR");
  assert.equal(cFindings(r).length, 1);
  assert.deepEqual(r.projects[0].functions.map((f) => [f.name, f.entry]), [["wipe", "supabase/functions/_handlers/wipe.ts"]]);
});

for (const [label, line, reason] of [
  ["outside supabase/", `entrypoint = "../src/wipe.ts"\n`, "entrypoint-outside-supabase"],
  ["absolute (POSIX)", `entrypoint = "/home/dev/app/supabase/functions/wipe/main.ts"\n`, "entrypoint-unresolved"],
  ["absolute (Windows drive)", `entrypoint = 'C:\\app\\supabase\\functions\\wipe\\main.ts'\n`, "entrypoint-unresolved"],
  ["a URL", `entrypoint = "file:///app/supabase/functions/wipe/main.ts"\n`, "entrypoint-unresolved"],
  ["missing", `entrypoint = "./functions/wipe/gone.ts"\n`, "entrypoint-not-found"],
  ["not a string", `entrypoint = 42\n`, "entrypoint-unreadable"],
]) {
  test(`W-1: an entrypoint that is ${label} is NOT CHECKED, never CLEAR (and never falls back to index.ts)`, async () => {
    const r = await scanObj({ "supabase/config.toml": cfg(line), "supabase/functions/wipe/index.ts": HARMLESS });
    assert.equal(oldVerdict(r), "NOT CHECKED");
    assert.ok(partials(r).includes(reason), JSON.stringify(r.notChecked));
  });
}

test("W-1: config.toml and config.jsonc naming different entrypoints is NOT CHECKED", async () => {
  const r = await scanObj({
    "supabase/config.toml": cfg(`entrypoint = "./functions/wipe/index.ts"\n`),
    "supabase/config.jsonc": `{ "functions": { "wipe": { "entrypoint": "./functions/wipe/main.ts" } } }`,
    "supabase/functions/wipe/index.ts": HARMLESS,
    "supabase/functions/wipe/main.ts": HARMLESS,
  });
  assert.equal(oldVerdict(r), "NOT CHECKED");
  assert.ok(partials(r).includes("entrypoint-conflict"), JSON.stringify(r.notChecked));
});

test("W-1: the same entrypoint in both config files is fine", async () => {
  const r = await scanObj({
    "supabase/config.toml": cfg(`entrypoint = "./functions/wipe/main.ts"\n`),
    "supabase/config.jsonc": `{ "functions": { "wipe": { "entrypoint": "functions/wipe/main.ts" } } }`,
    "supabase/functions/wipe/main.ts": HARMLESS,
  });
  assert.equal(oldVerdict(r), "CLEAR", JSON.stringify(r.notChecked));
});

const ALIAS_INDEX = `import { admin } from "@lib/client.ts";
Deno.serve(async (req) => {
  const { userId } = await req.json();
  await admin.auth.admin.deleteUser(userId);
  return new Response("ok");
});
`;
const clientWith = (env) => `import { createClient } from "npm:@supabase/supabase-js@2";\nexport const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("${env}")!);\n`;

test("W-1: a configured import_map is used before the function's deno.json", async () => {
  const r = await scanObj({
    "supabase/config.toml": cfg(`import_map = "./functions/wipe/prod_map.json"\n`),
    "supabase/functions/wipe/index.ts": ALIAS_INDEX,
    "supabase/functions/wipe/prod_map.json": `{ "imports": { "@lib/": "../_shared/real/" } }`,
    "supabase/functions/wipe/deno.json": `{ "imports": { "@lib/": "../_shared/other/" } }`,
    "supabase/functions/_shared/real/client.ts": clientWith("SUPABASE_SERVICE_ROLE_KEY"),
    "supabase/functions/_shared/other/client.ts": clientWith("SUPABASE_ANON_KEY"),
  });
  assert.notEqual(oldVerdict(r), "CLEAR");
  assert.equal(cFindings(r).length, 1, JSON.stringify({ f: r.findings.map((f) => f.where), nc: r.notChecked }));
});

test("W-1: with an entry file outside functions/<name>/, maps in both folders are NOT CHECKED (a leftover can't decide)", async () => {
  const r = await scanObj({
    "supabase/config.toml": cfg(`entrypoint = "./functions/_handlers/wipe.ts"\n`),
    "supabase/functions/_handlers/wipe.ts": ALIAS_INDEX,
    "supabase/functions/_handlers/deno.json": `{ "imports": { "@lib/": "../_shared/real/" } }`,
    "supabase/functions/wipe/deno.json": `{ "imports": { "@lib/": "../_shared/other/" } }`,
    "supabase/functions/_shared/real/client.ts": clientWith("SUPABASE_SERVICE_ROLE_KEY"),
    "supabase/functions/_shared/other/client.ts": clientWith("SUPABASE_ANON_KEY"),
  });
  assert.notEqual(oldVerdict(r), "CLEAR");
  assert.ok(partials(r).includes("import-map-ambiguous"), JSON.stringify(r.notChecked));
});

test("W-1: with an entry file outside functions/<name>/, the map next to it is used", async () => {
  const r = await scanObj({
    "supabase/config.toml": cfg(`entrypoint = "./functions/_handlers/wipe.ts"\n`),
    "supabase/functions/_handlers/wipe.ts": ALIAS_INDEX,
    "supabase/functions/_handlers/deno.json": `{ "imports": { "@lib/": "../_shared/real/" } }`,
    "supabase/functions/_shared/real/client.ts": clientWith("SUPABASE_SERVICE_ROLE_KEY"),
  });
  assert.equal(cFindings(r).length, 1, JSON.stringify({ f: r.findings.map((f) => f.where), nc: r.notChecked }));
});

for (const [label, line, reason] of [
  ["outside supabase/", `import_map = "../import_map.json"\n`, "import-map-outside-supabase"],
  ["missing", `import_map = "./functions/wipe/gone.json"\n`, "import-map-not-found"],
  ["absolute", `import_map = "/srv/import_map.json"\n`, "import-map-unresolved"],
  ["not a string", `import_map = true\n`, "import-map-unresolved"],
]) {
  test(`W-1: a configured import_map that is ${label} is NOT CHECKED`, async () => {
    const r = await scanObj({ "supabase/config.toml": cfg(line), "supabase/functions/wipe/index.ts": HARMLESS });
    assert.equal(oldVerdict(r), "NOT CHECKED");
    assert.ok(partials(r).includes(reason), JSON.stringify(r.notChecked));
  });
}

// ---------------------------------------------------------------------------------------------------------------
// W-2: an ignore file the walker can't read as UTF-8 (Windows PowerShell 5.1 writes UTF-16LE with a BOM).

const C_TREE = { "supabase/config.toml": cfg(), "supabase/functions/wipe/index.ts": UNSAFE };
const utf16le = (s) => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(s, "utf16le")]);
const utf16be = (s) => Buffer.concat([Buffer.from([0xfe, 0xff]), Buffer.from(s, "utf16le").swap16()]);

test("W-2: decodeIgnoreBytes reads UTF-8 (with or without BOM) and UTF-16 with a BOM, and refuses the rest", () => {
  const s = "rolelock:c:0123456789abcdef  a reason long enough\r\n";
  assert.equal(decodeIgnoreBytes(Buffer.from(s)).text, s);
  assert.equal(decodeIgnoreBytes(utf16le(s)).text, s);
  assert.equal(decodeIgnoreBytes(utf16be(s)).text, s);
  assert.equal(decodeIgnoreBytes(Buffer.from([0x72, 0xff, 0x0a])).skip, "not-utf8");
  // UTF-16 without a BOM decodes as "UTF-8" full of NULs: refused, not silently read as nothing.
  assert.equal(decodeIgnoreBytes(Buffer.from(s, "utf16le")).skip, "not-utf8");
  assert.equal(decodeIgnoreBytes(Buffer.from([0xff, 0xfe, 0x00, 0xd8])).skip, "not-utf8"); // lone surrogate
});

for (const [label, enc] of [["UTF-16LE", utf16le], ["UTF-16BE", utf16be]]) {
  test(`W-2: a ${label} ignore file (with BOM) is applied like a UTF-8 one`, async () => {
    const ws = writeTree(tmpDir("rolelock-w2-"), C_TREE);
    const first = await scanDir(ws);
    assert.equal(first.findings.length, 1);
    fs.writeFileSync(path.join(ws, ".launch-blockers-ignore"), enc(`# written by PowerShell\r\n${first.findings[0].id}  only the support team can reach this\r\n`));
    const r = await scanDir(ws);
    assert.equal(oldVerdict(r), "CLEAR");
    assert.deepEqual(r.ignored.map((f) => f.id), [first.findings[0].id]);
    assert.deepEqual(r.ignoreProblems, []);
  });
}

test("W-2: an ignore file that can't be read is reported, not dropped silently", async () => {
  const ws = writeTree(tmpDir("rolelock-w2b-"), C_TREE);
  const first = await scanDir(ws);
  fs.writeFileSync(path.join(ws, ".launch-blockers-ignore"), Buffer.concat([Buffer.from(`${first.findings[0].id}  a reason that is long enough `), Buffer.from([0xff, 0x0a])]));
  const r = await scanDir(ws);
  assert.equal(r.verdict, "FINDINGS");
  assert.deepEqual(r.ignoreProblems, [{ line: 0, code: "ignore-file-unreadable", detail: "not-utf8" }]);
  const text = render(r);
  assert.ok(text.includes("The ignore file .launch-blockers-ignore was not used"), text);
  assert.ok(text.includes("UTF-8"), text);
  // The Action's step summary says so too, also in a quiet (public repo) run.
  for (const quiet of [false, true]) {
    const rep = report(r, { quiet, annotate: false, failOnNotChecked: true });
    assert.ok(rep.summary.includes("couldn't be read (not-utf8)"), rep.summary);
    assert.ok(rep.log.join("\n").includes("not used") || rep.log.join("\n").includes("couldn't be read"));
  }
  // An ignoreText given by the caller (the Action's base-branch file) replaces the folder's file: no problem then.
  const over = await scanDir(ws, { ignoreText: null });
  assert.deepEqual(over.ignoreProblems, []);
});

test("W-2: a symlinked ignore file is reported as not used", async (t) => {
  const ws = writeTree(tmpDir("rolelock-w2c-"), { ...C_TREE, "elsewhere.txt": "rolelock:c:0123456789abcdef  a reason long enough\n" });
  try {
    fs.symlinkSync(path.join(ws, "elsewhere.txt"), path.join(ws, ".launch-blockers-ignore"));
  } catch {
    t.skip("this system can't create symlinks");
    return;
  }
  const r = await scanDir(ws);
  assert.deepEqual(r.ignoreProblems, [{ line: 0, code: "ignore-file-unreadable", detail: "symlink" }]);
});

function gitOk() {
  try {
    execFileSync("git", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

test("W-2: the Action applies a UTF-16LE ignore file from the base branch", { skip: !gitOk() && "git is not installed" }, async () => {
  const root = tmpDir("rolelock-w2-action-");
  const git = (cwd, ...a) => execFileSync("git", ["-c", "user.name=Test Person", "-c", "user.email=test@example.invalid", "-c", "core.autocrlf=false", ...a], { cwd, stdio: ["ignore", "pipe", "pipe"] });
  const origin = path.join(root, "origin.git");
  const ws = path.join(root, "ws");
  git(root, "init", "-q", "--bare", origin);
  git(root, "clone", "-q", origin, ws);
  git(ws, "checkout", "-q", "-b", "main");
  writeTree(ws, C_TREE);
  const first = await scanDir(ws);
  fs.writeFileSync(path.join(ws, ".launch-blockers-ignore"), utf16le(`${first.findings[0].id}  only the support team can reach this\r\n`));
  git(ws, "add", "-A");
  git(ws, "commit", "-q", "-m", "fake project");
  git(ws, "push", "-q", "origin", "main");
  const temp = path.join(root, "temp");
  fs.mkdirSync(temp);
  const ev = path.join(temp, "event.json");
  fs.writeFileSync(ev, JSON.stringify({ repository: { visibility: "private" }, pull_request: { base: { ref: "main" } } }));
  let text = "";
  await main({ GITHUB_WORKSPACE: ws, RUNNER_TEMP: temp, GITHUB_EVENT_NAME: "pull_request", GITHUB_EVENT_PATH: ev, GITHUB_OUTPUT: path.join(temp, "out.txt"), GITHUB_STEP_SUMMARY: path.join(temp, "summary.md"), ROLELOCK_PATH: "." }, { write: (x) => void (text += x) });
  const j = JSON.parse(fs.readFileSync(path.join(temp, "rolelock.json"), "utf8"));
  assert.deepEqual(j.ignored.map((f) => f.id), [first.findings[0].id], text);
  assert.equal(oldVerdict(j), "CLEAR");
});

// ---------------------------------------------------------------------------------------------------------------
// W-3: Git for Windows (core.symlinks=false, the default) checks a symlink out as a small file holding its target.

const placeholderCases = [
  ["supabase/migrations", "supabase/migrations", "../db/migrations"],
  ["supabase/schemas", "supabase/schemas", "../db/schemas"],
  ["supabase/functions/<name>", "supabase/functions/drop-user", "../../shared/drop-user"],
  ["a folder inside a function", "supabase/functions/wipe/lib", "../../../packages/lib"],
  ["a nested project's supabase folder", "apps/web/supabase", "../../backend/supabase"],
];
for (const [label, where, target] of placeholderCases) {
  test(`W-3: a symlink placeholder at ${label} is NOT CHECKED, as the real symlink is on Mac and Linux`, async () => {
    const ws = writeTree(tmpDir("rolelock-w3-"), { "supabase/config.toml": "", "supabase/functions/wipe/index.ts": HARMLESS, [where]: target });
    const r = await scanDir(ws);
    assert.equal(oldVerdict(r), "NOT CHECKED");
    assert.ok(r.notChecked.some((n) => n.cause === "file-skipped" && n.file === where && n.detail === "possible-symlink-placeholder"), JSON.stringify(r.notChecked));
  });
}

test("W-3: a symlinked code file (index.ts -> handler.ts) checked out as its target's name is NOT CHECKED", async () => {
  // "handler.ts" parses as the TypeScript expression `handler.ts`, so without this the function read as harmless.
  const ws = writeTree(tmpDir("rolelock-w3-file-"), { "supabase/config.toml": cfg(), "supabase/functions/wipe/handler.ts": UNSAFE, "supabase/functions/wipe/index.ts": "handler.ts" });
  const r = await scanDir(ws);
  assert.equal(oldVerdict(r), "NOT CHECKED");
  assert.ok(r.notChecked.some((n) => n.cause === "file-skipped" && n.file === "supabase/functions/wipe/index.ts" && n.detail === "possible-symlink-placeholder"), JSON.stringify(r.notChecked));
});

test("W-3: core scan() on in-memory files catches the same code-file placeholder (CRLF and BOM too)", async () => {
  for (const text of ["handler.ts", "﻿handler.ts\r\n"]) {
    const r = await scanObj({ "supabase/config.toml": cfg(), "supabase/functions/wipe/handler.ts": UNSAFE, "supabase/functions/wipe/index.ts": text });
    assert.equal(oldVerdict(r), "NOT CHECKED");
    assert.ok(r.notChecked.some((n) => n.cause === "file-skipped" && n.file === "supabase/functions/wipe/index.ts" && n.detail === "possible-symlink-placeholder"), JSON.stringify(r.notChecked));
  }
});

test("W-3: a one-line code file with no line break is still read", async () => {
  const ws = writeTree(tmpDir("rolelock-w3-oneline-"), { "supabase/config.toml": "", "supabase/functions/wipe/index.ts": `Deno.serve(() => new Response("hello"))`, "supabase/migrations/1_init.sql": "select 1" });
  const r = await scanDir(ws);
  assert.equal(oldVerdict(r), "CLEAR", JSON.stringify(r.notChecked));
});

test("W-3: the usual extension-less files in a Supabase project don't trigger it", async () => {
  const ws = writeTree(tmpDir("rolelock-w3-neg-"), {
    "supabase/config.toml": "",
    "supabase/.gitignore": "# Supabase\n.branches\n.temp\n",
    "supabase/.temp/project-ref": "abcdefghijklmnopqrst",
    "supabase/.temp/cli-latest": "v2.0.0",
    "supabase/.branches/_current_branch": "main",
    "supabase/functions/.env": "EXAMPLE_FLAG=1",
    "supabase/functions/wipe/index.ts": HARMLESS,
    "supabase/functions/wipe/README": "Wipe function.\nSee the docs.\n",
    "supabase/Makefile": "deploy:\n\tsupabase functions deploy\n",
    "README": "top-level readme without newline",
  });
  const r = await scanDir(ws);
  assert.equal(oldVerdict(r), "CLEAR", JSON.stringify(r.notChecked));
});
