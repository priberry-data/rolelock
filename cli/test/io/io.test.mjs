import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { walkProject, refuseRoot, WalkError, WALK_LIMITS } from "../../src/io/walk.mjs";
import { parseIgnore } from "../../src/io/ignore.mjs";
import { render, toJson, toSarif } from "../../src/io/output.mjs";
import { scanDir } from "../../src/io/index.mjs";
import { tmpDir, writeTree, scanObj, fakeRule, candidate, FIXTURES } from "../helpers.mjs";

test("walker reads only relevant files, skips node_modules/.git, and records symlinks", (t) => {
  const root = writeTree(tmpDir(), {
    "supabase/migrations/1_a.sql": "create table public.a (id int);",
    "supabase/functions/x/index.ts": "Deno.serve(() => new Response(''));",
    "supabase/notes.md": "not read",
    "package.json": "{}",
    ".github/workflows/deploy.yml": "on: push",
    "node_modules/supabase/migrations/1_x.sql": "x",
    "src/app.ts": "not read",
    ".launch-blockers-ignore": "rolelock:b:0123456789abcdef checked this by hand",
  });
  let linked = false;
  try {
    fs.symlinkSync(path.join(root, "supabase", "migrations", "1_a.sql"), path.join(root, "supabase", "migrations", "2_link.sql"));
    linked = true;
  } catch {
    t.diagnostic("symlinks not available here");
  }
  const w = walkProject(root);
  assert.deepEqual(w.files.map((f) => f.path).sort(), [".github/workflows/deploy.yml", "package.json", "supabase/functions/x/index.ts", "supabase/migrations/1_a.sql"]);
  assert.ok(w.ignoreText.includes("rolelock:b:"));
  if (linked) assert.deepEqual(w.skipped.filter((s) => s.reason === "symlink").map((s) => [s.path, s.inProject]), [["supabase/migrations/2_link.sql", true]]);
  assert.equal(w.capped, null);
});

test("walker caps and refusals", () => {
  const root = writeTree(tmpDir(), { "supabase/migrations/1_a.sql": "x".repeat(100), "supabase/migrations/2_b.sql": "y", "supabase/migrations/3_c.sql": Buffer.from([0xff, 0xfe, 0x00]).toString("latin1") });
  fs.writeFileSync(path.join(root, "supabase/migrations/3_c.sql"), Buffer.from([0xc3, 0x28]));
  const w = walkProject(root, { ...WALK_LIMITS, maxFileBytes: 50 });
  assert.deepEqual(w.skipped.map((s) => [s.path, s.reason]).sort(), [["supabase/migrations/1_a.sql", "too-large"], ["supabase/migrations/3_c.sql", "not-utf8"]]);
  const w2 = walkProject(root, { ...WALK_LIMITS, maxFiles: 1 });
  assert.equal(w2.capped.reason, "too-many-files");
  assert.equal(refuseRoot("\\\\server\\share"), "unc-or-device-path");
  assert.equal(refuseRoot("//server/share"), "unc-or-device-path");
  assert.equal(refuseRoot("C:\\x\\NUL"), "reserved-name");
  assert.equal(refuseRoot(""), "empty-path");
  assert.throws(() => walkProject(path.join(root, "missing")), (e) => e instanceof WalkError && e.code === "not-found");
  assert.throws(() => walkProject(path.join(root, "supabase/migrations/2_b.sql")), (e) => e.code === "not-a-folder");
});

test("ignore file: ids with reasons; wildcards and missing reasons refused; other tools' lines left alone", () => {
  const r = parseIgnore([
    "# comment",
    "rolelock:b:0123456789abcdef  checked by hand, the trigger blocks it",
    "rolelock:b:*  everything",
    "rolelock:c:0123456789abcdef ok",
    "rolelock:x:nothex  reason reason reason",
    "launch-blockers:abc  not ours",
    `rolelock:b:0123456789abcdef ${"x".repeat(1200)}`,
  ].join("\r\n"));
  assert.deepEqual(r.entries.map((e) => [e.id, e.line]), [["rolelock:b:0123456789abcdef", 2]]);
  assert.deepEqual(r.problems.map((p) => [p.line, p.code]), [[3, "wildcard-refused"], [4, "no-reason"], [5, "unknown-id-format"], [7, "line-too-long"]]);
  assert.deepEqual(parseIgnore(null), { entries: [], problems: [] });
});

test("outputs strip control and bidi characters and never print secrets they weren't given", async () => {
  const evil = `Owned${String.fromCharCode(27)}[2J${String.fromCharCode(0x202e)}`;
  const shapes = { "self-promote": { severity: "critical", confidence: "likely", title: "T" } };
  const r = await scanObj({ "supabase/migrations/1_a.sql": "create table public.a (id int);" }, { rules: [fakeRule({ shapes, run: () => [candidate({ title: evil, why: evil })] })] });
  for (const out of [render(r), toJson(r), toSarif(r)]) {
    assert.ok(!out.includes(String.fromCharCode(27)));
    assert.ok(!out.includes(String.fromCharCode(0x202e)));
  }
  const text = render(r);
  assert.ok(text.startsWith("rolelock "));
  assert.ok(text.includes("BLOCKED"));
  assert.ok(text.includes("id: rolelock:b:"));
  const sarif = JSON.parse(toSarif(r));
  assert.equal(sarif.version, "2.1.0");
  const run = sarif.runs[0];
  assert.equal(run.tool.driver.name, "rolelock");
  assert.equal(run.results[0].ruleId, "rolelock/b/self-promote");
  assert.equal(run.results[0].level, "error");
  assert.deepEqual(run.results[0].locations[0].physicalLocation, { artifactLocation: { uri: "supabase/migrations/1_init.sql" }, region: { startLine: 3 } });
  assert.match(run.results[0].partialFingerprints.rolelockFindingId, /^rolelock:b:/);
  assert.equal(run.properties.verdict, "BLOCKED");
  assert.equal(JSON.parse(toJson(r)).schema, 1);
});

test("text output for NOT CHECKED lists what couldn't be read; CLEAR lists what no file scan sees", async () => {
  const nc = await scanObj({ "supabase/migrations/1_a.sql": "create tabel x;" }, { rules: [fakeRule()] });
  const t = render(nc);
  assert.ok(t.includes("NOT CHECKED"));
  assert.ok(t.includes("supabase/migrations/1_a.sql:1"));
  const ok = await scanObj({ "supabase/migrations/1_a.sql": "create table public.a (id int);" }, { rules: [fakeRule()] });
  assert.ok(render(ok).includes("Not checked by any file scan"));
  assert.equal(JSON.parse(toSarif(nc)).runs[0].invocations[0].executionSuccessful, false);
});

test("scanDir: fixture project and missing folder", async () => {
  const r = await scanDir(path.join(FIXTURES, "basic-app"));
  assert.equal(r.projects[0].root, "supabase");
  assert.equal(r.projects[0].migrations, 1);
  assert.deepEqual(r.projects[0].functions.map((f) => [f.name, f.verifyJwt, f.touchesPrivileged]), [["set-plan", false, true]]);
  assert.ok(r.read.files.every((f) => /^[0-9a-f]{64}$/.test(f.sha256)));
  assert.ok(!r.notChecked.some((n) => ["statement-unparsed", "file-unparsed", "edge-function-partial", "edge-function-unparsed"].includes(n.cause)), JSON.stringify(r.notChecked));
  const missing = await scanDir(path.join(FIXTURES, "does-not-exist"));
  assert.equal(missing.verdict, "NOT CHECKED");
  assert.equal(missing.notChecked[0].cause, "folder-unreadable");
});

test("scanDir passes the ignore file and the real root to the core", async () => {
  const root = writeTree(tmpDir(), {
    "supabase/migrations/1_init.sql": "create table public.a (id int);",
    ".launch-blockers-ignore": "rolelock:b:*  everything\n",
  });
  const r = await scanDir(root);
  assert.deepEqual(r.ignoreProblems.map((p) => p.code), ["wildcard-refused"]);
  assert.equal(fs.realpathSync.native(r.root), fs.realpathSync.native(root)); // Windows temp paths may come back as 8.3 short names
});

test("a skipped nested supabase folder counts against the read", async (t) => {
  const root = writeTree(tmpDir(), { "supabase/migrations/1_a.sql": "create table public.a (id int);", "elsewhere/supabase/config.toml": "" });
  try {
    fs.mkdirSync(path.join(root, "apps"));
    fs.symlinkSync(path.join(root, "elsewhere", "supabase"), path.join(root, "apps", "supabase"));
  } catch {
    t.skip("symlinks not available here");
    return;
  }
  const w = walkProject(root);
  const s = w.skipped.find((x) => x.path === "apps/supabase");
  assert.equal(s.inProject, true);
  const r = await scanDir(root);
  assert.ok(r.notChecked.some((n) => n.cause === "file-skipped" && n.file === "apps/supabase"));
});
