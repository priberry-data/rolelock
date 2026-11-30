import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import path from "node:path";
import { scanObj, fakeRule, candidate, HERE, fakeSecretKey } from "../helpers.mjs";
import { scan, NOT_VISIBLE } from "../../src/core/index.mjs";
import { RULES } from "../../src/core/rules/index.mjs";

const MIG = "supabase/migrations/20240101000000_init.sql";
const BASE = { [MIG]: "create table public.profiles (id uuid primary key, role text);\nalter table public.profiles enable row level security;\n" };

test("a rule that isn't built yet makes its check NOT CHECKED, never CLEAR", async () => {
  const r = await scanObj(BASE, { rules: [fakeRule({ ready: false }), fakeRule({ id: "t-c", check: "c", ready: false })] });
  assert.equal(r.verdict, "NOT CHECKED");
  assert.equal(r.exitCode, 2);
  assert.deepEqual(r.notChecked.map((n) => [n.cause, n.detail]), [["check-not-built", "t-rule"], ["check-not-built", "t-c"]]);
});

test("the shipped registry: B then C, and any unbuilt rule is listed as not built", async () => {
  assert.deepEqual(RULES.map((r) => r.check), ["b", "c"]);
  const r = await scanObj(BASE);
  const notBuilt = r.notChecked.filter((n) => n.cause === "check-not-built").map((n) => n.detail);
  assert.deepEqual(notBuilt, RULES.filter((x) => x.ready !== true).map((x) => x.id));
  if (notBuilt.length) assert.equal(r.verdict, "NOT CHECKED");
});

test("a complete read with built rules and no findings is CLEAR", async () => {
  const r = await scanObj(BASE, { rules: [fakeRule()] });
  assert.equal(r.verdict, "CLEAR");
  assert.equal(r.exitCode, 0);
  assert.deepEqual(r.notVisible, [...NOT_VISIBLE]);
  assert.equal(r.read.files.length, 1);
  assert.match(r.read.files[0].sha256, /^[0-9a-f]{64}$/);
  assert.equal(r.projects[0].migrations, 1);
});

test("no Supabase project is NOT CHECKED", async () => {
  const r = await scanObj({ "src/app.ts": "export {}" }, { rules: [fakeRule()] });
  assert.equal(r.verdict, "NOT CHECKED");
  assert.equal(r.notChecked[0].cause, "no-project");
});

test("candidates are clamped by shape; possible is capped at medium; unknown shapes held at possible/medium", async () => {
  const shapes = { "self-promote": { severity: "high", confidence: "likely", title: "T" } };
  const run = () => [
    candidate({ severity: "critical", confidence: "confirmed" }),
    candidate({ shape: "mystery", idParts: { object: "x" }, severity: "critical", confidence: "likely" }),
    candidate({ idParts: { object: "y" }, severity: "critical", confidence: "possible" }),
  ];
  const r = await scanObj(BASE, { rules: [fakeRule({ shapes, run })] });
  const by = Object.fromEntries(r.findings.map((f) => [f.shape + (f.where ?? ""), f]));
  const sp = r.findings.filter((f) => f.shape === "self-promote");
  assert.deepEqual(sp.map((f) => [f.severity, f.confidence]).sort(), [["high", "likely"], ["medium", "possible"]]);
  const mystery = r.findings.find((f) => f.shape === "mystery");
  assert.deepEqual([mystery.severity, mystery.confidence], ["medium", "possible"]);
  assert.ok(by);
  assert.equal(r.verdict, "BLOCKED");
  assert.equal(r.exitCode, 1);
});

test("--fail-on critical lets a high finding through as FINDINGS", async () => {
  const shapes = { "self-promote": { severity: "high", confidence: "likely", title: "T" } };
  const r = await scanObj(BASE, { failOn: "critical", rules: [fakeRule({ shapes, run: () => [candidate({ severity: "high" })] })] });
  assert.equal(r.verdict, "FINDINGS");
  assert.equal(r.flags.failOn, "critical");
});

test("--no-default-grants keeps default-grant findings, at possible, with an assumption", async () => {
  const r = await scanObj(BASE, { defaultGrants: false, rules: [fakeRule({ run: () => [candidate({ dependsOnDefaultGrants: true })] })] });
  const [f] = r.findings;
  assert.equal(f.confidence, "possible");
  assert.equal(f.severity, "medium");
  assert.ok(f.assumptions.some((a) => a.includes("default grants")));
  assert.equal(r.flags.defaultGrants, false);
});

test("findings are unioned by id across model views (add, never clear)", async () => {
  const files = { ...BASE, "supabase/seed.sql": "insert into public.profiles (id) values ('00000000-0000-0000-0000-000000000000');" };
  const r = await scanObj(files, { rules: [fakeRule({ run: (m, fns, cfg, ctx) => [candidate()] })] });
  assert.equal(r.findings.length, 1);
  assert.deepEqual(r.findings[0].seenIn, ["migrations", "migrations + seed.sql"]);
  const only = await scanObj(files, { rules: [fakeRule({ run: (m, fns, cfg, ctx) => (ctx.view === "migrations + seed.sql" ? [candidate()] : []) })] });
  assert.equal(only.findings.length, 1);
});

test("a migration that would fail live adds a 'before' view", async () => {
  const files = {
    [MIG]: BASE[MIG],
    "supabase/migrations/20240102000000_dup.sql": "create table public.profiles (id int);",
  };
  const views = [];
  const r = await scanObj(files, { rules: [fakeRule({ run: (m, f, c, ctx) => (views.push(ctx.view), []) })] });
  assert.ok(views.some((v) => v.startsWith("migrations (before")), JSON.stringify(views));
  assert.ok(r.read.wouldErrors.length >= 1);
});

test("a rule that throws or returns junk makes the result NOT CHECKED", async () => {
  const key = fakeSecretKey();
  const boom = await scanObj(BASE, { rules: [fakeRule({ run: () => { throw new Error(`boom ${key}`); } })] });
  assert.equal(boom.verdict, "NOT CHECKED");
  assert.equal(boom.notChecked[0].cause, "rule-error");
  assert.ok(!JSON.stringify(boom).includes(key));
  const junk = await scanObj(BASE, { rules: [fakeRule({ run: () => [null, 3] })] });
  assert.equal(junk.verdict, "NOT CHECKED");
  assert.ok(junk.notChecked.every((n) => n.cause === "rule-bad-candidate"));
});

test("cleared lists are collected from { candidates, cleared }", async () => {
  const r = await scanObj(BASE, { rules: [fakeRule({ run: () => ({ candidates: [], cleared: [{ kind: "trigger", name: "guard", where: `${MIG}:3` }] }) })] });
  assert.equal(r.verdict, "CLEAR");
  assert.deepEqual(r.clearedBy.map((c) => c.name), ["guard"]);
});

test("ignored findings stay listed with their reason and do not count", async () => {
  const shapes = { "self-promote": { severity: "critical", confidence: "likely", title: "T" } };
  const first = await scanObj(BASE, { rules: [fakeRule({ shapes, run: () => [candidate()] })] });
  const id = first.findings[0].id;
  const r = await scanObj(BASE, { ignore: { entries: [{ id, reason: "checked by hand on staging", line: 1 }], problems: [] }, rules: [fakeRule({ shapes, run: () => [candidate()] })] });
  assert.equal(r.findings.length, 0);
  assert.equal(r.ignored[0].reason, "checked by hand on staging");
  // Round 12: a finding's place is a touch point, ignored or not, so the result is NOTHING FOUND with that place on
  // the review list (was CLEAR: an ignore never makes a place stop being one).
  assert.equal(r.verdict, "NOTHING FOUND");
  assert.ok(r.touchPoints.some((t) => t.location === r.ignored[0].where && t.disposition === "finding"), JSON.stringify(r.touchPoints));
});

test("hidden bidi text is NOT CHECKED plus a finding", async () => {
  const files = { [MIG]: `create table public.t (id int); -- ${String.fromCharCode(0x202e)} x` };
  const r = await scanObj(files, { rules: [fakeRule()] });
  assert.equal(r.verdict, "NOT CHECKED");
  assert.ok(r.notChecked.some((n) => n.cause === "hidden-text" && n.line === 1));
  assert.equal(r.findings[0].check, "input");
});

test("unparsed statements, unknown effects, psql includes and unread bodies are NOT CHECKED", async () => {
  const cases = {
    "statement-unparsed": "create table public.a (id int);\ncreate tabel x;",
    "unknown-effect": "create table public.a (id int);\ncreate rule r as on update to public.a do instead nothing;",
    "psql-include": "\\i other.sql\ncreate table public.a (id int);",
    "function-body-unread": "create function public.f() returns void language plv8 as $$ x $$;",
  };
  for (const [cause, sql] of Object.entries(cases)) {
    const r = await scanObj({ [MIG]: sql }, { rules: [fakeRule()] });
    assert.equal(r.verdict, "NOT CHECKED", cause);
    assert.ok(r.notChecked.some((n) => n.cause === cause), `${cause}: ${JSON.stringify(r.notChecked)}`);
  }
});

test("edge function problems and unreadable config are NOT CHECKED", async () => {
  const r = await scanObj({
    "supabase/config.toml": "[functions\n",
    "supabase/functions/x/index.ts": "Deno.serve(async (req) => { const = ; })",
  }, { rules: [fakeRule()] });
  const causes = r.notChecked.map((n) => n.cause).sort();
  assert.deepEqual(causes, ["config-unreadable", "edge-function-unparsed"]);
});

test("skipped files inside the project and caps are NOT CHECKED; skipped files outside are not", async () => {
  const a = await scanObj(BASE, { rules: [fakeRule()], skipped: [{ path: "supabase/migrations/2_link.sql", reason: "symlink", inProject: true }] });
  assert.equal(a.verdict, "NOT CHECKED");
  const b = await scanObj(BASE, { rules: [fakeRule()], skipped: [{ path: "docs/x.md", reason: "too-large", inProject: false }] });
  assert.equal(b.verdict, "CLEAR");
  const c = await scanObj(BASE, { rules: [fakeRule()], capped: { reason: "too-many-files" } });
  assert.equal(c.notChecked[0].cause, "caps");
});

test("bad paths are refused; CRLF and BOM do not change the result", async () => {
  const r = await scanObj({ ...BASE, "../escape.sql": "x" }, { rules: [fakeRule()] });
  assert.ok(r.notChecked.some((n) => n.cause === "file-skipped"));
  const crlf = await scanObj({ [MIG]: String.fromCharCode(0xfeff) + BASE[MIG].replace(/\n/g, "\r\n") }, { rules: [fakeRule()] });
  const lf = await scanObj(BASE, { rules: [fakeRule()] });
  assert.equal(crlf.verdict, lf.verdict);
  assert.equal(crlf.read.files[0].sha256, lf.read.files[0].sha256);
});

test("a parser that can't load is NOT CHECKED, never a crash", () => {
  // A separate process, so the parser starts unloaded.
  const code = `import("./src/core/index.mjs").then(async (m) => {
    const files = [{ path: "supabase/migrations/1_a.sql", text: "create table public.a (id int);" }];
    const bad = await m.scan(files, { wasm: new Uint8Array([0, 97, 115, 109]) });
    const none = await m.scan(files, {});
    process.stdout.write(JSON.stringify([bad, none].map((r) => [r.verdict, r.exitCode, r.notChecked[0].cause, r.notChecked[0].detail])));
  });`;
  const out = execFileSync(process.execPath, ["--input-type=module", "-e", code], { cwd: path.join(HERE, ".."), encoding: "utf8" });
  assert.deepEqual(JSON.parse(out), [["NOT CHECKED", 2, "parser-unavailable", "wasm-hash-mismatch"], ["NOT CHECKED", 2, "parser-unavailable", "wasm-missing"]]);
});

test("a null file list is handled", async () => {
  const r = await scan(null, {});
  assert.equal(r.verdict, "NOT CHECKED");
});
