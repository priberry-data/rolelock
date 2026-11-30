// Round 11 (30 Nov 2026; docs/SECURITY-REVIEW.md "Round 11: finder verdicts (30 Nov)").
//
// Part 1, a finder miss from our benchmark: an edge function using the secret key inserts rows built inside an array callback
// (list.map((x) => ({ owner: <request id>, ... })), Array.from(list, cb), .flatMap) where list is a value Rolelock
// doesn't model as an array (a third-party API's JSON, JSON.parse(...)) or an array literal. The callback's objects
// were dropped, so the owner id from the request never became a sink and the call was "no request value". Each unsafe
// shape has its nearest own-id twin (the caller's own id). Every case runs in memory (scan) and from disk (scanDir) and
// the two must agree. All data is synthetic.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { FIXTURES, HERE, scanObj, tmpDir, writeTree, verdictInvariant } from "./helpers.mjs";
import { scanDir, render, toJson, toSarif } from "../src/io/index.mjs";
import { EXIT, decideVerdict } from "../src/core/verdict.mjs";
import { readClass, UNPROVEN_EDGE } from "../src/core/readclass.mjs";

const disk = (tree, opts = {}) => scanDir(writeTree(tmpDir("rolelock-r11-"), tree), opts);
const sum = (r) => ({ verdict: r.verdict, findings: r.findings.map((f) => `${f.check}:${f.shape}@${f.where}`).sort(), nc: r.notChecked.map((n) => `${n.cause}${n.file ? "@" + n.file : ""}${n.line ? ":" + n.line : ""}${n.detail ? "[" + n.detail + "]" : ""}`).sort() });
async function both(tree, opts = {}) {
  const m = await scanObj(tree, opts);
  const d = await disk(tree, opts);
  assert.deepEqual(sum(m), sum(d), "scan() and scanDir() disagree");
  assert.deepEqual(m.read.ledger, d.read.ledger, "scan() and scanDir() ledgers disagree");
  assert.deepEqual(m.touchPoints, d.touchPoints, "scan() and scanDir() touch points disagree");
  verdictInvariant(m);
  return m;
}
const show = (r) => JSON.stringify(sum(r));
const hasFinding = (r, check, label = "") => assert.ok(r.verdict === "FINDINGS" && r.findings.some((f) => f.check === check), `${label} ${show(r)}`);
// The own-id twin: no finding, nothing unread; the secret-key call is a touch point, so NOTHING FOUND (never CLEAR).
const noFinding = (r, label = "") => assert.ok(r.findings.length === 0 && r.verdict === "NOTHING FOUND" && r.touchPoints.some((t) => t.kind === "secret-key-call"), `${label} ${show(r)}`);

const SB = 'import { createClient } from "npm:@supabase/supabase-js@2";';
const ADMIN = 'const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);';
const GU = `const { data: { user } } = await db.auth.getUser(req.headers.get("Authorization")!.replace("Bearer ", ""));\n  if (!user) return new Response("sign in", { status: 401 });`;
const TABLE = { "supabase/migrations/20240801000000_tasks.sql": "create table public.tasks (id uuid primary key default gen_random_uuid(), assignee uuid references auth.users, label text, done boolean default false);\nalter table public.tasks enable row level security;\n" };
const fn = (body, auth = "") => ({ ...TABLE, "supabase/functions/planner/index.ts": `${SB}\n${ADMIN}\nDeno.serve(async (req) => {\n  ${auth}\n  const input = await req.json();\n  const plan = await (await fetch("https://planner.example.test/v1/plan", { method: "POST" })).json();\n  ${body}\n  return new Response("ok");\n});\n` });

// WHO is the owner value: input.member (request) in the unsafe case, user.id in the twin.
const SHAPES = [
  ["map over a third-party API's JSON, stored then inserted", `const steps = plan.data.steps;\n  const rows = steps.map((s: any) => ({ assignee: WHO, label: s.title }));\n  await db.from("tasks").insert(rows);`],
  ["map over JSON.parse of a nested string", `const steps = JSON.parse(plan.output.text).steps;\n  const rows = steps.map((s: any) => ({ assignee: WHO, label: s.title, done: false }));\n  await db.from("tasks").insert(rows);`],
  ["map inline in the insert", `await db.from("tasks").insert(plan.steps.map((s: any) => ({ label: s.title, assignee: WHO })));`],
  ["map over an array literal", `const rows = ["one", "two"].map((t) => ({ assignee: WHO, label: t }));\n  await db.from("tasks").insert(rows);`],
  ["map with a block body and return", `const rows = plan.steps.map((s: any) => { const label = String(s.title).slice(0, 80); return { label, assignee: WHO }; });\n  await db.from("tasks").insert(rows);`],
  ["flatMap", `const rows = plan.groups.flatMap((g: any) => g.items.map((s: any) => ({ assignee: WHO, label: s })));\n  await db.from("tasks").insert(rows);`],
  ["map then filter", `const rows = plan.steps.map((s: any) => ({ assignee: WHO, label: s.title })).filter((r: any) => r.label);\n  await db.from("tasks").insert(rows);`],
  ["Array.from with a mapper", `const rows = Array.from(plan.steps, (s: any) => ({ assignee: WHO, label: s.title }));\n  await db.from("tasks").insert(rows);`],
  ["a callback passed by name (const arrow)", `const toRow = (s: any) => ({ assignee: WHO, label: s.title });\n  await db.from("tasks").insert(plan.steps.map(toRow));`],
  ["a function declaration passed by name", `function toRow(s: any) { return { label: s.title, assignee: WHO }; }\n  const rows = plan.steps.map(toRow);\n  await db.from("tasks").insert(rows);`],
  ["upsert of mapped rows", `await db.from("tasks").upsert(plan.steps.map((s: any) => ({ label: s.title, assignee: WHO })));`],
];

test("r11 finder: an owner id from the request inside an array callback's object is found (scan and scanDir)", async () => {
  for (const [label, body] of SHAPES) hasFinding(await both(fn(body.replaceAll("WHO", "input.member"))), "c", label);
});

test("r11 CONTROL: the same shapes with the caller's own id have no finding", async () => {
  for (const [label, body] of SHAPES) noFinding(await both(fn(body.replaceAll("WHO", "user.id"), GU)), label);
});

test("r11 CONTROL: mapped rows with no owner column and no request value have no finding", async () => {
  noFinding(await both(fn(`await db.from("tasks").insert(plan.steps.map((s: any) => ({ label: s.title })));`)));
});

// ---------------------------------------------------------------------------------------------------------------
// Part 2, the verdict restructure (decision 27): CLEAR means nothing privileged to check; NOTHING FOUND lists every
// place that could have a hole; NOT CHECKED only for parts Rolelock couldn't read.

const SIGNUP = (value) => ({ "supabase/migrations/20240901000000_profiles.sql": `create table public.profiles (id uuid primary key references auth.users on delete cascade, role text not null default 'user', display_name text);
alter table public.profiles enable row level security;
create policy own on public.profiles for select to authenticated using (id = auth.uid());
create function public.on_signup() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  insert into public.profiles (id, role) values (new.id, ${value});
  return new;
end $$;
create trigger on_signup after insert on auth.users for each row execute function public.on_signup();
` });
const NOTES = { "supabase/migrations/20240901000000_notes.sql": "create table public.notes (id uuid primary key default gen_random_uuid(), user_id uuid references auth.users, body text);\nalter table public.notes enable row level security;\ncreate policy own on public.notes for all to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());\n" };
const edgeFn = (body, head = "") => ({ ...NOTES, "supabase/functions/jobs/index.ts": `${SB}\n${head}\n${ADMIN}\nDeno.serve(async (req) => {\n  ${body}\n  return new Response("ok");\n});\n` });

test("r11 verdict: exit codes and precedence (BLOCKED > NOT CHECKED > FINDINGS > NOTHING FOUND > CLEAR)", () => {
  assert.deepEqual(EXIT, { CLEAR: 0, "NOTHING FOUND": 0, FINDINGS: 0, BLOCKED: 1, "NOT CHECKED": 2 });
  const f = { severity: "medium", confidence: "possible" };
  const v = (o) => decideVerdict({ findings: [], notChecked: [], touchPointCount: 0, ...o });
  assert.equal(v({}).verdict, "CLEAR");
  assert.equal(v({ touchPointCount: 3 }).verdict, "NOTHING FOUND");
  assert.equal(v({ touchPointCount: 3 }).exitCode, 0);
  assert.equal(v({ touchPointCount: 3 }).headline, "NOTHING FOUND: no hole found in 3 places that could have one; review them");
  assert.equal(v({ touchPointCount: 3, findings: [f] }).verdict, "FINDINGS");
  assert.equal(v({ touchPointCount: 3, findings: [f], notChecked: [{}] }).headline, "NOT CHECKED (1 finding to review, 1 part unread)");
  assert.equal(v({ touchPointCount: 0, notChecked: [{}] }).exitCode, 2);
  assert.equal(v({ touchPointCount: 3, findings: [{ severity: "critical", confidence: "likely" }], notChecked: [{}] }).verdict, "BLOCKED");
  assert.equal(v({}).headline, "CLEAR: nothing privileged to check in the files read");
});

test("r11 sweep: every fixture and demo that comes out CLEAR has zero touch points (and the sweep is not vacuous)", async () => {
  const dirs = [...fs.readdirSync(FIXTURES, { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => path.join(FIXTURES, d.name)), ...["clinic-booking", "clinic-booking-fixed", "loyalty-tricky"].map((d) => path.join(HERE, "..", "..", "demo", d))];
  const seen = new Set();
  for (const dir of dirs) {
    if (!fs.existsSync(dir)) continue;
    const r = await scanDir(dir, {});
    verdictInvariant(r);
    if (r.verdict === "CLEAR") assert.equal(r.touchPointCount, 0, `${dir}: CLEAR with touch points ${JSON.stringify(r.touchPoints)}`);
    if (r.verdict === "CLEAR") assert.equal(r.clearedBy.length, 0, `${dir}: CLEAR resting on guards ${JSON.stringify(r.clearedBy)}`);
    seen.add(r.verdict);
  }
  // The synthetic projects of this file too.
  for (const tree of [SIGNUP("'user'"), SIGNUP("'admin'"), edgeFn(`${GU}\n  await db.from("notes").delete().eq("user_id", user.id);`), NOTES, { "supabase/config.toml": 'project_id = "x"\n' }]) {
    const r = await both(tree);
    if (r.verdict === "CLEAR") assert.equal(r.touchPointCount, 0, show(r));
    if (r.verdict === "CLEAR") assert.equal(r.clearedBy.length, 0, show(r));
    seen.add(r.verdict);
  }
  for (const v of ["CLEAR", "NOTHING FOUND", "FINDINGS"]) assert.ok(seen.has(v), `no ${v} in the sweep: ${[...seen]}`);
});

test("r11 CLEAR needs no touch point: a table with RLS and no privileged write is CLEAR; a secret-key function never is", async () => {
  const clear = await both(NOTES);
  assert.equal(clear.verdict, "CLEAR", show(clear));
  assert.equal(clear.touchPointCount, 0);
  const quiet = await both(edgeFn(`${GU}\n  await db.from("notes").delete().eq("user_id", user.id);`));
  assert.equal(quiet.verdict, "NOTHING FOUND", show(quiet));
  const row = quiet.touchPoints.find((t) => t.kind === "secret-key-call");
  assert.ok(row && row.location === "supabase/functions/jobs/index.ts:7" && row.disposition.startsWith("cleared:"), JSON.stringify(quiet.touchPoints));
  // A function that holds the secret key but makes no call Rolelock reads is still a place to review.
  const idle = await both(edgeFn(`console.log(typeof db);`));
  assert.equal(idle.verdict, "NOTHING FOUND", show(idle));
  assert.ok(idle.touchPoints.some((t) => t.kind === "secret-key-function" && t.file === "supabase/functions/jobs/index.ts"), JSON.stringify(idle.touchPoints));
});

test("r11 a privileged column that only a guard protects is a touch point: NOTHING FOUND with the guard listed, never CLEAR", async () => {
  const table = "create table public.profiles (id uuid primary key references auth.users on delete cascade, role text not null default 'user', display_name text);\nalter table public.profiles enable row level security;\ncreate policy own on public.profiles for select to authenticated using (id = auth.uid());\ncreate function public.is_admin() returns boolean language sql stable security definer set search_path = '' as $$ select exists (select 1 from public.profiles where id = auth.uid() and role = 'admin') $$;\ncreate table public.docs (id int primary key, body text);\nalter table public.docs enable row level security;\ncreate policy adm on public.docs for all to authenticated using (public.is_admin());\n";
  const guards = {
    "rls, no update policy": "",
    "restrictive pin": "create policy upd on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid());\ncreate policy pin on public.profiles as restrictive for update to authenticated using (true) with check (role = 'user');\n",
    "column grant": "revoke update on public.profiles from authenticated, anon;\ngrant update (display_name) on public.profiles to authenticated;\ncreate policy upd on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid());\n",
  };
  for (const [label, extra] of Object.entries(guards)) {
    const r = await both({ "supabase/migrations/20240901000000_profiles.sql": table + extra });
    assert.equal(r.findings.length, 0, `${label}: ${show(r)}`);
    assert.equal(r.verdict, "NOTHING FOUND", `${label}: ${show(r)}`);
    assert.ok(r.clearedBy.length > 0, label);
    assert.ok(r.touchPoints.some((t) => t.kind === "privileged-column" && t.detail === "public.profiles.role" && t.disposition.startsWith("cleared:")), `${label}: ${JSON.stringify(r.touchPoints)}`);
  }
});

test("r11 sign-up labels: a sign-up write to a privileged column is a touch point, so NOTHING FOUND, never CLEAR", async () => {
  for (const value of ["'user'", "'member'", "default"]) {
    const r = await both(SIGNUP(value));
    assert.equal(r.verdict, "NOTHING FOUND", `${value} ${show(r)}`);
    assert.ok(r.touchPoints.some((t) => t.kind === "privileged-write" && t.location === "supabase/migrations/20240901000000_profiles.sql:6"), JSON.stringify(r.touchPoints));
  }
});

test("r11 NOTHING FOUND lists the place Rolelock read but couldn't prove, with its location and fix hint", async () => {
  // A privileged write whose value Rolelock can't prove (an owner-rights function writing a value it can't follow).
  const sql = { "supabase/migrations/20240901000000_p.sql": `create table public.profiles (id uuid primary key references auth.users, role text not null default 'user');
alter table public.profiles enable row level security;
create policy own on public.profiles for select to authenticated using (id = auth.uid() and role = 'admin');
create function public.claim() returns void language plpgsql security definer set search_path = '' as $$
declare r text := 'admin';
begin
  update public.profiles set role = r where id = auth.uid();
end $$;
` };
  const w = await both(sql);
  assert.equal(w.verdict, "NOTHING FOUND", show(w));
  assert.deepEqual(w.notChecked, []);
  const row = w.touchPoints.find((t) => t.disposition === "unproven:privileged-write-value-unproven");
  assert.ok(row && row.kind === "privileged-write" && row.file === "supabase/migrations/20240901000000_p.sql" && Number.isInteger(row.line), JSON.stringify(w.touchPoints));
  assert.match(render(w), /Nothing found in \d+ places? that could have a hole/);
  assert.match(render(w), /set the column from a plain value/);
  // An id at a secret-key call from a value Rolelock can't prove (a callback also handed elsewhere).
  const e = await both(edgeFn(`${GU}\n  const pick = (x: any) => x.id;\n  const { data: rows } = await db.from("notes").select("id").eq("user_id", user.id);\n  setTimeout(pick, 1);\n  await db.from("notes").delete().in("id", rows.map(pick));`));
  assert.equal(e.verdict, "NOTHING FOUND", show(e));
  assert.ok(e.touchPoints.some((t) => t.kind === "secret-key-call" && t.disposition === "unproven:sink-value-unproven" && t.location === "supabase/functions/jobs/index.ts:10"), JSON.stringify(e.touchPoints));
  // The secret key handed to a library Rolelock doesn't model, in code it read.
  const x = await both(edgeFn(`const out = await lib.send(Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);\n  if (!out) return new Response("x");`, 'import lib from "npm:some-mailer-lib@1";'));
  assert.ok(x.verdict === "NOTHING FOUND" || x.verdict === "NOT CHECKED", show(x));
  assert.ok(x.touchPoints.some((t) => t.disposition === "unproven:privileged-escape"), JSON.stringify(x.touchPoints));
});

test("r11 a part Rolelock couldn't read stays NOT CHECKED (exit 2), even with every other place cleared", async () => {
  const cases = [
    ["a migration statement that doesn't parse", { ...NOTES, "supabase/migrations/20240902000000_bad.sql": "alter tabel public.notes add column x int;\n" }, "statement-unparsed"],
    ["migration names whose order can't be known", { "supabase/migrations/9_a.sql": "create table public.a (id int);\n", "supabase/migrations/10_b.sql": "create table public.b (id int);\n" }, "migration-order-ambiguous"],
    ["a change to a relation the files never create", { ...NOTES, "supabase/migrations/20240902000000_x.sql": "alter table public.ghost enable row level security;\n" }, "unknown-effect"],
    ["EXECUTE text built at run time in an owner-rights function", { ...SIGNUP("'user'"), "supabase/migrations/20240902000000_dyn.sql": "create function public.setr(p text) returns void language plpgsql security definer set search_path = '' as $$ begin execute format('update public.profiles set role = %L where id = auth.uid()', p); end $$;\n" }, "function-body-unread"],
    ["an import Rolelock can't resolve in a secret-key function", edgeFn(`${GU}\n  await helper(db, user.id);`, 'import { helper } from "./missing.ts";'), "edge-function-partial"],
  ];
  for (const [label, tree, cause] of cases) {
    const r = await both(tree);
    assert.equal(r.verdict, "NOT CHECKED", `${label}: ${show(r)}`);
    assert.equal(r.exitCode, 2, label);
    assert.ok(r.notChecked.some((n) => n.cause === cause && readClass(n) === "unread"), `${label}: ${show(r)}`);
  }
});

test("r11 readClass: the unproven causes are exactly the listed ones; anything unknown is unread", () => {
  for (const reason of UNPROVEN_EDGE) assert.equal(readClass({ cause: "edge-function-partial", detail: reason }), "unproven", reason);
  for (const reason of ["analysis-budget", "analysis-depth", "import-not-found", "import-map-ambiguous", "remote-helper-client", "client-passed-to-library", "dynamic-import", "handler-unrecognised", "postgres-call-not-read", "runtime-code", "token-checked-by-unmodelled-call", "file-too-complex", "something-new"]) assert.equal(readClass({ cause: "edge-function-partial", detail: reason }), "unread", reason);
  assert.equal(readClass({ cause: "privileged-write-value-unproven", detail: "public.t.role" }), "unproven");
  assert.equal(readClass({ cause: "call-edge-unfollowed", detail: "public.f: arguments" }), "unproven");
  for (const why of ["overload", "recursion", "depth", "budget"]) assert.equal(readClass({ cause: "call-edge-unfollowed", detail: `public.f: ${why}` }), "unread", why);
  assert.equal(readClass({ cause: "unknown-effect", detail: "owner-is-api-role (AlterOwnerStmt)" }), "unproven");
  assert.equal(readClass({ cause: "unknown-effect", detail: "alter-unknown-relation (AlterTableStmt)" }), "unread");
  assert.equal(readClass({ cause: "function-body-unread", detail: "trigger-sets-column" }), "unproven");
  for (const d of ["dynamic-sql", "value-too-deep", "relation-unresolved", "too-large", "body-too-large", "loop-target-unreadable"]) assert.equal(readClass({ cause: "function-body-unread", detail: d }), "unread", d);
  for (const c of ["statement-unparsed", "file-unparsed", "file-skipped", "caps", "migration-order-ambiguous", "touch-not-dispositioned", "rule-error", "hidden-text", "a-new-cause"]) assert.equal(readClass({ cause: c }), "unread", c);
});

test("r11 CONTRACT §9 lists every couldn't-prove cause in a couldn't-prove row", () => {
  const doc = fs.readFileSync(path.join(HERE, "..", "docs", "CONTRACT.md"), "utf8");
  const sec = doc.slice(doc.indexOf("## 9. Verdicts"), doc.indexOf("## 10."));
  const proveRows = sec.split("\n").filter((l) => l.startsWith("|") && l.includes("| couldn't prove |")).join("\n");
  for (const c of [...UNPROVEN_EDGE, "trigger-sets-column", "write-through-view", "owner-is-api-role", "relation-change-on-privileged-table", "arguments", "variadic", "privileged-write-value-unproven"]) assert.ok(proveRows.includes("`" + c + "`"), c);
  for (const v of ["CLEAR", "NOTHING FOUND", "NOT CHECKED", "FINDINGS", "BLOCKED"]) assert.ok(sec.includes(`| **${v}** |`), v);
});

test("r11 touch points come from the enumerators, not the proofs: with no rule, privileged places are never CLEAR", async () => {
  const r = await scanObj({ ...SIGNUP("'user'"), ...edgeFn(`await db.from("notes").delete().eq("body", "x");`) }, { rules: [] });
  assert.notEqual(r.verdict, "CLEAR", show(r));
  assert.ok(r.touchPointCount >= 2 && r.touchPoints.every((t) => t.disposition === "not-decided"), JSON.stringify(r.touchPoints));
});

test("r11 outputs: JSON carries touchPoints and touchPointCount; SARIF carries the review list as notes; the text lists it", async () => {
  const r = await both(edgeFn(`${GU}\n  await db.from("notes").delete().eq("user_id", user.id);`));
  const j = JSON.parse(toJson(r));
  assert.equal(j.touchPointCount, 1);
  assert.deepEqual(Object.keys(j.touchPoints[0]).filter((k) => ["kind", "file", "line", "location", "disposition"].includes(k)).sort(), ["disposition", "file", "kind", "line", "location"]);
  const sarif = JSON.parse(toSarif(r));
  const run = sarif.runs[0];
  assert.equal(run.properties.verdict, "NOTHING FOUND");
  assert.equal(run.properties.touchPointCount, 1);
  const notes = run.results.filter((x) => x.ruleId === "rolelock/review/touch-point");
  assert.equal(notes.length, 1);
  assert.equal(notes[0].level, "note");
  assert.equal(notes[0].locations[0].physicalLocation.region.startLine, 7);
  assert.ok(run.tool.driver.rules.some((x) => x.id === "rolelock/review/touch-point"));
  assert.equal(run.invocations[0].executionSuccessful, true);
  const text = render(r);
  assert.match(text, /NOTHING FOUND: no hole found in 1 place that could have one; review them/);
  assert.match(text, /Nothing found in 1 place that could have a hole/);
  assert.match(text, /supabase\/functions\/jobs\/index\.ts:7 {2}an edge function call with the secret key/);
});
