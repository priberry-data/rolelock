// Ledger round 9 (30 Nov 2026; docs/SECURITY-REVIEW.md "Ledger round 9, 30 Nov 2026"). Two false greens on the ledger
// branch: a row picked in code by a test on a request value, with only the row's fields (not the row itself) used
// afterwards, and a write's returned column on a table no scanned file creates. Each unsafe shape has its nearest
// safe twin beside it. Every case runs in memory (scan) and from disk (scanDir) and the two must agree. All data is
// synthetic: names, tables and values are made up for these shapes.
import { test } from "node:test";
import assert from "node:assert/strict";
import { scanObj, tmpDir, writeTree, oldVerdict } from "./helpers.mjs";
import { scanDir } from "../src/io/index.mjs";

const disk = (tree, opts = {}) => scanDir(writeTree(tmpDir("rolelock-r9-"), tree), opts);
const sum = (r) => ({ verdict: r.verdict, findings: r.findings.map((f) => `${f.check}:${f.shape}@${f.where}`).sort(), nc: r.notChecked.map((n) => `${n.cause}${n.file ? "@" + n.file : ""}${n.line ? ":" + n.line : ""}${n.detail ? "[" + n.detail + "]" : ""}`).sort() });
async function both(tree, opts = {}) {
  const m = await scanObj(tree, opts);
  const d = await disk(tree, opts);
  assert.deepEqual(sum(m), sum(d), "scan() and scanDir() disagree");
  assert.deepEqual(m.read.ledger, d.read.ledger, "scan() and scanDir() ledgers disagree");
  assert.deepEqual(m.touchPoints, d.touchPoints, "scan() and scanDir() touch points disagree");
  return m;
}
const show = (r) => JSON.stringify(sum(r));
const isClear = (r, label = "") => assert.equal(oldVerdict(r), "CLEAR", `${label} ${show(r)}`);
const isNotChecked = (r, label = "") => assert.equal(oldVerdict(r), "NOT CHECKED", `${label} ${show(r)}`);
const hasFinding = (r, check, label = "") => assert.ok(r.verdict === "FINDINGS" && r.findings.some((f) => f.check === check), `${label} ${show(r)}`);

const SB = 'import { createClient } from "npm:@supabase/supabase-js@2";';
const ADMIN = 'const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);';
const M = (n) => `supabase/migrations/2024030${n}000000_m${n}.sql`;

// ---------------------------------------------------------------------------------------------------------------
// A row picked in code by a test on a request value (H2-8 widened)

const BOARDS = { [M(1)]: `create table public.boards (id uuid primary key default gen_random_uuid(), owner_id uuid references auth.users, hooks jsonb);
alter table public.boards enable row level security;
create table public.pings (id uuid primary key default gen_random_uuid(), owner_id uuid references auth.users, note text);
alter table public.pings enable row level security;
create policy own on public.pings for select to authenticated using (owner_id = auth.uid());
` };
const relay = (body) => ({ ...BOARDS, "supabase/functions/relay/index.ts": `${SB}\n${ADMIN}\nDeno.serve(async (req) => {\n  const tag = new URL(req.url).searchParams.get("tag");\n  ${body}\n  return new Response("ok");\n});\n` });
const LIST = `const { data: boards } = await admin.from("boards").select("id, owner_id, hooks");`;
const PING = (v) => `await admin.from("pings").insert({ owner_id: ${v}, note: "x" });`;
const GU = `const { data: { user } } = await admin.auth.getUser(req.headers.get("Authorization")!.replace("Bearer ", ""));\n  if (!user) return new Response("sign in", { status: 401 });`;

test("pick: a row picked by a test on a request value carries that value, however its fields are copied out", async () => {
  for (const [label, body] of [
    ["bare row (already a finding)", `${LIST}\n  let hit: any = null;\n  for (const b of boards ?? []) { if (b.hooks?.tag === tag) { hit = b; break; } }\n  if (!hit) return new Response("none");\n  ${PING("hit.owner_id")}`],
    ["object literal of fields", `${LIST}\n  let hit: any = null;\n  for (const b of boards ?? []) { if (b.hooks?.tag === tag) { hit = { id: b.id, owner: b.owner_id }; break; } }\n  if (!hit) return new Response("none");\n  ${PING("hit.owner")}`],
    ["nested loop over a jsonb list", `${LIST}\n  let hit: { id: string; owner: string } | null = null;\n  for (const b of boards || []) { const hs = b.hooks as any[]; for (const h of hs) { if (h.kind === "relay" && h.cfg?.tag === tag) { hit = { id: b.id, owner: b.owner_id }; break; } } if (hit) break; }\n  if (!hit) return new Response("none");\n  ${PING("hit.owner")}`],
    ["array literal", `${LIST}\n  let hit: any[] = [];\n  for (const b of boards ?? []) { if (b.hooks?.tag === tag) hit = [b.owner_id]; }\n  ${PING("hit[0]")}`],
    ["template", `${LIST}\n  let hit = "";\n  for (const b of boards ?? []) { if (b.hooks?.tag === tag) hit = \`\${b.owner_id}\`; }\n  ${PING("hit")}`],
    ["member write", `${LIST}\n  const hit: any = {};\n  for (const b of boards ?? []) { if (b.hooks?.tag === tag) hit.owner = b.owner_id; }\n  ${PING("hit.owner")}`],
    ["push", `${LIST}\n  const hits: string[] = [];\n  for (const b of boards ?? []) { if (b.hooks?.tag === tag) hits.push(b.owner_id); }\n  ${PING("hits[0]")}`],
  ]) hasFinding(await both(relay(body)), "c", label);
});

test("pick: the secret-key call made inside the pass a request test picks is a finding", async () => {
  for (const [label, body] of [
    ["if in for-of", `${LIST}\n  for (const b of boards ?? []) { if (b.hooks?.tag === tag) { ${PING("b.owner_id")} } }`],
    ["continue", `${LIST}\n  for (const b of boards ?? []) { if (b.hooks?.tag !== tag) continue; ${PING("b.owner_id")} }`],
    ["array callback", `${LIST}\n  await Promise.all((boards ?? []).map(async (b: any) => { if (b.hooks?.tag === tag) ${PING("b.owner_id")} }));`],
    ["counting loop", `${LIST}\n  const rows = boards ?? [];\n  for (let i = 0; i < rows.length; i++) { if (rows[i].hooks?.tag === tag) ${PING("rows[i].owner_id")} }`],
  ]) hasFinding(await both(relay(body)), "c", label);
});

test("pick: a name set from the element inside the pass, a destructured element, entries() and the whole object written", async () => {
  for (const [label, body] of [
    ["alias then object", `${LIST}\n  let hit: any = null;\n  for (const b of boards ?? []) { const uid = b.owner_id; if (b.hooks?.tag === tag) hit = { owner: uid }; }\n  if (hit) ${PING("hit.owner")}`],
    ["alias then push", `${LIST}\n  const hits: string[] = [];\n  for (const b of boards ?? []) { const uid = b.owner_id; if (b.hooks?.tag === tag) hits.push(uid); }\n  ${PING("hits[0]")}`],
    ["alias then member write", `${LIST}\n  const hit: any = {};\n  for (const b of boards ?? []) { const uid = b.owner_id; if (b.hooks?.tag === tag) hit.owner = uid; }\n  ${PING("hit.owner")}`],
    ["destructured element", `${LIST}\n  let hit: any = null;\n  for (const { owner_id, hooks } of boards ?? []) { if (hooks?.tag === tag) hit = { owner: owner_id }; }\n  if (hit) ${PING("hit.owner")}`],
    ["entries()", `${LIST}\n  let hit: any = null;\n  for (const [i, b] of (boards ?? []).entries()) { if (b.hooks?.tag === tag) hit = { owner: b.owner_id, i }; }\n  if (hit) ${PING("hit.owner")}`],
    ["whole object inserted", `${LIST}\n  const hit: any = { note: "x" };\n  for (const b of boards ?? []) { if (b.hooks?.tag === tag) hit.owner_id = b.owner_id; }\n  await admin.from("pings").insert(hit);`],
  ]) hasFinding(await both(relay(body)), "c", label);
});

test("CONTROL pick: a pass picked by the caller's own id, an untested pass, or a test outside the pass stays CLEAR", async () => {
  for (const [label, body] of [
    ["caller test", `${GU}\n  ${LIST}\n  for (const b of boards ?? []) { if (b.owner_id === user.id) ${PING("b.owner_id")} }`],
    ["no test", `${LIST}\n  for (const b of boards ?? []) { ${PING("b.owner_id")} }`],
    ["test outside the pass", `${LIST}\n  if (tag === "all") { for (const b of boards ?? []) { ${PING("b.owner_id")} } }`],
    ["fields copied with no test", `${LIST}\n  let hit: any = null;\n  for (const b of boards ?? []) { hit = { owner: b.owner_id }; }\n  if (hit) ${PING("hit.owner")}`],
  ]) isClear(await both(relay(body)), label);
});

// ---------------------------------------------------------------------------------------------------------------
// BUG-1 residual: a write's returned column on a table no scanned file creates. A BEFORE trigger or a generated column
// Rolelock can't see may fill it from any payload column, so a payload holding a request value (or a value Rolelock
// can't prove) makes the returned column unknown: NOT CHECKED, not a finding (the trigger may not exist).

const passFn = (body, withTable = false) => ({
  ...(withTable ? { [M(2)]: "create table public.passes (id uuid primary key default gen_random_uuid(), email text, holder uuid, note text);\nalter table public.passes enable row level security;\n" } : {}),
  "supabase/functions/gate/index.ts": `${SB}\n${ADMIN}\nDeno.serve(async (req) => {\n  const body = await req.json();\n  ${body}\n  return new Response("ok");\n});\n`,
});

test("BUG-1 residual: a returned column the payload doesn't name, on a table no file creates, is NOT CHECKED", async () => {
  for (const [label, body] of [
    ["insert, select list", `const { data: row } = await admin.from("passes").insert({ email: body.email }).select("holder").single();\n  await admin.auth.admin.deleteUser(row!.holder);`],
    ["insert, select()", `const { data: row } = await admin.from("passes").insert({ email: body.email }).select().single();\n  await admin.from("passes").delete().eq("id", row!.id);`],
    ["update", `const { data: row } = await admin.from("passes").update({ email: body.email }).eq("note", "x").select("holder").single();\n  await admin.auth.admin.deleteUser(row!.holder);`],
    ["unproven payload value", `const r = await fetch("https://api.example.test/who");\n  const who = await r.json();\n  const { data: row } = await admin.from("passes").insert({ email: who.mail }).select("holder").single();\n  await admin.auth.admin.deleteUser(row!.holder);`],
  ]) isNotChecked(await both(passFn(body)), label);
});

test("CONTROL BUG-1 residual: the same writes on a table the files create (no trigger), or with a literal payload, stay CLEAR", async () => {
  isClear(await both(passFn(`const { data: row } = await admin.from("passes").insert({ email: body.email }).select("holder").single();\n  await admin.auth.admin.deleteUser(row!.holder);`, true)), "table in the files");
  // Narrowed on purpose: a payload of literals only can't be steered by the caller, whatever a hidden trigger does.
  isClear(await both(passFn(`const { data: row } = await admin.from("passes").insert({ note: "hello" }).select("holder").single();\n  await admin.auth.admin.deleteUser(row!.holder);`)), "literal payload");
});

test("BUG-1 residual: a returned column the payload names is still a finding on a table no file creates", async () => {
  hasFinding(await both(passFn(`const { data: row } = await admin.from("passes").insert({ holder: body.uid }).select("holder").single();\n  await admin.auth.admin.deleteUser(row!.holder);`)), "c");
});
