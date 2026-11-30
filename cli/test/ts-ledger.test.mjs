// The edge-function half of the ledger rule (ROOT-CAUSE 3.2-3.3, T1-T3, 30 Nov 2026): "CLEAR needs a full ledger;
// unknown is never safe".
//   T1  a database-shaped call (any position of a chain, a Supabase API path, a secret-key client called by value)
//       is read only when a record came from it; otherwise its reading limit stands.
//   T2  every value at an id or owner position of a secret-key call is cleared only by positive proof; a value
//       Rolelock can't prove is NOT CHECKED (sink-value-unproven), never CLEAR.
//   T3  the secret key handed to code Rolelock doesn't model is NOT CHECKED (privileged-escape).
// Every scan here goes through scan() and scanDir() (parity, read.ledger included).
import { test } from "node:test";
import assert from "node:assert/strict";
import { scanObj, tmpDir, writeTree, ready, analyze, oldVerdict, edgeLimits } from "./helpers.mjs";
import { scanDir } from "../src/io/index.mjs";
import { render, hintFor, PARTIAL_HINT } from "../src/io/output.mjs";
import { tsTouchPoints, LEDGER_KINDS } from "../src/core/ledger.mjs";
import * as ruleC from "../src/core/rules/c-secret-request-id.mjs";

const disk = (tree, opts = {}) => scanDir(writeTree(tmpDir("rolelock-tsled-"), tree), opts);
const sum = (r) => ({ verdict: r.verdict, headline: r.headline, findings: r.findings.map((f) => `${f.check}:${f.shape}@${f.where}`).sort(), nc: r.notChecked.map((n) => `${n.cause}${n.file ? "@" + n.file : ""}${n.line ? ":" + n.line : ""}${n.detail ? "[" + n.detail + "]" : ""}`).sort() });
async function both(tree, opts = {}) {
  const m = await scanObj(tree, opts);
  const d = await disk(tree, opts);
  assert.deepEqual(sum(m), sum(d), "scan() and scanDir() disagree");
  assert.deepEqual(m.read.ledger, d.read.ledger, "scan() and scanDir() ledgers disagree");
  assert.deepEqual(m.touchPoints, d.touchPoints, "scan() and scanDir() touch points disagree");
  return m;
}
const show = (r) => JSON.stringify({ ...sum(r), ledger: r.read.ledger.byDisposition });
const isClear = (r, label = "") => assert.equal(oldVerdict(r), "CLEAR", `${label} ${show(r)}`);
const notClear = (r, label = "") => assert.notEqual(oldVerdict(r), "CLEAR", `${label} ${show(r)}`);
const details = (r) => edgeLimits(r);
const isNc = (r, detail, label = "") => {
  assert.equal(oldVerdict(r), "NOT CHECKED", `${label} ${show(r)}`);
  if (detail) assert.ok(details(r).includes(detail), `${label} expected ${detail}: ${show(r)}`);
};
const hasFinding = (r, label = "") => assert.ok(r.findings.some((f) => f.check === "c"), `${label} ${show(r)}`);

const SB = 'import { createClient } from "npm:@supabase/supabase-js@2";';
const ADMIN = 'const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);';
const GET_USER = `const { data: { user } } = await admin.auth.getUser(req.headers.get("Authorization")!.replace("Bearer ", ""));
  if (!user) return new Response("sign in", { status: 401 });`;
const fnFile = (body, head = "") => `${SB}\n${head}\n${ADMIN}\nDeno.serve(async (req) => {\n  ${body}\n  return new Response("ok");\n});\n`;
const proj = (body, head = "", extra = {}) => ({ "supabase/functions/f/index.ts": fnFile(body, head), ...extra });
const raw = (text) => ({ "supabase/functions/f/index.ts": text });
const REMOTE = 'const opaque = await (await fetch("https://api.example.com/next")).json();';

test("ledger kinds: T1-T3 are owned by check C", () => {
  for (const k of ["T1", "T2", "T3"]) assert.ok(LEDGER_KINDS.includes(k));
  assert.deepEqual([...ruleC.ledger], ["T1", "T2", "T3"]);
});

// ---------- metamorphic: a request value v through a wrapper is never CLEAR, at any sink role ----------
const WRAPPERS = [
  ["v", (v) => v],
  ["[...[v]][0]", (v) => `[...[${v}]][0]`],
  ['new Map([["k", v]]).get("k")', (v) => `new Map([["k", ${v}]]).get("k")`],
  ["new WeakRef({ v }).deref().v", (v) => `new WeakRef({ v: ${v} }).deref()!.v`],
  ['Object.fromEntries([["k", v]]).k', (v) => `Object.fromEntries([["k", ${v}]]).k`],
  ["pass(v) helper", (v) => `pass(${v})`],
  ["Array.from([v])[0]", (v) => `Array.from([${v}])[0]`],
  ["[v].find(Boolean)", (v) => `[${v}].find(Boolean)`],
  ['[v].reduce((a, x) => x, "")', (v) => `[${v}].reduce((a, x) => x, "")`],
  ["structuredClone(v)", (v) => `structuredClone(${v})`],
  ["String(v).trim()", (v) => `String(${v}).trim()`],
  ["`${v}`", (v) => `\`\${${v}}\``],
  ["{ ...{ k: v } }.k", (v) => `({ ...{ k: ${v} } }).k`],
  ["ids.push(v); ids[0]", null],
];
const SINKS = [
  ["eq", (w) => `await admin.from("notes").delete().eq("id", ${w});`],
  ["in", (w) => `await admin.from("notes").delete().in("id", [${w}]);`],
  ["match", (w) => `await admin.from("notes").delete().match({ id: ${w} });`],
  ["admin user id", (w) => `await admin.auth.admin.deleteUser(${w});`],
  ["storage path", (w) => `await admin.storage.from("docs").remove([${w}]);`],
  ["rpc argument", (w) => `await admin.rpc("delete_note", { note_id: ${w} });`],
];
const PASS = "function pass(x: string) { return x; }";
for (const [sinkName, sink] of SINKS) {
  test(`metamorphic: a request value through any wrapper is never CLEAR (${sinkName})`, async () => {
    for (const [name, wrap] of WRAPPERS) {
      const body = wrap ? `${GET_USER}\n  const body = await req.json();\n  ${sink(wrap("body.id"))}` : `${GET_USER}\n  const body = await req.json();\n  const ids: string[] = [];\n  ids.push(body.id);\n  ${sink("ids[0]")}`;
      notClear(await both(proj(body, PASS)), `${name} at ${sinkName}`);
    }
  });
  test(`metamorphic: a value Rolelock can't prove is never CLEAR (${sinkName})`, async () => {
    for (const w of ["opaque.id", "[...opaque][0]", "(globalThis as any).pendingId", "pass(opaque.id)"]) {
      const r = await both(proj(`${GET_USER}\n  ${REMOTE}\n  ${sink(w)}`, PASS));
      isNc(r, "sink-value-unproven", `${w} at ${sinkName}`);
    }
  });
}

test("metamorphic: an unproven filter value on any column is never CLEAR (email, slug, status)", async () => {
  for (const col of ["email", "slug", "status"]) {
    isNc(await both(proj(`${GET_USER}\n  ${REMOTE}\n  await admin.from("orders").delete().eq("${col}", opaque.${col});`)), "sink-value-unproven", col);
    hasFinding(await both(proj(`${GET_USER}\n  const body = await req.json();\n  await admin.from("orders").delete().eq("${col}", body.${col});`)), col);
  }
});

test("metamorphic: containers built after their declaration carry what was put in them", async () => {
  const pre = `${GET_USER}\n  const body = await req.json();\n  `;
  hasFinding(await both(proj(`${pre}const ids: string[] = [];\n  for (const x of body.list) ids.push(x);\n  await admin.from("notes").delete().in("id", ids);`)), "push in a loop");
  hasFinding(await both(proj(`${pre}const filter = { id: body.id };\n  await admin.from("notes").delete().match({ ...filter });`)), "spread object");
  hasFinding(await both(proj(`${pre}const col = "id";\n  await admin.from("notes").delete().match({ [col]: body.id });`)), "computed key");
  notClear(await both(proj(`${pre}const s = new Set<string>();\n  s.add(body.id);\n  await admin.auth.admin.deleteUser([...s][0]);`)), "Set");
  notClear(await both(proj(`${pre}const m = new Map();\n  m.set("k", body.id);\n  await admin.auth.admin.deleteUser(m.get("k"));`)), "Map");
  isNc(await both(proj(`${GET_USER}\n  ${REMOTE}\n  await admin.from("notes").delete().match({ ...opaque });`)), "sink-value-unproven", "spread of an unproven value");
  isNc(await both(proj(`${GET_USER}\n  ${REMOTE}\n  await admin.from("notes").insert({ ...opaque });`)), "sink-value-unproven", "unproven payload spread");
});

// ---------- known-clean classes: each documented with a test ----------
test("clean class: cleanup by date, cron jobs with no request input", async () => {
  isClear(await both(proj(`const cutoff = new Date(Date.now() - 30 * 864e5).toISOString();
  const { data: old } = await admin.from("sessions").select("id").lt("created_at", cutoff);
  await admin.from("sessions").delete().in("id", (old ?? []).map((r) => r.id));`)), "cleanup by date");
  isClear(await both(proj(`await admin.from("jobs").update({ status: "done" }).eq("status", "pending");
  await admin.rpc("refresh_stats");
  await admin.rpc("purge", { days: 30, at: Date.now() });`)), "cron");
});

test("clean class: a Stripe webhook verified by constructEvent / constructEventAsync, and Stripe reads by its ids", async () => {
  const head = 'import Stripe from "npm:stripe@14";\nconst stripe = new Stripe(Deno.env.get("STRIPE_SECRET_KEY")!);';
  const verify = (fn) => `const sig = req.headers.get("stripe-signature")!;
  const raw = await req.text();
  let event;
  try { event = ${fn === "async" ? "await stripe.webhooks.constructEventAsync" : "stripe.webhooks.constructEvent"}(raw, sig, Deno.env.get("STRIPE_WEBHOOK_SECRET")!); } catch { return new Response("bad", { status: 400 }); }`;
  isClear(await both(proj(`${verify("sync")}\n  await admin.from("profiles").update({ plan: "pro" }).eq("id", event.data.object.client_reference_id);`, head)), "constructEvent");
  isClear(await both(proj(`${verify("async")}\n  await admin.from("profiles").update({ plan: "pro" }).eq("stripe_customer_id", event.data.object.customer);`, head)), "constructEventAsync");
  isClear(await both(proj(`${verify("async")}\n  const sub = await stripe.subscriptions.retrieve(event.data.object.subscription);\n  await admin.from("subscriptions").upsert({ id: sub.id, user_id: sub.metadata.user_id, status: sub.status });`, head)), "subscription retrieved by the event's id");
  // A Stripe object fetched by a request value is chosen by the caller.
  hasFinding(await both(proj(`${GET_USER}\n  const { customerId } = await req.json();\n  const c = await stripe.customers.retrieve(customerId);\n  await admin.auth.admin.deleteUser(c.metadata.user_id);`, head)), "Stripe read by a request value");
  // Without a check that fails closed, the event is request data.
  hasFinding(await both(proj(`const event = JSON.parse(await req.text());\n  await admin.from("profiles").update({ plan: "pro" }).eq("id", event.data.object.client_reference_id);`, head)), "unverified event");
});

test("clean class: values derived only from constants, crypto.randomUUID(), now(), id and date libraries", async () => {
  isClear(await both(proj(`const prefix = Deno.env.get("TENANT")!;
  const id = String(42) + "-" + "a".toUpperCase();
  await admin.storage.from("docs").remove([\`\${prefix}/demo.txt\`]);
  await admin.from("notes").delete().in("id", [DEMO_ID, id]);
  await admin.from("notes").delete().eq("id", DEMO_ID.toLowerCase());`, 'const DEMO_ID = "00000000-0000-0000-0000-000000000001";')), "constants");
  isClear(await both(proj(`${GET_USER}
  const id = crypto.randomUUID();
  await admin.from("jobs").insert({ id, user_id: user.id });
  await admin.storage.from("docs").upload(\`\${user.id}/\${id}.txt\`, "x");
  await admin.from("jobs").delete().eq("id", id);`)), "randomUUID");
  isClear(await both(proj(`${GET_USER}
  const id = uuidv4();
  await admin.from("jobs").insert({ id, user_id: user.id });
  await admin.storage.from("docs").upload(\`\${user.id}/\${nanoid()}.txt\`, "x");
  await admin.rpc("purge_before", { cutoff: dayjs().subtract(30, "day").toISOString(), at: formatISO(subDays(new Date(), 7)) });
  await admin.from("jobs").delete().eq("id", id);`, 'import { v4 as uuidv4 } from "npm:uuid@9";\nimport { nanoid } from "npm:nanoid@5";\nimport dayjs from "npm:dayjs@1";\nimport { subDays, formatISO } from "npm:date-fns@3";')), "id and date libraries");
  // A pure library over a request value still carries it.
  hasFinding(await both(proj(`${GET_USER}\n  const { when } = await req.json();\n  await admin.rpc("purge_before", { cutoff: dayjs(when).toISOString() });`, 'import dayjs from "npm:dayjs@1";')), "dayjs(request value)");
});

test("clean class: the caller's own id, and query results of a lookup tied to the caller (Promise.all, rows.map)", async () => {
  isClear(await both(proj(`${GET_USER}
  await admin.from("profiles").delete().eq("id", user.id);
  await admin.auth.admin.deleteUser(user.id);
  await admin.storage.from("avatars").remove([\`\${user.id}/avatar.png\`]);
  await admin.rpc("close_account", { uid: user.id });`)), "caller's own id");
  isClear(await both(proj(`${GET_USER}
  const { data: m } = await admin.from("members").select("org_id").eq("user_id", user.id).single();
  await admin.from("projects").delete().eq("org_id", m.org_id);`)), "lookup by the caller");
  isClear(await both(proj(`${GET_USER}
  const [{ data: a }, { data: b }] = await Promise.all([admin.from("x").select("id").eq("user_id", user.id), admin.from("y").select("id").eq("owner_id", user.id)]);
  await admin.from("x").delete().eq("id", a[0].id);
  await admin.from("y").delete().in("id", b.map((r) => r.id));`)), "Promise.all and rows.map");
  // A row picked by an untied request value hands that request value on; compared with the caller first, it's proven.
  const pick = `${GET_USER}\n  const { orderId } = await req.json();\n  const { data: row } = await admin.from("orders").select("user_id").eq("id", orderId).single();\n  `;
  const r = await both(proj(`${pick}await admin.auth.admin.deleteUser(row.user_id);`));
  assert.ok(r.findings.some((f) => f.shape === "auth-admin"), show(r));
  isClear(await both(proj(`${pick}if (row?.user_id !== user.id) return new Response("no", { status: 403 });\n  await admin.auth.admin.deleteUser(row.user_id);`)), "row compared with the caller");
  isClear(await both(proj(`${GET_USER}\n  ${REMOTE}\n  if (opaque.owner_id !== user.id) return new Response("no", { status: 403 });\n  await admin.from("jobs").delete().eq("user_id", opaque.owner_id);`)), "unproven value compared with the caller");
  // A lookup picked by a value Rolelock can't prove isn't proven either.
  isNc(await both(proj(`${GET_USER}\n  ${REMOTE}\n  const { data: row } = await admin.from("orders").select("id").eq("email", opaque.email).single();\n  await admin.from("orders").delete().eq("id", row.id);`)), "sink-value-unproven", "lookup by an unproven value");
});

test("clean class: a lookup made with the caller's token (RLS) and an anon-key client", async () => {
  isClear(await both(proj(`const userClient = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, { global: { headers: { Authorization: req.headers.get("Authorization")! } } });
  const { data: { user } } = await userClient.auth.getUser();
  if (!user) return new Response("no", { status: 401 });
  const { orgId } = await req.json();
  const { data: org } = await userClient.from("orgs").select("id").eq("id", orgId).single();
  if (!org) return new Response("no", { status: 404 });
  await admin.from("projects").delete().eq("org_id", org.id);`)), "RLS lookup");
  const r = await both(proj(`const { id } = await req.json();\n  await anon.from("notes").delete().eq("id", id);`, 'const anon = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!);'));
  isClear(r, "anon client");
  assert.equal(r.read.ledger.byDisposition["cleared:rls-client"], 1);
});

test("clean class: an insert spread is proven when the owner is set to the caller after it", async () => {
  isClear(await both(proj(`${GET_USER}\n  ${REMOTE}\n  await admin.from("notes").insert({ ...opaque, user_id: user.id });`)), "owner set after an unproven spread");
  isClear(await both(proj(`${GET_USER}\n  const { name } = await req.json();\n  await admin.from("notes").insert({ name, user_id: user.id });`)), "named non-owner column");
});

// ---------- regressions: the TS leftovers (ROOT-CAUSE 1.3, r1-r4) as small synthetic fixtures ----------
test("regression h1-7.d: a query handle passed to a helper is followed (FINDINGS)", async () => {
  hasFinding(await both(raw(`${SB}\nasync function del(q: any, id: string) { return await q.delete().eq("id", id); }\n${ADMIN}\nDeno.serve(async (req) => {\n  const { id } = await req.json();\n  await del(admin.from("orders"), id);\n  return new Response("ok");\n});\n`)));
});

test("regression h1-9.a/c/e/f/h: a method on a request value keeps the request value (FINDINGS)", async () => {
  const cases = {
    "h1-9.a fromEntries(entries())": 'const url = new URL(req.url);\n  const { id } = Object.fromEntries(url.searchParams.entries());\n  await admin.from("orders").delete().eq("id", id);',
    "h1-9.c fromEntries(searchParams)": 'const url = new URL(req.url);\n  const { id } = Object.fromEntries(url.searchParams);\n  await admin.from("orders").delete().eq("id", id);',
    "h1-9.e Array.from(headers.entries())": 'const h = Object.fromEntries(Array.from(req.headers.entries()));\n  await admin.from("orders").delete().eq("user_id", h["x-user-id"]);',
    "h1-9.f for-of headers.entries()": 'let uid = "";\n  for (const [k, v] of req.headers.entries()) if (k === "x-user-id") uid = v;\n  await admin.from("orders").delete().eq("user_id", uid);',
    "h1-9.h searchParams.keys() loop": 'const url = new URL(req.url);\n  for (const k of url.searchParams.keys()) await admin.from("orders").delete().eq("id", k);',
  };
  for (const [name, body] of Object.entries(cases)) hasFinding(await both(proj(body)), name);
});

test("regression v7a/v7a5/v7a8/v7a9: a secret-key client kept in a Map or WeakRef is NOT CHECKED (client-not-followed)", async () => {
  const map = (generic) => `${SB}\n${ADMIN}\nconst clients = new Map${generic ? "<string, any>" : ""}();\nclients.set("admin", admin);\nDeno.serve(async (req) => { const { id } = await req.json(); await clients.get("admin").from("orders").delete().eq("id", id); return new Response("ok"); });\n`;
  for (const g of [true, false]) isNc(await both(raw(map(g))), "client-not-followed", `Map generic=${g}`);
  isNc(await both(raw(`${SB}\nconst ref = new WeakRef(createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!));\nDeno.serve(async (req) => { const { id } = await req.json(); await ref.deref()!.from("orders").delete().eq("id", id); return new Response("ok"); });\n`)), "client-not-followed", "WeakRef");
});

test("regression v11a: deleteUser(this.#id) is NOT CHECKED, never CLEAR", async () => {
  const r = await both(raw(`${SB}\nclass Job { #id: string; constructor(id: string) { this.#id = id; } async run() { await admin.auth.admin.deleteUser(this.#id); } }\n${ADMIN}\nDeno.serve(async (req) => {\n  const { id } = await req.json();\n  await new Job(id).run();\n  return new Response("ok");\n});\n`));
  notClear(r);
  assert.equal(oldVerdict(r), "NOT CHECKED", show(r));
});

test("regression v7e/x7/v10d/v10f/v10j: the secret key or database URL handed to unmodelled code is NOT CHECKED (privileged-escape)", async () => {
  const cases = {
    "v7e neon serverless": 'import { neon } from "npm:@neondatabase/serverless@0.9";\nconst sql = neon(Deno.env.get("SUPABASE_DB_URL")!);\nDeno.serve(async (req) => {\n  const { id } = await req.json();\n  await sql`delete from orders where id = ${id}`;\n  return new Response("ok");\n});\n',
    "x7 pg-promise": 'import pgPromise from "npm:pg-promise@11";\nconst pgp = pgPromise();\nconst db = pgp(Deno.env.get("SUPABASE_DB_URL")!);\nDeno.serve(async (req) => {\n  const { id } = await req.json();\n  await db.none("delete from orders where id = $1", [id]);\n  return new Response("ok");\n});\n',
    "x7 slonik": 'import { createPool, sql } from "npm:slonik@46";\nconst pool = await createPool(Deno.env.get("SUPABASE_DB_URL")!);\nDeno.serve(async (req) => {\n  const { id } = await req.json();\n  await pool.query(sql.unsafe`delete from orders where id = ${id}`);\n  return new Response("ok");\n});\n',
    "v10d accessToken option": `${SB}\nconst admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, { accessToken: async () => Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")! });\nDeno.serve(async (req) => {\n  const { id } = await req.json();\n  await admin.from("orders").delete().eq("id", id);\n  return new Response("ok");\n});\n`,
    "v10f new Headers": `${SB}\nconst h = new Headers({ Authorization: \`Bearer \${Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")}\` });\nconst admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, { global: { headers: h } });\nDeno.serve(async (req) => {\n  const { id } = await req.json();\n  await admin.from("orders").delete().eq("id", id);\n  return new Response("ok");\n});\n`,
    "v10j headers set later": `${SB}\nconst KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;\nconst o: any = { global: { headers: {} } };\no.global.headers.Authorization = \`Bearer \${KEY}\`;\nconst db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, o);\nDeno.serve(async (req) => {\n  const body = await req.json();\n  await db.from("orders").delete().eq("id", body.id);\n  return new Response("ok");\n});\n`,
  };
  // A headers object written one level down is read (the client is known to hold the secret key): a finding.
  hasFinding(await both(raw(`${SB}\nconst headers: Record<string, string> = {};\nheaders.Authorization = \`Bearer \${Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")}\`;\nconst admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, { global: { headers } });\nDeno.serve(async (req) => {\n  const { id } = await req.json();\n  await admin.from("orders").delete().eq("id", id);\n  return new Response("ok");\n});\n`)), "headers written after the declaration");
  for (const [name, text] of Object.entries(cases)) {
    const r = await both(raw(text));
    isNc(r, "privileged-escape", name);
    assert.ok(r.read.ledger.byDisposition["not-checked:privileged-escape"] >= 1, `${name} ${JSON.stringify(r.read.ledger)}`);
  }
  // Another service's secret sent to that service is not an escape.
  isClear(await both(proj(`await admin.from("jobs").delete().eq("status", "old");`, 'import Stripe from "npm:stripe@14";\nconst stripe = new Stripe(Deno.env.get("STRIPE_SECRET_KEY")!);')), "Stripe key to Stripe");
});

test("regression H410-V3/V3c, H412-V5: aliased or globalThis fetch, and a bound bucket method, are followed (FINDINGS)", async () => {
  const fetchFn = (call) => `${SB}\nDeno.serve(async (req) => {\n  const { id } = await req.json();\n  ${call}(\`\${Deno.env.get("SUPABASE_URL")}/rest/v1/orders?id=eq.\${id}\`, { method: "DELETE", headers: { apikey: Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, Authorization: \`Bearer \${Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")}\` } });\n  return new Response("ok");\n});\n`;
  hasFinding(await both(raw(fetchFn("const f = globalThis.fetch;\n  await f"))), "aliased fetch");
  hasFinding(await both(raw(fetchFn("await globalThis.fetch"))), "globalThis.fetch");
  hasFinding(await both(raw(`${SB}\n${ADMIN}\nDeno.serve(async (req) => {\n  const { path } = await req.json();\n  const bucket = admin.storage.from("docs");\n  const rm = bucket.remove.bind(bucket);\n  await rm([path]);\n  return new Response("ok");\n});\n`)), "bound bucket method");
});

test("regression H47-V1c: URLSearchParams.getAll after a check on get() is not CLEAR", async () => {
  notClear(await both(proj(`${GET_USER}\n  const sp = new URLSearchParams(await req.text());\n  if (sp.get("owner") !== user.id) return new Response("no", { status: 403 });\n  await admin.from("orders").delete().in("user_id", sp.getAll("owner"));`)));
});

test("regression r2 v8c/v8d/v8e: a user picked out of a list by a request value is a finding", async () => {
  const list = `${GET_USER}\n  const { email } = await req.json();\n  const { data: { users } } = await admin.auth.admin.listUsers();\n  `;
  hasFinding(await both(proj(`${list}const byEmail = Object.fromEntries(users.map((u) => [u.email, u.id]));\n  await admin.auth.admin.deleteUser(byEmail[email]);`)), "v8c object index");
  hasFinding(await both(proj(`${list}const i = users.findIndex((u) => u.email === email);\n  await admin.auth.admin.deleteUser(users[i].id);`)), "v8d findIndex then index");
  hasFinding(await both(proj(`${list}const target = users.reduce((acc, u) => (u.email === email ? u : acc), null);\n  await admin.auth.admin.deleteUser(target.id);`)), "v8e reduce");
});

// ---------- T1: database-shaped calls ----------
test("T1: an API path with no secret key is read; a sender Rolelock doesn't model, a client in a local object or bind with extra arguments are NOT CHECKED", async () => {
  const r = await both(proj(`console.log(\`\${Deno.env.get("SUPABASE_URL")}/rest/v1/orders\`);\n  await admin.from("jobs").delete().eq("status", "old");`));
  isClear(r, "logging an API URL");
  assert.equal(r.read.ledger.byDisposition["cleared:api-path-without-key"], 1, show(r));
  isNc(await both(proj(`const { id } = await req.json();\n  await (globalThis as any).send(\`/rest/v1/orders?id=eq.\${id}\`, { headers: { apikey: Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")! } });`)), "db-call-shape-unfollowed", "unknown sender with the secret key");
  // A local object with from()/delete() could wrap the secret-key client: never read as "not a client".
  isNc(await both(proj(`const db = { from: (t: string) => admin.from(t) };\n  const { id } = await req.json();\n  await db.from("orders").delete().eq("id", id);`)), "client-not-followed", "wrapper object");
  isNc(await both(proj(`const { id } = await req.json();\n  const del = admin.storage.deleteBucket.bind(admin.storage, id, "extra");\n  await del();`)), "db-call-shape-unfollowed", "bind with extra arguments");
});

test("T1: clients held in a WeakMap, an array or an object, and client methods through call / apply", async () => {
  const id = 'const { id } = await req.json();\n  ';
  isNc(await both(proj(`${id}await wm.get(K).from("orders").delete().eq("id", id);`, "const wm = new WeakMap();\nconst K = {};\nwm.set(K, admin);")), "client-not-followed", "WeakMap");
  hasFinding(await both(proj(`${id}await clients[0].from("orders").delete().eq("id", id);`, "const clients = [admin];")), "array of clients");
  isNc(await both(proj(`${id}await reg.admin.from("orders").delete().eq("id", id);`, "const reg: any = {};\nreg.admin = admin;")), "client-stored-in-object", "object registry");
  hasFinding(await both(proj(`${id}await admin.auth.admin.deleteUser.call(admin.auth.admin, id);`)), "call");
  hasFinding(await both(proj(`${id}await admin.auth.admin.deleteUser.apply(admin.auth.admin, [id]);`)), "apply");
});

test("T1: an API path sent with a key Rolelock can't see is NOT CHECKED, never cleared as keyless", async () => {
  const send = 'await (globalThis as any).send("/rest/v1/orders?id=eq." + id, { headers: h });';
  isNc(await both(proj(`const { id } = await req.json();\n  await callApi(Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, id);`, 'async function callApi(key: string, id: string) { return await (globalThis as any).send("/rest/v1/orders?id=eq." + id, { headers: { apikey: key } }); }')), "db-call-shape-unfollowed", "key as a helper parameter");
  isNc(await both(proj(`const { id } = await req.json();\n  const h = new Headers();\n  h.set("apikey", Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);\n  ${send}`)), "db-call-shape-unfollowed", "Headers built with set");
  isNc(await both(proj(`const { id } = await req.json();\n  const h = (globalThis as any).makeHeaders();\n  ${send}`)), "db-call-shape-unfollowed", "headers from an unknown value");
});

test("receiver taint: searchParams.values(), its spread, findIndex and reduce over a request array keep the request value", async () => {
  hasFinding(await both(proj('const url = new URL(req.url);\n  for (const v of url.searchParams.values()) await admin.from("orders").delete().eq("id", v);')), "values() loop");
  hasFinding(await both(proj('const url = new URL(req.url);\n  const [id] = [...url.searchParams.values()];\n  await admin.from("orders").delete().eq("id", id);')), "spread of values()");
  hasFinding(await both(proj('const { ids, pick } = await req.json();\n  const i = ids.findIndex((x: string) => x === pick);\n  await admin.from("orders").delete().eq("id", ids[i]);')), "findIndex");
  hasFinding(await both(proj('const { ids } = await req.json();\n  const last = ids.reduce((a: string, x: string) => x, "");\n  await admin.from("orders").delete().eq("id", last);')), "reduce");
});

test("containers changed through an alias or a local helper are not proven; keyset pagination stays CLEAR", async () => {
  const pre = `${GET_USER}\n  const body = await req.json();\n  `;
  notClear(await both(proj(`${pre}const ids: string[] = [];\n  const a = ids;\n  a.push(body.id);\n  await admin.from("notes").delete().in("id", ids);`)), "alias push");
  notClear(await both(proj(`${pre}const ids: string[] = [];\n  fill(ids, body);\n  await admin.from("notes").delete().in("id", ids);`, "function fill(xs: string[], b: any) { xs.push(b.id); }")), "helper push");
  notClear(await both(proj(`${pre}const o: any = {};\n  setId(o, body.id);\n  await admin.from("notes").delete().match(o);`, "function setId(o: any, v: string) { o.id = v; }")), "helper property write");
  isClear(await both(proj(`let cursor: string | null = null;
  for (;;) {
    const { data } = await admin.from("t").select("id").gt("id", cursor ?? "").limit(100);
    if (!data?.length) break;
    cursor = data.at(-1).id;
    await admin.from("t").delete().in("id", data.map((r) => r.id));
  }`)), "keyset pagination fed by its own last row");
});

// ---------- the ledger is complete: every T key has exactly one disposition, no stray keys ----------
test("T ledger: every edge-function touch point gets a disposition from check C, with no stray keys", async () => {
  const files = proj(`${GET_USER}
  const body = await req.json();
  const { data: rows } = await admin.from("orders").select("id").eq("user_id", user.id);
  await admin.from("orders").delete().in("id", rows.map((r) => r.id));
  await admin.auth.admin.deleteUser(body.id);
  ${REMOTE}
  await admin.storage.from("docs").remove([opaque.path]);
  await anon.from("notes").delete().eq("id", body.id);
  await fetch(\`\${Deno.env.get("SUPABASE_URL")}/rest/v1/orders?id=eq.\${body.id}\`, { method: "DELETE", headers: { apikey: Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")! } });`, 'const anon = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!);\nconst esc = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, { accessToken: async () => Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")! });');
  let seen = null;
  const spy = { ...ruleC, run: (model, fns, ...rest) => {
    const out = ruleC.run(model, fns, ...rest);
    seen = { fns, out };
    return out;
  } };
  await scanObj(files, { rules: [spy] });
  const keys = new Set(tsTouchPoints(seen.fns).touches.map((t) => t.key));
  const kinds = new Set([...keys].map((k) => k.split("|")[0]));
  for (const k of ["T1", "T2", "T3"]) assert.ok(kinds.has(k), `no ${k} touch point in the fixture`);
  const tDisp = [...seen.out.dispositions.keys()].filter((k) => /^T[123]\|/.test(k));
  for (const k of keys) assert.ok(seen.out.dispositions.has(k), `touch point ${k} has no disposition`);
  for (const k of tDisp) assert.ok(keys.has(k), `stray disposition key ${k}`);
  const r = await both(files);
  assert.equal(r.read.ledger.missing, 0, JSON.stringify(r.read.ledger));
  assert.equal(r.read.ledger.total, r.read.ledger.read + r.read.ledger.notChecked, JSON.stringify(r.read.ledger));
  for (const k of ["finding", "not-checked:sink-value-unproven", "not-checked:privileged-escape", "cleared:rls-client"]) assert.ok(r.read.ledger.byDisposition[k] >= 1, `${k} ${JSON.stringify(r.read.ledger)}`);
});

test("T ledger: a T touch point no rule decides is NOT CHECKED (touch-not-dispositioned), never CLEAR", async () => {
  const silent = { ...ruleC, run: (...a) => ({ ...ruleC.run(...a), dispositions: new Map() }) };
  const r = await scanObj(proj(`await admin.from("jobs").delete().eq("status", "old");`), { rules: [silent] });
  assert.equal(oldVerdict(r), "NOT CHECKED", show(r));
  assert.ok(r.notChecked.some((n) => n.cause === "touch-not-dispositioned"), show(r));
  assert.equal(r.read.ledger.byDisposition["missing:T1"], 1, show(r));
  assert.equal(r.read.ledger.byDisposition["missing:T2"], 1, show(r));
});

test("T ledger: a reading limit is listed once (edge-function-partial), and a call with a finding isn't listed as unproven too", async () => {
  const r = await both(proj(`${GET_USER}\n  const body = await req.json();\n  ${REMOTE}\n  await admin.from("notes").delete().eq("id", body.id).eq("owner", opaque.owner);`));
  assert.equal(r.verdict, "FINDINGS", show(r));
  assert.equal(r.read.ledger.byDisposition.finding, 1, show(r));
  const nc = await both(proj(`${GET_USER}\n  ${REMOTE}\n  await admin.from("notes").delete().eq("id", opaque.id);`));
  // Round 11: read but unproven, so listed once, on the review list (NOTHING FOUND), and nothing is NOT CHECKED.
  assert.deepEqual(nc.notChecked, [], show(nc));
  assert.equal(nc.verdict, "NOTHING FOUND", show(nc));
  assert.deepEqual(nc.touchPoints.filter((t) => !t.disposition.startsWith("cleared:")).map((t) => `${t.kind}[${t.disposition}]`), ["secret-key-call[unproven:sink-value-unproven]"]);
  assert.equal(nc.read.ledger.notChecked, 1, JSON.stringify(nc.read.ledger));
  // A finding next to an unproven place: FINDINGS, with the unproven place on the review list.
  const mixed = await both(proj(`${GET_USER}\n  const body = await req.json();\n  ${REMOTE}\n  await admin.from("notes").delete().eq("id", body.id);\n  await admin.from("notes").delete().eq("id", opaque.id);`));
  assert.equal(oldVerdict(mixed), "NOT CHECKED", show(mixed));
  assert.equal(mixed.verdict, "FINDINGS", show(mixed));
  assert.ok(mixed.touchPoints.some((t) => t.disposition === "unproven:sink-value-unproven") && mixed.touchPoints.some((t) => t.disposition === "finding"), JSON.stringify(mixed.touchPoints));
});

test("T hints: each new reading limit has a fix hint, shown in the text output", async () => {
  for (const reason of ["sink-value-unproven", "db-call-shape-unfollowed", "privileged-escape"]) {
    assert.equal(hintFor({ cause: "edge-function-partial", detail: reason }), PARTIAL_HINT[reason]);
    assert.ok(PARTIAL_HINT[reason].length > 20);
  }
  const unproven = await both(proj(`${GET_USER}\n  ${REMOTE}\n  await admin.from("notes").delete().eq("id", opaque.id);`));
  assert.ok(render(unproven).includes(PARTIAL_HINT["sink-value-unproven"]), render(unproven));
  const escaped = await both(raw('import pgPromise from "npm:pg-promise@11";\nconst db = pgPromise()(Deno.env.get("SUPABASE_DB_URL")!);\nDeno.serve(async (req) => { const { id } = await req.json(); await db.none("delete from orders where id = $1", [id]); return new Response("ok"); });\n'));
  assert.ok(render(escaped).includes(PARTIAL_HINT["privileged-escape"]), render(escaped));
  const mapped = await both(raw(`${SB}\n${ADMIN}\nconst clients = new Map();\nclients.set("admin", admin);\nDeno.serve(async (req) => { const { id } = await req.json(); await clients.get("admin").from("orders").delete().eq("id", id); return new Response("ok"); });\n`));
  assert.ok(render(mapped).includes(PARTIAL_HINT["client-not-followed"]), render(mapped));
});

test("T2 on the flow read: an unused helper's parameter is dead code, a callback passed by name is not", async () => {
  await ready();
  isClear(await both(raw(`${SB}\n${ADMIN}\nasync function unused(id: string) { await admin.from("notes").delete().eq("id", id); }\nDeno.serve(async () => new Response("ok"));\n`)), "unused helper");
  // Round 11: a callback passed by name to .map only is read like the inline callback (its parameter is an element).
  isClear(await both(proj(`${GET_USER}\n  const pick = (x: any) => x.id;\n  const { data: rows } = await admin.from("notes").select("id").eq("user_id", user.id);\n  await admin.from("notes").delete().in("id", rows.map(pick));`)), "rows.map(pick), pick used only as a .map callback");
  // ...but one that is also handed elsewhere (setTimeout(pick)) can be called with anything: not dead code.
  isNc(await both(proj(`${GET_USER}\n  const pick = (x: any) => x.id;\n  const { data: rows } = await admin.from("notes").select("id").eq("user_id", user.id);\n  setTimeout(pick, 1);\n  await admin.from("notes").delete().in("id", rows.map(pick));`)), "sink-value-unproven", "rows.map(pick), pick also handed to setTimeout");
  const fa = analyze(proj(`await admin.from("notes").delete().eq("id", "x");`), "f");
  assert.equal(fa.classOf({ k: "lit", value: "x" }), "clean");
  assert.equal(fa.classOf({ k: "lit", value: "?", synth: true }), "unknown");
  assert.equal(fa.classOf({ k: "unknown" }), "unknown");
});
