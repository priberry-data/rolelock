import { test } from "node:test";
import assert from "node:assert/strict";
import { analyze, fakeJwt, fakeSecretKey, scanObj, fakeRule } from "../helpers.mjs";
import { parseTs } from "../../src/core/ts/parse.mjs";
import { loadFunction, joinPath } from "../../src/core/ts/modules.mjs";
import { discoverProjects } from "../../src/core/projects.mjs";

const SB = 'import { createClient } from "npm:@supabase/supabase-js@2";';
const ADMIN = 'const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);';

test("clients: secret env key through a _shared import, user client with the caller's header, literal service-role JWT", () => {
  const jwt = fakeJwt({ role: "service_role", iss: "rolelock-test" });
  const fa = analyze({
    "supabase/config.toml": "[functions.pay]\nverify_jwt = false\n",
    "supabase/functions/_shared/admin.ts": `${SB}\nexport ${ADMIN}\n`,
    "supabase/functions/pay/index.ts": `import { admin } from "../_shared/admin.ts";
${SB}
Deno.serve(async (req) => {
  const { userId, plan } = await req.json();
  const userClient = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, { global: { headers: { Authorization: req.headers.get("Authorization")! } } });
  const { data: { user } } = await userClient.auth.getUser();
  if (!user) return new Response("no", { status: 401 });
  await admin.from("profiles").update({ plan }).eq("id", userId);
  await admin.from("profiles").update({ plan }).eq("id", user.id);
  const lit = createClient("http://x.invalid", "${jwt}");
  await lit.rpc("grant_credits", { target: userId, amount: 5 });
  return new Response("ok");
});
`,
  }, "pay");
  assert.deepEqual(fa.verifyJwt, { value: false, source: "supabase/config.toml", overriddenBy: [] });
  assert.deepEqual(fa.files.sort(), ["supabase/functions/_shared/admin.ts", "supabase/functions/pay/index.ts"]);
  assert.deepEqual(fa.handlers.map((h) => h.kind), ["deno"]);
  assert.deepEqual(fa.clients.map((c) => [c.privilege, c.keySource.kind]), [["user", "env"], ["secret", "env"], ["secret", "literal-service-role-jwt"]]);
  assert.equal(fa.clients[0].userAuthHeader, true);
  assert.equal(fa.touchesPrivileged, true);
  assert.ok(!JSON.stringify(fa.clients).includes(jwt), "the literal key is never stored");

  const [c0, c1, c2] = fa.calls;
  assert.equal(c0.op, "update");
  assert.equal(c0.table.name, "profiles");
  assert.deepEqual(fa.taintOf(c0.filters[0].valueNode, c0).map((t) => [t.kind, t.field]), [["body", "userId"]]);
  assert.deepEqual(c0.payload.keys.map((k) => k.key), ["plan"]);
  assert.deepEqual(fa.taintOf(c1.filters[0].valueNode, c1), []);
  assert.deepEqual(fa.valueKinds(c1.filters[0].valueNode, c1), ["identity:id"]);
  assert.equal(fa.identityOf(c1.filters[0].valueNode, c1)[0].failsClosed, true);
  assert.equal(c2.op, "rpc");
  assert.equal(c2.rpc.name, "grant_credits");
  assert.deepEqual(c2.rpc.keys.map((k) => k.key), ["target", "amount"]);
  assert.deepEqual(fa.guardsBefore(c0.node).map((g) => g.kind), ["if-exit"]);
  assert.equal(fa.where(c0.node), "supabase/functions/pay/index.ts:8");
  assert.deepEqual(fa.identities.map((i) => [i.kind, i.fromAuthHeader, i.failsClosed]), [["getUser", true, true]]);
});

test("a getUser result with no check does not fail closed", () => {
  const fa = analyze({
    "supabase/functions/f/index.ts": `${SB}\n${ADMIN}
Deno.serve(async (req) => {
  const { data } = await admin.auth.getUser(req.headers.get("Authorization")!.replace("Bearer ", ""));
  await admin.from("t").delete().eq("id", data.user?.id);
  return new Response("ok");
});`,
  }, "f");
  assert.equal(fa.identities.length, 1);
  assert.equal(fa.identities[0].failsClosed, false);
});

test("Stripe webhook: verified event values and fail-closed verification", () => {
  const fa = analyze({
    "supabase/functions/hook/index.ts": `import Stripe from "npm:stripe@14";
${SB}
const stripe = new Stripe(Deno.env.get("STRIPE_KEY")!);
${ADMIN}
Deno.serve(async (req) => {
  const sig = req.headers.get("stripe-signature")!;
  const body = await req.text();
  let event;
  try { event = await stripe.webhooks.constructEventAsync(body, sig, Deno.env.get("WH")!); } catch { return new Response("bad", { status: 400 }); }
  await admin.from("profiles").update({ plan: "pro" }).eq("stripe_customer", event.data.object.customer);
  return new Response("ok");
});`,
  }, "hook");
  assert.deepEqual(fa.verifications.map((v) => [v.kind, v.failsClosed]), [["webhook", true]]);
  const c = fa.calls[0];
  assert.equal(fa.isVerifiedEventValue(c.filters[0].valueNode, c), true);
});

test("Hono routes: path params and bodies are request values; an unresolved alias is a reading limit", () => {
  const fa = analyze({
    "supabase/functions/api/index.ts": `import { Hono } from "jsr:@hono/hono";
${SB}
import { helper } from "@/lib/helper.ts";
const app = new Hono();
const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SB_SECRET_KEY")!);
app.post("/api/credits/:id", async (c) => {
  const id = c.req.param("id");
  const { amount } = await c.req.json();
  await admin.from("wallets").update({ credits: amount }).eq("user_id", id);
  return c.json({ ok: true });
});
Deno.serve(app.fetch);`,
  }, "api");
  assert.deepEqual(fa.handlers.map((h) => h.kind), ["hono"]);
  const c = fa.calls[0];
  assert.deepEqual(fa.taintOf(c.filters[0].valueNode, c).map((t) => [t.kind, t.field]), [["path", "id"]]);
  assert.deepEqual(fa.taintOf(c.payload.keys[0].node, c).map((t) => t.kind), ["body"]);
  assert.deepEqual(fa.partial.map((p) => p.reason), ["alias-unresolved"]);
});

test("a local helper is read per call site", () => {
  const fa = analyze({
    "supabase/functions/h/index.ts": `${SB}\n${ADMIN}
async function setRole(uid: string, role: string) { return admin.from("profiles").update({ role }).eq("id", uid); }
Deno.serve(async (req) => {
  const body = await req.json();
  await setRole(body.uid, "admin");
  await admin.auth.admin.updateUserById(body.uid, { app_metadata: { role: "admin" } });
  return new Response("ok");
});`,
  }, "h");
  const upd = fa.calls.find((c) => c.op === "update");
  assert.deepEqual(fa.taintOf(upd.filters[0].valueNode, upd).map((t) => [t.kind, t.field]), [["body", "uid"]]);
  assert.deepEqual(fa.valueKinds(upd.payload.keys[0].node, upd), ["lit"]);
  const adm = fa.calls.find((c) => c.op === "auth.admin.updateUserById");
  assert.equal(adm.admin.known, true);
});

test("postgres client and raw fetch to the REST API with the secret key", () => {
  const fa = analyze({
    "supabase/functions/raw/index.ts": `import postgres from "npm:postgres";
const sql = postgres(Deno.env.get("SUPABASE_DB_URL")!);
Deno.serve(async (req) => {
  const id = new URL(req.url).searchParams.get("id");
  await sql\`update profiles set role = 'admin' where id = \${id}\`;
  await fetch(Deno.env.get("SUPABASE_URL") + "/rest/v1/profiles?id=eq." + id, { method: "PATCH", headers: { apikey: Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")! } });
  return new Response("ok");
});`,
  }, "raw");
  assert.deepEqual(fa.calls.map((c) => [c.op, c.client.kind, c.client.privilege]), [["sql", "postgres", "secret"], ["fetch.rest", "raw-fetch", "secret"]]);
  const s = fa.calls[0];
  assert.deepEqual(fa.taintOf(s.sqlValues[0], s).map((t) => t.kind), ["query"]);
});

test("limits about how a read client is used matter only for privileged clients", () => {
  const pub = analyze({
    "supabase/functions/p/index.ts": `${SB}
const sb = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!);
export const handler = async () => { await sb.from("t").select("*"); };`,
  }, "p");
  assert.equal(pub.touchesPrivileged, false);
  assert.deepEqual(pub.partial, []);
  assert.deepEqual(pub.readLimits.map((p) => p.reason), ["handler-unrecognised"]);

  const priv = analyze({
    "supabase/functions/q/index.ts": `${SB}\n${ADMIN}
const k = "from";
Deno.serve(async (req) => { await admin[k + ""]("t").select("*"); eval("1"); return new Response("ok"); });`,
  }, "q");
  assert.ok(priv.partial.length >= 1, JSON.stringify(priv.partial));
});

test("local code that wasn't read always counts: the secret client could be in it", () => {
  for (const [spec, reason, extra] of [
    ["@/lib/admin.ts", "alias-unresolved", {}],
    ["../../../outside/admin.ts", "import-outside-supabase", {}],
    ["../_shared/missing.ts", "import-not-found", {}],
  ]) {
    const fa = analyze({
      ...extra,
      "supabase/functions/f/index.ts": `import { admin } from "${spec}";
Deno.serve(async (req) => { const { id } = await req.json(); await admin.from("profiles").update({ role: "admin" }).eq("id", id); return new Response("ok"); });`,
    }, "f");
    assert.deepEqual(fa.partial.map((p) => p.reason), [reason], spec);
  }
  const deep = analyze({
    "supabase/functions/f/index.ts": 'import { a } from "./a.ts"; Deno.serve(() => new Response(String(a)));',
    "supabase/functions/f/a.ts": 'export { a } from "./b.ts";',
    "supabase/functions/f/b.ts": 'export { a } from "./c.ts";',
    "supabase/functions/f/c.ts": 'export { a } from "./d.ts";',
    "supabase/functions/f/d.ts": 'export { a } from "./e.ts";',
    "supabase/functions/f/e.ts": "export const a = 1;",
  }, "f");
  assert.ok(deep.partial.some((p) => p.reason === "import-depth"), JSON.stringify(deep.partial));
  const noEntry = analyze({ "supabase/functions/g/handler.ts": "export default () => new Response('');" }, "g");
  assert.deepEqual(noEntry.partial.map((p) => p.reason), ["no-entry-file"]);
});

test("the engine turns unread local code into NOT CHECKED", async () => {
  const r = await scanObj({
    "supabase/migrations/1_a.sql": "create table public.profiles (id uuid, role text);",
    "supabase/functions/f/index.ts": 'import { admin } from "@/lib/admin.ts";\nDeno.serve(async (req) => { await admin.from("profiles").update({ role: "admin" }); return new Response("ok"); });',
    "supabase/functions/g/handler.ts": "export default () => new Response('');",
  }, { rules: [fakeRule()] });
  assert.equal(r.verdict, "NOT CHECKED");
  // Changed 29 Nov 2026 (Hunt round 1, H1-17): a folder with no index file has its own cause and a fix hint.
  assert.deepEqual(r.notChecked.map((n) => [n.cause, n.name]).sort(), [["edge-function-partial", "f"], ["function-folder-without-entry", "g"]]);
  assert.equal(r.notChecked.find((n) => n.cause === "edge-function-partial").detail, "alias-unresolved");
  assert.match(r.notChecked.find((n) => n.cause === "function-folder-without-entry").detail, /index\.ts.*entrypoint.*_g/);
});

test("a literal new-format secret key is recognised and never stored", () => {
  const key = fakeSecretKey();
  const fa = analyze({ "supabase/functions/k/index.ts": `${SB}\nconst c = createClient("http://x.invalid", "${key}");\nDeno.serve(async () => { await c.from("t").delete(); return new Response(""); });` }, "k");
  assert.deepEqual(fa.clients.map((c) => [c.privilege, c.keySource.kind]), [["secret", "literal-secret"]]);
  assert.ok(!JSON.stringify(fa.clients).includes(key));
});

test("unparseable edge function files are recorded, not thrown", () => {
  const fa = analyze({ "supabase/functions/broken/index.ts": "Deno.serve(async (req) => { const x = ; });" }, "broken");
  assert.equal(fa.unparsed.length, 1);
  assert.equal(fa.unparsed[0].file, "supabase/functions/broken/index.ts");
  assert.equal(fa.handlers.length, 0);
});

test("ts parse limits and module loading", () => {
  assert.equal(parseTs("a.ts", "const x: number = 1;").ok, true);
  assert.equal(parseTs("a.tsx", "const x = <div/>;").ok, true);
  assert.equal(parseTs("a.ts", "x".repeat(2 * 1024 * 1024)).ok, false);
  assert.equal(joinPath("supabase/functions/a", "../_shared/x.ts"), "supabase/functions/_shared/x.ts");
  assert.equal(joinPath("", "../x"), null);
  const files = new Map([
    ["supabase/functions/a/index.ts", 'import { y } from "#lib/y.ts"; import z from "./z"; Deno.serve(() => new Response(""));'],
    ["supabase/functions/a/deno.json", '{ "imports": { "#lib/": "../_shared/" } }'],
    ["supabase/functions/_shared/y.ts", "export const y = 1;"],
    ["supabase/functions/a/z.ts", "export default 2;"],
  ]);
  const [project] = discoverProjects([...files.keys()]);
  const fn = loadFunction(project, "a", files);
  assert.deepEqual([...fn.modules.keys()].sort(), ["supabase/functions/_shared/y.ts", "supabase/functions/a/index.ts", "supabase/functions/a/z.ts"]);
  assert.deepEqual(fn.partial, []);
  const none = loadFunction(project, "missing", files);
  assert.deepEqual(none.partial.map((p) => p.reason), ["no-entry-file"]);
});
