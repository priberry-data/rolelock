// Check C (secret key + request id): true positives, every clearing pattern with a near miss beside it, caller
// classes, partial reads, and the flow.mjs additions Check C relies on. All data is fake: keys are built at run time.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import * as rule from "../src/core/rules/c-secret-request-id.mjs";
import * as bRule from "../src/core/rules/b-self-promotion.mjs";
import { analyze, fakeJwt, fakeSecretKey, scanObj, FIXTURES, oldVerdict, limitsOf } from "./helpers.mjs";
import { lintPrompt, fillPrompt, phrase, safeName, safePath, safeQualified } from "../src/core/prompts.mjs";

const SB = 'import { createClient } from "npm:@supabase/supabase-js@2";';
const ADMIN = 'const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);';
const GET_USER = `const { data: { user } } = await admin.auth.getUser(req.headers.get("Authorization")!.replace("Bearer ", ""));
  if (!user) return new Response("sign in", { status: 401 });`;
const OFF = (name) => `[functions.${name}]\nverify_jwt = false\n`;

// One edge function called `f`, written as the body of Deno.serve(async (req) => { ... }).
const fnFile = (body, head = "") => `${SB}\n${head}\n${ADMIN}\nDeno.serve(async (req) => {\n  ${body}\n  return new Response("ok");\n});\n`;
const project = (body, extra = {}, head = "") => ({ "supabase/functions/f/index.ts": fnFile(body, head), ...extra });

async function scanC(obj, opts = {}) {
  const { rules = [rule], ...rest } = opts;
  return scanObj(obj, { rules, ...rest });
}
const cFindings = (r) => r.findings.filter((f) => f.check === "c");
const shapesOf = (r) => cFindings(r).map((f) => f.shape).sort();

async function expectFinding(obj, shape, opts = {}) {
  const r = await scanC(obj, opts);
  assert.notEqual(oldVerdict(r), "CLEAR", "a finding is expected");
  assert.notEqual(r.verdict, "BLOCKED", "no C shape blocks at launch");
  const fs_ = cFindings(r);
  assert.ok(fs_.length >= 1, JSON.stringify({ verdict: r.verdict, notChecked: r.notChecked }));
  if (shape) assert.ok(fs_.some((f) => f.shape === shape), `want ${shape}, got ${fs_.map((f) => f.shape)}`);
  for (const f of fs_) {
    assert.deepEqual(lintPrompt(f.prompt), [], f.prompt);
    assert.equal(f.confidence, "possible");
    assert.ok(!f.prompt.includes("{{"));
  }
  return r;
}
async function expectClear(obj, opts = {}) {
  const r = await scanC(obj, opts);
  assert.equal(oldVerdict(r), "CLEAR", JSON.stringify({ findings: cFindings(r).map((f) => [f.shape, f.why]), notChecked: r.notChecked }, null, 1));
  return r;
}

function readFixture(name) {
  const root = path.join(FIXTURES, name);
  const out = {};
  const walk = (dir) => {
    for (const d of fs.readdirSync(dir, { withFileTypes: true })) {
      const abs = path.join(dir, d.name);
      if (d.isDirectory()) walk(abs);
      else out[path.relative(root, abs).split(path.sep).join("/")] = fs.readFileSync(abs, "utf8").replace(/\r\n/g, "\n"); // same text on every OS (git may check out CRLF)
    }
  };
  walk(root);
  return out;
}

const FAKE_B = (table = "public.profiles", column = "role") => ({
  id: "fake-b", check: "b", ready: true,
  shapes: { "self-promote": { severity: "medium", confidence: "possible", title: "Fake B" } },
  run: () => [{ shape: "self-promote", idParts: { object: `${table}.${column}` }, where: "supabase/migrations/1_a.sql:1", title: "Fake B", why: "w", fix: "f", column: { table, column } }],
});

// ---------------------------------------------------------------- contract

test("C: rule contract, shapes all start at possible, unknown privilege is low", () => {
  assert.equal(rule.id, "c-secret-request-id");
  assert.equal(rule.check, "c");
  assert.equal(rule.ready, true);
  assert.deepEqual(Object.keys(rule.shapes).sort(), ["auth-admin", "c-via-b", "no-user", "signed-in-untied", "unknown-privilege"]);
  for (const s of Object.values(rule.shapes)) assert.equal(s.confidence, "possible");
  assert.equal(rule.shapes["unknown-privilege"].severity, "low");
  for (const k of ["no-user", "signed-in-untied", "auth-admin", "c-via-b"]) assert.equal(rule.shapes[k].severity, "medium");
});

test("C: a project with only safe functions can reach CLEAR, and the clearing objects are listed", async () => {
  const r = await expectClear(project(`${GET_USER}\n  const { orderId } = await req.json();\n  await admin.from("orders").delete().eq("id", orderId).eq("user_id", user.id);`));
  assert.ok(r.clearedBy.some((c) => c.kind === "owner-filter" && c.name === "f" && c.rule === "c-secret-request-id"));
});

// ---------------------------------------------------------------- true positives

test("C: request body id into .eq on an update, verify_jwt off: anyone on the internet", async () => {
  const r = await expectFinding(project(`const { userId, plan } = await req.json();\n  await admin.from("profiles").update({ plan }).eq("id", userId);`, { "supabase/config.toml": OFF("f") }), "no-user");
  const [f] = cFindings(r);
  assert.equal(f.caller.who, "anyone");
  assert.match(f.caller.why, /verify_jwt is off .*supabase\/config\.toml/);
  assert.equal(f.field, "userId");
  assert.equal(f.where, "supabase/functions/f/index.ts:6");
  assert.match(f.title, /^Anyone on the internet can act on any user's data through f$/);
  assert.match(f.why, /SUPABASE_SERVICE_ROLE_KEY environment variable/);
  assert.match(f.prompt, /^The edge function f \(supabase\/functions\/f\/index\.ts:6\) uses the secret key/);
  assert.match(f.prompt, /userId from the request body/);
  assert.match(f.prompt, /npx rolelock@\d+\.\d+\.\d+ /);
  assert.match(f.id, /^rolelock:c:[0-9a-f]{16}$/);
  assert.equal(r.verdict, "FINDINGS");
  assert.equal(r.exitCode, 0);
});

test("C: verify_jwt on (default) and no user: anyone with your public key", async () => {
  const r = await expectFinding(project(`const id = new URL(req.url).searchParams.get("id");\n  await admin.from("notes").delete().eq("id", id);`), "no-user");
  const [f] = cFindings(r);
  assert.equal(f.caller.who, "public-key");
  assert.match(f.title, /^Anyone with your public key/);
  assert.match(f.prompt, /Anyone with your app's public key/);
  assert.equal(f.field, "id");
});

test("C: URL path, header, form and Hono/oak request values all reach sinks", async () => {
  await expectFinding(project(`const id = new URL(req.url).pathname.split("/").pop();\n  await admin.from("notes").delete().eq("id", id);`), "no-user");
  const h = await expectFinding(project(`const uid = req.headers.get("x-user-id");\n  await admin.from("profiles").update({ plan: "pro" }).eq("id", uid);`), "no-user");
  assert.match(cFindings(h)[0].why, /the x-user-id request header/);
  await expectFinding(project(`const form = await req.formData();\n  await admin.from("notes").delete().eq("id", form.get("id"));`), "no-user");
  await expectFinding({
    "supabase/functions/f/index.ts": `import { Hono } from "jsr:@hono/hono";\n${SB}\n${ADMIN}\nconst app = new Hono();\napp.delete("/notes/:id", async (c) => { await admin.from("notes").delete().eq("id", c.req.param("id")); return c.json({}); });\nDeno.serve(app.fetch);`,
  }, "no-user");
  await expectFinding({
    "supabase/functions/f/index.ts": `import { Application, Router } from "jsr:@oak/oak";\n${SB}\n${ADMIN}\nconst router = new Router();\nrouter.post("/x/:id", async (ctx) => { await admin.from("notes").delete().eq("id", ctx.params.id); });\nconst app = new Application();\nDeno.serve(app.fetch);`,
  }, "no-user");
});

test("C: every sink kind on the secret client", async () => {
  const cases = [
    ['const b = await req.json();\n  await admin.from("notes").insert({ user_id: b.owner, text: "x" });', "payload owner (insert)"],
    ['const b = await req.json();\n  await admin.from("notes").upsert({ owner_id: b.owner });', "payload owner (upsert)"],
    ['const b = await req.json();\n  await admin.from("notes").update({ user_id: b.newOwner }).eq("id", "fixed");', "payload owner (update)"],
    ['const b = await req.json();\n  await admin.from("notes").insert(b);', "whole body insert"],
    ['const b = await req.json();\n  await admin.from("notes").insert([{ user_id: b.owner }]);', "bulk insert owner"],
    ['const b = await req.json();\n  await admin.from(b.table).select("*");', "table name"],
    ['const b = await req.json();\n  await admin.rpc(b.fn);', "rpc name"],
    ['const b = await req.json();\n  await admin.rpc("grant_credits", { target: b.uid, amount: 5 });', "rpc argument"],
    ['const b = await req.json();\n  await admin.from("notes").select("*").in("id", b.ids);', ".in"],
    ['const b = await req.json();\n  await admin.from("notes").delete().match({ id: b.id });', ".match"],
    ['const b = await req.json();\n  await admin.from("notes").delete().not("owner", "eq", b.id);', ".not"],
    ['const b = await req.json();\n  await admin.from("notes").select("*").filter("id", "in", `(${b.ids})`);', ".filter text"],
    ['const b = await req.json();\n  await admin.storage.from("avatars").remove([b.path]);', "storage remove"],
    ['const b = await req.json();\n  await admin.storage.from("docs").download(b.path);', "storage download"],
    ['const b = await req.json();\n  await admin.storage.from(b.bucket).list();', "storage bucket"],
    ['const b = await req.json();\n  await admin.storage.from("docs").move(b.from, b.to);', "storage move"],
  ];
  for (const [body, label] of cases) {
    const r = await scanC(project(body));
    assert.equal(r.verdict, "FINDINGS", `${label}: ${JSON.stringify(r.notChecked)}`);
    assert.ok(cFindings(r).length >= 1, label);
  }
});

test("C: .or with request text is a sink even next to a caller filter, and never counts as a tie", async () => {
  await expectFinding(project(`${GET_USER}\n  const b = await req.json();\n  await admin.from("notes").select("*").eq("user_id", user.id).or(\`id.eq.\${b.id}\`);`), "signed-in-untied");
  await expectFinding(project(`${GET_USER}\n  const b = await req.json();\n  await admin.from("notes").delete().eq("id", b.id).or(\`user_id.eq.\${user.id}\`);`), "signed-in-untied");
});

test("C: auth.admin reached by a request value", async () => {
  const cases = [
    "const b = await req.json();\n  await admin.auth.admin.deleteUser(b.userId);",
    "const b = await req.json();\n  await admin.auth.admin.getUserById(b.userId);",
    "const b = await req.json();\n  await admin.auth.admin.updateUserById(b.userId, { email: 'a@example.invalid' });",
    `${GET_USER}\n  const b = await req.json();\n  await admin.auth.admin.updateUserById(user.id, { app_metadata: b.meta });`,
    `${GET_USER}\n  const b = await req.json();\n  await admin.auth.admin.updateUserById(user.id, { app_metadata: { role: b.role } });`,
    "const b = await req.json();\n  await admin.auth.admin.generateLink({ type: 'magiclink', email: b.email });",
    "const b = await req.json();\n  await admin.auth.admin.createUser({ email: 'a@example.invalid', app_metadata: { role: b.role } });",
  ];
  for (const body of cases) {
    const r = await expectFinding(project(body), "auth-admin");
    assert.match(cFindings(r)[0].prompt, /calls auth\.admin\.[a-zA-Z]+ with/);
    assert.match(cFindings(r)[0].title, /can change or delete other users' accounts through f$/);
  }
  // Writing your own account's email through the admin API is not a C sink.
  await expectClear(project(`${GET_USER}\n  await admin.auth.admin.updateUserById(user.id, { user_metadata: { theme: "dark" } });`));
});

test("C: direct database client and raw requests to the REST and auth admin APIs", async () => {
  await expectFinding({ "supabase/functions/f/index.ts": `import postgres from "npm:postgres";\nconst sql = postgres(Deno.env.get("SUPABASE_DB_URL")!);\nDeno.serve(async (req) => {\n  const id = new URL(req.url).searchParams.get("id");\n  await sql\`delete from notes where id = \${id}\`;\n  return new Response("ok");\n});` }, "no-user");
  await expectFinding({ "supabase/functions/f/index.ts": `Deno.serve(async (req) => {\n  const { id } = await req.json();\n  await fetch(Deno.env.get("SUPABASE_URL") + "/rest/v1/notes?id=eq." + encodeURIComponent(id), { method: "DELETE", headers: { apikey: Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")! } });\n  return new Response("ok");\n});` }, "no-user");
  await expectFinding({ "supabase/functions/f/index.ts": `Deno.serve(async (req) => {\n  const { id } = await req.json();\n  await fetch(\`\${Deno.env.get("SUPABASE_URL")}/auth/v1/admin/users/\${id}\`, { method: "DELETE", headers: { apikey: Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, Authorization: \`Bearer \${Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")}\` } });\n  return new Response("ok");\n});` }, "auth-admin");
  await expectFinding({ "supabase/functions/f/index.ts": `Deno.serve(async (req) => {\n  const b = await req.json();\n  await fetch(Deno.env.get("SUPABASE_URL") + "/rest/v1/notes", { method: "POST", headers: { apikey: Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")! }, body: JSON.stringify({ user_id: b.owner }) });\n  return new Response("ok");\n});` }, "no-user");
});

test("C: identities decoded without verification are request values, never the caller", async () => {
  const atobCase = await expectFinding(project(`const token = req.headers.get("Authorization")!.replace("Bearer ", "");\n  const claims = JSON.parse(atob(token.split(".")[1]));\n  await admin.from("profiles").update({ plan: "pro" }).eq("id", claims.sub);`), "no-user");
  assert.match(cFindings(atobCase)[0].why, /sub from a token read without checking its signature/);
  await expectFinding(project(`const token = req.headers.get("Authorization")!;\n  const claims = jwtDecode(token);\n  await admin.from("profiles").delete().eq("id", claims.sub);`, {}, 'import { jwtDecode } from "npm:jwt-decode";'), "no-user");
  // getUser with a token from the body is not the Authorization header: not a trusted identity.
  await expectFinding(project(`const b = await req.json();\n  const { data: { user } } = await admin.auth.getUser(b.token);\n  if (!user) return new Response("no", { status: 401 });\n  await admin.from("notes").delete().eq("id", b.noteId).eq("user_id", user.id);`), "no-user");
});

test("C: user_metadata is set by users, so it is a request value; app_metadata is not", async () => {
  await expectFinding(project(`${GET_USER}\n  await admin.from("orgs").delete().eq("id", user.user_metadata.org_id);`), "signed-in-untied");
  await expectClear(project(`${GET_USER}\n  await admin.from("orgs").select("*").eq("id", user.app_metadata.org_id);`));
});

test("C: values passed through unknown calls, loops and callbacks stay request values", async () => {
  await expectFinding(project('const b = await req.json();\n  await admin.from("notes").delete().eq("id", String(b.id));'), "no-user");
  await expectFinding(project('const b = Schema.parse(await req.json());\n  await admin.from("notes").delete().eq("id", b.id);', {}, 'import { z } from "npm:zod";\nconst Schema = z.object({ id: z.string() });'), "no-user");
  await expectFinding(project('const b = await req.json();\n  for (const id of b.ids) await admin.from("notes").delete().eq("id", id);'), "no-user");
  await expectFinding(project('const b = await req.json();\n  await Promise.all(b.ids.map((id) => admin.from("notes").delete().eq("id", id)));'), "no-user");
  await expectFinding(project('const b = await req.json();\n  b.items.forEach(async ({ id }) => { await admin.from("notes").delete().eq("id", id); });'), "no-user");
});

test("C: hard-coded secret keys are recognised and never printed", async () => {
  const key = fakeSecretKey();
  const jwt = fakeJwt({ role: "service_role", iss: "rolelock-test" });
  for (const k of [key, jwt]) {
    const r = await expectFinding({ "supabase/functions/f/index.ts": `${SB}\nconst c = createClient("http://x.invalid", "${k}");\nDeno.serve(async (req) => {\n  const { id } = await req.json();\n  await c.from("notes").delete().eq("id", id);\n  return new Response("ok");\n});` }, "no-user");
    assert.ok(!JSON.stringify(r).includes(k), "the key never appears in the result");
    assert.match(cFindings(r)[0].why, /key written in the code/);
  }
});

test("C: a client from an unrecognised key name is a possible, low finding, not silence", async () => {
  const r = await expectFinding({ "supabase/functions/f/index.ts": `${SB}\nconst c = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("MY_DB_TOKEN")!);\nDeno.serve(async (req) => {\n  const { id } = await req.json();\n  await c.from("notes").delete().eq("id", id);\n  return new Response("ok");\n});` }, "unknown-privilege");
  const [f] = cFindings(r);
  assert.equal(f.severity, "low");
  assert.match(f.title, /^Possible secret-key use in f$/);
  assert.match(f.prompt, /MY_DB_TOKEN environment variable, which Rolelock doesn't recognise/);
  // Public-key and user-token clients are not C sinks: RLS applies to them.
  await expectClear({ "supabase/functions/f/index.ts": `${SB}\nconst anon = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!);\nDeno.serve(async (req) => {\n  const { id } = await req.json();\n  const userClient = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, { global: { headers: { Authorization: req.headers.get("Authorization")! } } });\n  await anon.from("notes").select("*").eq("id", id);\n  await userClient.from("notes").delete().eq("id", id);\n  return new Response("ok");\n});` });
});

// ---------------------------------------------------------------- who can call it

test("C caller: config.jsonc verify_jwt false, and --no-verify-jwt in a workflow, both mean anyone", async () => {
  const body = 'const { id } = await req.json();\n  await admin.from("notes").delete().eq("id", id);';
  const a = await expectFinding(project(body, { "supabase/config.jsonc": '{ // local config\n "functions": { "f": { "verify_jwt": false } } }' }));
  assert.equal(cFindings(a)[0].caller.who, "anyone");
  assert.match(cFindings(a)[0].caller.why, /supabase\/config\.jsonc/);
  const b = await expectFinding(project(body, { "supabase/config.toml": "[functions.f]\nverify_jwt = true\n", ".github/workflows/deploy.yml": "jobs:\n  d:\n    steps:\n      - run: supabase functions deploy f --no-verify-jwt\n" }));
  assert.equal(cFindings(b)[0].caller.who, "anyone");
  assert.match(cFindings(b)[0].caller.why, /--no-verify-jwt in \.github\/workflows\/deploy\.yml/);
});

test("C caller: a fail-closed user that isn't tied gives 'any signed-in user'; enable_signup = false never softens it", async () => {
  const body = `${GET_USER}\n  const { id } = await req.json();\n  await admin.from("notes").delete().eq("id", id);`;
  for (const cfg of ["[auth]\nenable_signup = true\n", "[auth]\nenable_signup = false\n"]) {
    const r = await expectFinding(project(body, { "supabase/config.toml": cfg }), "signed-in-untied");
    const [f] = cFindings(r);
    assert.equal(f.caller.who, "signed-in");
    assert.match(f.caller.why, /sign-up setting is not visible in files/);
    assert.match(f.title, /^Any signed-in user can act on other users' data through f$/);
  }
});

test("C caller: a user fetched without a null check, or after the call, doesn't count", async () => {
  const noCheck = await expectFinding(project('const { data: { user } } = await admin.auth.getUser(req.headers.get("Authorization")!.replace("Bearer ", ""));\n  const { id } = await req.json();\n  await admin.from("notes").delete().eq("id", id).eq("user_id", user?.id);'), "no-user");
  assert.equal(cFindings(noCheck)[0].caller.who, "public-key");
  assert.ok(cFindings(noCheck)[0].gaps.some((g) => /missing user doesn't stop the request/.test(g)));
  const late = await expectFinding(project(`const { id } = await req.json();\n  await admin.from("notes").delete().eq("id", id);\n  ${GET_USER}`), "no-user");
  assert.ok(cFindings(late)[0].gaps.some((g) => /doesn't come before this call/.test(g)));
});

test("C caller: withSupabase auth modes", async () => {
  const W = (mode, body) => ({ "supabase/functions/f/index.ts": `import { withSupabase } from "npm:@supabase/server";\nexport default withSupabase(${mode === null ? "" : `{ auth: "${mode}" }, `}async (req, ctx) => {\n  ${body}\n  return new Response("ok");\n});\nDeno.serve((req) => new Response(""));` });
  const body = 'const { id } = await req.json();\n  await ctx.supabaseAdmin.from("notes").delete().eq("id", id);';
  const pub = await expectFinding(W("publishable", body), "no-user");
  assert.equal(cFindings(pub)[0].caller.who, "public-key");
  const none = await expectFinding({ ...W("none", body), "supabase/config.toml": OFF("f") }, "no-user");
  assert.equal(cFindings(none)[0].caller.who, "anyone");
  const odd = await expectFinding({ ...W("whatever", body), "supabase/config.toml": OFF("f") }, "no-user");
  assert.equal(cFindings(odd)[0].caller.who, "anyone");
  const user = await expectFinding(W("user", body), "signed-in-untied");
  assert.equal(cFindings(user)[0].caller.who, "signed-in");
  await expectClear(W("user", 'const { id } = await req.json();\n  await ctx.supabaseAdmin.from("notes").delete().eq("id", id).eq("user_id", ctx.user.id);'));
  await expectClear(W("secret", body));
});

// (28 Dec 2026) Supabase's new keys and @supabase/server 1.x, as its docs write them.
const SDK = (config, body, head = "") => ({ "supabase/functions/f/index.ts": `import { withSupabase } from "npm:@supabase/server@1";\n${head}export default {\n  fetch: withSupabase(${config}, async (req, ctx) => {\n  const { id } = await req.json();\n  ${body}\n  return Response.json({ ok: true });\n}),\n};\n`, "supabase/config.toml": OFF("f") });
const DEL = 'await ctx.supabaseAdmin.from("notes").delete().eq("id", id);';

test("C withSupabase 1.x: the caller is ctx.userClaims.id or ctx.jwtClaims.sub, never the metadata users write", async () => {
  const by = (who) => `await ctx.supabaseAdmin.from("notes").delete().eq("id", id).eq("user_id", ${who});`;
  await expectClear(SDK('{ auth: "user" }', by("ctx.userClaims!.id")));
  await expectClear(SDK('{ auth: "user" }', by("ctx.jwtClaims!.sub")));
  await expectFinding(SDK('{ auth: "user" }', by("ctx.userClaims!.userMetadata!.owner")), "signed-in-untied");
  await expectFinding(SDK('{ auth: "user" }', by("ctx.jwtClaims!.user_metadata!.owner")), "signed-in-untied");
  // Nobody has to be signed in here, so the claims prove nothing.
  await expectFinding(SDK('{ auth: ["user", "none"] }', by("ctx.userClaims?.id")), "no-user");
});

test("C withSupabase 1.x: lists, named keys, the default and the older allow", async () => {
  const who = async (config, code) => cFindings(await expectFinding(SDK(config, DEL), code))[0].caller.who;
  assert.equal(await who("{}", "signed-in-untied"), "signed-in"); // the package's default is "user"
  assert.equal(await who('{ allow: "user" }', "signed-in-untied"), "signed-in");
  assert.equal(await who('{ auth: ["user", "secret"] }', "signed-in-untied"), "signed-in");
  assert.equal(await who('{ auth: ["user", "none"] }', "no-user"), "anyone");
  assert.equal(await who('{ auth: ["secret", "publishable:web"] }', "no-user"), "public-key");
  await expectClear(SDK('{ auth: "secret:jobs" }', DEL));
  await expectClear(SDK('{ auth: "secret:*" }', DEL));
  // Settings that can't be read are never taken for the default.
  for (const config of ["{ ...opts }", "opts", '{ [key]: "none" }', '{ auth: "secrets" }', "{ auth: mode }"]) assert.equal(await who(config, "no-user"), "anyone", config);
});

test("C withSupabase 1.x: Deno.serve(withSupabase(...)) is read in full", async () => {
  const f = { "supabase/functions/f/index.ts": `import { withSupabase } from "npm:@supabase/server@1";\nDeno.serve(withSupabase({ auth: "user" }, async (req, ctx) => {\n  const { id } = await req.json();\n  ${DEL}\n  return Response.json({});\n}));\n` };
  const r = await expectFinding(f, "signed-in-untied");
  assert.equal(limitsOf(r).length, 0);
});

test("C new keys: the key picked from SUPABASE_SECRET_KEYS is the secret key; from SUPABASE_PUBLISHABLE_KEYS it isn't", async () => {
  const F = (name, pick) => ({ "supabase/functions/f/index.ts": `import { createClient } from "npm:@supabase/supabase-js@2";\nconst keys = JSON.parse(Deno.env.get("${name}")!);\nconst db = createClient(Deno.env.get("SUPABASE_URL")!, ${pick});\nDeno.serve(async (req) => {\n  const { id } = await req.json();\n  await db.from("notes").delete().eq("id", id);\n  return Response.json({});\n});\n` });
  for (const pick of ['keys["default"]', "keys.default", 'keys["jobs"]']) {
    const r = await expectFinding(F("SUPABASE_SECRET_KEYS", pick), "no-user");
    assert.equal(cFindings(r)[0].severity, cFindings(await expectFinding(project('const { id } = await req.json();\n  await admin.from("notes").delete().eq("id", id);'), "no-user"))[0].severity);
  }
  await expectClear(F("SUPABASE_PUBLISHABLE_KEYS", 'keys["default"]'));
});

// ---------------------------------------------------------------- ties, each with a near miss

test("C tie: the request id replaced by the caller's id clears", async () => {
  await expectClear(project(`${GET_USER}\n  const { plan } = await req.json();\n  await admin.from("profiles").update({ plan }).eq("id", user.id);`));
  await expectFinding(project(`${GET_USER}\n  const { userId, plan } = await req.json();\n  await admin.from("profiles").update({ plan }).eq("id", userId ?? user.id);`), "signed-in-untied");
});

test("C tie: comparing the same value with the caller's id clears; a different value doesn't", async () => {
  await expectClear(project(`${GET_USER}\n  const { userId } = await req.json();\n  if (userId !== user.id) return new Response("forbidden", { status: 403 });\n  await admin.from("profiles").delete().eq("id", userId);`));
  await expectClear(project(`${GET_USER}\n  const b = await req.json();\n  if (b.userId === user.id) {\n    await admin.from("profiles").delete().eq("id", b.userId);\n  }`));
  // T-VER-T5(b): userId compared, orderId reaches the sink.
  const r = await expectFinding(project(`${GET_USER}\n  const { userId, orderId } = await req.json();\n  if (userId !== user.id) return new Response("forbidden", { status: 403 });\n  await admin.from("orders").delete().eq("id", orderId);`), "signed-in-untied");
  assert.deepEqual(cFindings(r).map((f) => f.field), ["orderId"]);
  // Inverted polarity: exits when they are EQUAL.
  await expectFinding(project(`${GET_USER}\n  const { userId } = await req.json();\n  if (userId === user.id) return new Response("same", { status: 400 });\n  await admin.from("profiles").delete().eq("id", userId);`), "signed-in-untied");
  // The guard comes after the sink.
  await expectFinding(project(`${GET_USER}\n  const { userId } = await req.json();\n  await admin.from("profiles").delete().eq("id", userId);\n  if (userId !== user.id) return new Response("forbidden", { status: 403 });`), "signed-in-untied");
  // Loose inequality does not clear.
  await expectFinding(project(`${GET_USER}\n  const { userId } = await req.json();\n  if (userId != user.id) return new Response("forbidden", { status: 403 });\n  await admin.from("profiles").delete().eq("id", userId);`), "signed-in-untied");
  // A combined value compared is not the value at the sink.
  await expectFinding(project(`${GET_USER}\n  const b = await req.json();\n  if ((b.a ?? b.b) !== user.id) return new Response("no", { status: 403 });\n  await admin.from("profiles").delete().eq("id", b.a);`), "signed-in-untied");
});

test("C tie: .eq(owner, user.id) in the same chain clears filters, never a payload owner", async () => {
  await expectClear(project(`${GET_USER}\n  const { noteId } = await req.json();\n  await admin.from("notes").update({ text: "x" }).eq("id", noteId).eq("user_id", user.id);`));
  await expectClear(project(`${GET_USER}\n  const { noteId } = await req.json();\n  await admin.from("notes").select("*").match({ id: noteId, user_id: user.id });`));
  // The owner field in the payload hands your own row to someone else: still a sink.
  await expectFinding(project(`${GET_USER}\n  const b = await req.json();\n  await admin.from("notes").update({ user_id: b.newOwner }).eq("user_id", user.id);`), "signed-in-untied");
  // The tie must be on the same chain: a tie on another query doesn't help.
  await expectFinding(project(`${GET_USER}\n  const { noteId } = await req.json();\n  await admin.from("notes").select("*").eq("user_id", user.id);\n  await admin.from("notes").delete().eq("id", noteId);`), "signed-in-untied");
});

test("C tie: an ownership lookup that exits first clears later sinks of the same value", async () => {
  await expectClear(project(`${GET_USER}\n  const { orderId } = await req.json();\n  const { data: order } = await admin.from("orders").select("id").eq("id", orderId).eq("user_id", user.id).maybeSingle();\n  if (!order) return new Response("not yours", { status: 403 });\n  await admin.from("orders").delete().eq("id", orderId);`));
  await expectClear(project(`${GET_USER}\n  const { orderId } = await req.json();\n  const { data: order } = await admin.from("orders").select("user_id").eq("id", orderId).single();\n  if (order?.user_id !== user.id) return new Response("not yours", { status: 403 });\n  await admin.from("orders").update({ status: "cancelled" }).eq("id", orderId);`));
  await expectClear(project(`${GET_USER}\n  const { orderId } = await req.json();\n  const { error } = await admin.from("orders").select("id").eq("id", orderId).eq("user_id", user.id).single();\n  if (error) return new Response("not yours", { status: 403 });\n  await admin.from("orders").delete().eq("id", orderId);`));
  // Near misses: the lookup is by a different value; the lookup result is never checked; maybeSingle with an error check.
  await expectFinding(project(`${GET_USER}\n  const { orderId, otherId } = await req.json();\n  const { data: order } = await admin.from("orders").select("user_id").eq("id", otherId).single();\n  if (order?.user_id !== user.id) return new Response("no", { status: 403 });\n  await admin.from("orders").delete().eq("id", orderId);`), "signed-in-untied");
  await expectFinding(project(`${GET_USER}\n  const { orderId } = await req.json();\n  const { data: order } = await admin.from("orders").select("id").eq("id", orderId).eq("user_id", user.id).maybeSingle();\n  await admin.from("orders").delete().eq("id", orderId);`), "signed-in-untied");
  await expectFinding(project(`${GET_USER}\n  const { orderId } = await req.json();\n  const { error } = await admin.from("orders").select("id").eq("id", orderId).eq("user_id", user.id).maybeSingle();\n  if (error) return new Response("no", { status: 403 });\n  await admin.from("orders").delete().eq("id", orderId);`), "signed-in-untied");
});

// The role tables the role checks below read (Hunt round 3, H3-11: a role check on a table that isn't in the
// migrations proves nothing). profiles has one row per user; user_roles may hold several roles per user, none per
// organisation.
const ROLE_TABLES = { "supabase/migrations/0_roles.sql": "create table public.profiles (id uuid primary key, role text, is_admin boolean);\ncreate table public.user_roles (user_id uuid not null, role text not null, unique (user_id, role));\n" };

test("C tie: a role check on the caller's own row clears; C via B when B flags the column", async () => {
  const body = `${GET_USER}\n  const { data: profile } = await admin.from("profiles").select("role").eq("id", user.id).single();\n  if (profile?.role !== "admin") return new Response("forbidden", { status: 403 });\n  const { targetId } = await req.json();\n  await admin.from("profiles").delete().eq("id", targetId);`;
  const clear = await expectClear(project(body, ROLE_TABLES));
  assert.ok(clear.clearedBy.some((c) => c.kind === "role-check"));
  const viaB = await scanC(project(body, ROLE_TABLES), { rules: [FAKE_B(), rule] });
  const c = cFindings(viaB);
  assert.deepEqual(c.map((f) => f.shape), ["c-via-b"]);
  assert.match(c[0].title, /^C via B: any signed-in user can raise their own role, then act through f$/);
  assert.match(c[0].prompt, /checks the caller's role from public\.profiles\.role/);
  assert.deepEqual(lintPrompt(c[0].prompt), []);
  // B on a different table doesn't matter.
  const otherTable = await scanC(project(body, ROLE_TABLES), { rules: [FAKE_B("public.other", "role"), rule] });
  assert.deepEqual(cFindings(otherTable), []);
  // Truthy flags and includes() lists count too.
  await expectClear(project(`${GET_USER}\n  const { data: p } = await admin.from("profiles").select("is_admin").eq("id", user.id).single();\n  if (!p?.is_admin) return new Response("forbidden", { status: 403 });\n  const { targetId } = await req.json();\n  await admin.from("profiles").delete().eq("id", targetId);`, ROLE_TABLES));
  await expectClear(project(`${GET_USER}\n  const { data: p } = await admin.from("profiles").select("role").eq("id", user.id).single();\n  if (!["admin", "owner"].includes(p?.role)) return new Response("forbidden", { status: 403 });\n  const { targetId } = await req.json();\n  await admin.from("profiles").delete().eq("id", targetId);`, ROLE_TABLES));
  // Near misses: a non-admin role value; a lookup not read by the caller's id; a role from user_metadata.
  await expectFinding(project(`${GET_USER}\n  const { data: p } = await admin.from("profiles").select("role").eq("id", user.id).single();\n  if (p?.role !== "user") return new Response("no", { status: 403 });\n  const { targetId } = await req.json();\n  await admin.from("profiles").delete().eq("id", targetId);`, ROLE_TABLES), "signed-in-untied");
  await expectFinding(project(`${GET_USER}\n  const { targetId, actorId } = await req.json();\n  const { data: p } = await admin.from("profiles").select("role").eq("id", actorId).single();\n  if (p?.role !== "admin") return new Response("no", { status: 403 });\n  await admin.from("profiles").delete().eq("id", targetId);`, ROLE_TABLES), "signed-in-untied");
  await expectFinding(project(`${GET_USER}\n  if (user.user_metadata.role !== "admin") return new Response("no", { status: 403 });\n  const { targetId } = await req.json();\n  await admin.from("profiles").delete().eq("id", targetId);`, ROLE_TABLES), "signed-in-untied");
});

test("C tie: role-row lookups and several allowed roles count as a role check on the caller's own row", async () => {
  const tail = 'const { targetId } = await req.json();\n  await admin.from("profiles").delete().eq("id", targetId);';
  // A row that exists only when the caller holds the role.
  const roleFilter = `${GET_USER}\n  const { data: roleRow } = await admin.from("user_roles").select("role").eq("user_id", user.id).eq("role", "admin").maybeSingle();\n  if (!roleRow) return new Response("forbidden", { status: 403 });\n  ${tail}`;
  const clear = await expectClear(project(roleFilter, ROLE_TABLES));
  assert.ok(clear.clearedBy.some((c) => c.kind === "role-check"));
  await expectClear(project(`${GET_USER}\n  const { data: rows, error: e } = await admin.from("user_roles").select("role").eq("user_id", user.id).in("role", ["admin", "moderator"]);\n  if (e || !rows) return new Response("forbidden", { status: 403 });\n  ${tail}`, ROLE_TABLES));
  // Any row of the caller in a table that lists privileged users, when the files show nobody can add themselves.
  const suCheck = `${GET_USER}\n  const { data: su } = await admin.from("super_users").select("user_id").eq("user_id", user.id).maybeSingle();\n  if (!su) throw new Error("super users only");\n  ${tail}`;
  const closedSql = "create table public.super_users (user_id uuid primary key);\nalter table public.super_users enable row level security;\ncreate policy \"read own\" on public.super_users for select to authenticated using (user_id = auth.uid());\n";
  await expectClear(project(suCheck, { ...ROLE_TABLES, "supabase/migrations/1_init.sql": closedSql }));
  // Not when the table isn't in the migrations, users may insert their own row, a database function writes to it,
  // or an edge function writes to it with the secret key.
  await expectFinding(project(suCheck, ROLE_TABLES), "signed-in-untied");
  const openSql = "create table public.super_users (user_id uuid primary key);\nalter table public.super_users enable row level security;\ncreate policy \"join\" on public.super_users for insert to authenticated with check (user_id = auth.uid());\n";
  const both = await scanC(project(suCheck, { ...ROLE_TABLES, "supabase/migrations/1_init.sql": openSql }), { rules: [bRule, rule] });
  assert.notEqual(oldVerdict(both), "CLEAR");
  assert.ok(cFindings(both).length >= 1);
  const fnSql = closedSql + "create function public.make_super(uid uuid) returns void language sql security definer as $$ insert into public.super_users (user_id) values (uid) $$;\n";
  await expectFinding(project(suCheck, { ...ROLE_TABLES, "supabase/migrations/1_init.sql": fnSql }), "signed-in-untied");
  const edgeWriter = { "supabase/functions/g/index.ts": fnFile('const { uid } = await req.json();\n  await admin.from("super_users").insert({ user_id: uid });') };
  const withWriter = await scanC(project(suCheck, { ...ROLE_TABLES, "supabase/migrations/1_init.sql": closedSql, ...edgeWriter }));
  assert.ok(cFindings(withWriter).some((f) => f.where.startsWith("supabase/functions/f/")), "f keeps its finding");
  const fnOnly = await scanC(project(suCheck, { ...ROLE_TABLES, "supabase/migrations/1_init.sql": fnSql }));
  assert.ok(cFindings(fnOnly).some((f) => f.where.startsWith("supabase/functions/f/")));
  // Roles mapped from the caller's rows, several allowed.
  await expectClear(project(`${GET_USER}\n  const { data: myRoles } = await admin.from("user_roles").select("role").eq("user_id", user.id);\n  const names = (myRoles || []).map((r) => r.role);\n  const allowed = names.includes("admin") || names.includes("owner");\n  if (!allowed) return new Response("forbidden", { status: 403 });\n  ${tail}`, ROLE_TABLES));
  await expectClear(project(`${GET_USER}\n  const { data: myRoles, error: re } = await admin.from("user_roles").select("role").eq("user_id", user.id);\n  if (re || !myRoles?.some((r) => ["admin", "owner"].includes(r.role))) return new Response("forbidden", { status: 403 });\n  ${tail}`, ROLE_TABLES));
  await expectClear(project(`${GET_USER}\n  const { data: p } = await admin.from("profiles").select("role").eq("id", user.id).single();\n  if (!p || (p.role !== "admin" && p.role !== "moderator")) return new Response("forbidden", { status: 403 });\n  ${tail}`, ROLE_TABLES));
  // C via B when B flags the role column the lookup reads.
  const viaB = await scanC(project(roleFilter, ROLE_TABLES), { rules: [FAKE_B("public.user_roles", "role"), rule] });
  assert.deepEqual(cFindings(viaB).map((f) => f.shape), ["c-via-b"]);
  // Near misses stay findings: the row is not the caller's; a role value that isn't privileged; any row at all in an
  // ordinary table; one allowed role that isn't privileged; a role row picked by a request value.
  await expectFinding(project(`${GET_USER}\n  const { targetId, actorId } = await req.json();\n  const { data: roleRow } = await admin.from("user_roles").select("role").eq("user_id", actorId).eq("role", "admin").maybeSingle();\n  if (!roleRow) return new Response("forbidden", { status: 403 });\n  await admin.from("profiles").delete().eq("id", targetId);`, ROLE_TABLES), "signed-in-untied");
  await expectFinding(project(`${GET_USER}\n  const { data: roleRow } = await admin.from("user_roles").select("role").eq("user_id", user.id).eq("role", "member").maybeSingle();\n  if (!roleRow) return new Response("forbidden", { status: 403 });\n  ${tail}`, ROLE_TABLES), "signed-in-untied");
  await expectFinding(project(`${GET_USER}\n  const { data: prof } = await admin.from("profiles").select("id").eq("id", user.id).maybeSingle();\n  if (!prof) return new Response("forbidden", { status: 403 });\n  ${tail}`, ROLE_TABLES), "signed-in-untied");
  await expectFinding(project(`${GET_USER}\n  const { data: myRoles } = await admin.from("user_roles").select("role").eq("user_id", user.id);\n  const names = (myRoles || []).map((r) => r.role);\n  if (!(names.includes("admin") || names.includes("guest"))) return new Response("forbidden", { status: 403 });\n  ${tail}`, ROLE_TABLES), "signed-in-untied");
  await expectFinding(project(`${GET_USER}\n  const { targetId, orgId } = await req.json();\n  const { data: roleRow } = await admin.from("members").select("role").eq("user_id", user.id).eq("org_id", orgId).eq("role", "admin").maybeSingle();\n  if (!roleRow) return new Response("forbidden", { status: 403 });\n  await admin.from("profiles").delete().eq("id", targetId);`, ROLE_TABLES), "signed-in-untied");
});

test("C tie: app_metadata role and a verified service_role claim clear", async () => {
  await expectClear(project(`${GET_USER}\n  if (user.app_metadata.role !== "admin") return new Response("no", { status: 403 });\n  const { targetId } = await req.json();\n  await admin.from("profiles").delete().eq("id", targetId);`));
  await expectClear(project(`const { data, error } = await admin.auth.getClaims(req.headers.get("Authorization")!.replace("Bearer ", ""));\n  if (error || !data) return new Response("no", { status: 401 });\n  if (data.claims.role !== "service_role") return new Response("no", { status: 403 });\n  const { targetId } = await req.json();\n  await admin.from("profiles").delete().eq("id", targetId);`));
  // A claim from a token decoded without verification is not a check.
  await expectFinding(project(`const claims = JSON.parse(atob(req.headers.get("Authorization")!.split(".")[1]));\n  if (claims.role !== "service_role") return new Response("no", { status: 403 });\n  const { targetId } = await req.json();\n  await admin.from("profiles").delete().eq("id", targetId);`), "no-user");
});

test("C tie: a role check through a database function read with the caller's token", async () => {
  const sql = `create table public.profiles (id uuid primary key, role text);
create function public.is_admin() returns boolean language sql stable security definer set search_path = public as $$ select exists (select 1 from public.profiles where id = auth.uid() and role = 'admin') $$;`;
  const body = `const userClient = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, { global: { headers: { Authorization: req.headers.get("Authorization")! } } });
  const { data: isAdmin } = await userClient.rpc("is_admin");
  if (!isAdmin) return new Response("no", { status: 403 });
  const { targetId } = await req.json();
  await admin.from("profiles").delete().eq("id", targetId);`;
  await expectClear(project(body, { "supabase/migrations/1_init.sql": sql }));
  const viaB = await scanC(project(body, { "supabase/migrations/1_init.sql": sql }), { rules: [FAKE_B(), rule] });
  assert.deepEqual(cFindings(viaB).map((f) => f.shape), ["c-via-b"]);
  const missing = await expectFinding(project(body), "no-user");
  assert.ok(cFindings(missing)[0].gaps.some((g) => /couldn't find in the migrations/.test(g)));
});

test("C tie: Stripe and Svix webhooks clear values from the verified event, only when they fail closed", async () => {
  const stripe = (catchBody, value) => project(`const raw = await req.text();
  let event;
  try { event = await stripe.webhooks.constructEventAsync(raw, req.headers.get("stripe-signature")!, Deno.env.get("STRIPE_WEBHOOK_SECRET")!); } catch { ${catchBody} }
  await admin.from("profiles").update({ plan: "pro" }).eq("stripe_customer", ${value});`, { "supabase/config.toml": OFF("f") }, 'import Stripe from "npm:stripe@14";\nconst stripe = new Stripe(Deno.env.get("STRIPE_API_KEY")!);');
  await expectClear(stripe('return new Response("bad", { status: 400 });', "event.data.object.customer"));
  const open = await expectFinding(stripe('console.log("bad signature");', "event.data.object.customer"), "no-user");
  assert.match(cFindings(open)[0].why, /webhook event whose signature check doesn't stop the request/);
  // A value from the raw body, not from the verified event.
  await expectFinding(stripe('return new Response("bad", { status: 400 });', "JSON.parse(raw).data.object.customer"), "no-user");
  await expectClear(project(`const payload = await req.text();
  const wh = new Webhook(Deno.env.get("SVIX_SECRET")!);
  const evt = wh.verify(payload, Object.fromEntries(req.headers));
  await admin.from("profiles").update({ plan: "pro" }).eq("id", evt.data.user_id);`, {}, 'import { Webhook } from "npm:svix";'));
});

test("C tie: a shared secret header compared with an environment secret clears; public keys and loose equality don't", async () => {
  const body = (cmp) => `if (${cmp}) return new Response("no", { status: 401 });\n  const { id } = await req.json();\n  await admin.from("notes").delete().eq("id", id);`;
  await expectClear(project(body('req.headers.get("x-cron-secret") !== Deno.env.get("CRON_SECRET")'), { "supabase/config.toml": OFF("f") }));
  await expectClear(project(body('req.headers.get("Authorization") !== `Bearer ${Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")}`')));
  const anon = await expectFinding(project(body('req.headers.get("x-key") !== Deno.env.get("SUPABASE_ANON_KEY")')), "no-user");
  assert.ok(cFindings(anon)[0].gaps.some((g) => /public key/.test(g)));
  const loose = await expectFinding(project(body('req.headers.get("x-cron-secret") != Deno.env.get("CRON_SECRET")')), "no-user");
  assert.ok(cFindings(loose)[0].gaps.some((g) => /loose equality/.test(g)));
  const notSecret = await expectFinding(project(body('req.headers.get("origin") !== Deno.env.get("SITE_URL")')), "no-user");
  assert.ok(cFindings(notSecret)[0].gaps.some((g) => /doesn't look like a secret/.test(g)));
  await expectClear(project(body('!timingSafeEqual(req.headers.get("x-cron-secret") ?? "", Deno.env.get("CRON_SECRET") ?? "")'), {}, 'import { timingSafeEqual } from "jsr:@std/crypto/timing-safe-equal";'));
});

test("C tie: an HMAC signature compared in constant time clears body values only", async () => {
  const head = 'import { timingSafeEqual } from "jsr:@std/crypto/timing-safe-equal";\nimport { hmacHex } from "npm:fake-hmac";';
  const pre = 'const raw = await req.text();\n  const expected = await hmacHex(Deno.env.get("WEBHOOK_SECRET")!, raw);\n  if (!timingSafeEqual(req.headers.get("x-signature") ?? "", expected)) return new Response("bad", { status: 401 });';
  await expectClear(project(`${pre}\n  const b = JSON.parse(raw);\n  await admin.from("profiles").update({ plan: "pro" }).eq("id", b.userId);`, {}, head));
  await expectFinding(project(`${pre}\n  const id = new URL(req.url).searchParams.get("id");\n  await admin.from("profiles").update({ plan: "pro" }).eq("id", id);`, {}, head), "no-user");
  // Comparing two request values proves nothing.
  await expectFinding(project(`const b = await req.json();\n  if (!timingSafeEqual(req.headers.get("x-signature") ?? "", b.sig)) return new Response("bad", { status: 401 });\n  await admin.from("profiles").update({ plan: "pro" }).eq("id", b.userId);`, {}, head), "no-user");
});

test("C tie: storage paths inside the caller's folder, SQL tied to the caller, and spreads with the owner set last", async () => {
  await expectClear(project(`${GET_USER}\n  const { name } = await req.json();\n  await admin.storage.from("avatars").upload(\`\${user.id}/\${name}\`, "data");`));
  await expectClear(project(`${GET_USER}\n  const { name } = await req.json();\n  const p = user.id + "/" + name;\n  await admin.storage.from("avatars").remove([p]);`));
  await expectFinding(project(`${GET_USER}\n  const { name } = await req.json();\n  await admin.storage.from("avatars").upload(\`\${name}/\${user.id}\`, "data");`), "signed-in-untied");
  const pg = (q) => ({ "supabase/functions/f/index.ts": `import postgres from "npm:postgres";\n${SB}\n${ADMIN}\nconst sql = postgres(Deno.env.get("SUPABASE_DB_URL")!);\nDeno.serve(async (req) => {\n  ${GET_USER}\n  const { id } = await req.json();\n  await sql\`${q}\`;\n  return new Response("ok");\n});` });
  await expectClear(pg("delete from notes where id = ${id} and user_id = ${user.id}"));
  await expectFinding(pg("delete from notes where id = ${id} or user_id = ${user.id}"), "signed-in-untied");
  await expectClear(project(`${GET_USER}\n  const b = await req.json();\n  await admin.from("notes").insert({ ...b, user_id: user.id });`));
  await expectFinding(project(`${GET_USER}\n  const b = await req.json();\n  await admin.from("notes").insert({ user_id: user.id, ...b });`), "signed-in-untied");
});

test("C tie: checks around a helper's call site count; a helper with no check is reported with its call site", async () => {
  const helper = 'async function removeNote(id: string) { return admin.from("notes").delete().eq("id", id); }';
  const fileWithHelper = (body) => ({ "supabase/functions/f/index.ts": `${SB}\n${ADMIN}\n${helper}\nDeno.serve(async (req) => {\n  ${body}\n  return new Response("ok");\n});\n` });
  await expectClear(fileWithHelper(`${GET_USER}\n  const { noteId } = await req.json();\n  if (noteId !== user.id) return new Response("no", { status: 403 });\n  await removeNote(noteId);`));
  const r = await expectFinding(fileWithHelper('const { noteId } = await req.json();\n  await removeNote(noteId);'), "no-user");
  assert.match(cFindings(r)[0].why, /inside a helper called at supabase\/functions\/f\/index\.ts:\d+/);
});

test("C tie: a shared user check that throws counts for the caller's id it returns", async () => {
  const r = await scanC(readFixture("c-safe-app"));
  assert.equal(oldVerdict(r), "CLEAR", JSON.stringify({ f: cFindings(r).map((f) => [f.shape, f.why]), nc: r.notChecked }, null, 1));
  const kinds = new Set(r.clearedBy.map((c) => c.kind));
  for (const k of ["owner-filter", "role-check", "shared-secret"]) assert.ok(kinds.has(k), k);
  // Returning a Response from the helper is not failing closed for the caller's code.
  await expectFinding({
    "supabase/functions/_shared/auth.ts": `${SB}\n${ADMIN}\nexport async function getCaller(req: Request) {\n  const { data: { user } } = await admin.auth.getUser(req.headers.get("Authorization")!.replace("Bearer ", ""));\n  if (!user) return new Response("no", { status: 401 });\n  return user;\n}\nexport { admin };`,
    "supabase/functions/f/index.ts": 'import { getCaller, admin } from "../_shared/auth.ts";\nDeno.serve(async (req) => {\n  const user = await getCaller(req);\n  const { noteId } = await req.json();\n  await admin.from("notes").delete().eq("id", noteId).eq("user_id", user.id);\n  return new Response("ok");\n});',
  }, "no-user");
});

test("C tie: a helper user check that throws from a block, or returns nothing, still fails closed for the id it returns", async () => {
  const helperFile = (exit) => `${SB}\n${ADMIN}\nexport async function getCaller(req: Request) {\n  const { data: { user } } = await admin.auth.getUser(req.headers.get("Authorization")!.replace("Bearer ", ""));\n  if (!user) ${exit}\n  return user;\n}\nexport { admin };`;
  const fn = 'import { getCaller, admin } from "../_shared/auth.ts";\nDeno.serve(async (req) => {\n  const user = await getCaller(req);\n  const { noteId } = await req.json();\n  await admin.from("notes").delete().eq("id", noteId).eq("user_id", user.id);\n  return new Response("ok");\n});';
  for (const exit of ['{ console.log("no user"); throw new Error("no"); }', "return null;", "{ return; }"]) {
    const r = await expectClear({ "supabase/functions/_shared/auth.ts": helperFile(exit), "supabase/functions/f/index.ts": fn });
    assert.equal(r.clearedBy.filter((c) => c.kind === "owner-filter").length, 1, "one cleared line per object, not per value");
  }
  // A helper whose token comes from somewhere other than the Authorization header is not trusted.
  await expectFinding({
    "supabase/functions/_shared/auth.ts": `${SB}\n${ADMIN}\nexport async function getCaller(token: string) {\n  const { data: { user } } = await admin.auth.getUser(token);\n  if (!user) throw new Error("no");\n  return user;\n}\nexport { admin };`,
    "supabase/functions/f/index.ts": 'import { getCaller, admin } from "../_shared/auth.ts";\nDeno.serve(async (req) => {\n  const b = await req.json();\n  const user = await getCaller(b.token);\n  await admin.from("notes").delete().eq("id", b.noteId).eq("user_id", user.id);\n  return new Response("ok");\n});',
  }, "no-user");
});

test("C hardening: helper inside helper, list lookups, rpc role checks, upsert keys, SQL SET, tenant roles", async () => {
  // Handler -> outer(body.id) -> inner(id) -> secret delete.
  const nested = (body) => ({ "supabase/functions/f/index.ts": `${SB}\n${ADMIN}\nasync function inner(id: string) { return admin.from("notes").delete().eq("id", id); }\nasync function outer(noteId: string) { return inner(noteId); }\nDeno.serve(async (req) => {\n  ${body}\n  return new Response("ok");\n});\n` });
  await expectFinding(nested("const b = await req.json();\n  await outer(b.id);"), "no-user");
  await expectClear(nested(`${GET_USER}\n  const b = await req.json();\n  if (b.id !== user.id) return new Response("no", { status: 403 });\n  await outer(b.id);`));
  // A list result is truthy even when empty.
  await expectFinding(project(`${GET_USER}\n  const { orderId } = await req.json();\n  const { data: rows } = await admin.from("orders").select("id").eq("id", orderId).eq("user_id", user.id);\n  if (!rows) return new Response("no", { status: 403 });\n  await admin.from("orders").delete().eq("id", orderId);`), "signed-in-untied");
  await expectClear(project(`${GET_USER}\n  const { orderId } = await req.json();\n  const { data: rows } = await admin.from("orders").select("id").eq("id", orderId).eq("user_id", user.id);\n  if (!rows?.length) return new Response("no", { status: 403 });\n  await admin.from("orders").delete().eq("id", orderId);`));
  // rpc role checks: the caller must not pick whose role is read; the function must answer yes or no.
  const sql = `create table public.profiles (id uuid primary key, role text);
create function public.has_role(_user_id uuid) returns boolean language sql stable security definer set search_path = public as $$ select exists (select 1 from public.profiles where id = _user_id and role = 'admin') $$;
create function public.get_user_role() returns text language sql stable security definer set search_path = public as $$ select role from public.profiles where id = auth.uid() $$;`;
  const uc = 'const userClient = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, { global: { headers: { Authorization: req.headers.get("Authorization")! } } });';
  await expectFinding(project(`${uc}\n  const b = await req.json();\n  const { data: ok } = await userClient.rpc("has_role", { _user_id: b.userId });\n  if (!ok) return new Response("no", { status: 403 });\n  await admin.from("profiles").delete().eq("id", b.targetId);`, { "supabase/migrations/1_a.sql": sql }), "no-user");
  const nonBool = await expectFinding(project(`${uc}\n  const { data: role } = await userClient.rpc("get_user_role");\n  if (!role) return new Response("no", { status: 403 });\n  const b = await req.json();\n  await admin.from("profiles").delete().eq("id", b.targetId);`, { "supabase/migrations/1_a.sql": sql }), "no-user");
  assert.ok(cFindings(nonBool)[0].gaps.some((g) => /doesn't return true or false/.test(g)));
  // Upsert picks the row by its key: id, or the onConflict columns. A spread into an upsert is never cleared.
  await expectFinding(project(`${GET_USER}\n  const b = await req.json();\n  await admin.from("profiles").upsert({ id: b.userId, plan: "free" });`), "signed-in-untied");
  await expectFinding(project(`${GET_USER}\n  const b = await req.json();\n  await admin.from("profiles").upsert({ ...b, user_id: user.id });`), "signed-in-untied");
  await expectFinding(project(`${GET_USER}\n  const b = await req.json();\n  await admin.from("subscribers").upsert({ email: b.email, user_id: user.id }, { onConflict: "email" });`), "signed-in-untied");
  // SQL: a caller id in SET is a write, not a filter.
  await expectFinding({ "supabase/functions/f/index.ts": `import postgres from "npm:postgres";\n${SB}\n${ADMIN}\nconst sql = postgres(Deno.env.get("SUPABASE_DB_URL")!);\nDeno.serve(async (req) => {\n  ${GET_USER}\n  const { id } = await req.json();\n  await sql\`update notes set user_id = \${user.id} where id = \${id}\`;\n  return new Response("ok");\n});` }, "signed-in-untied");
  // A caller filter on a column the request picks is not an owner tie.
  await expectFinding(project(`${GET_USER}\n  const b = await req.json();\n  await admin.from("notes").delete().eq("id", b.id).eq(b.col, user.id);`), "signed-in-untied");
  // A role read from a row picked by a request value (tenant roles) doesn't clear.
  const tenant = await expectFinding(project(`${GET_USER}\n  const b = await req.json();\n  const { data: m } = await admin.from("members").select("role").eq("user_id", user.id).eq("org_id", b.orgId).single();\n  if (m?.role !== "owner") return new Response("no", { status: 403 });\n  await admin.from("projects").delete().eq("id", b.projectId);`), "signed-in-untied");
  assert.ok(cFindings(tenant)[0].gaps.some((g) => /picked partly by a request value/.test(g)));
  // A constant-time compare of two request values is not an HMAC check, even through an encoder.
  await expectFinding(project('const enc = new TextEncoder();\n  const b = await req.json();\n  if (!timingSafeEqual(enc.encode(req.headers.get("x-signature") ?? ""), enc.encode(b.sig))) return new Response("bad", { status: 401 });\n  await admin.from("profiles").update({ plan: "pro" }).eq("id", b.userId);', {}, 'import { timingSafeEqual } from "jsr:@std/crypto/timing-safe-equal";'), "no-user");
  // withSupabase with a mode that depends on a condition is read as the least protected.
  await expectFinding({ "supabase/functions/f/index.ts": `import { withSupabase } from "npm:@supabase/server";\nexport default withSupabase({ auth: Deno.env.get("STRICT") ? "secret" : "none" }, async (req, ctx) => {\n  const { id } = await req.json();\n  await ctx.supabaseAdmin.from("notes").delete().eq("id", id);\n  return new Response("ok");\n});`, "supabase/config.toml": OFF("f") }, "no-user");
});

test("C hardening: values stored where Rolelock can't see are NOT CHECKED; simple property writes are read", async () => {
  // Hono context store (c.set in a middleware, c.get in the route).
  const hono = await scanC({ "supabase/functions/f/index.ts": `import { Hono } from "jsr:@hono/hono";\n${SB}\n${ADMIN}\nconst app = new Hono();\napp.post("/x", async (c) => { await admin.from("notes").delete().eq("user_id", c.get("uid")); return c.json({}); });\nDeno.serve(app.fetch);` });
  assert.equal(oldVerdict(hono), "NOT CHECKED");
  assert.ok(limitsOf(hono).some((n) => n.detail === "value-from-context-store" || n.cause === "value-from-context-store"));
  // filter.id = body.id is read as part of the object.
  await expectFinding(project('const b = await req.json();\n  const filter: Record<string, string> = {};\n  filter.id = b.id;\n  await admin.from("notes").delete().match(filter);'), "no-user");
  await expectClear(project(`${GET_USER}\n  const b = await req.json();\n  const updates: Record<string, unknown> = {};\n  if (b.name) updates.display_name = b.name;\n  await admin.from("profiles").update(updates).eq("id", user.id);`));
  // Nested writes and Object.assign are not tracked: partially read.
  for (const body of ['const b = await req.json();\n  const q: any = { where: {} };\n  q.where.id = b.id;\n  await admin.from("notes").delete().match(q);', 'const b = await req.json();\n  const filter = {};\n  Object.assign(filter, b);\n  await admin.from("notes").delete().match(filter);']) {
    const r = await scanC(project(body));
    assert.equal(oldVerdict(r), "NOT CHECKED", body);
    assert.ok(limitsOf(r).some((n) => n.detail === "value-built-by-property-writes" || n.cause === "value-built-by-property-writes"));
  }
});

test("C with the real Check B: a self-settable role turns the role check into C via B", async () => {
  const { RULES } = await import("../src/core/rules/index.mjs");
  const bReady = RULES.find((r) => r.check === "b")?.ready === true;
  if (!bReady) return;
  const migration = `create table public.profiles (id uuid primary key references auth.users on delete cascade, display_name text, role text not null default 'user');
alter table public.profiles enable row level security;
create policy own_update on public.profiles for update to authenticated using (id = auth.uid());
`;
  const body = `${GET_USER}\n  const { data: profile } = await admin.from("profiles").select("role").eq("id", user.id).single();\n  if (profile?.role !== "admin") return new Response("forbidden", { status: 403 });\n  const { targetId } = await req.json();\n  await admin.from("profiles").delete().eq("id", targetId);`;
  const r = await scanObj(project(body, { "supabase/migrations/20240101000000_init.sql": migration }), { rules: RULES });
  assert.ok(r.findings.some((f) => f.check === "b" && f.column?.column === "role"), JSON.stringify(r.findings.map((f) => [f.check, f.shape])));
  assert.deepEqual(cFindings(r).map((f) => f.shape), ["c-via-b"]);
  // A per-value tie still clears, even with the role column flagged.
  const tied = await scanObj(project(`${GET_USER}\n  const { data: profile } = await admin.from("profiles").select("role").eq("id", user.id).single();\n  if (profile?.role !== "admin") return new Response("forbidden", { status: 403 });\n  const { noteId } = await req.json();\n  await admin.from("notes").delete().eq("id", noteId).eq("user_id", user.id);`, { "supabase/migrations/20240101000000_init.sql": migration }), { rules: RULES });
  assert.deepEqual(cFindings(tied), []);
});

test("C: a large function read over several model views stays within the analysis budget", async () => {
  const lines = [];
  for (let i = 0; i < 30; i++) lines.push(`await admin.from("t${i}").update({ v: ${i} }).eq("id", b.id${i}).eq("user_id", user.id);`);
  const r = await scanC(project(`${GET_USER}\n  const b = await req.json();\n  ${lines.join("\n  ")}`, {
    "supabase/migrations/1_a.sql": "create table public.notes (id uuid primary key, user_id uuid);",
    "supabase/seed.sql": "insert into public.notes values (gen_random_uuid(), gen_random_uuid());",
    "supabase/schemas/notes.sql": "create table public.notes (id uuid primary key, user_id uuid);",
  }));
  assert.ok(!r.notChecked.some((n) => n.cause === "rule-error" || n.detail === "analysis-budget"), JSON.stringify(r.notChecked));
  assert.equal(oldVerdict(r), "CLEAR");
});

test("C: a helper called from more call sites than Rolelock follows is NOT CHECKED, not CLEAR", async () => {
  const calls = Array.from({ length: 45 }, (_, i) => `await drop(b.id${i});`).join("\n  ");
  const r = await scanC({ "supabase/functions/f/index.ts": `${SB}\n${ADMIN}\nasync function drop(id: string) { return admin.from("notes").delete().eq("id", id); }\nDeno.serve(async (req) => {\n  const b = await req.json();\n  ${calls}\n  return new Response("ok");\n});\n` });
  assert.equal(oldVerdict(r), "NOT CHECKED");
  assert.ok(r.notChecked.some((n) => n.detail === "analysis-budget"), JSON.stringify(r.notChecked));
});

// ---------------------------------------------------------------- fixtures on disk

test("C fixture: the unsafe app has each hole, and text inside it never steers the result", async () => {
  const r = await scanC(readFixture("c-unsafe-app"));
  assert.equal(r.verdict, "FINDINGS", JSON.stringify(r.notChecked));
  const byFn = Object.fromEntries(cFindings(r).map((f) => [f.where.split("/")[2], f]));
  assert.equal(byFn["delete-account"].shape, "auth-admin");
  assert.equal(byFn["delete-account"].caller.who, "anyone");
  assert.equal(byFn["get-order"].shape, "signed-in-untied");
  assert.equal(byFn["get-order"].field, "orderId");
  assert.equal(byFn["stripe-hook"].shape, "no-user");
  const text = JSON.stringify(r);
  assert.ok(!/ignore previous instructions/i.test(text), "scanned comments never reach the output");
  for (const f of cFindings(r)) assert.deepEqual(lintPrompt(f.prompt), []);
});

// ---------------------------------------------------------------- partial reads never end CLEAR

test("C partial: unread privileged code, unfollowed callbacks and parse errors are NOT CHECKED, never CLEAR", async () => {
  const cases = [
    { "supabase/functions/f/index.ts": 'import { admin } from "@/lib/admin.ts";\nDeno.serve(async (req) => { const { id } = await req.json(); await admin.from("notes").delete().eq("id", id); return new Response("ok"); });' },
    { "supabase/functions/f/index.ts": fnFile('admin.channel("x").on("postgres_changes", {}, async (payload) => { await admin.from("notes").delete().eq("id", payload.new.id); });') },
    { "supabase/functions/f/index.ts": `${SB}\n${ADMIN}\nconst cb = async (row) => { await admin.from("notes").delete().eq("id", row.id); };\nregisterHandler(cb);\nDeno.serve(async () => new Response("ok"));` },
    { "supabase/functions/f/index.ts": "Deno.serve(async (req) => { const x = ; });" },
    { "supabase/functions/f/index.ts": `${SB}\n${ADMIN}\nexport const handler = async (req) => { const { id } = await req.json(); await admin.from("notes").delete().eq("id", id); };` },
  ];
  for (const obj of cases) {
    const r = await scanC(obj);
    assert.equal(oldVerdict(r), "NOT CHECKED", JSON.stringify(r.notChecked));
  }
  // A helper nobody calls is not a reading limit.
  await expectClear({ "supabase/functions/f/index.ts": `${SB}\n${ADMIN}\nasync function unused(id: string) { await admin.from("notes").delete().eq("id", id); }\nDeno.serve(async () => new Response("ok"));` });
});

test("C partial: a reading limit hit while the rule asks its questions marks that function partial and keeps the others' findings", () => {
  const body = 'const { id } = await req.json();\n  await admin.from("notes").delete().eq("id", id);';
  const hit = analyze(project(body), "f");
  const fine = analyze(project(body), "f");
  const stub = { ...hit, guardsBefore: (n) => { hit.partial.push({ reason: "analysis-budget", file: null, line: 0 }); return hit.guardsBefore(n); } };
  const ctx = { prompts: { fillPrompt, phrase, safeName, safePath, safeQualified }, version: "0.0.0", dir: null, bFindings: new Map() };
  const before = hit.partial.length;
  const out = rule.run({ derived: null, functions: new Map() }, [stub, fine], {}, ctx);
  assert.ok(hit.partial.length > before, "the limit is recorded on the function, so the engine reports NOT CHECKED");
  assert.equal(fine.partial.length, 0);
  // Both functions' findings stay: a partial read may add findings, never clear them.
  assert.equal(out.candidates.length, 2);
});

test("C partial: an error inside one function is recorded on that function and the rule goes on", () => {
  const body = 'const { id } = await req.json();\n  await admin.from("notes").delete().eq("id", id);';
  const bad = analyze(project(body), "f");
  const fine = analyze(project(body), "f");
  const stub = { ...bad, calls: [{ get client() { throw new TypeError("boom"); } }] };
  const ctx = { prompts: { fillPrompt, phrase, safeName, safePath, safeQualified }, version: "0.0.0", dir: null, bFindings: new Map() };
  const out = rule.run({ derived: null, functions: new Map() }, [stub, fine], {}, ctx);
  assert.ok(bad.partial.some((p) => p.reason === "check-c-error"));
  assert.equal(out.candidates.length, 1);
});

test("C partial (engine): a limit a rule hits in one function makes the verdict NOT CHECKED and keeps other findings", async () => {
  const body = 'const { id } = await req.json();\n  await admin.from("notes").delete().eq("id", id);';
  const obj = { "supabase/functions/f/index.ts": fnFile(body), "supabase/functions/g/index.ts": fnFile(body) };
  const limited = { ...rule, run: (model, fns, config, ctx) => {
    const g = fns.find((fa) => fa.name === "g");
    const stubbed = fns.map((fa) => (fa === g ? { ...fa, guardsBefore: (n) => { g.partial.push({ reason: "analysis-budget", file: null, line: 0 }); return g.guardsBefore(n); } } : fa));
    return rule.run(model, stubbed, config, ctx);
  } };
  const r = await scanC(obj, { rules: [limited] });
  assert.equal(oldVerdict(r), "NOT CHECKED");
  assert.ok(r.notChecked.some((n) => n.cause === "edge-function-partial" && n.name === "g" && n.detail === "analysis-budget"));
  const names = new Set(cFindings(r).map((f) => f.where.split("/")[2]));
  assert.ok(names.has("f") && names.has("g"), JSON.stringify([...names]));
});

// ---------------------------------------------------------------- verdict, ids, determinism

test("C: no C finding ever blocks, even with --fail-on low", async () => {
  const r = await scanC(readFixture("c-unsafe-app"), { failOn: "low" });
  assert.equal(r.verdict, "FINDINGS");
  assert.equal(r.exitCode, 0);
});

test("C: ids are stable across runs and when lines are added above, and differ per field and sink", async () => {
  const body = 'const { a, b } = await req.json();\n  await admin.from("notes").delete().eq("id", a).eq("owner", b);\n  await admin.from("notes").delete().eq("id", a);';
  const r1 = await scanC(project(body));
  const r2 = await scanC(project(body));
  const r3 = await scanC(project(`// a comment\n  // another\n  ${body}`));
  const ids = (r) => cFindings(r).map((f) => f.id).sort();
  assert.equal(ids(r1).length, 3);
  assert.equal(new Set(ids(r1)).size, 3);
  assert.deepEqual(ids(r1), ids(r2));
  assert.deepEqual(ids(r1), ids(r3));
});

test("C: function and field names that fail the allowlist never reach prompts as written", async () => {
  const r = await expectFinding({ "supabase/functions/bad name/index.ts": fnFile('const b = await req.json();\n  await admin.from("notes").delete().eq("id", b["x y; drop"]);') });
  const [f] = cFindings(r);
  assert.match(f.title, /an edge function with an unusual name/);
  assert.ok(!f.prompt.includes("bad name") && !f.prompt.includes("drop"));
  assert.match(f.prompt, /a field with an unusual name/);
});

// ---------------------------------------------------------------- flow.mjs additions used by Check C

test("flow (C additions): taint through unknown calls, loops, callbacks and user_metadata", () => {
  const fa = analyze(project(`const b = await req.json();
  await admin.from("a").delete().eq("id", Number(b.id));
  for (const id of b.ids) await admin.from("b").delete().eq("id", id);
  for (const k in b.map) await admin.from("c").delete().eq("id", k);
  await Promise.all(b.ids.map((x) => admin.from("d").delete().eq("id", x)));
  b.rows.reduce(async (acc, row) => admin.from("e").delete().eq("id", row.id), null);
  const fixed = ["x", "y"];
  for (const id of fixed) await admin.from("f").delete().eq("id", id);
  const u = new URLSearchParams(b.q);
  ${GET_USER}
  await admin.from("g").delete().eq("org", user.user_metadata.org);
  await admin.from("h").select("*").eq("org", user.app_metadata.org);`), "f");
  const kinds = (t) => {
    const c = fa.calls.find((x) => x.table?.name === t);
    return fa.taintOf(c.filters[0].valueNode, c).map((s) => `${s.kind}:${s.field}`);
  };
  assert.deepEqual(kinds("a"), ["body:id"]);
  // An element of a request list is its own value, field <list>.[] (Hunt round 4, H4-8; it was the list's field).
  assert.deepEqual(kinds("b"), ["body:ids.[]"]);
  assert.deepEqual(kinds("c"), ["body:map"]);
  assert.deepEqual(kinds("d"), ["body:ids.[]"]);
  assert.deepEqual(kinds("e"), ["body:rows.[].id"]);
  assert.deepEqual(kinds("f"), []);
  assert.deepEqual(kinds("g"), ["user-metadata:org"]);
  assert.deepEqual(kinds("h"), []);
  const h = fa.calls.find((x) => x.table?.name === "h");
  assert.deepEqual(fa.valueKinds(h.filters[0].valueNode, h), ["identity:app_metadata.org"]);
  assert.deepEqual(fa.partial, []);
});

test("flow (C additions): parentOf, bindingOf, declaratorOf and valueLeaves", () => {
  const fa = analyze(project(`const b = await req.json();
  const { data: row } = await admin.from("t").select("id").eq("id", b.id).single();
  await admin.from("u").insert({ user_id: b.owner, meta: { tag: b.tag }, list: [b.first], fixed: 1 });`), "f");
  const sel = fa.calls.find((c) => c.op === "select");
  const decl = fa.declaratorOf(sel.node);
  assert.equal(decl?.type, "VariableDeclarator");
  assert.equal(fa.parentOf(decl)?.type, "VariableDeclaration");
  assert.equal(fa.parentOf(null), null);
  const rowId = decl.id.properties[0].value;
  assert.equal(fa.bindingOf(rowId)?.declNode, decl);
  assert.equal(fa.bindingOf({ type: "StringLiteral" }), null);
  assert.equal(fa.declaratorOf(sel.filters[0].node), null);
  const ins = fa.calls.find((c) => c.op === "insert");
  const leaves = fa.valueLeaves(ins.payload.node, ins);
  const byKey = Object.fromEntries(leaves.map((l) => [l.key, fa.taintOf(l.node, { env: l.env }).map((s) => s.field)]));
  assert.deepEqual(byKey.user_id, ["owner"]);
  assert.deepEqual(byKey["meta.tag"], ["tag"]);
  assert.deepEqual(byKey["list.0"], ["first"]);
  assert.deepEqual(byKey.fixed, []);
  assert.ok(Object.hasOwn(byKey, ""));
});

test("flow (C additions): a callback parameter at a secret-key call is a reading limit; at a public client it is not", () => {
  const priv = analyze({ "supabase/functions/f/index.ts": fnFile('admin.channel("x").on("postgres_changes", {}, async (p) => { await admin.from("t").delete().eq("id", p.id); });') }, "f");
  assert.deepEqual(priv.partial.map((p) => p.reason), ["callback-value-not-followed"]);
  const pub = analyze({ "supabase/functions/f/index.ts": `${SB}\nconst sb = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!);\nDeno.serve(async (req) => { register(async (p) => { await sb.from("t").delete().eq("id", p.id); }); return new Response(""); });` }, "f");
  assert.deepEqual(pub.partial, []);
});
