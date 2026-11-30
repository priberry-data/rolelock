// Regression tests for "Hunt round 1, 29 Nov 2026" (products/rolelock/docs/SECURITY-REVIEW.md, items H1-1 to H1-17).
// Every case runs twice, in memory (scan) and from disk (scanDir), and the two must agree. A PROBLEM case is a shape
// that came back CLEAR (or wrongly NOT CHECKED) before the fix; each has a CONTROL or baseline next to it that must
// keep its old result. All data is fake: made-up schemas, example.invalid, no real-looking keys.
import { test } from "node:test";
import assert from "node:assert/strict";
import { scanObj, tmpDir, writeTree, oldVerdict } from "./helpers.mjs";
import { scanDir } from "../src/io/index.mjs";
import { parseIgnore } from "../src/io/ignore.mjs";
import { createModel, applyParsedFile } from "../src/core/sql/state.mjs";
import { parseSqlFile } from "../src/core/sql/parse.mjs";
import { findingId } from "../src/core/ids.mjs";

const disk = (tree, opts = {}) => scanDir(writeTree(tmpDir("rolelock-h1-"), tree), opts);
const sum = (r) => ({ verdict: r.verdict, findings: r.findings.map((f) => `${f.check}:${f.shape}@${f.where}`).sort(), nc: r.notChecked.map((n) => `${n.cause}${n.file ? "@" + n.file : ""}${n.detail ? "[" + n.detail + "]" : ""}`).sort() });
async function both(tree, opts = {}) {
  const m = await scanObj(tree, opts);
  const d = await disk(tree, opts);
  assert.deepEqual(sum(m), sum(d), "scan() and scanDir() disagree");
  assert.deepEqual(m.findings.map((f) => f.id).sort(), d.findings.map((f) => f.id).sort());
  return m;
}
const causes = (r) => r.notChecked.map((n) => n.cause);
const shapes = (r) => r.findings.map((f) => f.shape);
const notClear = (r, label) => assert.notEqual(oldVerdict(r), "CLEAR", `${label ?? ""} ${JSON.stringify(sum(r))}`);
const isClear = (r, label) => assert.equal(oldVerdict(r), "CLEAR", `${label ?? ""} ${JSON.stringify(sum(r))}`);

// ---------------------------------------------------------------------------------------------------------------
// SQL fixtures

const M = (n) => `supabase/migrations/2024010${n}000000_m${n}.sql`;
const BASE = `create table public.profiles (
  id uuid primary key references auth.users on delete cascade,
  display_name text,
  role text not null default 'user'
);
alter table public.profiles enable row level security;
create policy "own row read" on public.profiles for select to authenticated using (id = auth.uid());
create function public.is_admin() returns boolean language sql stable security definer set search_path = '' as $$
  select coalesce((select role = 'admin' from public.profiles where id = auth.uid()), false)
$$;
create table public.reports (id uuid primary key default gen_random_uuid(), body text);
alter table public.reports enable row level security;
create policy admins_read_reports on public.reports for select to authenticated using (public.is_admin());
`;
const UPD = `create policy "own row update" on public.profiles for update to authenticated using (id = auth.uid());\n`;
const GUARD_FN = `create or replace function public.guard_role() returns trigger language plpgsql as $$
begin
  if auth.role() = 'service_role' then return new; end if;
  if new.role is distinct from old.role then raise exception 'role is read-only'; end if;
  return new;
end $$;\n`;
const WEAK_FN = `create or replace function public.guard_role() returns trigger language plpgsql as $$ begin return new; end $$;\n`;
const TR = `create trigger guard_role before insert or update on public.profiles for each row execute function public.guard_role();\n`;
const PIN = `create policy pin_role on public.profiles as restrictive for update to authenticated with check (role = (select p.role from public.profiles p where p.id = auth.uid()));\n`;
const MY_ROLE = `create function public.my_role() returns text language sql stable security definer set search_path = '' as $$ select role from public.profiles where id = auth.uid() $$;\n`;

// ---------------------------------------------------------------------------------------------------------------
// H1-1: a per-schema ALTER DEFAULT PRIVILEGES ... REVOKE EXECUTE ... FROM PUBLIC can't remove the global PUBLIC grant

const SET_MY_ROLE = `create or replace function public.set_my_role(p_role text) returns void language plpgsql security definer set search_path = public as $$ begin update public.profiles set role = p_role where id = auth.uid(); end $$;\n`;

test("H1-1: a per-schema default revoke from PUBLIC leaves the function callable (finding)", async () => {
  const r = await both({ [M(1)]: BASE + `alter default privileges in schema public revoke execute on functions from public, anon, authenticated;\n` + SET_MY_ROLE });
  notClear(r);
  assert.ok(shapes(r).includes("definer-function"), JSON.stringify(sum(r)));
});

test("H1-1: a global default revoke from PUBLIC (no IN SCHEMA) still removes PUBLIC, and an explicit revoke stays CLEAR", async () => {
  isClear(await both({ [M(1)]: BASE + `alter default privileges revoke execute on functions from public;\nalter default privileges in schema public revoke execute on functions from anon, authenticated;\n` + SET_MY_ROLE }), "global");
  isClear(await both({ [M(1)]: BASE + SET_MY_ROLE + `revoke execute on function public.set_my_role(text) from public, anon, authenticated;\n` }), "explicit");
});

test("H1-1 control: no revoke, and a per-schema revoke without PUBLIC, are findings", async () => {
  notClear(await both({ [M(1)]: BASE + SET_MY_ROLE }));
  notClear(await both({ [M(1)]: BASE + `alter default privileges in schema public revoke execute on functions from anon, authenticated;\n` + SET_MY_ROLE }));
});

// ---------------------------------------------------------------------------------------------------------------
// H1-2: dependents of a dropped or renamed function or column

test("H1-2: DROP FUNCTION ... CASCADE removes the guard trigger; re-creating only the function is not CLEAR", async () => {
  notClear(await both({ [M(1)]: BASE + UPD + GUARD_FN + TR, [M(2)]: `drop function if exists public.guard_role() cascade;\n` + GUARD_FN }));
});

test("H1-2: a renamed weak trigger function stays bound to the trigger; a new strong one of the old name doesn't guard", async () => {
  notClear(await both({ [M(1)]: BASE + UPD + WEAK_FN + TR, [M(2)]: `alter function public.guard_role() rename to guard_role_v1;\n` + GUARD_FN }), "rename");
  notClear(await both({ [M(1)]: BASE + UPD + WEAK_FN + TR, [M(2)]: `create schema if not exists old;\nalter function public.guard_role() set schema old;\n` + GUARD_FN }), "set schema");
});

test("H1-2: DROP COLUMN ... CASCADE drops the pin; re-adding the column is not CLEAR", async () => {
  notClear(await both({ [M(1)]: BASE + UPD + PIN, [M(2)]: `alter table public.profiles drop column role cascade;\nalter table public.profiles add column role text not null default 'user';\n` }));
});

test("H1-2: DROP FUNCTION ... CASCADE drops a pin policy that calls it", async () => {
  notClear(await both({ [M(1)]: BASE + UPD + MY_ROLE + `create policy pin_role on public.profiles as restrictive for update to authenticated with check (role = public.my_role());\n`, [M(2)]: `drop function public.my_role() cascade;\n` + MY_ROLE }));
});

const ENUM = `create type public.app_role as enum ('user', 'admin');\n`;
const CONVERT = `alter table public.profiles rename column role to role_old;\nalter table public.profiles add column role public.app_role not null default 'user';\nupdate public.profiles set role = role_old::public.app_role;\n`;
const PINNED = `create policy "own row update" on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid() and role = (select p.role from public.profiles p where p.id = auth.uid()));\n`;
const TR_OF = `create trigger guard_role before update of role on public.profiles for each row execute function public.guard_role();\n`;

test("H1-2: RENAME COLUMN moves the pin and the UPDATE OF trigger to the old column; the re-added column is not CLEAR", async () => {
  notClear(await both({ [M(1)]: BASE + PINNED, [M(2)]: ENUM + CONVERT }), "pin");
  notClear(await both({ [M(1)]: BASE + UPD + GUARD_FN + TR_OF, [M(2)]: ENUM + CONVERT }), "trigger");
});

test("H1-2 baselines: guarded, pinned and a plain rename with nothing depending on it stay CLEAR", async () => {
  isClear(await both({ [M(1)]: BASE + UPD + GUARD_FN + TR }), "guarded");
  isClear(await both({ [M(1)]: BASE + PINNED }), "pinned");
  isClear(await both({ [M(1)]: BASE + UPD + GUARD_FN + TR_OF }), "update of role");
  isClear(await both({ [M(1)]: BASE, [M(2)]: `alter table public.profiles rename column display_name to nickname;\n` }), "rename unrelated");
  isClear(await both({ [M(1)]: BASE + UPD + GUARD_FN + TR, [M(2)]: `create or replace function public.unused() returns int language sql as $$ select 1 $$;\ndrop function public.unused() cascade;\n` }), "cascade nothing");
});

test("H1-2 controls: dropping the trigger or the pin by name is a finding", async () => {
  notClear(await both({ [M(1)]: BASE + UPD + GUARD_FN + TR, [M(2)]: `drop trigger if exists guard_role on public.profiles;\n` + GUARD_FN }));
  notClear(await both({ [M(1)]: BASE + UPD + PIN, [M(2)]: `drop policy pin_role on public.profiles;\n` }));
});

// ---------------------------------------------------------------------------------------------------------------
// H1-3: caller-set sign-up metadata read some other way than NEW.raw_user_meta_data

const SIGNUP = (body) => `create or replace function public.handle_new_user() returns trigger language plpgsql security definer set search_path = '' as $$ ${body} $$;\ncreate trigger on_auth_user_created after insert on auth.users for each row execute function public.handle_new_user();\n`;

for (const [label, sql] of [
  ["an auth.users alias lookup", BASE + SIGNUP("declare v_role text; begin select u.raw_user_meta_data->>'role' into v_role from auth.users u where u.id = new.id; insert into public.profiles (id, role) values (new.id, coalesce(v_role,'user')); return new; end;")],
  ["to_jsonb(new)", BASE + SIGNUP("begin insert into public.profiles (id, role) values (new.id, coalesce(to_jsonb(new)->'raw_user_meta_data'->>'role','user')); return new; end;")],
  ["a no-argument RPC copying auth.users metadata", BASE + `create or replace function public.sync_my_profile() returns void language sql security definer set search_path = '' as $$ update public.profiles set role = (select raw_user_meta_data->>'role' from auth.users where id = auth.uid()) where id = auth.uid() $$;\n`],
  ["a no-argument RPC copying JWT user_metadata", BASE + `create or replace function public.sync_my_profile() returns void language sql security definer set search_path = '' as $$ update public.profiles set role = coalesce(auth.jwt()->'user_metadata'->>'role', role) where id = auth.uid() $$;\n`],
]) {
  test(`H1-3: sign-up metadata through ${label} is not CLEAR`, async () => {
    notClear(await both({ [M(1)]: sql }));
  });
}

test("H1-3 baselines and controls: a safe sign-up trigger stays CLEAR; NEW.raw_user_meta_data and an argument are findings", async () => {
  isClear(await both({ [M(1)]: BASE + SIGNUP("begin insert into public.profiles (id, display_name) values (new.id, new.raw_user_meta_data->>'name'); return new; end;") }));
  isClear(await both({ [M(1)]: BASE + `create or replace function public.sync_my_profile() returns void language sql security definer set search_path = '' as $$ update public.profiles set display_name = (select raw_user_meta_data->>'name' from auth.users where id = auth.uid()) where id = auth.uid() $$;\n` }), "metadata into a plain column");
  assert.ok(shapes(await both({ [M(1)]: BASE + SIGNUP("begin insert into public.profiles (id, role) values (new.id, coalesce(new.raw_user_meta_data->>'role','user')); return new; end;") })).includes("signup-metadata"));
  assert.ok(shapes(await both({ [M(1)]: BASE + `create or replace function public.sync_my_profile(p_role text) returns void language sql security definer set search_path = '' as $$ update public.profiles set role = p_role where id = auth.uid() $$;\n` })).includes("definer-function"));
});

// ---------------------------------------------------------------------------------------------------------------
// H1-4: owner-rights taint through row arguments, record fields and ALIAS FOR

const DEF = (sig, body) => `create or replace function public.${sig} returns void language plpgsql security definer set search_path = public as $$ ${body} $$;\n`;
for (const [label, sql] of [
  ["a row-type argument (p.role)", BASE + DEF("update_my_profile(p public.profiles)", "begin update public.profiles set display_name = p.display_name, role = p.role where id = auth.uid(); end;")],
  ["a composite-type argument", BASE + `create type public.profile_input as (display_name text, role text);\n` + DEF("update_my_profile(p public.profile_input)", "begin update public.profiles set display_name = p.display_name, role = p.role where id = auth.uid(); end;")],
  ["a record field assigned from an argument", BASE + DEF("update_my_profile(p_role text)", "declare r public.profiles; begin select * into r from public.profiles where id = auth.uid(); r.role := p_role; update public.profiles set role = r.role where id = auth.uid(); end;")],
  ["ALIAS FOR $1", BASE + DEF("update_my_profile(text)", "declare new_role alias for $1; begin update public.profiles set role = new_role where id = auth.uid(); end;")],
  ["a positional $1", BASE + DEF("update_my_profile(text)", "begin update public.profiles set role = $1 where id = auth.uid(); end;")],
]) {
  test(`H1-4: an owner-rights write of ${label} is a finding`, async () => {
    const r = await both({ [M(1)]: sql });
    assert.ok(shapes(r).includes("definer-function"), JSON.stringify(sum(r)));
  });
}

test("H1-4 baseline: an owner-rights function writing display_name only stays CLEAR", async () => {
  isClear(await both({ [M(1)]: BASE + DEF("update_my_profile(p_name text)", "begin update public.profiles set display_name = p_name where id = auth.uid(); end;") }));
  isClear(await both({ [M(1)]: BASE + DEF("update_my_profile(p public.profiles)", "begin update public.profiles set display_name = p.display_name where id = auth.uid(); end;") }), "row arg, safe column");
});

// ---------------------------------------------------------------------------------------------------------------
// H1-5: relation access state: RESET (security_invoker) and partitions

const VIEW = `create view public.my_profile with (security_invoker = true) as select id, display_name, role from public.profiles where id = auth.uid();\n`;

test("H1-5: ALTER VIEW ... RESET (security_invoker) makes the view owner-rights again (finding)", async () => {
  const r = await both({ [M(1)]: BASE + VIEW, [M(2)]: `alter view public.my_profile reset (security_invoker);\n` });
  assert.ok(shapes(r).includes("owner-view"), JSON.stringify(sum(r)));
});

test("H1-5 baseline and control: an invoker view is CLEAR; SET (security_invoker = false) is a finding", async () => {
  isClear(await both({ [M(1)]: BASE + VIEW }));
  assert.ok(shapes(await both({ [M(1)]: BASE + VIEW, [M(2)]: `alter view public.my_profile set (security_invoker = false);\n` })).includes("owner-view"));
  isClear(await both({ [M(1)]: BASE + VIEW, [M(2)]: `alter view public.my_profile reset (security_barrier);\n` }), "reset of another option");
});

const PART = (childRls) => `create table public.profiles (id uuid not null, display_name text, role text not null default 'user', region text not null, primary key (id, region)) partition by list (region);
create table public.profiles_eu partition of public.profiles for values in ('eu');
alter table public.profiles enable row level security;
${childRls ? "alter table public.profiles_eu enable row level security;\n" : ""}create policy "own row read" on public.profiles for select to authenticated using (id = auth.uid());
create function public.is_admin() returns boolean language sql stable security definer set search_path = '' as $$ select coalesce((select role = 'admin' from public.profiles where id = auth.uid() limit 1), false) $$;
create table public.reports (id uuid primary key default gen_random_uuid(), body text);
alter table public.reports enable row level security;
create policy admins_read_reports on public.reports for select to authenticated using (public.is_admin());
`;

test("H1-5: a PARTITION OF child with RLS off is analysed as its own table (not CLEAR)", async () => {
  const r = await both({ [M(1)]: PART(false) });
  notClear(r);
  assert.ok(r.findings.some((f) => f.check === "b" && f.shape === "role-self-write" && f.column?.table === "public.profiles_eu" && f.column?.column === "role"), JSON.stringify(sum(r)));
});

test("H1-5: a PARTITION OF child with RLS on and no policies stays CLEAR", async () => {
  isClear(await both({ [M(1)]: PART(true) }));
});

test("H1-5: a child of a parent the model doesn't know is NOT CHECKED", async () => {
  const r = await both({ [M(1)]: `create table public.profiles_eu partition of public.profiles_all for values in ('eu');\n` });
  assert.notEqual(r.verdict, "CLEAR");
});

// ---------------------------------------------------------------------------------------------------------------
// H1-6: an empty .sql file

const SAFE = BASE;
for (const [label, extra] of [
  ["an empty migration", { [M(2)]: "" }],
  ["a migration holding only a BOM", { [M(2)]: "﻿" }],
  ["an empty seed.sql", { "supabase/seed.sql": "" }],
  ["an empty schemas file", { "supabase/schemas/empty.sql": "" }],
]) {
  test(`H1-6: ${label} keeps a clean project CLEAR`, async () => {
    isClear(await both({ [M(1)]: SAFE, ...extra }));
  });
}

test("H1-6: an empty file still lets a later hole through to FINDINGS (it is read as zero statements)", async () => {
  notClear(await both({ [M(1)]: SAFE, [M(2)]: "", [M(3)]: UPD }));
});

test("H1-6: parseSqlFile on an empty text returns no statements and no unparsed entries", () => {
  const p = parseSqlFile("supabase/migrations/1_x.sql", "");
  assert.equal(p.statements.length, 0);
  assert.equal(p.unparsed.length, 0);
});

// ---------------------------------------------------------------------------------------------------------------
// Edge-function fixtures

const SB = 'import { createClient } from "npm:@supabase/supabase-js@2";';
const K = 'Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!';
const ADMIN = `const admin = createClient(${K});`;
const ORDERS = { "supabase/migrations/20240101000000_init.sql": "create table public.orders (id uuid primary key, user_id uuid, total int);\nalter table public.orders enable row level security;\n" };
const fn = (code, extra = {}) => ({ ...ORDERS, "supabase/config.toml": `[functions.f]\nverify_jwt = false\n`, "supabase/functions/f/index.ts": code, ...extra });
const wrap = (body, head = "") => `${SB}\n${head}\n${ADMIN}\nDeno.serve(async (req) => {\n  ${body}\n  return new Response("ok");\n});\n`;
const cOk = (r, label) => assert.ok(r.verdict !== "CLEAR", `${label ?? ""} ${JSON.stringify(sum(r))}`);
const cFinding = (r, label) => assert.ok(r.findings.some((f) => f.check === "c"), `${label ?? ""} ${JSON.stringify(sum(r))}`);

// ---------------------------------------------------------------------------------------------------------------
// H1-7: a query built in steps, or a table or bucket handle in a variable

for (const [label, body] of [
  ["a conditional builder", `const { userId } = await req.json();\n  let query = admin.from("orders").select("*");\n  if (userId) query = query.eq("user_id", userId);\n  const { data } = await query;\n  return Response.json(data);`],
  ["update then eq on the variable", `const { id, status } = await req.json();\n  let q = admin.from("orders").update({ status });\n  q = q.eq("id", id);\n  await q;`],
  ["a table handle", `const { id } = await req.json();\n  const orders = admin.from("orders");\n  await orders.delete().eq("id", id);`],
  ["a bucket handle", `const { path } = await req.json();\n  const bucket = admin.storage.from("avatars");\n  await bucket.remove([path]);`],
]) {
  test(`H1-7: ${label} on a secret client is not CLEAR`, async () => {
    cOk(await both(fn(wrap(body))));
  });
}

test("H1-7 controls: one-chain calls are findings; a public-key handle stays CLEAR", async () => {
  cFinding(await both(fn(wrap(`const { id } = await req.json();\n  await admin.from("orders").delete().eq("id", id);`))));
  cFinding(await both(fn(wrap(`const { path } = await req.json();\n  await admin.storage.from("avatars").remove([path]);`))));
  isClear(await both(fn(`${SB}\nconst anon = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!);\nDeno.serve(async (req) => {\n  const { id } = await req.json();\n  const orders = anon.from("orders");\n  await orders.delete().eq("id", id);\n  return new Response("ok");\n});\n`)), "public handle");
});

// ---------------------------------------------------------------------------------------------------------------
// H1-8: a handler wrapped by a local higher-order function

const BODY = `const { id } = await req.json();\n  await admin.from("orders").delete().eq("id", id);\n  return new Response("ok");`;
const WC = `const withCors = (h: (r: Request) => Promise<Response>) => async (req: Request) => {\n  if (req.method === "OPTIONS") return new Response(null, { status: 204 });\n  const res = await h(req);\n  res.headers.set("Access-Control-Allow-Origin", "*");\n  return res;\n};`;

test("H1-8: Deno.serve(withCors(async (req) => ...)) reads the real handler (not CLEAR)", async () => {
  cOk(await both(fn(`${SB}\n${ADMIN}\n${WC}\nDeno.serve(withCors(async (req) => {\n  ${BODY}\n}));\n`)));
});

test("H1-8: Deno.serve(withCors(handler)) reads the real handler (not CLEAR)", async () => {
  cOk(await both(fn(`${SB}\n${ADMIN}\n${WC}\nasync function handler(req: Request) {\n  ${BODY}\n}\nDeno.serve(withCors(handler));\n`)));
});

test("H1-8 controls: a plain handler and a try wrapper are findings; a wrapped safe handler stays CLEAR", async () => {
  cFinding(await both(fn(`${SB}\n${ADMIN}\nasync function handler(req: Request) {\n  ${BODY}\n}\nDeno.serve(handler);\n`)));
  cFinding(await both(fn(`${SB}\n${ADMIN}\nasync function handler(req: Request) {\n  ${BODY}\n}\nDeno.serve(async (req) => { try { return await handler(req); } catch { return new Response("err", { status: 500 }); } });\n`)));
  isClear(await both(fn(`${WC}\nDeno.serve(withCors(async (req) => new Response("hello")));\n`)), "wrapped hello");
});

// ---------------------------------------------------------------------------------------------------------------
// H1-9: request objects passed whole to an unmodelled call keep their taint

for (const [label, body] of [
  ["Object.fromEntries(searchParams)", `const params = Object.fromEntries(new URL(req.url).searchParams);\n  await admin.from("orders").delete().eq("id", params.id);`],
  ["for-of over searchParams", `let id = "";\n  for (const [k, v] of new URL(req.url).searchParams) { if (k === "id") id = v; }\n  await admin.from("orders").delete().eq("id", id);`],
  ["req.clone().json()", `const { id } = await req.clone().json();\n  await admin.from("orders").delete().eq("id", id);`],
  ["req.bytes()", `const { id } = JSON.parse(new TextDecoder().decode(await req.bytes()));\n  await admin.from("orders").delete().eq("id", id);`],
  ["Object.fromEntries(req.headers)", `const h = Object.fromEntries(req.headers);\n  await admin.from("orders").delete().eq("user_id", h["x-user-id"]);`],
]) {
  test(`H1-9: ${label} is a request value (finding)`, async () => {
    cFinding(await both(fn(wrap(body))));
  });
}

test("H1-9 controls: searchParams.get, req.json and headers.get stay findings; reading req.method alone stays CLEAR", async () => {
  cFinding(await both(fn(wrap(`const id = new URL(req.url).searchParams.get("id");\n  await admin.from("orders").delete().eq("id", id);`))));
  cFinding(await both(fn(wrap(`await admin.from("orders").delete().eq("user_id", req.headers.get("x-user-id"));`))));
  isClear(await both(fn(wrap(`if (req.method !== "POST") return new Response("no", { status: 405 });\n  await admin.from("orders").delete().eq("id", "00000000-0000-0000-0000-000000000000");`))), "method only");
});

// ---------------------------------------------------------------------------------------------------------------
// H1-10: key chosen with a ternary: secret wins

test("H1-10: a ternary with the public key first and the secret key second is a secret client (finding)", async () => {
  cFinding(await both(fn(`${SB}\nDeno.serve(async (req) => {\n  const auth = req.headers.get("Authorization");\n  const supabase = createClient(Deno.env.get("SUPABASE_URL")!, auth ? Deno.env.get("SUPABASE_ANON_KEY")! : Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);\n  const { id } = await req.json();\n  await supabase.from("orders").delete().eq("id", id);\n  return new Response("ok");\n});\n`)));
});

test("H1-10 counter-probes: an anon key with a ?? or || fallback stays public (CLEAR)", async () => {
  for (const key of [`Deno.env.get("SUPABASE_ANON_KEY") ?? ""`, `Deno.env.get("SUPABASE_ANON_KEY") || ""`, `Deno.env.get("SUPABASE_ANON_KEY")!`]) {
    isClear(await both(fn(`${SB}\nDeno.serve(async (req) => {\n  const supabase = createClient(Deno.env.get("SUPABASE_URL") ?? "", ${key}, { global: { headers: { Authorization: req.headers.get("Authorization")! } } });\n  const { id } = await req.json();\n  await supabase.from("orders").delete().eq("id", id);\n  return new Response("ok");\n});\n`)), key);
  }
});

// ---------------------------------------------------------------------------------------------------------------
// H1-11: Hono validated input and chained routes

const HONO = (route) => `import { Hono } from "jsr:@hono/hono";\n${SB}\n${ADMIN}\nconst app = new Hono();\n${route}\nDeno.serve(app.fetch);\n`;
const HSINK = `await admin.from("orders").delete().eq("id", id);\n  return c.json({});`;

test("H1-11: c.req.valid(\"json\") is a request value (finding)", async () => {
  cFinding(await both(fn(`import { zValidator } from "npm:@hono/zod-validator";\nimport { z } from "npm:zod";\n` + HONO(`app.post("/", zValidator("json", z.object({ id: z.string() })), async (c) => {\n  const { id } = c.req.valid("json");\n  ${HSINK}\n});`))));
});

test("H1-11: a route chained after app.get(...) is registered (finding)", async () => {
  cFinding(await both(fn(HONO(`app.get("/", (c) => c.text("hi")).post("/del", async (c) => {\n  const { id } = await c.req.json();\n  ${HSINK}\n});`))));
});

test("H1-11 controls: c.req.json() and unchained routes stay findings; a chained safe app stays CLEAR", async () => {
  cFinding(await both(fn(HONO(`app.post("/", async (c) => {\n  const { id } = await c.req.json();\n  ${HSINK}\n});`))));
  cFinding(await both(fn(HONO(`app.get("/", (c) => c.text("hi"));\napp.post("/del", async (c) => {\n  const { id } = await c.req.json();\n  ${HSINK}\n});`))));
  isClear(await both(fn(`import { Hono } from "jsr:@hono/hono";\nconst app = new Hono();\napp.get("/", (c) => c.text("hi")).get("/b", (c) => c.text("b"));\nDeno.serve(app.fetch);\n`)), "chained hello");
});

// ---------------------------------------------------------------------------------------------------------------
// H1-12: secret client behind export *, in a class field, a static method or an object method

const H = (use) => `Deno.serve(async (req) => {\n  const { id } = await req.json();\n  await ${use}.from("orders").delete().eq("id", id);\n  return new Response("ok");\n});\n`;
const sh = (p, t) => ({ [`supabase/functions/_shared/${p}`]: t });
for (const [label, code, extra] of [
  ["export * from the package", `import { createClient } from "../_shared/deps.ts";\nconst admin = createClient(${K});\n${H("admin")}`, sh("deps.ts", `export * from "npm:@supabase/supabase-js@2";\n`)],
  ["a class field", `import { Db } from "../_shared/db.ts";\nconst db = new Db();\n${H("db.client")}`, sh("db.ts", `${SB}\nexport class Db { client = createClient(${K}); }\n`)],
  ["a static method", `import { Db } from "../_shared/db.ts";\n${H("Db.admin()")}`, sh("db.ts", `${SB}\nexport class Db { static admin() { return createClient(${K}); } }\n`)],
  ["an object-literal method", `import { db } from "../_shared/db.ts";\n${H("db.admin()")}`, sh("db.ts", `${SB}\nexport const db = { admin() { return createClient(${K}); } };\n`)],
]) {
  test(`H1-12: a secret client from ${label} is not CLEAR`, async () => {
    cOk(await both(fn(code, extra)));
  });
}

test("H1-12 controls: named re-export, object property and getter function stay findings; a public class client stays CLEAR", async () => {
  cFinding(await both(fn(`import { createClient } from "../_shared/deps.ts";\nconst admin = createClient(${K});\n${H("admin")}`, sh("deps.ts", `export { createClient } from "npm:@supabase/supabase-js@2";\n`))));
  cFinding(await both(fn(`import { clients } from "../_shared/db.ts";\n${H("clients.admin")}`, sh("db.ts", `${SB}\nexport const clients = { admin: createClient(${K}) };\n`))));
  isClear(await both(fn(`import { createClient } from "../_shared/deps.ts";\nDeno.serve(() => new Response(typeof createClient));\n`, sh("deps.ts", `export * from "npm:@supabase/supabase-js@2";\n`))), "export star, no db call");
});

// ---------------------------------------------------------------------------------------------------------------
// H1-13: a folder named supabase that holds the real project one level down

const ADMIN_SHARED = `import { createClient } from "npm:@supabase/supabase-js@2";\nexport const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);\n`;
const DEL = `import { admin } from "../_shared/admin.ts";\nDeno.serve(async (req) => {\n  const { userId } = await req.json();\n  await admin.from("orders").delete().eq("id", userId);\n  return new Response("ok");\n});\n`;
const ROLE_TABLE = (t) => `create table public.${t} (id uuid primary key references auth.users on delete cascade, role text not null default 'user');
alter table public.${t} enable row level security;
create policy "own" on public.${t} for update to authenticated using (id = auth.uid());
create policy "admins read" on public.${t} for select to authenticated using (exists (select 1 from public.${t} p where p.id = auth.uid() and p.role = 'admin'));
`;
const proj = (pre, table = "profiles") => ({
  [`${pre}supabase/config.toml`]: 'project_id = "x"\n',
  [`${pre}supabase/migrations/20240101000000_init.sql`]: ROLE_TABLE(table),
  [`${pre}supabase/functions/_shared/admin.ts`]: ADMIN_SHARED,
  [`${pre}supabase/functions/del/index.ts`]: DEL,
});

for (const [label, outer] of [
  ["schemas/*.ts", { "packages/supabase/package.json": '{"name":"@acme/supabase"}\n', "packages/supabase/schemas/user.ts": 'export const User = { id: "string" };\n' }],
  ["functions/*.ts", { "packages/supabase/package.json": '{"name":"@acme/supabase"}\n', "packages/supabase/functions/invoke.ts": 'export const invoke = (name: string) => fetch(name);\n' }],
  ["functions/README.md only", { "packages/supabase/functions/README.md": "# Client helpers\n\nThe real edge functions live in supabase/functions.\n" }],
]) {
  test(`H1-13: an outer packages/supabase with ${label} doesn't hide the real project one level down`, async () => {
    const r = await both({ ...outer, ...proj("packages/supabase/") });
    notClear(r);
    assert.ok(r.findings.some((f) => f.where?.startsWith("packages/supabase/supabase/migrations/")), JSON.stringify(sum(r)));
    assert.ok(r.findings.some((f) => f.where?.startsWith("packages/supabase/supabase/functions/")), JSON.stringify(sum(r)));
  });
}

test("H1-13 control: the same project under packages/db is read as before", async () => {
  const r = await both(proj("packages/db/"));
  assert.equal(r.findings.length, 2);
});

// ---------------------------------------------------------------------------------------------------------------
// H1-14: finding ids include the project, so one project's ignore line can't hide another's hole

test("H1-14: two projects with the same holes give four findings with four ids", async () => {
  const r = await both({ ...proj("apps/web/"), ...proj("apps/admin/") });
  assert.equal(r.findings.length, 4, JSON.stringify(sum(r)));
  assert.equal(new Set(r.findings.map((f) => f.id)).size, 4);
  assert.ok(r.findings.some((f) => f.where.startsWith("apps/admin/")));
});

test("H1-14: an ignore line for apps/web's finding doesn't hide the same hole in apps/admin", async () => {
  const web = await scanObj(proj("apps/web/"));
  const bId = web.findings.find((f) => f.check === "b").id;
  const cId = web.findings.find((f) => f.check === "c").id;
  const ignore = parseIgnore(`${bId} apps/web: reverted nightly, reviewed\n${cId} apps/web: cron only, reviewed\n`);
  const pr = { ...proj("apps/web/"), "apps/admin/supabase/config.toml": 'project_id = "y"\n', "apps/admin/supabase/migrations/20240101000000_init.sql": ROLE_TABLE("profiles") };
  const r = await scanObj(pr, { ignore });
  assert.equal(r.verdict, "FINDINGS", JSON.stringify(sum(r)));
  assert.deepEqual(r.findings.map((f) => f.where), ["apps/admin/supabase/migrations/20240101000000_init.sql:3"]);
  assert.equal(r.ignored.length, 2);
});

test("H1-14: a root-level supabase project's ids carry no project folder", async () => {
  // Hunt round 2 (H2-13) added the write path to Check B ids, so the pinned value changed from rolelock:b:cd634d3932a2eb82;
  // the ledger re-check (30 Nov 2026, verifier r2 v13/v14) added the reach (roles, and each open policy marked own-row
  // or any-row) to the sink part, so it changed again from rolelock:b:07f0f414d31f82f8. What H1-14 guards is unchanged:
  // the root project hashes only the rule's own parts, with no `project:` part.
  const r = await scanObj(proj(""));
  const expected = findingId("b", "b-self-promotion", { object: "public.profiles.role", field: "direct:update", sink: "0|roles:authenticated|via:own:own" });
  assert.equal(expected, "rolelock:b:5a8c5ed3cd64dda6"); // was rolecall:b:5e315f76bcf69b52 before the rename (the hash input starts "rolelock/1")
  assert.ok(r.findings.some((f) => f.id === expected), JSON.stringify(r.findings.map((f) => f.id)));
});

// ---------------------------------------------------------------------------------------------------------------
// H1-15: [remotes.<name>] blocks in config.toml

const HARMLESS = `Deno.serve(() => new Response("moved"));\n`;
const remBase = { "supabase/functions/_shared/admin.ts": ADMIN_SHARED, "supabase/functions/orders/index.ts": HARMLESS, "supabase/functions/orders/handler.ts": DEL };

test("H1-15: a remote-only entrypoint that differs from the base is not CLEAR", async () => {
  notClear(await both({ ...remBase, "supabase/config.toml": `project_id = "localdev"\n\n[remotes.production]\nproject_id = "abcdefghijklmnopqrst"\n\n[remotes.production.functions.orders]\nentrypoint = "./functions/orders/handler.ts"\n` }));
});

test("H1-15: a remote seed sql_paths is custom-sql-paths, like the top level", async () => {
  const r = await both({ "supabase/migrations/20240101000000_init.sql": "create table public.notes (id int primary key);\n", "supabase/seeds/staging.sql": "select 1;\n", "supabase/config.toml": `project_id = "localdev"\n\n[remotes.staging]\nproject_id = "abcdefghijklmnopqrst"\n\n[remotes.staging.db.seed]\nsql_paths = ["./seeds/staging.sql"]\n` });
  assert.ok(causes(r).includes("custom-sql-paths"), JSON.stringify(sum(r)));
});

test("H1-15: a remote verify_jwt = false wins over the base", async () => {
  const pub = `import { createClient } from "npm:@supabase/supabase-js@2";\nconst admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);\nDeno.serve(async (req) => { const { id } = await req.json(); await admin.from("orders").delete().eq("id", id); return new Response("ok"); });\n`;
  const base = await both({ ...ORDERS, "supabase/functions/orders/index.ts": pub, "supabase/config.toml": `project_id = "localdev"\n` });
  const rem = await both({ ...ORDERS, "supabase/functions/orders/index.ts": pub, "supabase/config.toml": `project_id = "localdev"\n\n[remotes.production]\nproject_id = "abcdefghijklmnopqrst"\n\n[remotes.production.functions.orders]\nverify_jwt = false\n` });
  assert.equal(rem.projects[0].functions[0].verifyJwt, false);
  assert.equal(base.projects[0].functions[0].verifyJwt, true);
});

test("H1-15: a remotes value that isn't a table is config-unreadable; a remote with only project_id stays quiet", async () => {
  const bad = await both({ ...ORDERS, "supabase/config.toml": `remotes = "production"\n` });
  assert.ok(causes(bad).includes("config-unreadable"), JSON.stringify(sum(bad)));
  isClear(await both({ ...ORDERS, "supabase/config.toml": `project_id = "localdev"\n\n[remotes.production]\nproject_id = "abcdefghijklmnopqrst"\n` }), "plain remote");
});

test("H1-15 control: the same entrypoint at the top level is a finding", async () => {
  cFinding(await both({ ...remBase, "supabase/config.toml": `project_id = "localdev"\n\n[functions.orders]\nentrypoint = "./functions/orders/handler.ts"\n` }));
});

// ---------------------------------------------------------------------------------------------------------------
// H1-16: a Deno workspace member imported by its package name

const WS_ORDERS = ADMIN_SHARED + `export async function deleteOrder(id: string) { await admin.from("orders").delete().eq("id", id); }\n`;
const fnBare = (spec) => `import { deleteOrder } from "${spec}";\nDeno.serve(async (req) => {\n  const { orderId } = await req.json();\n  await deleteOrder(orderId);\n  return new Response("ok");\n});\n`;
const wsCommon = { "supabase/config.toml": 'project_id = "x"\n', "supabase/functions/_shared/orders.ts": WS_ORDERS };

test("H1-16: a workspace member imported by its bare name is followed or marked partly read (not CLEAR)", async () => {
  notClear(await both({ ...wsCommon, "supabase/functions/deno.json": '{ "workspace": ["./_shared", "./del"] }\n', "supabase/functions/_shared/deno.json": '{ "name": "@acme/shared", "version": "0.1.0", "exports": "./orders.ts" }\n', "supabase/functions/del/deno.json": '{ "name": "@acme/del", "version": "0.1.0", "exports": "./index.ts" }\n', "supabase/functions/del/index.ts": fnBare("@acme/shared") }));
});

test("H1-16: a package.json workspace: dependency named in an import is not CLEAR", async () => {
  notClear(await both({ ...wsCommon, "supabase/functions/package.json": '{ "name": "fns", "dependencies": { "@acme/shared": "workspace:*" } }\n', "supabase/functions/_shared/package.json": '{ "name": "@acme/shared", "main": "./orders.ts" }\n', "supabase/functions/del/index.ts": fnBare("@acme/shared") }));
});

test("H1-16 control: the relative import is a finding; an ordinary npm package stays as before", async () => {
  cFinding(await both({ ...wsCommon, "supabase/functions/del/index.ts": fnBare("../_shared/orders.ts") }));
  isClear(await both({ "supabase/config.toml": 'project_id = "x"\n', "supabase/functions/hello/deno.json": '{ "name": "@acme/hello", "exports": "./index.ts" }\n', "supabase/functions/hello/index.ts": 'import { z } from "zod";\nDeno.serve(() => new Response(String(z)));\n' }), "named function, npm import");
});

// ---------------------------------------------------------------------------------------------------------------
// H1-17: a function folder with no index file

test("H1-17: a tests/ folder of *-test.ts files next to a clean function stays CLEAR", async () => {
  isClear(await both({ "supabase/config.toml": 'project_id = "x"\n', "supabase/functions/hello/index.ts": 'Deno.serve(() => new Response("hi"));\n', "supabase/functions/tests/hello-test.ts": 'import { assert } from "jsr:@std/assert@1";\nDeno.test("hello", () => assert(true));\n' }));
});

test("H1-17: a utils/ folder imported by a function's entry stays CLEAR", async () => {
  isClear(await both({ "supabase/config.toml": 'project_id = "x"\n', "supabase/functions/hello/index.ts": 'import { corsHeaders } from "../utils/cors.ts";\nDeno.serve(() => new Response("hi", { headers: corsHeaders }));\n', "supabase/functions/utils/cors.ts": 'export const corsHeaders = { "Access-Control-Allow-Origin": "*" };\n' }));
});

test("H1-17: a folder with no index file that nothing imports is NOT CHECKED with its own cause, not 'uses a secret key'", async () => {
  const r = await both({ "supabase/config.toml": 'project_id = "x"\n', "supabase/functions/hello/index.ts": 'Deno.serve(() => new Response("hi"));\n', "supabase/functions/payments/main.ts": 'Deno.serve(() => new Response("hi"));\n' });
  assert.equal(r.verdict, "NOT CHECKED");
  assert.ok(causes(r).includes("function-folder-without-entry"), JSON.stringify(sum(r)));
  assert.ok(!causes(r).includes("edge-function-partial"), JSON.stringify(sum(r)));
});

test("H1-17: one imported helper doesn't hide an unimported main.ts in the same folder", async () => {
  const r = await both({ "supabase/config.toml": 'project_id = "x"\n', "supabase/functions/hello/index.ts": 'import { corsHeaders } from "../utils/cors.ts";\nDeno.serve(() => new Response("hi", { headers: corsHeaders }));\n', "supabase/functions/utils/cors.ts": 'export const corsHeaders = { "Access-Control-Allow-Origin": "*" };\n', "supabase/functions/utils/main.ts": DEL.replace("../_shared/admin.ts", "./admin.ts"), "supabase/functions/utils/admin.ts": ADMIN_SHARED });
  assert.equal(r.verdict, "NOT CHECKED", JSON.stringify(sum(r)));
  assert.ok(causes(r).includes("function-folder-without-entry"), JSON.stringify(sum(r)));
});

test("H1-16: a workspace member outside supabase/ imported by name gives the same not-CLEAR result on disk and in memory", async () => {
  notClear(await both({ "deno.json": '{ "workspace": ["./packages/shared", "./supabase/functions/del"] }\n', "packages/shared/deno.json": '{ "name": "@acme/shared", "version": "0.1.0", "exports": "./mod.ts" }\n', "packages/shared/mod.ts": WS_ORDERS, "supabase/config.toml": 'project_id = "x"\n', "supabase/functions/del/index.ts": fnBare("@acme/shared") }));
});

// ---------------------------------------------------------------------------------------------------------------
// Model-level checks pinned with the fixes

test("H1-1 model: a per-schema default revoke from PUBLIC keeps PUBLIC's EXECUTE on new functions", () => {
  const m = createModel();
  applyParsedFile(m, parseSqlFile("supabase/migrations/1_x.sql", `alter default privileges in schema public revoke execute on functions from public;\ncreate function public.f() returns int language sql as $$ select 1 $$;\n`));
  const f = [...m.functions.values()][0];
  assert.ok(f.execute.has("public"), JSON.stringify([...f.execute.keys()]));
});
