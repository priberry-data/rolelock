// Regression tests for "Hunt round 2, 29 Nov 2026" (products/rolelock/docs/SECURITY-REVIEW.md, items H2-1 to H2-18).
// Every scan case runs twice, in memory (scan) and from disk (scanDir), and the two must agree. A PROBLEM case is a
// shape that came back CLEAR (or wrongly NOT CHECKED) before the fix; each has a CONTROL or baseline next to it that
// must keep its old result. All data is fake: made-up schemas, example.invalid, no real-looking keys.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { scanObj, tmpDir, writeTree, oldVerdict, limitsOf } from "./helpers.mjs";
import { scanDir } from "../src/io/index.mjs";
import { parseIgnore } from "../src/io/ignore.mjs";
import { stripJsonc } from "../src/core/config.mjs";
import { render } from "../src/io/output.mjs";
import { prLike, plan, prBaseRef, main } from "../scripts/action-run.mjs";

const disk = (tree, opts = {}) => scanDir(writeTree(tmpDir("rolelock-h2-"), tree), opts);
const sum = (r) => ({ verdict: r.verdict, findings: r.findings.map((f) => `${f.check}:${f.shape}@${f.where}`).sort(), nc: r.notChecked.map((n) => `${n.cause}${n.file ? "@" + n.file : ""}${n.detail ? "[" + n.detail + "]" : ""}`).sort() });
// An ignore file: passed in memory, written next to the project on disk.
async function bothIgnoring(tree, ignoreText) {
  return both({ ...tree, ".launch-blockers-ignore": ignoreText }, { ignore: parseIgnore(ignoreText) });
}
async function both(tree, opts = {}) {
  const m = await scanObj(tree, opts);
  const d = await disk(tree, opts);
  assert.deepEqual(sum(m), sum(d), "scan() and scanDir() disagree");
  assert.deepEqual(m.findings.map((f) => f.id).sort(), d.findings.map((f) => f.id).sort());
  return m;
}
const causes = (r) => limitsOf(r).map((n) => n.cause);
const details = (r) => limitsOf(r).map((n) => `${n.cause}[${n.detail ?? ""}]`);
const shapes = (r) => r.findings.map((f) => f.shape);
const notClear = (r, label) => assert.notEqual(oldVerdict(r), "CLEAR", `${label ?? ""} ${JSON.stringify(sum(r))}`);
const isClear = (r, label) => assert.equal(oldVerdict(r), "CLEAR", `${label ?? ""} ${JSON.stringify(sum(r))}`);
const hasFindings = (r, label) => assert.equal(r.verdict, "FINDINGS", `${label ?? ""} ${JSON.stringify(sum(r))}`);

// ---------------------------------------------------------------------------------------------------------------
// SQL fixtures (Check B)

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
const PINNED_OWN = `create policy own_update on public.profiles for update to authenticated using (id = auth.uid())
  with check (id = auth.uid() and role = (select p.role from public.profiles p where p.id = auth.uid()));\n`;
const OPEN_OWN = `create policy own_update on public.profiles for update to authenticated using (id = auth.uid());\n`;
const LOCK = `revoke insert, update on public.profiles from authenticated, anon;\n`;
const guardExempt = (cond) => `create function public.protect_role() returns trigger language plpgsql as $$ begin
  if new.role is distinct from old.role and not (${cond}) then raise exception 'not allowed'; end if; return new; end $$;
create trigger protect_role before insert or update on public.profiles for each row execute function public.protect_role();\n`;
const roleFinding = (r) => assert.ok(r.findings.some((f) => f.check === "b" && f.column?.column === "role"), JSON.stringify(sum(r)));

// ---------------------------------------------------------------------------------------------------------------
// H2-1: a role read from the caller-set user_metadata claim is not an admin check

test("H2-1: baseline, a role pinned to its old value is CLEAR", async () => {
  isClear(await both({ [M(1)]: BASE + PINNED_OWN }));
});
test("H2-1: an admin policy on auth.jwt() -> 'user_metadata' ->> 'role' is a finding", async () => {
  const r = await both({ [M(1)]: BASE + PINNED_OWN + `create policy admins_update on public.profiles for update to authenticated using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');\n` });
  hasFindings(r);
  roleFinding(r);
});
test("H2-1: a guard that exempts a user_metadata admin is no guard", async () => {
  const r = await both({ [M(1)]: BASE + OPEN_OWN + guardExempt(`coalesce(auth.jwt() -> 'user_metadata' ->> 'role', '') = 'admin'`) });
  hasFindings(r);
  roleFinding(r);
});
test("H2-1: CONTROL, an app_metadata admin policy is still an admin check", async () => {
  isClear(await both({ [M(1)]: BASE + PINNED_OWN + `create policy admins_update on public.profiles for update to authenticated using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');\n` }));
});

// ---------------------------------------------------------------------------------------------------------------
// H2-2: an owner-rights trigger on a table users write copies NEW.<col> into a privileged column

const ONBOARDING = `create table public.onboarding_answers (user_id uuid primary key references auth.users on delete cascade,
  account_kind text not null, company text);
alter table public.onboarding_answers enable row level security;
create policy own_answers on public.onboarding_answers for all to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());\n`;
const onboardTrig = (stmt) => `create function public.apply_onboarding() returns trigger language plpgsql security definer set search_path = public as $$ begin
  ${stmt} return new; end $$;
create trigger apply_onboarding after insert or update on public.onboarding_answers for each row execute function public.apply_onboarding();\n`;

test("H2-2: baselines, a locked table and a trigger copying a harmless column are CLEAR", async () => {
  isClear(await both({ [M(1)]: BASE + LOCK + ONBOARDING }));
  isClear(await both({ [M(1)]: BASE + LOCK + ONBOARDING + onboardTrig(`update public.profiles set display_name = new.company where id = new.user_id;`) }));
});
test("H2-2: a definer trigger copying NEW.account_kind into profiles.role is a finding", async () => {
  const r = await both({ [M(1)]: BASE + LOCK + ONBOARDING + onboardTrig(`update public.profiles set role = new.account_kind where id = new.user_id;`) });
  hasFindings(r);
  const f = r.findings.find((x) => x.column?.column === "role");
  assert.ok(f, JSON.stringify(sum(r)));
  assert.equal(f.writePath?.kind, "definer-trigger");
});
test("H2-2: a definer trigger turning a user's join request into a membership is a finding", async () => {
  const orgs = `create table public.orgs (id uuid primary key default gen_random_uuid(), name text);
create table public.org_members (org_id uuid references public.orgs, user_id uuid references auth.users, primary key (org_id, user_id));
alter table public.orgs enable row level security; alter table public.org_members enable row level security;
revoke insert, update on public.org_members from authenticated, anon;
create policy members_read_org on public.orgs for select to authenticated using (exists (select 1 from public.org_members m where m.org_id = orgs.id and m.user_id = auth.uid()));
create policy members_read_members on public.org_members for select to authenticated using (user_id = auth.uid());
create table public.join_requests (id uuid primary key default gen_random_uuid(), user_id uuid not null default auth.uid(), target uuid not null);
alter table public.join_requests enable row level security;
create policy own_requests on public.join_requests for insert to authenticated with check (user_id = auth.uid());\n`;
  notClear(await both({ [M(1)]: orgs + `create function public.accept_request() returns trigger language plpgsql security definer set search_path = public as $$ begin
  insert into public.org_members (org_id, user_id) values (new.target, new.user_id); return new; end $$;
create trigger accept_request after insert on public.join_requests for each row execute function public.accept_request();\n` }));
});
test("H2-2: CONTROL, the same copy in an owner-rights RPC is still a finding", async () => {
  hasFindings(await both({ [M(1)]: BASE + LOCK + `create function public.apply_onboarding(p_kind text) returns void language plpgsql security definer set search_path = public as $$ begin
  update public.profiles set role = p_kind where id = auth.uid(); end $$;\n` }));
});

// ---------------------------------------------------------------------------------------------------------------
// H2-3: current_user inside an owner-rights trigger, and session_user anywhere, are not the API role

const guardFires = (cond, sec = "") => `create function public.protect_role() returns trigger language plpgsql ${sec} as $$ begin
  if new.role is distinct from old.role and ${cond} then raise exception 'role is read-only'; end if; return new; end $$;
create trigger protect_role before insert or update on public.profiles for each row execute function public.protect_role();\n`;
const DEF = "security definer set search_path = public";

test("H2-3: baseline, an invoker guard on current_user is CLEAR", async () => {
  isClear(await both({ [M(1)]: BASE + OPEN_OWN + guardFires(`current_user not in ('postgres', 'service_role', 'supabase_admin')`) }));
});
test("H2-3: the same guard in an owner-rights function never fires", async () => {
  hasFindings(await both({ [M(1)]: BASE + OPEN_OWN + guardFires(`current_user not in ('postgres', 'service_role', 'supabase_admin')`, DEF) }));
  hasFindings(await both({ [M(1)]: BASE + OPEN_OWN + guardFires(`current_user = 'authenticated'`, DEF) }));
});
test("H2-3: a guard on session_user is not a guard", async () => {
  hasFindings(await both({ [M(1)]: BASE + OPEN_OWN + guardFires(`session_user = 'authenticated'`) }));
});

// ---------------------------------------------------------------------------------------------------------------
// H2-4: helpers are trusted by what their bodies do, not by their names

const IS_STAFF = `create or replace function public.is_staff() returns boolean language sql stable as $$
  select coalesce((auth.jwt() -> 'user_metadata' ->> 'is_staff')::boolean, false) $$;\n`;

test("H2-4: a staff policy through an is_staff() helper that reads user_metadata is a finding", async () => {
  hasFindings(await both({ [M(1)]: BASE + PINNED_OWN + IS_STAFF + `create policy staff_update on public.profiles for update to authenticated using (public.is_staff());\n` }));
});
test("H2-4: a guard exempting is_staff() (user_metadata) is no guard", async () => {
  hasFindings(await both({ [M(1)]: BASE + OPEN_OWN + IS_STAFF + guardExempt(`public.is_staff()`) }));
});
test("H2-4: an is_admin() that is true for every signed-in user is not an admin check", async () => {
  const base2 = BASE.replace(/create function public\.is_admin\(\)[\s\S]*?\$\$;\n/, "").replace("using (public.is_admin())", "using (exists (select 1 from public.profiles p where p.id = auth.uid() and p.role = 'admin'))");
  const anyUser = `create or replace function public.is_admin() returns boolean language sql stable as $$ select auth.uid() is not null $$;\n`;
  hasFindings(await both({ [M(1)]: base2 + OPEN_OWN + anyUser + guardExempt(`public.is_admin()`) }));
});
test("H2-4: CONTROL, a guard exempting a real is_admin() (role from the caller's row) stays CLEAR", async () => {
  isClear(await both({ [M(1)]: BASE + OPEN_OWN + guardExempt(`public.is_admin()`) }));
});
test("H2-4: a helper missing from the files is not trusted", async () => {
  hasFindings(await both({ [M(1)]: BASE + OPEN_OWN + guardExempt(`public.is_superuser()`) }));
});

// ---------------------------------------------------------------------------------------------------------------
// H2-5: WITH CHECK (col IN (SELECT ...)) pins the column only to what the subquery can return

const APP_ROLES = `create table public.app_roles (name text primary key, label text not null);
alter table public.app_roles enable row level security;
create policy app_roles_readable on public.app_roles for select to authenticated using (true);
insert into public.app_roles (name, label) values ('user', 'User'), ('admin', 'Admin');\n`;
const updWith = (wc) => `create policy own_update on public.profiles for update to authenticated using (id = auth.uid())${wc ? ` with check (${wc})` : ""};\n`;
const PLANS = `create table public.plans (id text primary key, name text not null, price_cents int not null default 0);
alter table public.plans enable row level security;
create policy plans_readable on public.plans for select using (true);
create table public.profiles (id uuid primary key references auth.users on delete cascade, display_name text,
  plan_id text not null default 'free' references public.plans(id));
alter table public.profiles enable row level security;
create policy own_read on public.profiles for select to authenticated using (id = auth.uid());
create table public.pro_reports (id uuid primary key default gen_random_uuid(), body text);
alter table public.pro_reports enable row level security;
create policy pro_read on public.pro_reports for select to authenticated
  using (exists (select 1 from public.profiles p where p.id = auth.uid() and p.plan_id = 'pro'));\n`;

test("H2-5: role IN (select name from a readable roles table) is a finding", async () => {
  hasFindings(await both({ [M(1)]: BASE + APP_ROLES + updWith(`role in (select name from public.app_roles)`) }));
});
test("H2-5: plan_id IN (select id from plans) is a finding", async () => {
  hasFindings(await both({ [M(1)]: PLANS + updWith(`plan_id in (select id from public.plans)`) }));
});
test("H2-5: baselines, a plan pinned to the caller's old value and an IN-subquery with a literal pin stay CLEAR", async () => {
  isClear(await both({ [M(1)]: PLANS + updWith(`plan_id = (select p.plan_id from public.profiles p where p.id = auth.uid())`) }));
  isClear(await both({ [M(1)]: BASE + APP_ROLES + updWith(`role in (select name from public.app_roles where name = 'user')`) }));
  isClear(await both({ [M(1)]: BASE + updWith(`role in (select p.role from public.profiles p where p.id = auth.uid())`) }));
});

// ---------------------------------------------------------------------------------------------------------------
// H2-6: ALTER FUNCTION ... RESET search_path / SET search_path TO DEFAULT / RESET ALL

const setMyRole = (sp) => `create or replace function public.set_my_role(p_role text) returns void language plpgsql security definer ${sp} as $$ begin
  update profiles set role = p_role where id = auth.uid(); end $$;\n`;
const LOCK_UPD = `revoke update on public.profiles from authenticated, anon;\n`;

test("H2-6: baseline, an empty search_path leaves the unqualified table unresolved", async () => {
  isClear(await both({ [M(1)]: BASE + LOCK_UPD + setMyRole(`set search_path = ''`) }));
});
for (const alter of ["reset search_path", "set search_path to default", "reset all"]) {
  test(`H2-6: a later ALTER FUNCTION ... ${alter} brings public back`, async () => {
    hasFindings(await both({ [M(1)]: BASE + LOCK_UPD + setMyRole(`set search_path = ''`), [M(2)]: `alter function public.set_my_role(text) ${alter};\n` }));
  });
}
test("H2-6: CONTROL, a later SET search_path = public is a finding as before", async () => {
  hasFindings(await both({ [M(1)]: BASE + LOCK_UPD + setMyRole(`set search_path = ''`), [M(2)]: `alter function public.set_my_role(text) set search_path = public;\n` }));
});

// ---------------------------------------------------------------------------------------------------------------
// Edge function fixtures (Check C)

const SB = 'import { createClient } from "npm:@supabase/supabase-js@2";';
const ADM = 'const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);';
const ORDERS = { "supabase/migrations/20240101000000_init.sql": "create table public.orders (id uuid primary key, user_id uuid, total int);\nalter table public.orders enable row level security;\n" };
const fnProj = (name, code, extra = {}) => ({ ...ORDERS, "supabase/config.toml": `[functions.${name}]\nverify_jwt = false\n`, [`supabase/functions/${name}/index.ts`]: code, ...extra });
const wrap = (body, head = "") => `${SB}\n${head}\n${ADM}\nDeno.serve(async (req) => {\n  ${body}\n  return new Response("ok");\n});\n`;
const USER_AUTH = `const authHeader = req.headers.get("Authorization");
  if (!authHeader) return new Response("no", { status: 401 });
  const userClient = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, { global: { headers: { Authorization: authHeader } } });
  const { data: { user }, error: uerr } = await userClient.auth.getUser();
  if (uerr || !user) return new Response("no", { status: 401 });`;
const C = (r) => r.findings.filter((f) => f.check === "c");

// ---------------------------------------------------------------------------------------------------------------
// H2-7: a client that arrives through a handler wrapper or Hono's context store

test("H2-7: a handler wrapper that passes the secret client is followed", async () => {
  const r = await both(fnProj("f", `${SB}\n${ADM}\nconst withAdmin = (handler: (req: Request, db: any) => Promise<Response>) => (req: Request) => handler(req, admin);\nDeno.serve(withAdmin(async (req, db) => {\n  const { id } = await req.json();\n  await db.from("orders").delete().eq("id", id);\n  return new Response("ok");\n}));\n`));
  hasFindings(r);
  assert.equal(C(r).length, 1);
});
test("H2-7: a shared wrapper handing over { supabase: admin } is followed", async () => {
  hasFindings(await both(fnProj("f", `import { withCtx } from "../_shared/ctx.ts";\nDeno.serve(withCtx(async (req, { supabase }) => {\n  const { id } = await req.json();\n  await supabase.from("orders").delete().eq("id", id);\n  return new Response("ok");\n}));\n`, { "supabase/functions/_shared/ctx.ts": `${SB}\n${ADM}\nexport const withCtx = (handler: (req: Request, ctx: { supabase: any }) => Promise<Response>) => async (req: Request) => handler(req, { supabase: admin });\n` })));
});
const HONO_SET = `app.use("*", async (c, next) => { c.set("db", createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!)); await next(); });`;
test("H2-7: Hono c.get('db') and c.var.db resolve to what c.set stored", async () => {
  hasFindings(await both(fnProj("f", `import { Hono } from "jsr:@hono/hono";\n${SB}\nconst app = new Hono();\n${HONO_SET}\napp.post("/f", async (c) => { const { id } = await c.req.json(); await c.get("db").from("orders").delete().eq("id", id); return c.text("ok"); });\nDeno.serve(app.fetch);\n`)));
  hasFindings(await both(fnProj("f", `import { Hono } from "jsr:@hono/hono";\n${SB}\nconst app = new Hono();\n${HONO_SET}\napp.post("/f", async (c) => { const { id } = await c.req.json(); const db = c.var.db; await db.from("orders").delete().eq("id", id); return c.text("ok"); });\nDeno.serve(app.fetch);\n`)));
});
test("H2-7: a callback helper or factory closure client is a reading limit, never CLEAR", async () => {
  const cb = await both(fnProj("f", `${SB}\n${ADM}\nasync function withDb<T>(f: (db: any) => Promise<T>) { return await f(admin); }\nDeno.serve(async (req) => { const { id } = await req.json(); await withDb(async (db) => { await db.from("orders").delete().eq("id", id); }); return new Response("ok"); });\n`));
  notClear(cb);
  const fc = await both(fnProj("f", `${SB}\n${ADM}\nfunction makeRepo(db: any) { return { remove: (id: string) => db.from("orders").delete().eq("id", id) }; }\nconst repo = makeRepo(admin);\nDeno.serve(async (req) => { const { id } = await req.json(); await repo.remove(id); return new Response("ok"); });\n`));
  notClear(fc);
});
test("H2-7: Check B's edge-secret-write is no longer hidden by a wrapper", async () => {
  const B_SQL = { "supabase/migrations/20240101000001_p.sql": `create table public.profiles (id uuid primary key, full_name text, role text not null default 'user');\nalter table public.profiles enable row level security;\ncreate policy "read own" on public.profiles for select to authenticated using (id = auth.uid());\ncreate policy "admins read orders" on public.orders for select to authenticated using (exists (select 1 from public.profiles p where p.id = auth.uid() and p.role = 'admin'));\n` };
  const r = await both(fnProj("f", `${SB}\n${ADM}\nconst withAdmin = (h: (req: Request, db: any) => Promise<Response>) => (req: Request) => h(req, admin);\nDeno.serve(withAdmin(async (req, db) => {\n  ${USER_AUTH}\n  const { role } = await req.json();\n  await db.from("profiles").update({ role }).eq("id", user.id);\n  return new Response("ok");\n}));\n`, B_SQL));
  assert.ok(r.findings.some((f) => f.check === "b" && f.shape === "edge-secret-write"), JSON.stringify(sum(r)));
});
test("H2-7: CONTROL, a helper bound to admin by its call site is a finding as before", async () => {
  hasFindings(await both(fnProj("f", `${SB}\n${ADM}\nasync function remove(db: any, id: string) { await db.from("orders").delete().eq("id", id); }\nDeno.serve(async (req) => { const { id } = await req.json(); await remove(admin, id); return new Response("ok"); });\n`)));
});

// ---------------------------------------------------------------------------------------------------------------
// H2-8: a record picked out of a list by a request value

test("H2-8: users.find / filter / a for-if loop on a request value pick the caller's target", async () => {
  for (const body of [
    `const { email } = await req.json();\n  const { data: { users } } = await admin.auth.admin.listUsers();\n  const target = users.find((u) => u.email === email);\n  if (!target) return new Response("not found", { status: 404 });\n  await admin.auth.admin.deleteUser(target.id);`,
    `const { email } = await req.json();\n  const { data } = await admin.auth.admin.listUsers();\n  const [target] = data.users.filter((u) => u.email === email);\n  await admin.auth.admin.deleteUser(target.id);`,
    `const { email } = await req.json();\n  const { data: { users } } = await admin.auth.admin.listUsers();\n  let target: any = null;\n  for (const u of users) { if (u.email === email) target = u; }\n  if (!target) return new Response("nf", { status: 404 });\n  await admin.auth.admin.deleteUser(target.id);`,
    `const { email } = await req.json();\n  const { data: rows } = await admin.from("profiles").select("id, email");\n  const row = rows!.find((r) => r.email === email);\n  await admin.from("orders").delete().eq("user_id", row!.id);`,
  ]) hasFindings(await both(fnProj("f", wrap(body))), body.slice(0, 80));
});
test("H2-8: CONTROL, a pick by the verified caller's own id stays CLEAR", async () => {
  isClear(await both(fnProj("f", wrap(`${USER_AUTH}\n  const { data: rows } = await admin.from("orders").select("id, user_id");\n  const mine = rows!.find((r) => r.user_id === user.id);\n  if (!mine) return new Response("nf", { status: 404 });\n  await admin.from("orders").delete().eq("id", mine.id);`))));
});

// ---------------------------------------------------------------------------------------------------------------
// H2-9: an ownership lookup proves ownership only by equality on one row

const TIE_TAIL = `await admin.from("orders").delete().in("id", ids);`;
const lookup = (q, test) => `${USER_AUTH}\n  const { ids } = await req.json();\n  const { data: owned } = await admin.from("orders").select("id, user_id")${q};\n  ${test}\n  ${TIE_TAIL}`;
test("H2-9: .in(ids) lookups, data[0] checks and .neq() don't prove the caller owns every id", async () => {
  for (const [q, t] of [
    [`.in("id", ids).eq("user_id", user.id)`, `if (!owned || owned.length === 0) return new Response("forbidden", { status: 403 });`],
    [`.in("id", ids)`, `if (!owned?.length || owned[0].user_id !== user.id) return new Response("forbidden", { status: 403 });`],
    [`.in("id", ids).eq("user_id", user.id).limit(1)`, `if (!owned?.length) return new Response("forbidden", { status: 403 });`],
    [`.neq("id", ids).eq("user_id", user.id).maybeSingle()`, `if (!owned) return new Response("forbidden", { status: 403 });`],
  ]) hasFindings(await both(fnProj("f", wrap(lookup(q, t)))), q);
});
test("H2-9: CONTROL, an equality lookup on the first id doesn't cover a delete of every id (a finding before too)", async () => {
  hasFindings(await both(fnProj("f", wrap(`${USER_AUTH}\n  const { ids } = await req.json();\n  const { data: own } = await admin.from("orders").select("id").eq("id", ids[0]).eq("user_id", user.id).single();\n  if (!own) return new Response("forbidden", { status: 403 });\n  ${TIE_TAIL}`))));
});
test("H2-9: CONTROL, .eq(id).eq(user_id, user.id).single() still proves ownership", async () => {
  isClear(await both(fnProj("f", wrap(`${USER_AUTH}\n  const { id } = await req.json();\n  const { data: own } = await admin.from("orders").select("id").eq("id", id).eq("user_id", user.id).single();\n  if (!own) return new Response("forbidden", { status: 403 });\n  await admin.from("orders").delete().eq("id", id);`))));
});

// ---------------------------------------------------------------------------------------------------------------
// H2-10: the bearer token decoded by something other than atob/JSON.parse, jose.decodeJwt or jwt-decode

const TOK = `const token = req.headers.get("Authorization")!.replace("Bearer ", "");`;
const delSub = (v) => `await admin.from("orders").delete().eq("user_id", ${v});`;
test("H2-10: Buffer, std base64url, djwt decode and jsonwebtoken decode keep the decoded-jwt taint", async () => {
  for (const [body, head] of [
    [`${TOK}\n  const payload = JSON.parse(Buffer.from(token.split(".")[1], "base64").toString());\n  ${delSub("payload.sub")}`, `import { Buffer } from "node:buffer";`],
    [`${TOK}\n  const payload = JSON.parse(new TextDecoder().decode(decodeBase64Url(token.split(".")[1])));\n  ${delSub("payload.sub")}`, `import { decodeBase64Url } from "jsr:@std/encoding@1/base64url";`],
    [`${TOK}\n  const [, payload] = decode(token) as [unknown, { sub: string }, unknown];\n  ${delSub("payload.sub")}`, `import { decode } from "https://deno.land/x/djwt@v3.0.2/mod.ts";`],
    [`${TOK}\n  const payload = jwt.decode(token) as { sub: string };\n  ${delSub("payload.sub")}`, `import jwt from "npm:jsonwebtoken@9";`],
  ]) hasFindings(await both(fnProj("f", wrap(body, head))), head);
});
test("H2-10: CONTROL, verified tokens stay CLEAR (getUser, jose jwtVerify, djwt verify, jsonwebtoken verify)", async () => {
  const KEY = `const key = Deno.env.get("JWT_SECRET")!;`;
  isClear(await both(fnProj("f", wrap(`${TOK}\n  const { data: { user } } = await admin.auth.getUser(token);\n  if (!user) return new Response("no", { status: 401 });\n  ${delSub("user.id")}`))));
  isClear(await both(fnProj("f", wrap(`${TOK}\n  ${KEY}\n  const { payload } = await jwtVerify(token, new TextEncoder().encode(key));\n  ${delSub("payload.sub")}`, `import { jwtVerify } from "npm:jose@5";`))));
  isClear(await both(fnProj("f", wrap(`${TOK}\n  ${KEY}\n  const ck = await crypto.subtle.importKey("raw", new TextEncoder().encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);\n  const payload = await verify(token, ck);\n  ${delSub("payload.sub")}`, `import { verify } from "https://deno.land/x/djwt@v3.0.2/mod.ts";`))));
  isClear(await both(fnProj("f", wrap(`${TOK}\n  ${KEY}\n  const payload = jwt.verify(token, key) as { sub: string };\n  ${delSub("payload.sub")}`, `import jwt from "npm:jsonwebtoken@9";`))));
  isClear(await both(fnProj("f", wrap(`${USER_AUTH}\n  ${delSub("user.id")}`))));
});
test("H2-10: an imported verifier Rolelock doesn't know is a reading limit", async () => {
  const r = await both(fnProj("f", wrap(`${TOK}\n  const payload = await verifyToken(token);\n  ${delSub("payload.sub")}`, `import { verifyToken } from "npm:some-auth-lib@1";`)));
  assert.equal(oldVerdict(r), "NOT CHECKED", JSON.stringify(sum(r)));
  assert.ok(details(r).some((d) => d.includes("token-checked-by-unmodelled-call")), JSON.stringify(sum(r)));
});

// ---------------------------------------------------------------------------------------------------------------
// H2-11: request values kept on `this`

const D = (v) => `await admin.from("orders").delete().eq("id", ${v});`;
test("H2-11: parameter properties, constructor writes, later field writes and object methods carry the value", async () => {
  for (const [body, head] of [
    [`const svc = new OrderService(await req.json());\n  await svc.cancel();`, `class OrderService { constructor(private body: { orderId: string }) {} async cancel() { ${D("this.body.orderId")} } }`],
    [`const { id } = await req.json();\n  await new Job(id).run();`, `class Job { id: string; constructor(id: string) { this.id = id; } async run() { ${D("this.id")} } }`],
    [`const { id } = await req.json();\n  const job = new Job();\n  job.id = id;\n  await job.run();`, `class Job { id = ""; async run() { ${D("this.id")} } }`],
    [`const { id } = await req.json();\n  const task = { id, async go() { ${D("this.id")} } };\n  await task.go();`, ""],
  ]) hasFindings(await both(fnProj("f", wrap(body, head))), body.slice(0, 60));
});
test("H2-11: a `this` Rolelock can't follow is a reading limit, never CLEAR", async () => {
  const plain = await both(fnProj("f", wrap(`const b = await req.json();\n  await wipe.call(b);`, `async function wipe(this: any) { ${D("this.id")} }`)));
  assert.ok(causes(plain).length && details(plain).some((d) => d.includes("this-value-not-followed")), JSON.stringify(sum(plain)));
  const assigned = await both(fnProj("f", wrap(`const b = await req.json();\n  const j = new Job();\n  Object.assign(j, b);\n  await j.run();`, `class Job { async run() { ${D("this.id")} } }`)));
  notClear(assigned);
});
test("H2-11: an instance written in ways Rolelock doesn't track is a reading limit, even with a field initialiser", async () => {
  for (const [body, head] of [
    [`const b = await req.json();\n  await new Job(b).run();`, `class Job { id = ""; constructor(o: any) { Object.assign(this, o); } async run() { ${D("this.id")} } }`],
    [`const b = await req.json();\n  const j = new Job();\n  Object.assign(j, b);\n  await j.run();`, `class Job { id = ""; async run() { ${D("this.id")} } }`],
    [`const b = await req.json();\n  const j = new Job();\n  j.set("id", b.id);\n  await j.run();`, `class Job { id = ""; set(k: string, v: any) { (this as any)[k] = v; } async run() { ${D("this.id")} } }`],
    [`const b = await req.json();\n  const j: any = new Job();\n  const k = "id";\n  j[k] = b.id;\n  await j.run();`, `class Job { id = ""; async run() { ${D("this.id")} } }`],
  ]) {
    const r = await both(fnProj("f", wrap(body, head)));
    notClear(r, head);
    assert.ok(details(r).some((d) => d.includes("this-value-not-followed")), JSON.stringify(sum(r)));
  }
});
test("H2-7/10/11/16: the new reading limits print a fix hint", async () => {
  const r = await both(fnProj("f", wrap(`const b = await req.json();\n  await wipe.call(b);`, `async function wipe(this: any) { ${D("this.id")} }`)));
  assert.match(render(r), /this-value-not-followed[^)]*\): pass the value as an argument/);
});
test("H2-11: CONTROL, the verified caller's id kept on `this` stays CLEAR", async () => {
  const AUTH2 = `const { data: { user } } = await admin.auth.getUser(req.headers.get("Authorization")!.replace("Bearer ", ""));\n  if (!user) return new Response("no", { status: 401 });`;
  isClear(await both(fnProj("f", wrap(`${AUTH2}\n  await new Repo(admin, user.id).wipe();`, `class Repo { constructor(private db: any, private uid: string) {} async wipe() { await this.db.from("orders").delete().eq("user_id", this.uid); } }`))));
  isClear(await both(fnProj("f", wrap(`${AUTH2}\n  const r = { uid: user.id, async wipe() { await admin.from("orders").delete().eq("user_id", this.uid); } };\n  await r.wipe();`))));
});

// ---------------------------------------------------------------------------------------------------------------
// H2-12: an rpc role check must ask about a privileged role

const ROLES_SQL = { "supabase/migrations/20240101000001_roles.sql": `create type public.app_role as enum ('admin', 'moderator', 'user');
create table public.user_roles (id uuid primary key default gen_random_uuid(), user_id uuid not null, role public.app_role not null);
alter table public.user_roles enable row level security;
create policy "read own roles" on public.user_roles for select to authenticated using (user_id = auth.uid());
create or replace function public.has_role(_user_id uuid, _role public.app_role) returns boolean language sql stable security definer set search_path = public as $$ select exists (select 1 from public.user_roles where user_id = _user_id and role = _role) $$;
` };
const rpcCheck = (role) => wrap(`${USER_AUTH}\n  const { data: ok } = await admin.rpc("has_role", { _user_id: user.id, _role: ${role} });\n  if (!ok) return new Response("forbidden", { status: 403 });\n  const { targetUserId } = await req.json();\n  await admin.from("orders").delete().eq("user_id", targetUserId);`);
test("H2-12: has_role(user.id, 'user' | 'member' | a non-literal role) doesn't prove an admin", async () => {
  for (const role of [`"user"`, `"member"`, `Deno.env.get("CHECK_ROLE")`]) {
    const r = await both(fnProj("f", rpcCheck(role), ROLES_SQL));
    hasFindings(r, role);
    assert.ok(C(r)[0].gaps?.some((g) => /role check asks for a role/.test(g)), JSON.stringify(C(r)[0].gaps));
  }
  // Any other argument that isn't a fixed admin-like role: a role under another key, a permission name.
  for (const call of [`admin.rpc("has_role", { uid: user.id, r: "user" })`, `admin.rpc("has_permission", { uid: user.id, perm: "read" })`]) {
    const sql = { ...ROLES_SQL, "supabase/migrations/20240101000002_perm.sql": "create or replace function public.has_permission(uid uuid, perm text) returns boolean language sql stable security definer set search_path = public as $$ select exists (select 1 from public.user_roles where user_id = uid) $$;\n" };
    hasFindings(await both(fnProj("f", wrap(`${USER_AUTH}\n  const { data: ok } = await ${call};\n  if (!ok) return new Response("forbidden", { status: 403 });\n  const { targetUserId } = await req.json();\n  await admin.from("orders").delete().eq("user_id", targetUserId);`), sql)), call);
  }
  // A role the caller picks: a finding as before.
  hasFindings(await both(fnProj("f", rpcCheck(`(await req.clone().json()).role`), ROLES_SQL)));
});
test("H2-12: CONTROL, has_role(user.id, 'admin') still clears", async () => {
  isClear(await both(fnProj("f", rpcCheck(`"admin"`), ROLES_SQL)));
});

// ---------------------------------------------------------------------------------------------------------------
// H2-13 / H2-14: ids change when the write path (B) or the sink (C) changes, so old ignore lines stop matching

const B_INSERT_ONLY = `create table public.profiles (
  id uuid primary key references auth.users(id),
  display_name text,
  role text not null default 'user'
);
alter table public.profiles enable row level security;
create policy "insert own profile" on public.profiles for insert to authenticated with check (auth.uid() = id);
create policy "read own profile" on public.profiles for select to authenticated using (auth.uid() = id);
create function public.is_admin() returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.profiles where id = auth.uid() and role = 'admin');
$$;
create table public.reports (id uuid primary key, body text);
alter table public.reports enable row level security;
create policy "admins read reports" on public.reports for select to authenticated using (public.is_admin());
`;
test("H2-13: an ignore line for an insert-only B finding stops matching once UPDATE opens", async () => {
  const m1 = { "supabase/config.toml": 'project_id = "x"\n', "supabase/migrations/20240101000000_profiles.sql": B_INSERT_ONLY };
  const v1 = await both(m1);
  assert.equal(v1.findings.length, 1);
  const ignore = `${v1.findings[0].id} rows are created at sign-up only, reviewed\n`;
  const still = await bothIgnoring(m1, ignore);
  assert.equal(still.ignored.length, 1);
  const m2 = { ...m1, "supabase/migrations/20240201000000_update.sql": `create policy "update own profile" on public.profiles for update to authenticated using (auth.uid() = id) with check (auth.uid() = id);\n` };
  const v2 = await bothIgnoring(m2, ignore);
  hasFindings(v2);
  assert.equal(v2.ignored.length, 0);
});
test("H2-13: a seed.sql path to the same column is its own finding with its own id", async () => {
  const r = await both({ "supabase/config.toml": 'project_id = "x"\n', "supabase/migrations/20240101000000_profiles.sql": B_INSERT_ONLY, "supabase/seed.sql": `create policy "update own profile" on public.profiles for update to authenticated using (auth.uid() = id) with check (auth.uid() = id);\n` });
  const ids = r.findings.filter((f) => f.column?.column === "role").map((f) => f.id);
  // Migrations: insert only. seed.sql: update and insert. Before, the two merged into the insert-only finding.
  assert.equal(ids.length, 2, JSON.stringify(sum(r)));
  assert.equal(new Set(ids).size, 2);
});
test("H2-14: an ignore line for a C finding on a profile read stops matching when the call becomes deleteUser", async () => {
  const ADMIN_SHARED = `${SB}\nexport ${ADM}\n`;
  const base = { ...ORDERS, "supabase/config.toml": 'project_id = "x"\n', "supabase/functions/_shared/admin.ts": ADMIN_SHARED };
  const v1 = { ...base, "supabase/functions/profile/index.ts": `import { admin } from "../_shared/admin.ts";\nDeno.serve(async (req) => {\n  const { userId } = await req.json();\n  const { data } = await admin.from("public_profiles").select("display_name").eq("id", userId).single();\n  return Response.json(data);\n});\n` };
  const v2 = { ...base, "supabase/functions/profile/index.ts": `import { admin } from "../_shared/admin.ts";\nDeno.serve(async (req) => {\n  const { userId } = await req.json();\n  const { data } = await admin.auth.admin.deleteUser(userId);\n  return Response.json(data);\n});\n` };
  const r1 = await both(v1);
  assert.equal(C(r1).length, 1);
  const ignore = `${C(r1)[0].id} public profile names are meant to be readable, reviewed\n`;
  assert.equal((await bothIgnoring(v1, ignore)).ignored.length, 1);
  const r2 = await bothIgnoring(v2, ignore);
  hasFindings(r2);
  assert.equal(r2.ignored.length, 0);
});

// ---------------------------------------------------------------------------------------------------------------
// H2-15: the Action treats workflow_run from a pull request like a pull request

test("H2-15: prLike and plan() treat workflow_run like a pull request unless its inner event is trusted", () => {
  assert.equal(prLike("workflow_run", { workflow_run: { event: "pull_request" } }), true);
  assert.equal(prLike("workflow_run", { workflow_run: { event: "pull_request_target" } }), true);
  assert.equal(prLike("workflow_run", {}), true);
  assert.equal(prLike("workflow_run", null), true);
  assert.equal(prLike("workflow_run", { workflow_run: { event: "push" } }), false);
  assert.equal(prLike("workflow_run", { workflow_run: { event: "schedule" } }), false);
  assert.equal(prLike("push", {}), false);
  assert.equal(prLike("pull_request", {}), true);
  assert.equal(plan({ eventName: "workflow_run", visibility: "private", publicDetails: false, sarif: "auto", event: { workflow_run: { event: "pull_request" } } }).isPr, true);
  assert.equal(plan({ eventName: "workflow_run", visibility: "private", publicDetails: false, sarif: "auto", event: { workflow_run: { event: "push" } } }).isPr, false);
});
test("H2-15: prBaseRef reads a workflow_run's base only from exactly one pull request", () => {
  assert.equal(prBaseRef({ workflow_run: { pull_requests: [{ base: { ref: "main" } }] } }, {}), "main");
  assert.equal(prBaseRef({ workflow_run: { pull_requests: [] } }, {}), null);
  assert.equal(prBaseRef({ workflow_run: { pull_requests: [{ base: { ref: "main" } }, { base: { ref: "dev" } }] } }, {}), null);
});
test("H2-15: a workflow_run of a pull request never applies the pull request's own ignore file", async () => {
  const ws = writeTree(tmpDir("rolelock-h2-wr-"), { ...ORDERS, "supabase/config.toml": "", "supabase/functions/_shared/admin.ts": `${SB}\nexport ${ADM}\n`, "supabase/functions/f/index.ts": `import { admin } from "../_shared/admin.ts";\nDeno.serve(async (req) => { const { id } = await req.json(); await admin.from("orders").delete().eq("id", id); return new Response("ok"); });\n` });
  const first = await scanDir(ws);
  assert.equal(first.findings.length, 1);
  fs.writeFileSync(path.join(ws, ".launch-blockers-ignore"), `${first.findings[0].id}  added by the pull request author\n`);
  const temp = tmpDir("rolelock-h2-wr-tmp-");
  const files = { GITHUB_OUTPUT: path.join(temp, "out.txt"), GITHUB_STEP_SUMMARY: path.join(temp, "summary.md"), GITHUB_EVENT_PATH: path.join(temp, "event.json") };
  fs.writeFileSync(files.GITHUB_EVENT_PATH, JSON.stringify({ repository: { visibility: "private" }, workflow_run: { event: "pull_request", pull_requests: [] } }));
  let text = "";
  await main({ GITHUB_WORKSPACE: ws, RUNNER_TEMP: temp, GITHUB_EVENT_NAME: "workflow_run", ROLELOCK_PATH: ".", ...files }, { write: (x) => void (text += x) });
  const json = JSON.parse(fs.readFileSync(path.join(temp, "rolelock.json"), "utf8"));
  assert.equal(json.verdict, "FINDINGS");
  assert.equal(json.ignored.length, 0);
  assert.ok(text.includes("Proposed suppressions"), text);
});

// ---------------------------------------------------------------------------------------------------------------
// H2-16: a JSON module import is data, not code

const SAFE = `${SB}\nconst anon = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!);\nDeno.serve(async (req) => {\n  const { orderId } = await req.json();\n  const { data } = await anon.from("orders").select("*").eq("id", orderId).single();\n  return Response.json(data);\n});\n`;
const CFG = { ...ORDERS, "supabase/config.toml": 'project_id = "x"\n' };
test("H2-16: import countries from './countries.json' with { type: 'json' } keeps a clean function CLEAR", async () => {
  const fn = `import countries from "./countries.json" with { type: "json" };\n` + SAFE.replace("Response.json(data)", "Response.json({ data, countries })");
  isClear(await both({ ...CFG, "supabase/functions/get-order/index.ts": fn, "supabase/functions/get-order/countries.json": '{ "in": "India", "fr": "France" }\n' }));
});
test("H2-16: a JSON module that doesn't parse is a reading limit", async () => {
  const fn = `import countries from "./countries.json" with { type: "json" };\n` + SAFE.replace("Response.json(data)", "Response.json({ data, countries })");
  const r = await both({ ...CFG, "supabase/functions/get-order/index.ts": fn, "supabase/functions/get-order/countries.json": '{ "in": "India", \n' });
  notClear(r);
  assert.ok(details(r).some((d) => d.includes("json-module-unparsed")), JSON.stringify(sum(r)));
});

// ---------------------------------------------------------------------------------------------------------------
// H2-17: JSONC comments after a trailing comma

test("H2-17: stripJsonc drops comments before dropping trailing commas, and leaves strings alone", () => {
  assert.deepEqual(JSON.parse(stripJsonc(`{\n  "a": 1, // c\n}\n`)), { a: 1 });
  assert.deepEqual(JSON.parse(stripJsonc(`[1, /* c */ ]`)), [1]);
  assert.deepEqual(JSON.parse(stripJsonc(`{ "a": [1, 2, /* x */\n // y\n ], }`)), { a: [1, 2] });
  assert.deepEqual(JSON.parse(stripJsonc(`{ "u": "https://example.invalid/a,}", "v": "/* not a comment */" }`)), { u: "https://example.invalid/a,}", v: "/* not a comment */" });
});
test("H2-17: a deno.json and a config.jsonc with a comment after a trailing comma are read", async () => {
  const fn = SAFE.replace('"npm:@supabase/supabase-js@2"', '"@supabase/supabase-js"');
  isClear(await both({ ...CFG, "supabase/functions/get-order/index.ts": fn, "supabase/functions/get-order/deno.json": `{\n  "imports": {\n    "@supabase/supabase-js": "npm:@supabase/supabase-js@2", // pinned major\n  }\n}\n` }));
  isClear(await both({ ...ORDERS, "supabase/config.jsonc": `{\n  "project_id": "x",\n  "auth": {\n    "enable_signup": true, // anyone can sign up\n  },\n}\n`, "supabase/functions/get-order/index.ts": SAFE }));
});

// ---------------------------------------------------------------------------------------------------------------
// H2-18: an entry file whose name differs from index.ts only in case

const HOLE = `import { admin } from "../_shared/admin.ts";\nDeno.serve(async (req) => {\n  const { orderId } = await req.json();\n  const { data } = await admin.from("orders").select("*").eq("id", orderId).single();\n  return Response.json(data);\n});\n`;
const HCFG = { ...CFG, "supabase/functions/_shared/admin.ts": `${SB}\nexport ${ADM}\n` };
test("H2-18: index.TS and Index.ts are NOT CHECKED with a rename hint, never CLEAR", async () => {
  for (const name of ["index.TS", "Index.ts", "INDEX.TSX"]) {
    const r = await both({ ...HCFG, [`supabase/functions/get-order/${name}`]: HOLE });
    assert.equal(oldVerdict(r), "NOT CHECKED", `${name} ${JSON.stringify(sum(r))}`);
    const n = r.notChecked.find((x) => x.cause === "path-case-variant");
    assert.ok(n, JSON.stringify(sum(r)));
    assert.match(n.detail, /rename to index\.tsx?/);
  }
});
test("H2-18: CONTROL, the same file named index.ts is a finding", async () => {
  hasFindings(await both({ ...HCFG, "supabase/functions/get-order/index.ts": HOLE }));
});
