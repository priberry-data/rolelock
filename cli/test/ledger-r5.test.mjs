// Ledger follow-up (30 Nov 2026; docs/SECURITY-REVIEW.md "Ledger follow-up, 30 Nov 2026"). One regression test per
// item the ledger verifier still found CLEAR, or found wrong, after the SQL and edge-function ledgers landed.
// CLEAR needs a full ledger; unknown is never safe. Every case runs in memory (scan) and from disk (scanDir) and the
// two must agree. All data is fake.
import { test } from "node:test";
import assert from "node:assert/strict";
import { scanObj, tmpDir, writeTree, oldVerdict, limitsOf, reviewHas } from "./helpers.mjs";
import { scanDir } from "../src/io/index.mjs";
import { render } from "../src/io/output.mjs";

const disk = (tree, opts = {}) => scanDir(writeTree(tmpDir("rolelock-r5-"), tree), opts);
const sum = (r) => ({ verdict: r.verdict, findings: r.findings.map((f) => `${f.check}:${f.shape}@${f.where}`).sort(), nc: r.notChecked.map((n) => `${n.cause}${n.file ? "@" + n.file : ""}${n.line ? ":" + n.line : ""}${n.detail ? "[" + n.detail + "]" : ""}`).sort() });
async function both(tree, opts = {}) {
  const m = await scanObj(tree, opts);
  const d = await disk(tree, opts);
  assert.deepEqual(sum(m), sum(d), "scan() and scanDir() disagree");
  return m;
}
const show = (r) => JSON.stringify(sum(r));
const isClear = (r) => assert.equal(oldVerdict(r), "CLEAR", show(r));
const notClear = (r) => assert.notEqual(oldVerdict(r), "CLEAR", show(r));
const hasFindings = (r) => assert.ok(r.findings.length > 0 && r.verdict !== "CLEAR", show(r));
const isFindings = (r) => assert.equal(r.verdict, "FINDINGS", show(r));
const ncDetail = (r, s) => assert.ok(limitsOf(r).some((n) => String(n.detail ?? "").includes(s) || n.cause === s), `${s} not in ${show(r)}`);

const M = (n) => `supabase/migrations/2024010${n}000000_m${n}.sql`;
const BASE0 = (col = "role", type = "text not null default 'user'", adminTest = "role = 'admin'") => `create table public.profiles (
  id uuid primary key references auth.users on delete cascade,
  display_name text,
  ${col} ${type}
);
alter table public.profiles enable row level security;
create policy "own row read" on public.profiles for select to authenticated using (id = auth.uid());
create function public.is_admin() returns boolean language sql stable security definer set search_path = '' as $$
  select coalesce((select ${adminTest} from public.profiles where id = auth.uid()), false)
$$;
create table public.reports (id uuid primary key default gen_random_uuid(), body text);
alter table public.reports enable row level security;
create policy admins_read_reports on public.reports for select to authenticated using (public.is_admin());
`;
const LOCK = "revoke insert, update on public.profiles from authenticated, anon;\n";
const BASE = (...a) => BASE0(...a) + LOCK;
const fn = (sig, body, decl = "") => `create function public.${sig} returns void language plpgsql security definer set search_path = public as $$
${decl ? "declare " + decl + "\n" : ""}begin
${body}
end $$;
`;
const JWT_META = `jsonb_extract_path_text(auth.jwt(), 'user_metadata', 'role')`;

// ---------------------------------------------------------------------------------------------------------------
// SQL: privileged values and the S1 set

test("F20/F23/H41-V1: 'admin' through a variable or a FROM-less subquery is not proved safe", async () => {
  for (const body of [
    { decl: "r text := 'admin';", body: "update public.profiles set role = r where id = auth.uid();" },
    { decl: "r text;", body: "r := 'admin';\nupdate public.profiles set role = r where id = auth.uid();" },
    { decl: "", body: "update public.profiles set role = (select 'admin') where id = auth.uid();" },
  ]) {
    const r = await both({ [M(1)]: BASE() + fn("claim()", body.body, body.decl) });
    notClear(r);
    // A finding (check B reads the value itself) or not checked with the value named: never cleared by the literal.
    if (!r.findings.length) ncDetail(r, "privileged fixed value");
  }
});

test("H41-V4/V4b: every fixed write is judged, so a guarded write never hides an unguarded one", async () => {
  isFindings(await both({ [M(1)]: BASE() + fn("promote(target uuid)", "update public.profiles set role = 'admin' where id = target and public.is_admin();\nupdate public.profiles set role = 'admin' where id = auth.uid();") }));
  isFindings(await both({ [M(1)]: BASE() + fn("promote(target uuid)", "update public.profiles set role = 'admin' where id = auth.uid();\nupdate public.profiles set role = 'admin' where id = target and public.is_admin();") }));
});

test("CONTROL: role = 'user', credits - 1 and create_org's fresh org id stay CLEAR", async () => {
  isClear(await both({ [M(1)]: BASE() + fn("reset()", "update public.profiles set role = 'user' where id = auth.uid();") }));
  isClear(await both({ [M(1)]: BASE("credits", "int not null default 0", "credits > 100") + fn("spend()", "update public.profiles set credits = credits - 1 where id = auth.uid();") }));
  isClear(await both({ [M(1)]: `create table public.orgs (id uuid primary key default gen_random_uuid(), domain text unique not null, name text);
alter table public.orgs enable row level security;
create table public.org_members (org_id uuid not null references public.orgs(id), user_id uuid not null references auth.users, role text not null default 'member', primary key (org_id, user_id));
alter table public.org_members enable row level security;
create policy members_read on public.org_members for select to authenticated using (user_id = auth.uid());
create policy owners_update_org on public.orgs for update to authenticated using (exists (select 1 from public.org_members m where m.org_id = orgs.id and m.user_id = auth.uid() and m.role = 'owner'));
revoke insert, update on public.org_members from authenticated, anon;
create function public.create_org() returns uuid language plpgsql security definer set search_path = public as $$
declare v_org uuid;
begin
  insert into public.orgs (domain) values (gen_random_uuid()::text) returning id into v_org;
  insert into public.org_members (org_id, user_id, role) values (v_org, auth.uid(), 'owner');
  return v_org;
end $$;
` }));
});

test("F1/F2/F2e/AB-org_role: a trusted column outside the fixed name list is in the S1 set", async () => {
  notClear(await both({ [M(1)]: `create type public.user_kind as enum ('member', 'admin');\n` + BASE("kind", "public.user_kind not null default 'member'", "kind = 'admin'") + fn("sync_kind()", `update public.profiles set kind = ${JWT_META}::public.user_kind where id = auth.uid();`) }));
  notClear(await both({ [M(1)]: BASE("org_role", "text not null default 'member'", "org_role = 'admin'") + fn("sync()", `update public.profiles set org_role = ${JWT_META} where id = auth.uid();`) }));
  notClear(await both({ [M(1)]: BASE("org_role", "text not null default 'member'", "org_role = 'admin'") + fn("s4()", "update public.profiles set org_role = r where id = auth.uid();", "r text := 'admin';") }));
});

test("F4: a generated column computed from a column users may write is not proved safe", async () => {
  const r = await both({ [M(1)]: `create table public.profiles (
  id uuid primary key references auth.users on delete cascade,
  display_name text,
  requested_role text,
  role text generated always as (coalesce(requested_role, 'user')) stored
);
alter table public.profiles enable row level security;
create policy "own row read" on public.profiles for select to authenticated using (id = auth.uid());
create policy "own row update" on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid());
revoke update on public.profiles from authenticated, anon;
grant update (display_name, requested_role) on public.profiles to authenticated;
create function public.is_admin() returns boolean language sql stable security definer set search_path = '' as $$
  select coalesce((select role = 'admin' from public.profiles where id = auth.uid()), false)
$$;
create table public.reports (id uuid primary key default gen_random_uuid(), body text);
alter table public.reports enable row level security;
create policy admins_read_reports on public.reports for select to authenticated using (public.is_admin());
` });
  notClear(r);
});

test("H42-V6: writing a literal admin claim into app_metadata with no admin check is not CLEAR", async () => {
  notClear(await both({ [M(1)]: `create table public.reports (id uuid primary key default gen_random_uuid(), body text);
alter table public.reports enable row level security;
create policy "admins read reports" on public.reports for select to authenticated using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');
` + fn("claim_admin()", `update auth.users set raw_app_meta_data = coalesce(raw_app_meta_data, '{}'::jsonb) || '{"role":"admin"}'::jsonb where id = auth.uid();`) }));
});

test("v1b/k1: user_metadata read through #> then ->>, and has_role() whose body is select true, are not admin checks", async () => {
  const pinned = `create policy own_update on public.profiles for update to authenticated using (id = auth.uid())
  with check (id = auth.uid() and role = (select p.role from public.profiles p where p.id = auth.uid()));\n`;
  hasFindings(await both({ [M(1)]: BASE0() + pinned + `create policy admins_update on public.profiles for update to authenticated using (((auth.jwt() #> '{user_metadata}') ->> 'role') = 'admin');\n` }));
  const base2 = BASE0().replace(/create function public\.is_admin\(\)[\s\S]*?\$\$;\n/, "").replace("using (public.is_admin())", "using (exists (select 1 from public.profiles p where p.id = auth.uid() and p.role = 'admin'))");
  hasFindings(await both({ [M(1)]: base2 + `create policy own_update on public.profiles for update to authenticated using (id = auth.uid());
create function public.has_role(uid uuid, r text) returns boolean language sql stable as $$ select true $$;
create function public.protect_role() returns trigger language plpgsql as $$ begin
  if new.role is distinct from old.role and not (public.has_role(auth.uid(), 'admin')) then raise exception 'not allowed'; end if; return new; end $$;
create trigger protect_role before insert or update on public.profiles for each row execute function public.protect_role();
` }));
});

test("H44-V2: a legacy service_role test wrapped in a subquery does not make a guard skippable-safe", async () => {
  hasFindings(await both({ [M(1)]: BASE0() + `create policy "Users update own profile" on public.profiles for update to authenticated using (id = auth.uid());
create function public.protect_role() returns trigger language plpgsql as $$
begin
  if (select current_setting('request.jwt.claim.role', true)) <> 'service_role' and new.role is distinct from old.role then
    raise exception 'role is read-only';
  end if;
  return new;
end $$;
create trigger protect_role before update on public.profiles for each row execute function public.protect_role();
` }));
});

test("H46-V2/V3/V6: EXPLAIN ANALYZE, an INSERT that fires a trigger, and a column DEFAULT reach a schema-changing function", async () => {
  const helper = "create function public.open_up(t text) returns void language plpgsql as $$ begin execute format('grant update on public.%I to authenticated', t); end $$;\n";
  const mig = (m2) => ({ [M(1)]: BASE0() + `create policy "Users update own profile" on public.profiles for update to authenticated using (id = auth.uid());\n` + LOCK, [M(2)]: helper + m2 });
  notClear(await both(mig("explain analyze select public.open_up('profiles');\n")));
  notClear(await both(mig(`create table public.settings (k text primary key, v text);
create function public.settings_apply() returns trigger language plpgsql as $$ begin perform public.open_up(new.v); return new; end $$;
create trigger settings_apply after insert on public.settings for each row execute function public.settings_apply();
insert into public.settings (k, v) values ('open', 'profiles');
`)));
  notClear(await both(mig(`create function public.open_and_default() returns text language plpgsql stable as $$ begin perform public.open_up('profiles'); return 'x'; end $$;
alter table public.reports add column tag text default public.open_and_default();
`)));
});

// ---------------------------------------------------------------------------------------------------------------
// SQL: what a migration removes

const R3_TRUST = `create function public.is_admin() returns boolean language sql stable security definer set search_path = '' as $$
  select coalesce((select role::text in ('admin', 'owner') from public.profiles where id = auth.uid()), false)
$$;
create table public.reports (id uuid primary key default gen_random_uuid(), body text);
alter table public.reports enable row level security;
create policy admins_read_reports on public.reports for select to authenticated using (public.is_admin());
`;
const R3_UPD = `create policy "update own" on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid() and role <> 'admin');\n`;
const R3_POL = `alter table public.profiles enable row level security;\ncreate policy "read own" on public.profiles for select to authenticated using (id = auth.uid());\n` + R3_UPD;
const R3_TABLE = `create table public.profiles (id uuid primary key references auth.users on delete cascade, display_name text, role text not null default 'user' check (role in ('user', 'admin')));\n` + R3_POL + R3_TRUST;

test("r3 v1a/v1b: DROP COLUMN takes the column's CHECK with it; the column added again has none", async () => {
  isClear(await both({ [M(1)]: R3_TABLE }));
  hasFindings(await both({ [M(1)]: R3_TABLE, [M(2)]: `drop policy "update own" on public.profiles;
alter table public.profiles drop column role;
alter table public.profiles add column role text not null default 'user';
` + R3_UPD }));
});

test("r3 v1c: dropping a CHECK on the parent drops the copy every child inherited", async () => {
  const inh = `create table public.people (id uuid primary key, display_name text, role text not null default 'user' check (role in ('user', 'admin')));
create table public.profiles () inherits (public.people);
` + R3_POL + R3_TRUST;
  isClear(await both({ [M(1)]: inh }));
  hasFindings(await both({ [M(1)]: inh, [M(2)]: "alter table public.people drop constraint people_role_check;\n" }));
});

test("r3 v3a: DROP TYPE ... CASCADE drops the columns of that type", async () => {
  const e = `create type public.app_role as enum ('user', 'admin');
create table public.profiles (id uuid primary key references auth.users on delete cascade, display_name text, role public.app_role not null default 'user');
` + R3_POL + R3_TRUST;
  isClear(await both({ [M(1)]: e }));
  hasFindings(await both({ [M(1)]: e, [M(2)]: `drop type public.app_role cascade;
alter table public.profiles add column role text not null default 'user';
` + R3_UPD.replace('"update own"', '"update own 2"') }));
});

test("h1-2.a: DROP SCHEMA ... CASCADE drops triggers that used its functions; a new function of the same name is not attached", async () => {
  const UPD = `create policy "own row update" on public.profiles for update to authenticated using (id = auth.uid());\n`;
  const GUARD = `create function priv.guard_role() returns trigger language plpgsql as $$ begin
  if new.role is distinct from old.role and not public.is_admin() then raise exception 'no'; end if; return new; end $$;\n`;
  const TR = "create trigger guard_role before insert or update on public.profiles for each row execute function priv.guard_role();\n";
  isClear(await both({ [M(1)]: BASE0() + UPD + "create schema priv;\n" + GUARD + TR }));
  hasFindings(await both({ [M(1)]: BASE0() + UPD + "create schema priv;\n" + GUARD + TR, [M(2)]: "drop schema priv cascade;\ncreate schema priv;\n" + GUARD }));
});

// ---------------------------------------------------------------------------------------------------------------
// SQL: admin checks and pins

const setRole = (sig, check) => fn(sig, `${check}\n  update public.profiles set role = p_role where id = target;`);
test("H45-V1/V2b/V3c: an admin check must read the caller's own row of one table, by a column of it", async () => {
  hasFindings(await both({ [M(1)]: BASE() + setRole("set_user_role(target uuid, p_role text)", "if not exists (select 1 from public.profiles me, public.profiles a where me.id = auth.uid() and a.role = 'admin') then raise exception 'no'; end if;") }));
  hasFindings(await both({ [M(1)]: BASE() + "create table public.sessions (id uuid primary key, user_id uuid references auth.users);\nalter table public.sessions enable row level security;\n" + setRole("set_user_role(target uuid, p_role text)", "if not exists (select 1 from public.profiles p join public.sessions s on s.user_id = auth.uid() where p.role = 'admin') then raise exception 'no'; end if;") }));
  hasFindings(await both({ [M(1)]: BASE() + setRole("set_user_role(p_me uuid, target uuid, p_role text)", "if not exists (select 1 from public.profiles where role = 'admin' and p_me = auth.uid()) then raise exception 'no'; end if;") }));
});
test("H45-V3 CONTROL: id = p_admin and p_admin = auth.uid() still reads the caller's row", async () => {
  isClear(await both({ [M(1)]: BASE() + setRole("set_user_role(p_admin uuid, target uuid, p_role text)", "if (select role from public.profiles where id = p_admin and p_admin = auth.uid()) <> 'admin' then raise exception 'no'; end if;") }));
});

test("v5d: a literal filter on another alias of the lookup table pins nothing", async () => {
  const roles = `create table public.app_roles (name text primary key, label text not null);
alter table public.app_roles enable row level security;
create policy app_roles_readable on public.app_roles for select to authenticated using (true);
`;
  const upd = (wc) => `create policy own_update on public.profiles for update to authenticated using (id = auth.uid()) with check (${wc});\n`;
  hasFindings(await both({ [M(1)]: BASE0() + roles + upd("role in (select r.name from public.app_roles r, public.app_roles r2 where r2.name = 'user')") }));
  isClear(await both({ [M(1)]: BASE0() + roles + upd("role in (select name from public.app_roles where name = 'user')") }));
});

test("v2i: rows an owner-rights RPC inserts with the caller's arguments feed an owner-rights trigger like API rows", async () => {
  const orgs = `create table public.orgs (id uuid primary key default gen_random_uuid(), name text);
create table public.org_members (org_id uuid references public.orgs, user_id uuid references auth.users, primary key (org_id, user_id));
alter table public.orgs enable row level security; alter table public.org_members enable row level security;
revoke insert, update on public.org_members from authenticated, anon;
create policy members_read_org on public.orgs for select to authenticated using (exists (select 1 from public.org_members m where m.org_id = orgs.id and m.user_id = auth.uid()));
create policy members_read_members on public.org_members for select to authenticated using (user_id = auth.uid());
create table public.join_requests (id uuid primary key default gen_random_uuid(), user_id uuid not null default auth.uid(), target uuid not null);
alter table public.join_requests enable row level security;
revoke insert, update on public.join_requests from authenticated, anon;
create function public.request_join(p_target uuid) returns void language sql security definer set search_path = public as $$
  insert into public.join_requests (user_id, target) values (auth.uid(), p_target) $$;
create function public.accept_request() returns trigger language plpgsql security definer set search_path = public as $$ begin
  insert into public.org_members (org_id, user_id) values (new.target, new.user_id); return new; end $$;
create trigger accept_request after insert on public.join_requests for each row execute function public.accept_request();
`;
  hasFindings(await both({ [M(1)]: orgs }));
});

// ---------------------------------------------------------------------------------------------------------------
// Edge functions

const SB = 'import { createClient } from "npm:@supabase/supabase-js@2";';
const ADMIN = 'const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);';
const GET_USER = `const { data: { user } } = await admin.auth.getUser(req.headers.get("Authorization")!.replace("Bearer ", ""));
  if (!user) return new Response("sign in", { status: 401 });`;
const NOTES = { [M(1)]: "create table public.notes (id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users, body text);\nalter table public.notes enable row level security;\ncreate policy own on public.notes for all to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());\n" };
const file = (body, head = "", extraTop = "") => `${SB}\n${head}\n${ADMIN}\n${extraTop}\nDeno.serve(async (req) => {\n  ${body}\n  return new Response("ok");\n});\n`;
const P = (body, head, extra = {}, top = "") => ({ "supabase/functions/f/index.ts": file(body, head, top), ...NOTES, ...extra });
const B = `${GET_USER}\n  const body = await req.json();\n  `;
const DEL = (w) => `await admin.from("notes").delete().eq("id", ${w});`;

test("V12/X3/X10/X11: getters, toString in a template and toString with + hand the request value through", async () => {
  hasFindings(await both(P(B + `const o = { get id() { return body.id; } };\n  ${DEL("o.id")}`)));
  hasFindings(await both(P(B + "const o = { get id() { return body.id; } };\n  await admin.auth.admin.deleteUser(o.id);")));
  hasFindings(await both(P(B + `const o = { toString() { return body.id; } };\n  ${DEL("`${o}`")}`)));
  hasFindings(await both(P(B + `const o = { toString() { return body.id; } };\n  await admin.from("notes").delete().eq("id", "" + o);`)));
});
test("X4: a getter over a value Rolelock can't prove is not CLEAR", async () => {
  notClear(await both(P(`${GET_USER}\n  const opaque = await (await fetch("https://api.example.com/next")).json();\n  const o = { get id() { return opaque.id; } };\n  ${DEL("o.id")}`)));
});
test("X9 CONTROL: String(o) with only valueOf calls Object.prototype.toString, not valueOf", async () => {
  isClear(await both(P(B + `const o = { valueOf() { return body.id; } };\n  ${DEL("String(o)")}`)));
});

test("E1/E4/T1/X5/X6/X7: the secret-key client handed to code Rolelock doesn't bind is a privileged escape", async () => {
  const cases = [
    P(B + 'await purge(admin, "notes", body.id);', 'import { purge } from "npm:supa-purge@1.0.0";'),
    P(B + "await purge(admin, body.id);", 'import { purge } from "../_shared/purge.ts";', { "supabase/functions/_shared/purge.ts": 'export async function purge(db: any, id: string) { await Reflect.apply(db.from, db, ["notes"]).delete().eq("id", id); }\n' }),
    P(B + 'await Reflect.apply(admin.from, admin, ["notes"]).delete().eq("id", body.id);'),
    P(B + 'await Function.prototype.call.call(admin.from, admin, "notes").delete().eq("id", body.id);'),
    P(B + 'await Reflect.get(admin, "from").call(admin, "notes").delete().eq("id", body.id);'),
    P(B + "await Reflect.apply(admin.auth.admin.deleteUser, admin.auth.admin, [body.id]);"),
  ];
  for (const c of cases) {
    const r = await both(c);
    notClear(r);
  }
});
test("E2/E3 CONTROL: a chain written inline in a library callback or waitUntil is still a finding of its own", async () => {
  hasFindings(await both(P(B + 'await withRetry(() => admin.from("notes").delete().eq("id", body.id));', 'import { withRetry } from "npm:p-retry-lite@1.0.0";')));
  hasFindings(await both(P(B + 'EdgeRuntime.waitUntil(admin.from("notes").delete().eq("id", body.id));', "declare const EdgeRuntime: any;")));
});
test("H412-V5: a storage method bound to its own client is read as that method, not an escape", async () => {
  const r = await both(P('const { bucket } = await req.json();\n  const del = admin.storage.deleteBucket.bind(admin.storage);\n  await del(bucket);'));
  isFindings(r);
});

test("r2 v8a/v8g/v8h: a row kept from a loop whose tests read the request is the caller's pick", async () => {
  const LU = "const { email } = await req.json();\n  const { data: { users } } = await admin.auth.admin.listUsers();\n  ";
  const D = "\n  await admin.auth.admin.deleteUser(target.id);";
  hasFindings(await both(P(`${LU}let target: any = null;\n  for (const u of users) { if (u.email !== email) continue; target = u; break; }${D}`)));
  hasFindings(await both(P(`${LU}let i = 0;\n  while (users[i].email !== email) i++;\n  const target = users[i];${D}`)));
  hasFindings(await both(P(`${LU}let target: any = null;\n  for (const u of users) { target = u; if (u.email === email) break; }${D}`)));
});

const UA = `const authHeader = req.headers.get("Authorization");
  if (!authHeader) return new Response("no", { status: 401 });
  const userClient = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, { global: { headers: { Authorization: authHeader } } });
  const { data: { user }, error: uerr } = await userClient.auth.getUser();
  if (uerr || !user) return new Response("no", { status: 401 });`;
const ORDERS = { [M(1)]: `create table public.projects (id uuid primary key, owner_id uuid references auth.users);
alter table public.projects enable row level security;
create table public.orders (id uuid primary key, user_id uuid references auth.users, project_id uuid references public.projects, total int);
alter table public.orders enable row level security;
create table public.order_items (id uuid primary key default gen_random_uuid(), order_id uuid not null references public.orders, sku text);
alter table public.order_items enable row level security;
` };
const O = (b) => ({ "supabase/functions/f/index.ts": file(`${UA}\n  const { id } = await req.json();\n  ${b}`), ...ORDERS });
test("r2 v9a/v9b/v9d: an ownership lookup proves the row the write acts on only by the same table and column", async () => {
  hasFindings(await both(O(`const { data: own } = await admin.from("projects").select("id").eq("id", id).eq("owner_id", user.id).single();\n  if (!own) return new Response("forbidden", { status: 403 });\n  await admin.from("orders").delete().eq("id", id);`)));
  hasFindings(await both(O(`const { data: own } = await admin.from("orders").select("id").eq("project_id", id).eq("user_id", user.id).limit(1).maybeSingle();\n  if (!own) return new Response("forbidden", { status: 403 });\n  await admin.from("orders").delete().eq("id", id);`)));
  hasFindings(await both(O(`const { data: own } = await admin.from("orders").select("id").eq("id", id).eq("user_id", user.id).single();\n  if (!own) return new Response("forbidden", { status: 403 });\n  await admin.from("orders").delete().eq("user_id", id);`)));
});
test("CONTROL: the same table and column, or a child table's foreign key to the looked-up row, still clears", async () => {
  isClear(await both(O(`const { data: own } = await admin.from("orders").select("id").eq("id", id).eq("user_id", user.id).single();\n  if (!own) return new Response("forbidden", { status: 403 });\n  await admin.from("orders").delete().eq("id", id);`)));
  isClear(await both(O(`const { data: own } = await admin.from("orders").select("id").eq("id", id).eq("user_id", user.id).single();\n  if (!own) return new Response("forbidden", { status: 403 });\n  await admin.from("order_items").delete().eq("order_id", id);`)));
});

test("r2 v11e/v11f/v11j: a static field holds every value written to it later", async () => {
  const D2 = (v) => `await admin.from("notes").delete().eq("id", ${v});`;
  hasFindings(await both(P(`const { id } = await req.json();\n  Ctx.id = id;\n  await Ctx.run();`, "", {}, `class Ctx { static id = ""; static async run() { ${D2("Ctx.id")} } }`)));
  hasFindings(await both(P(`const { id } = await req.json();\n  Ctx.id = id;\n  await Ctx.run();`, "", {}, `class Ctx { static id = ""; static async run() { ${D2("this.id")} } }`)));
  hasFindings(await both(P(`const { id } = await req.json();\n  Ctx.id = id;\n  ${D2("Ctx.id")}`, "", {}, 'class Ctx { static id = ""; }')));
});

test("H47-V1: getAll(name) is not the value a check of get(name) proved", async () => {
  hasFindings(await both(P(`${GET_USER}\n  const fd = await req.formData();\n  if (fd.get("owner") !== user.id) return new Response("forbidden", { status: 403 });\n  await admin.from("notes").delete().in("user_id", fd.getAll("owner"));`)));
});
test("H48-V1/V6/V7: an element of a list reordered in place is not the element that was checked", async () => {
  for (const m of ["reverse", "sort", "shift"]) {
    hasFindings(await both(P(`${GET_USER}\n  const { userIds } = await req.json();\n  if (userIds[0] !== user.id) return new Response("forbidden", { status: 403 });\n  userIds.${m}();\n  await admin.from("notes").delete().eq("user_id", userIds[0]);`)));
  }
});

const TEAMS = (members, extra = "") => ({ [M(1)]: `create table public.organizations (id uuid primary key default gen_random_uuid(), name text not null);
alter table public.organizations enable row level security;
${members}
alter table public.organization_members enable row level security;
create policy members_read on public.organization_members for select to authenticated using (user_id = auth.uid());
create table public.projects (id uuid primary key default gen_random_uuid(), org_id uuid references public.organizations on delete cascade, name text);
alter table public.projects enable row level security;
${extra}` });
const DP = (sql, b) => ({ ...sql, "supabase/functions/f/index.ts": file(`${UA}\n  const { projectId } = await req.json();\n  ${b}\n  await admin.from("projects").delete().eq("id", projectId);`) });
test("r3 v8a/v8b: a role table split by any column pointing at another table is per tenant", async () => {
  const SINGLE = `const { data: m } = await admin.from("organization_members").select("role").eq("user_id", user.id).limit(1).single();\n  if (m?.role !== "owner") return new Response("forbidden", { status: 403 });`;
  hasFindings(await both(DP(TEAMS("create table public.organization_members (id uuid primary key default gen_random_uuid(), org uuid references public.organizations, user_id uuid references auth.users, role text not null default 'member');"), SINGLE)));
  hasFindings(await both(DP(TEAMS("create table public.organization_members (id uuid primary key default gen_random_uuid(), customer_id uuid references public.organizations, user_id uuid references auth.users, role text not null default 'member');"), SINGLE)));
});
test("r3 v8g / r2 v12e: an rpc role check must read a role, and not from a per-tenant table without the tenant", async () => {
  const MEM = "create table public.organization_members (org_id uuid references public.organizations, user_id uuid references auth.users, role text not null default 'member', primary key (org_id, user_id));";
  const RPC = `const { data: ok } = await userClient.rpc("is_org_owner");\n  if (!ok) return new Response("forbidden", { status: 403 });`;
  hasFindings(await both(DP(TEAMS(MEM, "create function public.is_org_owner() returns boolean language sql stable security definer set search_path = '' as $$\n  select exists (select 1 from public.organization_members where user_id = auth.uid() and role = 'owner')\n$$;\n"), RPC)));
  hasFindings(await both(DP(TEAMS(MEM, "create function public.is_org_owner() returns boolean language sql stable as $$ select true $$;\n"), RPC)));
  hasFindings(await both(DP(TEAMS(MEM, "create function public.is_org_owner() returns boolean language sql stable security definer set search_path = '' as $$\n  select exists (select 1 from public.organization_members where user_id = auth.uid())\n$$;\n"), RPC)));
});

test("H413-V4/V5: a secret-key write of is_owner or org_role to a table no migration creates is not CLEAR", async () => {
  const FONLY = (stmt) => ({ "supabase/config.toml": 'project_id = "shop"\n', "supabase/functions/f/index.ts": file(`${GET_USER}\n  const body = await req.json();\n  ${stmt}`) });
  notClear(await both(FONLY('await admin.from("org_members").update({ is_owner: body.isOwner }).eq("user_id", user.id);')));
  notClear(await both(FONLY('await admin.from("org_members").update({ org_role: body.role }).eq("user_id", user.id);')));
  isClear(await both(FONLY('await admin.from("org_members").update({ full_name: body.fullName }).eq("user_id", user.id);')));
});

// ---------------------------------------------------------------------------------------------------------------
// Import resolution and deploy commands

const SHARED = `${SB}\nconst admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);\nexport async function deleteOrder(id: string) { await admin.from("notes").delete().eq("id", id); }\n`;
const CFG = { "supabase/config.toml": "[functions.del]\nverify_jwt = false\n" };
test("h1-16.c: a dynamic import of a bare name may be a workspace member or an alias, so it is a partial read", async () => {
  const r = await both({ ...CFG, ...NOTES, "supabase/functions/_shared/orders.ts": SHARED, "supabase/functions/deno.json": '{ "workspace": ["./_shared", "./del"] }\n', "supabase/functions/_shared/deno.json": '{ "name": "@acme/shared", "version": "0.1.0", "exports": "./orders.ts" }\n', "supabase/functions/del/deno.json": '{ "name": "@acme/del", "version": "0.1.0" }\n', "supabase/functions/del/index.ts": 'Deno.serve(async (req) => {\n  const { id } = await req.json();\n  const { deleteOrder } = await import("@acme/shared");\n  await deleteOrder(id);\n  return new Response("ok");\n});\n' });
  notClear(r);
  ncDetail(r, "dynamic-import");
});
test("h1-16.f: deno.json links to a folder Rolelock doesn't read leave jsr:/npm: imports unknown", async () => {
  const r = await both({ "deno.json": '{ "links": ["./packages/shared"] }\n', "packages/shared/deno.json": '{ "name": "@acme/shared", "exports": "./mod.ts" }\n', "packages/shared/mod.ts": SHARED, ...CFG, ...NOTES, "supabase/functions/del/index.ts": 'import { deleteOrder } from "jsr:@acme/shared";\nDeno.serve(async (req) => {\n  const { id } = await req.json();\n  await deleteOrder(id);\n  return new Response("ok");\n});\n' });
  notClear(r);
});

const H415 = {
  "supabase/migrations/20240101000000_orders.sql": "create table public.orders (id uuid primary key, user_id uuid, total int);\nalter table public.orders enable row level security;\n",
  "supabase/config.toml": 'project_id = "demo"\n',
  "supabase/functions/_shared/db.local.ts": `${SB}\nexport const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!);\n`,
  "supabase/functions/_shared/db.ts": `${SB}\nexport const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);\n`,
  "supabase/functions/delete-orders/index.ts": 'import { db } from "@db";\nDeno.serve(async (req) => {\n  const { userId } = await req.json();\n  const { error } = await db.from("orders").delete().eq("user_id", userId);\n  return Response.json({ ok: !error });\n});\n',
  "supabase/functions/delete-orders/deno.json": '{ "imports": { "@db": "../_shared/db.local.ts" } }\n',
};
test("H415-V1/V2/V3: a deploy step that runs a script Rolelock doesn't read may pass any import map", async () => {
  const PKG = '{ "name": "shop", "scripts": { "deploy:functions": "bash scripts/deploy-functions.sh" } }\n';
  for (const [mapPath, map] of [["import_map.prod.json", '{ "imports": { "@db": "./supabase/functions/_shared/db.ts" } }\n'], ["deploy/import_map.json", '{ "imports": { "@db": "../supabase/functions/_shared/db.ts" } }\n'], ["deno.json", '{ "imports": { "@db": "./supabase/functions/_shared/db.ts" } }\n']]) {
    const r = await both({ ...H415, [mapPath]: map, "package.json": PKG, "scripts/deploy-functions.sh": `#!/usr/bin/env bash\nsupabase functions deploy --import-map ${mapPath}\n` });
    notClear(r);
    ncDetail(r, "deploy-script-unread");
  }
});
test("H415-V5: a justfile at the repo root is read for its deploy command", async () => {
  const r = await both({ ...H415, "import_map.prod.json": '{ "imports": { "@db": "./supabase/functions/_shared/db.ts" } }\n', justfile: "deploy:\n    supabase functions deploy --import-map import_map.prod.json\n" });
  notClear(r);
  ncDetail(r, "import-map-deploy-flag");
});
test("CONTROL: an unrelated package.json script doesn't make the read partial", async () => {
  const r = await both({ ...CFG, ...NOTES, "package.json": '{ "name": "shop", "scripts": { "lint": "bash scripts/lint.sh", "deploy": "supabase functions deploy" } }\n', "supabase/functions/del/index.ts": `${SB}\nconst anon = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!);\nDeno.serve(async (req) => { const { id } = await req.json(); await anon.from("notes").delete().eq("id", id); return new Response("ok"); });\n` });
  isClear(r);
});

// ---------------------------------------------------------------------------------------------------------------
// Wording

test("round 11: a write Rolelock read but couldn't prove is on the NOTHING FOUND review list, with its fix hint", async () => {
  const r = await both({ [M(1)]: BASE() + fn("claim()", "update public.profiles set role = r where id = auth.uid();", "r text := 'admin';") });
  const text = render(r);
  assert.equal(r.verdict, "NOTHING FOUND", text);
  assert.ok(reviewHas(r, "privileged-write-value-unproven"), JSON.stringify(r.touchPoints));
  assert.ok(text.includes("Nothing found in ") && text.includes("we can't prove there is none"), text);
  assert.ok(text.includes("read, but Rolelock couldn't prove it (privileged-write-value-unproven"), text);
  assert.ok(!text.includes("Not checked ("), text);
});
