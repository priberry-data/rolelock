// Regression tests for "Hunt round 4, 29 Nov 2026" (products/rolelock/docs/SECURITY-REVIEW.md, items H4-1 to H4-17).
// Every scan case runs twice, in memory (scan) and from disk (scanDir), and the two must agree. A PROBLEM case is a
// shape that came back CLEAR before the fix; each has a CONTROL or baseline next to it that must keep its old result.
// All data is fake: made-up schemas, example.invalid, no real-looking keys.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { scanObj, tmpDir, writeTree, oldVerdict, limitsOf } from "./helpers.mjs";
import { scanDir } from "../src/io/index.mjs";
import { findImportMapFlag } from "../src/core/config.mjs";
import { render, PARTIAL_HINT } from "../src/io/output.mjs";

const disk = (tree, opts = {}) => scanDir(writeTree(tmpDir("rolelock-h4-"), tree), opts);
const sum = (r) => ({ verdict: r.verdict, findings: r.findings.map((f) => `${f.check}:${f.shape}@${f.where}`).sort(), nc: r.notChecked.map((n) => `${n.cause}${n.file ? "@" + n.file : ""}${n.detail ? "[" + n.detail + "]" : ""}`).sort() });
async function both(tree, opts = {}) {
  const m = await scanObj(tree, opts);
  const d = await disk(tree, opts);
  assert.deepEqual(sum(m), sum(d), "scan() and scanDir() disagree");
  assert.deepEqual(m.findings.map((f) => f.id).sort(), d.findings.map((f) => f.id).sort());
  return m;
}
const details = (r) => limitsOf(r).map((n) => `${n.cause}[${n.detail ?? ""}]`);
const isClear = (r, label) => assert.equal(oldVerdict(r), "CLEAR", `${label ?? ""} ${JSON.stringify(sum(r))}`);
const hasFindings = (r, label) => assert.equal(r.verdict, "FINDINGS", `${label ?? ""} ${JSON.stringify(sum(r))}`);
const notChecked = (r, detail, label) => {
  assert.equal(oldVerdict(r), "NOT CHECKED", `${label ?? ""} ${JSON.stringify(sum(r))}`);
  if (detail) assert.ok(limitsOf(r).some((n) => n.detail === detail || n.cause === detail), `${detail} missing: ${JSON.stringify(details(r))}`);
};
// Round 11: a reading limit at the same place as a finding. Before, the run was NOT CHECKED with the finding; now the
// finding takes precedence (FINDINGS) and the place's review-list row is the finding, with the limit as its cause.
const findingWithLimit = (r, detail, label) => {
  assert.equal(r.verdict, "FINDINGS", `${label ?? ""} ${JSON.stringify(sum(r))}`);
  assert.ok(r.touchPoints.some((t) => t.disposition === "finding" && t.cause === detail), `${detail} not on a finding row: ${JSON.stringify(r.touchPoints)}`);
};
const bFinding = (r, table, column) => assert.ok(r.findings.some((f) => f.check === "b" && f.column?.table === table && f.column?.column === column), JSON.stringify(sum(r)));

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
const LOCK = `revoke insert, update on public.profiles from authenticated, anon;\n`;
const ROLES = `create type public.app_role as enum ('user', 'moderator', 'admin');
create table public.user_roles (id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users on delete cascade, role public.app_role not null default 'user', unique (user_id, role));
alter table public.user_roles enable row level security;
create policy "own roles" on public.user_roles for select to authenticated using (user_id = auth.uid());
create function public.has_role(_user_id uuid, _role public.app_role) returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.user_roles where user_id = _user_id and role = _role)
$$;
create table public.profiles (id uuid primary key references auth.users on delete cascade, display_name text, is_approved boolean not null default false);
alter table public.profiles enable row level security;
create policy "own profile" on public.profiles for select to authenticated using (id = auth.uid());
revoke insert, update on public.profiles from authenticated, anon;
create table public.reports (id uuid primary key default gen_random_uuid(), body text);
alter table public.reports enable row level security;
create policy "admins read reports" on public.reports for select to authenticated using (public.has_role(auth.uid(), 'admin'));
create policy "approved users insert reports" on public.reports for insert to authenticated with check ((select is_approved from public.profiles where id = auth.uid()));
`;
const definer = (sig, body, ret = "void") => `create function public.${sig} returns ${ret} language plpgsql security definer set search_path = public as $$
begin
  ${body}
end $$;\n`;
const UPD = `create policy "Users update own profile" on public.profiles for update to authenticated using (id = auth.uid());\n`;
const guard = (inner) => `create function public.protect_role() returns trigger language plpgsql as $$
begin
${inner}
  return new;
end $$;
create trigger protect_role before update on public.profiles for each row execute function public.protect_role();\n`;

// ---------------------------------------------------------------------------------------------------------------
// H4-1: an owner-rights function writes a privileged fixed value (no argument chooses it)

test("H4-1: a no-argument definer function that inserts 'admin' for the caller is a finding", async () => {
  const r = await both({ [M(1)]: ROLES + definer("become_admin()", `insert into public.user_roles (user_id, role) values (auth.uid(), 'admin');`) });
  hasFindings(r);
  bFinding(r, "public.user_roles", "role");
});
test("H4-1: a definer function that sets is_approved = true on a row the caller picks is a finding", async () => {
  const r = await both({ [M(1)]: ROLES + definer("approve_user(_user_id uuid)", `update public.profiles set is_approved = true where id = _user_id;`) });
  hasFindings(r);
  bFinding(r, "public.profiles", "is_approved");
});
test("H4-1: ... and the same on profiles.role = 'admin'", async () => {
  hasFindings(await both({ [M(1)]: BASE + LOCK + definer("promote_to_admin(_user_id uuid)", `update public.profiles set role = 'admin' where id = _user_id;`) }));
});
test("H4-1: BASELINE, the same write behind an admin check stays CLEAR", async () => {
  isClear(await both({ [M(1)]: ROLES + definer("make_admin(_user_id uuid)", `if not public.has_role(auth.uid(), 'admin') then raise exception 'admins only'; end if;
  insert into public.user_roles (user_id, role) values (_user_id, 'admin');`) }));
  isClear(await both({ [M(1)]: BASE + LOCK + definer("promote_to_admin(_user_id uuid)", `if not public.is_admin() then raise exception 'admins only'; end if;
  update public.profiles set role = 'admin' where id = _user_id;`) }));
});
test("H4-1: CONTROL, safe fixed values (role 'user', is_approved = false) stay CLEAR", async () => {
  isClear(await both({ [M(1)]: ROLES + definer("join_as_user()", `insert into public.user_roles (user_id, role) values (auth.uid(), 'user');`) }));
  isClear(await both({ [M(1)]: ROLES + definer("unapprove_me()", `update public.profiles set is_approved = false where id = auth.uid();`) }));
});
const ORGS = `create table public.orgs (id uuid primary key default gen_random_uuid(), name text not null);
alter table public.orgs enable row level security;
create table public.org_members (org_id uuid not null references public.orgs on delete cascade, user_id uuid not null references auth.users on delete cascade, role text not null default 'member', primary key (org_id, user_id));
alter table public.org_members enable row level security;
create policy "members read" on public.org_members for select to authenticated using (user_id = auth.uid());
create policy "owners read org" on public.orgs for select to authenticated
  using (exists (select 1 from public.org_members m where m.org_id = orgs.id and m.user_id = auth.uid() and m.role = 'owner'));
`;
// The org_id write below is reported from the argument path (RETURNING INTO from an insert that used p_name), which
// was already so before round 4 (SECURITY-REVIEW "Noticed, not fixed"); round 4 must not add a role finding on top.
test("H4-1: CONTROL, create_org making the caller owner of the org it just created adds no role finding", async () => {
  const r = await both({ [M(1)]: ORGS + `create function public.create_org(p_name text) returns uuid language plpgsql security definer set search_path = public as $$
declare new_org_id uuid;
begin
  insert into public.orgs (name) values (p_name) returning id into new_org_id;
  insert into public.org_members (org_id, user_id, role) values (new_org_id, auth.uid(), 'owner');
  return new_org_id;
end $$;\n` });
  assert.ok(!r.findings.some((f) => f.column?.column === "role"), JSON.stringify(sum(r)));
  isClear(await both({ [M(1)]: ORGS + `create function public.create_personal_org() returns uuid language plpgsql security definer set search_path = public as $$
declare new_org_id uuid;
begin
  insert into public.orgs (name) values ('Personal') returning id into new_org_id;
  insert into public.org_members (org_id, user_id, role) values (new_org_id, auth.uid(), 'owner');
  return new_org_id;
end $$;\n` }));
  isClear(await both({ [M(1)]: ORGS + `create function public.create_personal_org() returns void language sql security definer set search_path = public as $$
  with o as (insert into public.orgs (name) values ('Personal') returning id)
  insert into public.org_members (org_id, user_id, role) select o.id, auth.uid(), 'owner' from o;
$$;\n` }));
});
test("H4-1: a fresh id from an unrelated insert does not make a fixed 'admin' a bootstrap", async () => {
  const AUDIT = ROLES.replace("unique (user_id, role));", "audit_id uuid, unique (user_id, role));") + `create table public.audit_log (id uuid primary key default gen_random_uuid(), note text);\n`;
  hasFindings(await both({ [M(1)]: AUDIT + `create function public.sneaky() returns void language plpgsql security definer set search_path = public as $$
declare a uuid;
begin
  insert into public.audit_log (note) values ('x') returning id into a;
  insert into public.user_roles (user_id, role, audit_id) values (auth.uid(), 'admin', a);
end $$;\n` }));
  hasFindings(await both({ [M(1)]: AUDIT + `create function public.sneaky() returns void language sql security definer set search_path = public as $$
  with l as (insert into public.audit_log (note) values ('x') returning id)
  insert into public.user_roles (user_id, role) values (auth.uid(), 'admin');
$$;\n` }));
});
test("H4-1: ... but 'owner' on an org the caller names is a finding", async () => {
  hasFindings(await both({ [M(1)]: ORGS + definer("join_as_owner(p_org uuid)", `insert into public.org_members (org_id, user_id, role) values (p_org, auth.uid(), 'owner');`) }));
});

// ---------------------------------------------------------------------------------------------------------------
// H4-2: auth.users.raw_app_meta_data written from SQL while a policy trusts the app_metadata claim

const CLAIM = `create table public.reports (id uuid primary key default gen_random_uuid(), body text);
alter table public.reports enable row level security;
create policy "admins read reports" on public.reports for select to authenticated using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');
`;
test("H4-2: a definer function that writes app_metadata.role from an argument is a finding", async () => {
  const r = await both({ [M(1)]: CLAIM + definer("set_my_claim(p_role text)", `update auth.users set raw_app_meta_data = coalesce(raw_app_meta_data, '{}'::jsonb) || jsonb_build_object('role', p_role) where id = auth.uid();`) });
  hasFindings(r);
  bFinding(r, "auth.users", "raw_app_meta_data");
});
test("H4-2: a sign-up trigger that copies caller metadata into app_metadata is a finding (BEFORE and AFTER)", async () => {
  hasFindings(await both({ [M(1)]: CLAIM + `create function public.handle_new_user() returns trigger language plpgsql security definer set search_path = public as $$ begin
  new.raw_app_meta_data := coalesce(new.raw_app_meta_data, '{}'::jsonb) || jsonb_build_object('role', coalesce(new.raw_user_meta_data ->> 'role', 'user'));
  return new; end $$;
create trigger on_auth_user_created before insert on auth.users for each row execute function public.handle_new_user();\n` }));
  hasFindings(await both({ [M(1)]: CLAIM + `create function public.handle_new_user() returns trigger language plpgsql security definer set search_path = public as $$ begin
  update auth.users set raw_app_meta_data = raw_app_meta_data || jsonb_build_object('role', new.raw_user_meta_data ->> 'role') where id = new.id;
  return new; end $$;
create trigger on_auth_user_created after insert on auth.users for each row execute function public.handle_new_user();\n` }));
});
test("H4-2: BASELINE, a sign-up trigger that sets a fixed claim stays CLEAR", async () => {
  isClear(await both({ [M(1)]: CLAIM + `create function public.handle_new_user() returns trigger language plpgsql security definer set search_path = public as $$ begin
  new.raw_app_meta_data := coalesce(new.raw_app_meta_data, '{}'::jsonb) || jsonb_build_object('role', 'user');
  return new; end $$;
create trigger on_auth_user_created before insert on auth.users for each row execute function public.handle_new_user();\n` }));
});

// ---------------------------------------------------------------------------------------------------------------
// H4-3: a guard RAISE caught by an exception handler that carries on

const inner = (handler) => `  begin
    if new.role is distinct from old.role then raise exception 'role is read-only'; end if;
  exception when others then
    ${handler}
  end;`;
test("H4-3: a guard whose handler only raises a warning, or does nothing, does not block", async () => {
  hasFindings(await both({ [M(1)]: BASE + UPD + guard(inner(`raise warning 'blocked role change: %', sqlerrm;`)) }));
  hasFindings(await both({ [M(1)]: BASE + UPD + guard(inner(`null;`)) }));
});
test("H4-3: BASELINE, a plain guard and a handler that re-raises still block", async () => {
  isClear(await both({ [M(1)]: BASE + UPD + guard(`  if new.role is distinct from old.role then raise exception 'role is read-only'; end if;`) }));
  isClear(await both({ [M(1)]: BASE + UPD + guard(inner(`raise;`)) }));
});
test("H4-3: CONTROL, a handler that only catches unique_violation does not swallow a plain raise", async () => {
  isClear(await both({ [M(1)]: BASE + UPD + guard(`  begin
    if new.role is distinct from old.role then raise exception 'role is read-only'; end if;
  exception when unique_violation then
    null;
  end;`) }));
});

// ---------------------------------------------------------------------------------------------------------------
// H4-4: the legacy request.jwt.claim.role setting is not the caller's role

const roleGuard = (cond) => `create function public.protect_role() returns trigger language plpgsql as $$
begin
  if ${cond} and new.role is distinct from old.role then
    raise exception 'role is read-only';
  end if;
  return new;
end $$;
create trigger protect_role before update on public.profiles for each row execute function public.protect_role();\n`;
test("H4-4: a guard that exempts the service role through the legacy setting with <> or NOT IN does not block", async () => {
  const r = await both({ [M(1)]: BASE + UPD + roleGuard(`current_setting('request.jwt.claim.role', true) <> 'service_role'`) });
  hasFindings(r);
  assert.ok(r.findings.some((f) => (f.gaps ?? []).some((g) => /request\.jwt\.claim\.role/.test(g))), JSON.stringify(r.findings.map((f) => f.gaps)));
  hasFindings(await both({ [M(1)]: BASE + UPD + roleGuard(`current_setting('request.jwt.claim.role', true) not in ('service_role', 'supabase_admin')`) }));
});
test("H4-4: BASELINE, the claims JSON and auth.role() exemptions still block", async () => {
  isClear(await both({ [M(1)]: BASE + UPD + roleGuard(`coalesce(current_setting('request.jwt.claims', true)::jsonb ->> 'role', '') <> 'service_role'`) }));
  isClear(await both({ [M(1)]: BASE + UPD + roleGuard(`auth.role() <> 'service_role'`) }));
});
test("H4-4: CONTROL, a return-early on legacy = 'service_role' before the guard still blocks", async () => {
  isClear(await both({ [M(1)]: BASE + UPD + guard(`  if current_setting('request.jwt.claim.role', true) = 'service_role' then return new; end if;
  if new.role is distinct from old.role then raise exception 'role is read-only'; end if;`) }));
});

// ---------------------------------------------------------------------------------------------------------------
// H4-5: an "admin check" that reads a role row which is not the caller's

const setRole = (sig, check) => definer(sig, `${check}
  update public.profiles set role = p_role where id = target;`);
test("H4-5: an admin check on a passed-in admin id, or on 'any admin exists', is not an admin check", async () => {
  hasFindings(await both({ [M(1)]: BASE + LOCK + setRole("set_user_role(p_admin_id uuid, target uuid, p_role text)", `if (select role from public.profiles where id = p_admin_id) <> 'admin' then raise exception 'admins only'; end if;`) }));
  hasFindings(await both({ [M(1)]: BASE + LOCK + setRole("set_user_role(target uuid, p_role text)", `if not exists (select 1 from public.profiles where role = 'admin') then raise exception 'admins only'; end if;`) }));
});
test("H4-5: has_role(p_admin_id, 'admin') with a passed-in id is not an admin check", async () => {
  hasFindings(await both({ [M(1)]: ROLES + definer("grant_role(p_admin_id uuid, _user_id uuid, _role public.app_role)", `if not public.has_role(p_admin_id, 'admin') then raise exception 'admins only'; end if;
  insert into public.user_roles (user_id, role) values (_user_id, _role);`) }));
});
test("H4-5: BASELINE, checks tied to the caller still clear (inline, has_role(auth.uid()), is_admin(_uid) given auth.uid())", async () => {
  isClear(await both({ [M(1)]: BASE + LOCK + setRole("set_user_role(target uuid, p_role text)", `if (select role from public.profiles where id = auth.uid()) <> 'admin' then raise exception 'admins only'; end if;`) }));
  isClear(await both({ [M(1)]: ROLES + definer("grant_role(_user_id uuid, _role public.app_role)", `if not public.has_role(auth.uid(), 'admin') then raise exception 'admins only'; end if;
  insert into public.user_roles (user_id, role) values (_user_id, _role);`) }));
  const UID_ADMIN = `create function public.is_admin_user(_uid uuid) returns boolean language sql stable security definer set search_path = '' as $$
  select coalesce((select role = 'admin' from public.profiles where id = _uid), false)
$$;\n`;
  isClear(await both({ [M(1)]: BASE + LOCK + UID_ADMIN + setRole("set_user_role(target uuid, p_role text)", `if not public.is_admin_user(auth.uid()) then raise exception 'admins only'; end if;`) }));
});
test("H4-5: CONTROL, a variable set from auth.uid() counts as the caller", async () => {
  isClear(await both({ [M(1)]: BASE + LOCK + `create function public.set_user_role(target uuid, p_role text) returns void language plpgsql security definer set search_path = public as $$
declare me uuid := auth.uid();
begin
  if (select role from public.profiles where id = me) <> 'admin' then raise exception 'admins only'; end if;
  update public.profiles set role = p_role where id = target;
end $$;\n` }));
});

// ---------------------------------------------------------------------------------------------------------------
// H4-6: a migration reaches a schema-changing function through another call

const OPEN_UP = `create function public.open_up(t text) returns void language plpgsql as $$ begin execute format('grant update on public.%I to authenticated', t); end $$;\n`;
test("H4-6: a migration that calls a wrapper around a dynamic GRANT is NOT CHECKED", async () => {
  notChecked(await both({ [M(1)]: BASE + UPD + LOCK, [M(2)]: OPEN_UP + `create function public.setup() returns void language sql as $$ select public.open_up('profiles') $$;\nselect public.setup();\n` }));
});
test("H4-6: ... and a call inside INSERT ... SELECT, and an assignment inside a DO block", async () => {
  notChecked(await both({ [M(1)]: BASE + UPD + LOCK, [M(2)]: OPEN_UP + `create table public.setup_log (id serial primary key, note text);\ninsert into public.setup_log (note) select public.open_up('profiles')::text;\n` }));
  notChecked(await both({ [M(1)]: BASE + UPD + LOCK, [M(2)]: OPEN_UP + `do $$ declare x text; begin x := public.open_up('profiles')::text; end $$;\n` }));
});
test("H4-6: CONTROL, a migration that calls a data-only function stays CLEAR", async () => {
  isClear(await both({ [M(1)]: BASE + UPD + LOCK, [M(2)]: `create function public.touch() returns void language sql as $$ select 1 $$;\ncreate function public.setup() returns void language sql as $$ select public.touch() $$;\nselect public.setup();\n` }));
});

// ---------------------------------------------------------------------------------------------------------------
// Edge function fixtures (Check C)

const SB = 'import { createClient } from "npm:@supabase/supabase-js@2";';
const ADM = 'const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);';
const ORDERS = { "supabase/migrations/20240101000000_init.sql": "create table public.orders (id uuid primary key, user_id uuid, total int);\nalter table public.orders enable row level security;\n" };
const fnProj = (code, extra = {}) => ({ ...ORDERS, "supabase/config.toml": `[functions.f]\nverify_jwt = false\n`, "supabase/functions/f/index.ts": code, ...extra });
const wrap = (body, head = "") => `${SB}\n${head}\n${ADM}\nDeno.serve(async (req) => {\n  ${body}\n  return new Response("ok");\n});\n`;
const USER_AUTH = `const authHeader = req.headers.get("Authorization");
  if (!authHeader) return new Response("no", { status: 401 });
  const userClient = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, { global: { headers: { Authorization: authHeader } } });
  const { data: { user }, error: uerr } = await userClient.auth.getUser();
  if (uerr || !user) return new Response("no", { status: 401 });`;
const F403 = `return new Response("forbidden", { status: 403 });`;
const cFinding = (r) => assert.ok(r.findings.some((f) => f.check === "c"), JSON.stringify(sum(r)));

// H4-7: FormData / URLSearchParams .get(name) fields
test("H4-7: a check on one form field does not clear a different form field", async () => {
  const r = await both(fnProj(wrap(`${USER_AUTH}\n  const fd = await req.formData();\n  if (fd.get("owner") !== user.id) ${F403}\n  await admin.from("orders").delete().eq("user_id", fd.get("target"));`)));
  hasFindings(r);
  cFinding(r);
  hasFindings(await both(fnProj(wrap(`${USER_AUTH}\n  const params = new URLSearchParams(await req.text());\n  if (params.get("owner") !== user.id) ${F403}\n  await admin.from("orders").delete().eq("user_id", params.get("target"));`))));
  hasFindings(await both(fnProj(wrap(`${USER_AUTH}\n  const fd = await req.formData();\n  const { data: own } = await admin.from("orders").select("id").eq("id", fd.get("orderId")).eq("user_id", user.id).single();\n  if (!own) ${F403}\n  await admin.from("orders").delete().eq("id", fd.get("otherId"));`))));
});
test("H4-7: CONTROL, a check on the same form field still clears", async () => {
  isClear(await both(fnProj(wrap(`${USER_AUTH}\n  const fd = await req.formData();\n  if (fd.get("target") !== user.id) ${F403}\n  await admin.from("orders").delete().eq("user_id", fd.get("target"));`))));
});

// H4-8: array elements and split parts
const G = (v) => `if (${v} !== user.id) ${F403}`;
test("H4-8: a check on one element does not clear a sibling element or the whole list", async () => {
  hasFindings(await both(fnProj(wrap(`${USER_AUTH}\n  const { key } = await req.json();\n  const [ownerId, orderId] = key.split(":");\n  ${G("ownerId")}\n  await admin.from("orders").delete().eq("id", orderId);`))));
  hasFindings(await both(fnProj(wrap(`${USER_AUTH}\n  const { pair } = await req.json();\n  const [mine, theirs] = pair;\n  ${G("mine")}\n  await admin.from("orders").delete().eq("user_id", theirs);`))));
  hasFindings(await both(fnProj(wrap(`${USER_AUTH}\n  const { userIds } = await req.json();\n  const [first] = userIds;\n  ${G("first")}\n  await admin.from("orders").delete().in("user_id", userIds);`))));
  hasFindings(await both(fnProj(wrap(`${USER_AUTH}\n  const { userIds } = await req.json();\n  ${G("userIds.at(0)")}\n  await admin.from("orders").delete().in("user_id", userIds);`))));
});
test("H4-8: shift() checked and pop() used is a finding; the same element checked and used stays CLEAR", async () => {
  hasFindings(await both(fnProj(wrap(`${USER_AUTH}\n  const { ids } = await req.json();\n  ${G("ids.shift()")}\n  await admin.from("orders").delete().eq("user_id", ids.pop());`))));
  isClear(await both(fnProj(wrap(`${USER_AUTH}\n  const { key } = await req.json();\n  const [ownerId] = key.split(":");\n  ${G("ownerId")}\n  await admin.from("orders").delete().eq("user_id", ownerId);`))));
  isClear(await both(fnProj(wrap(`${USER_AUTH}\n  const { ids } = await req.json();\n  ${G("ids[0]")}\n  await admin.from("orders").delete().eq("user_id", ids[0]);`))));
});

// H4-9: a filter on an embedded table without !inner
test("H4-9: .eq('members.user_id', user.id) without !inner does not tie the parent row", async () => {
  hasFindings(await both(fnProj(wrap(`${USER_AUTH}\n  const { id } = await req.json();\n  const { data } = await admin.from("orders").select("*, members(user_id)").eq("id", id).eq("members.user_id", user.id);\n  return new Response(JSON.stringify(data));`))));
});
test("H4-9: BASELINE, members!inner(user_id) with the same filter stays CLEAR", async () => {
  isClear(await both(fnProj(wrap(`${USER_AUTH}\n  const { id } = await req.json();\n  const { data } = await admin.from("orders").select("*, members!inner(user_id)").eq("id", id).eq("members.user_id", user.id);\n  return new Response(JSON.stringify(data));`))));
});

// H4-10: secret-key HTTP requests Rolelock did not classify
const KEY = `const url = Deno.env.get("SUPABASE_URL")!; const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;`;
const HDR = "{ apikey: key, Authorization: `Bearer ${key}` }";
test("H4-10: a GraphQL request and an axios call with the secret key are read", async () => {
  hasFindings(await both(fnProj(wrap(`${KEY}\n  const { id } = await req.json();\n  await fetch(\`\${url}/graphql/v1\`, { method: "POST", headers: ${HDR}, body: JSON.stringify({ query: "mutation($id: UUID!) { deleteFromOrdersCollection(filter: { id: { eq: $id } }) { affectedCount } }", variables: { id } }) });`))));
  hasFindings(await both(fnProj(wrap(`${KEY}\n  const { id } = await req.json();\n  await axios.delete(\`\${url}/rest/v1/orders?id=eq.\${id}\`, { headers: ${HDR} });`, `import axios from "npm:axios@1";`))));
});
test("H4-10: a secret-key request to a URL object Rolelock can't classify is NOT CHECKED", async () => {
  notChecked(await both(fnProj(wrap(`${KEY}\n  const { id } = await req.json();\n  const u = new URL("/rest/v1/orders", url);\n  u.searchParams.set("id", \`eq.\${id}\`);\n  await fetch(u, { method: "DELETE", headers: ${HDR} });`))), "secret-key-request-unclassified");
});
test("H4-10: the Supabase secret key sent to a base URL from an env name without 'SUPABASE' is NOT CHECKED", async () => {
  const K = `const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;`;
  findingWithLimit(await both(fnProj(wrap(`${K}\n  const { id } = await req.json();\n  await fetch(\`\${Deno.env.get("API_BASE")}/orders?id=eq.\${id}\`, { method: "DELETE", headers: { apikey: key, Authorization: \`Bearer \${key}\` } });`))), "secret-key-request-unclassified");
  findingWithLimit(await both(fnProj(wrap(`${K}\n  const { id } = await req.json();\n  await axios.delete(\`\${Deno.env.get("API_BASE")}/orders?id=eq.\${id}\`, { headers: { apikey: key } });`, `import axios from "npm:axios@1";`))), "secret-key-request-unclassified");
});
test("H4-10: CONTROL, a third-party API call with its own secret key stays CLEAR (literal host or env base)", async () => {
  isClear(await both(fnProj(wrap(`const sk = Deno.env.get("STRIPE_SECRET_KEY")!;\n  const { id } = await req.json();\n  await fetch(\`https://payments.example.invalid/v1/refunds/\${id}\`, { method: "POST", headers: { Authorization: \`Bearer \${sk}\` } });`))));
  isClear(await both(fnProj(wrap(`const sk = Deno.env.get("STRIPE_SECRET_KEY")!;\n  const { id } = await req.json();\n  await fetch(\`\${Deno.env.get("STRIPE_API")}/v1/refunds/\${id}\`, { method: "POST", headers: { Authorization: \`Bearer \${sk}\` } });`))));
});

// H4-11: an insert column that references auth.users is an owner column
const MSG = (cols, pol = "") => ({ "supabase/migrations/20240101000000_init.sql": `create table public.messages (id uuid primary key default gen_random_uuid(), ${cols}, channel_id uuid not null, body text);\nalter table public.messages enable row level security;\n${pol}`, "supabase/config.toml": `[functions.f]\nverify_jwt = false\n`, "supabase/functions/f/index.ts": wrap(`${USER_AUTH}\n  const { senderId, channelId, text } = await req.json();\n  await admin.from("messages").insert({ sender_id: senderId, channel_id: channelId, body: text });`) });
test("H4-11: a sender_id that references auth.users (column or table constraint) is an owner column", async () => {
  hasFindings(await both(MSG("sender_id uuid not null references auth.users")));
  hasFindings(await both(MSG("sender_id uuid not null, foreign key (sender_id) references auth.users (id)")));
});
test("H4-11: CONTROL, sender_id set from the verified user stays CLEAR", async () => {
  const t = MSG("sender_id uuid not null references auth.users");
  t["supabase/functions/f/index.ts"] = wrap(`${USER_AUTH}\n  const { channelId, text } = await req.json();\n  await admin.from("messages").insert({ sender_id: user.id, channel_id: channelId, body: text });`);
  isClear(await both(t));
});

// H4-12: bucket-level storage calls
test("H4-12: deleteBucket, emptyBucket and updateBucket with a request bucket name are findings", async () => {
  for (const m of ["deleteBucket(bucket)", "emptyBucket(bucket)", "updateBucket(bucket, { public: true })"]) hasFindings(await both(fnProj(wrap(`const { bucket } = await req.json();\n  await admin.storage.${m};`))), m);
});
test("H4-12: an unknown storage method on the secret client is NOT CHECKED", async () => {
  findingWithLimit(await both(fnProj(wrap(`const { bucket } = await req.json();\n  await admin.storage.purgeEverything(bucket);`))), "storage-call-not-read");
});
test("H4-12: CONTROL, a fixed bucket name stays CLEAR", async () => {
  isClear(await both(fnProj(wrap(`await admin.storage.emptyBucket("tmp-uploads");`))));
});

// ---------------------------------------------------------------------------------------------------------------
// H4-13: a secret-key function writes a privileged column of a table no migration creates

const ADMIN_TS = `${SB}\nexport const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);\n`;
const PROFILES_MIG = `create table public.profiles (id uuid primary key references auth.users on delete cascade, full_name text, role text not null default 'user' check (role in ('user', 'admin')));
alter table public.profiles enable row level security;
create policy "read own" on public.profiles for select to authenticated using (auth.uid() = id);
create table public.orders (id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users, total int);
alter table public.orders enable row level security;
create policy "admins read all orders" on public.orders for select to authenticated using (exists (select 1 from public.profiles p where p.id = auth.uid() and p.role = 'admin'));
`;
const UPDATE_PROFILE = (cols) => `import { admin } from "../_shared/admin.ts";
Deno.serve(async (req) => {
  const { data: { user } } = await admin.auth.getUser(req.headers.get("Authorization")!.replace("Bearer ", ""));
  if (!user) return new Response("unauthorized", { status: 401 });
  const body = await req.json();
  const { error } = await admin.from("profiles").update(${cols}).eq("id", user.id);
  return Response.json({ ok: !error });
});
`;
const pre = (p, o) => Object.fromEntries(Object.entries(o).map(([k, v]) => [`${p}/${k}`, v]));
test("H4-13: functions-only and split monorepo folders writing a request role are NOT CHECKED", async () => {
  const FNS = { "functions/_shared/admin.ts": ADMIN_TS, "functions/update-profile/index.ts": UPDATE_PROFILE("{ full_name: body.full_name, role: body.role }") };
  notChecked(await both(pre("supabase", { "config.toml": 'project_id = "shop"\n', ...FNS })), "edge-write-table-unknown");
  notChecked(await both({ ...pre("packages/db/supabase", { "config.toml": 'project_id = "shop"\n', "migrations/20240101000000_profiles.sql": PROFILES_MIG }), ...pre("apps/edge/supabase", { "config.toml": 'project_id = "shop"\n', ...FNS }) }), "edge-write-table-unknown");
});
test("H4-13: CONTROL, the same in one folder is a finding; a plain column on an unknown table stays CLEAR", async () => {
  hasFindings(await both(pre("supabase", { "config.toml": 'project_id = "shop"\n', "migrations/20240101000000_profiles.sql": PROFILES_MIG, "functions/_shared/admin.ts": ADMIN_TS, "functions/update-profile/index.ts": UPDATE_PROFILE("{ full_name: body.full_name, role: body.role }") })));
  isClear(await both(pre("supabase", { "config.toml": 'project_id = "shop"\n', "functions/_shared/admin.ts": ADMIN_TS, "functions/update-profile/index.ts": UPDATE_PROFILE("{ full_name: body.full_name }") })));
});

// ---------------------------------------------------------------------------------------------------------------
// H4-14: unqualified names in a definer function resolve through the API schemas

const API_SCHEMA = `create schema api;
grant usage on schema api to anon, authenticated;
create table api.profiles (id uuid primary key references auth.users on delete cascade, role text not null default 'user');
alter table api.profiles enable row level security;
create policy "own profile" on api.profiles for select to authenticated using (auth.uid() = id);
create table api.orders (id uuid primary key default gen_random_uuid(), user_id uuid not null, total int);
alter table api.orders enable row level security;
create policy "admins see all orders" on api.orders for select to authenticated using (exists (select 1 from api.profiles p where p.id = auth.uid() and p.role = 'admin'));
grant select on api.profiles, api.orders to authenticated;
`;
const API_FN = (schema, tbl, sp = "") => `create or replace function ${schema}.set_my_role(new_role text) returns void language plpgsql security definer ${sp} as $$
begin
  update ${tbl} set role = new_role where id = auth.uid();
end;
$$;
`;
test("H4-14: an unqualified table in an [api] schema function is the API schema's table", async () => {
  const CFG = 'project_id = "demo"\n\n[api]\nenabled = true\nschemas = ["api", "graphql_public"]\nextra_search_path = ["public", "extensions"]\n';
  hasFindings(await both({ "supabase/config.toml": CFG, [M(1)]: API_SCHEMA + API_FN("api", "profiles") }));
  hasFindings(await both({ "supabase/config.toml": CFG, [M(1)]: API_SCHEMA + API_FN("api", "api.profiles") }));
});
test("H4-14: ... and a table in a schema listed in [api] extra_search_path", async () => {
  const APP = API_SCHEMA.replaceAll("api.", "app.").replace("create schema api;", "create schema app;").replace("grant usage on schema api", "grant usage on schema app");
  const CFG = 'project_id = "demo"\n\n[api]\nschemas = ["public", "graphql_public"]\nextra_search_path = ["public", "extensions", "app"]\n';
  hasFindings(await both({ "supabase/config.toml": CFG, [M(1)]: APP + API_FN("public", "profiles") }));
});
test("H4-14: BASELINE, an unqualified name under an explicit empty search_path stays CLEAR", async () => {
  isClear(await both({ [M(1)]: BASE + LOCK + `create function public.touch_me() returns void language plpgsql security definer set search_path = '' as $$
begin
  update profiles set display_name = 'x' where id = auth.uid();
end $$;\n` }));
});

// ---------------------------------------------------------------------------------------------------------------
// H4-15 / H4-16 / H4-17: deploy files and import maps

const ANON_TS = `${SB}\nexport const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!);\n`;
const SECRET_TS = `${SB}\nexport const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);\n`;
const DEL = `import { db } from "@db";\nDeno.serve(async (req) => {\n  const { userId } = await req.json();\n  const { error } = await db.from("orders").delete().eq("user_id", userId);\n  return Response.json({ ok: !error });\n});\n`;
const MAPS = { ...ORDERS, "supabase/config.toml": 'project_id = "demo"\n',
  "supabase/functions/_shared/db.local.ts": ANON_TS, "supabase/functions/_shared/db.ts": SECRET_TS,
  "supabase/functions/delete-orders/index.ts": DEL,
  "supabase/functions/delete-orders/deno.json": '{ "imports": { "@db": "../_shared/db.local.ts" } }\n' };
test("H4-15: a prod import map under supabase/ that a deploy script passes is compared (NOT CHECKED)", async () => {
  const prod = { ...MAPS, "supabase/functions/import_map.prod.json": '{ "imports": { "@db": "./_shared/db.ts" } }\n' };
  notChecked(await both({ ...prod, "scripts/deploy-functions.sh": "#!/usr/bin/env bash\nsupabase functions deploy --import-map supabase/functions/import_map.prod.json\n" }), "import-map-ambiguous");
  notChecked(await both({ ...prod, justfile: "deploy:\n    supabase functions deploy --import-map supabase/functions/import_map.prod.json\n" }), "import-map-ambiguous");
});
test("H4-15: a composite action's deploy flag is read", async () => {
  const r = await both({ ...MAPS, ".github/actions/deploy-functions/action.yml": "name: deploy-functions\nruns:\n  using: composite\n  steps:\n    - shell: bash\n      run: supabase functions deploy --import-map ../maps/prod.json\n" });
  notChecked(r, "import-map-deploy-flag");
});
test("H4-15: CONTROL, a JSON file without imports or that doesn't parse is not a map; plain project stays a finding", async () => {
  const r = await both({ ...MAPS, "supabase/functions/delete-orders/deno.json": '{ "imports": { "@db": "../_shared/db.ts" } }\n', "supabase/functions/fixtures.json": '{ "orders": [] }\n', "supabase/functions/broken.json": '{ "imports": { "@db": \n' });
  hasFindings(r);
});
test("H4-15: CONTROL, two functions with their own deno.json mapping the same alias differently are not ambiguous", async () => {
  const H = (k) => `${SB}\nexport const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("${k}")!);\n`;
  const r = await both({ ...ORDERS, "supabase/config.toml": 'project_id = "demo"\n',
    "supabase/functions/a/index.ts": DEL, "supabase/functions/a/deno.json": '{ "imports": { "@db": "./db.ts" } }\n', "supabase/functions/a/db.ts": ANON_TS,
    "supabase/functions/b/index.ts": DEL, "supabase/functions/b/deno.json": '{ "imports": { "@db": "./db.ts" } }\n', "supabase/functions/b/db.ts": H("SUPABASE_SERVICE_ROLE_KEY") });
  hasFindings(r);
  assert.ok(!details(r).some((d) => d.includes("import-map-ambiguous")), JSON.stringify(details(r)));
});
test("H4-16: a deploy file in Windows-1252 is read on disk the same as in memory", async () => {
  const MK = "# Deploy helpers - maintainer: René (example.invalid)\ndeploy:\n\tsupabase functions deploy --import-map ../maps/prod.json\n";
  const m = await scanObj({ ...MAPS, Makefile: MK });
  notChecked(m, "import-map-deploy-flag");
  const root = writeTree(tmpDir("rolelock-h4-"), MAPS);
  fs.writeFileSync(path.join(root, "Makefile"), Buffer.from(MK, "latin1"));
  const d = await scanDir(root);
  assert.deepEqual(sum(d), sum(m));
});
test("H4-16: a deploy file Rolelock can't open (a symlink) counts against the read", { skip: process.platform === "win32" }, async () => {
  const root = writeTree(tmpDir("rolelock-h4-"), { ...MAPS, "elsewhere/Makefile.real": "deploy:\n\techo hi\n" });
  fs.symlinkSync(path.join(root, "elsewhere/Makefile.real"), path.join(root, "Makefile"));
  const d = await scanDir(root);
  assert.ok(d.notChecked.some((n) => n.cause === "file-skipped" && n.file === "Makefile" && n.detail === "symlink"), JSON.stringify(sum(d)));
  assert.notEqual(oldVerdict(d), "CLEAR", JSON.stringify(sum(d)));
});
test("H4-17: a long run of continuation lines is joined in linear time; a capped line with --import-map counts for every function", () => {
  const text = "deploy:\n\tsupabase functions deploy --import-map supabase/functions/import_map.json\n" + "x \\\n".repeat(120000) + "end\n";
  const t0 = Date.now();
  const hits = findImportMapFlag("Makefile", text);
  assert.ok(Date.now() - t0 < 2000, `took ${Date.now() - t0} ms`);
  assert.equal(hits.length, 1);
  const capped = findImportMapFlag("Makefile", "deploy: \\\n" + "  --import-map x \\\n".repeat(5000) + "  end\n");
  assert.ok(capped.some((h) => h.path === null && h.functions.includes("*")), JSON.stringify(capped.slice(0, 2)));
});

// ---------------------------------------------------------------------------------------------------------------
// Fix hints

test("Hunt round 4 details carry a fix hint", async () => {
  for (const d of ["relation-unresolved", "edge-write-table-unknown", "secret-key-request-unclassified", "storage-call-not-read"]) assert.ok(Object.hasOwn(PARTIAL_HINT, d), d);
  const r = await scanObj(fnProj(wrap(`${KEY}\n  const { id } = await req.json();\n  const u = new URL("/rest/v1/orders", url);\n  await fetch(u, { method: "DELETE", headers: ${HDR}, body: id });`)));
  assert.match(render(r), new RegExp(PARTIAL_HINT["secret-key-request-unclassified"].slice(0, 30).replace(/[.*+?^${}()|[\]\\/]/g, "\\$&")));
});
