// Regression tests for "Hunt round 3, 29 Nov 2026" (products/rolelock/docs/SECURITY-REVIEW.md, items H3-1 to H3-15).
// Every scan case runs twice, in memory (scan) and from disk (scanDir), and the two must agree. A PROBLEM case is a
// shape that came back CLEAR before the fix; each has a CONTROL or baseline next to it that must keep its old result.
// All data is fake: made-up schemas, example.invalid, no real-looking keys.
import { test } from "node:test";
import assert from "node:assert/strict";
import { scanObj, tmpDir, writeTree, oldVerdict } from "./helpers.mjs";
import { scanDir } from "../src/io/index.mjs";
import { parseIgnore } from "../src/io/ignore.mjs";
import fs from "node:fs";
import path from "node:path";
import { prLike, plan, prBaseRef, main } from "../scripts/action-run.mjs";
import { render, PARTIAL_HINT } from "../src/io/output.mjs";

const disk = (tree, opts = {}) => scanDir(writeTree(tmpDir("rolelock-h3-"), tree), opts);
const sum = (r) => ({ verdict: r.verdict, findings: r.findings.map((f) => `${f.check}:${f.shape}@${f.where}`).sort(), nc: r.notChecked.map((n) => `${n.cause}${n.file ? "@" + n.file : ""}${n.detail ? "[" + n.detail + "]" : ""}`).sort() });
async function both(tree, opts = {}) {
  const m = await scanObj(tree, opts);
  const d = await disk(tree, opts);
  assert.deepEqual(sum(m), sum(d), "scan() and scanDir() disagree");
  assert.deepEqual(m.findings.map((f) => f.id).sort(), d.findings.map((f) => f.id).sort());
  return m;
}
async function bothIgnoring(tree, ignoreText) {
  return both({ ...tree, ".launch-blockers-ignore": ignoreText }, { ignore: parseIgnore(ignoreText) });
}
const causes = (r) => r.notChecked.map((n) => n.cause);
const details = (r) => r.notChecked.map((n) => `${n.cause}[${n.detail ?? ""}]`);
const notClear = (r, label) => assert.notEqual(oldVerdict(r), "CLEAR", `${label ?? ""} ${JSON.stringify(sum(r))}`);
const isClear = (r, label) => assert.equal(oldVerdict(r), "CLEAR", `${label ?? ""} ${JSON.stringify(sum(r))}`);
const hasFindings = (r, label) => assert.equal(r.verdict, "FINDINGS", `${label ?? ""} ${JSON.stringify(sum(r))}`);
const roleFinding = (r) => assert.ok(r.findings.some((f) => f.check === "b" && f.column?.column === "role"), JSON.stringify(sum(r)));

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

// ---------------------------------------------------------------------------------------------------------------
// H3-1: a CHECK that a later migration drops or widens no longer limits the column

const TRUST_OWNER = `create function public.is_admin() returns boolean language sql stable security definer set search_path = '' as $$
  select coalesce((select role in ('admin', 'owner') from public.profiles where id = auth.uid()), false)
$$;
create table public.reports (id uuid primary key default gen_random_uuid(), body text);
alter table public.reports enable row level security;
create policy admins_read_reports on public.reports for select to authenticated using (public.is_admin());
`;
const NOT_ADMIN = `alter table public.profiles enable row level security;
create policy "read own" on public.profiles for select to authenticated using (id = auth.uid());
create policy "update own" on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid() and role <> 'admin');
`;
const TABLE_CHECK = `create table public.profiles (id uuid primary key references auth.users on delete cascade, display_name text, role text not null default 'user',
  check (role in ('user', 'admin')));
` + NOT_ADMIN + TRUST_OWNER;
const DOMAIN_CHECK = `create domain public.app_role as text check (value in ('user', 'admin'));
create table public.profiles (id uuid primary key references auth.users on delete cascade, display_name text, role public.app_role not null default 'user');
` + NOT_ADMIN + TRUST_OWNER;
const WIDEN = `alter table public.profiles drop constraint profiles_role_check;
alter table public.profiles add constraint profiles_role_check check (role in ('user', 'admin', 'owner'));
`;

test("H3-1: baseline, a table-level CHECK that rules out 'owner' is CLEAR", async () => {
  isClear(await both({ [M(1)]: TABLE_CHECK }));
});
test("H3-1: an unnamed table-level CHECK dropped by its generated name stops limiting the column", async () => {
  const r = await both({ [M(1)]: TABLE_CHECK, [M(2)]: `alter table public.profiles drop constraint profiles_role_check;\n` });
  hasFindings(r);
  roleFinding(r);
});
test("H3-1: ... and with IF EXISTS", async () => {
  roleFinding(await both({ [M(1)]: TABLE_CHECK, [M(2)]: `alter table public.profiles drop constraint if exists profiles_role_check;\n` }));
});
test("H3-1: an unnamed table-level CHECK replaced by a wider one uses the wider list", async () => {
  roleFinding(await both({ [M(1)]: TABLE_CHECK, [M(2)]: WIDEN }));
});
test("H3-1: CONTROL, the same CHECK dropped and added back unchanged stays CLEAR", async () => {
  isClear(await both({ [M(1)]: TABLE_CHECK, [M(2)]: `alter table public.profiles drop constraint profiles_role_check;
alter table public.profiles add constraint profiles_role_check check (role in ('user', 'admin'));\n` }));
});
test("H3-1: CONTROL, dropping some other constraint keeps the CHECK", async () => {
  isClear(await both({ [M(1)]: TABLE_CHECK, [M(2)]: `alter table public.profiles drop constraint profiles_pkey;\n` }));
});
test("H3-1: a CHECK renamed and then dropped by its new name stops limiting the column", async () => {
  roleFinding(await both({ [M(1)]: TABLE_CHECK, [M(2)]: `alter table public.profiles rename constraint profiles_role_check to role_values;
alter table public.profiles drop constraint role_values;\n` }));
});
test("H3-1: CONTROL, the inline CHECK form replaced by a wider one is a finding", async () => {
  const inline = TABLE_CHECK.replace(",\n  check (role in ('user', 'admin')));", " check (role in ('user', 'admin')));");
  roleFinding(await both({ [M(1)]: inline, [M(2)]: WIDEN }));
});
test("H3-1: two CHECKs on one column both hold: the narrower list wins whatever their order", async () => {
  const two = TABLE_CHECK.replace("check (role in ('user', 'admin')));", "check (role in ('user', 'admin')), check (role in ('user', 'admin', 'owner')));");
  isClear(await both({ [M(1)]: two }));
});
test("H3-1: baseline, a domain CHECK that rules out 'owner' is CLEAR", async () => {
  isClear(await both({ [M(1)]: DOMAIN_CHECK }));
});
test("H3-1: a domain CHECK dropped with ALTER DOMAIN stops limiting the column", async () => {
  roleFinding(await both({ [M(1)]: DOMAIN_CHECK, [M(2)]: `alter domain public.app_role drop constraint app_role_check;\n` }));
});
test("H3-1: a domain CHECK replaced by a wider one uses the wider list", async () => {
  roleFinding(await both({ [M(1)]: DOMAIN_CHECK, [M(2)]: `alter domain public.app_role drop constraint app_role_check;
alter domain public.app_role add constraint app_role_check check (value in ('user', 'admin', 'owner'));\n` }));
});
test("H3-1: CONTROL, a domain default change keeps the CHECK", async () => {
  isClear(await both({ [M(1)]: DOMAIN_CHECK, [M(2)]: `alter domain public.app_role set default 'user';\n` }));
});
test("H3-1: LIKE without INCLUDING CONSTRAINTS does not copy the CHECK", async () => {
  const r = await both({ [M(1)]: TABLE_CHECK.replace(/create table public\.profiles /, "create table public.profiles_src ").replace(/alter table public\.profiles enable/, `create table public.profiles (like public.profiles_src);
alter table public.profiles add primary key (id);
alter table public.profiles enable`) });
  notClear(r);
});

// ---------------------------------------------------------------------------------------------------------------
// H3-2: FOR ... IN <query> LOOP with scalar loop variables

const RPC = (args, decl, body) => `create function public.update_my_profile(${args}) returns void language plpgsql security definer set search_path = public as $$
declare ${decl}
begin
  ${body}
end $$;\n`;
const SIGNUP = (decl, body) => `create function public.handle_new_user() returns trigger language plpgsql security definer set search_path = public as $$
declare ${decl}
begin
  insert into public.profiles (id) values (new.id);
  ${body}
  return new;
end $$;
create trigger on_auth_user_created after insert on auth.users for each row execute function public.handle_new_user();\n`;

test("H3-2: CONTROL, a record loop target carries the caller's value", async () => {
  roleFinding(await both({ [M(1)]: BASE + LOCK + RPC("p jsonb", "kv record;", `for kv in select key, value from jsonb_each_text(p) loop
    if kv.key = 'role' then update public.profiles set role = kv.value where id = auth.uid(); end if;
  end loop;`) }));
});
test("H3-2: FOR k, v IN <query> carries the caller's value into both variables", async () => {
  const r = await both({ [M(1)]: BASE + LOCK + RPC("p jsonb", "k text; v text;", `for k, v in select key, value from jsonb_each_text(p) loop
    if k = 'role' then update public.profiles set role = v where id = auth.uid(); end if;
  end loop;`) });
  hasFindings(r);
  roleFinding(r);
});
test("H3-2: FOR v IN select unnest(<param>) carries the caller's value", async () => {
  roleFinding(await both({ [M(1)]: BASE + LOCK + RPC("p_roles text[]", "v text;", `for v in select unnest(p_roles) loop update public.profiles set role = v where id = auth.uid(); end loop;`) }));
});
test("H3-2: FOR v IN select <param> carries the caller's value", async () => {
  roleFinding(await both({ [M(1)]: BASE + LOCK + RPC("p_role text", "v text;", `for v in select p_role loop update public.profiles set role = v where id = auth.uid(); end loop;`) }));
});
test("H3-2: a sign-up trigger walking metadata with FOR k, v IN is a finding", async () => {
  roleFinding(await both({ [M(1)]: BASE + LOCK + SIGNUP("k text; v text;", `for k, v in select key, value from jsonb_each_text(new.raw_user_meta_data) loop
    if k = 'role' then update public.profiles set role = v where id = new.id; end if;
  end loop;`) }));
});
test("H3-2: CONTROL, a scalar loop over a constant writes a safe value and stays CLEAR", async () => {
  isClear(await both({ [M(1)]: BASE + LOCK + RPC("p_role text", "v text;", `for v in select 'user' loop update public.profiles set role = v where id = auth.uid(); end loop;`) }));
});

// ---------------------------------------------------------------------------------------------------------------
// H3-3: rename the old enum, create a new one under the old name, switch the column

const ENUM_TRUST = TRUST_OWNER.replace("select role in ('admin', 'owner')", "select role::text in ('admin', 'owner')");
const ENUM_BASE = (labels) => `create type public.app_role as enum (${labels});
create table public.profiles (id uuid primary key references auth.users on delete cascade, display_name text, role public.app_role not null default 'user');
alter table public.profiles enable row level security;
create policy "read own" on public.profiles for select to authenticated using (id = auth.uid());
create policy "update own" on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid() and role <> 'admin');
` + ENUM_TRUST;
const SWAP = (labels, how = "rename to app_role_old") => `drop policy "update own" on public.profiles;
alter type public.app_role ${how};
create type public.app_role as enum (${labels});
alter table public.profiles alter column role drop default;
alter table public.profiles alter column role type public.app_role using role::text::public.app_role;
alter table public.profiles alter column role set default 'user';
create policy "update own" on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid() and role <> 'admin');
`;
const ENUM_GUARD = (labels) => ENUM_BASE(labels).replace("with check (id = auth.uid() and role <> 'admin')", "with check (id = auth.uid())") + `create function public.guard_role() returns trigger language plpgsql as $$ begin
  if new.role = 'admin' and old.role is distinct from new.role then raise exception 'not allowed'; end if; return new; end $$;
create trigger guard_role before insert or update on public.profiles for each row execute function public.guard_role();
`;

test("H3-3: baseline, an enum with no privileged value but 'admin' is CLEAR", async () => {
  isClear(await both({ [M(1)]: ENUM_BASE("'user', 'admin'") }));
});
test("H3-3: the enum swap that adds 'owner' moves the column to the new labels", async () => {
  const r = await both({ [M(1)]: ENUM_BASE("'user', 'admin'"), [M(2)]: SWAP("'user', 'admin', 'owner'") + "drop type public.app_role_old;\n" });
  hasFindings(r);
  roleFinding(r);
});
test("H3-3: ... and when the guard is a BEFORE trigger", async () => {
  const swap = SWAP("'user', 'admin', 'owner'").replace(/drop policy[^\n]*\n/, "").replace(/create policy[^\n]*\n/, "");
  roleFinding(await both({ [M(1)]: ENUM_GUARD("'user', 'admin'"), [M(2)]: swap }));
});
test("H3-3: ... and when the old type is moved away with SET SCHEMA", async () => {
  roleFinding(await both({ [M(1)]: `create schema archive;\n` + ENUM_BASE("'user', 'admin'"), [M(2)]: SWAP("'user', 'admin', 'owner'", "set schema archive") }));
});
test("H3-3: CONTROL, renaming the type alone keeps the column on its labels", async () => {
  isClear(await both({ [M(1)]: ENUM_BASE("'user', 'admin'"), [M(2)]: `alter type public.app_role rename to app_role_v1;\n` }));
});
test("H3-3: CONTROL, a new type created under the old name does not move a column that isn't switched", async () => {
  isClear(await both({ [M(1)]: ENUM_BASE("'user', 'admin'"), [M(2)]: `alter type public.app_role rename to app_role_v1;
create type public.app_role as enum ('user', 'admin', 'owner');\n` }));
});
test("H3-3: CONTROL, the same swap without a new privileged value stays CLEAR", async () => {
  isClear(await both({ [M(1)]: ENUM_BASE("'user', 'admin'"), [M(2)]: SWAP("'user', 'admin', 'viewer'") }));
});
test("H3-3: CONTROL, ALTER TYPE ... ADD VALUE 'owner' is a finding", async () => {
  roleFinding(await both({ [M(1)]: ENUM_BASE("'user', 'admin'"), [M(2)]: `alter type public.app_role add value 'owner';\n` }));
});

// ---------------------------------------------------------------------------------------------------------------
// H3-4: a BEFORE trigger on the same table sets the role from a value the user writes

const COL_GRANTS = (cols = "display_name, requested_role") => `alter table public.profiles add column requested_role text;
revoke insert, update on public.profiles from authenticated, anon;
grant update (${cols}) on public.profiles to authenticated;
create policy "update own" on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid());\n`;
const SETTER = (name, body, events = "before update") => `create function public.${name}() returns trigger language plpgsql as $$ begin
  ${body} return new; end $$;
create trigger ${name} ${events} on public.profiles for each row execute function public.${name}();\n`;
const COPY = "if new.requested_role is not null then new.role := new.requested_role; end if;";
const OPEN_GUARDED = `alter table public.profiles add column requested_role text;
create policy "update own" on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid());
create policy no_insert on public.profiles for insert to authenticated with check (false);\n`;
const GUARD = (name) => SETTER(name, "if new.role is distinct from old.role then raise exception 'role is read-only'; end if;");

test("H3-4: baseline, column grants that leave out role are CLEAR", async () => {
  isClear(await both({ [M(1)]: BASE + COL_GRANTS() }));
});
test("H3-4: a trigger that copies a column the user may write into role is a finding", async () => {
  const r = await both({ [M(1)]: BASE + COL_GRANTS() + SETTER("apply_requested_role", COPY) });
  hasFindings(r);
  roleFinding(r);
  assert.ok(r.findings.some((f) => f.writePath?.kind === "trigger-set"), JSON.stringify(sum(r)));
});
test("H3-4: a trigger that derives 'admin' from an email the user may change is a finding", async () => {
  const base = BASE.replace("display_name text,", "display_name text, email text,");
  roleFinding(await both({ [M(1)]: base + COL_GRANTS("display_name, email") + SETTER("derive_role", "if new.email ilike '%@staff.example.invalid' then new.role := 'admin'; end if;", "before insert or update") }));
});
test("H3-4: a variable carries the user's value from NEW into role", async () => {
  roleFinding(await both({ [M(1)]: BASE + COL_GRANTS() + `create function public.apply_requested_role() returns trigger language plpgsql as $$ declare v text; begin
  v := new.requested_role; new.role := coalesce(v, new.role); return new; end $$;
create trigger apply_requested_role before update on public.profiles for each row execute function public.apply_requested_role();\n` }));
});
test("H3-4: a guard that fires before the setter (name order) does not see the value it sets", async () => {
  const r = await both({ [M(1)]: BASE + OPEN_GUARDED + GUARD("a_guard") + SETTER("b_apply", COPY) });
  hasFindings(r);
  roleFinding(r);
});
test("H3-4: CONTROL, the guard alone is CLEAR", async () => {
  isClear(await both({ [M(1)]: BASE + OPEN_GUARDED + GUARD("a_guard") }));
});
test("H3-4: CONTROL, a guard that fires after the setter (name order) blocks it", async () => {
  isClear(await both({ [M(1)]: BASE + OPEN_GUARDED + SETTER("a_apply", COPY) + GUARD("z_guard") }));
});
test("H3-4: CONTROL, the setter's own function raising after the assignment blocks it", async () => {
  isClear(await both({ [M(1)]: BASE + COL_GRANTS() + SETTER("apply_requested_role", `${COPY} if new.role is distinct from old.role then raise exception 'no'; end if;`) }));
});
test("H3-4: CONTROL, resetting role to its old value or a fixed safe value stays CLEAR", async () => {
  isClear(await both({ [M(1)]: BASE + COL_GRANTS() + SETTER("keep_role", "new.role := old.role;") }), "old.role");
  isClear(await both({ [M(1)]: BASE + COL_GRANTS() + SETTER("fix_role", "new.role := 'user';", "before insert or update") }), "fixed 'user'");
  isClear(await both({ [M(1)]: BASE + COL_GRANTS() + SETTER("touch", "new.display_name := trim(new.display_name);") }), "other column");
});
test("H3-4: CONTROL, a setter on UPDATE OF a column the user can't write never fires for them", async () => {
  isClear(await both({ [M(1)]: BASE + COL_GRANTS("display_name") + SETTER("apply_requested_role", COPY, "before update of requested_role") }));
});
test("H3-4: CONTROL, the plain direct write (role in the column grant) is a finding", async () => {
  roleFinding(await both({ [M(1)]: BASE + COL_GRANTS("display_name, requested_role, role") }));
});
test("H3-4: an owner-rights trigger on a table the user writes through a column grant only is read (H2-2 path)", async () => {
  const r = await both({ [M(1)]: BASE + LOCK + `create table public.role_requests (id bigint generated always as identity primary key, user_id uuid default auth.uid(), requested text);
alter table public.role_requests enable row level security;
revoke insert, update on public.role_requests from authenticated, anon;
grant insert (requested) on public.role_requests to authenticated;
create policy own_req on public.role_requests for insert to authenticated with check (true);
create function public.apply_request() returns trigger language plpgsql security definer set search_path = public as $$ begin
  update public.profiles set role = new.requested where id = auth.uid(); return new; end $$;
create trigger apply_request after insert on public.role_requests for each row execute function public.apply_request();\n` });
  roleFinding(r);
});

// ---------------------------------------------------------------------------------------------------------------
// H3-5: an owner-rights updatable view over another owner-rights view

const PRIVATE_BASE = `create schema private;
create view private.profiles_base as select id, display_name, role from public.profiles;\n`;
test("H3-5: CONTROL, an owner-rights view straight over the table is a finding", async () => {
  roleFinding(await both({ [M(1)]: BASE + LOCK + `create view public.my_profile as select id, display_name, role from public.profiles where id = auth.uid();\n` }));
});
test("H3-5: an owner-rights view over another owner-rights view is followed down to the table", async () => {
  const r = await both({ [M(1)]: BASE + LOCK + PRIVATE_BASE + `create view public.my_profile as select id, display_name, role from private.profiles_base where id = auth.uid();\n` });
  hasFindings(r);
  assert.ok(r.findings.some((f) => f.shape === "owner-view" && f.column?.column === "role"), JSON.stringify(sum(r)));
});
test("H3-5: ... and through a renamed column at each level", async () => {
  roleFinding(await both({ [M(1)]: BASE + LOCK + `create schema private;
create view private.profiles_base as select id, role as app_role from public.profiles;
create view public.my_profile as select id, app_role as level from private.profiles_base where id = auth.uid();\n` }));
});
test("H3-5: a view still writes its table after the table is renamed", async () => {
  const [table, rest] = [BASE.slice(0, BASE.indexOf(");") + 3), BASE.slice(BASE.indexOf(");") + 3)];
  roleFinding(await both({ [M(1)]: table.replace("public.profiles", "public.profiles_v1") + `revoke insert, update on public.profiles_v1 from authenticated, anon;
create view public.my_profile as select id, display_name, role from public.profiles_v1 where id = auth.uid();
alter table public.profiles_v1 rename to profiles;\n` + rest }));
});
test("H3-5: a chain whose inner columns can't be read is NOT CHECKED", async () => {
  const r = await both({ [M(1)]: BASE + LOCK + `create schema private;
create view private.profiles_base as select id, role, lower(display_name) from public.profiles;
create view public.my_profile as select id, lower from private.profiles_base where id = auth.uid();\n` });
  assert.equal(r.verdict, "NOT CHECKED", JSON.stringify(sum(r)));
  assert.ok(details(r).includes("rule-partial[view-base-unresolved]"), JSON.stringify(details(r)));
});
test("H3-5: CONTROL, an owner-rights view over a security_invoker view stays CLEAR", async () => {
  isClear(await both({ [M(1)]: BASE + LOCK + `create view public.profiles_safe with (security_invoker = true) as select id, display_name, role from public.profiles;
create view public.my_profile as select id, display_name, role from public.profiles_safe where id = auth.uid();\n` }));
});
test("H3-5: CONTROL, a table dropped with CASCADE takes its views with it", async () => {
  isClear(await both({ [M(1)]: BASE + LOCK + PRIVATE_BASE + `create view public.my_profile as select id, display_name, role from private.profiles_base where id = auth.uid();
alter table public.profiles rename to profiles_old;
create table public.profiles (id uuid primary key references auth.users on delete cascade, display_name text, role text not null default 'user');
alter table public.profiles enable row level security;
revoke insert, update on public.profiles from authenticated, anon;
drop table public.profiles_old cascade;\n` }));
});

// ---------------------------------------------------------------------------------------------------------------
// H3-6: CREATE TABLE ... AS SELECT * / AS TABLE x

const SWAP_IN = (create) => `${create}
alter table public.profiles rename to profiles_old;
alter table public.profiles_new rename to profiles;
drop table public.profiles_old cascade;\n`;
test("H3-6: a table swap built with CREATE TABLE ... AS SELECT * keeps the role column", async () => {
  const r = await both({ [M(1)]: BASE + LOCK, [M(2)]: SWAP_IN("create table public.profiles_new as select * from public.profiles;") });
  hasFindings(r);
  roleFinding(r);
});
test("H3-6: ... and with AS TABLE", async () => {
  roleFinding(await both({ [M(1)]: BASE + LOCK, [M(2)]: SWAP_IN("create table public.profiles_new as table public.profiles;") }));
});
test("H3-6: ... and with a qualified star", async () => {
  roleFinding(await both({ [M(1)]: BASE + LOCK, [M(2)]: SWAP_IN("create table public.profiles_new as select p.* from public.profiles p;") }));
});
test("H3-6: column names given before AS rename the copied columns", async () => {
  roleFinding(await both({ [M(1)]: BASE + LOCK, [M(2)]: SWAP_IN("create table public.profiles_new (id, display_name, role) as select id, display_name, 'user'::text from public.profiles;") }));
});
test("H3-6: a writable table whose columns can't be known is NOT CHECKED", async () => {
  const r = await both({ [M(1)]: BASE + LOCK + `create table public.audit (id uuid, note text);\n`, [M(2)]: SWAP_IN("create table public.profiles_new as select * from public.profiles join public.audit using (id);") });
  assert.equal(r.verdict, "NOT CHECKED", JSON.stringify(sum(r)));
  assert.ok(details(r).includes("rule-partial[columns-unknown]"), JSON.stringify(details(r)));
});
test("H3-6: CONTROL, the swap with an explicit column list is a finding", async () => {
  roleFinding(await both({ [M(1)]: BASE + LOCK, [M(2)]: SWAP_IN("create table public.profiles_new as select id, display_name, role from public.profiles;") }));
});
test("H3-6: CONTROL, the copy locked down before the swap stays CLEAR", async () => {
  isClear(await both({ [M(1)]: BASE + LOCK, [M(2)]: SWAP_IN(`create table public.profiles_new as select * from public.profiles;
alter table public.profiles_new enable row level security;
revoke insert, update on public.profiles_new from authenticated, anon;`) }));
});

// ---------------------------------------------------------------------------------------------------------------
// Edge-function fixtures (Check C)

const ORDERS = { "supabase/migrations/20240101000000_init.sql": "create table public.orders (id uuid primary key, user_id uuid, total int);\nalter table public.orders enable row level security;\ncreate policy own on public.orders for select to authenticated using (user_id = auth.uid());\n" };
const fnProj = (name, code, extra = {}) => ({ ...ORDERS, "supabase/config.toml": `[functions.${name}]\nverify_jwt = false\n`, [`supabase/functions/${name}/index.ts`]: code, ...extra });
const cFinding = (r) => assert.ok(r.findings.some((f) => f.check === "c"), JSON.stringify(sum(r)));

// ---------------------------------------------------------------------------------------------------------------
// H3-7: direct Postgres connections in the drivers' usual shapes

const PG = (imp, setup, q) => `${imp}\n${setup}\nDeno.serve(async (req) => {\n  const { id } = await req.json();\n  ${q}\n  return new Response("ok");\n});\n`;
const DB_URL = `Deno.env.get("SUPABASE_DB_URL")!`;
const PG_CASES = {
  "deno-postgres pool.connect() and a tagged queryObject": [`import * as postgres from "https://deno.land/x/postgres@v0.17.0/mod.ts";`, `const pool = new postgres.Pool(${DB_URL}, 3, true);`, "const connection = await pool.connect();\n  try { await connection.queryObject`delete from orders where id = ${id}`; } finally { connection.release(); }"],
  "deno-postgres queryObject with arguments": [`import { Pool } from "https://deno.land/x/postgres@v0.19.3/mod.ts";`, `const pool = new Pool(${DB_URL}, 3, true);`, `const conn = await pool.connect();\n  try { await conn.queryObject("delete from orders where id = $1", [id]); } finally { conn.release(); }`],
  "deno-postgres Client queryArray": [`import { Client } from "https://deno.land/x/postgres@v0.19.3/mod.ts";`, `const client = new Client(${DB_URL});`, `await client.connect();\n  await client.queryArray("delete from orders where id = $1", [id]);`],
  "default-imported pg with pool.connect()": [`import pg from "npm:pg@8";`, `const pool = new pg.Pool({ connectionString: ${DB_URL} });`, `const c = await pool.connect();\n  try { await c.query("delete from orders where id = $1", [id]); } finally { c.release(); }`],
  "default-imported pg with pool.query()": [`import pg from "npm:pg@8";`, `const pool = new pg.Pool({ connectionString: ${DB_URL} });`, `await pool.query("delete from orders where id = $1", [id]);`],
  "named Pool with pool.connect()": [`import { Pool } from "npm:pg@8";`, `const pool = new Pool({ connectionString: ${DB_URL} });`, `const c = await pool.connect();\n  try { await c.query("delete from orders where id = $1", [id]); } finally { c.release(); }`],
  "postgres.js from deno.land/x/postgresjs": [`import postgres from "https://deno.land/x/postgresjs@v3.4.4/mod.js";`, `const sql = postgres(${DB_URL});`, "await sql`delete from orders where id = ${id}`;"],
  "postgres.js sql.unsafe": [`import postgres from "npm:postgres@3";`, `const sql = postgres(${DB_URL});`, `await sql.unsafe("delete from orders where id = $1", [id]);`],
};
for (const [label, [imp, setup, q]] of Object.entries(PG_CASES)) {
  test(`H3-7: ${label} is read as a database call`, async () => {
    const r = await both(fnProj("f", PG(imp, setup, q)));
    hasFindings(r);
    cFinding(r);
  });
}
test("H3-7: a pg pool handed to Kysely, nested in its options, is a reading limit", async () => {
  for (const imp of [`import pg from "npm:pg@8";`, `import { Pool } from "npm:pg@8";`]) {
    const ctor = imp.includes("{ Pool }") ? "new Pool" : "new pg.Pool";
    const r = await both(fnProj("f", PG(`import { Kysely, PostgresDialect } from "npm:kysely@0.27";\n${imp}`, `const db = new Kysely<any>({ dialect: new PostgresDialect({ pool: ${ctor}({ connectionString: ${DB_URL} }) }) });`, `await db.deleteFrom("orders").where("id", "=", id).execute();`)));
    notClear(r, imp);
    assert.ok(details(r).includes("edge-function-partial[client-passed-to-library]"), JSON.stringify(details(r)));
  }
});
test("H3-7: a postgres.js transaction callback is a reading limit", async () => {
  const r = await both(fnProj("f", PG(`import postgres from "npm:postgres@3";`, `const sql = postgres(${DB_URL});`, "await sql.begin(async (tx) => { await tx`delete from orders where id = ${id}`; });")));
  notClear(r);
  assert.ok(details(r).includes("edge-function-partial[postgres-call-not-read]"), JSON.stringify(details(r)));
});
test("H3-7: CONTROL, the forms read before (npm:postgres tagged, named Pool query) are findings", async () => {
  cFinding(await both(fnProj("f", PG(`import postgres from "npm:postgres@3";`, `const sql = postgres(${DB_URL});`, "await sql`delete from orders where id = ${id}`;"))));
  cFinding(await both(fnProj("f", PG(`import { Pool } from "npm:pg@8";`, `const pool = new Pool({ connectionString: ${DB_URL} });`, `await pool.query("delete from orders where id = $1", [id]);`))));
});
test("H3-7: CONTROL, a pool that only connects and closes with a fixed query stays CLEAR", async () => {
  isClear(await both(fnProj("f", PG(`import { Pool } from "npm:pg@8";`, `const pool = new Pool({ connectionString: ${DB_URL} });`, `const c = await pool.connect();\n  try { await c.query("select 1"); } finally { c.release(); }\n  await pool.end();`))));
});

// ---------------------------------------------------------------------------------------------------------------
// H3-8: a role read from a per-organisation membership row is not a global admin check

const SB = 'import { createClient } from "npm:@supabase/supabase-js@2";';
const ADM = 'const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);';
const UA = `const authHeader = req.headers.get("Authorization");
  if (!authHeader) return new Response("no", { status: 401 });
  const userClient = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, { global: { headers: { Authorization: authHeader } } });
  const { data: { user }, error: uerr } = await userClient.auth.getUser();
  if (uerr || !user) return new Response("no", { status: 401 });`;
const userFn = (b) => `${SB}\n${ADM}\nDeno.serve(async (req) => {\n  ${UA}\n  ${b}\n  return new Response("ok");\n});\n`;
const TEAMS = `create table public.organizations (id uuid primary key default gen_random_uuid(), name text not null);
alter table public.organizations enable row level security;
create table public.organization_members (org_id uuid references public.organizations on delete cascade, user_id uuid references auth.users on delete cascade, role text not null default 'member', primary key (org_id, user_id));
alter table public.organization_members enable row level security;
create policy members_read on public.organization_members for select to authenticated using (user_id = auth.uid());
create table public.projects (id uuid primary key default gen_random_uuid(), org_id uuid references public.organizations on delete cascade, name text);
alter table public.projects enable row level security;
`;
const teamProj = (code, sql = TEAMS, extra = {}) => ({ "supabase/migrations/20240101000000_init.sql": sql, "supabase/config.toml": "[functions.delete-project]\nverify_jwt = false\n", "supabase/functions/delete-project/index.ts": code, ...extra });
const ORG_ROLE = {
  "single row picked by the user id only": `const { projectId } = await req.json();
  const { data: m } = await admin.from("organization_members").select("role").eq("user_id", user.id).limit(1).single();
  if (m?.role !== "owner") return new Response("forbidden", { status: 403 });
  await admin.from("projects").delete().eq("id", projectId);`,
  "any row with role = owner": `const { projectId } = await req.json();
  const { data: m } = await admin.from("organization_members").select("org_id").eq("user_id", user.id).eq("role", "owner").limit(1).maybeSingle();
  if (!m) return new Response("forbidden", { status: 403 });
  await admin.from("projects").delete().eq("id", projectId);`,
  "some() over the user's rows": `const { projectId } = await req.json();
  const { data: rows } = await admin.from("organization_members").select("role").eq("user_id", user.id);
  if (!(rows ?? []).some((r) => r.role === "owner")) return new Response("forbidden", { status: 403 });
  await admin.from("projects").delete().eq("id", projectId);`,
};
for (const [label, body] of Object.entries(ORG_ROLE)) {
  test(`H3-8: a per-organisation role (${label}) does not clear a global action`, async () => {
    const r = await both(teamProj(userFn(body)));
    hasFindings(r);
    assert.ok(r.findings.some((f) => f.check === "c" && f.where.startsWith("supabase/functions/delete-project/")), JSON.stringify(sum(r)));
  });
}
test("H3-8: reviewing the self-serve findings of a second function does not hide the per-organisation hole", async () => {
  // Changed 30 Nov 2026 (edge-function ledger): the second function used to get its finding only because the request
  // body's name leaked through the insert chain into the new row's id. A query result is now judged by the call that
  // made it (a server-made id is not the caller's choice), so the function names the new organisation's id itself.
  const CREATE_ORG = userFn(`const { name, orgId } = await req.json();
  await admin.from("organizations").insert({ id: orgId, name });
  await admin.from("organization_members").insert({ org_id: orgId, user_id: user.id, role: "owner" });`);
  const tree = teamProj(userFn(ORG_ROLE["single row picked by the user id only"]), TEAMS, { "supabase/functions/create-org/index.ts": CREATE_ORG });
  const first = await both(tree);
  const ign = first.findings.filter((f) => f.where.startsWith("supabase/functions/create-org/")).map((f) => `${f.id} reviewed: a user creating their own organisation becomes its owner, by design`).join("\n") + "\n";
  assert.ok(ign.trim().length > 0);
  const r = await bothIgnoring(tree, ign);
  hasFindings(r);
  assert.ok(r.findings.every((f) => f.where.startsWith("supabase/functions/delete-project/")), JSON.stringify(sum(r)));
});
test("H3-8: a role table keyed on the user and a tenant column is per tenant", async () => {
  const sql = `create table public.memberships (user_id uuid not null references auth.users, workspace_id uuid not null, role text not null default 'member', unique (user_id, workspace_id));
alter table public.memberships enable row level security;
create policy own_read on public.memberships for select to authenticated using (user_id = auth.uid());
`;
  const r = await both(fnProj("f", userFn(`const { id } = await req.json();
  const { data: m } = await admin.from("memberships").select("role").eq("user_id", user.id).maybeSingle();
  if (m?.role !== "admin") return new Response("forbidden", { status: 403 });
  await admin.from("orders").delete().eq("id", id);`), { "supabase/migrations/20240102000000_m.sql": sql }));
  hasFindings(r);
  cFinding(r);
});
test("H3-8: CONTROL, a one-row-per-user profiles role stays CLEAR", async () => {
  const sql = TEAMS + `create table public.profiles (id uuid primary key references auth.users, role text not null default 'user');
alter table public.profiles enable row level security;
create policy own_read on public.profiles for select to authenticated using (id = auth.uid());
`;
  isClear(await both(teamProj(userFn(`const { projectId } = await req.json();
  const { data: p } = await admin.from("profiles").select("role").eq("id", user.id).single();
  if (p?.role !== "admin") return new Response("forbidden", { status: 403 });
  await admin.from("projects").delete().eq("id", projectId);`), sql)));
});
test("H3-8: CONTROL, a global user_roles(user_id, role) table with the role fixed by the filter stays CLEAR", async () => {
  const sql = TEAMS + `create table public.user_roles (user_id uuid not null references auth.users, role text not null, unique (user_id, role));
alter table public.user_roles enable row level security;
create policy own_read on public.user_roles for select to authenticated using (user_id = auth.uid());
`;
  isClear(await both(teamProj(userFn(`const { projectId } = await req.json();
  const { data: r } = await admin.from("user_roles").select("role").eq("user_id", user.id).eq("role", "admin").maybeSingle();
  if (!r) return new Response("forbidden", { status: 403 });
  await admin.from("projects").delete().eq("id", projectId);`), sql)));
});
test("H3-8: CONTROL, the per-organisation role with the organisation tied to the request is still a finding", async () => {
  hasFindings(await both(teamProj(userFn(`const { projectId, orgId } = await req.json();
  const { data: m } = await admin.from("organization_members").select("role").eq("user_id", user.id).eq("org_id", orgId).single();
  if (m?.role !== "owner") return new Response("forbidden", { status: 403 });
  await admin.from("projects").delete().eq("id", projectId);`))));
});

// ---------------------------------------------------------------------------------------------------------------
// H3-11: a role check that reads a table no migration creates

const ROLE_CHECK = (col, cond) => userFn(`const { id } = await req.json();
  const { data: p } = await admin.from("profiles").select("${col}").eq("id", user.id).single();
  if (${cond}) return new Response("forbidden", { status: 403 });
  await admin.from("orders").delete().eq("id", id);`);
test("H3-11: a role check on a profiles table missing from the migrations does not clear", async () => {
  const r = await both(fnProj("admin-delete", ROLE_CHECK("role", `p?.role !== "admin"`)));
  hasFindings(r);
  cFinding(r);
});
test("H3-11: ... and the same with a boolean flag", async () => {
  const r = await both(fnProj("admin-delete", ROLE_CHECK("is_admin", `!p?.is_admin`)));
  hasFindings(r);
  cFinding(r);
});
test("H3-11: CONTROL, the role check on a profiles table the migrations show (role pinned) stays CLEAR", async () => {
  isClear(await both(fnProj("admin-delete", ROLE_CHECK("role", `p?.role !== "admin"`), { "supabase/migrations/20240102000000_p.sql": `create table public.profiles (id uuid primary key references auth.users, role text not null default 'user');
alter table public.profiles enable row level security;
create policy own_read on public.profiles for select to authenticated using (id = auth.uid());
` })));
});
test("H3-11: CONTROL, the role check on a profiles table users can update is a finding", async () => {
  hasFindings(await both(fnProj("admin-delete", ROLE_CHECK("role", `p?.role !== "admin"`), { "supabase/migrations/20240102000000_p.sql": `create table public.profiles (id uuid primary key references auth.users, role text not null default 'user');
alter table public.profiles enable row level security;
create policy own_upd on public.profiles for update to authenticated using (id = auth.uid());
` })));
});

// ---------------------------------------------------------------------------------------------------------------
// H3-9: the role attribute of updateUserById/createUser, and the nested auth.admin.mfa namespace

test("H3-9: a request value in the role attribute of updateUserById is a finding", async () => {
  const r = await both(fnProj("set-role", userFn(`const { role } = await req.json();\n  await admin.auth.admin.updateUserById(user.id, { role });`)));
  hasFindings(r);
  assert.ok(r.findings.some((f) => f.check === "c" && f.shape === "auth-admin"), JSON.stringify(sum(r)));
});
test("H3-9: ... and in the role attribute of createUser", async () => {
  const r = await both(fnProj("invite", userFn(`const { email, role } = await req.json();\n  await admin.auth.admin.createUser({ email, email_confirm: true, role });`)));
  hasFindings(r);
  assert.ok(r.findings.some((f) => f.check === "c" && f.shape === "auth-admin"), JSON.stringify(sum(r)));
});
test("H3-9: auth.admin.mfa.deleteFactor and listFactors with a user id from the request are findings", async () => {
  for (const q of [`const { userId, factorId } = await req.json();\n  await admin.auth.admin.mfa.deleteFactor({ userId, id: factorId });`, `const { userId } = await req.json();\n  const { data } = await admin.auth.admin.mfa.listFactors({ userId });\n  console.log(data);`]) {
    const r = await both(fnProj("mfa", userFn(q)));
    hasFindings(r, q);
    const f = r.findings.find((x) => x.check === "c" && x.shape === "auth-admin");
    assert.ok(f, JSON.stringify(sum(r)));
    assert.match(JSON.stringify(f), /auth\.admin\.mfa\.(deleteFactor|listFactors)/);
  }
});
test("H3-9: CONTROL, a fixed role, a role in user_metadata, and the caller's own MFA factors stay CLEAR", async () => {
  isClear(await both(fnProj("set-role", userFn(`await admin.auth.admin.updateUserById(user.id, { role: "authenticated" });`))));
  isClear(await both(fnProj("set-role", userFn(`const { role } = await req.json();\n  await admin.auth.admin.updateUserById(user.id, { user_metadata: { role } });`))));
  isClear(await both(fnProj("mfa", userFn(`const { data } = await admin.auth.admin.mfa.listFactors({ userId: user.id });\n  console.log(data);`))));
});
test("H3-9: CONTROL, app_metadata and deleteUser(id from the request) are still findings", async () => {
  hasFindings(await both(fnProj("set-role", userFn(`const { role } = await req.json();\n  await admin.auth.admin.updateUserById(user.id, { app_metadata: { role } });`))));
  hasFindings(await both(fnProj("del", userFn(`const { userId } = await req.json();\n  await admin.auth.admin.deleteUser(userId);`))));
});

// ---------------------------------------------------------------------------------------------------------------
// H3-10: the secret key handed over in request headers

const H = (setup, q, imp = SB) => `${imp}\n${setup}\nDeno.serve(async (req) => {\n  const body = await req.json();\n  ${q}\n  return new Response("ok");\n});\n`;
const KEY = `const KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;`;
test("H3-10: a public-key client with Authorization: Bearer <secret key> is a secret-key client", async () => {
  const r = await both(fnProj("f", H(`const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, { global: { headers: { Authorization: \`Bearer \${Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")}\` } } });`, `await admin.from("orders").delete().eq("id", body.id);`)));
  hasFindings(r);
  cFinding(r);
});
test("H3-10: ... and with the secret key in the apikey header", async () => {
  const r = await both(fnProj("f", H(`${KEY}\nconst admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, { global: { headers: { apikey: KEY } } });`, `await admin.from("orders").delete().eq("id", body.id);`)));
  hasFindings(r);
  cFinding(r);
});
test("H3-10: a header key from an env name Rolelock can't place is not cleared", async () => {
  notClear(await both(fnProj("f", H(`const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, { global: { headers: { Authorization: \`Bearer \${Deno.env.get("APP_TOKEN")}\` } } });`, `await admin.from("orders").delete().eq("id", body.id);`))));
});
test("H3-10: the standalone storage-js StorageClient with the secret key is read", async () => {
  const r = await both(fnProj("f", H(`${KEY}\nconst storage = new StorageClient(\`\${Deno.env.get("SUPABASE_URL")}/storage/v1\`, { apikey: KEY, Authorization: \`Bearer \${KEY}\` });`, `await storage.from("docs").remove([body.path]);`, `import { StorageClient } from "npm:@supabase/storage-js@2";`)));
  hasFindings(r);
  cFinding(r);
});
test("H3-10: the standalone auth-js GoTrueAdminApi with the secret key is read", async () => {
  const r = await both(fnProj("f", H(`${KEY}\nconst authAdmin = new GoTrueAdminApi({ url: \`\${Deno.env.get("SUPABASE_URL")}/auth/v1\`, headers: { apikey: KEY, Authorization: \`Bearer \${KEY}\` } });`, `await authAdmin.deleteUser(body.userId);`, `import { GoTrueAdminApi } from "npm:@supabase/auth-js@2";`)));
  hasFindings(r);
  assert.ok(r.findings.some((f) => f.check === "c" && f.shape === "auth-admin"), JSON.stringify(sum(r)));
});
test("H3-10: another Supabase package's client made with the secret key is a reading limit", async () => {
  const r = await both(fnProj("f", H(`${KEY}\nconst fns = new FunctionsClient(\`\${Deno.env.get("SUPABASE_URL")}/functions/v1\`, { headers: { Authorization: \`Bearer \${KEY}\` } });`, `await fns.invoke("purge-user", { body: { userId: body.userId } });`, `import { FunctionsClient } from "npm:@supabase/functions-js@2";`)));
  notClear(r);
  assert.ok(details(r).includes("edge-function-partial[remote-helper-client]"), JSON.stringify(details(r)));
});
test("H3-10: CONTROL, a PostgrestClient with the secret key stays a reading limit", async () => {
  const r = await both(fnProj("f", H(`${KEY}\nconst rest = new PostgrestClient(\`\${Deno.env.get("SUPABASE_URL")}/rest/v1\`, { headers: { apikey: KEY, Authorization: \`Bearer \${KEY}\` } });`, `await rest.from("orders").delete().eq("id", body.id);`, `import { PostgrestClient } from "npm:@supabase/postgrest-js@1";`)));
  notClear(r);
  assert.ok(details(r).includes("edge-function-partial[remote-helper-client]"), JSON.stringify(details(r)));
});
test("H3-10: CONTROL, the public key with the caller's own Authorization header stays a user client (CLEAR)", async () => {
  isClear(await both(fnProj("f", H(`const sb = (req: Request) => createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, { global: { headers: { Authorization: req.headers.get("Authorization")! } } });`, `await sb(req).from("orders").delete().eq("id", body.id);`))));
  isClear(await both(fnProj("f", H(`const storageFor = (req: Request) => new StorageClient(\`\${Deno.env.get("SUPABASE_URL")}/storage/v1\`, { apikey: Deno.env.get("SUPABASE_ANON_KEY")!, Authorization: req.headers.get("Authorization")! });`, `await storageFor(req).from("docs").remove([body.path]);`, `import { StorageClient } from "npm:@supabase/storage-js@2";`))));
});
test("H3-10: CONTROL, another Supabase package's client made with the public key stays CLEAR", async () => {
  isClear(await both(fnProj("f", H(`const fns = new FunctionsClient(\`\${Deno.env.get("SUPABASE_URL")}/functions/v1\`, { headers: { Authorization: \`Bearer \${Deno.env.get("SUPABASE_ANON_KEY")}\` } });`, `await fns.invoke("purge-user", { body: { userId: body.userId } });`, `import { FunctionsClient } from "npm:@supabase/functions-js@2";`))));
});
test("H3-10: CONTROL, createClient(url, secretKey) and a raw fetch with the secret key are still findings", async () => {
  cFinding(await both(fnProj("f", H(`const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);`, `await admin.from("orders").delete().eq("id", body.id);`))));
  cFinding(await both(fnProj("f", H(`${KEY}`, `await fetch(\`\${Deno.env.get("SUPABASE_URL")}/rest/v1/orders?id=eq.\${body.id}\`, { method: "DELETE", headers: { apikey: KEY, Authorization: \`Bearer \${KEY}\` } });`))));
});

// ---------------------------------------------------------------------------------------------------------------
// H3-12: the Action trusts the checked-out ignore file only on push, schedule and workflow_dispatch

test("H3-12: prLike is an allow-list: only push, schedule and workflow_dispatch are trusted", () => {
  for (const e of ["issue_comment", "check_suite", "check_run", "repository_dispatch", "release", "deployment", "status", "made_up_event", "", undefined, null]) assert.equal(prLike(e, {}), true, String(e));
  for (const e of ["push", "schedule", "workflow_dispatch"]) assert.equal(prLike(e, {}), false, e);
  assert.equal(plan({ eventName: "issue_comment", visibility: "private", publicDetails: false, sarif: "auto", event: {} }).isPr, true);
  assert.equal(plan({ eventName: "issue_comment", visibility: "public", publicDetails: false, sarif: "auto", event: {} }).uploadSarif, false);
});
test("H3-12: prBaseRef reads check_suite and check_run from exactly one pull request, and nothing for issue_comment", () => {
  assert.equal(prBaseRef({ check_suite: { pull_requests: [{ base: { ref: "main" } }] } }, {}), "main");
  assert.equal(prBaseRef({ check_run: { pull_requests: [{ base: { ref: "main" } }] } }, {}), "main");
  assert.equal(prBaseRef({ check_suite: { pull_requests: [] } }, {}), null);
  assert.equal(prBaseRef({ check_run: { pull_requests: [{ base: { ref: "main" } }, { base: { ref: "dev" } }] } }, {}), null);
  assert.equal(prBaseRef({ issue: { number: 1, pull_request: { url: "https://example.invalid/pulls/1" } } }, { GITHUB_BASE_REF: "main" }), null);
  assert.equal(prBaseRef({ action: "go", client_payload: { ref: "main" } }, { GITHUB_BASE_REF: "main" }), null);
});
async function actionRun(eventName, event) {
  const ws = writeTree(tmpDir("rolelock-h3-act-"), { ...ORDERS, "supabase/config.toml": "", "supabase/functions/_shared/admin.ts": `${SB}\nexport ${ADM}\n`, "supabase/functions/f/index.ts": `import { admin } from "../_shared/admin.ts";\nDeno.serve(async (req) => { const { id } = await req.json(); await admin.from("orders").delete().eq("id", id); return new Response("ok"); });\n` });
  const first = await scanDir(ws);
  assert.equal(first.findings.length, 1);
  fs.writeFileSync(path.join(ws, ".launch-blockers-ignore"), `${first.findings[0].id}  added by the pull request author\n`);
  const temp = tmpDir("rolelock-h3-act-tmp-");
  const files = { GITHUB_OUTPUT: path.join(temp, "out.txt"), GITHUB_STEP_SUMMARY: path.join(temp, "summary.md"), GITHUB_EVENT_PATH: path.join(temp, "event.json") };
  fs.writeFileSync(files.GITHUB_EVENT_PATH, JSON.stringify({ repository: { visibility: "private" }, ...event }));
  let text = "";
  await main({ GITHUB_WORKSPACE: ws, RUNNER_TEMP: temp, GITHUB_EVENT_NAME: eventName, ROLELOCK_PATH: ".", ...files }, { write: (x) => void (text += x) });
  return { json: JSON.parse(fs.readFileSync(path.join(temp, "rolelock.json"), "utf8")), text };
}
const COMMENT_EVENTS = {
  issue_comment: { action: "created", issue: { number: 1, pull_request: { url: "https://example.invalid/pulls/1" } }, comment: { body: "/rolelock" } },
  check_suite: { action: "requested", check_suite: { head_branch: "feature", pull_requests: [] } },
  check_run: { action: "rerequested", check_run: { pull_requests: [] } },
  repository_dispatch: { action: "rolelock", client_payload: {} },
};
for (const [name, event] of Object.entries(COMMENT_EVENTS)) {
  test(`H3-12: a run on ${name} never applies the checked-out ignore file`, async () => {
    const { json, text } = await actionRun(name, event);
    assert.equal(json.verdict, "FINDINGS");
    assert.equal(json.ignored.length, 0);
    assert.ok(text.includes("Proposed suppressions"), text);
  });
}
test("H3-12: CONTROL, a push run applies the checked-out ignore file", async () => {
  const { json } = await actionRun("push", { ref: "refs/heads/main" });
  assert.equal(oldVerdict(json), "CLEAR");
  assert.equal(json.ignored.length, 1);
});

// ---------------------------------------------------------------------------------------------------------------
// H3-13, H3-14, H3-15: which entry file and import map the Supabase CLI deploys

const SHARED_ADMIN = `${SB}\nexport ${ADM}\n`;
const SHARED_ANON = `${SB}\nexport const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!);\n`;
const GET_ORDER = (imp = `import { admin } from "../_shared/admin.ts";`) => `${imp}\nDeno.serve(async (req) => {\n  const { orderId } = await req.json();\n  const { data } = await admin.from("orders").select("*").eq("id", orderId).single();\n  return Response.json(data);\n});\n`;
const SAFE_FN = `${SB}\nconst anon = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!);\nDeno.serve(async (req) => {\n  const { orderId } = await req.json();\n  const { data } = await anon.from("orders").select("*").eq("id", orderId).single();\n  return Response.json(data);\n});\n`;
const SURF = { ...ORDERS, "supabase/functions/_shared/admin.ts": SHARED_ADMIN, "supabase/functions/_shared/anon.ts": SHARED_ANON };
const partialDetails = (r) => r.notChecked.filter((n) => n.cause === "edge-function-partial").map((n) => n.detail);

test("H3-13: an entrypoint left in config.toml when config.json exists is NOT CHECKED, and the deployed index.ts is read", async () => {
  const r = await both({ ...SURF, "supabase/functions/get-order/index.ts": GET_ORDER(), "supabase/functions/get-order/handler.ts": SAFE_FN,
    "supabase/config.json": JSON.stringify({ project_id: "demo", functions: { "get-order": { verify_jwt: true } } }) + "\n",
    "supabase/config.toml": 'project_id = "demo"\n\n[functions.get-order]\nentrypoint = "./functions/get-order/handler.ts"\n' });
  notClear(r);
  assert.ok(partialDetails(r).includes("entrypoint-in-ignored-config"), JSON.stringify(sum(r)));
  cFinding(r);
});
test("H3-13: an import_map left in config.toml when config.json exists is NOT CHECKED", async () => {
  const r = await both({ ...SURF, "supabase/functions/get-order/index.ts": GET_ORDER(`import { admin } from "@db";`),
    "supabase/functions/get-order/deno.json": '{ "imports": { "@db": "../_shared/admin.ts" } }\n',
    "supabase/functions/legacy_map.json": '{ "imports": { "@db": "./_shared/anon.ts" } }\n',
    "supabase/config.json": '{ "project_id": "demo" }\n',
    "supabase/config.toml": 'project_id = "demo"\n\n[functions.get-order]\nimport_map = "./functions/legacy_map.json"\n' });
  notClear(r);
  assert.ok(partialDetails(r).includes("import-map-in-ignored-config"), JSON.stringify(sum(r)));
});
test("H3-13: an entrypoint set only in config.toml next to config.jsonc is NOT CHECKED", async () => {
  const r = await both({ ...SURF, "supabase/functions/get-order/index.ts": GET_ORDER(), "supabase/functions/get-order/handler.ts": SAFE_FN,
    "supabase/config.jsonc": '// made by supabase init\n{ "project_id": "demo", "functions": { "get-order": { "verify_jwt": true } } }\n',
    "supabase/config.toml": 'project_id = "demo"\n\n[functions.get-order]\nentrypoint = "./functions/get-order/handler.ts"\n' });
  notClear(r);
  assert.ok(partialDetails(r).includes("entrypoint-in-ignored-config"), JSON.stringify(sum(r)));
});
test("H3-13: CONTROL, config.json alone, and the same entrypoint in config.json and config.toml, read the deployed file quietly", async () => {
  hasFindings(await both({ ...SURF, "supabase/functions/get-order/index.ts": GET_ORDER(), "supabase/config.json": '{ "project_id": "demo" }\n' }));
  isClear(await both({ ...SURF, "supabase/functions/get-order/index.ts": GET_ORDER(), "supabase/functions/get-order/handler.ts": SAFE_FN,
    "supabase/config.json": JSON.stringify({ project_id: "demo", functions: { "get-order": { entrypoint: "functions/get-order/handler.ts" } } }) + "\n",
    "supabase/config.toml": 'project_id = "demo"\n\n[functions.get-order]\nentrypoint = "./functions/get-order/handler.ts"\n' }));
});

const ENTRY_ELSEWHERE = { ...SURF,
  "supabase/config.toml": 'project_id = "demo"\n\n[functions.get-order]\nentrypoint = "./functions/_handlers/get-order.ts"\n',
  "supabase/functions/_handlers/get-order.ts": GET_ORDER(`import { admin } from "@db";`),
  "supabase/functions/import_map.json": '{ "imports": { "@db": "./_shared/admin.ts" } }\n' };
test("H3-14: with the entry file elsewhere, a leftover map in functions/<name>/ doesn't decide the alias", async () => {
  const r = await both({ ...ENTRY_ELSEWHERE, "supabase/functions/get-order/deno.json": '{ "imports": { "@db": "../_shared/anon.ts" } }\n' });
  notClear(r);
  assert.ok(partialDetails(r).includes("import-map-ambiguous"), JSON.stringify(sum(r)));
  cFinding(r);
});
test("H3-14: supabase/functions/deno.json sending an alias somewhere else than the map the CLI passes is NOT CHECKED", async () => {
  const r = await both({ ...SURF, "supabase/config.toml": 'project_id = "demo"\n', "supabase/functions/get-order/index.ts": GET_ORDER(`import { admin } from "@db";`),
    "supabase/functions/import_map.json": '{ "imports": { "@db": "./_shared/admin.ts" } }\n',
    "supabase/functions/deno.json": '{ "compilerOptions": { "lib": ["deno.window"] }, "imports": { "@db": "./_shared/anon.ts" } }\n' });
  notClear(r);
  assert.ok(partialDetails(r).includes("import-map-ambiguous"), JSON.stringify(sum(r)));
});
test("H3-14: CONTROL, the map the CLI passes alone is followed, and maps that agree stay quiet", async () => {
  hasFindings(await both(ENTRY_ELSEWHERE));
  const agree = await both({ ...SURF, "supabase/config.toml": 'project_id = "demo"\n', "supabase/functions/get-order/index.ts": GET_ORDER(`import { admin } from "@db";\nimport { createClient as _c } from "@supabase/supabase-js";`),
    "supabase/functions/get-order/deno.json": '{ "imports": { "@db": "../_shared/admin.ts", "@supabase/supabase-js": "npm:@supabase/supabase-js@2.45.0" } }\n',
    "supabase/functions/import_map.json": '{ "imports": { "@db": "./_shared/admin.ts", "@supabase/supabase-js": "npm:@supabase/supabase-js@2" } }\n' });
  hasFindings(agree);
  assert.equal(agree.notChecked.length, 0, JSON.stringify(sum(agree)));
  isClear(await both({ ...SURF, "supabase/config.toml": 'project_id = "demo"\n', "supabase/functions/get-order/index.ts": GET_ORDER(`import { admin } from "@db";`),
    "supabase/functions/get-order/deno.json": '{ "imports": { "@db": "../_shared/anon.ts" } }\n' }));
});

const FLAG_TREE = (pkg, own = "../_shared/anon.ts") => ({ ...SURF, "supabase/config.toml": 'project_id = "demo"\n',
  "supabase/functions/get-order/index.ts": GET_ORDER(`import { admin } from "@db";`),
  "supabase/functions/get-order/deno.json": `{ "imports": { "@db": "${own}" } }\n`,
  "supabase/functions/import_map.prod.json": '{ "imports": { "@db": "./_shared/admin.ts" } }\n',
  ...(pkg ? { "package.json": JSON.stringify({ name: "shop", scripts: { "deploy:functions": pkg } }) + "\n" } : {}) });
test("H3-15: a deploy script's --import-map is the map that counts", async () => {
  for (const cmd of ["supabase functions deploy --import-map supabase/functions/import_map.prod.json", "npx supabase functions deploy get-order --import-map=./supabase/functions/import_map.prod.json"]) {
    const r = await both(FLAG_TREE(cmd));
    notClear(r, cmd);
    cFinding(r);
  }
});
test("H3-15: an --import-map value Rolelock can't follow is NOT CHECKED", async () => {
  for (const cmd of ["supabase functions deploy --import-map $IMPORT_MAP", "supabase functions deploy --import-map supabase/functions/missing.json"]) {
    const r = await both(FLAG_TREE(cmd));
    notClear(r, cmd);
    assert.ok(partialDetails(r).includes("import-map-deploy-flag"), JSON.stringify(sum(r)));
  }
});
test("H3-15: a deploy command split over lines (a backslash in a workflow or Makefile) is read", async () => {
  const wf = "on: push\njobs:\n  d:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          supabase functions deploy get-order \\\n            --import-map supabase/functions/import_map.prod.json\n";
  const mk = "deploy:\n\tsupabase functions deploy \\\n\t  --import-map supabase/functions/import_map.prod.json\n";
  for (const extra of [{ ".github/workflows/deploy.yml": wf }, { Makefile: mk }]) {
    const r = await both({ ...FLAG_TREE(null), ...extra });
    notClear(r, Object.keys(extra)[0]);
    cFinding(r);
  }
});
test("H3-15: an --import-map that can't be tied to a deploy command (a YAML folded block) is NOT CHECKED", async () => {
  const wf = "on: push\njobs:\n  d:\n    runs-on: ubuntu-latest\n    steps:\n      - run: >\n          supabase functions deploy get-order\n          --import-map supabase/functions/import_map.prod.json\n";
  const r = await both({ ...FLAG_TREE(null), ".github/workflows/deploy.yml": wf });
  notClear(r);
  assert.ok(partialDetails(r).includes("import-map-deploy-flag"), JSON.stringify(sum(r)));
});
// Since Hunt round 4 (H4-15) the prod map in these trees is compared with the function's own map wherever it is named:
// a deploy command Rolelock doesn't read (a shell script, a justfile, CI config) may pass it. These controls were CLEAR
// before; a serve-only, deno-only or other-function flag no longer proves the prod map is unused, so they are NOT
// CHECKED with import-map-ambiguous, never CLEAR.
test("H3-15: CONTROL, --import-map on functions serve or a deno command is local tooling (the prod map still counts, H4-15)", async () => {
  for (const cmd of ["supabase functions serve --import-map supabase/functions/import_map.prod.json", "deno run --import-map=supabase/functions/import_map.prod.json scripts/seed.ts"]) {
    const r = await both(FLAG_TREE(cmd));
    assert.equal(r.verdict, "NOT CHECKED", cmd);
    assert.ok(details(r).includes("edge-function-partial[import-map-ambiguous]"), cmd);
    assert.ok(!details(r).includes("edge-function-partial[import-map-deploy-flag]"), cmd);
  }
});
test("H3-15: CONTROL, the flag naming the function's own map, and a flag for another function, stay as before", async () => {
  for (const cmd of ["supabase functions deploy get-order --import-map supabase/functions/get-order/deno.json", "supabase functions deploy other-fn --import-map supabase/functions/import_map.prod.json"]) {
    const r = await both(FLAG_TREE(cmd));
    assert.equal(r.verdict, "NOT CHECKED", cmd);
    assert.ok(details(r).includes("edge-function-partial[import-map-ambiguous]"), cmd);
  }
  hasFindings(await both(FLAG_TREE(null, "../_shared/admin.ts")));
});

// ---------------------------------------------------------------------------------------------------------------
// The new reading limits print a fix hint in the text output (rule-partial and function-body-unread too)

test("H3: the new reading limits print a fix hint", async () => {
  for (const d of ["view-base-unresolved", "columns-unknown", "trigger-sets-column", "loop-target-unreadable", "postgres-call-not-read", "remote-helper-client", "entrypoint-in-ignored-config", "import-map-in-ignored-config", "import-map-ambiguous", "import-map-deploy-flag"]) assert.ok(Object.hasOwn(PARTIAL_HINT, d), d);
  const view = await both({ [M(1)]: BASE + LOCK + `create schema private;
create view private.profiles_base as select id, role, lower(display_name) from public.profiles;
create view public.my_profile as select id, lower from private.profiles_base where id = auth.uid();\n` });
  assert.match(render(view), /view-base-unresolved\]: make sure the migrations create every view/);
  const flag = await both(FLAG_TREE("supabase functions deploy --import-map $IMPORT_MAP"));
  assert.match(render(flag), /import-map-deploy-flag\]: point --import-map at a file inside supabase/);
});
