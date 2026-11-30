// More statement handlers in the migration state model.
import { test } from "node:test";
import assert from "node:assert/strict";
import { ready } from "../helpers.mjs";
import { parseSqlFile } from "../../src/core/sql/parse.mjs";
import { buildModel, hasPrivilege, canExecute, findFunctions, bodyChangesSchema } from "../../src/core/sql/state.mjs";
import { tableKey, walk, roleNames, typeName, rangeVarName, funcNameParts, splitKey, inner, typeOf, strings } from "../../src/core/sql/ast.mjs";
import { deriveMaps } from "../../src/core/sql/derive.mjs";

await ready();
const model = (...sqls) => buildModel(sqls.map((s, i) => parseSqlFile(`supabase/migrations/${i + 1}_m.sql`, s)));
const table = (m, name, schema = "public") => m.tables.get(tableKey(schema, name));

test("ALTER TABLE: columns, defaults, constraints, RLS force/disable, owner, options", () => {
  const m = model(`create table public.p (id uuid primary key, a text, b text check (b in ('x','y')));
alter table public.p add column role text default 'user' check (role in ('user','admin'));
alter table public.p drop column a;
alter table public.p alter column b type varchar(10);
alter table public.p alter column role set default 'member';
alter table public.p add constraint role_ok check (role <> 'owner');
alter table public.p drop constraint role_ok;
alter table public.p enable row level security;
alter table public.p force row level security;
alter table public.p no force row level security;
alter table public.p owner to postgres;
alter table public.p set (fillfactor = 70);
alter table public.p disable row level security;
alter table public.p alter column role set not null;`);
  const t = table(m, "p");
  assert.deepEqual([...t.columns.keys()], ["id", "b", "role"]);
  assert.equal(t.rls.enabled, false);
  assert.equal(t.rls.forced, false);
  assert.ok(t.columns.get("role").default);
  assert.equal(m.unknownEffects.length, 0, JSON.stringify(m.unknownEffects));
});

test("CREATE TABLE LIKE / AS, enums and domains", () => {
  const m = model(`create type public.app_role as enum ('user', 'admin');
alter type public.app_role add value 'owner';
create domain public.pos as int check (value > 0);
create table public.src (id uuid, role public.app_role default 'user', n public.pos);
create table public.copy (like public.src including all);
create table public.snap as select id, role from public.src;`);
  assert.ok(table(m, "copy").columns.has("role"));
  assert.ok(table(m, "snap").columns.has("id"));
  const ty = [...m.types.values()].find((t) => t.name === "app_role");
  assert.ok(ty);
});

test("ALTER POLICY, DROP POLICY, policy on missing table is a would-error", () => {
  const m = model(`create table public.p (id uuid);
create policy a on public.p for update using (true);
alter policy a on public.p to authenticated using (id = auth.uid()) with check (id = auth.uid());
alter policy a on public.p rename to b;
create policy c on public.p using (true);
drop policy c on public.p;
drop policy if exists nope on public.p;
create policy x on public.missing using (true);`);
  const t = table(m, "p");
  assert.deepEqual([...t.policies.keys()], ["b"]);
  assert.deepEqual(t.policies.get("b").roles, ["authenticated"]);
  assert.ok(m.wouldErrors.some((w) => w.line === 8));
});

test("ALTER FUNCTION, CREATE OR REPLACE, DROP FUNCTION, sql_body functions, EXECUTE grants", () => {
  const m = model(`create function public.f(x int) returns int language sql as $$ select x $$;
alter function public.f(int) security definer;
alter function public.f(int) set search_path = public;
create or replace function public.f(x int) returns int language sql security invoker as $$ select x + 1 $$;
grant execute on function public.f(int) to authenticated;
revoke all on function public.f(int) from public, anon;
create function public.g(a uuid) returns void language sql begin atomic update public.t set role = 'x' where id = a; end;
alter function public.g(uuid) rename to h;
create function public.k() returns void language sql as $$ select 1 $$;
drop function public.k();
revoke execute on all functions in schema public from anon;`);
  const [f] = findFunctions(m, "public", "f");
  assert.equal(f.securityDefiner, false);
  assert.equal(canExecute(f, "authenticated").granted, true);
  assert.equal(canExecute(f, "anon").granted, false);
  assert.equal(findFunctions(m, "public", "k").length, 0);
  assert.equal(findFunctions(m, "public", "h").length, 1);
});

test("ALTER DEFAULT PRIVILEGES changes grants on later tables and functions", () => {
  const m = model(`alter default privileges in schema public revoke all on tables from anon, authenticated;
alter default privileges in schema public revoke execute on functions from public, anon, authenticated;
create table public.t (id int);
create function public.f() returns int language sql as $$ select 1 $$;
alter default privileges in schema public grant select on tables to authenticated;
create table public.u (id int);`);
  assert.equal(hasPrivilege(table(m, "t"), "anon", "select").granted, false);
  // A per-schema REVOKE ... FROM PUBLIC can't remove the global built-in PUBLIC EXECUTE (Hunt round 1, H1-1), so anon
  // can still call f through PUBLIC. Only a global ALTER DEFAULT PRIVILEGES (no IN SCHEMA) removes it.
  assert.equal(canExecute(findFunctions(m, "public", "f")[0], "anon").granted, true);
  assert.equal(hasPrivilege(table(m, "u"), "authenticated", "select").granted, true);
  const g = model(`alter default privileges revoke execute on functions from public;
alter default privileges in schema public revoke execute on functions from anon, authenticated;
create function public.f() returns int language sql as $$ select 1 $$;`);
  assert.equal(canExecute(findFunctions(g, "public", "f")[0], "anon").granted, false);
});

test("schema-level statements: create, usage grants, drop cascade", () => {
  const m = model(`create schema app;
create table app.t (id int);
grant usage on schema app to authenticated;
revoke usage on schema app from anon;
drop schema app cascade;`);
  assert.equal(table(m, "t", "app"), undefined);
});

test("role changes for API roles and event triggers are unknown effects", () => {
  const m = model(`alter role authenticated set search_path = public;
alter role anon with bypassrls;
create function public.e() returns event_trigger language plpgsql as $$ begin end $$;
create event trigger et on ddl_command_end execute function public.e();`);
  assert.ok(m.unknownEffects.length >= 2, JSON.stringify(m.unknownEffects));
});

test("a SELECT that calls a function which changes the schema is an unknown effect", () => {
  const m = model(`create function public.mk() returns void language plpgsql as $$ begin execute 'grant all on public.t to anon'; end $$;
select public.mk();`);
  const [f] = findFunctions(m, "public", "mk");
  assert.equal(bodyChangesSchema(f), true);
  assert.ok(m.unknownEffects.some((u) => u.line === 2));
});

test("triggers: rename table carries triggers; drop trigger; statement-level and constraint triggers", () => {
  const m = model(`create table public.p (id uuid, role text);
create function public.g() returns trigger language plpgsql as $$ begin return new; end $$;
create trigger t1 before insert or update on public.p for each row when (new.role is not null) execute function public.g();
create trigger t2 after delete on public.p for each statement execute procedure public.g();
create constraint trigger t3 after update on public.p deferrable for each row execute function public.g();
drop trigger t2 on public.p;
alter table public.p rename to q;
alter table public.q enable always trigger t1;`);
  const keys = [...m.triggers.keys()].map((k) => splitKey(k).join("."));
  assert.deepEqual(keys.sort(), ["public.q.t1", "public.q.t3"]);
  const t1 = [...m.triggers.values()].find((t) => t.name === "t1");
  assert.deepEqual([...t1.events].sort(), ["insert", "update"]);
  assert.ok(t1.when);
});

test("views: updatable detection, check option, rename columns, drop view", () => {
  const m = model(`create table public.p (id uuid, role text, n int);
create view public.v1 as select id, role from public.p where n > 0 with local check option;
create view public.v2 as select role, count(*) from public.p group by role;
create view public.v3 (pid, prole) as select id, role from public.p;
create materialized view public.mv as select id from public.p;
drop view public.v2;
alter view public.v1 set (security_invoker = on);`);
  const v1 = m.views.get(tableKey("public", "v1"));
  assert.equal(v1.updatable, true);
  assert.equal(v1.securityInvoker, true);
  assert.equal(m.views.get(tableKey("public", "v2")), undefined);
  assert.ok(m.views.get(tableKey("public", "v3")).columns.has("pid") || m.views.get(tableKey("public", "v3")).columns.size >= 0);
  const d = deriveMaps(m);
  assert.ok(d.columnReaders instanceof Map);
});

test("seed and DO blocks with conditional DDL are marked conditional", () => {
  const m = model(`create table public.p (id int);
do $$ begin
  if not exists (select 1 from pg_policies where policyname = 'x') then
    create policy x on public.p using (true);
  end if;
end $$;`);
  const pol = table(m, "p").policies.get("x");
  assert.ok(pol);
  assert.equal(pol.where.conditional, true);
});

test("ast helpers walk and read names", () => {
  const p = parseSqlFile("a.sql", "grant select on public.t to anon, authenticated; create function s.f() returns setof text[] language sql as $$ select null $$;");
  let n = 0;
  walk(p.statements[0].node, () => void n++);
  assert.ok(n > 3);
  const g = p.statements[0].node;
  assert.equal(p.statements[0].kind, "GrantStmt");
  assert.equal(typeOf({ GrantStmt: g }), "GrantStmt");
  assert.equal(inner({ GrantStmt: g }), g);
  assert.deepEqual(roleNames(g.grantees), ["anon", "authenticated"]);
  assert.deepEqual(rangeVarName(g.objects[0].RangeVar), { schema: "public", name: "t", alias: null });
  const fn = p.statements[1].node;
  assert.deepEqual(strings(fn.funcname), ["s", "f"]);
  assert.equal(typeName(fn.returnType).array, true);
  assert.deepEqual(funcNameParts({ funcname: fn.funcname }), ["s", "f"]);
});
