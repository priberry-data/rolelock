import { test } from "node:test";
import assert from "node:assert/strict";
import { ready } from "../helpers.mjs";
import { parseSqlFile } from "../../src/core/sql/parse.mjs";
import { buildModel, hasPrivilege, canExecute, findFunctions, fnKey, resolveRelation, bodyChangesSchema } from "../../src/core/sql/state.mjs";
import { tableKey } from "../../src/core/sql/ast.mjs";

await ready();
const model = (...sqls) => buildModel(sqls.map((s, i) => parseSqlFile(`supabase/migrations/${i + 1}_m.sql`, s)));
const table = (m, name, schema = "public") => m.tables.get(tableKey(schema, name));

test("tables, columns, RLS and policies", () => {
  const m = model(`create table public.profiles (id uuid primary key, role text not null default 'user');
alter table public.profiles enable row level security;
create policy "upd" on public.profiles as permissive for update to authenticated using (id = auth.uid()) with check (id = auth.uid());
create policy "r" on profiles as restrictive for select using (true);`);
  const t = table(m, "profiles");
  assert.deepEqual([...t.columns.keys()], ["id", "role"]);
  assert.equal(t.rls.enabled, true);
  const upd = t.policies.get("upd");
  assert.equal(upd.permissive, true);
  assert.deepEqual(upd.roles, ["authenticated"]);
  assert.ok(upd.using && upd.withCheck);
  assert.equal(t.policies.get("r").permissive, false);
  assert.deepEqual(t.policies.get("r").roles, ["public"]);
});

test("Supabase default grants apply to new public tables with source 'default'", () => {
  const m = model("create table public.t (id int);");
  const p = hasPrivilege(table(m, "t"), "anon", "update", "id");
  assert.equal(p.granted, true);
  assert.equal(p.source, "default");
  assert.equal(p.via, "table");
});

test("REVOKE then column GRANT: only the granted column is writable", () => {
  const m = model(`create table public.p (id uuid, role text, bio text);
revoke all on public.p from anon, authenticated;
grant update (bio) on public.p to authenticated;`);
  const t = table(m, "p");
  assert.equal(hasPrivilege(t, "authenticated", "update", "role").granted, false);
  assert.equal(hasPrivilege(t, "authenticated", "update", "bio").via, "column");
  assert.equal(hasPrivilege(t, "anon", "select").granted, false);
});

test("a table-level REVOKE clears column grants; grants to PUBLIC count for every role", () => {
  const m = model(`create table public.p (id uuid, bio text);
revoke all on public.p from anon, authenticated;
grant update (bio) on public.p to authenticated;
revoke update on public.p from authenticated;
grant select on public.p to public;`);
  const t = table(m, "p");
  assert.equal(hasPrivilege(t, "authenticated", "update", "bio").granted, false);
  assert.equal(hasPrivilege(t, "anon", "select").role, "public");
});

test("REVOKE GRANT OPTION FOR does not remove the privilege", () => {
  const m = model(`create table public.p (id int);
revoke grant option for update on public.p from authenticated;`);
  assert.equal(hasPrivilege(table(m, "p"), "authenticated", "update").granted, true);
});

test("GRANT ALL TABLES IN SCHEMA reaches existing tables", () => {
  const m = model(`create table public.a (id int); create table public.b (id int);
revoke all on all tables in schema public from anon;
grant select on all tables in schema public to anon;`);
  assert.equal(hasPrivilege(table(m, "a"), "anon", "select").source, "explicit");
  assert.equal(hasPrivilege(table(m, "b"), "anon", "update").granted, false);
});

test("functions: PUBLIC and Supabase default EXECUTE; REVOKE FROM PUBLIC alone leaves anon", () => {
  const m = model(`create function public.f(a int) returns int language sql as $$ select a $$;
revoke execute on function public.f(int) from public;`);
  const [f] = findFunctions(m, "public", "f");
  assert.equal(f.key, "public.f(integer)");
  assert.equal(fnKey("public", "f", f.argTypes), f.key);
  const r = canExecute(f, "anon");
  assert.equal(r.granted, true);
  assert.equal(r.role, "anon");
  const m2 = model(`create function public.f(a int) returns int language sql as $$ select a $$;
revoke execute on function public.f(int) from public, anon, authenticated;`);
  assert.equal(canExecute(findFunctions(m2, "public", "f")[0], "authenticated").granted, false);
});

test("security definer, search_path and bodies are read", () => {
  const m = model(`create function public.g() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if new.role is distinct from old.role then raise exception 'no'; end if;
  return new;
end $$;`);
  const [g] = findFunctions(m, "public", "g");
  assert.equal(g.securityDefiner, true);
  assert.ok(Array.isArray(g.searchPath));
  assert.equal(g.returnsTrigger, true);
  assert.equal(g.body.read, "full");
  assert.equal(g.body.baseLine, 1);
  assert.equal(bodyChangesSchema(g), false);
});

test("triggers record timing, events, columns and level", () => {
  const m = model(`create table public.p (id uuid, role text);
create function public.g() returns trigger language plpgsql as $$ begin return new; end $$;
create trigger t1 before update of role on public.p for each row execute function public.g();
alter table public.p disable trigger t1;`);
  const [trg] = m.triggers.values();
  assert.equal(trg.timing, "before");
  assert.deepEqual([...trg.events], ["update"]);
  assert.deepEqual(trg.columns, ["role"]);
  assert.equal(trg.level, "row");
  assert.equal(trg.enabled, false);
});

test("views: security_invoker and base table", () => {
  const m = model(`create table public.p (id uuid, role text);
create view public.v with (security_invoker = true) as select id, role from public.p;`);
  const v = m.views.get(tableKey("public", "v"));
  assert.equal(v.securityInvoker, true);
  assert.ok(v.updatable);
});

test("renames, schema moves and drops follow the object", () => {
  const m = model(`create table public.a (id int, x text);
alter table public.a rename to b;
alter table public.b rename column x to y;
create schema private;
alter table public.b set schema private;
create table public.gone (id int);
drop table public.gone;`);
  assert.ok(table(m, "b", "private").columns.has("y"));
  assert.equal(table(m, "a"), undefined);
  assert.equal(table(m, "gone"), undefined);
  assert.equal(resolveRelation(m, { schema: null, name: "b" }), null);
});

test("would-errors: duplicates and missing objects", () => {
  const m = model(`create table public.a (id int);
create table public.a (id int);
create policy p on public.a using (true);
create policy p on public.a using (true);
alter table public.nope enable row level security;
alter table auth.users enable row level security;`);
  const codes = m.wouldErrors.map((w) => w.code);
  assert.ok(codes.length >= 3, JSON.stringify(m.wouldErrors));
  assert.ok(m.wouldErrors.every((w) => w.file && w.line));
  assert.ok(!m.wouldErrors.some((w) => w.line === 6));
});

test("DO blocks: static DDL applies; format() with literals resolves; unknown dynamic SQL is an unknown effect", () => {
  const m = model(`create table public.p (id int);
do $$ begin
  revoke all on public.p from anon;
  execute format('grant select on public.%I to anon', 'p');
end $$;
do $$ declare t text := current_setting('x'); begin execute 'grant all on public.p to anon ' || t; end $$;`);
  assert.equal(hasPrivilege(table(m, "p"), "anon", "select").source, "explicit");
  assert.ok(m.unknownEffects.length >= 1);
  assert.ok(m.unknownEffects.every((u) => u.line >= 1));
});

test("unmodelled statements that could change access are unknown effects; harmless ones are not", () => {
  const m = model(`create table public.p (id int);
create index on public.p (id);
comment on table public.p is 'x';
create rule r as on update to public.p do instead nothing;
grant authenticated to anon;`);
  const lines = m.unknownEffects.map((u) => u.line).sort();
  assert.deepEqual(lines, [4, 5]);
});

test("prototype-looking names are plain keys", () => {
  const m = model(`create table public."__proto__" (constructor text, "hasOwnProperty" int);
create policy "constructor" on public."__proto__" using (true);`);
  const t = table(m, "__proto__");
  assert.ok(t.columns.has("constructor"));
  assert.ok(t.policies.has("constructor"));
  assert.equal({}.polluted, undefined);
});

test("search_path set in a migration is used for unqualified names", () => {
  const m = model(`create schema app;
set search_path = app;
create table t (id int);`);
  assert.ok(table(m, "t", "app"));
});
