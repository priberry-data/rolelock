import { test } from "node:test";
import assert from "node:assert/strict";
import { ready } from "../helpers.mjs";
import { parseSqlFile } from "../../src/core/sql/parse.mjs";
import { buildModel, findFunctions } from "../../src/core/sql/state.mjs";
import { deriveMaps, functionEffects, policyRef } from "../../src/core/sql/derive.mjs";
import { summarisePlpgsql, resolveDynamic, templateShape, applyFormat, quoteIdent } from "../../src/core/sql/plpgsql.mjs";
import { tableKey, colKey, isCallerId, checkValues, literal, displayKey } from "../../src/core/sql/ast.mjs";
import { parseExpression } from "../../src/core/sql/parse.mjs";

await ready();
const model = (sql) => buildModel([parseSqlFile("supabase/migrations/1_m.sql", sql)]);
const expr = (text) => {
  const r = parseExpression(text);
  assert.equal(r.ok, true);
  return r.value;
};

const SQL = `create table public.profiles (id uuid primary key, role text, is_admin boolean default false);
alter table public.profiles enable row level security;
create function public.is_admin() returns boolean language sql stable security definer set search_path = '' as $$
  select coalesce((select is_admin from public.profiles where id = auth.uid()), false)
$$;
create policy "admin all" on public.profiles for all to authenticated using (public.is_admin());
create policy "own" on public.profiles for update using (id = (select auth.uid()));
create function public.set_role(uid uuid, r text) returns void language plpgsql security definer as $$
begin
  if not public.is_admin() then
    raise exception 'denied';
  end if;
  update public.profiles set role = r where id = uid;
end $$;
`;

test("PL/pgSQL summary: assignments, raises with conditions, file lines", () => {
  const m = model(SQL);
  const [f] = findFunctions(m, "public", "set_role");
  const p = f.body.plpgsql;
  assert.equal(p.raises.length, 1);
  assert.equal(p.raises[0].level, "exception");
  assert.equal(p.raises[0].line, 11);
  assert.equal(p.raises[0].conditions[0].kind, "if");
});

test("function effects: argument flows into a written column", () => {
  const m = model(SQL);
  const [f] = findFunctions(m, "public", "set_role");
  const e = functionEffects(m, f);
  assert.deepEqual(e.writes.map((w) => [w.op, displayKey(w.table), w.columns.map((c) => [c.column, c.fromArg])]), [["update", "public.profiles", [["role", "r"]]]]);
  assert.equal(e.writes[0].line, 13);
  assert.deepEqual(e.calls.map((c) => c.name), ["is_admin"]);
});

test("derived maps: readers, authorization inputs (through functions), policy calls, owner ties", () => {
  const m = model(SQL);
  const d = deriveMaps(m);
  const t = tableKey("public", "profiles");
  const auth = d.authInputs.get(colKey(t, "is_admin")) ?? [];
  assert.ok(auth.some((a) => a.kind === "function" && a.name === "is_admin"));
  assert.ok(auth.some((a) => a.kind === "policy" && a.name === "admin all"));
  assert.deepEqual(d.policyCalls.get(policyRef(t, "admin all")), ["public.is_admin()"]);
  assert.deepEqual(d.fnCalls.get("public.set_role(uuid,text)"), ["public.is_admin()"]);
  const ties = d.ownerTies.get(t);
  assert.ok(ties instanceof Map);
  assert.ok([...ties.keys()].includes("id"));
  assert.ok(d.columnReaders.get(colKey(t, "id")).length >= 2);
});

test("dynamic SQL: literal format() resolves; concatenated input stays unresolved", () => {
  const s = summarisePlpgsql("create function f() returns void language plpgsql as $$ begin execute format('grant select on %I to anon', 'x'); execute 'drop table ' || tg; end $$;");
  assert.equal(s.ok, true);
  const r = s.funcs[0].dynamic.map(resolveDynamic);
  assert.deepEqual(r[0], { kind: "resolved", sql: ["grant select on x to anon"] });
  assert.equal(r[1].kind, "unresolved");
  assert.equal(applyFormat("a %I b %L c %s %%", ["Tbl", "it's", "z"]), `a "Tbl" b 'it''s' c z %`);
  assert.equal(quoteIdent("abc"), "abc");
  assert.equal(quoteIdent("a b"), '"a b"');
  assert.ok(templateShape("grant select on %I to anon") !== undefined);
});

test("table loops over pg_tables are recognised", () => {
  const m = model(`create table public.a (id int); create table public.b (id int);
do $$ declare r record; begin
  for r in select tablename from pg_tables where schemaname = 'public' loop
    execute format('revoke all on public.%I from anon', r.tablename);
  end loop;
end $$;`);
  assert.equal(m.unknownEffects.length, 0, JSON.stringify(m.unknownEffects));
});

test("ast helpers: caller id shapes, check values, literals", () => {
  const w = (e) => e;
  assert.equal(isCallerId(w(expr("auth.uid()"))), true);
  assert.equal(isCallerId(w(expr("(select auth.uid())"))), true);
  assert.equal(isCallerId(w(expr("auth.uid()::text"))), true);
  assert.equal(isCallerId(w(expr("auth.jwt()->>'sub'"))), true);
  assert.equal(isCallerId(w(expr("now()"))), false);
  assert.deepEqual(checkValues(w(expr("role in ('user','admin')")), "role")?.sort(), ["admin", "user"]);
  assert.deepEqual(literal(w(expr("'x'"))), { kind: "string", value: "x" });
});
