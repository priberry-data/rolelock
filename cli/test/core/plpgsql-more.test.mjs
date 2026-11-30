import { test } from "node:test";
import assert from "node:assert/strict";
import { ready } from "../helpers.mjs";
import { parseSqlFile } from "../../src/core/sql/parse.mjs";
import { buildModel, findFunctions } from "../../src/core/sql/state.mjs";
import { functionEffects, deriveMaps, collectRefs } from "../../src/core/sql/derive.mjs";
import { summarisePlpgsql, resolveDynamic, tableLoopShape } from "../../src/core/sql/plpgsql.mjs";
import { tableKey, colKey } from "../../src/core/sql/ast.mjs";

await ready();
const model = (sql) => buildModel([parseSqlFile("supabase/migrations/1_m.sql", sql)]);

test("guard trigger: NEW/OLD assignments, elsif raises, loops and exception blocks", () => {
  const m = model(`create table public.p (id uuid, role text, plan text, credits int);
create function public.guard() returns trigger language plpgsql as $$
declare
  i int := 0;
  r record;
begin
  if tg_op = 'INSERT' then
    new.role := 'user';
  elsif new.role is distinct from old.role then
    raise exception 'role is locked';
  else
    new.plan = old.plan;
  end if;
  case when new.credits < 0 then raise exception 'neg'; else null; end case;
  while i < 3 loop i := i + 1; end loop;
  for r in select * from public.p loop perform 1; end loop;
  foreach i in array array[1,2] loop null; end loop;
  begin
    update public.p set credits = 0 where id = new.id;
  exception when others then
    raise notice 'x';
  end;
  return new;
end $$;
create trigger g before insert or update on public.p for each row execute function public.guard();`);
  const [f] = findFunctions(m, "public", "guard");
  const s = f.body.plpgsql;
  const targets = s.assigns.map((a) => [a.target.record, a.target.field]).filter((x) => x[0]);
  assert.deepEqual(targets, [["new", "role"], ["new", "plan"]]);
  const levels = s.raises.map((r) => r.level);
  assert.ok(levels.includes("exception") && levels.includes("notice"));
  const roleRaise = s.raises.find((r) => r.line === 10);
  assert.ok(roleRaise, JSON.stringify(s.raises.map((r) => r.line)));
  const e = functionEffects(m, f);
  assert.ok(e.newOld.length >= 2);
  assert.ok(e.writes.some((w) => w.op === "update" && w.columns.some((c) => c.column === "credits")));
});

test("dynamic SQL: EXECUTE USING with a fixed template, table loops over information_schema", () => {
  const s = summarisePlpgsql(`create function f() returns void language plpgsql as $$
declare t record;
begin
  execute 'update public.p set role = $1 where id = $2' using 'x', auth.uid();
  for t in select table_name from information_schema.tables where table_schema = 'public' loop
    execute format('alter table public.%I enable row level security', t.table_name);
  end loop;
end $$;`);
  assert.equal(s.ok, true);
  const d = s.funcs[0].dynamic.map(resolveDynamic);
  assert.equal(d[0].kind, "resolved");
  assert.equal(d[1].kind, "table-loop");
  assert.equal(d[1].schema, "public");
  assert.equal(tableLoopShape(null), null);
});

test("bad PL/pgSQL is reported, not thrown", () => {
  const s = summarisePlpgsql("create function f() returns void language plpgsql as $$ begin if then end $$;");
  assert.equal(s.ok, false);
  const m = model("create function public.f() returns void language plpgsql as $$ begin if then end $$;");
  const [f] = findFunctions(m, "public", "f");
  assert.notEqual(f.body.read, "full");
});

test("derive: joins, CTEs, subqueries, INSERT ... SELECT and DELETE resolve to columns", () => {
  const m = model(`create table public.p (id uuid, role text, org uuid);
create table public.m (org uuid, uid uuid, is_admin boolean);
create function public.x(target uuid) returns void language sql security definer as $$
  with a as (select org from public.m where uid = auth.uid() and is_admin)
  update public.p set role = 'admin' from a where p.org = a.org and p.id = target;
  insert into public.m (org, uid, is_admin) select org, target, true from public.p where id = auth.uid();
  delete from public.m where uid = target and exists (select 1 from public.p q where q.id = auth.uid());
$$;
create policy pp on public.p for update using (exists (select 1 from public.m mm join public.p pp on pp.org = mm.org where mm.uid = auth.uid() and mm.is_admin));`);
  const [f] = findFunctions(m, "public", "x");
  const e = functionEffects(m, f);
  assert.deepEqual(e.writes.map((w) => w.op).sort(), ["delete", "insert", "update"]);
  const ins = e.writes.find((w) => w.op === "insert");
  assert.ok(ins.columns.some((c) => c.column === "uid" && c.fromArg === "target"));
  const d = deriveMaps(m);
  assert.ok((d.authInputs.get(colKey(tableKey("public", "m"), "is_admin")) ?? []).length >= 1);
  assert.ok(e.callerCompares.length >= 1);
});

test("collectRefs is bounded and never throws on odd trees", () => {
  const m = model("create table public.p (id int);");
  const r = collectRefs({ A_Const: { ival: { ival: 1 } } }, { model: m, frames: [], params: new Map(), searchPath: ["public"] });
  assert.deepEqual(r.columns, []);
});
