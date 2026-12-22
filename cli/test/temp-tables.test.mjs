// TEMP tables have their own namespace. Up to 0.1.1 Rolelock read them as public tables, so DROP or ALTER on a
// temporary copy changed the real table, and a real finding on it came back CLEAR.
import { test } from "node:test";
import assert from "node:assert/strict";
import { scanObj, tmpDir, writeTree } from "./helpers.mjs";
import { scanDir } from "../src/io/index.mjs";

const FILE = "supabase/migrations/20260101000000_a.sql";
const LATER = "supabase/migrations/20260102000000_b.sql";
const HOLE = `create table public.profiles (id uuid primary key, role text default 'user');
alter table public.profiles enable row level security;
create policy own on public.profiles for update to authenticated using (auth.uid() = id);
create table public.invoices (id uuid);
alter table public.invoices enable row level security;
create policy admin_read on public.invoices for select to authenticated using (exists (select 1 from public.profiles p where p.id = auth.uid() and p.role = 'admin'));
`;
const brief = (r) => ({ verdict: r.verdict, findings: r.findings.map((f) => `${f.check}:${f.column?.table}.${f.column?.column}`).sort() });
async function both(tree) {
  const m = await scanObj(tree);
  const d = await scanDir(writeTree(tmpDir("rolelock-temp-"), tree));
  assert.deepEqual(brief(m), brief(d), "scan() and scanDir() disagree");
  return m;
}
const baseline = await both({ [FILE]: HOLE });

test("baseline: the hole is found", () => assert.ok(baseline.findings.length > 0));

const HIDERS = {
  "a temporary copy is dropped": "create temp table profiles as select * from public.profiles; drop table profiles;",
  "a temporary table is altered": "create temporary table profiles (id uuid, role text); alter table profiles drop column role;",
  "SELECT INTO TEMP, then dropped": "select * into temp profiles from public.profiles; drop table profiles;",
  "the pg_temp name is used": "create table pg_temp.profiles (id uuid, role text); alter table profiles drop column role;",
  "ON COMMIT DROP": "begin; create temp table profiles on commit drop as select * from public.profiles; alter table profiles drop column role; commit;",
  "a temporary view is dropped": "create temp view profiles as select * from public.invoices; drop view profiles;",
};
for (const [name, sql] of Object.entries(HIDERS)) {
  test(`does not hide a hole in the real table: ${name}`, async () => {
    assert.deepEqual(brief(await both({ [FILE]: HOLE + sql })), brief(baseline));
    assert.deepEqual(brief(await both({ [FILE]: HOLE, [LATER]: sql })), brief(baseline));
  });
}

test("a temporary table made first does not stop the real table being read", async () => {
  assert.deepEqual(brief(await both({ [FILE]: `create temp table profiles (id uuid);\n${HOLE}` })), brief(baseline));
});

const FIX = "alter table profiles drop column role cascade;";
test("control: a change to the real table still counts", async () => {
  const fixed = brief(await both({ [FILE]: HOLE + FIX }));
  assert.notDeepEqual(fixed, brief(baseline));
  // The name means the real table again once the temporary one is dropped, committed away, or its file has ended.
  const temp = "create temp table profiles (id uuid, role text)";
  assert.deepEqual(brief(await both({ [FILE]: `${HOLE}${temp}; drop table profiles; ${FIX}` })), fixed);
  assert.deepEqual(brief(await both({ [FILE]: `${HOLE}begin; ${temp} on commit drop; commit; ${FIX}` })), fixed);
  assert.deepEqual(brief(await both({ [FILE]: `${HOLE}${temp};`, [LATER]: FIX })), fixed);
});

test("a temporary role table is not reported: the API never serves it", async () => {
  const r = await both({ [FILE]: "create temp table user_roles (user_id uuid, role text);\ncreate table public.invoices (id uuid);\nalter table public.invoices enable row level security;" });
  assert.deepEqual(r.findings, []);
});
