// 25 Dec 2026: two ways a project with something to look at still got CLEAR, found by trying the holes on real apps'
// SQL in a throwaway Postgres.
import { test } from "node:test";
import assert from "node:assert/strict";
import { scanObj as analyse } from "./helpers.mjs";
import { render as renderText } from "../src/io/index.mjs";

const M = "supabase/migrations/20260101000000_a.sql";
const sub = (check, cols = "plan text not null default 'free'") => `create table public.subscriptions (id uuid primary key, user_id uuid not null references auth.users(id), ${cols});
alter table public.subscriptions enable row level security;
create policy r on public.subscriptions for select to authenticated using (auth.uid() = user_id);
create policy u on public.subscriptions for update to authenticated using (auth.uid() = user_id) with check (${check});
`;
const reviewed = (r) => r.touchPoints.filter((t) => t.disposition === "unproven:user-writable-column").map((t) => t.reason ?? t.detail);

test("a plan users can set themselves is on the review list even when no SQL gates on it", async () => {
  const r = await analyse({ [M]: sub("auth.uid() = user_id") });
  assert.equal(r.verdict, "NOTHING FOUND");
  assert.equal(r.findings.length, 0);
  assert.deepEqual(reviewed(r), ["public.subscriptions.plan"]);
  assert.match(renderText(r), /public\.subscriptions\.plan: users can set it themselves, and nothing in supabase\/ gates on it: look for code in your app/);
});

test("not when users can't write it", async () => {
  const revoked = sub("auth.uid() = user_id") + "revoke update on public.subscriptions from authenticated, anon;\ngrant update (id) on public.subscriptions to authenticated;\n";
  for (const sql of [revoked, sub("auth.uid() = user_id").replace(/create policy u[^;]*;/, "")]) assert.deepEqual(reviewed(await analyse({ [M]: sql })), []);
});

test("a role on a table about people is listed; a job title on a testimonial is not", async () => {
  const open = (t) => `create table public.${t} (id uuid primary key, name text, role text);\nalter table public.${t} enable row level security;\ncreate policy a on public.${t} for all to authenticated using (true) with check (true);\n`;
  assert.deepEqual(reviewed(await analyse({ [M]: open("profiles") })), ["public.profiles.role"]);
  assert.equal((await analyse({ [M]: open("testimonials") })).verdict, "CLEAR");
  assert.deepEqual(reviewed(await analyse({ [M]: open("orders").replace("role text", "status text, max_items int, balance numeric") })), ["public.orders.balance"], "a status or a limit on ordinary data is left out");
});

test("SQL in the migrations folder that the CLI would skip is NOT CHECKED, never CLEAR", async () => {
  const r = await analyse({ "supabase/migrations/complete_database.sql": sub("auth.uid() = user_id") });
  assert.equal(r.verdict, "NOT CHECKED");
  assert.ok(r.notChecked.some((n) => n.cause === "migrations-not-applied"));
  const some = await analyse({ [M]: "create table public.notes (id uuid);\n", "supabase/migrations/notes.sql": "select 1;" });
  assert.ok(!some.notChecked.some((n) => n.cause === "migrations-not-applied"), "some are applied: the others are listed as before");
});

test("a write Rolelock couldn't prove says who can call the function it sits in", async () => {
  const sql = (end, body = "update public.profiles set role = r where id = u") => `create table public.profiles (id uuid primary key references auth.users(id), role text not null default 'user');
alter table public.profiles enable row level security;
create policy own on public.profiles for select to authenticated using (auth.uid() = id);
create function public.set_role(u uuid, r text) returns void language sql security definer as $$ ${body} $$;
${end}`;
  const F = "public.set_role(uuid, text)";
  const by = async (end) => (await analyse({ [M]: sql(end) })).touchPoints.find((t) => t.kind === "privileged-write")?.callable ?? null;
  const anyone = { function: "set_role", by: "anyone" };
  assert.deepEqual(await by(""), anyone);
  // Supabase grants anon by name too, so taking it from PUBLIC alone changes nothing; nor does anon alone.
  assert.deepEqual(await by(`revoke execute on function ${F} from public;`), anyone);
  assert.deepEqual(await by(`revoke execute on function ${F} from anon;`), anyone);
  assert.deepEqual(await by(`revoke execute on function ${F} from public, anon;`), { function: "set_role", by: "signed-in" });
  assert.equal(await by(`revoke execute on function ${F} from public, anon, authenticated;`), null);
  const r = await analyse({ [M]: sql("") });
  assert.equal(r.verdict, "NOTHING FOUND");
  assert.match(renderText(r), /Anyone, signed in or not, can call set_role\(\); check who it lets through\. Fix: set the column/);
});

// Read literally, "raise an error when role is set" refuses the default too: every sign-up then fails with "role cannot
// be set" (tried on a real Postgres), while Rolelock calls the guard fine.
test("fix prompts that suggest a guard trigger say to let the column's default through on insert", async () => {
  const base = (table, col, def) => `create table public.${table} (id uuid primary key references auth.users(id), ${col} text not null default '${def}');
alter table public.${table} enable row level security;
create policy u on public.${table} for update to authenticated using (auth.uid() = id) with check (auth.uid() = id);
create table public.gated (id int);
alter table public.gated enable row level security;
create policy g on public.gated for select to authenticated using (exists (select 1 from public.${table} p where p.id = auth.uid() and p.${col} = 'x'));
`;
  for (const [table, col, def] of [["profiles", "role", "user"], ["profiles", "plan", "free"], ["profiles", "is_approved", "no"]]) {
    const r = await analyse({ [M]: base(table, col, def) });
    const f = r.findings.find((x) => /guard trigger|BEFORE INSERT OR UPDATE/.test(x.prompt));
    assert.ok(f, `${col}: a finding whose prompt suggests a guard`);
    assert.match(f.prompt, /On insert, the trigger must allow the column's default value, or new sign-ups will fail: test one sign-up afterwards\./, col);
  }
});
