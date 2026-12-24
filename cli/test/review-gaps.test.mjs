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
