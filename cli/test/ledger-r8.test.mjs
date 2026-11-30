// Ledger round 8 (30 Nov 2026; docs/SECURITY-REVIEW.md "Ledger review fixes, 30 Nov 2026"). Adversarial reviewers
// found false CLEARs after the ledger refinements. Each variant here was CLEAR before this round and must not be now;
// the nearest safe twin is pinned beside it where one exists. Every case runs in memory (scan) and from disk
// (scanDir) and the two must agree. All data is synthetic: names, tables and values are made up for these shapes.
import { test } from "node:test";
import assert from "node:assert/strict";
import { scanObj, tmpDir, writeTree, oldVerdict, limitsOf } from "./helpers.mjs";
import { scanDir } from "../src/io/index.mjs";

const disk = (tree, opts = {}) => scanDir(writeTree(tmpDir("rolelock-r8-"), tree), opts);
const sum = (r) => ({ verdict: r.verdict, findings: r.findings.map((f) => `${f.check}:${f.shape}@${f.where}`).sort(), nc: r.notChecked.map((n) => `${n.cause}${n.file ? "@" + n.file : ""}${n.line ? ":" + n.line : ""}${n.detail ? "[" + n.detail + "]" : ""}`).sort() });
async function both(tree, opts = {}) {
  const m = await scanObj(tree, opts);
  const d = await disk(tree, opts);
  assert.deepEqual(sum(m), sum(d), "scan() and scanDir() disagree");
  assert.deepEqual(m.read.ledger, d.read.ledger, "scan() and scanDir() ledgers disagree");
  assert.deepEqual(m.touchPoints, d.touchPoints, "scan() and scanDir() touch points disagree");
  return m;
}
const show = (r) => JSON.stringify(sum(r));
// R8_SOFT=1 lists every failing variant instead of stopping at the first (used to check which ones were red).
const soft = (ok, msg) => (process.env.R8_SOFT ? ok || console.log(`R8 RED: ${msg}`) : assert.ok(ok, msg));
const isClear = (r, label = "") => soft(oldVerdict(r) === "CLEAR", `${label} ${show(r)}`);
const notClear = (r, label = "") => soft(oldVerdict(r) !== "CLEAR", `${label} ${show(r)}`);
const M = (n) => `supabase/migrations/2024020${n}000000_m${n}.sql`;

// ---------------------------------------------------------------------------------------------------------------
// Fresh parent: the proof is withdrawn. Whether a reader is "scoped to one parent" can't be told from the SQL with a
// deny-list (tautologies, joins to the parent, caller-chosen keys, views, loops all passed), so a trigger that makes
// the creator 'owner' of the row just made is NOT CHECKED again, whatever the readers look like.

const SPACE = (extra = "", { trig = "after insert", vals = "new.id, auth.uid(), 'owner'", into = "seats (space_id, user_id, role)" } = {}) => ({ [M(1)]: `create table public.spaces (id uuid primary key default gen_random_uuid(), name text);
alter table public.spaces enable row level security;
create policy ins on public.spaces for insert to authenticated with check (true);
revoke insert, update on public.spaces from authenticated, anon;
grant insert (name) on public.spaces to authenticated;
create table public.seats (id uuid primary key default gen_random_uuid(), space_id uuid references public.spaces, user_id uuid references auth.users, role text not null default 'member');
alter table public.seats enable row level security;
create policy read_own on public.seats for select to authenticated using (user_id = auth.uid());
create policy sel on public.spaces for select to authenticated using (exists (select 1 from public.seats s where s.space_id = spaces.id and s.user_id = auth.uid()));
create table public.global_docs (id uuid primary key, body text);
alter table public.global_docs enable row level security;
create table public.role_caps (role text primary key, can_read boolean not null default false);
create function public.on_space() returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.${into} values (${vals});
  return new;
end $$;
create trigger t_space ${trig} on public.spaces for each row execute function public.on_space();
${extra}` });
const ncWrite = (r, label) => soft(oldVerdict(r) !== "CLEAR" && limitsOf(r).some((n) => n.cause === "privileged-write-value-unproven"), `${label} ${show(r)}`);
const G = (using) => `create policy g on public.global_docs for select to authenticated using (${using});\n`;

test("fresh parent withdrawn: tautological, joined, caller-keyed, view, loop and getter readers of the owner seat are not CLEAR", async () => {
  const cases = [
    ["in list self", G("exists (select 1 from public.seats where space_id in (space_id) and user_id = auth.uid() and role = 'owner')")],
    ["coalesce self", G("exists (select 1 from public.seats where space_id = coalesce(space_id, space_id) and user_id = auth.uid() and role = 'owner')")],
    ["subselect self", G("exists (select 1 from public.seats s where s.space_id = (select s.space_id) and s.user_id = auth.uid() and s.role = 'owner')")],
    ["join parent", G("exists (select 1 from public.seats s join public.spaces w on s.space_id = w.id where s.user_id = auth.uid() and s.role = 'owner')")],
    ["comma join", G("exists (select 1 from public.seats s, public.spaces w where s.space_id = w.id and s.user_id = auth.uid() and s.role = 'owner')")],
    ["first space fn", "create function public.my_space() returns uuid language sql stable security definer set search_path = public as $$ select space_id from public.seats where user_id = auth.uid() limit 1 $$;\n" + G("exists (select 1 from public.seats where space_id = public.my_space() and user_id = auth.uid() and role = 'owner')")],
    ["optional param", "create function public.is_owner_of(w uuid default null) returns boolean language sql stable security definer set search_path = public as $$ select exists (select 1 from public.seats where space_id = coalesce(w, space_id) and user_id = auth.uid() and role = 'owner') $$;\n" + G("public.is_owner_of()")],
    ["cross alias", G("exists (select 1 from public.seats a, public.seats b where a.space_id = '00000000-0000-0000-0000-000000000001' and b.user_id = auth.uid() and b.role = 'owner')")],
    ["using join", G("exists (select 1 from public.seats s join public.role_caps c using (role) where s.user_id = auth.uid() and c.can_read)")],
    ["natural join", G("exists (select 1 from public.seats natural join public.role_caps where user_id = auth.uid() and can_read)")],
    ["view hop", "create view public.my_owned as select s.user_id, s.role from public.seats s join public.spaces w on w.id = s.space_id;\n" + G("exists (select 1 from public.my_owned where user_id = auth.uid() and role = 'owner')")],
    ["matview", "create materialized view public.owner_ids as select user_id from public.seats where role = 'owner';\n" + G("auth.uid() in (select user_id from public.owner_ids)")],
    ["getter looped", "create function public.my_role_in(w uuid) returns text language sql stable security definer set search_path = public as $$ select role from public.seats where space_id = w and user_id = auth.uid() $$;\n" + G("exists (select 1 from public.spaces w where public.my_role_in(w.id) = 'owner')")],
    ["plpgsql loop", "create function public.owns_any() returns boolean language plpgsql stable security definer set search_path = public as $$\ndeclare w uuid;\nbegin\n  for w in select id from public.spaces loop\n    if exists (select 1 from public.seats where space_id = w and user_id = auth.uid() and role = 'owner') then return true; end if;\n  end loop;\n  return false;\nend $$;\n" + G("public.owns_any()")],
    ["rpc caller key", "create function public.is_space_owner(w uuid) returns boolean language sql stable security definer set search_path = public as $$ select exists (select 1 from public.seats where space_id = w and user_id = auth.uid() and role = 'owner') $$;\ncreate function public.read_all(w uuid) returns setof public.global_docs language plpgsql security definer set search_path = public as $$\nbegin\n  if not public.is_space_owner(w) then raise exception 'no'; end if;\n  return query select * from public.global_docs;\nend $$;\ngrant execute on function public.read_all(uuid) to authenticated;\n"],
    ["header key", G("exists (select 1 from public.seats where space_id = (current_setting('request.headers', true)::json->>'x-space')::uuid and user_id = auth.uid() and role = 'owner')")],
  ];
  for (const [label, sql] of cases) ncWrite(await both(SPACE(sql)), label);
});
test("fresh parent withdrawn: the plain owner-of-the-new-row trigger is NOT CHECKED even with only keyed readers", async () => {
  ncWrite(await both(SPACE("create function public.is_owner(w uuid) returns boolean language sql stable security definer set search_path = public as $$ select exists (select 1 from public.seats where space_id = w and user_id = auth.uid() and role = 'owner') $$;\ncreate policy del on public.spaces for delete to authenticated using (public.is_owner(id));\n")), "keyed reader only");
});
test("fresh parent withdrawn: a parent keyed by the caller's own id (re-insertable profile) is NOT CHECKED", async () => {
  const tree = { [M(1)]: `create table public.profiles (id uuid primary key default auth.uid(), name text);
alter table public.profiles enable row level security;
create policy ins on public.profiles for insert to authenticated with check (id = auth.uid());
create policy del on public.profiles for delete to authenticated using (id = auth.uid());
create table public.user_roles (id uuid primary key default gen_random_uuid(), profile_id uuid references public.profiles on delete cascade, role text not null default 'user');
alter table public.user_roles enable row level security;
create policy r on public.user_roles for select to authenticated using (profile_id = auth.uid());
create table public.global_docs (id uuid primary key, body text);
alter table public.global_docs enable row level security;
create policy g on public.global_docs for select to authenticated using (exists (select 1 from public.user_roles where profile_id = auth.uid() and role = 'admin'));
create function public.on_profile() returns trigger language plpgsql security definer set search_path = public as $$
begin insert into public.user_roles (profile_id, role) values (new.id, 'admin'); return new; end $$;
create trigger t_p after insert on public.profiles for each row execute function public.on_profile();
` };
  ncWrite(await both(tree), "user-keyed parent");
});
test("fresh parent withdrawn: edge readers (embedded select, request key, .or filter) do not make it CLEAR", async () => {
  const SB = 'import { createClient } from "npm:@supabase/supabase-js@2";';
  const ADMIN = 'const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);';
  const GU = `const { data: { user } } = await admin.auth.getUser(req.headers.get("Authorization")!.replace("Bearer ", ""));\n  if (!user) return new Response("sign in", { status: 401 });`;
  for (const [label, q] of [
    ["embed", `const { data: w } = await admin.from("spaces").select("id, seats(role, user_id)");\n  const ok = (w ?? []).some((x: any) => x.seats.some((s: any) => s.user_id === user.id && s.role === "owner"));`],
    ["body key", `const { data: s } = await admin.from("seats").select("id").eq("space_id", body.space).eq("user_id", user.id).eq("role", "owner");\n  const ok = !!s?.length;`],
    ["or filter", `const { data: s } = await admin.from("seats").select("space_id").or("role.eq.owner").eq("user_id", user.id);\n  const ok = !!s?.length;`],
  ]) {
    const tree = { ...SPACE(), "supabase/functions/f/index.ts": `${SB}\n${ADMIN}\nDeno.serve(async (req) => {\n  const body = await req.json();\n  ${GU}\n  ${q}\n  if (!ok) return new Response("no", { status: 403 });\n  const { data: docs } = await admin.from("global_docs").select("*");\n  return new Response(JSON.stringify(docs));\n});\n` };
    notClear(await both(tree), label);
  }
});

// ---------------------------------------------------------------------------------------------------------------
// Sign-up baseline: the written value is judged as the column's type reads it, and DEFAULT as the column's default

const SIGNUP = ({ cols = "id, role", vals = "new.id, 'reader'", extraCols = "", extra = "", gate = "role = 'reader'" } = {}) => ({ [M(1)]: `create table public.profiles (id uuid primary key references auth.users on delete cascade, role text not null default 'user'${extraCols});
alter table public.profiles enable row level security;
create policy "own row read" on public.profiles for select to authenticated using (id = auth.uid());
revoke insert, update on public.profiles from authenticated, anon;
create table public.vault (id uuid primary key, body text);
alter table public.vault enable row level security;
create policy l on public.vault for select to authenticated using (exists (select 1 from public.profiles where id = auth.uid() and ${gate}));
${extra}create function public.handle_new_user() returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (${cols}) values (${vals});
  return new;
end $$;
create trigger on_auth_user_created after insert on auth.users for each row execute function public.handle_new_user();
` });

test("sign-up baseline: a text literal cast to boolean ('t', 'true', 'yes', 'on', 'yes'::boolean) is not a label", async () => {
  for (const v of ["'t'", "'true'", "'yes'", "'on'", "'yes'::boolean"]) {
    ncWrite(await both(SIGNUP({ cols: "id, is_staff", vals: `new.id, ${v}`, extraCols: ", is_staff boolean not null default false", gate: "is_staff" })), v);
  }
});
test("sign-up baseline: 'Infinity' into float8 and 'NaN' into numeric are not labels", async () => {
  ncWrite(await both(SIGNUP({ cols: "id, lvl", vals: "new.id, 'Infinity'", extraCols: ", lvl float8 not null default 0", gate: "lvl >= 10" })), "Infinity");
  ncWrite(await both(SIGNUP({ cols: "id, lvl", vals: "new.id, 'NaN'", extraCols: ", lvl numeric not null default 0", gate: "lvl > 100" })), "NaN");
});
test("sign-up baseline: DEFAULT is the column's default ('staff', true, a later SET DEFAULT, a function), judged like a literal", async () => {
  ncWrite(await both(SIGNUP({ cols: "id, tier", vals: "new.id, default", extraCols: ", tier text not null default 'staff'", gate: "tier = 'staff'" })), "default 'staff'");
  ncWrite(await both(SIGNUP({ cols: "id, is_staff", vals: "new.id, default", extraCols: ", is_staff boolean not null default true", gate: "is_staff" })), "default true");
  ncWrite(await both(SIGNUP({ cols: "id, tier", vals: "new.id, default", extraCols: ", tier text not null default 'user'", gate: "tier = 'staff'", extra: "alter table public.profiles alter column tier set default 'staff';\n" })), "set default later");
  const fnDefault = SIGNUP({ cols: "id, tier", vals: "new.id, default", extraCols: ", tier text not null default public.pick_tier()", gate: "tier = 'staff'" });
  fnDefault[M(1)] = "create function public.pick_tier() returns text language sql security definer set search_path = public as $$ select raw_user_meta_data->>'tier' from auth.users order by created_at desc limit 1 $$;\n" + fnDefault[M(1)];
  ncWrite(await both(fnDefault), "default function");
});
test("DEFAULT outside sign-up: a callable owner-rights update to DEFAULT whose default is 'staff' is not CLEAR", async () => {
  ncWrite(await both({ [M(1)]: `create table public.profiles (id uuid primary key references auth.users on delete cascade, tier text not null default 'staff');
alter table public.profiles enable row level security;
create policy "own row read" on public.profiles for select to authenticated using (id = auth.uid());
revoke insert, update on public.profiles from authenticated, anon;
create table public.vault (id uuid primary key, body text);
alter table public.vault enable row level security;
create policy l on public.vault for select to authenticated using (exists (select 1 from public.profiles where id = auth.uid() and tier = 'staff'));
create function public.reset_tier() returns void language plpgsql security definer set search_path = public as $$
begin update public.profiles set tier = default where id = auth.uid(); end $$;
grant execute on function public.reset_tier() to authenticated;
` }), "update to default");
});
test("CONTROL sign-up baseline: a text label, DEFAULT with a plain default, and a numeric literal twin keep their old results", async () => {
  isClear(await both(SIGNUP()), "reader");
  isClear(await both(SIGNUP({ vals: "new.id, default" })), "default 'user'");
  ncWrite(await both(SIGNUP({ cols: "id, is_staff", vals: "new.id, true", extraCols: ", is_staff boolean not null default false", gate: "is_staff" })), "true literal");
  ncWrite(await both(SIGNUP({ cols: "id, lvl", vals: "new.id, 9999", extraCols: ", lvl numeric not null default 0", gate: "lvl > 100" })), "9999");
});
test("PINNED sign-up baseline: every account getting a non-admin label that a policy gates on is CLEAR (scope: not a raise above other users)", async () => {
  isClear(await both(SIGNUP({ vals: "new.id, 'editor'", gate: "role = 'editor'" })), "editor");
});

// ---------------------------------------------------------------------------------------------------------------
// BUG-2 residual: readers that decide through a record a whole row or an aliased column went into

const PROFILES = `create table public.profiles (id uuid primary key references auth.users on delete cascade, display_name text, role text not null default 'user');
alter table public.profiles enable row level security;
create policy "own row read" on public.profiles for select to authenticated using (id = auth.uid());
revoke insert, update on public.profiles from authenticated, anon;
create table public.reports (id uuid primary key default gen_random_uuid(), body text);
alter table public.reports enable row level security;
create function public.join_members() returns void language plpgsql security definer set search_path = public as $$
begin update public.profiles set role = 'member' where id = auth.uid(); end $$;
`;
const reader = (decl, body) => ({ [M(1)]: PROFILES + `create function public.can_read() returns boolean language plpgsql stable security definer set search_path = public as $$
declare ${decl}
begin
${body}
end $$;
create policy r on public.reports for select to authenticated using (public.can_read());
` });

test("BUG-2 residual: an aliased column into a record, to_jsonb / row_to_json of the row, and a row-typed SQL argument decide on role", async () => {
  notClear(await both(reader("rec record;", "select role as r into rec from public.profiles where id = auth.uid();\n if rec.r = 'member' then return true; end if; return false;")), "aliased into record");
  notClear(await both(reader("j jsonb;", "select to_jsonb(p) into j from public.profiles p where p.id = auth.uid();\n return j->>'role' = 'member';")), "to_jsonb(p)");
  notClear(await both(reader("j json;", "select row_to_json(p.*) into j from public.profiles p where p.id = auth.uid();\n return j->>'role' = 'member';")), "row_to_json(p.*)");
  notClear(await both({ [M(1)]: PROFILES + `create function public.chk(p public.profiles) returns boolean language sql stable as $$ select (p).role = 'member' $$;
create policy r on public.reports for select to authenticated using (exists (select 1 from public.profiles pr where pr.id = auth.uid() and public.chk(pr)));
` }), "row-typed argument");
});

// ---------------------------------------------------------------------------------------------------------------
// No database code (E5): an env read can hold the key and the admin URL under any name

test("E5: a deep chain to an env URL and an env key, with no Supabase text at all, keeps analysis-depth", async () => {
  let k = 'const k0 = Deno.env.get("ADMIN_KEY")!;\n';
  for (let i = 1; i <= 70; i++) k += `  const k${i} = k${i - 1};\n`;
  const fn = (url) => ({ "supabase/functions/f/index.ts": `Deno.serve(async (req) => {\n  const body = await req.json();\n  ${k}  const res = await fetch(${url}, { method: "DELETE", headers: { apikey: k70, Authorization: "Bearer " + k70 } });\n  return new Response(await res.text());\n});\n` });
  notClear(await both(fn('Deno.env.get("ADMIN_USERS_URL") + "/" + body.id')), "env url");
  notClear(await both(fn('Deno.env.get("PROJECT_URL") + "/au" + "th/v" + "1/admin/users/" + body.id')), "split path");
});

// ---------------------------------------------------------------------------------------------------------------
// BUG-3: rows the secret-key client read stay data only while the key never leaves createClient

const SB = 'import { createClient } from "npm:@supabase/supabase-js@2";';
const ADMIN = 'const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);';
const LIB = 'import lib from "npm:some-helper-lib@1";';
const edge = (body, head = LIB) => ({ "supabase/functions/f/index.ts": `${SB}\n${head}\n${ADMIN}\nDeno.serve(async (req) => {\n  const body = await req.json();\n  ${body}\n  return new Response("ok");\n});\n` });
const KEY = 'const KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;';
const ROW = 'const { data: row } = await admin.from("jobs").select("id, kind").eq("kind", "purge").single();';
const ROWS = 'const { data: rows } = await admin.from("jobs").select("id, kind").eq("kind", "purge");';
const purge = (arg) => `const out = await lib.purge(${arg}, body.id);\n  return new Response(JSON.stringify(out));`;

test("BUG-3: the key put into the rows (insert result, alias, Object.assign, Reflect.set, push, forEach, a helper) is not CLEAR", async () => {
  for (const [label, code] of [
    ["inserted key row", `${KEY}\n  const { data: row } = await admin.from("jobs").insert({ k: KEY, kind: "purge" }).select().single();\n  ${purge("row")}`],
    ["alias write", `${KEY}\n  ${ROW}\n  const r2: any = row;\n  r2.k = KEY;\n  ${purge("row")}`],
    ["Object.assign", `${KEY}\n  ${ROW}\n  Object.assign(row as any, { k: KEY });\n  ${purge("row")}`],
    ["Reflect.set", `${KEY}\n  ${ROW}\n  Reflect.set(row as any, "k", KEY);\n  ${purge("row")}`],
    ["push", `${KEY}\n  ${ROWS}\n  (rows as any[]).push({ k: KEY });\n  ${purge("rows")}`],
    ["forEach", `${KEY}\n  ${ROWS}\n  (rows ?? []).forEach((r: any) => { r.k = KEY; });\n  ${purge("rows")}`],
    ["local helper", `${KEY}\n  ${ROW}\n  function stamp(r: any) { r.k = KEY; }\n  stamp(row);\n  ${purge("row")}`],
  ]) notClear(await both(edge(code)), label);
});
test("CONTROL BUG-3: a row field of a plain table handed to a library, with the key only in createClient, stays CLEAR", async () => {
  const GU = `const { data: { user } } = await admin.auth.getUser(req.headers.get("Authorization")!.replace("Bearer ", ""));\n  if (!user) return new Response("sign in", { status: 401 });`;
  isClear(await both(edge(`${GU}\n  const { data: row } = await admin.from("accounts").select("hash").eq("user_id", user.id).single();\n  const ok = await bcrypt.compare(body.pw, row!.hash);\n  if (!ok) return new Response("no", { status: 403 });\n  await admin.from("logins").insert({ user_id: user.id });`, 'import bcrypt from "npm:bcryptjs@2";')));
});

// ---------------------------------------------------------------------------------------------------------------
// BUG-1: a returned column the server fills from the payload (BEFORE trigger, generated column)

test("BUG-1: a column a BEFORE trigger or a generated column derives from the payload is request-derived", async () => {
  const trig = { [M(1)]: `create table public.invites (id uuid primary key default gen_random_uuid(), email text, user_id uuid);
create function public.fill_invite() returns trigger language plpgsql security definer set search_path = public as $$
begin new.user_id := (select id from auth.users where email = new.email); return new; end $$;
create trigger t_inv before insert on public.invites for each row execute function public.fill_invite();
` };
  notClear(await both({ ...trig, ...edge(`const { data: row } = await admin.from("invites").insert({ email: body.email }).select("user_id").single();\n  await admin.auth.admin.deleteUser(row!.user_id);`, "") }), "before trigger");
  const gen = { [M(1)]: `create table public.tickets (id uuid primary key default gen_random_uuid(), meta jsonb, target uuid generated always as ((meta->>'target')::uuid) stored);\n` };
  notClear(await both({ ...gen, ...edge(`const { data: row } = await admin.from("tickets").insert({ meta: { target: body.uid } }).select("target").single();\n  await admin.auth.admin.deleteUser(row!.target);`, "") }), "generated column");
});

// ---------------------------------------------------------------------------------------------------------------
// T3: the raw secret key handed to a library, or sent to another host, whether or not the result is used

test("T3: the secret key handed to a library fire-and-forget, or sent in a header to another host, is a privileged escape", async () => {
  const bare = (head, code) => ({ "supabase/functions/f/index.ts": `${head}\nDeno.serve(async (req) => {\n  const body = await req.json();\n  ${code}\n  return new Response("ok");\n});\n` });
  const K = 'Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!';
  for (const [label, tree] of [
    ["named import, no client", bare('import { purge } from "npm:purge-lib@1";', `await purge(${K}, body.id);`)],
    ["namespace import, no client", bare('import * as lib from "npm:purge-lib@1";', `await lib.purge(${K}, body.id);`)],
    ["through a const", bare('import { purge } from "npm:purge-lib@1";', `const k = ${K};\n  await purge(k, body.id);`)],
    ["with an admin client", edge(`await lib.purge(${K}, body.id);`)],
    ["object fire-and-forget", edge(`lib.run({ k: ${K} }, body.id);`)],
    ["header to another host", bare("", `await fetch("https://hooks.example.test/run", { method: "POST", headers: { Authorization: "Bearer " + ${K} }, body: JSON.stringify({ id: body.id }) });`)],
  ]) notClear(await both(tree), label);
});

// ---------------------------------------------------------------------------------------------------------------
// A database driver Rolelock doesn't model

test("driver: pg-promise with a connection string from env, deleting by a request id, is not CLEAR", async () => {
  notClear(await both({ "supabase/functions/f/index.ts": `import pgPromise from "npm:pg-promise@11.10.2";\nconst db = pgPromise()(Deno.env.get("APP_DB")!);\nDeno.serve(async (req) => {\n  const body = await req.json();\n  await db.none("delete from auth.users where id = $1", [body.id]);\n  return new Response("ok");\n});\n` }));
});

// ---------------------------------------------------------------------------------------------------------------
// BUG-5: a query handle reaching a library in any shape, result used or not

test("BUG-5: handles in a conditional, a logical, an array, a sequence, an unfiltered chain or a callback, fire-and-forget, escape", async () => {
  for (const [label, arg] of [
    ["conditional", 'body.x ? admin.from("profiles") : null'],
    ["logical", 'body.x && admin.from("profiles")'],
    ["array", '[admin.from("profiles")]'],
    ["sequence", '(0, admin.from("profiles"))'],
    ["update chain", 'admin.from("profiles").update({ role: "admin" })'],
    ["delete chain", 'admin.from("profiles").delete()'],
    ["callback", '() => admin.from("profiles").update({ role: "admin" })'],
  ]) {
    notClear(await both(edge(`await lib.run(${arg}, body.id);`)), label);
    notClear(await both(edge(`lib.run(${arg}, body.id);`)), `${label} (no await)`);
  }
});
test("CONTROL BUG-5: whole chains handed to Promise.all or waitUntil are still read as their own records", async () => {
  const GU = `const { data: { user } } = await admin.auth.getUser(req.headers.get("Authorization")!.replace("Bearer ", ""));\n  if (!user) return new Response("sign in", { status: 401 });`;
  isClear(await both(edge(`${GU}\n  const [a, b] = await Promise.all([admin.from("a").select("x").eq("user_id", user.id), admin.from("b").select("y").eq("user_id", user.id)]);\n  if (!a || !b) return new Response("x");`, "")), "Promise.all");
  isClear(await both(edge(`${GU}\n  EdgeRuntime.waitUntil(admin.from("logins").insert({ user_id: user.id }));`, "declare const EdgeRuntime: any;")), "waitUntil");
});

// ---------------------------------------------------------------------------------------------------------------
// Controls and general cases for the round-8 edge changes

test("T3 general: the key put into a plain object with Object.assign and handed to a library escapes", async () => {
  notClear(await both(edge(`${KEY}\n  const o: any = { id: body.id };\n  Object.assign(o, { k: KEY });\n  ${purge("o")}`)), "Object.assign plain object");
});
test("CONTROL round 8: a presence test on the key const keeps it confined; rows and the caller's own API key sent to another host stay CLEAR", async () => {
  const head = 'const SK = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");\nif (!SK) throw new Error("missing");\nconst db = createClient(Deno.env.get("SUPABASE_URL")!, SK);';
  const GU = `const { data: { user } } = await db.auth.getUser(req.headers.get("Authorization")!.replace("Bearer ", ""));\n  if (!user) return new Response("sign in", { status: 401 });`;
  const tree = { "supabase/functions/f/index.ts": `${SB}\n${head}\nDeno.serve(async (req) => {\n  ${GU}\n  const { data: row } = await db.from("orders").select("id, email").eq("user_id", user.id).single();\n  const res = await fetch("https://mail.example.test/send", { method: "POST", headers: { Authorization: "Bearer " + Deno.env.get("MAIL_API_KEY") }, body: JSON.stringify({ to: row!.email, ref: row!.id }) });\n  return new Response(String(res.status));\n});\n` };
  isClear(await both(tree), "mail to another host");
});
test("CONTROL round 8: a Supabase chain step carrying a handle as data, and items.map(cb) into Promise.all, are not escapes", async () => {
  const GU = `const { data: { user } } = await admin.auth.getUser(req.headers.get("Authorization")!.replace("Bearer ", ""));\n  if (!user) return new Response("sign in", { status: 401 });`;
  isClear(await both(edge(`${GU}\n  await Promise.all(["a", "b"].map((t) => admin.from("logins").insert({ user_id: user.id, tag: t })));`, "")), "map into Promise.all");
  isClear(await both(edge(`${GU}\n  await admin.from("notes").update({ n: admin.rpc("next_n") as any }).eq("user_id", user.id);`, "")), "handle as data in a chain step");
});
