// Ledger re-check (30 Nov 2026; docs/SECURITY-REVIEW.md "Ledger re-check, 30 Nov 2026"). The second pass over the
// ledger verifier's list after the follow-up: the items that still had no test of their own, the new proofs the
// follow-up added (fresh row ids, safe words, the partition model, deploy scripts), and old ignore lines (r2 v13/v14).
// CLEAR needs a full ledger; unknown is never safe. Every case runs in memory (scan) and from disk (scanDir) and the
// two must agree. All data is fake.
import { test } from "node:test";
import assert from "node:assert/strict";
import { scanObj, tmpDir, writeTree, oldVerdict, limitsOf } from "./helpers.mjs";
import { scanDir } from "../src/io/index.mjs";
import { parseIgnore } from "../src/io/ignore.mjs";

const disk = (tree, opts = {}) => scanDir(writeTree(tmpDir("rolelock-r6-"), tree), opts);
const sum = (r) => ({ verdict: r.verdict, ids: r.findings.map((f) => f.id).sort(), findings: r.findings.map((f) => `${f.check}:${f.shape}@${f.where}`).sort(), nc: r.notChecked.map((n) => `${n.cause}${n.file ? "@" + n.file : ""}${n.line ? ":" + n.line : ""}${n.detail ? "[" + n.detail + "]" : ""}`).sort() });
async function both(tree, opts = {}) {
  const m = await scanObj(tree, opts);
  const d = await disk(tree, opts);
  assert.deepEqual(sum(m), sum(d), "scan() and scanDir() disagree");
  return m;
}
const show = (r) => JSON.stringify(sum(r));
const isClear = (r) => assert.equal(oldVerdict(r), "CLEAR", show(r));
const notClear = (r) => assert.notEqual(oldVerdict(r), "CLEAR", show(r));
const hasFindings = (r) => assert.ok(r.findings.length > 0 && r.verdict !== "CLEAR", show(r));
const isNc = (r, s) => {
  assert.equal(oldVerdict(r), "NOT CHECKED", show(r));
  if (s) assert.ok(limitsOf(r).some((n) => n.cause === s || String(n.detail ?? "").includes(s)), `${s} not in ${show(r)}`);
};

const M = (n) => `supabase/migrations/2024010${n}000000_m${n}.sql`;
const BASE0 = (col = "role", type = "text not null default 'user'", adminTest = "role = 'admin'") => `create table public.profiles (
  id uuid primary key references auth.users on delete cascade,
  display_name text,
  ${col} ${type}
);
alter table public.profiles enable row level security;
create policy "own row read" on public.profiles for select to authenticated using (id = auth.uid());
create function public.is_admin() returns boolean language sql stable security definer set search_path = '' as $$
  select coalesce((select ${adminTest} from public.profiles where id = auth.uid()), false)
$$;
create table public.reports (id uuid primary key default gen_random_uuid(), body text);
alter table public.reports enable row level security;
create policy admins_read_reports on public.reports for select to authenticated using (public.is_admin());
`;
const LOCK = "revoke insert, update on public.profiles from authenticated, anon;\n";
const BASE = (...a) => BASE0(...a) + LOCK;
const fn = (sig, body, decl = "") => `create function public.${sig} returns void language plpgsql security definer set search_path = public as $$
${decl ? "declare " + decl + "\n" : ""}begin
${body}
end $$;
`;
const JWT = "jsonb_extract_path_text(auth.jwt(), 'user_metadata', 'role')";
const JOIN = fn("join_members()", "update public.profiles set role = 'member' where id = auth.uid();");

// ---------------------------------------------------------------------------------------------------------------
// Trust by claim path (r2 v1b/v1d/v1j, and COALESCE)

const PINNED = `create policy own_update on public.profiles for update to authenticated using (id = auth.uid())
  with check (id = auth.uid() and role = (select p.role from public.profiles p where p.id = auth.uid()));\n`;
const ADMIN_BY = (expr) => ({ [M(1)]: BASE0() + PINNED + `create policy admins_update on public.profiles for update to authenticated using ((${expr}) = 'admin');\n` });

test("r2 v1d/v1j: jsonb_extract_path over user_metadata, then ->> or #>>, is not an admin check", async () => {
  hasFindings(await both(ADMIN_BY("jsonb_extract_path(auth.jwt(), 'user_metadata') ->> 'role'")));
  hasFindings(await both(ADMIN_BY("jsonb_extract_path(auth.jwt(), 'user_metadata', 'role') #>> '{}'")));
  hasFindings(await both(ADMIN_BY("auth.jwt() -> 'user_metadata' #>> '{role}'")));
});
test("COALESCE(app_metadata role, user_metadata role) falls through to the part the user sets", async () => {
  hasFindings(await both(ADMIN_BY("coalesce(auth.jwt() -> 'app_metadata' ->> 'role', auth.jwt() -> 'user_metadata' ->> 'role')")));
  hasFindings(await both(ADMIN_BY("coalesce(auth.jwt() -> 'app_metadata' ->> 'role', 'admin')")));
});
test("CONTROL: an app_metadata role read with ->>, #>> or COALESCE to a plain fallback is an admin check", async () => {
  isClear(await both(ADMIN_BY("auth.jwt() -> 'app_metadata' ->> 'role'")));
  isClear(await both(ADMIN_BY("auth.jwt() #>> '{app_metadata,role}'")));
  isClear(await both(ADMIN_BY("coalesce(auth.jwt() -> 'app_metadata' ->> 'role', 'user')")));
});

// ---------------------------------------------------------------------------------------------------------------
// Safe words are safe only when nothing trusts them (sql/trust-values.mjs)

test("a word-list value the project's SQL grants something for is a privileged write", async () => {
  // is_admin() here grants reports to members, so 'member' is the privileged value.
  hasFindings(await both({ [M(1)]: BASE("role", "text not null default 'user'", "role = 'member'") + JOIN }));
  hasFindings(await both({ [M(1)]: BASE("role", "text not null default 'user'", "role <> 'user'") + JOIN }));
  hasFindings(await both({ [M(1)]: BASE("role", "text not null default 'user'", "role in ('member', 'admin')") + JOIN }));
  hasFindings(await both({ [M(1)]: BASE("tier", "int not null default 5", "tier < 2") + fn("t()", "update public.profiles set tier = 1 where id = auth.uid();") }));
  hasFindings(await both({ [M(1)]: BASE("tier", "int not null default 3", "tier = 0") + fn("t()", "update public.profiles set tier = 0 where id = auth.uid();") }));
  hasFindings(await both({ [M(1)]: BASE("is_restricted", "boolean not null default true", "not is_restricted") + fn("t()", "update public.profiles set is_restricted = false where id = auth.uid();") }));
});
test("a trusted value read in a JOIN ... ON, a PL/pgSQL getter's RETURN, a view's WHERE or a CASE is still trusted", async () => {
  const TEAMS = "create table public.teams (id uuid primary key, name text);\n";
  hasFindings(await both({ [M(1)]: TEAMS + BASE().replace("display_name text,", "display_name text, team_id uuid,") + "create policy j on public.reports for select to authenticated using (exists (select 1 from public.profiles p join public.teams t on t.id = p.team_id and p.role = 'member' where p.id = auth.uid()));\n" + JOIN }));
  hasFindings(await both({ [M(1)]: BASE() + `create function public.my_role() returns text language plpgsql stable security definer set search_path = public as $$ begin return (select role from public.profiles where id = auth.uid()); end $$;
create policy m on public.reports for select to authenticated using (public.my_role() = 'member');
` + JOIN }));
  hasFindings(await both({ [M(1)]: BASE() + "create view public.member_reports with (security_invoker = false) as select r.* from public.reports r where exists (select 1 from public.profiles p where p.id = auth.uid() and p.role = 'member');\ngrant select on public.member_reports to authenticated;\n" + JOIN }));
  hasFindings(await both({ [M(1)]: BASE() + "create policy c on public.reports for select to authenticated using ((select case when role = 'member' then true else false end from public.profiles where id = auth.uid()));\n" + JOIN }));
});
test("a column read through a CTE or a set-returning function, or by lower(), makes a word-list write unproven, not CLEAR", async () => {
  isNc(await both({ [M(1)]: BASE() + `create function public.is_member() returns boolean language sql stable security definer set search_path = public as $$ with me as (select role from public.profiles where id = auth.uid()) select coalesce((select role = 'member' from me), false) $$;
create policy m on public.reports for select to authenticated using (public.is_member());
` + JOIN }), "privileged-write-value-unproven");
  isNc(await both({ [M(1)]: BASE() + `create function public.my_profile() returns setof public.profiles language sql stable security definer set search_path = public as $$ select * from public.profiles where id = auth.uid() $$;
create policy m on public.reports for select to authenticated using (exists (select 1 from public.my_profile() p where p.role = 'member'));
` + JOIN }), "privileged-write-value-unproven");
  isNc(await both({ [M(1)]: BASE() + "create policy l on public.reports for select to authenticated using (exists (select 1 from public.profiles p where p.id = auth.uid() and lower(p.role) = 'member'));\n" + JOIN }), "privileged-write-value-unproven");
  // A policy pin that leans on such a value proves nothing either way.
  notClear(await both({ [M(1)]: BASE0() + "create policy l on public.reports for select to authenticated using (exists (select 1 from public.profiles p where p.id = auth.uid() and lower(p.role) = 'member'));\ncreate policy own_update on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid() and role in ('user', 'member'));\n" }));
  isClear(await both({ [M(1)]: BASE0() + "create policy l on public.reports for select to authenticated using (exists (select 1 from public.profiles p where p.id = auth.uid() and lower(p.role) = 'member'));\ncreate policy own_update on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid() and role = 'user');\n" }));
});
test("CONTROL: a role guard read into a variable, and a comparison the default passes, don't make a word-list write a finding", async () => {
  isClear(await both({ [M(1)]: BASE() + `create function public.admin_only() returns void language plpgsql security definer set search_path = public as $$ declare v text; begin select role into v from public.profiles where id = auth.uid(); if v <> 'admin' then raise exception 'no'; end if; delete from public.reports; end $$;
` + JOIN }));
  isClear(await both({ [M(1)]: BASE("status", "text not null default 'active'", "status <> 'banned'") + fn("pause()", "update public.profiles set status = 'inactive' where id = auth.uid();") }));
});
test("a trusted value read through a role getter, a PL/pgSQL variable or an unreadable use is not safe either", async () => {
  hasFindings(await both({ [M(1)]: BASE() + `create function public.my_role() returns text language sql stable security definer set search_path = public as $$ select role from public.profiles where id = auth.uid() $$;
create policy members_read on public.reports for select to authenticated using (public.my_role() = 'member');
` + JOIN }));
  hasFindings(await both({ [M(1)]: BASE() + `create function public.can_see() returns boolean language plpgsql stable security definer set search_path = public as $$ declare v text; begin select role into v from public.profiles where id = auth.uid(); return v = 'member'; end $$;
create policy members_read on public.reports for select to authenticated using (public.can_see());
` + JOIN }));
});
test("a policy pin that lets users pick a trusted word-list value does not pin", async () => {
  hasFindings(await both({ [M(1)]: BASE0("role", "text not null default 'user'", "role = 'member'") + "create policy own_update on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid() and role in ('user', 'member'));\n" }));
});
test("an edge function that reads the column makes a word-list value unproven (ledger), never CLEAR", async () => {
  const SB = 'import { createClient } from "npm:@supabase/supabase-js@2";';
  const r = await both({ [M(1)]: BASE() + JOIN, "supabase/functions/f/index.ts": `${SB}\nconst admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);\nDeno.serve(async (req) => {\n  const { data: { user } } = await admin.auth.getUser(req.headers.get("Authorization")!.replace("Bearer ", ""));\n  const { data: p } = await admin.from("profiles").select("role").eq("id", user!.id).single();\n  if (p?.role !== "member") return new Response("no", { status: 403 });\n  const { data } = await admin.from("reports").select("*");\n  return Response.json(data);\n});\n` });
  isNc(r, "privileged-write-value-unproven");
});
test("CONTROL: values nothing trusts, the default, and a view that only shows the column stay CLEAR", async () => {
  isClear(await both({ [M(1)]: BASE() + JOIN }));
  isClear(await both({ [M(1)]: BASE() + fn("reset()", "update public.profiles set role = 'user' where id = auth.uid();") }));
  isClear(await both({ [M(1)]: BASE() + "create view public.v_profiles with (security_invoker = true) as select id, role from public.profiles;\n" + JOIN }));
  isClear(await both({ [M(1)]: BASE() + `create function public.my_role() returns text language sql stable security definer set search_path = public as $$ select role from public.profiles where id = auth.uid() $$;
create policy admins_read on public.reports for select to authenticated using (public.my_role() = 'admin');
` + JOIN }));
  isClear(await both({ [M(1)]: BASE("credits", "int not null default 0", "credits > 0") + fn("zero()", "update public.profiles set credits = 0 where id = auth.uid();") }));
  isClear(await both({ [M(1)]: BASE("is_verified", "boolean not null default false", "is_verified") + fn("t()", "update public.profiles set is_verified = false where id = auth.uid();") }));
  isClear(await both({ [M(1)]: BASE0() + "create policy own_update on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid() and role in ('user', 'member'));\n" }));
});

// ---------------------------------------------------------------------------------------------------------------
// Fresh row ids (the create_org proof) and the S1 set

const ORG = (fnbody) => ({ [M(1)]: `create table public.orgs (id uuid primary key default gen_random_uuid(), domain text unique not null, name text);
alter table public.orgs enable row level security;
create table public.org_members (org_id uuid not null references public.orgs(id), user_id uuid not null references auth.users, role text not null default 'member', primary key (org_id, user_id));
alter table public.org_members enable row level security;
create policy members_read on public.org_members for select to authenticated using (user_id = auth.uid());
create policy owners_update_org on public.orgs for update to authenticated using (exists (select 1 from public.org_members m where m.org_id = orgs.id and m.user_id = auth.uid() and m.role = 'owner'));
revoke insert, update on public.org_members from authenticated, anon;
${fnbody}` });
const CO = (args, body) => `create function public.create_org(${args}) returns uuid language plpgsql security definer set search_path = public as $$
declare v_org uuid;
begin
${body}
  insert into public.org_members (org_id, user_id, role) values (v_org, auth.uid(), 'owner');
  return v_org;
end $$;
`;
test("H41-V6/V7: a RETURNING id is a fresh row only with no ON CONFLICT, no caller-given id and no later reassignment", async () => {
  hasFindings(await both(ORG(CO("p_domain text", "  insert into public.orgs (domain) values (p_domain) on conflict (domain) do update set name = excluded.name returning id into v_org;"))));
  hasFindings(await both(ORG(CO("p_id uuid", "  insert into public.orgs (id, domain) values (p_id, gen_random_uuid()::text) returning id into v_org;"))));
  hasFindings(await both(ORG(CO("p_org uuid", "  insert into public.orgs (domain) values (gen_random_uuid()::text) returning id into v_org;\n  v_org := p_org;"))));
  hasFindings(await both(ORG(CO("p_domain text", "  insert into public.orgs (id, domain) select id, gen_random_uuid()::text from public.orgs where domain = p_domain returning id into v_org;"))));
  isClear(await both(ORG(CO("", "  insert into public.orgs (domain) values (gen_random_uuid()::text) returning id into v_org;"))));
});
test("F2d/F19: a revoked helper reached by PERFORM, and jsonb_set into a trusted settings key, are not CLEAR", async () => {
  isNc(await both({ [M(1)]: BASE("org_role", "text not null default 'member'", "org_role = 'admin'") + `create function public._set(r text) returns void language plpgsql security definer set search_path = public as $$ begin update public.profiles set org_role = r where id = auth.uid(); end $$;
revoke execute on function public._set(text) from public, anon, authenticated;
` + fn("sync()", `perform public._set(${JWT});`) }), "privileged-write-value-unproven");
  isNc(await both({ [M(1)]: BASE("settings", "jsonb not null default '{}'", "settings ->> 'role' = 'admin'") + fn("sync()", `update public.profiles set settings = jsonb_set(settings, '{role}', to_jsonb(${JWT})) where id = auth.uid();`) }), "privileged-write-value-unproven");
});

// ---------------------------------------------------------------------------------------------------------------
// Partitions and inheritance (h1-5.e/g baselines back to CLEAR, next to their RLS-off pairs)

const PBASE = `create table public.members (id uuid not null, display_name text, role text not null default 'user', region text not null, primary key (id, region)) partition by list (region);
alter table public.members enable row level security;
create policy "own row read" on public.members for select to authenticated using (id = auth.uid());
create function public.is_admin() returns boolean language sql stable security definer set search_path = '' as $$ select coalesce((select role = 'admin' from public.members where id = auth.uid() limit 1), false) $$;
create table public.reports (id uuid primary key default gen_random_uuid(), body text);
alter table public.reports enable row level security;
create policy admins_read_reports on public.reports for select to authenticated using (public.is_admin());
`;
const EU = "create table public.members_eu (id uuid not null, display_name text, role text not null default 'user', region text not null, primary key (id, region));\n";
const KID = "create table public.profiles_kid (id uuid primary key, display_name text, role text not null default 'user');\n";
test("h1-5.e/g baselines: ATTACH and INHERIT of a child with RLS on are CLEAR; with RLS off, or an own-row update policy, findings", async () => {
  isClear(await both({ [M(1)]: PBASE + EU + "alter table public.members_eu enable row level security;\nalter table public.members attach partition public.members_eu for values in ('eu');\n" }));
  hasFindings(await both({ [M(1)]: PBASE + EU + "alter table public.members attach partition public.members_eu for values in ('eu');\n" }));
  hasFindings(await both({ [M(1)]: PBASE + EU + "alter table public.members_eu enable row level security;\ncreate policy u on public.members_eu for update to authenticated using (id = auth.uid());\nalter table public.members attach partition public.members_eu for values in ('eu');\n" }));
  isClear(await both({ [M(1)]: BASE() + KID + "alter table public.profiles_kid enable row level security;\nalter table public.profiles_kid inherit public.profiles;\n" }));
  hasFindings(await both({ [M(1)]: BASE() + KID + "alter table public.profiles_kid inherit public.profiles;\n" }));
});
test("INHERIT from a parent whose columns aren't known, or that no migration creates, is NOT CHECKED", async () => {
  const L = BASE0().replace("from public.profiles where id = auth.uid()), false)", "from public.legacy where id = auth.uid() limit 1), false)").replace("create function public.is_admin()", "create table public.legacy as select * from public.zz_rows();\ncreate function public.is_admin()") + LOCK;
  isNc(await both({ [M(1)]: L + KID + "alter table public.profiles_kid enable row level security;\nalter table public.profiles_kid inherit public.legacy;\n" }), "relation-change-on-privileged-table");
  isNc(await both({ [M(1)]: BASE() + KID + "alter table public.profiles_kid enable row level security;\nalter table public.profiles_kid inherit public.ghost;\n" }), "relation-change-on-privileged-table");
});

// ---------------------------------------------------------------------------------------------------------------
// Controls the follow-up left NOT CHECKED on purpose (pinned, so a change is a decision)

test("v7a6 and H414-V2 stay NOT CHECKED: a client kept in a Map isn't followed; a role column matched by name", async () => {
  const SB = 'import { createClient } from "npm:@supabase/supabase-js@2";';
  isNc(await both({ [M(1)]: "create table public.orders (id uuid primary key, user_id uuid);\nalter table public.orders enable row level security;\n", "supabase/functions/f/index.ts": `${SB}\nconst anon = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!);\nconst clients = new Map();\nclients.set("anon", anon);\nDeno.serve(async (req) => { const { id } = await req.json(); await clients.get("anon").from("orders").delete().eq("id", id); return new Response("ok"); });\n` }), "client-not-followed");
  isNc(await both({ "supabase/config.toml": '[api]\nschemas = ["api"]\n', [M(1)]: `create schema api;
create table api.profiles (id uuid primary key references auth.users, role text not null default 'user');
alter table api.profiles enable row level security;
create policy own_read on api.profiles for select to authenticated using (id = auth.uid());
create function api.is_admin() returns boolean language sql stable security definer set search_path = '' as $$ select coalesce((select role = 'admin' from api.profiles where id = auth.uid()), false) $$;
create table public.profiles (id uuid primary key, role text);
create function api.set_role(p text) returns void language plpgsql security definer set search_path from current as $$ begin update profiles set role = p where id = auth.uid(); end $$;
` }), "privileged-write-value-unproven");
});

// ---------------------------------------------------------------------------------------------------------------
// Old ignore lines (r2 v13/v14): an ignore line written for a narrower hole stops matching once it widens

async function ignoredThenWidened(narrow, wide) {
  const first = await both(narrow);
  assert.ok(first.findings.length > 0, show(first));
  const text = first.findings.map((f) => `${f.id}  reviewed by hand, only the narrow form is reachable\n`).join("");
  // scan() takes the parsed lines; scanDir() reads the same file from the folder.
  const withIgnore = (tree) => both({ ...tree, ".launch-blockers-ignore": text }, { ignore: parseIgnore(text) });
  const again = await withIgnore(narrow);
  assert.equal(again.findings.length, 0, `the ignore line must still match the unchanged hole: ${show(again)}`);
  const widened = await withIgnore(wide);
  hasFindings(widened);
}
const OWN_UPDATE = (using = "id = auth.uid()", roles = "authenticated", check = "") => `create policy u on public.profiles for update to ${roles} using (${using})${check ? ` with check (${check})` : ""};\n`;
test("r2 v13: a B ignore line stops matching when anon gets in, when any row becomes writable, or when a partial pin goes", async () => {
  const narrow = { [M(1)]: BASE0() + OWN_UPDATE() };
  await ignoredThenWidened(narrow, { [M(1)]: BASE0() + OWN_UPDATE("true", "anon, authenticated") + "grant update on public.profiles to anon;\n" });
  await ignoredThenWidened(narrow, { [M(1)]: BASE0() + OWN_UPDATE("true") });
  await ignoredThenWidened({ [M(1)]: BASE0() + OWN_UPDATE("id = auth.uid()", "authenticated", "id = auth.uid() and role <> 'admin'") }, narrow);
  // The same owner-rights function: a fixed value, then the caller's argument.
  await ignoredThenWidened({ [M(1)]: BASE() + fn("promote(p text)", "update public.profiles set role = 'admin' where id = auth.uid();") }, { [M(1)]: BASE() + fn("promote(p text)", "update public.profiles set role = p where id = auth.uid();") });
});
const SB = 'import { createClient } from "npm:@supabase/supabase-js@2";';
const NOTES = { [M(1)]: "create table public.notes (id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users, owner_id uuid, body text);\nalter table public.notes enable row level security;\n" };
const EDGE = (call) => ({ ...NOTES, "supabase/config.toml": 'project_id = "x"\n', "supabase/functions/f/index.ts": `${SB}\nconst admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);\nDeno.serve(async (req) => {\n  const { data: { user } } = await admin.auth.getUser(req.headers.get("Authorization")!.replace("Bearer ", ""));\n  if (!user) return new Response("x", { status: 401 });\n  const body = await req.json();\n  ${call}\n  return new Response("ok");\n});\n` });
test("r2 v14: a C ignore line stops matching when the call filters on another column or writes another column", async () => {
  const narrow = EDGE('await admin.from("notes").update({ body: "x" }).eq("owner_id", body.id);');
  await ignoredThenWidened(narrow, EDGE('await admin.from("notes").update({ body: "x" }).eq("id", body.id);'));
  await ignoredThenWidened(narrow, EDGE('await admin.from("notes").update({ body: "x", user_id: user.id }).eq("owner_id", body.id);'));
});
test("CONTROL: an unrelated edit keeps every id, so a reviewed ignore line keeps matching", async () => {
  const a = await both({ [M(1)]: BASE0() + OWN_UPDATE() });
  const b = await both({ [M(1)]: "-- a comment above everything\ncreate table public.tags (id int primary key, label text);\n" + BASE0() + OWN_UPDATE() });
  assert.deepEqual(sum(b).ids, sum(a).ids);
  const c1 = await both(EDGE('await admin.from("notes").update({ body: "x" }).eq("owner_id", body.id);'));
  const c2 = await both(EDGE('console.log("hello");\n  await admin.from("notes").update({ body: "x" }).eq("owner_id", body.id);'));
  assert.deepEqual(sum(c2).ids, sum(c1).ids);
});

// ---------------------------------------------------------------------------------------------------------------
// Deploy steps through package runners (H415 follow-on)

const H415 = {
  "supabase/migrations/20240101000000_orders.sql": "create table public.orders (id uuid primary key, user_id uuid, total int);\nalter table public.orders enable row level security;\n",
  "supabase/config.toml": 'project_id = "demo"\n',
  "supabase/functions/_shared/db.local.ts": `${SB}\nexport const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!);\n`,
  "supabase/functions/_shared/db.ts": `${SB}\nexport const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);\n`,
  "supabase/functions/delete-orders/index.ts": 'import { db } from "@db";\nDeno.serve(async (req) => {\n  const { userId } = await req.json();\n  const { error } = await db.from("orders").delete().eq("user_id", userId);\n  return Response.json({ ok: !error });\n});\n',
  "supabase/functions/delete-orders/deno.json": '{ "imports": { "@db": "../_shared/db.local.ts" } }\n',
  "import_map.prod.json": '{ "imports": { "@db": "./supabase/functions/_shared/db.ts" } }\n',
};
test("a deploy step run through npx, pnpm exec or bun runs a script Rolelock doesn't read", async () => {
  for (const cmd of ["npx tsx scripts/deploy.ts", "npx --yes tsx scripts/deploy.ts", "pnpm exec tsx scripts/deploy.ts", "bun scripts/deploy.ts", "bun run scripts/deploy.ts", "ts-node scripts/deploy.ts"]) {
    isNc(await both({ ...H415, "package.json": JSON.stringify({ name: "x", scripts: { "deploy:functions": cmd } }) }), "deploy-script-unread");
  }
  isClear(await both({ ...H415, "package.json": JSON.stringify({ name: "x", scripts: { "deploy:functions": "npx supabase functions deploy" } }) }));
});
