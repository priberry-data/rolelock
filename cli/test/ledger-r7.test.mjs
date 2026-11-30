// Ledger round 7 (30 Nov 2026; docs/SECURITY-REVIEW.md "Ledger refinements, 30 Nov 2026"). Two false CLEARs the ledger
// branch had (a write's returned id, a reader that decides through a record variable), and the refinements that bring
// NOT CHECKED back down without a new false CLEAR. Each refinement has its positive case and the nearest unsafe
// variant beside it. Every case runs in memory (scan) and from disk (scanDir) and the two must agree. All data is fake.
import { test } from "node:test";
import assert from "node:assert/strict";
import { scanObj, tmpDir, writeTree, oldVerdict, limitsOf } from "./helpers.mjs";
import { scanDir } from "../src/io/index.mjs";

const disk = (tree, opts = {}) => scanDir(writeTree(tmpDir("rolelock-r7-"), tree), opts);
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
const isClear = (r, label = "") => assert.equal(oldVerdict(r), "CLEAR", `${label} ${show(r)}`);
const notClear = (r, label = "") => assert.notEqual(oldVerdict(r), "CLEAR", `${label} ${show(r)}`);
const hasFinding = (r, check, label = "") => assert.ok(r.verdict === "FINDINGS" && r.findings.some((f) => f.check === check), `${label} ${show(r)}`);

// ---------------------------------------------------------------------------------------------------------------
// BUG-1: a write's result hands back the payload's value, not a server-made id

const SB = 'import { createClient } from "npm:@supabase/supabase-js@2";';
const ADMIN = 'const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);';
const edge = (body, head = "") => ({ "supabase/functions/f/index.ts": `${SB}\n${head}\n${ADMIN}\nDeno.serve(async (req) => {\n  const body = await req.json();\n  ${body}\n  return new Response("ok");\n});\n` });

test("BUG-1: insert({ id: <request> }).select('id') then updateUserById(row.id) is a finding, not CLEAR", async () => {
  hasFinding(await both(edge(`const { data: row } = await admin.from("invites").insert({ id: body.id, note: "x" }).select("id").single();
  await admin.auth.admin.updateUserById(row!.id, { password: body.pw });`)), "c");
});
test("BUG-1: the same through select(), select('*'), an alias, an array of rows, destructuring and the envelope", async () => {
  for (const [label, body] of [
    ["select()", `const { data: row } = await admin.from("invites").insert({ id: body.id }).select().single();\n  await admin.from("invites").delete().eq("id", row!.id);`],
    ["select('*')", `const { data: row } = await admin.from("invites").insert({ id: body.id }).select("*").single();\n  await admin.auth.admin.deleteUser(row!.id);`],
    ["alias", `const { data: row } = await admin.from("invites").insert({ id: body.id }).select("uid:id").single();\n  await admin.auth.admin.deleteUser(row!.uid);`],
    ["array", `const { data } = await admin.from("invites").insert([{ id: body.id }]).select("id");\n  await admin.auth.admin.deleteUser(data![0].id);`],
    ["destructured", `const { data: { id } } = await admin.from("invites").insert({ id: body.id }).select("id").single();\n  await admin.auth.admin.deleteUser(id);`],
    ["envelope", `const res = await admin.from("invites").insert({ id: body.id }).select("id").single();\n  await admin.auth.admin.deleteUser(res.data!.id);`],
    ["quoted select", `const { data: row } = await admin.from("invites").insert({ id: body.id }).select('"id"').single();\n  await admin.auth.admin.deleteUser(row!.id);`],
    ["json path select", `const { data: row } = await admin.from("invites").insert({ meta: { id: body.id } }).select("meta->>id").single();\n  await admin.auth.admin.deleteUser(row!.id);`],
    ["computed read", `const res = await admin.from("invites").insert({ id: body.id, note: "x" }).select("id").single();\n  const k = "id";\n  await admin.auth.admin.deleteUser((res.data as any)[k]);`],
    ["update", `const { data: { user } } = await admin.auth.getUser(req.headers.get("Authorization")!.replace("Bearer ", ""));\n  if (!user) return new Response("sign in", { status: 401 });\n  const { data: row } = await admin.from("invites").update({ id: body.id }).eq("owner", user.id).select("id").single();\n  await admin.auth.admin.deleteUser(row!.id);`],
  ]) hasFinding(await both(edge(body)), "c", label);
});
test("BUG-1: a payload spread whose keys can't be named may hold the id: never CLEAR", async () => {
  notClear(await both(edge(`const { data: row } = await admin.from("invites").insert({ ...body }).select("id").single();\n  await admin.auth.admin.deleteUser(row!.id);`)));
});
// CHANGED (30 Nov 2026, ledger round 9, BUG-1 residual): this control was CLEAR on a table no scanned file creates. Such
// a table may have a BEFORE trigger or a generated column Rolelock can't see that fills the returned id from the
// request's columns, so without a schema the same three writes are now NOT CHECKED (away from CLEAR). The control's
// claim still holds where it can be checked: with a migration that creates the table (no trigger, no generated
// column) the id is the server's and the result is CLEAR, as it already was before this change.
const INVITES_TABLE = { "supabase/migrations/20240101000000_inv.sql": "create table public.invites (id uuid primary key default gen_random_uuid(), name text, note text);\nalter table public.invites enable row level security;\n" };
test("CONTROL BUG-1: an id the payload doesn't name is the server's, whatever else the payload carries (table in the files)", async () => {
  const writes = [
    `const { data: row } = await admin.from("invites").insert({ name: body.name }).select("id").single();\n  await admin.auth.admin.updateUserById(row!.id, { password: "x" });`,
    `const { data: row } = await admin.from("invites").insert({ note: body.note }).select("*").single();\n  await admin.from("invites").delete().eq("id", row!.id);`,
    `const res = await admin.from("invites").insert({ note: body.n }).select("id, note").single();\n  await admin.auth.admin.deleteUser(res.data!.id);`,
  ];
  for (const w of writes) isClear(await both({ ...INVITES_TABLE, ...edge(w) }), "table in the files");
  for (const w of writes) {
    const r = await both(edge(w));
    assert.equal(oldVerdict(r), "NOT CHECKED", `no schema: ${show(r)}`);
  }
});

// ---------------------------------------------------------------------------------------------------------------
// BUG-2: a reader that decides through a record variable

const M = (n) => `supabase/migrations/2024010${n}000000_m${n}.sql`;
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

test("BUG-2: rec.role = 'member' after select * into rec, a %rowtype, a qualified *, or a FOR loop is a decision on role", async () => {
  for (const [label, decl, body] of [
    ["record", "rec record;", "select * into rec from public.profiles where id = auth.uid();\n if rec.role = 'member' then return true; end if; return false;"],
    ["rowtype", "rec public.profiles%rowtype;", "select * into rec from public.profiles where id = auth.uid();\n if rec.role = 'member' then return true; end if; return false;"],
    ["qualified", "rec record;", "select p.* into rec from public.profiles p where p.id = auth.uid();\n if rec.role = 'member' then return true; end if; return false;"],
    ["for loop", "r record;", "for r in select * from public.profiles where id = auth.uid() loop if r.role = 'member' then return true; end if; end loop; return false;"],
    ["execute into", "rec record;", "execute 'select * from public.profiles where id = $1' into rec using auth.uid();\n if rec.role = 'member' then return true; end if; return false;"],
    ["record used whole", "rec record;", "select * into rec from public.profiles where id = auth.uid();\n return public.decide(to_jsonb(rec));"],
  ]) {
    const tree = reader(decl, body);
    if (label === "record used whole") tree[M(2)] = "create function public.decide(j jsonb) returns boolean language sql as $$ select (j->>'x') = 'y' $$;\n";
    notClear(await both(tree), label);
  }
});
test("CONTROL BUG-2: select role into v compared with 'member' is still a finding", async () => {
  hasFinding(await both(reader("v text;", "select role into v from public.profiles where id = auth.uid();\n if v = 'member' then return true; end if; return false;")), "b");
});
test("CONTROL BUG-2: a record whose only compared field is another column decides nothing on role", async () => {
  isClear(await both(reader("rec record;", "select * into rec from public.profiles where id = auth.uid();\n if rec.display_name = 'x' then return true; end if; return false;")));
});

// ---------------------------------------------------------------------------------------------------------------
// BUG-3: a row the secret-key client read is data, not the key

const LIB = 'import bcrypt from "npm:bcryptjs@2";';
const GU = `const { data: { user } } = await admin.auth.getUser(req.headers.get("Authorization")!.replace("Bearer ", ""));\n  if (!user) return new Response("sign in", { status: 401 });`;
const ROW = `const { data: row } = await admin.from("accounts").select("hash").eq("user_id", user.id).single();`;
const useIn = (arg) => `${GU}\n  const ok = await bcrypt.compare(body.pw, ${arg});\n  if (!ok) return new Response("no", { status: 403 });\n  await admin.from("logins").insert({ user_id: user.id });`;
// Round 11: privileged-escape is read-but-unproven, so it is on the review list (with any unread part still NOT CHECKED).
const escapes = (r, label) => assert.ok(oldVerdict(r) === "NOT CHECKED" && limitsOf(r).some((n) => n.detail === "privileged-escape" || n.cause === "privileged-escape"), `${label} ${show(r)}`);

test("BUG-3: a field of a row the secret-key client read, handed to a library whose answer gates a write, is CLEAR", async () => {
  isClear(await both(edge(`${useIn("row!.hash").replace(GU, `${GU}\n  ${ROW}`)}`, LIB)), "row field");
  isClear(await both(edge(useIn(`(await admin.from("accounts").select("hash").eq("user_id", user.id).single()).data!.hash`), LIB)), "awaited inline");
});
test("CONTROL BUG-3: the client, an object holding it, the key itself, and rows that may hold the key still escape", async () => {
  escapes(await both(edge(useIn("admin as any"), LIB)), "client");
  escapes(await both(edge(useIn("{ c: admin } as any"), LIB)), "object with client");
  escapes(await both(edge(useIn('Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!'), LIB)), "env key");
  escapes(await both(edge(useIn("s!.value").replace(GU, `${GU}\n  const { data: s } = await admin.from("app_secrets").select("value").eq("name", "x").single();`), LIB)), "secret table");
  escapes(await both(edge(useIn("s as any").replace(GU, `${GU}\n  const { data: s } = await admin.rpc("get_value");`), LIB)), "rpc result");
  escapes(await both(edge(useIn("row as any").replace(GU, `${GU}\n  ${ROW}\n  (row as any).k = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");`), LIB)), "key written into the row");
  escapes(await both(edge(useIn("(row as any).k").replace(GU, `${GU}\n  ${ROW}\n  (row as any).k = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");`), LIB)), "key field of the row");
  escapes(await both(edge(useIn("(row as any).k.trim().concat('')").replace(GU, `${GU}\n  ${ROW}\n  (row as any).k = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");`), LIB)), "key field through method calls");
  // A method call or a computed key on the rows still hands its own arguments on.
  for (const [label, arg] of [["concat", 'row!.hash.concat(Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!)'], ["replace", 'row!.hash.replace("x", Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!)'], ["computed key", '(row as any)[Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!]']]) {
    escapes(await both(edge(useIn(arg).replace(GU, `${GU}\n  ${ROW}`), LIB)), label);
  }
});

// ---------------------------------------------------------------------------------------------------------------
// Fresh parent: an AFTER INSERT trigger makes the creator owner of the row just made

const ORG = ({ trig = "after insert", cols = "org_id, user_id, role", vals = "new.id, auth.uid(), 'owner'", conflict = "", grant = "name" } = {}) => ({ [M(1)]: `create table public.orgs (id uuid primary key default gen_random_uuid(), name text, team_id uuid);
alter table public.orgs enable row level security;
create policy ins on public.orgs for insert to authenticated with check (true);
create policy upd on public.orgs for update to authenticated using (true);
revoke insert, update on public.orgs from authenticated, anon;
grant insert (${grant}), update (name) on public.orgs to authenticated;
create table public.teams (id uuid primary key default gen_random_uuid());
create table public.members (id uuid primary key default gen_random_uuid(), org_id uuid references public.orgs, team_id uuid references public.teams, user_id uuid references auth.users, role text not null default 'member');
alter table public.members enable row level security;
create policy read_own on public.members for select to authenticated using (user_id = auth.uid());
create function public.is_org_owner(o uuid) returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.members where org_id = o and user_id = auth.uid() and role = 'owner') $$;
create policy owner_del on public.orgs for delete to authenticated using (public.is_org_owner(id));
create function public.on_org() returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.members (${cols}) values (${vals})${conflict};
  return new;
end $$;
create trigger t_org ${trig} on public.orgs for each row execute function public.on_org();
` });
const ncWrite = (r, label) => assert.ok(oldVerdict(r) !== "CLEAR" && limitsOf(r).some((n) => n.cause === "privileged-write-value-unproven"), `${label} ${show(r)}`);

// The fresh-parent proof was withdrawn in round 8 (docs/SECURITY-REVIEW.md "Ledger review fixes, 30 Nov 2026"):
// these were CLEAR in round 7 and are NOT CHECKED now. DEFAULT is the column's default ('member'), still proven.
test("fresh parent (withdrawn in round 8): AFTER INSERT on orgs writes ('owner') for NEW.id and the caller: NOT CHECKED", async () => {
  ncWrite(await both(ORG()), "owner");
  isClear(await both(ORG({ vals: "new.id, auth.uid(), default" })), "default");
});
test("CONTROL fresh parent: an UPDATE event, BEFORE, ON CONFLICT, no foreign key to the new row, or a caller-chosen second key stay NOT CHECKED", async () => {
  ncWrite(await both(ORG({ trig: "after insert or update" })), "insert or update");
  ncWrite(await both(ORG({ trig: "before insert" })), "before insert");
  ncWrite(await both(ORG({ conflict: " on conflict (id) do update set role = 'owner'" })), "on conflict");
  ncWrite(await both(ORG({ vals: "new.name::uuid, auth.uid(), 'owner'" })), "not the new key");
  ncWrite(await both(ORG({ cols: "org_id, team_id, user_id, role", vals: "new.id, new.team_id, auth.uid(), 'owner'", grant: "name, team_id" })), "caller-chosen team");
});
test("CONTROL fresh parent: a reader that asks 'owner of any parent' (no key filter) stays NOT CHECKED", async () => {
  for (const [label, sql] of [
    ["global policy", "create policy g on public.global_reports for select to authenticated using (exists (select 1 from public.members where user_id = auth.uid() and role = 'owner'));\n"],
    ["self-referencing key", "create policy g on public.global_reports for select to authenticated using (exists (select 1 from public.members where org_id = members.org_id and user_id = auth.uid() and role = 'owner'));\n"],
    ["record of any membership", "create function public.any_owner() returns boolean language plpgsql stable security definer set search_path = public as $$\ndeclare r record;\nbegin\n  select * into r from public.members where user_id = auth.uid() limit 1;\n  return r.role = 'owner';\nend $$;\ncreate policy g on public.global_reports for select to authenticated using (public.any_owner());\n"],
  ]) {
    const tree = ORG();
    tree[M(2)] = "create table public.global_reports (id uuid primary key, body text);\nalter table public.global_reports enable row level security;\n" + sql;
    notClear(await both(tree), label);
  }
  const edgeTree = { ...ORG(), ...edge(`const { data: { user } } = await admin.auth.getUser(req.headers.get("Authorization")!.replace("Bearer ", ""));\n  if (!user) return new Response("sign in", { status: 401 });\n  const { data: m } = await admin.from("members").select("role").eq("user_id", user.id).eq("role", "owner");\n  if (!m?.length) return new Response("no", { status: 403 });`) };
  notClear(await both(edgeTree), "edge reader without the key");
});
test("fresh parent (withdrawn in round 8): a second NEW column the caller can't write no longer clears 'owner'", async () => {
  ncWrite(await both(ORG({ cols: "org_id, team_id, user_id, role", vals: "new.id, new.team_id, auth.uid(), 'owner'" })));
});

// ---------------------------------------------------------------------------------------------------------------
// Sign-up baseline: every account gets the same non-admin value

const SIGNUP = ({ cols = "id, role", vals = "new.id, 'reader'", body = null, when = "" } = {}) => ({ [M(1)]: `create table public.profiles (id uuid primary key references auth.users on delete cascade, role text not null default 'user', email text, is_admin boolean not null default false);
alter table public.profiles enable row level security;
create policy "own row read" on public.profiles for select to authenticated using (id = auth.uid());
revoke insert, update on public.profiles from authenticated, anon;
create table public.articles (id uuid primary key, body text);
alter table public.articles enable row level security;
create policy l on public.articles for select to authenticated using (exists (select 1 from public.profiles where id = auth.uid() and (role = 'reader' or is_admin)));
create function public.handle_new_user() returns trigger language plpgsql security definer set search_path = public as $$
begin
  ${body ?? `insert into public.profiles (${cols}) values (${vals});`}
  return new;
end $$;
create trigger on_auth_user_created after insert on auth.users for each row ${when}execute function public.handle_new_user();
` });

test("sign-up baseline: AFTER INSERT on auth.users gives every account ('reader'): CLEAR", async () => {
  isClear(await both(SIGNUP()));
});
test("CONTROL sign-up baseline: an admin label, an admin-ish label, true, a metadata role, an IF on email, a WHEN, or a copied email are not CLEAR", async () => {
  ncWrite(await both(SIGNUP({ vals: "new.id, 'admin'" })), "admin");
  ncWrite(await both(SIGNUP({ vals: "new.id, 'org_admin'" })), "org_admin");
  ncWrite(await both(SIGNUP({ cols: "id, is_admin", vals: "new.id, true" })), "is_admin true");
  notClear(await both(SIGNUP({ vals: "new.id, new.raw_user_meta_data->>'role'" })), "metadata role");
  ncWrite(await both(SIGNUP({ body: "if new.email = 'boss@example.test' then insert into public.profiles (id, role) values (new.id, 'reader'); end if;" })), "if on email");
  ncWrite(await both(SIGNUP({ when: "when (new.email = 'boss@example.test') " })), "trigger when");
  ncWrite(await both(SIGNUP({ cols: "id, role, email", vals: "new.id, 'reader', new.email" })), "email copied");
});
test("CONTROL fresh parent: the same function also attached as an UPDATE trigger stays NOT CHECKED", async () => {
  const tree = ORG();
  tree[M(2)] = "create trigger t_org_upd after update on public.orgs for each row execute function public.on_org();\n";
  ncWrite(await both(tree), "second trigger");
});

// ---------------------------------------------------------------------------------------------------------------
// A depth cut in a function whose code names no Supabase or database

const deepFn = (head, keyRead) => {
  let s = "let u0 = body.url as string;\n";
  for (let i = 1; i <= 80; i++) s += `  const u${i} = u${i - 1} + "/p${i}";\n`;
  return { "supabase/functions/f/index.ts": `${head}\nDeno.serve(async (req) => {\n  const body = await req.json();\n  const KEY = ${keyRead};\n  ${s}  const res = await fetch(u80);\n  console.log(KEY.length);\n  return new Response(await res.text());\n});\n` };
};
const depthNc = (r, label) => assert.ok(r.verdict === "NOT CHECKED" && r.notChecked.some((n) => n.detail === "analysis-depth"), `${label} ${show(r)}`);

// Round 8 (docs/SECURITY-REVIEW.md "Ledger review fixes, 30 Nov 2026"): any env read now keeps the depth cut, since
// the key and the admin URL can sit in env variables with any name. The env-key scraper was CLEAR in round 7.
// Round 10 (docs/SECURITY-REVIEW.md "Ledger round 10"): a fetch can carry a key and a project URL written into the code
// in pieces no text test matches, so a function that can send a request keeps the cut too. The no-env scraper was CLEAR
// in rounds 7 to 9; the CLEAR twin with no way to send a request is in ledger-r10.test.mjs.
test("no database code: a deep URL chain with no env, file or key in the code keeps the cut when it can send a request (round 10); with its own env API key it keeps the cut (round 8)", async () => {
  depthNc(await both(deepFn("", '"none"')), "no env, fetch");
  depthNc(await both(deepFn("", 'Deno.env.get("SCRAPER_API_KEY")!')), "Deno.env.get");
  depthNc(await both(deepFn("", "(globalThis as any).process.env.SCRAPER_API_KEY")), "process.env");
});
test("CONTROL no database code: the service-role key, a key name built from pieces, the whole env, or a Supabase import keep analysis-depth", async () => {
  depthNc(await both(deepFn("", 'Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!')), "service role env");
  depthNc(await both(deepFn("", '(globalThis as any).process.env.SUPABASE_SERVICE_ROLE_KEY')), "service role process.env");
  depthNc(await both(deepFn("", 'Deno.env.get("SUPA" + "BASE_SERVICE_ROLE_KEY")!')), "built name");
  depthNc(await both(deepFn("", "Deno.env.toObject().SCRAPER_API_KEY")), "toObject");
  depthNc(await both(deepFn("const env = Deno.env;", 'env.get("SCRAPER_API_KEY")!')), "env object passed on");
  depthNc(await both(deepFn('import { createClient } from "npm:@supabase/supabase-js@2";', 'Deno.env.get("SCRAPER_API_KEY")!')), "supabase import");
  depthNc(await both(deepFn('import postgres from "npm:postgres@3";', 'Deno.env.get("SCRAPER_API_KEY")!')), "postgres import");
  depthNc(await both(deepFn("", 'await Deno.readTextFile("./key.txt")')), "key read from a file");
});

// ---------------------------------------------------------------------------------------------------------------
// BUG-4: a result a depth cut shortened is cached, so a long function keeps its findings

test("BUG-4: a doubling chain past the depth limit no longer eats the budget: the request-id finding after it stays", async () => {
  let chain = "const a0 = String(body.tag);\n";
  for (let i = 1; i <= 30; i++) chain += `  const a${i} = a${i - 1} + a${i - 1};\n`;
  const r = await both(edge(`${chain}  await admin.from("notes").insert({ body: a30 });\n  await admin.auth.admin.deleteUser(body.id);`));
  assert.ok(r.findings.some((f) => f.check === "c" && f.shape === "auth-admin"), show(r));
  assert.notEqual(oldVerdict(r), "CLEAR", show(r)); // the depth cut is still a reading limit
  assert.ok(!r.notChecked.some((n) => n.detail === "analysis-budget"), show(r));
});

// ---------------------------------------------------------------------------------------------------------------
// BUG-5: a query handle made inline and handed to a library

const HELPER = 'import lib from "npm:some-helper-lib@1";';
test("BUG-5: lib.run(admin.from('t'), id), a bucket handle, or a schema handle handed to a library is a privileged escape", async () => {
  for (const [label, arg] of [["from", 'admin.from("orgs")'], ["bucket", 'admin.storage.from("b")'], ["schema", 'admin.schema("x").from("orgs")']]) {
    escapes(await both(edge(`const r = await lib.run(${arg}, body.id);\n  if (!r) return new Response("x");`, HELPER)), label);
  }
});
test("CONTROL BUG-5: a whole chain written in the argument is read as its own record", async () => {
  isClear(await both(edge(`${GU}\n  const [a, b] = await Promise.all([admin.from("a").select("x").eq("user_id", user.id), admin.from("b").select("y").eq("user_id", user.id)]);\n  if (!a || !b) return new Response("x");`)));
});
