// The SQL ledger (ROOT-CAUSE 3.1-3.3, 30 Nov 2026; docs/SECURITY-REVIEW.md "SQL ledger, 30 Nov 2026").
// Every privileged touch point (S1 write, S2 call edge, S3 trigger, S4 relation change) needs exactly one disposition:
// a finding, cleared:<proof> or not-checked:<cause>. CLEAR needs every touch point read; unknown is never safe.
// Every scan case runs in memory (scan) and from disk (scanDir) and the two must agree. All data is fake.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { FIXTURES, HERE, scanObj, tmpDir, writeTree, ready, oldVerdict, limitsOf } from "./helpers.mjs";
import { scanDir } from "../src/io/index.mjs";
import { render, NC_TEXT, CAUSE_HINT, hintFor } from "../src/io/output.mjs";
import { decideVerdict } from "../src/core/verdict.mjs";
import { sqlTouchPoints, mergeDisposition, LEDGER_KINDS } from "../src/core/ledger.mjs";
import { buildModel } from "../src/core/sql/state.mjs";
import { parseSqlFile } from "../src/core/sql/parse.mjs";
import { deriveMaps } from "../src/core/sql/derive.mjs";

const disk = (tree, opts = {}) => scanDir(writeTree(tmpDir("rolelock-led-"), tree), opts);
const sum = (r) => ({ verdict: r.verdict, findings: r.findings.map((f) => `${f.check}:${f.shape}@${f.where}`).sort(), nc: r.notChecked.map((n) => `${n.cause}${n.file ? "@" + n.file : ""}${n.line ? ":" + n.line : ""}${n.detail ? "[" + n.detail + "]" : ""}`).sort() });
async function both(tree, opts = {}) {
  const m = await scanObj(tree, opts);
  const d = await disk(tree, opts);
  assert.deepEqual(sum(m), sum(d), "scan() and scanDir() disagree");
  assert.deepEqual(m.read.ledger, d.read.ledger, "scan() and scanDir() ledgers disagree");
  assert.deepEqual(m.touchPoints, d.touchPoints, "scan() and scanDir() touch points disagree");
  return m;
}
const notClear = (r, label) => assert.notEqual(oldVerdict(r), "CLEAR", `${label ?? ""} ${JSON.stringify(sum(r))}`);
const isClear = (r, label) => assert.equal(oldVerdict(r), "CLEAR", `${label ?? ""} ${JSON.stringify(sum(r))} ${JSON.stringify(r.read.ledger)}`);
const causes = (r) => limitsOf(r).map((n) => n.cause);

const M = (n) => `supabase/migrations/2024010${n}000000_m${n}.sql`;
const BASE = `create table public.profiles (
  id uuid primary key references auth.users on delete cascade,
  display_name text,
  role text not null default 'user'
);
alter table public.profiles enable row level security;
create policy "own row read" on public.profiles for select to authenticated using (id = auth.uid());
create function public.is_admin() returns boolean language sql stable security definer set search_path = '' as $$
  select coalesce((select role = 'admin' from public.profiles where id = auth.uid()), false)
$$;
create table public.reports (id uuid primary key default gen_random_uuid(), body text);
alter table public.reports enable row level security;
create policy admins_read_reports on public.reports for select to authenticated using (public.is_admin());
revoke insert, update on public.profiles from authenticated, anon;
`;
const proj = (sql, more = {}) => ({ [M(1)]: BASE + sql, ...more });
// A callable owner-rights function (Supabase grants EXECUTE to anon and authenticated by default).
const fn = (sig, body, decl = "") => `create function public.${sig} returns void language plpgsql security definer set search_path = public as $$
${decl ? "declare " + decl + "\n" : ""}begin
${body}
end $$;
`;
const signup = (body, decl = "") => `create function public.handle_new_user() returns trigger language plpgsql security definer set search_path = public as $$
${decl ? "declare " + decl + "\n" : ""}begin
${body}
return new; end $$;
create trigger on_auth_user_created after insert on auth.users for each row execute function public.handle_new_user();
`;
// A table users write themselves, with an owner-rights trigger copying into profiles.
const ONB = `create table public.onboarding (user_id uuid primary key references auth.users on delete cascade, account_kind text not null);
alter table public.onboarding enable row level security;
create policy own_onb on public.onboarding for all to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());
`;
const onbTrigger = (body, events = "after insert or update", decl = "") => `create function public.apply_onb() returns trigger language plpgsql security definer set search_path = public as $$
${decl ? "declare " + decl + "\n" : ""}begin
${body}
return new; end $$;
create trigger apply_onb ${events} on public.onboarding for each row execute function public.apply_onb();
`;
// A caller-rights BEFORE trigger on profiles, with a column users may update (r3 leftovers).
const SETTER_BASE = `alter table public.profiles add column requested_role text;
grant update (display_name, requested_role) on public.profiles to authenticated;
create policy "update own" on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid());
`;
const setter = (body, decl = "") => `${SETTER_BASE}create function public.set_role() returns trigger language plpgsql as $$
${decl ? "declare " + decl + "\n" : ""}begin
${body}
return new; end $$;
create trigger set_role before update on public.profiles for each row execute function public.set_role();
`;

// ---------------------------------------------------------------------------------------------------------------
// Completeness: every touch point on every fixture and demo has a disposition, and none is left undecided.

const DIRS = [...fs.readdirSync(FIXTURES, { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => path.join(FIXTURES, d.name)), ...["clinic-booking", "clinic-booking-fixed", "loyalty-tricky"].map((d) => path.join(HERE, "..", "..", "demo", d))];

test("ledger completeness: every fixture and demo has every privileged touch point dispositioned", async () => {
  for (const dir of DIRS) {
    if (!fs.existsSync(dir)) continue;
    const r = await scanDir(dir, {});
    const led = r.read.ledger;
    assert.ok(led, `${dir}: no read.ledger`);
    assert.equal(led.missing, 0, `${dir}: ${JSON.stringify(led.unread)}`);
    assert.equal(led.read + led.notChecked + led.missing, led.total, dir);
    const counted = Object.values(led.byDisposition).reduce((a, b) => a + b, 0);
    assert.equal(counted, led.total, `${dir}: ${JSON.stringify(led.byDisposition)}`);
    assert.ok(!causes(r).includes("touch-not-dispositioned"), dir);
    if (r.verdict === "CLEAR") assert.equal(led.read, led.total, `${dir}: CLEAR with unread touch points`);
  }
});

test("ledger completeness: a richer synthetic project has every touch key dispositioned, with no stray keys", async () => {
  await ready();
  const sql = BASE + ONB + onbTrigger(`perform public.helper(new.user_id);`) + fn("helper(p uuid)", `update public.profiles set role = 'user' where id = p;`) + `revoke execute on function public.helper(uuid) from public, anon, authenticated;
alter table public.profiles owner to postgres;
create view public.v as select id from public.profiles;
` + signup(`insert into public.profiles (id, display_name) values (new.id, new.raw_user_meta_data ->> 'full_name');`);
  const r = await both({ [M(1)]: sql });
  const led = r.read.ledger;
  assert.equal(led.missing, 0, JSON.stringify(led));
  assert.ok(led.total >= 4, JSON.stringify(led));
  for (const k of Object.keys(led.byDisposition)) assert.match(k, /^(finding|cleared:[a-z-]+|not-checked:[a-z-]+)$/, k);
  isClear(r);
  // Round 11: the ledger is the coverage report. Every SQL touch point is on the review list (NOTHING FOUND).
  assert.equal(r.verdict, "NOTHING FOUND", JSON.stringify(sum(r)));
  // ...plus the privileged column check B cleared by a guard (the revoke), which is a touch point too.
  assert.equal(r.touchPointCount, led.total + r.touchPoints.filter((t) => t.kind === "privileged-column").length, JSON.stringify(r.touchPoints));
  assert.ok(r.touchPoints.some((t) => t.kind === "privileged-column" && t.disposition === "cleared:revoke"), JSON.stringify(r.touchPoints));
  assert.match(render(r), new RegExp(`Nothing found in ${r.touchPointCount} places that could have a hole`));
});

test("ledger enumerator: S1-S4 kinds, unique keys, and the four disposition shapes merge by rank", async () => {
  await ready();
  // (30 Nov 2026) T1-T3: the edge-function touch points (test/ts-ledger.test.mjs).
  assert.deepEqual([...LEDGER_KINDS], ["S1", "S2", "S3", "S4", "T1", "T2", "T3"]);
  const sql = BASE + ONB + onbTrigger(`perform public.helper(new.user_id, new.account_kind);`) + fn("helper(p uuid, k text)", `update public.profiles set role = k where id = p;`) + `create table public.kid (id uuid primary key, role text);
alter table public.kid inherit public.profiles;
`;
  const model = buildModel([parseSqlFile(M(1), sql)]);
  model.derived = deriveMaps(model);
  const led = sqlTouchPoints(model);
  const kinds = new Set(led.touches.map((t) => t.kind));
  for (const k of ["S1", "S2", "S3", "S4"]) assert.ok(kinds.has(k), `${k} missing: ${JSON.stringify(led.touches.map((t) => t.key))}`);
  assert.equal(new Set(led.touches.map((t) => t.key)).size, led.touches.length, "touch keys must be unique");
  const map = new Map();
  mergeDisposition(map, "k", { d: "cleared", k: "literal" });
  mergeDisposition(map, "k", { d: "not-checked", k: "call-edge-unfollowed" });
  assert.equal(map.get("k").d, "not-checked");
  mergeDisposition(map, "k", { d: "finding", k: "finding" });
  mergeDisposition(map, "k", { d: "cleared", k: "literal" });
  assert.equal(map.get("k").d, "finding");
});

// ---------------------------------------------------------------------------------------------------------------
// Metamorphic: wrapping a value the caller chooses in something Rolelock can't read never makes the result CLEAR.

const WRAPS = {
  "public.zz_unknown(v)": (v) => `public.zz_unknown(${v})`,
  "(v)": (v) => `(${v})`,
  // Plain (v) vanishes in the parse tree, so the indirection form stands in for a parenthesised value too.
  "(row(v)).f1": (v) => `(row(${v})).f1`,
  "v #>> '{}'": (v) => `to_jsonb(${v}) #>> '{}'`,
  "jsonb_extract_path_text(to_jsonb(v))": (v) => `jsonb_extract_path_text(to_jsonb(${v}))`,
};
const ZZ = `create function public.zz_unknown(x anyelement) returns text language sql immutable as $$ select x::text $$;\n`;
const CONTEXTS = {
  "callable definer": (w) => proj(ZZ + fn("set_role(p text)", `update public.profiles set role = ${w("p")} where id = auth.uid();`)),
  "definer trigger on a user-written table": (w) => proj(ZZ + ONB + onbTrigger(`update public.profiles set role = ${w("new.account_kind")} where id = new.user_id;`)),
  "sign-up trigger": (w) => proj(ZZ + signup(`insert into public.profiles (id, role) values (new.id, ${w("new.raw_user_meta_data ->> 'role'")});`)),
  "caller-rights BEFORE setter": (w) => proj(ZZ + setter(`new.role := ${w("new.requested_role")};`)),
  "PERFORM helper from a definer trigger": (w) =>
    proj(ZZ + ONB + onbTrigger(`perform public.grant_kind(new.user_id, ${w("new.account_kind")});`) + fn("grant_kind(p_user uuid, p_kind text)", `update public.profiles set role = p_kind where id = p_user;`) + `revoke execute on function public.grant_kind(uuid, text) from public, anon, authenticated;\n`),
};

for (const [ctx, build] of Object.entries(CONTEXTS)) {
  test(`metamorphic: the plain value is not CLEAR (${ctx})`, async () => {
    notClear(await both(build((v) => v)), ctx);
  });
  for (const [label, w] of Object.entries(WRAPS)) {
    test(`metamorphic: ${label} is never CLEAR (${ctx})`, async () => {
      notClear(await both(build(w)), `${ctx} / ${label}`);
    });
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Regressions: the SQL leftovers in ROOT-CAUSE 1.3, recreated as small synthetic projects. Each came back CLEAR.

const SYNC = (e) => `create function public.sync_my_profile() returns void language sql security definer set search_path = '' as $$ update public.profiles set role = ${e} where id = auth.uid() $$;\n`;
// A partitioned members table whose role is trusted by is_admin() (r1-verify v-sql.mjs).
const PBASE = `create table public.members (id uuid not null, display_name text, role text not null default 'user', region text not null, primary key (id, region)) partition by list (region);
alter table public.members enable row level security;
create policy "own row read" on public.members for select to authenticated using (id = auth.uid());
create function public.is_admin() returns boolean language sql stable security definer set search_path = '' as $$ select coalesce((select role = 'admin' from public.members where id = auth.uid() limit 1), false) $$;
create table public.reports (id uuid primary key default gen_random_uuid(), body text);
alter table public.reports enable row level security;
create policy admins_read_reports on public.reports for select to authenticated using (public.is_admin());
`;
const REGRESSIONS = {
  "h1-3.c (new).raw_user_meta_data in a sign-up trigger": proj(signup(`insert into public.profiles (id, role) values (new.id, (new).raw_user_meta_data ->> 'role');`)),
  "h1-3.e #>> on the JWT": proj(SYNC(`auth.jwt() #>> '{user_metadata,role}'`)),
  "h1-3.f jsonb_extract_path_text on the JWT": proj(SYNC(`jsonb_extract_path_text(auth.jwt(), 'user_metadata', 'role')`)),
  "h1-3.g jsonb subscript on the JWT": proj(SYNC(`(auth.jwt())['user_metadata'] ->> 'role'`)),
  "h1-3.h JWT in a variable": proj(fn("sync_role()", `update public.profiles set role = c -> 'user_metadata' ->> 'role' where id = auth.uid();`, "c jsonb := auth.jwt();")),
  "h1-3.i to_jsonb(u) from auth.users": proj(SYNC(`(select to_jsonb(u) -> 'raw_user_meta_data' ->> 'role' from auth.users u where u.id = auth.uid())`)),
  "h1-3.j current_setting JWT claims": proj(SYNC(`current_setting('request.jwt.claims', true)::jsonb -> 'user_metadata' ->> 'role'`)),
  "h1-4.a ALIAS in a nested block": proj(`create function public.set_my_role(p_role text) returns void language plpgsql security definer set search_path = public as $$ begin declare x alias for $1; begin update public.profiles set role = x where id = auth.uid(); end; end $$;\n`),
  "h1-4.g set_config round trip": proj(fn("set_role(p_role text)", `perform set_config('app.role', p_role, true);\nupdate public.profiles set role = current_setting('app.role') where id = auth.uid();`)),
  // (30 Nov 2026) The r1 form: role is trusted (is_admin reads it), and the attached partition has RLS off. ATTACH
  // is now modelled like PARTITION OF, so this is a finding (it was NOT CHECKED, unknown-effect).
  "h1-5.e ATTACH PARTITION on a privileged table": { [M(1)]: PBASE + `create table public.members_eu (id uuid not null, display_name text, role text not null default 'user', region text not null, primary key (id, region));\nalter table public.members attach partition public.members_eu for values in ('eu');\n` },
  "h1-5.f two-level partition leaf with RLS off": { [M(1)]: PBASE + `create table public.members_eu partition of public.members for values in ('eu') partition by list (display_name);\nalter table public.members_eu enable row level security;\ncreate table public.members_eu_a partition of public.members_eu for values in ('a');\n` },
  "h1-5.g ALTER TABLE ... INHERIT a privileged table": proj(`create table public.profiles_kid (id uuid primary key, display_name text, role text not null default 'user');\nalter table public.profiles_kid inherit public.profiles;\n`),
  "t9 OWNER TO authenticated": proj(`alter table public.profiles owner to authenticated;\n`),
  "t9 function OWNER TO authenticated": proj(`alter function public.is_admin() owner to authenticated;\n`),
  "v2c OLD on an update trigger": proj(ONB + onbTrigger(`update public.profiles set role = old.account_kind where id = old.user_id;`, "after update")),
  "v2j PERFORM helper from a definer trigger": proj(ONB + onbTrigger(`perform public.grant_kind(new.user_id, new.account_kind);`) + fn("grant_kind(p_user uuid, p_kind text)", `update public.profiles set role = p_kind where id = p_user;`) + `revoke execute on function public.grant_kind(uuid, text) from public, anon, authenticated;\n`),
  "L3 PERFORM to a private helper from a callable function": proj(fn("helper(p_kind text)", `update public.profiles set role = p_kind where id = auth.uid();`) + `revoke execute on function public.helper(text) from public, anon, authenticated;\n` + fn("become(p text)", `perform public.helper(p);`)),
  "L3 SELECT helper(...) into a variable": proj(`create function public.helper(p_kind text) returns int language plpgsql security definer set search_path = public as $$ begin update public.profiles set role = p_kind where id = auth.uid(); return 1; end $$;
revoke execute on function public.helper(text) from public, anon, authenticated;
` + fn("become(p text)", `select public.helper(p) into n;`, "n int;")),
  "CALL to a private procedure from a callable function": proj(`create procedure public.setp(p text) language plpgsql security definer set search_path = public as $$ begin update public.profiles set role = p where id = auth.uid(); end $$;
revoke execute on procedure public.setp(text) from public, anon, authenticated;
` + fn("become(p text)", `call public.setp(p);`)),
  "k4 INSTEAD OF owner-rights trigger": proj(`create view public.my_profile with (security_invoker = true) as select id, display_name, role from public.profiles where id = auth.uid();
create function public.my_profile_upd() returns trigger language plpgsql security definer set search_path = public as $$
begin update public.profiles set role = new.role where id = old.id; return new; end $$;
create trigger my_profile_upd instead of update on public.my_profile for each row execute function public.my_profile_upd();
grant update on public.my_profile to authenticated;
`),
  "r3 v4b select ... into new.role": proj(setter(`select new.requested_role into new.role;`)),
  "r3 v4e new := jsonb_populate_record(...)": proj(setter(`new := jsonb_populate_record(new, jsonb_build_object('role', new.requested_role));`)),
  "r3 v4h EXECUTE ... INTO new.role": proj(setter(`execute 'select ($1).requested_role' using new into new.role;`)),
  "r3 v4i user_metadata in a BEFORE setter": proj(setter(`new.role := coalesce(auth.jwt() -> 'user_metadata' ->> 'role', new.role);`)),
  "r3 v2b bound-cursor FOR": proj(fn("update_my_profile(p jsonb)", `for rec in c loop update public.profiles set role = rec.r where id = auth.uid(); end loop;`, "c cursor for select p ->> 'role' as r; rec record;")),
  "r3 v2c FOR EXECUTE USING": proj(fn("update_my_profile(p text)", `for v in execute 'select $1' using p loop update public.profiles set role = v where id = auth.uid(); end loop;`, "v text;")),
  "H41-V2 lower('ADMIN')": proj(fn("claim_admin()", `update public.profiles set role = lower('ADMIN') where id = auth.uid();`)),
  "H41-V3 'ad' || 'min'": proj(fn("claim_admin()", `update public.profiles set role = 'ad' || 'min' where id = auth.uid();`)),
  "multi-column SET with an unreadable value": proj(ZZ + fn("set_role(p text)", `update public.profiles set (role, display_name) = (public.zz_unknown(p), 'x') where id = auth.uid();`)),
  "ON CONFLICT ... excluded.role with an unreadable value": proj(ZZ + fn("set_role(p text)", `insert into public.profiles (id, role) values (auth.uid(), public.zz_unknown(p)) on conflict (id) do update set role = excluded.role;`)),
  "MERGE through the source row with an unreadable value": proj(ZZ + fn("set_role(p text)", `merge into public.profiles t using (select auth.uid() as id, public.zz_unknown(p) as r) s on t.id = s.id when matched then update set role = s.r;`)),
  "helper called in RETURN, IF and DECLARE positions": proj(`create function public.helper(p text) returns int language plpgsql security definer set search_path = public as $$ begin update public.profiles set role = p where id = auth.uid(); return 1; end $$;
revoke execute on function public.helper(text) from public, anon, authenticated;
create function public.become(p text) returns int language plpgsql security definer set search_path = public as $$ declare n int := public.helper(p); begin if public.helper(p) > 0 then null; end if; return public.helper(p); end $$;
`),
  "AFTER trigger on profiles writing money from NEW": {
    [M(1)]: BASE.replace("role text not null default 'user'", "role text not null default 'user', credits int not null default 0") + `grant update (display_name) on public.profiles to authenticated;
create policy "update own" on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid());
create function public.bump() returns trigger language plpgsql security definer set search_path = public as $$ begin update public.profiles set credits = length(new.display_name) where id = new.id and credits = 0; return new; end $$;
create trigger bump after update on public.profiles for each row execute function public.bump();
`,
  },
};
for (const [label, tree] of Object.entries(REGRESSIONS)) {
  test(`regression (ROOT-CAUSE 1.3): ${label} is not CLEAR`, async () => {
    notClear(await both(tree), label);
  });
}

test("regression: r3 v6a SELECT * INTO swaps a privileged table and is not CLEAR", async () => {
  const r = await both({ [M(1)]: BASE, [M(2)]: `select * into public.profiles_new from public.profiles;\nalter table public.profiles rename to profiles_old;\nalter table public.profiles_new rename to profiles;\ndrop table public.profiles_old cascade;\n` });
  notClear(r, "v6a");
});

test("ledger invariant: a touch point of an owned kind with no disposition is NOT CHECKED touch-not-dispositioned", async () => {
  // A stub rule that owns S1 and decides nothing: CLEAR would mean an undecided write counted as safe.
  const stub = { id: "stub-ledger", check: "b", ready: true, shapes: {}, ledger: ["S1"], run: () => ({ candidates: [], dispositions: new Map() }) };
  const r = await scanObj(proj(fn("reset_me()", `update public.profiles set role = 'user' where id = auth.uid();`)), { rules: [stub] });
  assert.equal(oldVerdict(r), "NOT CHECKED", JSON.stringify(sum(r)));
  const n = r.notChecked.find((x) => x.cause === "touch-not-dispositioned");
  assert.ok(n && n.detail === "S1" && n.file && Number.isInteger(n.line), JSON.stringify(sum(r)));
  assert.equal(r.read.ledger.missing, 1);
  // The same rule without the ledger claim owns nothing, so nothing is required of it.
  const free = await scanObj(proj(""), { rules: [{ ...stub, ledger: undefined }] });
  assert.equal(free.read.ledger.total, 0);
});

test("ledger invariant: Rule B's disposition keys are all touch keys, and every touch key has one", async () => {
  const B = await import("../src/core/rules/b-self-promotion.mjs");
  const seen = [];
  const spy = { ...B, id: B.id, check: B.check, ready: B.ready, shapes: B.shapes, ledger: B.ledger, run: (model, ...rest) => {
    const out = B.run(model, ...rest);
    seen.push({ keys: new Set(model.ledger.touches.map((t) => t.key)), disp: out.dispositions });
    return out;
  } };
  const sql = ONB + onbTrigger(`perform public.grant_kind(new.user_id, new.account_kind);`) + fn("grant_kind(p_user uuid, p_kind text)", `update public.profiles set role = p_kind where id = p_user;`) + `alter table public.profiles owner to postgres;
` + fn("reset_me()", `update public.profiles set role = 'user' where id = auth.uid();`);
  await scanObj(proj(sql), { rules: [spy] });
  assert.ok(seen.length >= 1);
  for (const { keys, disp } of seen) {
    assert.ok(keys.size >= 4, [...keys].join(" "));
    for (const k of disp.keys()) assert.ok(keys.has(k), `stray disposition key ${k}`);
    for (const k of keys) assert.ok(disp.has(k), `touch ${k} not dispositioned`);
  }
});

test("S4: OWNER TO postgres is cleared; OWNER TO authenticated, anon or public is NOT CHECKED with owner-is-api-role", async () => {
  isClear(await both(proj(`alter table public.profiles owner to postgres;\n`)));
  for (const role of ["authenticated", "anon", "public"]) {
    const r = await both(proj(`alter table public.profiles owner to ${role};\n`));
    assert.equal(oldVerdict(r), "NOT CHECKED", role);
    // Round 11: read but not modelled, so the S4 place is on the review list with its location.
    const n = r.touchPoints.find((x) => x.disposition.startsWith("unproven:") && String(x.reason ?? "").startsWith("owner-is-api-role"));
    assert.ok(n, JSON.stringify(r.touchPoints));
    assert.ok(n.file && n.line, "the entry carries a location");
    assert.match(render(r), /give the object back to postgres/);
  }
});

test("S4: ATTACH and INHERIT on tables with no privileged column stay harmless", async () => {
  isClear(
    await both(
      proj(`create table public.notes (id uuid not null, body text, region text not null, primary key (id, region)) partition by list (region);
alter table public.notes enable row level security;
create table public.notes_eu (id uuid not null, body text, region text not null, primary key (id, region));
alter table public.notes_eu enable row level security;
alter table public.notes attach partition public.notes_eu for values in ('eu');
create table public.tags (id int primary key, label text);
alter table public.tags enable row level security;
create table public.tags_kid (id int primary key, label text);
alter table public.tags_kid enable row level security;
alter table public.tags_kid inherit public.tags;
`),
    ),
  );
});

// ---------------------------------------------------------------------------------------------------------------
// Controls: safe writes the ledger must keep CLEAR (a flip means a missing proof kind, not a weaker rule).

const CONTROLS = {
  "base only": proj(""),
  "definer sets role = 'user'": proj(fn("reset_me()", `update public.profiles set role = 'user' where id = auth.uid();`)),
  "definer sets display_name from an argument": proj(fn("set_name(p_name text)", `update public.profiles set display_name = p_name where id = auth.uid();`)),
  "credits = credits - 1": {
    [M(1)]: BASE.replace("role text not null default 'user'", "role text not null default 'user', credits int not null default 0") + fn("spend()", `update public.profiles set credits = credits - 1 where id = auth.uid() and credits > 0;`),
  },
  "set plan = (select plan from plans where id = 'free')": {
    [M(1)]: BASE.replace("role text not null default 'user'", "role text not null default 'user', plan text not null default 'free'") + `create table public.plans (id text primary key, plan text not null);
alter table public.plans enable row level security;
create policy plans_read on public.plans for select to authenticated using (true);
` + fn("downgrade()", `update public.profiles set plan = (select plan from public.plans where id = 'free') where id = auth.uid();`),
  },
  "sign-up trigger copies full_name": proj(signup(`insert into public.profiles (id, display_name) values (new.id, new.raw_user_meta_data ->> 'full_name');`)),
  "sign-up trigger sets role = 'user' and created now()": proj(`alter table public.profiles add column created_at timestamptz;\n` + signup(`insert into public.profiles (id, role, created_at) values (new.id, 'user', now());`)),
  "cleanup by date": {
    [M(1)]: BASE.replace("role text not null default 'user'", "role text not null default 'user', created_at timestamptz not null default now()") + `create function public.cleanup() returns void language plpgsql security definer set search_path = public as $$ begin delete from public.profiles where created_at < now() - interval '30 days' and role = 'user'; end $$;
revoke execute on function public.cleanup() from public, anon, authenticated;
`,
  },
  "admin-guarded role change": proj(fn("set_role(p_user uuid, p_role text)", `if not public.is_admin() then raise exception 'not allowed'; end if;\nupdate public.profiles set role = p_role where id = p_user;`)),
  "PERFORM helper with a literal": proj(ONB + onbTrigger(`perform public.grant_kind(new.user_id, 'user');`) + fn("grant_kind(p_user uuid, p_kind text)", `update public.profiles set role = p_kind where id = p_user;`) + `revoke execute on function public.grant_kind(uuid, text) from public, anon, authenticated;\n`),
  "BEFORE setter that keeps the old role": proj(setter(`new.role := old.role;`)),
  "OWNER TO postgres": proj(`alter table public.profiles owner to postgres;\nalter function public.is_admin() owner to postgres;\n`),
};
for (const [label, tree] of Object.entries(CONTROLS)) {
  test(`control: ${label} stays CLEAR`, async () => {
    isClear(await both(tree), label);
  });
}

test("control: a secret-key edge function inserting a random UUID stays CLEAR", async () => {
  const code = `import { createClient } from "npm:@supabase/supabase-js@2";
const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
Deno.serve(async (req) => {
  await admin.from("orders").insert({ id: crypto.randomUUID(), total: 1 });
  return new Response("ok");
});
`;
  isClear(await both({ [M(1)]: "create table public.orders (id uuid primary key, user_id uuid references auth.users, total int);\nalter table public.orders enable row level security;\n", "supabase/config.toml": "[functions.f]\nverify_jwt = false\n", "supabase/functions/f/index.ts": code }));
});

// ---------------------------------------------------------------------------------------------------------------
// Presentation: NOT CHECKED never hides findings; every cause has a fix hint; the ledger line and read.ledger.

test("verdict: NOT CHECKED counts findings in the headline; exit codes are unchanged", () => {
  const f = { severity: "medium", confidence: "possible" };
  assert.deepEqual(
    { ...decideVerdict({ findings: [f, f], notChecked: [{}, {}, {}] }), blocking: undefined },
    { verdict: "NOT CHECKED", exitCode: 2, headline: "NOT CHECKED (2 findings to review, 3 parts unread)", blocking: undefined },
  );
  assert.equal(decideVerdict({ findings: [f], notChecked: [{}] }).headline, "NOT CHECKED (1 finding to review, 1 part unread)");
  assert.equal(decideVerdict({ findings: [], notChecked: [{}] }).headline, "NOT CHECKED (1 part unread)");
  assert.equal(decideVerdict({ findings: [{ severity: "critical", confidence: "likely" }], notChecked: [{}] }).exitCode, 1);
  assert.equal(decideVerdict({ findings: [f], notChecked: [] }).exitCode, 0);
});

test("verdict: a finding masked by an unread part still shows in the headline, listed before the unread parts", async () => {
  // Round 11: next to a write Rolelock read but can't prove, a finding is FINDINGS and the write is on the review list.
  const rp = await both(proj(fn("set_role(p text)", `update public.profiles set role = p where id = auth.uid();`) + fn("claim_admin()", `update public.profiles set role = lower('ADMIN') where id = auth.uid();`)));
  assert.equal(rp.verdict, "FINDINGS", JSON.stringify(sum(rp)));
  assert.ok(rp.touchPoints.some((t) => t.disposition === "unproven:privileged-write-value-unproven"), JSON.stringify(rp.touchPoints));
  // A plain caller-chosen role write (a finding) next to SQL Rolelock can't read (EXECUTE text built at run time).
  const r = await both(proj(fn("set_role(p text)", `update public.profiles set role = p where id = auth.uid();`) + fn("claim_dyn(p text)", `execute format('update public.profiles set role = %L where id = auth.uid()', p);`)));
  assert.equal(r.verdict, "NOT CHECKED", JSON.stringify(sum(r)));
  assert.ok(r.findings.length >= 1, JSON.stringify(sum(r)));
  assert.match(r.headline, /^NOT CHECKED \(\d+ findings? to review, \d+ parts? unread\)$/);
  const text = render(r);
  assert.ok(text.indexOf(r.findings[0].title) < text.indexOf("Not checked ("), "findings come before the unread parts");
  assert.equal(r.exitCode, 2);
});

test("hints: every NOT CHECKED cause has a fix hint, and ledger entries carry a location", async () => {
  for (const cause of Object.keys(NC_TEXT)) assert.ok(Object.hasOwn(CAUSE_HINT, cause), `no hint for ${cause}`);
  for (const cause of ["privileged-write-value-unproven", "call-edge-unfollowed", "touch-not-dispositioned"]) assert.ok(Object.hasOwn(NC_TEXT, cause), cause);
  assert.match(hintFor({ cause: "call-edge-unfollowed", detail: "public.f: overload" }), /one signature/);
  assert.match(hintFor({ cause: "function-body-unread", detail: "dynamic-sql" }), /EXECUTE/);
  assert.match(hintFor({ cause: "unknown-effect", detail: "owner-is-api-role (AlterOwnerStmt)" }), /postgres/);
  const r = await both(proj(fn("claim_admin()", `update public.profiles set role = lower('ADMIN') where id = auth.uid();`)));
  // Round 11: a write read but unproven is a review-list row with its location and hint.
  const n = r.touchPoints.find((x) => x.disposition === "unproven:privileged-write-value-unproven");
  assert.ok(n, JSON.stringify(r.touchPoints));
  assert.ok(n.file && Number.isInteger(n.line), JSON.stringify(n));
  const text = render(r);
  assert.match(text, /set the column from a plain value/);
  assert.match(text, /Nothing found in \d+ places? that could have a hole/);
  assert.ok(r.read.ledger.notChecked >= 1 && r.read.ledger.unread.length >= 1, JSON.stringify(r.read.ledger));
});

test("call edges: overloads, recursion and VARIADIC are NOT CHECKED call-edge-unfollowed", async () => {
  const helper = (sig, body = "update public.profiles set role = 'user' where id = auth.uid();") => `create function public.${sig} returns void language plpgsql security definer set search_path = public as $$ begin ${body} end $$;\nrevoke execute on function public.${sig.replace(/\(([^)]*)\)/, (m, a) => `(${a.split(",").map((x) => x.trim().split(" ").pop()).join(", ")})`)} from public, anon, authenticated;\n`;
  const over = await both(proj(helper("h(a text)") + helper("h(a int)") + ONB + onbTrigger(`perform public.h(null);`)));
  notClear(over, "overload");
  assert.ok(over.notChecked.some((n) => n.cause === "call-edge-unfollowed"), JSON.stringify(sum(over)));
  const rec = await both(proj(`create function public.r(p text, n int) returns void language plpgsql security definer set search_path = public as $$ begin if n > 0 then perform public.r(p, n - 1); end if; update public.profiles set role = 'user' where id = auth.uid(); end $$;
revoke execute on function public.r(text, int) from public, anon, authenticated;
` + ONB + onbTrigger(`perform public.r('user', 3);`)));
  notClear(rec, "recursion");
});
