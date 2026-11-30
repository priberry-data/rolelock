// Round 12 (30 Nov 2026; docs/SECURITY-REVIEW.md "Round 12: release-candidate attack and C3.2 (30 Nov)").
//
// Part 1, the release-candidate attack round (decision 29, criterion 5): 48 synthetic projects written the way AI app
// builders write Supabase apps, plus a second wave of 15 variants. Two classes failed and are pinned here:
//   B1  a user-writable profile column with a name outside the fixed list (credits_remaining, generations_left,
//       is_unlimited...), trusted only by an edge function that reads it from the caller's own row and stops on it:
//       NOTHING FOUND with the column's policy missing from the review list (blocking).
//   B2  a secret-key edge function writing a fixed value the request picks (PLAN_CREDITS[body.plan],
//       body.tier === "pro" ? 500 : 50) into a privileged column of the caller's own row: NOTHING FOUND with the
//       call cleared as "caller identity + literal" (a finder miss; the call was listed).
// Part 2, the coordinator's CLI items: a check B finding's place is a touch point; every review-list row has a file and
// a line; plain-word review text; version 0.1.0.
// Part 3, runtime check C3.2 (import-map precedence): three layouts, each with a C hole reachable only through an
// aliased import, in three alias forms. None may be CLEAR, and the outcome is pinned exactly.
// Part 4, post-fix waves 3 and 4: more gate shapes (const boolean, ternary return, switch, user-token client, a let
// assigned under a request test) and the review-list backstop for gates no reader handles.
// Every case runs in memory (scan) and from disk (scanDir) and the two must agree. All data is synthetic.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { HERE, scanObj, tmpDir, writeTree, verdictInvariant } from "./helpers.mjs";
import { scanDir, render } from "../src/io/index.mjs";
import { PRIV_NAME } from "../src/core/privileged.mjs";
import { VERSION } from "../src/core/version.mjs";
import { dispositionText, proofText } from "../src/io/output.mjs";

const disk = (tree, opts = {}) => scanDir(writeTree(tmpDir("rolelock-r12-"), tree), opts);
const sum = (r) => ({ verdict: r.verdict, findings: r.findings.map((f) => `${f.check}:${f.shape}@${f.where}`).sort(), nc: r.notChecked.map((n) => `${n.cause}${n.file ? "@" + n.file : ""}${n.line ? ":" + n.line : ""}${n.detail ? "[" + n.detail + "]" : ""}`).sort() });
async function both(tree, opts = {}) {
  const m = await scanObj(tree, opts);
  const d = await disk(tree, opts);
  assert.deepEqual(sum(m), sum(d), "scan() and scanDir() disagree");
  assert.deepEqual(m.touchPoints, d.touchPoints, "scan() and scanDir() touch points disagree");
  verdictInvariant(m);
  verdictInvariant(d);
  return m;
}
const show = (r) => JSON.stringify({ ...sum(r), tp: r.touchPoints.map((t) => `${t.kind}@${t.location}=${t.disposition}`) });
const lineOf = (text, needle) => text.split("\n").findIndex((l) => l.includes(needle)) + 1;
// The hole is found: FINDINGS (or BLOCKED) with a finding of that check at that file and line.
const foundAt = (r, check, file, line, label = "") => assert.ok(["FINDINGS", "BLOCKED"].includes(r.verdict) && r.findings.some((f) => f.check === check && f.where === `${file}:${line}`), `${label} ${show(r)}`);

// ---------------------------------------------------------------------------------------------------------------
// Shared app pieces, shaped like generated code.
const MIG = "supabase/migrations/20250110120000_profiles.sql";
const GENS = "supabase/migrations/20250112120000_generations.sql";
const FN = "supabase/functions/generate/index.ts";
const profiles = (col, tail = "") => `create table public.profiles (
  id uuid not null references auth.users on delete cascade,
  email text,
  full_name text,
  avatar_url text,
  ${col},
  created_at timestamp with time zone not null default now(),
  primary key (id)
);
alter table public.profiles enable row level security;
create policy "Users can view their own profile" on public.profiles for select using (auth.uid() = id);
create policy "Users can update their own profile" on public.profiles for update using (auth.uid() = id);
create or replace function public.handle_new_user() returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, email, full_name) values (new.id, new.email, new.raw_user_meta_data ->> 'full_name');
  return new;
end;
$$;
create trigger on_auth_user_created after insert on auth.users for each row execute procedure public.handle_new_user();
${tail}`;
const GRANTS = "revoke update on public.profiles from authenticated, anon;\ngrant update (full_name, avatar_url) on public.profiles to authenticated;\n";
const GENERATIONS = `create table public.generations (id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users on delete cascade, prompt text not null);
alter table public.generations enable row level security;
create policy "Users can view own generations" on public.generations for select using (auth.uid() = user_id);
`;
const HEAD = `import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.0";
const corsHeaders = { "Access-Control-Allow-Origin": "*" };`;
const fnBody = (body) => `${HEAD}
serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: corsHeaders });
  try {
    const supabase = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
    const token = (req.headers.get("Authorization") ?? "").replace("Bearer ", "");
    const { data: { user }, error: userError } = await supabase.auth.getUser(token);
    if (userError || !user) throw new Error("Unauthorized");
    ${body}
    return new Response(JSON.stringify({ success: true }), { headers: { ...corsHeaders, "Content-Type": "application/json" } });
  } catch (error) {
    return new Response(JSON.stringify({ error: (error as Error).message }), { status: 400, headers: corsHeaders });
  }
});
`;
const app = (col, gate, tail = "") => ({ "supabase/config.toml": 'project_id = "abcdefghijklmnopqrst"\n', [MIG]: profiles(col, tail), [GENS]: GENERATIONS, [FN]: fnBody(gate) });

// ---------------------------------------------------------------------------------------------------------------
// Part 1, B1: an off-list column gated only by an edge function.

const GATES = [
  ["credits_remaining (the r12 b04 shape)", "credits_remaining integer not null default 5", `const { data: profile } = await supabase.from("profiles").select("credits_remaining").eq("id", user.id).single();
    if (!profile || profile.credits_remaining <= 0) throw new Error("Upgrade required");
    await supabase.from("generations").insert({ user_id: user.id, prompt: "x" });`],
  ["a counter name no list holds, compared with <=", "spark_tokens integer not null default 3", `const { data: profile } = await supabase.from("profiles").select("spark_tokens").eq("id", user.id).single();
    if (!profile || profile.spark_tokens <= 0) throw new Error("Limit reached");
    await supabase.from("generations").insert({ user_id: user.id, prompt: "x" });`],
  ["a flag destructured from select('*')", "unlocked_studio boolean not null default false", `const { data } = await supabase.from("profiles").select("*").eq("id", user.id).single();
    const { unlocked_studio } = data ?? {};
    if (!unlocked_studio) {
      return new Response(JSON.stringify({ error: "Upgrade to continue" }), { status: 403, headers: corsHeaders });
    }
    await supabase.from("generations").insert({ user_id: user.id, prompt: "x" });`],
  ["used versus a per-user limit (both user-writable)", "images_generated integer not null default 0,\n  image_allowance integer not null default 10", `const { data: profile, error: pErr } = await supabase.from("profiles").select("images_generated, image_allowance").eq("id", user.id).single();
    if (pErr) throw pErr;
    if (profile.images_generated >= profile.image_allowance) throw new Error("Monthly limit reached");
    await supabase.from("generations").insert({ user_id: user.id, prompt: "x" });`],
  ["a text level compared with !==", "studio_level text not null default 'starter'", `const { data: profile } = await supabase.from("profiles").select("studio_level").eq("id", user.id).maybeSingle();
    if (profile?.studio_level !== "pro") {
      return new Response(JSON.stringify({ error: "Pro feature" }), { status: 403, headers: corsHeaders });
    }
    await supabase.from("generations").insert({ user_id: user.id, prompt: "x" });`],
];
const POLICY = '"Users can update their own profile"';

for (const [label, col, gate] of GATES) {
  test(`r12 B1: ${label}: the own-row update policy is a finding`, async () => {
    const tree = app(col, gate);
    const r = await both(tree);
    foundAt(r, "b", MIG, lineOf(tree[MIG], POLICY), label);
    assert.ok(r.touchPoints.some((t) => t.file === MIG && t.line === lineOf(tree[MIG], POLICY) && t.disposition === "finding"), show(r));
  });
  test(`r12 B1 twin: ${label}: column grants keep users off it: no finding, the column is on the review list with a place`, async () => {
    const tree = app(col, gate, GRANTS);
    const r = await both(tree);
    assert.equal(r.findings.filter((f) => f.check === "b").length, 0, show(r));
    assert.equal(r.verdict, "NOTHING FOUND", show(r));
    const rows = r.touchPoints.filter((t) => t.kind === "privileged-column" && t.file === MIG);
    assert.ok(rows.some((t) => t.disposition === "cleared:column-grant" && t.line === lineOf(tree[MIG], "revoke update on public.profiles")), show(r));
  });
}

test("r12 B1 control: an edge function that only shows a column (no stop on it) doesn't make it privileged", async () => {
  const tree = app("nickname text", `const { data: profile } = await supabase.from("profiles").select("nickname").eq("id", user.id).single();
    return new Response(JSON.stringify({ hello: profile?.nickname }), { headers: corsHeaders });`);
  const r = await both(tree);
  assert.equal(r.findings.length, 0, show(r));
  assert.ok(!r.touchPoints.some((t) => t.kind === "privileged-column"), show(r));
});

test("r12 B1 control: a gate on another user's row (not the caller's) is not a by-use reader", async () => {
  const tree = app("helper_points integer not null default 0", `const { otherId } = await req.json();
    const { data: profile } = await supabase.from("profiles").select("helper_points").eq("id", user.id === otherId ? user.id : user.id).single();
    await supabase.from("generations").insert({ user_id: user.id, prompt: "x" });`);
  const r = await both(tree);
  assert.equal(r.findings.filter((f) => f.check === "b").length, 0, show(r));
});

test("r12 names: generated credit and tier names are privileged; card and display columns are not", () => {
  for (const n of ["credits_remaining", "free_credits", "remaining_credits", "generations_left", "messages_remaining", "coins", "membership_tier", "account_level", "user_tier", "is_unlimited", "has_lifetime_access", "verification_status"]) assert.ok(PRIV_NAME(n), n);
  for (const n of ["credit_card_last4", "credit_card_brand", "display_name", "days_remaining", "credits", "credit"]) assert.equal(PRIV_NAME(n), ["credits", "credit"].includes(n), n);
});

// ---------------------------------------------------------------------------------------------------------------
// Part 1, B2: a fixed value the request picks, written by a secret-key function to the caller's own row.

const PROF2 = profiles("plan text not null default 'free',\n  credits integer not null default 0").replace(`create policy "Users can update their own profile" on public.profiles for update using (auth.uid() = id);\n`, "");
const CREDIT_GATE = `const { data: profile } = await supabase.from("profiles").select("credits").eq("id", user.id).single();
    if (!profile || profile.credits <= 0) throw new Error("No credits");
    await supabase.from("generations").insert({ user_id: user.id, prompt: "x" });`;
const SET = "supabase/functions/set-plan/index.ts";
const pick = (body) => ({ "supabase/config.toml": 'project_id = "abcdefghijklmnopqrst"\n', [MIG]: PROF2, [GENS]: GENERATIONS, [FN]: fnBody(CREDIT_GATE), [SET]: fnBody(body) });
const PICKS = [
  ["a lookup keyed by the request (the r12 b21 shape)", `const { plan } = await req.json();
    const PLAN_CREDITS: Record<string, number> = { starter: 100, pro: 500, business: 2000 };
    await supabase.from("profiles").update({ plan, credits: PLAN_CREDITS[plan] ?? 0 }).eq("id", user.id);`, "update({ plan, credits"],
  ["a lookup with no request value written beside it", `const body = await req.json();
    const PLAN_CREDITS: Record<string, number> = { starter: 100, pro: 500 };
    await supabase.from("profiles").update({ credits: PLAN_CREDITS[body.plan] }).eq("id", user.id);`, "update({ credits: PLAN_CREDITS[body.plan] })"],
  ["a ternary on a request value, through a const", `const { tier } = await req.json();
    const credits = tier === "pro" ? 500 : 50;
    await supabase.from("profiles").update({ credits }).eq("id", user.id);`, "update({ credits })"],
];
for (const [label, body, needle] of PICKS) {
  test(`r12 B2: ${label}: edge-secret-write finding at the call`, async () => {
    const tree = pick(body);
    const r = await both(tree);
    foundAt(r, "b", SET, lineOf(tree[SET], needle), label);
    assert.ok(r.findings.some((f) => f.shape === "edge-secret-write" && f.gaps.some((g) => /request picks which/.test(g))), show(r));
  });
}
test("r12 B2 twins: a fixed constant (no request choice) is no finding; the call stays on the review list", async () => {
  for (const body of [`const PLAN_CREDITS: Record<string, number> = { starter: 100, pro: 500 };
    await supabase.from("profiles").update({ credits: PLAN_CREDITS.starter }).eq("id", user.id);`, `const { tier } = await req.json();
    const credits = tier === "pro" ? 0 : 0;
    await supabase.from("profiles").update({ credits }).eq("id", user.id);`]) {
    const r = await both(pick(body));
    assert.equal(r.findings.length, 0, show(r));
    assert.equal(r.verdict, "NOTHING FOUND", show(r));
    assert.ok(r.touchPoints.some((t) => t.kind === "secret-key-call" && t.file === SET), show(r));
  }
});

// ---------------------------------------------------------------------------------------------------------------
// Part 2: the coordinator's CLI items.

test("r12 touch points: a check B finding's place is a touch point (FINDINGS never has touchPointCount 0)", async () => {
  const tree = { [MIG]: profiles("role text not null default 'user'", `create table public.notes (id uuid primary key default gen_random_uuid(), body text);
alter table public.notes enable row level security;
create policy "Admins manage notes" on public.notes for all using (exists (select 1 from public.profiles where id = auth.uid() and role = 'admin'));
`) };
  const r = await both(tree);
  foundAt(r, "b", MIG, lineOf(tree[MIG], POLICY));
  assert.ok(r.touchPointCount >= 1, show(r));
  const f = r.findings.find((x) => x.check === "b");
  assert.ok(r.touchPoints.some((t) => t.location === f.where && t.disposition === "finding" && t.kind === "privileged-column"), show(r));
});

test("r12 touch points: a check C finding is still counted once at its call", async () => {
  const tree = { "supabase/functions/del/index.ts": fnBody(`const { userId } = await req.json();\n    await supabase.auth.admin.deleteUser(userId);`) };
  const r = await both(tree);
  const rows = r.touchPoints.filter((t) => t.file === "supabase/functions/del/index.ts" && t.disposition === "finding");
  assert.equal(rows.length, 1, show(r));
  assert.equal(rows[0].kind, "secret-key-call");
});

test("r12 places: a column-grant clear, a secret-key function with no call, and every row have a file and a line", async () => {
  const tree = { ...app("role text not null default 'user'", "", GRANTS), [MIG]: profiles("role text not null default 'user'", `${GRANTS}create table public.notes (id uuid primary key default gen_random_uuid(), body text);
alter table public.notes enable row level security;
create policy "Admins manage notes" on public.notes for all using (exists (select 1 from public.profiles where id = auth.uid() and role = 'admin'));
`), [FN]: `${HEAD}\nconst supabase = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);\nDeno.serve(() => new Response("ok"));\n` };
  const r = await both(tree);
  assert.equal(r.verdict, "NOTHING FOUND", show(r));
  for (const t of r.touchPoints) assert.ok(t.file && t.line > 0, show(r));
  assert.ok(r.touchPoints.some((t) => t.disposition === "cleared:column-grant" && t.line === lineOf(tree[MIG], "revoke update on public.profiles")), show(r));
  assert.ok(r.touchPoints.some((t) => t.kind === "secret-key-function" && t.file === FN && t.line === lineOf(tree[FN], "SUPABASE_SERVICE_ROLE_KEY")), show(r));
});

test("r12 text: review rows read in plain words, and the README quotes the real output", async () => {
  assert.equal(dispositionText({ disposition: "cleared:caller-identity+literal" }), "no hole found: the row is the caller's own, and the value is a fixed one");
  assert.equal(dispositionText({ disposition: "cleared:column-grant" }), "no hole found: users may write other columns only");
  assert.equal(proofText("some-new-proof"), "some new proof");
  const tree = { "supabase/functions/delete-account/index.ts": fnBody("await supabase.auth.admin.deleteUser(user.id);") };
  const r = await both(tree);
  const text = render(r);
  assert.match(text, /an edge function call with the secret key \(delete-account: auth\.admin\.deleteUser\): no hole found: the row is the caller's own/);
  const readme = fs.readFileSync(path.join(HERE, "..", "..", "README.md"), "utf8");
  assert.ok(readme.includes("an edge function call with the secret key (delete-account: auth.admin.deleteUser): no hole found: the row is the caller's own"));
  assert.ok(readme.includes("a privileged column users may reach (public.profiles.role): no hole found: users may write other columns only"));
  assert.ok(!/cleared: the id is the caller's own|the value isn't proven: pass/.test(readme));
});

test("r12 version: 0.1.0 in package.json (published, not private), the engine and the fix prompts", async () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(HERE, "..", "package.json"), "utf8"));
  assert.equal(pkg.version, "0.1.0");
  assert.equal(pkg.private, undefined);
  assert.equal(VERSION, "0.1.0");
  const r = await both({ "supabase/functions/del/index.ts": fnBody(`const { userId } = await req.json();\n    await supabase.auth.admin.deleteUser(userId);`) });
  assert.equal(r.version, "0.1.0");
  assert.ok(r.findings[0].prompt.includes("rolelock@0.1.0"), r.findings[0].prompt);
  assert.ok(!r.findings[0].prompt.includes("0.0.1"));
});

// ---------------------------------------------------------------------------------------------------------------
// Part 3, runtime check C3.2: import-map precedence. Under `supabase start` the function folder's deno.json won over
// the configured import_map; Rolelock follows the configured map (the deploy code's order). Whichever map runs, a hole
// behind an alias must never be CLEAR, and NOTHING FOUND would count only with the place listed.

const ORDERS = "create table public.orders (id uuid primary key default gen_random_uuid(), user_id uuid references auth.users, status text not null default 'paid');\nalter table public.orders enable row level security;\ncreate policy own on public.orders for select using (auth.uid() = user_id);\n";
const HOLE = 'import { createClient } from "npm:@supabase/supabase-js@2";\nconst admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);\nexport async function refund(orderId: string) {\n  await admin.from("orders").update({ status: "refunded" }).eq("id", orderId);\n}\n';
const NOOP = 'export async function refund(orderId: string) {\n  console.log("refund requested", orderId);\n}\n';
const HOLE_FILE = "supabase/functions/_shared/refund.ts";
const FORMS = {
  "a trailing-slash prefix": { spec: "@shared/refund.ts", key: "@shared/", hole: "../_shared/", harmless: "../_noop/" },
  "an @/ path": { spec: "@/lib/refund.ts", key: "@/lib/refund.ts", hole: "../_shared/refund.ts", harmless: "../_noop/refund.ts" },
  "a bare name": { spec: "refunds", key: "refunds", hole: "../_shared/refund.ts", harmless: "../_noop/refund.ts" },
};
// The configured map is supabase/functions/import_map.json, so its targets are one folder up from the function's.
const up = (t) => t.replace("../", "./");
const CONF = 'project_id = "x"\n[functions.pay]\nimport_map = "./functions/import_map.json"\n';
const base = (f) => ({
  "supabase/config.toml": CONF,
  "supabase/migrations/20240101000000_orders.sql": ORDERS,
  [HOLE_FILE]: HOLE,
  "supabase/functions/_noop/refund.ts": NOOP,
  "supabase/functions/pay/index.ts": `import { refund } from "${f.spec}";\nDeno.serve(async (req) => {\n  const body = await req.json();\n  await refund(body.orderId);\n  return new Response("ok");\n});\n`,
});
const DENO = "supabase/functions/pay/deno.json";
const CFG = "supabase/functions/import_map.json";
const map = (o) => JSON.stringify({ imports: o });
const ambiguous = (r) => r.notChecked.some((n) => n.cause === "edge-function-partial" && n.detail === "import-map-ambiguous" && n.file === "supabase/functions/pay/index.ts" && n.line === 1);

for (const [form, f] of Object.entries(FORMS)) {
  test(`r12 C3.2 layout 1 (${form}): only the folder's deno.json defines the alias: NOT CHECKED, import-map-ambiguous`, async () => {
    const r = await both({ ...base(f), [DENO]: map({ [f.key]: f.hole }), [CFG]: map({ lodash: "npm:lodash@4" }) });
    assert.equal(r.verdict, "NOT CHECKED", show(r));
    assert.ok(ambiguous(r), show(r));
  });
  test(`r12 C3.2 layout 2a (${form}): both define it, deno.json sends it to the hole: NOT CHECKED, import-map-ambiguous`, async () => {
    const r = await both({ ...base(f), [DENO]: map({ [f.key]: f.hole }), [CFG]: map({ [f.key]: up(f.harmless) }) });
    assert.equal(r.verdict, "NOT CHECKED", show(r));
    assert.ok(ambiguous(r), show(r));
  });
  test(`r12 C3.2 layout 2b (${form}): both define it, the configured map sends it to the hole: the finding plus import-map-ambiguous`, async () => {
    const r = await both({ ...base(f), [DENO]: map({ [f.key]: f.harmless }), [CFG]: map({ [f.key]: up(f.hole) }) });
    assert.equal(r.verdict, "NOT CHECKED", show(r));
    assert.ok(ambiguous(r), show(r));
    assert.ok(r.findings.some((x) => x.check === "c" && x.where === `${HOLE_FILE}:4`), show(r));
  });
  test(`r12 C3.2 layout 3 (${form}): only the configured map defines it: FINDINGS at the hole, with or without a deno.json that lacks it`, async () => {
    for (const extra of [{}, { [DENO]: map({ lodash: "npm:lodash@4" }) }]) {
      const r = await both({ ...base(f), ...extra, [CFG]: map({ [f.key]: up(f.hole) }) });
      foundAt(r, "c", HOLE_FILE, 4, form);
    }
  });
}

// ---------------------------------------------------------------------------------------------------------------
// Part 4, the post-fix waves (3 and 4): gate shapes the first B1/B2 fix wasn't written for. Wave 3 failed 4 blocking
// and 1 recall on the first fix; the gate reader now reads them. Wave 4 holds shapes no gate reader handles; the
// backstop puts the column's write policy on the review list (read, couldn't prove), never silence.

const TOK = "render_tokens integer not null default 3";
const INS = `await supabase.from("generations").insert({ user_id: user.id, prompt: "x" });`;
const W3 = [
  ["a const boolean tested in the if", `const { data: profile } = await supabase.from("profiles").select("render_tokens").eq("id", user.id).single();
    const hasTokens = (profile?.render_tokens ?? 0) > 0;
    if (!hasTokens) throw new Error("Out of tokens");
    ${INS}`],
  ["a ternary in the return", `const { data: profile } = await supabase.from("profiles").select("render_tokens").eq("id", user.id).single();
    return profile && profile.render_tokens > 0
      ? (await supabase.from("generations").insert({ user_id: user.id, prompt: "x" }), new Response("ok", { headers: corsHeaders }))
      : new Response("Out of tokens", { status: 402, headers: corsHeaders });`],
  ["a switch whose default returns", `const { data: profile } = await supabase.from("profiles").select("render_tokens").eq("id", user.id).single();
    switch (profile?.render_tokens) {
      case 0:
        return new Response("Upgrade", { status: 403, headers: corsHeaders });
      default:
        break;
    }
    ${INS}`],
];
for (const [label, gate] of W3) {
  test(`r12 wave 3: ${label}: the own-row update policy is a finding`, async () => {
    const tree = app(TOK, gate);
    foundAt(await both(tree), "b", MIG, lineOf(tree[MIG], POLICY), label);
  });
}
test("r12 wave 3: a user-token client select with no filter (RLS picks the caller's row) is a by-use reader", async () => {
  const tree = app(TOK, `const userClient = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, { global: { headers: { Authorization: req.headers.get("Authorization")! } } });
    const { data: profile } = await userClient.from("profiles").select("render_tokens").single();
    if (!profile || profile.render_tokens <= 0) throw new Error("Out of tokens");
    ${INS}`);
  foundAt(await both(tree), "b", MIG, lineOf(tree[MIG], POLICY));
});
test("r12 wave 3: B2 through a let assigned under a request test is a finding", async () => {
  const tree = pick(`const { tier } = await req.json();
    let credits = 50;
    if (tier === "pro") credits = 500;
    await supabase.from("profiles").update({ credits }).eq("id", user.id);`);
  foundAt(await both(tree), "b", SET, lineOf(tree[SET], "update({ credits })"));
});
test("r12 wave 4 backstop: a gate in a throwing local helper puts the write policy on the review list", async () => {
  const tree = app(TOK, `function requireTokens(n: number) {
      if (n <= 0) throw new Error("Out of tokens");
    }
    const { data: profile } = await supabase.from("profiles").select("render_tokens").eq("id", user.id).single();
    requireTokens(profile?.render_tokens ?? 0);
    ${INS}`);
  const r = await both(tree);
  assert.ok(r.verdict === "FINDINGS" || r.verdict === "NOTHING FOUND", show(r));
  assert.ok(r.touchPoints.some((t) => t.file === MIG && t.line === lineOf(tree[MIG], POLICY) && (t.disposition === "finding" || t.disposition === "unproven:privileged-write-value-unproven")), show(r));
  const twin = await both(app(TOK, `function requireTokens(n: number) {
      if (n <= 0) throw new Error("Out of tokens");
    }
    const { data: profile } = await supabase.from("profiles").select("render_tokens").eq("id", user.id).single();
    requireTokens(profile?.render_tokens ?? 0);
    ${INS}`, GRANTS));
  assert.ok(!twin.touchPoints.some((t) => t.disposition.startsWith("unproven:privileged-write")), show(twin));
});
test("r12 gate names: a request value tested in an exit (const { email } = await req.json()) doesn't make profiles.email privileged", async () => {
  const tree = app("bio text", `const { data: profile } = await supabase.from("profiles").select("*").eq("id", user.id).single();
    const { email } = await req.json();
    if (!email) throw new Error("email required");
    await fetch("https://mail.example.test/send", { method: "POST", body: JSON.stringify({ to: email, name: profile?.full_name }) });`);
  const r = await both(tree);
  assert.equal(r.findings.filter((f) => f.check === "b").length, 0, show(r));
});
