// 25 Dec 2026: the ways real edge functions check who is calling. On about 220 public apps the correct ones below were
// reported as "no user check" until 0.1.3. Each accepted shape has broken twins that must stay findings.
import { test } from "node:test";
import assert from "node:assert/strict";
import { scanObj } from "./helpers.mjs";

const NO = 'return new Response("no", { status: 401 });';
const HEAD = 'const h = req.headers.get("Authorization"); if (!h) ';
const STOP = `if (error || !user) ${NO}`;
const use = (id) => `const { id } = await req.json();
  const { data: o } = await admin.from("orders").select("id, user_id").eq("id", id).single();
  if (!o || o.user_id !== ${id}) return new Response("no", { status: 403 });
  await admin.from("orders").delete().eq("id", id);`;
const app = (body, helper = "") => ({ "supabase/functions/x/index.ts": `import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
const URL_ = Deno.env.get("SUPABASE_URL")!; const ANON = Deno.env.get("SUPABASE_ANON_KEY")!;
const admin = createClient(URL_, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
${helper}
Deno.serve(async (req) => {
  ${body}
  return new Response("ok");
});
` });
const getUser = (token) => `const { data: { user }, error } = await admin.auth.getUser(${token});`;
const rebuilt = (value) => `const c = createClient(URL_, ANON, { global: { headers: { Authorization: ${value} } } }); const { data: { user }, error } = await c.auth.getUser();`;
const helper = (before, end) => `async function who(req: Request) { ${HEAD}${before} ${getUser('h.replace("Bearer ", "")')} ${end} }`;

// A helper that makes its own client from what it is given.
const viaClient = (param, value, before = "") => `async function who(${param}) { ${before} const c = createClient(URL_, ANON, { global: { headers: { Authorization: ${value} } } }); const { data: { user } } = await c.auth.getUser(); return user?.id ?? null; }`;
const JWT = 'const jwt = req.headers.get("authorization")?.replace(/^Bearer\\s+/i, "").trim(); if (!jwt) return null;';

const GOOD = {
  "a fallback to an empty header": app(`const t = (req.headers.get("Authorization") ?? "").replace("Bearer ", ""); ${rebuilt("`Bearer ${t}`")} ${STOP} ${use("user.id")}`),
  "a helper that makes its own client from the request": app(`const uid = await who(req); if (!uid) ${NO} ${use("uid")}`, viaClient("req: Request", "`Bearer ${jwt}`", JWT)),
  "a helper that is handed the header": app(`${HEAD}${NO} const uid = await who(h); if (!uid) ${NO} ${use("uid")}`, viaClient("header: string", "header")),
  "split(' ')[1]": app(`${HEAD}${NO} const t = h.split(" ")[1]; ${getUser("t")} ${STOP} ${use("user.id")}`),
  "const [, t] = split(' ')": app(`${HEAD}${NO} const [, t] = h.split(" "); ${getUser("t")} ${STOP} ${use("user.id")}`),
  "match(...)?.[1]": app(`${HEAD}${NO} const t = h.match(/^Bearer (.+)$/)?.[1]; ${getUser("t")} ${STOP} ${use("user.id")}`),
  "a client with `Bearer ${token}`": app(`${HEAD}${NO} const t = h.replace("Bearer ", ""); ${rebuilt("`Bearer ${t}`")} ${STOP} ${use("user.id")}`),
  "a client with 'Bearer ' + token": app(`${HEAD}${NO} const t = h.replace("Bearer ", ""); ${rebuilt('"Bearer " + t')} ${STOP} ${use("user.id")}`),
  "a helper that returns user?.id ?? null": app(`const uid = await who(req); if (!uid) ${NO} ${use("uid")}`, helper("return null;", "return user?.id ?? null;")),
  "a helper that returns error ? null : user": app(`const user = await who(req); if (!user) ${NO} ${use("user.id")}`, helper("return null;", "return error ? null : user;")),
  "a helper that returns { user, error }": app(`const { user, error } = await who(req); if (error || !user) ${NO} ${use("user.id")}`, helper('return { user: null, error: "no" };', 'if (error || !user) return { user: null, error: "no" }; return { user, error: null };')),
};
const twice = (first, second) => app(`const b = await req.clone().json(); const h = req.headers.get("Authorization")!; const one = await who(${first}); const uid = await who(${second}); if (!one || !uid) ${NO} ${use("uid")}`, viaClient("token: string", "`Bearer ${token}`"));
const BAD = {
  "a helper handed the header first and the body's token second": twice("h", "b.token"),
  "a helper handed the body's token first and the header second": app(`const b = await req.clone().json(); const h = req.headers.get("Authorization")!; const uid = await who(b.token); const two = await who(h); if (!two || !uid) ${NO} ${use("uid")}`, viaClient("token: string", "`Bearer ${token}`")),
  "a helper that is handed the body's token": app(`const b = await req.clone().json(); const uid = await who(b.token); if (!uid) ${NO} ${use("uid")}`, viaClient("token: string", "`Bearer ${token}`")),
  "a helper's client with no header at all": app(`const uid = await who(req); if (!uid) ${NO} ${use("uid")}`, "async function who(req: Request) { const c = createClient(URL_, ANON); const { data: { user } } = await c.auth.getUser(); return user?.id ?? null; }"),
  "split, but a missing user doesn't stop it": app(`${HEAD}${NO} const t = h.split(" ")[1]; const { data } = await admin.auth.getUser(t); const { id } = await req.json(); await admin.from("orders").delete().eq("id", id);`),
  "the token is only decoded, never checked": app(`${HEAD}${NO} const t = h.split(" ")[1]; const user = JSON.parse(atob(t.split(".")[1])); ${use("user.sub")}`),
  "the header is there, and that is all": app(`${HEAD}${NO} const t = h.split(" ")[1]; if (!t) ${NO} const { id } = await req.json(); await admin.from("orders").delete().eq("id", id);`),
  "the token comes from the body": app(`const b = await req.clone().json(); ${rebuilt("`Bearer ${b.token}`")} ${STOP} ${use("user.id")}`),
  "the header, or else the body": app(`const b = await req.clone().json(); const h = req.headers.get("Authorization"); ${rebuilt("`Bearer ${h ?? b.token}`")} ${STOP} ${use("user.id")}`),
  "a helper that may return null, and nobody looks": app(`const uid = await who(req); const { id } = await req.json(); await admin.from("orders").delete().eq("id", id);`, helper("return null;", "return user?.id ?? null;")),
  "the check on the helper comes after the write": app(`const uid = await who(req); const { id } = await req.json(); await admin.from("orders").delete().eq("id", id); if (!uid) ${NO}`, helper("return null;", "return user?.id ?? null;")),
  "the request can replace the helper's answer": app(`const b = await req.clone().json(); let uid = await who(req); if (b.uid) uid = b.uid; if (!uid) ${NO} ${use("uid")}`, helper("return null;", "return user?.id ?? null;")),
  "the helper falls back to the body": app(`const uid = await who(req); if (!uid) ${NO} ${use("uid")}`, helper("return null;", "const b = await req.clone().json(); return user?.id ?? b.uid;")),
  "the stop needs a second condition": app(`const b = await req.clone().json(); const uid = await who(req); if (!uid && !b.internal) ${NO} const { id } = await req.json(); await admin.from("orders").delete().eq("id", id);`, helper("return null;", "return user?.id ?? null;")),
  "signed in, but the row is anyone's": app(`const uid = await who(req); if (!uid) ${NO} const { id } = await req.json(); await admin.from("orders").delete().eq("id", id);`, helper("return null;", "return user?.id ?? null;")),
};

for (const [name, files] of Object.entries(GOOD)) {
  test(`accepted: ${name}`, async () => {
    const r = await scanObj(files);
    assert.deepEqual(r.findings.map((f) => [f.shape, ...f.gaps]), []);
    assert.equal(r.verdict, "NOTHING FOUND");
  });
}
for (const [name, files] of Object.entries(BAD)) {
  test(`still a finding: ${name}`, async () => {
    const r = await scanObj(files);
    assert.ok(r.findings.some((f) => f.check === "c"), JSON.stringify(r.touchPoints));
  });
}

test("the sign-in header used as somebody's id proves nothing; matched against a key column it is a secret lookup", async () => {
  const by = (col) => app(`${HEAD}${NO} await admin.from("orders").delete().eq("${col}", h.replace("Bearer ", ""));`);
  assert.ok((await scanObj(by("user_id"))).touchPoints.every((t) => !t.disposition.startsWith("cleared")));
  assert.ok((await scanObj(by("api_key"))).touchPoints.every((t) => t.disposition.startsWith("cleared")));
});
