// Long functions and shared files: values read once are reused, so a big function is still read to its end.
import { test } from "node:test";
import assert from "node:assert/strict";
import { scan } from "../src/core/index.mjs";
import { loadParserWasm } from "../src/io/load.mjs";
import { children, walkNodes } from "../src/core/ts/scope.mjs";

const wasm = loadParserWasm().bytes;
const head = `import { format, send } from "npm:notes@1";
import { createClient } from "npm:@supabase/supabase-js@2";
const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
`;
// A signed-in caller, but the id the request sends wins. The write is in a helper after n other statements that share values.
const longHelper = (n) => `${head}
async function save(planId, owner, extra) {
${Array.from({ length: 40 }, (_, i) => `  const t${i} = ${i ? `t${i - 1}` : "extra.title"} + " " + owner;`).join("\n")}
${Array.from({ length: n }, (_, i) => `  const a${i} = format({ id: planId, owner, extra, n: ${i} }); await send(a${i}, t39, planId);`).join("\n")}
  await db.from("plans").update({ status: "done" }).eq("id", planId);
}
Deno.serve(async (req) => {
  const body = await req.json();
  const { data: { user }, error } = await db.auth.getUser(req.headers.get("Authorization")!.replace("Bearer ", ""));
  if (error || !user) return new Response("no", { status: 401 });
${Array.from({ length: 8 }, (_, i) => `  if (body.mode === ${i}) await save(body.plan_id, body.user_id || user.id, body.extra);`).join("\n")}
  return new Response("ok");
});
`;
const run = (files) => scan(Object.entries(files).map(([path, text]) => ({ path, text })), { wasm });

test("a long helper called from many places is read to its end, and its hole is found", async () => {
  const r = await run({ "supabase/functions/f/index.ts": longHelper(240) });
  assert.ok(r.findings.some((f) => f.check === "c" || /c-secret/.test(f.rule)), JSON.stringify(r.notChecked).slice(0, 400));
  assert.ok(!r.notChecked.some((x) => x.detail === "analysis-budget"), "ran out of analysis steps");
});

test("functions that import the same file get the same answers as each on its own", async () => {
  const shared = `${head}export async function wipe(id) { await db.from("orders").delete().eq("id", id); }\n`;
  const fn = (field) => `import { wipe } from "../_shared/db.ts";\nDeno.serve(async (req) => { const b = await req.json(); await wipe(b.${field}); return new Response("ok"); });\n`;
  const files = { "supabase/functions/_shared/db.ts": shared, "supabase/functions/one/index.ts": fn("order_id"), "supabase/functions/two/index.ts": fn("other_id") };
  const both = await run(files);
  const { "supabase/functions/two/index.ts": two, ...onlyOne } = files;
  const { "supabase/functions/one/index.ts": one, ...onlyTwo } = files;
  assert.ok(two && one);
  const ids = (r) => r.findings.map((f) => f.id).sort();
  assert.ok(ids(both).length >= 2);
  assert.deepEqual(ids(both), [...ids(await run(onlyOne)), ...ids(await run(onlyTwo))].sort());
});

test("a stand-in made from a node has its own children, not the original's", () => {
  const arg = { type: "Identifier", name: "a" };
  const node = { type: "CallExpression", callee: { type: "Identifier", name: "f" }, arguments: [arg] };
  assert.equal(children(node).length, 2);
  const other = { type: "Identifier", name: "b" };
  const standIn = Object.assign(Object.create(node), { arguments: [other] });
  assert.deepEqual(children(standIn), [other]);
  const seen = [];
  walkNodes(node, (n, p) => void seen.push([n.name ?? n.type, p?.type ?? null]));
  assert.deepEqual(seen, [["CallExpression", null], ["f", "CallExpression"], ["a", "CallExpression"]]);
});
