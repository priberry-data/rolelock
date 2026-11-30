// Reading limits found by our private hand-verdict benchmark. Each test captures the
// shape of a real-world miss with made-up code; none of it is copied from a scanned project.
import { test } from "node:test";
import assert from "node:assert/strict";
import { analyze, scanObj } from "../helpers.mjs";
import { analyzeFunctions } from "../../src/core/ts/flow.mjs";
import { discoverProjects } from "../../src/core/projects.mjs";
import * as ruleC from "../../src/core/rules/c-secret-request-id.mjs";

const SB = 'import { createClient } from "npm:@supabase/supabase-js@2";';
const ADMIN = 'const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);';
const OFF = "[functions.f]\nverify_jwt = false\n";

// A value that feeds the next one twice, many times over. Read naively this costs 2^N steps; each value must be read
// once, so the function is read fully and the request id still reaches the finding.
function doublingChain(n) {
  const lines = ["const { id } = await req.json();", "const v0 = id;"];
  for (let i = 1; i <= n; i++) lines.push(`const v${i} = v${i - 1} || v${i - 1};`);
  lines.push(`await admin.from("notes").delete().eq("id", v${n});`);
  return lines.join("\n  ");
}

test("flow budget: a long chain of values that each read the previous one twice is read fully (no analysis-budget)", async () => {
  const obj = {
    "supabase/config.toml": OFF,
    "supabase/functions/f/index.ts": `${SB}\n${ADMIN}\nDeno.serve(async (req) => {\n  ${doublingChain(22)}\n  return new Response("ok");\n});\n`,
  };
  const fa = analyze(obj, "f");
  assert.deepEqual(fa.partial.map((p) => p.reason), []);
  const r = await scanObj(obj, { rules: [ruleC] });
  assert.equal(r.verdict, "FINDINGS", JSON.stringify(r.notChecked));
  assert.ok(r.findings.some((f) => f.check === "c" && f.field === "id"));
});

test("flow budget: a helper whose locals feed each other twice is read fully at each call site", async () => {
  const helperBody = ["const a0 = row.id;"];
  for (let i = 1; i <= 25; i++) helperBody.push(`const a${i} = a${i - 1} ?? a${i - 1};`);
  const obj = {
    "supabase/config.toml": OFF,
    "supabase/functions/f/index.ts": `${SB}\n${ADMIN}\nconst pick = (row) => {\n  ${helperBody.join("\n  ")}\n  return a25;\n};\nDeno.serve(async (req) => {\n  const body = await req.json();\n  await admin.from("notes").delete().eq("id", pick(body));\n  await admin.from("notes").delete().eq("owner_id", pick(body));\n  return new Response("ok");\n});\n`,
  };
  const r = await scanObj(obj, { rules: [ruleC] });
  assert.equal(r.verdict, "FINDINGS", JSON.stringify(r.notChecked));
  assert.equal(r.findings.filter((f) => f.check === "c").length, 2);
});

test("flow budget: an object property written from its own old value (m.p = { ...f(m.p) }) is a cycle, read once", async () => {
  const obj = {
    "supabase/config.toml": OFF,
    "supabase/functions/f/index.ts": `${SB}\n${ADMIN}
const toMap = (v) => (v && typeof v === "object" ? v : {});
async function note(item, why) {
  const meta = toMap(item.meta);
  meta.log = { ...toMap(meta.log), seen: true, why: String(why) };
  meta.log = { ...toMap(meta.log), again: true };
  await admin.from("widgets").update({ meta }).eq("id", item.id);
}
Deno.serve(async (req) => {
  const body = await req.json();
  await note(body, "a");
  await note(body, "b");
  await note(body.item, "c");
  return new Response("ok");
});
`,
  };
  const fa = analyze(obj, "f");
  assert.deepEqual(fa.partial.map((p) => p.reason), []);
  const r = await scanObj(obj, { rules: [ruleC] });
  assert.notEqual(r.verdict, "CLEAR");
  assert.ok(r.findings.some((f) => f.check === "c"), JSON.stringify(r.notChecked));
});

test("flow budget: the same value reached many ways is kept once, so results stay small and ids stable", async () => {
  const obj = {
    "supabase/config.toml": OFF,
    "supabase/functions/f/index.ts": `${SB}\n${ADMIN}\nDeno.serve(async (req) => {\n  ${doublingChain(12)}\n  return new Response("ok");\n});\n`,
  };
  const r1 = await scanObj(obj, { rules: [ruleC] });
  const r2 = await scanObj(obj, { rules: [ruleC] });
  const ids = (r) => r.findings.map((f) => f.id).sort();
  assert.deepEqual(ids(r1), ids(r2));
  assert.equal(ids(r1).length, 1);
});

test("flow: a function that can't be read at all is kept as partly read; the scan goes on", () => {
  const files = new Map([
    ["supabase/functions/f/index.ts", `${SB}\n${ADMIN}\nDeno.serve(async () => new Response("ok"));\n`],
    ["supabase/functions/g/index.ts", `${SB}\n${ADMIN}\nDeno.serve(async () => new Response("ok"));\n`],
  ]);
  const [project] = discoverProjects([...files.keys()]);
  // A config whose reads throw stands in for any error inside one function's analysis.
  const badConfig = new Proxy({}, { get() { throw new RangeError("too deep"); } });
  const fns = analyzeFunctions(project, files, badConfig);
  assert.equal(fns.length, 2);
  for (const fa of fns) {
    assert.deepEqual(fa.partial.map((p) => p.reason), ["analysis-error"]);
    assert.equal(fa.calls.length, 0);
  }
});
