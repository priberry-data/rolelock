// 25 Dec 2026: one secret-key call with many request values prints once, with every value counted and nothing lost
// from --json or SARIF.
import { test } from "node:test";
import assert from "node:assert/strict";
import { scanObj } from "./helpers.mjs";
import { render, toJson, toSarif } from "../src/io/output.mjs";

const app = (fields, extra = "") => ({ "supabase/functions/x/index.ts": `import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
Deno.serve(async (req) => {
  const b = await req.json();
  await admin.from("orders").delete()${fields.map((f) => `.eq("${f}", b.${f})`).join("")};
  ${extra}
  return new Response("ok");
});
` });

test("many request values at one call: one entry, every value counted", async () => {
  const fields = Array.from({ length: 12 }, (_, i) => `field_${String.fromCharCode(97 + i)}`);
  const r = await scanObj(app(fields));
  assert.equal(r.findings.length, 12);
  const text = render(r);
  assert.match(text, /^12 findings in 1 place:$/m);
  assert.equal(text.match(/^\d+\. /gm).length, 1);
  assert.match(text, /The same goes for 11 more request values at this line, such as field_.* \(all in --json\)\./);
  assert.match(text, /^ {3}ids: rolelock:c:[0-9a-f]{16}, .* and 9 more \(see --json\)$/m);
  assert.equal(JSON.parse(toJson(r)).findings.length, 12);
  const sarif = toSarif(r);
  assert.equal((typeof sarif === "string" ? JSON.parse(sarif) : sarif).runs[0].results.filter((x) => x.level !== "note" && x.kind !== "review").length, 12);
});

test("different calls stay separate, and one value prints as before", async () => {
  const two = await scanObj(app(["id"], 'await admin.from("notes").delete().eq("id", b.id);'));
  const text = render(two);
  assert.match(text, /^2 findings:$/m);
  assert.equal(text.match(/^\d+\. /gm).length, 2);
  assert.doesNotMatch(text, /The same goes for/);
  assert.equal(text.match(/^ {3}id: rolelock:c:/gm).length, 2);
});
