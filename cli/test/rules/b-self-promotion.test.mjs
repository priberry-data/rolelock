// Check B's own tests live here. The stub only promises the contract the engine relies on.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as rule from "../../src/core/rules/b-self-promotion.mjs";
import { scanObj } from "../helpers.mjs";
import { lintPrompt } from "../../src/core/prompts.mjs";
import { SEVERITIES, CONFIDENCES } from "../../src/core/util.mjs";

test("check B exports the rule contract", () => {
  assert.equal(rule.id, "b-self-promotion");
  assert.equal(rule.check, "b");
  assert.equal(typeof rule.run, "function");
  assert.equal(typeof rule.ready, "boolean");
  for (const [k, s] of Object.entries(rule.shapes)) {
    assert.match(k, /^[a-z0-9-]{1,40}$/);
    assert.ok(SEVERITIES.includes(s.severity) && CONFIDENCES.includes(s.confidence) && s.title);
  }
});

test("check B runs on a model without throwing and returns candidates", async () => {
  const r = await scanObj({ "supabase/migrations/1_a.sql": "create table public.profiles (id uuid primary key, role text);" }, { rules: [{ ...rule, ready: true }] });
  assert.notEqual(r.notChecked.some((n) => n.cause === "rule-error"), true);
  for (const f of r.findings) assert.deepEqual(lintPrompt(f.prompt), []);
});

test("while not built, check B reports NOT CHECKED", async () => {
  if (rule.ready) return;
  const r = await scanObj({ "supabase/migrations/1_a.sql": "create table public.a (id int);" }, { rules: [rule] });
  assert.equal(r.verdict, "NOT CHECKED");
});
