// No shape may claim more than its measurement allows: likely only at >= 80% real with >= 15 judged on both halves of
// the hand-verdict set (ARCHITECTURE A.6). The measured table is private until the study is published, so this
// package holds no measurements: no rule may claim likely (or confirmed) here. The bar itself is checked next to
// the private measurements.
import { test } from "node:test";
import assert from "node:assert/strict";
import { RULES } from "../../src/core/rules/index.mjs";

test("no rule claims likely or confirmed without a published measurement", () => {
  for (const r of RULES) {
    for (const [s, def] of Object.entries(r.shapes)) {
      assert.notEqual(def.confidence, "confirmed", s);
      assert.notEqual(def.confidence, "likely", `${s} claims likely without a published measurement`);
    }
  }
});
