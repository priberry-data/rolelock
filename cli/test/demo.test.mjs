// The demo apps in ../demo (products/rolelock/demo). These checks hold whether or not Checks B and C are switched on,
// so flipping a rule's `ready` flag never breaks them. What each app shows once the checks are on is in demo/README.md.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { HERE } from "./helpers.mjs";
import { scanDir } from "../src/io/index.mjs";

const DEMO = path.join(HERE, "..", "..", "demo");
const skip = fs.existsSync(DEMO) ? false : "demo folder not present";
const scanDemo = (name) => scanDir(path.join(DEMO, name), {});
// Causes that are about the read itself, not about a check that isn't built yet.
const readGaps = (r) => r.notChecked.filter((n) => n.cause !== "check-not-built");

test("the clinic app and its fixed twin are read completely, so their verdict rests on the checks alone", { skip }, async () => {
  for (const name of ["clinic-booking", "clinic-booking-fixed"]) {
    const r = await scanDemo(name);
    assert.deepEqual(readGaps(r), [], name);
    assert.deepEqual(r.read.wouldErrors, [], name);
    assert.deepEqual(r.read.partiallyRead, [], name);
    assert.equal(r.projects.length, 1, name);
    assert.equal(r.projects[0].functions.length, 1, name);
    assert.equal(r.projects[0].functions[0].touchesPrivileged, true, name);
  }
});

test("the clinic app with both holes is never CLEAR, and the fixed one never BLOCKED", { skip }, async () => {
  assert.notEqual((await scanDemo("clinic-booking")).verdict, "CLEAR");
  assert.notEqual((await scanDemo("clinic-booking-fixed")).verdict, "BLOCKED");
});

test("the loyalty app is NOT CHECKED because of the grant loop, and only because of it", { skip }, async () => {
  const r = await scanDemo("loyalty-tricky");
  assert.equal(r.verdict, "NOT CHECKED");
  const gaps = readGaps(r);
  assert.equal(gaps.length, 1);
  assert.equal(gaps[0].cause, "unknown-effect");
  assert.equal(gaps[0].file, "supabase/migrations/20250201100500_grants.sql");
});

test("demo data is fake: every email is at example.invalid", { skip }, () => {
  const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));
  for (const file of walk(DEMO)) {
    const text = fs.readFileSync(file, "utf8");
    for (const m of text.matchAll(/[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)/g)) {
      if (m[1].startsWith("supabase/")) continue;
      if (/^\d+\.\d+\.\d+$/.test(m[1])) continue; // a pinned version (rolelock@0.1.0), not an address
      assert.equal(m[1], "example.invalid", `${path.relative(DEMO, file)}: ${m[0]}`);
    }
  }
});
