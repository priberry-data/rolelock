// The guard list in text output names each distinct guard once (30 Nov 2026): the demo's fixed app printed the same
// four revokes four times and the owner filter twice.
import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";

const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const DEMO = path.resolve(CLI, "..", "demo", "clinic-booking-fixed");

test("text output lists each guard once", () => {
  const out = execFileSync(process.execPath, [path.join(CLI, "bin", "rolelock.mjs"), DEMO], { encoding: "utf8" });
  const start = out.indexOf("Guards, revokes and pins this result depends on:");
  assert.ok(start >= 0, "guard list present");
  const block = out.slice(start).split("\n\n")[0].split("\n").slice(1).filter((l) => l.startsWith("  - "));
  assert.ok(block.length > 0);
  assert.equal(new Set(block).size, block.length, "no repeated guard lines");
});
