// Windows checkouts often have CRLF line endings (PRD: "a project with CRLF line endings" must work on Windows).
// Every fixture and demo app must give the same verdict, findings (ids, places, severity), not-checked entries and
// ignore results whether its files use LF or CRLF. Runs on every OS, so a Mac or Linux run also covers CRLF.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { FIXTURES, HERE, scanObj } from "../helpers.mjs";

const DEMO = path.join(HERE, "..", "..", "demo");

function readTree(root) {
  const out = {};
  const rec = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) rec(p);
      else out[path.relative(root, p).split(path.sep).join("/")] = fs.readFileSync(p, "utf8").replace(/\r\n/g, "\n");
    }
  };
  rec(root);
  return out;
}

const withEol = (tree, eol) => Object.fromEntries(Object.entries(tree).map(([p, t]) => [p, t.replace(/\n/g, eol)]));
const signature = (r) => ({
  verdict: r.verdict,
  exitCode: r.exitCode,
  findings: r.findings.map((f) => [f.id, f.where, f.severity, f.confidence, f.shape]).sort(),
  notChecked: r.notChecked.map((n) => [n.cause ?? n.reason, n.file ?? null, n.line ?? null]).map(String).sort(),
  ignored: (r.ignored ?? []).map((f) => f.id).sort(),
});

const roots = [
  ...fs.readdirSync(FIXTURES, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => path.join(FIXTURES, e.name)),
  ...(fs.existsSync(DEMO) ? fs.readdirSync(DEMO, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => path.join(DEMO, e.name)) : []),
];

test("there are fixtures and demo apps to compare", () => {
  assert.ok(roots.length >= 7, `only ${roots.length} trees found`);
});

for (const root of roots) {
  test(`LF and CRLF give the same result: ${path.relative(path.join(HERE, "..", ".."), root).split(path.sep).join("/")}`, async () => {
    const tree = readTree(root);
    const lf = signature(await scanObj(withEol(tree, "\n")));
    const crlf = signature(await scanObj(withEol(tree, "\r\n")));
    assert.deepEqual(crlf, lf);
  });
}

test("a CRLF guard trigger still clears a self-promotion finding", async () => {
  const tree = readTree(path.join(FIXTURES, "b-guarded"));
  const guarded = await scanObj(withEol(tree, "\r\n"));
  // Round 11: a column only a guard protects is a place to review, so the guarded fixture is NOTHING FOUND (was
  // CLEAR) with no finding, nothing unread, and every listed place cleared.
  assert.equal(guarded.verdict, "NOTHING FOUND");
  assert.equal(guarded.findings.length, 0);
  assert.equal(guarded.notChecked.length, 0);
  assert.ok(guarded.touchPoints.length > 0 && guarded.touchPoints.every((t) => t.disposition.startsWith("cleared:")), JSON.stringify(guarded.touchPoints));
  assert.ok(guarded.touchPoints.some((t) => t.kind === "privileged-column"), JSON.stringify(guarded.touchPoints));
});
