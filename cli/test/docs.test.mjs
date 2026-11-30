// Docs lint (THREAT-MODEL SR-23): every runnable `npx rolelock` pins an exact version. Lines that warn against the
// bare form are allowed. Also: no invented contact address in SECURITY.md.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { HERE } from "./helpers.mjs";

const CLI = path.join(HERE, "..");
const ROLELOCK = path.join(CLI, "..");
const docs = [
  path.join(CLI, "README.md"),
  path.join(CLI, "skill", "rolelock", "SKILL.md"),
  path.join(CLI, "action.yml"),
  path.join(ROLELOCK, "README.md"),
  path.join(ROLELOCK, "QUICKSTART.md"),
  path.join(ROLELOCK, "demo", "README.md"),
].filter((f) => fs.existsSync(f));

test("every runnable npx rolelock is pinned to an exact version", () => {
  assert.ok(docs.length >= 3);
  for (const file of docs) {
    fs.readFileSync(file, "utf8").replace(/\r\n/g, "\n").split("\n").forEach((line, i) => {
      if (/bare|could fetch|without one|Never run/i.test(line)) return;
      for (const m of line.matchAll(/npx (?:-y )?rolelock(@[^\s`"']*)?/g)) assert.match(m[1] ?? "", /^@\d+\.\d+\.\d+$/, `${path.basename(file)}:${i + 1}`);
      for (const m of line.matchAll(/"rolelock(@[^"]*)?", "mcp"/g)) assert.match(m[1] ?? "", /^@\d+\.\d+\.\d+$/, `${path.basename(file)}:${i + 1}`);
    });
  }
});

test("SECURITY.md names no email address and points to private vulnerability reporting", { skip: fs.existsSync(path.join(ROLELOCK, "SECURITY.md")) ? false : "no SECURITY.md" }, () => {
  const text = fs.readFileSync(path.join(ROLELOCK, "SECURITY.md"), "utf8");
  assert.ok(!/[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z]{2,}/.test(text));
  assert.ok(text.includes("Report a vulnerability"));
});
