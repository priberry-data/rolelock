import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { HERE, FIXTURES } from "../helpers.mjs";
import { parseArgs, main } from "../../bin/rolelock.mjs";

const BIN = path.join(HERE, "..", "bin", "rolelock.mjs");
const run = (...args) => spawnSync(process.execPath, [BIN, ...args], { encoding: "utf8" });
const sink = () => {
  let s = "";
  return { write: (x) => void (s += x), get text() { return s; }, isTTY: false };
};

test("argument parsing", () => {
  assert.deepEqual(parseArgs(["app", "--json", "--fail-on", "medium", "--no-default-grants"]), { dir: "app", format: "json", failOn: "medium", defaultGrants: false, help: false, version: false });
  assert.equal(parseArgs(["--fail-on=critical"]).failOn, "critical");
  assert.equal(parseArgs(["--", "-odd-folder"]).dir, "-odd-folder");
  assert.throws(() => parseArgs(["--json", "--sarif"]));
  assert.throws(() => parseArgs(["--fail-on", "severe"]));
  assert.throws(() => parseArgs(["a", "b"]));
  assert.throws(() => parseArgs(["--wat"]));
});

test("--version, --help and usage errors", async () => {
  const v = run("--version");
  assert.equal(v.status, 0);
  assert.match(v.stdout, /^\d+\.\d+\.\d+\n$/);
  const h = run("--help");
  assert.equal(h.status, 0);
  assert.ok(h.stdout.includes("Exit codes"));
  const bad = run("--nope");
  assert.equal(bad.status, 3);
  assert.ok(bad.stderr.includes("Unknown option"));
});

test("the exit code matches the verdict; a folder with no project is 2", () => {
  const exitFor = { CLEAR: 0, FINDINGS: 0, BLOCKED: 1, "NOT CHECKED": 2 };
  const j = run(path.join(FIXTURES, "basic-app"), "--json");
  const res = JSON.parse(j.stdout);
  assert.equal(j.status, exitFor[res.verdict]);
  assert.equal(res.exitCode, j.status);
  const t = run(path.join(FIXTURES, "basic-app"));
  assert.equal(t.status, j.status);
  assert.ok(t.stdout.includes(res.verdict));
  const none = run(path.join(FIXTURES, "no-project"), "--json");
  assert.equal(none.status, 2);
  assert.equal(JSON.parse(none.stdout).notChecked.some((n) => n.cause === "no-project"), true);
  const s = run(path.join(FIXTURES, "basic-app"), "--sarif");
  assert.equal(JSON.parse(s.stdout).version, "2.1.0");
  assert.equal(s.status, j.status);
});

test("main() returns the exit code and writes to the given streams", async () => {
  const out = sink();
  const err = sink();
  const code = await main([path.join(FIXTURES, "no-project"), "--json"], { stdout: out, stderr: err });
  assert.equal(code, 2);
  assert.equal(JSON.parse(out.text).tool, "rolelock");
  const code3 = await main(["--fail-on"], { stdout: out, stderr: err });
  assert.equal(code3, 3);
});
