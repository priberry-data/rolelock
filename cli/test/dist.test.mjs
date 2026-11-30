// The published bundle (dist/) must behave exactly like src/ (THREAT-MODEL SR-15, SR-16). dist/ is kept in git, so
// these tests fail, never skip, when it is missing or stale: run `npm run build` after changing src/.
// `npm run check:dist` (scripts/check-dist.mjs) runs the same checks with every fixture as a separate process.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { tmpDir } from "./helpers.mjs";
import { build, CLI, DIST, DIST_FILES, BUNDLE, WASM } from "../scripts/build.mjs";
import { targets, CLEAR_TARGET, compareDist, checkWasm, checkBundleImports, bundleImports, isolatedCopy, runCli, compareRuns } from "../scripts/check-dist.mjs";
import { main as srcMain } from "../bin/rolelock.mjs";
import { VERSION } from "../src/core/version.mjs";

const sink = () => {
  let s = "";
  return { write: (x) => void (s += x), get text() { return s; }, isTTY: false };
};
const cleanup = (t, ...dirs) => t.after(() => dirs.forEach((d) => fs.rmSync(d, { recursive: true, force: true })));
async function runIn(main, argv) {
  const stdout = sink();
  const stderr = sink();
  const code = await main(argv, { stdout, stderr, cwd: CLI });
  return { code, stdout: stdout.text, stderr: stderr.text };
}

test("dist/ holds exactly the three built files", () => {
  assert.ok(fs.existsSync(DIST), "dist/ is missing: run npm run build");
  assert.deepEqual(fs.readdirSync(DIST).sort(), DIST_FILES);
});

test("dist/ is what src/ builds to, and the parser is the pinned one", async (t) => {
  const fresh = tmpDir("rolelock-dist-fresh-");
  cleanup(t, fresh);
  await build(fresh);
  assert.deepEqual(compareDist(DIST, fresh), []);
  assert.deepEqual(await checkWasm(DIST), []);
  // The check notices a changed bundle and a stray file.
  fs.appendFileSync(path.join(fresh, BUNDLE), "\n// changed\n");
  fs.writeFileSync(path.join(fresh, "extra.js"), "");
  assert.ok(compareDist(fresh, DIST).some((p) => p.includes(BUNDLE)));
  assert.ok(compareDist(fresh, DIST).some((p) => p.includes("extra.js")));
});

test("the bundle loads only Node built-ins at run time", () => {
  const text = fs.readFileSync(path.join(DIST, BUNDLE), "utf8");
  assert.deepEqual(checkBundleImports(text), []);
  assert.ok(bundleImports(text).includes("node:fs"));
  assert.ok(!/node_modules[\\/]libpg-query[\\/]wasm[\\/]libpg-query\.wasm|libpg-query\/wasm\/\$\{/.test(text), "the bundle must not look for the parser in node_modules");
  // The scan itself catches a package import.
  assert.equal(checkBundleImports('import x from "smol-toml";\nconst y = require("left-pad");').length, 2);
});

test("bundle and src/ print the same output for every fixture and demo (json, sarif, text)", async () => {
  const { main: distMain } = await import("../dist/rolelock.mjs");
  const dirs = targets();
  assert.ok(dirs.length >= 10, `only ${dirs.length} fixtures and demos found`);
  const verdicts = new Set();
  for (const dir of dirs) {
    const rel = path.relative(CLI, dir);
    for (const args of [["--json"], ["--sarif"], [], ["--json", "--no-default-grants"]]) {
      const a = await runIn(srcMain, [...args, rel]);
      const b = await runIn(distMain, [...args, rel]);
      assert.equal(b.code, a.code, `${rel} ${args.join(" ")}: exit code`);
      assert.equal(b.stderr, a.stderr, `${rel} ${args.join(" ")}: stderr`);
      if (args[0] === "--json") {
        const ja = JSON.parse(a.stdout);
        const jb = JSON.parse(b.stdout);
        assert.equal(jb.verdict, ja.verdict, `${rel}: verdict`);
        assert.deepEqual(jb.findings, ja.findings, `${rel}: findings`);
        assert.deepEqual(jb.notChecked, ja.notChecked, `${rel}: notChecked`);
        verdicts.add(jb.verdict);
        if (dir === CLEAR_TARGET) {
          assert.equal(jb.verdict, "NOTHING FOUND", "the known-quiet fixture must stay NOTHING FOUND in the bundle");
          assert.ok(jb.touchPointCount > 0 && jb.touchPoints.every((t) => t.disposition.startsWith("cleared:")), "every touch point of the known-quiet fixture is cleared");
        }
      }
      assert.equal(b.stdout, a.stdout, `${rel} ${args.join(" ")}: stdout`);
    }
  }
  // The fixtures cover each verdict the CLI gives today, so equality isn't "both broken the same way".
  for (const v of ["CLEAR", "NOTHING FOUND", "FINDINGS", "NOT CHECKED"]) assert.ok(verdicts.has(v), `no fixture gives ${v}`);
});

test("a copy of dist/ with no node_modules anywhere runs and matches src/", (t) => {
  const iso = isolatedCopy(DIST, "rolelock-dist-iso-");
  cleanup(t, iso);
  assert.ok(!fs.existsSync(path.join(iso, "node_modules")) && path.relative(os.tmpdir(), iso).split(/[\\/]/).length === 1);
  const v = runCli(path.join(iso, BUNDLE), ["--version"]);
  assert.equal(v.status, 0);
  assert.equal(v.stdout, `${VERSION}\n`);
  const demo = path.join(CLI, "..", "demo", "clinic-booking");
  assert.deepEqual(compareRuns(path.join(iso, BUNDLE), [CLEAR_TARGET, demo].filter((d) => fs.existsSync(d))), []);
});

test("a missing or changed dist/libpg-query.wasm gives NOT CHECKED (exit 2), never CLEAR", (t) => {
  const rel = path.relative(CLI, CLEAR_TARGET);
  const missing = isolatedCopy(DIST, "rolelock-dist-nowasm-");
  fs.rmSync(path.join(missing, WASM));
  const changed = isolatedCopy(DIST, "rolelock-dist-badwasm-");
  const bytes = fs.readFileSync(path.join(changed, WASM));
  bytes[bytes.length - 1] ^= 0xff;
  fs.writeFileSync(path.join(changed, WASM), bytes);
  cleanup(t, missing, changed);
  for (const [dir, detail] of [[missing, "wasm-missing"], [changed, "wasm-hash-mismatch"]]) {
    const r = runCli(path.join(dir, BUNDLE), ["--json", rel]);
    assert.equal(r.status, 2, r.stderr);
    const j = JSON.parse(r.stdout);
    assert.equal(j.verdict, "NOT CHECKED");
    assert.ok(j.notChecked.some((n) => n.cause === "parser-unavailable" && n.detail === detail), JSON.stringify(j.notChecked));
  }
});
