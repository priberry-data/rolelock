// CI workflow hygiene (THREAT-MODEL SR-19, SR-20): actions pinned to full commit hashes, tool images pinned by digest,
// no pull_request_target, no expressions inside run:, read-only checkouts, empty top-level permissions.
// Checks the Rolelock copy (products/rolelock/.github) and, inside the monorepo, the root copy.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { HERE } from "./helpers.mjs";

const ROLELOCK = path.join(HERE, "..", "..");
const files = [path.join(ROLELOCK, ".github", "workflows", "ci.yml"), path.join(ROLELOCK, "..", "..", ".github", "workflows", "rolelock-ci.yml")].filter((f) => fs.existsSync(f));

// The lines of each `run:` block (inline or `|` block), by indentation.
function runBlocks(text) {
  const lines = text.split("\n");
  const out = [];
  for (let i = 0; i < lines.length; i++) {
    const m = /^(\s*)(?:- )?run:(.*)$/.exec(lines[i]);
    if (!m) continue;
    const body = [m[2]];
    const indent = m[1].length;
    while (i + 1 < lines.length && (lines[i + 1].trim() === "" || lines[i + 1].search(/\S/) > indent)) body.push(lines[++i]);
    out.push(body.join("\n"));
  }
  return out;
}

test("workflow files exist where the docs say", { skip: files.length ? false : "no workflow files next to this package" }, () => {
  assert.ok(files.length >= 1);
});

for (const file of files) {
  const name = path.relative(path.join(ROLELOCK, "..", ".."), file);
  test(`${name}: pinned, least privilege, no injection points`, () => {
    const text = fs.readFileSync(file, "utf8").replace(/\r\n/g, "\n").split("\n").filter((l) => !l.trim().startsWith("#")).join("\n");
    assert.match(text, /^permissions: \{\}$/m);
    assert.ok(!/pull_request_target/.test(text));
    assert.ok(!/secrets\./.test(text));
    const uses = [...text.matchAll(/^\s*(?:- )?uses:\s*(\S+)/gm)].map((m) => m[1]);
    assert.ok(uses.length > 5);
    for (const u of uses) assert.match(u, /^[\w.-]+\/[\w./-]+@[0-9a-f]{40}$/, u);
    for (const m of text.matchAll(/^\s+[A-Z_]+_IMAGE:\s*(\S+)/gm)) assert.match(m[1], /:[\w.-]+@sha256:[0-9a-f]{64}$/, m[1]);
    for (const b of runBlocks(text)) assert.ok(!b.includes("${{"), `expression inside run: ${b.trim().slice(0, 80)}`);
    const checkouts = text.split("actions/checkout@").length - 1;
    assert.equal(text.split("persist-credentials: false").length - 1, checkouts);
    assert.ok(!/actions\/cache@|cache: npm/.test(text));
    assert.ok(text.includes("npm ci --ignore-scripts"));
    assert.ok(text.includes("--test-coverage-lines=80") || text.includes("coverage:core"));
  });
}

test("the two workflow copies pin the same actions and images", { skip: files.length === 2 ? false : "only one copy here" }, () => {
  const pins = (f) => [...fs.readFileSync(f, "utf8").replace(/\r\n/g, "\n").matchAll(/@([0-9a-f]{40}|sha256:[0-9a-f]{64})/g)].map((m) => m[1]).sort();
  assert.deepEqual([...new Set(pins(files[0]))], [...new Set(pins(files[1]))]);
});

// The tag-triggered publish workflow (SECURITY-REVIEW SC-4): trusted publishing only, behind the "release" Environment,
// with tests and the dist check before npm publish. It uses the same pinned actions as CI.
const PUBLISH = path.join(ROLELOCK, ".github", "workflows", "publish.yml");
test("publish.yml: OIDC trusted publishing behind the release Environment, pinned, no caches, tests first", () => {
  const raw = fs.readFileSync(PUBLISH, "utf8").replace(/\r\n/g, "\n");
  const text = raw.split("\n").filter((l) => !l.trim().startsWith("#")).join("\n");
  assert.match(text, /^permissions: \{\}$/m);
  assert.match(text, /^on:\n  push:\n    tags: \["v\*"\]\n  workflow_dispatch:\n/m);
  assert.ok(!/pull_request|secrets\.|NPM_TOKEN|NODE_AUTH_TOKEN:/.test(text));
  assert.ok(!/actions\/cache@|cache: npm|npm install -g/.test(text));
  for (const b of runBlocks(text)) assert.ok(!b.includes("${{"), `expression inside run: ${b.trim().slice(0, 80)}`);
  const uses = [...text.matchAll(/^\s*(?:- )?uses:\s*(\S+)/gm)].map((m) => m[1]);
  assert.ok(uses.length >= 4);
  const ciPins = new Set(files.flatMap((f) => [...fs.readFileSync(f, "utf8").matchAll(/uses:\s*(\S+@[0-9a-f]{40})/g)].map((m) => m[1])));
  for (const u of uses) {
    assert.match(u, /^[\w.-]+\/[\w./-]+@[0-9a-f]{40}$/, u);
    if (files.length) assert.ok(ciPins.has(u), `${u} isn't pinned the same way in CI`);
  }
  assert.equal(text.split("persist-credentials: false").length - 1, text.split("actions/checkout@").length - 1);
  assert.equal(text.split("package-manager-cache: false").length - 1, text.split("actions/setup-node@").length - 1);
  // Jobs, split at two-space job keys.
  const jobs = Object.fromEntries(text.slice(text.indexOf("\njobs:\n") + 7).split(/\n(?=  [a-z-]+:\n)/).map((j) => [j.trim().split(":")[0], j]));
  assert.deepEqual(Object.keys(jobs).sort(), ["dry-run", "publish", "test"]);
  for (const [name, j] of Object.entries(jobs)) {
    assert.match(j, /\n    permissions:\n      contents: read/, `${name}: contents: read`);
    assert.equal(j.includes("id-token: write"), name === "publish", `${name}: id-token`);
    assert.ok(j.includes("npm ci --ignore-scripts"), `${name}: npm ci --ignore-scripts`);
  }
  const pub = jobs.publish;
  assert.match(pub, /\n    environment: release\n/);
  assert.match(pub, /\n    needs: test\n/);
  assert.match(pub, /\n    if: github\.event_name == 'push'\n/);
  const order = ["npm ci --ignore-scripts", "npm test", "npm run check:dist", "node scripts/check-pack.mjs", "npm publish --provenance --access public"].map((s) => pub.indexOf(s));
  assert.ok(order.every((i) => i > 0), JSON.stringify(order));
  assert.deepEqual([...order].sort((a, b) => a - b), order, "tests, the dist check and the pack check run before npm publish");
  assert.ok(jobs.test.includes("npm run check:dist") && /windows-latest/.test(jobs.test) && /macos-15-intel/.test(jobs.test) && !/macos-latest/.test(jobs.test));
  assert.ok(!jobs["dry-run"].includes("npm publish"));
});

test("both CI copies run the dist check on every OS and audit the bundled parsers", () => {
  for (const f of files) {
    const text = fs.readFileSync(f, "utf8").replace(/\r\n/g, "\n");
    const testJob = text.slice(text.indexOf("\n  test:\n"), text.indexOf("\n  semgrep:\n"));
    assert.ok(testJob.includes("os: [ubuntu-latest, macos-15-intel, windows-latest]") && testJob.includes("run: npm run check:dist"), f);
    assert.ok(!testJob.includes("check:dist\n        if:"), `${f}: the dist check must run on every matrix entry`);
    assert.ok(text.includes("npm audit --audit-level=low") && !text.includes("--omit=dev"), f);
    assert.ok(text.includes("/cli/package-lock.json") && !text.includes("shrinkwrap"), f);
    assert.ok(text.includes("--exclude dist"), `${f}: Semgrep scans src/, not the generated bundle`);
  }
  const mono = files.find((f) => f.endsWith("rolelock-ci.yml"));
  if (mono) assert.ok(fs.readFileSync(mono, "utf8").includes("products/rolelock/.github/workflows/publish.yml"), "zizmor audits publish.yml");
});

test("Apple-silicon Macs run weekly and on demand, never in a job a push or release waits on", () => {
  const f = path.join(ROLELOCK, ".github", "workflows", "apple-silicon.yml");
  const text = fs.readFileSync(f, "utf8").replace(/\r\n/g, "\n");
  assert.match(text, /\n  schedule:\n/);
  assert.match(text, /\n  workflow_dispatch:\n/);
  assert.ok(!/\n  push:|\n  pull_request|\n    tags:/.test(text), "no push, pull_request or tag trigger");
  assert.match(text, /runs-on: macos-latest/);
  assert.ok(text.includes("npm test") && text.includes("npm run check:dist"));
  for (const u of text.matchAll(/uses: (\S+)/g)) assert.match(u[1], /@[0-9a-f]{40}$/, u[1]);
  for (const w of ["ci.yml", "publish.yml"]) {
    const t = fs.readFileSync(path.join(ROLELOCK, ".github", "workflows", w), "utf8");
    assert.ok(!t.includes("macos-latest"), w + " must not wait on an Apple-silicon runner");
  }
});
