// The GitHub Action's logic (scripts/action-run.mjs, action.yml): public-repo quiet mode (SR-24), NOT CHECKED fails
// the job unless opted out (SR-31), base-branch-only suppressions (SR-13), no event text in run: (SR-19).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { HERE, tmpDir, writeTree } from "../helpers.mjs";
import { visibilityOf, plan, decideExit, report, proposedSuppressions, rebaseSarif, escapeData, escapeProperty, main } from "../../scripts/action-run.mjs";

const CANARY = "canary_table_7f3a";
const fakeResult = (extra = {}) => ({
  version: "0.1.0",
  verdict: "FINDINGS",
  findings: [{ id: "rolelock:b:0123456789abcdef", title: `Users can change their own role in ${CANARY}`, severity: "medium", confidence: "possible", where: `supabase/migrations/1_${CANARY}.sql:4`, why: `${CANARY}.role is trusted.` }],
  notChecked: [],
  ignored: [],
  assumptions: [],
  notVisible: [],
  clearedBy: [],
  flags: { defaultGrants: true, failOn: "high" },
  read: { notApplied: [] },
  headline: "FINDINGS: 1 finding to review; none block yet",
  ...extra,
});

test("visibility: unknown counts as public", () => {
  assert.equal(visibilityOf(null), "public");
  assert.equal(visibilityOf({}), "public");
  assert.equal(visibilityOf({ repository: {} }), "public");
  assert.equal(visibilityOf({ repository: { visibility: "PUBLIC" } }), "public");
  assert.equal(visibilityOf({ repository: { visibility: "private" } }), "private");
  assert.equal(visibilityOf({ repository: { visibility: "internal" } }), "internal");
  assert.equal(visibilityOf({ repository: { private: true } }), "private");
  assert.equal(visibilityOf({ repository: { visibility: "weird", private: false } }), "public");
});

test("what may be shown where", () => {
  assert.deepEqual(plan({ eventName: "pull_request", visibility: "public", publicDetails: false, sarif: "auto" }), { isPr: true, quiet: true, uploadSarif: false, annotate: false });
  assert.deepEqual(plan({ eventName: "push", visibility: "public", publicDetails: false, sarif: "auto" }), { isPr: false, quiet: true, uploadSarif: true, annotate: false });
  assert.deepEqual(plan({ eventName: "pull_request", visibility: "public", publicDetails: true, sarif: "auto" }), { isPr: true, quiet: false, uploadSarif: true, annotate: true });
  assert.deepEqual(plan({ eventName: "pull_request", visibility: "private", publicDetails: false, sarif: "auto" }), { isPr: true, quiet: false, uploadSarif: true, annotate: true });
  assert.equal(plan({ eventName: "push", visibility: "private", publicDetails: false, sarif: "false" }).uploadSarif, false);
});

test("exit codes: BLOCKED 1, NOT CHECKED 2 unless opted out, else 0", () => {
  assert.equal(decideExit({ verdict: "BLOCKED" }, true), 1);
  assert.equal(decideExit({ verdict: "BLOCKED" }, false), 1);
  assert.equal(decideExit({ verdict: "NOT CHECKED" }, true), 2);
  assert.equal(decideExit({ verdict: "NOT CHECKED" }, false), 0);
  assert.equal(decideExit({ verdict: "FINDINGS" }, true), 0);
  assert.equal(decideExit({ verdict: "CLEAR" }, true), 0);
});

test("quiet mode: counts and finding ids only, no names anywhere", () => {
  const r = report(fakeResult({ verdict: "NOT CHECKED", notChecked: [{ cause: "unknown-effect", file: `supabase/migrations/2_${CANARY}.sql`, line: 3 }] }), { quiet: true, annotate: false, failOnNotChecked: true });
  const all = [...r.log, r.summary, ...r.annotations].join("\n");
  assert.ok(!all.includes(CANARY));
  assert.ok(all.includes("rolelock:b:0123456789abcdef"));
  assert.equal(r.annotations.length, 1); // the generic NOT CHECKED one, on a push
  assert.ok(r.annotations[0].startsWith("::error "));
  const pr = report(fakeResult({ verdict: "NOT CHECKED", notChecked: [{ cause: "unknown-effect", file: "x.sql", line: 3 }] }), { quiet: true, annotate: false, failOnNotChecked: true, isPr: true });
  assert.equal(pr.annotations.length, 0); // a quiet pull-request run makes no annotations at all (SR-24)
  assert.ok(pr.log.some((l) => l.startsWith("NOT CHECKED: ")));
});

test("details mode names findings and annotates them; the NOT CHECKED opt-out is printed", () => {
  const r = report(fakeResult({ verdict: "NOT CHECKED", notChecked: [{ cause: "unknown-effect", file: "x.sql", line: 3 }] }), { quiet: false, annotate: true, failOnNotChecked: false, prefix: "apps/web" });
  assert.ok(r.log.join("\n").includes(CANARY));
  assert.ok(r.annotations[0].startsWith("::warning file=apps/web/supabase/migrations/1_"));
  assert.ok(r.annotations[0].includes(",line=4,"));
  assert.ok(r.log.join("\n").includes("fail-on-not-checked is off"));
  assert.ok(r.summary.includes("fail-on-not-checked is off"));
  assert.ok(r.annotations.some((a) => a.startsWith("::warning title=Rolelock%3A NOT CHECKED")));
});

test("workflow-command escaping keeps repo text from forming commands", () => {
  assert.equal(escapeData("a%b\r\n::x"), "a%25b%0D%0A::x");
  assert.equal(escapeProperty("a:b,c\n"), "a%3Ab%2Cc%0A");
  const r = report(fakeResult({ findings: [{ id: "rolelock:c:0123456789abcdef", title: "t\n::add-mask::x", severity: "high", confidence: "possible", where: "a,b:c.ts:9", why: "w\r\n::stop-commands::y" }] }), { quiet: false, annotate: true, failOnNotChecked: true });
  for (const a of r.annotations) assert.equal(a.split("\n").length, 1);
});

test("suppressions a pull request adds are only proposed", () => {
  const base = "rolelock:b:0123456789abcdef  checked by hand, the guard trigger blocks this\n";
  const head = `${base}rolelock:c:fedcba9876543210  trust me this is totally fine\n`;
  assert.deepEqual(proposedSuppressions(head, base), ["rolelock:c:fedcba9876543210"]);
  assert.deepEqual(proposedSuppressions(head, null), ["rolelock:b:0123456789abcdef", "rolelock:c:fedcba9876543210"]);
  assert.deepEqual(proposedSuppressions(null, base), []);
});

test("SARIF paths are rebased onto the scanned folder", () => {
  const sarif = JSON.stringify({ runs: [{ results: [{ locations: [{ physicalLocation: { artifactLocation: { uri: "supabase/a.sql" } } }] }], invocations: [{ toolExecutionNotifications: [{ locations: [{ physicalLocation: { artifactLocation: { uri: "supabase/b.sql" } } }] }] }] }] });
  const out = JSON.parse(rebaseSarif(sarif, "apps/my app"));
  assert.equal(out.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, "apps/my%20app/supabase/a.sql");
  assert.equal(out.runs[0].invocations[0].toolExecutionNotifications[0].locations[0].physicalLocation.artifactLocation.uri, "apps/my%20app/supabase/b.sql");
  assert.equal(rebaseSarif(sarif, "."), sarif);
});

function runEnv(workspace, extra = {}) {
  const temp = tmpDir("rolelock-action-tmp-");
  const files = { GITHUB_OUTPUT: path.join(temp, "out.txt"), GITHUB_STEP_SUMMARY: path.join(temp, "summary.md"), GITHUB_EVENT_PATH: path.join(temp, "event.json") };
  fs.writeFileSync(files.GITHUB_EVENT_PATH, JSON.stringify(extra.event ?? { repository: { visibility: "public" } }));
  delete extra.event;
  return { env: { GITHUB_WORKSPACE: workspace, RUNNER_TEMP: temp, GITHUB_EVENT_NAME: "push", ROLELOCK_PATH: ".", ...files, ...extra }, files, temp };
}
const sink = () => {
  let s = "";
  return { write: (x) => void (s += x), get text() { return s; } };
};
// A project that is always NOT CHECKED, whatever the checks find: a grant built from text at run time.
const unreadable = () =>
  writeTree(tmpDir("rolelock-action-nc-"), {
    "app/supabase/migrations/20240101000000_a.sql": "create table public.a (id int primary key, role text);\n",
    "app/supabase/migrations/20240101000100_b.sql": "do $$ declare c text; begin for c in select column_name from information_schema.columns where table_name = 'a' loop execute format('grant update (%I) on public.a to authenticated', c); end loop; end $$;\n",
  });
const outputsOf = (file) => Object.fromEntries(fs.readFileSync(file, "utf8").trim().split("\n").map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]));

test("a full run on a public repo push: quiet log, SARIF written, NOT CHECKED fails", async () => {
  const { env, files } = runEnv(unreadable(), { ROLELOCK_PATH: "app" });
  const out = sink();
  const code = await main(env, out);
  const o = outputsOf(files.GITHUB_OUTPUT);
  assert.equal(o.verdict, "NOT CHECKED");
  assert.equal(code, 2);
  assert.equal(o["exit-code"], "2");
  assert.equal(o["upload-sarif"], "true");
  const sarif = JSON.parse(fs.readFileSync(o["sarif-file"], "utf8"));
  assert.equal(sarif.version, "2.1.0");
  assert.ok(fs.existsSync(o["json-file"]));
  assert.match(out.text, /::stop-commands::[0-9a-f]{32}\n/);
  assert.ok(out.text.includes("finding names stay out of the log"));
  assert.ok(fs.readFileSync(files.GITHUB_STEP_SUMMARY, "utf8").includes("### Rolelock: NOT CHECKED"));
});

test("fail-on-not-checked: false lets NOT CHECKED pass, and says so", async () => {
  const { env, files } = runEnv(unreadable(), { ROLELOCK_PATH: "app", ROLELOCK_FAIL_ON_NOT_CHECKED: "false", event: { repository: { visibility: "private" } } });
  const out = sink();
  assert.equal(await main(env, out), 0);
  assert.equal(outputsOf(files.GITHUB_OUTPUT)["exit-code"], "0");
  assert.ok(out.text.includes("fail-on-not-checked is off"));
});

test("refusals: pull_request_target, a path outside the repo, a bad fail-on", async () => {
  const ws = writeTree(tmpDir("rolelock-action-ws-"), { "supabase/migrations/20240101000000_a.sql": "create table public.a (id int);\n" });
  for (const [extra, code] of [[{ GITHUB_EVENT_NAME: "pull_request_target" }, 2], [{ ROLELOCK_PATH: "../elsewhere" }, 3], [{ ROLELOCK_FAIL_ON: "severe" }, 3]]) {
    const { env, files } = runEnv(ws, extra);
    const out = sink();
    assert.equal(await main(env, out), code);
    assert.equal(outputsOf(files.GITHUB_OUTPUT)["exit-code"], String(code));
    assert.ok(out.text.startsWith("::error title=Rolelock::"));
  }
});

test("a pull request whose base can't be fetched applies no ignore lines and lists the new ones as proposed", async () => {
  const ws = writeTree(tmpDir("rolelock-action-pr-"), { "supabase/migrations/20240101000000_a.sql": "create table public.a (id int);\n", ".launch-blockers-ignore": "rolelock:b:0123456789abcdef  checked by hand, this column is never trusted\n" });
  const { env } = runEnv(ws, { GITHUB_EVENT_NAME: "pull_request", GITHUB_BASE_REF: "main", event: { repository: { visibility: "private" } } });
  const out = sink();
  await main(env, out);
  assert.ok(out.text.includes("Couldn't read the base branch's ignore file"));
  assert.ok(out.text.includes("Proposed suppressions (added by this pull request, not applied): rolelock:b:0123456789abcdef"));
});

test("action.yml pins every action to a commit, keeps inputs out of run:, and uses no secrets", () => {
  const yml = fs.readFileSync(path.join(HERE, "..", "action.yml"), "utf8").replace(/\r\n/g, "\n");
  for (const m of yml.matchAll(/^\s*(?:-\s*)?uses:\s*(\S+)/gm)) if (!m[1].startsWith("./")) assert.match(m[1], /@[0-9a-f]{40}$/, m[1]);
  const runBlocks = [...yml.matchAll(/^(\s*)run: ?\|?\n?([\s\S]*?)(?=\n\s*-\s|\n\S|$)/gm)].map((m) => m[2]);
  assert.ok(runBlocks.length >= 3);
  for (const b of runBlocks) assert.ok(!b.includes("${{"), `expression inside run: ${b.slice(0, 60)}`);
  assert.ok(!yml.includes("secrets."));
  assert.ok(!yml.includes("pull_request_target:"));
  // Nothing is installed: the runner uses the committed bundle, so no package comes from npm at run time.
  assert.ok(!/\bnpm\s+(ci|install|i)\b|\bnpx\b/.test(yml.split("\n").filter((l) => !l.trim().startsWith("#")).join("\n")));
  const runner = fs.readFileSync(path.join(HERE, "..", "scripts", "action-run.mjs"), "utf8");
  assert.ok(runner.includes('from "../dist/rolelock.mjs"'));
  assert.ok(!runner.includes('from "../src/'), "the Action's runner must not import src/, whose parsers aren't installed");
});
