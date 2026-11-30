// scripts/report-html.mjs: the demo's static HTML report. Every value is escaped; the page loads nothing; the server
// answers GET / only.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { tmpDir } from "../helpers.mjs";
import { renderReport, esc, loadEntry, parseReportArgs, startServer, CSP } from "../../scripts/report-html.mjs";

const hostile = '<script>alert(1)</script>"\'&<img src=x onerror=y>';
const result = (extra = {}) => ({
  verdict: "FINDINGS",
  exitCode: 0,
  headline: "FINDINGS: 1 finding to review; none block yet",
  findings: [{ id: "rolelock:b:0123456789abcdef", title: hostile, severity: "medium", confidence: "possible", where: `supabase/migrations/1_${hostile}.sql:3`, why: hostile, prompt: hostile, gaps: [hostile], assumptions: [hostile], caller: { who: hostile, why: hostile } }],
  notChecked: [{ cause: hostile, file: hostile, line: 2, detail: hostile, name: hostile }],
  ignored: [{ id: "rolelock:c:0123456789abcdef", title: hostile, reason: hostile }],
  clearedBy: [{ kind: hostile, name: hostile, where: hostile }],
  assumptions: [hostile],
  notVisible: [hostile],
  read: { files: [{ path: hostile, bytes: 1 }] },
  ...extra,
});

test("every value from a result is escaped, and the page has no script or outside asset", () => {
  const html = renderReport([{ name: hostile, result: result() }], { generatedAt: hostile, version: hostile });
  assert.ok(!html.includes("<script"));
  assert.ok(!html.includes("<img"));
  assert.ok(!/<[^>]*\s(src|href|on[a-z]+)\s*=/i.test(html)); // escaped text may still read "src=", never inside a tag
  assert.ok(!/https?:\/\//.test(html));
  assert.ok(html.includes(`content="${esc(CSP)}"`));
  assert.equal(esc(`<a href="x">'&`), "&lt;a href=&quot;x&quot;&gt;&#39;&amp;");
});

test("the not-built note shows only when a check isn't built", () => {
  const nb = renderReport([{ name: "a", result: result({ notChecked: [{ cause: "check-not-built", detail: "b-self-promotion" }] }) }]);
  assert.ok(nb.includes("not switched on"));
  assert.ok(!renderReport([{ name: "a", result: result({ notChecked: [] }) }]).includes("not switched on"));
  assert.ok(renderReport([{ name: "a", result: { verdict: "CLEAR", headline: "CLEAR: no findings in the files read" } }]).includes("CLEAR"));
});

test("inputs: a saved --json file, a folder that can't be read, and arguments", async () => {
  const dir = tmpDir("rolelock-report-");
  const file = path.join(dir, "app.json");
  fs.writeFileSync(file, JSON.stringify(result()));
  const fromJson = await loadEntry(file);
  assert.equal(fromJson.name, "app");
  assert.equal(fromJson.result.verdict, "FINDINGS");
  const missing = await loadEntry(path.join(dir, "no-such-folder"));
  assert.equal(missing.result.verdict, "NOT CHECKED");
  assert.equal(missing.result.root, undefined);
  assert.deepEqual(parseReportArgs(["a", "--serve", "8088", "--host", "0.0.0.0"]), { inputs: ["a"], out: null, serve: 8088, host: "0.0.0.0" });
  assert.throws(() => parseReportArgs([]));
  assert.throws(() => parseReportArgs(["a", "--serve", "http"]));
  assert.throws(() => parseReportArgs(["a", "--wat"]));
});

test("the server answers GET / with safe headers and nothing else", async () => {
  const server = await startServer("<p>hi</p>", { port: 0, host: "127.0.0.1" });
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const ok = await fetch(`${base}/`);
    assert.equal(ok.status, 200);
    assert.equal(await ok.text(), "<p>hi</p>");
    assert.equal(ok.headers.get("content-security-policy"), CSP);
    assert.equal(ok.headers.get("x-content-type-options"), "nosniff");
    assert.equal((await fetch(`${base}/healthz`)).status, 200);
    assert.equal((await fetch(`${base}/index.html`)).status, 200);
    assert.equal((await fetch(`${base}/etc/passwd`)).status, 404);
    assert.equal((await fetch(`${base}/`, { method: "POST", body: "x" })).status, 405);
    assert.equal((await fetch(`${base}/`, { method: "HEAD" })).status, 200);
  } finally {
    await new Promise((r) => server.close(r));
  }
});
