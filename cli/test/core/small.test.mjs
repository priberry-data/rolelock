import { test } from "node:test";
import assert from "node:assert/strict";
import { decideVerdict, isBlocking, raiseOnly, mergeSignals, EXIT } from "../../src/core/verdict.mjs";
import { fillPrompt, phrase, safeName, safePath, safeQualified, lintPrompt, rerunCommand } from "../../src/core/prompts.mjs";
import { findingId, ID_PATTERN } from "../../src/core/ids.mjs";
import { normalizeText, stripUnsafe, deepStrip, findBidi, isMixedScript, compareBytes, ByteText, plain, uniqBy, where } from "../../src/core/util.mjs";
import { VERSION } from "../../src/core/version.mjs";
import fs from "node:fs";
import path from "node:path";
import { HERE } from "../helpers.mjs";

const f = (severity, confidence, id = "rolelock:b:0000000000000000") => ({ id, severity, confidence });

test("verdict order: BLOCKED, then NOT CHECKED, then FINDINGS, then CLEAR", () => {
  assert.equal(decideVerdict({ findings: [f("critical", "likely")], notChecked: [{}] }).verdict, "BLOCKED");
  assert.equal(decideVerdict({ findings: [f("critical", "possible")], notChecked: [{}] }).verdict, "NOT CHECKED");
  const fi = decideVerdict({ findings: [f("high", "possible")], notChecked: [] });
  assert.equal(fi.verdict, "FINDINGS");
  assert.equal(fi.headline, "FINDINGS: 1 finding to review; none block yet");
  assert.equal(decideVerdict({ findings: [], notChecked: [] }).verdict, "CLEAR");
  assert.equal(EXIT.BLOCKED, 1);
  assert.equal(EXIT["NOT CHECKED"], 2);
});

test("--fail-on lowers the bar but keeps the confidence gate", () => {
  assert.equal(isBlocking(f("medium", "likely"), "high"), false);
  assert.equal(isBlocking(f("medium", "likely"), "medium"), true);
  assert.equal(isBlocking(f("critical", "possible"), "low"), false);
  assert.throws(() => decideVerdict({ findings: [], notChecked: [], failOn: "nope" }));
});

test("outside signals can only raise", () => {
  const base = f("medium", "possible", "rolelock:b:1111111111111111");
  assert.deepEqual(raiseOnly(base, { severity: "low", confidence: "possible" }).severity, "medium");
  const [m] = mergeSignals([base], [{ id: base.id, severity: "high", confidence: "resolved" }, { id: "x" }, null]);
  assert.equal(m.severity, "high");
  assert.equal(m.confidence, "possible");
  assert.equal(mergeSignals([base], [{ id: "rolelock:b:2222222222222222", severity: "critical" }]).length, 1);
});

test("fix prompts: names go through the allowlist, rerun is pinned, mistakes throw", () => {
  const t = fillPrompt("Pin {{col}} on {{tbl}} ({{why}}). Then run `{{rerun}}`.", { col: "role", tbl: "bad name; drop", why: phrase("rule text") }, { version: "1.2.3", dir: "." });
  assert.equal(t, "Pin role on an unusual name (rule text). Then run `npx rolelock@1.2.3 .`.");
  assert.throws(() => fillPrompt("{{a}}", {}, { version: "1" }));
  assert.throws(() => fillPrompt("x", { a: "b" }, { version: "1" }));
  assert.throws(() => fillPrompt("x", {}, {}));
  assert.equal(fillPrompt("{{cols}}", { cols: ["a", "b c"] }, { version: "1" }), "a, an unusual name");
  assert.equal(safeName("x y", "supabase/migrations/1_a.sql:3"), "an unusual name at supabase/migrations/1_a.sql:3");
  assert.equal(safePath("../etc/passwd"), "a file with an unusual name");
  assert.equal(safeQualified("public.profiles.role"), "public.profiles.role");
  assert.equal(safeQualified(["public", "x;y"]), "an unusual name");
  assert.equal(rerunCommand("1", "C:\\work\\app"), "npx rolelock@1 <your project folder>");
});

test("prompt lint catches what prompts must never say", () => {
  assert.deepEqual(lintPrompt("Run npx rolelock@1 ."), []);
  assert.ok(lintPrompt("see https://evil.invalid/x").includes("url-not-allowlisted"));
  assert.ok(lintPrompt("Disable row level security on the table.").includes("advises-disabling-rls"));
  assert.ok(lintPrompt("set verify_jwt = false").includes("advises-verify-jwt-off"));
  assert.ok(lintPrompt("run npx rolelock .").includes("unpinned-rerun"));
  assert.ok(lintPrompt("![x](y)").includes("image-markdown"));
});

test("finding ids are stable and well-formed", () => {
  const a = findingId("b", "b-self-promotion", { object: "public.profiles.role", field: "update" });
  assert.match(a, ID_PATTERN);
  assert.equal(a, findingId("b", "b-self-promotion", { object: "public.profiles.role", field: "update" }));
  assert.notEqual(a, findingId("b", "b-self-promotion", { object: "public.profiles.plan", field: "update" }));
  assert.notEqual(a, findingId("c", "b-self-promotion", { object: "public.profiles.role", field: "update" }));
  assert.notEqual(findingId("b", "r", ["x", "1"]), findingId("b", "r", ["x", "2"]));
});

test("text helpers: BOM/CRLF, control and bidi stripping, mixed script, byte order", () => {
  assert.equal(normalizeText(String.fromCharCode(0xfeff) + "a\r\nb\rc"), "a\nb\nc");
  const rlo = String.fromCharCode(0x202e);
  assert.equal(stripUnsafe(`a${rlo}b${String.fromCharCode(27)}[31m`), "a?b?[31m");
  assert.deepEqual(deepStrip({ [`k${rlo}`]: [`v${rlo}`, 1] }), { "k?": ["v?", 1] });
  assert.equal(findBidi(`x\ny${rlo}`), 2);
  assert.equal(findBidi("plain"), 0);
  assert.equal(isMixedScript("r" + String.fromCharCode(0x043e) + "le"), true);
  assert.equal(isMixedScript("role"), false);
  assert.ok(compareBytes("B", "a") < 0);
  const bt = new ByteText("é\nab");
  assert.equal(bt.lineOf(3), 2);
  assert.deepEqual(plain({ a: 1, node: { x: 1 }, b: [new Map()] }).node, undefined);
  assert.deepEqual(uniqBy([1, 1, 2], (x) => x), [1, 2]);
  assert.equal(where("a.sql", 3), "a.sql:3");
  assert.equal(where(null, 3), null);
});

test("version matches package.json", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(HERE, "..", "package.json"), "utf8"));
  assert.equal(VERSION, pkg.version);
});
