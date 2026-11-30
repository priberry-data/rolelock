// Shared test helpers. All data is fake. Fake keys are built here at run time, never stored in fixtures.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { scan, initParser } from "../src/core/index.mjs";
import { discoverProjects } from "../src/core/projects.mjs";
import { readConfig } from "../src/core/config.mjs";
import { analyzeFunction } from "../src/core/ts/flow.mjs";

export const HERE = path.dirname(fileURLToPath(import.meta.url));
export const FIXTURES = path.join(HERE, "fixtures");

let wasmBytes = null;
export function wasm() {
  if (!wasmBytes) wasmBytes = fs.readFileSync(createRequire(import.meta.url).resolve("libpg-query/wasm/libpg-query.wasm"));
  return wasmBytes;
}
export async function ready() {
  await initParser({ wasm: wasm() });
}

// filesObj: { "supabase/migrations/1_x.sql": "..." } -> [{ path, text }]
export const toFiles = (obj) => Object.entries(obj).map(([p, text]) => ({ path: p, text }));

export async function scanObj(obj, options = {}) {
  return scan(toFiles(obj), { wasm: wasm(), ...options });
}

// A rule that is "built" and returns the given candidates, for engine tests.
export function fakeRule(overrides = {}) {
  return { id: "t-rule", check: "b", ready: true, shapes: { "self-promote": { severity: "critical", confidence: "confirmed", title: "Test shape" } }, run: () => [], ...overrides };
}

export function candidate(extra = {}) {
  return { shape: "self-promote", severity: "critical", confidence: "likely", idParts: { object: "public.profiles.role", field: "update" }, where: "supabase/migrations/1_init.sql:3", title: "A user can raise their own role", why: "The policy lets a user update their own role.", fix: "Pin the role column.", ...extra };
}

// Analyze one edge function from an in-memory file set.
export function analyze(obj, fnName) {
  const files = new Map(Object.entries(obj));
  const [project] = discoverProjects([...files.keys()]);
  const config = readConfig(project, files);
  return analyzeFunction(project, fnName, files, config);
}

const b64url = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
// A JWT-shaped string with the given payload and a signature that is plainly fake.
export const fakeJwt = (payload) => `${b64url({ alg: "HS256", typ: "JWT" })}.${b64url(payload)}.fake-signature-for-tests`;

// A string with the new secret-key prefix, built at run time so no file holds one. The rest is plainly fake.
export const fakeSecretKey = () => ["sb", "secret", "fake-key-for-tests-only"].join("_");

// Write a fixture tree into a temp folder (for walker and CLI tests).
export function writeTree(root, obj) {
  for (const [p, text] of Object.entries(obj)) {
    const abs = path.join(root, ...p.split("/"));
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, text);
  }
  return root;
}
export function tmpDir(name = "rolelock-test-") {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), name));
}

// Round 11 (decision 27, 30 Nov 2026). The verdict a result had under the rules before NOTHING FOUND: any unread part
// or any read-but-unproven touch point was NOT CHECKED, and no finding with nothing unproven was CLEAR. The older tests
// keep their full strength through it: an old CLEAR is now CLEAR or NOTHING FOUND with every touch point cleared; an old
// NOT CHECKED is NOT CHECKED, or a review list that holds the unproven place (allowed only for read-but-unproven causes).
export const unprovenRows = (r) => (r.touchPoints ?? []).filter((t) => t.disposition.startsWith("unproven:"));
// Every result a test reads through it is also checked against the verdict contract (decision 27).
export function verdictInvariant(r) {
  if (r.verdict === "CLEAR" && r.touchPointCount !== 0) throw new Error(`CLEAR with ${r.touchPointCount} touch points: ${JSON.stringify(r.touchPoints)}`);
  if (r.verdict === "CLEAR" && (r.findings.length || r.notChecked.length)) throw new Error("CLEAR with findings or unread parts");
  if (r.verdict === "NOTHING FOUND" && !(r.touchPointCount > 0 && r.findings.length === 0 && r.notChecked.length === 0)) throw new Error(`NOTHING FOUND without a review list, or with findings or unread parts: ${JSON.stringify({ tp: r.touchPointCount, f: r.findings.length, nc: r.notChecked })}`);
  if (r.verdict === "NOT CHECKED" && !r.notChecked.length) throw new Error("NOT CHECKED with nothing unread");
  if ((r.touchPoints ?? []).length !== Math.min(r.touchPointCount ?? 0, 500)) throw new Error("touchPoints and touchPointCount disagree");
  for (const t of r.touchPoints ?? []) if (!/^(finding|not-decided|cleared:.+|unproven:.+|unread:.+)$/.test(t.disposition)) throw new Error(`bad disposition ${t.disposition}`);
  // Round 12: every row has a file and a line, and a finding's place is a touch point.
  for (const t of r.touchPoints ?? []) if (!t.file || !(t.line > 0)) throw new Error(`touch point without a file and line: ${JSON.stringify(t)}`);
  if (r.findings.some((f) => f.check === "b" || f.check === "c") && !(r.touchPointCount > 0)) throw new Error("findings with no touch point");
}
export function oldVerdict(r) {
  verdictInvariant(r);
  if (r.verdict === "BLOCKED") return "BLOCKED";
  if (r.notChecked.length || (r.touchPoints ?? []).some((t) => t.disposition.startsWith("unproven:") || t.disposition.startsWith("unread:"))) return "NOT CHECKED";
  return r.findings.length ? "FINDINGS" : "CLEAR";
}
// Every reading limit of a result, unread (notChecked) and unproven (the review list), as { cause, detail } pairs. An
// unproven touch point gives its disposition's cause and its reason.
export const limitsOf = (r) => [...r.notChecked.map((n) => ({ cause: n.cause, detail: n.detail ?? null })), ...unprovenRows(r).map((t) => ({ cause: t.disposition.slice(9), detail: t.reason ?? null })), ...(r.touchPoints ?? []).flatMap((t) => [...(t.disposition === "finding" && t.cause ? [{ cause: t.cause, detail: t.reason ?? null }] : []), ...(t.more ?? []).map((m) => ({ cause: m.cause, detail: m.reason ?? null }))])];
// The edge-function reading limits: edge-function-partial details plus the unproven edge reasons on the review list.
export const edgeLimits = (r) => [...r.notChecked.filter((n) => n.cause === "edge-function-partial").map((n) => n.detail), ...unprovenRows(r).map((t) => t.disposition.slice(9)), ...(r.touchPoints ?? []).flatMap((t) => (t.more ?? []).map((m) => m.cause))];
// The touch point a review list must hold for a read-but-unproven cause.
export const reviewHas = (r, cause) => unprovenRows(r).some((t) => t.disposition === `unproven:${cause}` || t.cause === cause);
