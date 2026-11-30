// Regression tests for "Case and order fixes, 29 Nov 2026" (products/rolelock/docs/SECURITY-REVIEW.md).
//   K-1  a Supabase path in the wrong letter case (supabase/Migrations, Functions, Schemas, Seed.sql, Config.toml, a
//        Supabase/ project folder, Package.json, MAKEFILE) is NOT CHECKED, never silently dropped.
//   K-2  migrations are read in the Supabase CLI's order (byte order of the file name); when that differs from
//        numeric order, the result is NOT CHECKED.
//   K-3  a Makefile inside supabase/ is read from disk, as scan() reads it in memory.
//   K-4  a symlinked folder with a dot in its name, checked out as a placeholder file, is NOT CHECKED.
// All data is fake. On-disk trees never hold a name next to its case twin, so they behave the same on
// case-sensitive and case-insensitive disks (Linux, Mac, Windows).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { FIXTURES, scanObj, tmpDir, writeTree } from "./helpers.mjs";
import { scanDir } from "../src/io/index.mjs";
import { walkProject } from "../src/io/walk.mjs";
import * as projects from "../src/core/projects.mjs";

const { discoverProjects, sortMigrations } = projects;
const findCaseVariants = (paths) => (projects.findCaseVariants ? projects.findCaseVariants(paths) : null);

const VULN = fs.readFileSync(path.join(FIXTURES, "b-us1/supabase/migrations/20240101000000_profiles.sql"), "utf8");
const UNSAFE = `import { createClient } from "npm:@supabase/supabase-js@2";
const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
Deno.serve(async (req) => {
  const { userId } = await req.json();
  await admin.auth.admin.deleteUser(userId);
  return new Response("ok");
});
`;
const HARMLESS = `Deno.serve(() => new Response("hello"));\n`;
const CFG = 'project_id = "demo-fake"\n';
const TS = "20240101000000";
const caseNc = (r) => r.notChecked.filter((n) => n.cause === "path-case-variant");
const caseFiles = (r) => caseNc(r).map((n) => n.file).sort();

// ---------------------------------------------------------------------------------------------------------------
// K-1: case variants, core (in-memory scan)

const variantCases = [
  ["supabase/Migrations", { "supabase/config.toml": CFG, [`supabase/Migrations/${TS}_profiles.sql`]: VULN }, "migrations"],
  ["supabase/MIGRATIONS", { "supabase/config.toml": CFG, [`supabase/MIGRATIONS/${TS}_profiles.sql`]: VULN }, "migrations"],
  ["supabase/Functions", { "supabase/config.toml": CFG, "supabase/Functions/drop-user/index.ts": UNSAFE }, "functions"],
  ["supabase/Schemas", { "supabase/config.toml": CFG, "supabase/Schemas/profiles.sql": VULN }, "schemas"],
  ["supabase/Seed.sql", { "supabase/config.toml": CFG, "supabase/Seed.sql": VULN }, "seed.sql"],
  ["supabase/Config.toml", { "supabase/Config.toml": "[functions.drop-user]\nverify_jwt = false\n", "supabase/functions/drop-user/index.ts": UNSAFE }, "config.toml"],
  ["supabase/CONFIG.JSONC", { "supabase/CONFIG.JSONC": "{}", "supabase/functions/drop-user/index.ts": HARMLESS }, "config.jsonc"],
  ["apps/two/Supabase", { "apps/one/supabase/config.toml": CFG, "apps/two/Supabase/config.toml": CFG, [`apps/two/Supabase/migrations/${TS}_profiles.sql`]: VULN }, "supabase"],
  ["Package.json", { "supabase/config.toml": CFG, "supabase/functions/drop-user/index.ts": UNSAFE, "Package.json": '{"scripts":{"d":"supabase functions deploy --no-verify-jwt"}}' }, "package.json"],
  ["supabase/MAKEFILE", { "supabase/config.toml": CFG, "supabase/functions/drop-user/index.ts": UNSAFE, "supabase/MAKEFILE": "d:\n\tsupabase functions deploy --no-verify-jwt\n" }, "Makefile"],
  ["apps/web/Deno.json", { "apps/web/supabase/config.toml": CFG, "apps/web/Deno.json": "{}" }, "deno.json"],
  ["supabase/functions/wipe/Import_Map.json", { "supabase/config.toml": CFG, "supabase/functions/wipe/index.ts": HARMLESS, "supabase/functions/wipe/Import_Map.json": "{}" }, "import_map.json"],
  ["\u017Fupabase (long s, which APFS opens as supabase)", null, "supabase"],
];
// The long s: "ſupabase".toLowerCase() is unchanged, but macOS APFS opens ſupabase/ as supabase/ (checked 29 Nov 2026).
const LONG_S = "\u017Fupabase";
variantCases[variantCases.length - 1] = [LONG_S, { "apps/one/supabase/config.toml": CFG, [`${LONG_S}/migrations/${TS}_profiles.sql`]: VULN }, "supabase"];
for (const [where, tree, expected] of variantCases) {
  test(`K-1: ${where} is NOT CHECKED and names the lowercase name to rename it to`, async () => {
    const r = await scanObj(tree);
    assert.equal(r.verdict, "NOT CHECKED", JSON.stringify(r.notChecked));
    assert.deepEqual(caseNc(r).filter((n) => n.file === where).map((n) => n.detail), [`rename to ${expected}`], JSON.stringify(r.notChecked));
  });
}

test("K-1: one entry per wrongly-cased folder, not one per file", async () => {
  const r = await scanObj({ "supabase/config.toml": CFG, [`supabase/Migrations/${TS}_a.sql`]: "select 1;", "supabase/Migrations/20240102000000_b.sql": "select 1;" });
  assert.deepEqual(caseFiles(r), ["supabase/Migrations"]);
});

test("K-1: a wrongly-cased project folder with a wrongly-cased child names both", async () => {
  const r = await scanObj({ "apps/one/supabase/config.toml": CFG, [`apps/two/Supabase/Migrations/${TS}_profiles.sql`]: VULN });
  assert.deepEqual(caseFiles(r), ["apps/two/Supabase", "apps/two/Supabase/Migrations"]);
});

test("K-1: ordinary names that only contain those words are not flagged", async () => {
  const r = await scanObj({
    "supabase/config.toml": CFG,
    "supabase/functions/migrations-helper/index.ts": HARMLESS,
    "supabase/functions/Migrations/index.ts": HARMLESS, // a function named Migrations
    "supabase/functions/Schemas/index.ts": HARMLESS,
    "supabase/functions/_shared/Supabase/client.ts": HARMLESS,
    "supabase/functions/_shared/Config.toml.ts": HARMLESS,
    "supabase/functions/migrations-helper/import_map.json": "{}",
    "import_map.json": "{}",
    "Import_Map.json": "{}", // outside a project folder: not read as an import map
    "src/integrations/Supabase/client.ts": HARMLESS, // a frontend folder, not a project
    "src/lib/supabase-functions/x.ts": HARMLESS,
    "docs/Package.json": "{}", // not where a deploy script is read
    "supabase/Functions.md": "notes",
    "Makefile": "all:\n",
    "supabase/makefile": "all:\n",
    "package.json": "{}",
  });
  assert.deepEqual(caseNc(r), []);
  assert.equal(r.verdict, "CLEAR", JSON.stringify(r.notChecked));
});

test("K-1: findCaseVariants is pure over paths and needs a marker for a Supabase/ folder", () => {
  assert.deepEqual(findCaseVariants(["src/Supabase/client.ts", "src/SUPABASE/types.ts"]), []);
  assert.deepEqual(findCaseVariants(["Supabase/functions/x/index.ts"]), [{ path: "Supabase", expected: "supabase" }]);
  // A config-only Supabase/ folder gives nothing to read once renamed, so it is no longer flagged (case-order-2, K-8);
  // with a function next to it, both names are.
  assert.deepEqual(findCaseVariants(["Supabase/Config.TOML"]), []);
  assert.deepEqual(findCaseVariants(["Supabase/Config.TOML", "Supabase/functions/x/index.ts"]), [{ path: "Supabase", expected: "supabase" }, { path: "Supabase/Config.TOML", expected: "config.toml" }]);
});

test("K-1: a skipped entry under a wrongly-cased supabase folder counts against the read", async () => {
  const r = await scanObj({ "supabase/config.toml": CFG }, { skipped: [{ path: "apps/two/Supabase", reason: "symlink" }] });
  assert.equal(r.verdict, "NOT CHECKED");
  assert.ok(r.notChecked.some((n) => n.cause === "file-skipped" && n.file === "apps/two/Supabase"), JSON.stringify(r.notChecked));
});

// K-1 on disk: the walker gives the same NOT CHECKED as scan() on the same files.
const diskCases = [
  ["supabase/Migrations", { "supabase/config.toml": CFG, [`supabase/Migrations/${TS}_profiles.sql`]: VULN }],
  ["supabase/Functions", { "supabase/config.toml": CFG, "supabase/Functions/drop-user/index.ts": UNSAFE, "supabase/Functions/_shared/admin.ts": HARMLESS }],
  ["apps/two/Supabase", { "apps/one/supabase/config.toml": CFG, "apps/two/Supabase/config.toml": CFG, [`apps/two/Supabase/migrations/${TS}_profiles.sql`]: VULN }],
  ["Package.json", { "supabase/config.toml": CFG, "supabase/functions/drop-user/index.ts": UNSAFE, "Package.json": "{}" }],
  ["supabase/Seed.sql", { "supabase/config.toml": CFG, "supabase/Seed.sql": VULN }],
  [LONG_S, { "apps/one/supabase/config.toml": CFG, [`${LONG_S}/migrations/${TS}_profiles.sql`]: VULN }],
  ["supabase/functions/wipe/Import_Map.json", { "supabase/config.toml": CFG, "supabase/functions/wipe/index.ts": HARMLESS, "supabase/functions/wipe/Import_Map.json": "{}" }],
];
for (const [where, tree] of diskCases) {
  test(`K-1: on disk, ${where} is NOT CHECKED the same way as in memory`, async () => {
    const ws = writeTree(tmpDir("rolelock-k1-"), tree);
    const disk = await scanDir(ws);
    const mem = await scanObj(tree);
    assert.equal(disk.verdict, "NOT CHECKED", JSON.stringify(disk.notChecked));
    assert.deepEqual(caseNc(disk), caseNc(mem));
    assert.ok(caseFiles(disk).includes(where), JSON.stringify(disk.notChecked));
  });
}

// ---------------------------------------------------------------------------------------------------------------
// K-2: migration order

test("K-2: migrations sort by the byte order of the file name, as the Supabase CLI sorts them", () => {
  assert.deepEqual(sortMigrations(["supabase/migrations/2_a.sql", "supabase/migrations/10_a.sql"]), ["supabase/migrations/10_a.sql", "supabase/migrations/2_a.sql"]);
  const [p] = discoverProjects(["supabase/migrations/9_a.sql", `supabase/migrations/${TS}_b.sql`]);
  assert.deepEqual(p.migrations, [`supabase/migrations/${TS}_b.sql`, "supabase/migrations/9_a.sql"]);
  assert.equal(p.migrationOrderAmbiguous, true);
  const [q] = discoverProjects([`supabase/migrations/${TS}_b.sql`, "supabase/migrations/20240102000000_a.sql"]);
  assert.equal(q.migrationOrderAmbiguous, false);
  // Same prefix, but UTF-8 bytes and JavaScript's default sort (UTF-16 code units) disagree after it: also ambiguous.
  const [u] = discoverProjects(["supabase/migrations/1_｡.sql", "supabase/migrations/1_\u{1F600}.sql"]);
  assert.deepEqual(u.migrations, ["supabase/migrations/1_｡.sql", "supabase/migrations/1_\u{1F600}.sql"]);
  assert.equal(u.migrationOrderAmbiguous, true);
});

const fix = "revoke update on public.profiles from authenticated;\ngrant update (display_name) on public.profiles to authenticated;\n";
const regrant = "grant update on public.profiles to authenticated;\n";

test("K-2: prefixes of unequal width are NOT CHECKED (the live order can't be known from the files)", async () => {
  const r = await scanObj({ "supabase/config.toml": CFG, "supabase/migrations/0_profiles.sql": VULN, "supabase/migrations/9_regrant.sql": regrant, "supabase/migrations/10_fix.sql": fix });
  assert.equal(r.verdict, "NOT CHECKED", JSON.stringify(r.notChecked));
  assert.deepEqual(r.notChecked.filter((n) => n.cause === "migration-order-ambiguous").map((n) => n.file), ["supabase/migrations"]);
});

test("K-2: equal-width prefixes are read in order with no extra entry", async () => {
  const r = await scanObj({ "supabase/config.toml": CFG, "supabase/migrations/00_profiles.sql": VULN, "supabase/migrations/01_fix.sql": fix, "supabase/migrations/02_regrant.sql": regrant });
  assert.equal(r.verdict, "FINDINGS", JSON.stringify(r.notChecked));
  assert.deepEqual(r.notChecked, []);
});

// ---------------------------------------------------------------------------------------------------------------
// K-3: Makefile inside supabase/

test("K-3: a Makefile inside supabase/ is read from disk, so --no-verify-jwt agrees with scan()", async () => {
  const tree = { "supabase/config.toml": CFG, "supabase/functions/drop-user/index.ts": UNSAFE, "supabase/Makefile": "deploy:\n\tsupabase functions deploy drop-user --no-verify-jwt\n" };
  const ws = writeTree(tmpDir("rolelock-k3-"), tree);
  const disk = await scanDir(ws);
  const mem = await scanObj(tree);
  assert.equal(mem.projects[0].functions[0].verifyJwtSource, "deploy-flag");
  assert.equal(disk.projects[0].functions[0].verifyJwtSource, "deploy-flag");
  assert.equal(disk.verdict, mem.verdict);
  assert.deepEqual(disk.findings.map((f) => [f.id, f.title, f.caller?.who]), mem.findings.map((f) => [f.id, f.title, f.caller?.who]));
});

// ---------------------------------------------------------------------------------------------------------------
// K-4: dotted symlink placeholders

for (const [where, target] of [["supabase/functions/lib.v2", "../../shared/lib.v2"], ["supabase/functions/wipe/utils.d", "../../../packages/utils.d"]]) {
  test(`K-4: a symlink placeholder with a dot in its name (${where}) is NOT CHECKED`, async () => {
    const ws = writeTree(tmpDir("rolelock-k4-"), { "supabase/config.toml": CFG, "supabase/functions/wipe/index.ts": HARMLESS, [where]: target });
    const r = await scanDir(ws);
    assert.equal(r.verdict, "NOT CHECKED");
    assert.ok(r.notChecked.some((n) => n.cause === "file-skipped" && n.file === where && n.detail === "possible-symlink-placeholder"), JSON.stringify(r.notChecked));
  });
}

test("K-4: ordinary dotted files are not flagged", async () => {
  const ws = writeTree(tmpDir("rolelock-k4-neg-"), {
    "supabase/config.toml": CFG,
    "supabase/functions/wipe/index.ts": HARMLESS,
    "supabase/functions/wipe/README.md": "# Notes about wipe",
    "supabase/migrations/notes.txt": "first line\nsecond line\n",
    "supabase/functions/.env.example": "SUPABASE_URL=https://example.invalid",
    "supabase/.env": "X=1",
    "supabase/functions/wipe/LICENSE.txt": "Apache License, Version 2.0",
    "supabase/functions/wipe/data.csv": "id,name\n1,a\n",
  });
  const r = await scanDir(ws);
  assert.equal(r.verdict, "CLEAR", JSON.stringify(r.notChecked));
});

test("K-4/K-1: the walker reports case variants for files it doesn't read", () => {
  // index.ts under Supabase/ is never read (the folder isn't spelled supabase), but it would be once renamed.
  const ws = writeTree(tmpDir("rolelock-k-walk-"), { "supabase/config.toml": CFG, "apps/two/Supabase/functions/x/index.ts": "export {};\n" });
  const w = walkProject(ws);
  assert.deepEqual(w.caseVariants, [{ path: "apps/two/Supabase", expected: "supabase" }]);
});
