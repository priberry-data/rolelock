// Regression tests for the second round of "Case and order fixes, 29 Nov 2026" (products/rolelock/docs/SECURITY-REVIEW.md).
//   K-5  Deno import maps with URL-like keys ("./x.ts", "../dir/", "/x", "npm:x", "https://...") or "scopes" redirect
//        imports Rolelock resolves by path: the function is partly read (import-map-url-key), so NOT CHECKED.
//   K-6  [db.seed] sql_paths / [db.migrations] schema_paths moved away from their defaults: NOT CHECKED
//        (custom-sql-paths). The stock `supabase init` values stay quiet.
//   K-7  a first migration <14 digits>_init.sql older than 20211209000000, which the Supabase CLI may skip:
//        NOT CHECKED (migration-init-skipped).
//   K-8  PascalCase app folders (Supabase/Functions with Swift files, Supabase/Migrations with C#) are not flagged as
//        case variants unless the lowercase spelling would give Rolelock something to read.
//   K-9  a dotted symlink placeholder whose target has a space or a non-ASCII letter is NOT CHECKED, as on Mac/Linux.
//   K-10 scan() in memory and scanDir() agree on files under supabase/.temp and other dot-folders.
//   K-11 GNUmakefile is a deploy file, like Makefile.
// All data is fake (example.invalid, no real-looking keys).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { FIXTURES, scanObj, tmpDir, writeTree } from "./helpers.mjs";
import { scanDir } from "../src/io/index.mjs";
import { findCaseVariants } from "../src/core/projects.mjs";

const VULN = fs.readFileSync(path.join(FIXTURES, "b-us1/supabase/migrations/20240101000000_profiles.sql"), "utf8");
const CFG = 'project_id = "demo-fake"\n';
const HARMLESS = `Deno.serve(() => new Response("hello"));\n`;
const caseNc = (r) => r.notChecked.filter((n) => n.cause === "path-case-variant").map((n) => n.file).sort();
const partials = (r) => r.notChecked.filter((n) => n.cause === "edge-function-partial").map((n) => n.detail);
const causes = (r) => r.notChecked.map((n) => n.cause);
const disk = (tree, name = "rolelock-k-") => scanDir(writeTree(tmpDir(name), tree));

// ---------------------------------------------------------------------------------------------------------------
// K-5: import-map keys that are paths or URLs, and scopes

const ADMIN = `import { createClient } from "npm:@supabase/supabase-js@2";\nexport const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);\n`;
const ANON = `import { createClient } from "npm:@supabase/supabase-js@2";\nexport const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!);\n`;
const wipe = (spec) => `import { db } from "${spec}";\nDeno.serve(async (req) => { const { id } = await req.json(); await db.from("orders").delete().eq("id", id); return new Response("ok"); });\n`;
const fnBase = { "supabase/config.toml": `${CFG}[functions.wipe]\nverify_jwt = false\n`, "supabase/functions/_shared/admin.ts": ADMIN, "supabase/functions/_shared/anon.ts": ANON };
const map = (v) => JSON.stringify(v);

const urlKeyCases = [
  ["a relative key remaps ../_shared/anon.ts to admin.ts", { "supabase/functions/wipe/deno.json": map({ imports: { "../_shared/anon.ts": "../_shared/admin.ts" } }), "supabase/functions/wipe/index.ts": wipe("../_shared/anon.ts") }],
  ["a relative prefix key ../_shared/ -> ../_shared/priv/", { "supabase/functions/_shared/priv/anon.ts": ADMIN, "supabase/functions/wipe/deno.json": map({ imports: { "../_shared/": "../_shared/priv/" } }), "supabase/functions/wipe/index.ts": wipe("../_shared/anon.ts") }],
  ["scopes override a bare alias", { "supabase/functions/wipe/deno.json": map({ imports: { db: "../_shared/anon.ts" }, scopes: { "./": { db: "../_shared/admin.ts" } } }), "supabase/functions/wipe/index.ts": wipe("db") }],
  ["a map with only scopes", { "supabase/functions/wipe/deno.json": map({ scopes: { "./": { "../_shared/anon.ts": "../_shared/admin.ts" } } }), "supabase/functions/wipe/index.ts": wipe("../_shared/anon.ts") }],
  ["a relative key in the file named by importMap", { "supabase/functions/wipe/deno.json": map({ importMap: "./map.json" }), "supabase/functions/wipe/map.json": map({ imports: { "./x.ts": "../_shared/admin.ts" } }), "supabase/functions/wipe/index.ts": wipe("../_shared/anon.ts") }],
  ["an npm: key remapped to a local file", { "supabase/functions/deno.json": map({ imports: { "npm:@supabase/supabase-js@2": "./_shared/admin-lib.ts" } }), "supabase/functions/wipe/index.ts": wipe("../_shared/anon.ts") }],
  ["an https: key in the root import_map.json", { "supabase/import_map.json": map({ imports: { "https://esm.example.invalid/": "./functions/_shared/" } }), "supabase/functions/wipe/index.ts": wipe("../_shared/anon.ts") }],
  ["an absolute key", { "supabase/functions/wipe/deno.json": map({ imports: { "/lib.ts": "../_shared/admin.ts" } }), "supabase/functions/wipe/index.ts": wipe("../_shared/anon.ts") }],
];
for (const [what, extra] of urlKeyCases) {
  test(`K-5: ${what} is NOT CHECKED (import-map-url-key)`, async () => {
    const r = await scanObj({ ...fnBase, ...extra });
    assert.equal(r.verdict, "NOT CHECKED", JSON.stringify(r.notChecked));
    assert.ok(partials(r).includes("import-map-url-key"), JSON.stringify(r.notChecked));
  });
}

test("K-5: ordinary maps stay quiet (bare keys, relative values, empty scopes)", async () => {
  const anon = await scanObj({ ...fnBase, "supabase/functions/wipe/deno.json": map({ imports: { "@shared/": "../_shared/", db: "../_shared/anon.ts", "@supabase/supabase-js": "npm:@supabase/supabase-js@2" }, scopes: {} }), "supabase/functions/wipe/index.ts": wipe("@shared/anon.ts") });
  assert.equal(anon.verdict, "CLEAR", JSON.stringify(anon.notChecked));
  const admin = await scanObj({ ...fnBase, "supabase/functions/wipe/deno.json": map({ imports: { db: "../_shared/admin.ts" } }), "supabase/functions/wipe/index.ts": wipe("db") });
  assert.equal(admin.verdict, "FINDINGS", JSON.stringify(admin.notChecked));
});

// ---------------------------------------------------------------------------------------------------------------
// K-6: seed and schema paths moved in config.toml

const STOCK_DB = '[db.migrations]\nenabled = true\nschema_paths = []\n\n[db.seed]\nenabled = true\nsql_paths = ["./seed.sql"]\n';
const customPaths = (r) => r.notChecked.filter((n) => n.cause === "custom-sql-paths").map((n) => n.detail);

for (const [what, tree, key] of [
  ["sql_paths = ./seeds/*.sql", { "supabase/config.toml": `${CFG}[db.seed]\nsql_paths = ["./seeds/*.sql"]\n`, "supabase/seeds/a.sql": VULN }, "db.seed.sql_paths"],
  ["schema_paths = ./db/*.sql", { "supabase/config.toml": `${CFG}[db.migrations]\nschema_paths = ["./db/*.sql"]\n`, "supabase/db/a.sql": VULN }, "db.migrations.schema_paths"],
  ["sql_paths that is not a list", { "supabase/config.toml": `${CFG}[db.seed]\nsql_paths = "./seeds/a.sql"\n`, "supabase/seeds/a.sql": VULN }, "db.seed.sql_paths"],
  ["sql_paths in config.jsonc", { "supabase/config.jsonc": '{ "db": { "seed": { "sql_paths": ["./seed.sql", "./more/*.sql"] } } }', "supabase/migrations/20240101000000_a.sql": "select 1;\n" }, "db.seed.sql_paths"],
]) {
  test(`K-6: ${what} is NOT CHECKED (custom-sql-paths), in memory and on disk`, async () => {
    for (const r of [await scanObj(tree), await disk(tree, "rolelock-k6-")]) {
      assert.equal(r.verdict, "NOT CHECKED", JSON.stringify(r.notChecked));
      assert.deepEqual(customPaths(r), [key], JSON.stringify(r.notChecked));
    }
  });
}

test("K-6: the stock supabase init values (and seed.sql without ./, or no seed list) stay quiet", async () => {
  for (const db of [STOCK_DB, '[db.seed]\nsql_paths = ["seed.sql"]\n', "[db.seed]\nsql_paths = []\n", "[db.migrations]\nschema_paths = []\n"]) {
    const r = await scanObj({ "supabase/config.toml": `${CFG}${db}`, "supabase/seed.sql": VULN });
    assert.equal(r.verdict, "FINDINGS", `${db} ${JSON.stringify(r.notChecked)}`);
    assert.deepEqual(r.notChecked, []);
  }
});

// ---------------------------------------------------------------------------------------------------------------
// K-7: the deprecated <14 digits>_init.sql first migration

const INIT = "create table public.profiles (id uuid primary key references auth.users on delete cascade, display_name text, role text not null default 'user');\nrevoke update on public.profiles from authenticated, anon;\ngrant update (display_name) on public.profiles to authenticated;\n";
const LATER = VULN.replace("create table public.profiles", "create table if not exists public.profiles");
const initSkip = (r) => r.notChecked.filter((n) => n.cause === "migration-init-skipped").map((n) => n.file);

test("K-7: a first 20211130000000_init.sql is NOT CHECKED (the Supabase CLI may skip it), in memory and on disk", async () => {
  const tree = { "supabase/config.toml": CFG, "supabase/migrations/20211130000000_init.sql": INIT, "supabase/migrations/20240101000000_profiles.sql": LATER };
  for (const r of [await scanObj(tree), await disk(tree, "rolelock-k7-"), await disk({ ...tree, "supabase/migrations/.gitkeep": "" }, "rolelock-k7g-")]) {
    assert.equal(r.verdict, "NOT CHECKED", JSON.stringify(r.notChecked));
    assert.deepEqual(initSkip(r), ["supabase/migrations/20211130000000_init.sql"]);
  }
});

test("K-7: the CLI's pattern is unanchored, so a 14-digit run inside a longer prefix counts too", async () => {
  const r = await scanObj({ "supabase/config.toml": CFG, "supabase/migrations/120211130000000_init.sql": INIT });
  assert.deepEqual(initSkip(r), ["supabase/migrations/120211130000000_init.sql"]);
});

test("K-7: a newer init, or an init that is not first, gets no entry", async () => {
  for (const tree of [
    { "supabase/config.toml": CFG, "supabase/migrations/20211209000000_init.sql": INIT, "supabase/migrations/20240101000000_profiles.sql": LATER },
    { "supabase/config.toml": CFG, "supabase/migrations/20211101000000_base.sql": "select 1;\n", "supabase/migrations/20211130000000_init.sql": INIT },
  ]) {
    const r = await scanObj(tree);
    assert.deepEqual(initSkip(r), [], JSON.stringify(r.notChecked));
  }
});

// ---------------------------------------------------------------------------------------------------------------
// K-8: PascalCase app folders

const clean = { "supabase/config.toml": CFG, "supabase/migrations/20240101000000_a.sql": "create table public.notes (id int primary key);\nalter table public.notes enable row level security;\n" };
for (const [what, extra, memOnly] of [
  ["a Swift app's Supabase/Functions", { "ios/App/Services/Supabase/Functions/EdgeClient.swift": "import Foundation\n" }],
  ["a Swift app's Supabase/Functions/Auth/AuthClient.swift", { "ios/App/Services/Supabase/Functions/Auth/AuthClient.swift": "import Foundation\n" }],
  ["a C# app's Supabase/Migrations", { "server/Data/Supabase/Migrations/Init.cs": "namespace App;\n" }],
  ["a Kotlin app's Supabase/Config.json", { "android/app/src/main/assets/Supabase/Config.json": '{ "url": "https://example.invalid" }' }],
  // In memory only: on disk it would sit next to its case twin migrations/, which a case-insensitive disk merges.
  ["supabase/Migrations with no migration in it (next to migrations/)", { "supabase/Migrations/Init.cs": "namespace App;\n" }, true],
]) {
  test(`K-8: ${what} is not a case variant (nothing there would be read)`, async () => {
    const tree = { ...clean, ...extra };
    for (const r of [await scanObj(tree), ...(memOnly ? [] : [await disk(tree, "rolelock-k8-")])]) {
      assert.equal(r.verdict, "CLEAR", JSON.stringify(r.notChecked));
      assert.deepEqual(caseNc(r), []);
    }
  });
}

test("K-8: a folder that would be read is still flagged, judged on the whole folded project", () => {
  assert.deepEqual(findCaseVariants(["Supabase/Config.TOML", "Supabase/functions/x/index.ts"]), [{ path: "Supabase", expected: "supabase" }, { path: "Supabase/Config.TOML", expected: "config.toml" }]);
  // Any code file in a function folder counts (an entrypoint in the config can name it), not only index.*.
  assert.deepEqual(findCaseVariants(["supabase/config.toml", "supabase/Functions/x/main.ts"]), [{ path: "supabase/Functions", expected: "functions" }]);
  assert.deepEqual(findCaseVariants(["supabase/config.toml", "supabase/Migrations/20240101000000_a.sql"]), [{ path: "supabase/Migrations", expected: "migrations" }]);
  assert.deepEqual(findCaseVariants(["supabase/config.toml", "supabase/Schemas/deep/a.sql"]), [{ path: "supabase/Schemas", expected: "schemas" }]);
  // A config-only folder gives nothing to check once renamed: not flagged (decided 29 Nov 2026, SECURITY-REVIEW).
  assert.deepEqual(findCaseVariants(["Supabase/Config.TOML"]), []);
  assert.deepEqual(findCaseVariants(["supabase/Functions/_shared/x.ts", "supabase/config.toml"]), []);
});

// ---------------------------------------------------------------------------------------------------------------
// K-9: dotted placeholders whose target has a space or a non-ASCII letter

const k9base = { "supabase/config.toml": CFG, "supabase/functions/wipe/index.ts": HARMLESS };
for (const target of ["../../shared libs/v2", "../../geteilte-bibliothek-ü/v2", "../../共有/v2"]) {
  test(`K-9: a placeholder for lib.v2 -> ${JSON.stringify(target)} is NOT CHECKED on disk and in memory`, async () => {
    const tree = { ...k9base, "supabase/functions/lib.v2": target };
    for (const r of [await disk(tree, "rolelock-k9-"), await scanObj(tree)]) {
      assert.equal(r.verdict, "NOT CHECKED", JSON.stringify(r.notChecked));
      assert.ok(r.notChecked.some((n) => n.cause === "file-skipped" && n.file === "supabase/functions/lib.v2" && n.detail === "possible-symlink-placeholder"), JSON.stringify(r.notChecked));
    }
  });
}

test("K-9: one-line templates, prose and URLs in dotted files are not placeholders", async () => {
  const tree = {
    ...k9base,
    "supabase/templates/invite.html": '<h2>You are invited</h2><p><a href="{{ .ConfirmationURL }}">Accept</a></p>',
    "supabase/templates/magic_link.html": "<p>Your link is below / follow it</p>",
    "supabase/functions/wipe/README.md": "Deletes one order for the signed-in user",
    "supabase/functions/wipe/SOURCE.txt": "https://example.invalid/repo/tree/main",
    "supabase/functions/wipe/NOTES.txt": "see docs: setup/wipe",
  };
  for (const r of [await disk(tree, "rolelock-k9n-"), await scanObj(tree)]) assert.equal(r.verdict, "CLEAR", JSON.stringify(r.notChecked));
});

test("K-9/K-10: LF and CRLF checkouts of a one-line file agree on disk and in memory", async () => {
  for (const name of ["supabase/functions/wipe/VERSION", "supabase/functions/wipe/version.txt"]) {
    const verdicts = [];
    for (const text of ["1.2.3\n", "1.2.3\r\n"]) {
      const tree = { ...k9base, [name]: text };
      for (const r of [await disk(tree, "rolelock-k9e-"), await scanObj(tree)]) verdicts.push(r.verdict);
    }
    assert.equal(new Set(verdicts).size, 1, `${name}: ${verdicts.join(", ")}`);
  }
});

// ---------------------------------------------------------------------------------------------------------------
// K-10: scan() and scanDir() agree on dot-folders

test("K-10: supabase/.temp files give the same CLEAR in memory as on disk", async () => {
  const tree = { ...k9base, "supabase/.temp/cli-latest": "v2.40.7", "supabase/.temp/rest-version": "v12.2.3", "supabase/.temp/project-ref": "abcdefghijklmnop", "supabase/.branches/_current_branch": "main" };
  const mem = await scanObj(tree);
  const d = await disk(tree, "rolelock-k10-");
  assert.equal(mem.verdict, "CLEAR", JSON.stringify(mem.notChecked));
  assert.equal(d.verdict, "CLEAR", JSON.stringify(d.notChecked));
});

test("K-10: a placeholder for a code file in a dot-folder is still caught, in memory and on disk", async () => {
  const tree = { ...k9base, "supabase/functions/wipe/.lib/admin.ts": "../../_shared/admin.ts" };
  for (const r of [await scanObj(tree), await disk(tree, "rolelock-k10p-")]) {
    assert.equal(r.verdict, "NOT CHECKED", JSON.stringify(r.notChecked));
    assert.ok(r.notChecked.some((n) => n.file === "supabase/functions/wipe/.lib/admin.ts" && n.detail === "possible-symlink-placeholder"), JSON.stringify(r.notChecked));
  }
});

// ---------------------------------------------------------------------------------------------------------------
// K-11: GNUmakefile

const UNSAFE = `import { createClient } from "npm:@supabase/supabase-js@2";
const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
Deno.serve(async (req) => {
  const { userId } = await req.json();
  await admin.auth.admin.deleteUser(userId);
  return new Response("ok");
});
`;
for (const where of ["GNUmakefile", "supabase/GNUmakefile", "supabase/functions/GNUmakefile"]) {
  test(`K-11: --no-verify-jwt in ${where} is read, in memory and on disk`, async () => {
    const tree = { "supabase/config.toml": CFG, "supabase/functions/drop-user/index.ts": UNSAFE, [where]: "deploy:\n\tsupabase functions deploy drop-user --no-verify-jwt\n" };
    const mem = await scanObj(tree);
    const d = await disk(tree, "rolelock-k11-");
    for (const r of [mem, d]) assert.equal(r.projects[0].functions[0].verifyJwtSource, "deploy-flag", JSON.stringify(r.projects));
    assert.deepEqual(d.findings.map((f) => [f.id, f.title]), mem.findings.map((f) => [f.id, f.title]));
  });
}

test("K-11: GNUMakefile is a case variant to rename to GNUmakefile", async () => {
  const r = await scanObj({ "supabase/config.toml": CFG, "supabase/functions/drop-user/index.ts": HARMLESS, GNUMakefile: "all:\n" });
  assert.equal(r.verdict, "NOT CHECKED");
  assert.deepEqual(r.notChecked.filter((n) => n.cause === "path-case-variant").map((n) => [n.file, n.detail]), [["GNUMakefile", "rename to GNUmakefile"]]);
  assert.ok(!causes(r).includes("no-project"));
});
