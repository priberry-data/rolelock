import { test } from "node:test";
import assert from "node:assert/strict";
import { readConfig, verifyJwtFor, stripJsonc, findNoVerifyJwt, isDeployFile } from "../../src/core/config.mjs";
import { discoverProjects, sortMigrations, isMigrationName } from "../../src/core/projects.mjs";

const cfg = (obj) => {
  const files = new Map(Object.entries(obj));
  const [project] = discoverProjects([...files.keys(), "supabase/migrations/1_x.sql"]);
  return readConfig(project, files);
};

test("verify_jwt from config.toml; default is on", () => {
  const c = cfg({ "supabase/config.toml": "[functions.pay]\nverify_jwt = false\n[functions.ok]\nverify_jwt = true\n" });
  assert.deepEqual(verifyJwtFor(c, "pay"), { value: false, source: "supabase/config.toml", overriddenBy: [] });
  assert.equal(verifyJwtFor(c, "ok").value, true);
  assert.deepEqual(verifyJwtFor(c, "other"), { value: true, source: "default", overriddenBy: [] });
});

test("anything but a real true counts as off; false wins when files disagree", () => {
  const c = cfg({
    "supabase/config.toml": '[functions.a]\nverify_jwt = "true"\n[functions.b]\nverify_jwt = true\n',
    "supabase/config.jsonc": '{ // comment\n "functions": { "b": { "verify_jwt": false, }, }, }',
  });
  assert.equal(verifyJwtFor(c, "a").value, false);
  assert.equal(verifyJwtFor(c, "b").value, false);
});

test("deploy scripts with --no-verify-jwt override the config", () => {
  const c = cfg({
    "supabase/config.toml": "[functions.pay]\nverify_jwt = true\n",
    "package.json": JSON.stringify({ scripts: { deploy: "supabase functions deploy pay --no-verify-jwt" } }),
    ".github/workflows/deploy.yml": "steps:\n  - run: supabase functions deploy --no-verify-jwt\n",
  });
  const v = verifyJwtFor(c, "pay");
  assert.equal(v.value, false);
  assert.equal(v.source, "deploy-flag");
  assert.equal(verifyJwtFor(c, "any").value, false);
  assert.deepEqual(findNoVerifyJwt("x", "supabase functions deploy a --no-verify-jwt")[0].functions, ["a"]);
});

test("unreadable config is a problem, not a crash; prototype names are safe", () => {
  const c = cfg({ "supabase/config.toml": "[functions\nverify_jwt = ???" });
  assert.equal(c.problems.length, 1);
  const c2 = cfg({ "supabase/config.toml": '[functions.constructor]\nverify_jwt = false\n[functions."__proto__"]\nverify_jwt = false\n' });
  assert.equal(verifyJwtFor(c2, "constructor").value, false);
  assert.equal(verifyJwtFor(c2, "__proto__").value, false);
  assert.equal(verifyJwtFor(c2, "toString").value, true);
});

test("auth and api settings are read", () => {
  const c = cfg({ "supabase/config.toml": '[auth]\nenable_signup = false\n[api]\nschemas = ["public", "app"]\n' });
  assert.equal(c.auth.enableSignup, false);
  assert.deepEqual(c.api.schemas, ["public", "app"]);
});

test("stripJsonc keeps strings intact", () => {
  assert.deepEqual(JSON.parse(stripJsonc('{"a": "// not a comment", /* x */ "b": [1,], }')), { a: "// not a comment", b: [1] });
});

test("isDeployFile only accepts files that belong to this project", () => {
  const [p] = discoverProjects(["apps/web/supabase/config.toml"]);
  assert.equal(isDeployFile(p, "apps/web/package.json"), true);
  assert.equal(isDeployFile(p, "package.json"), true);
  assert.equal(isDeployFile(p, "other/package.json"), false);
  assert.equal(isDeployFile(p, ".github/workflows/x.yml"), true);
});

// Changed 29 Nov 2026 ("Case and order fixes"): migrations sort by the byte order of the file name, as the Supabase
// CLI sorts them ([...names].sort()), not by the number in the prefix. Unequal-width prefixes mark the order ambiguous.
test("projects: migrations sort by the bytes of the name; misnamed files are not applied; nested supabase is its own project", () => {
  const ps = discoverProjects([
    "supabase/migrations/20240102000000_b.sql",
    "supabase/migrations/9_a.sql",
    "supabase/migrations/20240101000000_a.sql",
    "supabase/migrations/notes.sql",
    "supabase/migrations/old/1_x.sql",
    "supabase/seed.sql",
    "supabase/schemas/a.sql",
    "supabase/functions/pay/index.ts",
    "supabase/functions/_shared/x.ts",
    "supabase/supabase/migrations/1_inner.sql",
    "other/supabase/config.toml",
  ]);
  // Changed 29 Nov 2026 (Hunt round 1, H1-13): a nested supabase/supabase is its own project, not folded in.
  assert.deepEqual(ps.map((p) => p.root), ["supabase", "other/supabase", "supabase/supabase"]);
  assert.deepEqual(ps[2].migrations, ["supabase/supabase/migrations/1_inner.sql"]);
  assert.equal(ps[0].migrations.includes("supabase/supabase/migrations/1_inner.sql"), false);
  const p = ps[0];
  assert.deepEqual(p.migrations, ["supabase/migrations/20240101000000_a.sql", "supabase/migrations/20240102000000_b.sql", "supabase/migrations/9_a.sql"]);
  assert.equal(p.migrationOrderAmbiguous, true);
  assert.deepEqual(p.notApplied, ["supabase/migrations/notes.sql", "supabase/migrations/old/1_x.sql"]);
  assert.equal(p.seed, "supabase/seed.sql");
  assert.deepEqual(p.functionNames, ["pay"]);
  assert.equal(ps[1].base, "other");
  assert.equal(isMigrationName("supabase/migrations/1_a.sql"), true);
  assert.equal(isMigrationName("supabase/migrations/a_1.sql"), false);
  assert.deepEqual(sortMigrations(["supabase/migrations/2_a.sql", "supabase/migrations/10_a.sql"]), ["supabase/migrations/10_a.sql", "supabase/migrations/2_a.sql"]);
});
