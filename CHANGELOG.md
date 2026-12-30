# Changelog

## 0.1.7

Supabase plans to deprecate its `anon` and `service_role` keys in early 2027. Rolelock now reads the new ones as Supabase's docs write them:

- The secret key taken out of `SUPABASE_SECRET_KEYS` is known to be the secret key. Before, it was "a key Rolelock couldn't trace".
- Supabase's own wrapper, `withSupabase` from `@supabase/server`, is followed: who it lets in, the signed-in user it hands over, and the
  client that skips every rule. With `Deno.serve(withSupabase(…))` such a function was "not checked"; now it gets an answer.
- What a user can write into their own profile (`userClaims.userMetadata`) counts as sent by the user, not as proof.

Large apps:

- **Long functions are read to the end more often, and holes near their end are found.** Rolelock stops reading a function after a set number
  of steps and says "not checked". It spent many of them reading the same values again; now each is read once.
  **A large app may show findings that weren't there before.** They are in code Rolelock hadn't reached.
- **Large apps finish sooner.** A file that several functions import is parsed once, not once for each. On the largest app we tried,
  processor time fell from 108 to 42 seconds. The old version stopped at its 60-second limit there; this one finishes.

Clearer advice:

- When a migration changes a table that no migration creates, most often because it was made in the Supabase dashboard, Rolelock told you to
  rewrite the statement. That didn't help. It now says the table is missing from your files, and where to look.

## 0.1.6

We followed Rolelock's own fix prompts word for word on test databases. These are the ones that failed.

- The prompt for an edge function that trusts an id from the request told every function to demand a signed-in user. A payment
  webhook or a scheduled job has none, so every call would have been refused. It now asks who calls the function first.
- The guard trigger also stops admin pages and database functions that change the column. The prompts say so, and how to let them through.
- Column grants need INSERT as well as UPDATE when users can add their own row.
- For a view, the fix is to take INSERT and UPDATE away. Running it with the caller's rights is not enough by itself.
- Before anything is copied or locked, the prompts ask who holds each role now: anyone could have set their own.

## 0.1.5 (28 December 2026)

- **Lovable's older migrations are read.** In June and July 2025, Lovable named its migrations `<time>-<id>.sql`, with a dash. The
  Supabase CLI skips those names, so Rolelock did too, although Lovable had run them on the database. In a project with
  both styles it could say CLEAR while the tables and policies were in files it had only listed as "not applied"; in a
  project with only the older style it said NOT CHECKED. They are now read as applied, in the order of their time, and
  the result says so. If a name was typed after the
  dash (`20260201000000-ai-tables.sql`), nobody can tell from the files whether it ran: that is NOT CHECKED now, with what to do.

## 0.1.4 (27 December 2026)

- **Rolelock now says when it saw an open table.** It has two checks, and a table that anyone can read is neither, so it could read
  `create table public.profiles (email text)` with no Row Level Security, say CLEAR, and not mention it. The verdict is still
  about its two checks. Above everything else it now names the tables whose Row Level Security is off and that the public
  key may read, and says which tool checks for that. In `--json`: `openTables` and `openTableCount`.
- The list of what no file scan can see now starts with this.

## 0.1.3 (25 December 2026)

Two ways a project with something to look at could still get CLEAR. We found them by trying the holes for real, as an
ordinary signed-up user, on a throwaway Postgres built from the SQL of about 220 public apps.

- A role, plan, credits or approval column that users can set themselves is now on the review list even when nothing in
  `supabase/` uses it (NOTHING FOUND, not CLEAR). It is a hole only if your app's own code trusts it, and Rolelock
  doesn't read that, so it isn't a finding.
- SQL in the migrations folder with no file the Supabase CLI would apply (names without a timestamp) is NOT CHECKED. It
  was CLEAR, though none of it had been read.
- The sign-in header itself used as somebody's id (`.eq("user_id", header.replace("Bearer ", ""))`) no longer counts as
  the caller's id: nobody checked it. That place is now listed as unproven.

A fix that could have broken sign-ups:

- The fix prompts suggest a trigger that raises an error when a role or plan "is set". Read literally, that refuses the
  default value too, and every new sign-up fails. They now say to let the column's default through on insert, and to
  test a sign-up afterwards. If you added such a trigger from an earlier version's prompt, try signing up once.

Fewer wrong findings, and a report you can read:

- A role, plan or credits write on the review list now says who can call the function it sits in, following every `grant`
  and `revoke` in order (`callable` in `--json`).
- Check C now follows the caller's token through `header.split(" ")[1]`, `header.match(...)?.[1]`, `Bearer ${token}` put
  back together for a new client, a fallback such as `header ?? ""`, and sign-in helpers that return `user?.id ?? null`
  or `{ user, error }`. These correct checks were reported as "no user check".
- A secret-key call that takes many request values prints once, with the other values and their ids counted. One real
  app had 321 entries for one line. `--json` and SARIF still list every finding, and every id is unchanged.

- Faster on projects with large edge functions: one real app went from over 30 seconds to under 3, with the same
  report. Rolelock now walks each file once for its lookups, not once per helper function.

## 0.1.2 (23 December 2026)

- **Fixed: a temporary table could hide a hole in the real one.** Rolelock ignored `TEMP`, so a migration that made a temporary copy with the same name as a real table and then dropped or altered it (`create temp table profiles as select * from public.profiles; drop table profiles;`) changed the real table in Rolelock's picture. A project with a hole could come back CLEAR. Temporary tables and views now have their own namespace, searched first as in Postgres, and are gone when their file ends. If your migrations use `create temp table`, `create temporary table` or `select into temp`, scan again.
- Temporary tables are no longer reported themselves: they last one session and the API never serves them.

## 0.1.1 (1 December 2026)

- **The parser can start from a precompiled `WebAssembly.Module`.** `initParser({ wasm })` takes the module as well as the bytes, for runtimes that forbid compiling WebAssembly from bytes (Cloudflare Workers compile it when the code is uploaded). A module can't be hashed, so the build that bundles `libpg-query.wasm` checks it against the pinned hash with `wasmMatchesPin(bytes)`; the core now exports that and `WASM_SHA256`. Bytes are still checked when they load, and the command line is unchanged. Passing `expectedSha256` together with a module is refused (`wasm-hash-uncheckable`), since a module can't be checked against it.

## 0.1.0 (30 November 2026)

The first public version.

Rolelock is a finder, not a certifier. It looks for two holes in a Supabase project's files: a signed-in user who can
raise their own role, plan, credits or approval (check B), and an edge function that uses the secret key on an id
from the request without tying it to the caller (check C). No verdict says an app has no hole.

- **Verdicts.** Five, with exit codes:
  - **BLOCKED** (exit 1): a finding at or above `--fail-on` (default high) that is likely or confirmed.
  - **NOT CHECKED** (exit 2): part of the project couldn't be read. Findings are still listed.
  - **FINDINGS** (exit 0): findings to review, none blocking, everything read.
  - **NOTHING FOUND** (exit 0): no finding, everything read, and there are places that could have a hole. They are
    listed for review: "we found no hole here; we can't prove there is none".
  - **CLEAR** (exit 0): no finding, everything read, and nothing privileged to check: no edge function holds the
    secret key, and no privileged column is written by SQL or reachable by users.
- **The review list.** Every place that could have a hole is a touch point: a SQL write to a privileged column, a
  call or trigger that leads to one, a privileged column users may reach, a call on the secret-key client, the key
  handed to other code. Each has its file, line and what Rolelock found there, in plain words ("no hole found: the
  row is the caller's own"). A finding's place is a touch point too. The JSON carries `touchPoints` and
  `touchPointCount`; SARIF carries them as notes; the text lists up to 30.
- **NOT CHECKED only for couldn't-read.** Parse failures, files that weren't opened, migration order that can't be
  known, effects that can't be read (a `DO` block, `EXECUTE`), import maps that can't be resolved, and budget or
  depth cuts in code that touches the secret key. A place Rolelock read but couldn't prove goes on the review list
  instead. `cli/docs/CONTRACT.md` §9 has the table, cause by cause.
- **Found by use, not only by name.** A column counts as privileged when its name says so (role, admin flag, plan,
  credits, approval, status-like names, and names generated apps use such as `credits_remaining` or
  `membership_tier`), or when something decides what a user may do from it: a policy, a database function, or an
  edge function that reads it from the caller's own row and stops on it.
- **Known limits.** Rolelock reads code a generated app plausibly writes. It does not hunt deliberate evasion: a
  secret key built at run time from character codes, base64 or a remote config; a service key under an innocent
  env name; a decision on a column name held in a constant; NULL let through under a negation in a guard; a network
  call reached through a name built at run time or `eval`. Changes made in the Supabase dashboard, client code and
  code outside `supabase/` are not visible to it. The full list is in `README.md` ("Known limits") and
  `docs/SECURITY-REVIEW.md` ("Residual risks").
- **Version.** The package and the engine say 0.1.0, and fix prompts say `npx rolelock@0.1.0`.

### Changed
- Renamed from Rolecall to Rolelock (29 Nov 2026): the npm name `rolecall` is blocked by npm's similar-name rule and
  "Rolecall" sits near live trademarks. The command, package, config file (`rolelock.json`),
  environment variables (`ROLELOCK_*`) and finding ids (`rolelock:<check>:<hash>`) all use the new name; ids written
  before the rename no longer match.
- Check B and C finding ids carry the hole's reach (30 Nov 2026): B's API roles and open policies (own-row,
  any-row, partly pinned), C's filter and write columns and caller. An ignore line written for a narrower hole stops
  matching once it widens; every B and C ignore line written before this stops matching once.

### Added
- The engine: Postgres 18 parser (WebAssembly, hash-checked), migration state model with PL/pgSQL, edge-function
  analysis with per-value tracking, five verdicts (BLOCKED, NOT CHECKED, FINDINGS, NOTHING FOUND, CLEAR).
- Check B (self-promotion) and Check C (secret key plus a request id) as rule files. Each reports NOT CHECKED until
  it is switched on.
- CLI with text, `--json` and `--sarif` output, `--fail-on` and `--no-default-grants`.
- `rolelock mcp`: a stdio MCP server with one read-only tool, `rolelock_scan`, which takes only a path and refuses
  folders outside its roots.
- GitHub Action (`cli/action.yml`) with public-repo quiet mode, NOT CHECKED failing the job by default, and
  base-branch-only ignore lines on pull requests.
- Agent skill (`cli/skill/rolelock/SKILL.md`).
- Demo: three fake Supabase apps, a Dockerfile and `docker compose up` for a local HTML report.
- CI: tests and an 80% line-coverage gate on Mac, Windows and Linux; Semgrep, CodeQL, gitleaks, npm audit,
  OSV-Scanner, Trivy, Checkov and zizmor.
- The single-file bundle: `cli/dist/rolelock.mjs` plus `cli/dist/libpg-query.wasm` (SHA-256 checked at load) and
  `THIRD-PARTY-NOTICES.txt`, built with esbuild 0.28.2 (`npm run build`). The package now has no runtime
  dependencies and ships only `dist/`, `docs/CONTRACT.md`, the README and the license. `npm run check:dist`, run in
  CI on all three OSes, rebuilds it, compares bytes, and runs a copy from a folder with no `node_modules` on every
  fixture and demo against `src/`. The GitHub Action and the demo image run the bundle and install nothing.
  `npm-shrinkwrap.json` is gone (nothing resolves at install); `package-lock.json` pins the dev tools.
- Release prep (SECURITY-REVIEW SC-4): `repository`, `homepage`, `bugs` and `publishConfig` (provenance) in
  `cli/package.json`, and a tag-triggered trusted-publishing workflow, `.github/workflows/publish.yml`. Every
  version after 0.1.0 is published from that workflow; npm needs a new package's first version published by hand.
- Hunt round 2 fixes (SECURITY-REVIEW H2-1 to H2-18, 29 Nov 2026). Check B: caller-set `user_metadata` claims,
  owner-rights triggers on tables users write, `current_user`/`session_user` guards, helpers read by their bodies
  instead of their names, `IN (SELECT ...)` pins and `ALTER FUNCTION ... RESET search_path`. Check C: clients from
  handler wrappers and Hono's context store, records picked from a list by a request value, `.in()` ownership
  lookups, unverified JWT decoders, values kept on `this`, and rpc role checks for a non-admin role. Also JSON
  module imports, a JSONC comment after a trailing comma, and entry files like `index.TS`.
- The GitHub Action treats a `workflow_run` started by a pull request as a pull request (base branch's ignore file
  only).
- Hunt round 3 fixes (SECURITY-REVIEW H3-1 to H3-15, 29 Nov 2026). Check B: CHECKs dropped, renamed or widened by a
  later migration (domains too), FOR loops into scalar variables, enum swaps that add a value, BEFORE triggers that
  set the role column from user input, owner-rights views over owner-rights views, and `CREATE TABLE ... AS SELECT *`
  swaps. Check C: the usual pg, deno-postgres and postgres.js shapes, per-organisation roles taken as admin checks,
  role checks on tables no migration creates, the `role` attribute and `auth.admin.mfa` calls, and the secret key
  passed in request headers or to the standalone storage and auth-admin clients. Also: `config.json` wins over
  `config.toml`, the import map is picked the way the Supabase CLI picks it (deploy `--import-map`, config, next to
  the entry file, `supabase/functions/import_map.json`), and a map that sends an imported alias elsewhere is NOT
  CHECKED.
- New reading limits print a fix hint in the text output, for `rule-partial` and `function-body-unread` too.
- Hunt round 4 fixes (SECURITY-REVIEW H4-1 to H4-17, 29 Nov 2026). Check B: owner-rights functions that write a fixed
  privileged value (with or without arguments), the app_metadata claim written from SQL, guard errors swallowed by an
  exception handler, the legacy `request.jwt.claim.role` setting, admin checks on a role row that isn't the caller's,
  schema changes reached through another function call, and unqualified names resolved through the `[api]` schemas
  and `extra_search_path`. Check C: form and search-params fields, list elements, embedded-table filters without
  `!inner`, GraphQL and HTTP-library requests with the secret key, owner columns that reference `auth.users`, and
  bucket-level storage calls. Also: a secret-key write to a table no migration creates, any import map under
  `supabase/` a deploy file may pass, composite actions, deploy files in Windows-1252, and a linear-time deploy file
  reader.

### Changed
- The GitHub Action trusts the checked-out ignore file only on `push`, `schedule` and `workflow_dispatch` (H3-12).
  Every other event, `issue_comment`, `check_suite`, `check_run`, `repository_dispatch` and `release` included,
  counts as a pull request: only the base branch's ignore file applies, or none when the base can't be found.
- An import alias defined only in an import map the Supabase CLI doesn't pass (`supabase/functions/deno.json`, or a
  function folder's map when its entry file lives elsewhere) is now NOT CHECKED, where it used to resolve (H3-14).
- Since Hunt round 4: a JSON file under `supabase/` shaped like an import map (other than another function's own
  `deno.json`) is compared with the function's map, so a prod map next to a serve-only or other-function flag is NOT
  CHECKED (`import-map-ambiguous`) where it used to be CLEAR (H4-15). A file Rolelock would read but can't (a symlinked
  Makefile) is NOT CHECKED wherever it sits (H4-16).
- Check C ids change where a field changes: a form or search-params `.get("x")` value has field `x`, not `get`
  (H4-7), and list elements have their index or `.[]` (H4-8). Ignore lines for those findings have to be written
  again.
- Finding ids: Check B ids now include the write path and Check C ids the call's operation and target (H2-13,
  H2-14). Every B and C ignore line written before this stops matching once and has to be re-reviewed.

