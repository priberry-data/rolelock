# Rolelock rule contract

This is the API for the two rule authors. Check B lives in `src/core/rules/b-self-promotion.mjs`. Check C lives in
`src/core/rules/c-secret-request-id.mjs`. Each author edits only their own rule file and their own test file
(`test/rules/<rule>.test.mjs`, plus fixtures under `test/fixtures/<rule>/`). You never need to touch the engine,
the registry or the other rule.

Specs: `products/rolelock/PRD.md` §4.1 (B), §4.2 (C), §4.4 (verdicts), §5 (fix prompts). `ARCHITECTURE.md` A.3–A.6.
`THREAT-MODEL.md` SR-*.

## 1. The rule module

```js
export const id = "b-self-promotion";   // stable; hashed into every finding id. Never rename after release.
export const check = "b";               // "b" or "c"; the letter in "rolelock:b:<hash>"
export const ready = false;             // flip to true when the rule is built (see 1.1)
export const shapes = {                 // the MOST each shape may claim; the engine clamps to this
  "direct-update": { severity: "medium", confidence: "possible", title: "A signed-in user can change their own role" },
};
export function run(model, fns, config, ctx) {
  return [/* Candidate */];             // or { candidates: [...], cleared: [...], notChecked: [...] }
}
```

### 1.1 `ready`

While `ready !== true`, the engine does not call `run`. It adds a `check-not-built` entry to NOT CHECKED. So the
shipped stubs can never produce a false CLEAR. Set `ready = true` in the same change that makes the rule real.

### 1.2 When `run` is called

The engine calls `run` once per project per **model view**, B first over every view, then C over every view:

| view label | what it is |
|---|---|
| `migrations` | every file in `supabase/migrations/` the CLI applies, in CLI order: the byte order of the file name (changed 29 Nov 2026; it was numeric order of the prefix). If that differs from numeric order, the engine adds a `migration-order-ambiguous` NOT CHECKED entry, so a rule never has to guess. When the first applied file is an old `<14 digits>_init.sql` (before 20211209000000), which the CLI may skip, the engine adds `migration-init-skipped` (29 Nov 2026). Lovable's names until 30 July 2025 (`<14 digits>-<uuid>.sql`) count as applied, with an assumption that says so; the same shape with a typed name adds `migration-name-unclear` (28 Dec 2026) |
| `migrations (before <file>)` | only when a migration would fail live (duplicate object, missing relation). Postgres rolls that file back, so later files never ran |
| `migrations + seed.sql` | when `supabase/seed.sql` exists. If `[db.seed] sql_paths` or `[db.migrations] schema_paths` in the config name other files than the defaults, the engine adds `custom-sql-paths` (29 Nov 2026); those files are not modelled yet |
| `schemas` (and `schemas (before <file>)`) | declarative `supabase/schemas/*.sql` |

`ctx.view` tells you which one. Findings are unioned by id across views; `finding.seenIn` lists them. A rule can't
remove a finding another view produced. **Add, never clear** is the engine's job; just report what each view shows.

`run` must be synchronous, deterministic and side-effect free. It may throw: the engine catches it and the result
becomes NOT CHECKED (`rule-error`). Never let an exception message carry scanned text; the engine drops it anyway.

## 2. Candidate

```js
{
  shape: "direct-update",                  // key of `shapes`; unknown shapes are held at possible + medium
  severity: "medium",                      // low | medium | high | critical (clamped to the shape)
  confidence: "possible",                  // possible | likely | confirmed (clamped; possible caps severity at medium)
  idParts: { object: "public.profiles.role", field: "update", sink: 0 },  // or an array of strings
  where: "supabase/migrations/2024_x.sql:12",  // file:line of the code to fix
  title: "A signed-in user can change their own role",
  why: "The update policy lets users edit their own row, and nothing pins the role column.",
  fix: "Revoke update on the table and grant it back only on the columns users may edit.",
  prompt: ctx.prompts.fillPrompt(TEMPLATE, vars, ctx),   // see section 6
  column: { table: "public.profiles", column: "role" },  // B only: lets C find "C via B"
  writePath: { kind: "direct", where: "..." },           // B
  trustedBy: [{ kind: "policy", name: "admin all", where: "..." }],  // B: who trusts the column
  caller: { who: "anyone", why: "verify_jwt is off in supabase/config.toml" },  // C
  field: "userId",                                       // C: the request field
  assumptions: ["..."], gaps: ["..."],
  clearedBy: [{ kind: "trigger", name: "guard_role", where: "..." }],
  dependsOnDefaultGrants: true,           // with --no-default-grants the engine keeps it at possible + says so
}
```

The engine turns a candidate into a finding. It adds `id`, `check`, `rule`, `folder`, `seenIn` and `project`. It
copies plain data only (AST nodes and Maps are dropped) and strips control and bidi characters on output.

**Ids.** `findingId(check, ruleId, idParts)` = `rolelock:<check>:` + the first 16 hex characters of
`sha256(["rolelock/1", ruleId, object, field, sink])`. Use names, never line numbers, so edits above the code don't
change the id. For C, use the call ordinal `call.id` as `sink`. An id is what users put in `.launch-blockers-ignore`.
Put what makes the hole in the parts too (Hunt round 2, H2-13, H2-14): Check B's `field` names the write path and its
operations, and Check C's `sink` names the operation and target as well as the ordinal, so an ignore line written for
a harmless read or an insert-only path stops matching when the call or path changes. Since 30 Nov 2026 (verifier r2
v13/v14) the parts also carry how far the hole reaches: Check B's `sink` names the API roles that get in and, for
direct writes, each open policy marked own-row, any-row or partly pinned (owner-rights functions add whether the
value is an argument or fixed); Check C's `sink` adds the columns the call filters on and writes, and who can call
it. An ignore line written for a narrower hole stops matching when it widens.

**Clamping.** All shapes start at `possible` + `medium` (PRD §4.1, §9: no rule blocks at launch). Raising a shape
to `likely` needs the holdout bar (SR-38). `confirmed` only ever comes from replay, which is out of the MVP.

**`cleared`.** Return `{ candidates, cleared }` to list the guards, revokes and column pins that made a column or
sink clear. They are printed on CLEAR, NOTHING FOUND and FINDINGS so a person can check what the result depends on.

**`notChecked`.** A rule that has to follow something it can't read (dynamic SQL in an owner-rights function the
API can call, a value nested past the reading limit, a write through a view) returns
`{ cause: "function-body-unread", file, line, detail, name }` entries. The engine keeps only known causes
(`function-body-unread`, `edge-function-partial`, `privileged-write-value-unproven`; anything else becomes
`rule-partial`) and lists each once across model views. §9 decides where each one goes: a part Rolelock couldn't
read makes the verdict NOT CHECKED; a place it read but couldn't prove goes on the NOTHING FOUND review list. A rule
must never let such a part count as clear.

**The SQL ledger (30 Nov 2026).** `src/core/ledger.mjs` enumerates every privileged touch point in a model view,
syntactically: S1 a write to a privileged column (role, money, approval or status names, `raw_app_meta_data` on a
users table) or to NEW in a function or trigger; S2 a call edge into a function that has one (`PERFORM`,
`SELECT f()`, `SELECT ... INTO`, calls in expressions, policies, defaults, CHECKs, views and trigger `WHEN`); S3 a
trigger of any timing (BEFORE, AFTER, INSTEAD OF) whose function has one; S4 `ATTACH PARTITION`, `INHERIT`,
`NO INHERIT` and `OWNER TO` on a relation with a privileged column (or an unknown one). The engine sets
`model.ledger = { touches, fns, roots, truncated }`. A rule that owns touch kinds exports
`ledger = ["S1", "S2", "S3", "S4"]` and returns `dispositions`: a `Map<touchKey, { d, k, detail, file, line }>` with
`d` one of `finding`, `cleared` (`k` names the proof: `literal`, `caller-id`, `own-column`, `locked-table-subquery`,
`guarded`, `unreachable`, `followed` and so on) or `not-checked` (`k` is the cause). A touch point of an owned kind
with no disposition becomes NOT CHECKED `touch-not-dispositioned` with the kind as its detail. The ledger causes
are `privileged-write-value-unproven`, `call-edge-unfollowed`, `function-body-unread`, `unknown-effect` and
`touch-not-dispositioned`; any other not-checked `k` becomes `rule-partial`. Dispositions merge across views by key
(finding > not-checked > cleared). Unknown is never cleared: a value is cleared only by a proof.

`read.ledger` in the JSON result is `{ total, read, notChecked, missing, byDisposition, unread }`: `read` counts the
touch points with a finding or a proof, `byDisposition` counts labels such as `cleared:literal` or
`not-checked:call-edge-unfollowed`, and `unread` lists up to 100 `{ kind, file, line, cause, detail }`. Since round 11
the ledger is the coverage report, not a gate on the verdict: `touchPoints` (§9) is what the text, SARIF and verdict
use. With findings and unread parts, the headline is `NOT CHECKED (N findings to review, M parts unread)` and the
findings are listed first.

**The edge-function ledger (30 Nov 2026).** The same rule covers edge functions. `tsTouchPoints(fns)` in
`src/core/ledger.mjs` lists, once per project (every model view reads the same functions): T1 every database-shaped
call the flow read saw (`FA.touchSites`: `.from(t).<op>`, `.rpc`, `.auth.admin.<m>` or `.storage...` at any position
of a chain, an argument that spells a Supabase API path, or a secret-key client method called by value); T2 every
call recorded on a secret-key or unknown-key client (`fa.calls`); T3 every place the Supabase secret key or database
URL is handed to code Rolelock doesn't model (`FA.escapes`). Keys are `T1|<entry>|<i>`, `T2|<entry>|<call.id>` and
`T3|<entry>|<i>`. Check C exports `ledger = ["T1", "T2", "T3"]` and disposes of all three: T1 `cleared:followed` (a
record came from the call), `cleared:rls-client` (only public or user-token clients), `cleared:not-a-client`,
`cleared:api-path-without-key`, or `not-checked` with the reading limit at that call; T2 `finding`, `cleared:<proofs>`
(`caller-identity`, `literal`, `constant`, `computed`, `verified-event`, `proven-lookup`, `rls-lookup`, a tie such as
`owner-filter` or `caller-compare`...) or `not-checked:sink-value-unproven`; T3 always `not-checked:privileged-escape`.
A T disposition whose reading limit is already in the function's partial list carries `viaPartial: true`: the engine
counts it in `read.ledger` but lists it once, as `edge-function-partial` with the reason as detail (the partial
reasons `sink-value-unproven`, `db-call-shape-unfollowed` and `privileged-escape` have fix hints in `PARTIAL_HINT`).
Since the ledger follow-up (30 Nov 2026), a deploy step in a deploy file that runs a script or task file Rolelock
doesn't read (`bash scripts/deploy.sh`, `just deploy` with no justfile read) makes every function's imports partial
with the reason `deploy-script-unread`, because that script may pass `--import-map` to any map. `justfile`,
`Justfile`, `.justfile` and `Taskfile.yml`/`.yaml` are read as deploy files, like `package.json` and `Makefile`.

Flow helpers for T2 (`src/core/ts/flow.mjs`): `fa.classOf(value)` is `taint`, `clean`, `db` (a query result, decided
from the call that produced it: the value's `node` is that call's record node), `handled` (a parameter, `this` or a
context store) or `unknown`; `fa.dbParts(value)` lists the query results inside a value; `fa.handledParts(value)` and
`fa.deadParam(value)` tell a parameter of a helper nothing calls (dead code) from one a caller could fill. An object
whose keys can't all be named (`{ ...row }`, `{ [key]: v }`) keeps those values in `opaque`; a leaf from
`fa.valueLeaves` has `expanded: true` when its object's properties are leaves of their own.

## 3. The model (`src/core/sql/state.mjs`)

Every map keyed by repo text is a `Map`. Keys use a NUL separator, so names can never collide:

```js
import { tableKey, colKey, splitKey, displayKey, SEP } from "../sql/ast.mjs";
const t = model.tables.get(tableKey("public", "profiles"));
displayKey(t.key);            // "public.profiles"
```

| field | contents |
|---|---|
| `model.label` | the view label |
| `model.options.defaultGrants` | false under `--no-default-grants` |
| `model.schemas` | `Map<name, { name, exposure: 'exposed'\|'internal'\|'unknown', external, where }>` |
| `model.tables` | `Map<tableKey, Table>` (Supabase's `auth.users`, `storage.objects`, `storage.buckets` are pre-seeded with `external: true, columnsComplete: false`) |
| `model.views` | `Map<tableKey, View>` |
| `model.functions` | `Map<fnKey, Fn>`; `fnKey` is `schema.name(type,...)`, e.g. `public.set_role(uuid,text)` |
| `model.triggers` | `Map<tableKey + SEP + name, Trigger>` |
| `model.types` | enums and domains |
| `model.defaultPrivileges` | `Map<schema, { tables: Map<role, Map<priv, Prov>>, functions: Map<role, Prov> }>` |
| `model.wouldErrors` | `[{ file, line, code, object, conditional }]`, codes such as `relation-exists`, `policy-missing` |
| `model.unknownEffects`, `model.unparsed`, `model.meta`, `model.mixedScript` | read problems; the engine already turns these into NOT CHECKED |
| `model.derived` | the derived maps (section 4) |

**Table** `{ kind: 'table', schema, name, key, external, columns: Map<name, Column>, columnsComplete,
rls: { enabled, forced, where }, policies: Map<name, Policy>, grants, checks, owner, exposure, where }`

**Column** `{ name, type: { schema, name, array }, default, generated, identity, notNull, checks, references, where }`

**Policy** `{ name, table, command: 'all'|'select'|'insert'|'update'|'delete', roles: ['authenticated'] (['public']
when none), permissive (false = restrictive), using (AST|null), withCheck (AST|null), where }`

**Fn** `{ key, schema, name, args, inArgs, argTypes, returns, returnsTrigger, language, securityDefiner, searchPath,
bodyText, body: { language, read: 'full'|'partial'|'none', baseLine, sql, plpgsql, unparsed }, execute, where }`.
`body.plpgsql` is the PL/pgSQL summary: `statements`, `assigns` (`{ target: { record, field, variable }, value,
conditions, line }`), `raises` (`{ level, conditions, line }`), `returns`, `dynamic`, `exprs`, `loops`, `params`, `unparsed`. `line` values
are file lines (`lineno` is relative to the body).

**Trigger** `{ key, name, table, timing: 'before'|'after'|'instead', events: Set<'insert'|'update'|'delete'|'truncate'>,
columns (UPDATE OF), when, level: 'row'|'statement', function, enabled, constraint, where }`

**View** `{ kind: 'view', schema, name, key, query, securityInvoker, securityBarrier, checkOption, updatable,
base, columns, columnsComplete, grants, exposure, where }`

**Provenance** (`where`, grant entries): `{ file, line, seq, source: 'explicit'|'default'|'pg-default'|'supabase',
conditional, via }`. `conditional` is true for DDL inside an `IF` in a DO block. `source: 'default'` means it came
from Supabase's old default grants.

### 3.1 Helpers

```js
import { hasPrivilege, canExecute, findFunctions, resolveRelation, fnKey, TABLE_PRIVS, API_ROLES } from "../sql/state.mjs";

hasPrivilege(t, "authenticated", "update", "role");
// -> { granted: true, via: 'table'|'column', role: 'authenticated'|'public', where: Prov, source: 'explicit'|'default' }
// Grants to PUBLIC count for every role. A table-level REVOKE clears column grants.

canExecute(fn, "anon");   // -> { granted, role, where, source }. PUBLIC's default EXECUTE has source 'pg-default';
                          // Supabase's default privileges for anon/authenticated have source 'default'.
findFunctions(model, "public", "is_admin");      // every overload, [] if none
resolveRelation(model, { schema: null, name: "profiles" }, ["public"]);   // Table | View | null
```

AST helpers in `src/core/sql/ast.mjs`: `isCallerId(node)` (auth.uid(), `(select auth.uid())`, casts,
`auth.jwt()->>'sub'`), `checkValues(expr, column)` (the values a CHECK or WITH CHECK allows for a column, or null),
`literal(node)`, `walk(root, visit)` (iterative and bounded), `roleNames`, `strings`, `funcNameParts`, `typeName`.

## 4. Derived maps (`model.derived`, from `src/core/sql/derive.mjs`)

```js
const d = model.derived;
d.columnReaders.get(colKey(t.key, "role"));
// [{ kind: 'policy'|'function'|'view'|'trigger', ref, name, where, ... }]
d.authInputs.get(colKey(t.key, "is_admin"));
// readers that use the column to decide access: policies (directly or through the functions they call) and
// SECURITY DEFINER functions. { kind: 'policy', via: 'public.is_admin()' } marks the indirect case.
d.policyCalls.get(policyRef(t.key, "admin all"));   // ['public.is_admin()']
d.fnCalls.get("public.set_role(uuid,text)");        // ['public.is_admin()']
d.ownerTies.get(t.key);                             // Map<column, policies comparing it with auth.uid()>
d.fnEffects.get(fn.key);
// { reads, writes: [{ op, table, tableName, line, allColumns, columns: [{ column, fromArg, fromNewOld }] }],
//   calls, newOld, callerCompares, read, unparsed }
```

Example: does any SECURITY DEFINER function write `role` from an argument?

```js
for (const [key, eff] of model.derived.fnEffects) {
  const fn = model.functions.get(key);
  for (const w of eff.writes) {
    const hit = w.columns.find((c) => c.column === "role" && c.fromArg);
    if (fn.securityDefiner && hit && canExecute(fn, "authenticated").granted) { /* candidate */ }
  }
}
```

## 5. Edge functions (`fns`, from `src/core/ts/flow.mjs`)

`fns` is one `FunctionAnalysis` per `supabase/functions/<name>/` (folders starting with `_` are shared code).

| field | contents |
|---|---|
| `name`, `dir`, `entry`, `files` | the function and every local file it imports (inside `supabase/`, up to 3 levels) |
| `verifyJwt` | `{ value, source: 'default'\|<config file>\|'deploy-flag', overriddenBy }`. `value: true` still lets anyone with the public key call it |
| `handlers` | `[{ kind: 'deno'\|'std'\|'wrapper'\|'hono'\|'oak', node, where, authMode }]` |
| `clients` | `[{ id, kind: 'supabase-js'\|'postgres'\|'raw-fetch'\|'wrapper', privilege: 'secret'\|'unknown'\|'public'\|'user', keySource, userAuthHeader, where }]`. `keySource` is `{ kind: 'env', name }`, `literal-secret`, `literal-service-role-jwt`, `literal-public`, `wrapper` or `unknown`. The key itself is never stored |
| `calls` | every client call (section 5.1) |
| `identities` | `[{ kind: 'getUser'\|'getClaims'\|'wrapper-user', fromAuthHeader, argUnknown, ownToken (called with a token argument), client.authReadings (what each reading of its client's header found: header or other), failsClosed, guard, bindings: { names } }]` |
| `verifications` | `[{ kind: 'webhook'\|'jwt-verify', failsClosed, where }]` (Stripe `constructEvent(Async)`, svix `verify`, jose `jwtVerify`) |
| `touchesPrivileged` | any secret or unknown-privilege client |
| `partial` | reading limits that matter (privileged functions only). The engine already makes these NOT CHECKED. A rule that hits a limit in one function pushes it here (reason, file, line) instead of throwing; the engine reports entries added during the rules too |
| `readLimits` | every reading limit, even for public-key functions |

### 5.1 Call records

```js
{
  id: 3,                          // ordinal; use as idParts.sink
  op: "update",                   // select|insert|update|upsert|delete|rpc|auth.admin.<m>|storage.<m>|sql|fetch.rest|fetch.auth-admin|fetch.storage
  client: Client, where: "supabase/functions/pay/index.ts:8", file, line, node, env,
  table: { node, name: "profiles" },            // from(...)
  rpc: { name, nameNode, argsNode, keys: [{ key, node }] },
  filters: [{ method: "eq", column: "id", valueNode, args, node }],
  payload: { node, keys: [{ key: "plan", node }, { key: "*", spread: true }] },
  select: ["id", "role"], admin: { method, args, known }, storage: { bucket, method, args, known },
  sqlValues: [nodes],             // postgres tagged template or query() parameters
}
```

A call inside a local helper with parameters gets one record per call site. Then `env` maps the helper's parameters
to that site's arguments, so always pass the call when you ask about a value.

### 5.2 Asking about a value

```js
const fa = fns[0];
for (const call of fa.calls) {
  if (call.client?.privilege !== "secret") continue;
  for (const f of call.filters) {
    const taint = fa.taintOf(f.valueNode, call);
    // [{ kind: 'body'|'form'|'text'|'query'|'path'|'header'|'decoded-jwt'|'wrapper-body', field: 'userId', where }]
    const kinds = fa.valueKinds(f.valueNode, call);  // e.g. ['taint'], ['identity:id'], ['verifiedEvent'], ['lit'], ['param']
    const ids = fa.identityOf(f.valueNode, call);     // identities the value came from (check .failsClosed)
    const signed = fa.isVerifiedEventValue(f.valueNode, call);
    const guards = fa.guardsBefore(call.node);
    // [{ kind: 'if-exit'|'if-exit-else'|'try-exit'|'if-enclosing', test, negated, node, where }]
    const compared = guards.some((g) => g.test && fa.mentions(g.test, ["userId"]));
  }
}
```

`fa.where(node)` gives `path:line`. `fa.evaluate(node, call)` returns the raw abstract values if you need more.
`fa.usesProperty(name)` says whether any code in the function reads a property with that name other than to send it
back (inside `JSON.stringify`, `new Response`, `console.*`); a destructuring pattern that takes the key counts as a use.
Check B uses it to tell "reads the column to decide something" from "selects the row and returns it".

An edge function whose analysis throws (too deep, too big) is returned as a partly read stub (`partial` reason
`analysis-error`, no calls), so the other functions are still read and the verdict is NOT CHECKED.

## 6. Fix prompts (`ctx.prompts`, from `src/core/prompts.mjs`)

```js
const TEMPLATE = "In {{file}}, users can update {{column}} on {{table}}. Revoke update on the table, then grant it back only on the columns users may edit. Then run `{{rerun}}` from outside the project.";
prompt: ctx.prompts.fillPrompt(TEMPLATE, {
  file: ctx.prompts.phrase(ctx.prompts.safePath(where)),
  column: "role",                                   // plain values go through the name allowlist
  table: ctx.prompts.phrase(ctx.prompts.safeQualified(["public", "profiles"])),
}, ctx),
```

- Plain values must match `^[A-Za-z_][A-Za-z0-9_$]{0,62}$`. Anything else becomes "an unusual name".
- `phrase()` marks text **you** wrote, or a value already passed through `safePath` or `safeQualified`. Never wrap repo text in `phrase()` directly.
- `{{rerun}}` is filled with `npx rolelock@<version> <dir>`.
- A missing or unused placeholder throws, so the test catches it.
- No code, snippets or URLs, except the two docs links in `ALLOWED_URLS`.
- Every template must pass `lintPrompt()`. The rule tests check this.

## 7. Context

```js
ctx = {
  project,          // { root, base, migrations, notApplied, schemas, seed, functionsDir, functionNames, files }
  view,             // model view label (section 1.2)
  options: { defaultGrants },
  version, dir,     // for {{rerun}}
  prompts: { fillPrompt, phrase, safeName, safePath, safeQualified },
  bFindings,        // Map<'public.profiles.role', Finding[]>: Check B's findings (all views), for C
}
config = { verifyJwt: Map, noVerifyJwt, auth: { enableSignup, source }, api: { schemas, source }, sources, problems }
```

## 8. What the engine guarantees, so rules don't have to

- Any part Rolelock couldn't read makes the verdict NOT CHECKED: an unparsed statement or file, an unknown DO or
  EXECUTE effect, an unread function body, a privileged edge function past a reading limit, hidden or mixed-script
  text, caps, an unreadable config, a rule that throws or returns junk (§9 has the full table). Don't re-report these.
- A place a rule read but couldn't prove goes on the NOTHING FOUND review list, never on CLEAR.
- CLEAR needs zero findings, zero privileged touch points and a complete read.
- BLOCKED needs severity at or above `--fail-on` (default high) and likely or confirmed confidence.
- Output is stripped of control and bidi characters. Secret values never reach a finding: clients store
  `keySource`, never the key.
- Ignore lines in `.launch-blockers-ignore` match exact ids only, each with a written reason.
- Ids of a project other than the root `supabase/` include its folder (29 Nov 2026, SECURITY-REVIEW H1-14), so two
  projects in one repo never share an id. Their ignore lines written before that stop matching once; root-level ids
  are unchanged.
- Check B ids include the write path and Check C ids include the call's operation and target (29 Nov 2026,
  SECURITY-REVIEW H2-13, H2-14). Every B and C ignore line written before that stops matching once.
- Check B and C ids include the hole's reach (30 Nov 2026, SECURITY-REVIEW "Ledger re-check"): B's API roles and open
  policies (own-row, any-row, partly pinned), C's filter and write columns and caller. Every B and C ignore line
  written before that stops matching once (before the first public version).
- A folder under `supabase/functions` with no index file and no `entrypoint` is the engine's own NOT CHECKED cause,
  `function-folder-without-entry` (29 Nov 2026, H1-17), not a rule's.

## 9. Verdicts and the review list (decision 27, round 11, 30 Nov 2026)

Rolelock is a finder, not a certifier. Its quiet verdicts say what it found, never that an app has no hole.

| Verdict | When | Exit |
|---|---|---|
| **BLOCKED** | An unignored finding at or above `--fail-on` (default high) that is likely or confirmed | 1 |
| **NOT CHECKED** | Part of the project couldn't be read (table below), whatever else was found | 2 |
| **FINDINGS** | At least one unignored finding, none blocking, and everything was read | 0 |
| **NOTHING FOUND** | No finding, everything was read, and there is at least one privileged touch point: Rolelock found no hole in them and lists them as a review list ("we found no hole here; we can't prove there is none") | 0 |
| **CLEAR** | No finding, everything was read, and no privileged touch point: nothing privileged to check. A CLEAR therefore never rests on a guard (`clearedBy` is empty) | 0 |

Precedence: BLOCKED > NOT CHECKED > FINDINGS > NOTHING FOUND > CLEAR. With findings and unread parts the headline is
`NOT CHECKED (N findings to review, M parts unread)`.

**Touch points** are counted from the enumerators (`src/core/ledger.mjs`), never from the proofs: a touch point a check
cleared is still one. **A finding's place is always a touch point** (round 12): a check C finding is on its T2 row; a
check B finding is on the row at its file and line (an S1 write, an edge-function call), or else on a
`privileged-column` row with disposition `finding` (a policy that lets users write the column has no ledger row of its
own). So FINDINGS always has `touchPointCount` of at least 1. **Every row has a file and a line** (line > 0): a guard
with no place of its own is listed at the column's definition, else at its table's. `touchPointCount` counts them all; `touchPoints` lists up to 500, sorted by file and line, each
`{ kind, file, line, location, disposition, detail, cause?, reason?, more?, ledgerKind? }`:

| `kind` | Ledger | What |
|---|---|---|
| `privileged-write` | S1 | SQL that writes a privileged column (role, admin flag, plan, credits, approval, status-like names per `privileged.mjs`), a sign-up trigger's write included |
| `privileged-call` | S2 | a call to a function that does, transitively (from SQL, a policy, a default, a CHECK, a view or a trigger WHEN) |
| `privileged-trigger` | S3 | a trigger whose function does |
| `relation-change` | S4 | ATTACH PARTITION, INHERIT or OWNER TO on a table with such a column |
| `secret-key-call` | T2 | a call on a secret-key (or unknown-key) client in an edge function |
| `secret-key-handoff` | T3 | the secret key handed to code Rolelock doesn't model |
| `database-call` | T1 | a database-shaped call whose client Rolelock couldn't attribute (only when not cleared; a call on a public or user-token client, or plainly not a client, isn't privileged) |
| `secret-key-function` | | an edge function that holds a secret or unknown key and has no T2 or T3 row (listed at the line that makes the client) |
| `privileged-column` | | a privileged column check B evaluated: `finding` at the place of a check B finding that has no row of its own, or `cleared:<guard>` when a guard cleared it (a pin, a revoke, a column grant, RLS with no write policy): only a proof says users can't write it, so it is listed, never CLEAR |
| `review` | | a read-but-unproven place with no row of its own |

`disposition` is `finding`, `cleared:<proof>`, `unproven:<cause>` (read, couldn't prove: on the review list),
`unread:<cause>` (couldn't read: NOT CHECKED) or `not-decided` (no check that ran owns the kind; only with custom
rules). Rows merge by rank: finding > unread > unproven > cleared. A reading limit at a place that already has a
finding stays on that row as `cause`; any other limit at the same place goes to `more`.

**Couldn't read vs couldn't prove** (`src/core/readclass.mjs`, which this table mirrors). The test for each cause: if
there is a hole, is it at a file and line Rolelock lists? If yes, it is "couldn't prove" and goes on the review list.
If the hole could sit in code Rolelock never enumerated, it is "couldn't read" and the verdict is NOT CHECKED. An
unproven entry with no file stays NOT CHECKED. Any cause not named here is "couldn't read", so a new cause can only
move a verdict toward NOT CHECKED.

| Cause (detail) | Class | Why |
|---|---|---|
| `statement-unparsed`, `file-unparsed`, `edge-function-unparsed` | couldn't read | parse failure |
| `file-skipped`, `path-case-variant`, `function-folder-without-entry`, `no-project`, `folder-unreadable`, `psql-include`, `custom-sql-paths`, `config-unreadable` | couldn't read | a file that wasn't opened, or that may not be the one deployed |
| `migration-order-ambiguous`, `migration-init-skipped` | couldn't read | which SQL ran can't be known |
| `migration-name-unclear` | couldn't read | a migration has a dash after its 14-digit timestamp and a name someone typed: the CLI skips it, and whether it ran can't be known |
| `migrations-not-applied` | couldn't read | the migrations folder holds SQL, but no file has a name the CLI applies, so the database came from SQL Rolelock didn't read |
| `unknown-effect` (DO block, EXECUTE, `*-unknown-relation`, `migration-calls-schema-function`...) | couldn't read | an effect, or a relation the files never create, can't be read |
| `unknown-effect` (`owner-is-api-role`, `relation-change-on-privileged-table`) | couldn't prove | borderline: the statement and its table are read; Rolelock doesn't model what an API-role owner or an attached table can then do. The S4 row is listed |
| `function-body-unread` (`dynamic-sql`, `body-too-large`, `too-large`, `value-too-deep`, `relation-unresolved`, `loop-target-unreadable`, parser codes) | couldn't read | SQL text known only at run time, a budget or depth cut, or a relation that can't be resolved |
| `function-body-unread` (`trigger-sets-column`, `write-through-view`) | couldn't prove | the trigger or write is read; the value or the view's write-through isn't followed. The place is listed |
| `call-edge-unfollowed` (`overload`, `recursion`, `depth`, `budget`) | couldn't read | which function runs is ambiguous, or the walk was cut |
| `call-edge-unfollowed` (`arguments`, `variadic`) | couldn't prove | borderline: both sides are read; Rolelock can't bind the arguments. The call edge is listed |
| `user-writable-column` | couldn't prove | users can write a role, money or approval column and nothing in `supabase/` gates on it: a hole only if the app's own code trusts it, which Rolelock doesn't read. A role on a table with no person's id is a job title, and a status, limit or plan id on a table that isn't about people is ordinary data: neither is listed |
| `privileged-write-value-unproven` | couldn't prove | the write is read; its value isn't proven (the write, or for check B's policy-writable column its table, is listed). Also (round 12) a column users can write that an edge function reads from the caller's own row and uses, with no gate Rolelock reads: the policy that lets users write it is listed |
| `rule-partial` (`view-base-unresolved`, `columns-unknown`, `edge-write-table-unknown`, anything else) | couldn't read | a relation or its columns aren't in the files |
| `edge-function-partial` (`sink-value-unproven`, `privileged-escape`, `callback-value-not-followed`, `value-built-by-property-writes`, `this-value-not-followed`, `value-from-context-store`, `dynamic-property-on-client`, `db-call-shape-unfollowed`, `client-not-followed`, `client-stored-in-object`, `query-built-in-steps`, `secret-key-request-unclassified`, `storage-call-not-read`) | couldn't prove | the function was read; a value or call shape at a listed call isn't proven. `client-not-followed` is borderline: the client comes from code Rolelock doesn't model, but the database call itself is read and listed |
| `edge-function-partial` (`analysis-budget`, `analysis-depth`, `file-too-complex`, `import-*`, `alias-unresolved`, `absolute-import`, `workspace-package-unresolved`, `entrypoint-*`, `no-entry-file`, `deploy-script-unread`, `json-module-unparsed`, `dynamic-import`, `runtime-code`, `remote-helper-client`, `client-passed-to-library`, `client-from-unread-code`, `postgres-call-not-read`, `token-checked-by-unmodelled-call`, `handler-unrecognised`, `check-c-error`, `analysis-error`) | couldn't read | a budget or depth cut, an import or import map that can't be resolved, or code outside the project (a remote library holding the client, a remote verifier, SQL a driver runs out of sight) |
| `touch-not-dispositioned`, `check-not-built`, `rule-error`, `rule-bad-candidate`, `internal-error`, `parser-unavailable`, `caps` | couldn't read | no check decided the place, or the read stopped |
| `hidden-text`, `mixed-script` | couldn't read | borderline: the file parsed, but what a person or agent reads may differ from what runs |

**Outputs.** The JSON result carries `touchPointCount` and `touchPoints`. SARIF carries each touch point that isn't a
finding as a `note` result under the rule `rolelock/review/touch-point`, and `touchPointCount` in the run
properties; `executionSuccessful` is false only for NOT CHECKED. The text output prints "Nothing found in N places
that could have a hole" with each place, what Rolelock found there, and a fix hint for the unproven ones.

## 10. Testing a rule

```js
import { scanObj, analyze, fakeJwt } from "../helpers.mjs";
import * as rule from "../../src/core/rules/b-self-promotion.mjs";

const r = await scanObj({ "supabase/migrations/1_init.sql": SQL }, { rules: [{ ...rule, ready: true }] });
assert.equal(r.findings[0].shape, "direct-update");

const fa = analyze({ "supabase/functions/pay/index.ts": CODE }, "pay");   // one FunctionAnalysis
```

Use fake data only: `example.invalid` emails, and keys that don't match real formats. Build any JWT-shaped string at
test time with `fakeJwt({ role: "service_role" })`. Run `npm test`, or `npm run coverage` for coverage.
