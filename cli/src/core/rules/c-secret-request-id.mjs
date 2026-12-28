// Check C: an edge function uses the secret key with an id taken from the request, not tied to the caller.
// PRD §4.2, §5; ARCHITECTURE A.5/A.6; THREAT-MODEL T-VER-T5, T-VER-T6, T-VER-T11. OWNER: the Check C engineer.
//
// CONTRACT (full version with examples: docs/CONTRACT.md)
//   export const id      'c-secret-request-id'
//   export const check   'c'
//   export const ready   true: the check is built
//   export const shapes  { [shapeId]: { severity, confidence, title } }   the most a shape may claim (clamped)
//   export const ledger  ['T1', 'T2', 'T3']: the edge-function touch points this rule disposes of (core/ledger.mjs)
//   export function run(model, fns, config, ctx) -> { candidates, cleared, dispositions }
//
// How it reads one edge function (all facts come from src/core/ts/flow.mjs; this file decides what is a finding):
//   1. Privileged calls: every call on a client whose privilege is 'secret' (normal shapes) or 'unknown'
//      (shape unknown-privilege, low). Public-key and user-token clients are skipped: RLS applies to them.
//   2. Sinks on that call: every filter argument, .or/.filter text, the table name, the rpc name and arguments,
//      owner fields and spreads in insert/upsert payloads (owner fields in update payloads), auth.admin ids and
//      app_metadata, storage buckets and paths, direct SQL values, and URL and body of a raw API request.
//   3. Request values (taint) at each sink, one source at a time. A value from a webhook event whose
//      verification doesn't fail closed counts as a request value too.
//   4. Ties, PER VALUE (PRD §4.2 step 4). A source is cleared only by:
//        - .eq(<col>, <caller id>) in the same select/update/delete chain (filters only, never .or/.filter);
//        - an early exit when that same value differs from the caller's id (strict !== / ===);
//        - an ownership lookup by that same value, filtered by the caller or compared with the caller, that exits first;
//        - a storage path that starts with the caller's id folder, or SQL whose WHERE ties a column to the caller;
//        - an insert spread followed by an explicit owner field set to the caller's id;
//      and for the whole call, by an exit-first:
//        - role check on the caller's own row (only if Check B has no finding on that column; else "C via B");
//        - shared secret compared with a non-public environment secret (strict equality only);
//        - service_role claim on a verified token; withSupabase auth 'secret';
//        - HMAC signature compared in constant time (clears body values only).
//      The caller's id counts only from the Authorization header, failing closed, before the call.
//   5. Who can call it: verify_jwt (config or --no-verify-jwt in deploy scripts), the withSupabase auth mode and a
//      user check that comes first. auth.enable_signup is never read (PRD §4.2 step 5).
//   6. The ledger (ROOT-CAUSE 3.2-3.3, 30 Nov 2026): CLEAR needs a full ledger; unknown is never safe. Every value
//      at an id or owner filter, an auth.admin user id, a storage path, an rpc argument, an owner field or a direct
//      SQL value of a secret-key call (T2) is cleared only by positive proof: the caller's identity, a literal or
//      constant, a pure computation over proven values (crypto.randomUUID(), new Date()), a webhook event whose check
//      fails closed, or a query result whose own lookup is proven (or made with the caller's token, so RLS applies).
//      A query result picked by an untied request value carries that request value (a finding); a value Rolelock
//      can't prove is NOT CHECKED (sink-value-unproven) unless a check on the caller clears the call or the same
//      expression is compared strictly with the caller's id first. Database-shaped calls (T1) and the secret key
//      handed to code Rolelock doesn't model (T3) are disposed of from the flow read's own sites.
// A reading limit the rule's own questions hit, or an error inside one function, is added to that function's
// partial list; the engine reports it after the rules run (NOT CHECKED) and keeps the other functions' findings.
import { exits } from "../ts/flow.mjs";
import { displayKey, tableKey } from "../sql/ast.mjs";
import { t1Key, t2Key, t3Key, isPrivateCall } from "../ledger.mjs";

export const id = "c-secret-request-id";
export const check = "c";
export const ready = true;
export const ledger = Object.freeze(["T1", "T2", "T3"]);
export const shapes = Object.freeze({
  "no-user": { severity: "medium", confidence: "possible", title: "Anyone with your public key can act on any user's data through an edge function" },
  "signed-in-untied": { severity: "medium", confidence: "possible", title: "Any signed-in user can act on other users' data through an edge function" },
  "auth-admin": { severity: "medium", confidence: "possible", title: "Callers can change or delete other users' accounts through an edge function" },
  "c-via-b": { severity: "medium", confidence: "possible", title: "C via B: any signed-in user can raise their own role, then act through an edge function" },
  "unknown-privilege": { severity: "low", confidence: "possible", title: "Possible secret-key use in an edge function" },
});

// ---------- fix prompts (PRD §5) ----------
const PROMPT_C = "The edge function {{name}} ({{file}}) uses the secret key, which skips every database rule, and acts on {{field}} without checking it belongs to the caller. {{who}} can therefore read or change other users' data. First find out who calls it. If a payment provider does, verify its signature on the raw body. If a scheduled job, a database webhook or your own server does, compare a secret header with a secret only the server knows, and make sure the caller sends it before the check goes live. In those cases stop there, leave verify_jwt as it is and don't ask for a signed-in user: there is none, and every call would be refused. If your users call it, get the caller with `supabase.auth.getUser()` using the request's Authorization header, and return 401 if that fails (or use `withSupabase` with `auth: 'user'`). Then use the caller's id instead of that value, or filter the same query with `.eq('{{owner}}', user.id)`, or return 403 when they differ. Better still, do the database work with a client made from the caller's token so RLS applies, and keep the secret key only for steps that truly need it. Keep verify_jwt on for a function your users call (https://supabase.com/docs/guides/functions/auth). Never print the secret key, and don't change the live project. Then run `{{rerun}}` again from outside the project and show me the result.";
const PROMPT_VIA_B = "The edge function {{name}} ({{file}}) checks the caller's role from {{column}}, but users can set that column themselves (see the matching B finding). Fix the B finding first, and check who has the role now, because anyone could have set their own. This finding clears once the role can't be self-set. Don't change the live project. Then run `{{rerun}}` again from outside the project and show me the result.";
const PROMPT_ADMIN = "The edge function {{name}} ({{file}}) calls {{method}} with {{field}}. {{who}} can change or delete other people's accounts. Only allow this after checking the caller is an admin (read from a table users can't write) or that the id is the caller's own, and never copy app_metadata from the request. Never print the secret key, and don't change the live project. Then run `{{rerun}}` again from outside the project and show me the result.";
const PROMPT_UNKNOWN = "The edge function {{name}} ({{file}}) builds a database client from {{key}}, which Rolelock doesn't recognise, and acts on {{field}} without checking it belongs to the caller. Find out which key that is, without printing it. If it is the secret key, fix it. First find out who calls it. If a payment provider does, verify its signature on the raw body. If a scheduled job, a database webhook or your own server does, compare a secret header with a secret only the server knows, and make sure the caller sends it before the check goes live. In those cases stop there, leave verify_jwt as it is and don't ask for a signed-in user: there is none, and every call would be refused. If your users call it, get the caller with `supabase.auth.getUser()` using the request's Authorization header, return 401 if that fails, and use the caller's id instead of that value or return 403 when they differ. Don't change the live project. Then run `{{rerun}}` again from outside the project and show me the result.";

const WHO = Object.freeze({
  anyone: "Anyone on the internet",
  "public-key": "Anyone with your app's public key (every visitor has it)",
  "signed-in": "Any signed-in user",
});
const SIGNUP_NOTE = "The sign-up setting is not visible in files, so this means anyone who can sign up.";

// ---------- vocabularies (fixed text, matched against short names only: no regex runs on long repo text) ----------
const TRUST_KINDS = new Set(["identity:id", "identity:sub", "identity:email"]);
const OWNER_NAMES = new Set(["userid", "ownerid", "owner", "createdby", "authorid", "author", "profileid", "accountid", "memberid", "uid", "customerid", "tenantid", "orgid", "organizationid", "teamid", "workspaceid", "companyid", "sub"]);
const ROLE_VALUE = /^(super_?)?(admin|administrator|owner|staff|moderator|manager|service_role|internal|operator|root|superuser|support)s?$/i;
const ROLE_FLAG = /^(is_?)?(admin|staff|superuser|super_?admin|moderator|owner)$/i;
const ROLE_RPC = /admin|role|staff|permission|moderator|owner/i;
// A table whose rows list privileged users: a row for the caller is itself the role (super_users, admins, staff).
const ROLE_TABLE = /^(super_?users?|superusers?|admins?|administrators?|admin_users?|staff|staff_members?|moderators?)$/i;
const ROLE_COLUMN = /^(role|roles|user_role|app_role|role_name|user_type|account_type|member_role)$/i;
const CONSTANT_TIME = new Set(["timingSafeEqual", "constantTimeEqual", "constantTimeCompare", "safeCompare", "secureCompare", "timingSafeCompare", "timingSafeEq"]);
const BODY_KINDS = new Set(["body", "text", "form", "wrapper-body"]);
const CHAIN_TIE_OPS = new Set(["select", "update", "delete"]);
const PUBLIC_ENV = ["ANON", "PUBLISHABLE"];
const SECRET_LIKE_ENV = ["SECRET", "KEY", "TOKEN", "PASSWORD", "SIGNING", "CRON", "WEBHOOK", "SERVICE_ROLE"];
const isPublicEnv = (n) => PUBLIC_ENV.some((p) => String(n).toUpperCase().includes(p));
const isSecretLikeEnv = (n) => {
  const up = String(n).toUpperCase();
  return !isPublicEnv(up) && !up.endsWith("_URL") && SECRET_LIKE_ENV.some((p) => up.includes(p));
};
const STORAGE_PATH_ARGS = Object.freeze({ move: [0, 1], copy: [0, 1] });
const MAX_NAME = 80;

export function run(model, fns, config, ctx) {
  const candidates = [];
  const cleared = [];
  const bFindings = ctx?.bFindings instanceof Map ? ctx.bFindings : new Map();
  // Tables any edge function writes with the secret (or an unknown) key: such a table is never "closed".
  // If any function's calls can't be listed, no table counts as closed (null).
  let edgeWrites = new Set();
  try {
    for (const f of fns ?? []) for (const c of f?.calls ?? []) if ((c.client?.privilege === "secret" || c.client?.privilege === "unknown") && ["insert", "upsert", "update"].includes(c.op) && typeof c.table?.name === "string") edgeWrites.add(c.table.name);
  } catch {
    edgeWrites = null;
  }
  const dispositions = new Map();
  for (const fa of fns ?? []) {
    if (!fa) continue;
    // One function that can't be read fully must not hide the findings of the others. The rule's own questions
    // spend the same analysis budget; a limit hit now is added to fa.partial, which the engine reads again after
    // the rules run, so the verdict is NOT CHECKED (never CLEAR). Findings already found in this function are kept:
    // a partial read can add findings, never clear them.
    try {
      siteDispositions(fa, dispositions);
      if (fa.touchesPrivileged) readFunction(fa, model, ctx, bFindings, candidates, cleared, edgeWrites, dispositions);
    } catch {
      // The message is dropped: it could quote scanned text.
      if (Array.isArray(fa.partial)) fa.partial.push({ reason: "check-c-error", file: fa.entry ?? null, line: 0 });
      else throw new Error("check C could not read a function");
      // Touch points left without a disposition are NOT CHECKED (touch-not-dispositioned) by the engine.
    }
  }
  // One line per clearing object (kind, place), not one per value it cleared.
  const seen = new Set();
  const uniqueCleared = cleared.filter((c) => {
    const k = `${c.kind}|${c.name}|${c.where}|${c.note ?? ""}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  return { candidates, cleared: uniqueCleared, dispositions };
}

// T1 and T3 (ROOT-CAUSE 3.3, 30 Nov 2026), for every function whether or not it touches the secret key: a
// database-shaped call is read when the flow read made a record from it (its values are then T2's question when the
// client is privileged), or when every root of it is plainly not a client. Otherwise its own reading limit stands.
// The secret key handed to code Rolelock doesn't model is never read. viaPartial: the reading limit is already in
// fa.partial, so the engine lists it once (edge-function-partial), not twice.
function siteDispositions(fa, dispositions) {
  const limitsAt = (s) => (fa.partial ?? []).filter((p) => p.file === s.file && p.line === s.line).map((p) => p.reason);
  (fa.touchSites ?? []).forEach((s, i) => {
    const recs = [...new Set([...(s.records ?? []).map((id) => fa.calls[id]), ...(fa.calls ?? []).filter((c) => c.node === s.node)])].filter(Boolean);
    let d;
    if (recs.some(isPrivateCall)) d = { d: "cleared", k: "followed" };
    else if (recs.length) d = { d: "cleared", k: "rls-client" };
    else {
      const own = (s.limits ?? []).filter((r) => (fa.partial ?? []).some((p) => p.reason === r));
      const at = own.length ? own : limitsAt(s);
      if (at.length) d = { d: "not-checked", k: at[0], viaPartial: true, file: s.file, line: s.line };
      else if (s.notClient) d = { d: "cleared", k: "not-a-client" };
      else if (s.noKey) d = { d: "cleared", k: "api-path-without-key" };
      // The client comes from code Rolelock couldn't read (an import it couldn't resolve, a remote library): that
      // reading limit is already listed for the function.
      else if (s.rootLimit && (fa.partial ?? []).length) d = { d: "not-checked", k: "client-from-unread-code", viaPartial: true, file: s.file, line: s.line };
      // Anything else is left without a disposition: the engine reports it (touch-not-dispositioned).
    }
    if (d) dispositions.set(t1Key(fa, i), d);
  });
  (fa.escapes ?? []).forEach((e, i) => dispositions.set(t3Key(fa, i), { d: "not-checked", k: "privileged-escape", viaPartial: true, file: e.file, line: e.line }));
}

// ---------- one edge function ----------
function readFunction(fa, model, ctx, bFindings, candidates, cleared, edgeWrites, dispositions = new Map()) {
  const byKey = new Map();
  const handlerNodes = new Map(fa.handlers.map((h) => [h.node, h]));
  const known = ctx?.knownRelations instanceof Set ? ctx.knownRelations : null;
  const R = { fa, model, bFindings, edgeWrites, handlerNodes, known, memo: new Map(), visiting: new Set() };
  for (const call of fa.calls) {
    if (!isPrivateCall(call)) continue;
    const ctxOf = contextOf(R, call);
    const { pos, access, facts, callerChecks } = ctxOf;
    if (access.clear) {
      cleared.push(access.clear);
      dispositions.set(t2Key(fa, call), { d: "cleared", k: access.clear.kind ?? "caller-access" });
      continue;
    }
    let found = false;
    let unproven = null;
    const proofs = new Set();
    for (const sink of sinksOf(fa, call, model)) {
      const prov = inScope(fa, call, model, sink) ? provenance(R, sink, call, 0) : { unknown: false, proofs: [], derived: [] };
      for (const p of prov.proofs) proofs.add(p);
      for (const src of [...sourcesAt(fa, sink, call), ...prov.derived]) {
        const tie = tieFor(fa, call, pos, facts, sink, src, callerChecks, model) ?? (src.derived ? sameValueCompare(fa, call, pos, facts, sink) : null);
        if (tie) {
          cleared.push({ kind: tie.kind, name: fa.name, where: tie.where ?? call.where, ...(tie.note ? { note: tie.note } : {}) });
          proofs.add(tie.kind);
          continue;
        }
        found = true;
        const key = `${call.id}|${src.kind}|${src.field ?? ""}`;
        if (byKey.has(key)) continue;
        const cand = buildCandidate(fa, call, pos, access, callerChecks, sink, src, model, ctx);
        byKey.set(key, cand);
        candidates.push(cand);
      }
      if (prov.unknown && !unproven) {
        const clear = callerChecks.clear ?? sameValueCompare(fa, call, pos, facts, sink) ?? (sink.role === "payload-spread" && call.op === "insert" && spreadOverridden(fa, call, pos) ? { kind: "owner-set-to-caller", where: call.where, note: "other columns in this row still come from a value Rolelock can't prove" } : null);
        if (clear) {
          cleared.push({ kind: clear.kind, name: fa.name, where: clear.where ?? call.where, ...(clear.note ? { note: clear.note } : {}) });
          proofs.add(clear.kind);
        } else unproven = sink;
      }
    }
    let d;
    // A finding is shown; the unproven value of the same call isn't listed again (finding > not-checked).
    if (found) d = { d: "finding" };
    else if (unproven) {
      const line = unproven.node?.loc?.start.line ?? call.line;
      // A reading limit the flow read already listed at that value is the disposition; it isn't listed twice.
      const own = fa.partial.find((p) => p.file === call.file && p.line === line);
      if (!own) fa.partial.push({ reason: "sink-value-unproven", file: call.file, line });
      d = { d: "not-checked", k: own?.reason ?? "sink-value-unproven", viaPartial: true, file: call.file, line, detail: unproven.role };
    } else d = { d: "cleared", k: [...proofs].sort().slice(0, 4).join("+") || "no-request-value" };
    dispositions.set(t2Key(fa, call), d);
  }
}

// The per-call facts every question about a call needs, read once (a query result's producer is asked again).
function contextOf(R, call) {
  const k = `ctx|${call.id}`;
  if (R.memo.has(k)) return R.memo.get(k);
  const { fa } = R;
  const pos = positionOf(fa, call, R.handlerNodes);
  const access = callerAccess(fa, pos);
  const facts = access.clear ? null : factsOf(fa, pos.dominators);
  const callerChecks = access.clear ? null : callerLevel(fa, call, pos, facts, R.model, R.bFindings, R.edgeWrites);
  const out = { pos, access, facts, callerChecks };
  R.memo.set(k, out);
  return out;
}

// ---------- T2: positive proof for the values at a secret-key call (ROOT-CAUSE 3.2, 30 Nov 2026) ----------
// Which sinks need proof: every filter value (an id or owner column, and also email, slug, token or status: a filter
// picks the rows the call reads or changes, the same scope request values have in step 3), .or/.filter text, owner
// fields, a payload spread whose keys can't be named, auth.admin user ids, storage paths, rpc arguments, direct SQL
// values and the URL of a raw API request. The table, bucket and rpc names are request values only through taint.
const T2_ROLES = new Set(["filter", "or-filter", "payload-owner", "payload-spread", "admin-id", "storage-path", "rpc-arg", "sql", "fetch-url"]);
const inScope = (fa, call, model, sink) => T2_ROLES.has(sink.role);

// The proof for one sink: { unknown, proofs: [kind...], derived: [request sources carried by a query result] }.
// Request values themselves (class "taint") are step 3's question and are skipped here.
const MAX_PRODUCER_DEPTH = 3;
function provenance(R, sink, call, depth) {
  const { fa } = R;
  const out = { unknown: false, proofs: [], derived: [] };
  let vals = fa.evaluate(sink.node, { env: sink.env ?? null });
  if (!vals.length) out.unknown = true;
  // A payload spread: only the part whose keys can't be named needs proof (named non-owner columns aren't sinks).
  if (sink.role === "payload-spread" || sink.spread) vals = vals.flatMap((v) => (v.k === "obj" ? v.opaque ?? [] : [v]));
  for (const v of vals) {
    // An object literal read leaf by leaf: each property is a sink of its own.
    if (sink.expanded && v.k === "obj" && !v.spreadTaint && v.props.size && !v.opaque?.length) continue;
    const c = fa.classOf(v);
    if (c === "taint") continue;
    // The sign-in header itself used as somebody's id: the caller typed it, and nothing here checked it (25 Dec 2026).
    // A header matched against a key or token column is a secret lookup and stays proven.
    if (v.k === "authHeader" && (sink.role === "payload-owner" || sink.role === "admin-id" || (sink.role === "filter" && /(^|_)(id|uid|uuid|email|phone|username)$/i.test(String(sink.column ?? ""))))) {
      out.unknown = true;
      continue;
    }
    if (c === "clean") out.proofs.push(proofKind(v));
    // A parameter, `this` or a context store is proven only as a parameter of a helper nothing calls or passes
    // around (dead code). Anything else (a callback by name, rows.map(pick), `this.#id`) is unproven; when the flow
    // read already listed it (callback-value-not-followed, this-value-not-followed) that limit is the disposition.
    else if (c === "handled") {
      const parts = fa.handledParts(v);
      if (parts.length && parts.every((x) => fa.deadParam(x))) out.proofs.push("unused-helper");
      else out.unknown = true;
    }
    else if (c === "db") {
      const parts = fa.dbParts(v);
      for (const d of parts) {
        const p = producer(R, d, depth);
        if (p.unknown) out.unknown = true;
        out.proofs.push(...p.proofs);
        out.derived.push(...p.derived);
      }
      // (30 Nov 2026) A row used inside a loop pass (or array callback) over its own result that a test on a request
      // value picks (if (u.tag === tag) ... u.owner) is chosen by that value, as a select filtered by it would be.
      const nodes = new Set(parts.map((d) => d.node).filter(Boolean));
      if (typeof fa.loopPickSources === "function") for (const src of fa.loopPickSources(sink.node, sink.env ?? null, nodes)) out.derived.push({ ...src, pick: `pass@${fa.where(sink.node)}${src.pick ? `/${src.pick}` : ""}`, derived: true });
    } else out.unknown = true;
  }
  return out;
}
const proofKind = (v) => (v.k === "lit" || v.k === "str" || v.k === "array" || v.k === "obj" ? "literal" : v.k === "env" ? "constant" : v.k === "userField" || v.k === "user" || v.k === "authHeader" ? "caller-identity" : v.k === "verifiedEvent" ? "verified-event" : v.k === "clean" || v.k === "pureFn" || v.k === "pureNs" || v.k === "pureCtor" ? "computed" : "code");

// A query result: proven when the lookup that produced it is proven. A lookup made with the caller's token is
// RLS's question (the SQL checks); a secret-key lookup picked by an untied request value hands that request value on.
function producer(R, d, depth) {
  const { fa } = R;
  const key = `prod|${depth}|${d.node ? fa.where(d.node) : "?"}|${d.node?.loc?.start.column ?? ""}|${d.col ?? "*"}`;
  if (R.memo.has(key)) return R.memo.get(key);
  const out = { unknown: false, proofs: [], derived: [] };
  R.memo.set(key, out);
  const recs = d.node ? fa.calls.filter((c) => c.node === d.node) : [];
  if (!recs.length || depth >= MAX_PRODUCER_DEPTH) {
    out.unknown = true;
    return out;
  }
  for (const P of recs) {
    // A lookup fed by its own earlier result (keyset pagination: .gt("id", cursor) with cursor = data.at(-1).id) adds
    // nothing new on re-entry: the first visit decides it.
    if (R.visiting.has(P.id)) {
      out.proofs.push("same-lookup");
      continue;
    }
    const privilege = P.client?.privilege;
    if (privilege === "user") {
      out.proofs.push("rls-lookup");
      continue;
    }
    const pc = isPrivateCall(P) ? contextOf(R, P) : null;
    if (pc?.access.clear) {
      out.proofs.push("lookup:" + (pc.access.clear.kind ?? "caller-access"));
      continue;
    }
    let any = false;
    R.visiting.add(P.id);
    const own = sinksOf(fa, P, R.model);
    const ownNodes = new Set(own.map((s) => s.node));
    for (const sink of [...own, ...returnedPayload(fa, P, d.col, R.model).filter((s) => !ownNodes.has(s.node))]) {
      if (sink.role === "table" || sink.role === "storage-bucket" || sink.role === "rpc-name") continue;
      any = true;
      for (const src of sourcesAt(fa, sink, P)) {
        if (pc && tieFor(fa, P, pc.pos, pc.facts, sink, src, pc.callerChecks, R.model)) continue;
        out.derived.push({ ...src, pick: `row@${P.where}${src.pick ? `/${src.pick}` : ""}`, derived: true });
      }
      const inner = provenance(R, sink, P, depth + 1);
      if (inner.unknown && !(pc?.callerChecks?.clear)) out.unknown = true;
      out.derived.push(...inner.derived);
    }
    // (30 Nov 2026, BUG-1 residual) A write to a table no scanned file creates: a BEFORE trigger or a generated column
    // Rolelock can't see may fill the returned column from any payload column. Every other payload column that holds
    // a request value or a value Rolelock can't prove makes the result unknown (NOT CHECKED), never a finding.
    if (RETURNING_OPS.has(P.op) && P.payload?.node && !tableKnown(R, fa, P) && !(pc?.callerChecks?.clear)) {
      const named = new Set(returnedPayload(fa, P, d.col, R.model).map((s) => s.node));
      for (const sink of returnedPayload(fa, P, undefined, R.model, true)) {
        if (named.has(sink.node) || ownNodes.has(sink.node) || out.unknown) continue;
        if (sourcesAt(fa, sink, P).length) out.unknown = true;
        else {
          const inner = provenance(R, sink, P, depth + 1);
          if (inner.unknown || inner.derived.length) out.unknown = true;
        }
      }
    }
    R.visiting.delete(P.id);
    out.proofs.push(any ? "proven-lookup" : "lookup-by-constant");
  }
  return out;
}

// (30 Nov 2026, BUG-1) What a write's result hands back: insert({ id: body.id }).select("id") returns body.id, not an
// id the server made, because the insert succeeds for any id the table doesn't hold yet. A returned column carries the
// payload's value when the payload names it, or when the payload spreads an object whose keys can't be named. A
// column the payload doesn't name is the server's (its default or NULL); an upsert's conflict key and an update's
// filters are sinks of their own already. col: the column the result is read at (row.id), or undefined for every
// column. A select list Rolelock can't read word by word (none, "*", an alias, an embedded resource) returns every
// column. The sinks only feed provenance and request-value sources; they add proofs or findings, never a clearing.
const RETURNING_OPS = new Set(["insert", "upsert", "update"]);
// (30 Nov 2026, review) A column the payload doesn't name is the server's only when the server fills it without
// reading the payload: a BEFORE (or INSTEAD OF) row trigger on the written table for this write, or a generated column
// on it, may derive any returned column from any payload column (new.user_id := (select id ... where email =
// new.email)), so then every payload column counts, whatever column the result is read at.
function serverDerives(fa, P, model) {
  const name = P.table?.name;
  const key = typeof name === "string" ? tableKey(schemaOf(fa, P), name) : null;
  if (!key || !model?.tables) return false;
  // (round 10) A write through a view lands in its base tables, whose BEFORE triggers and generated columns (or the
  // view's own rules) Rolelock does not follow from here: every payload column counts.
  // An automatically updatable view is followed to its base (a view's own INSTEAD OF triggers count as well); a view
  // whose base can't be named counts as deriving.
  const keys = new Set([key]);
  let cur = key;
  for (let i = 0; i < 8 && !model.tables.has(cur) && model.views?.has?.(cur); i++) {
    const v = model.views.get(cur);
    if (!v.updatable || !v.base) return true;
    cur = v.base;
    keys.add(cur);
  }
  // (round 10) A row written to a partitioned (or inherited-from) table can land in a child, and the child's own
  // BEFORE row triggers and generated columns fill it: the children are read too.
  for (let grew = true, i = 0; grew && i < 16; i++) {
    grew = false;
    for (const [k, t] of model.tables) if (!keys.has(k) && (t.parentKeys ?? []).some((pk) => keys.has(pk))) keys.add(k), (grew = true);
  }
  for (const k of keys) if ([...(model.tables.get(k)?.columns?.values?.() ?? [])].some((c) => c.generated)) return true;
  const evs = P.op === "upsert" ? ["insert", "update"] : [P.op];
  for (const tr of model.triggers?.values?.() ?? []) {
    if (!keys.has(tr.table) || tr.enabled === false || tr.level !== "row" || tr.timing === "after") continue;
    if (evs.some((e) => tr.events?.has?.(e))) return true;
  }
  return false;
}
// Does a scanned file create the table (or view) this call writes? Any model view counts (ctx.knownRelations); a
// table name Rolelock can't read is not known.
function tableKnown(R, fa, P) {
  const name = P.table?.name;
  if (typeof name !== "string") return false;
  const key = tableKey(schemaOf(fa, P), name);
  return !!(R.known?.has(key) || R.model?.tables?.has?.(key) || R.model?.views?.has?.(key));
}
// assumeDerived: read every payload column as if the server derived the returned ones from it (a table no scanned
// file creates, whose triggers and generated columns can't be seen).
function returnedPayload(fa, P, col, model = null, assumeDerived = false) {
  if (!RETURNING_OPS.has(P.op) || !P.payload?.node) return [];
  if (assumeDerived || serverDerives(fa, P, model)) col = undefined;
  const text = typeof P.selectText === "string" ? P.selectText : null;
  // The result's property names are the column names only for no select list, "*" or plain names (letters, digits,
  // underscores, commas, spaces): an alias ("uid:id"), a cast, a quoted name, a JSON path ("meta->>id"), an embedded
  // resource or a list Rolelock can't read makes the column at the read unknown (every payload column counts).
  const dynamicList = text == null && (P.steps ?? []).some((s) => s.method === "select" && s.args?.length);
  const plain = !dynamicList && (text == null || /^[A-Za-z0-9_,\s*]*$/.test(text));
  const listed = plain && text != null && !text.includes("*") && Array.isArray(P.select) ? new Set(P.select.filter(Boolean)) : null;
  const at = plain ? col : undefined;
  if (at && listed && !listed.has(at)) return [];
  const derived = assumeDerived || serverDerives(fa, P, model);
  const wanted = (c) => derived || (at ? c === at : !listed || listed.has(c));
  const out = [];
  for (const leaf of fa.valueLeaves(P.payload.node, P, 2)) {
    if (unwrapExpr(leaf.node)?.type === "ArrayExpression") continue;
    const parts = String(leaf.key ?? "").split(".").filter((k) => k && !/^[0-9]{1,6}$/.test(k));
    if (!parts.length) {
      // The whole payload or one row of it: only a part whose keys can't be named may hold the column.
      if (leaf.values.some((v) => v.k !== "obj" || v.spreadTaint || v.opaque?.length)) out.push({ role: "payload-returned", node: leaf.node, env: leaf.env, spread: true });
      continue;
    }
    if (wanted(parts[0])) out.push({ role: "payload-returned", node: leaf.node, env: leaf.env, key: parts[0], expanded: leaf.expanded });
  }
  return out;
}

// if (row.user_id !== user.id) return 403; ... deleteUser(row.user_id): the same expression (same const binding and
// property path) compared strictly with the caller's id on every path before the call.
function sameValueCompare(fa, call, pos, facts, sink) {
  for (const eq of facts?.equalities ?? []) {
    if (eq.loose) continue;
    for (const [x, y] of [[eq.a, eq.b], [eq.b, eq.a]]) {
      if (sameRef(fa, x, sink.node) && isTrustedIdentityValue(fa, y, call, pos)) return { kind: "caller-compare", where: eq.guard.where };
    }
  }
  return null;
}
function sameRef(fa, a, b) {
  const ca = memberChain(a);
  const cb = memberChain(b);
  if (!ca || !cb || ca.keys.length !== cb.keys.length || !ca.keys.every((k, i) => k === cb.keys[i])) return false;
  const ba = fa.bindingOf(ca.root);
  const bb = fa.bindingOf(cb.root);
  if (!ba || !bb || ba.declNode !== bb.declNode || ba.name !== bb.name) return false;
  return ba.kind === "const" || !ba.assignments?.length;
}

// Where the call runs: its own node, plus the call site when it sits in a local helper read per call site.
function positionOf(fa, call, handlerNodes) {
  const nodes = [call.node];
  let site = null;
  // A helper read per call site (possibly helper inside helper): add each call site on the way out.
  let env = call.env;
  for (let depth = 0; env && env.size && depth < 5; depth++) {
    let next = null;
    for (const e of env.values()) {
      const p = fa.parentOf(e.node);
      if (isCall(p) && p.arguments.includes(e.node)) {
        nodes.push(p);
        site = site ?? p;
        next = e.env;
        break;
      }
    }
    env = next;
  }
  const dominators = nodes.flatMap((n) => fa.guardsBefore(n));
  const domSet = new Set(dominators.map((g) => g.node));
  let handler = null;
  for (const n of nodes) {
    handler = handlerOf(fa, n, handlerNodes);
    if (handler) break;
  }
  return { nodes, site, dominators, domSet, handler, siteWhere: site ? fa.where(site) : null };
}

function handlerOf(fa, node, handlerNodes) {
  let cur = node;
  for (let i = 0; cur && i < 10000; i++) {
    if (handlerNodes.has(cur)) return handlerNodes.get(cur);
    cur = fa.parentOf(cur);
  }
  return null;
}

function enclosingFn(fa, node) {
  let cur = fa.parentOf(node);
  for (let i = 0; cur && i < 10000; i++) {
    if (isFunctionNode(cur)) return cur;
    cur = fa.parentOf(cur);
  }
  return null;
}

// ---------- who can call it (PRD §4.2 step 5) ----------
function callerAccess(fa, pos) {
  const name = fa.name;
  const vj = fa.verifyJwt ?? { value: true, source: "default", overriddenBy: [] };
  const off = vj.value !== true;
  const offWhy = vj.source === "deploy-flag"
    ? `A deploy script turns off Supabase's token check for this function (--no-verify-jwt in ${safeText(vj.overriddenBy?.[0]?.file, "a deploy file")})`
    : `verify_jwt is off for this function in ${safeText(vj.source, "the config")}`;
  const keyWhy = "verify_jwt is on, but that only asks for your app's public key, which every visitor has";
  const h = pos.handler;
  const gaps = [];
  if (h?.kind === "wrapper") {
    const mode = typeof h.authMode === "string" ? h.authMode : null;
    if (mode === "secret") return { clear: { kind: "wrapper-secret", name, where: h.where } };
    if (mode === "user") return { who: "signed-in", why: `withSupabase is set to auth 'user', so a signed-in user is required, but this value is never tied to them. ${SIGNUP_NOTE}`, gaps, signedIn: true };
    if (mode === "publishable") return { who: "public-key", why: "withSupabase is set to auth 'publishable', which lets in anyone with your app's public key.", gaps };
    const modeText = mode === "none" ? "auth 'none'" : "no auth mode Rolelock recognises";
    return off ? { who: "anyone", why: `${offWhy}, and withSupabase is set to ${modeText}.`, gaps } : { who: "public-key", why: `${keyWhy}, and withSupabase is set to ${modeText}.`, gaps };
  }
  const trusted = fa.identities.some((i) => trustedForCaller(fa, i, pos));
  if (trusted) return { who: "signed-in", why: `The caller's user is fetched from the Authorization header before this call, but this value is never tied to them. ${SIGNUP_NOTE}`, gaps, signedIn: true };
  for (const i of fa.identities) {
    if (i.kind === "wrapper-user") continue;
    if (!fromHeader(i)) gaps.push("A user is fetched, but not from the request's Authorization header, so it doesn't prove who is calling.");
    else if (!i.failsClosed) gaps.push("A user is fetched, but a missing user doesn't stop the request.");
    else gaps.push("A user is fetched, but that check doesn't come before this call on every path.");
  }
  return off
    ? { who: "anyone", why: `${offWhy}, and no user check comes before this call.`, gaps: uniq(gaps) }
    : { who: "public-key", why: `${keyWhy}. No user check comes before this call.`, gaps: uniq(gaps) };
}

// getUser() without a token uses its client's header: what every reading of that client found decides.
const fromHeader = (i) => {
  if (!i || i.argUnknown) return false;
  const readings = i.ownToken === false ? i.client?.authReadings : null;
  return readings?.size ? readings.size === 1 && readings.has("header") : i.fromAuthHeader === true;
};
const basicTrust = (i) => fromHeader(i) && i.failsClosed === true;

// The code that calls a helper stops when the helper gives no user back, whatever the helper's shape (25 Dec 2026):
//   const uid = await getUserId(req); if (!uid) return ...            helper: return user?.id ?? null
//   const { user, error } = await auth(req); if (error || !user) ...  helper: return { user: null, error }
//   const user = await auth(req); if (user instanceof Response) ...   helper: return new Response(...) on no user
// The first two need every possible value of the tested expression to be this user or nothing. A value the request can
// set in between (uid = body.id) is one more possible value, so it proves nothing.
function callerStopsWithoutUser(fa, i, pos) {
  if (!fromHeader(i) || i.kind === "wrapper-user") return false;
  const ofUser = (v) => (v.k === "user" || (v.k === "userField" && TRUST_KINDS.has(`identity:${v.field}`))) && v.identity === i;
  const nothing = (v) => v.k === "lit" && !v.value;
  const facts = factsOf(fa, pos.dominators);
  if (facts.truths.some((t) => { const vals = fa.evaluate(t.expr, null); return vals.some(ofUser) && vals.every((v) => ofUser(v) || nothing(v)); })) return true;
  if (!i.failsClosed || !i.guard?.node || !returnsResponse(fa, i.guard.node.consequent)) return false;
  return facts.falsities.some((f) => f.expr.type === "BinaryExpression" && f.expr.operator === "instanceof" && f.expr.right?.type === "Identifier" && f.expr.right.name === "Response" && !fa.bindingOf(f.expr.right) && fa.evaluate(f.expr.left, null).some(ofUser));
}

// The branch's last statement is `return new Response(...)` (or Response.json(...)).
function returnsResponse(fa, stmt) {
  const last = stmt?.type === "BlockStatement" ? stmt.body[stmt.body.length - 1] : stmt;
  const x = last?.type === "ReturnStatement" ? unwrapExpr(last.argument) : null;
  const c = x?.type === "NewExpression" ? x.callee : x?.type === "CallExpression" && x.callee?.type === "MemberExpression" ? x.callee.object : null;
  return c?.type === "Identifier" && c.name === "Response" && !fa.bindingOf(c);
}

function trustedForCaller(fa, i, pos) {
  if (callerStopsWithoutUser(fa, i, pos)) return true;
  if (!basicTrust(i)) return false;
  if (i.kind === "wrapper-user") return pos.handler?.kind === "wrapper" && pos.handler.authMode === "user";
  return !!i.guard?.node && pos.domSet.has(i.guard.node);
}

// The caller's id as a VALUE: the user check must stop the request first. A check in a helper counts when it throws
// (or returns nothing), because then no id comes back to use.
function trustedForValue(fa, i, pos) {
  if (trustedForCaller(fa, i, pos)) return true;
  if (!basicTrust(i) || i.kind === "wrapper-user" || !i.guard?.node) return false;
  const exit = i.guard.node.consequent;
  if (alwaysThrows(exit)) return true;
  const guardFn = enclosingFn(fa, i.guard.node);
  return returnsNothing(exit) && guardFn !== null && pos.nodes.every((n) => enclosingFn(fa, n) !== guardFn);
}

// The caller's id: every possible value is the id (or email) of a trusted identity, or null/undefined (a helper that
// returned nothing: reading .id then throws or matches no row).
function isTrustedIdentityValue(fa, node, call, pos) {
  if (!node) return false;
  const vals = fa.evaluate(node, call);
  let ids = 0;
  for (const v of vals) {
    if (v.k === "lit" && v.value == null) continue;
    if (v.k !== "userField" || !TRUST_KINDS.has(`identity:${v.field}`) || !trustedForValue(fa, v.identity, pos)) return false;
    ids++;
  }
  return ids > 0;
}

// ---------- facts that hold when the call runs (from the dominating guards) ----------
function factsOf(fa, guards) {
  const truths = [];
  const falsities = [];
  const addTruth = (e, g, d = 0) => {
    const x = unwrapExpr(e);
    if (!x || d > 20) return;
    if (x.type === "UnaryExpression" && x.operator === "!") return addFalsity(x.argument, g, d + 1);
    if (x.type === "LogicalExpression" && x.operator === "&&") {
      addTruth(x.left, g, d + 1);
      return addTruth(x.right, g, d + 1);
    }
    truths.push({ expr: x, guard: g });
  };
  const addFalsity = (e, g, d = 0) => {
    const x = unwrapExpr(e);
    if (!x || d > 20) return;
    if (x.type === "UnaryExpression" && x.operator === "!") return addTruth(x.argument, g, d + 1);
    if (x.type === "LogicalExpression" && x.operator === "||") {
      addFalsity(x.left, g, d + 1);
      return addFalsity(x.right, g, d + 1);
    }
    falsities.push({ expr: x, guard: g });
  };
  for (const g of guards) {
    if (!g?.test) continue;
    if (g.kind === "if-exit" || (g.kind === "if-enclosing" && g.negated)) addFalsity(g.test, g);
    else if (g.kind === "if-exit-else" || g.kind === "if-enclosing") addTruth(g.test, g);
  }
  const equalities = [];
  for (const t of truths) if (t.expr.type === "BinaryExpression" && (t.expr.operator === "===" || t.expr.operator === "==")) equalities.push({ a: t.expr.left, b: t.expr.right, loose: t.expr.operator === "==", guard: t.guard });
  for (const f of falsities) if (f.expr.type === "BinaryExpression" && (f.expr.operator === "!==" || f.expr.operator === "!=")) equalities.push({ a: f.expr.left, b: f.expr.right, loose: f.expr.operator === "!=", guard: f.guard });
  return { truths, falsities, equalities, where: (g) => g?.where ?? null };
}

// The exit-guards right after a statement (for an ownership lookup whose result is checked next).
function followingGuards(fa, node) {
  let cur = node;
  let p = fa.parentOf(cur);
  for (let i = 0; p && i < 10000 && !(p.type === "BlockStatement" || p.type === "Program" || p.type === "SwitchCase"); i++) {
    cur = p;
    p = fa.parentOf(cur);
  }
  const list = p?.type === "SwitchCase" ? p.consequent : p?.body ?? [];
  const idx = list.indexOf(cur);
  const out = [];
  for (let j = idx + 1; idx >= 0 && j < list.length; j++) {
    const s = list[j];
    if (s.type === "IfStatement" && exits(s.consequent)) out.push({ kind: "if-exit", test: s.test, node: s, where: fa.where(s) });
  }
  return out;
}

// ---------- checks on the caller that cover the whole call ----------
function callerLevel(fa, call, pos, facts, model, bFindings, edgeWrites = null) {
  const out = { clear: null, viaB: null, bodyClear: null, gaps: [] };
  const take = (c) => {
    if (!out.clear) out.clear = c;
  };
  for (const eq of facts.equalities) {
    for (const [x, y] of [[eq.a, eq.b], [eq.b, eq.a]]) {
      // Shared secret: a request value compared with an environment secret (the cron pattern).
      if (isRequestSide(fa, x, call) && !isRequestSide(fa, y, call)) {
        const env = envNames(fa, y, call);
        if (env.length) {
          if (env.some(isPublicEnv)) out.gaps.push("A request value is compared with your public key, which every visitor has, so it isn't a secret.");
          else if (!env.every(isSecretLikeEnv)) out.gaps.push("A request value is compared with an environment value whose name doesn't look like a secret, so Rolelock doesn't count it as one.");
          else if (eq.loose) out.gaps.push("A shared secret is compared with loose equality (== or !=), which also passes when both values are missing.");
          else take({ kind: "shared-secret", name: fa.name, where: eq.guard.where });
        }
      }
      // service_role claim on a verified token.
      if (literalOf(y) === "service_role" && !eq.loose && serviceRoleClaim(fa, x, call, pos)) take({ kind: "service-role-claim", name: fa.name, where: eq.guard.where });
      // Role check: a role value read from the caller's own row, or from app_metadata (only the secret key writes it).
      const lit = literalOf(y);
      if (typeof lit === "string" && ROLE_VALUE.test(lit.slice(0, MAX_NAME))) roleCheck(fa, x, call, pos, model, bFindings, eq.guard, out);
      if (lit === true) roleFlag(fa, x, call, pos, model, bFindings, eq.guard, out, edgeWrites);
    }
  }
  // A role check made of several allowed roles (isAdmin = roles.includes('admin') || roles.includes('owner'), or
  // exit unless role is 'admin' or 'manager'): every alternative must be a role check on the caller's own row.
  const R = { fa, call, pos, model, bFindings };
  for (const t of facts.truths) roleAlternatives(R, t.expr, true, t.guard, out);
  for (const f of facts.falsities) roleAlternatives(R, f.expr, false, f.guard, out);
  for (const t of facts.truths) {
    const e = t.expr;
    if (isMember(e) || e.type === "Identifier") roleFlag(fa, e, call, pos, model, bFindings, t.guard, out, edgeWrites);
    const c = callOf(fa, e);
    if (!c) continue;
    const callee = unwrapExpr(c.callee);
    const calleeName = isMember(callee) ? propKey(callee) : callee.type === "Identifier" ? callee.name : null;
    // ['admin', 'owner'].includes(profile.role)
    if (calleeName === "includes" && isMember(callee) && unwrapExpr(callee.object).type === "ArrayExpression" && c.arguments[0]) {
      const lits = unwrapExpr(callee.object).elements.map((el) => literalOf(el));
      if (lits.length && lits.every((l) => typeof l === "string" && ROLE_VALUE.test(l.slice(0, MAX_NAME)))) roleCheck(fa, c.arguments[0], call, pos, model, bFindings, t.guard, out);
    }
    // Constant-time comparison: a shared secret, or an HMAC signature over the body.
    const subtleVerify = calleeName === "verify" && isMember(callee) && isMember(unwrapExpr(callee.object)) && propKey(unwrapExpr(callee.object)) === "subtle";
    if (CONSTANT_TIME.has(calleeName) || subtleVerify) {
      const args = c.arguments.filter((a) => a.type !== "SpreadElement");
      const envs = args.flatMap((a) => envNames(fa, a, call));
      const reqSide = args.some((a) => isRequestSide(fa, a, call));
      // An HMAC needs a secret: a secret-like environment value read somewhere inside the compared expressions.
      const computed = args.some((a) => secretEnvInside(fa, a, call));
      if (envs.some(isPublicEnv)) out.gaps.push("A request value is compared with your public key, which every visitor has, so it isn't a secret.");
      else if (reqSide && envs.length && envs.every(isSecretLikeEnv) && !subtleVerify) take({ kind: "shared-secret", name: fa.name, where: t.guard.where });
      else if ((reqSide || subtleVerify) && computed) {
        if (!out.bodyClear) out.bodyClear = { kind: "signature", name: fa.name, where: t.guard.where };
      }
    }
  }
  out.gaps = uniq(out.gaps);
  return out;
}

// Is a secret-like environment value read anywhere inside this expression (following const bindings 3 levels)?
function secretEnvInside(fa, node, call) {
  const stack = [{ n: node, d: 0 }];
  let visited = 0;
  while (stack.length && visited < 400) {
    const { n, d } = stack.pop();
    const x = unwrapExpr(n);
    if (!x || typeof x !== "object") continue;
    visited++;
    if (isCall(x) || isMember(x)) {
      if (fa.evaluate(x, call).some((v) => v.k === "env" && isSecretLikeEnv(v.name))) return true;
    }
    if (x.type === "Identifier" && d < 3) {
      const b = fa.bindingOf(x);
      if (b && b.kind === "const" && b.init) stack.push({ n: b.init, d: d + 1 });
      continue;
    }
    for (const k of ["callee", "object", "argument", "left", "right", "expression", "test", "consequent", "alternate"]) if (x[k] && typeof x[k] === "object") stack.push({ n: x[k], d });
    for (const k of ["arguments", "elements", "expressions"]) if (Array.isArray(x[k])) for (const e of x[k]) if (e) stack.push({ n: e.type === "SpreadElement" ? e.argument : e, d });
  }
  return false;
}

// A request value: a header (including Authorization), or any other value the caller sent.
function isRequestSide(fa, node, call) {
  const kinds = fa.valueKinds(node, call);
  return kinds.includes("authHeader") || fa.taintOf(node, call).length > 0;
}

// Environment names a value reads, directly or inside a template such as `Bearer ${Deno.env.get('X')}`.
function envNames(fa, node, call) {
  const out = [];
  for (const v of fa.evaluate(node, call)) {
    if (v.k === "env" && typeof v.name === "string") out.push(v.name);
    if (v.k === "str") for (const p of v.parts ?? []) if (p.k === "env" && typeof p.name === "string") out.push(p.name);
  }
  return out;
}

function serviceRoleClaim(fa, node, call, pos) {
  const vals = fa.evaluate(node, call);
  if (!vals.length) return false;
  return vals.every((v) => {
    if (v.k === "userField" && v.field === "role") return v.identity?.kind === "getClaims" && trustedForValue(fa, v.identity, pos);
    if (v.k === "verifiedEvent") return v.verification?.kind === "jwt-verify" && v.verification.failsClosed === true;
    return false;
  });
}

// profile.role === 'admin' where profile is the caller's own row; user.app_metadata.role === 'admin'.
function roleCheck(fa, node, call, pos, model, bFindings, guard, out) {
  const vals = fa.evaluate(node, call);
  if (vals.length && vals.every((v) => v.k === "userField" && String(v.field).startsWith("app_metadata.") && trustedForValue(fa, v.identity, pos))) {
    if (!out.clear) out.clear = { kind: "role-check", name: fa.name, where: guard.where, note: "app_metadata" };
    return;
  }
  const lk = lookupOf(fa, node);
  if (!lk || lk.call.op !== "select" || !lk.column) return;
  rowRoleCheck(fa, lk, call, pos, bFindings, guard, out, model);
}

// profile.is_admin (truthy), or an rpc('is_admin') result read with the caller's token.
function roleFlag(fa, node, call, pos, model, bFindings, guard, out, edgeWrites = null) {
  const vals = fa.evaluate(node, call);
  const appMeta = vals.length && vals.every((v) => v.k === "userField" && String(v.field).startsWith("app_metadata.") && trustedForValue(fa, v.identity, pos));
  const lastKey = memberChain(node)?.keys.at(-1);
  if (appMeta && typeof lastKey === "string" && ROLE_FLAG.test(lastKey.slice(0, MAX_NAME))) {
    if (!out.clear) out.clear = { kind: "role-check", name: fa.name, where: guard.where, note: "app_metadata" };
    return;
  }
  const lk = lookupOf(fa, node);
  if (!lk) return;
  if (lk.call.op === "select" && lk.column && ROLE_FLAG.test(lk.column.slice(0, MAX_NAME))) return rowRoleCheck(fa, lk, call, pos, bFindings, guard, out, model);
  // if (!roleRow) exit, where the lookup only finds a row when the caller holds a role:
  // .eq('role', 'admin') on the caller's row, or any row of the caller in a table of privileged users.
  if (lk.call.op === "select" && lk.rest.length === 0 && isRoleRowLookup(lk.call, fa, model, edgeWrites)) return rowRoleCheck(fa, lk, call, pos, bFindings, guard, out, model);
  if (lk.call.op === "rpc" && lk.rest.length === 0) return rpcRoleCheck(fa, lk, call, pos, model, bFindings, guard, out);
}

function rowRoleCheck(fa, lk, call, pos, bFindings, guard, out, model) {
  const L = lk.call;
  if (!L.table?.name || !precedes(L.node, guard.node)) return;
  if (!chainOwnerTie(fa, L, pos)) return;
  // A role read from a row picked partly by a request value (a team or organisation id) proves the caller's role
  // there, not that they may act on this value.
  if (L.filters.some((f) => (f.args ?? []).some((a) => fa.taintOf(a, L).length))) {
    out.gaps.push("The role check reads a row picked partly by a request value (for example an organisation id), so it doesn't prove the caller may act on this value.");
    return;
  }
  const schema = schemaOf(fa, L);
  // The table must be in the migrations (Hunt round 3, H3-11): a role in a table made in the dashboard may be one
  // users can set, and Rolelock can't tell. Same rule as an rpc role check whose function is missing.
  const t = model?.tables?.get?.(tableKey(schema, L.table.name));
  if (!t || t.external) {
    out.gaps.push("The role check reads a table Rolelock couldn't find in the migrations, so it can't tell whether users can change that role. Add the table's migration to supabase/migrations.");
    return;
  }
  // The lookup must find at most one row per user (H3-8). In a table with one row per user per organisation (team,
  // workspace...), 'owner' proves the caller owns some organisation, not the one this request acts on.
  const perTenant = perTenantRole(fa, L, pos, t, lk.column);
  if (perTenant) {
    out.gaps.push(perTenant);
    return;
  }
  const prefix = `${schema}.${L.table.name}.`;
  const cols = new Set([lk.column, ...(L.select ?? []), ...L.filters.map((f) => f.column).filter(Boolean)]);
  let hit = null;
  for (const [k, list] of bFindings) {
    if (!k.startsWith(prefix) || !Array.isArray(list) || !list.length) continue;
    const col = k.slice(prefix.length);
    if (cols.has(col) || cols.has("*")) {
      hit = { table: `${schema}.${L.table.name}`, column: col };
      if (col === lk.column) break;
    }
  }
  if (hit) {
    if (!out.viaB) out.viaB = { ...hit, where: guard.where };
  } else if (!out.clear) out.clear = { kind: "role-check", name: fa.name, where: guard.where };
}

// Columns that split a role table by tenant: a member's role there holds for one organisation, team or workspace.
const TENANT_COL = /^(org|orgs|organization|organisation|team|workspace|tenant|project|company|group|account|business|store|shop|space|community|club|school|household|family|board|channel|server|guild|site|app)_?(id|uuid|key|slug)$/i;

// Can this lookup by the caller's id return more than one row, one per tenant? Returns the gap text, or null.
// One row per user: the column the caller's id is matched on is a key on its own (primary key, UNIQUE, unique
// index). Otherwise a tenant column, or a key that pairs the user column with another column (other than the role
// column itself or a column fixed by a literal filter), makes the role per tenant.
function perTenantRole(fa, L, pos, t, roleColumn) {
  const userCols = new Set((L.filters ?? []).filter((f) => f.method === "eq" && typeof literalOf(f.args?.[0]) === "string" && isTrustedIdentityValue(fa, f.args?.[1], L, pos)).map((f) => literalOf(f.args[0])));
  const fixed = new Set((L.filters ?? []).filter((f) => f.method === "eq" && typeof literalOf(f.args?.[0]) === "string" && literalOf(f.args?.[1]) !== undefined).map((f) => literalOf(f.args[0])));
  const keys = t.keys ?? [];
  if ([...userCols].some((uc) => keys.some((k) => k.columns.length === 1 && k.columns[0] === uc))) return null;
  const text = "The role check reads a table with one row per user per organisation (or team, or workspace), and picks the row by the caller's id only, so it proves the caller holds that role somewhere, not for the row this request acts on. Look the role up with the organisation of the target row as well, or keep a global role in a table with one row per user.";
  for (const cn of t.columns.keys()) if (TENANT_COL.test(String(cn).slice(0, MAX_NAME)) && !userCols.has(cn) && !fixed.has(cn)) return text;
  // A column that points at another table (org uuid references organizations, customer_id references ...) splits the
  // table whatever it is called (verifier r3 v8a/v8b/v8e), unless it points where the caller's own column points
  // (auth.users, a profiles table) or is a key on its own.
  const refKey = (r) => (r ? `${r.schema ?? "public"}.${r.name}` : null);
  const userTargets = new Set([...userCols].map((uc) => refKey(t.columns.get(uc)?.references)).filter(Boolean));
  userTargets.add("auth.users");
  for (const [cn, c] of t.columns) {
    if (userCols.has(cn) || fixed.has(cn) || cn === roleColumn || !c?.references) continue;
    if (userTargets.has(refKey(c.references))) continue;
    if (keys.some((k) => k.columns.length === 1 && k.columns[0] === cn)) continue;
    return text;
  }
  for (const k of keys) {
    if (![...userCols].some((uc) => k.columns.includes(uc))) continue;
    const others = k.columns.filter((c) => !userCols.has(c) && c !== roleColumn && !fixed.has(c) && !ROLE_COLUMN.test(String(c).slice(0, MAX_NAME)));
    if (others.length) return text;
  }
  return null;
}

function rpcRoleCheck(fa, lk, call, pos, model, bFindings, guard, out) {
  const L = lk.call;
  const name = L.rpc?.name;
  if (typeof name !== "string" || !ROLE_RPC.test(name.slice(0, MAX_NAME)) || !precedes(L.node, guard.node)) return;
  const argLeaves = L.rpc.argsNode ? fa.valueLeaves(L.rpc.argsNode, L) : [];
  if (argLeaves.some((leaf) => fa.taintOf(leaf.node, { env: leaf.env }).length)) return; // the caller picks whose role is read
  const byCaller = L.client?.privilege === "user" || argLeaves.some((leaf) => leaf.key && isTrustedIdentityValue(fa, leaf.node, L, pos));
  if (!byCaller) return;
  // What it asks about must be a privileged role (Hunt round 2, H2-12): has_role(uid, 'user') holds for every
  // signed-in user, and has_permission(uid, 'read') may too. Every argument other than the caller's id must be a fixed
  // admin-like role name (numbers and booleans are left alone); anything else proves nothing.
  for (const leaf of argLeaves) {
    if ((leaf.values ?? []).some((v) => v.k === "obj" || v.k === "array")) continue; // the argument object itself
    if (isTrustedIdentityValue(fa, leaf.node, L, pos)) continue;
    const lit = literalOf(leaf.node);
    if (lit !== undefined && typeof lit !== "string") continue;
    if (typeof lit === "string" && ROLE_VALUE.test(lit.slice(0, MAX_NAME))) continue;
    out.gaps.push(typeof lit === "string" ? `The role check asks for a role every user may hold ("${lit.slice(0, 40)}"), so it doesn't prove an admin.` : "The role check asks for a role that isn't a fixed admin-like value, so it doesn't prove an admin.");
    return;
  }
  const derived = model?.derived;
  const fnsInModel = [...(model?.functions?.values() ?? [])].filter((f) => f.name === name && f.schema === "public");
  if (!fnsInModel.length || !derived) {
    out.gaps.push("The role check calls a database function Rolelock couldn't find in the migrations, so it can't tell whether users can change the role it reads.");
    return;
  }
  // Only a yes/no answer works as a truthy check: a function that returns the role itself passes for every role.
  if (!fnsInModel.every((f) => (f.returns?.name === "bool" || f.returns?.name === "boolean") && !f.returns.array && !f.returns.setof)) {
    out.gaps.push("The role check uses a database function that doesn't return true or false, so a truthy result doesn't prove an admin.");
    return;
  }
  const seen = new Set();
  const queue = fnsInModel.map((f) => f.key);
  const cols = [];
  const reads = [];
  while (queue.length && seen.size < 200) {
    const k = queue.shift();
    if (seen.has(k)) continue;
    seen.add(k);
    for (const r of derived.fnEffects?.get(k)?.reads ?? []) {
      cols.push(`${displayKey(r.table)}.${r.column}`);
      reads.push(r);
    }
    for (const c of derived.fnCalls?.get(k) ?? []) queue.push(c);
  }
  // The function must read a role (verifier r2 v12e/v12e2/v12e3): a body of select true, of _user_id is not null,
  // or of "has any row" proves nothing. A role column, or any row of a table that lists privileged users, counts.
  const roleRead = reads.filter((r) => (typeof r.column === "string" && (ROLE_COLUMN.test(r.column.slice(0, MAX_NAME)) || ROLE_FLAG.test(r.column.slice(0, MAX_NAME)))) || (typeof r.table?.name === "string" && ROLE_TABLE.test(r.table.name.slice(0, MAX_NAME))) || ROLE_TABLE.test(String(displayKey(r.table)).split(".").pop().slice(0, MAX_NAME)));
  if (!roleRead.length) {
    out.gaps.push("The role check calls a database function that doesn't read a role column or a table of admins, so a true result doesn't prove an admin.");
    return;
  }
  // A role read from a table with one row per user per organisation proves a role somewhere (verifier r3 v8g), the
  // same rule as a row read in the function itself, unless the function also reads the column that splits it.
  for (const r of roleRead) {
    const t = model?.tables?.get?.(r.table?.key ?? r.table);
    if (!t?.columns) continue;
    const readCols = new Set(reads.filter((x) => (x.table?.key ?? x.table) === (r.table?.key ?? r.table)).map((x) => x.column));
    const splits = [...t.columns].filter(([cn, c]) => !readCols.has(cn) && (TENANT_COL.test(String(cn).slice(0, MAX_NAME)) || (c?.references && `${c.references.schema ?? "public"}.${c.references.name}` !== "auth.users" && !(t.keys ?? []).some((k) => k.columns.length === 1 && k.columns[0] === cn))));
    const userKeyed = (t.keys ?? []).some((k) => k.columns.length === 1 && readCols.has(k.columns[0]) && !ROLE_COLUMN.test(String(k.columns[0])));
    if (splits.length && !userKeyed) {
      out.gaps.push("The role check calls a database function that reads a role from a table with one row per user per organisation (or team, or workspace), without the organisation, so it proves the caller holds that role somewhere, not for the row this request acts on.");
      return;
    }
  }
  const flagged = cols.find((k) => (bFindings.get(k) ?? []).length > 0);
  if (flagged) {
    const dot = flagged.lastIndexOf(".");
    if (!out.viaB) out.viaB = { table: flagged.slice(0, dot), column: flagged.slice(dot + 1), where: guard.where };
  } else if (!out.clear) out.clear = { kind: "role-check", name: fa.name, where: guard.where, note: "database function" };
}

// Which call record produced the value an expression reads: { call, path, column, rest }.
// A select that returns a row only when the caller holds a role (the caller tie is checked by rowRoleCheck):
//   - a filter on a role column with a privileged value (.eq('role', 'admin')): Check B judges who can set that
//     column, and rowRoleCheck turns a B finding on it into "C via B";
//   - any row of the caller in a table that lists privileged users (super_users, admins), but only when nobody can
//     add themselves to it: see roleTableClosed.
function isRoleRowLookup(L, fa, model, edgeWrites) {
  const table = L.table?.name;
  if (typeof table === "string" && ROLE_TABLE.test(table.slice(0, MAX_NAME)) && roleTableClosed(model, schemaOf(fa, L), table, edgeWrites)) return true;
  return (L.filters ?? []).some((f) => {
    if (typeof f.column !== "string" || !ROLE_COLUMN.test(f.column.slice(0, MAX_NAME))) return false;
    if (f.method === "eq") {
      const lit = literalOf(f.args?.[1]);
      return typeof lit === "string" && ROLE_VALUE.test(lit.slice(0, MAX_NAME));
    }
    if (f.method === "in") {
      const arr = unwrapExpr(f.args?.[1]);
      if (arr?.type !== "ArrayExpression" || !arr.elements.length) return false;
      return arr.elements.every((el) => {
        const lit = literalOf(el);
        return typeof lit === "string" && ROLE_VALUE.test(lit.slice(0, MAX_NAME));
      });
    }
    return false;
  });
}

// A table of privileged users counts as a role only when the files show no way for a user to add a row: the table is
// in the migrations with RLS on, no policy allows INSERT, UPDATE or ALL, no database function writes to it, and no
// edge function writes to it with the secret key. Anything else keeps the finding (Check B has no column to flag
// on such a table, so the C finding must stay).
function roleTableClosed(model, schema, name, edgeWrites) {
  const t = model?.tables?.get?.(tableKey(schema, name));
  if (!t || t.external || !t.rls?.enabled) return false;
  for (const p of t.policies?.values?.() ?? []) if (p.command === "insert" || p.command === "update" || p.command === "all") return false;
  for (const eff of model.derived?.fnEffects?.values?.() ?? []) {
    if ((eff.read ?? "full") !== "full") return false;
    if ((eff.writes ?? []).some((w) => w.op !== "delete" && (w.table === t.key || (w.table == null && w.tableName === name)))) return false;
  }
  if (!(edgeWrites instanceof Set) || edgeWrites.has(name)) return false;
  return true;
}

// The rows of a lookup, or one column of them: data, data ?? [], (data || []).map((r) => r.role).
// -> { call, column } or null. Follows const bindings 3 levels.
function elementLookup(fa, node, d = 0) {
  const x = unwrapExpr(node);
  if (!x || d > 6) return null;
  if (x.type === "LogicalExpression" && (x.operator === "||" || x.operator === "??")) return elementLookup(fa, x.left, d + 1);
  const lk = isMember(x) || x.type === "Identifier" ? lookupOf(fa, x) : null;
  if (lk && lk.call.op === "select") return lk.rest.length === 0 ? { call: lk.call, column: null } : lk.rest.length === 1 ? { call: lk.call, column: lk.rest[0] } : null;
  if (x.type === "Identifier") {
    const b = fa.bindingOf(x);
    if (b && b.kind === "const" && b.init && !(b.path ?? []).length && d < 4) return elementLookup(fa, b.init, d + 1);
    return null;
  }
  const c = callOf(fa, x);
  if (!c) return null;
  const callee = unwrapExpr(c.callee);
  if (!isMember(callee) || propKey(callee) !== "map") return null;
  const base = elementLookup(fa, callee.object, d + 1);
  const col = base && !base.column ? paramColumn(c.arguments[0]) : null;
  return col ? { call: base.call, column: col } : null;
}

// (r) => r.role  ->  'role'
function paramColumn(fn) {
  const f = unwrapExpr(fn);
  if (!f || (f.type !== "ArrowFunctionExpression" && f.type !== "FunctionExpression") || f.params.length !== 1 || f.params[0].type !== "Identifier") return null;
  const body = f.body.type === "BlockStatement" ? (f.body.body.length === 1 && f.body.body[0].type === "ReturnStatement" ? f.body.body[0].argument : null) : f.body;
  const m = unwrapExpr(body);
  if (!m || !isMember(m) || unwrapExpr(m.object)?.type !== "Identifier" || unwrapExpr(m.object).name !== f.params[0].name) return null;
  const k = propKey(m);
  return typeof k === "string" ? k : null;
}

const isRoleLit = (n) => {
  const lit = literalOf(n);
  return typeof lit === "string" && ROLE_VALUE.test(lit.slice(0, MAX_NAME));
};
const isRoleArray = (n) => {
  const a = unwrapExpr(n);
  return a?.type === "ArrayExpression" && a.elements.length > 0 && a.elements.every((el) => isRoleLit(el));
};

// Does `expr` being true (truth) or false (!truth) prove the caller holds a role? Records a clear or a "C via B"
// in `out` only when every alternative does. Handles the shapes rowRoleCheck can confirm on the caller's own row:
//   roles.includes('admin')                 roles = (data || []).map((r) => r.role)
//   data.some((r) => r.role === 'admin')    data.some((r) => ['admin', 'owner'].includes(r.role))
//   isAdmin (a const holding any of these), alternatives joined with || (or, when false, with &&: role !== 'a' && ...)
function roleAlternatives(R, expr, truth, guard, out, d = 0) {
  const alts = [];
  if (!collectAlternatives(R.fa, expr, truth, alts, 0) || alts.length < 1) return;
  // A single plain alternative is already read by the existing checks (equalities, includes on a literal array).
  if (alts.length === 1 && alts[0].kind === "plain") return;
  const results = [];
  for (const a of alts) {
    const tmp = { clear: null, viaB: null, bodyClear: null, gaps: [] };
    if (a.kind === "plain") {
      if (a.truth && a.node.type === "BinaryExpression") {
        const [x, y] = isRoleLit(a.node.right) ? [a.node.left, a.node.right] : [a.node.right, a.node.left];
        if (isRoleLit(y)) roleCheck(R.fa, x, R.call, R.pos, R.model, R.bFindings, guard, tmp);
      }
    } else if (a.kind === "lookup") {
      rowRoleCheck(R.fa, { call: a.call, column: a.column, rest: a.column ? [a.column] : [] }, R.call, R.pos, R.bFindings, guard, tmp, R.model);
    }
    out.gaps.push(...tmp.gaps);
    if (!tmp.clear && !tmp.viaB) return;
    results.push(tmp);
  }
  const viaB = results.find((r) => r.viaB)?.viaB;
  if (viaB) {
    if (!out.viaB) out.viaB = viaB;
  } else if (!out.clear) out.clear = results[0].clear;
}

// Splits expr into alternatives that must each be a role check. Returns false for anything else.
function collectAlternatives(fa, expr, truth, alts, d) {
  const x = unwrapExpr(expr);
  if (!x || d > 8 || alts.length > 8) return false;
  if (x.type === "UnaryExpression" && x.operator === "!") return collectAlternatives(fa, x.argument, !truth, alts, d + 1);
  // (a || b) true, or (a && b) false: either one may hold, so both must be role checks.
  if (x.type === "LogicalExpression" && ((truth && x.operator === "||") || (!truth && x.operator === "&&"))) {
    return collectAlternatives(fa, x.left, truth, alts, d + 1) && collectAlternatives(fa, x.right, truth, alts, d + 1);
  }
  if (x.type === "Identifier") {
    const b = fa.bindingOf(x);
    if (b && b.kind === "const" && b.init && !(b.path ?? []).length && !fa.calls.some((c) => fa.declaratorOf(c.node) === b.declNode)) return collectAlternatives(fa, b.init, truth, alts, d + 1);
    return false;
  }
  if (x.type === "BinaryExpression") {
    const eq = truth ? x.operator === "===" : x.operator === "!==";
    if (!eq || !(isRoleLit(x.left) || isRoleLit(x.right))) return false;
    alts.push({ kind: "plain", truth: true, node: { type: "BinaryExpression", left: x.left, right: x.right } });
    return true;
  }
  if (!truth) return false;
  const c = callOf(fa, x);
  if (!c) return false;
  const callee = unwrapExpr(c.callee);
  if (!isMember(callee)) return false;
  const name = propKey(callee);
  // roles.includes('admin'), with roles a column of the caller's lookup rows
  if (name === "includes" && isRoleLit(c.arguments[0])) {
    const el = elementLookup(fa, callee.object);
    if (!el || !el.column) return false;
    alts.push({ kind: "lookup", call: el.call, column: el.column });
    return true;
  }
  // rows.some((r) => r.role === 'admin' || ['admin', 'owner'].includes(r.role))
  if (name === "some" || name === "find") {
    const el = elementLookup(fa, callee.object);
    if (!el || el.column) return false;
    const col = rowPredicateColumn(c.arguments[0]);
    if (!col) return false;
    alts.push({ kind: "lookup", call: el.call, column: col });
    return true;
  }
  return false;
}

// (r) => r.role === 'admin', (r) => ['admin', 'owner'].includes(r.role), or alternatives of these with ||
// -> the column every alternative tests, or null.
function rowPredicateColumn(fn) {
  const f = unwrapExpr(fn);
  if (!f || (f.type !== "ArrowFunctionExpression" && f.type !== "FunctionExpression") || f.params.length !== 1 || f.params[0].type !== "Identifier") return null;
  const p = f.params[0].name;
  const body = f.body.type === "BlockStatement" ? (f.body.body.length === 1 && f.body.body[0].type === "ReturnStatement" ? f.body.body[0].argument : null) : f.body;
  const colOf = (m) => {
    const mm = unwrapExpr(m);
    if (!mm || !isMember(mm) || unwrapExpr(mm.object)?.type !== "Identifier" || unwrapExpr(mm.object).name !== p) return null;
    const k = propKey(mm);
    return typeof k === "string" ? k : null;
  };
  const one = (e, d) => {
    const x = unwrapExpr(e);
    if (!x || d > 6) return null;
    if (x.type === "LogicalExpression" && x.operator === "||") {
      const a = one(x.left, d + 1);
      const b = one(x.right, d + 1);
      return a && a === b ? a : null;
    }
    if (x.type === "BinaryExpression" && (x.operator === "===" || x.operator === "==")) {
      if (isRoleLit(x.right)) return colOf(x.left);
      if (isRoleLit(x.left)) return colOf(x.right);
      return null;
    }
    if (x.type === "CallExpression" && isMember(unwrapExpr(x.callee)) && propKey(unwrapExpr(x.callee)) === "includes" && isRoleArray(unwrapExpr(x.callee).object)) return colOf(x.arguments[0]);
    return null;
  };
  return one(body, 0);
}

function lookupOf(fa, node) {
  const chain = memberChain(node);
  if (!chain) return null;
  const b = fa.bindingOf(chain.root);
  if (!b || b.declNode?.type !== "VariableDeclarator") return null;
  if (b.kind !== "const" && b.assignments?.length) return null;
  const L = fa.calls.find((c) => (c.op === "select" || c.op === "rpc") && fa.declaratorOf(c.node) === b.declNode);
  if (!L) return null;
  const path = [...(b.path ?? []).map((p) => (p.key != null ? p.key : p.index != null ? String(p.index) : null)), ...chain.keys];
  if (path.some((p) => p == null) || path[0] !== "data") return null;
  const rest = path.slice(1).filter((k) => !/^[0-9]{1,6}$/.test(k));
  return { call: L, path, rest, column: rest.length ? rest[rest.length - 1] : null };
}

function matchHasIdentity(fa, f, call, pos) {
  return fa.valueLeaves(f.args[0], call, 1).some((leaf) => leaf.key && ownerFilterColumn(call, leaf.key) && isTrustedIdentityValue(fa, leaf.node, call, pos));
}

function schemaOf(fa, call) {
  const s = call.steps?.[0];
  if (s?.method === "schema" && s.args?.[0]) {
    const lit = literalOf(s.args[0]);
    if (typeof lit === "string") return lit;
  }
  return "public";
}

// ---------- sinks ----------
function sinksOf(fa, call, model) {
  const out = [];
  const add = (role, node, env, extra = {}) => {
    if (node) out.push({ role, node, env, ...extra });
  };
  // An array literal is read element by element; its merged value would hide which element is tied.
  const leaves = (node, depth = 4) => (node ? fa.valueLeaves(node, call, depth).filter((l) => unwrapExpr(l.node)?.type !== "ArrayExpression") : []);
  const addLeaves = (role, node, extra) => {
    for (const leaf of leaves(node)) add(role, leaf.node, leaf.env, { ...extra, key: leaf.key, expanded: leaf.expanded });
  };
  const op = call.op ?? "";
  if (call.table?.node) add("table", call.table.node, call.env);
  for (const f of call.filters ?? []) {
    const orish = f.method === "or" || f.method === "filter";
    const column = literalOf(f.args?.[0]);
    (f.args ?? []).forEach((a, arg) => addLeaves(orish ? "or-filter" : "filter", a.type === "SpreadElement" ? a.argument : a, { method: f.method, arg, column: typeof column === "string" ? column : null }));
  }
  if (call.payload?.node && (op === "insert" || op === "upsert" || op === "update")) {
    const owners = ownerColumns(model, call, fa);
    // An upsert picks the row by its conflict key (the primary key, usually id, or onConflict): that key is a target.
    if (op === "upsert") for (const c of ["id", ...conflictColumns(fa, call)]) owners.add(c);
    for (const leaf of leaves(call.payload.node, 2)) {
      if (!leaf.key) {
        // The whole payload from the request, or spread from it: the caller picks every column, owner included.
        // (30 Nov 2026) A spread whose keys can't be named ({ ...row }, { ...await other() }) is a sink too (T2).
        if (op !== "update" && (leaf.values.some((v) => v.k === "taint") || leaf.values.some((v) => v.k === "obj" && (v.spreadTaint || v.opaque?.length)))) add("payload-spread", leaf.node, leaf.env);
        continue;
      }
      const last = leaf.key.split(".").filter((k) => !/^[0-9]{1,6}$/.test(k)).at(-1) ?? "";
      if (!last) {
        if (op !== "update" && leaf.values.some((v) => v.k === "taint" || (v.k === "obj" && v.spreadTaint))) add("payload-spread", leaf.node, leaf.env);
        continue;
      }
      if (isOwnerName(last, owners)) add("payload-owner", leaf.node, leaf.env, { key: last, expanded: leaf.expanded });
    }
  }
  if (op === "rpc") {
    add("rpc-name", call.rpc?.nameNode, call.env);
    if (call.rpc?.argsNode) addLeaves("rpc-arg", call.rpc.argsNode);
  }
  if (call.admin) {
    const m = call.admin.method;
    const args = call.admin.args ?? [];
    const metaLeaves = (node) => {
      for (const leaf of leaves(node)) {
        // app_metadata, and the top-level role attribute, which sets the role claim in the user's tokens (role:
        // "service_role" skips row level security) (H3-9).
        if (!leaf.key || leaf.key === "app_metadata" || leaf.key.startsWith("app_metadata.") || leaf.key === "role") add("admin-meta", leaf.node, leaf.env, { key: leaf.key });
      }
    };
    if (m === "getUserById" || m === "deleteUser") addLeaves("admin-id", args[0]);
    else if (m === "updateUserById") {
      addLeaves("admin-id", args[0]);
      metaLeaves(args[1]);
    } else if (m === "generateLink") {
      for (const leaf of leaves(args[0])) if (!leaf.key || leaf.key === "email" || leaf.key === "newEmail") add("admin-id", leaf.node, leaf.env, { key: leaf.key });
    } else if (m === "createUser") metaLeaves(args[0]);
    else if (!call.admin.known) for (const a of args) addLeaves("admin-id", a);
  }
  if (call.storage) {
    add("storage-bucket", call.storage.bucketNode, call.env);
    const args = call.storage.args ?? [];
    const idx = !call.storage.known ? args.map((_, i) => i) : STORAGE_PATH_ARGS[call.storage.method] ?? [0];
    for (const i of idx) if (args[i]) addLeaves("storage-path", args[i]);
  }
  for (const v of call.sqlValues ?? []) addLeaves("sql", v);
  if (call.urlNode) add("fetch-url", call.urlNode, call.env);
  if (call.initNode) for (const leaf of leaves(call.initNode)) if (leaf.key !== "method") add("fetch-body", leaf.node, leaf.env, { key: leaf.key });
  // Arguments of a request made through an HTTP library (Hunt round 4, H4-10).
  for (const b of call.bodyNodes ?? []) for (const leaf of leaves(b)) if (leaf.key !== "method") add("fetch-body", leaf.node, leaf.env, { key: leaf.key });
  return out;
}

// auth.admin.<method>, or auth.admin.<namespace>.<method> for a nested admin namespace such as mfa (H3-9).
function adminMethodText(call, P) {
  if (!call.admin?.method) return "the auth admin API";
  return `auth.admin.${String(call.admin.method).split(".").map((x) => P.safeName(x)).join(".")}`;
}

function conflictColumns(fa, call) {
  const st = (call.steps ?? []).find((x) => x.method === "upsert");
  const opts = st?.args?.[1] ? fa.evaluate(st.args[1], call).find((v) => v.k === "obj") : null;
  const p = opts?.props.get("onConflict");
  const lit = p ? literalOf(p.node) : undefined;
  return typeof lit === "string" && lit.length <= 300 ? lit.split(",").map((x) => x.trim()).filter((x) => /^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(x)) : [];
}

function ownerColumns(model, call, fa) {
  const name = call.table?.name;
  const key = name ? tableKey(schemaOf(fa, call), name) : null;
  const ties = key ? model?.derived?.ownerTies?.get(key) : null;
  const out = new Set(ties ? [...ties.keys()] : []);
  // A column that references auth.users, or a table keyed by the user's id (profiles), names whose row it is, whatever
  // the policies say (Hunt round 4, H4-11). This only adds sinks.
  const t = key ? model?.tables?.get(key) : null;
  for (const [c, col] of t?.columns ?? []) if (referencesUser(model, col.references)) out.add(c);
  return out;
}
function referencesUser(model, ref, depth = 0) {
  if (!ref?.name) return false;
  const schema = ref.schema ?? "public";
  if (schema === "auth" && ref.name === "users") return true;
  if (depth > 0) return false;
  const rt = model.tables.get(tableKey(schema, ref.name));
  const pk = (rt?.keys ?? []).find((k) => k.kind === "primary");
  return !!pk && pk.columns.length === 1 && referencesUser(model, rt.columns.get(pk.columns[0])?.references, depth + 1);
}

function isOwnerName(key, owners) {
  if (typeof key !== "string" || key.length > MAX_NAME) return false;
  return owners.has(key) || OWNER_NAMES.has(key.toLowerCase().replace(/_/g, ""));
}

// Request values at one sink, one source each. A webhook value whose check doesn't fail closed is a request value.
function sourcesAt(fa, sink, call) {
  const q = { env: sink.env ?? null };
  const out = [];
  const seen = new Set();
  const push = (s) => {
    const k = `${s.kind}|${s.field ?? ""}|${s.where ?? ""}|${s.pick ?? ""}`;
    if (seen.has(k)) return;
    seen.add(k);
    out.push(s);
  };
  for (const t of fa.taintOf(sink.node, q)) push({ kind: t.kind, field: t.field ?? null, where: t.where ?? null, ...(t.pick ? { pick: t.pick } : {}) });
  for (const v of fa.evaluate(sink.node, q)) {
    if (v.k === "verifiedEvent" && v.verification && v.verification.failsClosed !== true) push({ kind: "unverified-webhook", field: null, where: v.verification.where ?? null });
  }
  return out;
}

// ---------- ties (PRD §4.2 step 4) ----------
function tieFor(fa, call, pos, facts, sink, src, callerChecks, model = null) {
  if (callerChecks.clear) return callerChecks.clear;
  if (callerChecks.bodyClear && BODY_KINDS.has(src.kind)) return callerChecks.bodyClear;
  // Same-chain owner filter: restricts the rows to the caller's own (filters only; never .or/.filter or writes).
  if (sink.role === "filter" && CHAIN_TIE_OPS.has(call.op) && chainOwnerTie(fa, call, pos)) return { kind: "owner-filter", where: call.where };
  if (src.field != null && src.kind !== "unverified-webhook") {
    const c = compareTie(fa, call, pos, facts, src);
    if (c) return c;
  }
  const lk = lookupTie(fa, call, pos, facts, src, sink, model);
  if (lk) return lk;
  if (sink.role === "storage-path" && pathStartsWithCaller(fa, sink, call, pos)) return { kind: "caller-folder", where: call.where, note: "assumes the storage API refuses '..' in paths" };
  if (sink.role === "sql" && sqlOwnerTie(fa, call, pos)) return { kind: "owner-filter", where: call.where };
  if (sink.role === "payload-spread" && call.op === "insert" && spreadOverridden(fa, call, pos)) return { kind: "owner-set-to-caller", where: call.where, note: "other columns in this row still come from the request" };
  return null;
}

function chainOwnerTie(fa, call, pos) {
  return (call.filters ?? []).some((f) => (f.method === "eq" && ownerFilterColumn(call, literalOf(f.args?.[0])) && isTrustedIdentityValue(fa, f.args?.[1], call, pos)) || (f.method === "match" && matchHasIdentity(fa, f, call, pos)));
}

// A filter column that restricts the rows the call returns or changes (Hunt round 4, H4-9). A dotted name
// ("members.user_id") filters an embedded resource: without !inner PostgREST still returns the parent row, with an
// empty embed. It counts only on a select whose text embeds that relation with !inner, or when it names the base
// table itself. A select text Rolelock can't read is not a tie.
const escRe = (x) => x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
function ownerFilterColumn(call, col) {
  if (typeof col !== "string" || col.length > MAX_NAME * 2) return false;
  if (!col.includes(".")) return true;
  const parts = col.split(".");
  if (parts.length !== 2 || !parts[0]) return false;
  if (parts[0] === call.table?.name) return true;
  if (call.op !== "select" || typeof call.selectText !== "string" || call.selectText.length > 2000) return false;
  return new RegExp(`(^|[\\s,(])${escRe(parts[0])}\\s*(:\\s*[A-Za-z0-9_]+\\s*)?(![A-Za-z0-9_]+\\s*)*!inner\\b`).test(call.selectText);
}

// Same request value: kind, field, origin and projection site (pick, Hunt round 4: H4-7, H4-8). A field that ends in a
// method name (get, getAll) is a reader, not a key, so it never proves two reads are the same value.
const METHOD_FIELD = /(^|\.)(get|getAll)$/;
const sameSource = (a, b) => a.kind === b.kind && (a.field ?? null) === (b.field ?? null) && (a.where ?? null) === (b.where ?? null) && (a.pick ?? null) === (b.pick ?? null) && !METHOD_FIELD.test(String(a.field ?? ""));

// if (body.userId !== user.id) return 403;  -> clears body.userId only (never another field).
function compareTie(fa, call, pos, facts, src) {
  for (const eq of facts.equalities) {
    for (const [x, y] of [[eq.a, eq.b], [eq.b, eq.a]]) {
      const srcs = fa.taintOf(x, call);
      if (srcs.length !== 1 || !sameSource(srcs[0], src)) continue;
      if (!isTrustedIdentityValue(fa, y, call, pos)) continue;
      if (eq.loose) continue;
      return { kind: "caller-compare", where: eq.guard.where };
    }
  }
  return null;
}

// An ownership lookup by the same value that returns or throws first:
//   (i)  select ... .eq('id', body.orderId).eq('user_id', user.id) then if (!order) return;
//   (ii) select ... .eq('id', body.orderId) then if (order.user_id !== user.id) return;
// The lookup itself is exempt when its own result is checked against the caller right after it.
function lookupTie(fa, call, pos, facts, src, sink = null, model = null) {
  for (const L of fa.calls) {
    if (L.op !== "select") continue;
    const self = L === call;
    if (!self && !precedes(L.node, call.node)) continue;
    // Only an equality on the request value proves ownership of that value (Hunt round 2, H2-9): .in(ids) with a
    // non-empty result proves the caller owns one of the ids, not all; .neq / .gte / .like pick other rows entirely.
    const takesValue = (f) => (f.args ?? []).some((a) => fa.taintOf(a, L).some((t) => sameSource(t, src)));
    const byValue = (L.filters ?? []).some((f) => (f.method === "eq" || f.method === "match") && takesValue(f));
    if (!byValue) continue;
    if (!self && !sameTarget(fa, L, call, sink, takesValue, model)) continue;
    const decl = fa.declaratorOf(L.node);
    if (!decl) continue;
    const guardFacts = self ? factsOf(fa, followingGuards(fa, L.node)) : facts;
    for (const eq of guardFacts.equalities) {
      for (const [x, y] of [[eq.a, eq.b], [eq.b, eq.a]]) {
        const p = pathFrom(fa, x, decl);
        // data[0].user_id compares one row of a list: proof only when the lookup returns a single row.
        if (p && p[0] === "data" && p.length >= 2 && (oneRowOf(L) || !/^[0-9]+$/.test(p[1])) && isTrustedIdentityValue(fa, y, call, pos)) return { kind: "ownership-lookup", where: eq.guard.where };
      }
    }
    if (self || !chainOwnerTie(fa, L, pos)) continue;
    // A list result is truthy even when empty: a bare `if (!rows)` proves nothing without single()/maybeSingle().
    const oneRow = oneRowOf(L);
    for (const t of guardFacts.truths) {
      const p = pathFrom(fa, t.expr, decl);
      if (p && p[0] === "data" && (oneRow || p.length >= 2)) return { kind: "ownership-lookup", where: t.guard.where };
    }
    if ((L.steps ?? []).some((s) => s.method === "single")) {
      for (const f of guardFacts.falsities) {
        const p = pathFrom(fa, f.expr, decl);
        if (p && p.length === 1 && p[0] === "error") return { kind: "ownership-lookup", where: f.guard.where };
      }
    }
  }
  return null;
}

// Does the lookup prove ownership of the row the write acts on (verifier r2 v9a/v9b/v9d)? For a filter on the write,
// the lookup must read the same table by the same column (projects.id owned says nothing about orders.id, and
// orders.id owned says nothing about orders.user_id), or the write's column must be a foreign key to the lookup's table
// matched there by its primary key (order_items.order_id after orders.id). Other kinds of write keep the older rule.
function sameTarget(fa, L, call, sink, takesValue, model) {
  if (!sink || sink.role !== "filter") return true;
  if (sink.method !== "eq" || typeof sink.column !== "string") return false;
  const lcols = (L.filters ?? []).filter((f) => f.method === "eq" && takesValue(f)).map((f) => literalOf(f.args?.[0])).filter((c) => typeof c === "string");
  const ls = schemaOf(fa, L);
  const cs = schemaOf(fa, call);
  if (typeof L.table?.name !== "string" || typeof call.table?.name !== "string") return false;
  if (ls === cs && L.table.name === call.table.name) return lcols.includes(sink.column);
  const ct = model?.tables?.get?.(tableKey(cs, call.table.name));
  const lt = model?.tables?.get?.(tableKey(ls, L.table.name));
  const ref = ct?.columns?.get(sink.column)?.references;
  if (!ref || !lt || ref.name !== L.table.name || (ref.schema ?? "public") !== ls) return false;
  const pk = (lt.keys ?? []).find((k) => k.kind === "primary" && k.columns.length === 1)?.columns[0];
  return !!pk && lcols.includes(pk);
}

const oneRowOf = (L) => (L.steps ?? []).some((s) => s.method === "single" || s.method === "maybeSingle");

// The property path an expression reads from the value a declarator holds, or null.
function pathFrom(fa, expr, decl) {
  const chain = memberChain(expr);
  if (!chain) return null;
  const b = fa.bindingOf(chain.root);
  if (!b || b.declNode !== decl) return null;
  if (b.kind !== "const" && b.assignments?.length) return null;
  const path = [...(b.path ?? []).map((p) => (p.key != null ? p.key : p.index != null ? String(p.index) : null)), ...chain.keys];
  return path.some((p) => p == null) ? null : path;
}

// `${user.id}/${name}` or user.id + '/' + name: the path stays inside the caller's own folder.
function pathStartsWithCaller(fa, sink, call, pos) {
  let n = unwrapExpr(sink.node);
  if (n?.type === "Identifier") {
    const b = fa.bindingOf(n);
    if (b && b.kind === "const" && b.init && !(b.path ?? []).length) n = unwrapExpr(b.init);
  }
  if (!n) return false;
  if (n.type === "TemplateLiteral" && n.expressions.length && (n.quasis[0]?.value?.cooked ?? "") === "") {
    return isTrustedIdentityValue(fa, n.expressions[0], call, pos) && String(n.quasis[1]?.value?.cooked ?? "").startsWith("/");
  }
  if (n.type === "BinaryExpression" && n.operator === "+") {
    const parts = [];
    const flat = (x, d) => {
      const u = unwrapExpr(x);
      if (u?.type === "BinaryExpression" && u.operator === "+" && d < 50) {
        flat(u.left, d + 1);
        flat(u.right, d + 1);
      } else parts.push(u);
    };
    flat(n, 0);
    const second = literalOf(parts[1]);
    return parts.length >= 2 && isTrustedIdentityValue(fa, parts[0], call, pos) && typeof second === "string" && second.startsWith("/");
  }
  return false;
}

// sql`update t set x = 1 where id = ${body.id} and user_id = ${user.id}`: a column tied to the caller, no OR.
function sqlOwnerTie(fa, call, pos) {
  const node = call.node;
  if (node?.type !== "TaggedTemplateExpression") return false;
  const quasis = node.quasi.quasis.map((q) => String(q.value?.cooked ?? ""));
  const whole = quasis.join(" ? ").toLowerCase();
  if (whole.length > 20000) return false;
  const words = whole.split(/[^a-z0-9_]+/);
  if (words.includes("or")) return false;
  const first = words.find((w) => w.length > 0);
  if (first !== "select" && first !== "update" && first !== "delete") return false;
  return node.quasi.expressions.some((e, i) => {
    // The tie must sit in the WHERE clause: `set user_id = ${user.id}` before WHERE writes, it doesn't filter.
    const head = quasis.slice(0, i + 1).join(" ? ").toLowerCase().split(/[^a-z0-9_]+/);
    if (!head.includes("where")) return false;
    const before = quasis[i].slice(-80).trimEnd();
    if (!before.endsWith("=")) return false;
    const lhs = before.slice(0, -1).trimEnd();
    const m = lhs.match(/[A-Za-z_][A-Za-z0-9_."]{0,62}$/);
    return !!m && isTrustedIdentityValue(fa, e, call, pos);
  });
}

// insert({ ...body, user_id: user.id }): an owner field set to the caller after the last spread.
function spreadOverridden(fa, call, pos) {
  const n = unwrapExpr(call.payload?.node);
  if (n?.type !== "ObjectExpression") return false;
  let lastSpread = -1;
  n.properties.forEach((p, i) => {
    if (p.type === "SpreadElement") lastSpread = i;
  });
  const owners = ownerColumns(null, call, fa);
  return n.properties.some((p, i) => i > lastSpread && p.type === "ObjectProperty" && !p.computed && isOwnerName(p.key.name ?? p.key.value, owners) && isTrustedIdentityValue(fa, p.value, call, pos));
}

// ---------- the candidate ----------
function buildCandidate(fa, call, pos, access, callerChecks, sink, src, model, ctx) {
  const privilege = call.client.privilege;
  const isAdminOp = String(call.op).startsWith("auth.admin.") || call.op === "fetch.auth-admin";
  let shape = "no-user";
  if (privilege === "unknown") shape = "unknown-privilege";
  else if (callerChecks.viaB) shape = "c-via-b";
  else if (isAdminOp) shape = "auth-admin";
  else if (access.who === "signed-in") shape = "signed-in-untied";
  const who = shape === "c-via-b" ? "signed-in" : access.who;
  const P = ctx.prompts;
  const fnText = P.safePath(fa.name, "an edge function with an unusual name");
  const whereText = P.safePath(call.where ?? "", "a file with an unusual name");
  const field = fieldText(P, src);
  const sinkText = describeSink(P, call, sink);
  const keyText = describeKey(P, call.client);
  const whoText = WHO[who];
  const titles = {
    "no-user": `${who === "anyone" ? "Anyone on the internet" : "Anyone with your public key"} can act on any user's data through ${fnText}`,
    "signed-in-untied": `Any signed-in user can act on other users' data through ${fnText}`,
    "auth-admin": `${who === "signed-in" ? "Any signed-in user" : who === "anyone" ? "Anyone on the internet" : "Anyone with your public key"} can change or delete other users' accounts through ${fnText}`,
    "c-via-b": `C via B: any signed-in user can raise their own role, then act through ${fnText}`,
    "unknown-privilege": `Possible secret-key use in ${fnText}`,
  };
  const whyParts = [`${fnText} uses ${keyText} and passes ${field} into ${sinkText} (${whereText}).`];
  if (shape === "c-via-b") whyParts.push(`It checks the caller's role from ${P.safeQualified([...String(callerChecks.viaB.table).split("."), callerChecks.viaB.column])} first, but users can set that column themselves (see the B finding).`);
  else whyParts.push("Nothing before this call ties that value to the caller.");
  if (shape === "unknown-privilege") whyParts.push("Rolelock doesn't recognise the key's name, so it may or may not be the secret key.");
  if (pos.siteWhere) whyParts.push(`This runs inside a helper called at ${P.safePath(pos.siteWhere, "another line")}.`);
  const why = whyParts.join(" ");
  const gaps = uniq([...(access.gaps ?? []), ...(callerChecks.gaps ?? []), ...(pos.site ? ["The call sits in a helper; Rolelock reads checks around the helper's call site and inside it."] : [])]);
  const owner = ownerHint(P, model, call, fa);
  const vars = { name: P.phrase(fnText), file: P.phrase(whereText) };
  let prompt;
  let fix;
  if (shape === "c-via-b") {
    prompt = P.fillPrompt(PROMPT_VIA_B, { ...vars, column: P.phrase(P.safeQualified([...String(callerChecks.viaB.table).split("."), callerChecks.viaB.column])) }, ctx);
    fix = "Fix the B finding on the role column first. This finding clears once users can't set their own role.";
  } else if (shape === "auth-admin") {
    const method = adminMethodText(call, P);
    prompt = P.fillPrompt(PROMPT_ADMIN, { ...vars, method: P.phrase(method), field: P.phrase(field), who: P.phrase(whoText) }, ctx);
    fix = "Only call the auth admin API after checking the caller is an admin, or that the id is the caller's own. Never copy app_metadata from the request.";
  } else if (shape === "unknown-privilege") {
    prompt = P.fillPrompt(PROMPT_UNKNOWN, { ...vars, key: P.phrase(keyText), field: P.phrase(field) }, ctx);
    fix = "Check which key this client uses. If it is the secret key, tie the request value to the caller before using it.";
  } else {
    prompt = P.fillPrompt(PROMPT_C, { ...vars, field: P.phrase(field), who: P.phrase(whoText), owner }, ctx);
    fix = "If your users call it, get the caller from the Authorization header and fail with 401 if that fails. Then use their id instead of the request value, filter the same query by it, or return 403 when they differ. If a payment provider, a scheduled job or your server calls it, check its signature or a shared secret instead.";
  }
  return {
    shape,
    severity: shapes[shape].severity,
    confidence: "possible",
    // The sink is the call's shape, operation and target plus its ordinal (Hunt round 2, H2-14): an ignore line for a
    // harmless read stops matching once the same call deletes, writes or calls the auth admin API.
    // (30 Nov 2026, verifier r2 v13/v14) So is what the call reaches: the columns it filters on, the columns it
    // writes, and who can call it. An ignore line written for .update({ body }).eq("owner_id", v) stops matching once
    // the same call filters on id or writes user_id.
    idParts: { object: fa.name, field: `${src.kind}:${src.field ?? ""}`, sink: `${shape}|${call.op ?? ""}|${sinkTarget(fa, call)}|${call.id}|${sinkReach(call)}|who:${who ?? ""}` },
    where: call.where,
    title: titles[shape],
    why,
    fix,
    prompt,
    caller: { who, why: shape === "c-via-b" ? `The role check reads a column the caller can change. ${SIGNUP_NOTE}` : access.why },
    // The raw field name stays in idParts only; output gets the allowlisted form (THREAT-MODEL SR-08).
    field: src.field == null ? null : P.safePath(String(src.field), "a field with an unusual name"),
    sink: { op: call.op, role: sink.role, where: call.where },
    assumptions: [],
    gaps,
    clearedBy: [],
  };
}

// What a call acts on, for its finding id: the table, RPC, admin method, bucket and storage method, or 'unknown'.
// The columns a call filters on and writes, for finding ids: "by:id+user_id|set:body" ("?" for one Rolelock can't
// name, such as a computed key or a spread).
function sinkReach(call) {
  const by = [...new Set((call.filters ?? []).map((f) => (typeof f.column === "string" ? f.column : "?")))].sort();
  let set = [];
  const n = call.payload?.node;
  const obj = n?.type === "ArrayExpression" ? n.elements?.[0] : n;
  if (obj?.type === "ObjectExpression") {
    for (const p of obj.properties ?? []) {
      if (p.type !== "ObjectProperty" && p.type !== "Property") set.push("?");
      else if (p.computed) set.push("?");
      else set.push(p.key?.type === "Identifier" ? p.key.name : p.key?.type === "StringLiteral" || p.key?.type === "Literal" ? String(p.key.value) : "?");
    }
  } else if (n) set.push("?");
  set = [...new Set(set)].sort();
  return `by:${by.join("+")}|set:${set.join("+")}`;
}

function sinkTarget(fa, call) {
  const lit = (v) => (typeof v === "string" ? v : "unknown");
  if (call.table) return `table:${schemaOf(fa, call)}.${lit(call.table.name)}`;
  if (call.rpc) return `rpc:${lit(call.rpc.name)}`;
  if (call.admin) return `admin:${lit(call.admin.method)}`;
  if (call.storage) return `storage:${lit(call.storage.bucket)}:${lit(call.storage.method)}`;
  return String(call.op ?? "unknown");
}

// The owner column for the prompt: a column the table's policies tie to auth.uid(), when there is exactly one.
function ownerHint(P, model, call, fa) {
  const owners = [...ownerColumns(model, call, fa)];
  return owners.length === 1 ? owners[0] : P.phrase("<owner column>");
}

function fieldText(P, src) {
  const f = src.field != null ? P.safePath(String(src.field), null) ?? "a field with an unusual name" : null;
  switch (src.kind) {
    case "body":
    case "text":
    case "wrapper-body":
      return f ? `${f} from the request body` : "the request body";
    case "form":
      return f ? `form field ${f}` : "a form field";
    case "query":
      return f ? `URL parameter ${f}` : "a value from the URL";
    case "path":
      return f ? `URL path value ${f}` : "a value from the URL path";
    case "header":
      return f ? `the ${f} request header` : "a request header";
    case "decoded-jwt":
      return f ? `${f} from a token read without checking its signature` : "a token read without checking its signature";
    case "user-metadata":
      return f ? `${f} from the user's own metadata, which users can set` : "the user's own metadata, which users can set";
    case "unverified-webhook":
      return "a webhook event whose signature check doesn't stop the request";
    default:
      return f ? `${f} from the request` : "a value from the request";
  }
}

function describeSink(P, call, sink) {
  const t = call.table?.name ? P.safeName(call.table.name) : "a table";
  switch (sink.role) {
    case "table":
      return "the table name itself";
    case "filter":
      return `a filter on ${t}`;
    case "or-filter":
      return `an or/filter text on ${t}, which the caller can use to add their own conditions`;
    case "payload-owner":
      return `the ${P.safeName(sink.key)} field written to ${t}`;
    case "payload-spread":
      return `a row written to ${t}, so the caller picks every column`;
    case "rpc-name":
      return "the database function name itself";
    case "rpc-arg":
      return `an argument of the database function ${call.rpc?.name ? P.safeName(call.rpc.name) : "it calls"}`;
    case "admin-id":
    case "admin-meta":
      return adminMethodText(call, P);
    case "storage-bucket":
      return "a storage bucket name";
    case "storage-path":
      return "a storage path";
    case "sql":
      return "a direct database query";
    case "fetch-url":
    case "fetch-body":
      return call.op === "fetch.auth-admin" ? "a request to the auth admin API" : "a request to the Supabase API";
    default:
      return "a database call";
  }
}

function describeKey(P, client) {
  const ks = client?.keySource ?? {};
  const prefix = client?.kind === "postgres" ? "a direct database connection built from " : "";
  switch (ks.kind) {
    case "env":
      return `${prefix}the ${P.safeName(ks.name)} environment variable${client?.privilege === "secret" && !prefix ? " (the secret key)" : ""}`;
    case "literal-secret":
      return "a secret key written in the code";
    case "literal-service-role-jwt":
      return "a service-role key written in the code";
    case "wrapper":
      return "withSupabase's admin client (the secret key)";
    default:
      return `${prefix}a key Rolelock couldn't trace`;
  }
}

// ---------- small syntax helpers ----------
const isCall = (n) => !!n && (n.type === "CallExpression" || n.type === "OptionalCallExpression");
const isMember = (n) => !!n && (n.type === "MemberExpression" || n.type === "OptionalMemberExpression");
const isFunctionNode = (n) => !!n && (n.type === "FunctionDeclaration" || n.type === "FunctionExpression" || n.type === "ArrowFunctionExpression" || n.type === "ObjectMethod" || n.type === "ClassMethod" || n.type === "ClassPrivateMethod");
const precedes = (a, b) => typeof a?.start === "number" && typeof b?.start === "number" && a.start < b.start;
const uniq = (list) => [...new Set(list)];

function unwrapExpr(n) {
  let c = n;
  for (let i = 0; i < 10 && c; i++) {
    if (c.type === "TSAsExpression" || c.type === "TSNonNullExpression" || c.type === "TSSatisfiesExpression" || c.type === "TSTypeAssertion" || c.type === "ParenthesizedExpression") c = c.expression;
    else break;
  }
  return c;
}

function propKey(m) {
  if (!m.computed) return m.property?.name ?? null;
  if (m.property?.type === "StringLiteral") return m.property.value;
  if (m.property?.type === "NumericLiteral") return String(m.property.value);
  return null;
}

function memberChain(node) {
  const keys = [];
  let cur = unwrapExpr(node);
  for (let i = 0; i < 12 && isMember(cur); i++) {
    const k = propKey(cur);
    if (k == null) return null;
    keys.unshift(k);
    cur = unwrapExpr(cur.object);
  }
  return cur?.type === "Identifier" ? { root: cur, keys } : null;
}

function literalOf(node) {
  const n = unwrapExpr(node);
  if (!n) return undefined;
  if (n.type === "StringLiteral" || n.type === "BooleanLiteral" || n.type === "NumericLiteral") return n.value;
  if (n.type === "TemplateLiteral" && n.expressions.length === 0) return n.quasis[0]?.value?.cooked ?? undefined;
  return undefined;
}

// The call an expression stands for: the call itself, `await call`, or a const bound to one (`const ok = await verify()`).
function callOf(fa, expr) {
  let n = unwrapExpr(expr);
  if (n?.type === "AwaitExpression") n = unwrapExpr(n.argument);
  if (n?.type === "Identifier") {
    const b = fa.bindingOf(n);
    if (!b || b.kind !== "const" || !b.init || (b.path ?? []).length) return null;
    n = unwrapExpr(b.init);
    if (n?.type === "AwaitExpression") n = unwrapExpr(n.argument);
  }
  return isCall(n) ? n : null;
}

function alwaysThrows(stmt) {
  if (!stmt) return false;
  if (stmt.type === "ThrowStatement") return true;
  if (stmt.type === "BlockStatement") {
    for (const s of stmt.body) {
      if (s.type === "ReturnStatement") return false;
      if (alwaysThrows(s)) return true;
    }
    return false;
  }
  if (stmt.type === "IfStatement") return alwaysThrows(stmt.consequent) && alwaysThrows(stmt.alternate);
  return false;
}

function returnsNothing(stmt) {
  if (!stmt) return false;
  if (stmt.type === "ReturnStatement") {
    const a = stmt.argument ? unwrapExpr(stmt.argument) : null;
    return !a || a.type === "NullLiteral" || (a.type === "Identifier" && a.name === "undefined");
  }
  if (stmt.type === "BlockStatement") {
    for (const s of stmt.body) if (s.type === "ReturnStatement" || s.type === "ThrowStatement") return s.type === "ThrowStatement" || returnsNothing(s);
  }
  return false;
}

function safeText(p, fallback) {
  const s = String(p ?? "");
  return /^[A-Za-z0-9_./@+-]{1,200}$/.test(s) && !s.split("/").includes("..") ? s : fallback;
}
