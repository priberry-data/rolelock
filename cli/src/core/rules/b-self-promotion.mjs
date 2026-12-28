// Check B: self-promotion ("a user can raise their own role"). PRD §4.1, §5; ARCHITECTURE A.3, A.4, A.6;
// THREAT-MODEL §5.18 (T-VER-T2, T3, T4, T8, T10), SR-11, SR-37, SR-39.
//
// Question: can a signed-in user raise their own role, admin flag, plan, credits, approval or tenant membership,
// and does anything in supabase/ trust that value?
//
// How it works, per table column:
//   1. Privileged?   By name (role, money and approval words), by enum or check values, or by use: a policy reads
//                    it from the caller's own row (a subquery tied to auth.uid()), a function a policy calls reads
//                    it, or an owner-rights function that looks at the caller reads it. Chat-message role columns
//                    are skipped only when a constraint proves chat values and nothing uses them for access.
//   2. Trusted?      A policy, a SQL function, a view's WHERE, a trigger or an edge function reads it. A column
//                    nothing reads is left alone: the gating is in client code Rolelock can't see (NOT_VISIBLE).
//   3. Self-writable through any of the six write paths (PRD §4.1 step 2):
//                    direct API write, sign-up metadata, a callable SECURITY DEFINER function, an owner-rights
//                    updatable view, delete then re-insert, a secret-key edge function writing a request value.
//   4. Cleared only by a closed list: no grant (revoked, or column grants without the column), RLS with no policy
//                    a normal user can use, a full pin in every usable permissive policy or in a restrictive one,
//                    or a guard trigger that covers the event and blocks every privileged value. Each one is
//                    returned in `cleared` (or in the finding's clearedBy) with file:line.
// Anything the rule can't prove stays a finding with a `gaps` line. Every shape starts at possible + medium.
//
// Safety: every structure keyed by repo text is a Map or Set; regexes run only on names (63 characters at most);
// repo names enter prompts and "why" text only through the name allowlist.
import { checkValues, colKey, displayKey, isCallerId, literal, rangeVarName, splitKey, strings, walk } from "../sql/ast.mjs";
import { canExecute, findFunctions, hasPrivilege, resolveRelation } from "../sql/state.mjs";
import { collectRefs } from "../sql/derive.mjs";
import { resolveDynamic } from "../sql/plpgsql.mjs";
import { tryParse, tryScan } from "../sql/parse.mjs";
import { APPROVAL_COLS, MONEY_COLS, ROLE_COLS, SAFE_VALUES, STATUS_COLS, looksPrivileged } from "../privileged.mjs";
import { trustAccepts, trustFacts } from "../sql/trust-values.mjs";
import { sqlTouchPoints } from "../ledger.mjs";
import { disposeSqlLedger } from "./b-ledger.mjs";

export const id = "b-self-promotion";
export const check = "b";
export const ready = true;
// The ledger touch points this rule gives a disposition to (core/ledger.mjs). The engine makes any it leaves without one
// NOT CHECKED.
export const ledger = Object.freeze(["S1", "S2", "S3", "S4"]);

const SEV = "medium";
const CONF = "possible";
export const shapes = Object.freeze({
  "role-self-write": { severity: SEV, confidence: CONF, title: "Any signed-in user can raise their own role" },
  "money-self-write": { severity: SEV, confidence: CONF, title: "Any signed-in user can give themselves a paid plan or credits" },
  "approval-self-write": { severity: SEV, confidence: CONF, title: "Any signed-in user can approve themselves" },
  "tenancy-self-write": { severity: SEV, confidence: CONF, title: "Any signed-in user can join another organisation's data" },
  "roles-self-insert": { severity: SEV, confidence: CONF, title: "Any signed-in user can add an admin role for themselves" },
  "membership-self-insert": { severity: SEV, confidence: CONF, title: "Any signed-in user can join another organisation's data" },
  "signup-metadata": { severity: SEV, confidence: CONF, title: "A user can set a privileged column at sign-up" },
  "definer-function": { severity: SEV, confidence: CONF, title: "A user can set a privileged column through an owner-rights function" },
  "owner-view": { severity: SEV, confidence: CONF, title: "A user can set a privileged column through an owner-rights view" },
  "edge-secret-write": { severity: SEV, confidence: CONF, title: "An edge function lets a user set a privileged column" },
});

// ---------------------------------------------------------------------------------------------------------------
// Vocabulary (PRD §4.1 step 1; analyze.mjs lines 41-45). Applied to folded identifiers only (<= 63 characters).

const NAME_OK = /^[A-Za-z_][A-Za-z0-9_$]{0,62}$/;
const ROLE_FLAGS = /^(is_admin|admin|is_super_admin|is_superadmin|super_admin|superadmin|is_superuser|superuser|is_staff|is_moderator)$/;
const STATUS_PRIV = /^(approved|active|verified|admin)$/i;
const ROLE_LABELS = /^(admin|administrator|owner|moderator|superadmin|super_admin|superuser)$/i;
const MONEY_LABELS = /^(pro|premium|enterprise)$/i;
const CHAT_VALUES = /^(user|assistant|system|tool|function|model|ai|human|bot|developer)$/i;
const CHAT_PROOF = /^(assistant|system|tool|function|model|ai|bot|developer)$/i;
// Values a user may hold without any privilege. Anything else in a value list counts as privileged.
// Literal role values that only privileged callers hold (for "admin only" policies and checks).
const PRIV_ROLE_VALUES = /^(admin|administrator|super_admin|superadmin|superuser|owner|moderator|staff|root|manager|service_role|supabase_admin)$/i;
const ADMIN_FN = /^(is_|has_|check_|current_user_is_|user_is_|auth_is_)?(super_?admin|admin|administrator|moderator|staff|superuser)(s|_user|_role|_access)?$/;
const ROLE_FN = /^(has_role|has_any_role|has_roles|check_role|user_has_role|has_permission|is_role|authorize|has_app_role|has_org_role|is_org_role)$/;
const ROLE_GETTER_FN = /^(get_)?(my_|current_user_|user_|current_)?(role|user_role|app_role)$/;
const ROLES_TABLE = /(^|_)(roles?|permissions)$/;
const OWNERISH = /^(user_id|profile_id|member_id|account_id|owner_id|uid)$/;
const NUMERIC = new Set(["int2", "int4", "int8", "integer", "smallint", "bigint", "numeric", "decimal", "float4", "float8", "real", "double precision", "money"]);
const TIME_TYPES = new Set(["timestamp", "timestamptz", "date", "time", "timetz", "interval"]);
const BOOL_TYPES = new Set(["bool", "boolean"]);
const API_ROLES = ["authenticated", "anon"];
// Schemas Supabase owns (state.mjs EXTERNAL_SCHEMAS): a view over one of their tables isn't a chain we follow.
const EXTERNAL_SCHEMAS = new Set(["auth", "storage", "extensions", "realtime", "graphql", "graphql_public", "vault", "net", "cron", "pgsodium", "supabase_functions", "pg_catalog", "information_schema", "pgbouncer"]);
const DEFAULT_SP = ["public", "extensions"];

// Who is running the statement, for guard conditions (PRD §4.1 step 4). jwtRole null = SQL NULL (no request).
const PROFILE = Object.freeze({
  api: { jwtRole: "authenticated", dbUser: "authenticated" },
  anon: { jwtRole: "anon", dbUser: "anon" },
  definer: { jwtRole: "authenticated", dbUser: undefined },
  signup: { jwtRole: null, dbUser: undefined },
  view: { jwtRole: "authenticated", dbUser: undefined },
  edge: { jwtRole: "service_role", dbUser: "service_role" },
});

// ---------------------------------------------------------------------------------------------------------------
// Small helpers

const W = (p, line) => (p && p.file ? `${p.file}:${line ?? p.line ?? 0}` : null);
// Casts, and (30 Nov 2026, H44-V2) a scalar subquery with no FROM, WHERE or other clause: (select x) is x.
const bareScalar = (x) => {
  const sel = x?.SubLink?.subLinkType === "EXPR_SUBLINK" ? x.SubLink.subselect?.SelectStmt : null;
  if (!sel || sel.fromClause?.length || sel.whereClause || sel.groupClause?.length || sel.havingClause || sel.withClause || sel.valuesLists || sel.limitCount || sel.distinctClause || (sel.op && sel.op !== "SETOP_NONE")) return null;
  const tl = sel.targetList ?? [];
  return tl.length === 1 ? tl[0].ResTarget?.val ?? null : null;
};
const unwrapCast = (n) => {
  let x = n;
  for (let i = 0; i < 8 && x; i++) {
    if (x.TypeCast) x = x.TypeCast.arg;
    else if (bareScalar(x)) x = bareScalar(x);
    else break;
  }
  return x;
};
const fnParts = (fc) => strings(fc?.funcname).map((s) => s ?? "");
const lastPart = (fc) => {
  const p = fnParts(fc);
  return p[p.length - 1] ?? "";
};
const colFields = (n) => (n?.ColumnRef ? strings(n.ColumnRef.fields) : null);
const keyOfLit = (l) => (!l ? null : l.kind === "null" ? "null" : l.kind === "string" ? `s:${l.value}` : l.kind === "number" ? `n:${l.value}` : l.kind === "bool" ? `b:${l.value}` : null);
const safeName = (n) => (NAME_OK.test(String(n ?? "")) ? String(n) : null);
// A table name for sentences: only names that pass the allowlist are shown (repo text never reaches a sentence an
// agent reads as is). Finding ids and the column object keep the real name.
const tableLabel = (key) => {
  const parts = splitKey(key);
  return parts.length && parts.every((x) => NAME_OK.test(String(x ?? ""))) ? parts.join(".") : "a table with an unusual name";
};
const uniq = (list) => [...new Set(list)];
const pushTo = (map, key, value) => {
  let a = map.get(key);
  if (!a) map.set(key, (a = []));
  a.push(value);
};

// ---------------------------------------------------------------------------------------------------------------
// Value sets: { t: 'any' } | { t: 'only', v: Set } | { t: 'except', v: Set }. Keys: 's:x', 'n:1', 'b:true', 'null',
// and 'SAFE' (the old value, the caller's own id, or a value read from a table the user can't write).

const ANY = Object.freeze({ t: "any" });
const only = (vals) => ({ t: "only", v: new Set(vals) });
const except = (vals) => ({ t: "except", v: new Set(vals) });
const NONE = () => only([]);
function rAnd(a, b) {
  if (a.t === "any") return b;
  if (b.t === "any") return a;
  if (a.t === "only" && b.t === "only") return only([...a.v].filter((x) => b.v.has(x)));
  if (a.t === "only") return only([...a.v].filter((x) => !b.v.has(x)));
  if (b.t === "only") return only([...b.v].filter((x) => !a.v.has(x)));
  return except([...a.v, ...b.v]);
}
function rOr(a, b) {
  if (a.t === "any" || b.t === "any") return ANY;
  if (a.t === "only" && b.t === "only") return only([...a.v, ...b.v]);
  if (a.t === "only") return except([...b.v].filter((x) => !a.v.has(x)));
  if (b.t === "only") return except([...a.v].filter((x) => !b.v.has(x)));
  return except([...a.v].filter((x) => b.v.has(x)));
}
const complement = (r) => (r.t === "any" ? NONE() : r.t === "only" ? except(r.v) : only(r.v));

// ---------------------------------------------------------------------------------------------------------------
// Column facts: type, finite value domain (enum labels, check values, booleans), default.

function findEnum(model, type) {
  if (!type?.name) return null;
  if (type.schema) {
    const t = model.types.get(`${type.schema}\u0000${type.name}`);
    return t ?? null;
  }
  for (const s of ["public", ...[...model.types.values()].map((x) => x.schema)]) {
    const t = model.types.get(`${s}\u0000${type.name}`);
    if (t) return t;
  }
  return null;
}

function columnInfo(model, t, col) {
  const type = col.type ?? null;
  const tn = String(type?.name ?? "").toLowerCase();
  const info = { kind: "other", domain: null, labels: [], defaultKey: null, defaultNum: null, notNull: !!col.notNull, typeName: tn };
  const def = col.default ? literal(col.default) : null;
  info.defaultKey = keyOfLit(def);
  if (def?.kind === "number") info.defaultNum = def.value;
  // What the project's own SQL grants for each value (30 Nov 2026): a word-list value is safe only if no trusted
  // comparison accepts it (sql/trust-values.mjs).
  info.trust = trustFacts(model, t.key, col.name);
  // The column's own type object when the model bound one (H3-3), else the type found by name.
  const enumT = type?.array ? null : col.typeRef ?? findEnum(model, type);
  if (BOOL_TYPES.has(tn) && !type?.array) {
    info.kind = "bool";
    info.domain = new Set(["b:true", "b:false", "null"]);
  } else if (enumT?.kind === "enum") {
    info.kind = "enum";
    info.labels = [...enumT.labels];
    info.domain = new Set([...enumT.labels.map((l) => `s:${l}`), "null"]);
  } else if (NUMERIC.has(tn) && !type?.array) info.kind = "number";
  else if (TIME_TYPES.has(tn)) info.kind = "time";
  else info.kind = "text";
  // Every CHECK must hold, so the allowed values are the intersection of every value list: the enum's labels, the
  // domain's checks and the column's own checks (Hunt round 3, H3-1). Before, the last list read won, so a stale
  // check could beat a wider one.
  const lists = [];
  if (enumT?.kind === "enum") lists.push(enumT.labels.map((l) => ({ key: `s:${l}`, label: l })));
  const asList = (vals) => vals.map((v) => ({ key: keyOfLit({ kind: typeof v === "number" ? "number" : typeof v === "boolean" ? "bool" : "string", value: v }), label: String(v) }));
  if (enumT?.kind === "domain") {
    for (const ch of enumT.checks ?? []) {
      const vals = checkValues(ch.expr ?? ch, "value");
      if (vals) lists.push(asList(vals));
    }
  }
  const checks = [...(col.checks ?? [])];
  for (const ch of t.checks ?? []) if (ch.columns?.includes(col.name) && !checks.includes(ch.expr)) checks.push(ch.expr);
  for (const ch of checks) {
    const vals = checkValues(ch, col.name);
    if (vals) lists.push(asList(vals));
  }
  if (lists.length) {
    let cur = lists[0];
    for (const l of lists.slice(1)) {
      const keys = new Set(l.map((x) => x.key));
      cur = cur.filter((x) => keys.has(x.key));
    }
    info.labels = cur.map((x) => x.label);
    info.domain = info.kind === "bool" ? new Set([...[...info.domain].filter((k) => k === "null" || cur.some((x) => x.key === k))]) : new Set([...cur.map((x) => x.key), "null"]);
  }
  return info;
}

function isSafeKey(key, info) {
  if (key === "SAFE" || key === "null") return true;
  if (key === info.defaultKey) return true;
  // (30 Nov 2026, ledger re-check) A value the project's SQL trusts (is_member() = role = 'member', tier < 2) is not
  // safe whatever the word list says. NULL and the default stay safe: every user has them, and so does a comparison
  // the default passes. When the column is also used in a way that can't be read (lower(role) = ...), check B keeps
  // the word list and does not report it; a pin that leans on such a value is NOT CHECKED (see leansOnOpen), and the
  // ledger gives NOT CHECKED for owner-rights writes of it.
  if (info.trust && trustAccepts(info.trust, key, { openCounts: false, defaultKey: info.defaultKey })) return false;
  if (key.startsWith("b:")) return key === "b:false";
  if (key.startsWith("n:")) {
    const n = Number(key.slice(2));
    return Number.isFinite(n) && n <= (info.defaultNum ?? 0);
  }
  if (key.startsWith("s:")) return SAFE_VALUES.test(key.slice(2).slice(0, 63));
  return false;
}

function privilegedDomain(info) {
  if (!info.domain) return null;
  return [...info.domain].filter((k) => !isSafeKey(k, info));
}

// A word-list value judged safe while the column is used in a way the trust reader can't read: the pin that allows
// it proves nothing either way.
function leansOnOpen(key, info) {
  return !!info.trust?.open && key !== "SAFE" && key !== "null" && key !== info.defaultKey && isSafeKey(key, info);
}
// Does this set of allowed values keep every privileged value out? A pin that holds only by leaning on such values
// records them in info.leaned, and the column is reported NOT CHECKED when nothing else was found (30 Nov 2026).
function pinned(r, info) {
  if (r.t === "any") return false;
  let ok;
  let allowed;
  if (r.t === "only") {
    ok = [...r.v].every((k) => isSafeKey(k, info));
    allowed = [...r.v];
  } else {
    const priv = privilegedDomain(info);
    ok = !!priv && priv.every((k) => r.v.has(k));
    allowed = ok ? [...info.domain].filter((k) => !r.v.has(k)) : [];
  }
  if (ok) for (const k of allowed) if (leansOnOpen(k, info)) (info.leaned ??= new Set()).add(k);
  return ok;
}

// ---------------------------------------------------------------------------------------------------------------
// Caller and TG_OP conditions: what is true for a normal signed-in user (not admin), per event and profile.

function jwtRoleSource(n) {
  const x = unwrapCast(n);
  if (x?.FuncCall) {
    const p = fnParts(x.FuncCall);
    if (p.length === 2 && p[0] === "auth" && p[1] === "role") return "jwt";
    if (p[p.length - 1] === "current_setting") {
      const arg = literal(x.FuncCall.args?.[0]);
      // The legacy per-claim setting: PostgREST (v9 and later) sets only request.jwt.claims, so this reads NULL, an
      // empty string left on a reused connection, or the role. Never the known JWT role (Hunt round 4, H4-4).
      if (arg?.value === "request.jwt.claim.role") return "legacy";
      if (arg?.value === "role") return "db";
    }
    return null;
  }
  if (x?.SQLValueFunction) {
    const op = x.SQLValueFunction.op;
    // session_user is the login role (under the API, authenticator: PostgREST switches with SET ROLE), never the API
    // role, so it is never known here (Hunt round 2, H2-3).
    if (op === "SVFOP_SESSION_USER") return "session";
    return op === "SVFOP_CURRENT_USER" || op === "SVFOP_CURRENT_ROLE" || op === "SVFOP_USER" ? "db" : null;
  }
  if (x?.A_Expr && x.A_Expr.kind === "AEXPR_OP" && strings(x.A_Expr.name)[0] === "->>" && literal(x.A_Expr.rexpr)?.value === "role") {
    // auth.jwt() ->> 'role', current_setting('request.jwt.claims', true)::jsonb ->> 'role'
    const l = unwrapCast(x.A_Expr.lexpr);
    if (l?.FuncCall) {
      const p = fnParts(l.FuncCall);
      if (p.length === 2 && p[0] === "auth" && p[1] === "jwt") return "jwt";
      if (p[p.length - 1] === "current_setting" && literal(l.FuncCall.args?.[0])?.value === "request.jwt.claims") return "jwt";
    }
  }
  return null;
}

// value of a caller source under a profile: { known, value } (value null = SQL NULL)
function ctxValue(n, profile, event) {
  const x = unwrapCast(n);
  const lit = literal(x);
  if (lit) return { known: true, value: lit.kind === "null" ? null : String(lit.value) };
  const f = colFields(x);
  if (f && f.length === 1 && f[0] === "tg_op") return event ? { known: true, value: event.toUpperCase(), kind: "tgop" } : { known: false };
  if (x?.CoalesceExpr) {
    const args = x.CoalesceExpr.args ?? [];
    for (let i = 0; i < args.length; i++) {
      const v = ctxValue(args[i], profile, event);
      if (v === null) return null;
      if (!v.known) return { known: false };
      if (v.alts) {
        // coalesce(<legacy claim>, '') : a NULL alternative takes the value of the rest of the list (H4-4).
        if (!v.alts.includes(null)) return v;
        const rest = ctxValue({ CoalesceExpr: { args: args.slice(i + 1) } }, profile, event);
        if (rest === null) return null;
        if (!rest.known || rest.alts) return { known: false };
        return { ...v, alts: v.alts.map((a) => (a === null ? rest.value : a)) };
      }
      if (v.value !== null) return v;
    }
    return { known: true, value: null };
  }
  const src = jwtRoleSource(x);
  if (!src) return null;
  if (src === "legacy") return { known: true, value: profile.jwtRole, alts: [null, "", profile.jwtRole], kind: src };
  const v = src === "jwt" ? profile.jwtRole : src === "session" ? undefined : profile.dbUser;
  return v === undefined ? { known: false, kind: src } : { known: true, value: v, kind: src };
}

// Is this a leaf whose truth depends only on who is calling (or on TG_OP)? Returns undefined when it is not such a
// leaf; otherwise true, false, 'sqlnull' or null (depends on the caller in a way we can't tell).
function ctxEval(node, profile, event, neg = false) {
  const n = unwrapCast(node);
  if (!n) return undefined;
  const lit = literal(n);
  if (lit && lit.kind === "bool") return lit.value;
  if (lit && lit.kind === "null") return "sqlnull";
  if (n.A_Expr) {
    const a = n.A_Expr;
    const op = strings(a.name)[0];
    const isSrc = (x) => {
      const u = unwrapCast(x);
      if (literal(u)) return false;
      const v = ctxValue(u, profile, event);
      return v !== null && v !== undefined;
    };
    let srcSide = null, other = null;
    if (isSrc(a.lexpr) && !literal(unwrapCast(a.lexpr))) {
      srcSide = a.lexpr;
      other = a.rexpr;
    } else if (a.rexpr && !Array.isArray(a.rexpr?.List?.items) && isSrc(a.rexpr)) {
      srcSide = a.rexpr;
      other = a.lexpr;
    }
    if (srcSide) {
      const v = ctxValue(srcSide, profile, event);
      if (!v.known) return null;
      const lits = a.kind === "AEXPR_IN" ? (other?.List?.items ?? []).map((x) => literal(x)) : [literal(unwrapCast(other))];
      if (lits.some((l) => !l)) return null;
      const vals = lits.map((l) => (l.kind === "null" ? null : String(l.value)));
      const one = (value) => {
        if (a.kind === "AEXPR_DISTINCT") return !vals.includes(value);
        if (a.kind === "AEXPR_NOT_DISTINCT") return vals.includes(value);
        if (value === null || vals.includes(null)) return "sqlnull";
        if (a.kind === "AEXPR_IN") return op === "=" ? vals.includes(value) : !vals.includes(value);
        if (a.kind === "AEXPR_OP" && op === "=") return vals[0] === value;
        if (a.kind === "AEXPR_OP" && (op === "<>" || op === "!=")) return vals[0] !== value;
        return null;
      };
      // A source with several possible values (the legacy claim setting): known only when every value gives the same
      // outcome where the leaf sits (neg: under a NOT). A NULL comparison is not true either way, so
      // "legacy = 'service_role'" is false for NULL, '' and the role alike, while "legacy <> 'service_role'" is not.
      if (v.alts) {
        const leaf = v.alts.map(one).map((r) => (r === null ? null : r === "sqlnull" ? false : r !== neg));
        if (leaf.some((x) => x === null) || !leaf.every((x) => x === leaf[0])) return null;
        return leaf[0] ? !neg : "sqlnull";
      }
      return one(v.value);
    }
  }
  // "Caller is an admin" checks are false for the normal user every path is about.
  if (isAdminCheck(n)) return false;
  if (isNotAdminCheck(n)) return true;
  return undefined;
}

// Three-valued evaluation of a whole condition for a normal user. null = unknown.
function evalBool(node, profile, event, neg = false, depth = 0) {
  const n = unwrapCast(node);
  if (!n || depth > 40) return null;
  if (n.BoolExpr) {
    const args = n.BoolExpr.args ?? [];
    if (n.BoolExpr.boolop === "NOT_EXPR") return evalBool(args[0], profile, event, !neg, depth + 1);
    const and = (n.BoolExpr.boolop === "AND_EXPR") !== neg;
    const vals = args.map((a) => evalBool(a, profile, event, neg, depth + 1));
    if (and) return vals.includes(false) ? false : vals.every((v) => v === true) ? true : null;
    return vals.includes(true) ? true : vals.every((v) => v === false) ? false : null;
  }
  const v = ctxEval(n, profile, event, neg);
  if (v === undefined || v === null) return null;
  if (v === "sqlnull") return false;
  return neg ? !v : v;
}

// ---------------------------------------------------------------------------------------------------------------
// "Only privileged callers can pass this": admin checks, service-role checks, false.

function isPrivLiteral(node) {
  const l = literal(node);
  return !!l && l.kind === "string" && PRIV_ROLE_VALUES.test(String(l.value).slice(0, 63));
}

// A value that says what role the CALLER has. Bare column references count only inside a subquery (where they read
// some table's row picked by the subquery); at the top of a policy they are the row being written, not the caller.
function roleishSource(node, depth = 0, inSub = false) {
  const n = unwrapCast(node);
  if (!n || depth > 6) return false;
  const f = colFields(n);
  if (f && f.length && inSub && ROLE_COLS.test(String(f[f.length - 1] ?? ""))) return true;
  if (jwtRoleSource(n)) return true;
  // (30 Nov 2026, ledger re-check) Every part must say the caller's role: COALESCE(app_metadata role, user_metadata
  // role) falls through to the part the user sets whenever app_metadata has no role, which is every normal user. A
  // fixed fallback counts only when it isn't a privileged value (coalesce(x, 'admin') makes everyone admin).
  if (n.CoalesceExpr) {
    const args = n.CoalesceExpr.args ?? [];
    return args.length > 0 && args.some((a) => !literal(unwrapCast(a))) && args.every((a) => {
      const l = literal(unwrapCast(a));
      return l ? !isPrivLiteral(unwrapCast(a)) : roleishSource(a, depth + 1, inSub);
    });
  }
  // auth.jwt() #>> '{app_metadata,role}': the same allowlist as -> / ->> below, through a text path.
  if (n.A_Expr && n.A_Expr.kind === "AEXPR_OP" && strings(n.A_Expr.name)[0] === "#>>") {
    const p = claimPath({ A_Expr: { ...n.A_Expr, name: [{ String: { sval: "#>" } }] } });
    return !!p && p.length > 0 && !p.some((k) => USER_META_KEYS.has(k)) && (p.length === 1 || p[0] === "app_metadata") && /role/i.test(String(p[p.length - 1]).slice(0, 63));
  }
  // A role getter (my_role(), get_user_role()) counts only when its body returns such a value (H2-4).
  if (n.FuncCall && ROLE_GETTER_FN.test(lastPart(n.FuncCall))) return resolveHelper(n.FuncCall, "role");
  if (n.A_Expr && (strings(n.A_Expr.name)[0] === "->>" || strings(n.A_Expr.name)[0] === "->")) {
    // auth.jwt() -> 'app_metadata' ->> 'role', auth.jwt() ->> 'user_role': claims users can't write. A key read
    // through user_metadata (or raw_user_meta_data) is one the user sets with auth.updateUser (H2-1).
    // (30 Nov 2026, S5) An allowlist, not a denylist: only the token's own top-level claims or its app_metadata
    // object count. #> '{user_metadata}' ->> 'role', jsonb_extract_path(...) ->> 'role' and any other base are not a
    // role the caller can't choose (v1b, v1d, v1j).
    if (callerSetClaim(n.A_Expr.lexpr) || !trustedClaimBase(n.A_Expr.lexpr)) return false;
    const lit = literal(n.A_Expr.rexpr);
    return !!lit && /role/i.test(String(lit.value).slice(0, 63));
  }
  if (n.SubLink && n.SubLink.subLinkType === "EXPR_SUBLINK") {
    const sel = n.SubLink.subselect?.SelectStmt;
    const tl = sel?.targetList;
    // A subquery reading a table says the CALLER's role only when its WHERE picks the caller's own row (Hunt round 4,
    // H4-5): (select role from profiles where id = p_admin_id) reads whichever row the caller names.
    if (sel?.fromClause?.length && !selTiedToCaller(sel)) return false;
    return tl?.length === 1 && roleishSource(tl[0].ResTarget?.val, depth + 1, true);
  }
  return false;
}

// ---------------------------------------------------------------------------------------------------------------
// Caller ties (Hunt round 4, H4-5). TIE holds the names (helper parameters bound to auth.uid() at the call site,
// variables set only from auth.uid()) that hold the caller's own id in the body being read.
// A stack, pushed and popped inside one synchronous run() (like HELPER_CTX, nothing outlives the call).
const TIE_STACK = [];
const tieHas = (name) => TIE_STACK.length > 0 && TIE_STACK[TIE_STACK.length - 1].has(name);
function isCallerKey(node, depth = 0) {
  if (isCallerId(node)) return true;
  const x = unwrapCast(node);
  if (!x || depth > 4) return false;
  if (x.NamedArgExpr) return isCallerKey(x.NamedArgExpr.arg, depth + 1);
  const f = colFields(x);
  if (f && f.length === 1 && tieHas(f[0])) return true;
  if (x.ParamRef && tieHas(`$${x.ParamRef.number}`)) return true;
  // A helper whose body only returns auth.uid() (current_user_id()).
  if (x.FuncCall && !(x.FuncCall.args ?? []).length) return resolveHelper(x.FuncCall, "uid");
  return false;
}
// Does a WHERE or JOIN conjunct of this SELECT compare one of its columns with the caller's id?
// Verifier r4 H45 (30 Nov 2026): the SELECT must read one table, and the compared name must be a column of it. With a
// second table (from profiles me, profiles a; a join on sessions) the tie may hold for a row other than the one whose
// role is read, and p_me = auth.uid() compares a parameter, which picks no row at all.
function selTiedToCaller(sel) {
  if (!sel) return false;
  const from = sel.fromClause ?? [];
  if (from.length !== 1 || !from[0]?.RangeVar) return false;
  const rv = from[0].RangeVar;
  const alias = rv.alias?.aliasname ?? rv.relname;
  const model = SEL_CTX.get(sel);
  const rel = model ? resolveRelation(model, { schema: rv.schemaname ?? null, name: rv.relname }, DEFAULT_SP) : null;
  const cols = rel?.obj?.columns ?? rel?.columns ?? null;
  const ofTable = (n) => {
    const f = colFields(unwrapCast(n));
    if (!f || f.length > 2 || (f.length === 2 && f[0] !== alias)) return false;
    if (!cols) return false;
    return cols.has(f[f.length - 1]);
  };
  const qs = conjuncts(sel.whereClause);
  // id = p_admin and p_admin = auth.uid(): a name that isn't a column of the table, set equal to the caller's id in
  // the same WHERE, is the caller's id there too.
  const extra = new Set();
  for (const c of qs) {
    const a = c.A_Expr;
    if (!a || a.kind !== "AEXPR_OP" || strings(a.name)[0] !== "=") continue;
    for (const [x, y] of [[a.lexpr, a.rexpr], [a.rexpr, a.lexpr]]) {
      const f = colFields(unwrapCast(x));
      if (f?.length === 1 && cols && !cols.has(f[0]) && isCallerKey(y)) extra.add(f[0]);
    }
  }
  if (!extra.size) return qs.some((c) => tiedConjunct(c, ofTable));
  return withTie(new Set([...(TIE_STACK.at(-1) ?? []), ...extra]), () => qs.some((c) => tiedConjunct(c, ofTable)));
}
function tiedConjunct(c, ofTable) {
  const a = c.A_Expr;
  if (!a || a.kind !== "AEXPR_OP" || strings(a.name)[0] !== "=") return false;
  return (isCallerKey(a.rexpr) && ofTable(a.lexpr) && !isCallerKey(a.lexpr)) || (isCallerKey(a.lexpr) && ofTable(a.rexpr) && !isCallerKey(a.rexpr));
}
// Variables a PL/pgSQL body sets only from the caller's id (v_uid := auth.uid(); DECLARE v uuid := auth.uid()).
function callerVars(fn) {
  const sum = fn?.body?.plpgsql;
  const out = new Set();
  if (!sum) return out;
  const sets = [...(sum.declares ?? []), ...(sum.assigns ?? [])].filter((a) => a.target?.variable);
  const bad = new Set([...(sum.intos ?? []).flatMap((a) => a.names ?? []), ...(sum.loopVars ?? []).map((a) => a.variable)]);
  for (const a of sets) if (!isCallerId(a.value)) bad.add(a.target.variable);
  for (const a of sets) if (!bad.has(a.target.variable)) out.add(a.target.variable);
  return out;
}
function withTie(names, f) {
  TIE_STACK.push(names);
  try {
    return f();
  } finally {
    TIE_STACK.pop();
  }
}

// A value the caller sets for themselves (Hunt round 2, H2-1): the token's user_metadata claim, read through any chain
// (auth.jwt() -> 'user_metadata' ->> 'role', current_setting('request.jwt.claims', true)::jsonb -> 'user_metadata'),
// or the raw_user_meta_data column. auth.updateUser({ data: { role: 'admin' } }) gives any user such a token.
const USER_META_KEYS = new Set(["user_metadata", "raw_user_meta_data"]);
// The token's own claims (auth.jwt(), current_setting('request.jwt.claims')), or a path into them through -> and #>
// whose first key is app_metadata. Nothing else is a claim the caller can't set (30 Nov 2026).
function jwtRoot(x) {
  const fc = x?.FuncCall;
  if (!fc) return false;
  const p = fnParts(fc);
  if (p.length === 2 && p[0] === "auth" && p[1] === "jwt" && !(fc.args ?? []).length) return true;
  return p[p.length - 1] === "current_setting" && (p.length === 1 || p[0] === "pg_catalog") && literal(fc.args?.[0])?.value === "request.jwt.claims";
}
function claimPath(node, depth = 0) {
  const x = unwrapCast(node);
  if (!x || depth > 12) return null;
  if (jwtRoot(x)) return [];
  const e = x.A_Expr;
  if (!e || e.kind !== "AEXPR_OP") return null;
  const op = strings(e.name)[0];
  const key = literal(unwrapCast(e.rexpr))?.value;
  if (typeof key !== "string") return null;
  const base = claimPath(e.lexpr, depth + 1);
  if (!base) return null;
  if (op === "->") return [...base, key];
  if (op === "#>") {
    const m = /^\{(.*)\}$/s.exec(key.trim());
    if (!m) return null;
    const parts = m[1].split(",").map((k) => k.trim().replace(/^"(.*)"$/s, "$1"));
    return parts.some((k) => !k) ? null : [...base, ...parts];
  }
  return null;
}
function trustedClaimBase(node) {
  const path = claimPath(node);
  return !!path && (path.length === 0 || path[0] === "app_metadata");
}
function callerSetClaim(node, depth = 0) {
  const n = unwrapCast(node);
  if (!n || depth > 12) return false;
  const f = colFields(n);
  if (f) return USER_META_KEYS.has(String(f[f.length - 1] ?? ""));
  if (n.CoalesceExpr) return (n.CoalesceExpr.args ?? []).some((a) => callerSetClaim(a, depth + 1));
  const e = n.A_Expr;
  if (e && e.kind === "AEXPR_OP" && ["->", "->>"].includes(strings(e.name)[0])) {
    const key = literal(unwrapCast(e.rexpr))?.value;
    if (typeof key === "string" && USER_META_KEYS.has(key)) return true;
    return callerSetClaim(e.lexpr, depth + 1);
  }
  return false;
}

// Helpers trusted by what their bodies do, never by their names (Hunt round 2, H2-4). kind 'admin': true only for
// admins (is_admin(), is_staff()); kind 'role': returns the caller's role (my_role()). Every overload that takes this
// many arguments must qualify. A helper that isn't in the files, or whose body can't be read, is not one.
// run() ties every function call in the model to that run's lookup context (keyed by the parse node, so nothing is
// shared between models or runs); a call it didn't see is not trusted.
const HELPER_CTX = new WeakMap(); // FuncCall node -> { model, cache: Map, busy: Set }
const SEL_CTX = new WeakMap(); // SelectStmt node -> model (selTiedToCaller reads the table's columns)
function bindHelperCalls(model) {
  const ctx = { model, cache: new Map(), busy: new Set() };
  const seen = new WeakSet();
  const stack = [model];
  while (stack.length) {
    const x = stack.pop();
    if (!x || typeof x !== "object" || seen.has(x) || ArrayBuffer.isView(x)) continue;
    seen.add(x);
    if (x instanceof Map) {
      for (const v of x.values()) stack.push(v);
      continue;
    }
    if (x instanceof Set) {
      for (const v of x) stack.push(v);
      continue;
    }
    if (x.FuncCall && typeof x.FuncCall === "object") HELPER_CTX.set(x.FuncCall, ctx);
    if (x.SelectStmt && typeof x.SelectStmt === "object") SEL_CTX.set(x.SelectStmt, model);
    for (const v of Object.values(x)) if (v && typeof v === "object") stack.push(v);
  }
}
function resolveHelper(fc, kind) {
  const HELPERS = HELPER_CTX.get(fc);
  if (!HELPERS) return false;
  const p = fnParts(fc);
  const nargs = (fc.args ?? []).length;
  // Which arguments carry the caller's id (H4-5): a helper keyed on its parameter (is_admin(_uid)) ties to the caller
  // only when the call passes auth.uid() for it.
  const mask = (fc.args ?? []).map((a) => (!a.NamedArgExpr && isCallerKey(a) ? 1 : 0)).join("");
  const ck = `${kind}\u0000${p.join("\u0000")}\u0000${nargs}\u0000${mask}`;
  if (HELPERS.cache.has(ck)) return HELPERS.cache.get(ck);
  const fns = findFunctions(HELPERS.model, p.length > 1 ? p[p.length - 2] : null, p[p.length - 1] ?? "", DEFAULT_SP).filter((f) => f.inArgs.length === nargs);
  let ok = fns.length > 0;
  for (const f of fns) {
    const bk = `${kind}\u0000${f.key}\u0000${mask}`;
    if (HELPERS.busy.has(bk)) {
      ok = false; // calls itself: not proved
      break;
    }
    HELPERS.busy.add(bk);
    try {
      const names = new Set(callerVars(f));
      f.inArgs.forEach((a, i) => {
        if (mask[i] !== "1") return;
        names.add(`$${i + 1}`);
        if (a.name) names.add(a.name);
      });
      if (!withTie(names, () => helperQualifies(f, kind))) ok = false;
    } finally {
      HELPERS.busy.delete(bk);
    }
    if (!ok) break;
  }
  HELPERS.cache.set(ck, ok);
  return ok;
}
// The values a helper returns: [{ expr, inSub, conditions }] or null when they can't all be read.
function helperReturns(f) {
  if (f.body?.read !== "full") return null;
  if (f.language === "sql") {
    const stmts = f.body.sql ?? [];
    if (stmts.length !== 1) return null;
    const sel = stmts[0].node?.SelectStmt;
    const tl = sel?.targetList ?? [];
    if (!sel || (sel.op && sel.op !== "SETOP_NONE") || tl.length !== 1 || sel.groupClause?.length || sel.valuesLists) return null;
    return [{ expr: tl[0].ResTarget?.val, inSub: !!sel.fromClause?.length, conditions: [], sel }];
  }
  if (f.language === "plpgsql") {
    const rets = f.body.plpgsql?.returns ?? [];
    if (!rets.length || rets.some((r) => !r.expr)) return null;
    return rets.map((r) => ({ expr: r.expr, inSub: false, conditions: r.conditions ?? [] }));
  }
  return null;
}
function helperQualifies(f, kind) {
  const rets = helperReturns(f);
  if (!rets) return false;
  return rets.every((r) => {
    if (kind === "uid") return isCallerKey(r.expr) && !r.sel?.fromClause?.length;
    if (kind === "rolefn") {
      const x = unwrapCast(r.expr);
      const inner = x?.SubLink?.subselect?.SelectStmt ?? null;
      const sel = r.sel?.fromClause?.length ? r.sel : inner;
      return !!sel?.fromClause?.length && selTiedToCaller(sel);
    }
    // A SQL helper reading a table counts only when it reads the caller's own row (H4-5).
    if (r.sel?.fromClause?.length && !selTiedToCaller(r.sel)) return false;
    if (kind === "role") return isNullLiteral(r.expr) || roleishSource(r.expr, 0, r.inSub);
    if (adminOnlyValue(r.expr, 0, r.inSub)) return true;
    // if <admin check> then return true; end if; return false;
    return r.conditions.some((cd) => cd.kind === "if" && cd.expr && !cd.negated && adminOnlyValue(cd.expr, 0, false));
  });
}
const isNullLiteral = (n) => literal(unwrapCast(n))?.kind === "null";
// True only for admins: an admin check, false or NULL, coalesce of those, or a scalar subquery returning one.
function adminOnlyValue(node, depth = 0, inSub = false) {
  const n = unwrapCast(node);
  if (!n || depth > 30) return false;
  const lit = literal(n);
  if (lit) return lit.kind === "null" || (lit.kind === "bool" && lit.value === false);
  if (n.CoalesceExpr) {
    const args = n.CoalesceExpr.args ?? [];
    return args.length > 0 && args.every((a) => adminOnlyValue(a, depth + 1, inSub));
  }
  if (n.SubLink && n.SubLink.subLinkType === "EXPR_SUBLINK") {
    const sel = n.SubLink.subselect?.SelectStmt;
    const tl = sel?.targetList ?? [];
    if (sel?.fromClause?.length && !selTiedToCaller(sel)) return false; // H4-5
    return tl.length === 1 && adminOnlyValue(tl[0].ResTarget?.val, depth + 1, inSub || !!sel.fromClause?.length);
  }
  return requiresPrivilege(n, depth + 1, inSub);
}

function isAdminCheck(node, depth = 0, inSub = false) {
  const n = unwrapCast(node);
  if (!n || depth > 30) return false;
  if (n.FuncCall) {
    const name = lastPart(n.FuncCall);
    // A helper named like an admin check counts only when its body is one (H2-4).
    if (ADMIN_FN.test(name)) return resolveHelper(n.FuncCall, "admin");
    if (ROLE_FN.test(name)) {
      // has_role(<user>, 'admin'): the user argument must be the caller's id (H4-5); has_role('admin') reads the
      // caller inside.
      const args = (n.FuncCall.args ?? []).map((a) => a.NamedArgExpr?.arg ?? a);
      if (!args.some((a) => isPrivLiteral(a))) return false;
      const others = args.filter((a) => !isPrivLiteral(a));
      if (!(others.length === 0 || others.some((a) => isCallerKey(a)))) return false;
      // (30 Nov 2026, k1) The name alone proves nothing: the body must read a table row tied to the caller
      // (select exists (select 1 from user_roles where user_id = _uid and role = _role)). A body that returns a constant
      // (select true), or a function the migrations don't define, is not an admin check.
      return resolveHelper(n.FuncCall, "rolefn");
    }
    return false;
  }
  if (n.A_Expr) {
    const a = n.A_Expr;
    const op = strings(a.name)[0];
    if ((a.kind === "AEXPR_OP" && op === "=") || a.kind === "AEXPR_NOT_DISTINCT") {
      if (roleishSource(a.lexpr, 0, inSub) && isPrivLiteral(a.rexpr)) return true;
      if (roleishSource(a.rexpr, 0, inSub) && isPrivLiteral(a.lexpr)) return true;
      const flagCol = (x) => {
        const f = colFields(unwrapCast(x));
        return inSub && !!f && ROLE_FLAGS.test(String(f[f.length - 1] ?? ""));
      };
      if (flagCol(a.lexpr) && literal(a.rexpr)?.value === true) return true;
      if (flagCol(a.rexpr) && literal(a.lexpr)?.value === true) return true;
    }
    if (a.kind === "AEXPR_IN" && op === "=" && roleishSource(a.lexpr, 0, inSub)) {
      const items = a.rexpr?.List?.items ?? [];
      return items.length > 0 && items.every((x) => isPrivLiteral(x));
    }
    if (a.kind === "AEXPR_OP_ANY" && op === "=" && roleishSource(a.lexpr, 0, inSub)) {
      const items = a.rexpr?.A_ArrayExpr?.elements ?? unwrapCast(a.rexpr)?.A_ArrayExpr?.elements ?? [];
      return items.length > 0 && items.every((x) => isPrivLiteral(x));
    }
    return false;
  }
  if (n.BooleanTest && n.BooleanTest.booltesttype === "IS_TRUE") {
    const f = colFields(unwrapCast(n.BooleanTest.arg));
    return inSub && !!f && ROLE_FLAGS.test(String(f[f.length - 1] ?? ""));
  }
  if (n.ColumnRef) {
    const f = colFields(n);
    return inSub && ROLE_FLAGS.test(String(f[f.length - 1] ?? ""));
  }
  if (n.SubLink && n.SubLink.subLinkType === "EXISTS_SUBLINK") {
    const sel = n.SubLink.subselect?.SelectStmt;
    const w = sel?.whereClause;
    // exists (select 1 from user_roles where role = 'admin') is true once any admin exists: only a subquery that
    // picks the caller's own row is an admin check (H4-5; round 2's "Noticed, not fixed").
    if (sel?.fromClause?.length && !selTiedToCaller(sel)) return false;
    return !!w && requiresPrivilege(w, depth + 1, true);
  }
  return false;
}

// "Caller is not an admin": (SELECT role ...) <> 'admin', auth.jwt() ->> 'role' <> 'admin'.
function isNotAdminCheck(node) {
  const a = unwrapCast(node)?.A_Expr;
  if (!a || a.kind !== "AEXPR_OP") return false;
  const op = strings(a.name)[0];
  if (op !== "<>" && op !== "!=") return false;
  return (roleishSource(a.lexpr) && isPrivLiteral(a.rexpr)) || (roleishSource(a.rexpr) && isPrivLiteral(a.lexpr));
}

// True when only privileged callers can make this expression true (so a normal user can't use the policy).
function requiresPrivilege(node, depth = 0, inSub = false) {
  const n = unwrapCast(node);
  if (!n || depth > 30) return false;
  const lit = literal(n);
  if (lit) return lit.kind === "null" || (lit.kind === "bool" && lit.value === false);
  if (n.BoolExpr) {
    const args = n.BoolExpr.args ?? [];
    if (n.BoolExpr.boolop === "AND_EXPR") return args.some((a) => requiresPrivilege(a, depth + 1, inSub));
    if (n.BoolExpr.boolop === "OR_EXPR") return args.length > 0 && args.every((a) => requiresPrivilege(a, depth + 1, inSub));
    return false;
  }
  const v = ctxEval(n, PROFILE.api, null);
  const va = ctxEval(n, PROFILE.anon, null);
  if ((v === false || v === "sqlnull") && (va === false || va === "sqlnull")) return true;
  return isAdminCheck(n, depth + 1, inSub);
}

// ---------------------------------------------------------------------------------------------------------------
// Constraint of a boolean expression on one target (a column, NEW.col, or a function argument).
// mode 'over' gives a superset of the values that make the expression TRUE (for pins); 'under' a subset (for guard
// conditions). Negation is pushed down with three-valued logic, so NULL never counts as "true".
//
// env = { isTarget(node), valueOf(node) -> key | 'UNKNOWN' | 'OLD', profile, event, info }

function oldKey(env, distinctOp) {
  // NEW.col compared with OLD.col: OLD is NULL on INSERT; on UPDATE it is the old value, which may itself be NULL
  // when the column allows it. "<>" with a NULL side is never true; IS DISTINCT FROM is null-safe.
  if (env.event === "insert") return "null";
  if (distinctOp) return "SAFE";
  return env.info?.notNull ? "SAFE" : "UNKNOWN";
}

function sat(node, env, mode, neg = false, depth = 0) {
  const unknown = () => (mode === "over" ? ANY : NONE());
  const n0 = node;
  if (!n0 || depth > 60) return unknown();
  const n = n0.TypeCast && !env.isTarget(n0) ? unwrapCast(n0) : n0;
  if (n.BoolExpr) {
    const args = n.BoolExpr.args ?? [];
    if (n.BoolExpr.boolop === "NOT_EXPR") return sat(args[0], env, mode, !neg, depth + 1);
    const and = (n.BoolExpr.boolop === "AND_EXPR") !== neg;
    const parts = args.map((a) => sat(a, env, mode, neg, depth + 1));
    return parts.length ? parts.reduce(and ? rAnd : rOr) : unknown();
  }
  const cv = ctxEval(n, env.profile, env.event, neg);
  if (cv !== undefined) {
    if (cv === null) return unknown();
    if (cv === "sqlnull") return NONE();
    return cv !== neg ? ANY : NONE();
  }
  if (env.isTarget(n)) return neg ? only(["b:false"]) : only(["b:true"]);
  if (n.BooleanTest && env.isTarget(n.BooleanTest.arg)) {
    const t = n.BooleanTest.booltesttype;
    const table = {
      IS_TRUE: [only(["b:true"]), except(["b:true"])],
      IS_NOT_TRUE: [except(["b:true"]), only(["b:true"])],
      IS_FALSE: [only(["b:false"]), except(["b:false"])],
      IS_NOT_FALSE: [except(["b:false"]), only(["b:false"])],
      IS_UNKNOWN: [only(["null"]), except(["null"])],
      IS_NOT_UNKNOWN: [except(["null"]), only(["null"])],
    }[t];
    return table ? table[neg ? 1 : 0] : unknown();
  }
  if (n.NullTest && env.isTarget(n.NullTest.arg)) {
    const isNull = n.NullTest.nulltesttype !== "IS_NOT_NULL";
    return isNull !== neg ? only(["null"]) : except(["null"]);
  }
  if (n.A_Expr) {
    const a = n.A_Expr;
    const op = strings(a.name)[0];
    const lt = env.isTarget(a.lexpr), rt = a.rexpr && !a.rexpr.List && env.isTarget(a.rexpr);
    if (lt === rt) return unknown();
    const other = lt ? a.rexpr : a.lexpr;
    const distinct = a.kind === "AEXPR_DISTINCT" || a.kind === "AEXPR_NOT_DISTINCT";
    const valueKey = (x) => {
      const v = env.valueOf(x);
      return v === "OLD" ? oldKey(env, distinct) : v;
    };
    if (a.kind === "AEXPR_OP" && (op === "=" || op === "<>" || op === "!=")) {
      const v = valueKey(other);
      if (v === "UNKNOWN") return unknown();
      if (v === "null") return NONE();
      const eq = op === "=";
      return eq !== neg ? only([v]) : except([v, "null"]);
    }
    if (distinct) {
      const v = valueKey(other);
      if (v === "UNKNOWN") return unknown();
      const isDistinct = a.kind === "AEXPR_DISTINCT";
      return isDistinct !== neg ? except([v]) : only([v]);
    }
    if ((a.kind === "AEXPR_IN" || a.kind === "AEXPR_OP_ANY") && lt) {
      const items = a.kind === "AEXPR_IN" ? a.rexpr?.List?.items ?? [] : a.rexpr?.A_ArrayExpr?.elements ?? unwrapCast(a.rexpr)?.A_ArrayExpr?.elements ?? null;
      if (!items) return unknown();
      const keys = items.map((x) => valueKey(x));
      if (keys.some((k) => k === "UNKNOWN")) return unknown();
      const positive = a.kind === "AEXPR_OP_ANY" ? op === "=" : op === "=";
      if (a.kind === "AEXPR_OP_ANY" && op !== "=") return unknown();
      const vals = keys.filter((k) => k !== "null");
      return positive !== neg ? only(vals) : except([...vals, "null"]);
    }
    return unknown();
  }
  if (n.SubLink && n.SubLink.subLinkType === "ANY_SUBLINK" && env.isTarget(n.SubLink.testexpr) && strings(n.SubLink.operName ?? [])[0] !== "<>") {
    // col IN (SELECT ...): a pin only when the query returns values the caller already holds (rows tied to the
    // caller) or literals its WHERE fixes. A readable lookup table returns every value, privileged ones too (H2-5).
    if (neg) return unknown();
    return (env.inSubquery ? env.inSubquery(n.SubLink) : null) ?? unknown();
  }
  return unknown();
}

// ---------------------------------------------------------------------------------------------------------------
// Policies

function appliesToRole(p, role) {
  return p.roles.includes(role) || p.roles.includes("public");
}

function policiesFor(t, cmd, role) {
  const out = [];
  for (const p of t.policies.values()) {
    if (!appliesToRole(p, role)) continue;
    if (p.command !== cmd && p.command !== "all") continue;
    out.push(p);
  }
  return out;
}

// The expression a new row must pass for this policy (PRD §4.1 step 2: WITH CHECK, or USING when it is absent).
const checkExpr = (p, cmd) => (cmd === "insert" ? (p.command === "insert" ? p.withCheck : p.withCheck ?? p.using) : p.withCheck ?? p.using);

function tableFromRange(model, rv) {
  const r = resolveRelation(model, { schema: rv.schemaname ?? null, name: rv.relname }, DEFAULT_SP);
  return r?.key ?? null;
}

function fromTables(model, fromClause) {
  const out = [];
  const add = (item) => {
    if (item?.RangeVar) out.push({ alias: item.RangeVar.alias?.aliasname ?? null, name: item.RangeVar.relname, key: tableFromRange(model, item.RangeVar) });
    else if (item?.JoinExpr) {
      add(item.JoinExpr.larg);
      add(item.JoinExpr.rarg);
    }
  };
  for (const x of fromClause ?? []) add(x);
  return out;
}

function conjuncts(node, out = [], depth = 0) {
  const n = unwrapCast(node);
  if (!n || depth > 40) return out;
  if (n.BoolExpr && n.BoolExpr.boolop === "AND_EXPR") for (const a of n.BoolExpr.args ?? []) conjuncts(a, out, depth + 1);
  else out.push(n);
  return out;
}

// Columns a policy reads inside subqueries, and which of those subqueries pick the caller's own row.
// Returns [{ table, column, callerTied }].
function subqueryReads(model, policyTable, expr) {
  const out = [];
  if (!expr) return out;
  walk(expr, (type, node) => {
    if (type !== "SubLink") return;
    const sel = node.subselect?.SelectStmt;
    if (!sel) return;
    const froms = fromTables(model, sel.fromClause);
    if (!froms.length) return;
    const tied = callerTiedTables(model, sel, froms);
    const r = collectRefs({ SelectStmt: sel }, { model, frames: [[{ alias: null, key: policyTable }]] });
    const keys = new Set(froms.map((x) => x.key).filter(Boolean));
    for (const c of r.columns) if (keys.has(c.table)) out.push({ table: c.table, column: c.column, callerTied: tied.has(c.table) });
  });
  return out;
}

// Tables of a subquery whose rows are tied to the caller: a WHERE or JOIN conjunct <alias>.<col> = auth.uid().
function callerTiedTables(model, sel, froms) {
  const tied = new Set();
  const joinQuals = [];
  const collectQuals = (item) => {
    if (item?.JoinExpr) {
      if (item.JoinExpr.quals) joinQuals.push(item.JoinExpr.quals);
      collectQuals(item.JoinExpr.larg);
      collectQuals(item.JoinExpr.rarg);
    }
  };
  for (const x of sel.fromClause ?? []) collectQuals(x);
  for (const c of [...conjuncts(sel.whereClause), ...joinQuals.flatMap((q) => conjuncts(q))]) {
    const a = c.A_Expr;
    if (!a || a.kind !== "AEXPR_OP" || strings(a.name)[0] !== "=") continue;
    const side = isCallerId(a.rexpr) ? a.lexpr : isCallerId(a.lexpr) ? a.rexpr : null;
    const f = colFields(unwrapCast(side));
    if (!f) continue;
    if (f.length >= 2) {
      const q = f[f.length - 2];
      const hit = froms.find((x) => x.alias === q || (!x.alias && x.name === q));
      if (hit?.key) tied.add(hit.key);
    } else if (froms.length === 1 && froms[0].key) tied.add(froms[0].key);
    else for (const x of froms) if (x.key && model.tables.get(x.key)?.columns?.has(f[0])) tied.add(x.key);
  }
  return tied;
}

// Does a subquery read the row being written (a column of t that none of its own tables has, or t.<col>)? Then the
// writer picks which rows it returns, so its value is never a pin (H2-5).
function correlatedTo(model, sel, t, froms) {
  const own = froms.map((x) => (x.key ? model.tables.get(x.key) : null));
  const shadowed = froms.some((x) => x.alias === t.name || (!x.alias && x.name === t.name));
  let hit = false;
  for (const part of [sel.whereClause, sel.havingClause, ...(sel.fromClause ?? [])]) {
    if (!part || hit) continue;
    walk(part, (type, node) => {
      if (hit) return false;
      if (type !== "ColumnRef") return;
      const f = strings(node.fields);
      const col = f[f.length - 1];
      if (typeof col !== "string") return;
      if (f.length >= 2 && f[f.length - 2] === t.name && !shadowed) hit = true;
      else if (f.length === 1 && t.columns.has(col) && !own.some((ot) => ot?.columns?.has(col))) hit = true;
    });
  }
  return hit;
}

// The table an output column of a subquery comes from (alias.col, or col with one table).
function outputTable(froms, f) {
  if (!f) return null;
  if (f.length >= 2) return froms.find((x) => x.alias === f[f.length - 2] || (!x.alias && x.name === f[f.length - 2]))?.key ?? null;
  return froms.length === 1 ? froms[0].key : null;
}

// col IN (SELECT ...) for a pin (H2-5): only(['SAFE']) when the output comes from rows tied to the caller (values the
// caller already holds: the old value, or orgs they belong to); only(literals) when the WHERE fixes the output to
// literals; null (unknown) otherwise.
function inSubqueryValues(model, sublink, t) {
  const sel = sublink.subselect?.SelectStmt;
  if (!sel || (sel.op && sel.op !== "SETOP_NONE") || sel.valuesLists) return null;
  const froms = fromTables(model, sel.fromClause);
  const tl = sel.targetList ?? [];
  if (!froms.length || froms.some((x) => !x.key) || tl.length !== 1) return null;
  if (correlatedTo(model, sel, t, froms)) return null;
  const f = colFields(unwrapCast(tl[0].ResTarget?.val));
  const src = outputTable(froms, f);
  if (src && callerTiedTables(model, sel, froms).has(src)) return only(["SAFE"]);
  if (!f) return null;
  const col = f[f.length - 1];
  // Which FROM item a column reference names: by its qualifier, or the only one. A filter on another alias of the same
  // table (r2.name = 'user') fixes nothing about r.name (verifier r2 v5d).
  const fromOf = (fields) => {
    if (fields.length >= 2) {
      const q = fields[fields.length - 2];
      const hits = froms.filter((x) => (x.alias ?? x.name) === q);
      return hits.length === 1 ? hits[0] : null;
    }
    return froms.length === 1 ? froms[0] : null;
  };
  const outFrom = fromOf(f);
  if (!outFrom) return null;
  for (const cj of conjuncts(sel.whereClause)) {
    const a = cj.A_Expr;
    if (!a) continue;
    const lf = colFields(unwrapCast(a.lexpr));
    if (!lf || lf[lf.length - 1] !== col || fromOf(lf) !== outFrom) continue;
    const op = strings(a.name)[0];
    if (a.kind === "AEXPR_OP" && op === "=") {
      const k = keyOfLit(literal(unwrapCast(a.rexpr)));
      if (k) return only([k]);
    }
    if (a.kind === "AEXPR_IN" && op === "=") {
      const keys = (a.rexpr?.List?.items ?? []).map((x) => keyOfLit(literal(unwrapCast(x))));
      if (keys.length && keys.every(Boolean)) return only(keys);
    }
  }
  return null;
}

// ---------------------------------------------------------------------------------------------------------------
// Per-model analysis cache (built once per run)

function buildIndex(model) {
  const d = model.derived;
  const policyReads = new Map(); // colKey -> [{ policy, table, callerTied }]
  for (const t of model.tables.values()) {
    for (const p of t.policies.values()) {
      for (const expr of [p.using, p.withCheck]) {
        for (const r of subqueryReads(model, t.key, expr)) pushTo(policyReads, colKey(r.table, r.column), { policy: p, table: t.key, callerTied: r.callerTied });
      }
    }
  }
  const triggersByTable = new Map();
  for (const tr of model.triggers.values()) pushTo(triggersByTable, tr.table, tr);
  return { d, policyReads, triggersByTable, guardCache: new Map(), writableCache: new Map() };
}

// Can a normal user insert or update rows of this table at all? (used for "value read from a table the user can't
// write" pins). Unknown tables (Supabase's own) count as not writable.
function tableUserWritable(model, idx, key) {
  if (idx.writableCache.has(key)) return idx.writableCache.get(key);
  idx.writableCache.set(key, true); // cycle guard: assume writable while computing
  const t = model.tables.get(key);
  let w = false;
  if (t && !t.external) {
    for (const role of API_ROLES) {
      for (const op of ["insert", "update"]) {
        if (!hasPrivilege(t, role, op).granted) continue;
        if (!t.rls.enabled) w = true;
        else if (policiesFor(t, op, role).some((p) => p.permissive && !requiresPrivilege(checkExpr(p, op)))) w = true;
      }
    }
  }
  idx.writableCache.set(key, w);
  return w;
}

function policyEnv(model, idx, t, c, info, profile) {
  const isTarget = (node) => {
    const f = colFields(node);
    if (!f || f[f.length - 1] !== c) return false;
    if (f.length === 1) return true;
    const q = f[f.length - 2];
    return q === t.name && (f.length === 2 || f[f.length - 3] === t.schema);
  };
  const valueOf = (node) => {
    const x = unwrapCast(node);
    const lit = literal(x);
    if (lit) return keyOfLit(lit);
    if (isCallerId(x)) return "SAFE";
    if (x?.FuncCall) {
      const p = fnParts(x.FuncCall);
      if (p.length === 2 && p[0] === "auth" && p[1] === "email") return "SAFE";
      const fns = findFunctions(model, p.length > 1 ? p[p.length - 2] : null, p[p.length - 1], DEFAULT_SP);
      if (fns.length && fns.every((f) => (idx.d.fnEffects.get(f.key)?.reads ?? []).some((r) => r.table === t.key && r.column === c))) return "SAFE";
      return "UNKNOWN";
    }
    if (x?.SubLink && x.SubLink.subLinkType === "EXPR_SUBLINK") return subqueryValue(model, idx, x.SubLink, t, c);
    return "UNKNOWN";
  };
  return { isTarget, valueOf, profile, event: null, info, inSubquery: (sl) => inSubqueryValues(model, sl, t) };
}

// (SELECT col FROM t WHERE ...): the old value when it reads the same column of the same table from the caller's own
// row; a safe value when it reads a table the user can't write. Never when the subquery reads the row being written
// (then the writer picks which row it returns), and the old value only from a row tied to the caller (H2-5).
function subqueryValue(model, idx, sublink, t, c) {
  const sel = sublink.subselect?.SelectStmt;
  const froms = fromTables(model, sel?.fromClause);
  const tl = sel?.targetList ?? [];
  if (froms.length !== 1 || tl.length !== 1 || !froms[0].key) return "UNKNOWN";
  const f = colFields(unwrapCast(tl[0].ResTarget?.val));
  if (!f) return "UNKNOWN";
  if (correlatedTo(model, sel, t, froms)) return "UNKNOWN";
  if (froms[0].key === t.key && f[f.length - 1] === c) return callerTiedTables(model, sel, froms).has(t.key) ? "SAFE" : "UNKNOWN";
  return tableUserWritable(model, idx, froms[0].key) ? "UNKNOWN" : "SAFE";
}

// ---------------------------------------------------------------------------------------------------------------
// Guard triggers (PRD §4.1 step 4, ARCHITECTURE A.4). Parsed PL/pgSQL, never patterns over text.

function triggerFunction(model, tr) {
  // Bound when the trigger was created (H1-2): a dropped function gives no guard, a renamed one stays the trigger's.
  if (tr.fnKey) return model.functions.get(tr.fnKey) ?? null;
  const fns = findFunctions(model, tr.function.schema, tr.function.name, tr.searchPath ?? DEFAULT_SP).filter((f) => f.inArgs.length === 0);
  return fns.length === 1 ? fns[0] : null;
}

function mentionsNew(node, c) {
  let hit = false;
  if (!node) return false;
  walk(node, (type, n) => {
    if (type !== "ColumnRef") return;
    const f = strings(n.fields);
    if (f.length === 2 && (f[0] === "new" || f[0] === "old") && f[1] === c) hit = true;
  });
  return hit;
}
function mentionsAnyRecord(node) {
  let hit = false;
  if (!node) return false;
  walk(node, (type, n) => {
    if (type !== "ColumnRef") return;
    const f = strings(n.fields);
    if (f.length === 2 && (f[0] === "new" || f[0] === "old")) hit = true;
  });
  return hit;
}

function triggerEnv(t, c, info, event, profile, model, idx) {
  const isTarget = (node) => {
    const f = colFields(node);
    return !!f && f.length === 2 && f[0] === "new" && f[1] === c;
  };
  const valueOf = (node) => {
    const x = unwrapCast(node);
    const lit = literal(x);
    if (lit) return keyOfLit(lit);
    const f = colFields(x);
    if (f && f.length === 2 && f[0] === "old" && f[1] === c) return "OLD";
    if (x?.SubLink && x.SubLink.subLinkType === "EXPR_SUBLINK") return subqueryValue(model, idx, x.SubLink, t, c);
    return "UNKNOWN";
  };
  return { isTarget, valueOf, profile, event, info, inSubquery: (sl) => inSubqueryValues(model, sl, t) };
}

// Is NEW.col := <value> a reset to something safe?
function resetValueSafe(value, env, info) {
  const x = unwrapCast(value);
  if (!x) return false;
  if (x.CoalesceExpr) return (x.CoalesceExpr.args ?? []).every((a) => resetValueSafe(a, env, info));
  const v = env.valueOf(x);
  if (v === "OLD") return true; // NULL on INSERT, the old value on UPDATE
  if (v === "UNKNOWN") return false;
  return isSafeKey(v, info);
}

const condsSat = (conds, env, mode) => {
  let r = ANY;
  for (const cd of conds) {
    if (cd.kind !== "if" || !cd.expr) return mode === "over" ? ANY : NONE();
    r = rAnd(r, sat(cd.expr, env, mode, !!cd.negated));
  }
  return r;
};

// Does trigger tr block every privileged value of t.c for this event and caller? { relevant, ok, gap }
function guardFor(model, idx, tr, t, c, info, event, profile) {
  const key = `${tr.key}\u0000${c}\u0000${event}\u0000${JSON.stringify(profile)}`;
  if (idx.guardCache.has(key)) return idx.guardCache.get(key);
  const res = guardForInner(model, idx, tr, t, c, info, event, profile);
  idx.guardCache.set(key, res);
  return res;
}

function guardForInner(model, idx, tr, t, c, info, event, profile) {
  const name = safeName(tr.name) ?? "with an unusual name";
  const where = W(tr.where);
  const fn = triggerFunction(model, tr);
  const sum = fn?.body?.read === "full" ? fn.body.plpgsql : null;
  if (!sum) return { relevant: false, ok: false };
  const whenConds = tr.when ? [{ kind: "if", expr: tr.when, negated: false }] : [];
  const blocksAll = sum.raises.some((r) => r.level === "exception" && r.conditions.every((cd) => cd.kind === "if" && cd.expr && !mentionsAnyRecord(cd.expr)));
  const relevant =
    mentionsNew(tr.when, c) ||
    sum.assigns.some((a) => a.target?.record === "new" && a.target?.field === c) ||
    [...sum.raises, ...sum.returns].some((r) => r.conditions.some((cd) => mentionsNew(cd.expr, c))) ||
    blocksAll;
  if (!relevant) return { relevant: false, ok: false };
  const g = (text) => ({ relevant: true, ok: false, gap: `The trigger ${name} (${where}) ${text}` });
  if (!tr.enabled) return g(`is disabled${tr.enabledWhere ? ` at ${W(tr.enabledWhere)}` : ""}.`);
  if (tr.where?.conditional || tr.enabledWhere?.conditional || fn.where?.conditional) return g("is created or switched on inside a conditional block, so it may not exist.");
  if (tr.level !== "row") return g("runs once per statement, so it can't check each row.");
  if (tr.timing === "instead") return { relevant: false, ok: false };
  if (!tr.events.has(event)) return g(`doesn't run on ${event.toUpperCase()}${event === "insert" ? ", so a user can insert a row (or delete theirs and insert it again) with any value" : ""}.`);
  if (event === "update" && tr.columns.length && !tr.columns.includes(c)) return g(`only runs on UPDATE OF other columns, so it never runs when only ${safeName(c) ?? "this column"} changes.`);
  // Inside an owner-rights trigger function current_user is the function's owner, not the caller (H2-3).
  const env = triggerEnv(t, c, info, event, fn.securityDefiner ? { ...profile, dbUser: undefined } : profile, model, idx);
  const swallowed = sum.returns.some((r) => r.conditions.some((cd) => cd.kind === "exception"));
  // A RAISE caught by an EXCEPTION handler that carries on (RAISE WARNING, NULL, a log insert) blocks nothing: the
  // block rolls back to its savepoint and the function goes on to RETURN NEW (Hunt round 4, H4-3).
  const caught = sum.raises.some((r) => r.level === "exception" && r.swallowed);
  const isReject = (r) => literal(r.expr)?.kind === "null" || (r.expr == null && r.retvarno === 1 && event === "update");
  const blockers = [];
  for (const r of sum.raises) if (r.level === "exception" && !swallowed && !r.swallowed) blockers.push({ conds: r.conditions, line: r.line });
  if (tr.timing === "before") {
    for (const r of sum.returns) if (isReject(r)) blockers.push({ conds: r.conditions, line: r.line });
    for (const a of sum.assigns) if (a.target?.record === "new" && a.target?.field === c && resetValueSafe(a.value, env, info)) blockers.push({ conds: a.conditions, line: a.line, reset: true });
  }
  const passes = sum.returns.filter((r) => !isReject(r));
  const retaints = sum.assigns.filter((a) => a.target?.record === "new" && a.target?.field === c && !resetValueSafe(a.value, env, info));
  let partial = false;
  for (const b of blockers) {
    let esc = complement(condsSat([...whenConds, ...b.conds], env, "under"));
    for (const r of passes) if (r.line < b.line) esc = rOr(esc, condsSat([...whenConds, ...r.conditions], env, "over"));
    for (const a of retaints) if (a.line > b.line) {
      const s = condsSat([...whenConds, ...a.conditions], env, "over");
      if (!(s.t === "only" && s.v.size === 0)) esc = ANY;
    }
    if (pinned(rOr(esc, only(["SAFE"])), info)) return { relevant: true, ok: true, where, name: tr.name, kind: b.reset ? "reset" : "raise" };
    if (esc.t !== "any") partial = true;
  }
  if (!blockers.length) return g(swallowed ? "raises an error inside a block whose exception handler returns the row, so the error is swallowed." : caught ? "raises an error inside a block whose exception handler catches it and carries on without raising again, so the error is swallowed and the row is written." : `doesn't reset or reject ${safeName(c) ?? "this column"}.`);
  const legacy = typeof fn.bodyText === "string" && /request\.jwt\.claim\.[a-z_]/i.test(fn.bodyText);
  const LEGACY = "reads the legacy request.jwt.claim.role setting, which PostgREST no longer sets (it is NULL or empty), so the check may never run. Read auth.role() or auth.jwt() ->> 'role' instead.";
  if (partial) return g(legacy ? LEGACY : `only blocks some values of ${safeName(c) ?? "this column"}, not every privileged one.`);
  if (profile === PROFILE.edge) return g("lets the service role through, and a secret-key edge function runs as the service role.");
  if (legacy) return g(LEGACY);
  return g("has a condition that is not only \"caller is not the service role\", or compares with <> so a change slips through when the old value is empty.");
}

// Is t.c guarded for event under profile? { covered, by, gaps }
function guarded(model, idx, t, c, info, event, profile) {
  const gaps = [];
  for (const tr of idx.triggersByTable.get(t.key) ?? []) {
    const r = guardFor(model, idx, tr, t, c, info, event, profile);
    if (r.ok) return { covered: true, by: { kind: "trigger", name: tr.name, where: r.where, how: r.kind }, gaps: [] };
    if (r.relevant && r.gap) gaps.push(r.gap);
  }
  return { covered: false, by: null, gaps: uniq(gaps) };
}

// ---------------------------------------------------------------------------------------------------------------
// Privilege and trust

function category(name, info, strong) {
  if (ROLE_COLS.test(name)) return "role";
  if (MONEY_COLS.test(name)) return "money";
  if (APPROVAL_COLS.test(name)) return "approval";
  if (STATUS_COLS.test(name) && info.labels.some((l) => STATUS_PRIV.test(String(l).slice(0, 63)))) return info.labels.some((l) => /^admin$/i.test(String(l))) ? "role" : "approval";
  if (info.kind === "enum" || info.labels.length) {
    if (info.labels.some((l) => ROLE_LABELS.test(String(l).slice(0, 63)))) return "role";
    if (info.labels.some((l) => MONEY_LABELS.test(String(l).slice(0, 63)))) return "money";
  }
  if (strong) return "tenancy";
  return null;
}

function isChatRole(info) {
  if (!info.labels.length) return false;
  return info.labels.every((l) => CHAT_VALUES.test(String(l).slice(0, 63))) && info.labels.some((l) => CHAT_PROOF.test(String(l).slice(0, 63)));
}

// By-use privilege (PRD §4.1 step 1): a policy reads it from the caller's own row, a function a policy calls reads
// it, or an owner-rights function that looks at the caller (or the sign-in token hook) reads it.
function strongReaders(model, idx, t, c) {
  const k = colKey(t.key, c);
  const out = [];
  for (const r of idx.d.authInputs.get(k) ?? []) {
    if (r.kind === "policy" && r.via) out.push({ kind: "policy", name: r.name, table: r.table, via: r.via, where: W(r.where) });
    if (r.kind === "function") {
      const f = model.functions.get(r.ref);
      const eff = idx.d.fnEffects.get(r.ref);
      if (f?.securityDefiner && ((eff?.callerCompares ?? []).length || /access_token_hook/.test(f.name))) out.push({ kind: "function", name: f.name, where: W(r.where) });
    }
  }
  for (const r of idx.policyReads.get(k) ?? []) if (r.callerTied) out.push({ kind: "policy", name: r.policy.name, table: r.table, where: W(r.policy.where) });
  return out;
}

// (Round 12, 30 Nov 2026) By-use privilege from an edge function: it reads the column from the caller's own row (a
// filter on the caller's id from getUser) and stops on a test that reads it (`if (profile.generations_left <= 0)
// throw`). That is the edge-function form of "a policy reads it from the caller's own row": the server decides what
// the caller may do from that value. Before, a column with a name outside the fixed list that only an edge function
// gated on had no category, so a user-writable copy of it was neither a finding nor a touch point.
function edgeStrongReaders(fns, t, c) {
  const out = [];
  if (c === "id") return out;
  for (const fa of fns ?? []) {
    if (typeof fa.gatesOnProperty !== "function" || !fa.gatesOnProperty(c)) continue;
    for (const call of fa.calls ?? []) {
      if (call.op !== "select" || call.table?.name !== t.name) continue;
      const sel = call.select;
      if (!(sel == null || (Array.isArray(sel) ? sel.includes(c) || sel.includes("*") : String(sel).includes(c) || String(sel).includes("*")))) continue;
      const own = (call.filters ?? []).some((f) => f.valueNode && (fa.valueKinds?.(f.valueNode, call) ?? []).some((k) => typeof k === "string" && k.startsWith("identity:")));
      // A client with the caller's own token and no filter reads the rows RLS gives the caller (generated code does
      // `.select("x").single()` and lets the policy pick the caller's row).
      const userScoped = call.client?.privilege === "user" && !(call.filters ?? []).length;
      if (own || userScoped) out.push({ kind: "edge-function", name: fa.name, where: call.where });
    }
  }
  return out;
}

// (Round 12, 30 Nov 2026) A value the request picks from fixed values: PLAN_CREDITS[body.plan] ?? 0,
// body.tier === "pro" ? 500 : 50, a binding set to one of those, or assigned under a test on a request value. taintOf says "clean" (each value is a constant), but
// for a privileged column the caller still chooses it, so it counts when one of the values isn't a safe one. Reads the
// expression, and a const it names, to depth 3; never into functions.
function requestChosen(fa, node, env, info, depth = 0) {
  if (!node || depth > 3 || typeof fa.taintOf !== "function") return false;
  const tainted = (n) => !!n && fa.taintOf(n, { env }).length > 0;
  let picked = false;
  const visit = (n, d) => {
    if (!n || picked || d > 3 || typeof n !== "object") return;
    if (/Function|Arrow|ObjectMethod|ClassMethod/.test(n.type ?? "")) return;
    if ((n.type === "MemberExpression" || n.type === "OptionalMemberExpression") && n.computed && tainted(n.property)) picked = true;
    else if (n.type === "ConditionalExpression" && tainted(n.test)) picked = true;
    else if (n.type === "Identifier" && typeof fa.bindingOf === "function") {
      const b = fa.bindingOf(n);
      if (!b) return;
      if (b.init && b.init !== node) visit(b.init, d + 1);
      // A later assignment under a test on a request value (let c = 50; if (tier === "pro") c = 500;), or of a
      // picked value itself.
      for (const a of (b.assignments ?? []).slice(0, 8)) {
        if (picked) break;
        const gs = typeof fa.guardsBefore === "function" ? fa.guardsBefore(a) : [];
        if (gs.some((g) => g.test && g.kind === "if-enclosing" && tainted(g.test))) picked = true;
        else visit(a, d + 1);
      }
      return;
    }
    if (picked) return;
    for (const key of ["object", "property", "test", "consequent", "alternate", "left", "right", "argument", "expression"]) {
      const ch = n[key];
      if (ch && typeof ch === "object" && ch.type) visit(ch, d);
    }
  };
  visit(node, depth);
  if (!picked) return false;
  const lits = (fa.evaluate?.(node, { env }) ?? []).filter((v) => v?.k === "lit" && !v.synth);
  const keyOf = (v) => (typeof v.value === "number" ? `n:${v.value}` : typeof v.value === "boolean" ? `b:${v.value}` : typeof v.value === "string" ? `s:${v.value}` : "null");
  return lits.length === 0 || lits.some((v) => !isSafeKey(keyOf(v), info));
}

// (Round 12) Edge functions that read the column from the caller's own row (as in edgeStrongReaders) and use it for
// something other than showing it (usesProperty), without a gate gatesOnProperty can read.
function edgeWeakReaders(fns, t, c) {
  const out = [];
  for (const fa of fns ?? []) {
    if (typeof fa.usesProperty !== "function" || !fa.usesProperty(c)) continue;
    for (const call of fa.calls ?? []) {
      if (call.op !== "select" || call.table?.name !== t.name) continue;
      const sel = call.select;
      if (!(sel == null || (Array.isArray(sel) ? sel.includes(c) || sel.includes("*") : String(sel).includes(c) || String(sel).includes("*")))) continue;
      const own = (call.filters ?? []).some((f) => f.valueNode && (fa.valueKinds?.(f.valueNode, call) ?? []).some((k) => typeof k === "string" && k.startsWith("identity:")));
      const userScoped = call.client?.privilege === "user" && !(call.filters ?? []).length;
      if (own || userScoped) out.push({ kind: "edge-function", name: fa.name, where: call.where });
    }
  }
  return out;
}

function trustReaders(model, idx, t, c, fns, guardTriggers) {
  const k = colKey(t.key, c);
  const out = [];
  const seen = new Set();
  const add = (r) => {
    const key = `${r.kind}|${r.name}|${r.where}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push(r);
  };
  const sub = new Set((idx.policyReads.get(k) ?? []).map((r) => `${r.table}\u0000${r.policy.name}`));
  for (const r of idx.d.columnReaders.get(k) ?? []) {
    if (r.kind === "policy") {
      if (r.table !== t.key || sub.has(`${r.table}\u0000${r.name}`)) add({ kind: "policy", name: r.name, table: tableLabel(r.table), where: W(r.where) });
    } else if (r.kind === "function") {
      add({ kind: "function", name: r.name, where: W(r.where) });
    } else if (r.kind === "trigger") {
      if (!guardTriggers.has(r.ref) && r.table === t.key) add({ kind: "trigger", name: r.name, where: W(r.where) });
    }
  }
  for (const r of idx.d.authInputs.get(k) ?? []) if (r.kind === "policy" && r.via) add({ kind: "policy", name: r.name, table: tableLabel(r.table), where: W(r.where), via: r.via });
  // Views: only a WHERE / HAVING read decides something; a plain column list just shows the value.
  for (const v of model.views.values()) {
    const sel = v.query?.SelectStmt;
    if (!sel || (!sel.whereClause && !sel.havingClause)) continue;
    const r = collectRefs({ SelectStmt: { ...sel, targetList: [] } }, { model });
    // A WHERE over another view reads the table column under it (H3-5).
    const hit = (x) => (x.table === t.key && x.column === c) || (model.views.has(x.table) && (() => {
      const res = resolveViewColumn(model, x);
      return !!res && res.table === t.key && res.column === c;
    })());
    if (r.columns.some(hit)) add({ kind: "view", name: v.name, where: W(v.where) });
  }
  // Edge functions: .eq('role', ...) decides something. .select('role') or .select('*') counts only when the function
  // then reads that column for something other than sending it back (the same line as for views above: a plain
  // column list just shows the value, and gating in client code is outside what files show).
  for (const fa of fns ?? []) {
    for (const call of fa.calls ?? []) {
      if (!call.table?.name || call.table.name !== t.name) continue;
      const sel = call.select;
      const selects = (call.op === "select" && (sel == null || sel.includes("*") || sel.includes(c))) || (Array.isArray(sel) && (sel.includes(c) || sel.includes("*")));
      const filters = (call.filters ?? []).some((f) => f.column === c || f.column == null);
      // An embedded resource in the select (plan:plans(*)) joins through a foreign key, so it reads key columns
      // without naming them: count it as a use.
      const embeds = Array.isArray(sel) && sel.some((x) => typeof x === "string" && x !== "*" && !t.columns.has(x));
      const used = embeds || (typeof fa.usesProperty === "function" ? fa.usesProperty(c) : true);
      if (filters || (selects && used)) add({ kind: "edge-function", name: fa.name, where: call.where });
    }
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------------------
// Write path 1 (and 5): direct UPDATE / INSERT / upsert through the API, delete then re-insert.

function grantFor(t, role, priv, c) {
  const h = hasPrivilege(t, role, priv, c);
  if (h.granted) return { granted: true, via: h.via, source: h.source, where: h.where, conditionalRevoke: false };
  // A REVOKE inside an IF in a DO block may never have run: the grant may still be there.
  for (const r of [role, "public"]) {
    const e = t.grants?.get(r)?.get(priv);
    if (e && !e.table && e.revokedAt?.conditional) return { granted: true, via: "table", source: "explicit", where: e.revokedAt, conditionalRevoke: true };
  }
  const e = t.grants?.get(role)?.get(priv) ?? t.grants?.get("public")?.get(priv);
  // columnsWhere: where the column-only grant is (the REVOKE of the table grant if there is one, else the first GRANT
  // of other columns), so a review-list row cleared by it has a file and a line (round 12).
  const columnsWhere = e && !e.table && e.columns?.size ? e.revokedAt ?? [...e.columns.values()].find(Boolean) ?? null : null;
  return { granted: false, revokedAt: e?.revokedAt ?? null, columnsOnly: !!(e && !e.table && e.columns?.size), columnsWhere };
}

function directPath(model, idx, t, c, info, op, role) {
  const res = { op, role, open: false, where: null, gaps: [], cleared: [], defaultOnly: false, rlsOff: false, grantVia: null, policies: [] };
  const grant = grantFor(t, role, op, c);
  if (!grant.granted) {
    if (grant.columnsOnly) res.cleared.push({ kind: "column-grant", name: `${op} on other columns only`, where: grant.columnsWhere ? W(grant.columnsWhere) : W(t.where) });
    else if (grant.revokedAt) res.cleared.push({ kind: "revoke", name: `${op.toUpperCase()} revoked from ${role}`, where: W(grant.revokedAt) });
    return res;
  }
  res.grantVia = grant.via;
  res.defaultOnly = grant.source === "default";
  if (grant.conditionalRevoke) res.gaps.push(`The REVOKE of ${op.toUpperCase()} at ${W(grant.where)} is inside a conditional block, so the grant may still be there.`);
  const profile = role === "anon" ? PROFILE.anon : PROFILE.api;
  const rlsOff = !t.rls.enabled || !!t.rls.where?.conditional;
  if (rlsOff) {
    res.rlsOff = true;
    if (t.rls.enabled) res.gaps.push(`Row level security is switched on inside a conditional block (${W(t.rls.where)}), so it may be off.`);
    res.where = W(t.rls.where) ?? W(t.where);
  } else {
    const env = policyEnv(model, idx, t, c, info, profile);
    const all = policiesFor(t, op, role);
    const permissive = all.filter((p) => p.permissive);
    const restrictive = all.filter((p) => !p.permissive);
    if (op === "update") {
      const reach = permissive.filter((p) => !requiresPrivilege(p.using));
      if (!reach.length) {
        res.cleared.push(permissive.length ? { kind: "policy", name: "update policies need an admin", where: W(permissive[0].where) } : { kind: "rls", name: `no ${op.toUpperCase()} policy for ${role}`, where: W(t.rls.where) });
        return res;
      }
      const restrictReach = restrictive.filter((p) => !p.where?.conditional && requiresPrivilege(p.using));
      if (restrictReach.length) {
        res.cleared.push({ kind: "policy", name: restrictReach[0].name, where: W(restrictReach[0].where), how: "restrictive, admin only" });
        return res;
      }
    }
    const usable = permissive.filter((p) => !requiresPrivilege(checkExpr(p, op)));
    if (!usable.length) {
      res.cleared.push(permissive.length ? { kind: "policy", name: permissive[0].name, where: W(permissive[0].where), how: "admin only" } : { kind: "rls", name: `no ${op.toUpperCase()} policy for ${role}`, where: W(t.rls.where) });
      return res;
    }
    for (const rp of restrictive) {
      if (rp.where?.conditional) continue;
      const ex = checkExpr(rp, op);
      if (requiresPrivilege(ex) || pinned(sat(ex, env, "over"), info)) {
        res.cleared.push({ kind: "policy", name: rp.name, where: W(rp.where), how: "restrictive pin" });
        return res;
      }
    }
    const unpinned = [];
    const pins = [];
    for (const p of usable) {
      const allowed = sat(checkExpr(p, op), env, "over");
      if (pinned(allowed, info)) pins.push({ kind: "policy", name: p.name, where: W(p.where), how: "pin" });
      else {
        unpinned.push(p);
        if (allowed.t !== "any") (res.partial ??= new Set()).add(p.name);
        if (allowed.t !== "any") res.gaps.push(`The policy ${safeName(p.name) ?? "with an unusual name"} (${W(p.where)}) only rules out some values of ${safeName(c) ?? "this column"}, not every privileged one.`);
      }
    }
    if (!unpinned.length) {
      res.cleared.push(...pins);
      return res;
    }
    res.policies = unpinned;
    res.where = W(unpinned[0].where);
    if (pins.length) res.gaps.push("Another permissive policy pins the column, but permissive policies are combined with OR, so the unpinned one is enough.");
  }
  const g = guarded(model, idx, t, c, info, op, profile);
  if (g.covered) {
    res.cleared.push(g.by);
    return res;
  }
  res.gaps.push(...g.gaps);
  res.open = true;
  return res;
}

function deleteOpen(model, t, role) {
  if (!hasPrivilege(t, role, "delete").granted) return false;
  if (!t.rls.enabled) return true;
  const all = policiesFor(t, "delete", role);
  if (all.some((p) => !p.permissive && !p.where?.conditional && requiresPrivilege(p.using))) return false;
  return all.some((p) => p.permissive && !requiresPrivilege(p.using));
}

// ---------------------------------------------------------------------------------------------------------------
// Writes inside function bodies (paths 2 and 3): follow values from a source into INSERT / UPDATE columns.

// Every INSERT / UPDATE / MERGE in a body, wherever it sits: top level, inside a WITH (data-modifying CTE), in a
// loop header or nested deeper. A statement tree too big to walk marks the body as not fully read.
const WRITE_KINDS = new Set(["InsertStmt", "UpdateStmt", "MergeStmt"]);
function bodyStatements(fn) {
  const out = [];
  let complete = true;
  const add = (node, line, conditions) => {
    const ok = walk(node, (type, n) => {
      if (WRITE_KINDS.has(type)) out.push({ node: { [type]: n }, line, conditions });
    });
    if (!ok) complete = false;
  };
  for (const s of fn.body?.sql ?? []) add(s.node, s.line, []);
  for (const s of fn.body?.plpgsql?.statements ?? []) add(s.node, s.line, s.conditions ?? []);
  return { list: out, complete };
}

// Variables that can hold a source value (v := new.raw_user_meta_data ->> 'role'; v := p_role; DECLARE v := p_role;
// SELECT p_role INTO v; FOR r IN SELECT p_role ...; FOREACH x IN ARRAY p_roles). Followed to a fixed point, so a chain
// of any length is followed.
function taintedVars(fn, isSource) {
  const vars = new Set();
  const sum = fn.body?.plpgsql;
  if (!sum) return vars;
  const steps = [
    ...(sum.declares ?? []).map((a) => ({ names: [a.target?.variable], test: () => valueFacts(a.value, isSource, vars).tainted })),
    // r.field := <source> taints the record r, so a later r.field (or r) read counts (H1-4).
    ...(sum.assigns ?? []).map((a) => ({ names: [a.target?.variable ?? (a.target?.record && a.target.record !== "new" && a.target.record !== "old" ? a.target.record : null)], test: () => valueFacts(a.value, isSource, vars).tainted })),
    // SELECT ... INTO / RETURNING ... INTO: any source value anywhere in the statement may land in the targets.
    // EXECUTE ... INTO can't be read, so its targets count as tainted.
    ...(sum.intos ?? []).map((a) => ({ names: a.names ?? [], test: () => a.dynamic || (a.nodes ?? []).some((n) => containsSource(n, isSource, vars)) })),
    ...(sum.loopVars ?? []).map((a) => ({ names: [a.variable], test: () => (a.nodes ?? []).some((n) => containsSource(n, isSource, vars)) })),
  ];
  for (let changed = true, rounds = 0; changed && rounds <= steps.length; rounds++) {
    changed = false;
    for (const st of steps) {
      const names = st.names.filter((v) => v && !vars.has(v));
      if (!names.length || !st.test()) continue;
      for (const v of names) vars.add(v);
      changed = true;
    }
  }
  return vars;
}

// A column reference that reads a tainted variable: v, or r.field for a record variable r.
const readsVar = (f, vars) => !!f && !!vars?.size && (f.length === 1 || f.length === 2) && vars.has(f[0]);

// What can a written value be? { tainted: comes from the source; choices: literal keys the source may pick between;
// partial: the value was too deep to read, so nothing can be said }
const VALUE_DEPTH = 30;
function valueFacts(node, isSource, vars, depth = 0) {
  const n = unwrapCast(node);
  if (!n) return { tainted: false, choices: [] };
  if (depth > VALUE_DEPTH) return { tainted: false, choices: [], partial: true };
  if (isSource(n)) return { tainted: true, choices: [] };
  const f = colFields(n);
  if (readsVar(f, vars)) return { tainted: true, choices: [] };
  const lit = literal(n);
  if (lit) return { tainted: false, choices: [keyOfLit(lit)] };
  if (n.CoalesceExpr) return mergeFacts((n.CoalesceExpr.args ?? []).map((a) => valueFacts(a, isSource, vars, depth + 1)));
  if (n.CaseExpr) {
    const results = (n.CaseExpr.args ?? []).map((w) => w.CaseWhen?.result).concat([n.CaseExpr.defresult ?? { A_Const: { isnull: true } }]);
    const facts = mergeFacts(results.map((r) => valueFacts(r, isSource, vars, depth + 1)));
    // The source decides which branch runs: the user can pick any result value.
    const picks = containsSource(n.CaseExpr.arg, isSource, vars) || (n.CaseExpr.args ?? []).some((w) => containsSource(w.CaseWhen?.expr, isSource, vars));
    return { tainted: facts.tainted, choices: facts.choices, chosen: picks, ...(facts.partial ? { partial: true } : {}) };
  }
  const r = sourceIn(n, isSource, vars);
  return { tainted: r.hit, choices: [], ...(r.complete ? {} : { partial: true }) };
}
function mergeFacts(list) {
  return { tainted: list.some((x) => x.tainted), choices: list.flatMap((x) => x.choices), chosen: list.some((x) => x.chosen), ...(list.some((x) => x.partial) ? { partial: true } : {}) };
}
// { hit, complete }: complete is false when the tree was too big to walk (then hit may be wrong).
function sourceIn(node, isSource, vars) {
  if (!node) return { hit: false, complete: true };
  let hit = false;
  const complete = walk(node, (type, n) => {
    if (hit) return false;
    const wrapped = { [type]: n };
    if (isSource(wrapped)) hit = true;
    if (type === "ColumnRef" && readsVar(strings(n.fields), vars)) hit = true;
  });
  return { hit, complete: hit || complete };
}
// Fails closed: a tree too big to walk counts as holding a source value.
function containsSource(node, isSource, vars) {
  const r = sourceIn(node, isSource, vars);
  return r.hit || !r.complete;
}

// Parts of a write statement that can bring in rows built from a source (FROM / USING / a merge source / WITH /
// INSERT ... SELECT's own FROM): a value read through them (s.new_role) carries the source too.
function rowSources(type, n) {
  if (type === "UpdateStmt") return [n.fromClause, n.withClause];
  if (type === "MergeStmt") return [n.sourceRelation, n.withClause];
  if (type === "InsertStmt") {
    const sel = n.selectStmt?.SelectStmt;
    return [n.withClause, sel?.fromClause, sel?.withClause];
  }
  return [];
}
const readsColumn = (v) => {
  let found = false;
  walk(v, (type) => {
    if (found) return false;
    if (type === "ColumnRef") found = true;
  });
  return found;
};

// [{ op, table, column, value, line, conditions, where }] for INSERT / UPDATE / upsert / MERGE statements in a body.
// isSource / vars (optional) mark values read through a source-built row (FROM / USING / WITH) as tainted (viaRows).
// Returns { writes, partial: [{ line, code }] }: writes into a view are not followed, so they are reported.
function bodyWrites(model, fn, isSource = null, vars = null, opts = {}) {
  const sp = fn.searchPath ?? DEFAULT_SP;
  // A function without SET search_path runs with its caller's path. Under the API that is the request's schema, then
  // [api] extra_search_path (Hunt round 4, H4-14): a name it resolves differently is written in both places.
  const paths = [sp];
  if (opts.callerPath && fn.searchPath == null) paths.push(callerSearchPath(fn, opts.api ?? null));
  const out = [];
  const partial = [];
  const stmts = bodyStatements(fn);
  if (!stmts.complete) partial.push({ line: fn.where?.line ?? 0, code: "body-too-large" });
  const items = [];
  for (const s of stmts.list) {
    const type = Object.keys(s.node)[0];
    const n = s.node[type];
    const schema = n.relation?.schemaname ?? null;
    const rels = [];
    for (const path of paths) {
      const r = n.relation?.relname ? resolveRelation(model, { schema, name: n.relation.relname }, path) : null;
      if (r && !rels.some((x) => x.key === r.key)) rels.push(r);
    }
    if (!rels.length) {
      // A write into a table the migrations don't create is never skipped silently (H4-14): Supabase's own schemas
      // excepted, nothing can be said about it.
      // An unqualified name under an explicit empty path (SET search_path = '') can only fail live.
      const failsLive = !schema && Array.isArray(fn.searchPath) && fn.searchPath.length === 0;
      if (!(schema && EXTERNAL_SCHEMAS.has(schema)) && !failsLive) partial.push({ line: s.line, code: "relation-unresolved" });
      continue;
    }
    for (const rel of rels) items.push({ s, rel });
  }
  for (const { s, rel } of items) {
    const type = Object.keys(s.node)[0];
    const n = s.node[type];
    const rowsTainted = isSource ? rowSources(type, n).some((x) => x && containsSource(x, isSource, vars)) : false;
    const viaRows = (v) => rowsTainted && !!v && !literal(unwrapCast(v)) && readsColumn(v);
    if (rel.kind !== "table") {
      // An updatable view writes through to its table: not followed here.
      if (isSource && containsSource(s.node, isSource, vars)) partial.push({ line: s.line, code: "write-through-view" });
      continue;
    }
    const t = rel.obj;
    const push = (w) => out.push({ ...w, table: t, line: s.line, conditions: s.conditions, stmt: s.node, ...(viaRows(w.value) ? { viaRows: true } : {}) });
    if (type === "InsertStmt") {
      let names = (n.cols ?? []).map((x) => x.ResTarget?.name ?? null);
      if (!names.length) names = [...t.columns.keys()];
      const sel = n.selectStmt?.SelectStmt;
      const values = new Map();
      for (const row of sel?.valuesLists ?? []) (row.List?.items ?? []).forEach((v, i) => names[i] && pushTo(values, names[i], v));
      if (!sel?.valuesLists) (sel?.targetList ?? []).forEach((rt, i) => names[i] && pushTo(values, names[i], rt.ResTarget?.val));
      // INSERT ... SELECT * / a set operation: the columns can't be matched to values one by one.
      const star = (sel?.targetList ?? []).some((rt) => (rt.ResTarget?.val?.ColumnRef?.fields ?? []).some((f) => f?.A_Star));
      if (sel && !sel.valuesLists && ((sel.op && sel.op !== "SETOP_NONE") || star)) {
        for (const c of names) if (c) push({ op: "insert", column: c, value: { SelectStmt: sel }, where: null, ...(rowsTainted ? { viaRows: true } : {}) });
      }
      for (const [col, vs] of values) for (const v of vs) push({ op: "insert", column: col, value: v, where: null });
      for (const rt of n.onConflictClause?.targetList ?? []) {
        const col = rt.ResTarget?.name;
        let v = rt.ResTarget?.val;
        const f = colFields(unwrapCast(v));
        if (f && f.length === 2 && f[0] === "excluded" && values.has(f[1])) v = values.get(f[1])[0];
        if (col) push({ op: "update", column: col, value: v, upsert: true });
      }
    } else if (type === "UpdateStmt") {
      for (const rt of n.targetList ?? []) {
        const r = rt.ResTarget;
        if (!r?.name) continue;
        push({ op: "update", column: r.name, value: r.val, whereClause: n.whereClause ?? null, multi: !!r.val?.MultiAssignRef });
      }
    } else if (type === "MergeStmt") {
      for (const wc of n.mergeWhenClauses ?? []) {
        const m = wc.MergeWhenClause;
        if (!m) continue;
        if (m.commandType === "CMD_UPDATE") {
          for (const rt of m.targetList ?? []) {
            const r = rt.ResTarget;
            if (!r?.name) continue;
            push({ op: "update", column: r.name, value: r.val, whereClause: m.condition ?? null, multi: !!r.val?.MultiAssignRef, merge: true });
          }
        } else if (m.commandType === "CMD_INSERT") {
          let names = (m.targetList ?? []).map((x) => x.ResTarget?.name ?? null);
          if (!names.length) names = [...t.columns.keys()];
          (m.values ?? []).forEach((v, i) => names[i] && push({ op: "insert", column: names[i], value: v, where: null, merge: true }));
        }
      }
    }
  }
  return { writes: out, partial };
}

// The path an API request gives a function without SET search_path (H4-14): its own schema when that isn't public
// (the request's schema), the exposed schemas, then [api] extra_search_path. Defaults follow supabase init.
function callerSearchPath(fn, api) {
  const own = fn.schema && fn.schema !== "public" ? [fn.schema] : [];
  return uniq([...own, ...(api?.schemas ?? ["public", "graphql_public"]), ...(api?.extraSearchPath ?? ["public", "extensions"])]);
}

// Dynamic SQL (EXECUTE) in a body we otherwise follow: only a read-only statement we can see is safe to skip.
function unreadDynamic(fn) {
  const out = [];
  for (const d of fn.body?.plpgsql?.dynamic ?? []) {
    const r = resolveDynamic(d);
    let stmts = null;
    if (r.kind === "resolved") {
      const p = r.sql.map((sql) => tryParse(sql));
      if (p.every((x) => x.ok)) stmts = p.flatMap((x) => (x.value.stmts ?? []).map((st) => st.stmt));
    } else if (r.shape?.stmt && !/%s/.test(String(literal(isFormat(d.expr)?.args?.[0])?.value ?? "%s"))) stmts = [r.shape.stmt];
    const readOnly = stmts && stmts.length > 0 && stmts.every((st) => st.SelectStmt && !hasWrite(st));
    if (!readOnly) out.push({ line: d.line ?? fn.where?.line ?? 0, code: "dynamic-sql" });
  }
  return out;
}
const isFormat = (n) => {
  const fc = n?.FuncCall;
  if (!fc) return null;
  const p = strings(fc.funcname);
  return p[p.length - 1] === "format" ? fc : null;
};
function hasWrite(node) {
  let found = false;
  const ok = walk(node, (type) => {
    if (found) return false;
    if (WRITE_KINDS.has(type) || type === "DeleteStmt") found = true;
  });
  return found || !ok;
}

// ---------------------------------------------------------------------------------------------------------------
// The rule

export function run(model, fns, config, ctx) {
  bindHelperCalls(model);
  const outcomes = new Set();
  const out = runInner(model, fns, config, ctx, outcomes);
  // Dispositions for every SQL touch point (S1-S4): this rule's findings, positive proofs, or not-checked.
  const idx = buildIndex(model);
  // The ledger's S1 set must cover every column this rule treats as privileged, not only the fixed name list: an
  // enum column whose labels say admin, a column trusted by use (org_role, clearance). The touch points are listed
  // again with those columns added, and the engine reads this ledger (30 Nov 2026). Adding columns only adds touch
  // points, so it can only move a verdict away from CLEAR.
  const led = sqlTouchPoints(model, { privileged: privilegedColumnSet(model, idx, fns) });
  model.ledger = led;
  out.dispositions = disposeSqlLedger(model, led, {
    candidates: out.candidates,
    outcomes,
    fns,
    tableOpenFor: (t, op) => tableOpenFor(model, t, op),
    newColumnPinnedToCaller: (t, col, op) => newColumnPinnedToCaller(model, idx, t, col, op),
  });
  return out;
}

// Every ancestor of a partition or inheritance child, at any depth (30 Nov 2026: a leaf two levels down is read with
// the readers of its grandparent too; one level was read before, h1-5.f).
function ancestorsOf(model, t) {
  const out = [];
  const seen = new Set([t.key]);
  const queue = [...(t.parentKeys ?? [])];
  while (queue.length && out.length < 64) {
    const k = queue.shift();
    if (seen.has(k)) continue;
    seen.add(k);
    const p = model.tables.get(k);
    if (!p) continue;
    out.push(p);
    queue.push(...(p.parentKeys ?? []));
  }
  return out;
}

// Every column this rule gives a category (role, money, approval, tenancy), whether or not a reader trusts it, as
// "<tableKey>\0<column>" keys. Generated columns count too (their value comes from the row's other columns).
function privilegedColumnSet(model, idx, fns) {
  const out = new Set();
  for (const t of model.tables.values()) {
    if (t.external) continue;
    const parents = ancestorsOf(model, t);
    for (const [c, col] of t.columns) {
      const info = columnInfo(model, t, col);
      const strong = [...strongReaders(model, idx, t, c), ...edgeStrongReaders(fns, t, c), ...parents.filter((pt) => pt.columns.has(c)).flatMap((pt) => strongReaders(model, idx, pt, c))];
      const byUseOk = strong.length > 0 && c !== "id" && !col.identity && info.kind !== "time";
      if (category(c, info, byUseOk)) out.add(`${t.key}\u0000${c}`);
    }
  }
  return out;
}

function runInner(model, fns, config, ctx, outcomes = new Set()) {
  const idx = buildIndex(model);
  const candidates = [];
  const cleared = [];

  // Columns a function body or the sign-up trigger writes, keyed by table, for paths 2 and 3.
  const notChecked = [];
  const signupWrites = collectSignupWrites(model, notChecked);
  const api = config?.api ?? null;
  const definerWrites = collectDefinerWrites(model, notChecked, api, outcomes);
  const triggerWrites = collectDefinerTriggerWrites(model, idx, notChecked, api);
  const triggerSets = collectTriggerSets(model, idx, notChecked);
  notChecked.push(...unresolvedViews(model));
  notChecked.push(...unknownColumnTables(model));

  for (const t of model.tables.values()) {
    if (t.external || t.kind === "matview") continue;
    const schema = model.schemas.get(t.schema);
    if (schema?.exposure === "internal") continue;
    const guardTriggers = new Set();
    // A partition or inheritance child (H1-5): what reads the parent's column trusts the rows written through the
    // child too, so the child's column is judged with the parent's readers as well as its own.
    const parents = ancestorsOf(model, t);
    for (const [c, col] of t.columns) {
      if (col.generated) continue;
      const info = columnInfo(model, t, col);
      const strong = [...strongReaders(model, idx, t, c), ...edgeStrongReaders(fns, t, c), ...parents.filter((pt) => pt.columns.has(c)).flatMap((pt) => strongReaders(model, idx, pt, c))];
      const byUseOk = strong.length > 0 && c !== "id" && !col.identity && info.kind !== "time";
      const cat = category(c, info, byUseOk);
      if (!cat) {
        // (Round 12) The backstop for gates written in shapes gatesOnProperty doesn't read: a column an edge function
        // reads from the caller's own row and uses (not only shows). If users can write it, the place goes on the
        // review list (read, couldn't prove), never a finding and never silence.
        const weak = c !== "id" && !col.identity && info.kind !== "time" ? edgeWeakReaders(fns, t, c) : [];
        if (weak.length) {
          const wb = { t, c, col, info, cat: "tenancy", trusted: weak, colRef: { table: displayKey(t.key), column: c, impact: "tenancy" }, schema };
          const wo = analyseColumn(model, idx, wb, fns, signupWrites, definerWrites, ctx, triggerWrites, triggerSets, { outcomes: new Set() });
          const seenAt = new Set();
          for (const cand of wo.candidates) {
            const m = typeof cand.where === "string" ? /^(.*):(\d+)$/.exec(cand.where) : null;
            const file = m ? m[1] : t.where?.file ?? null;
            const line = m ? Number(m[2]) : t.where?.line ?? null;
            if (!file || seenAt.has(`${file}:${line}`)) continue;
            seenAt.add(`${file}:${line}`);
            notChecked.push({ cause: "privileged-write-value-unproven", file, line, detail: `${tableLabel(t.key)}.${safeName(c) ?? "a column"}: users can write it, and the edge function ${safeName(weak[0].name) ?? "with an unusual name"} reads it from their own row; Rolelock can't tell whether it decides what they may do` });
          }
        }
        continue;
      }
      if (cat === "role" && !strong.length && isChatRole(info) && !ROLE_FLAGS.test(c)) continue;
      // Triggers that guard this column read it only to protect it: that isn't trust.
      for (const tr of idx.triggersByTable.get(t.key) ?? []) {
        for (const ev of ["insert", "update"]) if (guardFor(model, idx, tr, t, c, info, ev, PROFILE.api).relevant) guardTriggers.add(tr.key);
      }
      const trusted = [...trustReaders(model, idx, t, c, fns, guardTriggers), ...parents.filter((pt) => pt.columns.has(c)).flatMap((pt) => trustReaders(model, idx, pt, c, fns, guardTriggers))];
      if (!trusted.length) {
        // Nothing in supabase/ gates on it, so it isn't a finding: the app's own code may, and Rolelock doesn't read that.
        // If users can write it, it goes on the review list (25 Dec 2026: users who can set their own subscriptions.plan
        // got CLEAR). A role on a table with nobody's id in it is a job title, and a status,
        // limit or plan_id away from a table about people is ordinary data.
        if (ABOUT_PEOPLE.test(t.name) || (cat === "role" ? [...t.columns.keys()].some((k) => PERSON_ID.test(k)) : !COMMON_NAME.test(c))) unusedButWritable(model, idx, { t, c, col, info, cat, schema }, { fns, signupWrites, definerWrites, ctx, triggerWrites, triggerSets }, notChecked);
        continue;
      }
      const colRef = { table: displayKey(t.key), column: c, impact: cat };
      const base = { t, c, col, info, cat, trusted, colRef, schema };
      const out = analyseColumn(model, idx, base, fns, signupWrites, definerWrites, ctx, triggerWrites, triggerSets, { outcomes });
      candidates.push(...out.candidates);
      if (!out.candidates.length) for (const cl of out.cleared) cleared.push({ ...cl, column: `${displayKey(t.key)}.${c}` });
      if (!out.candidates.length && info.leaned?.size) {
        const vals = [...info.leaned].map((k) => (/^[sn]:[A-Za-z0-9_]{1,40}$/.test(k) ? `'${k.slice(2)}'` : "a fixed value"));
        notChecked.push({ cause: "privileged-write-value-unproven", file: t.where?.file ?? null, line: t.where?.line ?? null, detail: `${tableLabel(t.key)}.${safeName(c) ?? "a column"}: a policy lets users set ${uniq(vals).join(", ")}, and the column is read in a way Rolelock can't evaluate` });
      }
    }
  }

  notChecked.push(...edgeWritesUnknownTables(model, fns, ctx));

  // Custom claims written from SQL (Hunt round 4, H4-2). A policy or helper that reads auth.jwt() -> 'app_metadata'
  // trusts auth.users.raw_app_meta_data: users can't write it through Auth, but an owner-rights function they may
  // call, or the sign-up trigger, can copy a value they choose into it. Their next token then carries it.
  const appReaders = appMetadataReaders(model);
  const au = appReaders.length ? model.tables.get("auth\u0000users") : null;
  if (au) {
    const c = "raw_app_meta_data";
    const col = au.columns.get(c) ?? { name: c, type: { schema: null, name: "jsonb", array: false }, default: null, notNull: false, checks: [] };
    const info = columnInfo(model, au, col);
    const base = { t: au, c, col, info, cat: "role", trusted: appReaders, colRef: { table: "auth.users", column: c, impact: "role" }, schema: { exposure: "exposed" } };
    const signupAll = [...signupWrites, ...collectSignupAssigns(model, c, notChecked)];
    const out = analyseColumn(model, idx, base, [], signupAll, definerWrites, ctx, triggerWrites, [], { claimsOnly: true, outcomes });
    candidates.push(...out.candidates);
    if (!out.candidates.length) for (const cl of out.cleared) cleared.push({ ...cl, column: `auth.users.${c}` });
  }
  return { candidates, cleared, notChecked };
}

const ABOUT_PEOPLE = /(^|_)(user|profile|account|member|membership|subscriber|subscription)s?($|_)/i;
const COMMON_NAME = /^(status|subscription|premium|max_.*|quota.*|plan_.*|.*_(start|end)(_date)?)$/i;
const PERSON_ID = /^(user_id|owner_id|auth_user_id|profile_id|member_id|account_id|uid|user_uuid)$/i;
function unusedButWritable(model, idx, { t, c, col, info, cat, schema }, { fns, signupWrites, definerWrites, ctx, triggerWrites, triggerSets }, notChecked) {
  const stub = [{ kind: "edge-function", name: "your app", where: null }];
  const base = { t, c, col, info, cat, trusted: stub, colRef: { table: displayKey(t.key), column: c, impact: cat }, schema };
  const out = analyseColumn(model, idx, base, fns, signupWrites, definerWrites, ctx, triggerWrites, triggerSets, { outcomes: new Set() });
  const cand = out.candidates.find((x) => ["direct", "rls-off"].includes(x.writePath?.kind));
  if (!cand) return;
  const m = typeof cand.where === "string" ? /^(.*):(\d+)$/.exec(cand.where) : null;
  const at = { file: m ? m[1] : t.where?.file ?? null, line: m ? Number(m[2]) : t.where?.line ?? null };
  const name = `${tableLabel(t.key)}.${safeName(c) ?? "a column"}`;
  // One policy usually opens several columns: one line on the review list, naming each.
  const same = notChecked.find((n) => n.cause === "user-writable-column" && n.file === at.file && n.line === at.line);
  if (same) same.detail = same.detail.length + name.length > 74 ? same.detail.replace(/( and more)?$/, " and more") : `${same.detail}, ${name}`;
  else notChecked.push({ cause: "user-writable-column", ...at, detail: name });
}

// Path 6 can only judge a table the project's migrations create (Hunt round 4, H4-13). A secret- or unknown-key edge
// function that writes a request value into a privileged-looking column (role, is_admin, plan, credits, approved,
// status...) of a table no model view creates (the migrations live in another supabase/ folder, or the repo holds
// functions only) is NOT CHECKED, never CLEAR. The H3-11 rule: a table no migration creates must not lead to a clear.
function edgeWritesUnknownTables(model, fns, ctx) {
  const out = [];
  const known = ctx?.knownRelations ?? null;
  for (const fa of fns ?? []) {
    for (const call of fa.calls ?? []) {
      if (call.client?.privilege !== "secret" && call.client?.privilege !== "unknown") continue;
      if (!["update", "insert", "upsert"].includes(call.op) || typeof call.table?.name !== "string") continue;
      const st = call.steps?.[0];
      const sch = st?.method === "schema" && st.args?.[0]?.type === "StringLiteral" ? st.args[0].value : "public";
      const key = `${sch}\u0000${call.table.name}`;
      if (model.tables.has(key) || model.views.has(key) || known?.has(key)) continue;
      // (30 Nov 2026, H413-V4/V5) With no schema, a name outside the fixed list can still be privileged (is_owner,
      // org_role, team_id): any key with such a part, or a key Rolelock can't name, counts.
      const hit = (call.payload?.keys ?? []).some((k) => (k.spread || typeof k.key !== "string" || looksPrivileged(k.key)) && fa.taintOf(k.node, { env: k.env ?? call.env ?? null }).length > 0);
      if (!hit) continue;
      out.push({ cause: "rule-partial", file: call.file ?? null, line: call.line ?? null, detail: "edge-write-table-unknown", name: fa.name });
    }
  }
  return out;
}

// Policies and functions that read the token's app_metadata claim (auth.jwt() -> 'app_metadata' ..., the same through
// current_setting('request.jwt.claims', true)::jsonb, or a #> / #>> path starting at app_metadata).
function readsAppMetadataClaim(node) {
  let hit = false;
  walk(node, (type, n) => {
    if (hit) return false;
    if (type !== "A_Expr" || n.kind !== "AEXPR_OP") return;
    const op = strings(n.name)[0];
    if (!["->", "->>", "#>", "#>>"].includes(op)) return;
    const key = literal(unwrapCast(n.rexpr))?.value;
    const first = op.startsWith("#") ? String(key ?? "").replace(/^\{\s*"?/, "").split(/[",}\s]/)[0] : key;
    if (first !== "app_metadata") return;
    const l = unwrapCast(n.lexpr);
    const fc = l?.FuncCall;
    if (isJwtCall(l) || (fc && lastPart(fc) === "current_setting" && literal(fc.args?.[0])?.value === "request.jwt.claims")) hit = true;
  });
  return hit;
}
function appMetadataReaders(model) {
  const out = [];
  for (const t of model.tables.values()) {
    for (const p of t.policies?.values() ?? []) {
      if ([p.using, p.withCheck].some((e) => e && readsAppMetadataClaim(e))) out.push({ kind: "policy", name: p.name, table: tableLabel(t.key), where: W(p.where) });
    }
  }
  for (const f of model.functions.values()) {
    const nodes = [...(f.body?.sql ?? []).map((x) => x.node), ...(f.body?.plpgsql?.statements ?? []).map((x) => x.node), ...(f.body?.plpgsql?.exprs ?? []).map((x) => x.node)];
    if (nodes.some((n) => n && readsAppMetadataClaim(n))) out.push({ kind: "function", name: f.name, where: W(f.where) });
  }
  return out;
}
// The BEFORE form of the sign-up path for one auth.users column: NEW.<column> := <value> in a BEFORE INSERT OR UPDATE
// row trigger on auth.users, from caller-set metadata (H4-2). Shaped like collectSignupWrites' entries.
function collectSignupAssigns(model, column, notChecked = []) {
  const out = [];
  const au = model.tables.get("auth\u0000users");
  for (const tr of model.triggers.values()) {
    if (tr.table !== "auth\u0000users" || tr.timing !== "before" || tr.level !== "row") continue;
    if (!tr.events.has("insert") && !tr.events.has("update")) continue;
    if (!tr.enabled && !tr.enabledWhere?.conditional) continue;
    const fn = triggerFunction(model, tr);
    const sum = fn?.body?.plpgsql;
    if (!sum) continue;
    const vars = taintedVars(fn, isCallerMeta);
    for (const a of sum.assigns ?? []) {
      if (a.target?.record !== "new" || a.target.field !== column) continue;
      const facts = a.value ? valueFacts(a.value, isCallerMeta, vars) : { tainted: false, choices: [], partial: true };
      if (facts.partial) notChecked.push(...unreadEntries(fn, [{ line: a.line, code: "value-too-deep" }]));
      if (!facts.tainted && !facts.chosen) continue;
      const events = [...tr.events].filter((e) => e === "insert" || e === "update");
      for (const op of events) out.push({ op, column, value: a.value, table: au, line: a.line, conditions: a.conditions, trigger: tr, fn, facts, events });
    }
  }
  return out;
}

// A body this rule must follow but can't fully read (dynamic SQL, a value too deep, a write through a view):
// reported as not checked, naming the function, so the verdict can't be CLEAR.
function unreadEntries(fn, list) {
  return list.map((u) => ({ cause: "function-body-unread", file: fn.where?.file ?? null, line: u.line ?? fn.where?.line ?? null, detail: u.code, name: fn.name }));
}

// Values the signed-in user sets for themselves at any time (auth.updateUser({ data })), so a privileged column
// copied from them is self-writable (Hunt round 1, H1-3): raw_user_meta_data read through any qualifier (NEW, an
// auth.users alias, a bare name), the whole NEW row turned into JSON (to_jsonb(new) and friends), and the token's
// user_metadata claim (auth.jwt() -> 'user_metadata').
const ROW_JSON_FNS = new Set(["to_jsonb", "to_json", "row_to_json", "hstore", "jsonb_populate_record", "json_populate_record"]);
const isJwtCall = (n) => {
  const p = strings(unwrapCast(n)?.FuncCall?.funcname);
  return p.length > 0 && p[p.length - 1] === "jwt" && (p.length === 1 || p[p.length - 2] === "auth");
};
function isCallerMeta(n) {
  const x = unwrapCast(n);
  if (!x) return false;
  const f = colFields(x);
  if (f) return f[f.length - 1] === "raw_user_meta_data";
  if (x.FuncCall) {
    const p = strings(x.FuncCall.funcname);
    if (ROW_JSON_FNS.has(p[p.length - 1]) && (x.FuncCall.args ?? []).some((a) => {
      const af = colFields(unwrapCast(a));
      return !!af && ((af.length === 1 && af[0] === "new") || (af.length === 2 && af[0] === "new" && af[1] === "*"));
    })) return true;
  }
  const e = x.A_Expr;
  if (e && e.kind === "AEXPR_OP" && ["->", "->>"].includes(strings(e.name)[0]) && isJwtCall(e.lexpr)) {
    const key = literal(unwrapCast(e.rexpr))?.value;
    if (key === "user_metadata") return true;
  }
  return false;
}
// Does any part of the body read caller-set metadata? (for owner-rights functions without arguments)
function bodyReadsCallerMeta(fn) {
  const nodes = [...(fn.body?.sql ?? []).map((s) => s.node), ...(fn.body?.plpgsql?.statements ?? []).map((s) => s.node), ...(fn.body?.plpgsql?.exprs ?? []).map((e) => e.node)];
  return nodes.some((n) => containsSource(n, isCallerMeta, null));
}

// DECLARE x ALIAS FOR $1 (or ALIAS FOR p_name): the alias isn't a datum in the parsed function, so it is read from
// the body's tokens before the first BEGIN (H1-4). Returns Map<alias, target text>.
function plpgsqlAliases(fn) {
  const out = new Map();
  if (fn.language !== "plpgsql" || typeof fn.bodyText !== "string" || fn.bodyText.length > 200000) return out;
  const t = tryScan(fn.bodyText);
  if (!t.ok) return out;
  const unq = (x) => (x.startsWith('"') && x.endsWith('"') ? x.slice(1, -1) : x.toLowerCase());
  const toks = t.value.filter((x) => x.tokenName !== "SQL_COMMENT" && x.tokenName !== "C_COMMENT").map((x) => String(x.text));
  for (let i = 0; i + 3 < toks.length; i++) {
    if (toks[i].toLowerCase() === "begin") break;
    if (toks[i + 1].toLowerCase() === "alias" && toks[i + 2].toLowerCase() === "for") out.set(unq(toks[i]), unq(toks[i + 3]));
  }
  return out;
}
const PARAM_TEXT = /^[$]([0-9]{1,3})$/;

function collectSignupWrites(model, notChecked = []) {
  const out = [];
  const isMeta = isCallerMeta;
  for (const tr of model.triggers.values()) {
    if (tr.table !== "auth\u0000users" || tr.timing === "instead") continue;
    if (!tr.events.has("insert") && !tr.events.has("update")) continue;
    if (!tr.enabled && !tr.enabledWhere?.conditional) continue;
    const fn = triggerFunction(model, tr);
    if (!fn) continue;
    const vars = taintedVars(fn, isMeta);
    const bw = bodyWrites(model, fn, isMeta, vars);
    const unread = [...bw.partial, ...unreadDynamic(fn)];
    for (const w of bw.writes) {
      const facts = w.viaRows ? { tainted: true, choices: [] } : w.value ? valueFacts(w.value, isMeta, vars) : { tainted: false, choices: [] };
      if (facts.partial) unread.push({ line: w.line, code: "value-too-deep" });
      if (!facts.tainted && !facts.chosen) continue;
      out.push({ ...w, trigger: tr, fn, facts, events: [...tr.events].filter((e) => e === "insert" || e === "update") });
    }
    notChecked.push(...unreadEntries(fn, unread));
  }
  return out;
}

function collectDefinerWrites(model, notChecked = [], api = null, outcomes = null) {
  const out = [];
  for (const fn of model.functions.values()) {
    if (!fn.securityDefiner || fn.returnsTrigger) continue;
    if (model.schemas.get(fn.schema)?.exposure === "internal") continue;
    const roles = API_ROLES.filter((r) => canExecute(fn, r).granted);
    if (!roles.length) continue;
    const argNames = new Map(fn.inArgs.map((a, i) => [a.name ?? `$${i + 1}`, i + 1]));
    for (const [alias, target] of plpgsqlAliases(fn)) {
      const m = PARAM_TEXT.exec(target);
      if (m && Number(m[1]) >= 1 && Number(m[1]) <= fn.inArgs.length) argNames.set(alias, Number(m[1]));
      else if (argNames.has(target)) argNames.set(alias, argNames.get(target));
    }
    // An argument, a field of a row or composite argument (p.role, (p).role, ($1).role), or the function-qualified
    // argument (H1-4); or caller-set metadata (H1-3), which an owner-rights function without arguments can copy too.
    const isArg = (n) => {
      const x = unwrapCast(n);
      if (!x) return false;
      if (x.ParamRef) return (x.ParamRef.number ?? 0) >= 1 && (x.ParamRef.number ?? 0) <= fn.inArgs.length;
      if (x.A_Indirection) return isArg(x.A_Indirection.arg);
      const f = colFields(x);
      if (!f) return isCallerMeta(x);
      if (f.length === 1) return argNames.has(f[0]) || isCallerMeta(x);
      if (argNames.has(f[0])) return true;
      if (f[0] === fn.name && argNames.has(f[1])) return true;
      return isCallerMeta(x);
    };
    // Functions without arguments are read too (Hunt round 4, H4-1): become_admin() can write a fixed privileged
    // value ('admin', true) into the caller's own row. Path 3 keeps such a write only when the value isn't a safe one
    // for the column and no admin check runs first.
    const vars = taintedVars(fn, isArg);
    const bw = bodyWrites(model, fn, isArg, vars, { callerPath: true, api });
    const unread = [...bw.partial, ...unreadDynamic(fn)];
    const fresh = freshRowVars(fn);
    for (const w of bw.writes) {
      const facts = w.multi || w.viaRows ? { tainted: true, choices: [] } : w.value ? valueFacts(w.value, isArg, vars) : { tainted: false, choices: [] };
      if (facts.partial) unread.push({ line: w.line, code: "value-too-deep" });
      if (!facts.tainted && !facts.chosen) {
        if (!facts.choices.length) continue;
        if (bootstrapInsert(model, w, fresh, fn.searchPath ?? undefined)) {
          // The ledger's cleared:bootstrap-insert proof (a fixed 'owner' on the row this body just made).
          outcomes?.add(`bootstrap|${fn.key}|${w.line}|${w.table?.key ?? ""}|${w.column}`);
          continue;
        }
        out.push({ ...w, fn, facts, roles, isArg, fixed: true });
        continue;
      }
      out.push({ ...w, fn, facts, roles, isArg });
    }
    notChecked.push(...unreadEntries(fn, unread));
  }
  return out;
}

// Variables that hold the key of a row the body itself just inserted (INSERT ... RETURNING id INTO new_org_id), with
// the table that row went into.
function freshRowVars(fn) {
  const out = new Map();
  for (const a of fn.body?.plpgsql?.intos ?? []) {
    if (a.dynamic) continue;
    const ins = (a.nodes ?? []).find((n) => n?.InsertStmt)?.InsertStmt;
    if (!ins?.relation) continue;
    for (const v of a.names ?? []) out.set(v, rangeVarName(ins.relation));
  }
  return out;
}
// Tenancy bootstrap (H4-1): create_org inserts the org, then a membership row (new_org_id, auth.uid(), 'owner'). The
// fixed 'owner' goes on a row whose other key is the org the body just made, never one the caller names, so it isn't
// a promotion. Also the SQL form: WITH o AS (INSERT ... RETURNING id) INSERT ... SELECT o.id, auth.uid(), 'owner'.
// Narrow on purpose: the new row's key must go into a column of the written table that REFERENCES the table the new
// row went into. A fresh id from an unrelated insert (an audit row) proves nothing.
function bootstrapInsert(model, w, fresh, searchPath) {
  if (w.op !== "insert" || !w.stmt) return false;
  const n = w.stmt.InsertStmt;
  if (!n || !w.table?.columns) return false;
  const ctes = new Map();
  for (const c of n.withClause?.ctes ?? []) {
    const cte = c.CommonTableExpr;
    if (cte?.ctequery?.InsertStmt?.relation && cte.ctename) ctes.set(cte.ctename, rangeVarName(cte.ctequery.InsertStmt.relation));
  }
  if (!ctes.size && !fresh.size) return false;
  const sel = n.selectStmt?.SelectStmt;
  if (!sel) return false;
  const cols = (n.cols ?? []).map((c) => c.ResTarget?.name ?? null);
  const rows = sel.valuesLists?.length ? sel.valuesLists.map((l) => l.List?.items ?? []) : [(sel.targetList ?? []).map((t) => t.ResTarget?.val)];
  const keyOf = (rel) => (rel ? resolveRelation(model, rel, searchPath)?.key ?? null : null);
  const tied = (row) =>
    row.some((val, i) => {
      const col = cols[i];
      const ref = col ? w.table.columns.get(col)?.references : null;
      if (!ref) return false;
      const f = val?.ColumnRef ? strings(val.ColumnRef.fields) : null;
      if (!f) return false;
      const src = f.length === 1 ? fresh.get(f[0]) : f.length === 2 ? ctes.get(f[0]) : null;
      const sk = keyOf(src);
      return !!sk && sk === keyOf(ref);
    });
  return rows.length > 0 && rows.every(tied);
}

// Owner-rights trigger functions on tables the user can write (Hunt round 2, H2-2). For each such trigger, the writes
// its function makes from a value of the row the user writes: NEW.<column> (unless every policy that lets the user
// write the row pins that column to their own id), NEW as a whole (to_jsonb(new), new.*). Triggers on auth.users are
// the sign-up path; INSTEAD OF triggers aren't read (Noticed, not fixed). A body this path must follow but can't
// read in full is reported as not checked.
function collectDefinerTriggerWrites(model, idx, notChecked = [], api = null) {
  const out = [];
  for (const tr of model.triggers.values()) {
    if (tr.table === "auth\u0000users" || tr.timing === "instead") continue;
    if (!tr.enabled && !tr.enabledWhere?.conditional) continue;
    const fn = triggerFunction(model, tr);
    if (!fn?.securityDefiner) continue;
    const src = model.tables.get(tr.table);
    if (!src || src.external) continue;
    if (model.schemas.get(src.schema)?.exposure === "internal") continue;
    // The source rows may also come from an owner-rights function the user calls with arguments (verifier r2 v2i:
    // request_join(p_target) inserts the row this trigger copies). Its values are the caller's to choose, as through
    // the API, so the table counts as open on that event.
    const apiOpen = new Set(["insert", "update"].filter((ev) => tr.events.has(ev) && tableOpenFor(model, src, ev)));
    const events = ["insert", "update"].filter((ev) => tr.events.has(ev) && (apiOpen.has(ev) || definerFedTable(model, src, ev)));
    if (!events.length) continue;
    // Policies pin nothing on rows a function writes: on such an event no column counts as the caller's own id.
    const pinnedCols = new Set([...src.columns.keys()].filter((col) => events.every((ev) => apiOpen.has(ev) && newColumnPinnedToCaller(model, idx, src, col, ev))));
    const isNew = (n) => {
      const x = unwrapCast(n);
      if (!x) return false;
      if (x.A_Indirection) return isNew(x.A_Indirection.arg);
      const f = colFields(x);
      if (f) {
        if (f[0] !== "new") return false;
        if (f.length === 1 || (f.length === 2 && f[1] === "*")) return true; // new, new.*
        return f.length === 2 && !pinnedCols.has(f[1]);
      }
      if (x.FuncCall) {
        const p = strings(x.FuncCall.funcname);
        return ROW_JSON_FNS.has(p[p.length - 1]) && (x.FuncCall.args ?? []).some((a) => {
          const af = colFields(unwrapCast(a));
          return !!af && af[0] === "new" && (af.length === 1 || (af.length === 2 && af[1] === "*"));
        });
      }
      return false;
    };
    const vars = taintedVars(fn, isNew);
    const bw = bodyWrites(model, fn, isNew, vars, { callerPath: true, api });
    const unread = [...bw.partial, ...unreadDynamic(fn)];
    for (const w of bw.writes) {
      const facts = w.multi || w.viaRows ? { tainted: true, choices: [] } : w.value ? valueFacts(w.value, isNew, vars) : { tainted: false, choices: [] };
      if (facts.partial) unread.push({ line: w.line, code: "value-too-deep" });
      if (!facts.tainted && !facts.chosen) continue;
      out.push({ ...w, trigger: tr, fn, facts, events, source: src });
    }
    notChecked.push(...unreadEntries(fn, unread));
  }
  return out;
}

// Does an owner-rights function that takes arguments (or copies NEW/OLD from a row of its own trigger) write rows of t
// on this event? A function the user may call then feeds the table values they choose.
function definerFedTable(model, t, op) {
  for (const f of model.functions.values()) {
    if (!f.securityDefiner) continue;
    for (const w of model.derived?.fnEffects?.get(f.key)?.writes ?? []) {
      if (w.table !== t.key || (w.op !== op && w.op !== "upsert")) continue;
      if (f.inArgs.length || w.allColumns || w.columns.some((c) => c.fromArg || c.fromNewOld)) return true;
    }
  }
  return false;
}

// BEFORE row triggers that set NEW.<column> from a value the user writes (Hunt round 3, H3-4). The user writes
// another column (a requested_role, an email) or the whole row, and the trigger copies it, or derives a privileged
// literal from it, into a column they can't write themselves. Read per event, for tables the user can write: the
// sources are the NEW columns an API role may write on that event (column or table grant, a usable policy), less
// columns every such policy pins to the caller's own id. Values are followed through variables. Analysed per column
// in path 7, where guard triggers that fire later count.
function collectTriggerSets(model, idx, notChecked = []) {
  const out = [];
  for (const tr of model.triggers.values()) {
    if (tr.table === "auth\u0000users" || tr.timing !== "before" || tr.level !== "row") continue;
    if (!tr.enabled && !tr.enabledWhere?.conditional) continue;
    const t = model.tables.get(tr.table);
    if (!t || t.external) continue;
    if (model.schemas.get(t.schema)?.exposure === "internal") continue;
    const fn = triggerFunction(model, tr);
    const sum = fn?.body?.read === "full" ? fn.body.plpgsql : null;
    if (!sum) continue; // a body that can't be read in full is already NOT CHECKED (function-body-unread)
    const assigns = sum.assigns.filter((a) => a.target?.record === "new" && a.target.field);
    if (!assigns.length) continue;
    for (const ev of ["insert", "update"]) {
      if (!tr.events.has(ev)) continue;
      const writable = new Set([...t.columns.keys()].filter((x) => columnOpenFor(model, t, x, ev)));
      if (!writable.size) continue;
      // UPDATE OF a, b fires only when the statement sets one of them.
      if (ev === "update" && tr.columns.length && !tr.columns.some((x) => writable.has(x))) continue;
      const pinnedCols = new Set([...writable].filter((x) => newColumnPinnedToCaller(model, idx, t, x, ev)));
      const byColumn = new Map();
      for (const a of assigns) pushTo(byColumn, a.target.field, a);
      for (const [c, list] of byColumn) {
        const isSrc = (n) => {
          const x = unwrapCast(n);
          if (!x) return false;
          if (x.A_Indirection) return isSrc(x.A_Indirection.arg);
          const f = colFields(x);
          if (f) {
            if (f[0] !== "new") return false;
            if (f.length === 1 || (f.length === 2 && f[1] === "*")) return true;
            return f.length === 2 && f[1] !== c && writable.has(f[1]) && !pinnedCols.has(f[1]);
          }
          if (x.FuncCall) {
            const p = strings(x.FuncCall.funcname);
            return ROW_JSON_FNS.has(p[p.length - 1]) && (x.FuncCall.args ?? []).some((arg) => {
              const af = colFields(unwrapCast(arg));
              return !!af && af[0] === "new" && (af.length === 1 || (af.length === 2 && af[1] === "*"));
            });
          }
          return false;
        };
        const vars = taintedVars(fn, isSrc);
        for (const a of list) {
          const facts = a.value ? valueFacts(a.value, isSrc, vars) : { tainted: false, choices: [], partial: true };
          if (facts.partial) notChecked.push(...unreadEntries(fn, [{ line: a.line, code: "trigger-sets-column" }]));
          const condUser = [...a.conditions.map((cd) => cd.expr), tr.when].some((e) => e && containsSource(e, isSrc, vars));
          if (!facts.tainted && !(condUser && facts.choices.length) && !(facts.chosen)) continue;
          out.push({ trigger: tr, fn, assign: a, table: t, column: c, event: ev, facts, condUser });
        }
      }
    }
  }
  return out;
}

// Follows a view column { table, column } through updatable views to the table it writes (H3-5). Returns
// { table, column } for a table column, { invoker: true } when a view in the chain is security_invoker (the user's own
// rights apply there), null when the chain isn't writable (an expression column, a view Postgres can't update), and
// { unresolved: true } when the model can't tell.
function resolveViewColumn(model, src, depth = 0) {
  if (!src) return null;
  if (model.tables.has(src.table)) return { table: src.table, column: src.column };
  const inner = model.views.get(src.table);
  if (!inner) return EXTERNAL_SCHEMAS.has(String(src.table).split("\u0000")[0]) ? null : { unresolved: true };
  if (depth > 32) return { unresolved: true };
  if (inner.securityInvoker) return { invoker: true };
  if (!inner.updatable) return null;
  if (!inner.columns.has(src.column)) return inner.columnsComplete === false ? { unresolved: true } : null;
  return resolveViewColumn(model, inner.columns.get(src.column), depth + 1);
}

// Tables users can write whose column list the model doesn't know in full (CREATE TABLE ... AS over a join or an
// unknown source, LIKE or INHERITS of an unknown table). A privileged column could be among the unknown ones, so this
// is NOT CHECKED, never CLEAR (Hunt round 3, H3-6).
function unknownColumnTables(model) {
  const out = [];
  for (const t of model.tables.values()) {
    if (t.external || t.kind === "matview" || t.columnsComplete !== false) continue;
    if (model.schemas.get(t.schema)?.exposure === "internal") continue;
    if (!tableOpenFor(model, t, "update") && !tableOpenFor(model, t, "insert")) continue;
    out.push({ cause: "rule-partial", file: t.where?.file ?? null, line: t.where?.line ?? null, detail: "columns-unknown", name: t.name });
  }
  return out;
}

// Owner-rights updatable views the API roles may write whose chain of views can't be followed to a table (H3-5).
function unresolvedViews(model) {
  const out = [];
  for (const v of model.views.values()) {
    if (v.securityInvoker || !v.updatable || model.tables.has(v.base)) continue;
    if (model.schemas.get(v.schema)?.exposure === "internal") continue;
    if (!API_ROLES.some((r) => ["update", "insert"].some((op) => hasPrivilege(v, r, op).granted || [...v.columns.keys()].some((vc) => hasPrivilege(v, r, op, vc).granted)))) continue;
    const bad = [...v.columns.values()].some((src) => resolveViewColumn(model, src)?.unresolved) || (v.columnsComplete === false);
    if (bad) out.push({ cause: "rule-partial", file: v.where?.file ?? null, line: v.where?.line ?? null, detail: "view-base-unresolved", name: v.name });
  }
  return out;
}

// Can a normal user write this column of this table on this event through the API? As tableOpenFor, with the grant
// read for the column (a column grant counts).
function columnOpenFor(model, t, col, op) {
  for (const role of API_ROLES) {
    if (!hasPrivilege(t, role, op, col).granted) continue;
    if (!t.rls.enabled || t.rls.where?.conditional) return true;
    const ps = policiesFor(t, op, role).filter((p) => p.permissive);
    if (ps.some((p) => (op !== "update" || !requiresPrivilege(p.using)) && !requiresPrivilege(checkExpr(p, op)))) return true;
  }
  return false;
}

// Can a normal user insert (or update) rows of this table through the API? A grant plus RLS off, or a permissive
// policy they can use. Conditional RLS counts as off.
function tableOpenFor(model, t, op) {
  // A column grant opens the table too (Hunt round 3, H3-4): GRANT UPDATE (a, b) lets the user write rows.
  if ([...t.columns.keys()].some((col) => columnOpenFor(model, t, col, op))) return true;
  for (const role of API_ROLES) {
    if (!hasPrivilege(t, role, op).granted) continue;
    if (!t.rls.enabled || t.rls.where?.conditional) return true;
    const ps = policiesFor(t, op, role).filter((p) => p.permissive);
    if (ps.some((p) => (op !== "update" || !requiresPrivilege(p.using)) && !requiresPrivilege(checkExpr(p, op)))) return true;
  }
  return false;
}

// Does every policy that lets a normal user write this table pin col to their own id (col = auth.uid())? Then a
// NEW.col the trigger copies is the caller's own id, not a value they choose.
function newColumnPinnedToCaller(model, idx, t, col, op) {
  if (!t.rls.enabled || t.rls.where?.conditional) return false;
  const colObj = t.columns.get(col);
  if (!colObj) return false;
  const env = policyEnv(model, idx, t, col, columnInfo(model, t, colObj), PROFILE.api);
  const toCaller = (expr) => {
    const r = sat(expr, env, "over");
    return r.t === "only" && r.v.size > 0 && [...r.v].every((k) => k === "SAFE");
  };
  for (const role of API_ROLES) {
    // The column's own grant (H3-4): with only a column grant on it, the table-level grant is absent.
    if (!hasPrivilege(t, role, op, col).granted) continue;
    const all = policiesFor(t, op, role);
    if (all.some((p) => !p.permissive && !p.where?.conditional && toCaller(checkExpr(p, op)))) continue;
    const usable = all.filter((p) => p.permissive && (op !== "update" || !requiresPrivilege(p.using)) && !requiresPrivilege(checkExpr(p, op)));
    if (!usable.every((p) => toCaller(checkExpr(p, op)))) return false;
  }
  return true;
}

// An owner-rights function that exits for every normal user before the write (raise unless admin), or the write's
// own WHERE needs an admin, or the argument is checked against safe values first.
function definerGuarded(fn, w, info) {
  return withTie(callerVars(fn), () => definerGuardedInner(fn, w, info));
}
function definerGuardedInner(fn, w, info) {
  const sum = fn.body?.plpgsql;
  const why = [];
  if (w.whereClause && conjuncts(w.whereClause).some((x) => requiresPrivilege(x))) return { ok: true, how: "admin check in the write" };
  if (!sum) return { ok: false, why };
  const exits = [...sum.raises.filter((r) => r.level === "exception" && !r.swallowed), ...sum.returns].filter((r) => r.line < w.line && !r.conditions.some((cd) => cd.kind === "exception"));
  for (const r of exits) {
    if (r.conditions.length && r.conditions.every((cd) => cd.kind === "if" && cd.expr && evalBool(cd.expr, PROFILE.definer, null, !!cd.negated) === true)) return { ok: true, how: "admin check before the write" };
  }
  // Argument checked against a list of safe values before the write.
  const argName = (() => {
    const x = unwrapCast(w.value);
    const f = colFields(x);
    return f && f.length === 1 ? f[0] : null;
  })();
  if (argName) {
    const env = {
      isTarget: (n) => {
        const f = colFields(n);
        return !!f && f.length === 1 && f[0] === argName;
      },
      valueOf: (n) => keyOfLit(literal(unwrapCast(n))) ?? "UNKNOWN",
      profile: PROFILE.definer,
      event: null,
      info,
    };
    let esc = ANY;
    for (const r of sum.raises.filter((x) => x.level === "exception" && !x.swallowed && x.line < w.line)) {
      if (!r.conditions.length || r.conditions.some((cd) => cd.kind !== "if")) continue;
      esc = rAnd(esc, complement(condsSat(r.conditions, env, "under")));
    }
    if (pinned(esc, info)) return { ok: true, how: "argument checked before the write" };
  }
  return { ok: false, why };
}

// The policies that leave a direct write open, as "name:own" (the policy ties the row to the caller through the
// table's owner column) or "name:any"; "rls-off" when row level security is off. Sorted, for finding ids.
function directReach(idx, t, open) {
  const ties = idx.d.ownerTies.get(t.key);
  const tied = new Set();
  for (const list of ties?.values() ?? []) for (const x of list) tied.add(x.policy);
  const out = new Set();
  for (const r of open) {
    if (r.rlsOff) out.add("rls-off");
    // ":some" when its WITH CHECK rules out some values of the column (not every privileged one).
    for (const p of r.policies ?? []) out.add(`${p.name}:${tied.has(p.name) ? "own" : "any"}${r.partial?.has(p.name) ? ":some" : ""}`);
  }
  return [...out].sort().join(",");
}

function analyseColumn(model, idx, base, fns, signupWrites, definerWrites, ctx, triggerWrites = [], triggerSets = [], opts = {}) {
  const { t, c, info, cat, trusted } = base;
  // Writes a guard cleared, by function, line, table and column: the ledger's cleared:guarded proof.
  const judged = (w, line = w.line, table = w.table?.key ?? "") => opts.outcomes?.add(`${w.fn?.key}|${line}|${table}|${w.column}`);
  const candidates = [];
  const cleared = [];
  const assumptions = [];
  if (opts.claimsOnly) assumptions.push("A user's token carries the new app_metadata only after it is refreshed (signing in again, or refreshSession); the change is not undone by that.");
  if (base.schema?.exposure !== "exposed") assumptions.push(`The schema ${safeName(t.schema) ?? "with an unusual name"} may not be exposed through the API; that setting lives in the Supabase dashboard, which files can't show.`);
  const isRolesTable = ROLES_TABLE.test(t.name) && cat === "role";
  const isMembership = cat === "tenancy" && [...t.columns.keys()].some((k) => OWNERISH.test(k) && k !== c);

  // Path 1 and 5: direct writes through the API.
  const results = [];
  if (!opts.claimsOnly) for (const role of API_ROLES) for (const op of ["update", "insert"]) results.push(directPath(model, idx, t, c, info, op, role));
  const open = results.filter((r) => r.open);
  for (const r of results) cleared.push(...r.cleared);
  if (open.length) {
    const ops = uniq(open.map((r) => r.op));
    const roles = uniq(open.map((r) => r.role));
    const delIns = ops.includes("insert") && roles.some((role) => deleteOpen(model, t, role));
    if (delIns) ops.push("delete+insert");
    const insertOnly = ops.includes("insert") && !ops.includes("update");
    let shape = `${cat}-self-write`;
    if (isRolesTable && ops.includes("insert")) shape = "roles-self-insert";
    else if (isMembership && ops.includes("insert")) shape = "membership-self-insert";
    const first = open.find((r) => r.role === "authenticated") ?? open[0];
    const gaps = uniq(open.flatMap((r) => r.gaps));
    const rlsOff = open.some((r) => r.rlsOff);
    const pathText = rlsOff ? "direct API writes (row level security is off on the table)" : ops.includes("update") && ops.includes("insert") ? "direct API updates and inserts" : ops.includes("update") ? "direct API updates" : "direct API inserts";
    const why = [];
    const who = roles.includes("authenticated") ? "Signed-in users" : "Anyone with your public key";
    if (rlsOff) why.push(`${who} can write ${tableLabel(t.key)} directly, because row level security is off on it.`);
    else {
      const names = uniq(open.flatMap((r) => r.policies.map((p) => (safeName(p.name) ? `the policy ${p.name}` : `the policy at ${W(p.where)}`))));
      why.push(`${who} can ${ops.includes("update") ? "update their own row" : "insert a row"} in ${tableLabel(t.key)} through ${names.join(" or ")}, and nothing pins ${safeName(c) ?? "the column"}.`);
    }
    if (open.some((r) => r.grantVia === "table")) why.push("The table-level grant covers every column. A column-level REVOKE does nothing while that grant exists.");
    if (delIns) why.push("They can also delete their row and insert it again, which gets past a guard that only runs on UPDATE.");
    if (insertOnly && !delIns && !isRolesTable && !isMembership) gaps.push("Only INSERT is open. If every row is created at sign-up and users can't delete theirs, this may not be reachable.");
    why.push(trustSentence(trusted, c));
    candidates.push(makeCandidate(base, ctx, {
      shape,
      where: first.where ?? W(t.where),
      // The write path is part of the id (Hunt round 2, H2-13): an ignore line for an insert-only finding stops
      // matching once UPDATE opens, and one for a policy path stops matching once RLS is off.
      field: `direct:${[...ops].sort().join("+")}${rlsOff ? ":rls-off" : ""}`,
      // (30 Nov 2026, verifier r2 v13/v14) How far the hole reaches is part of the id too: which API roles get in,
      // and through which policies, each marked own-row (its USING or WITH CHECK ties the row to the caller) or
      // any-row. An ignore line written for "signed-in users, own row, policy A" stops matching when anon gets in,
      // when the policy stops tying the row to the caller, or when another policy opens it.
      sink: `0|roles:${[...roles].sort().join("+")}|via:${directReach(idx, t, open)}`,
      writePath: { kind: rlsOff ? "rls-off" : "direct", ops, roles, impact: cat },
      why: why.join(" "),
      gaps,
      assumptions,
      clearedBy: uniq(results.flatMap((r) => r.cleared).map((x) => JSON.stringify(x))).map((x) => JSON.parse(x)),
      dependsOnDefaultGrants: open.every((r) => r.defaultOnly),
      pathText,
      template: shape === "roles-self-insert" || shape === "membership-self-insert" ? "selfInsert" : cat,
    }));
  }

  // Path 2: sign-up metadata copied into the column.
  for (const w of signupWrites) {
    if (w.table.key !== t.key || w.column !== c) continue;
    if (!w.facts.tainted && !w.facts.choices.some((k) => !isSafeKey(k, info))) continue;
    const gaps = [];
    let blocked = null;
    for (const ev of w.op === "insert" ? ["insert"] : ["update"]) {
      const g = guarded(model, idx, t, c, info, ev, PROFILE.signup);
      if (g.covered) blocked = g.by;
      else gaps.push(...g.gaps);
    }
    if (blocked) {
      cleared.push(blocked);
      judged(w);
      continue;
    }
    const tname = safeName(w.trigger.name) ?? "with an unusual name";
    candidates.push(makeCandidate(base, ctx, {
      shape: "signup-metadata",
      where: W(w.fn.where, w.line),
      field: `signup:${w.trigger.name}:${w.op}`,
      sink: 0,
      writePath: { kind: "signup-metadata", trigger: w.trigger.name, function: w.fn.name, events: w.events, impact: cat },
      why: `The trigger ${tname} on auth.users copies sign-up metadata into ${tableLabel(t.key)}.${safeName(c) ?? "?"}. Users choose that metadata themselves when they sign up${w.events.includes("update") ? ", and can change it later" : ""}. ${trustSentence(trusted, c)}`,
      gaps: uniq(gaps),
      assumptions,
      clearedBy: [],
      dependsOnDefaultGrants: false,
      template: "signup",
      name: w.trigger.name,
    }));
  }

  // Path 3: a SECURITY DEFINER function the user may call writes the column from an argument, or writes a fixed
  // privileged value into it (H4-1).
  const fixedSeen = new Set();
  for (const w of definerWrites) {
    if (w.table.key !== t.key || w.column !== c) continue;
    if (!w.facts.tainted && !w.facts.choices.some((k) => !isSafeKey(k, info))) continue;
    const dg = definerGuarded(w.fn, w, info);
    if (dg.ok) {
      cleared.push({ kind: "function", name: w.fn.name, where: W(w.fn.where), how: dg.how });
      judged(w);
      continue;
    }
    const g = guarded(model, idx, t, c, info, w.op, PROFILE.definer);
    if (g.covered) {
      cleared.push(g.by);
      judged(w);
      continue;
    }
    // One finding per function and operation (its id has no line), but every fixed write is judged: a guarded
    // write first must not hide an unguarded one after it (verifier H41-V4), and a later unguarded write is
    // recorded as part of the same finding so the ledger doesn't call it unread (H41-V4b).
    if (w.fixed) {
      const k = `${w.fn.key}|${w.op}`;
      if (fixedSeen.has(k)) {
        opts.outcomes?.add(`finding|${w.fn?.key}|${w.line}|${w.table?.key ?? ""}|${w.column}`);
        continue;
      }
      fixedSeen.add(k);
    }
    const fname = safeName(w.fn.name) ?? "with an unusual name";
    candidates.push(makeCandidate(base, ctx, {
      shape: "definer-function",
      where: W(w.fn.where, w.line),
      field: `function:${w.fn.key}:${w.op}`,
      // Who may call it, and whether the value is the caller's argument or a fixed one (verifier r2 v13/v14).
      sink: `0|roles:${[...(w.roles ?? [])].sort().join("+")}|${w.fixed ? "fixed" : "argument"}`,
      writePath: { kind: "definer-function", function: w.fn.name, roles: w.roles, op: w.op, impact: cat },
      why: `The function ${fname} runs with its owner's rights, so row level security doesn't apply inside it. ${w.roles.includes("authenticated") ? "Signed-in users" : "Anyone with your public key"} may call it (Postgres lets PUBLIC execute new functions unless that is revoked), and it ${w.fixed ? `writes a privileged fixed value into ${safeName(c) ?? "the column"}, on a row the caller picks or on their own row, with no admin check first` : `writes ${safeName(c) ?? "the column"} from an argument they choose`}. ${trustSentence(trusted, c)}`,
      gaps: w.fixed ? uniq([...g.gaps, "It writes a privileged fixed value; no admin check was found before the write."]) : g.gaps,
      assumptions,
      clearedBy: [],
      dependsOnDefaultGrants: false,
      template: "definer",
      name: w.fn.name,
    }));
  }

  // Path 3, trigger form (Hunt round 2, H2-2): an owner-rights trigger function on a table the user can write copies a
  // value from the row they write (NEW.<column>, or NEW as a whole) into this column.
  for (const w of triggerWrites) {
    if (w.table.key !== t.key || w.column !== c) continue;
    if (!w.facts.tainted && !w.facts.choices.some((k) => !isSafeKey(k, info))) continue;
    const dg = definerGuarded(w.fn, w, info);
    if (dg.ok) {
      cleared.push({ kind: "function", name: w.fn.name, where: W(w.fn.where), how: dg.how });
      judged(w);
      continue;
    }
    const g = guarded(model, idx, t, c, info, w.op, PROFILE.definer);
    if (g.covered) {
      cleared.push(g.by);
      judged(w);
      continue;
    }
    const tname = safeName(w.trigger.name) ?? "with an unusual name";
    candidates.push(makeCandidate(base, ctx, {
      shape: "definer-function",
      where: W(w.fn.where, w.line),
      field: `trigger:${w.trigger.key}:${w.op}`,
      sink: 0,
      writePath: { kind: "definer-trigger", trigger: w.trigger.name, function: w.fn.name, source: displayKey(w.source.key), events: w.events, op: w.op, impact: cat },
      why: `The trigger ${tname} on ${tableLabel(w.source.key)} runs a function with its owner's rights, so row level security doesn't apply inside it. Signed-in users can write ${tableLabel(w.source.key)}, and the function copies a value from the row they write into ${tableLabel(t.key)}.${safeName(c) ?? "?"}. ${trustSentence(trusted, c)}`,
      gaps: uniq([...g.gaps, ...(w.gaps ?? [])]),
      assumptions,
      clearedBy: [],
      dependsOnDefaultGrants: false,
      template: "definerTrigger",
      name: w.trigger.name,
    }));
  }

  // Path 4: an updatable view that runs with its owner's rights exposes the column. Its FROM may be another
  // updatable view: Postgres writes through the chain as the outer view's owner, so it is followed down to the
  // table (Hunt round 3, H3-5). A chain with a security_invoker view in it checks the user's own rights there.
  for (const v of opts.claimsOnly ? [] : model.views.values()) {
    if (v.securityInvoker || !v.updatable) continue;
    if (model.schemas.get(v.schema)?.exposure === "internal") continue;
    for (const [vc, src0] of v.columns) {
      const src = resolveViewColumn(model, src0);
      if (!src || src.invoker || src.unresolved || src.table !== t.key || src.column !== c) continue;
      const roles = [];
      const ops = [];
      let defaultOnly = true;
      for (const role of API_ROLES) {
        for (const op of ["update", "insert"]) {
          const h = hasPrivilege(v, role, op, vc);
          if (!h.granted) continue;
          if (v.checkOption && v.query?.SelectStmt?.whereClause) {
            const env = policyEnv(model, idx, t, c, info, PROFILE.view);
            const isT = env.isTarget;
            env.isTarget = (n) => isT(n) || (colFields(n)?.length === 1 && colFields(n)[0] === vc);
            if (pinned(sat(v.query.SelectStmt.whereClause, env, "over"), info)) {
              cleared.push({ kind: "view", name: v.name, where: W(v.where), how: "WITH CHECK OPTION pins it" });
              continue;
            }
          }
          const g = guarded(model, idx, t, c, info, op, PROFILE.view);
          if (g.covered) {
            cleared.push(g.by);
            continue;
          }
          roles.push(role);
          ops.push(op);
          if (h.source !== "default") defaultOnly = false;
        }
      }
      if (!ops.length) continue;
      const vname = safeName(v.name) ?? "with an unusual name";
      candidates.push(makeCandidate(base, ctx, {
        shape: "owner-view",
        where: W(v.where),
        field: `view:${displayKey(v.key)}:${uniq(ops).sort().join("+")}`,
        sink: `0|roles:${uniq(roles).sort().join("+")}`,
        writePath: { kind: "owner-view", view: displayKey(v.key), ops: uniq(ops), roles: uniq(roles), impact: cat },
        why: `The view ${vname} runs with its owner's rights (security_invoker is off), so the row level security on ${tableLabel(t.key)} doesn't apply when users write through it, and it exposes ${safeName(c) ?? "the column"}. ${trustSentence(trusted, c)}`,
        gaps: [],
        assumptions,
        clearedBy: [],
        dependsOnDefaultGrants: defaultOnly,
        template: "view",
        name: v.name,
      }));
    }
  }

  // Path 7 (Hunt round 3, H3-4): a BEFORE trigger on this table sets the column from a value the user writes. Postgres
  // fires BEFORE triggers in name order, so only a guard that fires after the setter (a BEFORE trigger whose name
  // sorts later, an AFTER trigger, or the setter's own function before the assignment) sees the value it sets.
  const setSeen = new Set();
  for (const w of triggerSets) {
    if (w.table.key !== t.key || w.column !== c) continue;
    const userSet = w.facts.tainted || w.facts.chosen ? w.facts.tainted || w.facts.choices.some((k) => !isSafeKey(k, info)) : w.condUser && w.facts.choices.some((k) => !isSafeKey(k, info));
    if (!userSet) continue;
    const key = `${w.trigger.key}|${w.event}`;
    if (setSeen.has(key)) continue;
    let by = null;
    const gaps = [];
    for (const g of idx.triggersByTable.get(t.key) ?? []) {
      const later = g.key === w.trigger.key || g.timing === "after" || (g.timing === "before" && g.name > w.trigger.name);
      const r = guardFor(model, idx, g, t, c, info, w.event, PROFILE.api);
      if (!r.relevant) continue;
      if (r.ok && later) {
        by = { kind: "trigger", name: g.name, where: r.where, how: r.kind };
        break;
      }
      if (r.ok && !later) gaps.push(`The guard trigger ${safeName(g.name) ?? "with an unusual name"} (${W(g.where)}) fires before ${safeName(w.trigger.name) ?? "the trigger"} (Postgres runs BEFORE triggers in name order), so it never sees the value that trigger sets.`);
      else if (r.gap) gaps.push(r.gap);
    }
    if (by) {
      cleared.push(by);
      judged(w, w.assign.line, "NEW");
      continue;
    }
    setSeen.add(key);
    if (w.trigger.when) gaps.push(`The trigger has a WHEN condition, which Rolelock doesn't evaluate here.`);
    const tname = safeName(w.trigger.name) ?? "with an unusual name";
    candidates.push(makeCandidate(base, ctx, {
      shape: `${cat}-self-write`,
      where: W(w.fn.where, w.assign.line),
      field: `trigger-set:${w.trigger.key}:${w.event}`,
      sink: 0,
      writePath: { kind: "trigger-set", trigger: w.trigger.name, function: w.fn.name, op: w.event, impact: cat },
      why: `The trigger ${tname} on ${tableLabel(t.key)} runs before each ${w.event.toUpperCase()} and sets ${safeName(c) ?? "the column"} from a value in the row the user writes${w.facts.tainted ? "" : " (it picks a privileged value from it)"}. Users can write that value through the API, so they choose ${safeName(c) ?? "the column"}. ${trustSentence(trusted, c)}`,
      gaps: uniq(gaps),
      assumptions,
      clearedBy: [],
      dependsOnDefaultGrants: false,
      template: "triggerSet",
      name: w.trigger.name,
    }));
  }

  // Path 6: a secret-key edge function writes a request value into the column (whatever the caller tie).
  for (const fa of fns ?? []) {
    for (const call of fa.calls ?? []) {
      if (call.client?.privilege !== "secret" && call.client?.privilege !== "unknown") continue;
      if (!["update", "insert", "upsert"].includes(call.op) || call.table?.name !== t.name || t.schema !== "public") continue;
      const hits = [];
      for (const k of call.payload?.keys ?? []) {
        if (k.key !== c && !k.spread) continue;
        const taint = fa.taintOf(k.node, { env: k.env ?? call.env ?? null });
        if (taint.length) hits.push({ key: k.key, spread: !!k.spread, field: taint[0].field ?? null });
        else if (!k.spread && requestChosen(fa, k.node, k.env ?? call.env ?? null, info)) hits.push({ key: k.key, spread: false, field: null, chosen: true });
      }
      if (!hits.length) continue;
      const events = call.op === "update" ? ["update"] : call.op === "insert" ? ["insert"] : ["insert", "update"];
      const gaps = [];
      let blocked = null;
      for (const ev of events) {
        const g = guarded(model, idx, t, c, info, ev, PROFILE.edge);
        if (g.covered) blocked = blocked ?? g.by;
        else {
          blocked = null;
          gaps.push(...g.gaps);
          break;
        }
      }
      if (blocked) {
        cleared.push(blocked);
        continue;
      }
      if (call.client?.privilege === "unknown") gaps.push("The client's key comes from an environment name Rolelock doesn't recognise, so it may not be the secret key.");
      if (hits.some((h) => h.spread)) gaps.push("The function spreads the request body into the write, so the caller can add any column.");
      if (hits.every((h) => h.chosen)) gaps.push("The value is a fixed one, but the request picks which (a lookup keyed by a request value, or a test on one).");
      const ename = safeName(fa.name) ?? "with an unusual name";
      candidates.push(makeCandidate(base, ctx, {
        shape: "edge-secret-write",
        where: call.where,
        field: `edge:${fa.name}:${call.op}`,
        sink: call.id,
        writePath: { kind: "edge-secret-write", function: fa.name, op: call.op, requestField: hits[0].field, impact: cat },
        why: `The edge function ${ename} uses ${call.client?.privilege === "secret" ? "the secret key, which skips every database rule," : "a key Rolelock can't identify"} and writes a value from the request into ${tableLabel(t.key)}.${safeName(c) ?? "?"}. Tying the row to the caller doesn't help: the caller still picks the new value. ${trustSentence(trusted, c)}`,
        gaps: uniq(gaps),
        assumptions,
        clearedBy: [],
        dependsOnDefaultGrants: false,
        template: "edge",
        name: fa.name,
      }));
    }
  }

  return { candidates, cleared: dedupe(cleared) };
}

function dedupe(list) {
  const seen = new Set();
  return list.filter((x) => {
    const k = JSON.stringify(x);
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

function trustSentence(trusted, c) {
  const kinds = uniq(trusted.map((r) => ({ policy: "a policy", function: "a database function", view: "a view", trigger: "a trigger", "edge-function": "an edge function" })[r.kind] ?? "something"));
  const list = kinds.length > 1 ? `${kinds.slice(0, -1).join(", ")} and ${kinds[kinds.length - 1]}` : kinds[0];
  return `${list[0].toUpperCase()}${list.slice(1)} ${kinds.length > 1 ? "read" : "reads"} ${safeName(c) ?? "the column"} to decide what the user may do.`;
}

// "the policy admins_all on public.orders, the function is_admin() and the edge function pay" (allowlisted names only)
function trustPhrase(trusted, prompts) {
  const parts = [];
  for (const r of trusted.slice(0, 3)) {
    const n = safeName(r.name);
    if (r.kind === "policy") parts.push(n ? `the policy ${n}${r.table ? ` on ${prompts.safeQualified(String(r.table).split("."))}` : ""}` : `a policy${r.table ? ` on ${prompts.safeQualified(String(r.table).split("."))}` : ""}`);
    else if (r.kind === "function") parts.push(n ? `the function ${n}()` : "a database function");
    else if (r.kind === "view") parts.push(n ? `the view ${n}` : "a view");
    else if (r.kind === "trigger") parts.push(n ? `the trigger ${n}` : "a trigger");
    else parts.push(n ? `the edge function ${n}` : "an edge function");
  }
  if (trusted.length > 3) parts.push(`${trusted.length - 3} more`);
  return parts.length > 1 ? `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}` : parts[0];
}

// ---------------------------------------------------------------------------------------------------------------
// Fix prompts (PRD §5). Plain rule-authored text; repo names enter only through the allowlist.

export const TEMPLATES = Object.freeze({
  role: "In {{table}}, signed-in users can change their own {{column}} through {{path}} ({{file}}), and it is trusted by {{trusted}}. That lets anyone raise their own role. First list who has which {{column}} now and show me: anyone could have set their own, so I check it before you copy or lock anything. Write a new migration that moves roles out of {{table}} into a separate user_roles table that only the service role can write (Supabase's recommended design), and update the policies and functions that read {{column}} to use it, always through a SECURITY DEFINER function with a fixed search_path that looks up only the caller's own role. Everyone who reads a table whose policy calls that function needs execute on it, signed-out visitors and service_role too: a policy that reads user_roles directly fails for visitors. Turn RLS on for user_roles and let signed-in users read only their own row. A new table may start with no grants, so grant select on it to authenticated and write access to service_role, and never grant the table to anon. If that is too big a change right now, use a guard. List everything that changes {{column}} today: admin pages, database functions, sign-up triggers, servers that connect straight to the database. It stops all of them except the service role, SECURITY DEFINER functions included, so move each one to a server step that uses the secret key, or let the guard pass a caller it has checked is an admin. The guard: add a BEFORE INSERT OR UPDATE trigger on {{table}} with no column list and no condition other than \"caller is not the service role\", that raises an error when {{column}} is set to anything but its default or changed. On insert, the trigger must allow the column's default value, or new sign-ups will fail: test one sign-up afterwards. Do not rely on a column-level REVOKE alone: it does nothing while the table-level UPDATE grant exists. If you use column grants, revoke table-level UPDATE first, then grant UPDATE only on the columns users may edit, and do the same for INSERT if users can add their own row. Don't turn RLS off. Then run `{{rerun}}` again from outside the project.",
  money: "Signed-in users can set their own {{column}} in {{table}} through {{path}} ({{file}}), and it is trusted by {{trusted}}, so they can give themselves a paid plan or credits. Only your payment webhook (running with the secret key, after verifying the payment provider's signature) and your own server code should change it. First list who has which {{column}} now and show me: anyone could have set their own, so I check it before you copy or lock anything. Then list everything that changes {{column}} today: admin pages, database functions, sign-up triggers, servers that connect straight to the database. A guard stops all of them except the service role, SECURITY DEFINER functions included, so move each one to a server step that uses the secret key, or let the guard pass a caller it has checked is an admin. Write a new migration that blocks user changes to {{column}}: a separate table users can't write (turn RLS on for it and grant it only to the roles that need it), or a guard trigger covering INSERT and UPDATE, or column grants with the table-level UPDATE revoked first, and INSERT too if users can add their own row. On insert, the trigger must allow the column's default value, or new sign-ups will fail: test one sign-up afterwards. Don't turn RLS off. Then run `{{rerun}}` again from outside the project.",
  approval: "Signed-in users can set their own {{column}} in {{table}} through {{path}} ({{file}}), and it is trusted by {{trusted}}, so they can approve themselves. Only an admin or a trusted server step should change it. First list who has which {{column}} now and show me: anyone could have set their own, so I check it before you copy or lock anything. Then list everything that changes {{column}} today: admin pages, database functions, sign-up triggers, servers that connect straight to the database. A guard stops all of them except the service role, SECURITY DEFINER functions included, so move each one to a server step that uses the secret key, or let the guard pass a caller it has checked is an admin. Write a new migration that blocks user changes to {{column}}: a separate table users can't write (turn RLS on for it and grant it only to the roles that need it), or a guard trigger covering INSERT and UPDATE that raises when it changes, or column grants with the table-level UPDATE revoked first, and INSERT too if users can add their own row. On insert, the trigger must allow the column's default value, or new sign-ups will fail: test one sign-up afterwards. Don't turn RLS off. Then run `{{rerun}}` again from outside the project.",
  tenancy: "Signed-in users can change their own {{column}} in {{table}} through {{path}} ({{file}}), and it is used by {{trusted}} to decide who sees what, so they can move themselves into another organisation's data. Write a new migration so users can't set {{column}} freely: pin it in the policy's WITH CHECK to a value they already hold (their own id, or an organisation they already belong to), and let it stay empty for users who have none yet, or set it only from a trusted path such as a SECURITY DEFINER function that checks the caller may join. Don't turn RLS off or loosen any policy. Then run `{{rerun}}` again from outside the project.",
  selfInsert: "Signed-in users can insert their own row into {{table}} with any {{column}} ({{file}}), and it is trusted by {{trusted}}. Change the INSERT policy so users can't insert there at all, and give roles or memberships only from a trusted path: a SECURITY DEFINER function that checks the caller is an admin of that organisation, or the service role. If this table holds members of an organisation, two more trusted functions may be needed, or nobody can start one or join one: one that creates an organisation together with its first owner, and one that accepts a real invitation. Write it as a new migration. Don't turn RLS off. Then run `{{rerun}}` again from outside the project.",
  signup: "{{column}} in {{table}} can be set by the user through the sign-up trigger {{name}} ({{file}}), which copies it from the sign-up metadata the user sends. It is trusted by {{trusted}}. Change it so the value never comes from the user: ignore sign-up metadata for {{column}} and set a fixed default. Write it as a new migration. Then run `{{rerun}}` again from outside the project.",
  definer: "{{column}} in {{table}} can be set by the user through the function {{name}} ({{file}}), which runs with its owner's rights and writes {{column}} from an argument the caller chooses. It is trusted by {{trusted}}. First find what calls it. If only your server does, revoke EXECUTE on {{name}} from public, anon and authenticated and grant it to service_role. If users call it for other things, take the {{column}} argument out and drop the old version by its full argument list in the same migration: create or replace with different arguments leaves the old one callable. Then set the execute rights on the new one. If admins use it to set {{column}}, keep the argument, but refuse everyone except service_role and a caller who is found to be an admin (no signed-in user means refuse). Write it as a new migration. Then run `{{rerun}}` again from outside the project.",
  definerTrigger: "{{column}} in {{table}} can be set by the user through the trigger {{name}} ({{file}}): its function runs with its owner's rights and copies a value from a row the user writes into {{column}}. It is trusted by {{trusted}}. Never copy {{column}} from that row: set a fixed value, or check inside the function that the caller is an admin, or let only the service role write the table the trigger is on. Write it as a new migration. Then run `{{rerun}}` again from outside the project.",
  triggerSet: "{{column}} in {{table}} can be set by the user through the trigger {{name}} ({{file}}), which sets {{column}} from another value in the row the user writes, such as a column they may change. It is trusted by {{trusted}}. Never derive {{column}} from a value the user can write: set it only from a trusted path such as a SECURITY DEFINER function that checks the caller is an admin, and add a guard trigger whose name sorts after every other BEFORE trigger on the table that raises when {{column}} changes, unless the caller is the service role or has been checked as an admin: the function you add must get past it too. Write it as a new migration. Then run `{{rerun}}` again from outside the project.",
  view: "{{column}} in {{table}} can be changed by the user through the view {{name}} ({{file}}), which runs with its owner's rights, so the row level security on {{table}} doesn't apply. It is trusted by {{trusted}}. Revoke INSERT and UPDATE on the view from public, anon and authenticated: that closes this way in. If the app saves through the view, take {{column}} out of it instead. Making the view run with the caller's rights (security_invoker = true) is not enough by itself, because {{table}} may let users change their own row, and it can empty a list that visitors read through the view. Write it as a new migration. Then run `{{rerun}}` again from outside the project.",
  edge: "The edge function {{name}} ({{file}}) uses the secret key, which skips every database rule, and writes a value from the request into {{column}} in {{table}}. It is trusted by {{trusted}}, so a caller can give themselves a higher {{column}}. Never take {{column}} from the request: set it to a fixed value, or from your payment provider's verified webhook event, and check that the caller is allowed to make the change. Then run `{{rerun}}` again from outside the project.",
});

const TITLES = {
  role: "Any signed-in user can raise their own role",
  money: "Any signed-in user can give themselves a paid plan or credits",
  approval: "Any signed-in user can approve themselves",
  tenancy: "Any signed-in user can join another organisation's data",
};
const PATH_SUFFIX = { signup: " (through sign-up metadata)", definer: " (through an owner-rights function)", definerTrigger: " (through an owner-rights trigger)", triggerSet: " (through a trigger that sets it)", view: " (through an owner-rights view)", edge: " (through a secret-key edge function)" };

const FIX = {
  role: "Move roles into a separate table only the service role can write, or add a guard trigger on INSERT and UPDATE that raises when the role is anything but its default or changes. Move your admin pages first: the guard stops them too.",
  money: "Block user changes to this column. Only your verified payment webhook and your own server code should set it.",
  approval: "Block user changes to this column. Only an admin or a trusted server step should set it.",
  tenancy: "Pin this column in the policy's WITH CHECK to a value the user already holds, or set it only from a trusted path.",
  selfInsert: "Don't let users insert here. Give roles or memberships only from an admin-checked function or the service role. Keep a trusted way to create an organisation and to accept an invitation.",
  signup: "Ignore sign-up metadata for this column and set a fixed default.",
  definer: "If only your server calls it, revoke EXECUTE from public, anon and authenticated and grant it to service_role. If users call it too, take this column out of it and drop the old version, or refuse everyone except the server and admins inside it.",
  definerTrigger: "Never copy this column from the row the user writes. Set a fixed value, or check the caller is an admin inside the trigger function.",
  view: "Revoke INSERT and UPDATE on the view from public, anon and authenticated, or take this column out of it.",
  triggerSet: "Never set this column from a value the user can write. Set it only from an admin-checked function, and guard it with a trigger that fires last and lets that function and the service role through.",
  edge: "Never take this column from the request. Set it from a fixed value or a verified webhook event.",
};

function makeCandidate(base, ctx, o) {
  const { t, c, cat, trusted, colRef } = base;
  const p = ctx.prompts;
  const table = p.phrase(p.safeQualified([t.schema, t.name]));
  const file = p.phrase(p.safePath(o.where ?? "", "the migration that creates it"));
  const trustedP = p.phrase(trustPhrase(trusted, p));
  const tpl = o.template;
  let vars;
  if (tpl === "signup" || tpl === "definer" || tpl === "definerTrigger" || tpl === "triggerSet" || tpl === "view" || tpl === "edge") vars = { column: c, table, name: o.name, file, trusted: trustedP };
  else if (tpl === "selfInsert") vars = { column: c, table, file, trusted: trustedP };
  else vars = { column: c, table, path: p.phrase(o.pathText), file, trusted: trustedP };
  const prompt = p.fillPrompt(TEMPLATES[tpl], vars, ctx);
  const title = o.shape === "roles-self-insert" || o.shape === "membership-self-insert" ? shapes[o.shape].title : `${TITLES[cat]}${PATH_SUFFIX[tpl] ?? ""}`;
  return {
    shape: o.shape,
    severity: SEV,
    confidence: CONF,
    idParts: { object: `${displayKey(t.key)}.${c}`, field: o.field, sink: o.sink ?? 0 },
    where: o.where ?? null,
    title,
    why: o.why,
    fix: FIX[tpl] ?? FIX[cat],
    prompt,
    column: colRef,
    writePath: o.writePath,
    trustedBy: trusted.map((r) => ({ kind: r.kind, name: r.name, where: r.where, ...(r.table ? { table: r.table } : {}) })),
    assumptions: o.assumptions ?? [],
    gaps: o.gaps ?? [],
    clearedBy: o.clearedBy ?? [],
    dependsOnDefaultGrants: !!o.dependsOnDefaultGrants,
  };
}
