// Check B's dispositions for the SQL ledger (S1-S4; ROOT-CAUSE 3.1-3.5, 30 Nov 2026).
//
// Every touch point core/ledger.mjs enumerates gets exactly one disposition here:
//   finding              check B reported a finding at this write (same file:line and column)
//   cleared:<proof>      positive proof that the touch point can't be used to raise a role (list below)
//   not-checked:<cause>  anything else. Unknown is never safe.
//
// Reach. Writes run with the rights of the outermost owner-rights (SECURITY DEFINER) frame. The walk starts at every
// entry point: functions anon or authenticated may execute; trigger functions (every timing); functions a secret-key
// edge function calls through rpc(); calls in policies, column defaults, CHECKs, views and trigger WHEN. From there it
// follows each call (S2) with its arguments bound, to a depth of 16. "Invoker rights" and "unreachable" are proofs only
// for a function the walk never entered with owner rights.
//
// Value proof (the proof set). A value written to a privileged column is cleared only when it is:
//   a literal, NULL or DEFAULT; auth.uid(); the column's own value (credits = credits - 1, NEW.c := OLD.c); + or -
//   over proven values; now(), gen_random_uuid() and a few other zero-argument built-ins no model function shadows;
//   a column of a plain table no API role, owner-rights function or secret-key edge function can write, picked by a
//   proven WHERE (a scalar subquery, UPDATE ... FROM, SELECT ... INTO, a loop over it); a variable every assignment of
//   which is proven; an argument whose bound value is proven; NEW/OLD columns of a table nobody but the owner writes,
//   or that every usable policy pins to the caller. COALESCE, GREATEST, LEAST and CASE count only when every part,
//   conditions included, is proven. Anything else is not-checked privileged-write-value-unproven (or the finding
//   check B already reported).
import { isCallerId, literal, strings, walk, displayKey } from "../sql/ast.mjs";
import { canExecute, findFunctions, resolveRelation } from "../sql/state.mjs";
import { resolveDynamic } from "../sql/plpgsql.mjs";
import { tryParse } from "../sql/parse.mjs";
import { fnScope, mergeDisposition, triggerFn } from "../ledger.mjs";
import { SAFE_VALUES } from "../privileged.mjs";
import { trustAccepts, trustFacts } from "../sql/trust-values.mjs";

export const MAX_CALL_DEPTH = 16;
const MAX_VISITS = 4000;
const API_ROLES = ["anon", "authenticated"];
const DEFAULT_SP = ["public", "extensions"];
const ZERO_ARG_BUILTINS = new Set(["now", "gen_random_uuid", "clock_timestamp", "statement_timestamp", "transaction_timestamp", "uuid_generate_v4", "random"]);
const TIME_SVF = /^SVFOP_(CURRENT_DATE|CURRENT_TIME|CURRENT_TIME_N|CURRENT_TIMESTAMP|CURRENT_TIMESTAMP_N|LOCALTIME|LOCALTIME_N|LOCALTIMESTAMP|LOCALTIMESTAMP_N)$/;
// Columns of auth.users only Supabase Auth sets (a user picks email, phone and raw_user_meta_data).
const AUTH_SERVER_COLS = new Set(["id", "instance_id", "aud", "created_at", "updated_at", "confirmed_at", "email_confirmed_at", "phone_confirmed_at", "last_sign_in_at", "is_anonymous", "is_sso_user", "deleted_at", "banned_until"]);
const TRIGGER_VARS = new Set(["found", "tg_op", "tg_name", "tg_when", "tg_level", "tg_table_name", "tg_table_schema", "tg_relname", "tg_relid", "tg_nargs", "tg_argv", "tg_event", "tg_tag"]);
const AUTH_USERS = "auth\u0000users";
const JSON_BUILDERS = new Set(["jsonb_build_object", "json_build_object"]);
const PRIV_LABEL = /^(admin|administrator|owner|moderator|superadmin|super_admin|superuser|staff|root|manager|service_role|supabase_admin|pro|premium|enterprise|approved|verified|active)$/i;
// A label that names an elevated role anywhere in it (org_admin, super-user): never a sign-up baseline.
const ADMINISH = /admin|owner|super|root|staff|moderat|manager|service|privileged|elevated|operator|god/i;
const safeJsonLiteral = (v) => v.kind === "null" || (v.kind === "bool" && v.value === false) || (v.kind === "number" && v.value <= 0) || (v.kind === "string" && !PRIV_LABEL.test(String(v.value).trim()));
const isJson = (node) => {
  let x = node;
  for (let i = 0; i < 4 && x?.TypeCast; i++) {
    const t = strings(x.TypeCast.typeName?.names).at(-1);
    if (t === "jsonb" || t === "json") return true;
    x = x.TypeCast.arg;
  }
  const p = strings(x?.FuncCall?.funcname);
  return JSON_BUILDERS.has(p[p.length - 1]);
};

const unwrap = (n) => {
  let x = n;
  for (let i = 0; i < 8 && x; i++) {
    if (x.TypeCast) x = x.TypeCast.arg;
    else if (x.CollateClause) x = x.CollateClause.arg;
    else break;
  }
  return x;
};
// A proof. lits holds the literal values that may flow into the written value as they are (a literal, a CASE branch,
// a COALESCE part, a subquery target, a variable or argument set from one): the write checks them against its column,
// so 'admin' through a variable or (select 'admin') is never a proof (30 Nov 2026). Arithmetic over a column keeps no
// literal (credits - 1); arithmetic over literals only keeps them (0 + 1000).
const P = (k, lits) => (lits && lits.length ? { k, lits } : { k });
const litsOf = (list) => list.flatMap((x) => x?.lits ?? []);
const both = (a, b) => (a && b ? (a.k === "literal" && b.k === "literal" ? P("literal", litsOf([a, b])) : P(a.k === b.k ? a.k : "arithmetic")) : null);
const allOf = (list, kind) => (list.length && list.every(Boolean) ? P(kind ?? (new Set(list.map((x) => x.k)).size === 1 ? list[0].k : "composite"), litsOf(list)) : null);
const W = (file, line) => (file ? `${file}:${line ?? 0}` : null);
// Any write (or a tree too big to walk) anywhere in a statement.
function writesAnything(node) {
  let hit = false;
  const ok = walk(node, (type) => {
    if (hit) return false;
    if (type === "InsertStmt" || type === "UpdateStmt" || type === "DeleteStmt" || type === "MergeStmt") hit = true;
  });
  return hit || !ok;
}

// disposeSqlLedger(model, ledger, h) -> Map<touchKey, { d, k, detail, file, line }>
// h: { candidates, outcomes, fns, tableOpenFor(t, op), newColumnPinnedToCaller(t, col, op) }
export function disposeSqlLedger(model, ledger, h) {
  const out = new Map();
  const set = (key, d) => key && mergeDisposition(out, key, d);
  const findingAt = new Set();
  for (const c of h.candidates ?? []) {
    // By line and column name: the ledger resolves names with the function's own path, check B also with the API's.
    if (c?.where && c.column?.column) findingAt.add(`${c.where}|${c.column.column}`);
  }
  const outcomes = h.outcomes ?? new Set();

  // Who writes what, for "a table nobody but the owner writes".
  const definerWritten = new Set();
  for (const f of model.functions.values()) {
    if (!f.securityDefiner) continue;
    const sp = f.searchPath ?? DEFAULT_SP;
    for (const s of [...(f.body?.sql ?? []), ...(f.body?.plpgsql?.statements ?? [])]) {
      walk(s.node, (type, n) => {
        if ((type === "InsertStmt" || type === "UpdateStmt" || type === "MergeStmt") && n.relation?.relname) {
          const r = resolveRelation(model, { schema: n.relation.schemaname ?? null, name: n.relation.relname }, sp);
          definerWritten.add(r ? r.key : `?${n.relation.relname}`);
        }
      });
    }
  }
  const edgeWritten = new Set();
  const edgeRpc = new Set();
  for (const fa of h.fns ?? []) {
    for (const call of fa.calls ?? []) {
      if (call.client?.privilege !== "secret" && call.client?.privilege !== "unknown") continue;
      if (["insert", "update", "upsert"].includes(call.op) && typeof call.table?.name === "string") edgeWritten.add(call.table.name);
      if (call.op === "rpc" && typeof call.rpc?.name === "string") edgeRpc.add(call.rpc.name);
    }
  }
  // (round 10) Does anything move a user away from the column's default: a write of another value (credits = credits
  // - 10, account_status = 'suspended') in any function, or any write from an edge function to the table?
  const UPDATE_OPS = new Set(["update", "upsert-update", "merge-update"]);
  const movedCache = new Map();
  // self: the write being judged, which doesn't count as moving anyone away by itself.
  const movedAway = (tableKey, column, self = null) => {
    if (!tableKey || typeof column !== "string") return false;
    const ck = `${tableKey}|${column}|${self?.key ?? ""}`;
    if (movedCache.has(ck)) return movedCache.get(ck);
    const t = model.tables.get(tableKey);
    const def = t?.columns?.get(column)?.default ?? null;
    const dl = def ? literal(def) : null;
    let moved = !!t && edgeWritten.has(t.name);
    for (const info of ledger.fns?.values?.() ?? []) {
      if (moved) break;
      for (const w of info.writes ?? []) {
        if (w === self || (self && w.key && w.key === self.key)) continue;
        if (w.tableKey !== tableKey || (w.column !== column && w.column !== "*")) continue;
        const v = w.value ? unwrap(w.value) : null;
        if (!v) {
          moved = true;
          break;
        }
        if (v.SetToDefault) continue;
        const l = v.A_Const ? literal(v) : null;
        if (l && dl ? l.kind === dl.kind && l.value === dl.value : l && !dl && l.kind === "null") continue;
        moved = true;
        break;
      }
    }
    movedCache.set(ck, moved);
    return moved;
  };
  const lockedCache = new Map();
  const locked = (key) => {
    if (!key) return false;
    if (lockedCache.has(key)) return lockedCache.get(key);
    const t = model.tables.get(key);
    const ok = !!t && !t.external && t.kind !== "matview" && !h.tableOpenFor(t, "insert") && !h.tableOpenFor(t, "update") && !definerWritten.has(key) && !definerWritten.has(`?${t.name}`) && !edgeWritten.has(t.name);
    lockedCache.set(key, ok);
    return ok;
  };
  const shadowed = (name) => [...model.functions.values()].some((f) => f.name === name && ["public", "extensions", "pg_catalog"].includes(f.schema));
  const uidShadowed = [...model.functions.values()].some((f) => f.schema === "auth" && (f.name === "uid" || f.name === "jwt"));
  const hasCol = (key, c) => {
    const o = model.tables.get(key) ?? model.views.get(key);
    return !!o && o.columns?.has(c);
  };

  // A literal a user may hold in this column: NULL, false, a number no larger than the default (or 0), the column's
  // default, a value on check B's safe list ('user', 'free', 'pending'...), or a JSON document with no privileged label,
  // no true and no positive number in it (raw_app_meta_data || '{"role":"admin"}' is not).
  // (round 10) op: the write's kind. Writing the column's default back into an existing row (an UPDATE) gains nothing
  // only if nothing ever moves a user away from it; with a write that spends credits or suspends an account
  // (movedAway), restoring the default is a raise, so the default earns no exemption there.
  const safeLiteral = (l, tableKey, column, op = null, self = null) => {
    if (!l) return true;
    const col = tableKey ? model.tables.get(tableKey)?.columns?.get(column) : null;
    const restoring = !!op && UPDATE_OPS.has(op) && movedAway(tableKey, column, self);
    // (round 10) NULL is a value a user may hold unless a reader lets NULL through (coalesce(tier, 'pro') = 'pro',
    // tier IS NULL, IS DISTINCT FROM): then it grants what that reader grants. With no default, NULL is the
    // default, and restoring it is judged like any default.
    if (l.kind === "null") {
      if (!tableKey) return true;
      const noDefault = !col?.default || literal(col.default)?.kind === "null";
      if (noDefault && !restoring) return true;
      return !trustFacts(model, tableKey, column, h.fns ?? null).nullOk;
    }
    const def0 = col?.default ? literal(col.default) : null;
    const def = restoring ? null : def0;
    if (def && def.kind === l.kind && def.value === l.value) return true;
    // (30 Nov 2026, ledger re-check) A value a trusted comparison accepts, or any value of a column used in a way that
    // can't be read, is not one a user may hold, whatever the word list says. A table Rolelock has no schema for is
    // judged by the word list alone: nothing in the files reads it.
    const key = l.kind === "string" ? `s:${l.value}` : l.kind === "number" ? `n:${l.value}` : l.kind === "bool" ? `b:${l.value}` : null;
    const defKey = def ? (def.kind === "string" ? `s:${def.value}` : def.kind === "number" ? `n:${def.value}` : def.kind === "bool" ? `b:${def.value}` : null) : null;
    if (tableKey && key && trustAccepts(trustFacts(model, tableKey, column, h.fns ?? null), key, { defaultKey: defKey })) return false;
    if (l.kind === "bool") return l.value === false;
    if (l.kind === "number") return Number.isFinite(l.value) && l.value <= (def?.kind === "number" ? def.value : 0);
    if (l.kind !== "string") return false;
    const v = String(l.value);
    const t = v.trim();
    if (t.startsWith("{") || t.startsWith("[")) {
      try {
        return safeJsonValue(JSON.parse(t), 0);
      } catch {
        // not JSON: judged as text below
      }
    }
    return v.length <= 63 && SAFE_VALUES.test(t);
  };
  const safeJsonValue = (x, level) => {
    if (level > 8) return false;
    if (x === null || x === false) return true;
    if (typeof x === "number") return x <= 0;
    if (typeof x === "string") return !PRIV_LABEL.test(x.trim());
    if (x === true) return false;
    if (Array.isArray(x)) return x.every((y) => safeJsonValue(y, level + 1));
    if (typeof x === "object") return Object.values(x).every((y) => safeJsonValue(y, level + 1));
    return false;
  };
  const litText = (l) => (l.kind !== "string" ? String(l.value) : /^[A-Za-z0-9_ .:-]{1,40}$/.test(String(l.value)) ? `'${l.value}'` : "a fixed value");

  // The columns an INSERT ... RETURNING hands back that only the server picks: a key filled by its default
  // (gen_random_uuid(), nextval(), an identity) that the INSERT doesn't name, with no ON CONFLICT (an upsert can hand
  // back an existing row the caller names). INSERT ... RETURNING id INTO v and WITH o AS (INSERT ... RETURNING id)
  // give the id of the row the body just made (create_org), never one the caller picks (30 Nov 2026).
  const FRESH_DEFAULTS = new Set(["gen_random_uuid", "uuid_generate_v4", "uuid_generate_v7", "nextval"]);
  const freshColumns = (ins, sp) => {
    const out = [];
    // PG 17 parse trees hold RETURNING as returningClause.exprs (older ones as returningList).
    const ret = ins?.returningClause?.ReturningClause?.exprs ?? ins?.returningClause?.exprs ?? ins?.returningList ?? [];
    if (!ins?.relation || ins.onConflictClause || !ret.length) return out;
    const r = resolveRelation(model, { schema: ins.relation.schemaname ?? null, name: ins.relation.relname }, sp ?? DEFAULT_SP);
    const t = r?.kind === "table" ? model.tables.get(r.key) : null;
    const named = new Set((ins.cols ?? []).map((c) => c.ResTarget?.name));
    for (const rt of ret) {
      const f = rt.ResTarget?.val?.ColumnRef ? strings(rt.ResTarget.val.ColumnRef.fields) : null;
      const c = f ? f[f.length - 1] : null;
      const col = c && t ? t.columns.get(c) : null;
      const def = col?.default ? unwrap(col.default) : null;
      const fn = def?.FuncCall ? strings(def.FuncCall.funcname).at(-1) : null;
      const fresh = !!col && !named.has(c) && (col.identity || (fn && FRESH_DEFAULTS.has(fn) && !shadowed(fn)));
      out.push(fresh ? { name: rt.ResTarget?.name ?? c, column: c } : null);
    }
    return out;
  };

  // (30 Nov 2026, review) The column's declared type reads a text label as text: text, varchar, char, citext or an
  // enum the files create. A boolean, number, JSON, array, domain or unknown type turns 't', 'yes', 'Infinity' or
  // 'NaN' into true or a value above every number, so a word list says nothing about it.
  const TEXT_TYPES = new Set(["text", "varchar", "bpchar", "char", "character", "citext", "name"]);
  const textColumn = (tableKey, column) => {
    const t = tableKey ? model.tables.get(tableKey)?.columns?.get(column)?.type : null;
    if (!t || t.array || t.setof) return false;
    if ((!t.schema || t.schema === "pg_catalog") && TEXT_TYPES.has(String(t.name).toLowerCase())) return true;
    for (const ty of model.types?.values?.() ?? []) if (ty.kind === "enum" && ty.name === t.name && (!t.schema || ty.schema === t.schema)) return true;
    return false;
  };
  const NULL_LIT = { kind: "null", value: null };
  const userTypeColumn = (tableKey, column) => {
    const t = tableKey ? model.tables.get(tableKey)?.columns?.get(column)?.type : null;
    if (!t) return true;
    for (const ty of model.types?.values?.() ?? []) if (ty.name === t.name && (!t.schema || ty.schema === t.schema)) return ty.kind !== "enum";
    return !!t.schema && t.schema !== "pg_catalog";
  };
  // A text label every account may get at sign-up: a plain word, not on the admin word list, naming no elevated role.
  const baselineLabel = (l) => !!l && l.kind === "string" && !PRIV_LABEL.test(String(l.value).trim()) && !ADMINISH.test(String(l.value)) && /^[A-Za-z][A-Za-z0-9_ -]{0,62}$/.test(String(l.value));
  // (30 Nov 2026, review) DEFAULT is the written column's current default (ALTER COLUMN ... SET DEFAULT included),
  // judged like the literal it stands for: none (NULL), false, a number no larger than 0, a text label in a text-typed
  // column that is not on the admin word list and names no elevated role, an identity, or a fresh id or clock built-in.
  // Anything else (default 'staff', default true, a function that reads sign-up metadata) is not proven, and neither
  // is a column Rolelock has no schema for.
  const proveDefault = (env) => {
    const w = env?.w;
    const col = w?.tableKey && typeof w.column === "string" ? model.tables.get(w.tableKey)?.columns?.get(w.column) : null;
    if (!col) return null;
    if (col.identity) return P("default");
    const d = col.default;
    // (round 10) A column with no default of its own takes its domain's default (CREATE or ALTER DOMAIN ... DEFAULT,
    // which the model does not keep): a domain or a type Rolelock doesn't know is not proven.
    if (!d) return userTypeColumn(w.tableKey, w.column) ? null : P("null", [NULL_LIT]);
    const l = literal(d);
    if (l) {
      if (l.kind === "null") return P("null", [NULL_LIT]);
      if (l.kind === "bool") return l.value === false ? P("default", [l]) : null;
      if (l.kind === "number") return Number.isFinite(l.value) && l.value <= 0 ? P("default", [l]) : null;
      return l.kind === "string" && textColumn(w.tableKey, w.column) && baselineLabel(l) ? P("default", [l]) : null;
    }
    const fc = unwrap(d)?.FuncCall;
    if (fc && !(fc.args ?? []).length) {
      const p = strings(fc.funcname).map((x) => x ?? "");
      const name = p[p.length - 1];
      const schema = p.length > 1 ? p[p.length - 2] : null;
      if ((!schema || ["pg_catalog", "extensions", "public"].includes(schema)) && !shadowed(name) && (FRESH_DEFAULTS.has(name) || ZERO_ARG_BUILTINS.has(name))) return P("default");
    }
    if (unwrap(d)?.SQLValueFunction && TIME_SVF.test(String(unwrap(d).SQLValueFunction.op ?? ""))) return P("default");
    return null;
  };
  // ---------- proving ----------
  // env: { fn, frame, vars: Map<name, proof>, params: Map<name, index>, w, rels: [{ key, alias, target }], inWhere,
  //        condsOk(alias) }
  const prove = (node, env, depth = 0) => {
    const n = unwrap(node);
    if (!n || depth > 40) return null;
    if (n.A_Const) return n.A_Const.isnull ? P("null", [NULL_LIT]) : P("literal", [literal(n)].filter(Boolean));
    if (n.SetToDefault) return proveDefault(env);
    if (!uidShadowed && isCallerId(n)) return P("caller-id");
    if (n.SQLValueFunction) return TIME_SVF.test(String(n.SQLValueFunction.op ?? "")) ? P("builtin") : null;
    if (n.FuncCall) {
      const p = strings(n.FuncCall.funcname).map((s) => s ?? "");
      const name = p[p.length - 1];
      const schema = p.length > 1 ? p[p.length - 2] : null;
      const args = n.FuncCall.args ?? [];
      const builtin = (!schema || ["pg_catalog", "extensions", "public"].includes(schema)) && !shadowed(name);
      if (!args.length && !n.FuncCall.agg_star && ZERO_ARG_BUILTINS.has(name) && builtin) return P("builtin");
      // jsonb_build_object('role', 'user'): literal keys, proven values, and no privileged literal among them.
      if (JSON_BUILDERS.has(name) && builtin && args.length % 2 === 0) {
        for (let i = 0; i < args.length; i += 2) {
          if (literal(args[i])?.kind !== "string") return null;
          const v = literal(args[i + 1]);
          if (v && !safeJsonLiteral(v)) return null;
          const pv = prove(args[i + 1], env, depth + 1);
          if (!pv || (pv.lits ?? []).some((l) => !safeJsonLiteral(l))) return null;
        }
        return P("json-of-proven");
      }
      return null;
    }
    if (n.A_Expr) {
      const e = n.A_Expr;
      const op = strings(e.name)[0];
      if (e.kind === "AEXPR_OP" && (op === "+" || op === "-")) {
        if (!e.lexpr) {
          const u = prove(e.rexpr, env, depth + 1);
          return u ? P(u.k === "literal" ? "arithmetic" : u.k) : null; // -x: no literal choice survives the sign
        }
        return both(prove(e.lexpr, env, depth + 1), prove(e.rexpr, env, depth + 1));
      }
      // jsonb || jsonb, only when one side is plainly JSON (a builder or a ::jsonb literal): 'ad' || 'min' is text and
      // stays unproven, as it can spell a privileged value.
      if (e.kind === "AEXPR_OP" && op === "||" && e.lexpr && (isJson(e.lexpr) || isJson(e.rexpr))) {
        const l = prove(e.lexpr, env, depth + 1);
        const r = prove(e.rexpr, env, depth + 1);
        return l && r ? P("json-merge-of-proven", litsOf([l, r])) : null;
      }
      return null;
    }
    if (n.CoalesceExpr) return allOf((n.CoalesceExpr.args ?? []).map((a) => prove(a, env, depth + 1)));
    if (n.MinMaxExpr) return allOf((n.MinMaxExpr.args ?? []).map((a) => prove(a, env, depth + 1)));
    if (n.CaseExpr) {
      const c = n.CaseExpr;
      const parts = [c.arg ? purePart(c.arg, env, depth + 1) : P("literal")];
      for (const w of c.args ?? []) {
        parts.push(pure(w.CaseWhen?.expr, env, depth + 1) ? P("literal") : null);
        parts.push(prove(w.CaseWhen?.result, env, depth + 1));
      }
      parts.push(c.defresult ? prove(c.defresult, env, depth + 1) : P("null"));
      return allOf(parts, "case-of-proven");
    }
    if (n.SubLink) {
      if (n.SubLink.subLinkType !== "EXPR_SUBLINK") return null;
      const sel = n.SubLink.subselect?.SelectStmt;
      return sel ? proveSelect(sel, env, depth + 1, true) : null;
    }
    if (n.ParamRef) return param(env, (n.ParamRef.number ?? 0) - 1);
    if (n.A_Indirection) {
      const a = unwrap(n.A_Indirection.arg);
      const ind = n.A_Indirection.indirection ?? [];
      // (new).col, (rec).col, ($1).col
      if (ind.length === 1 && ind[0]?.String) {
        const f = a?.ColumnRef ? strings(a.ColumnRef.fields) : null;
        if (f && f.length === 1) return colRef([f[0], ind[0].String.sval], env, depth);
        if (a?.ParamRef) return param(env, (a.ParamRef.number ?? 0) - 1);
      }
      // a subscript of a proven value, with proven indexes (arr[1], tg_argv[0])
      const base = prove(a, env, depth + 1);
      if (!base) return null;
      for (const x of ind) {
        if (x?.String) continue;
        const ai = x?.A_Indices;
        if (!ai) return null;
        for (const k of [ai.lidx, ai.uidx]) if (k && !prove(k, env, depth + 1)) return null;
      }
      return base;
    }
    if (n.ColumnRef) {
      const f = strings(n.ColumnRef.fields);
      if ((n.ColumnRef.fields ?? []).some((x) => x?.A_Star)) return null;
      return colRef(f, env, depth);
    }
    return null;
  };
  const purePart = (node, env, depth) => (pure(node, env, depth) ? P("literal") : null);
  // A condition or key whose every input is proven (it decides which row or branch, so it must be proven too).
  const pure = (node, env, depth = 0) => {
    const n = unwrap(node);
    if (!n) return true;
    if (depth > 40) return false;
    if (n.BoolExpr) return (n.BoolExpr.args ?? []).every((a) => pure(a, env, depth + 1));
    if (n.A_Expr) {
      const r = n.A_Expr.rexpr;
      const rs = r?.List ? r.List.items ?? [] : [r];
      return pure(n.A_Expr.lexpr, env, depth + 1) && rs.every((x) => pure(x, env, depth + 1));
    }
    if (n.NullTest) return pure(n.NullTest.arg, env, depth + 1);
    if (n.BooleanTest) return pure(n.BooleanTest.arg, env, depth + 1);
    if (n.List) return (n.List.items ?? []).every((x) => pure(x, env, depth + 1));
    return !!prove(n, env, depth + 1);
  };
  const param = (env, i) => {
    const fr = env.frame;
    if (!fr || i < 0 || i >= (env.fn?.inArgs?.length ?? 0)) return null;
    if (fr.binding === "edge") return P("edge-rpc-argument");
    if (!Array.isArray(fr.binding)) return null; // an entry point: the caller picks every argument
    return fr.binding[i] ?? null;
  };
  // One interpretation per meaning a name may have (argument, variable, column); proven only if every one is.
  const colRef = (f, env, depth) => {
    const fn = env.fn;
    const params = env.params ?? new Map();
    const ints = [];
    if (f.length === 1) {
      const name = f[0];
      if (params.has(name)) ints.push(param(env, params.get(name)));
      if (env.vars?.has(name) || (env.declared?.has(name) && !params.has(name) && name !== "new" && name !== "old")) ints.push(env.vars?.get(name) ?? null);
      if ((name === "new" || name === "old") && env.frame?.trigger) ints.push(rowProof(name, null, env));
      const rel = relFor(null, name, env);
      if (rel) ints.push(relColumn(rel, name, env));
      if (!ints.length) return null;
      return ints.every(Boolean) ? ints[0] : null;
    }
    if (f.length === 2) {
      const [q, c] = f;
      if ((q === "new" || q === "old") && env.frame?.trigger && !relFor(q, c, env)) return rowProof(q, c, env);
      if (params.has(q)) ints.push(param(env, params.get(q)));
      if (fn && q === fn.name && params.has(c)) ints.push(param(env, params.get(c)));
      if (env.vars?.has(q) || (env.declared?.has(q) && !params.has(q))) ints.push(env.vars?.get(q) ?? null);
      const rel = relFor(q, c, env);
      if (rel) ints.push(relColumn(rel, c, env));
      if (!ints.length) return null;
      return ints.every(Boolean) ? ints[0] : null;
    }
    if (f.length === 3) {
      const rel = relFor(f[1], f[2], env, f[0]);
      return rel ? relColumn(rel, f[2], env) : null;
    }
    return null;
  };
  const relFor = (q, c, env, schema = null) => {
    const rels = env.rels ?? [];
    if (q) return rels.find((r) => (r.alias ? r.alias === q : r.name === q) && (!schema || r.key?.startsWith(`${schema}\u0000`))) ?? null;
    const has = rels.filter((r) => hasCol(r.key, c));
    if (has.length === 1) return has[0];
    return null;
  };
  const relColumn = (rel, c, env) => {
    if (rel.fresh) return rel.fresh.has(c) ? P("fresh-row-id") : null;
    const w = env.w;
    if (rel.target && !env.inWhere && w && c === w.column && ["update", "upsert-update", "merge-update"].includes(w.op)) return P("own-column");
    if (!locked(rel.key)) return null;
    if (!rel.target && env.condsOk && !env.condsOk(rel)) return null;
    return P("locked-table-column");
  };
  const rowProof = (rec, col, env) => {
    const tr = env.frame.trigger;
    const w = env.w;
    if (col && w && rec === "old" && w.op === "new-assign" && col === w.column) return P("keeps-value");
    if (col && w && rec === "new" && w.op === "new-assign" && col === w.column) return P("own-column");
    if (tr.table === AUTH_USERS) return col && AUTH_SERVER_COLS.has(col) ? P("auth-server-column") : null;
    const t = model.tables.get(tr.table);
    if (col && rec === "new" && t && !t.external) {
      const evs = [...tr.events].filter((e) => e === "insert" || e === "update");
      if (evs.length && evs.every((ev) => h.newColumnPinnedToCaller(t, col, ev))) return P("new-pinned-to-caller");
    }
    return locked(tr.table) ? P("row-of-locked-table") : null;
  };
  // SELECT used as a value: one plain table no one but the owner writes (or no FROM), no set operation, a proven
  // WHERE, proven targets. Correlated references to the outer query are not proven.
  const proveSelect = (sel, env, depth, scalar) => {
    if (!sel || (sel.op && sel.op !== "SETOP_NONE") || sel.withClause) return null;
    if (sel.valuesLists) return allOf(sel.valuesLists.flatMap((l) => (l.List?.items ?? []).map((x) => prove(x, env, depth + 1))));
    const from = sel.fromClause ?? [];
    let rels = [];
    if (from.length > 1) return null;
    if (from.length === 1) {
      const rv = from[0].RangeVar;
      if (!rv?.relname) return null;
      const r = resolveRelation(model, { schema: rv.schemaname ?? null, name: rv.relname }, env.fn?.searchPath ?? DEFAULT_SP);
      if (!r || r.kind !== "table" || !locked(r.key)) return null;
      rels = [{ key: r.key, name: rv.relname, alias: rv.alias?.aliasname ?? null, target: false }];
    }
    const inner = { ...env, rels, inWhere: false, condsOk: null, w: null };
    if (sel.whereClause && !pure(sel.whereClause, { ...inner, inWhere: true }, depth + 1)) return null;
    const tl = sel.targetList ?? [];
    if (!tl.length || (scalar && tl.length !== 1)) return null;
    const parts = tl.map((rt) => {
      const v = rt.ResTarget?.val;
      if ((v?.ColumnRef?.fields ?? []).some((x) => x?.A_Star)) return rels.length ? P("locked-table-column") : null;
      return prove(v, inner, depth + 1);
    });
    return allOf(parts, rels.length ? "locked-table-subquery" : undefined);
  };

  // The relations a write's value may refer to, and the check that a FROM table's row is picked by a proven WHERE.
  const writeEnv = (w, base) => {
    const env = { ...base, w, rels: [], inWhere: false, condsOk: null };
    const c = w.ctx ?? {};
    const n = c.node;
    if (w.op === "new-into" && c.select) return selectEnv(c.select, env);
    if (!n) return env;
    if (c.type === "UpdateStmt" || c.type === "MergeStmt" || c.upsert) {
      env.rels.push({ key: w.rel?.key ?? null, name: w.rel?.name ?? null, alias: n.relation?.alias?.aliasname ?? null, target: true });
    }
    const extra = [];
    if (c.type === "UpdateStmt") extra.push(...(n.fromClause ?? []));
    if (c.type === "MergeStmt" && n.sourceRelation) extra.push(n.sourceRelation);
    let opaque = false;
    for (const it of extra) {
      const rv = it.RangeVar;
      if (!rv?.relname) {
        opaque = true;
        continue;
      }
      const r = resolveRelation(model, { schema: rv.schemaname ?? null, name: rv.relname }, env.fn?.searchPath ?? DEFAULT_SP);
      env.rels.push({ key: r?.kind === "table" ? r.key : null, name: rv.relname, alias: rv.alias?.aliasname ?? null, target: false });
    }
    const cond = c.type === "UpdateStmt" ? n.whereClause : c.type === "MergeStmt" ? n.joinCondition : null;
    env.condsOk = (rel) => !opaque && conjuncts(cond).every((x) => !refersTo(x, rel, env) || pure(x, { ...env, inWhere: true, condsOk: () => true }));
    if (c.select) return selectEnv(c.select, env);
    return env;
  };
  const selectEnv = (sel, env) => {
    const from = sel.fromClause ?? [];
    const rels = [];
    let opaque = false;
    const ctes = new Map();
    for (const c of [...(env.w?.ctx?.node?.withClause?.ctes ?? []), ...(sel.withClause?.ctes ?? [])]) {
      const cte = c.CommonTableExpr;
      if (cte?.ctename) ctes.set(cte.ctename, cte);
    }
    for (const it of from) {
      const rv = it.RangeVar;
      if (!rv?.relname) {
        opaque = true;
        continue;
      }
      const cte = !rv.schemaname ? ctes.get(rv.relname) : null;
      if (cte) {
        const ins = cte.ctequery?.InsertStmt;
        const fresh = ins ? freshColumns(ins, env.fn?.searchPath).filter(Boolean) : [];
        rels.push({ key: null, name: rv.relname, alias: rv.alias?.aliasname ?? null, target: false, fresh: new Set(fresh.map((x) => x.name)) });
        continue;
      }
      const r = resolveRelation(model, { schema: rv.schemaname ?? null, name: rv.relname }, env.fn?.searchPath ?? DEFAULT_SP);
      rels.push({ key: r?.kind === "table" ? r.key : null, name: rv.relname, alias: rv.alias?.aliasname ?? null, target: false });
    }
    const e = { ...env, rels };
    e.condsOk = (rel) => !opaque && !(sel.op && sel.op !== "SETOP_NONE") && conjuncts(sel.whereClause).every((x) => !refersTo(x, rel, e) || pure(x, { ...e, inWhere: true, condsOk: () => true }));
    return e;
  };

  // WHERE split at top-level AND; a conjunct matters for a FROM table when it names that table's columns.
  const conjuncts = (node) => {
    const n = unwrap(node);
    if (!n) return [];
    if (n.BoolExpr?.boolop === "AND_EXPR") return (n.BoolExpr.args ?? []).flatMap(conjuncts);
    return [n];
  };
  const refersTo = (node, rel, env) => {
    let hit = false;
    const ok = walk(node, (type, x) => {
      if (hit) return false;
      if (type !== "ColumnRef") return;
      const f = strings(x.fields);
      if (f.length >= 2 && (rel.alias ? f[f.length - 2] === rel.alias : f[f.length - 2] === rel.name)) hit = true;
      else if (f.length === 1 && !env.params?.has(f[0]) && !env.vars?.has(f[0]) && hasCol(rel.key, f[0])) hit = true;
    });
    return hit || !ok;
  };

  // Variables proven safe for one frame: every assignment proven (greatest fixed point, so v := v + 1 holds).
  const varProofs = (fn, frame, params) => {
    const sum = fn.body?.plpgsql;
    const vars = new Map();
    const declared = new Set(sum?.vars ?? []);
    if (!sum) return { vars, declared };
    const assigns = new Map();
    const add = (name, a) => {
      if (!name) return;
      if (!assigns.has(name)) assigns.set(name, []);
      assigns.get(name).push(a);
    };
    for (const d of sum.declares ?? []) add(d.target?.variable, { kind: "expr", node: d.value, unreadable: !d.value });
    for (const a of sum.assigns ?? []) {
      const t = a.target;
      if (!t) continue;
      const name = t.variable ?? (t.record && t.record !== "new" && t.record !== "old" ? t.record : null);
      add(name, { kind: "expr", node: a.value, unreadable: !a.value });
    }
    for (const a of sum.intos ?? []) {
      const sel = !a.dynamic ? (a.nodes ?? []).find((x) => x?.SelectStmt)?.SelectStmt ?? null : null;
      const ins = !a.dynamic && !sel ? (a.nodes ?? []).find((x) => x?.InsertStmt)?.InsertStmt ?? null : null;
      const fresh = ins ? freshColumns(ins, fn.searchPath) : [];
      (a.names ?? []).forEach((nm, i) => {
        if (ins && fresh.length === (a.names ?? []).length && fresh[i]) add(String(nm).split(".")[0], { kind: "fresh" });
        else add(String(nm).split(".")[0], { kind: "select", sel, dynamic: !!a.dynamic || !sel });
      });
    }
    for (const lv of sum.loopVars ?? []) {
      const sel = (lv.nodes ?? []).find((x) => x?.SelectStmt)?.SelectStmt ?? null;
      add(lv.variable, sel ? { kind: "select", sel, loop: true } : { kind: "expr", node: lv.nodes?.[0] ?? null, unreadable: !(lv.nodes ?? []).length, each: true });
    }
    for (const fv of sum.foriVars ?? []) add(fv.variable, { kind: "bounds", nodes: fv.nodes ?? [] });
    for (const name of declared) {
      if (params.has(name) || name === "new" || name === "old") continue;
      if (TRIGGER_VARS.has(name)) vars.set(name, P("trigger-variable"));
      // A declared variable with no assignment Rolelock read is unknown, not NULL: a statement it doesn't model (an
      // INOUT argument of CALL, say) may have set it (30 Nov 2026).
      else if (assigns.has(name)) vars.set(name, P("variable"));
    }
    for (const name of assigns.keys()) if (!declared.has(name) && !params.has(name) && name !== "new" && name !== "old") vars.set(name, P("variable"));
    const env = { fn, frame, vars, declared, params, rels: [], w: null };
    // The literals a variable may hold are those of every assignment, carried to the write that uses it.
    const litKey = (p) => JSON.stringify((p?.lits ?? []).map((l) => [l.kind, l.value]));
    for (let changed = true, rounds = 0; changed && rounds <= 2 * assigns.size + 2; rounds++) {
      changed = false;
      for (const [name, list] of assigns) {
        if (!vars.has(name) || TRIGGER_VARS.has(name)) continue;
        const proofs = list.map((a) => {
          if (a.unreadable || a.dynamic) return null;
          if (a.kind === "expr") return prove(a.node, env);
          if (a.kind === "bounds") return a.nodes.filter(Boolean).length >= 2 && a.nodes.every((x) => !x || !!prove(x, env)) ? P("loop-bounds") : null;
          if (a.kind === "select") return proveSelect(a.sel, env, 0, false);
          if (a.kind === "fresh") return P("fresh-row-id");
          return null;
        });
        if (!proofs.every(Boolean)) {
          vars.delete(name);
          changed = true;
          continue;
        }
        const next = P("variable", litsOf(proofs));
        if (litKey(next) !== litKey(vars.get(name))) {
          vars.set(name, next);
          changed = true;
        }
      }
    }
    return { vars, declared };
  };

  // ---------- the walk ----------
  const visits = new Map();
  let budget = MAX_VISITS;
  const visitedFns = new Set();
  const fnInfo = ledger.fns;
  const fnFile = (f) => f.where?.file ?? null;
  const paramIndex = (fn) => {
    const m = new Map();
    fn.inArgs.forEach((a, i) => {
      if (a.name) m.set(a.name, i);
    });
    return m;
  };

  const judgeWrite = (w, f, frame, base) => {
    const file = fnFile(f);
    const at = W(file, w.line);
    const via = frame.via ? ` via ${frame.via}` : "";
    // Who may call the function this write sits in, for the review list (text only: it decides nothing).
    const callable = frame.elevated && frame.depth === 0 && !frame.trigger && !frame.via && callableRoot(f) ? { function: f.name, by: canExecute(f, "anon").granted ? "anyone" : "signed-in" } : null;
    const nc = (cause, detail = `${w.table}.${w.column}`) => set(w.key, { d: "not-checked", k: cause, detail: `${detail}${via}`, file, line: w.line, ...(callable ? { callable } : {}) });
    const ok = (k) => set(w.key, { d: "cleared", k, file, line: w.line });
    if (w.op === "unread") return nc("function-body-unread", "body-too-large");
    if (w.op === "dynamic") {
      if (!frame.elevated) return ok("invoker-rights");
      return dynamicReadOnly(w.dyn) ? ok("dynamic-read-only") : nc("function-body-unread", "dynamic-sql");
    }
    const isNew = w.op === "new-assign" || w.op === "new-into";
    if (isNew) {
      const tr = frame.trigger;
      if (!tr) return ok("not-a-trigger-call");
      if (tr.timing !== "before" || tr.level !== "row") return ok("new-assign-no-effect");
      if (findingAt.has(`${at}|${w.column}`)) return set(w.key, { d: "finding", k: "finding", file, line: w.line });
    } else {
      if (!frame.elevated) return ok("invoker-rights");
      if (frame.binding === null && findingAt.has(`${at}|${w.column}`)) return set(w.key, { d: "finding", k: "finding", file, line: w.line });
      if (w.failsLive) return ok("fails-live");
    }
    let pr = w.value ? prove(w.value, writeEnv(w, base)) : null;
    // A literal that reaches the column as it is must be one a user may hold ('user', false, 0, the column's
    // default): 'admin' or true written to the caller's row is the hole itself, however it is spelled.
    const fixed = pr ? (pr.lits ?? []).find((l) => !safeLiteral(l, isNew ? frame.trigger?.table ?? null : w.tableKey, w.column, isNew ? null : w.op, w)) : null;
    if (fixed) pr = null;
    if (pr) return ok(pr.k);
    if (frame.binding === null) {
      const id = `${f.key}|${w.line}|${isNew ? "NEW" : w.tableKey ?? ""}|${w.column}`;
      if (outcomes.has(id)) return ok("guarded");
      if (outcomes.has(`bootstrap|${id}`)) return ok("bootstrap-insert");
      if (outcomes.has(`finding|${id}`)) return set(w.key, { d: "finding", k: "finding", file, line: w.line });
    }
    if (!isNew && frame.binding === null && frame.trigger) {
      const fresh = freshParentRow(w, f, frame);
      if (fresh) return ok(fresh);
    }
    const target = `${isNew ? `NEW in ${frame.trigger ? displayKey(frame.trigger.table) : "?"}` : w.table}.${w.column}`;
    return nc("privileged-write-value-unproven", fixed ? `${target} = ${litText(fixed)} (a privileged fixed value, no admin check found)` : target);
  };

  // ---------- the row a sign-up trigger writes for a new account (30 Nov 2026, ledger refinements and review) ----------
  // The one INSERT ... VALUES row a privileged write sits in, when it is that simple: no ON CONFLICT, no SELECT, no
  // WITH, one row. items[i] is the value of cols[i].
  const singleValuesRow = (w) => {
    const ins = w.ctx?.type === "InsertStmt" ? w.ctx.node : null;
    const sel = ins?.selectStmt?.SelectStmt;
    if (!ins || ins.onConflictClause || ins.withClause || !sel || sel.withClause || (sel.valuesLists ?? []).length !== 1) return null;
    const items = sel.valuesLists[0].List?.items ?? [];
    const cols = (ins.cols ?? []).map((c) => c.ResTarget?.name ?? null);
    if (!cols.length || cols.length !== items.length || cols.some((c) => !c)) return null;
    return { ins, cols, items };
  };
  const newField = (x) => {
    const y = unwrap(x);
    const fl = y?.ColumnRef ? strings(y.ColumnRef.fields) : null;
    return fl && fl.length === 2 && fl[0] === "new" && typeof fl[1] === "string" ? fl[1] : null;
  };
  const isLitOrDefault = (x) => {
    const y = unwrap(x);
    return !!(y?.A_Const || y?.SetToDefault);
  };
  const onlyInsert = (tr) => tr.events?.size === 1 && tr.events.has("insert");
  // The trigger function's body reads straight through: no IF, CASE, loop, dynamic SQL, exception block or early
  // RETURN around the statements, no handler statements (so it writes the same row for every account).
  const straightBody = (f) => {
    const pl = f.body?.plpgsql;
    if (f.body?.read !== "full" || !pl) return false;
    if ((pl.dynamic ?? []).length || (pl.unparsed ?? []).length || (pl.loops ?? []).length || (pl.loopVars ?? []).length || (pl.foriVars ?? []).length) return false;
    if ((pl.statements ?? []).some((s) => (s.conditions ?? []).length || s.loop)) return false;
    if ((pl.raises ?? []).length || (pl.returns ?? []).some((r) => (r.conditions ?? []).length)) return false;
    // An EXCEPTION handler's statements carry an "exception" condition and are refused above; an empty handler only
    // swallows the failed INSERT (nothing written).
    return !(pl.assigns ?? []).length && !(pl.intos ?? []).length;
  };
  // Fresh-row sign-up (B): an AFTER INSERT row trigger on auth.users whose body reads straight through writes one
  // VALUES row whose every value is NEW.id, a literal or DEFAULT, and whose written value, in a text-typed column, is
  // an uncast text label not on the admin word list (DEFAULT: the column's current default is such a label, or there
  // is none). Every account gets the same value at sign-up and can't make the trigger write another row.
  // (30 Nov 2026, review) The fresh-parent proof (the creator made 'owner' of a parent row just inserted) is withdrawn:
  // whether every reader asks "owner of WHICH parent" could not be told soundly (tautologies, joins to the parent,
  // caller-chosen keys, views, loops, re-insertable parents all passed a deny-list), so that write is NOT CHECKED.
  const freshParentRow = (w, f, frame) => {
    const tr = frame.trigger;
    if (!tr || tr.timing !== "after" || tr.level !== "row" || !onlyInsert(tr) || (frame.depth ?? 0) !== 0) return null;
    if (tr.table !== AUTH_USERS || tr.when || !straightBody(f)) return null;
    const row = singleValuesRow(w);
    if (!row) return null;
    const i = row.cols.indexOf(w.column);
    if (i < 0) return null;
    if (!row.items.every((x) => isLitOrDefault(x) || newField(x) === "id")) return null;
    if (!textColumn(w.tableKey, w.column)) return null;
    const own = row.items[i];
    if (own?.SetToDefault) {
      const def = model.tables.get(w.tableKey)?.columns?.get(w.column)?.default ?? null;
      if (!def) return "signup-baseline";
      return def.A_Const && baselineLabel(literal(def)) ? "signup-baseline" : null;
    }
    // The label exactly as written: a cast ('x'::boolean, 'x'::role_t) is refused.
    return own?.A_Const && baselineLabel(literal(own)) ? "signup-baseline" : null;
  };

  const bindArgs = (c, callee, base) => {
    const args = c.fc.args ?? [];
    const inArgs = callee.inArgs;
    if (inArgs.some((a) => a.mode === "FUNC_PARAM_VARIADIC")) return { error: "variadic" };
    const binding = new Array(inArgs.length).fill(undefined);
    let pos = 0;
    for (const a of args) {
      if (a.NamedArgExpr) {
        const i = inArgs.findIndex((x) => x.name === a.NamedArgExpr.name);
        if (i < 0) return { error: "arguments" };
        binding[i] = prove(a.NamedArgExpr.arg, base);
      } else {
        if (pos >= inArgs.length) return { error: "arguments" };
        binding[pos++] = prove(a, base);
      }
    }
    for (let i = 0; i < inArgs.length; i++) {
      if (binding[i] !== undefined) continue;
      if (!inArgs[i].hasDefault) return { error: "arguments" };
      binding[i] = inArgs[i].defexpr ? prove(inArgs[i].defexpr, { fn: callee, frame: { binding: [] }, rels: [] }) : null;
    }
    return { binding: binding.map((x) => x ?? null) };
  };
  const compatible = (c) =>
    c.candidates.map((k) => model.functions.get(k)).filter((g) => g && !g.returnsTrigger && (g.inArgs.some((a) => a.mode === "FUNC_PARAM_VARIADIC") || (c.nargs <= g.inArgs.length && g.inArgs.filter((a) => !a.hasDefault).length <= c.nargs)));
  const callableRoot = (g) => g.securityDefiner && !g.returnsTrigger && model.schemas.get(g.schema)?.exposure !== "internal" && API_ROLES.some((r) => canExecute(g, r).granted);

  const followCall = (c, frame, base, callerFile) => {
    const file = c.file ?? callerFile;
    const nc = (why) => set(c.key, { d: "not-checked", k: "call-edge-unfollowed", detail: `${c.name}: ${why}`, file, line: c.line });
    const ok = (k) => set(c.key, { d: "cleared", k, file, line: c.line });
    const cands = compatible(c);
    if (!cands.length) {
      if (c.key) ok("no-matching-signature");
      return;
    }
    if (cands.length > 1) return c.key && nc("overload");
    const g = cands[0];
    const elevated = frame.elevated || g.securityDefiner;
    if (g.securityDefiner && callableRoot(g)) {
      // Entered as an entry point with every argument the caller's choice, which covers any binding.
      if (c.key) ok("callee-is-entry-point");
      return;
    }
    if ((frame.stack ?? []).includes(g.key)) return c.key && nc("recursion");
    if ((frame.depth ?? 0) + 1 > MAX_CALL_DEPTH) return c.key && nc("depth");
    const b = bindArgs(c, g, base);
    if (b.error) return c.key && nc(b.error);
    if (c.key) ok(elevated ? "followed" : "invoker-rights");
    visit(g, { elevated, binding: b.binding, trigger: null, depth: (frame.depth ?? 0) + 1, stack: [...(frame.stack ?? []), g.key], via: W(file, c.line) }, c.key);
  };

  const visit = (f, frame, edgeKey = null) => {
    const info = fnInfo.get(f.key);
    if (!info) return;
    const sig = `${f.key}|${frame.elevated}|${frame.trigger?.key ?? ""}|${Array.isArray(frame.binding) ? frame.binding.map((x) => x?.k ?? "?").join(",") : String(frame.binding)}`;
    if (visits.has(sig)) return;
    if (--budget < 0) {
      if (edgeKey) set(edgeKey, { d: "not-checked", k: "call-edge-unfollowed", detail: `${f.name}: budget`, file: fnFile(f), line: f.where?.line ?? null });
      return;
    }
    visits.set(sig, true);
    visitedFns.add(f.key);
    const params = paramIndex(f);
    const { vars, declared } = varProofs(f, frame, params);
    const base = { fn: f, frame, vars, declared, params, rels: [], w: null };
    for (const w of info.writes) judgeWrite(w, f, frame, base);
    for (const c of info.calls) {
      const priv = c.candidates.some((k) => fnInfo.get(k)?.privileged);
      if (!priv) continue;
      followCall(c, frame, base, fnFile(f));
    }
  };

  const dynamicReadOnly = (d) => {
    const r = resolveDynamic(d);
    if (r.kind !== "resolved") return false;
    const parsed = r.sql.map((sql) => tryParse(sql));
    if (!parsed.every((x) => x.ok)) return false;
    const stmts = parsed.flatMap((x) => (x.value.stmts ?? []).map((st) => st.stmt));
    return stmts.length > 0 && stmts.every((st) => st.SelectStmt && !writesAnything(st));
  };

  // Entry points.
  for (const f of model.functions.values()) {
    if (f.returnsTrigger) continue;
    if (model.schemas.get(f.schema)?.exposure === "internal") continue;
    if (!API_ROLES.some((r) => canExecute(f, r).granted)) continue;
    visit(f, { elevated: !!f.securityDefiner, binding: null, trigger: null, depth: 0, stack: [f.key], via: null });
  }
  for (const name of edgeRpc) {
    for (const f of findFunctions(model, null, name, ["public"])) {
      if (!f.returnsTrigger) visit(f, { elevated: true, binding: "edge", trigger: null, depth: 0, stack: [f.key], via: null });
    }
  }
  const touchByTrigger = new Map(ledger.touches.filter((t) => t.kind === "S3").map((t) => [t.trigger, t]));
  for (const tr of model.triggers.values()) {
    const f = triggerFn(model, tr);
    const touch = touchByTrigger.get(tr.key);
    if (!f) continue;
    if (!tr.enabled && !tr.enabledWhere?.conditional) {
      if (touch) set(touch.key, { d: "cleared", k: "trigger-disabled", file: touch.file, line: touch.line });
      continue;
    }
    // A trigger runs with its function's rights, or with the rights of whoever writes the table: an owner-rights
    // function or the secret key writing it makes even a caller-rights trigger function run with owner rights.
    const t = model.tables.get(tr.table);
    const rel = t ?? model.views.get(tr.table);
    const elevated = !!f.securityDefiner || definerWritten.has(tr.table) || (!!rel && (edgeWritten.has(rel.name) || definerWritten.has(`?${rel.name}`)));
    visit(f, { elevated, binding: null, trigger: tr, depth: 0, stack: [f.key], via: null });
    if (touch) {
      if (f.body?.read === "full") set(touch.key, { d: "cleared", k: "trigger-read", file: touch.file, line: touch.line });
      else set(touch.key, { d: "not-checked", k: "function-body-unread", detail: f.name, file: touch.file, line: touch.line });
    }
  }
  for (const c of ledger.roots ?? []) {
    const env = { fn: null, frame: { binding: [] }, rels: [], vars: new Map(), params: new Map() };
    const frame = { elevated: c.from === "view" ? !c.view?.securityInvoker : false, binding: null, trigger: null, depth: 0, stack: [], via: W(c.file, c.line) };
    followCall(c, frame, env, c.file);
  }

  // Touch points the walk never reached.
  for (const t of ledger.touches) {
    if (out.has(t.key)) continue;
    if (t.kind === "S1" && t.write?.op === "generated") {
      // A generated column: proven only when its expression is (a literal a user may hold, or columns of a row nobody
      // but the owner writes). coalesce(requested_role, 'user') over a column users may set is the caller's choice.
      const w = t.write;
      const env = { fn: null, frame: { binding: [] }, rels: [{ key: w.tableKey, name: w.rel?.name ?? null, alias: null, target: false }], vars: new Map(), params: new Map(), w: null };
      const pr = w.value ? prove(w.value, env) : null;
      const fixed = pr ? (pr.lits ?? []).find((l) => !safeLiteral(l, w.tableKey, w.column)) : null;
      if (pr && !fixed) set(t.key, { d: "cleared", k: `generated-${pr.k}`, file: t.file, line: t.line });
      else set(t.key, { d: "not-checked", k: "privileged-write-value-unproven", detail: `${w.table}.${w.column} is generated from ${fixed ? "a privileged fixed value" : "columns users may write"}`, file: t.file, line: t.line });
      continue;
    }
    if (t.kind === "S1") {
      const f = model.functions.get(t.fn);
      if (f && !visitedFns.has(f.key)) set(t.key, { d: "cleared", k: f.securityDefiner || f.returnsTrigger ? "unreachable" : "invoker-rights", file: t.file, line: t.line });
    } else if (t.kind === "S2" && t.fn && !visitedFns.has(t.fn)) set(t.key, { d: "cleared", k: "caller-unreachable", file: t.file, line: t.line });
    else if (t.kind === "S4") {
      const o = String(t.change?.outcome ?? "");
      if (o.startsWith("cleared:")) set(t.key, { d: "cleared", k: o.slice(8), file: t.file, line: t.line });
      else if (o.startsWith("unknown-effect:")) set(t.key, { d: "not-checked", k: "unknown-effect", detail: o.slice(15), file: t.file, line: t.line });
    }
  }
  return out;
}

export { fnScope };
