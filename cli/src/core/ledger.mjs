// The ledger (ROOT-CAUSE 3.1-3.3, 30 Nov 2026): "CLEAR needs a full ledger; unknown is never safe".
//
// A deliberately simple, syntactic enumerator of privileged SQL touch points, kept apart from the rules' semantic
// models so that a spelling no rule knows lands on NOT CHECKED by construction instead of on CLEAR:
//   S1  a write to a privileged column (role, plan, credits, approval, status...; auth.users.raw_app_meta_data) in any
//       function body: INSERT / UPDATE / MERGE / upsert targets, NEW.<col> := ..., SELECT ... INTO NEW.<col>, a
//       whole-NEW assignment, and any EXECUTE (dynamic SQL can write anything). A positional INSERT into a table the
//       model doesn't know, and a body too big to walk, are touch points too (column "*").
//   S2  a call (PERFORM, SELECT f(), SELECT ... INTO, CALL, an expression, a policy, a column default, a CHECK, a view,
//       a trigger WHEN) to a model function that contains an S1 or S2, transitively.
//   S3  a trigger of any timing (BEFORE, AFTER, INSTEAD OF; row or statement) whose function contains an S1 or S2.
//   S4  ATTACH PARTITION, INHERIT / NO INHERIT and OWNER TO on a relation with a privileged column (recorded by the
//       state model in model.relationChanges).
// Every touch point must get exactly one disposition from a rule: a finding, cleared:<proof kind>, or
// not-checked:<cause>. The engine (core/index.mjs) turns a touch point left without one into NOT CHECKED
// (touch-not-dispositioned:<kind>). Nothing here decides whether a touch point is safe.
import { strings, walk, displayKey, tableKey } from "./sql/ast.mjs";
import { findFunctions, resolveRelation } from "./sql/state.mjs";
import { isPrivilegedColumn } from "./privileged.mjs";

export const LEDGER_KINDS = Object.freeze(["S1", "S2", "S3", "S4", "T1", "T2", "T3"]);
export const LEDGER_DISPOSITIONS = Object.freeze(["finding", "cleared", "not-checked"]);
const DEFAULT_SP = ["public", "extensions"];
const BUILTIN_SCHEMAS = new Set(["pg_catalog", "information_schema"]);
const WRITE_KINDS = new Set(["InsertStmt", "UpdateStmt", "MergeStmt"]);
// A ledger bigger than this is itself a reading limit (caps), never a silent cut.
export const MAX_TOUCHES = 20000;

// One scope string per function definition: the same key in two model views means the same definition.
export const fnScope = (f) => `${f.key}@${f.where?.file ?? ""}:${f.where?.line ?? 0}`;
const relLabel = (r) => (r.key ? displayKey(r.key) : `?.${r.name}`);

function resolveRel(model, rv, sp) {
  const name = rv?.relname;
  if (!name) return { key: null, name: "?", obj: null };
  const r = resolveRelation(model, { schema: rv.schemaname ?? null, name }, sp);
  if (r) return { key: r.key, name, obj: r.obj, kind: r.kind, alias: rv.alias?.aliasname ?? null };
  return { key: rv.schemaname ? tableKey(rv.schemaname, name) : null, name, obj: null, kind: null, alias: rv.alias?.aliasname ?? null };
}

// Is this column privileged? The fixed name list, plus (30 Nov 2026) every column check B gives a category for any
// reason (an enum or CHECK whose labels say admin or pro, a column trusted by use such as org_role): opts.privileged
// holds "<tableKey>\0<column>" keys, and their bare names count for NEW and for relations the model can't resolve.
// Extra columns only ever add touch points, so they can only move a verdict away from CLEAR.
function privTest(opts = {}) {
  const extra = opts.privileged instanceof Set ? opts.privileged : new Set();
  const names = new Set([...extra].map((k) => String(k).split("\u0000").at(-1)));
  const col = (tableKey, c) => c === "*" || isPrivilegedColumn(tableKey, c) || (tableKey ? extra.has(`${tableKey}\u0000${c}`) : names.has(c));
  return { rel: (rel, c) => col(rel.key ?? null, c) || (!rel.key && isPrivilegedColumn(rel.name, c)), name: (c) => isPrivilegedColumn(null, c) || names.has(c), col };
}

// The privileged column writes of one INSERT / UPDATE / MERGE node. value is the expression written (null when it
// can't be paired with the column); ctx carries what a value may refer to (FROM, WHERE), for the proving rule.
function writesOf(model, type, n, sp, isPriv) {
  const priv = isPriv.rel;
  const out = [];
  const rel = resolveRel(model, n.relation, sp);
  // An unqualified name under an explicit empty search_path can only fail live (the disposition says so).
  const failsLive = !rel.key && !n.relation?.schemaname && Array.isArray(sp) && sp.length === 0;
  const push = (column, value, op, ctx = {}) => {
    if (priv(rel, column)) out.push({ op, column, value: value ?? null, rel, table: relLabel(rel), tableKey: rel.key, ctx: { type, node: n, ...ctx }, ...(failsLive ? { failsLive: true } : {}) });
  };
  if (type === "InsertStmt") {
    let names = (n.cols ?? []).map((x) => x.ResTarget?.name ?? null);
    if (!names.length) names = rel.obj?.columns && rel.obj.columnsComplete !== false ? [...rel.obj.columns.keys()] : ["*"];
    const sel = n.selectStmt?.SelectStmt;
    const star = (sel?.targetList ?? []).some((rt) => (rt.ResTarget?.val?.ColumnRef?.fields ?? []).some((f) => f?.A_Star));
    const rows = [];
    if (sel?.valuesLists) for (const row of sel.valuesLists) rows.push({ items: row.List?.items ?? [], ctx: {} });
    else if (sel && (sel.op === "SETOP_NONE" || !sel.op) && !star) rows.push({ items: (sel.targetList ?? []).map((rt) => rt.ResTarget?.val ?? null), ctx: { select: sel } });
    else rows.push({ items: [], ctx: {} }); // INSERT ... SELECT * / a set operation / DEFAULT VALUES: values unknown
    const first = new Map();
    for (const row of rows) {
      names.forEach((c, i) => {
        if (!c) return;
        const v = n.selectStmt ? row.items[i] ?? null : { SetToDefault: {} };
        if (!first.has(c)) first.set(c, v);
        push(c, c === "*" ? null : v, "insert", row.ctx);
      });
    }
    for (const rt of n.onConflictClause?.targetList ?? []) {
      const col = rt.ResTarget?.name;
      if (!col) continue;
      let v = rt.ResTarget?.val ?? null;
      const f = v?.ColumnRef ? strings(v.ColumnRef.fields) : null;
      // excluded.c is the value the INSERT tried to write into c.
      if (f && f.length === 2 && f[0] === "excluded") v = rows.length === 1 && first.has(f[1]) ? first.get(f[1]) : null;
      push(col, v, "upsert-update", { upsert: true });
    }
  } else if (type === "UpdateStmt") {
    for (const rt of n.targetList ?? []) {
      const r = rt.ResTarget;
      if (!r?.name) continue;
      push(r.name, r.val?.MultiAssignRef ? null : r.val, "update", { from: n.fromClause ?? [], where: n.whereClause ?? null });
    }
  } else if (type === "MergeStmt") {
    for (const wc of n.mergeWhenClauses ?? []) {
      const m = wc.MergeWhenClause;
      if (!m) continue;
      if (m.commandType === "CMD_UPDATE") {
        for (const rt of m.targetList ?? []) if (rt.ResTarget?.name) push(rt.ResTarget.name, rt.ResTarget.val?.MultiAssignRef ? null : rt.ResTarget.val, "merge-update", { merge: true });
      } else if (m.commandType === "CMD_INSERT") {
        let names = (m.targetList ?? []).map((x) => x.ResTarget?.name ?? null);
        if (!names.length) names = rel.obj?.columns && rel.obj.columnsComplete !== false ? [...rel.obj.columns.keys()] : ["*"];
        names.forEach((c, i) => c && push(c, c === "*" ? null : m.values?.[i] ?? null, "merge-insert", { merge: true }));
      }
    }
  }
  return out;
}

const argCount = (fc) => (fc.args ?? []).length;

// Call sites in one tree: every FuncCall that names a model function (any overload).
function callsIn(model, node, sp, line, seen, out) {
  return walk(node, (type, raw) => {
    // CALL p(...): the parse tree holds the FuncCall unwrapped under CallStmt.funccall (30 Nov 2026).
    const n = type === "CallStmt" ? raw.funccall : type === "FuncCall" ? raw : null;
    if (!n || seen.has(n)) return;
    seen.add(n);
    const p = strings(n.funcname).map((s) => s ?? "");
    const name = p[p.length - 1] ?? "";
    const schema = p.length > 1 ? p[p.length - 2] : null;
    if (schema && BUILTIN_SCHEMAS.has(schema)) return;
    const cands = findFunctions(model, schema, name, sp);
    if (cands.length) out.push({ fc: n, line, name: p.join("."), candidates: cands.map((f) => f.key), nargs: argCount(n) });
  });
}

// Everything the ledger needs from one function body.
function enumerateFunction(model, f, isPriv) {
  const sp = f.searchPath ?? DEFAULT_SP;
  const writes = [];
  const calls = [];
  const seen = new WeakSet();
  const b = f.body;
  const unread = (line) => writes.push({ op: "unread", column: "*", value: null, table: "?", tableKey: null, rel: { key: null, name: "?" }, line, ctx: {} });
  if (!b) return { writes, calls };
  const stmts = [...(b.sql ?? []), ...(b.plpgsql?.statements ?? [])];
  for (const s of stmts) {
    const ok = walk(s.node, (type, n) => {
      if (WRITE_KINDS.has(type)) for (const w of writesOf(model, type, n, sp, isPriv)) writes.push({ ...w, line: s.line });
    });
    if (!ok) unread(s.line);
    if (!callsIn(model, s.node, sp, s.line, seen, calls)) unread(s.line);
  }
  const sum = b.plpgsql;
  if (sum) {
    for (const e of sum.exprs ?? []) if (!callsIn(model, e.node, sp, e.line, seen, calls)) unread(e.line);
    for (const a of sum.assigns ?? []) {
      const t = a.target;
      if (t?.record === "new" && t.field && isPriv.name(t.field)) writes.push({ op: "new-assign", column: t.field, value: a.value ?? null, table: "NEW", tableKey: null, rel: { key: null, name: "NEW" }, line: a.line, ctx: {} });
      else if (t?.variable === "new" || (!t && f.returnsTrigger)) writes.push({ op: "new-assign", column: "*", value: t ? a.value ?? null : null, table: "NEW", tableKey: null, rel: { key: null, name: "NEW" }, line: a.line, ctx: {} });
    }
    for (const a of sum.intos ?? []) {
      const names = a.names ?? [];
      const sel = !a.dynamic ? (a.nodes ?? []).find((x) => x?.SelectStmt)?.SelectStmt ?? null : null;
      names.forEach((nm, i) => {
        const col = nm === "new" ? "*" : nm.startsWith("new.") ? nm.slice(4) : null;
        if (!col || (col !== "*" && !isPriv.name(col))) return;
        const v = sel && col !== "*" && names.length === (sel.targetList ?? []).length ? sel.targetList[i]?.ResTarget?.val ?? null : null;
        writes.push({ op: "new-into", column: col, value: v, table: "NEW", tableKey: null, rel: { key: null, name: "NEW" }, line: a.line, ctx: sel ? { select: sel } : {} });
      });
    }
    for (const d of sum.dynamic ?? []) writes.push({ op: "dynamic", column: "*", value: null, dyn: d, table: "?", tableKey: null, rel: { key: null, name: "?" }, line: d.line, ctx: {} });
  }
  return { writes, calls };
}

// Call sites outside function bodies, which run whenever the table or view is used: policies, column defaults,
// CHECK constraints, view queries and trigger WHEN conditions.
function rootCalls(model) {
  const out = [];
  const seen = new WeakSet();
  const add = (scope, node, where, extra) => {
    const list = [];
    callsIn(model, node, DEFAULT_SP, where?.line ?? 0, seen, list);
    list.forEach((c, i) => out.push({ ...c, scope, index: i, file: where?.file ?? null, ...extra }));
  };
  for (const t of model.tables.values()) {
    for (const p of t.policies?.values() ?? []) {
      if (p.using) add(`policy:${t.key}:${p.name}:using`, p.using, p.where, { from: "policy" });
      if (p.withCheck) add(`policy:${t.key}:${p.name}:check`, p.withCheck, p.where, { from: "policy" });
    }
    for (const [c, col] of t.columns) if (col.default) add(`default:${t.key}:${c}`, col.default, col.where ?? t.where, { from: "default" });
    (t.checks ?? []).forEach((ch, i) => ch.expr && add(`check:${t.key}:${i}`, ch.expr, ch.where ?? t.where, { from: "check" }));
  }
  for (const v of model.views.values()) if (v.query) add(`view:${v.key}`, v.query, v.where, { from: "view", view: v });
  for (const tr of model.triggers.values()) if (tr.when) add(`when:${tr.key}`, tr.when, tr.where, { from: "when" });
  return out;
}

// The trigger's function, bound as rule B binds it (by the key remembered at CREATE TRIGGER, else a unique match).
export function triggerFn(model, tr) {
  if (tr.fnKey) return model.functions.get(tr.fnKey) ?? null;
  const fns = findFunctions(model, tr.function?.schema ?? null, tr.function?.name ?? "", tr.searchPath ?? DEFAULT_SP).filter((f) => f.inArgs.length === 0);
  return fns.length === 1 ? fns[0] : null;
}

// sqlTouchPoints(model) -> { touches, fns, roots, truncated }
//   touches  [{ key, kind, file, line, detail, ... }]
//   fns      Map<fnKey, { fn, writes, calls, privileged }>   (privileged: contains an S1 or S2, transitively)
//   roots    call sites outside function bodies
// opts.privileged: extra privileged columns from check B (see privTest).
export function sqlTouchPoints(model, opts = {}) {
  const isPriv = privTest(opts);
  const fns = new Map();
  for (const f of model.functions.values()) fns.set(f.key, { fn: f, ...enumerateFunction(model, f, isPriv), privileged: false });
  for (const info of fns.values()) info.privileged = info.writes.length > 0;
  for (let changed = true, rounds = 0; changed && rounds <= fns.size; rounds++) {
    changed = false;
    for (const info of fns.values()) {
      if (info.privileged) continue;
      if (info.calls.some((c) => c.candidates.some((k) => fns.get(k)?.privileged))) {
        info.privileged = true;
        changed = true;
      }
    }
  }
  const isPrivCall = (c) => c.candidates.some((k) => fns.get(k)?.privileged);
  const touches = [];
  for (const info of fns.values()) {
    const f = info.fn;
    const scope = fnScope(f);
    const file = f.where?.file ?? null;
    info.writes.forEach((w, i) => {
      w.key = `S1|${scope}|${i}|${w.column}`;
      touches.push({ key: w.key, kind: "S1", file, line: w.line ?? f.where?.line ?? null, detail: `${w.table}.${w.column}`, fn: f.key, write: w });
    });
    info.calls.forEach((c, i) => {
      if (!isPrivCall(c)) return;
      c.key = `S2|${scope}|${i}|${c.name}`;
      touches.push({ key: c.key, kind: "S2", file, line: c.line ?? null, detail: `${f.name} -> ${c.name}`, fn: f.key, call: c });
    });
  }
  const roots = rootCalls(model).filter(isPrivCall);
  for (const c of roots) {
    c.key = `S2|${c.scope}|${c.index}|${c.name}`;
    touches.push({ key: c.key, kind: "S2", file: c.file, line: c.line ?? null, detail: `${c.from} -> ${c.name}`, call: c });
  }
  for (const tr of model.triggers.values()) {
    const f = triggerFn(model, tr);
    if (!f || !fns.get(f.key)?.privileged) continue;
    const key = `S3|${tr.key}@${tr.where?.file ?? ""}:${tr.where?.line ?? 0}`;
    touches.push({ key, kind: "S3", file: tr.where?.file ?? null, line: tr.where?.line ?? null, detail: `${tr.timing} ${[...tr.events].join("/")} on ${displayKey(tr.table)}`, trigger: tr.key });
  }
  // A generated privileged column (role text generated always as (coalesce(requested_role, 'user')) stored) is written
  // by Postgres from the other columns of its row on every INSERT and UPDATE: an S1 write whose value is the generation
  // expression (30 Nov 2026).
  for (const t of model.tables.values()) {
    if (t.external) continue;
    for (const [c, col] of t.columns ?? []) {
      if (!col.generated || !isPriv.col(t.key, c)) continue;
      const where = col.where ?? t.where ?? null;
      const write = { op: "generated", column: c, value: col.generatedExpr ?? null, table: displayKey(t.key), tableKey: t.key, rel: { key: t.key, name: t.name }, line: where?.line ?? null, ctx: {} };
      write.key = `S1|gen|${t.key}|${c}`;
      touches.push({ key: write.key, kind: "S1", file: where?.file ?? null, line: where?.line ?? null, detail: `${displayKey(t.key)}.${c} (generated)`, write });
    }
  }
  (model.relationChanges ?? []).forEach((ch, i) => {
    touches.push({ key: `S4|${ch.file}:${ch.line}|${i}|${ch.kind}`, kind: "S4", file: ch.file ?? null, line: ch.line ?? null, detail: `${ch.kind} ${typeof ch.table === "string" && ch.table.includes("\u0000") ? displayKey(ch.table) : ch.table ?? "?"}`, change: ch });
  });
  const truncated = touches.length > MAX_TOUCHES;
  return { touches: truncated ? touches.slice(0, MAX_TOUCHES) : touches, fns, roots, truncated };
}

// Edge-function touch points (ROOT-CAUSE 3.2-3.3, 30 Nov 2026), enumerated once per project from the flow reads:
//   T1  a database-shaped call: a chain with .from(t).<op>, .rpc, .auth.admin.<m> or .storage... at any position, a
//       call to a Supabase API path (/rest/v1, /auth/v1, /storage/v1, /graphql/v1), or a call on a secret-key client in
//       a shape Rolelock follows by value only (FA.touchSites). Disposed of by check C: followed (a record exists),
//       rls-client (only public or user-token clients), not-a-client, or not-checked with the reading limit.
//   T2  every call the flow read recorded on a secret-key or unknown-key client (fa.calls): each value at an id,
//       owner, user-id, storage-path or rpc-argument position must be proven (check C: sink-value-unproven).
//   T3  the Supabase secret key handed to code Rolelock doesn't model (FA.escapes): always not-checked.
// The keys use the function's entry file and an index into lists that every model view shares, so the same call has
// the same key in every view.
const fnTag = (fa) => String(fa?.entry ?? fa?.name ?? "?");
export const t1Key = (fa, i) => `T1|${fnTag(fa)}|${i}`;
export const t2Key = (fa, call) => `T2|${fnTag(fa)}|${call.id}`;
export const t3Key = (fa, i) => `T3|${fnTag(fa)}|${i}`;
const PRIVATE_KEYS = new Set(["secret", "unknown"]);
export const isPrivateCall = (c) => PRIVATE_KEYS.has(c?.client?.privilege);
export function tsTouchPoints(fns) {
  const touches = [];
  for (const fa of fns ?? []) {
    if (!fa) continue;
    (fa.touchSites ?? []).forEach((s, i) => touches.push({ key: t1Key(fa, i), kind: "T1", fnName: fa.name, file: s.file ?? null, line: s.line ?? null, detail: `${fa.name}: ${s.shape}` }));
    for (const c of fa.calls ?? []) if (isPrivateCall(c)) touches.push({ key: t2Key(fa, c), kind: "T2", fnName: fa.name, file: c.file ?? null, line: c.line ?? null, detail: `${fa.name}: ${c.op ?? "call"}` });
    (fa.escapes ?? []).forEach((e, i) => touches.push({ key: t3Key(fa, i), kind: "T3", fnName: fa.name, file: e.file ?? null, line: e.line ?? null, detail: `${fa.name}: secret key escapes` }));
  }
  const truncated = touches.length > MAX_TOUCHES;
  return { touches: truncated ? touches.slice(0, MAX_TOUCHES) : touches, truncated };
}

// Merge rank across rules, write paths and model views: a finding is shown, so it beats an unread part; an unread part
// beats a clearing proof.
const RANK = { finding: 3, "not-checked": 2, cleared: 1 };
export function mergeDisposition(map, key, d) {
  const cur = map.get(key);
  if (!cur || (RANK[d.d] ?? 0) > (RANK[cur.d] ?? 0)) map.set(key, d);
  return map;
}
export const dispositionLabel = (d) => (d.d === "finding" ? "finding" : `${d.d}:${d.k}`);
