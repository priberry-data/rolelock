// Which values of a column the project trusts (30 Nov 2026, ledger re-check). A fixed value written to a privileged
// column used to count as harmless when it was on a word list ('member', 'free', 0, false). That is only true when no
// reader grants something for it: with is_member() = (select role = 'member' ...), writing 'member' is the hole, and
// with tier < 2 a write of 1 is. This reads every place a stored row's column is decided on (a SELECT over the table,
// in a policy, a function body, a view or a trigger condition) and keeps:
//   preds: the comparisons with fixed values ([{ op, keys }], op one of = <> < > <= >= in notin), and
//   open:  true when the column is also used in a way these can't describe (inside a function call, CASE, arithmetic,
//          a comparison with another column, a value handed back to a caller that may compare it).
// Keys use check B's form: 's:text', 'n:1', 'b:true', 'null'.
// Column references at the top of a policy (the row being read or written) and NEW/OLD in triggers are the row
// itself, not a decision about the caller, and are skipped; a SELECT's own FROM is what makes a read a decision.
import { colKey, literal, strings } from "./ast.mjs";
import { findFunctions, resolveRelation } from "./state.mjs";
import { resolveDynamic } from "./plpgsql.mjs";
import { tryParse } from "./parse.mjs";

const CACHE = new WeakMap(); // model -> Map(colKey -> facts)
const CMP = new Set(["=", "<>", "!=", "<", ">", "<=", ">="]);
const FLIP = { "<": ">", ">": "<", "<=": ">=", ">=": "<=", "=": "=", "<>": "<>", "!=": "!=" };
const SP = ["public", "extensions"];
const MAX_NODES = 400000;

const keyOf = (l) => (!l ? null : l.kind === "null" ? "null" : l.kind === "string" ? `s:${l.value}` : l.kind === "number" ? `n:${l.value}` : l.kind === "bool" ? `b:${l.value}` : null);
const unwrap = (n) => {
  let x = n;
  for (let i = 0; i < 6 && x?.TypeCast; i++) x = x.TypeCast.arg;
  return x;
};

// fns (optional): the edge-function analyses. A function that filters on the column, or selects it and reads it,
// decides on it in code: an open use.
export function trustFacts(model, tableKey, column, fns = null) {
  if (!model || !tableKey || typeof column !== "string") return { preds: [], open: false };
  let all = CACHE.get(model);
  if (!all) {
    try {
      all = collect(model);
    } catch {
      all = { map: new Map(), truncated: true }; // unreadable: every non-NULL, non-default value counts as trusted
    }
    CACHE.set(model, all);
  }
  if (all.truncated) return { preds: [], open: true, nullOk: true };
  const own = all.map.get(colKey(tableKey, column)) ?? { preds: [], open: false };
  // A column of this name read through a FROM item Rolelock can't name (a CTE, a subquery, a set-returning function)
  // may be this one: an open use.
  const byName = all.map.get(`?${column}`);
  // "?*": a whole row of a FROM item Rolelock can't name went into a PL/pgSQL variable (BUG-2): any column may be read.
  const nullOk = !!(own.nullOk || byName?.nullOk || all.map.get("?*")?.open);
  const f0 = (byName && (byName.open || byName.preds.length)) || all.map.get("?*")?.open ? { preds: own.preds, open: true } : own;
  // (round 10) nullOk: some reader lets NULL through (col IS NULL, IS DISTINCT FROM, coalesce(col, ...), IS NOT TRUE,
  // IS UNKNOWN, a project function handed the column), so writing NULL may grant what it grants.
  const f = { ...f0, nullOk };
  if (f.open || !fns) return f;
  const tname = String(tableKey).split("\u0000").pop();
  for (const fa of fns) {
    for (const call of fa?.calls ?? []) {
      if (call.table?.name !== tname) continue;
      const sel = call.select;
      const selects = (call.op === "select" && (sel == null || sel.includes?.("*") || sel.includes?.(column))) || (Array.isArray(sel) && (sel.includes(column) || sel.includes("*")));
      const filters = (call.filters ?? []).some((x) => x.column === column);
      const used = typeof fa.usesProperty === "function" ? fa.usesProperty(column) : true;
      if (filters || (selects && used)) return { preds: f.preds, open: true };
    }
  }
  return f;
}

// Does a trusted comparison accept this value? (true also when the reads can't be described and the value is not
// NULL.) key: check B's literal key.
// A comparison the column's default passes grants nothing: every user starts with the default, so writing another
// value it also accepts gains nothing (status <> 'banned' with default 'active'). defaultKey: the default's key.
export function trustAccepts(facts, key, { openCounts = true, defaultKey = null } = {}) {
  if (facts && key === "null") return !!facts.nullOk && defaultKey !== "null";
  if (!facts || key == null || key === "null" || key === "SAFE") return false;
  if (openCounts && facts.open) return true;
  return facts.preds.some((p) => !(defaultKey && predHolds(p, defaultKey)) && predHolds(p, key));
}

function predHolds(p, key) {
  const num = (k) => (typeof k === "string" && k.startsWith("n:") ? Number(k.slice(2)) : NaN);
  switch (p.op) {
    case "=":
    case "in":
      return p.keys.includes(key);
    case "<>":
    case "!=":
    case "notin":
      return !p.keys.includes(key);
    default: {
      const a = num(key);
      const b = num(p.keys[0]);
      // A range over text or booleans can't be judged here: count it as accepting.
      if (!Number.isFinite(a) || !Number.isFinite(b)) return true;
      return p.op === "<" ? a < b : p.op === ">" ? a > b : p.op === "<=" ? a <= b : a >= b;
    }
  }
}

function collect(model) {
  const map = new Map();
  const state = { nodes: 0, truncated: false };
  const facts = (k) => {
    let f = map.get(k);
    if (!f) map.set(k, (f = { preds: [], open: false }));
    return f;
  };
  // Functions whose single SELECT hands back one column of one table (my_role()): a comparison with the call is a
  // comparison with the column. Found first, by name.
  const returns = new Map(); // function name -> [colKey]
  for (const f of model.functions.values()) {
    const sel = f.body?.read === "full" && f.language === "sql" && (f.body.sql ?? []).length === 1 ? f.body.sql[0].node?.SelectStmt : null;
    const tl = sel?.targetList ?? [];
    if (!sel || tl.length !== 1) continue;
    const frame = frameOf(model, sel.fromClause, f.searchPath ?? SP);
    const ref = refOf(model, unwrap(tl[0].ResTarget?.val), [frame]);
    if (ref) {
      const a = returns.get(f.name) ?? [];
      a.push(...ref);
      returns.set(f.name, a);
    }
  }
  const viewCols = (key, col) => {
    const v = model.views.get(key);
    const src = v?.columns?.get?.(col);
    return src?.table && src?.column ? colKey(src.table, src.column) : null;
  };
  const refOfCtx = (node, frames, sp) => {
    const x = unwrap(node);
    if (x?.FuncCall) {
      const p = strings(x.FuncCall.funcname);
      const name = p[p.length - 1];
      if (returns.has(name) && findFunctions(model, p.length > 1 ? p[p.length - 2] : null, name ?? "", sp).length) return returns.get(name);
      return null;
    }
    if (x?.SubLink && x.SubLink.subLinkType === "EXPR_SUBLINK") {
      const sel = x.SubLink.subselect?.SelectStmt;
      const tl = sel?.targetList ?? [];
      if (sel && tl.length === 1 && sel.fromClause?.length) {
        const r = refOfCtx(tl[0].ResTarget?.val, [...frames, frameOf(model, sel.fromClause, sp)], sp);
        if (r) return r;
      }
      return null;
    }
    if (x?.CoalesceExpr) {
      const parts = (x.CoalesceExpr.args ?? []).filter((a) => !literal(a)).map((a) => refOfCtx(a, frames, sp));
      return parts.length && parts.every(Boolean) ? parts.flat() : null;
    }
    const r = refOf(model, x, frames) ?? varRef(x);
    if (!r) return null;
    const out = [];
    for (const k of r) out.push(viewColFor(k) ?? k);
    return out;
  };
  // PL/pgSQL variables set by SELECT ... INTO from a column (select role into v from profiles ...): a comparison
  // with v is a comparison with the column. curVars: the function being read.
  let curVars = null;
  let curRecs = null;
  const varRef = (x) => {
    const f = x?.ColumnRef ? strings(x.ColumnRef.fields) : null;
    if (f && f.length === 1 && curVars?.has(f[0])) return curVars.get(f[0]);
    // (30 Nov 2026, review) A field of a record one column went into (select role as r into rec ...; rec.r): that
    // column. A record with several columns is not in curVars (its targets stay open uses).
    if (f && f.length === 2 && f.every((x) => typeof x === "string") && curVars?.has(f[0]) && !curRecs?.has(f[0])) return curVars.get(f[0]);
    // (30 Nov 2026, BUG-2) A field of a record variable a whole row went into (select * into rec from t, rec
    // t%rowtype, for r in select * from t): rec.role is t.role.
    if (f && f.length === 2 && f.every((x) => typeof x === "string") && curRecs?.has(f[0])) {
      const out = curRecs.get(f[0]).map((r) => (r.key && (r.cols?.has?.(f[1]) || !r.complete) ? colKey(r.key, f[1]) : `?${f[1]}`));
      return out.length ? out : null;
    }
    return null;
  };
  const viewColFor = (k) => {
    const i = k.lastIndexOf("\u0000");
    return viewCols(k.slice(0, i), k.slice(i + 1));
  };

  const consumed = new WeakSet(); // ResTarget nodes read into a tracked variable, and a getter's RETURN expressions
  const varsOf = new Map(); // function key -> Map(var -> [colKey])
  const recsOf = new Map(); // function key -> Map(record var -> [FROM item])
  for (const f of model.functions.values()) {
    const pl = f.body?.plpgsql;
    if (!pl) continue;
    const vars = new Map();
    const recs = new Map();
    // A whole row into one record variable (BUG-2): its fields are read through varRef; the * is consumed only here.
    const wholeRow = (name, sel) => {
      const tl = sel?.targetList ?? [];
      if (!name || tl.length !== 1) return;
      const star = starOf(tl[0].ResTarget?.val);
      if (!star) return;
      let fr = frameOf(model, sel.fromClause, f.searchPath ?? SP);
      if (star.qualifier) fr = fr.filter((r) => r.alias === star.qualifier || (!r.alias && r.name === star.qualifier));
      if (!fr.length) return;
      recs.set(name, [...(recs.get(name) ?? []), ...fr]);
      consumed.add(tl[0].ResTarget);
    };
    for (const it of pl.intos ?? []) if (!it.dynamic && (it.names ?? []).length === 1) wholeRow(it.names[0], (it.nodes ?? [])[0]?.SelectStmt);
    const loopsAt = new Map();
    for (const lv of pl.loopVars ?? []) loopsAt.set(lv.nodes, [...(loopsAt.get(lv.nodes) ?? []), lv.variable]);
    for (const [nodes, names] of loopsAt) if (names.length === 1 && (nodes ?? []).length === 1) wholeRow(names[0], nodes[0]?.SelectStmt);
    recsOf.set(f.key, recs);
    for (const it of pl.intos ?? []) {
      if (it.dynamic) continue;
      const sel = (it.nodes ?? [])[0]?.SelectStmt;
      const tl = sel?.targetList ?? [];
      if (!sel || tl.length !== (it.names ?? []).length) continue;
      const fr = [frameOf(model, sel.fromClause, f.searchPath ?? SP)];
      tl.forEach((rt, i) => {
        const r = refOf(model, unwrap(rt.ResTarget?.val), fr);
        if (!r) return;
        vars.set(it.names[i], [...(vars.get(it.names[i]) ?? []), ...r]);
        consumed.add(rt.ResTarget);
      });
    }
    varsOf.set(f.key, vars);
    // (round 10) An OUT, INOUT or TABLE parameter is handed back to the caller without a RETURN (select role into r
    // in my_role(out r text)): the caller may compare it where this can't see, so its columns are open.
    for (const a of f.args ?? []) {
      if (!a?.name || !["FUNC_PARAM_OUT", "FUNC_PARAM_INOUT", "FUNC_PARAM_TABLE"].includes(a.mode)) continue;
      for (const k of vars.get(a.name) ?? []) {
        facts(k).open = true;
        facts(k).nullOk = true;
      }
    }
    // A PL/pgSQL role getter: every RETURN hands back the column (return v; return (select role from ...)).
    curVars = vars;
    const rets = pl.returns ?? [];
    if (f.body.read === "full" && rets.length && rets.every((r) => r.expr)) {
      const all = rets.map((r) => refOfCtx(r.expr, [], f.searchPath ?? SP));
      if (all.every(Boolean)) {
        returns.set(f.name, [...(returns.get(f.name) ?? []), ...all.flat()]);
        for (const r of rets) consumed.add(r.expr);
      }
    }
    curVars = null;
  }

  // Walk one tree. frames: the FROM items in scope (outermost first); only refs resolved through a frame count.
  let inPl = false;
  let inFn = false; // inside a function body (SQL or PL/pgSQL), where a name that is no FROM item may be an argument
  const visit = (node, frames, sp) => {
    if (state.truncated || !node || typeof node !== "object") return;
    if (++state.nodes > MAX_NODES) {
      state.truncated = true;
      return;
    }
    if (Array.isArray(node)) {
      for (const x of node) visit(x, frames, sp);
      return;
    }
    const keys = Object.keys(node);
    if (keys.length !== 1 || !/^[A-Z]/.test(keys[0])) {
      for (const v of Object.values(node)) if (v && typeof v === "object") visit(v, frames, sp);
      return;
    }
    if (consumed.has(node)) return;
    const t = keys[0];
    const n = node[t];
    if (!n || typeof n !== "object") return;
    if (consumed.has(n)) return;
    const markNull = (x) => {
      const refs = refOfCtx(x, frames, sp);
      if (refs) for (const r of refs) facts(r).nullOk = true;
    };
    if (t === "SelectStmt") {
      const fr = frameOf(model, n.fromClause, sp);
      const inner = fr.length ? [...frames, fr] : frames;
      // JOIN ... ON conditions read the FROM items themselves (p.role = 'member' in an ON clause), so the FROM list is
      // walked with them in scope. A subquery in FROM then sees its siblings too; that can only add reads.
      visit(n.fromClause, inner, sp);
      for (const k of Object.keys(n)) if (k !== "fromClause") visit(n[k], inner, sp);
      return;
    }
    if (t === "A_Expr" && (n.kind === "AEXPR_OP" || n.kind === "AEXPR_IN")) {
      const op0 = strings(n.name)[0];
      const isIn = n.kind === "AEXPR_IN";
      if (isIn || CMP.has(op0)) {
        for (const [side, other, flip] of [[n.lexpr, n.rexpr, false], [n.rexpr, n.lexpr, true]]) {
          // (round 10) coalesce(tier, 'pro') = 'pro' is read as tier = 'pro', but NULL passes it too.
          if (unwrap(side)?.CoalesceExpr) for (const a of unwrap(side).CoalesceExpr.args ?? []) markNull(a);
          const refs = refOfCtx(side, frames, sp);
          if (!refs) continue;
          const vals = isIn ? (Array.isArray(other?.List?.items) ? other.List.items : Array.isArray(other) ? other : null) : [other];
          const keysV = vals ? vals.map((v) => keyOf(literal(v))) : null;
          if (keysV && keysV.length && keysV.every((k) => k != null)) {
            const op = isIn ? (op0 === "=" ? "in" : "notin") : flip ? FLIP[op0] : op0;
            for (const r of refs) facts(r).preds.push({ op, keys: keysV });
            visit(other, frames, sp);
            return;
          }
        }
      }
    }
    // (round 10) Readers NULL passes: col IS NULL, IS [NOT] DISTINCT FROM, coalesce / nullif, a project function handed
    // the column. They are still read on as before (open uses); this only marks the column's NULL as granted.
    if (t === "NullTest" && n.nulltesttype === "IS_NULL") markNull(n.arg);
    if (t === "A_Expr" && (n.kind === "AEXPR_DISTINCT" || n.kind === "AEXPR_NOT_DISTINCT")) {
      markNull(n.lexpr);
      markNull(n.rexpr);
    }
    if (t === "CoalesceExpr" || t === "MinMaxExpr") for (const a of n.args ?? []) markNull(a);
    if (t === "A_Expr" && n.kind === "AEXPR_NULLIF") markNull(n.lexpr);
    if (t === "FuncCall") {
      const p = strings(n.funcname);
      if (findFunctions(model, p.length > 1 ? p[p.length - 2] : null, p[p.length - 1] ?? "", sp).length) for (const a of n.args ?? []) markNull(a);
    }
    if (t === "BooleanTest" && ["IS_UNKNOWN", "IS_NOT_FALSE", "IS_NOT_TRUE"].includes(n.booltesttype)) markNull(n.arg);
    if (t === "BoolExpr" && n.boolop === "NOT_EXPR" && (n.args ?? []).length === 1) {
      const refs = refOfCtx(n.args[0], frames, sp);
      if (refs) {
        for (const r of refs) facts(r).preds.push({ op: "=", keys: ["b:false"] });
        return;
      }
    }
    if (t === "BooleanTest") {
      const refs = refOfCtx(n.arg, frames, sp);
      if (refs) {
        const bt = n.booltesttype;
        const p = bt === "IS_TRUE" ? { op: "=", keys: ["b:true"] } : bt === "IS_FALSE" || bt === "IS_NOT_TRUE" ? { op: "=", keys: ["b:false"] } : null;
        for (const r of refs) {
          if (p) facts(r).preds.push(p);
          else facts(r).open = true;
        }
        return;
      }
    }
    if (t === "ResTarget" && frames.length && inPl) {
      // (BUG-2) A whole row handed on inside PL/pgSQL (select * into a list of variables, a row value, a * no record
      // variable takes): the function may compare any column where this can't see. Every column of it is open.
      const whole = wholeRowRefs(n.val, frames);
      if (whole) {
        for (const k of whole) facts(k).open = true;
        return;
      }
    }
    if (t === "ResTarget" && frames.length) {
      // A bare column in a target list hands the value on. Into a PL/pgSQL variable (select role into v ...), the
      // function may compare it later where this can't see: an open use. To a view's or SQL function's caller it is
      // shown, not decided on (a decision in client code is outside what files show, as for check B's readers); a
      // helper whose single SELECT returns it is read at its call sites (above).
      const refs = refOfCtx(n.val, frames, sp);
      if (refs) {
        if (inPl) for (const r of refs) facts(r).open = true;
        return;
      }
    }
    if (t === "FuncCall" || t === "RowExpr") {
      // (30 Nov 2026, review) A whole row handed to a function or packed into a row value (to_jsonb(p),
      // row_to_json(p.*), chk(p), row(p.*)): the callee may compare any column. Every column of it is open.
      for (const a of n.args ?? []) {
        const whole = wholeRowAnyFrame(a, frames);
        if (whole) for (const k of whole) facts(k).open = true;
      }
    }
    if (t === "A_Indirection") {
      // (30 Nov 2026, review) (p).role: a field of a row value. Through a FROM item it is that column; through anything
      // else (a row-typed argument, a record) it is open under the bare column name, for every table with that column.
      const base = unwrap(n.arg)?.ColumnRef ? strings(unwrap(n.arg).ColumnRef.fields) : null;
      const fld = (n.indirection ?? []).length === 1 ? n.indirection[0]?.String?.sval ?? null : null;
      if (base && base.length === 1 && typeof base[0] === "string" && typeof fld === "string" && base[0] !== "new" && base[0] !== "old") {
        const refs = refOf(model, { ColumnRef: { fields: [{ String: { sval: base[0] } }, { String: { sval: fld } }] } }, frames);
        for (const k of refs ?? [`?${fld}`]) facts(k).open = true;
        return;
      }
      // (round 10) (me()).role, (select p from profiles p ...).role: a field of a row a call or subquery hands back is
      // open under the bare column name (every table with that column), and NULL may pass it.
      if (!base && typeof fld === "string") {
        facts(`?${fld}`).open = true;
        facts(`?${fld}`).nullOk = true;
      }
    }
    if (t === "ColumnRef" && inFn && !inPl) {
      // (30 Nov 2026, review) In a SQL function body, p.role where p is no FROM item is a field of a row-typed
      // argument: open under the bare column name.
      const f = strings(n.fields);
      if (f.length === 2 && f.every((x) => typeof x === "string") && f[0] !== "new" && f[0] !== "old" && !refOfCtx(node, frames, sp) && !frames.some((fr) => fr.some((r) => r.alias === f[0] || (!r.alias && r.name === f[0])))) {
        facts(`?${f[1]}`).open = true;
        return;
      }
    }
    if (t === "ColumnRef" && inPl) {
      // (BUG-2) A record variable used whole (passed to a function, assigned, turned into JSON): every column of its
      // row is open. A field of a row variable this can't trace (EXECUTE ... INTO rec, FETCH, a row-typed argument):
      // open under the bare column name, which counts for every table with that column. NEW and OLD are the row a
      // trigger writes, skipped as above.
      const f = strings(n.fields);
      if (f.length === 1 && typeof f[0] === "string" && curRecs?.has(f[0]) && !refOf(model, node, frames)) {
        for (const r of curRecs.get(f[0])) for (const k of allCols(r)) facts(k).open = true;
        return;
      }
      if (f.length === 2 && f.every((x) => typeof x === "string") && f[0] !== "new" && f[0] !== "old" && !refOfCtx(node, frames, sp) && !frames.some((fr) => fr.some((r) => r.alias === f[0] || (!r.alias && r.name === f[0])))) {
        facts(`?${f[1]}`).open = true;
        return;
      }
    }
    if (t === "ColumnRef" || t === "FuncCall" || t === "SubLink") {
      // Anywhere else (a function argument, CASE, arithmetic, a comparison with another column): open.
      const refs = refOfCtx(node, frames, sp);
      if (refs) {
        for (const r of refs) facts(r).open = true;
        return;
      }
    }
    visit(n, frames, sp);
  };

  // Every column a SELECT's target list names, opened (a dynamic statement read into variables, round 10).
  const markRead = (stmt, sp) => {
    const sel = stmt?.SelectStmt;
    if (!sel) return;
    const fr = [frameOf(model, sel.fromClause, sp)];
    for (const rt of sel.targetList ?? []) {
      const whole = wholeRowRefs(rt.ResTarget?.val, fr);
      for (const k of whole ?? refOf(model, unwrap(rt.ResTarget?.val), fr) ?? []) {
        facts(k).open = true;
        facts(k).nullOk = true;
      }
    }
  };
  for (const tb of model.tables.values()) {
    for (const p of tb.policies?.values?.() ?? []) for (const e of [p.using, p.withCheck]) if (e) visit(e, [], SP);
  }
  for (const v of model.views.values()) if (v.query) visit(v.query, [], SP);
  for (const f of model.functions.values()) {
    const sp = f.searchPath ?? SP;
    const b = f.body;
    if (!b) continue;
    // A function whose body returns the column (my_role()) is read by its callers, not here.
    const isGetter = f.language === "sql" && returns.has(f.name) && (b.sql ?? []).length === 1;
    inFn = true;
    for (const s of b.sql ?? []) if (!isGetter) visit(s.node, [], sp);
    inPl = true;
    curVars = varsOf.get(f.key) ?? null;
    curRecs = recsOf.get(f.key) ?? null;
    for (const s of b.plpgsql?.statements ?? []) visit(s.node, [], sp);
    for (const e of b.plpgsql?.exprs ?? []) visit(e.node, [], sp);
    // (round 10) Dynamic SQL: a statement whose text is known is read like any other (EXECUTE 'select role from
    // profiles ...' INTO v decides on role through v); one that can't be resolved and hands rows back (EXECUTE ...
    // INTO, FOR ... IN EXECUTE, RETURN QUERY EXECUTE, OPEN ... FOR EXECUTE) may read any column: "?*" open.
    for (const d of b.plpgsql?.dynamic ?? []) {
      const readsBack = d.kind !== "execute" || (b.plpgsql.intos ?? []).some((it) => it.dynamic && it.lineno === d.lineno);
      let r = null;
      try {
        r = resolveDynamic(d);
      } catch {
        r = null;
      }
      const parsed = r?.kind === "resolved" ? r.sql.map((q) => tryParse(q)) : null;
      if (parsed && parsed.every((x) => x.ok)) {
        for (const x of parsed) for (const st of x.value.stmts ?? []) visit(st.stmt, [], sp);
        // A known statement's columns read into a variable are decided on later where this can't follow.
        if (readsBack) for (const x of parsed) for (const st of x.value.stmts ?? []) markRead(st.stmt, sp);
      } else if (readsBack) facts("?*").open = true;
    }
    curVars = null;
    curRecs = null;
    inPl = false;
    inFn = false;
  }
  for (const tr of model.triggers?.values?.() ?? []) if (tr.when) visit(tr.when, [], SP);
  return { map, truncated: state.truncated };
}

function frameOf(model, fromList, sp) {
  const fr = [];
  const add = (item) => {
    if (!item) return;
    if (item.RangeVar) {
      const rv = item.RangeVar;
      const r = resolveRelation(model, { schema: rv.schemaname ?? null, name: rv.relname }, sp);
      fr.push({ alias: rv.alias?.aliasname ?? null, name: rv.relname, key: r?.key ?? null, cols: r?.obj?.columns ?? null, complete: r?.obj ? r.obj.columnsComplete !== false : false });
    } else if (item.JoinExpr) {
      add(item.JoinExpr.larg);
      add(item.JoinExpr.rarg);
    } else if (item.RangeSubselect || item.RangeFunction) {
      const a = item.RangeSubselect?.alias?.aliasname ?? item.RangeFunction?.alias?.aliasname ?? null;
      fr.push({ alias: a, name: null, key: null, cols: null, complete: false });
    }
  };
  for (const x of fromList ?? []) add(x);
  return fr;
}

// * or q.* -> { qualifier } (BUG-2).
function starOf(node) {
  const cr = unwrap(node)?.ColumnRef;
  const fields = cr?.fields ?? [];
  if (!fields.length || !fields[fields.length - 1]?.A_Star) return null;
  const q = strings(fields.slice(0, -1)).filter((x) => x !== null);
  return { qualifier: q.length ? q[q.length - 1] : null };
}
// Every column of one FROM item; one whose columns aren't known is open under the "?*" wildcard key (BUG-2).
function allCols(r) {
  if (!r.key || !r.cols?.keys) return ["?*"];
  return [...[...r.cols.keys()].map((c) => colKey(r.key, c)), ...(r.complete ? [] : ["?*"])];
}
// A target that hands on a whole row: *, q.*, or a bare FROM alias (select p from profiles p) -> [colKey] or null.
function wholeRowRefs(node, frames) {
  const star = starOf(node);
  const fr = frames.length ? frames[frames.length - 1] : [];
  if (star) {
    const hit = star.qualifier ? fr.filter((r) => r.alias === star.qualifier || (!r.alias && r.name === star.qualifier)) : fr;
    return hit.length ? hit.flatMap(allCols) : null;
  }
  const f = unwrap(node)?.ColumnRef ? strings(unwrap(node).ColumnRef.fields) : null;
  if (f && f.length === 1 && typeof f[0] === "string") {
    const hit = fr.filter((r) => (r.alias === f[0] || (!r.alias && r.name === f[0])) && !r.cols?.has?.(f[0]));
    return hit.length ? hit.flatMap(allCols) : null;
  }
  return null;
}

// A whole row named anywhere in scope (innermost frame first): q.* or a bare FROM alias that is no column -> [colKey]
// or null (30 Nov 2026, review).
function wholeRowAnyFrame(node, frames) {
  const x = unwrap(node);
  const cr = x?.ColumnRef;
  if (!cr) return null;
  const fields = cr.fields ?? [];
  const star = fields.length && fields[fields.length - 1]?.A_Star;
  const f = strings(star ? fields.slice(0, -1) : fields).filter((y) => y !== null);
  if (f.length !== 1 || typeof f[0] !== "string") return null;
  for (let i = frames.length - 1; i >= 0; i--) {
    const fr = frames[i];
    if (!star && fr.some((r) => r.cols?.has?.(f[0]))) return null; // a column of that name, not the row
    const hit = fr.filter((r) => r.alias === f[0] || (!r.alias && r.name === f[0]));
    if (hit.length) return hit.flatMap(allCols);
  }
  return null;
}

// A ColumnRef resolved through the FROM frames -> [colKey] or null.
function refOf(model, node, frames) {
  const cr = node?.ColumnRef;
  if (!cr) return null;
  const f = strings(cr.fields).filter((x) => x !== null);
  if (!f.length || f[f.length - 1] === "*") return null;
  const name = f[f.length - 1];
  // "?name": read through a FROM item whose columns aren't known (CTE, subquery, set-returning function).
  if (f.length === 1) {
    for (let i = frames.length - 1; i >= 0; i--) {
      const fr = frames[i];
      const hit = fr.filter((r) => r.key && r.cols?.has?.(name));
      if (hit.length) return hit.map((r) => colKey(r.key, name));
      if (fr.some((r) => !r.complete)) return [`?${name}`];
    }
    return null;
  }
  const q = f[f.length - 2];
  for (let i = frames.length - 1; i >= 0; i--) {
    for (const r of frames[i]) if (r.alias === q || (!r.alias && r.name === q)) return r.key ? [colKey(r.key, name)] : [`?${name}`];
  }
  return null;
}
