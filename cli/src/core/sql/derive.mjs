// Derived maps built once after the last migration (ARCHITECTURE A.3):
//   columnReaders  column -> every policy, function body, view and trigger that reads it
//   authInputs     column -> readers that use it to decide access (policies, directly or through the functions they
//                  call, and SECURITY DEFINER functions)
//   policyCalls    policy -> model functions it calls (direct); fnCalls: function -> functions it calls
//   ownerTies      table -> column -> policies that compare that column with the caller's id (auth.uid())
//   fnEffects      function -> { reads, writes (with which argument flows into which column), calls, newOld }
// Column resolution is best effort: unqualified names resolve to the innermost FROM that has the column.
import { SEP, colKey, isCallerId, splitKey, strings, tableKey } from "./ast.mjs";
import { findFunctions, resolveRelation } from "./state.mjs";

const BUILTIN_SCHEMAS = new Set(["pg_catalog", "auth", "extensions", "storage", "information_schema"]);

// Collect column refs, function calls, NEW/OLD refs, parameter refs and writes from one SQL tree.
// opts: { model, frames: [[{ alias, key }]], params: Map<name, index>, searchPath, trigger: bool,
//         onRef(ref | null, columnRefNode): called for every ColumnRef, so a caller can find the nodes that resolve
//         to one column (state.mjs uses it for RENAME COLUMN and DROP COLUMN dependents) }
export function collectRefs(root, opts) {
  const out = { columns: [], calls: [], newOld: [], params: [], writes: [], unresolved: 0, callerCompares: [] };
  const model = opts.model;
  const sp = opts.searchPath ?? ["public", "extensions"];
  let budget = 50000;

  const relCols = (key) => (model.tables.get(key) ?? model.views.get(key))?.columns ?? null;
  const relComplete = (key) => {
    const r = model.tables.get(key) ?? model.views.get(key);
    return r ? r.columnsComplete !== false : false;
  };

  const resolveCol = (fields, frames) => {
    const f = fields.filter((x) => x !== null);
    if (!f.length || f[f.length - 1] === "*") return null;
    if (f.length === 1) {
      const name = f[0];
      for (let i = frames.length - 1; i >= 0; i--) {
        const fr = frames[i];
        for (const rel of fr) if (rel.key && relCols(rel.key)?.has(name)) return { table: rel.key, column: name };
        const incomplete = fr.filter((rel) => rel.key && !relComplete(rel.key));
        if (incomplete.length === 1 && fr.length === 1) return { table: incomplete[0].key, column: name };
      }
      if (opts.params?.has(name)) return { param: name };
      return null;
    }
    if (f.length === 2) {
      const [a, name] = f;
      if (opts.trigger && (a === "new" || a === "old")) return { record: a, column: name };
      for (let i = frames.length - 1; i >= 0; i--) {
        for (const rel of frames[i]) if (rel.alias === a || (rel.key && splitKey(rel.key)[1] === a && !rel.alias)) return rel.key ? { table: rel.key, column: name } : null;
      }
      if (opts.params?.has(a)) return { param: a, field: name };
      const r = resolveRelation(model, { schema: null, name: a }, sp);
      return r ? { table: r.key, column: name } : null;
    }
    const name = f[f.length - 1];
    const r = resolveRelation(model, { schema: f[f.length - 3], name: f[f.length - 2] }, sp);
    return r ? { table: r.key, column: name } : null;
  };

  const frameOf = (fromList) => {
    const fr = [];
    const add = (item) => {
      if (!item) return;
      if (item.RangeVar) {
        const rv = item.RangeVar;
        const r = resolveRelation(model, { schema: rv.schemaname ?? null, name: rv.relname }, sp);
        fr.push({ alias: rv.alias?.aliasname ?? null, key: r?.key ?? null, name: rv.relname });
      } else if (item.JoinExpr) {
        add(item.JoinExpr.larg);
        add(item.JoinExpr.rarg);
      } else if (item.RangeSubselect) {
        fr.push({ alias: item.RangeSubselect.alias?.aliasname ?? null, key: null });
      } else if (item.RangeFunction) {
        fr.push({ alias: item.RangeFunction.alias?.aliasname ?? null, key: null });
      }
    };
    for (const x of fromList ?? []) add(x);
    return fr;
  };

  const record = (ref, node, frames) => {
    if (opts.onRef) opts.onRef(ref, node);
    if (!ref) {
      out.unresolved++;
      return;
    }
    if (ref.param) out.params.push(ref);
    else if (ref.record) out.newOld.push(ref);
    else out.columns.push({ table: ref.table, column: ref.column });
  };

  const visit = (node, frames, depth) => {
    if (!node || typeof node !== "object") return;
    // Out of budget or too deep: what is below wasn't read, so the caller must not treat the result as complete.
    if (--budget < 0 || depth > 400) {
      out.truncated = true;
      return;
    }
    if (Array.isArray(node)) {
      for (const x of node) visit(x, frames, depth + 1);
      return;
    }
    const keys = Object.keys(node);
    if (keys.length !== 1 || !/^[A-Z]/.test(keys[0])) {
      for (const k of keys) visit(node[k], frames, depth + 1);
      return;
    }
    const type = keys[0];
    const n = node[type];
    switch (type) {
      case "ColumnRef":
        record(resolveCol(strings(n.fields), frames), n, frames);
        return;
      case "ParamRef":
        out.params.push({ index: n.number ?? 0 });
        return;
      case "FuncCall": {
        const p = strings(n.funcname);
        out.calls.push({ schema: p.length > 1 ? p[p.length - 2] : null, name: p[p.length - 1] ?? "", nargs: (n.args ?? []).length });
        visit(n.args, frames, depth + 1);
        visit(n.agg_filter, frames, depth + 1);
        return;
      }
      case "A_Expr": {
        // column = auth.uid() (either side): an owner tie.
        const op = strings(n.name)[0];
        if (n.kind === "AEXPR_OP" && op === "=") {
          const l = n.lexpr, r = n.rexpr;
          const side = isCallerId(r) ? l : isCallerId(l) ? r : null;
          if (side) {
            let s = side;
            while (s?.TypeCast) s = s.TypeCast.arg;
            if (s?.ColumnRef) {
              const ref = resolveCol(strings(s.ColumnRef.fields), frames);
              if (ref?.table) out.callerCompares.push({ table: ref.table, column: ref.column, depth: frames.length });
            }
          }
        }
        visit(n.lexpr, frames, depth + 1);
        visit(n.rexpr, frames, depth + 1);
        return;
      }
      case "SelectStmt": {
        if (n.larg || n.rarg) {
          visit(n.larg ? { SelectStmt: n.larg } : null, frames, depth + 1);
          visit(n.rarg ? { SelectStmt: n.rarg } : null, frames, depth + 1);
          return;
        }
        const f2 = [...frames, frameOf(n.fromClause)];
        for (const x of n.fromClause ?? []) visitFromQuals(x, f2, depth);
        visit(n.targetList, f2, depth + 1);
        visit(n.whereClause, f2, depth + 1);
        visit(n.havingClause, f2, depth + 1);
        visit(n.groupClause, f2, depth + 1);
        visit(n.valuesLists, frames, depth + 1);
        visit(n.withClause, frames, depth + 1);
        return;
      }
      case "UpdateStmt": {
        const rv = n.relation;
        const r = resolveRelation(model, { schema: rv?.schemaname ?? null, name: rv?.relname }, sp);
        const fr = [{ alias: rv?.alias?.aliasname ?? null, key: r?.key ?? null }, ...frameOf(n.fromClause)];
        const f2 = [...frames, fr];
        const cols = [];
        for (const t of n.targetList ?? []) {
          const rt = t.ResTarget;
          if (!rt) continue;
          const v = rt.val?.MultiAssignRef ? rt.val.MultiAssignRef.source : rt.val;
          cols.push({ column: rt.name, value: v });
          visit(v, f2, depth + 1);
        }
        out.writes.push({ op: "update", table: r?.key ?? null, tableName: rv?.relname ?? null, columns: cols, where: n.whereClause ?? null });
        visit(n.whereClause, f2, depth + 1);
        visit(n.returningList, f2, depth + 1);
        return;
      }
      case "InsertStmt": {
        const rv = n.relation;
        const r = resolveRelation(model, { schema: rv?.schemaname ?? null, name: rv?.relname }, sp);
        const names = (n.cols ?? []).map((c) => c.ResTarget?.name).filter(Boolean);
        const cols = [];
        const sel = n.selectStmt?.SelectStmt;
        const rows = sel?.valuesLists ?? null;
        if (rows) {
          for (const row of rows) {
            const items = row.List?.items ?? [];
            items.forEach((v, i) => cols.push({ column: names[i] ?? null, value: v }));
          }
        } else if (sel?.targetList) {
          sel.targetList.forEach((t, i) => cols.push({ column: names[i] ?? t.ResTarget?.name ?? null, value: t.ResTarget?.val }));
        }
        const upd = [];
        for (const t of n.onConflictClause?.targetList ?? []) upd.push({ column: t.ResTarget?.name, value: t.ResTarget?.val });
        out.writes.push({ op: n.onConflictClause ? "upsert" : "insert", table: r?.key ?? null, tableName: rv?.relname ?? null, columns: cols, onConflictUpdate: upd, allColumns: names.length === 0 });
        visit(n.selectStmt, frames, depth + 1);
        visit(upd.map((u) => u.value), [...frames, [{ alias: "excluded", key: r?.key ?? null }, { alias: null, key: r?.key ?? null }]], depth + 1);
        return;
      }
      case "DeleteStmt": {
        const rv = n.relation;
        const r = resolveRelation(model, { schema: rv?.schemaname ?? null, name: rv?.relname }, sp);
        out.writes.push({ op: "delete", table: r?.key ?? null, tableName: rv?.relname ?? null, columns: [] });
        visit(n.whereClause, [...frames, [{ alias: rv?.alias?.aliasname ?? null, key: r?.key ?? null }, ...frameOf(n.usingClause)]], depth + 1);
        return;
      }
      case "SubLink":
        visit(n.testexpr, frames, depth + 1);
        visit(n.subselect, frames, depth + 1);
        return;
      default:
        for (const k of Object.keys(n)) visit(n[k], frames, depth + 1);
    }
  };
  const visitFromQuals = (item, frames, depth) => {
    if (item?.JoinExpr) {
      visit(item.JoinExpr.quals, frames, depth + 1);
      visitFromQuals(item.JoinExpr.larg, frames, depth);
      visitFromQuals(item.JoinExpr.rarg, frames, depth);
    } else if (item?.RangeSubselect) visit(item.RangeSubselect.subquery, frames, depth + 1);
  };
  visit(root, opts.frames ?? [], 0);
  return out;
}

// Which argument (by name or $n) does a value expression take? Returns the argument name or null.
function argOf(value, f) {
  let v = value;
  for (let i = 0; i < 4 && v?.TypeCast; i++) v = v.TypeCast.arg;
  if (v?.ParamRef) {
    const a = f.inArgs[(v.ParamRef.number ?? 1) - 1];
    return a ? a.name ?? `$${v.ParamRef.number}` : null;
  }
  if (v?.ColumnRef) {
    const fl = strings(v.ColumnRef.fields);
    if (fl.length === 1 && f.inArgs.some((a) => a.name === fl[0])) return fl[0];
    if (fl.length === 2 && fl[0] === f.name && f.inArgs.some((a) => a.name === fl[1])) return fl[1];
  }
  return null;
}

// Summarise what one function body reads, writes and calls.
export function functionEffects(model, f) {
  const params = new Map(f.inArgs.map((a, i) => [a.name ?? `$${i + 1}`, i]));
  const sp = f.searchPath ?? ["public", "extensions"];
  const eff = { reads: [], writes: [], calls: [], newOld: [], callerCompares: [], read: f.body?.read ?? "none", unparsed: f.body?.unparsed ?? [] };
  const add = (r, line) => {
    if (r.truncated) eff.truncated = true;
    for (const c of r.columns) eff.reads.push({ ...c, line });
    for (const c of r.calls) eff.calls.push({ ...c, line });
    for (const c of r.newOld) eff.newOld.push({ ...c, line });
    for (const c of r.callerCompares) eff.callerCompares.push({ ...c, line });
    for (const w of r.writes) {
      eff.writes.push({
        op: w.op,
        table: w.table,
        tableName: w.tableName,
        line,
        allColumns: !!w.allColumns,
        columns: [...w.columns, ...(w.onConflictUpdate ?? [])].map((c) => ({ column: c.column, fromArg: argOf(c.value, f), fromNewOld: newOldOf(c.value) })),
      });
    }
  };
  const opts = { model, params, searchPath: sp, trigger: f.returnsTrigger };
  const b = f.body;
  if (!b) return eff;
  for (const s of b.sql ?? []) add(collectRefs(s.node, opts), s.line);
  if (b.plpgsql) {
    for (const s of b.plpgsql.statements) add(collectRefs(s.node, opts), s.line);
    for (const e of b.plpgsql.exprs) add(collectRefs(e.node, opts), e.line);
  }
  return eff;
}

function newOldOf(value) {
  let v = value;
  for (let i = 0; i < 4 && v?.TypeCast; i++) v = v.TypeCast.arg;
  const fl = v?.ColumnRef ? strings(v.ColumnRef.fields) : null;
  return fl && fl.length === 2 && (fl[0] === "new" || fl[0] === "old") ? { record: fl[0], column: fl[1] } : null;
}

const pushMap = (map, key, value) => {
  let a = map.get(key);
  if (!a) map.set(key, (a = []));
  a.push(value);
};

export const policyRef = (tKey, name) => `${tKey}${SEP}policy${SEP}${name}`;

// Resolve a call {schema, name} to model function keys (overloads included). Built-ins resolve to nothing.
export function resolveCall(model, call, searchPath) {
  if (call.schema && BUILTIN_SCHEMAS.has(call.schema)) return [];
  return findFunctions(model, call.schema, call.name, searchPath ?? ["public", "extensions"]).map((f) => f.key);
}

export function deriveMaps(model) {
  const columnReaders = new Map();
  const authInputs = new Map();
  const policyCalls = new Map();
  const fnCalls = new Map();
  const ownerTies = new Map();
  const fnEffects = new Map();
  // Anything too big to read in full (a function body, a policy, a view, a trigger condition): the engine reports
  // each one as not checked, because a column read we missed could be the one that matters.
  const truncated = [];

  for (const f of model.functions.values()) {
    const eff = functionEffects(model, f);
    fnEffects.set(f.key, eff);
    if (eff.truncated) truncated.push({ kind: "function", name: f.name, file: f.where?.file ?? null, line: f.where?.line ?? null });
    const calls = new Set();
    for (const c of eff.calls) for (const k of resolveCall(model, c, f.searchPath)) calls.add(k);
    fnCalls.set(f.key, [...calls]);
  }
  // Transitive reads through called functions (bounded; cycles are cut by the visited set).
  let readsCut = false;
  const readsOf = (key, seen = new Set()) => {
    if (seen.has(key)) return [];
    if (seen.size > 200) {
      readsCut = true;
      return [];
    }
    seen.add(key);
    const own = (fnEffects.get(key)?.reads ?? []).map((r) => ({ ...r, fn: key }));
    for (const k of fnCalls.get(key) ?? []) own.push(...readsOf(k, seen));
    return own;
  };

  for (const f of model.functions.values()) {
    const eff = fnEffects.get(f.key);
    for (const r of eff.reads) {
      const reader = { kind: "function", ref: f.key, name: f.name, securityDefiner: f.securityDefiner, where: { file: f.where.file, line: r.line } };
      pushMap(columnReaders, colKey(r.table, r.column), reader);
      if (f.securityDefiner) pushMap(authInputs, colKey(r.table, r.column), reader);
    }
  }

  for (const t of model.tables.values()) {
    for (const p of t.policies.values()) {
      const pref = policyRef(t.key, p.name);
      const calls = new Set();
      const ties = [];
      for (const [part, expr] of [["using", p.using], ["withCheck", p.withCheck]]) {
        if (!expr) continue;
        const r = collectRefs(expr, { model, frames: [[{ alias: null, key: t.key }]] });
        if (r.truncated) truncated.push({ kind: "policy", name: p.name, file: p.where?.file ?? null, line: p.where?.line ?? null });
        const reader = { kind: "policy", ref: pref, name: p.name, table: t.key, part, where: p.where };
        for (const c of r.columns) {
          pushMap(columnReaders, colKey(c.table, c.column), reader);
          pushMap(authInputs, colKey(c.table, c.column), reader);
        }
        for (const c of r.calls) for (const k of resolveCall(model, c)) calls.add(k);
        for (const cc of r.callerCompares) ties.push({ ...cc, part });
      }
      policyCalls.set(pref, [...calls]);
      for (const k of calls) {
        readsCut = false;
        const reads = readsOf(k);
        if (readsCut) truncated.push({ kind: "policy", name: p.name, file: p.where?.file ?? null, line: p.where?.line ?? null });
        for (const r of reads) {
          const reader = { kind: "policy", ref: pref, name: p.name, table: t.key, via: r.fn, where: p.where };
          pushMap(authInputs, colKey(r.table, r.column), reader);
        }
      }
      for (const tie of ties) {
        if (tie.table !== t.key) continue; // a tie on another table (in a subquery) is not this table's owner column
        let m = ownerTies.get(t.key);
        if (!m) ownerTies.set(t.key, (m = new Map()));
        pushMap(m, tie.column, { policy: p.name, part: tie.part, where: p.where });
      }
    }
  }

  for (const v of model.views.values()) {
    for (const [vc, base] of v.columns) {
      if (base) pushMap(columnReaders, colKey(base.table, base.column), { kind: "view", ref: v.key, name: v.name, column: vc, where: v.where });
    }
    if (v.query) {
      const r = collectRefs(v.query, { model });
      if (r.truncated) truncated.push({ kind: "view", name: v.name, file: v.where?.file ?? null, line: v.where?.line ?? null });
      for (const c of r.columns) pushMap(columnReaders, colKey(c.table, c.column), { kind: "view", ref: v.key, name: v.name, where: v.where });
    }
  }

  for (const tr of model.triggers.values()) {
    const bound = tr.fnKey ? model.functions.get(tr.fnKey) : null;
    const fns = tr.fnKey ? (bound ? [bound] : []) : findFunctions(model, tr.function.schema, tr.function.name, tr.searchPath);
    const reader = { kind: "trigger", ref: tr.key, name: tr.name, table: tr.table, where: tr.where };
    if (tr.when) {
      const r = collectRefs(tr.when, { model, trigger: true, frames: [[{ alias: null, key: tr.table }]] });
      if (r.truncated) truncated.push({ kind: "trigger", name: tr.name, file: tr.where?.file ?? null, line: tr.where?.line ?? null });
      for (const no of r.newOld) pushMap(columnReaders, colKey(tr.table, no.column), reader);
    }
    for (const f of fns) {
      for (const no of fnEffects.get(f.key)?.newOld ?? []) pushMap(columnReaders, colKey(tr.table, no.column), { ...reader, via: f.key });
    }
  }

  return { columnReaders, authInputs, policyCalls, fnCalls, ownerTies, fnEffects, truncated };
}

export { tableKey };
