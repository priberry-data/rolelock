// PL/pgSQL bodies (DO blocks, functions, trigger functions) read with libpg-query's parsePlPgSQL (ARCHITECTURE A.4).
//
// summarisePlpgsql(statementText) returns, for each function in the text, a flat summary the state model and the
// rules can use without walking PL/pgSQL themselves:
//   statements  every static SQL statement (parsed), with the IF/CASE/loop conditions around it
//   dynamic     every EXECUTE / dynamic FOR / RETURN QUERY EXECUTE / OPEN ... EXECUTE, with what we could resolve
//   assigns     every assignment (NEW.col := OLD.col, x := ...), with its target and parsed value
//   declares    every DECLARE default (v text := p_role), with its variable and parsed value
//   intos       every SELECT / RETURNING ... INTO (static or EXECUTE), with the variables it sets
//   loopVars    every FOR r IN <query> / FOREACH x IN ARRAY <expr> loop variable, with what it iterates over
//   raises      every RAISE, with its level and conditions
//   exprs       every parsed expression (for "who reads this column")
//   unparsed    every expression or statement we could not read: the body is then only partially read
// Line numbers are relative to the body (line 1 is the line the opening $$ is on).
import { parseExpression, tryParse, tryParsePlpgsql, tryScan } from "./parse.mjs";
import { literal, strings } from "./ast.mjs";

const LEVELS = { 21: "exception", 19: "warning", 18: "notice", 17: "info", 15: "log", 14: "debug" };

function parseStatementText(query) {
  const r = tryParse(query);
  if (!r.ok) return { ok: false, code: r.code };
  const stmts = (r.value.stmts ?? []).map((s) => s.stmt);
  return { ok: true, value: stmts };
}

// "new.plan := old.plan" / "x = 1": split at the first top-level := or = using the scanner (never a regex).
function splitAssign(query) {
  const t = tryScan(query);
  if (!t.ok) return null;
  let depth = 0;
  for (const tok of t.value) {
    if (tok.text === "(" || tok.text === "[") depth++;
    else if (tok.text === ")" || tok.text === "]") depth--;
    else if (depth === 0 && (tok.text === ":=" || tok.text === "=")) {
      const buf = Buffer.from(query, "utf8");
      return { lhs: buf.subarray(0, tok.start).toString("utf8").trim(), rhs: buf.subarray(tok.end).toString("utf8").trim() };
    }
  }
  return null;
}

function datumTarget(datums, varno) {
  const d = datums?.[varno ?? 0];
  if (!d) return null;
  if (d.PLpgSQL_recfield) {
    const parent = datums[d.PLpgSQL_recfield.recparentno ?? 0];
    const rec = parent?.PLpgSQL_rec?.refname ?? parent?.PLpgSQL_row?.refname ?? null;
    return { record: rec ? rec.toLowerCase() : null, field: d.PLpgSQL_recfield.fieldname ?? null, variable: null };
  }
  const v = d.PLpgSQL_var ?? d.PLpgSQL_rec ?? d.PLpgSQL_row;
  return v ? { record: null, field: null, variable: (v.refname ?? "").toLowerCase() } : null;
}

const exprText = (e) => e?.PLpgSQL_expr?.query ?? null;

// The variable names a loop target sets (Hunt round 3, H3-2). `FOR k, v IN <query>` and `FOR v IN <query>` with
// scalar variables parse to an unnamed PLpgSQL_row whose refname is "(unnamed row)"; the variables are its fields.
// A record or a single variable is named by its refname. Returns null when a target can't be named: the caller then
// records the loop as unreadable, so the body is partial (NOT CHECKED), never CLEAR.
function loopTargetNames(target, datums) {
  if (!target || typeof target !== "object") return null;
  const k = Object.keys(target)[0];
  const t = target[k];
  if (k === "PLpgSQL_row") {
    const names = (t?.fields ?? []).map((f) => {
      const byNo = f?.varno != null ? datumTarget(datums, f.varno) : null;
      return String(byNo?.variable || f?.name || "").toLowerCase();
    });
    if (!names.length || names.some((n) => !n || n === "(unnamed row)")) return null;
    return names;
  }
  const name = String(t?.refname ?? "").toLowerCase();
  if (!name || name === "(unnamed row)") return null;
  return [name];
}

// The variable names an INTO target sets: a row (several variables), a record or one variable.
function intoNames(target, datums) {
  if (!target || typeof target !== "object") return [];
  const k = Object.keys(target)[0];
  const t = target[k];
  if (k === "PLpgSQL_row") return (t?.fields ?? []).map((f) => String(f?.name ?? "").toLowerCase()).filter(Boolean);
  if (t?.refname) return [String(t.refname).toLowerCase()];
  const d = datumTarget(datums, t?.dno);
  return d?.variable ? [d.variable] : [];
}

// One WHEN ... THEN handler (Hunt round 4, H4-3): does it catch a plain RAISE EXCEPTION (SQLSTATE P0001), and does it
// end by raising an error again on every path (its last statement is RAISE; or RAISE EXCEPTION, outside any IF)?
const CATCHES_PLAIN = new Set(["others", "raise_exception", "plpgsql_error", "p0001", "p0000"]);
function handlerFacts(h) {
  const names = (h?.conditions ?? []).map((c) => String(c?.PLpgSQL_condition?.condname ?? "").toLowerCase());
  const actions = h?.action ?? [];
  const last = actions[actions.length - 1];
  const lastRaise = last?.PLpgSQL_stmt_raise;
  const reraises = !!lastRaise && (LEVELS[lastRaise.elog_level ?? 21] ?? "exception") === "exception";
  return { catchesPlain: !names.length || names.some((n) => CATCHES_PLAIN.has(n)), reraises };
}

function makeSummary() {
  return { statements: [], dynamic: [], assigns: [], declares: [], intos: [], loopVars: [], foriVars: [], vars: [], raises: [], returns: [], exprs: [], unparsed: [], loops: [] };
}

function summariseFunction(fn) {
  const S = makeSummary();
  const datums = fn.datums ?? [];
  S.params = [];
  const condStack = [];
  const loopStack = [];
  let steps = 0;

  const expr = (e, lineno) => {
    const q = exprText(e);
    if (q == null) return null;
    const r = parseExpression(q);
    if (!r.ok) {
      S.unparsed.push({ lineno, code: r.code });
      return null;
    }
    S.exprs.push({ node: r.value, lineno });
    return r.value;
  };
  const sqlStmts = (e, lineno) => {
    const q = exprText(e);
    if (q == null) return [];
    const r = parseStatementText(q);
    if (!r.ok) {
      S.unparsed.push({ lineno, code: r.code });
      return [];
    }
    return r.value;
  };
  const conds = () => condStack.map((c) => ({ ...c }));
  // Enclosing blocks with EXCEPTION clauses, innermost last: each is a list of { catchesPlain, reraises }.
  const tryStack = [];
  // Is a RAISE here caught by some enclosing handler that doesn't raise again? Every enclosing handler counts, not
  // only the innermost: an outer handler can swallow what an inner one re-raises. A handler is assumed to catch the
  // error unless its conditions plainly name others than P0001 and the RAISE is a plain one.
  const swallowedHere = (plain) => tryStack.some((handlers) => handlers.some((h) => (plain ? h.catchesPlain : true) && !h.reraises));
  // Every named variable (arguments, DECLAREd names, loop variables, FOUND, TG_*), so the ledger can tell a variable
  // from a column (30 Nov 2026).
  for (const d of datums) {
    const v = d?.PLpgSQL_var ?? d?.PLpgSQL_rec ?? d?.PLpgSQL_row;
    const name = String(v?.refname ?? "").toLowerCase();
    if (name && name !== "(unnamed row)" && !S.vars.includes(name)) S.vars.push(name);
  }
  // DECLARE v text := <expr>: a default value is an assignment that runs before the body.
  for (const d of datums) {
    const v = d?.PLpgSQL_var;
    if (!v?.default_val || !v.refname) continue;
    const lineno = v.lineno ?? 1;
    S.declares.push({ lineno, target: { record: null, field: null, variable: String(v.refname).toLowerCase() }, value: expr(v.default_val, lineno) });
  }
  const loop = () => (loopStack.length ? loopStack[loopStack.length - 1] : null);

  const visitList = (list, inherited) => {
    for (const s of list ?? []) visit(s, inherited);
  };
  const withCond = (c, fnBody) => {
    condStack.push(c);
    try {
      fnBody();
    } finally {
      condStack.pop();
    }
  };

  const visit = (wrapper) => {
    if (++steps > 20000) {
      S.unparsed.push({ lineno: 0, code: "body-too-large" });
      return;
    }
    const kind = wrapper ? Object.keys(wrapper)[0] : null;
    const s = kind ? wrapper[kind] : null;
    const lineno = s?.lineno ?? 0;
    switch (kind) {
      case "PLpgSQL_stmt_block": {
        // A block with an EXCEPTION clause rolls back to its savepoint and runs the handler instead of failing. A
        // RAISE in its body is still an exit only if every handler that may catch it raises again (Hunt round 4,
        // H4-3). Kept off the condition stack: consumers test conditions.every(kind === "if").
        const handlers = (s.exceptions?.PLpgSQL_exception_block?.exc_list ?? []).map((h) => handlerFacts(h.PLpgSQL_exception));
        if (handlers.length) tryStack.push(handlers);
        try {
          visitList(s.body);
        } finally {
          if (handlers.length) tryStack.pop();
        }
        for (const h of s.exceptions?.PLpgSQL_exception_block?.exc_list ?? []) {
          withCond({ kind: "exception", expr: null, negated: false, lineno }, () => visitList(h.PLpgSQL_exception?.action));
        }
        return;
      }
      case "PLpgSQL_stmt_if": {
        const c = expr(s.cond, lineno);
        withCond({ kind: "if", expr: c, negated: false, lineno }, () => visitList(s.then_body));
        const prior = [{ kind: "if", expr: c, negated: true, lineno }];
        for (const el of s.elsif_list ?? []) {
          const e = el.PLpgSQL_if_elsif;
          const ec = expr(e?.cond, e?.lineno ?? lineno);
          for (const p of prior) condStack.push(p);
          withCond({ kind: "if", expr: ec, negated: false, lineno: e?.lineno ?? lineno }, () => visitList(e?.stmts));
          for (let i = 0; i < prior.length; i++) condStack.pop();
          prior.push({ kind: "if", expr: ec, negated: true, lineno: e?.lineno ?? lineno });
        }
        if (s.else_body) {
          for (const p of prior) condStack.push(p);
          visitList(s.else_body);
          for (let i = 0; i < prior.length; i++) condStack.pop();
        }
        return;
      }
      case "PLpgSQL_stmt_case": {
        const t = s.t_expr ? expr(s.t_expr, lineno) : null;
        for (const w of s.case_when_list ?? []) {
          const cw = w.PLpgSQL_case_when;
          const c = expr(cw?.expr, cw?.lineno ?? lineno);
          withCond({ kind: "case", expr: c, subject: t, negated: false, lineno }, () => visitList(cw?.stmts));
        }
        if (s.have_else) withCond({ kind: "case-else", expr: null, negated: false, lineno }, () => visitList(s.else_stmts));
        return;
      }
      case "PLpgSQL_stmt_loop":
      case "PLpgSQL_stmt_while":
      case "PLpgSQL_stmt_fori":
      case "PLpgSQL_stmt_foreach_a": {
        const c = s.cond ? expr(s.cond, lineno) : null;
        const lower = s.lower ? expr(s.lower, lineno) : null;
        const upper = s.upper ? expr(s.upper, lineno) : null;
        // FOR i IN lower..upper: the integer loop variable takes values between the bounds (read by the ledger only).
        if (kind === "PLpgSQL_stmt_fori") {
          const name = String(s.var?.PLpgSQL_var?.refname ?? "").toLowerCase();
          if (name) S.foriVars.push({ lineno, variable: name, nodes: [lower, upper, s.step ? expr(s.step, lineno) : null] });
        }
        const over = s.expr ? expr(s.expr, lineno) : null;
        if (kind === "PLpgSQL_stmt_foreach_a") {
          const d = datums[s.varno ?? 0];
          const names = d?.PLpgSQL_recfield ? null : loopTargetNames(d, datums);
          if (!names) S.unparsed.push({ lineno, code: "loop-target-unreadable" });
          else if (over) for (const variable of names) S.loopVars.push({ lineno, variable, nodes: [over] });
        }
        loopStack.push({ kind, lineno, query: null, variable: null });
        withCond({ kind: "loop", expr: c, negated: false, lineno }, () => visitList(s.body));
        loopStack.pop();
        return;
      }
      case "PLpgSQL_stmt_fors":
      case "PLpgSQL_stmt_forc": {
        const q = sqlStmts(s.query ?? s.argquery, lineno);
        // FOR r IN: a record. FOR k, v IN / FOR v IN with scalar variables: an unnamed row of those variables (H3-2).
        // FOR r IN <cursor>: forc names the cursor's record in var as well.
        const names = s.var ? loopTargetNames(s.var, datums) : null;
        if (!names) S.unparsed.push({ lineno, code: "loop-target-unreadable" });
        loopStack.push({ kind, lineno, query: q[0] ?? null, variable: names?.[0] ?? null });
        for (const st of q) S.statements.push({ node: st, lineno, conditions: conds(), loop: loop(), inLoopHeader: true });
        for (const variable of names ?? []) S.loopVars.push({ lineno, variable, nodes: q });
        withCond({ kind: "loop", expr: null, negated: false, lineno }, () => visitList(s.body));
        loopStack.pop();
        return;
      }
      case "PLpgSQL_stmt_dynfors": {
        S.dynamic.push({ lineno, expr: expr(s.query, lineno), conditions: conds(), loop: loop(), kind: "dynamic-for" });
        for (const p of s.params ?? []) expr(p, lineno);
        // FOR v IN EXECUTE ... USING: the loop variables hold whatever the dynamic query returns (r3 v2c, 30 Nov 2026).
        if (s.var) S.intos.push({ lineno, names: intoNames(s.var, datums), nodes: [], dynamic: true });
        loopStack.push({ kind, lineno, query: null, variable: null });
        withCond({ kind: "loop", expr: null, negated: false, lineno }, () => visitList(s.body));
        loopStack.pop();
        return;
      }
      case "PLpgSQL_stmt_dynexecute":
        S.dynamic.push({ lineno, expr: expr(s.query, lineno), conditions: conds(), loop: loop(), kind: "execute" });
        for (const p of s.params ?? []) expr(p, lineno);
        if (s.into) S.intos.push({ lineno, names: intoNames(s.target, datums), nodes: [], dynamic: true });
        return;
      case "PLpgSQL_stmt_return_query":
        if (s.dynquery) S.dynamic.push({ lineno, expr: expr(s.dynquery, lineno), conditions: conds(), loop: loop(), kind: "return-query-execute" });
        else for (const st of sqlStmts(s.query, lineno)) S.statements.push({ node: st, lineno, conditions: conds(), loop: loop() });
        return;
      case "PLpgSQL_stmt_open":
        if (s.dynquery) S.dynamic.push({ lineno, expr: expr(s.dynquery, lineno), conditions: conds(), loop: loop(), kind: "open-execute" });
        else if (s.query) for (const st of sqlStmts(s.query, lineno)) S.statements.push({ node: st, lineno, conditions: conds(), loop: loop() });
        return;
      case "PLpgSQL_stmt_execsql": {
        const q = sqlStmts(s.sqlstmt, lineno);
        for (const st of q) S.statements.push({ node: st, lineno, conditions: conds(), loop: loop() });
        if (s.into) S.intos.push({ lineno, names: intoNames(s.target, datums), nodes: q, dynamic: false });
        return;
      }
      case "PLpgSQL_stmt_perform":
      case "PLpgSQL_stmt_call":
        for (const st of sqlStmts(s.expr, lineno)) S.statements.push({ node: st, lineno, conditions: conds(), loop: loop() });
        return;
      case "PLpgSQL_stmt_assign": {
        const q = exprText(s.expr);
        const target = datumTarget(datums, s.varno);
        const parts = q != null ? splitAssign(q) : null;
        let value = null;
        if (parts) {
          const r = parseExpression(parts.rhs);
          if (r.ok) {
            value = r.value;
            S.exprs.push({ node: value, lineno });
          } else S.unparsed.push({ lineno, code: r.code });
        } else S.unparsed.push({ lineno, code: "assign-unreadable" });
        S.assigns.push({ lineno, target, value, conditions: conds() });
        return;
      }
      case "PLpgSQL_stmt_raise": {
        for (const p of s.params ?? []) expr(p, lineno);
        const level = LEVELS[s.elog_level ?? 21] ?? "exception";
        // A plain RAISE EXCEPTION 'text' has SQLSTATE P0001; a condition name or USING ERRCODE may be anything.
        const plain = !s.condname && !(s.options ?? []).some((o) => o.PLpgSQL_raise_option?.opt_type === 0);
        S.raises.push({ lineno, level, conditions: conds(), ...(level === "exception" && swallowedHere(plain) ? { swallowed: true } : {}) });
        return;
      }
      case "PLpgSQL_stmt_assert":
        // ASSERT fails with assert_failure (P0004), which WHEN OTHERS catches.
        S.raises.push({ lineno, level: "exception", assert: expr(s.cond, lineno), conditions: conds(), ...(swallowedHere(false) ? { swallowed: true } : {}) });
        return;
      case "PLpgSQL_stmt_return":
      case "PLpgSQL_stmt_return_next":
        S.returns.push({ lineno, expr: s.expr ? expr(s.expr, lineno) : null, retvarno: s.retvarno ?? null, conditions: conds() });
        return;
      case "PLpgSQL_stmt_exit":
        if (s.cond) expr(s.cond, lineno);
        return;
      case "PLpgSQL_stmt_fetch":
        // FETCH c INTO v: what the cursor's query returns isn't tied to the fetch here, so its targets are treated
        // like EXECUTE ... INTO (they may hold anything).
        if (s.target) S.intos.push({ lineno, names: intoNames(s.target, datums), nodes: [], dynamic: true });
        return;
      case "PLpgSQL_stmt_getdiag":
        // GET DIAGNOSTICS v = ...: the targets are treated as unknown values (the ledger proves nothing about them).
        for (const it of s.diag_items ?? []) {
          const d = datumTarget(datums, it?.PLpgSQL_diag_item?.target);
          if (d?.variable) S.intos.push({ lineno, names: [d.variable], nodes: [], dynamic: true });
        }
        return;
      case "PLpgSQL_stmt_close":
      case "PLpgSQL_stmt_commit":
      case "PLpgSQL_stmt_rollback":
        return;
      default:
        S.unparsed.push({ lineno, code: "unknown-plpgsql-statement" });
    }
  };

  const action = fn.action;
  if (action) visit(action);
  return S;
}

// Parse a CREATE FUNCTION or DO statement's text. { ok, code?, funcs: [summary] }
export function summarisePlpgsql(statementText) {
  const r = tryParsePlpgsql(statementText);
  if (!r.ok) return { ok: false, code: r.code, funcs: [] };
  const funcs = [];
  for (const f of r.value.plpgsql_funcs ?? []) {
    const fn = f.PLpgSQL_function;
    if (!fn) continue;
    if (!fn.action) {
      funcs.push(null); // not PL/pgSQL (a SQL or other-language function in the same text)
      continue;
    }
    funcs.push(summariseFunction(fn));
  }
  return { ok: true, funcs };
}

// ---------- dynamic SQL resolution ----------

const quoteIdent = (s) => (/^[a-z_][a-z0-9_$]{0,62}$/.test(s) ? s : `"${String(s).replace(/"/g, '""')}"`);
const quoteLiteral = (s) => `'${String(s).replace(/'/g, "''")}'`;

function isFormatCall(node) {
  const fc = node?.FuncCall;
  if (!fc) return null;
  const p = strings(fc.funcname);
  const name = p[p.length - 1];
  return name === "format" && (p.length === 1 || p[0] === "pg_catalog") ? fc : null;
}

// Expand a format() template with known argument strings. Returns null if the template uses anything else.
function applyFormat(template, args) {
  let out = "";
  let ai = 0;
  for (let i = 0; i < template.length; i++) {
    const c = template[i];
    if (c !== "%") {
      out += c;
      continue;
    }
    const n = template[i + 1];
    i++;
    if (n === "%") out += "%";
    else if (n === "I" || n === "L" || n === "s") {
      if (ai >= args.length) return null;
      const a = args[ai++];
      out += n === "I" ? quoteIdent(a) : n === "L" ? quoteLiteral(a) : a;
    } else return null; // positional or width forms: not resolved
  }
  return out;
}

// Placeholder expansion used only to learn which kind of statement a template would produce.
export function templateShape(template) {
  const filled = applyFormatLoose(template);
  if (filled == null) return null;
  const r = tryParse(filled);
  if (!r.ok || (r.value.stmts ?? []).length !== 1) return null;
  const stmt = r.value.stmts[0].stmt;
  return { kind: Object.keys(stmt)[0], stmt };
}

function applyFormatLoose(template) {
  let out = "";
  for (let i = 0; i < template.length; i++) {
    const c = template[i];
    if (c !== "%") {
      out += c;
      continue;
    }
    const n = template[i + 1];
    i++;
    if (n === "%") out += "%";
    else if (n === "I" || n === "s") out += "rc_dynamic_name";
    else if (n === "L") out += "'x'";
    else return null;
  }
  return out;
}

// Is this loop "for each table in schema X" (FOR r IN SELECT tablename FROM pg_tables WHERE schemaname = 'X')?
// Returns { schema, field, variable } or null. Kept deliberately narrow: any extra filter is not recognised.
export function tableLoopShape(loopInfo) {
  const sel = loopInfo?.query?.SelectStmt;
  if (!sel || !loopInfo.variable) return null;
  const from = sel.fromClause ?? [];
  if (from.length !== 1 || !from[0].RangeVar) return null;
  const rv = from[0].RangeVar;
  const rel = `${rv.schemaname ?? ""}.${rv.relname}`;
  const catalog = { ".pg_tables": ["schemaname", "tablename"], "pg_catalog.pg_tables": ["schemaname", "tablename"], "information_schema.tables": ["table_schema", "table_name"] }[rel];
  if (!catalog) return null;
  const tl = sel.targetList ?? [];
  if (tl.length !== 1) return null;
  const f = strings(tl[0].ResTarget?.val?.ColumnRef?.fields);
  if (f[f.length - 1] !== catalog[1]) return null;
  const w = sel.whereClause?.A_Expr;
  if (!w || w.kind !== "AEXPR_OP" || strings(w.name)[0] !== "=") return null;
  const lf = strings(w.lexpr?.ColumnRef?.fields);
  const lit = literal(w.rexpr);
  if (lf[lf.length - 1] !== catalog[0] || lit?.kind !== "string") return null;
  return { schema: lit.value, field: catalog[1], variable: loopInfo.variable };
}

// Try to turn one dynamic statement into SQL text(s).
//   { kind: 'resolved', sql: [text] }                 every argument known
//   { kind: 'table-loop', schema, template }          the recognised RLS-style loop over a schema's tables
//   { kind: 'unresolved', shape: {kind,stmt}|null }    could not be read; shape guesses the statement kind
export function resolveDynamic(dyn) {
  const e = dyn.expr;
  if (!e) return { kind: "unresolved", shape: null };
  const lit = literal(e);
  if (lit?.kind === "string") return { kind: "resolved", sql: [lit.value] };
  const fc = isFormatCall(e);
  if (fc) {
    const args = fc.args ?? [];
    const tpl = literal(args[0]);
    if (tpl?.kind !== "string") return { kind: "unresolved", shape: null };
    const rest = args.slice(1);
    const values = rest.map(literal);
    if (values.every((v) => v && v.kind !== "null")) {
      const sql = applyFormat(tpl.value, values.map((v) => String(v.value)));
      if (sql != null) return { kind: "resolved", sql: [sql] };
    }
    const loopShape = tableLoopShape(dyn.loop);
    if (loopShape && rest.length === 1 && refersToLoopField(rest[0], loopShape)) {
      return { kind: "table-loop", schema: loopShape.schema, template: tpl.value, shape: templateShape(tpl.value) };
    }
    return { kind: "unresolved", shape: templateShape(tpl.value) };
  }
  return { kind: "unresolved", shape: null };
}

function refersToLoopField(arg, shape) {
  let n = arg;
  const fc = n?.FuncCall;
  if (fc) {
    const p = strings(fc.funcname);
    if (p[p.length - 1] === "quote_ident" && fc.args?.length === 1) n = fc.args[0];
  }
  const f = strings(n?.ColumnRef?.fields);
  return f.length === 2 && f[0] === shape.variable && f[1] === shape.field;
}

export { applyFormat, quoteIdent };
