// Helpers over libpg-query syntax trees. Nodes come as wrappers ({ A_Expr: {...} }) inside lists and some
// fields, and unwrapped where the field has a fixed type (relation: { relname }). Fields at their default value
// are left out by the parser: absent means false, 0, empty or "all". Never test `=== false` on a parser field.

export const SEP = String.fromCharCode(0); // cannot appear in a Postgres identifier, so keys never collide

export const tableKey = (schema, name) => `${schema}${SEP}${name}`;
export const colKey = (tKey, column) => `${tKey}${SEP}${column}`;
export const splitKey = (key) => String(key).split(SEP);
export const displayKey = (key) => splitKey(key).join(".");

export const typeOf = (wrapper) => (wrapper && typeof wrapper === "object" && !Array.isArray(wrapper) ? Object.keys(wrapper)[0] : null);
export const inner = (wrapper) => {
  const t = typeOf(wrapper);
  return t ? wrapper[t] : null;
};

// [{String:{sval:'a'}}, ...] -> ['a', ...]
export function strings(list) {
  const out = [];
  for (const item of list ?? []) {
    if (item?.String) out.push(item.String.sval ?? "");
    else if (item?.A_Star) out.push("*");
    else out.push(null);
  }
  return out;
}

export function rangeVarName(rv) {
  if (!rv) return null;
  return { schema: rv.schemaname ?? null, name: rv.relname ?? "", alias: rv.alias?.aliasname ?? null };
}

// TypeName -> { schema, name, array, setof }
export function typeName(tn) {
  if (!tn) return null;
  const parts = strings(tn.names);
  const name = parts[parts.length - 1] ?? "";
  const schema = parts.length > 1 ? parts[parts.length - 2] : null;
  return { schema: schema === "pg_catalog" ? null : schema, name, array: Array.isArray(tn.arrayBounds) && tn.arrayBounds.length > 0, setof: !!tn.setof };
}

export const typeLabel = (t) => (t ? `${t.schema ? `${t.schema}.` : ""}${t.name}${t.array ? "[]" : ""}` : "");

// A_Const (or a cast of one) -> { kind, value } or null.
export function literal(node) {
  let n = node;
  for (let i = 0; i < 4 && n; i++) {
    if (n.TypeCast) { n = n.TypeCast.arg; continue; }
    break;
  }
  const c = n?.A_Const;
  if (!c) return null;
  if (c.isnull) return { kind: "null", value: null };
  if (c.sval) return { kind: "string", value: c.sval.sval ?? "" };
  if (c.ival) return { kind: "number", value: c.ival.ival ?? 0 };
  if (c.fval) return { kind: "number", value: Number(c.fval.fval) };
  if (c.boolval) return { kind: "bool", value: !!c.boolval.boolval };
  if (c.bsval) return { kind: "string", value: c.bsval.bsval ?? "" };
  // {A_Const:{ival:{}}} is the integer 0; {A_Const:{boolval:{}}} is false: defaults are omitted.
  if ("ival" in c) return { kind: "number", value: 0 };
  if ("boolval" in c) return { kind: "bool", value: false };
  return null;
}

export const funcNameParts = (fc) => strings(fc?.funcname).map((s) => (s == null ? "" : s));

// auth.uid(), (select auth.uid()), auth.uid()::text, auth.jwt()->>'sub', (auth.jwt()->>'sub')::uuid
export function isCallerId(node, depth = 0) {
  if (!node || depth > 6) return false;
  if (node.TypeCast) return isCallerId(node.TypeCast.arg, depth + 1);
  if (node.FuncCall) {
    const p = funcNameParts(node.FuncCall);
    return p.length === 2 && p[0] === "auth" && p[1] === "uid";
  }
  if (node.SubLink && node.SubLink.subLinkType === "EXPR_SUBLINK") {
    const sel = node.SubLink.subselect?.SelectStmt;
    if (sel && !sel.fromClause && sel.targetList?.length === 1) return isCallerId(sel.targetList[0].ResTarget?.val, depth + 1);
  }
  if (node.A_Expr && node.A_Expr.kind === "AEXPR_OP") {
    const op = strings(node.A_Expr.name)[0];
    if (op === "->>") {
      const l = node.A_Expr.lexpr;
      const lit = literal(node.A_Expr.rexpr);
      const fc = l?.FuncCall ? funcNameParts(l.FuncCall) : null;
      return !!(fc && fc[0] === "auth" && fc[1] === "jwt" && lit?.value === "sub");
    }
  }
  return false;
}

// Iterative generic walk over every wrapper node below `root`. visit(type, node, parentType) may return false
// to skip the node's children. Bounded by `limit` visits so a hostile tree can't run forever.
export function walk(root, visit, limit = 200000) {
  const stack = [[root, null]];
  let n = 0;
  while (stack.length) {
    const [cur, parentType] = stack.pop();
    if (++n > limit) return false;
    if (Array.isArray(cur)) {
      for (let i = cur.length - 1; i >= 0; i--) stack.push([cur[i], parentType]);
      continue;
    }
    if (!cur || typeof cur !== "object") continue;
    const keys = Object.keys(cur);
    if (keys.length === 1 && /^[A-Z]/.test(keys[0]) && cur[keys[0]] && typeof cur[keys[0]] === "object") {
      const t = keys[0];
      if (visit(t, cur[t], parentType) === false) continue;
      stack.push([cur[t], t]);
      continue;
    }
    for (let i = keys.length - 1; i >= 0; i--) {
      const v = cur[keys[i]];
      if (v && typeof v === "object") stack.push([v, parentType]);
    }
  }
  return true;
}

// Role list from RoleSpec wrappers. PUBLIC -> 'public'. Empty -> ['public'] (a policy with no TO clause).
export function roleNames(list, emptyMeansPublic = true) {
  const out = [];
  for (const r of list ?? []) {
    const rs = r?.RoleSpec;
    if (!rs) continue;
    if (rs.roletype === "ROLESPEC_PUBLIC") out.push("public");
    else if (rs.roletype === "ROLESPEC_CSTRING") out.push(rs.rolename ?? "");
    else if (rs.roletype === "ROLESPEC_CURRENT_USER" || rs.roletype === "ROLESPEC_SESSION_USER" || rs.roletype === "ROLESPEC_CURRENT_ROLE") out.push("postgres");
  }
  if (!out.length && emptyMeansPublic) out.push("public");
  return out;
}

// Literal values an expression constrains a column to: CHECK (role IN ('a','b')), CHECK (role = 'a' OR role = 'b').
// Returns an array of values, or null when the shape isn't a plain value list.
export function checkValues(expr, column, depth = 0) {
  if (!expr || depth > 20) return null;
  const isCol = (n) => {
    if (n?.TypeCast) return isCol(n.TypeCast.arg);
    const f = n?.ColumnRef ? strings(n.ColumnRef.fields) : null;
    return !!f && f[f.length - 1] === column;
  };
  const a = expr.A_Expr;
  if (a) {
    const op = strings(a.name)[0];
    if (a.kind === "AEXPR_IN" && op === "=" && isCol(a.lexpr)) {
      const vals = (a.rexpr?.List?.items ?? []).map(literal);
      return vals.every((v) => v) ? vals.map((v) => v.value) : null;
    }
    if (a.kind === "AEXPR_OP" && op === "=") {
      if (isCol(a.lexpr) && literal(a.rexpr)) return [literal(a.rexpr).value];
      if (isCol(a.rexpr) && literal(a.lexpr)) return [literal(a.lexpr).value];
    }
    if (a.kind === "AEXPR_OP_ANY" && op === "=" && isCol(a.lexpr)) {
      const arr = a.rexpr?.A_ArrayExpr?.elements ?? a.rexpr?.TypeCast?.arg?.A_ArrayExpr?.elements;
      const vals = (arr ?? []).map(literal);
      return arr && vals.every((v) => v) ? vals.map((v) => v.value) : null;
    }
  }
  const b = expr.BoolExpr;
  if (b && b.boolop === "OR_EXPR") {
    const all = [];
    for (const arg of b.args ?? []) {
      const v = checkValues(arg, column, depth + 1);
      if (!v) return null;
      all.push(...v);
    }
    return all;
  }
  if (b && b.boolop === "AND_EXPR") {
    for (const arg of b.args ?? []) {
      const v = checkValues(arg, column, depth + 1);
      if (v) return v;
    }
  }
  return null;
}
