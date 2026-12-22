// Migration state model (ARCHITECTURE A.3): apply parsed statements in order, last writer wins, and remember
// where every object came from. Nothing here decides whether something is a hole; the rules do that.
//
// Safety rules kept in this file:
// - Every statement kind and ALTER TABLE subcommand we don't model, and that isn't on the harmless list, is
//   recorded in model.unknownEffects. Unknown effects make the verdict NOT CHECKED (THREAT-MODEL SR-11).
// - Statements a real `supabase db push` would reject are recorded in model.wouldErrors. The engine then also
//   builds the model as it stood before that file, and a finding in either model is reported (add, never clear).
// - All repo-keyed structures are Maps (SR-35).
import { SEP, checkValues, colKey, inner, literal, rangeVarName, roleNames, strings, tableKey, typeName, typeOf, walk, displayKey } from "./ast.mjs";
import { resolveDynamic, summarisePlpgsql } from "./plpgsql.mjs";
import { collectRefs } from "./derive.mjs";
import { parseExpression, tryParse } from "./parse.mjs";
import { isMixedScript } from "../util.mjs";
import { hasPrivilegedColumn } from "../privileged.mjs";

export const TABLE_PRIVS = ["select", "insert", "update", "delete", "truncate", "references", "trigger", "maintain"];
const COLUMN_PRIVS = ["select", "insert", "update", "references"];
export const API_ROLES = ["anon", "authenticated"];
const SUPABASE_ROLES = ["anon", "authenticated", "service_role"];
const DEFAULT_SEARCH_PATH = ["public", "extensions"];
// Schemas Supabase creates. Objects in them exist before any migration, so referring to them is never a would-error.
const EXTERNAL_SCHEMAS = ["auth", "storage", "extensions", "realtime", "graphql", "graphql_public", "vault", "net", "cron", "pgsodium", "supabase_functions", "pg_catalog", "information_schema", "pgbouncer"];

// Statement kinds that never change who can read or write what. Anything else that isn't modelled is an unknown effect.
const HARMLESS = new Set([
  "CommentStmt", "IndexStmt", "CreateExtensionStmt", "AlterExtensionStmt", "AlterExtensionContentsStmt", "TransactionStmt",
  "CreateSeqStmt", "AlterSeqStmt", "NotifyStmt", "ListenStmt", "UnlistenStmt", "TruncateStmt", "VacuumStmt", "ExplainStmt",
  "CopyStmt", "LockStmt", "CreatePublicationStmt", "AlterPublicationStmt", "ClusterStmt", "ReindexStmt", "RefreshMatViewStmt",
  "CreateStatsStmt", "AlterStatsStmt", "CheckPointStmt", "DeallocateStmt", "PrepareStmt", "DiscardStmt", "CreateCastStmt",
  "DefineStmt", "CreateOpClassStmt", "CreateOpFamilyStmt", "AlterOpFamilyStmt", "CreateConversionStmt", "SecLabelStmt",
  "CreateRoleStmt", "DropRoleStmt", "CreatedbStmt", "DropdbStmt", "AlterDatabaseSetStmt", "AlterDatabaseStmt", "AlterRoleSetStmt",
  "CompositeTypeStmt", "CreateRangeStmt", "AlterTSDictionaryStmt", "AlterTSConfigurationStmt", "InsertStmt", "UpdateStmt",
  "DeleteStmt", "MergeStmt", "CreateForeignServerStmt", "CreateFdwStmt", "CreateUserMappingStmt", "ImportForeignSchemaStmt",
  "CreateSubscriptionStmt", "AlterSubscriptionStmt", "CreateTableSpaceStmt", "AlterCollationStmt",
  "ConstraintsSetStmt", "CreateAmStmt", "CreateTransformStmt", "AlterEventTrigStmt",
]);
const HARMLESS_AT = new Set([
  "AT_AddIndex", "AT_AddIndexConstraint", "AT_ReAddIndex", "AT_SetStatistics", "AT_SetStorage", "AT_SetCompression",
  "AT_ClusterOn", "AT_DropCluster", "AT_SetLogged", "AT_SetUnLogged", "AT_ReplicaIdentity", "AT_SetNotNull", "AT_DropNotNull",
  "AT_SetIdentity", "AT_AddIdentity", "AT_DropIdentity", "AT_ValidateConstraint", "AT_SetTableSpace",
  "AT_DetachPartition", "AT_DetachPartitionFinalize", "AT_SetAccessMethod",
  "AT_SetAttNotNull", "AT_SetExpression", "AT_DropExpression", "AT_CookedColumnDefault", "AT_SetOptions", "AT_ResetOptions",
  "AT_AlterConstraint", "AT_DropOids",
]);
// Relation changes that are harmless only on relations with no privileged column (ROOT-CAUSE S4, 30 Nov 2026):
// ATTACH PARTITION and INHERIT make one table's rows readable through another, so on a table with a role, plan or
// approval column (or one whose columns aren't all known) they are an unknown effect, never silence.
const RELATION_CHANGE_AT = new Set(["AT_AttachPartition", "AT_AddInherit", "AT_DropInherit"]);
const API_OWNER = new Set(["anon", "authenticated", "public"]);
// Statements that only read or change data, safe inside dynamic SQL when the template's kind is known.
const DATA_ONLY = new Set(["SelectStmt", "InsertStmt", "UpdateStmt", "DeleteStmt", "MergeStmt", "NotifyStmt", "VariableSetStmt", "TruncateStmt", "CommentStmt", "IndexStmt", "VacuumStmt", "RefreshMatViewStmt", "LockStmt", "CopyStmt"]);

const OBJ_RELATION = new Set(["OBJECT_TABLE", "OBJECT_VIEW", "OBJECT_MATVIEW", "OBJECT_FOREIGN_TABLE"]);

// ---------------------------------------------------------------------------------------------------------------
// Model construction

export function createModel({ label = "migrations", defaultGrants = true } = {}) {
  const model = {
    label,
    options: { defaultGrants },
    files: [],
    schemas: new Map(),
    tables: new Map(),
    views: new Map(),
    types: new Map(),
    functions: new Map(),
    triggers: new Map(),
    defaultPrivileges: new Map(),
    roleMemberships: [],
    wouldErrors: [],
    unknownEffects: [],
    // ATTACH / INHERIT / OWNER TO on a relation with a privileged column: the ledger's S4 touch points.
    relationChanges: [],
    unparsed: [],
    meta: [],
    notes: [],
    mixedScript: [],
    seq: 0,
    derived: null,
  };
  const base = { file: null, line: 0, seq: 0, source: "supabase" };
  for (const s of ["public", ...EXTERNAL_SCHEMAS]) {
    model.schemas.set(s, { name: s, exposure: s === "public" ? "exposed" : s === "auth" ? "internal" : "unknown", external: s !== "public", where: base });
  }
  // Supabase's base objects (assumption: their columns are not all known, so columnsComplete is false).
  const ext = (schema, name, cols, rls) => {
    const t = newTable(schema, name, base, model);
    t.external = true;
    t.columnsComplete = false;
    t.rls.enabled = !!rls;
    for (const c of cols) t.columns.set(c, newColumn(c, { schema: null, name: c === "id" ? "uuid" : "unknown", array: false }, base));
    model.tables.set(t.key, t);
  };
  ext("auth", "users", ["id", "email", "phone", "role", "raw_user_meta_data", "raw_app_meta_data", "created_at"], true);
  ext("storage", "objects", ["id", "bucket_id", "name", "owner", "owner_id", "metadata", "path_tokens"], true);
  ext("storage", "buckets", ["id", "name", "owner", "public"], true);
  // Supabase's default privileges for objects created by the migration role in public (FACTS-platform 2.1).
  // They are always in the model with source 'default'; --no-default-grants only changes how findings that
  // depend on them are worded (they stay, at possible).
  const dp = defaultPrivsFor(model, "public");
  for (const r of SUPABASE_ROLES) {
    const m = new Map();
    for (const p of TABLE_PRIVS) m.set(p, { ...base, source: "default" });
    dp.tables.set(r, m);
    dp.functions.set(r, { ...base, source: "default" });
  }
  return model;
}

function defaultPrivsFor(model, schema) {
  let d = model.defaultPrivileges.get(schema);
  if (!d) {
    d = { tables: new Map(), functions: new Map() };
    model.defaultPrivileges.set(schema, d);
  }
  return d;
}

function newTable(schema, name, where, model) {
  return {
    kind: "table",
    schema,
    name,
    key: tableKey(schema, name),
    external: false,
    columns: new Map(),
    columnsComplete: true,
    rls: { enabled: false, forced: false, where: null },
    policies: new Map(),
    grants: new Map(),
    checks: [],
    // Primary keys, UNIQUE constraints and unique indexes: { kind, name, columns } (Hunt round 3, H3-8). Only rule C
    // reads them, to tell whether a lookup by a user's id can return more than one row. A key that may be gone is
    // removed, never kept.
    keys: [],
    owner: null,
    exposure: model.schemas.get(schema)?.exposure ?? "unknown",
    where,
  };
}

function newColumn(name, type, where) {
  return { name, type, default: null, generated: false, identity: false, notNull: false, checks: [], references: null, where };
}

// ---------------------------------------------------------------------------------------------------------------
// Provenance and records

function prov(model, ctx, extra) {
  return { file: ctx.file, line: ctx.line, seq: ctx.seq, source: "explicit", conditional: !!ctx.conditional, via: ctx.via ?? null, ...extra };
}

function unknownEffect(model, ctx, code, detail = {}) {
  model.unknownEffects.push({ file: ctx.file, line: ctx.line, code, kind: detail.kind ?? null, table: detail.table ?? null, via: ctx.via ?? null, conditional: !!ctx.conditional });
}

function wouldError(model, ctx, code, detail = {}) {
  model.wouldErrors.push({ file: ctx.file, line: ctx.line, code, object: detail.object ?? null, seq: ctx.seq, fileIndex: ctx.fileIndex ?? -1, conditional: !!ctx.conditional });
}

function note(model, ctx, code, detail) {
  model.notes.push({ file: ctx.file, line: ctx.line, code, detail: detail ?? null });
}

function checkName(model, ctx, name) {
  if (name && isMixedScript(name)) model.mixedScript.push({ file: ctx.file, line: ctx.line });
}

// ---------------------------------------------------------------------------------------------------------------
// Name resolution (names arrive folded by the parser: unquoted lowercase, quoted as written)

// Temporary relations live in their own schema, which Postgres searches before the search path. They last one session,
// and the API never serves them. Without this, DROP or ALTER on a temporary copy of a table changed the real one, and
// a finding on the real one disappeared.
const TEMP_SCHEMA = "pg_temp";
const isTemp = (rv) => rv?.relpersistence === "t" || rv?.schemaname === TEMP_SCHEMA;

function creationSchema(model, ctx, schema, rv = null) {
  if (isTemp(rv)) return TEMP_SCHEMA;
  if (schema) return schema;
  for (const s of ctx.searchPath.path) if (model.schemas.has(s)) return s;
  return "public";
}

export function resolveRelation(model, { schema, name }, searchPath = DEFAULT_SEARCH_PATH) {
  const look = (s) => {
    const k = tableKey(s, name);
    if (model.tables.has(k)) return { kind: "table", key: k, obj: model.tables.get(k) };
    if (model.views.has(k)) return { kind: "view", key: k, obj: model.views.get(k) };
    return null;
  };
  if (schema) return look(schema);
  const temp = look(TEMP_SCHEMA);
  if (temp) return temp;
  for (const s of searchPath) {
    const r = look(s);
    if (r) return r;
  }
  return null;
}

const isExternalSchema = (s) => EXTERNAL_SCHEMAS.includes(s);

function relationOrNull(model, ctx, rv) {
  const n = rangeVarName(rv);
  if (!n) return null;
  return resolveRelation(model, n, ctx.searchPath.path);
}

// Function signature key: schema.name(type,type). Only input argument types count, as in Postgres.
export function fnKey(schema, name, argTypes) {
  return `${schema}.${name}(${argTypes.join(",")})`;
}

function argTypeLabel(t) {
  if (!t) return "?";
  const alias = { int4: "integer", int: "integer", int8: "bigint", int2: "smallint", bool: "boolean", float8: "double precision", float4: "real", varchar: "character varying", bpchar: "character", timestamptz: "timestamp with time zone" };
  return (alias[t.name] ?? t.name) + (t.array ? "[]" : "");
}

const IN_MODES = new Set([undefined, null, "FUNC_PARAM_IN", "FUNC_PARAM_INOUT", "FUNC_PARAM_VARIADIC", "FUNC_PARAM_DEFAULT"]);

export function findFunctions(model, schema, name, searchPath = DEFAULT_SEARCH_PATH) {
  const out = [];
  const schemas = schema ? [schema] : searchPath;
  for (const s of schemas) {
    for (const f of model.functions.values()) if (f.schema === s && f.name === name) out.push(f);
    if (out.length) break;
  }
  return out;
}

function resolveFunctionObject(model, ctx, owa) {
  const parts = strings(owa?.objname);
  const name = parts[parts.length - 1] ?? "";
  const schema = parts.length > 1 ? parts[parts.length - 2] : null;
  if (owa?.args_unspecified || !owa?.objargs) {
    const c = findFunctions(model, schema, name, ctx.searchPath.path);
    return { candidates: c, schema, name, exact: false };
  }
  const types = (owa.objargs ?? []).map((a) => argTypeLabel(typeName(a?.TypeName ?? a)));
  const c = findFunctions(model, schema, name, ctx.searchPath.path).filter((f) => f.argTypes.join(",") === types.join(","));
  return { candidates: c, schema, name, exact: true, types };
}

// ---------------------------------------------------------------------------------------------------------------
// Apply files

// parsed: result of parseSqlFile(). opts: { fileIndex, seed }
export function applyParsedFile(model, parsed, opts = {}) {
  model.files.push(parsed.path);
  for (const u of parsed.unparsed) model.unparsed.push({ ...u, kind: "statement" });
  for (const m of parsed.meta) model.meta.push(m);
  const ctx = { file: parsed.path, line: 0, seq: 0, fileIndex: opts.fileIndex ?? -1, searchPath: { path: [...DEFAULT_SEARCH_PATH] }, bt: parsed.bt, conditional: false, via: null, seed: !!opts.seed };
  for (const stmt of parsed.statements) {
    ctx.line = stmt.line;
    ctx.seq = ++model.seq;
    ctx.stmt = stmt;
    try {
      applyStatement(model, stmt.kind, stmt.node, ctx);
    } catch (e) {
      // A bug or an unexpected tree shape must never silently drop a statement.
      model.unparsed.push({ path: parsed.path, line: stmt.line, col: 1, code: e instanceof RangeError ? "too-deep" : "model-error", kind: "statement" });
    }
    if (stmt.kind === "TransactionStmt" && stmt.node?.kind === "TRANS_STMT_COMMIT") dropTemp(model, (o) => o.dropOnCommit);
  }
  // Each migration file is read as its own session: what it created as TEMP is gone when the file ends.
  dropTemp(model, () => true);
}

function dropTemp(model, which) {
  for (const [kind, map] of [["view", model.views], ["table", model.tables]]) {
    for (const [key, obj] of [...map]) if (obj.schema === TEMP_SCHEMA && which(obj)) dropRelation(model, { kind, key, obj });
  }
}

// Data statements whose expressions can call one of the migration's own functions (Hunt round 4, H4-6):
// INSERT ... SELECT f(), UPDATE ... SET x = f(), CREATE TABLE AS SELECT f(). SELECT has its own handler.
// (30 Nov 2026) Also CREATE INDEX (an expression index runs its functions on every row) and TRUNCATE (its triggers).
const CALLS_IN = new Set(["InsertStmt", "UpdateStmt", "DeleteStmt", "MergeStmt", "CreateTableAsStmt", "IndexStmt", "TruncateStmt"]);

export function applyStatement(model, kind, node, ctx) {
  if (CALLS_IN.has(kind)) migrationCalls(model, node, ctx, kind);
  const h = HANDLERS[kind];
  if (h) return h(model, node, ctx);
  if (HARMLESS.has(kind)) return;
  unknownEffect(model, ctx, "unsupported-statement", { kind });
}

// ---------------------------------------------------------------------------------------------------------------
// Handlers

const HANDLERS = {
  // CREATE UNIQUE INDEX on plain columns, with no WHERE, is a key (H3-8). Every other index changes no access.
  IndexStmt(model, n, ctx) {
    if (!n.unique || n.whereClause) return;
    const cols = (n.indexParams ?? []).map((p) => p.IndexElem?.name ?? null);
    if (!cols.length || cols.some((c) => !c)) return;
    const rel = relationOrNull(model, ctx, n.relation);
    if (rel?.kind === "table") (rel.obj.keys ??= []).push({ kind: "index", name: n.idxname ?? null, columns: cols });
  },

  VariableSetStmt(model, n, ctx) {
    if (n.name === "search_path" && (n.kind === "VAR_SET_VALUE" || n.kind == null)) {
      const vals = (n.args ?? []).map((a) => literal(a)?.value ?? strings(a?.ColumnRef?.fields)[0]).filter((v) => typeof v === "string");
      ctx.searchPath.path = vals.flatMap((v) => v.split(",")).map((v) => v.trim().replace(/^"|"$/g, "")).filter((v) => v && v !== "$user");
      if (!ctx.searchPath.path.length) ctx.searchPath.path = ["public"];
    } else if (n.name === "search_path" && (n.kind === "VAR_SET_DEFAULT" || n.kind === "VAR_RESET")) {
      ctx.searchPath.path = [...DEFAULT_SEARCH_PATH];
    } else if (n.name === "role" || n.name === "session_authorization") {
      note(model, ctx, "set-role");
    }
  },

  CreateSchemaStmt(model, n, ctx) {
    const name = n.schemaname ?? n.authrole?.rolename ?? "";
    checkName(model, ctx, name);
    if (model.schemas.has(name)) {
      if (!n.if_not_exists && !model.schemas.get(name).external) wouldError(model, ctx, "schema-exists", { object: name });
      return;
    }
    model.schemas.set(name, { name, exposure: name === "public" ? "exposed" : "unknown", external: false, where: prov(model, ctx) });
    for (const elt of n.schemaElts ?? []) {
      const k = typeOf(elt);
      applyStatement(model, k, elt[k], { ...ctx, searchPath: { path: [name, ...ctx.searchPath.path] } });
    }
  },

  CreateStmt(model, n, ctx) {
    const rv = rangeVarName(n.relation);
    const schema = creationSchema(model, ctx, rv.schema, n.relation);
    const key = tableKey(schema, rv.name);
    checkName(model, ctx, rv.name);
    if (model.tables.has(key) || model.views.has(key)) {
      if (!n.if_not_exists) wouldError(model, ctx, "table-exists", { object: key });
      return;
    }
    if (!model.schemas.has(schema) && schema !== TEMP_SCHEMA) wouldError(model, ctx, "schema-missing", { object: schema });
    const t = newTable(schema, rv.name, prov(model, ctx), model);
    if (n.oncommit === "ONCOMMIT_DROP") t.dropOnCommit = true;
    for (const elt of n.tableElts ?? []) {
      if (elt.ColumnDef) addColumn(model, ctx, t, elt.ColumnDef);
      else if (elt.Constraint) addTableConstraint(model, ctx, t, elt.Constraint);
      else if (elt.TableLikeClause) {
        const src = relationOrNull(model, ctx, elt.TableLikeClause.relation);
        if (src?.obj?.columns) {
          // LIKE copies CHECK constraints only with INCLUDING CONSTRAINTS and defaults only with INCLUDING DEFAULTS
          // (Hunt round 3, H3-1): a check the copy doesn't have must not narrow its column.
          const opts = elt.TableLikeClause.options ?? 0;
          const withChecks = (opts & LIKE_CONSTRAINTS) !== 0;
          const withDefaults = (opts & LIKE_DEFAULTS) !== 0;
          for (const [cn, c] of src.obj.columns) t.columns.set(cn, { ...c, checks: withChecks ? [...c.checks] : [], default: withDefaults ? c.default : null, where: prov(model, ctx) });
          if (withChecks) copyCheckEntries(src.obj, t);
          if (!src.obj.columnsComplete) t.columnsComplete = false;
        } else {
          t.columnsComplete = false;
          note(model, ctx, "like-unknown-table");
        }
      }
    }
    // PARTITION OF / INHERITS: the child gets the parent's columns, but its own grants and its own RLS setting, and a
    // query on the child uses the child's RLS (Hunt round 1, H1-5). Rule B reads the parent's readers through
    // t.parentKeys. A parent we don't know leaves the child's columns unknown: an unknown effect, so NOT CHECKED.
    for (const rv of n.inhRelations ?? []) {
      const parent = relationOrNull(model, ctx, rv?.RangeVar ?? rv);
      if (parent?.kind === "table" && parent.obj?.columns) {
        for (const [cn, c] of parent.obj.columns) if (!t.columns.has(cn)) t.columns.set(cn, { ...c, checks: [...c.checks], where: prov(model, ctx) });
        copyCheckEntries(parent.obj, t);
        if (!parent.obj.columnsComplete) t.columnsComplete = false;
        (t.parentKeys ??= []).push(parent.key);
      } else {
        t.columnsComplete = false;
        const pn = rangeVarName(rv?.RangeVar ?? rv);
        if (!isExternalSchema(pn?.schema ?? "")) wouldError(model, ctx, "relation-missing", { object: pn?.name ?? null });
        unknownEffect(model, ctx, "parent-table-unknown", { kind: "CreateStmt", table: rv.name });
      }
    }
    model.tables.set(key, t);
    applyDefaultTableGrants(model, ctx, t);
  },

  CreateTableAsStmt(model, n, ctx) {
    const rv = rangeVarName(n.into?.rel);
    if (!rv) return unknownEffect(model, ctx, "unsupported-statement", { kind: "CreateTableAsStmt" });
    const schema = creationSchema(model, ctx, rv.schema, n.into.rel);
    const key = tableKey(schema, rv.name);
    if (model.tables.has(key) || model.views.has(key)) {
      if (!n.if_not_exists) wouldError(model, ctx, "table-exists", { object: key });
      return;
    }
    const t = newTable(schema, rv.name, prov(model, ctx), model);
    if (n.into.onCommit === "ONCOMMIT_DROP") t.dropOnCommit = true;
    if (n.objtype === "OBJECT_MATVIEW") t.kind = "matview";
    // The new table's columns, in order (Hunt round 3, H3-6). SELECT * and AS TABLE x (which parses the same way)
    // copy the source's columns and types, as LIKE does, without defaults or checks. A star over a join, an unnamed
    // expression or a source we don't know leaves the list incomplete, which rule B reports as NOT CHECKED.
    const sel = n.query?.SelectStmt;
    const from = sel?.fromClause ?? [];
    const single = from.length === 1 && from[0].RangeVar ? from[0].RangeVar : null;
    const src = single ? relationOrNull(model, ctx, single) : null;
    const cols = [];
    let complete = !!sel && !sel.op?.startsWith?.("SETOP_U") && (sel.op == null || sel.op === "SETOP_NONE");
    for (const rt of sel?.targetList ?? []) {
      const r = rt.ResTarget;
      const fields = r?.val?.ColumnRef?.fields ?? [];
      const star = fields.length && fields[fields.length - 1]?.A_Star;
      if (star) {
        const qual = strings(fields.slice(0, -1));
        const matches = src && (!qual.length || qual[qual.length - 1] === (single.alias?.aliasname ?? single.relname));
        if (matches && src.obj?.columns) {
          for (const [cn, c] of src.obj.columns) cols.push({ name: cn, type: c.type, typeRef: c.typeRef ?? null });
          if (src.obj.columnsComplete === false) complete = false;
        } else complete = false;
        continue;
      }
      const f = strings(fields);
      const name = r?.name ?? (fields.length ? f[f.length - 1] : null);
      if (!name) {
        cols.push({ name: null, type: null, typeRef: null }); // named by a column list before AS, if there is one
        continue;
      }
      const from0 = !r?.name || fields.length ? (src?.obj?.columns?.get(f[f.length - 1]) ?? null) : null;
      cols.push({ name, type: from0?.type ?? null, typeRef: from0?.typeRef ?? null });
    }
    // CREATE TABLE x (a, b, c) AS ...: the names replace the first columns' names, in order.
    const colNames = strings(n.into?.colNames);
    if (colNames.length && !complete) cols.length = 0; // positions unknown: no name can be trusted
    else if (colNames.length) {
      colNames.forEach((nm, i) => {
        if (i < cols.length) cols[i] = { ...cols[i], name: nm };
        else complete = false;
      });
    }
    for (const c of cols) {
      if (!c.name) {
        complete = false; // Postgres names it after the expression (?column?, a function name): not known here
        continue;
      }
      const col = newColumn(c.name, c.type, prov(model, ctx));
      col.typeRef = c.typeRef;
      t.columns.set(c.name, col);
    }
    t.columnsComplete = complete;
    model.tables.set(key, t);
    applyDefaultTableGrants(model, ctx, t);
  },

  AlterTableStmt(model, n, ctx) {
    const rel = relationOrNull(model, ctx, n.relation);
    const rv = rangeVarName(n.relation);
    if (!rel) {
      if (!n.missing_ok && !isExternalSchema(rv.schema ?? "")) wouldError(model, ctx, "relation-missing", { object: rv.name });
      // An ALTER on a table we don't know (a Supabase table or one we couldn't read) may still change access.
      for (const c of n.cmds ?? []) {
        const st = c.AlterTableCmd?.subtype;
        if (st && !HARMLESS_AT.has(st) && st !== "AT_AddConstraint") unknownEffect(model, ctx, "alter-unknown-relation", { kind: st, table: rv.name });
        if (RELATION_CHANGE_AT.has(st) || st === "AT_ChangeOwner") model.relationChanges.push({ file: ctx.file, line: ctx.line, kind: st, table: rv.name, detail: st === "AT_ChangeOwner" ? c.AlterTableCmd?.newowner?.rolename ?? null : null, outcome: "unknown-effect:alter-unknown-relation" });
      }
      return;
    }
    const obj = rel.obj;
    for (const c of n.cmds ?? []) alterCmd(model, ctx, obj, c.AlterTableCmd ?? {});
  },

  CreatePolicyStmt(model, n, ctx) {
    const rel = relationOrNull(model, ctx, n.table);
    const rv = rangeVarName(n.table);
    checkName(model, ctx, n.policy_name);
    if (!rel) {
      if (!isExternalSchema(rv.schema ?? "")) wouldError(model, ctx, "relation-missing", { object: rv.name });
      unknownEffect(model, ctx, "policy-on-unknown-relation", { table: rv.name });
      return;
    }
    const t = rel.obj;
    if (t.policies.has(n.policy_name)) {
      wouldError(model, ctx, "policy-exists", { object: n.policy_name });
      return;
    }
    t.policies.set(n.policy_name, {
      name: n.policy_name,
      table: t.key,
      command: n.cmd_name ?? "all",
      roles: roleNames(n.roles),
      permissive: n.permissive === true,
      using: n.qual ?? null,
      withCheck: n.with_check ?? null,
      where: prov(model, ctx),
    });
  },

  AlterPolicyStmt(model, n, ctx) {
    const rel = relationOrNull(model, ctx, n.table);
    const p = rel?.obj?.policies?.get(n.policy_name);
    if (!p) {
      wouldError(model, ctx, "policy-missing", { object: n.policy_name });
      unknownEffect(model, ctx, "alter-unknown-policy", { table: rangeVarName(n.table)?.name });
      return;
    }
    if (n.roles) p.roles = roleNames(n.roles);
    if (n.qual) p.using = n.qual;
    if (n.with_check) p.withCheck = n.with_check;
    p.where = prov(model, ctx);
  },

  CreateFunctionStmt(model, n, ctx) {
    defineFunction(model, n, ctx);
  },

  // ALTER FUNCTION / TYPE / SCHEMA ... OWNER TO (30 Nov 2026): harmless unless the new owner is an API role, which can
  // then replace or alter the object.
  AlterOwnerStmt(model, n, ctx) {
    const r = n.newowner;
    if (r?.roletype === "ROLESPEC_PUBLIC" || API_OWNER.has(String(r?.rolename ?? ""))) unknownEffect(model, ctx, "owner-is-api-role", { kind: n.objectType ?? "AlterOwnerStmt" });
  },

  AlterFunctionStmt(model, n, ctx) {
    const r = resolveFunctionObject(model, ctx, n.func);
    if (r.candidates.length !== 1) {
      if (!r.candidates.length && !isExternalSchema(r.schema ?? "")) wouldError(model, ctx, "function-missing", { object: r.name });
      unknownEffect(model, ctx, "alter-unknown-function", { kind: "AlterFunctionStmt" });
      return;
    }
    const f = r.candidates[0];
    for (const a of n.actions ?? []) {
      const d = a.DefElem;
      if (d?.defname === "security") f.securityDefiner = !!d.arg?.Boolean?.boolval;
      else if (d?.defname === "set") applyFnSet(f, d.arg?.VariableSetStmt, ctx);
    }
    f.where = prov(model, ctx, { kind: "alter" });
  },

  CreateTrigStmt(model, n, ctx) {
    const rel = relationOrNull(model, ctx, n.relation);
    const rv = rangeVarName(n.relation);
    checkName(model, ctx, n.trigname);
    if (!rel) {
      if (!isExternalSchema(rv.schema ?? "")) wouldError(model, ctx, "relation-missing", { object: rv.name });
      unknownEffect(model, ctx, "trigger-on-unknown-relation", { table: rv.name });
      return;
    }
    const key = `${rel.key}${SEP}${n.trigname}`;
    if (model.triggers.has(key) && !n.replace) {
      wouldError(model, ctx, "trigger-exists", { object: n.trigname });
      return;
    }
    const timingBits = n.timing ?? 0;
    const ev = n.events ?? 0;
    const fparts = strings(n.funcname);
    // Postgres binds a trigger to its function by OID (Hunt round 1, H1-2): remember the function this name resolves
    // to now, so a later RENAME, SET SCHEMA or DROP ... CASCADE of it is followed, and a new function that reuses the
    // old name doesn't take over the trigger.
    const bound = findFunctions(model, fparts.length > 1 ? fparts[fparts.length - 2] : null, fparts[fparts.length - 1] ?? "", ctx.searchPath.path).filter((f) => f.inArgs.length === 0);
    model.triggers.set(key, {
      key,
      name: n.trigname,
      table: rel.key,
      timing: timingBits & 64 ? "instead" : timingBits & 2 ? "before" : "after",
      events: new Set([ev & 4 && "insert", ev & 8 && "delete", ev & 16 && "update", ev & 32 && "truncate"].filter(Boolean)),
      columns: strings(n.columns),
      when: n.whenClause ?? null,
      level: n.row ? "row" : "statement",
      function: { schema: fparts.length > 1 ? fparts[fparts.length - 2] : null, name: fparts[fparts.length - 1] ?? "" },
      ...(bound.length === 1 ? { fnKey: bound[0].key } : {}),
      searchPath: [...ctx.searchPath.path],
      args: strings(n.args),
      enabled: true,
      constraint: !!n.isconstraint,
      where: prov(model, ctx),
    });
  },

  ViewStmt(model, n, ctx) {
    const rv = rangeVarName(n.view);
    const schema = creationSchema(model, ctx, rv.schema, n.view);
    const key = tableKey(schema, rv.name);
    checkName(model, ctx, rv.name);
    if (model.tables.has(key)) return wouldError(model, ctx, "relation-exists", { object: key });
    const existing = model.views.get(key);
    if (existing && !n.replace) return wouldError(model, ctx, "view-exists", { object: key });
    const v = {
      kind: "view",
      schema,
      name: rv.name,
      key,
      query: n.query ?? null,
      securityInvoker: false,
      securityBarrier: false,
      checkOption: n.withCheckOption && n.withCheckOption !== "NO_CHECK_OPTION" ? n.withCheckOption : null,
      updatable: false,
      base: null,
      columns: new Map(),
      columnsComplete: true,
      grants: existing ? existing.grants : new Map(),
      exposure: model.schemas.get(schema)?.exposure ?? "unknown",
      where: prov(model, ctx),
    };
    applyRelOptions(v, n.options);
    describeView(model, ctx, v);
    model.views.set(key, v);
    if (!existing) applyDefaultTableGrants(model, ctx, v);
  },

  CreateEnumStmt(model, n, ctx) {
    const parts = strings(n.typeName);
    const schema = creationSchema(model, ctx, parts.length > 1 ? parts[parts.length - 2] : null);
    const name = parts[parts.length - 1];
    const key = tableKey(schema, name);
    if (model.types.has(key)) return wouldError(model, ctx, "type-exists", { object: key });
    model.types.set(key, { kind: "enum", schema, name, key, labels: strings(n.vals), checks: [], baseType: null, where: prov(model, ctx) });
  },

  AlterEnumStmt(model, n, ctx) {
    const parts = strings(n.typeName);
    const t = findType(model, ctx, parts);
    if (!t) return wouldError(model, ctx, "type-missing", { object: parts.join(".") });
    if (n.oldVal) {
      const i = t.labels.indexOf(n.oldVal);
      if (i >= 0) t.labels[i] = n.newVal;
    } else if (n.newVal && !t.labels.includes(n.newVal)) t.labels.push(n.newVal);
    t.where = prov(model, ctx);
  },

  CreateDomainStmt(model, n, ctx) {
    const parts = strings(n.domainname);
    const schema = creationSchema(model, ctx, parts.length > 1 ? parts[parts.length - 2] : null);
    const name = parts[parts.length - 1];
    const key = tableKey(schema, name);
    if (model.types.has(key)) return wouldError(model, ctx, "type-exists", { object: key });
    const dom = { kind: "domain", schema, name, key, labels: [], checks: [], baseType: typeName(n.typeName), where: prov(model, ctx) };
    for (const c of (n.constraints ?? []).map((x) => x.Constraint)) if (c?.contype === "CONSTR_CHECK" && c.raw_expr) addDomainCheck(dom, c);
    model.types.set(key, dom);
  },

  // ALTER DOMAIN (Hunt round 3, H3-1). Its CHECKs limit every column of the domain, so ADD and DROP CONSTRAINT are
  // followed. Defaults, NOT NULL and VALIDATE don't change which non-null values are allowed.
  AlterDomainStmt(model, n, ctx) {
    const parts = strings(n.typeName);
    const t = findType(model, ctx, parts);
    if (!t || t.kind !== "domain") {
      const schema = parts.length > 1 ? parts[parts.length - 2] : null;
      if (schema && isExternalSchema(schema)) return;
      if (!(n.subtype === "X" && n.missing_ok)) wouldError(model, ctx, "type-missing", { object: parts.join(".") });
      return unknownEffect(model, ctx, "alter-unknown-domain", { kind: "AlterDomainStmt" });
    }
    if (n.subtype === "C") {
      const con = n.def?.Constraint;
      if (con?.contype === "CONSTR_CHECK" && con.raw_expr) addDomainCheck(t, con);
      return;
    }
    if (n.subtype === "X") {
      if (!dropChecksNamed(t.checks, n.name, []).length && !n.missing_ok) wouldError(model, ctx, "constraint-missing", { object: n.name });
      return;
    }
    if (["T", "N", "O", "V"].includes(n.subtype)) return;
    unknownEffect(model, ctx, "alter-domain-unknown", { kind: `AlterDomainStmt:${n.subtype}` });
  },

  GrantStmt(model, n, ctx) {
    applyGrant(model, n, ctx);
  },

  GrantRoleStmt(model, n, ctx) {
    const grantees = roleNames(n.grantee_roles, false);
    const granted = (n.granted_roles ?? []).map((r) => r.AccessPriv?.priv_name ?? r.RoleSpec?.rolename).filter(Boolean);
    model.roleMemberships.push({ granted, grantees, revoke: !n.is_grant, where: prov(model, ctx) });
    if (n.is_grant && grantees.some((g) => g === "public" || API_ROLES.includes(g))) unknownEffect(model, ctx, "role-granted-to-api-role", { kind: "GrantRoleStmt" });
  },

  AlterRoleStmt(model, n, ctx) {
    const role = n.role?.rolename ?? (n.role?.roletype === "ROLESPEC_PUBLIC" ? "public" : null);
    if (role && (role === "public" || API_ROLES.includes(role))) unknownEffect(model, ctx, "api-role-altered", { kind: "AlterRoleStmt" });
  },

  AlterDefaultPrivilegesStmt(model, n, ctx) {
    let schemas = null, roles = null;
    for (const o of n.options ?? []) {
      const d = o.DefElem;
      if (d?.defname === "schemas") schemas = strings(d.arg?.List?.items);
      if (d?.defname === "roles") roles = roleNames(d.arg?.List?.items, false);
    }
    // FOR ROLE someone_else: the objects our migrations create (as the migration role) are unaffected.
    if (roles && !roles.includes("postgres") && !roles.includes("supabase_admin")) return note(model, ctx, "default-privileges-other-role");
    const a = n.action ?? {};
    const grantees = roleNames(a.grantees, false);
    const privs = privList(a.privileges, a.objtype === "OBJECT_FUNCTION" || a.objtype === "OBJECT_ROUTINE" ? ["execute"] : TABLE_PRIVS);
    for (const s of schemas ?? ["*"]) {
      const dp = defaultPrivsFor(model, s);
      if (a.objtype === "OBJECT_TABLE") {
        for (const g of grantees) {
          let m = dp.tables.get(g);
          if (!m) dp.tables.set(g, (m = new Map()));
          for (const p of privs) {
            if (a.is_grant) m.set(p, prov(model, ctx));
            else if (!a.grant_option) m.delete(p);
          }
        }
      } else if (a.objtype === "OBJECT_FUNCTION" || a.objtype === "OBJECT_ROUTINE") {
        for (const g of grantees) {
          if (a.is_grant) dp.functions.set(g, prov(model, ctx));
          else if (!a.grant_option) {
            dp.functions.delete(g);
            // PUBLIC's EXECUTE on new functions is a global built-in default. Postgres: "you cannot revoke privileges
            // per-schema if they are granted globally"; a per-schema REVOKE only undoes an earlier per-schema GRANT.
            // So only a global REVOKE (no IN SCHEMA) removes it (Hunt round 1, H1-1).
            if (g === "public" && !schemas) dp.revokedPublicExecute = prov(model, ctx);
          }
        }
      }
    }
  },

  RenameStmt(model, n, ctx) {
    const t = n.renameType;
    if (t === "OBJECT_TABLE" || t === "OBJECT_VIEW" || t === "OBJECT_MATVIEW") {
      const rel = relationOrNull(model, ctx, n.relation);
      if (!rel) return n.missing_ok ? undefined : wouldError(model, ctx, "relation-missing", { object: rangeVarName(n.relation)?.name });
      const map = rel.kind === "view" ? model.views : model.tables;
      map.delete(rel.key);
      rel.obj.name = n.newname;
      rel.obj.key = tableKey(rel.obj.schema, n.newname);
      map.set(rel.obj.key, rel.obj);
      rekeyRelation(model, rel.key, rel.obj.key);
      return;
    }
    if (t === "OBJECT_COLUMN") {
      const rel = relationOrNull(model, ctx, n.relation);
      const c = rel?.obj?.columns?.get(n.subname);
      if (!c) return n.missing_ok ? undefined : wouldError(model, ctx, "column-missing", { object: n.subname });
      // Policies and trigger column lists point at the column by number, so they follow it to its new name (H1-2).
      // Resolved before the model changes, while the column still has its old name.
      const deps = columnDependents(model, rel.key, n.subname);
      if (deps.unsure) unknownEffect(model, ctx, "renamed-column-policy-unresolved", { kind: "RenameStmt", table: rel.obj.name });
      for (const d of deps.policies) for (const node of d.nodes) renameField(node, n.newname);
      for (const tr of deps.triggers) {
        tr.columns = tr.columns.map((x) => (x === n.subname ? n.newname : x));
        if (tr.when) {
          tr.when = structuredClone(tr.when);
          walk(tr.when, (type, node) => {
            if (type !== "ColumnRef") return;
            const f = strings(node.fields);
            if (f.length === 2 && (f[0] === "new" || f[0] === "old") && f[1] === n.subname) renameField(node, n.newname);
          });
        }
      }
      for (const chk of rel.obj.checks ?? []) chk.columns = chk.columns.map((x) => (x === n.subname ? n.newname : x));
      for (const k of rel.obj.keys ?? []) k.columns = k.columns.map((x) => (x === n.subname ? n.newname : x));
      rel.obj.columns.delete(n.subname);
      c.name = n.newname;
      c.where = prov(model, ctx);
      rel.obj.columns.set(n.newname, c);
      for (const g of rel.obj.grants?.values() ?? []) for (const e of g.values()) if (e.columns.has(n.subname)) { e.columns.set(n.newname, e.columns.get(n.subname)); e.columns.delete(n.subname); }
      return;
    }
    if (t === "OBJECT_POLICY") {
      const rel = relationOrNull(model, ctx, n.relation);
      const p = rel?.obj?.policies?.get(n.subname);
      if (!p) return wouldError(model, ctx, "policy-missing", { object: n.subname });
      rel.obj.policies.delete(n.subname);
      p.name = n.newname;
      rel.obj.policies.set(n.newname, p);
      return;
    }
    if (t === "OBJECT_TRIGGER") {
      const rel = relationOrNull(model, ctx, n.relation);
      const k = rel ? `${rel.key}${SEP}${n.subname}` : null;
      const tr = k ? model.triggers.get(k) : null;
      if (!tr) return wouldError(model, ctx, "trigger-missing", { object: n.subname });
      model.triggers.delete(k);
      tr.name = n.newname;
      tr.key = `${rel.key}${SEP}${n.newname}`;
      model.triggers.set(tr.key, tr);
      return;
    }
    if (t === "OBJECT_FUNCTION" || t === "OBJECT_PROCEDURE" || t === "OBJECT_ROUTINE") {
      const r = resolveFunctionObject(model, ctx, n.object?.ObjectWithArgs);
      if (r.candidates.length !== 1) return unknownEffect(model, ctx, "rename-unknown-function", { kind: t });
      const f = r.candidates[0];
      const old = { schema: f.schema, name: f.name };
      const deps = functionDependents(model, f);
      model.functions.delete(f.key);
      f.name = n.newname;
      f.key = fnKey(f.schema, f.name, f.argTypes);
      model.functions.set(f.key, f);
      followFunction(model, ctx, deps, old, f);
      return;
    }
    if (t === "OBJECT_SCHEMA") {
      unknownEffect(model, ctx, "schema-renamed", { kind: t });
      return;
    }
    if (t === "OBJECT_TABCONSTRAINT") {
      const rel = relationOrNull(model, ctx, n.relation);
      if (rel?.kind === "table") renameCheck(rel.obj.checks, n.subname, n.newname, [...rel.obj.columns.values()]);
      return;
    }
    if (t === "OBJECT_DOMCONSTRAINT") {
      const dom = findType(model, ctx, strings(n.object?.List?.items ?? n.object?.TypeName?.names));
      if (dom?.kind === "domain") renameCheck(dom.checks, n.subname, n.newname, []);
      else unknownEffect(model, ctx, "unsupported-rename", { kind: t });
      return;
    }
    if (t === "OBJECT_TYPE" || t === "OBJECT_DOMAIN") {
      const parts = strings(n.object?.List?.items ?? n.object?.TypeName?.names);
      const ty = findType(model, ctx, parts);
      if (!ty) {
        if (!n.missing_ok && !isExternalSchema(parts.length > 1 ? parts[parts.length - 2] : "")) wouldError(model, ctx, "type-missing", { object: parts.join(".") });
        return;
      }
      moveType(model, ty, ty.schema, n.newname);
      return;
    }
    if (t === "OBJECT_INDEX" || t === "OBJECT_SEQUENCE") return;
    unknownEffect(model, ctx, "unsupported-rename", { kind: t });
  },

  AlterObjectSchemaStmt(model, n, ctx) {
    if (OBJ_RELATION.has(n.objectType)) {
      const rel = relationOrNull(model, ctx, n.relation);
      if (!rel) return n.missing_ok ? undefined : wouldError(model, ctx, "relation-missing", { object: rangeVarName(n.relation)?.name });
      const map = rel.kind === "view" ? model.views : model.tables;
      map.delete(rel.key);
      rel.obj.schema = n.newschema;
      rel.obj.key = tableKey(n.newschema, rel.obj.name);
      rel.obj.exposure = model.schemas.get(n.newschema)?.exposure ?? "unknown";
      map.set(rel.obj.key, rel.obj);
      rekeyRelation(model, rel.key, rel.obj.key);
      return;
    }
    if (n.objectType === "OBJECT_FUNCTION" || n.objectType === "OBJECT_PROCEDURE") {
      const r = resolveFunctionObject(model, ctx, n.object?.ObjectWithArgs);
      if (r.candidates.length !== 1) return unknownEffect(model, ctx, "move-unknown-function", { kind: n.objectType });
      const f = r.candidates[0];
      const old = { schema: f.schema, name: f.name };
      const deps = functionDependents(model, f);
      model.functions.delete(f.key);
      f.schema = n.newschema;
      f.key = fnKey(f.schema, f.name, f.argTypes);
      model.functions.set(f.key, f);
      followFunction(model, ctx, deps, old, f);
      return;
    }
    if (n.objectType === "OBJECT_TYPE" || n.objectType === "OBJECT_DOMAIN") {
      const parts = strings(n.object?.List?.items ?? n.object?.TypeName?.names);
      const ty = findType(model, ctx, parts);
      if (!ty) {
        if (!n.missing_ok && !isExternalSchema(parts.length > 1 ? parts[parts.length - 2] : "")) wouldError(model, ctx, "type-missing", { object: parts.join(".") });
        return;
      }
      moveType(model, ty, n.newschema, ty.name);
      return;
    }
    if (n.objectType === "OBJECT_SEQUENCE" || n.objectType === "OBJECT_EXTENSION") return;
    unknownEffect(model, ctx, "unsupported-set-schema", { kind: n.objectType });
  },

  DropStmt(model, n, ctx) {
    const rt = n.removeType;
    for (const o of n.objects ?? []) {
      if (OBJ_RELATION.has(rt)) {
        const parts = strings(o.List?.items);
        const name = parts[parts.length - 1];
        const schema = parts.length > 1 ? parts[parts.length - 2] : null;
        const rel = resolveRelation(model, { schema, name }, ctx.searchPath.path);
        if (!rel) {
          if (!n.missing_ok) wouldError(model, ctx, "relation-missing", { object: name });
          continue;
        }
        // Views over the relation go with it under CASCADE; without it Postgres refuses (H3-5).
        const viewDeps = [...model.views.values()].filter((v) => v !== rel.obj && (v.base === rel.key || [...v.columns.values()].some((src) => src?.table === rel.key)));
        if (viewDeps.length && n.behavior !== "DROP_CASCADE") {
          wouldError(model, ctx, "relation-has-dependents", { object: name });
          continue;
        }
        dropRelation(model, rel);
      } else if (rt === "OBJECT_POLICY" || rt === "OBJECT_TRIGGER" || rt === "OBJECT_RULE") {
        const parts = strings(o.List?.items);
        const objName = parts[parts.length - 1];
        const rparts = parts.slice(0, -1);
        const rel = resolveRelation(model, { schema: rparts.length > 1 ? rparts[rparts.length - 2] : null, name: rparts[rparts.length - 1] }, ctx.searchPath.path);
        if (rt === "OBJECT_RULE") {
          if (rel) unknownEffect(model, ctx, "rule-dropped", { table: rel.obj.name });
          continue;
        }
        if (!rel) {
          if (!n.missing_ok) wouldError(model, ctx, "relation-missing", { object: rparts.join(".") });
          continue;
        }
        if (rt === "OBJECT_POLICY") {
          if (!rel.obj.policies?.delete(objName) && !n.missing_ok) wouldError(model, ctx, "policy-missing", { object: objName });
        } else if (!model.triggers.delete(`${rel.key}${SEP}${objName}`) && !n.missing_ok) wouldError(model, ctx, "trigger-missing", { object: objName });
      } else if (rt === "OBJECT_FUNCTION" || rt === "OBJECT_PROCEDURE" || rt === "OBJECT_ROUTINE") {
        const r = resolveFunctionObject(model, ctx, o.ObjectWithArgs);
        if (!r.candidates.length) {
          if (!n.missing_ok && !isExternalSchema(r.schema ?? "")) wouldError(model, ctx, "function-missing", { object: r.name });
          continue;
        }
        if (r.candidates.length > 1 && !r.exact) {
          wouldError(model, ctx, "function-ambiguous", { object: r.name });
          continue;
        }
        for (const f of r.candidates) {
          // DROP ... CASCADE drops the triggers and policies that use the function; without CASCADE Postgres refuses
          // (H1-2). Either way they don't survive in this model: a guard or pin that Postgres no longer has must
          // never keep a column clear.
          const deps = functionDependents(model, f);
          if (deps.triggers.length || deps.policies.length) {
            if (n.behavior !== "DROP_CASCADE") wouldError(model, ctx, "function-has-dependents", { object: f.name });
            dropDependents(model, deps);
          }
          if (deps.unsure) unknownEffect(model, ctx, "dropped-function-dependents-unresolved", { kind: "DropStmt" });
          model.functions.delete(f.key);
        }
      } else if (rt === "OBJECT_SCHEMA") {
        const name = o.String?.sval;
        if (!model.schemas.has(name)) {
          if (!n.missing_ok) wouldError(model, ctx, "schema-missing", { object: name });
          continue;
        }
        if (n.behavior === "DROP_CASCADE") {
          for (const t of [...model.tables.values(), ...model.views.values()]) if (t.schema === name) dropRelation(model, { kind: t.kind === "view" ? "view" : "table", key: t.key, obj: t });
          // Triggers and policies elsewhere that use a function of the schema go too (verifier h1-2.a): a function made
          // again under the same name later is not attached to them.
          for (const f of [...model.functions.values()]) {
            if (f.schema !== name) continue;
            const deps = functionDependents(model, f);
            if (deps.triggers.length || deps.policies.length) dropDependents(model, deps);
            if (deps.unsure) unknownEffect(model, ctx, "dropped-function-dependents-unresolved", { kind: "DropStmt" });
            model.functions.delete(f.key);
          }
          // Types of the schema, and columns elsewhere of those types.
          for (const ty of [...model.types.values()]) {
            if (ty.schema !== name) continue;
            for (const rel of model.tables.values()) for (const [cn, c] of [...(rel.columns ?? [])]) {
              if (c.typeRef !== ty) continue;
              rel.columns.delete(cn);
              if (rel.keys) rel.keys = rel.keys.filter((k) => !k.columns.includes(cn));
              dropChecksOnColumn(rel, cn);
            }
            model.types.delete(ty.key);
            ty.dropped = true;
          }
        } else if ([...model.functions.values(), ...model.tables.values(), ...model.views.values(), ...model.types.values()].some((x) => x.schema === name)) {
          wouldError(model, ctx, "schema-not-empty", { object: name });
        }
        model.schemas.delete(name);
      } else if (rt === "OBJECT_TYPE" || rt === "OBJECT_DOMAIN") {
        const parts = strings(o.TypeName?.names ?? o.List?.items);
        const t = findType(model, ctx, parts);
        if (t) {
          // Columns of the type go with it under CASCADE (verifier r3 v3a): a column added again under the same name
          // has none of the type's labels or checks. Without CASCADE Postgres refuses.
          const users = [];
          for (const rel of model.tables.values()) for (const [cn, c] of rel.columns ?? []) if (c.typeRef === t || (!c.typeRef && !c.type?.array && c.type?.name === t.name && (!c.type.schema || c.type.schema === t.schema))) users.push([rel, cn]);
          if (users.length && n.behavior !== "DROP_CASCADE") wouldError(model, ctx, "type-has-dependents", { object: parts.join(".") });
          for (const [rel, cn] of users) {
            rel.columns.delete(cn);
            if (rel.keys) rel.keys = rel.keys.filter((k) => !k.columns.includes(cn));
            dropChecksOnColumn(rel, cn);
            for (const g of rel.grants?.values() ?? []) for (const e of g.values()) e.columns?.delete?.(cn);
          }
          model.types.delete(t.key);
          t.dropped = true;
        } else if (!n.missing_ok) wouldError(model, ctx, "type-missing", { object: parts.join(".") });
      } else if (rt === "OBJECT_INDEX") {
        // A unique index dropped by name: its key goes. Unnamed indexes have generated names we don't track, so a
        // name that matches no named index removes every unnamed one (H3-8).
        const parts = strings(o.List?.items);
        const name = parts[parts.length - 1];
        const all = [...model.tables.values()].flatMap((t) => (t.keys ?? []).filter((k) => k.kind === "index").map((k) => ({ t, k })));
        const exact = all.filter((x) => x.k.name === name);
        for (const { t, k } of exact.length ? exact : all.filter((x) => !x.k.name)) t.keys = t.keys.filter((y) => y !== k);
      } else if (!["OBJECT_INDEX", "OBJECT_SEQUENCE", "OBJECT_EXTENSION", "OBJECT_PUBLICATION", "OBJECT_ROLE", "OBJECT_CAST", "OBJECT_AGGREGATE", "OBJECT_OPERATOR", "OBJECT_COLLATION", "OBJECT_STATISTIC_EXT"].includes(rt)) {
        unknownEffect(model, ctx, "unsupported-drop", { kind: rt });
      }
    }
  },

  RuleStmt(model, n, ctx) {
    unknownEffect(model, ctx, "rule", { kind: "RuleStmt", table: rangeVarName(n.relation)?.name });
  },

  CreateEventTrigStmt(model, n, ctx) {
    unknownEffect(model, ctx, "event-trigger", { kind: "CreateEventTrigStmt" });
  },

  CreatePLangStmt(model, n, ctx) {
    note(model, ctx, "language-created");
  },

  DoStmt(model, n, ctx) {
    const lang = (n.args ?? []).map((a) => a.DefElem).find((d) => d?.defname === "language")?.arg?.String?.sval ?? "plpgsql";
    if (lang !== "plpgsql") return unknownEffect(model, ctx, "do-block-other-language", { kind: "DoStmt" });
    const text = ctx.stmt?.text ?? ctx.doText;
    if (!text) return unknownEffect(model, ctx, "do-block-unreadable", { kind: "DoStmt" });
    const asDef = (n.args ?? []).map((a) => a.DefElem).find((d) => d?.defname === "as");
    const baseLine = bodyBaseLine(ctx, asDef?.location);
    const s = summarisePlpgsql(text);
    if (!s.ok || !s.funcs[0]) return unknownEffect(model, ctx, "do-block-unreadable", { kind: "DoStmt" });
    applyBlockSummary(model, s.funcs[0], ctx, baseLine);
  },

  // EXPLAIN ANALYZE runs the statement (30 Nov 2026, H46-V2); plain EXPLAIN only plans it.
  ExplainStmt(model, n, ctx) {
    const off = (a) => {
      const v = literal(a)?.value ?? a?.String?.sval ?? a?.Boolean?.boolval;
      return v === false || v === 0 || (typeof v === "string" && ["false", "off", "0", "no"].includes(v.toLowerCase()));
    };
    const analyze = (n.options ?? []).some((o) => o.DefElem?.defname === "analyze" && !off(o.DefElem.arg));
    const k = n.query ? typeOf(n.query) : null;
    if (!analyze || !k) return;
    applyStatement(model, k, n.query[k], ctx);
  },

  SelectStmt(model, n, ctx) {
    // SELECT ... INTO t creates a table like CREATE TABLE t AS (r3 v6a, 30 Nov 2026): without this the new table was
    // never modelled, so a swap (select * into profiles_new; rename) looked like the old table with its policies.
    if (n.intoClause) {
      const { intoClause, ...query } = n;
      migrationCalls(model, query, ctx, "SelectStmt");
      return HANDLERS.CreateTableAsStmt(model, { into: intoClause, query: { SelectStmt: query }, objtype: "OBJECT_TABLE" }, ctx);
    }
    migrationCalls(model, n, ctx, "SelectStmt");
  },

  CallStmt(model, n, ctx) {
    const fc = n.funccall;
    const p = strings(fc?.funcname);
    const fns = findFunctions(model, p.length > 1 ? p[p.length - 2] : null, p[p.length - 1], ctx.searchPath.path);
    if (!fns.length || fns.some((f) => bodyChangesSchema(f, model))) unknownEffect(model, ctx, "migration-calls-procedure", { kind: "CallStmt" });
  },
};

// ---------------------------------------------------------------------------------------------------------------
// Tables, columns, constraints

function addColumn(model, ctx, t, cd) {
  checkName(model, ctx, cd.colname);
  const type = typeName(cd.typeName);
  const c = newColumn(cd.colname, type, prov(model, ctx));
  bindColumnType(model, ctx, c, cd.typeName);
  for (const k of cd.constraints ?? []) {
    const con = k.Constraint;
    // An inline CHECK is a table constraint too: it gets a name and can be dropped by it (H3-1).
    if (con?.contype === "CONSTR_CHECK" && con.raw_expr) {
      const name = con.conname ?? generatedCheckName(t.name, checkRefs(con.raw_expr), t.checks);
      t.checks.push({ name, generated: !con.conname, expr: con.raw_expr, columns: [cd.colname], where: prov(model, ctx) });
    }
  }
  for (const k of cd.constraints ?? []) {
    const con = k.Constraint;
    if (!con) continue;
    if (con.contype === "CONSTR_DEFAULT") c.default = con.raw_expr ?? null;
    else if (con.contype === "CONSTR_GENERATED") {
      c.generated = true;
      c.generatedExpr = con.raw_expr ?? null; // the ledger's S1 value for a generated privileged column (30 Nov 2026)
    }
    else if (con.contype === "CONSTR_IDENTITY") c.identity = true;
    else if (con.contype === "CONSTR_NOTNULL" || con.contype === "CONSTR_PRIMARY") c.notNull = true;
    if (con.contype === "CONSTR_PRIMARY" || con.contype === "CONSTR_UNIQUE") (t.keys ??= []).push({ kind: con.contype === "CONSTR_PRIMARY" ? "primary" : "unique", name: con.conname ?? null, columns: [cd.colname] });
    else if (con.contype === "CONSTR_CHECK" && con.raw_expr) c.checks.push(con.raw_expr);
    else if (con.contype === "CONSTR_FOREIGN") c.references = fkTarget(con);
  }
  if (cd.raw_default) c.default = cd.raw_default;
  t.columns.set(cd.colname, c);
  return c;
}

// The referenced table, plus the referenced column when the constraint names exactly one (REFERENCES t (slug)).
function fkTarget(con) {
  const r = rangeVarName(con.pktable);
  const cols = strings(con.pk_attrs ?? []);
  return r && cols.length === 1 ? { ...r, column: cols[0] } : r;
}

function addTableConstraint(model, ctx, t, con) {
  // FOREIGN KEY (col) REFERENCES t, in CREATE TABLE or ALTER TABLE ... ADD CONSTRAINT (Hunt round 4, H4-11).
  if (con.contype === "CONSTR_FOREIGN") {
    const cols = strings(con.fk_attrs);
    const c = cols.length === 1 ? t.columns?.get(cols[0]) : null;
    if (c && con.pktable) c.references = fkTarget(con);
    return;
  }
  if ((con.contype === "CONSTR_PRIMARY" || con.contype === "CONSTR_UNIQUE") && con.keys?.length) {
    (t.keys ??= []).push({ kind: con.contype === "CONSTR_PRIMARY" ? "primary" : "unique", name: con.conname ?? null, columns: strings(con.keys) });
    return;
  }
  if (con.contype !== "CONSTR_CHECK" || !con.raw_expr) return;
  const cols = new Set();
  walk(con.raw_expr, (type, node) => {
    if (type === "ColumnRef") {
      const f = strings(node.fields);
      const name = f[f.length - 1];
      if (name && t.columns.has(name)) cols.add(name);
    }
  });
  // An unnamed CHECK gets the name Postgres generates, so a later DROP CONSTRAINT by that name finds it (H3-1).
  const name = con.conname ?? generatedCheckName(t.name, checkRefs(con.raw_expr), t.checks);
  const entry = { name, generated: !con.conname, expr: con.raw_expr, columns: [...cols], where: prov(model, ctx) };
  t.checks.push(entry);
  for (const cn of cols) t.columns.get(cn).checks.push(con.raw_expr);
}

// DROP CONSTRAINT <name> on keys: the named one, or, when no name matches, every unnamed key of the kind the name
// suggests (<table>_pkey, <table>_..._key), since generated names aren't tracked exactly (H3-8).
function dropKeysNamed(t, name) {
  if (!t.keys?.length || !name) return;
  const exact = t.keys.filter((k) => k.name === name);
  const gone = exact.length ? exact : t.keys.filter((k) => !k.name && k.kind !== "index" && ((/_pkey$/.test(name) && k.kind === "primary") || (/_key\d*$/.test(name) && k.kind === "unique")));
  t.keys = t.keys.filter((k) => !gone.includes(k));
}

// CREATE TABLE ... (LIKE x INCLUDING CONSTRAINTS) bits (parsenodes.h CreateTableLikeOption).
const LIKE_CONSTRAINTS = 1 << 2;
const LIKE_DEFAULTS = 1 << 3;
const NAMEDATALEN = 64;

// Distinct column names a CHECK expression refers to (Postgres names an unnamed check after its only column).
function checkRefs(expr) {
  const out = new Set();
  walk(expr, (type, node) => {
    if (type !== "ColumnRef") return;
    const f = strings(node.fields);
    if (f.length) out.add(f[f.length - 1]);
  });
  return [...out];
}

// makeObjectName (src/backend/commands/indexcmds.c): name1[_name2]_label, clipping the longer part to fit 63 bytes.
function makeObjectName(name1, name2, label) {
  let n1 = name1.length;
  let n2 = name2 ? name2.length : 0;
  let overhead = (name2 ? 1 : 0) + (label ? label.length + 1 : 0);
  const avail = NAMEDATALEN - 1 - overhead;
  while (n1 + n2 > avail) {
    if (n1 > n2) n1--;
    else n2--;
  }
  return [name1.slice(0, n1), name2 ? name2.slice(0, n2) : null, label].filter((x) => x != null).join("_");
}

// ChooseConstraintName for an unnamed CHECK: <table>_<column>_check when it refers to exactly one column, else
// <table>_check; a taken name gets check1, check2, ... Only names on this table are known, so a clash with another
// table's constraint can make the real name differ. Drops that miss fall back to dropChecksNamed's wider match.
function generatedCheckName(rel, refs, existing) {
  const col = refs.length === 1 ? refs[0] : null;
  const taken = new Set(existing.map((e) => e.name));
  let label = "check";
  for (let pass = 1; ; pass++) {
    const name = makeObjectName(rel, col, label);
    if (!taken.has(name)) return name;
    label = `check${pass}`;
  }
}

function addDomainCheck(dom, con) {
  const name = con.conname ?? generatedCheckName(dom.name, [], dom.checks);
  dom.checks.push({ name, generated: !con.conname, expr: con.raw_expr, columns: [] });
}

// A dropped column takes every table CHECK that uses it, from the table and from the surviving columns it narrowed
// (check (role in (...) and note is not null), then drop column note: role is no longer narrowed). A column check
// whose table entry is unknown and that mentions the column goes too.
function dropChecksOnColumn(t, cn) {
  const gone = (t.checks ?? []).filter((e) => e.columns.includes(cn) || (e.expr && checkRefs(e.expr).includes(cn)));
  if (!gone.length) return;
  const exprs = new Set(gone.map((e) => e.expr));
  t.checks = t.checks.filter((e) => !gone.includes(e));
  for (const col of t.columns?.values() ?? []) col.checks = col.checks.filter((x) => !exprs.has(x));
}

function descendantsOf(model, key, seen = new Set()) {
  const out = [];
  for (const t of model.tables.values()) {
    if (seen.has(t.key) || !(t.parentKeys ?? []).includes(key)) continue;
    seen.add(t.key);
    out.push(t, ...descendantsOf(model, t.key, seen));
  }
  return out;
}

function copyCheckEntries(from, to) {
  for (const e of from.checks ?? []) if (e.columns.every((cn) => to.columns.has(cn))) to.checks.push({ ...e, columns: [...e.columns], copied: true });
}

// The checks a DROP CONSTRAINT <name> may remove. An exact name match is the one. With no match, a check whose name
// we only guessed (generated, or copied from another table) may still carry it, so every such check whose columns the
// name mentions goes, and when the name looks like a generated CHECK name every guessed check goes. A check that may
// be gone must never keep narrowing its column (H3-1).
function checksMatching(list, name) {
  const exact = list.filter((e) => e.name === name);
  if (exact.length) return exact;
  if (!name) return [];
  const guessed = list.filter((e) => e.generated || e.copied);
  const byColumn = guessed.filter((e) => e.columns.some((cn) => String(name).includes(cn)));
  if (byColumn.length) return byColumn;
  return /_check\d*$/.test(String(name)) ? guessed : [];
}

// Removes the checks DROP CONSTRAINT <name> may drop from the list and from the columns. Returns what went.
function dropChecksNamed(list, name, columns) {
  const gone = checksMatching(list, name);
  for (const e of gone) {
    list.splice(list.indexOf(e), 1);
    for (const col of columns) col.checks = col.checks.filter((x) => x !== e.expr);
  }
  return gone;
}

function renameCheck(list, from, to, columns) {
  const hit = checksMatching(list, from);
  if (hit.length === 1) {
    hit[0].name = to;
    hit[0].generated = false;
    hit[0].copied = false;
    return;
  }
  // Not sure which check was renamed: none of them can be matched by name any more, so drop them all (fail safe).
  dropChecksNamed(list, from, columns);
}

// ALTER TABLE subcommands that run expressions while the migration runs (30 Nov 2026, H46-V6): ADD COLUMN evaluates
// its DEFAULT (once, or for every row), ADD CONSTRAINT checks every row, ALTER COLUMN TYPE ... USING converts every row.
const AT_EVALUATES = new Set(["AT_AddColumn", "AT_AddConstraint", "AT_AlterColumnType"]);
function alterCmd(model, ctx, obj, cmd) {
  const st = cmd.subtype;
  const isView = obj.kind === "view";
  if (AT_EVALUATES.has(st) && cmd.def) migrationCalls(model, cmd.def, ctx, "AlterTableStmt");
  switch (st) {
    case "AT_AddColumn": {
      const cd = cmd.def?.ColumnDef;
      if (!cd || isView) return unknownEffect(model, ctx, "alter-add-column", { kind: st, table: obj.name });
      if (obj.columns.has(cd.colname)) {
        if (!cmd.missing_ok) wouldError(model, ctx, "column-exists", { object: cd.colname });
        return;
      }
      addColumn(model, ctx, obj, cd);
      return;
    }
    case "AT_DropColumn": {
      // Policies and triggers that use the column go with it under CASCADE; without it Postgres refuses (H1-2).
      if (obj.columns.has(cmd.name) && !isView) {
        const deps = columnDependents(model, obj.key, cmd.name);
        if (deps.policies.length || deps.triggers.length) {
          if (cmd.behavior !== "DROP_CASCADE") wouldError(model, ctx, "column-has-dependents", { object: cmd.name });
          dropDependents(model, { policies: deps.policies.map((d) => d.ref), triggers: deps.triggers });
        }
        if (deps.unsure) unknownEffect(model, ctx, "dropped-column-policy-unresolved", { kind: st, table: obj.name });
      }
      if (!obj.columns.delete(cmd.name)) {
        if (!cmd.missing_ok && obj.columnsComplete) wouldError(model, ctx, "column-missing", { object: cmd.name });
      }
      if (obj.keys) obj.keys = obj.keys.filter((k) => !k.columns.includes(cmd.name));
      for (const g of obj.grants?.values() ?? []) for (const e of g.values()) e.columns.delete(cmd.name);
      // Table constraints that use the column go with it, CASCADE or not (verifier r3 v1a/v1b): a column added again
      // under the same name starts with no CHECK.
      dropChecksOnColumn(obj, cmd.name);
      return;
    }
    case "AT_AlterColumnType": {
      const c = obj.columns.get(cmd.name);
      if (!c) return obj.columnsComplete ? wouldError(model, ctx, "column-missing", { object: cmd.name }) : undefined;
      c.type = typeName(cmd.def?.ColumnDef?.typeName) ?? c.type;
      bindColumnType(model, ctx, c, cmd.def?.ColumnDef?.typeName);
      c.where = prov(model, ctx);
      return;
    }
    case "AT_ColumnDefault": {
      const c = obj.columns.get(cmd.name);
      if (!c) return obj.columnsComplete ? wouldError(model, ctx, "column-missing", { object: cmd.name }) : undefined;
      c.default = cmd.def ?? null;
      return;
    }
    case "AT_AddConstraint": {
      const con = cmd.def?.Constraint;
      if (con && !isView) addTableConstraint(model, ctx, obj, con);
      return;
    }
    case "AT_DropConstraint": {
      if (isView) return;
      // Hunt round 3, H3-1: unnamed checks carry their generated name, and a name that matches none of them drops
      // every check that could carry it, from the table and from its columns.
      const cols = [...obj.columns.values()];
      const gone = dropChecksNamed(obj.checks, cmd.name, cols);
      dropKeysNamed(obj, cmd.name);
      // A CHECK dropped on a parent goes from every table that inherited it (verifier r3 v1c).
      if (gone.length) {
        const exprs = new Set(gone.map((e) => e.expr));
        for (const d of descendantsOf(model, obj.key)) {
          d.checks = (d.checks ?? []).filter((e) => !(e.copied && exprs.has(e.expr)) && !(e.copied && gone.some((g) => g.name === e.name)));
          for (const col of d.columns?.values() ?? []) col.checks = col.checks.filter((x) => !exprs.has(x));
        }
      }
      // A column check with no table entry (from an older copy) whose column the name mentions goes too.
      const known = new Set(obj.checks.map((e) => e.expr));
      for (const col of cols) if (cmd.name && String(cmd.name).includes(col.name)) col.checks = col.checks.filter((x) => known.has(x));
      return;
    }
    case "AT_EnableRowSecurity":
      obj.rls.enabled = true;
      obj.rls.where = prov(model, ctx);
      return;
    case "AT_DisableRowSecurity":
      obj.rls.enabled = false;
      obj.rls.where = prov(model, ctx);
      return;
    case "AT_ForceRowSecurity":
      obj.rls.forced = true;
      return;
    case "AT_NoForceRowSecurity":
      obj.rls.forced = false;
      return;
    case "AT_EnableTrig":
    case "AT_EnableAlwaysTrig":
    case "AT_EnableReplicaTrig":
    case "AT_DisableTrig": {
      const k = `${obj.key}${SEP}${cmd.name}`;
      const tr = model.triggers.get(k);
      if (!tr) return obj.external ? undefined : wouldError(model, ctx, "trigger-missing", { object: cmd.name });
      tr.enabled = st !== "AT_DisableTrig" && st !== "AT_EnableReplicaTrig";
      tr.enabledWhere = prov(model, ctx);
      return;
    }
    case "AT_EnableTrigAll":
    case "AT_DisableTrigAll":
    case "AT_EnableTrigUser":
    case "AT_DisableTrigUser":
      for (const tr of model.triggers.values()) {
        if (tr.table !== obj.key) continue;
        tr.enabled = st.startsWith("AT_Enable");
        tr.enabledWhere = prov(model, ctx);
      }
      return;
    case "AT_ChangeOwner": {
      obj.owner = cmd.newowner?.rolename ?? null;
      // OWNER TO anon / authenticated (30 Nov 2026, t9): the owner skips row level security and can change the table,
      // so every API user could. Never harmless.
      const api = cmd.newowner?.roletype === "ROLESPEC_PUBLIC" || API_OWNER.has(String(obj.owner ?? ""));
      if (api) unknownEffect(model, ctx, "owner-is-api-role", { kind: st, table: obj.name });
      if (api || hasPrivilegedColumn(obj)) model.relationChanges.push({ file: ctx.file, line: ctx.line, kind: st, table: obj.key, detail: obj.owner, outcome: api ? "unknown-effect:owner-is-api-role" : "cleared:owner-not-api-role" });
      return;
    }
    case "AT_AttachPartition":
    case "AT_AddInherit":
    case "AT_DropInherit": {
      // ATTACH: obj is the parent, the partition is named in the command. INHERIT: obj is the child, the parent is named.
      const otherRv = st === "AT_AttachPartition" ? cmd.def?.PartitionCmd?.name : cmd.def?.RangeVar;
      const otherRel = otherRv ? relationOrNull(model, ctx, otherRv) : null;
      const other = otherRel?.obj ?? null;
      const privileged = hasPrivilegedColumn(obj) || hasPrivilegedColumn(other);
      // Both tables known, with every column known: modelled like PARTITION OF / INHERITS at CREATE (30 Nov 2026). The
      // child keeps its own grants and RLS, and check B judges its columns with the readers of every ancestor
      // (t.parentKeys). NO INHERIT drops the link. Anything less known stays an unknown effect.
      const known = (o) => !!o && model.tables.get(o.key) === o && !o.external && o.columnsComplete !== false && o.columns instanceof Map;
      if (otherRel?.kind === "table" && known(obj) && known(other)) {
        const child = st === "AT_AttachPartition" ? other : obj;
        const parent = st === "AT_AttachPartition" ? obj : other;
        const covers = [...parent.columns.keys()].every((c) => child.columns.has(c));
        if (child !== parent && covers) {
          if (st === "AT_DropInherit") child.parentKeys = (child.parentKeys ?? []).filter((k) => k !== parent.key);
          else if (!(child.parentKeys ?? []).includes(parent.key)) (child.parentKeys ??= []).push(parent.key);
          if (privileged) model.relationChanges.push({ file: ctx.file, line: ctx.line, kind: st, table: obj.key, detail: other.key, outcome: "cleared:hierarchy-modelled" });
          return;
        }
      }
      // (round 10 second wave) The link is recorded even when neither table has a privileged column, so check C's
      // server-filled test (BUG-1) sees a trigger on a partition attached later; with no privileged column a link we
      // cannot model changes nothing check B reads.
      if (!privileged) return;
      unknownEffect(model, ctx, "relation-change-on-privileged-table", { kind: st, table: obj.name });
      model.relationChanges.push({ file: ctx.file, line: ctx.line, kind: st, table: obj.key, detail: other?.key ?? rangeVarName(otherRv)?.name ?? null, outcome: "unknown-effect:relation-change-on-privileged-table" });
      return;
    }
    case "AT_SetRelOptions":
      applyRelOptions(obj, cmd.def?.List?.items);
      return;
    case "AT_ResetRelOptions":
      // RESET (option, ...) returns each named option to its default, which is false for both view options, so
      // RESET (security_invoker) makes a caller-rights view owner-rights again (Hunt round 1, H1-5).
      for (const o of cmd.def?.List?.items ?? []) {
        const name = o.DefElem?.defname;
        if (name === "security_invoker") obj.securityInvoker = false;
        if (name === "security_barrier") obj.securityBarrier = false;
      }
      return;
    case "AT_EnableRule":
    case "AT_EnableAlwaysRule":
    case "AT_EnableReplicaRule":
    case "AT_DisableRule":
      return unknownEffect(model, ctx, "rule-toggled", { kind: st, table: obj.name });
    default:
      if (HARMLESS_AT.has(st)) return;
      unknownEffect(model, ctx, "unsupported-alter-table", { kind: st, table: obj.name });
  }
}

function applyRelOptions(v, options) {
  for (const o of options ?? []) {
    const d = o.DefElem;
    if (!d) continue;
    const val = d.arg == null ? true : literal(d.arg)?.value ?? d.arg?.String?.sval ?? d.arg?.Boolean?.boolval;
    const truthy = val === true || val === 1 || (typeof val === "string" && ["true", "on", "1", "yes"].includes(val.toLowerCase()));
    if (d.defname === "security_invoker") v.securityInvoker = truthy;
    if (d.defname === "security_barrier") v.securityBarrier = truthy;
  }
}

function dropRelation(model, rel, depth = 0) {
  const map = rel.kind === "view" ? model.views : model.tables;
  map.delete(rel.key);
  for (const [k, tr] of model.triggers) if (tr.table === rel.key) model.triggers.delete(k);
  // Views built on it are dropped with it (DROP ... CASCADE; without CASCADE the caller has refused already).
  if (depth > 32) return;
  for (const v of [...model.views.values()]) {
    if (v.base === rel.key || [...v.columns.values()].some((src) => src?.table === rel.key)) dropRelation(model, { kind: "view", key: v.key, obj: v }, depth + 1);
  }
}

function rekeyRelation(model, oldKey, newKey) {
  for (const tr of model.triggers.values()) {
    if (tr.table !== oldKey) continue;
    model.triggers.delete(tr.key);
    tr.table = newKey;
    tr.key = `${newKey}${SEP}${tr.name}`;
    model.triggers.set(tr.key, tr);
  }
  const t = model.tables.get(newKey);
  for (const p of t?.policies?.values() ?? []) p.table = newKey;
  // A view is bound to its base by OID, so it follows a rename or move of the table or view under it (H3-5).
  for (const v of model.views.values()) {
    if (v.base === oldKey) v.base = newKey;
    for (const [k, src] of v.columns) if (src?.table === oldKey) v.columns.set(k, { ...src, table: newKey });
  }
  for (const other of model.tables.values()) if (other.parentKeys) other.parentKeys = other.parentKeys.map((k) => (k === oldKey ? newKey : k));
}

// ---------------------------------------------------------------------------------------------------------------
// Dependents (Hunt round 1, H1-2). Postgres binds policies and triggers to columns and functions by number or OID,
// not by name. These find what depends on one column or function, so a rename is followed and a drop takes them.

function renameField(columnRefNode, newName) {
  const f = columnRefNode.fields;
  if (Array.isArray(f) && f.length) f[f.length - 1] = { String: { sval: newName } };
}

const exprMentions = (expr, test) => {
  let hit = false;
  if (expr) walk(expr, (type, node) => { if (!hit && test(type, node)) hit = true; });
  return hit;
};

// Policies (on any table) with ColumnRefs that resolve to tkey.col, and triggers on tkey that name col in UPDATE OF or
// read NEW.col / OLD.col in WHEN. A policy's expressions are cloned before anything is returned, so the caller may
// rewrite the nodes: the parsed tree is shared by every model view. unsure: a ColumnRef named col that can't be
// resolved, so it may or may not be this column.
function columnDependents(model, tkey, col) {
  const out = { policies: [], triggers: [], unsure: false };
  const lastIs = (type, node) => type === "ColumnRef" && strings(node.fields).at(-1) === col;
  for (const u of model.tables.values()) {
    for (const p of u.policies.values()) {
      if (!exprMentions(p.using, lastIs) && !exprMentions(p.withCheck, lastIs)) continue;
      const nodes = [];
      for (const k of ["using", "withCheck"]) {
        if (!p[k] || !exprMentions(p[k], lastIs)) continue;
        p[k] = structuredClone(p[k]);
        collectRefs(p[k], {
          model,
          frames: [[{ alias: null, key: u.key }]],
          onRef(ref, node) {
            if (strings(node.fields).at(-1) !== col) return;
            if (ref?.table === tkey && ref.column === col) nodes.push(node);
            else if (!ref) out.unsure = true;
          },
        });
      }
      if (nodes.length) out.policies.push({ ref: { table: u, policy: p }, nodes });
    }
  }
  for (const tr of model.triggers.values()) {
    if (tr.table !== tkey) continue;
    const inWhen = exprMentions(tr.when, (type, node) => {
      if (type !== "ColumnRef") return false;
      const f = strings(node.fields);
      return f.length === 2 && (f[0] === "new" || f[0] === "old") && f[1] === col;
    });
    if (tr.columns.includes(col) || inWhen) out.triggers.push(tr);
  }
  return out;
}

// Triggers bound to f (by key, or by name when the trigger was created before f could be resolved) and policies
// whose expressions call f by name. unsure: a call by the same name that could be another overload.
function functionDependents(model, f) {
  const out = { triggers: [], policies: [], unsure: false };
  for (const tr of model.triggers.values()) {
    if (tr.fnKey) {
      if (tr.fnKey === f.key) out.triggers.push(tr);
    } else if (tr.function.name === f.name) {
      const now = findFunctions(model, tr.function.schema, tr.function.name, tr.searchPath ?? DEFAULT_SEARCH_PATH).filter((g) => g.inArgs.length === 0);
      if (now.length === 1 && now[0] === f) out.triggers.push(tr);
    }
  }
  const sameName = [...model.functions.values()].filter((g) => g.name === f.name);
  for (const u of model.tables.values()) {
    for (const p of u.policies.values()) {
      const calls = (type, node) => {
        if (type !== "FuncCall") return false;
        const parts = strings(node.funcname);
        if (parts.at(-1) !== f.name) return false;
        const schema = parts.length > 1 ? parts.at(-2) : null;
        return schema ? schema === f.schema : DEFAULT_SEARCH_PATH.includes(f.schema);
      };
      if (!exprMentions(p.using, calls) && !exprMentions(p.withCheck, calls)) continue;
      if (sameName.length > 1) out.unsure = true;
      else out.policies.push({ table: u, policy: p });
    }
  }
  return out;
}

function dropDependents(model, deps) {
  for (const tr of deps.triggers) model.triggers.delete(tr.key);
  for (const { table, policy } of deps.policies) if (table.policies.get(policy.name) === policy) table.policies.delete(policy.name);
}

// After RENAME or SET SCHEMA of a function: its triggers stay bound to it, and the policies that called it call it
// under its new name (Postgres stores the OID).
function followFunction(model, ctx, deps, old, f) {
  for (const tr of deps.triggers) {
    tr.fnKey = f.key;
    tr.function = { schema: f.schema, name: f.name };
  }
  for (const { policy } of deps.policies) {
    for (const k of ["using", "withCheck"]) {
      if (!policy[k]) continue;
      policy[k] = structuredClone(policy[k]);
      walk(policy[k], (type, node) => {
        if (type !== "FuncCall") return;
        const parts = strings(node.funcname);
        if (parts.at(-1) !== old.name || (parts.length > 1 && parts.at(-2) !== old.schema)) return;
        node.funcname = [{ String: { sval: f.schema } }, { String: { sval: f.name } }];
      });
    }
  }
  if (deps.unsure) unknownEffect(model, ctx, "moved-function-dependents-unresolved", { kind: "RenameStmt" });
}

// Columns point at their type, not its name, as Postgres does (by OID). ALTER TYPE ... RENAME TO / SET SCHEMA moves
// the type, and a new type created under the old name is a different type: the column keeps the old one until
// ALTER COLUMN ... TYPE moves it (Hunt round 3, H3-3).
function bindColumnType(model, ctx, c, tn) {
  if (!tn) return;
  const parts = strings(tn.names);
  c.typeRef = parts.length ? findType(model, ctx, parts) : null;
}

function moveType(model, ty, schema, name) {
  // Columns still found only by name are bound to the type before it moves, so they follow it.
  for (const rel of [...model.tables.values(), ...model.views.values()]) {
    for (const c of rel.columns?.values() ?? []) {
      if (c.typeRef || !c.type?.name || c.type.array) continue;
      if (c.type.name === ty.name && (!c.type.schema || c.type.schema === ty.schema)) c.typeRef = ty;
    }
  }
  model.types.delete(ty.key);
  ty.schema = schema;
  ty.name = name;
  ty.key = tableKey(schema, name);
  model.types.set(ty.key, ty);
}

function findType(model, ctx, parts) {
  const name = parts[parts.length - 1];
  const schema = parts.length > 1 ? parts[parts.length - 2] : null;
  for (const s of schema ? [schema] : ctx.searchPath.path) {
    const t = model.types.get(tableKey(s, name));
    if (t) return t;
  }
  return null;
}

// Views: which base table and columns does a simple view expose, and is it automatically updatable?
function describeView(model, ctx, v) {
  const sel = v.query?.SelectStmt;
  if (!sel) return;
  const from = sel.fromClause ?? [];
  const simple = from.length === 1 && from[0].RangeVar && !sel.groupClause && !sel.havingClause && !sel.distinctClause && !sel.limitCount && !sel.limitOffset && !sel.withClause && !sel.op?.startsWith?.("SETOP_U") && (sel.op == null || sel.op === "SETOP_NONE");
  if (from.length === 1 && from[0].RangeVar) {
    const base = relationOrNull(model, ctx, from[0].RangeVar);
    if (base) v.base = base.key;
  }
  let hasAggregate = false;
  for (const rt of sel.targetList ?? []) {
    const r = rt.ResTarget;
    const val = r?.val;
    if (val?.ColumnRef) {
      const f = strings(val.ColumnRef.fields);
      if (f[f.length - 1] === "*") {
        const base = v.base ? model.tables.get(v.base) ?? model.views.get(v.base) : null;
        if (base) for (const cn of base.columns.keys()) v.columns.set(cn, { table: base.key, column: cn });
        else v.columnsComplete = false;
      } else {
        const cn = f[f.length - 1];
        v.columns.set(r.name ?? cn, v.base ? { table: v.base, column: cn } : null);
      }
    } else {
      if (val?.FuncCall && val.FuncCall.agg_star) hasAggregate = true;
      if (r?.name) v.columns.set(r.name, null);
      else v.columnsComplete = false;
    }
  }
  v.updatable = !!(simple && v.base && !hasAggregate);
}

// ---------------------------------------------------------------------------------------------------------------
// Grants

function privList(privileges, all) {
  if (!privileges || !privileges.length) return [...all];
  return privileges.map((p) => p.AccessPriv?.priv_name).filter(Boolean).flatMap((p) => (p === "all" ? all : [p]));
}

function grantEntry(obj, role, priv) {
  let g = obj.grants.get(role);
  if (!g) obj.grants.set(role, (g = new Map()));
  let e = g.get(priv);
  if (!e) g.set(priv, (e = { table: null, columns: new Map() }));
  return e;
}

function applyDefaultTableGrants(model, ctx, obj) {
  for (const s of [obj.schema, "*"]) {
    const dp = model.defaultPrivileges.get(s);
    if (!dp) continue;
    for (const [role, privs] of dp.tables) {
      for (const [p, pv] of privs) {
        const e = grantEntry(obj, role, p);
        if (!e.table) e.table = { ...pv, appliedAt: prov(model, ctx) };
      }
    }
  }
}

function applyGrant(model, n, ctx) {
  const isGrant = !!n.is_grant;
  if (!isGrant && n.grant_option) return; // REVOKE GRANT OPTION FOR ...: the privilege itself stays
  const grantees = roleNames(n.grantees, false);
  const objtype = n.objtype ?? "OBJECT_TABLE";
  if (objtype === "OBJECT_TABLE" || objtype === "OBJECT_VIEW" || objtype === "OBJECT_FOREIGN_TABLE") {
    let targets = [];
    if (n.targtype === "ACL_TARGET_ALL_IN_SCHEMA") {
      for (const o of n.objects ?? []) {
        const s = o.String?.sval;
        for (const t of [...model.tables.values(), ...model.views.values()]) if (t.schema === s && !t.external) targets.push(t);
      }
    } else {
      for (const o of n.objects ?? []) {
        const rv = o.RangeVar;
        const rel = relationOrNull(model, ctx, rv);
        if (!rel) {
          if (!isExternalSchema(rv?.schemaname ?? "")) wouldError(model, ctx, "relation-missing", { object: rv?.relname });
          if (isGrant && grantees.some((g) => g === "public" || API_ROLES.includes(g))) unknownEffect(model, ctx, "grant-on-unknown-relation", { kind: "GrantStmt", table: rv?.relname });
          continue;
        }
        targets.push(rel.obj);
      }
    }
    for (const priv of n.privileges?.length ? n.privileges : [{ AccessPriv: { priv_name: "all" } }]) {
      const ap = priv.AccessPriv ?? {};
      const cols = strings(ap.cols);
      const names = ap.priv_name === "all" || !ap.priv_name ? (cols.length ? COLUMN_PRIVS : TABLE_PRIVS) : [ap.priv_name];
      for (const obj of targets) {
        for (const role of grantees) {
          for (const p of names) {
            const e = grantEntry(obj, role, p);
            if (cols.length) {
              for (const c of cols) {
                if (isGrant) e.columns.set(c, prov(model, ctx));
                else e.columns.delete(c);
                if (isGrant && obj.columnsComplete && obj.columns && !obj.columns.has(c)) wouldError(model, ctx, "column-missing", { object: c });
              }
            } else if (isGrant) {
              e.table = prov(model, ctx);
            } else {
              // A table-level REVOKE also removes that privilege's column grants (Postgres docs, REVOKE).
              e.table = null;
              e.columns.clear();
              e.revokedAt = prov(model, ctx);
            }
          }
        }
      }
    }
    return;
  }
  if (objtype === "OBJECT_FUNCTION" || objtype === "OBJECT_PROCEDURE" || objtype === "OBJECT_ROUTINE") {
    let fns = [];
    if (n.targtype === "ACL_TARGET_ALL_IN_SCHEMA") {
      for (const o of n.objects ?? []) for (const f of model.functions.values()) if (f.schema === o.String?.sval) fns.push(f);
    } else {
      for (const o of n.objects ?? []) {
        const r = resolveFunctionObject(model, ctx, o.ObjectWithArgs);
        if (!r.candidates.length && !isExternalSchema(r.schema ?? "")) wouldError(model, ctx, "function-missing", { object: r.name });
        if (r.candidates.length > 1 && !r.exact) wouldError(model, ctx, "function-ambiguous", { object: r.name });
        else fns.push(...r.candidates);
      }
    }
    for (const f of fns) {
      for (const role of grantees) {
        if (isGrant) f.execute.set(role, prov(model, ctx));
        else {
          f.execute.delete(role);
          f.executeRevoked.set(role, prov(model, ctx));
        }
      }
    }
    return;
  }
  if (objtype === "OBJECT_SCHEMA") {
    for (const o of n.objects ?? []) {
      const s = model.schemas.get(o.String?.sval);
      if (!s) continue;
      if (!s.usage) s.usage = new Map();
      for (const role of grantees) {
        if (isGrant) s.usage.set(role, prov(model, ctx));
        else s.usage.delete(role);
      }
    }
    return;
  }
  // Sequences, types, large objects, databases: not part of who-can-write-which-column.
}

// Does `role` hold `priv` on `column` of relation `obj`? Grants to PUBLIC count for every role.
// Returns { granted, via: 'table'|'column'|null, where, source } where source is 'explicit' or 'default'.
export function hasPrivilege(obj, role, priv, column = null) {
  for (const r of role === "public" ? ["public"] : [role, "public"]) {
    const e = obj?.grants?.get(r)?.get(priv);
    if (!e) continue;
    if (e.table) return { granted: true, via: "table", role: r, where: e.table, source: e.table.source };
    if (column != null && e.columns.has(column)) return { granted: true, via: "column", role: r, where: e.columns.get(column), source: "explicit" };
  }
  return { granted: false, via: null, role: null, where: null, source: null };
}

// Can `role` EXECUTE function f? Postgres grants EXECUTE to PUBLIC on every new function (FACTS-platform 2.7).
export function canExecute(f, role) {
  for (const r of [role, "public"]) {
    const p = f?.execute?.get(r);
    if (p) return { granted: true, role: r, where: p, source: p.source };
  }
  return { granted: false, role: null, where: null, source: null };
}

// ---------------------------------------------------------------------------------------------------------------
// Functions

// SET search_path on a function (CREATE or ALTER FUNCTION). Hunt round 2, H2-6: only SET ... = <values> gives the
// function its own path. RESET search_path, SET search_path TO DEFAULT and RESET ALL remove the function's setting,
// so it runs with the caller's path again (searchPath null: readers fall back to the default path). SET search_path
// FROM CURRENT captures the path of the session running the migration: the migration's own path as far as the files
// show (SET search_path statements above it, else the default), which is never empty.
function applyFnSet(f, vss, ctx = null) {
  if (!vss) return;
  if (vss.kind === "VAR_RESET_ALL") {
    f.searchPath = null;
    return;
  }
  if (vss.name !== "search_path") return;
  if (vss.kind === "VAR_RESET" || vss.kind === "VAR_SET_DEFAULT") f.searchPath = null;
  else if (vss.kind === "VAR_SET_CURRENT") f.searchPath = ctx?.searchPath?.path?.length ? [...ctx.searchPath.path] : null;
  else {
    const vals = (vss.args ?? []).map((a) => literal(a)?.value ?? strings(a?.ColumnRef?.fields)[0]).filter((v) => typeof v === "string");
    f.searchPath = vals.flatMap((v) => v.split(",")).map((v) => v.trim().replace(/^"|"$/g, "")).filter(Boolean);
  }
}

function defineFunction(model, n, ctx) {
  const parts = strings(n.funcname);
  const name = parts[parts.length - 1] ?? "";
  const schema = creationSchema(model, ctx, parts.length > 1 ? parts[parts.length - 2] : null);
  checkName(model, ctx, name);
  const args = [];
  for (const p of n.parameters ?? []) {
    const fp = p.FunctionParameter;
    if (!fp) continue;
    if (fp.name) checkName(model, ctx, fp.name);
    args.push({ name: fp.name ?? null, type: typeName(fp.argType), mode: fp.mode ?? "FUNC_PARAM_IN", hasDefault: !!fp.defexpr, ...(fp.defexpr ? { defexpr: fp.defexpr } : {}) });
  }
  const inArgs = args.filter((a) => IN_MODES.has(a.mode));
  const argTypes = inArgs.map((a) => argTypeLabel(a.type));
  const key = fnKey(schema, name, argTypes);
  const existing = model.functions.get(key);
  if (existing && !n.replace) {
    wouldError(model, ctx, "function-exists", { object: key });
    return;
  }
  let language = "sql", securityDefiner = false, bodyText = null, asDef = null, searchPath = null;
  const f = {
    kind: n.is_procedure ? "procedure" : "function",
    key,
    schema,
    name,
    args,
    inArgs,
    argTypes,
    returns: typeName(n.returnType),
    returnsTrigger: false,
    language,
    securityDefiner,
    searchPath,
    bodyText,
    body: null,
    // CREATE OR REPLACE keeps the old privileges; a new function gets PUBLIC plus the schema's default privileges.
    execute: existing ? existing.execute : new Map(),
    executeRevoked: existing ? existing.executeRevoked : new Map(),
    where: prov(model, ctx),
    firstWhere: existing ? existing.firstWhere : prov(model, ctx),
  };
  for (const o of n.options ?? []) {
    const d = o.DefElem;
    if (!d) continue;
    if (d.defname === "language") f.language = (d.arg?.String?.sval ?? "sql").toLowerCase();
    else if (d.defname === "security") f.securityDefiner = !!d.arg?.Boolean?.boolval;
    else if (d.defname === "set") applyFnSet(f, d.arg?.VariableSetStmt, ctx);
    else if (d.defname === "as") {
      asDef = d;
      const items = strings(d.arg?.List?.items);
      f.bodyText = items.length === 1 ? items[0] : null;
    }
  }
  f.returnsTrigger = f.returns?.name === "trigger" || f.returns?.name === "event_trigger";
  if (!existing) {
    f.execute.set("public", { file: null, line: 0, seq: ctx.seq, source: "pg-default" });
    for (const s of [schema, "*"]) {
      const dp = model.defaultPrivileges.get(s);
      if (!dp) continue;
      if (dp.revokedPublicExecute) f.execute.delete("public");
      for (const [role, pv] of dp.functions) if (!f.execute.has(role)) f.execute.set(role, { ...pv, appliedAt: prov(model, ctx) });
    }
  }
  f.body = readBody(model, ctx, n, f, asDef);
  model.functions.set(key, f);
  if (existing && existing.returnsTrigger !== f.returnsTrigger) note(model, ctx, "function-return-type-changed");
}

function bodyBaseLine(ctx, asLocation) {
  if (!ctx.bt || !ctx.stmt || asLocation == null) return ctx.line;
  const abs = (ctx.stmt.base ?? 0) + asLocation;
  const buf = ctx.bt.buf;
  for (let i = abs; i < Math.min(buf.length, abs + 4096); i++) {
    if (buf[i] === 36 || buf[i] === 39) return ctx.bt.lineOf(i);
  }
  return ctx.line;
}

// Read a function body: SQL bodies with the SQL parser, PL/pgSQL with parsePlPgSQL. Lines are file lines.
function readBody(model, ctx, n, f, asDef) {
  const baseLine = bodyBaseLine(ctx, asDef?.location);
  const body = { language: f.language, read: "full", baseLine, sql: [], plpgsql: null, unparsed: [] };
  if (n.sql_body) {
    const list = n.sql_body.List?.items ?? [n.sql_body];
    for (const s of list) {
      const k = typeOf(s);
      if (k === "List") for (const x of s.List.items ?? []) body.sql.push({ node: x, line: ctx.line });
      else body.sql.push({ node: s, line: ctx.line });
    }
    return body;
  }
  if (f.bodyText == null) {
    body.read = "none";
    body.unparsed.push({ line: ctx.line, code: "no-body" });
    return body;
  }
  if (f.language === "sql") {
    const r = tryParse(f.bodyText);
    if (!r.ok) {
      body.read = "none";
      body.unparsed.push({ line: baseLine, code: r.code });
      return body;
    }
    for (const s of r.value.stmts ?? []) {
      const k = typeOf(s.stmt);
      const line = baseLine + countNewlines(f.bodyText, s.stmt_location ?? 0);
      body.sql.push({ node: s.stmt, line, kind: k });
    }
    return body;
  }
  if (f.language === "plpgsql") {
    const text = ctx.stmt?.text ?? ctx.functionText;
    if (!text) {
      body.read = "none";
      body.unparsed.push({ line: baseLine, code: "body-text-missing" });
      return body;
    }
    const s = summarisePlpgsql(text);
    const sum = s.ok ? s.funcs.find(Boolean) : null;
    if (!sum) {
      body.read = "none";
      body.unparsed.push({ line: baseLine, code: s.code ?? "plpgsql-unreadable" });
      return body;
    }
    lineify(sum, baseLine);
    body.plpgsql = sum;
    for (const u of sum.unparsed) body.unparsed.push({ line: u.line, code: u.code });
    if (sum.unparsed.length) body.read = "partial";
    return body;
  }
  body.read = "none";
  body.unparsed.push({ line: baseLine, code: "language-not-read" });
  return body;
}

function countNewlines(text, byteOffset) {
  const b = Buffer.from(text, "utf8").subarray(0, byteOffset);
  let n = 0;
  for (const c of b) if (c === 10) n++;
  return n;
}

function lineify(sum, baseLine) {
  for (const k of ["statements", "dynamic", "assigns", "declares", "intos", "loopVars", "foriVars", "raises", "returns", "exprs", "unparsed"]) {
    for (const x of sum[k] ?? []) x.line = baseLine + Math.max(0, (x.lineno ?? 1) - 1);
  }
}

// A migration that calls one of its own functions runs that function's body now. If the body changes the schema (DDL
// or dynamic SQL), we can't follow it: unknown effect, naming the call.
function migrationCalls(model, n, ctx, kind) {
  let hit = false;
  walk(n, (type, node) => {
    if (hit) return false;
    if (type !== "FuncCall") return;
    const p = strings(node.funcname);
    const fns = findFunctions(model, p.length > 1 ? p[p.length - 2] : null, p[p.length - 1], ctx.searchPath.path);
    if (fns.some((f) => bodyChangesSchema(f, model))) hit = true;
  });
  // (30 Nov 2026, H46-V3) A data statement also runs code it doesn't spell: the triggers of the tables it writes (any
  // timing, row or statement level, with a WHEN or not), and the column defaults and CHECKs an INSERT evaluates. Any
  // of them that changes the schema (a grant through EXECUTE) is the same unknown effect.
  if (!hit) hit = firesSchemaChange(model, n, ctx, kind);
  if (hit) unknownEffect(model, ctx, "migration-calls-schema-function", { kind });
}
const DML_EVENTS = { InsertStmt: ["insert"], UpdateStmt: ["update"], DeleteStmt: ["delete"], MergeStmt: ["insert", "update", "delete"], TruncateStmt: ["truncate"] };
function firesSchemaChange(model, n, ctx, kind) {
  const events = DML_EVENTS[kind];
  if (!events) return false;
  const rels = kind === "TruncateStmt" ? (n.relations ?? []).map((r) => r.RangeVar ?? r) : [n.relation];
  for (const rv of rels) {
    const rel = rv ? relationOrNull(model, ctx, rv) : null;
    if (!rel) continue;
    for (const tr of model.triggers.values()) {
      if (tr.table !== rel.key || !events.some((e) => tr.events?.has?.(e))) continue;
      if (!tr.enabled && !tr.enabledWhere?.conditional) continue;
      const fns = tr.fnKey ? [model.functions.get(tr.fnKey)].filter(Boolean) : findFunctions(model, tr.function?.schema ?? null, tr.function?.name ?? "", tr.searchPath ?? ctx.searchPath.path);
      // A trigger whose function we can't find would fail live; one we can find is read like a call.
      if (fns.some((f) => bodyChangesSchema(f, model))) return true;
    }
    if (rel.kind === "table" && (kind === "InsertStmt" || kind === "MergeStmt")) {
      const t = rel.obj;
      const exprs = [...[...(t.columns?.values() ?? [])].flatMap((c) => [c.default, c.generatedExpr]), ...(t.checks ?? []).map((c) => c.expr)].filter(Boolean);
      for (const e of exprs) {
        let hit = false;
        walk(e, (type, node) => {
          if (hit) return false;
          if (type !== "FuncCall") return;
          const p = strings(node.funcname);
          if (findFunctions(model, p.length > 1 ? p[p.length - 2] : null, p[p.length - 1], DEFAULT_SEARCH_PATH).some((f) => bodyChangesSchema(f, model))) hit = true;
        });
        if (hit) return true;
      }
    }
  }
  return false;
}

// Does running this function change the schema (DDL, grants, dynamic SQL)? Used when a migration calls it. Calls in
// the body are followed to the functions they reach (Hunt round 4, H4-6): a wrapper whose body only calls the
// function that grants changes the schema too. Built-ins (no match in the model) are data-only; a chain deeper than
// MAX_CALL_DEPTH, or a function called again while being read, counts as changing it.
const MAX_CALL_DEPTH = 16;
export function bodyChangesSchema(f, model = null, depth = 0, busy = new Set()) {
  const b = f?.body;
  if (!b || b.read === "none") return f?.language !== "sql" || !!b;
  if (depth > MAX_CALL_DEPTH || busy.has(f.key)) return true;
  let nodes;
  if (b.plpgsql) {
    if (b.plpgsql.dynamic.length) return true;
    if (b.plpgsql.statements.some((s) => !DATA_ONLY.has(typeOf(s.node)))) return true;
    nodes = [...b.plpgsql.statements.map((s) => s.node), ...(b.plpgsql.exprs ?? []).map((e) => e.node), ...(b.plpgsql.declares ?? []).map((d) => d.value)];
  } else {
    if (b.sql.some((s) => !DATA_ONLY.has(typeOf(s.node)))) return true;
    nodes = b.sql.map((s) => s.node);
  }
  if (!model) return false;
  const path = f.searchPath ?? DEFAULT_SEARCH_PATH;
  busy.add(f.key);
  try {
    for (const node of nodes) {
      let hit = false;
      const complete = walk(node, (type, x) => {
        if (hit) return false;
        if (type !== "FuncCall") return;
        const p = strings(x.funcname);
        const callees = findFunctions(model, p.length > 1 ? p[p.length - 2] : null, p[p.length - 1], path);
        if (callees.some((g) => bodyChangesSchema(g, model, depth + 1, busy))) hit = true;
      });
      if (hit || complete === false) return true;
    }
  } finally {
    busy.delete(f.key);
  }
  return false;
}

// ---------------------------------------------------------------------------------------------------------------
// DO blocks: static statements are applied as if top-level; dynamic ones are resolved or recorded as unknown.

function applyBlockSummary(model, sum, ctx, baseLine) {
  lineify(sum, baseLine);
  for (const u of sum.unparsed) unknownEffect(model, { ...ctx, line: u.line }, "do-block-partly-unreadable", { kind: u.code });
  // Calls in assignments, IF conditions and RAISE arguments run too (v := public.setup(); H4-6).
  for (const e of [...(sum.exprs ?? []), ...(sum.declares ?? []).map((d) => ({ node: d.value, line: d.line }))]) if (e.node) migrationCalls(model, e.node, { ...ctx, line: e.line, via: "do-block" }, "DoStmt");
  // Static statements and dynamic statements interleave in source order; apply in line order.
  const items = [
    ...sum.statements.filter((s) => !s.inLoopHeader).map((s) => ({ t: "s", line: s.line, s })),
    ...sum.dynamic.map((d) => ({ t: "d", line: d.line, d })),
  ].sort((a, b) => a.line - b.line);
  for (const it of items) {
    const sub = { ...ctx, line: it.line, via: "do-block", conditional: ctx.conditional || (it.s ?? it.d).conditions.length > 0, stmt: null };
    if (it.t === "s") {
      const k = typeOf(it.s.node);
      if (k === "CreateFunctionStmt" || k === "DoStmt") {
        // Nested function definitions inside a DO block: re-parse the definition text from the statement.
        unknownEffect(model, sub, "nested-definition-in-do-block", { kind: k });
        continue;
      }
      applyStatement(model, k, it.s.node[k], sub);
      continue;
    }
    const r = resolveDynamic(it.d);
    if (r.kind === "resolved") {
      for (const sql of r.sql) applySqlText(model, sql, { ...sub, via: "dynamic-sql" });
    } else if (r.kind === "table-loop") {
      const tables = [...model.tables.values()].filter((t) => t.schema === r.schema && !t.external);
      for (const t of tables) {
        const sql = r.template.split("%I").join(`"${t.name.replace(/"/g, '""')}"`);
        if (sql.includes("%")) {
          unknownEffect(model, sub, "dynamic-sql", { kind: r.shape?.kind ?? null });
          break;
        }
        applySqlText(model, sql, { ...sub, via: "dynamic-sql-loop" });
      }
      note(model, sub, "recognised-table-loop", r.shape?.kind ?? null);
    } else if (r.shape && DATA_ONLY.has(r.shape.kind)) {
      note(model, sub, "dynamic-data-statement", r.shape.kind);
    } else {
      unknownEffect(model, sub, "dynamic-sql", { kind: r.shape?.kind ?? null });
    }
  }
}

function applySqlText(model, sql, ctx) {
  const r = tryParse(sql);
  if (!r.ok) return unknownEffect(model, ctx, "dynamic-sql-unparsed", {});
  for (const s of r.value.stmts ?? []) {
    const k = typeOf(s.stmt);
    applyStatement(model, k, s.stmt[k], { ...ctx, stmt: null });
  }
}

// ---------------------------------------------------------------------------------------------------------------

export function buildModel(parsedFiles, opts = {}) {
  const model = createModel(opts);
  parsedFiles.forEach((p, i) => applyParsedFile(model, p, { fileIndex: i, seed: !!p.seed }));
  return model;
}

export const _internal = { HARMLESS, HARMLESS_AT, DATA_ONLY, parseExpression, checkValues, colKey, inner, displayKey };
