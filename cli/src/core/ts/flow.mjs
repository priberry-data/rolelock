// Edge-function analysis (ARCHITECTURE A.5): imports, scopes, per-value taint. This file exposes FACTS for the
// rules; it does not decide what is a finding. Check C (secret key + request id) and Check B (edge function trusts or
// writes a privileged column) both read from the FunctionAnalysis object built here. See docs/CONTRACT.md.
//
//   analyzeFunction(project, fnName, files, config) -> FunctionAnalysis
//     .name .entry .files .verifyJwt .handlers .clients .calls .identities .verifications .partial .unparsed
//     .touchesPrivileged       true when any client is secret or unknown privilege
//     .taintOf(node, call?)    request sources that reach this expression (per value)
//     .guardsBefore(node)      early-exit guards that dominate the node (MVP approximation of A.5 step 8)
//     .mentions(node, target)  does an expression read the given binding/node (for "is this the value compared")
//     .where(node)             'path:line'
import { loadFunction } from "./modules.mjs";
import { children, isFunctionNode, walkNodes } from "./scope.mjs";
import { verifyJwtFor } from "../config.mjs";
import { compareBytes } from "../util.mjs";

// Environment names that hold the secret key (PRD §4.2 step 1). Names with ANON or PUBLISHABLE are public keys.
const SECRET_ENV = ["SERVICE_ROLE", "SECRET_KEY", "SB_SECRET", "SERVICE_KEY", "SUPABASE_KEY"];
const PUBLIC_ENV = ["ANON", "PUBLISHABLE"];
const DB_URL_ENV = ["DATABASE_URL", "DB_URL", "POSTGRES", "SUPABASE_DB", "PG_URL", "PGURL", "DB_CONNECTION"];
const FILTERS = new Set(["eq", "neq", "match", "in", "is", "like", "ilike", "contains", "containedBy", "filter", "or", "not", "gt", "gte", "lt", "lte", "textSearch", "overlaps", "rangeGt", "rangeLt", "rangeGte", "rangeLte", "rangeAdjacent"]);
const OPS = new Set(["select", "insert", "update", "upsert", "delete"]);
const DB_OPS = new Set(["select", "insert", "update", "upsert", "delete"]);
// A package a dynamic import may name and still read like a static remote import: npm:, jsr:, http(s):, node: or a
// bare package name. Local paths, aliases, data: and blob: URLs are code we don't load.
const REMOTE_PACKAGE = /^(npm:|jsr:|https?:|node:|@?[a-z0-9][a-z0-9._-]{0,213}(\/|$))/;
// (30 Nov 2026) Methods that run when an object is turned into text or JSON, and the node standing for a method's
// result: the expression an arrow returns, or the argument of a body's only return. Anything else is a node that
// evaluates to unknown (a getter with two returns is not proven by either).
const COERCE_KEYS = new Set(["toString", "valueOf", "toJSON", "@@toPrimitive"]);
const symbolKey = (k) => (k?.type === "MemberExpression" && !k.computed && k.object?.type === "Identifier" && k.object.name === "Symbol" && k.property?.type === "Identifier" ? `@@${k.property.name}` : null);
const unknownNode = (at) => ({ type: "RolelockUnknown", loc: at?.loc ?? null });
const undefinedNode = (at) => ({ type: "Identifier", name: "undefined", loc: at?.loc ?? null });
function resultNode(fn) {
  if (!fn || !(fn.type === "ObjectMethod" || fn.type === "ArrowFunctionExpression" || fn.type === "FunctionExpression" || fn.type === "ClassMethod")) return unknownNode(fn);
  if (fn.async || fn.generator) return unknownNode(fn);
  if (fn.body?.type !== "BlockStatement") return fn.body ?? unknownNode(fn);
  const rets = [];
  let complete = true;
  walkNodes(fn.body, (x) => {
    if (x !== fn.body && isFunctionNode(x)) return false;
    if (x.type === "ReturnStatement") rets.push(x);
    if (x.type === "ThrowStatement" || x.type === "YieldExpression") complete = false;
  });
  if (!rets.length) return complete ? undefinedNode(fn) : unknownNode(fn);
  return rets.length === 1 && complete && rets[0].argument ? rets[0].argument : unknownNode(fn);
}
const LOCALISH = /^(\.|\/|@\/|~\/|#|\$|data:|blob:|file:)|\.(ts|tsx|js|mjs|jsx|mts)$/;
const ADMIN_METHODS = new Set(["getUserById", "updateUserById", "deleteUser", "generateLink", "createUser", "inviteUserByEmail", "listUsers", "signOut", "mfa"]);
// Postgres driver methods that run SQL (H3-7): query (node-postgres, deno-postgres), queryObject and queryArray
// (deno-postgres, called or tagged), unsafe and file (postgres.js).
const SQL_METHODS = new Set(["query", "queryObject", "queryArray", "unsafe", "file"]);
// Postgres client methods that run no SQL of their own: connecting, releasing, closing, events.
const PG_HARMLESS = new Set(["connect", "reserve", "release", "end", "close", "on", "once", "off", "removeListener"]);
const HTTP_LIB = /(^|[:/@])(axios|ky|ofetch|got|superagent|node-fetch|undici|redaxios|wretch)(@|$|\/)/;
// Bucket-level storage calls on storage itself (H4-12): the first argument is the bucket.
const BUCKET_METHODS = new Set(["createBucket", "getBucket", "listBuckets", "updateBucket", "deleteBucket", "emptyBucket"]);
const STORAGE_METHODS = new Set(["upload", "download", "remove", "createSignedUrl", "createSignedUrls", "createSignedUploadUrl", "uploadToSignedUrl", "move", "copy", "update", "list", "getPublicUrl"]);
const SAFE_HEADERS = new Set(["authorization", "apikey"]);
const APP_ROUTE_METHODS = new Set(["get", "post", "put", "patch", "delete", "all", "on", "use", "options", "head", "route", "basePath", "mount", "notFound", "onError"]);
const STRING_METHODS = new Set(["toString", "trim", "toLowerCase", "toUpperCase", "slice", "substring", "substr", "split", "replace", "replaceAll", "concat", "padStart", "padEnd", "at", "normalize", "trimStart", "trimEnd", "valueOf", "join", "map", "filter", "flat", "find", "pop", "shift"]);

const T = (k, extra) => ({ k, ...extra });
const UNKNOWN = Object.freeze({ k: "unknown" });
// The properties of a supabase-js result that are not a row column (BUG-1, 30 Nov 2026).
const DB_ENVELOPE = new Set(["data", "error", "count", "status", "statusText"]);

function classifyEnv(name) {
  const up = String(name ?? "").toUpperCase();
  if (PUBLIC_ENV.some((p) => up.includes(p))) return "public";
  if (SECRET_ENV.some((p) => up.includes(p))) return "secret";
  return "unknown";
}

// A JWT literal whose payload says role service_role. The literal itself is never stored or returned.
function jwtRole(s) {
  if (typeof s !== "string" || s.length > 4096) return null;
  const parts = s.split(".");
  if (parts.length !== 3 || !parts[0].startsWith("eyJ")) return null;
  try {
    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    return typeof payload?.role === "string" ? payload.role : null;
  } catch {
    return null;
  }
}

function literalKeyPrivilege(s) {
  if (typeof s !== "string") return null;
  if (s.startsWith("sb_secret_")) return { privilege: "secret", keySource: { kind: "literal-secret" } };
  if (s.startsWith("sb_publishable_")) return { privilege: "public", keySource: { kind: "literal-public" } };
  const role = jwtRole(s);
  if (role === "service_role") return { privilege: "secret", keySource: { kind: "literal-service-role-jwt" } };
  if (role === "anon") return { privilege: "public", keySource: { kind: "literal-public" } };
  return null;
}

const propName = (m) => {
  if (!m) return null;
  if (!m.computed) return m.property?.name ?? m.property?.value ?? null;
  if (m.property?.type === "StringLiteral") return m.property.value;
  if (m.property?.type === "NumericLiteral") return String(m.property.value);
  if (m.property?.type === "TemplateLiteral" && m.property.expressions.length === 0) return m.property.quasis[0]?.value?.cooked ?? null;
  return null;
};
const isMember = (n) => n && (n.type === "MemberExpression" || n.type === "OptionalMemberExpression");
const isCall = (n) => n && (n.type === "CallExpression" || n.type === "OptionalCallExpression");
const unwrap = (n) => {
  let c = n;
  // A plain loop with no cap: `id as any as any ...` nested any number of times still reads as id.
  for (;;) {
    if (!c) break;
    if (c.type === "TSAsExpression" || c.type === "TSNonNullExpression" || c.type === "TSSatisfiesExpression" || c.type === "TSTypeAssertion" || c.type === "ParenthesizedExpression" || c.type === "TSInstantiationExpression") c = c.expression;
    else break;
  }
  return c;
};

// Does a statement always leave the current function (return or throw)?
export function exits(stmt) {
  if (!stmt) return false;
  if (stmt.type === "ReturnStatement" || stmt.type === "ThrowStatement") return true;
  if (stmt.type === "BlockStatement") return stmt.body.some((s) => exits(s));
  if (stmt.type === "IfStatement") return exits(stmt.consequent) && exits(stmt.alternate);
  if (stmt.type === "TryStatement") return exits(stmt.block) && (!stmt.handler || exits(stmt.handler.body));
  return false;
}

export function analyzeFunction(project, fnName, files, config) {
  const loaded = loadFunction(project, fnName, files, config?.functions?.get(fnName), config?.importMapFlags ?? []);
  const FA = {
    name: fnName,
    dir: loaded.dir,
    entry: loaded.entry,
    files: [...loaded.modules.keys()],
    remoteImports: [...loaded.remote],
    verifyJwt: config ? verifyJwtFor(config, fnName) : { value: true, source: "default", overriddenBy: [] },
    handlers: [],
    clients: [],
    calls: [],
    identities: [],
    verifications: [],
    partial: [...loaded.partial],
    unparsed: [...loaded.unparsed],
    touchesPrivileged: false,
  };
  const modOfNode = new WeakMap();
  for (const mod of loaded.modules.values()) walkNodes(mod.ast.program, (n) => void modOfNode.set(n, mod));
  const mods = loaded.modules;
  const clientsByNode = new Map();
  const handlerParams = new Map(); // binding -> AV
  let budget = 400000;
  const MAX_VALUES = 500; // abstract values one expression may hold
  const MAX_SOURCES = 200; // request-value sources one merged value may hold
  const MAX_DEPTH = 60; // nested expressions and bindings one read follows
  const MAX_INLINE_DEPTH = 30; // nested helper calls one read follows
  const partialSeen = new Set();
  const partial = (reason, node, extra) => {
    const w = where(node);
    const key = `${reason}|${w}`;
    if (partialSeen.has(key)) return;
    partialSeen.add(key);
    FA.partial.push({ reason, file: modOfNode.get(node)?.path ?? null, line: node?.loc?.start.line ?? 0, ...extra });
  };
  const where = (node) => {
    const m = node ? modOfNode.get(node) : null;
    return m ? `${m.path}:${node.loc?.start.line ?? 0}` : null;
  };

  // ---------- binding resolution ----------
  const bindingKnown = new WeakMap(); // identifier -> its binding or null: scopes are complete once a module is loaded
  const bindingOf = (ident) => {
    const known = bindingKnown.get(ident);
    if (known !== undefined) return known;
    const mod = modOfNode.get(ident);
    if (!mod) return null;
    const b = mod.scopes.lookup(ident.name, ident);
    bindingKnown.set(ident, b);
    return b;
  };

  // Resolve an import binding to the exported value in a local module: { mod, node } or remote/unknown marker.
  const resolveImport = (b, seen = new Set()) => {
    const mod = modOfNode.get(b.id);
    const imp = mod?.imports.get(b.importSource);
    if (!imp) return { kind: "unknown" };
    if (imp.kind === "remote") return { kind: "remote", spec: imp.spec, name: b.importName };
    if (imp.kind === "data") return { kind: "data" }; // a JSON module: plain data (H2-16)
    if (imp.kind !== "local") return { kind: "unresolved" };
    // import * as x from "./local.ts": x.name is read export by export.
    if (b.importName === "*") return mods.get(imp.path) ? { kind: "namespace", mod: mods.get(imp.path) } : { kind: "unresolved" };
    return resolveExport(mods.get(imp.path), b.importName, seen);
  };
  const resolveExport = (mod, name, seen) => {
    if (!mod) return { kind: "unresolved" };
    const key = `${mod.path}#${name}`;
    if (seen.has(key)) return { kind: "unknown" };
    seen.add(key);
    const remoteStars = [];
    for (const s of mod.ast.program.body) {
      if (s.type === "ExportNamedDeclaration") {
        const d = s.declaration;
        if (d?.type === "VariableDeclaration") {
          for (const v of d.declarations) if (v.id.type === "Identifier" && v.id.name === name) return { kind: "value", mod, node: v.init, binding: mod.scopes.root.bindings.get(name) };
        } else if ((d?.type === "FunctionDeclaration" || d?.type === "ClassDeclaration") && d.id?.name === name) return { kind: "value", mod, node: d };
        for (const sp of s.specifiers ?? []) {
          const exported = sp.exported?.name ?? sp.exported?.value;
          if (exported !== name) continue;
          if (s.source) {
            const imp = mod.imports.get(s.source.value);
            if (imp?.kind === "local") return resolveExport(mods.get(imp.path), sp.local?.name ?? name, seen);
            if (imp?.kind === "remote") return { kind: "remote", spec: imp.spec, name: sp.local?.name ?? name };
            return { kind: "unresolved" };
          }
          const b = mod.scopes.root.bindings.get(sp.local.name);
          if (b) return { kind: "binding", mod, binding: b };
        }
      } else if (s.type === "ExportDefaultDeclaration" && name === "default") {
        return { kind: "value", mod, node: s.declaration };
      } else if (s.type === "ExportAllDeclaration" && !s.exported) {
        const imp = mod.imports.get(s.source.value);
        if (imp?.kind === "local") {
          const r = resolveExport(mods.get(imp.path), name, seen);
          if (r.kind !== "unresolved" && r.kind !== "unknown") return r;
        } else if (imp?.kind === "remote") remoteStars.push(imp.spec);
      }
    }
    // export * from "npm:@supabase/supabase-js@2" (a deps.ts barrel): a name no local export has comes from the remote
    // module, so the package's own rules apply (Hunt round 1, H1-12). With several remote stars the Supabase one is
    // preferred for createClient; any other name reads as remote either way.
    if (remoteStars.length) return { kind: "remote", spec: remoteStars.find((x) => /supabase-js/.test(x)) ?? remoteStars[0], name };
    // The module was read but has no such export (export * from a remote module, or a typo): code we can't see.
    return { kind: "unresolved", missingExport: true };
  };

  // ---------- abstract evaluation ----------
  // evaluate(node, env) -> array of abstract values. env: Map<binding, {node, env}> for one level of helper inlining.
  // Values are read through two kinds of stack entries: bindings (const x = ...) and expression nodes, each in a
  // helper environment (env, or none). Both are cached, so a value that feeds the next one twice (const a = f(x) ||
  // g(x); const b = a.p || a.q; ...) is read once, not once per use. Without this an ordinary long function ran out
  // of budget. A result is cached only when no handler registered while it was read (handlerEpoch) and no cycle went
  // back to an entry that was already on the stack before this one (cycleLow). A result a depth or budget cut shortened
  // is cached too (BUG-4, 30 Nov 2026): the cut holds UNKNOWN, which no rule reads as safe, and its reading limit is
  // already listed for the function. Re-entering an entry that is still being read is a cycle and reads as unknown.
  // A new handler changes how its parameters read, so registering one empties both caches.
  const evaluating = new Map(); // binding -> its position on the stack
  const inProgress = new WeakMap(); // env (or NO_ENV) -> Map<node, its position on the stack>
  let stackSize = 0;
  const NO_ENV = new Map();
  let bindingCache = new WeakMap(); // env (or NO_ENV) -> Map<binding, values>
  let nodeCache = new WeakMap(); // env (or NO_ENV) -> Map<node, values>
  let cutoffs = 0;
  // (30 Nov 2026, BUG-4) Handler registrations, counted apart from depth and budget cuts: a value read while a handler
  // registers may depend on the old parameters and is never cached. A value a depth or budget cut shortened is cached:
  // the cut put UNKNOWN in it (never safe) and listed its reading limit once for the function, so reusing it can only
  // keep a sink unproven. Not caching it made a long function recompute the same cut values until the budget ran out
  // and its request-id findings were lost.
  let handlerEpoch = 0;
  let cycleLow = Infinity; // lowest stack position a cycle reached while the current value was read
  const setHandlerParam = (b, v) => {
    cutoffs++;
    handlerEpoch++; // a value being read while a handler registers may depend on the old parameters: never cache it
    handlerParams.set(b, v);
    bindingCache = new WeakMap();
    nodeCache = new WeakMap();
  };
  const evaluate = (node, env = null, depth = 0) => {
    if (!node) return [UNKNOWN];
    const envKey = env && env.size ? env : NO_ENV;
    const hit = nodeCache.get(envKey)?.get(node);
    if (hit) return hit.slice();
    if (!inProgress.has(envKey)) inProgress.set(envKey, new Map());
    const running = inProgress.get(envKey);
    if (running.has(node)) {
      cycleLow = Math.min(cycleLow, running.get(node));
      return [UNKNOWN];
    }
    const myPos = stackSize++;
    running.set(node, myPos);
    const epochBefore = handlerEpoch;
    const savedLow = cycleLow;
    cycleLow = Infinity;
    let out;
    let subLow;
    try {
      out = evaluateRead(node, env, depth);
    } finally {
      running.delete(node);
      stackSize--;
      subLow = cycleLow;
      cycleLow = Math.min(savedLow, subLow);
    }
    // The same value reached twice (often through the cache) is kept once. A value set that is still too big makes
    // the read partial; its request values are kept, merged into one.
    if (out.length > 1) out = [...new Set(out)];
    if (out.length > MAX_VALUES) {
      cutoffs++;
      partial("analysis-budget", node);
      const t = mergeTaint(out);
      out = [...out.slice(0, MAX_VALUES), ...(t ? [t] : []), UNKNOWN];
    }
    if (handlerEpoch === epochBefore && subLow >= myPos) {
      if (!nodeCache.has(envKey)) nodeCache.set(envKey, new Map());
      nodeCache.get(envKey).set(node, out.slice());
    }
    return out;
  };
  const evaluateRead = (node, env, depth) => {
    if (--budget < 0) {
      if (budget < 0) {
        cutoffs++;
        partial("analysis-budget", node);
      }
      return [UNKNOWN];
    }
    if (depth > MAX_DEPTH) {
      // Too deep to follow: the value could be anything, so the read is partial (never a silent CLEAR).
      cutoffs++;
      partial("analysis-depth", node);
      return [UNKNOWN];
    }
    const n = unwrap(node);
    switch (n.type) {
      case "StringLiteral":
        return [T("lit", { value: n.value })];
      case "NumericLiteral":
      case "BooleanLiteral":
        return [T("lit", { value: n.value })];
      case "NullLiteral":
        return [T("lit", { value: null })];
      case "TemplateLiteral": {
        const parts = n.expressions.flatMap((e) => evaluate(e, env, depth + 1).flatMap((v) => coerced(v, "string", depth)));
        const taint = mergeTaint(parts);
        if (n.expressions.length === 0) return [T("lit", { value: n.quasis.map((q) => q.value.cooked ?? "").join("") })];
        const text = n.quasis.map((q) => q.value.cooked ?? "").join("${}");
        // A tainted template keeps its literal text too, so a URL like `${base}/rest/v1/x?id=eq.${id}` is still recognised.
        return taint ? [taint, T("str", { text, parts })] : [T("str", { text, parts })];
      }
      case "BinaryExpression": {
        const hint = n.operator === "+" || n.operator === "==" || n.operator === "!=" ? "default" : "number";
        const parts = [...evaluate(n.left, env, depth + 1), ...evaluate(n.right, env, depth + 1)].flatMap((v) => coerced(v, hint, depth));
        const taint = mergeTaint(parts);
        if (n.operator === "+") {
          const lits = parts.filter((p) => p.k === "lit" || p.k === "str");
          const str = T("str", { text: lits.map((p) => (p.k === "lit" ? String(p.value) : p.text)).join(""), parts });
          return taint ? [taint, str] : [str];
        }
        // Arithmetic and comparisons (30 Nov 2026): the result is derived from the operands, so a request value stays a
        // request value (body.id - 0 used to read as a clean null) and an operand we can't prove makes it unknown.
        return [...(taint ? [taint] : []), ...derivedFrom(parts)];
      }
      case "UnaryExpression": {
        // (30 Nov 2026) -1, +x, !x, ~x: derived from the operand. typeof x is a type name, void x is undefined.
        if (n.operator === "typeof") return [T("clean")];
        if (n.operator === "void") return [T("lit", { value: undefined })];
        if (n.operator === "delete") return [T("lit", { value: true })];
        if (n.operator === "-" && n.argument?.type === "NumericLiteral") return [T("lit", { value: -n.argument.value })];
        const parts = evaluate(n.argument, env, depth + 1);
        const taint = mergeTaint(parts);
        return [...(taint ? [taint] : []), ...derivedFrom(parts)];
      }
      case "LogicalExpression":
        return [...evaluate(n.left, env, depth + 1), ...evaluate(n.right, env, depth + 1)];
      case "ConditionalExpression":
        return [...evaluate(n.consequent, env, depth + 1), ...evaluate(n.alternate, env, depth + 1)];
      case "SequenceExpression":
        return evaluate(n.expressions[n.expressions.length - 1], env, depth + 1);
      case "AssignmentExpression":
        return evaluate(n.right, env, depth + 1);
      case "AwaitExpression":
        // A query result remembers the call that produced it (30 Nov 2026), so check C can ask what picked its rows.
        return evaluate(n.argument, env, depth + 1).map((v) => awaited(v));
      case "ArrayExpression": {
        // [...xs] holds the elements of xs: a spread array literal gives its parts (30 Nov 2026).
        const parts = n.elements.filter(Boolean).flatMap((e) => evaluate(e.type === "SpreadElement" ? e.argument : e, env, depth + 1).flatMap((v) => (e.type === "SpreadElement" ? (sourceObjectTaint(v, e) ? [sourceObjectTaint(v, e)] : v.k === "array" ? v.parts : [v]) : [v])));
        return [mergeTaint(parts) ?? T("array", { parts })];
      }
      case "ObjectExpression": {
        const props = new Map();
        const spreads = [];
        // (30 Nov 2026) Values under keys Rolelock can't name: { ...row }, { [key]: value }. A spread object literal
        // adds its own keys; a request value is spreadTaint as before; anything else is kept as `opaque`, so the
        // object is never proven from the keys it shows ({ ...filter } and { [col]: body.id } used to look empty).
        const opaque = [];
        // (30 Nov 2026) Accessors and the methods that turn an object into text: a getter's property reads as what the
        // getter returns ({ get id() { return body.id } }), a setter-only property as undefined, and toString,
        // valueOf, toJSON and [Symbol.toPrimitive] are kept in `coerce`, so a template, + or String() over the object
        // reads what they return. A method under a name Rolelock can't work out is unknown, never code.
        const coerce = Object.create(null);
        const unnamed = (vals) => {
          for (const v of vals) {
            if (v.k === "obj") {
              for (const [k, q] of v.props) props.set(k, q);
              if (v.coerce) Object.assign(coerce, v.coerce);
              if (v.spreadTaint) spreads.push(v.spreadTaint);
              if (v.opaque) opaque.push(...v.opaque);
            } else if (v.k === "taint" || v.k === "taintMethod" || v.k === "decoded") spreads.push(v);
            else if (v.k === "fn") opaque.push(UNKNOWN);
            else if (!(v.k === "lit" && v.value == null)) opaque.push(v);
          }
        };
        for (const p of n.properties) {
          if (p.type === "SpreadElement") unnamed(evaluate(p.argument, env, depth + 1));
          else if (p.type === "ObjectProperty") {
            const key = p.computed ? (p.key.type === "StringLiteral" ? p.key.value : symbolKey(p.key) ?? constKey(p.key, env, depth)) : p.key.name ?? String(p.key.value);
            if (key != null) {
              props.set(key, { node: p.value, env });
              if (COERCE_KEYS.has(key)) coerce[key] = { node: resultNode(p.value), env };
            } else {
              const vals = evaluate(p.value, env, depth + 1);
              spreads.push(...vals.filter((v) => v.k === "taint" || v.k === "taintMethod"), ...evaluate(p.key, env, depth + 1).filter((v) => v.k === "taint" || v.k === "taintMethod"));
              unnamed(vals.filter((v) => v.k !== "obj"));
              opaque.push(...vals.filter((v) => v.k === "obj"));
            }
          } else if (p.type === "ObjectMethod") {
            const key = p.computed ? (p.key.type === "StringLiteral" ? p.key.value : symbolKey(p.key) ?? constKey(p.key, env, depth)) : p.key.name ?? p.key.value;
            if (key == null) {
              opaque.push(UNKNOWN);
              continue;
            }
            if (p.kind === "get") props.set(key, { node: resultNode(p), env, accessor: "get" });
            else if (p.kind === "set") {
              if (props.get(key)?.accessor !== "get") props.set(key, { node: undefinedNode(p), env, accessor: "set" });
            } else {
              props.set(key, { node: p, env });
              if (COERCE_KEYS.has(key)) coerce[key] = { node: resultNode(p), env };
            }
          }
        }
        const taint = mergeTaint(spreads);
        return [T("obj", { props, node: n, spreadTaint: taint, ...(opaque.length ? { opaque } : {}), ...(Object.keys(coerce).length ? { coerce } : {}) })];
      }
      case "FunctionExpression":
      case "ArrowFunctionExpression":
      case "FunctionDeclaration":
      case "ObjectMethod":
      case "ClassMethod":
        return [T("fn", { node: n, env })];
      case "ClassDeclaration":
      case "ClassExpression":
        return [T("cls", { node: n })];
      case "ThisExpression":
        return thisValue(n, depth);
      case "Identifier":
        return evalIdentifier(n, env, depth);
      case "MemberExpression":
      case "OptionalMemberExpression": {
        const name = propName(n);
        const objs = evaluate(n.object, env, depth + 1);
        if (name == null) {
          if (objs.some(isClientish)) partial("dynamic-property-on-client", n);
          const t = mergeTaint(objs);
          if (t) return [t];
          // (30 Nov 2026) rows[i], byEmail[email]: an element of what the object holds. A key from the request picks
          // the element, so a row picked that way is the caller's choice (v8c, v8d); a constant picked from a table
          // of constants is still a constant.
          const keyT = n.computed ? mergeTaint(evaluate(n.property, env, depth + 1)) : null;
          const els = objs.flatMap((o) => elementValues(o, depth));
          if (keyT && els.some((v) => classOf(v, depth) !== "clean")) els.push(withPick(keyT, "[?]", where(n)));
          return els.length ? els : [UNKNOWN];
        }
        // parts[0] of a list reordered in place anywhere (parts.reverse(), ids.sort(), ids.shift()) is not one value:
        // each read is its own pick, so a check on one read never clears another (verifier r4 H48-V1/V6/V7).
        const ob = /^\d+$/.test(String(name)) && unwrap(n.object)?.type === "Identifier" ? bindingOf(unwrap(n.object)) : null;
        if (ob && reorderedInPlace(ob)) return objs.flatMap((o) => member(o, name, n, env, depth)).map((v) => (v.k === "taint" ? withPick(v, "[reordered]", where(n)) : v));
        return objs.flatMap((o) => member(o, name, n, env, depth));
      }
      case "CallExpression":
      case "OptionalCallExpression":
        return evalCall(n, env, depth);
      case "ImportExpression":
        return dynamicImport(n.source, n);
      case "NewExpression":
        return evalNew(n, env, depth);
      case "TaggedTemplateExpression": {
        // sql`...` on a Postgres client is a query (its result is a query result); any other tag keeps the request
        // values of its expressions, and its result is unknown (30 Nov 2026).
        const tag = evaluate(n.tag, env, depth + 1);
        const pg = tag.find((t) => (t.k === "client" && t.client.kind === "postgres") || (t.k === "clientMethod" && t.client.kind === "postgres" && SQL_METHODS.has(t.m)));
        if (pg) return [T("query", { client: pg.client, node: n, env })];
        const t = deepTaint(n.quasi.expressions.flatMap((e) => evaluate(e, env, depth + 1)), depth, 0, n);
        return t ? [t, UNKNOWN] : [UNKNOWN];
      }
      default:
        return [UNKNOWN];
    }
  };

  // The value an object turns into for a template or String() ("string"), for + and == ("default"), for arithmetic
  // ("number") or for JSON.stringify ("json"): what [Symbol.toPrimitive], toString, valueOf or toJSON returns, in the
  // order the language uses. A plain object gives itself (its text is "[object Object]").
  const COERCE_ORDER = { string: ["@@toPrimitive", "toString"], default: ["@@toPrimitive", "valueOf", "toString"], number: ["@@toPrimitive", "valueOf", "toString"], json: ["toJSON"] };
  const coerced = (v, hint, depth) => {
    if (v?.k !== "obj" || !v.coerce) return [v];
    for (const k of COERCE_ORDER[hint] ?? []) if (Object.hasOwn(v.coerce, k)) return evaluate(v.coerce[k].node, v.coerce[k].env, depth + 1);
    return [v];
  };
  const coerceAll = (v, depth) => Object.values(v.coerce ?? {}).flatMap((c) => evaluate(c.node, c.env, depth + 1));
  const awaited = (v) => (v.k === "query" ? T("dbResult", { client: v.client, node: v.node ?? null }) : v.k === "array" ? T("array", { parts: v.parts.map((p) => (p.k === "query" ? T("dbResult", { client: p.client, node: p.node ?? null }) : p)) }) : v);
  const evalIdentifier = (n, env, depth) => {
    if (n.name === "undefined") return [T("lit", { value: undefined })];
    const b = bindingOf(n);
    if (!b) return knownGlobal(n.name);
    return evalBinding(b, env, depth);
  };
  const knownGlobal = (name) => {
    {
      const n = { name };
      if (n.name === "Deno") return [T("deno")];
      if (n.name === "process") return [T("process")];
      if (n.name === "JSON") return [T("json")];
      if (n.name === "atob") return [T("atob")];
      if (n.name === "fetch") return [T("fetchFn")];
      if (n.name === "URL") return [T("urlCtor")];
      if (n.name === "Response" || n.name === "Request" || n.name === "Headers") return [T("global", { name: n.name })];
      if (n.name === "eval" || n.name === "Function") return [T("runtimeCode")];
      return globalValue(n.name);
    }
  };
  // Unshadowed globals with a known meaning (30 Nov 2026). globalThis.fetch and its aliases are fetch. The pure
  // built-ins (Date, Math, crypto, String, Number, encodeURIComponent, Object, Array...) compute their result from
  // their inputs only: over proven inputs the result is proven ("clean"), a request value stays one, and anything
  // else stays unknown. Promise.all hands its array through, so awaited queries inside it are still query results.
  const PURE_FNS = new Set(["String", "Number", "Boolean", "BigInt", "parseInt", "parseFloat", "encodeURIComponent", "decodeURIComponent", "encodeURI", "decodeURI", "isNaN", "isFinite", "structuredClone"]);
  const globalValue = (name) => {
    if (name === "globalThis" || name === "window" || name === "self") return [T("globalObj")];
    if (name === "crypto" || name === "Math" || name === "Object" || name === "Array" || name === "Intl") return [T("pureNs", { name })];
    if (name === "Date") return [T("pureCtor", { name })];
    if (PURE_FNS.has(name)) return [T("pureFn", { name, passthrough: true })];
    if (name === "Promise") return [T("promiseNs")];
    return [UNKNOWN];
  };

  // ---------- provenance (ROOT-CAUSE 3.2, T2: "unknown is never safe") ----------
  // classOf(v) -> "taint" | "clean" | "db" | "handled" | "unknown". Only a value with positive proof is "clean":
  // literal syntax, an environment value, the caller's own identity (getUser / getClaims / withSupabase), a webhook
  // event whose check fails closed, the caller's own bearer token, a pure built-in over clean inputs (Date, Math,
  // crypto.randomUUID...), code (a function or class) and plain data imported from a JSON file. "db" is a query
  // result: check C decides it from the call that produced it. "handled" is a value with its own reading limit
  // (an unbound parameter, `this`, a context store). Nested request values that taintOf can't report (inside an
  // array element's object) are unknown, never clean.
  const CLEAN_KINDS = new Set(["clean", "fn", "cls", "data", "authHeader", "authHeaderMethod", "authResult", "authError", "user", "userField", "pureFn", "pureNs", "pureCtor"]);
  const classOf = (v, depth = 0, level = 0) => {
    if (!v) return "unknown";
    if (v.k === "taint" || v.k === "taintMethod" || v.k === "decoded") return "taint";
    if (v.k === "lit") return v.synth ? "unknown" : "clean";
    if (v.k === "env") return typeof v.name === "string" && v.name !== "?" ? "clean" : "unknown";
    if (CLEAN_KINDS.has(v.k)) return "clean";
    if (v.k === "dbResult") return "db";
    if (v.k === "verifiedEvent") return v.verification?.failsClosed === true ? "clean" : "taint";
    if (v.k === "param" || v.k === "thisVal" || v.k === "ctxStore") return "handled";
    if (v.k === "str") return level > 4 ? "unknown" : joinClass(v.parts.map((p) => classOf(p, depth, level + 1)));
    if (v.k === "array") return level > 3 ? "unknown" : nested(joinClass(v.parts.map((p) => classOf(p, depth, level + 1))));
    if (v.k === "obj") {
      if (v.spreadTaint) return "taint";
      if (level > 3) return "unknown";
      const cs = [];
      for (const p of v.props.values()) cs.push(p.node?.type === "ObjectMethod" ? "clean" : joinClass(evaluate(p.node, p.env, depth + 1).map((x) => classOf(x, depth, level + 1))));
      for (const x of v.opaque ?? []) cs.push(classOf(x, depth, level + 1));
      // What the object turns into when a sink sends it as text (toString, valueOf, toJSON...).
      for (const x of coerceAll(v, depth)) cs.push(classOf(x, depth, level + 1));
      return nested(joinClass(cs));
    }
    return "unknown";
  };
  // The weakest class of a set: unknown < taint < handled < db < clean.
  const RANK_CLASS = { unknown: 0, taint: 1, handled: 2, db: 3, clean: 4 };
  const joinClass = (cs) => cs.reduce((a, c) => (RANK_CLASS[c] < RANK_CLASS[a] ? c : a), "clean");
  const nested = (c) => (c === "taint" ? "unknown" : c);
  // The result of a computation over these operand values (arithmetic, a pure built-in): request values are carried
  // by mergeTaint; query results, the caller's identity and plain literals pass through when passthrough is set;
  // an operand that isn't proven makes the result unknown; otherwise the result is a proven ("clean") value.
  const derivedFrom = (vals, passthrough = false) => {
    const out = [];
    let unknown = false;
    for (const v0 of vals) {
      const v = sourceObjectTaint(v0, null) ?? v0;
      if (v.k === "fn") continue;
      const c = classOf(v);
      if (c === "taint") continue;
      if (c === "unknown") unknown = true;
      else if (c === "db" || c === "handled" || (passthrough && c === "clean" && (v.k === "lit" || v.k === "env" || v.k === "userField" || v.k === "str" || v.k === "verifiedEvent"))) out.push(v);
    }
    if (unknown) out.push(UNKNOWN);
    if (!out.length) out.push(T("clean"));
    return out;
  };

  // T3, privileged escape: the Supabase secret key (an env name that says Supabase or service role, or a literal secret
  // key) or a database URL handed to code Rolelock doesn't model: an argument of a remote library call or
  // constructor, or createClient options outside the headers it reads. Another service's secret (STRIPE_SECRET_KEY)
  // sent to that service is not an escape. Every T3 site is a reading limit (privileged-escape).
  FA.escapes = [];
  const supabaseSecretEnv = (name) => {
    const up = String(name ?? "").toUpperCase();
    return (classifyEnv(up) === "secret" && /SUPABASE|SERVICE_ROLE|(^|_)SB_/.test(up)) || DB_URL_ENV.some((p) => up.includes(p));
  };
  const privilegedValue = (vals, level = 0) => vals.some((v) => (v.k === "env" && supabaseSecretEnv(v.name)) || (v.k === "lit" && literalKeyPrivilege(v.value)?.privilege === "secret") || (v.k === "str" && level < 4 && privilegedValue(v.parts, level + 1)));
  const rootIdentOf = (n) => {
    let c = unwrap(n);
    for (let i = 0; i < 12 && isMember(c); i++) c = unwrap(c.object);
    return c?.type === "Identifier" ? c : null;
  };
  const SKIP_KEYS = new Set(["loc", "start", "end", "extra", "leadingComments", "trailingComments", "innerComments", "typeAnnotation", "returnType", "typeParameters"]);
  // (30 Nov 2026, BUG-3) A value that reads fully as rows a query returned is data, not the key: rows of a plain table,
  // or what auth.admin returns. The code that made the client for that query is not walked into from it. Rows from an
  // rpc, storage, a table or schema whose name says secret, vault, key, credential, token, config or setting, or a
  // query Rolelock has no record of, are walked as before (the key may be stored there and read back).
  const SECRETISH_TABLE = /secret|vault|key|cred|token|config|setting|env/i;
  const syntacticReadRows = (node) => {
    // The chain unrolled here (unroll() is defined further down and may not exist yet when this runs).
    const st = [];
    let cur = node;
    for (let i = 0; i < 40 && cur && isCall(unwrap(cur)); i++) {
      const c = unwrap(cur);
      const callee = unwrap(c.callee);
      if (!isMember(callee)) break;
      st.unshift({ method: propName(callee), args: c.arguments, computed: callee.computed && propName(callee) == null });
      cur = callee.object;
    }
    const u = { root: cur ? unwrap(cur) : null };
    const t = st[0]?.method === "from" && st[0].args?.[0]?.type === "StringLiteral" ? st[0].args[0].value : null;
    if (!t || SECRETISH_TABLE.test(t) || st.some((x) => x.computed || ["insert", "update", "upsert", "rpc", "schema"].includes(x.method))) return false;
    if (!st.some((x) => x.method === "select" || x.method === "delete")) return false;
    const b = u.root?.type === "Identifier" ? bindingOf(u.root) : null;
    let init = b && b.kind === "const" && !b.path?.length ? b.init : null;
    for (let i = 0; i < 4 && init && ["TSNonNullExpression", "TSAsExpression", "TSSatisfiesExpression", "ParenthesizedExpression", "AwaitExpression"].includes(init.type); i++) init = init.expression ?? init.argument;
    const c = init && isCall(init) ? unwrap(init.callee) : null;
    return (c?.type === "Identifier" ? c.name : isMember(c) ? propName(c) : null) === "createClient";
  };
  const queryRows = (vals) =>
    vals.length > 0 &&
    vals.every((v) => {
      if (v.k !== "dbResult" || !v.node) return false;
      const recs = FA.calls.filter((c) => c.node === v.node);
      // (30 Nov 2026, review) Asked before the records exist (a value read while handlers are found): the chain is read
      // from its syntax the way its record would be: <client>.from("<plain table>")...select() or .delete(), nothing that
      // writes, no rpc, no schema, no computed step, on a const made by createClient right there.
      if (!recs.length) return syntacticReadRows(v.node);
      // (30 Nov 2026, review) Reads only: what an insert, update or upsert hands back is the payload, which may be the key.
      return recs.length > 0 && recs.every((c) => (c.admin && c.admin.known) || (["select", "delete"].includes(c.op) && typeof c.table?.name === "string" && !SECRETISH_TABLE.test(c.table.name) && !(c.steps ?? []).some((s) => s.method === "schema")));
    });
  // (30 Nov 2026, review) Rows are data only while nothing can put the key into them after the query: every use of the
  // binding they sit in must be a plain read (row.x, row?.x.y, !row, row === null, an arithmetic or template operand,
  // a condition) or an argument of the very call being checked (site). An alias (const r2 = row), a write (row.k = ...,
  // Object.assign(row, ...), Reflect.set(row, ...), rows.push(...), rows.forEach(...)), a method call on the rows or a
  // field of them (row.items.push(...)), a field handed to another call, a computed key or a return falls back to the
  // old walk, which follows the rows to the client and its key.
  const ROW_WRAPS = new Set(["TSNonNullExpression", "TSAsExpression", "TSSatisfiesExpression", "TSTypeAssertion", "ParenthesizedExpression", "AwaitExpression"]);
  // Every reference to each binding of a module (the declaring identifier, member property names and object keys
  // left out), built once per module. null when the module is too big to walk.
  const refIndex = new Map();
  const refsOf = (b) => {
    const mod = b?.id ? modOfNode.get(b.id) : null;
    if (!mod) return null;
    let idx = refIndex.get(mod);
    if (!idx) {
      idx = new Map();
      const done = walkNodes(mod.ast.program, (x, parent) => {
        if (x.type !== "Identifier") return;
        if (parent && isMember(parent) && parent.property === x && !parent.computed) return;
        if (parent && (parent.type === "ObjectProperty" || parent.type === "ObjectMethod") && parent.key === x && !parent.computed && !parent.shorthand) return;
        const bb = bindingOf(x);
        if (!bb || x === bb.id) return;
        if (!idx.has(bb)) idx.set(bb, []);
        idx.get(bb).push(x);
      });
      if (!done) idx = null;
      refIndex.set(mod, idx);
    }
    return idx ? idx.get(b) ?? [] : null;
  };
  // A reference climbed to the whole expression it is read through: wrappers (x!, x as T, await x, (x)) and member
  // reads (x.a.b, x["a"]). computed: a computed key that is not a literal was met on the way.
  const useOf = (ref) => {
    let m = ref;
    let p = parentNode(m);
    let computed = false;
    for (let i = 0; i < 32 && p; i++) {
      if (ROW_WRAPS.has(p.type)) m = p;
      else if (isMember(p) && p.object === m) {
        if (p.computed && p.property?.type !== "StringLiteral" && p.property?.type !== "NumericLiteral") computed = true;
        m = p;
      } else break;
      p = parentNode(m);
    }
    return { m, p, computed };
  };
  const inTest = (n0) => {
    let n = n0;
    let p = parentNode(n);
    for (let i = 0; i < 16 && p && (ROW_WRAPS.has(p.type) || p.type === "LogicalExpression" || (p.type === "UnaryExpression" && p.operator === "!")); i++) {
      n = p;
      p = parentNode(n);
    }
    return !!p && (p.type === "IfStatement" || p.type === "WhileStatement" || p.type === "DoWhileStatement" || p.type === "ConditionalExpression" || p.type === "ForStatement") && p.test === n;
  };
  // (30 Nov 2026, review) Rows are data only while nothing can put the key into them after the query: every use of the
  // binding they sit in must be a plain read (row.x, row?.x.y, !row, row === null, an arithmetic or template operand,
  // a condition) or an argument of the very call being checked (site). An alias (const r2 = row), a write (row.k = ...,
  // Object.assign(row, ...), Reflect.set(row, ...), rows.push(...), rows.forEach(...)), a method call on the rows or a
  // field of them (row.items.push(...)), a field handed to another call, a computed key or a return falls back to the
  // old walk (raw), which follows the rows to the client and its key.
  const confinedCache = new Map();
  const confinedRows = (b, site) => {
    const ck = confinedCache.get(b);
    if (ck && ck.has(site)) return ck.get(site);
    const refs = b && (b.kind === "const" || b.kind === "let" || b.kind === "var") ? refsOf(b) : null;
    let ok = !!refs;
    for (const ref of refs ?? []) {
      const { m, p, computed } = useOf(ref);
      if (computed || !p) ok = false;
      else if ((isCall(p) || p.type === "NewExpression") && (p.arguments ?? []).includes(m)) ok = p === site;
      else if (p.type === "BinaryExpression" || p.type === "TemplateLiteral" || (p.type === "UnaryExpression" && p.operator !== "delete")) ok = true;
      else ok = inTest(m);
      if (!ok) break;
    }
    if (!confinedCache.has(b)) confinedCache.set(b, new Map());
    confinedCache.get(b).set(site, ok);
    return ok;
  };
  // (30 Nov 2026, review) The key is confined when every place the code reads the Supabase secret key (an env read
  // whose name says so, an env read whose name can't be read, the whole env, a secret-key literal) is the key argument
  // of createClient, directly or through a const used only there. Then nothing in the code can put the key into rows a
  // query returned, however they are copied or changed.
  let keyConfinedMemo = null;
  const CC_WRAPS = new Set(["TSNonNullExpression", "TSAsExpression", "TSSatisfiesExpression", "ParenthesizedExpression"]);
  const keyArgOfCreateClient = (n0) => {
    let n = n0;
    let p = parentNode(n);
    for (let i = 0; i < 8 && p && (CC_WRAPS.has(p.type) || (p.type === "LogicalExpression" && p.left === n && (p.right?.type === "StringLiteral" || (p.right?.type === "TemplateLiteral" && !p.right.expressions.length)))); i++) {
      n = p;
      p = parentNode(n);
    }
    if (!p) return { n, p: null, ok: false };
    const c = unwrap(p.callee);
    const nm = c?.type === "Identifier" ? c.name : isMember(c) ? propName(c) : null;
    return { n, p, ok: (isCall(p) || p.type === "NewExpression") && nm === "createClient" && p.arguments?.[1] === n };
  };
  // A use of the key's const that hands nothing of it on: the createClient key argument, a presence test
  // (if (!key), key ? a : b, !key, typeof key, key === undefined) or its length.
  const keyRefOk = (r) => {
    const k = keyArgOfCreateClient(r);
    if (k.ok) return true;
    const { n, p } = k;
    if (!p) return false;
    if (p.type === "UnaryExpression" && (p.operator === "!" || p.operator === "typeof")) return true;
    if (isMember(p) && p.object === n && !p.computed && propName(p) === "length") return true;
    if (p.type === "BinaryExpression" && ["===", "!==", "==", "!="].includes(p.operator)) {
      const o = p.left === n ? p.right : p.left;
      return o?.type === "NullLiteral" || o?.type === "StringLiteral" || (o?.type === "Identifier" && o.name === "undefined");
    }
    return inTest(n);
  };
  const keyConfined = () => {
    if (keyConfinedMemo !== null) return keyConfinedMemo;
    let ok = true;
    for (const mod of mods.values()) {
      const done = walkNodes(mod.ast.program, (x, parent) => {
        if (!ok) return false;
        let src = null;
        if (x.type === "StringLiteral" && literalKeyPrivilege(x.value)?.privilege === "secret") src = x;
        else if (isMember(x) && propName(x) === "env") {
          // X.env.get("NAME") / X.env.NAME / X.env["NAME"]: a source when the name says Supabase secret, or can't be read.
          const top = parent && isMember(parent) && parent.object === x ? parent : null;
          const pn = top ? propName(top) : null;
          if (!top || pn == null || pn === "toObject") src = x;
          else if (pn === "get" || pn === "has") {
            const call = parentNode(top);
            const a0 = isCall(call) && call.callee === top ? call.arguments?.[0] : null;
            const name = a0?.type === "StringLiteral" ? a0.value : a0?.type === "TemplateLiteral" && !a0.expressions.length ? a0.quasis[0]?.value?.cooked : null;
            if (name == null) src = call ?? top;
            else if (pn === "get" && supabaseSecretEnv(name)) src = call;
          } else if (supabaseSecretEnv(pn)) src = top;
        }
        if (!src) return;
        const k = keyArgOfCreateClient(src);
        if (k.ok) return;
        if (k.p?.type === "VariableDeclarator" && k.p.init === k.n && k.p.id?.type === "Identifier") {
          const b = bindingOf(k.p.id);
          const refs = b && b.kind === "const" ? refsOf(b) : null;
          if (refs && refs.every(keyRefOk)) return;
        }
        ok = false;
        return false;
      });
      if (!done) ok = false;
      if (!ok) break;
    }
    keyConfinedMemo = ok;
    return ok;
  };
  // (30 Nov 2026, review) Where else a value may get the key after it was made: the other arguments of a call it is
  // handed to (Object.assign(o, { k }), Reflect.set(o, "k", key), stamp(o) and stamp's own body), the arguments of a
  // method called on it or on a field of it (rows.push({ k }), rows.forEach((r) => { r.k = key })), and the names it
  // is copied into (const r2 = o; r2.k = key). The call being checked (site) is left out.
  const mutationSites = (b, site) => {
    const out = [];
    if (!b || !(b.kind === "const" || b.kind === "let" || b.kind === "var")) return out; // imports, functions, classes: not data
    for (const ref of refsOf(b) ?? []) {
      const { m, p } = useOf(ref);
      if (!p) continue;
      if ((isCall(p) || p.type === "NewExpression") && p !== site && ((p.arguments ?? []).includes(m) || p.callee === m)) {
        for (const a of p.arguments ?? []) if (a !== m) out.push(a.type === "SpreadElement" ? a.argument : a);
        const c = unwrap(p.callee);
        const cb = c?.type === "Identifier" ? bindingOf(c) : null;
        if (cb?.fnNode) out.push(cb.fnNode);
        else if (cb?.init && (cb.init.type === "ArrowFunctionExpression" || cb.init.type === "FunctionExpression")) out.push(cb.init);
      } else if (p.type === "VariableDeclarator" && p.init === m && p.id?.type === "Identifier") out.push(p.id);
      else if (p.type === "AssignmentExpression" && p.right === m && p.left?.type === "Identifier") out.push(p.left);
    }
    return out;
  };
  // A binding initialised straight from a recorded read query (const { data: rows } = await db.from("t").select()...),
  // told from the records alone: evaluating the initialiser here could run other checks before the records exist.
  const recordedRowsInit = (init) => {
    let x = init;
    for (let i = 0; i < 8 && x && (ROW_WRAPS.has(x.type) || isMember(x)); i++) x = isMember(x) ? x.object : x.type === "AwaitExpression" ? x.argument : x.expression;
    return !!x && isCall(x) && queryRows([{ k: "dbResult", node: x }]);
  };
  // rowsAreData: rows any query returned are data, never walked (only when the key never leaves createClient).
  function secretInside(node, env, site = null, rowsAreData = false) {
    const stack = [{ n: node, env }];
    const seenB = new Set();
    let visited = 0;
    while (stack.length && visited < 400) {
      const { n, env: e, rowsOnly, raw } = stack.pop();
      const x = unwrap(n);
      if (!x || typeof x !== "object" || typeof x.type !== "string") continue;
      visited++;
      const ev = x.type === "Identifier" || isMember(x) || isCall(x) || x.type === "TemplateLiteral" || x.type === "AwaitExpression" ? evaluate(x, e) : null;
      if (ev && privilegedValue(ev)) return true;
      // (round 10) The whole environment handed on as a value (Deno.env, Deno.env.toObject(), process.env), not read
      // through (Deno.env.get("X")), holds the key too: whoever gets it can read SUPABASE_SERVICE_ROLE_KEY.
      if (ev && ev.some((v) => v.k === "envObj" || v.k === "denoEnv")) {
        const px = parentNode(x);
        if (!(px && isMember(px) && px.object === x) && !(px && isCall(px) && px.callee === x)) return true;
      }
      // (round 10) ...and only rows of a plain-table read (queryRows): an rpc's result or a vault, secret or settings
      // table can hand back the key itself.
      if (rowsAreData && ev && ev.length && queryRows(ev)) continue;
      // raw: read as before BUG-3 (rows a query returned are walked back to the client), for rows whose binding is not
      // confined (confinedRows) and everything under them.
      const rows = !raw && (rowsOnly || (ev && queryRows(ev)));
      if (rows && x.type !== "Identifier") {
        // row.hash, data[0].k: only writes into the row's own binding are still read (row.k = <key>). A method call on
        // the rows (row.hash.concat(key)) and a computed key (row[key]) still hand their own arguments on: those are
        // read as before. An awaited recorded query hands on rows; its filter values go to the database.
        let m = x;
        for (let i = 0; i < 24 && (isCall(m) || isMember(m)); i++) {
          if (isCall(m)) {
            for (const a of m.arguments ?? []) stack.push({ n: a.type === "SpreadElement" ? a.argument : a, env: e, raw });
            m = unwrap(m.callee);
          } else {
            if (m.computed) stack.push({ n: m.property, env: e, raw });
            m = unwrap(m.object);
          }
        }
        if (m?.type === "Identifier") stack.push({ n: m, env: e, rowsOnly: true });
        continue;
      }
      if (x.type === "Identifier") {
        const b = bindingOf(x);
        if (b && !seenB.has(b)) {
          seenB.add(b);
          const isVar = b.kind === "const" || b.kind === "let" || b.kind === "var";
          // Rows the binding holds (read as rows here, or made by a recorded query) are short-circuited only while the
          // binding is confined or the key never leaves createClient; otherwise they are walked as before (raw).
          const holdsRows = !raw && isVar && (rows || recordedRowsInit(b.init));
          const confined = holdsRows && (confinedRows(b, site) || keyConfined());
          const trusted = rows && confined;
          if (!trusted && b.init && isVar) stack.push({ n: b.init, env: null, raw: raw || (holdsRows && !confined) });
          // A key confined to createClient can't be put into the value by any of these.
          if (!keyConfined()) for (const mnode of mutationSites(b, site)) stack.push({ n: mnode, env: null, raw: true });
          // o.global.headers.Authorization = ... written after the object was made (v10j).
          for (const w of modOfNode.get(x)?.scopes.memberWrites ?? []) {
            const r = rootIdentOf(w.object);
            if (r && bindingOf(r) === b && w.node?.right) stack.push({ n: w.node.right, env: null, raw });
          }
        }
        continue;
      }
      for (const k of Object.keys(x)) {
        if (SKIP_KEYS.has(k)) continue;
        const c = x[k];
        if (Array.isArray(c)) {
          for (const y of c) if (y && typeof y.type === "string") stack.push({ n: y, env: e, raw });
        } else if (c && typeof c.type === "string") stack.push({ n: c, env: e, raw });
      }
    }
    return stack.length > 0; // too big to read through: not proven free of the key
  }
  const escape = (node) => {
    const w = where(node);
    if (!FA.escapes.some((x) => x.where === w)) FA.escapes.push({ kind: "T3", node, where: w, file: modOfNode.get(node)?.path ?? null, line: node.loc?.start.line ?? 0, col: node.loc?.start.column ?? 0 });
    FA.touchesPrivileged = true;
    partial("privileged-escape", node);
  };
  function escapeCheck(n, env) {
    const real = origin(n);
    if (FA.escapes.some((x) => x.node === real)) return;
    if ((n.arguments ?? []).some((a) => a && secretInside(a.type === "SpreadElement" ? a.argument : a, env, n))) escape(real);
  }

  const evalBinding = (b, env, depth) => {
    if (env && env.has(b)) {
      const e = env.get(b);
      return projectPath(evaluate(e.node, e.env, depth + 1), b.path ?? [], depth);
    }
    if (handlerParams.has(b)) {
      const hv = handlerParams.get(b);
      return projectPath(Array.isArray(hv) ? hv : [hv], b.path ?? [], depth);
    }
    if (evaluating.has(b)) {
      // A cycle. It narrows the result of every binding read since b went on the stack, b included only when b is
      // not the one being finished: a binding that refers to itself (s = s.replace(...)) reads the same everywhere.
      cycleLow = Math.min(cycleLow, evaluating.get(b));
      return [UNKNOWN];
    }
    const envKey = env && env.size ? env : NO_ENV;
    const hit = bindingCache.get(envKey)?.get(b);
    if (hit) return hit.slice();
    const myIndex = stackSize;
    const epochBefore = handlerEpoch;
    const savedLow = cycleLow;
    cycleLow = Infinity;
    let out;
    let subLow;
    try {
      out = evalBindingRead(b, env, depth, myIndex);
    } finally {
      subLow = cycleLow;
      cycleLow = Math.min(savedLow, subLow);
    }
    if (handlerEpoch === epochBefore && subLow >= myIndex) {
      if (!bindingCache.has(envKey)) bindingCache.set(envKey, new Map());
      bindingCache.get(envKey).set(b, out.slice());
    }
    return out;
  };

  // The value an import (or a member of a local namespace import) resolves to.
  const exportValue = (r, depth) => {
    if (r.kind === "remote") return [remoteValue(r.spec, r.name)];
    if (r.kind === "value") return r.node ? evaluate(r.node, null, depth + 1) : [UNKNOWN];
    if (r.kind === "binding") return evalBinding(r.binding, null, depth + 1);
    if (r.kind === "namespace") return [T("localNs", { mod: r.mod })];
    if (r.kind === "data") return [T("data")];
    return [T("unresolvedImport", r.missingExport ? { missing: true } : {})];
  };

  const evalBindingRead = (b, env, depth, myIndex) => {
    evaluating.set(b, myIndex);
    stackSize++;
    try {
      switch (b.kind) {
        case "import":
          return exportValue(resolveImport(b), depth);
        case "function":
          return [T("fn", { node: b.fnNode, env: null })];
        case "class":
          return b.declNode ? [T("cls", { node: b.declNode })] : [UNKNOWN];
        case "param": {
          // (added for Check C) the element parameter of an array callback: body.ids.map((id) => ...)
          const el = iterationParam(b, env, depth);
          return el ? projectPath(el, b.path ?? [], depth) : [T("param", { binding: b })];
        }
        case "const":
        case "let":
        case "var": {
          // (added for Check C) for (const id of body.ids): the loop variable holds the iterated elements.
          // (changed for Check C) a local binding inside a helper read per call site sees that site's parameter
          // values (env), so `const token = req.headers...` inside requireUser(req) is read like the handler's req.
          // env only maps the helper's own parameters, so bindings elsewhere are unaffected.
          const loop = b.init ? null : loopSource(b, env, depth);
          let out = b.init ? projectPath(evaluate(b.init, env, depth + 1), b.path ?? [], depth) : loop ? projectPath(loop, b.path ?? [], depth) : [];
          for (const a of b.assignments) {
            const vals = a.type === "UpdateExpression" ? [T("lit", { value: 0 })] : evaluate(a, env, depth + 1);
            out.push(...vals);
            // for (const u of users) { if (u.email === email) target = u; }: a row picked out of a list by a test on a
            // request value is chosen by the caller (Hunt round 2, H2-8).
            // A counter moved inside such a loop (i++ until users[i] matches) is picked the same way (v8g).
            if (vals.some((v) => v.k === "dbResult") || a.type === "UpdateExpression") {
              const t = pickedByTest(a, env, depth, b);
              if (t) out.push(t);
            } else if (a.type !== "UpdateExpression" && !(a.type === "AssignmentExpression" && a.operator !== "=") && inRowPass(a, [a.type === "AssignmentExpression" ? a.right : a], env, depth)) {
              // (30 Nov 2026) So is a value holding a part of a row, set inside a pass over those rows: target =
              // { id: u.id, owner: u.user_id }, [u.id], `${u.id}` (a row's fields copied out were proven before).
              const t = pickedByTest(a, env, depth, b, true);
              if (t) out.push(t);
            }
          }
          // (added for Check C) obj.key = value after the declaration: the object holds those keys too.
          const writes = directWritesTo(b);
          if (writes.length) out = out.map((v) => (v.k === "obj" ? withWrites(v, writes, env, depth) : v.k === "array" ? T("array", { parts: [...v.parts, ...writes.flatMap((w) => evaluate(w.node.right, env, depth + 1))] }) : v));
          // (30 Nov 2026) hit.owner = u.user_id under a test on a request value picks that row too (H2-8): every key
          // read from the object then carries the request value (which key the test filled isn't tracked).
          const pickedWrites = writes.filter((w) => underTest(w.node) && inRowPass(w.node, [w.node.right], env, depth)).map((w) => pickedByTest(w.node, env, depth, b, true)).filter(Boolean);
          if (pickedWrites.length) out = out.map((v) => (v.k === "obj" ? T("obj", { ...v, pickTaint: mergeTaint([...(v.pickTaint ? [v.pickTaint] : []), ...pickedWrites]) }) : v));
          // (30 Nov 2026) ids.push(x), list.unshift(x), list.splice(i, 0, x) after the declaration: the array holds
          // those values too. Any other mutating call (fill, copyWithin, set, add, append...) makes it unknown.
          // Handed to another name (const a = ids) or to a local helper that changes that parameter
          // (fill(ids, body)): what it holds afterwards isn't known.
          if (out.some((v) => v.k === "array" || v.k === "obj") && escapesTo(b)) out.push(UNKNOWN);
          const muts = mutatingCallsOn(b);
          if (muts.length) {
            const added = muts.flatMap((m) => (m.method === "push" || m.method === "unshift" ? m.args : m.method === "splice" ? m.args.slice(2) : [])).flatMap((a) => (a.type === "SpreadElement" ? elementsOf(evaluate(a.argument, env, depth + 1)) : evaluate(a, env, depth + 1)));
            const opaque = muts.some((m) => !ARRAY_ADDERS.has(m.method));
            out = out.map((v) => (v.k === "array" ? T("array", { parts: [...v.parts, ...added, ...(opaque ? [UNKNOWN] : [])] }) : v.k === "obj" || v.k === "lit" ? v : v));
            if (opaque || out.some((v) => v.k !== "array" && v.k !== "obj")) out.push(...added, ...(opaque ? [UNKNOWN] : []));
            // A request value pushed in is reported like one written in the literal ([body.id]).
            const t = mergeTaint(added);
            if (t) out.push(t);
            // (30 Nov 2026) hits.push(u.id) under a test on a request value: the row pushed is picked by that value.
            for (const m of muts) {
              if (!(m.method === "push" || m.method === "unshift" || m.method === "splice") || !underTest(m.node)) continue;
              if (!inRowPass(m.node, m.args, env, depth)) continue;
              const p = pickedByTest(m.node, env, depth, b, true);
              if (p) out.push(p);
            }
          }
          return out.length ? out : [T("lit", { value: undefined })];
        }
        default:
          return [UNKNOWN];
      }
    } finally {
      evaluating.delete(b);
      stackSize--;
    }
  };

  // A computed key that is one known string ({ [COL]: v } with const COL = "id"), else null.
  function constKey(node, env, depth) {
    const vals = evaluate(node, env, depth + 1);
    return vals.length === 1 && vals[0].k === "lit" && !vals[0].synth && (typeof vals[0].value === "string" || typeof vals[0].value === "number") ? String(vals[0].value) : null;
  }
  // What a module's lookups search for, found in one walk and kept in reading order: plain calls (f(x)), method calls
  // (a.f(x)) and identifiers by name. Walking the whole program again for each helper and each binding made a function
  // folder of 850 KB take over a minute (25 Dec 2026). Only the tree is kept: what a name or a value is, is still read
  // on every lookup, in the same order.
  const moduleIndexes = new Map();
  const indexOf = (mod) => {
    let e = moduleIndexes.get(mod);
    if (!e) {
      e = { plain: [], methods: [], names: new Map(), complete: true };
      e.complete = walkNodes(mod.ast.program, (x) => {
        if (x.type === "Identifier") {
          const list = e.names.get(x.name);
          if (list) list.push(x);
          else e.names.set(x.name, [x]);
        } else if (isCall(x)) {
          const c = unwrap(x.callee);
          if (c.type === "Identifier") e.plain.push(x);
          else if (isMember(c)) e.methods.push(x);
        }
      });
      moduleIndexes.set(mod, e);
    }
    return e;
  };
  // Calls that change the value a binding holds in place: list.push(x), list.splice(...), set.add(x), map.set(k, v).
  const MUTATORS = new Set(["push", "unshift", "splice", "fill", "copyWithin", "set", "add", "append"]);
  const ARRAY_ADDERS = new Set(["push", "unshift", "splice"]);
  const mutationCache = new Map();
  const mutatingCallsOn = (b) => {
    if (mutationCache.has(b)) return mutationCache.get(b);
    const out = [];
    mutationCache.set(b, out);
    const mod = b.id ? modOfNode.get(b.id) : b.declNode ? modOfNode.get(b.declNode) : null;
    if (!mod) return out;
    for (const x of indexOf(mod).methods) {
      if (out.length > 50) break;
      const c = unwrap(x.callee);
      if (!MUTATORS.has(propName(c))) continue;
      const o = unwrap(c.object);
      if (o?.type === "Identifier" && o.name === b.name && bindingOf(o) === b) out.push({ method: propName(c), args: x.arguments, node: x });
    }
    return out;
  };
  const REORDERERS = new Set(["reverse", "sort", "shift", "pop", "splice", "unshift", "fill", "copyWithin"]);
  const reorderCache = new Map();
  const reorderedInPlace = (b) => {
    if (reorderCache.has(b)) return reorderCache.get(b);
    let found = false;
    const mod = b.id ? modOfNode.get(b.id) : b.declNode ? modOfNode.get(b.declNode) : null;
    for (const x of mod ? indexOf(mod).methods : []) {
      if (found) break;
      const c = unwrap(x.callee);
      if (!REORDERERS.has(propName(c))) continue;
      const o = unwrap(c.object);
      if (o?.type === "Identifier" && o.name === b.name && bindingOf(o) === b) found = true;
    }
    reorderCache.set(b, found);
    return found;
  };
  const bindingEscapeCache = new Map();
  const escapesTo = (b, level = 0) => {
    if (bindingEscapeCache.has(b)) return bindingEscapeCache.get(b);
    bindingEscapeCache.set(b, false);
    const mod = b.id ? modOfNode.get(b.id) : b.declNode ? modOfNode.get(b.declNode) : null;
    if (!mod || level > 3) return false;
    let found = false;
    for (const x of indexOf(mod).names.get(b.name) ?? []) {
      if (found) break;
      if (bindingOf(x) !== b) continue;
      const p = parentNode(x);
      if ((p?.type === "VariableDeclarator" && p.init === x) || (p?.type === "AssignmentExpression" && p.right === x)) found = true;
      else if (isCall(p) && p.arguments.includes(x) && unwrap(p.callee)?.type === "Identifier") {
        const i = p.arguments.indexOf(x);
        for (const v of evaluate(unwrap(p.callee))) {
          if (v.k !== "fn" || !v.node?.params) continue;
          const prm = v.node.params[i];
          if (!prm || prm.type !== "Identifier") found = true;
          else {
            const pb = bindingOf(prm);
            if (!pb || mutatingCallsOn(pb).length || directWritesTo(pb).length || escapesTo(pb, level + 1)) found = true;
          }
        }
      }
    }
    bindingEscapeCache.set(b, found);
    return found;
  };
  // Property writes whose object is exactly this binding (filter.id = x, filter["id"] = x).
  const directWritesTo = (b) => {
    const mod = b.id ? modOfNode.get(b.id) : b.declNode ? modOfNode.get(b.declNode) : null;
    if (!mod) return [];
    return mod.scopes.memberWrites.filter((w) => w.object?.type === "Identifier" && w.object.name === b.name && bindingOf(w.object) === b);
  };
  const withWrites = (v, writes, env, depth) => {
    const props = new Map(v.props);
    const extra = [];
    for (const w of writes) {
      const key = !w.computed ? w.property?.name ?? null : w.property?.type === "StringLiteral" ? w.property.value : null;
      if (key != null) props.set(key, { node: w.node.right, env });
      else extra.push(...evaluate(w.node.right, env, depth + 1)); // a dynamic key: any key may hold the value
    }
    const spreadTaint = mergeTaint([...(v.spreadTaint ? [v.spreadTaint] : []), ...extra]);
    const opaque = [...(v.opaque ?? []), ...extra.filter((x) => x.k !== "taint" && x.k !== "taintMethod")];
    return T("obj", { props, node: v.node, spreadTaint, ...(opaque.length ? { opaque } : {}) });
  };
  // Elements of an iterated value: a request value stays a request value, an array gives its parts.
  // An element of a request list is its own value (Hunt round 4, H4-8): field <list>.[] and the place it was taken
  // (pick), so a check on one element never clears the whole list, a sibling, or an element of another loop.
  const elementsOf = (vals, pick = null) => vals.flatMap((v) => (sourceObjectTaint(v, null) ? [sourceObjectTaint(v, null)] : v.k === "taint" ? [withPick(v, "[]", pick)] : v.k === "taintMethod" ? [withPick(v.asField ?? v.t, "[]", pick)] : v.k === "obj" && v.spreadTaint ? [v.spreadTaint] : v.k === "array" ? v.parts : v.k === "dbResult" ? [v] : [UNKNOWN]));
  const parentNode = (node) => modOfNode.get(node)?.scopes.parents.get(node) ?? null;
  const loopSource = (b, env, depth) => {
    const decl = b.declNode ? parentNode(b.declNode) : null;
    const loop = decl?.type === "VariableDeclaration" ? parentNode(decl) : null;
    if (!loop || loop.left !== decl) return null;
    if (loop.type === "ForOfStatement") return elementsOf(evaluate(loop.right, env, depth + 1), where(loop));
    if (loop.type === "ForInStatement") {
      const t = mergeTaint(evaluate(loop.right, env, depth + 1));
      return [t ?? T("lit", { value: "?" })];
    }
    return null;
  };
  const ITERATION_METHODS = new Set(["map", "forEach", "filter", "flatMap", "some", "every", "find", "findLast", "findIndex", "findLastIndex"]);
  const iterationParam = (b, env, depth) => {
    const fnNode = b.fnNode;
    const call = fnNode ? parentNode(fnNode) : null;
    if (!isCall(call) || !call.arguments.includes(fnNode)) return namedIterationParam(b, fnNode, call, env, depth);
    return iterationAt(b, fnNode, call, env, depth);
  };
  // (Round 11, 30 Nov 2026) A callback passed by name (const mk = (s) => ...; list.map(mk), or function mk(s) {...}):
  // its first parameter is an element of every list it is handed to, when every use of the name is such a callback
  // argument. Any other use (a direct call, a store, an export) leaves the parameter unfollowed, as before.
  const namedIterationParam = (b, fnNode, parent, env, depth) => {
    if (!fnNode || b.paramIndex !== 0) return null;
    const id = fnNode.type === "FunctionDeclaration" ? fnNode.id : parent?.type === "VariableDeclarator" && parent.init === fnNode && parent.id?.type === "Identifier" ? parent.id : null;
    const nb = id ? bindingOf(id) : null;
    if (!nb || (nb.assignments ?? []).length) return null;
    const refs = refsOf(nb);
    if (!refs || !refs.length || refs.length > 8) return null;
    const out = [];
    for (const ref of refs) {
      const c = parentNode(ref);
      if (!isCall(c) || !c.arguments.includes(ref)) return null;
      const el = iterationAt(b, ref, c, env, depth);
      if (!el) return null;
      out.push(...el);
    }
    return out;
  };
  const iterationAt = (b, fnNode, call, env, depth) => {
    const callee = unwrap(call.callee);
    if (!isMember(callee)) return null;
    // Array.from(list, (el) => ...): the mapper's first parameter is an element of list (round 11, 30 Nov 2026).
    if (propName(callee) === "from" && unwrap(callee.object)?.type === "Identifier" && unwrap(callee.object).name === "Array") {
      return b.paramIndex === 0 && call.arguments[1] === fnNode && call.arguments[0] ? elementsOf(evaluate(call.arguments[0], env, depth + 1), where(call)) : null;
    }
    const m = propName(callee);
    const elementIndex = m === "reduce" || m === "reduceRight" ? 1 : ITERATION_METHODS.has(m) ? 0 : -1;
    if (elementIndex < 0 || b.paramIndex !== elementIndex || call.arguments[0] !== fnNode) return null;
    return elementsOf(evaluate(callee.object, env, depth + 1), where(call));
  };

  const projectPath = (vals, path, depth) => {
    let cur = vals;
    for (const step of path) {
      if (step.rest || step.dynamic) cur = cur.map((v) => (v.k === "taint" ? v : v.k === "obj" ? (v.spreadTaint ?? UNKNOWN) : v.k === "envObj" ? T("envObj") : UNKNOWN));
      // const [a, b] = list: element i is <field>.i, as list[i] is (H4-8).
      else if (step.index != null) cur = cur.flatMap((v) => (v.k === "taint" ? [withField(v, String(step.index))] : v.k === "array" ? v.parts : [member(v, String(step.index), null, null, depth)].flat()));
      else cur = cur.flatMap((v) => member(v, step.key, null, null, depth));
    }
    return cur;
  };

  const PURE_LIBS = /(^|[:/])(@std\/uuid|uuid|nanoid|ulid|ulidx|@paralleldrive\/cuid2|date-fns|dayjs|luxon)(@[^/]*)?(\/|$)/;
  const remoteValue = (spec, name) => {
    const s = String(spec);
    if (s.includes("supabase-js") || s.includes("@supabase/supabase-js")) {
      // createClient, the SupabaseClient class (new SupabaseClient(url, key)) and the namespace or default import
      // (sb.createClient / sb["createClient"]) all make a client.
      if (name === "createClient" || name === "SupabaseClient") return T("createClient");
      if (name === "*" || name === "default") return T("remoteNs", { spec: s });
      return T("remote", { spec: s, name });
    }
    // Direct Postgres drivers (Hunt round 3, H3-7). postgres.js (npm:postgres, deno.land/x/postgresjs) exports a
    // factory; node-postgres (npm:pg) and deno-postgres (deno.land/x/postgres) export Pool and Client classes, reached
    // by a named, default or namespace import (pg.Pool, postgres.Client).
    const pgLib = postgresLib(s);
    if (pgLib === "postgres") return name === "*" ? T("remoteNs", { spec: s }) : T("pgFactory", { lib: "postgres" });
    if (pgLib === "pg") return name === "Pool" || name === "Client" ? T("pgFactory", { lib: "pg" }) : name === "*" || name === "default" ? T("remoteNs", { spec: s }) : T("remote", { spec: s, name });
    if (/@supabase\/storage-js/.test(s) && name === "StorageClient") return T("sbSubCtor", { sub: "storage", spec: s });
    if (/@supabase\/(auth-js|gotrue-js)/.test(s) && (name === "GoTrueAdminApi" || name === "AuthAdminApi")) return T("sbSubCtor", { sub: "admin", spec: s });
    if (name === "*") return T("remoteNs", { spec: s });
    if (s.includes("@supabase/server") || s.includes("supabase/server")) return name === "withSupabase" && !/\/adapters\//.test(s) ? T("withSupabase") : T("remote", { spec: s, name });
    // HTTP libraries (Hunt round 4, H4-10): a request through them is read like fetch.
    if (HTTP_LIB.test(s)) return T("httpLib", { spec: s });
    if (s.includes("jwt-decode") || s.includes("jwt_decode")) return T("jwtDecode");
    if (s.includes("stripe")) return T("stripeCtor");
    // (30 Nov 2026) Id and date libraries: what they return is computed from their arguments only (a new id, a date).
    if (PURE_LIBS.test(s)) return T("pureFn", { name: `${s}:${name}`, passthrough: false });
    if (s.includes("svix")) return name === "Webhook" ? T("svixCtor") : T("remote", { spec: s, name });
    if (s.includes("hono")) return name === "Hono" ? T("honoCtor") : T("remote", { spec: s, name });
    if (s.includes("oak")) return name === "Application" || name === "Router" ? T("oakCtor", { name }) : T("remote", { spec: s, name });
    if (s.includes("std") && s.includes("http") && name === "serve") return T("serveFn");
    if (s.includes("jose") && (name === "decodeJwt" || name === "decodeProtectedHeader")) return T("jwtDecode");
    if (s.includes("jose") && name === "jwtVerify") return T("jwtVerify");
    const jwt = jwtLibValue(s, name);
    if (jwt) return jwt;
    return T("remote", { spec: s, name });
  };
  // Which Postgres driver a specifier names: "postgres" (postgres.js), "pg" (node-postgres, deno-postgres) or null.
  const postgresLib = (spec) => {
    if (spec.includes("deno.land/x/postgresjs") || /(^|[:/@])postgres(@|$|\/)/.test(spec) && !spec.includes("deno.land/x/postgres@") && !spec.includes("deno.land/x/postgres/")) return "postgres";
    if (spec.includes("deno.land/x/postgres@") || spec.includes("deno.land/x/postgres/") || /(^|[:/@])pg(@|$|\/)/.test(spec) || /(^|[:/@])pg-pool(@|$|\/)/.test(spec)) return "pg";
    return null;
  };
  // djwt and jsonwebtoken (Hunt round 2, H2-10): decode() reads claims without checking the signature, verify() checks it.
  const jwtLibValue = (spec, name) => {
    if (!/(^|[:/@])(djwt|jsonwebtoken)(@|$|\/)/.test(spec)) return null;
    const last = String(name).split(".").pop();
    return last === "decode" ? T("jwtDecode") : last === "verify" ? T("jwtVerify") : null;
  };

  const taintSrc = (kind, field, node) => ({ kind, field: field ?? null, where: where(node), node });
  const nodeIds = new WeakMap();
  let nextNodeId = 0;
  const nodeId = (node) => {
    if (!node || typeof node !== "object") return "-";
    if (!nodeIds.has(node)) nodeIds.set(node, nextNodeId++);
    return nodeIds.get(node);
  };
  const srcKeys = new WeakMap(); // source -> its key: a source is never changed after it is made
  const srcKey = (src) => {
    let k = srcKeys.get(src);
    if (k === undefined) srcKeys.set(src, (k = `${src.kind}|${src.field ?? ""}|${nodeId(src.node)}|${src.pick ?? ""}`));
    return k;
  };
  const mergeTaint = (vals) => {
    // Sources are kept once each (same kind, field and place). Past MAX_SOURCES the read is partial: values are
    // never silently dropped.
    const sources = [];
    const seenSrc = new Set();
    const add = (list) => {
      for (const src of list) {
        const k = srcKey(src);
        if (seenSrc.has(k)) continue;
        seenSrc.add(k);
        if (sources.length >= MAX_SOURCES) {
          cutoffs++;
          partial("analysis-budget", null);
          return;
        }
        sources.push(src);
      }
    };
    for (const v of vals) if (v.k === "taint") add(v.sources);
    for (const v of vals) if (v.k === "obj" && v.spreadTaint) add(v.spreadTaint.sources);
    // (added for Check C) body.map or body.find used as a value, not called: still the request value.
    for (const v of vals) if (v.k === "taintMethod") add((v.asField ?? v.t).sources);
    return sources.length ? T("taint", { sources }) : null;
  };
  const withField = (t, name) => T("taint", { sources: t.sources.map((s) => ({ ...s, field: s.field ? `${s.field}.${name}` : name })) });
  // A projection whose position isn't known (find(), pop(), an element in a loop, get(<variable>)): the field says what
  // kind of part it is, and pick (the place it was taken) keeps two such parts apart (H4-7, H4-8). pick is not part of
  // the field, so finding ids don't move with line numbers.
  const withPick = (t, name, pick) => T("taint", { sources: t.sources.map((s) => ({ ...s, field: s.field ? `${s.field}.${name}` : name, ...(pick ? { pick } : {}) })) });
  const PART_METHODS = new Set(["find", "findLast", "pop", "shift", "filter", "map", "flat", "flatMap", "slice", "splice"]);
  const ARRAY_PART_METHODS = new Set(["map", "flatMap", "filter", "slice", "concat", "flat", "reverse", "toReversed", "sort", "toSorted", "find", "findLast", "at", "pop", "shift"]);

  const isClientish = (v) => v.k === "client" || v.k === "authNs" || v.k === "adminNs" || v.k === "storageNs" || v.k === "query" || v.k === "bucket";

  // member access on one abstract value
  const member = (o, name, node, env, depth) => {
    if ((name === "bind" || name === "call" || name === "apply") && BINDABLE.has(o.k)) return [T("bound", { target: o, how: name })];
    switch (o.k) {
      case "deno":
        return name === "env" ? [T("denoEnv")] : [UNKNOWN];
      case "process":
        return name === "env" ? [T("envObj")] : [UNKNOWN];
      case "envObj":
        return [T("env", { name })];
      case "req":
        if (name === "headers") return [T("headers")];
        if (name === "url") return [T("reqUrl")];
        // req.clone() is the same request; req.bytes() reads the body like arrayBuffer() (H1-9).
        if (name === "json" || name === "text" || name === "formData" || name === "arrayBuffer" || name === "blob" || name === "bytes" || name === "clone") return [T("reqMethod", { m: name })];
        if (name === "body") return [T("taint", { sources: [taintSrc("body", null, node)] })];
        if (name === "method") return [T("lit", { value: "?", synth: true })];
        if (name === "signal" || name === "cache" || name === "credentials" || name === "destination" || name === "mode" || name === "redirect" || name === "referrerPolicy" || name === "integrity" || name === "keepalive" || name === "bodyUsed") return [UNKNOWN];
        // Any other member of the request is still the caller's data (H1-9).
        return [T("taint", { sources: [taintSrc("body", name, node)] })];
      case "url":
        if (name === "searchParams") return [T("searchParams")];
        if (name === "pathname" || name === "href" || name === "search" || name === "hash") return [T("taint", { sources: [taintSrc(name === "pathname" ? "path" : "query", null, node)] })];
        return [UNKNOWN];
      case "reqUrl":
        return [T("taint", { sources: [taintSrc("query", null, node)] })];
      case "taint":
        // FormData / URLSearchParams .get(name): the field is the name read, not "get" (H4-7).
        if (name === "get" || name === "getAll") return [T("taintMethod", { t: o, m: name, asField: withField(o, name) })];
        return STRING_METHODS.has(name) ? [T("taintMethod", { t: o, m: name, asField: withField(o, name) })] : [withField(o, name)];
      case "obj": {
        const p = o.props.get(name);
        // pickTaint: a key filled under a test on a request value (hit.owner = u.owner inside if (u.tag === tag)).
        if (p) return o.pickTaint ? [...evaluate(p.node, p.env, depth + 1), o.pickTaint] : evaluate(p.node, p.env, depth + 1);
        return o.spreadTaint ? [withField(o.spreadTaint, name)] : o.pickTaint ? [UNKNOWN, o.pickTaint] : [UNKNOWN];
      }
      case "array":
        // (30 Nov 2026) The array methods whose result is made of the elements: (rows ?? []).map((r) => r.id) and
        // [a, b].filter(Boolean) stay arrays of what they hold (an empty array maps to an empty array). Other members
        // keep the old reading (the elements themselves).
        if (ARRAY_PART_METHODS.has(name)) return [T("arrayMethod", { arr: o, m: name })];
        return o.parts.length ? o.parts : [UNKNOWN];
      case "client":
        if (name === "auth") return [T("authNs", { client: o.client })];
        if (name === "storage") return [T("storageNs", { client: o.client })];
        if (name === "functions" || name === "realtime" || name === "channel") return [UNKNOWN];
        return [T("clientMethod", { client: o.client, m: name })];
      case "authNs":
        if (name === "admin") return [T("adminNs", { client: o.client })];
        return [T("authMethod", { client: o.client, m: name })];
      case "adminNs":
        return [T("adminMethod", { client: o.client, m: name })];
      case "storageNs":
        return [T("storageMethod", { client: o.client, m: name })];
      case "httpLib":
        return [T("httpLib", { spec: o.spec, m: name })];
      case "authResult":
        if (name === "data") return [o];
        if (name === "user" || name === "claims") return [T("user", { identity: o.identity })];
        if (name === "error") return [T("authError", { identity: o.identity })];
        return [UNKNOWN];
      case "user":
        if (name === "user") return [o];
        // (added for Check C) user_metadata is set by the user themselves, so it is a request value, never identity.
        if (name === "user_metadata" || name === "userMetadata" || name === "raw_user_meta_data") return [T("taint", { sources: [taintSrc("user-metadata", null, node)] })];
        return [T("userField", { identity: o.identity, field: name })];
      case "param":
        // (added for Check C) a field of a parameter we couldn't follow is still that parameter.
        return [o];
      case "ctxStore":
        // c.var.db: the value a middleware stored under that name (H2-7); a name we can't read stays unresolved.
        return o.name === undefined ? ctxStoreValues(name) : [o];
      case "lit":
        // (added for Check C) a field of null or undefined throws or is undefined: never a request value.
        if (o.value == null) return [T("lit", { value: undefined })];
        return o.synth ? [UNKNOWN] : [methodOf(o, name)];
      case "env":
        return typeof o.name === "string" && o.name !== "?" ? [methodOf(o, name)] : [UNKNOWN];
      case "keyMap":
        // JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS"))["default"]: whichever key is picked, it is one of that kind.
        return [T("env", { name: o.name })];
      case "userField":
        // (added for Check C) app_metadata is written only with the secret key: user.app_metadata.role stays identity.
        if (o.field === "app_metadata") return [T("userField", { identity: o.identity, field: `app_metadata.${name}` })];
        return [methodOf(o, name)];
      case "honoCtx":
        if (name === "req") return [T("honoReq")];
        if (name === "env") return [T("envObj")];
        // (added for Check C) values a middleware stored with c.set(): we can't see what was stored.
        if (name === "get") return [T("ctxStoreGet")];
        // c.set(key, value): read by name through ctxSets (the T3 sweep follows it, 30 Nov 2026).
        if (name === "set") return [T("ctxStoreSet")];
        if (name === "var" || name === "vars") return [T("ctxStore", { name: undefined })];
        if (name === "json" || name === "text") return [UNKNOWN];
        return [UNKNOWN];
      case "honoReq":
        // c.req.raw is the Request itself; c.req.url and c.req.path are the caller's (H1-11).
        if (name === "raw") return [T("req")];
        if (name === "url") return [T("taint", { sources: [taintSrc("query", null, node)] })];
        if (name === "path") return [T("taint", { sources: [taintSrc("path", null, node)] })];
        if (name === "method") return [T("lit", { value: "?", synth: true })];
        return [T("honoMethod", { m: name })];
      case "oakCtx":
        if (name === "request") return [T("oakRequest")];
        if (name === "params") return [T("taint", { sources: [taintSrc("path", null, node)] })];
        return [UNKNOWN];
      case "oakRequest":
        if (name === "body") return [T("taint", { sources: [taintSrc("body", null, node)] })];
        if (name === "url") return [T("url")];
        if (name === "headers") return [T("headers")];
        return [UNKNOWN];
      case "wrapperCtx":
        if (name === "supabaseAdmin") return [clientValue(node ?? o.node, { kind: "wrapper", privilege: "secret", keySource: { kind: "wrapper" } })];
        if (name === "supabase") return [clientValue(node ?? o.node, { kind: "wrapper", privilege: "user", keySource: { kind: "wrapper" } })];
        if (name === "body" || name === "json" || name === "input") return [T("taint", { sources: [taintSrc("wrapper-body", null, node)] })];
        // (28 Dec 2026) @supabase/server 1.x names the caller userClaims (id) and jwtClaims (sub).
        if (name === "user" || name === "claims" || name === "userClaims" || name === "jwtClaims") return [T("user", { identity: o.identity })];
        return [UNKNOWN];
      case "verifiedEvent":
        return [T("verifiedEvent", { verification: o.verification })];
      case "stripe":
        // (30 Nov 2026) stripe.subscriptions.retrieve(id), stripe.customers.list(...): a call to Stripe's API with this
        // server's own key. Its answer is as proven as the arguments it was asked with (stripeApi).
        return name === "webhooks" ? [T("stripeWebhooks")] : [T("stripeApi")];
      case "stripeApi":
        return [T("stripeApi")];
      case "stripeWebhooks":
        return name === "constructEvent" || name === "constructEventAsync" ? [T("webhookVerifyFn")] : [UNKNOWN];
      case "svix":
        return name === "verify" ? [T("webhookVerifyFn")] : [UNKNOWN];
      case "dbResult": {
        // (30 Nov 2026, BUG-1) The column a read picks: the first named property past the result envelope (data,
        // error, count, status) and array indexes (row.id, data[0].user_id, const { id } = row). Rule C asks it when
        // the result came from a write: a column the payload named hands that value back. A computed or unnamed read
        // keeps no column (every column). A later call on the value (row.id.toString()) is a new result with none.
        const col = o.col ?? (typeof name === "string" && name && !/^[0-9]{1,9}$/.test(name) && !DB_ENVELOPE.has(name) ? name : undefined);
        return [T("dbResult", { client: o.client, node: o.node ?? null, ...(col ? { col } : {}) })];
      }
      case "jsonNs":
        return [UNKNOWN];
      case "json":
        return name === "parse" ? [T("jsonParse")] : name === "stringify" ? [T("jsonStringify")] : [UNKNOWN];
      case "denoEnv":
        return name === "get" ? [T("envGet")] : name === "toObject" ? [T("envToObject")] : [UNKNOWN];
      case "headers":
        return name === "get" ? [T("headersGet")] : [UNKNOWN];
      case "searchParams":
        return name === "get" || name === "getAll" ? [T("searchGet")] : [UNKNOWN];
      case "reqMethod":
        return [UNKNOWN];
      case "authHeader":
        // A piece of the header is still the caller's header: header.split(" ")[1], match(...)?.[1], match(...).groups.
        // Supabase checks whatever piece it is given (25 Dec 2026: these read as "not from the header").
        return typeof name === "string" && /^([0-9]{1,9}|groups)$/.test(name) ? [T("authHeader")] : [T("authHeaderMethod", { m: name })];
      case "decoded":
        return [T("taint", { sources: [taintSrc("decoded-jwt", name, node)] })];
      case "honoApp":
      case "oakApp":
        return [T("appMethod", { app: o, m: name })];
      case "remoteNs":
        return [remoteValue(o.spec, name)];
      case "localNs":
        return exportValue(resolveExport(o.mod, name, new Set()), depth);
      case "remote":
        // A member of something a remote module exports (lib.admin, lib.helpers.make): still remote.
        return [jwtLibValue(o.spec, name) ?? T("remote", { spec: o.spec, name: `${o.name}.${name}` })];
      case "remoteResult":
        // What a remote helper returned, and its members (helper().auth.admin): still unknown remote values.
        return [o];
      case "cls": {
        // A local class (H1-12): its static methods and static fields. A static field is also every value written to
        // it later, Ctx.id = body.id anywhere or this.id = ... in a static method (verifier r2 v11e/v11f/v11j).
        const m = classMember(o.node, name, true);
        const out = m ? evaluate(m.node, null, depth + 1) : [];
        if (m && m.node.type === "ClassMethod") return out;
        for (const x of memberWrites(name)) {
          if (evaluate(unwrap(x.left.object), null, depth + 1).some((v) => v.k === "cls" && v.node === o.node)) out.push(...evaluate(x.right, null, depth + 1));
        }
        for (const el of o.node?.body?.body ?? []) {
          if (!el.static || (el.type !== "ClassMethod" && el.type !== "ClassPrivateMethod")) continue;
          walkNodes(el.body, (x) => {
            if (x !== el.body && isFunctionNode(x) && x.type !== "ArrowFunctionExpression") return false;
            if (x.type === "AssignmentExpression" && isMember(x.left) && unwrap(x.left.object)?.type === "ThisExpression" && propName(x.left) === name) out.push(...evaluate(x.right, null, depth + 1));
          });
        }
        return out.length ? out : [UNKNOWN];
      }
      case "inst":
        // An instance of a local class: its fields, methods, the constructor's this.<name> = ... writes and
        // parameter properties (bound to the arguments of the `new` that made it), and <instance>.<name> = ...
        // writes anywhere (Hunt round 2, H2-11). A name none of those give stays a this-value, never a clean unknown.
        return instMember(o, name, depth);
      case "thisVal":
        return [o];
      case "bucket":
        return [T("bucketMethod", { client: o.client, m: name, bucket: o })];
      case "query":
        // A step of a query chain (.select().eq()...): still a query on that client (30 Nov 2026). Awaited, it is a
        // query result that remembers the outermost call.
        return [T("query", { client: o.client, node: o.node ?? null, env: o.env ?? null })];
      // (30 Nov 2026) globalThis.fetch, window.Deno...: the global of that name.
      case "globalObj":
        return knownGlobal(name);
      case "pureNs":
      case "pureCtor":
        return [T("pureFn", { name: `${o.name}.${name}`, passthrough: o.name === "Object" || o.name === "Array" })];
      case "pureFn":
      case "clean":
        return [T("pureFn", { name, passthrough: false })];
      case "promiseNs":
        return ["all", "allSettled", "race", "any", "resolve"].includes(name) ? [T("promiseFn")] : [UNKNOWN];
      default:
        return [UNKNOWN];
    }
  };
  // A method of a proven value (a literal, an environment value, the caller's identity): the result is computed from
  // that value and the arguments. Methods that keep the value itself (toString, trim...) hand it through, so
  // user.id.toString() is still the caller's id and Deno.env.get(k).trim() still names k; any other method (slice,
  // split...) gives a derived value that is proven only when its arguments are.
  const SAME_VALUE_METHODS = new Set(["toString", "valueOf", "trim", "trimStart", "trimEnd", "toLowerCase"]);
  const methodOf = (o, name) => T("pureFn", { name, passthrough: false, recv: SAME_VALUE_METHODS.has(name) ? o : null });
  // fn.bind(x), fn.call(x, ...args), fn.apply(x, [args]) on a function or client method we model (30 Nov 2026).
  const BINDABLE = new Set(["fn", "fetchFn", "clientMethod", "storageMethod", "adminMethod", "bucketMethod", "authMethod", "httpLib"]);

  // A class member by name: { node } for a method (the method itself) or a field (its value). Instance members also
  // include `this.name = value` in the constructor. Private (#x) and computed keys are not read.
  const classMember = (clsNode, name, isStatic) => {
    for (const el of clsNode?.body?.body ?? []) {
      if (!!el.static !== isStatic || el.computed) continue;
      const key = el.key?.name ?? el.key?.value;
      if (key !== name) continue;
      if (el.type === "ClassMethod" && el.kind === "method") return { node: el };
      if (el.type === "ClassProperty" && el.value) return { node: el.value };
    }
    if (!isStatic) {
      const ctor = (clsNode?.body?.body ?? []).find((el) => el.type === "ClassMethod" && el.kind === "constructor");
      let found = null;
      if (ctor) walkNodes(ctor.body, (x) => {
        if (found) return false;
        if (x !== ctor.body && isFunctionNode(x) && x.type !== "ArrowFunctionExpression") return false;
        if (x.type === "AssignmentExpression" && x.operator === "=" && isMember(x.left) && unwrap(x.left.object)?.type === "ThisExpression" && propName(x.left) === name) found = { node: x.right };
      });
      if (found) return found;
    }
    return null;
  };

  // `this` (Hunt round 2, H2-11). In a class method it is every instance the files make with `new C(...)`; in a
  // method of an object literal it is that object. Anything else (a plain function, a class nobody constructs here,
  // a subclass, an object written to later) is a this-value: a reading limit if it reaches a privileged call.
  const thisCache = new Map();
  const thisValue = (n, depth) => {
    let child = n;
    let p = parentNode(n);
    while (p && !(isFunctionNode(p) && p.type !== "ArrowFunctionExpression") && p.type !== "ClassBody") {
      child = p;
      p = parentNode(p);
    }
    if (!p) return [T("thisVal")];
    if (p.type === "ClassBody") return classThis(parentNode(p), !!child.static, depth);
    if (p.type === "ClassMethod" || p.type === "ClassPrivateMethod") return classThis(parentNode(parentNode(p)), !!p.static, depth);
    const holder = p.type === "ObjectMethod" ? p : parentNode(p)?.type === "ObjectProperty" && parentNode(p).value === p ? parentNode(p) : null;
    const obj = holder && parentNode(holder);
    if (obj?.type === "ObjectExpression") return objectThis(obj, depth);
    return [T("thisVal")];
  };
  const classThis = (cls, isStatic, depth) => {
    if (!cls) return [T("thisVal")];
    if (isStatic) return [T("cls", { node: cls })];
    if (!thisCache.has(cls)) {
      const out = [];
      let subclassed = false;
      for (const mod of mods.values()) {
        walkNodes(mod.ast.program, (x) => {
          if (x.type === "NewExpression" && evaluate(unwrap(x.callee), null, depth + 1).some((v) => v.k === "cls" && v.node === cls)) out.push(T("inst", { node: cls, site: x, siteEnv: null }));
          if ((x.type === "ClassDeclaration" || x.type === "ClassExpression") && x.superClass && evaluate(x.superClass, null, depth + 1).some((v) => v.k === "cls" && v.node === cls)) subclassed = true;
        });
      }
      if (!out.length || subclassed) out.push(T("thisVal"));
      thisCache.set(cls, out);
    }
    return thisCache.get(cls);
  };
  const objectThis = (obj, depth) => {
    const out = evaluate(obj, null, depth + 1);
    const decl = parentNode(obj);
    // A later write (task.id = x) or a hand-over we don't follow changes what `this` holds: kept as a reading limit.
    const b = decl?.type === "VariableDeclarator" && decl.init === obj && decl.id.type === "Identifier" ? bindingOf(decl.id) : null;
    if (!b) return [...out, T("thisVal")];
    const mod = modOfNode.get(obj);
    let written = false;
    walkNodes(mod.ast.program, (x) => {
      if (written) return false;
      if (x.type === "AssignmentExpression" && isMember(x.left) && unwrap(x.left.object)?.type === "Identifier" && bindingOf(unwrap(x.left.object)) === b) written = true;
      if (isCall(x) && x.arguments.some((a) => unwrap(a)?.type === "Identifier" && bindingOf(unwrap(a)) === b)) written = true;
    });
    return written ? [...out, T("thisVal")] : out;
  };
  // Every `<object>.<name> = value` outside `this`, by property name (read once).
  let writesByName = null;
  const memberWrites = (name) => {
    if (!writesByName) {
      writesByName = new Map();
      for (const mod of mods.values()) {
        walkNodes(mod.ast.program, (x) => {
          if (x.type !== "AssignmentExpression" || !isMember(x.left) || unwrap(x.left.object)?.type === "ThisExpression") return;
          const key = propName(x.left);
          if (key == null) return;
          if (!writesByName.has(key)) writesByName.set(key, []);
          writesByName.get(key).push(x);
        });
      }
    }
    return writesByName.get(name) ?? [];
  };
  const escapeCache = new Map();
  const TS_WRAPPERS = new Set(["TSAsExpression", "TSNonNullExpression", "TSSatisfiesExpression", "TSTypeAssertion", "ParenthesizedExpression"]);
  const instEscapes = (cls, depth) => {
    if (escapeCache.has(cls)) return escapeCache.get(cls);
    escapeCache.set(cls, false); // a cycle reads as "no escape found yet"; the final answer replaces it
    let escapes = false;
    // `this` in the class used other than as the object of a plain member (this.x).
    walkNodes(cls.body, (x) => {
      if (escapes) return false;
      if (isFunctionNode(x) && x.type !== "ArrowFunctionExpression" && x.type !== "ClassMethod" && x.type !== "ClassPrivateMethod") return false;
      if (x.type !== "ThisExpression") return;
      let child = x;
      let p = parentNode(x);
      while (p && TS_WRAPPERS.has(p.type)) {
        child = p;
        p = parentNode(p);
      }
      if (!(isMember(p) && p.object === child && !p.computed)) escapes = true;
    });
    // The instance passed to a call, or written with a computed key, anywhere in the files.
    if (!escapes) {
      const isInst = (node) => {
        const n = unwrap(node);
        return n?.type === "Identifier" && evaluate(n, null, depth + 1).some((v) => v.k === "inst" && v.node === cls);
      };
      for (const mod of mods.values()) {
        walkNodes(mod.ast.program, (x) => {
          if (escapes) return false;
          if ((x.type === "CallExpression" || x.type === "NewExpression") && x.arguments.some((a) => isInst(a.type === "SpreadElement" ? a.argument : a))) escapes = true;
          else if (x.type === "AssignmentExpression" && isMember(x.left) && x.left.computed && isInst(x.left.object)) escapes = true;
        });
      }
    }
    escapeCache.set(cls, escapes);
    return escapes;
  };
  const instMember = (o, name, depth) => {
    const cls = o.node;
    const body = cls?.body?.body ?? [];
    const out = [];
    const ctor = body.find((el) => el.type === "ClassMethod" && el.kind === "constructor");
    const ctorEnv = () => {
      const e = new Map();
      if (!ctor || !o.site) return e;
      const fnScope = modOfNode.get(ctor)?.scopes.scopes.get(ctor);
      ctor.params.forEach((p, i) => {
        for (const b of fnScope?.bindings.values() ?? []) if (b.kind === "param" && b.fnNode === ctor && b.paramIndex === i && o.site.arguments[i]) e.set(b, { node: o.site.arguments[i], env: o.siteEnv ?? null });
      });
      return e;
    };
    for (const el of body) {
      if (el.static || el.computed) continue;
      const key = el.key?.name ?? el.key?.value;
      if (key !== name) continue;
      if (el.type === "ClassMethod" && el.kind === "method") return [T("fn", { node: el, env: null })];
      if (el.type === "ClassProperty" && el.value) out.push(...evaluate(el.value, null, depth + 1));
    }
    // constructor(private body: X): the parameter property is the argument.
    if (ctor) ctor.params.forEach((p, i) => {
      if (p.type !== "TSParameterProperty") return;
      const id = p.parameter.type === "AssignmentPattern" ? p.parameter.left : p.parameter;
      if (id?.name !== name) return;
      if (o.site?.arguments[i]) out.push(...evaluate(o.site.arguments[i], o.siteEnv ?? null, depth + 1));
      else if (p.parameter.type === "AssignmentPattern") out.push(...evaluate(p.parameter.right, null, depth + 1));
      else out.push(T("thisVal"));
    });
    // this.<name> = value in the constructor (its parameters bound to this instance's arguments) and in any method.
    for (const el of body) {
      if (el.type !== "ClassMethod" && el.type !== "ClassPrivateMethod") continue;
      const env = el === ctor ? ctorEnv() : null;
      walkNodes(el.body, (x) => {
        if (x !== el.body && isFunctionNode(x) && x.type !== "ArrowFunctionExpression") return false;
        if (x.type === "AssignmentExpression" && isMember(x.left) && unwrap(x.left.object)?.type === "ThisExpression" && propName(x.left) === name) out.push(...evaluate(x.right, env, depth + 1));
      });
    }
    // <instance>.<name> = value anywhere in the files.
    for (const x of memberWrites(name)) {
      if (evaluate(unwrap(x.left.object), null, depth + 1).some((v) => v.k === "inst" && v.node === cls)) out.push(...evaluate(x.right, null, depth + 1));
    }
    // Written in a way we don't track (Object.assign(this, body), this[k] = v, the instance handed to a call or
    // written with a computed key): whatever else it holds is a this-value, a reading limit at a privileged call.
    if (instEscapes(cls, depth)) out.push(T("thisVal"));
    return out.length ? out : [T("thisVal")];
  };

  // Hono's per-request store (Hunt round 2, H2-7): c.set("db", value) in any handler or middleware of the function,
  // read back with c.get("db") or c.var.db. Every value stored under that literal name counts; a c.set whose name
  // isn't a literal could store anything, so the read then also stays an unresolved store value.
  let ctxSets = null;
  const ctxStoreValues = (name) => {
    if (!ctxSets) {
      ctxSets = { byName: new Map(), dynamic: false };
      for (const mod of mods.values()) {
        walkNodes(mod.ast.program, (x) => {
          if (!isCall(x) || x.arguments.length < 2) return;
          const callee = unwrap(x.callee);
          if (!isMember(callee) || propName(callee) !== "set") return;
          if (!evaluate(callee.object).some((v) => v.k === "honoCtx")) return;
          const key = firstLit(evaluate(x.arguments[0]));
          if (typeof key !== "string") ctxSets.dynamic = true;
          else {
            if (!ctxSets.byName.has(key)) ctxSets.byName.set(key, []);
            ctxSets.byName.get(key).push(x.arguments[1]);
          }
        });
      }
    }
    const nodes = ctxSets.byName.get(name) ?? [];
    const out = nodes.flatMap((n) => evaluate(n));
    if (!nodes.length || ctxSets.dynamic) out.push(T("ctxStore", { name: null }));
    return out;
  };

  const clientValue = (node, info) => {
    let c = clientsByNode.get(node);
    if (!c) {
      c = { id: FA.clients.length, where: where(node), file: modOfNode.get(node)?.path ?? null, line: node?.loc?.start.line ?? 0, userAuthHeader: false, ...info };
      clientsByNode.set(node, c);
      FA.clients.push(c);
    }
    return T("client", { client: c });
  };

  // await import("npm:@supabase/supabase-js@2") reads like the static import of the same package (a namespace whose
  // members go through remoteValue). A dynamic import of local code, an alias, a data: URL or a computed name is code
  // we don't load, so the read is partial. (recordCalls also looks at every dynamic import, used or not.)
  const dynamicImport = (src, n) => {
    const spec = src?.type === "StringLiteral" ? src.value : src?.type === "TemplateLiteral" && !src.expressions.length ? src.quasis.map((q) => q.value.cooked ?? "").join("") : null;
    // Only a spec with a scheme is an outside package: a bare name may be an import map alias or a workspace member
    // that resolves to a local file (verifier h1-16.c), so it is read like any other dynamic import.
    if (spec && REMOTE_PACKAGE.test(spec) && /^(npm:|jsr:|https?:|node:)/.test(spec) && !LOCALISH.test(spec)) return [T("remoteNs", { spec })];
    partial("dynamic-import", n);
    return [UNKNOWN];
  };
  const argVals = (n, env, depth) => n.arguments.map((a) => (a.type === "SpreadElement" ? [UNKNOWN] : evaluate(a, env, depth + 1)));

  // Request values an expression reads anywhere inside it (not inside nested functions): every identifier and member
  // read is evaluated on its own, so a comparison (u.email === email) or a call argument still shows them.
  // skip: the binding being read when the test is asked (its own value is still being worked out: reading it again
  // is a cycle, which reads as unknown anyway and would keep the binding's value out of the cache).
  // The names read are found once per expression (the tree never changes); their values are read every time.
  const taintNames = new WeakMap();
  const namesReadIn = (node) => {
    let list = taintNames.get(node);
    if (list) return list;
    list = [];
    let n = 0;
    walkNodes(node, (x) => {
      if (x !== node && isFunctionNode(x)) return false;
      if (++n > 400) return false;
      if (x.type !== "Identifier") return;
      const p = parentNode(x);
      if (p && isMember(p) && p.property === x && !p.computed) return;
      if (p && (p.type === "ObjectProperty" || p.type === "ObjectMethod") && p.key === x && !p.computed) return;
      list.push(x);
    });
    taintNames.set(node, list);
    return list;
  };
  const readTaint = (node, env, depth, skip = null) => {
    if (!node) return null;
    const found = [];
    for (const x of namesReadIn(node)) {
      if (skip && bindingOf(x) === skip) continue;
      found.push(...evaluate(x, env, depth + 1));
    }
    return mergeTaint(found);
  };
  // Is the node inside an if, a ternary, the right side of && / || or a loop body, up to its function? (A cheap
  // syntax check before any value is read.)
  const underTest = (node) => {
    let child = node;
    let p = parentNode(child);
    for (let i = 0; p && i < 200 && !isFunctionNode(p); i++) {
      if ((p.type === "IfStatement" || p.type === "ConditionalExpression") && p.test !== child) return true;
      if (p.type === "LogicalExpression" && p.right === child) return true;
      if (p.type === "SwitchCase" && p.test !== child) return true;
      if (LOOP_TYPES.has(p.type) && child === p.body) return true;
      child = p;
      p = parentNode(p);
    }
    return false;
  };
  // The tests that decide whether an assignment runs (enclosing if, ternary, &&), up to its function.
  // narrow (30 Nov 2026, for the widened picks: a row's fields copied out, written to a key or pushed): inside a loop
  // only the tests on the way to the node, the loop's own test and the tests that leave the pass (if (...) continue,
  // break, return or throw) are read, not every test in the body. A loop body with many tests otherwise ran a long
  // function out of its analysis budget.
  // (round 10) An exit anywhere under the branch counts (if (u.tag !== tag) { log(); if (x) continue; }), not only a
  // statement at its top.
  const exitsPass = (stmt) => {
    if (!stmt) return false;
    let hit = false;
    walkNodes(stmt, (x) => {
      if (hit || (x !== stmt && isFunctionNode(x))) return false;
      if (x.type === "BreakStatement" || x.type === "ContinueStatement" || x.type === "ReturnStatement" || x.type === "ThrowStatement") hit = true;
      return !hit;
    }, 4000);
    return hit;
  };
  // (round 10) The tests a switch makes: its discriminant and every case test (a case body also runs for the cases
  // above it that fall through), so switch (u.tag) { case tag: hit = u.owner } is a test on tag.
  const switchTests = (sw) => (sw?.type === "SwitchStatement" ? [sw.discriminant, ...(sw.cases ?? []).map((c) => c.test)].filter(Boolean) : []);
  // (round 10) A call made as a statement inside a try block can throw to skip the rest of the pass (try { need(u,
  // tag); hit = u.owner; break; } catch {}): its arguments decide which pass is kept, like a test. Only a try inside
  // the pass counts, so a handler wrapped in one big try is not read whole. Every call in the block counts, its value
  // used or not (round 10 second wave: const ok = need(u, tag); o = must(u, tag).owner_id), but not calls inside a
  // nested loop or function.
  const tryCallArgs = (tryStmt) => {
    const out = [];
    if (tryStmt?.type !== "TryStatement" || !tryStmt.block) return out;
    walkNodes(tryStmt.block, (x) => {
      if (out.length > 60 || (x !== tryStmt.block && (isFunctionNode(x) || LOOP_TYPES.has(x.type)))) return false;
      if (isCall(x) || x.type === "NewExpression") out.push(...(x.arguments ?? []));
      return true;
    }, 2000);
    return out;
  };
  // The tests inside a loop's body, in reading order, found once per body: which pass a value is kept from is asked for
  // every value the pass sets, and a long loop body was walked again each time.
  const passTests = [new WeakMap(), new WeakMap()];
  const testsInPass = (body, narrow) => {
    const cache = passTests[narrow ? 1 : 0];
    let list = cache.get(body);
    if (list) return list;
    list = [];
    walkNodes(body, (x) => {
      if (x !== body && isFunctionNode(x)) return false;
      if (x.type === "SwitchStatement") for (const t of switchTests(x)) list.push(t);
      if (x.type === "TryStatement") for (const a of tryCallArgs(x)) list.push(a);
      if (narrow) {
        if (x.type === "IfStatement" && x.test && (exitsPass(x.consequent) || exitsPass(x.alternate))) list.push(x.test);
        return true;
      }
      if ((x.type === "IfStatement" || x.type === "ConditionalExpression") && x.test) list.push(x.test);
      if (x.type === "LogicalExpression") list.push(x.left);
      return true;
    }, 20000);
    cache.set(body, list);
    return list;
  };
  const pickedByTest = (node, env, depth, skip = null, narrow = false) => {
    const found = [];
    const pendingTry = [];
    let child = node;
    let p = parentNode(child);
    for (let i = 0; p && i < 200 && !isFunctionNode(p); i++) {
      if ((p.type === "IfStatement" || p.type === "ConditionalExpression") && p.test !== child) found.push(readTaint(p.test, env, depth, skip));
      if (p.type === "LogicalExpression" && p.right === child) found.push(readTaint(p.left, env, depth, skip));
      if (p.type === "SwitchStatement" && child.type === "SwitchCase") for (const t of switchTests(p)) found.push(readTaint(t, env, depth, skip));
      if (p.type === "TryStatement" && child === p.block) pendingTry.push(p);
      // Inside a loop, which pass the value is kept from is decided by the loop's own test and by every test in its
      // body (if (u.email !== email) continue; target = u; if (u.email === email) break; while (users[i].email !==
      // email) i++): verifier r2 v8a/v8g/v8h.
      if (LOOP_TYPES.has(p.type) && child === p.body) {
        // A try between the node and this loop is inside the pass.
        for (const tr of pendingTry.splice(0)) for (const a of tryCallArgs(tr)) found.push(readTaint(a, env, depth, skip));
        if (p.test) found.push(readTaint(p.test, env, depth, skip));
        for (const t of testsInPass(p.body, narrow)) found.push(readTaint(t, env, depth, skip));
      }
      child = p;
      p = parentNode(p);
    }
    return mergeTaint(found.filter(Boolean));
  };
  const LOOP_TYPES = new Set(["ForOfStatement", "ForInStatement", "ForStatement", "WhileStatement", "DoWhileStatement"]);
  // (30 Nov 2026) for (const u of rows) { if (u.tag === tag) await admin.from(...).insert({ owner: u.owner }) }, and the
  // same in rows.forEach((u) => ...): a row used inside a pass that a test on a request value picks is chosen by that
  // value (H2-8), as `target = u` is. Only a pass over the rows themselves counts: a for-of or an array method over a
  // value holding them, or a counting loop whose own header reads them (i < rows.length). Inside such a pass every test
  // counts (if (u.tag !== tag) continue; ...), and so does every test on the way from the pass to the node. dbNodes:
  // the query calls whose rows the value at the node holds.
  const holdsRows = (vals, dbNodes, depth) => vals.some((v) => (v.k === "dbResult" ? dbNodes.has(v.node) : dbParts(v, depth).some((d) => dbNodes.has(d.node))));
  const headerHoldsRows = (nodes, env, dbNodes, depth) => {
    let hit = false;
    for (const h of nodes) {
      if (!h || hit) continue;
      walkNodes(h, (x) => {
        if (hit || isFunctionNode(x)) return false;
        if (x.type === "Identifier" && !(isMember(parentNode(x)) && parentNode(x).property === x && !parentNode(x).computed) && holdsRows(evaluate(x, env, depth + 1), dbNodes, depth)) hit = true;
        return !hit;
      }, 400);
    }
    return hit;
  };
  // Is the node inside a pass over a query result (a for-of or array method over a value holding rows, or a counting loop
  // whose header reads rows), with the value it sets (vals: expression nodes) naming that pass's element (the loop
  // variable, the callback's parameter, or a name the counting loop's header reads)? Names are matched first, so no
  // value is read for a pass the expression doesn't name.
  const bindingsIn = (nodes) => {
    const out = new Set();
    for (const n of nodes) {
      if (!n) continue;
      walkNodes(n, (x) => {
        if (out.size > 200) return false;
        if (x.type !== "Identifier") return;
        const q = parentNode(x);
        if (q && isMember(q) && q.property === x && !q.computed) return;
        if (q && (q.type === "ObjectProperty" || q.type === "ObjectMethod") && q.key === x && !q.computed && !q.shorthand) return;
        const bx = bindingOf(x);
        if (bx) out.add(bx);
      }, 2000);
    }
    return out;
  };
  const anyRows = (vals, depth) => vals.some((v) => v.k === "dbResult" || dbParts(v, depth).length);
  // A name declared inside the pass body as a plain read of the element (const uid = u.owner_id, const d = u.meta?.x)
  // names the pass too: one step, by syntax only (a call, template or operator on the element doesn't count).
  const within = (n, outer) => !!n && !!outer && typeof n.start === "number" && n.start >= outer.start && n.end <= outer.end && modOfNode.get(n) === modOfNode.get(outer);
  // (round 10) ...through any number of such names (const a = u.owner_id; const b2 = a; const c = own(a)), and through
  // any expression of them, not only a plain read: still by syntax only, before any value is read.
  const names = (named, isElem, body, seen = new Set(), level = 0) => [...named].some((bx) => {
    if (isElem(bx)) return true;
    const srcs = [bx.init, ...(bx.assignments ?? []).map((a) => (a.type === "AssignmentExpression" ? a.right : null))].filter(Boolean);
    if (level > 6 || seen.has(bx) || bx.kind === "param" || !srcs.length || !within(bx.declNode, body)) return false;
    seen.add(bx);
    return names(bindingsIn(srcs), isElem, body, seen, level + 1);
  });
  const inRowPass = (node, vals, env, depth = 0) => {
    let named = null;
    let child = node;
    let p = parentNode(child);
    for (let i = 0; p && i < 400; i++) {
      if (LOOP_TYPES.has(p.type) && child === p.body) {
        named ??= bindingsIn(vals);
        const loop = p;
        if (loop.type === "ForOfStatement" || loop.type === "ForInStatement") {
          if (names(named, (bx) => !!bx.declNode && parentNode(bx.declNode) === loop.left, loop.body) && anyRows(evaluate(loop.right, env, depth + 1), depth)) return true;
        } else {
          const header = bindingsIn([loop.init, loop.test, loop.update]);
          if (names(named, (bx) => header.has(bx), loop.body) && [...header].some((bx) => anyRows(evalBinding(bx, env, depth + 1), depth))) return true;
        }
      } else if (isFunctionNode(p)) {
        const call = parentNode(p);
        const callee = isCall(call) && call.arguments[0] === p ? unwrap(call.callee) : null;
        if (!callee || !isMember(callee) || !(ITERATION_METHODS.has(propName(callee)) || propName(callee) === "reduce")) return false;
        named ??= bindingsIn(vals);
        const fnNode = p;
        if (names(named, (bx) => bx.kind === "param" && bx.fnNode === fnNode, fnNode.body) && anyRows(evaluate(callee.object, env, depth + 1), depth)) return true;
      }
      child = p;
      p = parentNode(p);
    }
    return false;
  };
  const loopPickAt = (node, env, dbNodes, depth = 0) => {
    const found = [];
    const onPath = [];
    let child = node;
    let p = parentNode(child);
    for (let i = 0; p && i < 400; i++) {
      if ((p.type === "IfStatement" || p.type === "ConditionalExpression") && p.test !== child) onPath.push(p.test);
      if (p.type === "LogicalExpression" && p.right === child) onPath.push(p.left);
      if (p.type === "SwitchStatement" && child.type === "SwitchCase") onPath.push(...switchTests(p));
      if (p.type === "TryStatement" && child === p.block) onPath.push(...tryCallArgs(p));
      let body = null;
      if (LOOP_TYPES.has(p.type) && child === p.body) {
        const rows = p.type === "ForOfStatement" || p.type === "ForInStatement" ? holdsRows(evaluate(p.right, env, depth + 1), dbNodes, depth) : headerHoldsRows([p.init, p.test, p.update], env, dbNodes, depth);
        if (rows) body = p.body;
        if (rows && p.test) found.push(readTaint(p.test, env, depth));
      } else if (isFunctionNode(p)) {
        const call = parentNode(p);
        const callee = isCall(call) && call.arguments[0] === p ? unwrap(call.callee) : null;
        if (!callee || !isMember(callee) || !(ITERATION_METHODS.has(propName(callee)) || propName(callee) === "reduce") || !holdsRows(evaluate(callee.object, env, depth + 1), dbNodes, depth)) break;
        body = p.body;
      }
      if (body) {
        for (const t of onPath) found.push(readTaint(t, env, depth));
        onPath.length = 0;
        walkNodes(body, (x) => {
          if (x !== body && isFunctionNode(x)) return false;
          if ((x.type === "IfStatement" || x.type === "ConditionalExpression") && x.test) found.push(readTaint(x.test, env, depth));
          if (x.type === "LogicalExpression") found.push(readTaint(x.left, env, depth));
          if (x.type === "SwitchStatement") for (const t of switchTests(x)) found.push(readTaint(t, env, depth));
          if (x.type === "TryStatement") for (const a of tryCallArgs(x)) found.push(readTaint(a, env, depth));
          return true;
        }, 20000);
      }
      child = p;
      p = parentNode(p);
    }
    return mergeTaint(found.filter(Boolean));
  };
  // users.find((u) => u.email === email), .filter(...)[0], .some(...): the element picked by a test on a request value
  // is chosen by the caller, like a select filtered by that value (Hunt round 2, H2-8).
  // (round 10) sort / toSorted with a comparator that tests a request value picks which row comes first, and a pick
  // method reached through .call / .apply (Array.prototype.find.call(rows, cb)) picks like the method itself.
  const PICK_METHODS = new Set(["find", "findLast", "filter", "findIndex", "findLastIndex", "some", "every", "reduce", "reduceRight", "sort", "toSorted"]);
  const pickTaint = (n, callee, env, depth) => {
    if (!isMember(callee)) return null;
    let cbNodes = n.arguments[0] ? [n.arguments[0]] : [];
    if ((propName(callee) === "call" || propName(callee) === "apply") && isMember(unwrap(callee.object)) && PICK_METHODS.has(propName(unwrap(callee.object)))) {
      cbNodes = propName(callee) === "call" ? n.arguments.slice(1) : n.arguments[1]?.type === "ArrayExpression" ? n.arguments[1].elements.filter(Boolean) : n.arguments.slice(1);
    } else if (!PICK_METHODS.has(propName(callee))) return null;
    if (!cbNodes.length) return null;
    const cbs = cbNodes.flatMap((a) => evaluate(a, env, depth + 1)).filter((v) => v.k === "fn");
    const found = [];
    for (const cb of cbs) {
      const body = cb.node.body;
      found.push(readTaint(body, cb.env ?? env, depth));
    }
    return mergeTaint(found.filter(Boolean));
  };

  const evalCall = (n, env, depth) => {
    const callee = unwrap(n.callee);
    if (callee.type === "Import") return dynamicImport(n.arguments[0], n);
    const fns = evaluate(callee, env, depth + 1);
    const out = [];
    for (const f of fns) out.push(...callValue(f, n, env, depth));
    const picked = pickTaint(n, callee, env, depth);
    if (picked) out.push(picked);
    // (added for Check C) a call we can't model keeps the request values it is given: String(body.id),
    // schema.parse(body), encodeURIComponent(id). Dropping them would be a silent false CLEAR.
    if (out.every((v) => v.k === "unknown" || v.k === "remoteResult" || v.k === "param")) {
      // (30 Nov 2026) ...and the request values of the object it is called on: url.searchParams.entries(),
      // req.headers.keys(), formData.values(). An unmodelled method of a request object returns the caller's data.
      const recv = isMember(callee) ? evaluate(callee.object, env, depth + 1) : [];
      const a = [...argVals(n, env, depth).flat(), ...recv];
      const t = deepTaint(a, depth, 0, n);
      if (t) out.push(t);
      const tok = tokenRead(fns, a, n);
      if (tok) out.push(tok);
    }
    // (Round 11, 30 Nov 2026) x.map(cb) / x.flatMap(cb) on a value Rolelock doesn't model as an array (a third-party
    // API's JSON, JSON.parse(...), a remote helper's result): whatever x is, the result holds what cb returns. Before,
    // the callback's objects were dropped, so { owner: <request id> } built inside it never reached the payload's sinks.
    // Array.from(x, cb) the same.
    const mapper = !isMember(callee) ? -1 : propName(callee) === "map" || propName(callee) === "flatMap" ? 0 : propName(callee) === "from" && unwrap(callee.object)?.type === "Identifier" && unwrap(callee.object).name === "Array" ? 1 : -1;
    if (mapper >= 0 && !out.some((v) => v.k === "array")) {
      const cb = (argVals(n, env, depth)[mapper] ?? []).find((v) => v.k === "fn");
      if (cb) out.push(T("array", { parts: fnReturns(cb, depth) }));
    }
    return out.length ? out : [UNKNOWN];
  };
  // The bearer token handed to a call we don't model (Buffer.from(part, "base64"), decodeBase64Url(part),
  // new TextDecoder().decode(bytes)): what comes out is the token's claims, read without a signature check, so the
  // decoded-jwt taint survives (Hunt round 2, H2-10). An imported helper whose name says it checks the token may be a
  // verifier we don't know: that is a reading limit, not a finding and never a clean value.
  const TOKEN_VALUES = new Set(["authHeader", "authHeaderMethod", "decoded"]);
  const VERIFIER_NAME = /verif|valid|authenticat|check/i;
  const tokenRead = (fns, argv, n) => {
    if (!argv.some((v) => TOKEN_VALUES.has(v.k))) return null;
    if (fns.some((f) => f.k === "remote" && VERIFIER_NAME.test(String(f.name)))) {
      partial("token-checked-by-unmodelled-call", n);
      return null;
    }
    return T("decoded");
  };
  // A request object handed over whole (Object.fromEntries(searchParams), Array.from(req.headers), for-of over
  // searchParams): whatever comes out is the caller's data (H1-9).
  const sourceObjectTaint = (v, node) => {
    const kind = v.k === "req" || v.k === "honoReq" || v.k === "oakRequest" || v.k === "reqMethod" ? "body" : v.k === "headers" ? "header" : v.k === "searchParams" || v.k === "url" || v.k === "reqUrl" ? "query" : null;
    return kind ? T("taint", { sources: [taintSrc(kind, null, node)] }) : null;
  };
  // Request values anywhere inside a value, including the properties of an object literal (JSON.stringify({ id })).
  const deepTaint = (vals, depth, level = 0, node = null) => {
    const found = [];
    for (const v of vals) {
      const so = sourceObjectTaint(v, node);
      if (so) found.push(so);
      else if (v.k === "taint") found.push(v);
      else if (v.k === "obj") {
        if (v.spreadTaint) found.push(v.spreadTaint);
        if (level < 3) for (const p of v.props.values()) if (p.node?.type !== "ObjectMethod") { const t = deepTaint(evaluate(p.node, p.env, depth + 1), depth, level + 1); if (t) found.push(t); }
        if (level < 3 && v.coerce) { const t = deepTaint(coerceAll(v, depth), depth, level + 1); if (t) found.push(t); }
      } else if (v.k === "array" && level < 3) {
        const t = deepTaint(v.parts, depth, level + 1, node);
        if (t) found.push(t);
      }
    }
    return mergeTaint(found);
  };

  const origin = (n) => n?.__orig ?? n;
  // Every element an indexed read of this value may give.
  const elementValues = (o, depth) => {
    if (o.k === "array") return o.parts.length ? o.parts : [UNKNOWN];
    if (o.k === "dbResult") return [o];
    if (o.k === "obj") return [...[...o.props.values()].flatMap((p) => (p.node?.type === "ObjectMethod" ? [T("fn", { node: p.node, env: p.env })] : evaluate(p.node, p.env, depth + 1))), ...(o.props.size ? [] : [UNKNOWN])];
    if (o.k === "lit" && o.value == null) return [T("lit", { value: undefined })];
    return [UNKNOWN];
  };
  // The query results inside a value (an array of rows, a template over a row's id, an object of them).
  const dbParts = (v, depth = 0, level = 0, out = []) => {
    if (!v || level > 3 || out.length > 50) return out;
    if (v.k === "dbResult") out.push(v);
    else if (v.k === "array" || v.k === "str") for (const p of v.parts) dbParts(p, depth, level + 1, out);
    else if (v.k === "obj") {
      for (const p of v.props.values()) if (p.node?.type !== "ObjectMethod") for (const x of evaluate(p.node, p.env, depth + 1)) dbParts(x, depth, level + 1, out);
      for (const x of v.opaque ?? []) dbParts(x, depth, level + 1, out);
    }
    return out;
  };
  // What a function returns, read once without binding its parameters (a callback's parameter is bound by
  // iterationParam when it is the element of rows.map((r) => ...)).
  const fnReturns = (fv, depth) => {
    const fnNode = fv.node;
    if (!fnNode?.body) return [UNKNOWN];
    if (fnNode.body.type !== "BlockStatement") return evaluate(fnNode.body, fv.env ?? null, depth + 1);
    const out = [];
    walkNodes(fnNode.body, (x) => {
      if (x !== fnNode.body && isFunctionNode(x)) return false;
      if (x.type === "ReturnStatement") out.push(...(x.argument ? evaluate(x.argument, fv.env ?? null, depth + 1) : [T("lit", { value: undefined })]));
    });
    return out.length ? out : [T("lit", { value: undefined })];
  };
  const firstLit = (vals) => vals?.find((v) => v.k === "lit" && typeof v.value === "string")?.value ?? null;

  const callValue = (f, n, env, depth) => {
    const args = () => argVals(n, env, depth);
    switch (f.k) {
      case "envGet": {
        const name = firstLit(args()[0]);
        return [T("env", { name: name ?? "?" })];
      }
      case "envToObject":
        return [T("envObj")];
      case "headersGet": {
        const name = firstLit(args()[0]);
        if (name && SAFE_HEADERS.has(name.toLowerCase())) return [T("authHeader")];
        return [T("taint", { sources: [taintSrc("header", name, n)] })];
      }
      case "searchGet": {
        const name = firstLit(args()[0]);
        return [T("taint", { sources: [taintSrc("query", name, n)] })];
      }
      case "reqMethod":
        if (f.m === "clone") return [T("req")];
        return [T("taint", { sources: [taintSrc(f.m === "formData" ? "form" : f.m === "text" ? "text" : "body", null, n)] })];
      case "taintMethod": {
        if (f.m === "get" || f.m === "getAll") {
          const name = firstLit(args()[0]);
          // getAll(name) is every value sent under the name; get(name) only the first, so a check of one never
          // proves the other (verifier r4 H47-V1).
          if (f.m === "getAll") return [typeof name === "string" ? withPick(withField(f.t, name), "[all]", where(n)) : withPick(f.t, "[?]", where(n))];
          return [typeof name === "string" ? withField(f.t, name) : withPick(f.t, "[?]", where(n))];
        }
        if (f.m === "at") {
          const i = (args()[0] ?? []).find((v) => v.k === "lit" && Number.isInteger(v.value))?.value;
          return [Number.isInteger(i) && i >= 0 ? withField(f.t, String(i)) : withPick(f.t, "[]", where(n))];
        }
        // An element or sub-list picked by position or predicate is never the parent value (H4-8).
        if (PART_METHODS.has(f.m)) return [withPick(f.t, "[]", where(n))];
        return [f.t];
      }
      case "authHeaderMethod":
        return [T("authHeader")];
      case "jsonParse": {
        const a = args()[0] ?? [];
        const t = mergeTaint(a);
        if (a.some((v) => v.k === "decoded")) return [T("decoded")];
        if (t) return [t];
        // (28 Dec 2026) Supabase hands functions their new keys as JSON: SUPABASE_SECRET_KEYS and SUPABASE_PUBLISHABLE_KEYS.
        const maps = a.filter((v) => v.k === "env" && /(SECRET|PUBLISHABLE)_KEYS$/i.test(String(v.name))).map((v) => T("keyMap", { name: v.name }));
        return maps.length ? maps : [UNKNOWN];
      }
      case "atob": {
        const a = args()[0] ?? [];
        if (a.some((v) => v.k === "authHeader")) return [T("decoded")];
        const t = mergeTaint(a);
        return t ? [t] : [T("decoded")];
      }
      case "jwtDecode":
        return [T("decoded")];
      case "createClient": {
        const a = args();
        return [classifyClient(n, a[1] ?? [UNKNOWN], n.arguments[2] ?? null, env, depth)];
      }
      case "pgFactory": {
        const a = args();
        const vals = a[0] ?? [UNKNOWN];
        return [dbClient(n, vals, n.arguments[0], env, depth)];
      }
      case "fn":
        return inlineCall(f, n, env, depth);
      case "authMethod": {
        if (f.m === "getUser" || f.m === "getClaims") {
          const a = n.arguments.length ? args()[0] : [];
          const fromHeader = a.some((v) => v.k === "authHeader") || (!n.arguments.length && f.client?.userAuthHeader);
          const unverified = f.m === "getUser" && n.arguments.length && !a.some((v) => v.k === "authHeader");
          const id = identityFor(n, { kind: f.m, fromAuthHeader: !!fromHeader, argUnknown: !!unverified, client: f.client, ownToken: n.arguments.length > 0 });
          return [T("authResult", { identity: id })];
        }
        return [UNKNOWN];
      }
      case "clientMethod":
        // pool.connect() resolves to a connection on the same database login, and so does sql.reserve() (H3-7).
        if (f.client.kind === "postgres" && (f.m === "connect" || f.m === "reserve")) return [T("client", { client: f.client })];
        return [T("query", { client: f.client, node: origin(n), env })];
      case "query":
        return [T("query", { client: f.client, node: origin(n), env })];
      case "adminMethod":
      case "storageMethod":
        // storage.from(bucket) is a bucket handle that may be kept in a variable (H1-7).
        if (f.m === "from" && f.k === "storageMethod") return [T("bucket", { client: f.client, node: origin(n), env })];
        return [T("dbResult", { client: f.client, node: origin(n) })];
      case "bucketMethod":
        return [T("dbResult", { client: f.client, node: origin(n) })];
      // (30 Nov 2026) pure built-ins, Promise.all, methods of query results, and bind / call / apply.
      case "pureFn": {
        // String(o) reads o.toString(), Number(o) o.valueOf(): an object with neither is plain data here (30 Nov 2026).
        const hint = f.recv ? null : f.name === "Number" || f.name === "BigInt" || f.name === "isNaN" || f.name === "isFinite" ? "number" : f.name === "Boolean" || f.name === "structuredClone" ? null : "string";
        const a = args().flat().flatMap((v) => (hint && v.k === "obj" && v.coerce ? coerced(v, hint, depth).map((x) => (x === v ? T("obj", { ...v, coerce: undefined }) : x)) : [v]));
        const t = deepTaint(a, depth, 0, n);
        const d = derivedFrom(a, f.passthrough);
        if (f.recv) return [...(t ? [t] : []), ...(d.length === 1 && d[0].k === "clean" ? [f.recv] : [f.recv, ...d.filter((x) => x.k !== "clean")])];
        return [...(t ? [t] : []), ...d];
      }
      case "pureCtor":
        return [T("clean")];
      case "promiseFn":
        return n.arguments[0] ? evaluate(n.arguments[0], env, depth + 1) : [T("lit", { value: undefined })];
      case "stripeApi": {
        // A Stripe object fetched by a request value is chosen by the caller (the request value is carried on); by a
        // verified event's id, a constant or a stored id, it is Stripe's own record.
        const a = args().flat();
        const t = deepTaint(a, depth, 0, n);
        return [...(t ? [t] : []), ...derivedFrom(a)];
      }
      case "arrayMethod": {
        const parts = f.arr.parts;
        const a = args().flat();
        if (f.m === "map" || f.m === "flatMap") {
          if (!parts.length) return [T("array", { parts: [] })];
          const cb = a.find((v) => v.k === "fn");
          if (cb) return [T("array", { parts: fnReturns(cb, depth) })];
          return [...parts, UNKNOWN];
        }
        if (f.m === "find" || f.m === "findLast" || f.m === "at" || f.m === "pop" || f.m === "shift") return parts.length ? parts : [T("lit", { value: undefined })];
        if (f.m === "concat") return [T("array", { parts: [...parts, ...a.flatMap((v) => (v.k === "array" ? v.parts : [v]))] })];
        return [T("array", { parts })];
      }
      case "dbResult": {
        // A method of a query result (rows.map, row.id.toString, rows.filter...): still that query's result, plus
        // whatever the arguments add. rows.map((r) => ...) gives what the callback returns for each row.
        const a = args().flat();
        const t = deepTaint(a, depth, 0, n);
        const cb = a.find((v) => v.k === "fn");
        const callee = unwrap(n.callee);
        const m = isMember(callee) ? propName(callee) : null;
        if (cb && (m === "map" || m === "flatMap")) {
          const parts = fnReturns(cb, depth);
          return [...(t ? [t] : []), T("array", { parts })];
        }
        return [...(t ? [t] : []), T("dbResult", { client: f.client, node: f.node ?? null }), ...derivedFrom(a).filter((x) => x.k !== "clean")];
      }
      case "bound": {
        const tgt = f.target;
        const shim = (list) => Object.assign(Object.create(n), { arguments: list, __orig: origin(n) });
        if (f.how === "bind") {
          if (n.arguments.length <= 1) return [tgt];
          if (tgt.k !== "fn") partial("db-call-shape-unfollowed", n);
          return [UNKNOWN];
        }
        if (f.how === "call") return callValue(tgt, shim(n.arguments.slice(1)), env, depth);
        const arr = n.arguments[1] ? unwrap(n.arguments[1]) : null;
        if (arr?.type === "ArrayExpression" && !arr.elements.some((e) => !e || e.type === "SpreadElement")) return callValue(tgt, shim(arr.elements), env, depth);
        if (tgt.k !== "fn") partial("db-call-shape-unfollowed", n);
        return [UNKNOWN];
      }
      case "webhookVerifyFn": {
        const v = verificationFor(n, "webhook");
        return [T("verifiedEvent", { verification: v })];
      }
      case "jwtVerify": {
        const v = verificationFor(n, "jwt-verify");
        return [T("verifiedEvent", { verification: v })];
      }
      case "honoMethod": {
        const name = firstLit(args()[0]);
        if (f.m === "json" || f.m === "parseBody" || f.m === "text" || f.m === "formData" || f.m === "arrayBuffer" || f.m === "blob") return [T("taint", { sources: [taintSrc("body", null, n)] })];
        if (f.m === "param") return [T("taint", { sources: [taintSrc("path", name, n)] })];
        if (f.m === "query" || f.m === "queries") return [T("taint", { sources: [taintSrc("query", name, n)] })];
        if (f.m === "header") return name && SAFE_HEADERS.has(name.toLowerCase()) ? [T("authHeader")] : [T("taint", { sources: [taintSrc("header", name, n)] })];
        // c.req.valid(target): what a validator middleware checked is still the caller's data (H1-11).
        if (f.m === "valid") {
          const kind = name === "query" ? "query" : name === "param" ? "path" : name === "header" || name === "cookie" ? "header" : name === "form" ? "form" : "body";
          return [T("taint", { sources: [taintSrc(kind, null, n)] })];
        }
        // Any other request accessor reads the caller's data too.
        return [T("taint", { sources: [taintSrc("body", f.m, n)] })];
      }
      case "appMethod":
        // app.get(...).post(...): route registrations return the app, so chained routes are found (H1-11).
        return APP_ROUTE_METHODS.has(f.m) ? [f.app] : [UNKNOWN];
      case "param":
        // Calling a parameter we couldn't follow gives a value of that parameter: the unbound-parameter reading
        // limit then sees it, instead of an unknown that reads as clean (H1-8).
        return [f];
      case "remoteResult":
        // Calling what a remote helper returned (require("@supabase/supabase-js").createClient(...)) is still remote.
        escapeCheck(n, env);
        return [f];
      case "runtimeCode":
        partial("runtime-code", n);
        return [UNKNOWN];
      case "remote": {
        // A remote helper: if it is handed a privileged client, we can't see what it does with it.
        const a = args().flat();
        escapeCheck(n, env);
        if (holdsPrivilegedClient(a, depth)) partial("client-passed-to-library", n);
        if (SB_SUBPACKAGE.test(String(f.spec)) && argsHoldKey(argVals(n, env, depth), depth)) partial("remote-helper-client", n);
        return [T("remoteResult", { spec: f.spec, name: f.name })];
      }
      case "taint":
        return [f];
      case "ctxStoreGet": {
        const name = firstLit(args()[0]);
        return typeof name === "string" ? ctxStoreValues(name) : [T("ctxStore", { name: null })];
      }
      case "thisVal":
        return [f];
      default:
        return [UNKNOWN];
    }
  };

  // Does this value hold a secret- or unknown-key client, directly or inside an object's properties (a few levels)?
  const holdsPrivilegedClient = (vals, depth, level = 0) => {
    for (const v of vals) {
      if (v.k === "client" && v.client.privilege !== "public") return true;
      if (v.k === "remoteResult" && v.holdsClient) return true;
      if (v.k === "obj" && level < 3) {
        for (const p of v.props.values()) if (holdsPrivilegedClient(evaluate(p.node, p.env, depth + 1), depth, level + 1)) return true;
      }
      if (v.k === "array" && level < 3 && holdsPrivilegedClient(v.parts, depth, level + 1)) return true;
    }
    return false;
  };

  const evalNew = (n, env, depth) => {
    const callee = unwrap(n.callee);
    const fs = evaluate(callee, env, depth + 1);
    const out = [];
    for (const f of fs) {
      if (f.k === "urlCtor") {
        const a = n.arguments[0] ? evaluate(n.arguments[0], env, depth + 1) : [];
        out.push(a.some((v) => v.k === "reqUrl" || v.k === "taint") ? T("url") : UNKNOWN);
      } else if (f.k === "createClient") {
        const a = n.arguments[1] ? evaluate(n.arguments[1], env, depth + 1) : [UNKNOWN];
        out.push(classifyClient(n, a, n.arguments[2] ?? null, env, depth));
      } else if (f.k === "pgFactory") out.push(dbClient(n, n.arguments[0] ? evaluate(n.arguments[0], env, depth + 1) : [UNKNOWN], n.arguments[0], env, depth));
      else if (f.k === "stripeCtor") out.push(T("stripe"));
      else if (f.k === "svixCtor") out.push(T("svix"));
      else if (f.k === "honoCtor") out.push(T("honoApp", { node: n }));
      else if (f.k === "oakCtor") out.push(T("oakApp", { node: n, name: f.name }));
      else if (f.k === "sbSubCtor") out.push(subPackageClient(n, f, env, depth));
      else if (f.k === "remote") {
        // new Kysely({ dialect: new PostgresDialect({ pool }) }): a privileged client handed to library code, even
        // nested in its options, is something we can't follow (H3-7).
        const a = n.arguments.flatMap((x) => (x.type === "SpreadElement" ? [] : evaluate(x, env, depth + 1)));
        if (holdsPrivilegedClient(a, depth)) partial("client-passed-to-library", n);
        // Another Supabase package's client made with the secret key (or a key we can't name): we don't model it (H3-10).
        if (SB_SUBPACKAGE.test(String(f.spec)) && argsHoldKey(argVals(n, env, depth), depth)) partial("remote-helper-client", n);
        escapeCheck(n, env);
        out.push(T("remoteResult", { spec: f.spec, name: f.name, holdsClient: holdsPrivilegedClient(a, depth) }));
      } else if (f.k === "cls") out.push(T("inst", { node: f.node, site: n, siteEnv: env }));
      else if (f.k === "pureCtor") {
        // new Date(), new Date(x): computed from its arguments only (30 Nov 2026).
        const a = n.arguments.flatMap((x) => (x.type === "SpreadElement" ? [UNKNOWN] : evaluate(x, env, depth + 1)));
        const t = deepTaint(a, depth, 0, n);
        out.push(...(t ? [t] : []), ...derivedFrom(a));
      } else out.push(UNKNOWN);
    }
    // (added for Check C) as in evalCall: an unmodelled constructor keeps the request values it is given.
    if (out.every((v) => v.k === "unknown" || v.k === "remoteResult")) {
      const a = n.arguments.flatMap((a) => (a.type === "SpreadElement" ? [] : evaluate(a, env, depth + 1)));
      const t = deepTaint(a, depth, 0, n);
      if (t) out.push(t);
      const tok = tokenRead(fs, a, n);
      if (tok) out.push(tok);
    }
    return out.length ? out : [UNKNOWN];
  };

  // Every value the key may hold counts, whatever the branch order (Hunt round 1, H1-10): secret wins, then unknown;
  // public only when every value is public. A literal that isn't a key ("", null, "Bearer ") adds nothing, so
  // Deno.env.get("SUPABASE_ANON_KEY") ?? "" stays public.
  const keyFrom = (vals) => {
    let secret = null, unknown = null, pub = null;
    for (const v of vals) {
      if (v.k === "env") {
        const p = classifyEnv(v.name);
        const r = { privilege: p, keySource: { kind: "env", name: v.name } };
        if (p === "secret") secret ??= r;
        else if (p === "public") pub ??= r;
        else unknown ??= r;
      } else if (v.k === "lit") {
        const r = literalKeyPrivilege(v.value);
        if (r?.privilege === "secret") secret ??= r;
        else if (r) pub ??= r;
      } else unknown ??= { privilege: "unknown", keySource: { kind: "unknown" } };
    }
    return secret ?? unknown ?? pub ?? { privilege: "unknown", keySource: { kind: "unknown" } };
  };

  const classifyClient = (node, keyVals, optsNode, env, depth) => {
    let info = { kind: "supabase-js", ...keyFrom(keyVals) };
    let reading = "other";
    // createClient(url, anonKey, { global: { headers: { Authorization: req.headers.get('Authorization') } } })
    if (optsNode) {
      const o = evaluate(optsNode, env, depth + 1).find((v) => v.k === "obj");
      const g = o?.props.get("global");
      const gv = g ? evaluate(g.node, g.env, depth + 1).find((v) => v.k === "obj") : null;
      const h = gv?.props.get("headers");
      const hv = h ? evaluate(h.node, h.env, depth + 1).find((v) => v.k === "obj") : null;
      const hk = headerKey(hv, depth);
      if (hk.userAuth) info.userAuthHeader = true;
      reading = hk.userAuth ? "header" : hk.unbound ? null : "other";
      // The secret key handed over in a header (Authorization: Bearer <secret key>) runs every request as
      // service_role, whatever key the client was made with; an env value we can't name makes the key unknown (H3-10).
      if (hk.secret) info = { ...info, privilege: "secret", keySource: hk.secret.keySource };
      else if (hk.unknown && info.privilege === "public") info = { ...info, privilege: "unknown", keySource: hk.unknown.keySource };
    }
    // T3 (30 Nov 2026): the secret key somewhere in the options other than the headers read above (accessToken,
    // new Headers(...), headers written later, a custom fetch): the client may run as service_role.
    if (optsNode && info.privilege !== "secret" && secretInside(optsNode, env)) escape(node);
    if (info.privilege === "public" && info.userAuthHeader) info.privilege = "user";
    const c = clientValue(node, info);
    // A client made in a helper is read once per call site. Its getUser() proves the caller only when every site
    // that could be read hands it the caller's own header (25 Dec 2026).
    if (reading) (c.client.authReadings ??= new Set()).add(reading);
    if (info.privilege === "secret" || info.privilege === "unknown") FA.touchesPrivileged = true;
    return c;
  };

  // The key a headers object carries in apikey or Authorization: { userAuth } when it passes the caller's own
  // Authorization header on, { secret } when a value is the secret key, { unknown } when it is an env value we can't
  // name, { pub } when it is the public key (H3-10).
  const headerKey = (hv, depth) => {
    const out = { userAuth: false, unbound: false, secret: null, unknown: null, pub: null };
    for (const name of ["apikey", "Authorization", "authorization"]) {
      const p = hv?.props.get(name);
      if (!p) continue;
      const vals = evaluate(p.node, p.env, depth + 1);
      // `Bearer ${token}` and "Bearer " + token: the caller's token with fixed text around it (or instead of it, as in
      // h ?? ""), and nothing else mixed in.
      const rebuilt = (v) => v.k === "str" && v.parts.some((x) => x.k === "authHeader") && v.parts.every((x) => x.k === "authHeader" || x.k === "lit" || x.k === "clean");
      if (vals.some((v) => v.k === "authHeader" || rebuilt(v))) out.userAuth = true;
      // Inside a helper read on its own, the header is still the helper's parameter: no reading yet.
      const leaves = vals.flatMap((v) => (v.k === "str" ? v.parts : [v]));
      if (!out.userAuth && leaves.some((v) => v.k === "param") && leaves.every((v) => v.k === "param" || v.k === "lit" || v.k === "clean")) out.unbound = true;
      for (const v of vals.flatMap((x) => (x.k === "str" ? x.parts : [x]))) {
        if (v.k === "env") {
          const c = classifyEnv(v.name);
          const r = { privilege: c, keySource: { kind: "env", name: v.name } };
          if (c === "secret") out.secret ??= r;
          else if (c === "public") out.pub ??= r;
          else out.unknown ??= r;
        } else if (v.k === "lit") {
          const r = literalKeyPrivilege(v.value);
          if (r?.privilege === "secret") out.secret ??= r;
          else if (r) out.pub ??= r;
        }
      }
    }
    return out;
  };
  // Does this value carry the secret key, directly or inside an object (a few levels)? An env value we can't name
  // counts only where a key goes (keyPos): a positional argument after the first (the URL), or an apikey,
  // Authorization or *key / *token / *secret property, so the project URL alone doesn't count.
  const KEY_PROP = /^(apikey|authorization|.*key|.*token|.*secret)$/i;
  const holdsKey = (vals, depth, level = 0, keyPos = false) => {
    for (const v of vals) {
      if (v.k === "keyMap" && classifyEnv(v.name) === "secret") return true;
      if (v.k === "env" && (classifyEnv(v.name) === "secret" || (keyPos && classifyEnv(v.name) === "unknown"))) return true;
      if (v.k === "lit" && literalKeyPrivilege(v.value)?.privilege === "secret") return true;
      if (v.k === "str" && level < 4 && holdsKey(v.parts, depth, level + 1, keyPos)) return true;
      if (v.k === "obj" && level < 3) {
        for (const [name, p] of v.props) if (holdsKey(evaluate(p.node, p.env, depth + 1), depth, level + 1, KEY_PROP.test(String(name)))) return true;
      }
      if (v.k === "array" && level < 3 && holdsKey(v.parts, depth, level + 1, keyPos)) return true;
    }
    return false;
  };
  const argsHoldKey = (perArg, depth) => perArg.some((vs, i) => holdsKey(vs, depth, 0, i > 0));
  // new StorageClient(url, headers) (@supabase/storage-js) and new GoTrueAdminApi({ url, headers })
  // (@supabase/auth-js): standalone clients that take their key only in headers (H3-10).
  const subPackageClient = (n, f, env, depth) => {
    const arg = n.arguments[f.sub === "storage" ? 1 : 0];
    let hv = arg ? evaluate(arg, env, depth + 1).find((v) => v.k === "obj") : null;
    if (f.sub === "admin") {
      const h = hv?.props.get("headers");
      hv = h ? evaluate(h.node, h.env, depth + 1).find((v) => v.k === "obj") : null;
    }
    const hk = headerKey(hv, depth);
    const key = hk.secret ?? (hk.userAuth ? { privilege: "user", keySource: { kind: "auth-header" } } : null) ?? hk.unknown ?? hk.pub ?? { privilege: "unknown", keySource: { kind: "unknown" } };
    const c = clientValue(n, { kind: "supabase-js", ...key, userAuthHeader: hk.userAuth }).client;
    if (c.privilege === "secret" || c.privilege === "unknown") FA.touchesPrivileged = true;
    return T(f.sub === "storage" ? "storageNs" : "adminNs", { client: c });
  };
  const SB_SUBPACKAGE = /@supabase\/(storage-js|auth-js|gotrue-js|postgrest-js|functions-js|realtime-js)/;

  const dbClient = (node, vals, argNode, env, depth) => {
    let name = null;
    for (const v of vals) {
      if (v.k === "env") name = v.name;
      if (v.k === "obj") {
        const cs = v.props.get("connectionString") ?? v.props.get("connection");
        if (cs) for (const x of evaluate(cs.node, cs.env, depth + 1)) if (x.k === "env") name = x.name;
      }
    }
    const up = String(name ?? "").toUpperCase();
    const privilege = name && DB_URL_ENV.some((p) => up.includes(p)) ? "secret" : "unknown";
    FA.touchesPrivileged = true;
    return clientValue(node, { kind: "postgres", privilege, keySource: name ? { kind: "env", name } : { kind: "unknown" } });
  };

  // One level of helper inlining: evaluate the function's return values with its parameters bound to the args.
  const inlineCall = (f, n, env, depth) => {
    if (depth > MAX_INLINE_DEPTH) {
      cutoffs++;
      partial("analysis-depth", n);
      return [UNKNOWN];
    }
    const fnNode = f.node;
    const mod = modOfNode.get(fnNode);
    if (!mod) return [UNKNOWN];
    const fnScope = mod.scopes.scopes.get(fnNode);
    const callEnv = new Map(f.env ?? []);
    fnNode.params.forEach((p, i) => {
      for (const b of fnScope?.bindings.values() ?? []) if (b.kind === "param" && b.fnNode === fnNode && b.paramIndex === i && n.arguments[i]) callEnv.set(b, { node: n.arguments[i], env });
    });
    if (fnNode.body.type !== "BlockStatement") return evaluate(fnNode.body, callEnv, depth + 1);
    const out = [];
    walkNodes(fnNode.body, (x) => {
      if (x !== fnNode.body && isFunctionNode(x)) return false;
      if (x.type === "ReturnStatement" && x.argument) out.push(...evaluate(x.argument, callEnv, depth + 1));
    });
    return out.length ? out : [UNKNOWN];
  };

  const identities = new Map();
  const identityFor = (node, info) => {
    let id = identities.get(node);
    // (added for Check C) the same getUser read again from another call site of its helper: it is trusted only if
    // every reading takes the token from the Authorization header.
    if (id && !info.fromAuthHeader) id.fromAuthHeader = false;
    if (id && info.argUnknown) id.argUnknown = true;
    if (!id) {
      id = { id: FA.identities.length, node, where: where(node), file: modOfNode.get(node)?.path ?? null, line: node.loc?.start.line ?? 0, ...info, bindings: identityBindings(node), failsClosed: false };
      identities.set(node, id);
      FA.identities.push(id);
      checkFailsClosed(id);
    }
    return id;
  };
  // const { data: { user }, error } = await sb.auth.getUser(token)  ->  { user: ['user'], error: ['error'], data: [...] }
  const identityBindings = (callNode) => {
    const mod = modOfNode.get(callNode);
    let p = mod?.scopes.parents.get(callNode);
    while (p && (p.type === "AwaitExpression" || p.type === "TSAsExpression" || p.type === "TSNonNullExpression" || p.type === "ParenthesizedExpression")) p = mod.scopes.parents.get(p);
    const out = { names: [] };
    if (p?.type === "VariableDeclarator") {
      const st = [p.id];
      while (st.length) {
        const x = st.pop();
        if (!x) continue;
        if (x.type === "Identifier") out.names.push(x.name);
        else if (x.type === "ObjectPattern") for (const pr of x.properties) st.push(pr.type === "RestElement" ? pr.argument : pr.value);
        else if (x.type === "AssignmentPattern") st.push(x.left);
      }
    }
    return out;
  };

  const verifications = new Map();
  const verificationFor = (node, kind) => {
    let v = verifications.get(node);
    if (!v) {
      v = { id: FA.verifications.length, kind, node, where: where(node), file: modOfNode.get(node)?.path ?? null, line: node.loc?.start.line ?? 0, failsClosed: false };
      verifications.set(node, v);
      FA.verifications.push(v);
    }
    return v;
  };

  // ---------- handlers ----------
  const entryMod = loaded.entry ? mods.get(loaded.entry) : null;
  const addHandler = (kind, fnVal, callNode, extra = {}, level = 0) => {
    if (!fnVal || fnVal.k !== "fn") return false;
    const fnNode = fnVal.node;
    if (FA.handlers.some((x) => x.node === fnNode)) return true;
    const mod = modOfNode.get(fnNode);
    const sc = mod?.scopes.scopes.get(fnNode);
    const h = { kind, node: fnNode, where: where(callNode), authMode: extra.authMode ?? null };
    FA.handlers.push(h);
    const pv = (i) => {
      if (kind === "hono") return i === 0 ? T("honoCtx") : null;
      if (kind === "oak") return i === 0 ? T("oakCtx") : null;
      if (kind === "wrapper") return i === 0 ? T("req") : i === 1 ? T("wrapperCtx", { node: fnNode, identity: extra.identity ?? null }) : null;
      if (i === 0) return T("req");
      // Deno.serve(withAdmin(handler)) where the wrapper calls handler(req, admin): the other arguments it passes
      // (Hunt round 2, H2-7), read where the wrapper made them.
      const a = extra.wrapperArgs?.[i];
      return a && a.length ? a : null;
    };
    for (const b of sc?.bindings.values() ?? []) {
      if (b.kind === "param" && b.fnNode === fnNode) {
        const v = pv(b.paramIndex);
        if (v) setHandlerParam(b, v);
      }
    }
    // Deno.serve(withCors(handler)): the registered function is the wrapper's inner one, and it calls its own
    // wrapper parameter with the request (h(req)). That function is a handler too (H1-8).
    if ((kind === "deno" || kind === "std") && fnVal.env?.size && level < 3) {
      const reqB = [...(sc?.bindings.values() ?? [])].find((b) => b.kind === "param" && b.fnNode === fnNode && b.paramIndex === 0 && !b.path?.length);
      if (reqB) walkNodes(fnNode.body, (x) => {
        if (x !== fnNode.body && isFunctionNode(x)) return false;
        if (!isCall(x)) return;
        const callee = unwrap(x.callee);
        const cb = callee.type === "Identifier" ? bindingOf(callee) : null;
        if (!cb || !fnVal.env.has(cb)) return;
        if (!x.arguments.some((a) => unwrap(a)?.type === "Identifier" && bindingOf(unwrap(a)) === reqB)) return;
        const wrapperArgs = x.arguments.map((a) => (a.type === "SpreadElement" ? null : evaluate(a, fnVal.env)));
        for (const v of evaluate(callee, fnVal.env)) if (v.k === "fn") addHandler(kind, v, callNode, { ...extra, wrapperArgs }, level + 1);
      });
    }
    return true;
  };

  // Who withSupabase lets in (@supabase/server 1.x), as its weakest mode: "none", "publishable", "user" or "secret".
  // A list lets in anyone any entry lets in, "secret:jobs" is still a secret key, and with neither auth nor the older
  // allow the package asks for a signed-in user. Null when any possible value isn't one of those words.
  const WEAKEST = ["none", "publishable", "user", "secret"];
  const wrapperMode = (node) => {
    if (node.arguments.length < 2) return null;
    const cfg = evaluate(node.arguments[0]);
    if (cfg.length !== 1 || cfg[0].k !== "obj" || cfg[0].spreadTaint || cfg[0].opaque) return null;
    const plain = unwrap(cfg[0].node);
    if (plain?.type === "ObjectExpression" && plain.properties.some((p) => p.type === "SpreadElement" || p.computed)) return null;
    const authP = cfg[0].props.get("auth") ?? cfg[0].props.get("allow");
    if (!authP) return "user";
    const words = evaluate(authP.node, authP.env).flatMap((v) => (v.k === "array" ? v.parts : [v]));
    let weakest = 3;
    for (const v of words) {
      const at = v.k === "lit" && typeof v.value === "string" ? WEAKEST.indexOf(v.value.replace(/^(publishable|secret):.+$/, "$1")) : -1;
      if (at < 0) return null;
      weakest = Math.min(weakest, at);
    }
    return words.length ? WEAKEST[weakest] : null;
  };

  if (entryMod) {
    const handlersComplete = walkNodes(entryMod.ast.program, (node) => {
      if (!isCall(node)) return;
      const callee = unwrap(node.callee);
      const calleeVals = evaluate(callee);
      for (const cv of calleeVals) {
        // Deno.serve(handler) / Deno.serve(opts, handler) / Deno.serve({ handler })
        if (isMember(callee) && propName(callee) === "serve" && evaluate(callee.object).some((v) => v.k === "deno")) {
          const fnArg = node.arguments.find((a) => a.type !== "ObjectExpression") ?? null;
          let fv = fnArg ? evaluate(fnArg).find((v) => v.k === "fn") : null;
          if (!fv && node.arguments[0]?.type === "ObjectExpression") {
            const o = evaluate(node.arguments[0]).find((v) => v.k === "obj");
            const h = o?.props.get("handler");
            fv = h ? evaluate(h.node, h.env).find((v) => v.k === "fn") : null;
          }
          if (fv) addHandler("deno", fv, node);
          // Deno.serve(withSupabase({ auth }, handler)): the wrapper's own call registers the handler.
          else if (fnArg && isCall(unwrap(fnArg)) && evaluate(unwrap(unwrap(fnArg).callee)).some((v) => v.k === "withSupabase")) {
            /* read below, at the withSupabase call */
          } else if (fnArg && evaluate(fnArg).some((v) => v.k === "appFetch")) {
            /* app.fetch: handlers registered through the app */
          } else if (!(fnArg && isMember(unwrap(fnArg)) && propName(unwrap(fnArg)) === "fetch")) partial("handler-unrecognised", node);
          return;
        }
        if (cv.k === "serveFn") {
          const fv = node.arguments.map((a) => evaluate(a).find((v) => v.k === "fn")).find(Boolean);
          if (fv) addHandler("std", fv, node);
          else partial("handler-unrecognised", node);
          return;
        }
        if (cv.k === "withSupabase") {
          const authMode = wrapperMode(node);
          const fv = evaluate(node.arguments[node.arguments.length - 1]).find((v) => v.k === "fn");
          const identity = authMode === "user" ? identityFor(node, { kind: "wrapper-user", fromAuthHeader: true, argUnknown: false, client: null }) : null;
          if (identity) identity.failsClosed = true;
          if (fv) addHandler("wrapper", fv, node, { authMode, identity });
          else partial("handler-unrecognised", node);
          return;
        }
        if (cv.k === "appMethod") {
          const kind = cv.app.k === "honoApp" ? "hono" : "oak";
          if (["get", "post", "put", "patch", "delete", "all", "on", "use", "options", "head"].includes(cv.m)) {
            for (const a of node.arguments) {
              const fv = evaluate(a).find((v) => v.k === "fn");
              if (fv) addHandler(kind, fv, node);
            }
          } else if (node.arguments.some((a) => evaluate(a).some((v) => v.k === "fn"))) partial("handler-unrecognised", node);
          return;
        }
      }
    });
    if (!handlersComplete) partial("analysis-budget", entryMod.ast.program);
    // export default { fetch(req) {...} }
    for (const s of entryMod.ast.program.body) {
      if (s.type !== "ExportDefaultDeclaration") continue;
      const o = evaluate(s.declaration).find((v) => v.k === "obj");
      const fp = o?.props.get("fetch");
      if (fp) addHandler("deno", evaluate(fp.node, fp.env).find((v) => v.k === "fn"), s);
      if (evaluate(s.declaration).some((v) => v.k === "fn")) addHandler("deno", evaluate(s.declaration).find((v) => v.k === "fn"), s);
    }
  }

  // ---------- call records (every client call, privileged or not) ----------
  const unroll = (callNode) => {
    const steps = [];
    let cur = callNode;
    while (cur && isCall(unwrap(cur))) {
      const c = unwrap(cur);
      const callee = unwrap(c.callee);
      if (!isMember(callee)) break;
      steps.unshift({ method: propName(callee), args: c.arguments, node: c, computed: callee.computed && propName(callee) == null });
      cur = callee.object;
    }
    return { root: cur ? unwrap(cur) : null, steps };
  };

  // Which plain calls of a module may reach a helper. Asking every call again for every helper took most of the time in
  // a long function, so a call whose callee has a cached value is filed under the helpers in it. A callee with no
  // cached value (a cycle) is read again each time, in the order of the code, as if there were no index. A handler that
  // registers empties the value cache, and the index with it.
  const siteIndexes = new Map(); // mod -> { cache, byFn: Map<fnNode, positions>, open: positions, busy }
  const reaches = (x, fnNode) => evaluate(unwrap(x.callee)).some((v) => v.k === "fn" && v.node === fnNode);
  const plainCallsTo = (mod, plain, fnNode) => {
    let ix = siteIndexes.get(mod);
    if (ix?.busy) return plain.filter((x) => reaches(x, fnNode));
    if (!ix || ix.cache !== nodeCache) siteIndexes.set(mod, (ix = { cache: nodeCache, byFn: new Map(), open: plain.map((_, i) => i), busy: false }));
    const hits = [...(ix.byFn.get(fnNode) ?? [])];
    const open = ix.open;
    const stillOpen = [];
    ix.busy = true;
    try {
      for (const i of open) {
        const hit = reaches(plain[i], fnNode);
        if (nodeCache !== ix.cache) {
          // A handler registered while this callee was read: the calls after it are read with the new values.
          siteIndexes.delete(mod);
          const before = hits.filter((j) => j < i);
          if (hit) before.push(i);
          for (let j = i + 1; j < plain.length; j++) if (reaches(plain[j], fnNode)) before.push(j);
          return before.sort((a, b) => a - b).map((j) => plain[j]);
        }
        if (hit) hits.push(i);
        const known = nodeCache.get(NO_ENV)?.get(unwrap(plain[i].callee));
        if (!known) stillOpen.push(i);
        else {
          for (const f of new Set(known.filter((v) => v.k === "fn").map((v) => v.node))) {
            if (!ix.byFn.has(f)) ix.byFn.set(f, []);
            ix.byFn.get(f).push(i);
          }
        }
      }
      ix.open = stillOpen;
    } catch (e) {
      siteIndexes.delete(mod); // half filled: never used again
      throw e;
    } finally {
      ix.busy = false;
    }
    return hits.sort((a, b) => a - b).map((i) => plain[i]);
  };
  const callSitesOf = (fnNode) => {
    const sites = [];
    for (const mod of mods.values()) {
      const { plain, complete } = indexOf(mod);
      for (const x of plainCallsTo(mod, plain, fnNode)) sites.push(x);
      if (!complete) partial("analysis-budget", mod.ast.program);
    }
    return sites;
  };
  const MAX_SITES = 20;
  const siteCache = new Map();
  const sitesOf = (fnNode) => {
    if (!siteCache.has(fnNode)) {
      const all = callSitesOf(fnNode);
      if (all.length > MAX_SITES) partial("analysis-budget", fnNode);
      siteCache.set(fnNode, all.slice(0, MAX_SITES));
    }
    return siteCache.get(fnNode);
  };
  const enclosingFunction = (node) => {
    const mod = modOfNode.get(node);
    let p = mod?.scopes.parents.get(node);
    while (p && !isFunctionNode(p)) p = mod.scopes.parents.get(p);
    return p ?? null;
  };
  const envForSite = (fnNode, site, outerEnv = null) => {
    const mod = modOfNode.get(fnNode);
    const sc = mod?.scopes.scopes.get(fnNode);
    const env = new Map();
    for (const b of sc?.bindings.values() ?? []) if (b.kind === "param" && b.fnNode === fnNode && site.arguments[b.paramIndex]) env.set(b, { node: site.arguments[b.paramIndex], env: outerEnv });
    return env;
  };
  // (added for Check C) one env per call path: a helper called from another helper is read with the outer helper's
  // call-site values too (handler -> outer(body.id) -> inner(id)), up to 3 helper levels and 40 paths.
  const MAX_ENVS = 40;
  const isHelperFn = (fnNode) => !!fnNode && !FA.handlers.some((h) => h.node === fnNode) && fnNode.params?.length > 0;
  // The envs of a helper are kept, so values read in them are reused by every call in that helper. Fresh ones for each
  // call read the same values again and again, and long functions ran out of their analysis budget on that. They
  // depend on which functions are handlers, so a new handler drops them.
  let envLists = new Map(); // fnNode -> [envs at depth 0, 1, ...]
  let envListsFor = "";
  const envsOf = (fnNode, depth = 0) => {
    const now = `${handlerEpoch}|${FA.handlers.length}`;
    if (now !== envListsFor) {
      envLists = new Map();
      envListsFor = now;
    }
    const lists = envLists;
    const kept = lists.get(fnNode)?.[depth];
    if (kept) return kept;
    const out = buildEnvs(fnNode, depth);
    if (envListsFor === `${handlerEpoch}|${FA.handlers.length}` && lists === envLists) {
      if (!lists.has(fnNode)) lists.set(fnNode, []);
      lists.get(fnNode)[depth] = out;
    }
    return out;
  };
  const buildEnvs = (fnNode, depth) => {
    const out = [];
    for (const site of sitesOf(fnNode)) {
      const outer = enclosingFunction(site);
      const chain = depth < 3 && isHelperFn(outer) && sitesOf(outer).length ? envsOf(outer, depth + 1) : [null];
      for (const oe of chain) {
        out.push(envForSite(fnNode, site, oe));
        if (out.length >= MAX_ENVS) {
          partial("analysis-budget", fnNode);
          return out;
        }
      }
    }
    return out;
  };

  const isOuterCall = (node, parents) => {
    const p = parents.get(node);
    if (!p) return true;
    if (isMember(p) && p.object === node) {
      const gp = parents.get(p);
      if (isCall(gp) && gp.callee === p) return false;
    }
    if ((p.type === "TSNonNullExpression" || p.type === "TSAsExpression") && isMember(parents.get(p))) return false;
    return true;
  };

  const buildRecord = (node, roots, steps, env) => {
    for (const rv of roots) {
      let client = rv.client ?? null;
      let s = steps;
      let op = null;
      const rec = { id: FA.calls.length, node, env, where: where(node), file: modOfNode.get(node)?.path ?? null, line: node.loc?.start.line ?? 0, client, op: null, table: null, rpc: null, filters: [], payload: null, select: null, admin: null, storage: null, steps: s.map((x) => ({ method: x.method, args: x.args, node: x.node })) };
      if (rv.k === "client") {
        if (s[0]?.method === "schema") s = s.slice(1);
        if (s[0]?.method === "from") {
          rec.table = { node: s[0].args[0] ?? null, name: firstLit(s[0].args[0] ? evaluate(s[0].args[0], env) : []) };
          for (const st of s.slice(1)) {
            if (OPS.has(st.method) && !op) {
              op = st.method;
              if (st.method === "select") {
                const text = firstLit(st.args[0] ? evaluate(st.args[0], env) : []);
                rec.select = parseSelect(text);
                rec.selectText = typeof text === "string" ? text : null; // raw text keeps !inner (H4-9)
              } else if (st.method !== "delete") rec.payload = { node: st.args[0] ?? null, keys: payloadKeys(st.args[0], env) };
            } else if (st.method === "select") {
              const text = firstLit(st.args[0] ? evaluate(st.args[0], env) : []);
              rec.select = parseSelect(text);
              rec.selectText = typeof text === "string" ? text : null; // raw text keeps !inner (H4-9)
            }
            if (FILTERS.has(st.method)) rec.filters.push({ method: st.method, column: st.method === "match" ? null : firstLit(st.args[0] ? evaluate(st.args[0], env) : []), args: st.args, node: st.node, valueNode: st.method === "match" || st.method === "or" ? st.args[0] ?? null : st.args[st.method === "filter" ? 2 : 1] ?? null });
          }
          op = op ?? "select";
        } else if (s[0]?.method === "rpc") {
          op = "rpc";
          rec.rpc = { nameNode: s[0].args[0] ?? null, name: firstLit(s[0].args[0] ? evaluate(s[0].args[0], env) : []), argsNode: s[0].args[1] ?? null, keys: payloadKeys(s[0].args[1], env) };
          for (const st of s.slice(1)) if (FILTERS.has(st.method)) rec.filters.push({ method: st.method, column: firstLit(st.args[0] ? evaluate(st.args[0], env) : []), args: st.args, node: st.node, valueNode: st.args[1] ?? null });
        } else continue;
      } else if (rv.k === "adminNs" && s[0]) {
        op = `auth.admin.${s[0].method}`;
        rec.admin = { method: s[0].method, args: s[0].args, known: ADMIN_METHODS.has(s[0].method) };
      } else if (rv.k === "adminMethod" && s[0]) {
        // auth.admin.mfa.deleteFactor({ userId, id }) and any other nested admin namespace: an admin call we don't
        // model one by one, so every request value in its arguments counts as an account id (H3-9).
        op = `auth.admin.${rv.m}.${s[0].method}`;
        rec.admin = { method: `${rv.m}.${s[0].method}`, args: s[0].args, known: false };
      } else if (rv.k === "storageNs" && s[0]?.method === "from" && s[1]) {
        op = `storage.${s[1].method}`;
        rec.storage = { bucketNode: s[0].args[0] ?? null, bucket: firstLit(s[0].args[0] ? evaluate(s[0].args[0], env) : []), method: s[1].method, args: s[1].args, known: STORAGE_METHODS.has(s[1].method) };
      } else if (rv.k === "storageNs" && s[0] && s[0].method !== "from") {
        // storage.deleteBucket(bucket), emptyBucket, updateBucket and any other call on storage itself (Hunt round 4,
        // H4-12): the first argument is the bucket; for a method Rolelock doesn't know, every argument is a sink and the
        // read is partial.
        op = `storage.${s[0].method}`;
        const known = BUCKET_METHODS.has(s[0].method);
        rec.storage = { bucketNode: s[0].args[0] ?? null, bucket: firstLit(s[0].args[0] ? evaluate(s[0].args[0], env) : []), method: s[0].method, args: known ? [] : s[0].args.slice(1), known };
        if (!known && client.privilege !== "public") partial("storage-call-not-read", node);
      } else continue;
      if (s.some((x) => x.computed)) partial("dynamic-property-on-client", node);
      rec.op = op;
      FA.calls.push(rec);
    }
  };

  // Does this call chain look like a Supabase client call? .from(t).<select|insert|update|upsert|delete>, .rpc(),
  // .schema(s).from(t)..., .auth.admin.<method>() or .storage.from(b).<method>(). Matching the shape, not bare method
  // names, keeps Buffer.from(x) or sdk.files.delete(id) from reading as database calls.
  const clientCallShape = (root, steps) => {
    const i = steps[0]?.method === "schema" ? 1 : 0;
    if (steps[i]?.method === "rpc") return true;
    if (steps[i]?.method === "from" && DB_OPS.has(steps[i + 1]?.method)) return true;
    const r = unwrap(root);
    if (!isMember(r)) return false;
    const inner = unwrap(r.object);
    if (propName(r) === "admin" && isMember(inner) && propName(inner) === "auth") return ADMIN_METHODS.has(steps[0]?.method);
    // .auth.admin.mfa.<method>(): a nested admin namespace (H3-9).
    if (isMember(inner) && propName(inner) === "admin" && isMember(unwrap(inner.object)) && propName(unwrap(inner.object)) === "auth") return !!steps[0];
    if (propName(r) === "storage") return (steps[0]?.method === "from" && STORAGE_METHODS.has(steps[1]?.method)) || (!!steps[0] && steps[0].method !== "from" && !steps[1]);
    return false;
  };

  // ---------- the ledger's T1 and T3 touch points (ROOT-CAUSE 3.2, 30 Nov 2026) ----------
  // syntacticShape(callNode) -> "chain" | "api" | null. Deliberately dumb: the names along the call chain, not what
  // they evaluate to. "chain": .from(x).<select|insert|update|upsert|delete>, .rpc(...), .auth.admin.<m>(...),
  // .storage.from(b).<m>(...) or .storage.<bucket method>(...) at ANY position of the chain (clients.get("a").from(t)
  // .delete() included). "api": a call whose arguments spell a Supabase API path (/rest/v1, /auth/v1, /storage/v1,
  // /graphql/v1) in a literal or template.
  const API_PATH = /\/(rest|auth|storage|graphql)\/v1(\/|\?|$)/;
  const chainNames = (callNode) => {
    const out = [];
    let cur = unwrap(callNode);
    for (let i = 0; cur && i < 40; i++) {
      if (isCall(cur)) {
        const c = unwrap(cur.callee);
        if (!isMember(c)) break;
        out.unshift({ name: propName(c), call: true });
        cur = unwrap(c.object);
      } else if (isMember(cur)) {
        out.unshift({ name: propName(cur), call: false });
        cur = unwrap(cur.object);
      } else break;
    }
    return out;
  };
  const syntacticShape = (callNode) => {
    const ns = chainNames(callNode);
    for (let i = 0; i < ns.length; i++) {
      const a = ns[i];
      const b = ns[i + 1];
      if (a.call && a.name === "from" && b?.call && DB_OPS.has(b.name)) return "chain";
      if (a.call && a.name === "rpc") return "chain";
      if (!a.call && a.name === "auth" && b && !b.call && b.name === "admin" && ns.slice(i + 2).some((x) => x.call)) return "chain";
      if (!a.call && a.name === "storage" && b?.call && (b.name === "from" ? ns[i + 2]?.call && STORAGE_METHODS.has(ns[i + 2].name) : BUCKET_METHODS.has(b.name))) return "chain";
    }
    const args = callNode.arguments ?? [];
    for (const a of args.slice(0, 2)) {
      const x = unwrap(a);
      const text = x?.type === "StringLiteral" ? x.value : x?.type === "TemplateLiteral" ? x.quasis.map((q) => q.value.cooked ?? "").join("${}") : x?.type === "Identifier" ? constText(x) : x?.type === "BinaryExpression" && x.operator === "+" ? plusText(x) : null;
      if (typeof text === "string" && text.length < 4000 && API_PATH.test(text)) return "api";
    }
    return null;
  };
  // The literal pieces of a + concatenation ("/rest/v1/orders?id=eq." + id).
  const plusText = (x, level = 0) => {
    if (level > 30) return null;
    const u = unwrap(x);
    if (u?.type === "BinaryExpression" && u.operator === "+") return `${plusText(u.left, level + 1) ?? "${}"}${plusText(u.right, level + 1) ?? "${}"}`;
    if (u?.type === "StringLiteral") return u.value;
    if (u?.type === "TemplateLiteral") return u.quasis.map((q) => q.value.cooked ?? "").join("${}");
    if (u?.type === "Identifier") return constText(u);
    return null;
  };
  // The literal text a const holds (a URL built once and reused).
  const constText = (id, level = 0) => {
    const b = bindingOf(id);
    const x = b && b.kind === "const" && !b.path?.length && b.init ? unwrap(b.init) : null;
    if (!x || level > 2) return null;
    if (x.type === "StringLiteral") return x.value;
    if (x.type === "TemplateLiteral") return x.quasis.map((q) => q.value.cooked ?? "").join("${}");
    if (x.type === "Identifier") return constText(x, level + 1);
    return null;
  };
  FA.touchSites = [];
  const touchSeen = new Set();
  const touchSite = (node, shape) => {
    const w = where(node);
    const key = `${w}:${node.loc?.start.column ?? 0}`;
    if (touchSeen.has(key)) return;
    touchSeen.add(key);
    FA.touchSites.push({ kind: "T1", node, shape, where: w, file: modOfNode.get(node)?.path ?? null, line: node.loc?.start.line ?? 0, col: node.loc?.start.column ?? 0 });
  };
  const partialAt = (node) => {
    const f = modOfNode.get(node)?.path ?? null;
    const l = node?.loc?.start.line ?? 0;
    return FA.partial.some((p) => p.file === f && p.line === l);
  };
  // A privileged call no record came from: a database-shaped chain on a client we couldn't place, or a call on a
  // secret- or unknown-key client in a shape we don't model. Never silence (T1: db-call-shape-unfollowed). A chain
  // whose every root is plainly not a client (a local object, a literal, request data) is not a database call.
  const CLIENT_HARMLESS = new Set(["channel", "removeChannel", "removeAllChannels", "getChannels"]);
  const PLAINLY_NOT_CLIENT = new Set(["obj", "array", "lit", "str", "taint", "taintMethod", "fn", "cls", "clean", "pureFn", "pureNs", "env", "dbResult", "userField", "user", "json", "deno", "urlCtor", "global"]);
  const privilegedHandle = (v) => (v.k === "client" || v.k === "query" || v.k === "bucket" || v.k === "storageNs" || v.k === "adminNs" || v.k === "adminMethod" || v.k === "storageMethod" || v.k === "bucketMethod" || (v.k === "clientMethod" && v.m !== "from" && v.m !== "schema" && !CLIENT_HARMLESS.has(v.m))) && v.client && v.client.privilege !== "public" && v.client.privilege !== "user" && v.client.kind !== "postgres";
  const unfollowed = (node, shaped, recordsBefore, rootVals, steps = []) => {
    if (FA.calls.length > recordsBefore) {
      if (!shaped && FA.calls.slice(recordsBefore).some((c) => c.client && PRIVATE_KEYS.has(c.client.privilege))) touchSite(node, "followed");
      return;
    }
    const first = steps[0]?.method;
    const clientStep = rootVals.some((v) => v.k === "client" && v.client?.kind !== "postgres" && v.client?.privilege !== "public" && v.client?.privilege !== "user") && first && !CLIENT_HARMLESS.has(first) && first !== "from" && first !== "schema" && first !== "auth" && first !== "storage";
    const handle = rootVals.some((v) => privilegedHandle(v) && v.k !== "client");
    if (!shaped && !clientStep && !(handle && !steps.length)) return;
    // A root that already has its own reading limit (remote code, an import we couldn't read) isn't counted twice.
    if (rootVals.some((v) => v.k === "remote" || v.k === "remoteResult" || v.k === "unresolvedImport") && !rootVals.some(privilegedHandle)) {
      for (const s of FA.touchSites) if (s.node === node) s.rootLimit = true;
      return;
    }
    // A Supabase API path with no secret key anywhere in the call (console.log(`${url}/rest/v1/x`)): nothing
    // privileged is sent by this call. With the key in it, a sender Rolelock doesn't model is a reading limit.
    const provenArg = (a) => a && a.type !== "SpreadElement" && !secretInside(a, null, node) && evaluate(a).every((v) => { const c = classOf(v); return c === "clean" || c === "taint" || c === "db"; });
    if (shaped === "api" && (node.arguments ?? []).every(provenArg)) {
      for (const s of FA.touchSites) if (s.node === node) s.noKey = true;
      return;
    }
    if (shaped && rootVals.length && rootVals.every((v) => PLAINLY_NOT_CLIENT.has(v.k))) {
      // The ledger clears a T1 site as "not a client" only on this mark.
      for (const s of FA.touchSites) if (s.node === node) s.notClient = true;
      return;
    }
    if (!shaped) touchSite(node, "method");
    if (!partialAt(node)) partial("db-call-shape-unfollowed", node);
  };
  const PRIVATE_KEYS = new Set(["secret", "unknown"]);
  // A client method value called directly or through call / apply / bind: del(bucket) after
  // const del = admin.storage.deleteBucket.bind(admin.storage), or storage.deleteBucket.call(storage, bucket).
  const methodValueCall = (node, cv, args) => {
    for (const v0 of cv) {
      let v = v0;
      let list = args;
      if (v.k === "bound") {
        if (v.how === "call") list = args.slice(1);
        else if (v.how === "apply") {
          const arr = args[1] ? unwrap(args[1]) : null;
          if (arr?.type !== "ArrayExpression" || arr.elements.some((e) => !e || e.type === "SpreadElement")) continue;
          list = arr.elements;
        } else if (args.length > 1) continue;
        v = v.target;
      }
      if (v.k === "fetchFn") {
        rawFetch(Object.assign(Object.create(node), { arguments: list, __orig: node }));
        continue;
      }
      const step = (m, a) => ({ method: m, args: a, node });
      if (v.k === "storageMethod" && v.m !== "from") buildRecord(node, [T("storageNs", { client: v.client })], [step(v.m, list)], null);
      else if (v.k === "adminMethod") buildRecord(node, [T("adminNs", { client: v.client })], [step(v.m, list)], null);
      else if (v.k === "clientMethod" && v.m === "rpc") buildRecord(node, [T("client", { client: v.client })], [step("rpc", list)], null);
      else if (v.k === "bucketMethod" && v.bucket?.node) buildRecord(node, [T("storageNs", { client: v.client })], [step("from", v.bucket.node.arguments ?? []), step(v.m, list)], v.bucket.env ?? null);
    }
  };
  // The chains that made the query or bucket handles among these values (each value remembers its last call).
  const originJoins = (vals) => {
    const out = [];
    for (const v of vals) {
      if ((v.k !== "query" && v.k !== "bucket") || !v.node || v.node.type === "TaggedTemplateExpression") continue;
      const u = unroll(v.node);
      if (!u.root || !u.steps.length) continue;
      if (!evaluate(u.root, v.env ?? null).some(isRecordRoot)) continue;
      out.push({ root: u.root, steps: u.steps, env: v.env ?? null });
    }
    return out;
  };

  // Every client the files make is read up front (30 Nov 2026), so a secret-key client that is only stored in a Map
  // or handed to code we don't follow still makes the function privileged. Constructors inside a helper with
  // parameters are left to their call sites (their key may be a parameter).
  const CLIENT_CTORS = new Set(["createClient", "SupabaseClient", "Pool", "Client", "postgres", "StorageClient", "GoTrueAdminApi", "AuthAdminApi"]);
  const readClientsUpFront = () => {
    for (const mod of mods.values()) {
      walkNodes(mod.ast.program, (x) => {
        if (!(isCall(x) || x.type === "NewExpression")) return;
        const c = unwrap(x.callee);
        const nm = c?.type === "Identifier" ? c.name : isMember(c) ? propName(c) : null;
        if (!nm || !CLIENT_CTORS.has(nm) || isHelperFn(enclosingFunction(x))) return;
        evaluate(x);
      });
    }
  };

  // T3 (30 Nov 2026): a secret- or unknown-key client, or a method or namespace taken from one (admin.from,
  // admin.auth.admin.deleteUser), handed as an argument to code Rolelock doesn't bind into: an imported library,
  // Reflect.apply / Reflect.get, Function.prototype.call.call, a global, anything that isn't a local function or class it
  // follows with the argument bound. What that code does with the client is unknown, so it is a privileged escape
  // (NOT CHECKED), whatever is spelled at the call. A stored query handle counts too; a chain written inline in the
  // argument (waitUntil(admin.from("t").delete()...)) is already a record of its own.
  const ESCAPE_KINDS = new Set(["client", "authNs", "adminNs", "storageNs", "clientMethod", "authMethod", "adminMethod", "storageMethod", "bucketMethod"]);
  // A parameter called with the client (handler(req, admin) in a handler wrapper, f(admin) in a callback helper) is
  // followed by the handler-wrapper read or is a reading limit of its own (callback-value-not-followed); c.set() is read
  // by name.
  const FOLLOWED_CALLEES = new Set(["fn", "cls", "promiseFn", "createClient", "pgFactory", "param", "ctxStoreSet"]);
  const BOUND_METHODS = new Set(["clientMethod", "authMethod", "adminMethod", "storageMethod", "bucketMethod"]);
  // executor: the callee only runs what it is handed (Promise.all, allSettled, race, any, resolve, a waitUntil).
  const privateClientValue = (v, argNode, level = 0, executor = false) => {
    if (!v || level > 2) return false;
    if (ESCAPE_KINDS.has(v.k) && v.client && PRIVATE_KEYS.has(v.client.privilege)) return true;
    if ((v.k === "query" || v.k === "bucket") && v.client && PRIVATE_KEYS.has(v.client.privilege)) {
      const a = unwrap(argNode);
      if (a?.type === "Identifier" || isMember(a)) return true;
      // (30 Nov 2026, BUG-5) A handle made inline that is not yet a whole call (lib.run(admin.from("t"), id),
      // f(admin.storage.from("b"))) is no record of its own: the library finishes the query.
      // (30 Nov 2026, review) Only an executor's whole chain (waitUntil(admin.from("t").delete().eq(...)),
      // Promise.all([chain, chain])) is still read as its own record. Any other callee may add a filter to a whole
      // chain (lib.scope(admin.from("t").update(x), id) then .eq("id", id)), and a handle reaching it through a
      // conditional, a logical, a sequence, an array or an object is the same handle.
      if (!executor) return true;
      if (isCall(a)) {
        const u = unroll(a);
        return !(u.root && u.steps.length && clientCallShape(u.root, u.steps));
      }
      return !!a; // an executor's array element (no node) is read as its own record
    }
    if (v.k === "array") return v.parts.some((p) => privateClientValue(p, null, level + 1, executor));
    if (v.k === "obj") return [...v.props.values()].some((p) => p.node?.type !== "ObjectMethod" && evaluate(p.node, p.env).some((x) => privateClientValue(x, p.node, level + 1, executor)));
    return false;
  };
  const EXECUTOR_METHODS = new Set(["all", "allSettled", "race", "any", "resolve"]);
  const isExecutorCallee = (callee) => {
    const c = unwrap(callee);
    if (!isMember(c)) return false;
    const m = propName(c);
    const o = unwrap(c.object);
    if (m === "waitUntil") return true;
    return EXECUTOR_METHODS.has(m) && o?.type === "Identifier" && o.name === "Promise" && !bindingOf(o);
  };
  const CALLBACK_RUNNERS = new Set(["map", "flatMap", "forEach", "filter", "reduce", "reduceRight", "some", "every", "find", "findIndex", "findLast", "findLastIndex", "sort", "then", "catch", "finally"]);
  const callbackRunner = (callee, env) => {
    const c = unwrap(callee);
    if (!isMember(c) || !CALLBACK_RUNNERS.has(propName(c))) return false;
    return !evaluate(unwrap(c.object), env).some((v) => v.k === "remote" || v.k === "remoteNs" || v.k === "remoteResult");
  };
  // The return expressions of a function written inline (a concise arrow body, or return statements not inside a
  // nested function).
  const inlineReturns = (fnNode) => {
    if (!fnNode || !(fnNode.type === "ArrowFunctionExpression" || fnNode.type === "FunctionExpression")) return [];
    if (fnNode.body?.type !== "BlockStatement") return [fnNode.body];
    const out = [];
    walkNodes(fnNode.body, (x) => {
      if (x !== fnNode.body && (x.type === "ArrowFunctionExpression" || x.type === "FunctionExpression" || x.type === "FunctionDeclaration")) return false;
      if (x.type === "ReturnStatement" && x.argument) out.push(x.argument);
    });
    return out;
  };
  const clientEscapeCheck = (node) => {
    const args = node.arguments ?? [];
    if (!args.length || FA.escapes.some((x) => x.node === node)) return;
    const helper = enclosingFunction(node);
    const envs = isHelperFn(helper) ? envsOf(helper) : [];
    for (const env of envs.length ? envs : [null]) {
      // A step of a Supabase chain (db.from("t").update({ n: db.rpc(...) })) sends a handle in its arguments as data.
      const u0 = isCall(node) ? unroll(node) : null;
      const executor = isExecutorCallee(node.callee) || !!(u0?.root && u0.steps.length && clientCallShape(u0.root, u0.steps));
      const runner = callbackRunner(node.callee, env);
      const leaks = args.some((a) => {
        const an = a.type === "SpreadElement" ? a.argument : a;
        if (evaluate(an, env).some((v) => privateClientValue(v, an, 0, executor))) return true;
        // (30 Nov 2026, review) A callback written inline that returns a handle (lib.run(() => admin.from("t")
        // .update(x), id)): the library gets the handle when it calls it.
        // An array or promise method that runs the callback here (items.map(cb), p.then(cb)) hands the handles back
        // to this code, where they are read as values again.
        return !executor && !runner && inlineReturns(unwrap(an)).some((r) => evaluate(r, null).some((v) => privateClientValue(v, r, 0, false)));
      });
      if (!leaks) continue;
      const cv = evaluate(unwrap(node.callee), env);
      // admin.storage.deleteBucket.bind(admin.storage): a client method bound to its client is read as that method.
      if (cv.length && cv.every((v) => FOLLOWED_CALLEES.has(v.k) || (v.k === "bound" && BOUND_METHODS.has(v.target?.k)))) continue;
      escape(node);
      return;
    }
  };
  const anyPrivateClient = () => FA.clients.some((c) => PRIVATE_KEYS.has(c.privilege));
  // (30 Nov 2026, review) T3 for every call into code Rolelock doesn't follow, whether or not its result is used: the
  // escape check used to run only when the call's value was read, so await purge(SERVICE_ROLE_KEY, body.id) as a plain
  // statement was never a touch point. It runs here for every call or new whose callee is a remote library value (a
  // named, default or namespace import, or what one returned), with or without a secret-key client in the function.
  // A Postgres-capable driver Rolelock doesn't model (pg-promise, knex, kysely, drizzle, prisma, neon, slonik...) is a
  // reading limit wherever it is called: it may hold a database URL under any env name.
  const UNMODELLED_PG = /(^|[:/@])(pg-promise|pg-native|knex|kysely|drizzle-orm|@neondatabase\/serverless|slonik|sequelize|typeorm|@prisma\/client|prisma|@vercel\/postgres|@mikro-orm\/[a-z0-9-]+|mikro-orm|objection|massive|zapatos|@databases\/pg|postgres-js|pg-gateway|@electric-sql\/pglite)(@|\/|$)/i;
  const REMOTE_KINDS = new Set(["remote", "remoteResult", "remoteNs"]);
  // (round 10) Other ways the key leaves: a socket or stream opened to another host (WebSocket, EventSource,
  // XMLHttpRequest, Deno.connect, navigator.sendBeacon), or the key put where any library can read it (a global
  // object's property, Deno.env.set, process.env.X = ...). A socket's bytes are written later and are not followed, so
  // opening one while the key is read outside createClient is an escape too.
  const GLOBAL_OBJ = new Set(["globalThis", "window", "self", "global"]);
  const NET_CTORS = new Set(["WebSocket", "WebSocketStream", "EventSource"]);
  const globalName = (n) => {
    const x = unwrap(n);
    return x?.type === "Identifier" && !bindingOf(x) ? x.name : null;
  };
  const otherKeySink = (node) => {
    if (node.type === "AssignmentExpression") {
      if (!isMember(node.left)) return;
      const root = rootIdentOf(node.left);
      const rn = root ? globalName(root) : null;
      const procEnv = rn === "process" || (isMember(unwrap(node.left).object) && propName(unwrap(node.left).object) === "env" && rootIdentOf(node.left) && globalName(rootIdentOf(node.left)) === "Deno");
      if ((rn && (GLOBAL_OBJ.has(rn) || procEnv)) && secretInside(node.right, null, node)) escape(node);
      return;
    }
    globalArgSink(node);
    const callee = unwrap(node.callee);
    const g = globalName(callee);
    if (g && NET_CTORS.has(g)) return escapeCheck(node, null);
    if (g === "XMLHttpRequest") {
      if (!keyConfined()) escape(node);
      return;
    }
    if (!isMember(callee)) return;
    const obj = unwrap(callee.object);
    const m = propName(callee);
    const og = globalName(obj);
    if (og === "navigator" && m === "sendBeacon") return escapeCheck(node, null);
    if (og === "Deno" && (m === "connect" || m === "connectTls" || m === "startTls")) {
      if (!keyConfined()) escape(node);
      return;
    }
    if (isMember(obj) && propName(obj) === "env" && globalName(unwrap(obj.object)) === "Deno" && m === "set") return escapeCheck(node, null);
    if (og && GLOBAL_OBJ.has(og) && (m === "WebSocket" || m === "EventSource")) return escapeCheck(node, null);
    if (og && GLOBAL_OBJ.has(og) && (m === "XMLHttpRequest" || m === "connect")) {
      if (!keyConfined()) escape(node);
      return;
    }
    if ((m === "defineProperty" || m === "set") && (og === "Object" || og === "Reflect") && node.arguments?.[0] && GLOBAL_OBJ.has(globalName(node.arguments[0]) ?? "") && node.arguments.slice(1).some((a) => secretInside(a, null, node))) escape(node);
  };
  // (round 10 second wave) Any call handed the global object and the key (Object.assign(globalThis, { k: key }),
  // _.set(window, "k", key)) puts the key where any library can read it.
  const globalArgSink = (node) => {
    const args = node.arguments ?? [];
    const gi = args.findIndex((a) => GLOBAL_OBJ.has(globalName(a) ?? ""));
    if (gi < 0) return;
    if (args.some((a, i) => i !== gi && secretInside(a, null, node))) escape(node);
  };
  // (round 10 second wave) A network door, or the global object, taken as a value rather than called where it is
  // named (const W = WebSocket; new W(url + key), const send = navigator.sendBeacon.bind(navigator)) can't be
  // followed: with the key not confined to createClient, that is an escape.
  const NET_REF = new Set(["WebSocket", "WebSocketStream", "EventSource", "XMLHttpRequest", "sendBeacon", "connect", "connectTls", "startTls", "navigator"]);
  const netRefSink = (node) => {
    const parent = parentNode(node);
    if ((isCall(parent) || parent?.type === "NewExpression") && unwrap(parent.callee) === node) return;
    if (node.type === "Identifier") {
      // Only a reference: not a property name (pool.connect), an object or class key, an import / export name or a type.
      if (isMember(parent) && parent.property === node && !parent.computed) return;
      if ((parent?.type === "ObjectProperty" || parent?.type === "ObjectMethod" || parent?.type === "ClassMethod" || parent?.type === "ClassProperty") && parent.key === node && !parent.computed) return;
      if (/^(Import|Export)|^TS/.test(parent?.type ?? "")) return;
      if (!globalName(node)) return;
      // navigator.sendBeacon(...) is read at its member; WebSocket.OPEN and the like are constants.
      if (isMember(parent) && parent.object === node) return;
      if (parent?.type === "UnaryExpression" && parent.operator === "typeof") return;
    } else {
      const obj = unwrap(node.object);
      const og = globalName(obj);
      const denoNet = og === "Deno" && ["connect", "connectTls", "startTls"].includes(propName(node));
      const navNet = og === "navigator" && propName(node) === "sendBeacon";
      const globNet = og && GLOBAL_OBJ.has(og);
      if (!denoNet && !navNet && !globNet) return;
      if (isMember(parent) && parent.object === node) {
        const up = parentNode(parent);
        if (!(isCall(up) && up.callee === parent && ["bind", "call", "apply"].includes(propName(parent) ?? ""))) return;
      }
    }
    if (!keyConfined()) escape(node);
  };
  const keyEscapeSweep = (node) => {
    if (node.type === "Identifier" || isMember(node)) return netRefSink(node);
    otherKeySink(node);
    if (node.type === "AssignmentExpression") return;
    const helper = enclosingFunction(node);
    const envs = isHelperFn(helper) ? envsOf(helper) : [];
    const u = isCall(node) ? unroll(node) : null;
    for (const env of envs.length ? envs : [null]) {
      const cv = evaluate(unwrap(node.callee), env);
      const rv = u?.root ? evaluate(u.root, env) : [];
      if ([...cv, ...rv].some((v) => REMOTE_KINDS.has(v.k) && UNMODELLED_PG.test(String(v.spec ?? "")))) {
        FA.touchesPrivileged = true;
        partial("postgres-call-not-read", node);
      }
      if (cv.some((v) => v.k === "remote" || v.k === "remoteResult")) escapeCheck(node, env);
    }
  };

  const recordCalls = () => {
    const sweepEscapes = anyPrivateClient();
    const keySweepNodes = [];
    for (const mod of mods.values()) {
      const parents = mod.scopes.parents;
      // Each T1 site remembers the records and reading limits its own call produced (the ledger's disposition).
      const visitTracked = (node) => {
        const callsBefore = FA.calls.length;
        const partialBefore = FA.partial.length;
        const sitesBefore = FA.touchSites.length;
        const r = visit(node);
        for (const s of FA.touchSites.slice(sitesBefore)) {
          s.records = FA.calls.slice(callsBefore).map((c) => c.id);
          s.limits = FA.partial.slice(partialBefore).map((p) => p.reason);
        }
        return r;
      };
      const visit = (node) => {
        // Every dynamic import, even one whose value is never used: loading local code runs it.
        if (node.type === "ImportExpression") dynamicImport(node.source, node);
        else if (isCall(node) && node.callee?.type === "Import") dynamicImport(node.arguments[0], node);
        // Writes of a privileged client into an object property: we can't follow aliasing through mutable objects.
        if (node.type === "AssignmentExpression" && isMember(node.left) && evaluate(node.right).some((v) => v.k === "client" && v.client.privilege !== "public")) partial("client-stored-in-object", node);
        if (node.type === "TaggedTemplateExpression") {
          const tag = evaluate(node.tag);
          // sql`...` on postgres.js, and conn.queryObject`...` / conn.queryArray`...` on deno-postgres (H3-7).
          for (const t of tag) if ((t.k === "client" && t.client.kind === "postgres") || (t.k === "clientMethod" && t.client.kind === "postgres" && SQL_METHODS.has(t.m))) FA.calls.push({ id: FA.calls.length, node, env: null, where: where(node), file: mod.path, line: node.loc?.start.line ?? 0, client: t.client, op: "sql", table: null, rpc: null, filters: [], payload: null, select: null, admin: null, storage: null, steps: [], sqlValues: node.quasi.expressions });
          return;
        }
        if (sweepEscapes && (isCall(node) || node.type === "NewExpression") && node.callee?.type !== "Import") clientEscapeCheck(node);
        if ((isCall(node) || node.type === "NewExpression") && node.callee?.type !== "Import") keySweepNodes.push(node);
        if (node.type === "AssignmentExpression" && isMember(node.left)) keySweepNodes.push(node);
        if ((node.type === "Identifier" && NET_REF.has(node.name)) || (isMember(node) && NET_REF.has(propName(node) ?? ""))) keySweepNodes.push(node);
        if (!isCall(node) || !isOuterCall(node, parents)) return;
        const recordsBefore = FA.calls.length;
        let { root, steps } = unroll(node);
        // T1 (the ledger, 30 Nov 2026): a call whose chain has a database-shaped step anywhere, or that goes to a
        // Supabase API path, is a privileged touch point whether or not its client is followed.
        const shaped = syntacticShape(node);
        if (shaped) touchSite(node, shaped);
        const calleeNode = unwrap(node.callee);
        if (!root || !steps.length) {
          // fetch(url, { headers: { apikey: key } }) to the REST or admin API: a raw privileged call. Also an alias of
          // globalThis.fetch, and a client method kept in a variable (const del = storage.deleteBucket.bind(storage)).
          const cv = evaluate(calleeNode);
          if (cv.some((v) => v.k === "fetchFn")) rawFetch(node);
          else if (cv.some((v) => v.k === "httpLib")) httpLibCall(node, node.arguments, []);
          else methodValueCall(node, cv, node.arguments);
          unfollowed(node, shaped, recordsBefore, cv);
          return;
        }
        // globalThis.fetch(...), window.fetch(...), fetch.call(null, ...), method.call(storage, ...) (30 Nov 2026).
        if (steps.length <= 2) {
          const cv = evaluate(calleeNode);
          if (cv.some((v) => v.k === "fetchFn")) {
            rawFetch(node);
            unfollowed(node, shaped, recordsBefore, cv);
            return;
          }
          if (cv.some((v) => v.k === "bound")) {
            methodValueCall(node, cv, node.arguments);
            if (FA.calls.length > recordsBefore) return;
          }
        }
        // pg: client.query(text, params) / pool.query(...)
        let roots = evaluate(root);
        // axios.delete(url, config), ky.get(url, opts), superagent.delete(url).set("apikey", key) (H4-10).
        if (roots.some((v) => v.k === "httpLib")) {
          httpLibCall(node, steps[0].args, steps.slice(1));
          return;
        }
        const rootsAll = roots;
        // db.admin().from(...) / Db.admin().from(...): the client is made part-way along the chain, by a method of a
        // local object or class. Re-root the chain at the first step that gives a client (H1-12).
        if (!roots.some(isRecordRoot) && !roots.some((v) => v.k === "param") && steps.some((st) => st.method === "from" || st.method === "rpc")) {
          for (let i = 0; i < steps.length - 1; i++) {
            const v = evaluate(steps[i].node);
            if (v.some(isRecordRoot)) {
              root = steps[i].node;
              steps = steps.slice(i + 1);
              roots = v;
              break;
            }
          }
        }
        // A query or bucket handle kept in a variable and continued later (let q = db.from("t").update(x);
        // q = q.eq("id", id); const b = db.storage.from("x"); b.remove([p])): the steps are joined onto the chain
        // that made the handle. A handle we can't join is a reading limit, never skipped (H1-7).
        let joined = null;
        if (unwrap(root)?.type === "Identifier" && !roots.some(isRecordRoot)) {
          const j = joinHandle(root, node, 0).filter((x) => ["from", "rpc", "schema"].includes(x.steps[0]?.method) && evaluate(x.root).some(isRecordRoot));
          if (j.length) joined = j;
        }
        // A handle whose value remembers the chain that made it (a query or bucket handed over, kept in a container,
        // returned by a helper): its steps are joined onto that chain (30 Nov 2026).
        if (!joined) {
          const j = originJoins(roots);
          if (j.length) joined = j;
        }
        if (!joined && roots.some((v) => (v.k === "query" || v.k === "bucket") && v.client && v.client.privilege !== "public")) partial("query-built-in-steps", node);
        roots = roots.filter((v) => v.k !== "query" && v.k !== "bucket");
        if (roots.some((v) => v.k === "param")) {
          const fnNode = enclosingFunction(root);
          const sites = fnNode ? callSitesOf(fnNode) : [];
          for (const site of sites) {
            const env = envForSite(fnNode, site);
            const r2 = evaluate(root, env).filter((v) => v.k !== "param");
            buildRecord(node, r2, steps, env);
            // del(admin.from("orders"), id) with q.delete().eq("id", id) inside: the handle passed in (h1-7.d).
            for (const j of originJoins(r2)) buildRecord(node, evaluate(j.root, j.env), [...j.steps, ...steps], env);
            for (const v of r2) if (v.k === "client" && SQL_METHODS.has(steps[0]?.method) && v.client.kind === "postgres") FA.calls.push(sqlRecord(node, v.client, env, mod));
          }
          roots = roots.filter((v) => v.k !== "param");
        }
        // A client made by code we don't read (a remote helper, an import that couldn't be resolved): we can't tell
        // which key it holds, so a database call through it is a partial read whatever else the function does.
        // Any other method of a secret- or unknown-key Postgres client (sql.begin(cb), a driver call we don't model)
        // may run SQL we can't see: a reading limit, never silence (H3-7).
        if (roots.some((v) => v.k === "client" && v.client.kind === "postgres" && v.client.privilege !== "public") && !SQL_METHODS.has(steps[0]?.method) && !PG_HARMLESS.has(steps[0]?.method)) partial("postgres-call-not-read", node);
        // (round 10) client.functions.invoke(name, { body }) on a secret- or unknown-key client calls another edge
        // function with the key: the same request as fetch(<project>/functions/v1/<name>) with that key, which is an
        // unclassified secret-key request whose body is read for request values. A function that trusts its caller's
        // service key would act on whatever id the body carries.
        const fnsRoot = unwrap(root);
        if (isMember(fnsRoot) && propName(fnsRoot) === "functions" && steps[0]?.method === "invoke") {
          const cl = evaluate(fnsRoot.object).find((v) => v.k === "client" && v.client.privilege !== "public" && v.client.kind !== "postgres");
          if (cl) {
            FA.touchesPrivileged = true;
            partial("secret-key-request-unclassified", node);
            const a = steps[0].args ?? [];
            FA.calls.push({ id: FA.calls.length, node, env: null, where: where(node), file: modOfNode.get(node)?.path ?? null, line: node.loc?.start.line ?? 0, client: cl.client, op: "fetch.unknown", table: null, rpc: null, filters: [], payload: null, select: null, admin: null, storage: null, steps: [], urlNode: a[0] ?? null, initNode: a[1] ?? null, bodyNodes: a[1] ? [a[1]] : [] });
            return;
          }
        }
        // An API path in an argument (logging a URL) is a T1 site, not a client chain: unfollowed() decides it.
        const dbCall = clientCallShape(root, steps) || shaped === "chain";
        if (dbCall && roots.some((v) => v.k === "remoteResult" || v.k === "remote")) partial("remote-helper-client", node);
        // (An import the loader couldn't follow already has its own reading limit; this is a module that was read
        // but doesn't export the name.)
        if (dbCall && roots.some((v) => v.k === "unresolvedImport" && v.missing)) partial("import-name-missing", node);
        // A database-shaped call whose client we couldn't follow at all (made in code we don't model): we can't tell
        // which key it holds (H1-12).
        // (30 Nov 2026: any unknown root, not only all of them; ROOT-CAUSE 3.3.4.)
        if (dbCall && roots.some((v) => v.k === "unknown")) partial("client-not-followed", node);
        // Inside a local helper with parameters (not a handler): one record per call site, so values passed in
        // (setRole(body.uid)) are read where they come from. A helper nobody calls gets one record with no env.
        const helper = enclosingFunction(node);
        const envs = isHelperFn(helper) ? envsOf(helper) : [];
        for (const env of envs.length ? envs : [null]) {
          for (const v of roots) if (v.k === "client" && v.client.kind === "postgres" && SQL_METHODS.has(steps[0]?.method)) FA.calls.push(sqlRecord(node, v.client, env, mod));
          buildRecord(node, roots, steps, env);
          for (const j of joined ?? []) buildRecord(node, evaluate(j.root, j.env !== undefined ? j.env : env), [...j.steps, ...steps], env);
        }
        // A database-shaped call that gave no record at all (Hunt round 2, H2-7): its client arrived some way we don't
        // follow, such as a parameter no call site binds (a handler wrapper, a callback helper, a factory closure) or a
        // context store we couldn't resolve. Which key it holds is unknown, so the read is partial. Roots that already
        // have their own reading limit (unknown, remote, an unresolved import, a query handle) aren't counted twice, and
        // a parameter of a function nobody calls or passes on is dead code.
        if (dbCall && FA.calls.length === recordsBefore && rootsAll.some((v) => untracedRoot(v))) partial("client-not-followed", node);
        unfollowed(node, shaped, recordsBefore, rootsAll, steps);
      };
      const callsComplete = walkNodes(mod.ast.program, visitTracked);
      if (!callsComplete) partial("analysis-budget", mod.ast.program);
    }
    // After every call is recorded, so rows of an inline query are known as rows (queryRows reads FA.calls).
    for (const node of keySweepNodes) keyEscapeSweep(node);
  };
  const isRecordRoot = (v) => v.k === "client" || v.k === "adminNs" || v.k === "adminMethod" || v.k === "storageNs";
  // (30 Nov 2026) "unknown" is no longer a traced root: a database-shaped call on it is a reading limit (ROOT-CAUSE 3.3.4).
  const TRACED_ROOTS = new Set(["client", "adminNs", "adminMethod", "storageNs", "query", "bucket", "remote", "remoteResult", "unresolvedImport"]);
  const untracedRoot = (v) => {
    if (TRACED_ROOTS.has(v.k)) return false;
    if (v.k === "param") return !!v.binding?.fnNode && (sitesOf(v.binding.fnNode).length > 0 || usedAsValue(v.binding.fnNode));
    return true;
  };
  // The chains that made a handle: the binding's initialiser and every re-assignment that doesn't build on the
  // handle itself; re-assignments that do (q = q.eq(...)) add their steps, except the call being recorded (skip).
  // [{ root, steps }]; [] if unknown.
  const joinHandle = (rootNode, skip, level) => {
    const r = unwrap(rootNode);
    if (level > 3 || r?.type !== "Identifier") return [];
    const b = bindingOf(r);
    if (!b) return [];
    if (!["const", "let", "var"].includes(b.kind) || b.path?.length) return [];
    const self = (x) => unwrap(x)?.type === "Identifier" && bindingOf(unwrap(x)) === b;
    const bases = [];
    const extra = [];
    for (const src of [b.init, ...b.assignments]) {
      if (!src || unwrap(src) === skip) continue;
      const u = unroll(src);
      if (!u.root) return [];
      if (self(u.root)) extra.push(...u.steps);
      else if (u.steps.length) bases.push(u);
      else if (unwrap(u.root)?.type === "Identifier") bases.push(...joinHandle(u.root, skip, level + 1));
      else return [];
    }
    return bases.map((u) => ({ root: u.root, steps: [...u.steps, ...extra] }));
  };
  const sqlRecord = (node, client, env, mod) => ({ id: FA.calls.length, node, env, where: where(node), file: mod.path, line: node.loc?.start.line ?? 0, client, op: "sql", table: null, rpc: null, filters: [], payload: null, select: null, admin: null, storage: null, steps: [], sqlValues: node.arguments });

  // new Request(url, init) / new Headers({...}), written inline or kept in a const (H4-10).
  const newOf = (node, name, level = 0) => {
    const x = unwrap(node);
    if (!x || level > 3) return null;
    if (x.type === "NewExpression" && x.callee?.type === "Identifier" && x.callee.name === name) return x;
    if (x.type === "Identifier") {
      const b = bindingOf(x);
      if (b && b.kind === "const" && !b.path?.length && b.init) return newOf(b.init, name, level + 1);
    }
    return null;
  };
  // Where a request goes: a Supabase API Rolelock names, "other" (a literal non-Supabase host, or a URL built only from
  // environment names that don't say SUPABASE), or null when it can't be told.
  const urlTarget = (urlVals) => {
    const text = urlVals.map((v) => (v.k === "lit" ? String(v.value) : v.k === "str" ? v.text : "")).join(" ");
    if (text.includes("/auth/v1/admin")) return "auth-admin";
    if (text.includes("/rest/v1") || text.includes("/graphql/v1")) return "rest";
    if (text.includes("/storage/v1")) return "storage";
    // Another host: every string the URL can be starts with a literal non-Supabase origin ("other"), or with an
    // environment value whose name doesn't mention Supabase ("other-env": the name proves nothing, so a request that
    // carries the Supabase secret key there is still recorded). A template's literal text is in v.text (its parts are
    // only the ${...} values), so `https://api.example.invalid/v1/${id}` counts too. Taint values are skipped.
    const HOST = /^https?:\/\/[^/]*$|^https?:\/\/[^/]+\//i;
    const leadOther = (v) => {
      if (v.k === "lit") return HOST.test(String(v.value)) && !/supabase/i.test(String(v.value));
      if (v.k === "env") return !/SUPABASE/i.test(String(v.name)) && "env";
      if (v.k !== "str") return null;
      if (HOST.test(v.text)) return !/supabase/i.test(v.text);
      // A template that starts with literal text that isn't an origin: not another host.
      if (v.text.includes("${}") && !v.text.startsWith("${}")) return false;
      // `${base}/...` or base + "/...": the first value decides.
      const p0 = v.parts[0];
      return p0 && p0.k !== "str" ? leadOther(p0) : null;
    };
    const leads = urlVals.filter((v) => v.k === "lit" || v.k === "str" || v.k === "env").map(leadOther);
    if (leads.length && leads.every((x) => x === true || x === "env")) return leads.includes("env") ? "other-env" : "other";
    return null;
  };
  // A request with the secret key (or a key from an environment name Rolelock doesn't know) whose target can't be
  // named is recorded as fetch.unknown with its URL and options as sinks, and is a reading limit: never silence.
  const recordHttp = (node, target, key, urlNode, initNode, bodyNodes = []) => {
    const client = clientValue(node, { kind: "raw-fetch", ...key }).client;
    if (client.privilege !== "public") FA.touchesPrivileged = true;
    if (target === "unknown") partial("secret-key-request-unclassified", node);
    FA.calls.push({ id: FA.calls.length, node, env: null, where: where(node), file: modOfNode.get(node)?.path ?? null, line: node.loc?.start.line ?? 0, client, op: `fetch.${target}`, table: null, rpc: null, filters: [], payload: null, select: null, admin: null, storage: null, steps: [], urlNode: urlNode ?? null, initNode: initNode ?? null, bodyNodes });
  };
  // The Supabase secret key itself (an env name that says Supabase or service role, or a literal Supabase secret key),
  // not another service's secret (STRIPE_SECRET_KEY) sent to that service.
  const supabaseSecret = (k) => {
    if (k?.privilege !== "secret") return false;
    if (k.keySource?.kind !== "env") return true;
    return /SUPABASE|SERVICE_ROLE|(^|_)SB_/i.test(String(k.keySource.name ?? ""));
  };
  const keyOfHeaders = (hvs, extra = []) => {
    let key = null;
    for (const hv of hvs) {
      const hk = headerKey(hv, 0);
      const k = hk.secret ?? hk.unknown ?? null;
      if (k && (!key || k.privilege === "secret")) key = k;
    }
    for (const vals of extra) {
      const k = keyFrom(vals.flatMap((v) => (v.k === "str" ? v.parts : [v])));
      if (k.keySource?.kind !== "unknown" && (k.privilege === "secret" || (!key && k.privilege === "unknown"))) key = k;
    }
    return key;
  };
  const headersOf = (objVal) => {
    const hp = objVal?.props.get("headers");
    if (!hp) return null;
    const hv = evaluate(hp.node, hp.env).find((v) => v.k === "obj");
    if (hv) return hv;
    const h = newOf(hp.node, "Headers");
    return h?.arguments[0] ? evaluate(h.arguments[0]).find((v) => v.k === "obj") ?? null : null;
  };
  const httpLibCall = (node, args, rest) => {
    let urlNode = args.find((a) => a && unwrap(a)?.type !== "ObjectExpression") ?? null;
    const objNodes = args.filter((a) => a && a !== urlNode);
    const hvs = [];
    for (const o of objNodes) {
      const v = evaluate(o).find((x) => x.k === "obj");
      const hv = headersOf(v);
      if (hv) hvs.push(hv);
      const u = v?.props.get("url");
      if (!urlNode && u) urlNode = u.node;
    }
    const extra = [];
    for (const st of rest) {
      const name = firstLit(st.args[0] ? evaluate(st.args[0]) : []);
      if (st.method === "set" && typeof name === "string" && /^(apikey|authorization)$/i.test(name) && st.args[1]) extra.push(evaluate(st.args[1]));
    }
    const key = keyOfHeaders(hvs, extra);
    let target = urlTarget(urlNode ? evaluate(urlNode) : []);
    if (target === "other") return;
    if (target === "other-env") {
      if (!supabaseSecret(key)) return;
      target = "unknown";
    }
    if (!target) {
      if (!key) return;
      target = "unknown";
    }
    recordHttp(node, target, key ?? { privilege: "unknown", keySource: { kind: "unknown" } }, urlNode, null, [...objNodes, ...rest.flatMap((st) => st.args)]);
  };

  const rawFetch = (node) => {
    let urlArg = node.arguments[0] ?? null;
    let initArg = node.arguments[1] ?? null;
    const reqNew = newOf(urlArg, "Request");
    if (reqNew) {
      urlArg = reqNew.arguments[0] ?? null;
      initArg = initArg ?? reqNew.arguments[1] ?? null;
    }
    const urlVals = urlArg ? evaluate(urlArg) : [];
    let target = urlTarget(urlVals);
    const init = initArg ? evaluate(initArg).find((v) => v.k === "obj") : null;
    const hv = headersOf(init);
    if (target === "other") {
      // (30 Nov 2026, review) The Supabase secret key sent to a host that is not the project's (a proxy, a webhook):
      // what that host does with it is unknown, a privileged escape like a library call.
      // The URL and the headers are read in full. The rest of the request (a body built from rows) is read too unless
      // the key never leaves createClient (keyConfined), when only a row stored by other code could carry it.
      const hp = init?.props?.get("headers") ?? null;
      const parts = keyConfined() ? [[urlArg, null], ...(hp ? [[hp.node, hp.env]] : init ? [] : [[initArg, null]])] : (node.arguments ?? []).map((a) => [a, null]);
      if (parts.some(([a, e]) => a && secretInside(a.type === "SpreadElement" ? a.argument : a, e, node, keyConfined()))) escape(node);
      return;
    }
    if (target === "other-env") {
      // A base URL from an environment name that doesn't say Supabase, with the Supabase secret key: may well be the
      // project's own URL under another name, so it is NOT CHECKED, never silence.
      const k = keyOfHeaders(hv ? [hv] : []);
      if (!supabaseSecret(k)) return;
      return recordHttp(node, "unknown", k, urlArg, initArg);
    }
    if (!target) {
      // The headers are read before giving up on the URL (H4-10): a URL object, an unknown endpoint.
      const k = keyOfHeaders(hv ? [hv] : []);
      if (!k) return;
      return recordHttp(node, "unknown", k, urlArg, initArg);
    }
    let key = { privilege: "unknown", keySource: { kind: "unknown" } };
    for (const name of ["apikey", "Authorization", "authorization"]) {
      const p = hv?.props.get(name);
      if (!p) continue;
      const vals = evaluate(p.node, p.env);
      const flat = vals.flatMap((v) => (v.k === "str" ? v.parts : [v]));
      const k = keyFrom(flat);
      if (k.privilege === "secret" || (key.privilege === "unknown" && k.privilege !== "unknown")) key = k;
    }
    recordHttp(node, target, key, urlArg, initArg);
  };

  const payloadKeys = (node, env) => {
    if (!node) return [];
    const vals = evaluate(node, env);
    const keys = [];
    for (const v of vals) {
      if (v.k === "obj") for (const [k, p] of v.props) keys.push({ key: k, node: p.node, env: p.env });
      if (v.k === "obj" && v.spreadTaint) keys.push({ key: "*", node, env, spread: true });
      if (v.k === "taint") keys.push({ key: "*", node, env, spread: true });
      if (v.k === "array") for (const part of v.parts) if (part.k === "obj") for (const [k, p] of part.props) keys.push({ key: k, node: p.node, env: p.env });
    }
    return keys;
  };

  readClientsUpFront();
  recordCalls();

  // Identities and verifications are created when their call is evaluated. Evaluate each candidate call once now,
  // so FA.identities and FA.verifications list every one up front, not only those a rule happened to touch.
  const IDENTITY_OR_VERIFY = new Set(["getUser", "getClaims", "constructEvent", "constructEventAsync", "verify", "jwtVerify"]);
  for (const mod of mods.values()) {
    const complete = walkNodes(mod.ast.program, (node) => {
      if (!isCall(node)) return;
      const callee = unwrap(node.callee);
      const name = isMember(callee) ? propName(callee) : callee.type === "Identifier" ? callee.name : null;
      if (!name || !IDENTITY_OR_VERIFY.has(name)) return;
      // (changed for Check C) inside a local helper with parameters, read once per call site, so a token taken
      // from the handler's req (passed in) is recognised as the Authorization header.
      const helper = enclosingFunction(node);
      const envs = isHelperFn(helper) ? envsOf(helper) : [];
      if (envs.length) for (const env of envs) evaluate(node, env);
      else evaluate(node);
    });
    if (!complete) partial("analysis-budget", mod.ast.program);
  }

  // ---------- fail-closed checks for identities and verifications ----------
  // Function declarations so they are hoisted: identities can be created lazily, while a rule evaluates a value.
  function parentsOf(node) {
    return modOfNode.get(node)?.scopes.parents;
  }
  function statementOf(node) {
    const parents = parentsOf(node);
    let cur = node;
    let p = parents?.get(cur);
    while (p && !(p.type === "BlockStatement" || p.type === "Program" || p.type === "SwitchCase")) {
      cur = p;
      p = parents.get(cur);
    }
    return { stmt: cur, block: p };
  }
  function testMentionsNames(test, names) {
    let hit = false;
    walkNodes(test, (x) => {
      if (x.type === "Identifier" && names.includes(x.name)) hit = true;
      if (isMember(x) && x.object.type === "Identifier" && names.includes(x.object.name)) hit = true;
    });
    return hit;
  }
  // A getUser result fails closed when a later statement in the same block exits on a test that reads it.
  // try { getUser } catch { return } does not prove a null user fails closed; only an explicit check does.
  function checkFailsClosed(id) {
    if (id.kind === "wrapper-user" || !id.node) return;
    const { stmt, block } = statementOf(id.node);
    const list = block?.body ?? block?.consequent ?? [];
    const i = list.indexOf(stmt);
    const names = id.bindings?.names ?? [];
    for (let j = i + 1; i >= 0 && j < list.length && names.length; j++) {
      const s = list[j];
      if (s.type === "IfStatement" && exits(s.consequent) && testMentionsNames(s.test, names)) {
        id.failsClosed = true;
        id.guard = { where: where(s), node: s };
        break;
      }
    }
  }
  for (const v of FA.verifications) {
    const parents = parentsOf(v.node);
    let p = parents?.get(v.node);
    while (p && p.type !== "TryStatement" && !isFunctionNode(p)) p = parents.get(p);
    if (p?.type === "TryStatement" && p.handler && exits(p.handler.body)) v.failsClosed = true;
    else if (!p || isFunctionNode(p)) v.failsClosed = true; // no try: a throw propagates and the request fails
    v.tryNode = p?.type === "TryStatement" ? p : null;
  }

  // ---------- query helpers for rules ----------
  // Rules ask this of the same node once per request value, so the answer is kept with the cached values it was made
  // from: values that weren't cached (a cycle, a handler registering) are read again, as before. Callers only read it.
  const taintLists = new WeakMap(); // cached values -> sources
  FA.taintOf = (node, call = null) => {
    if (!node) return [];
    const env = call?.env ?? null;
    const cached = () => nodeCache.get(env && env.size ? env : NO_ENV)?.get(node);
    const kept = taintLists.get(cached());
    if (kept) return kept;
    const vals = evaluate(node, env);
    const out = [];
    const seen = new Set();
    for (const v of vals) {
      const srcs = v.k === "taint" ? v.sources : v.k === "taintMethod" ? (v.asField ?? v.t).sources : v.k === "obj" && v.spreadTaint ? v.spreadTaint.sources : v.k === "decoded" ? [{ kind: "decoded-jwt", field: null, where: where(node), node }] : [];
      for (const s of srcs) {
        const k = `${s.kind}|${s.field}|${s.where}|${s.pick ?? ""}`;
        if (seen.has(k)) continue;
        seen.add(k);
        out.push({ kind: s.kind, field: s.field, where: s.where, ...(s.pick ? { pick: s.pick } : {}) });
      }
    }
    const from = cached();
    if (from) taintLists.set(from, out);
    return out;
  };
  // What kind of value is this? 'identity' (caller's id from a verified getUser), 'verified-event', 'literal', ...
  FA.valueKinds = (node, call = null) => [...new Set(evaluate(node, call?.env ?? null).map((v) => (v.k === "userField" ? `identity:${v.field}` : v.k)))];
  FA.identityOf = (node, call = null) => evaluate(node, call?.env ?? null).filter((v) => v.k === "userField" || v.k === "user").map((v) => v.identity).filter(Boolean);
  FA.isVerifiedEventValue = (node, call = null) => evaluate(node, call?.env ?? null).some((v) => v.k === "verifiedEvent");
  FA.guardsBefore = (node) => guardsBefore(node);
  FA.mentions = (exprNode, names) => testMentionsNames(exprNode, Array.isArray(names) ? names : [names]);
  FA.where = where;
  FA.evaluate = (node, call = null) => evaluate(node, call?.env ?? null);
  // (30 Nov 2026) provenance for the ledger (T2): classOf(value) and the query results inside a value.
  FA.classOf = (v) => classOf(v);
  FA.dbParts = (v) => dbParts(v);
  // (30 Nov 2026) Request values of the tests that pick which row of these query calls is in use at node (loopPickAt).
  FA.loopPickSources = (node, env, dbNodes) => {
    const t = node && dbNodes?.size ? loopPickAt(node, env ?? null, dbNodes) : null;
    return (t?.sources ?? []).map((s) => ({ kind: s.kind, field: s.field, where: s.where, ...(s.pick ? { pick: s.pick } : {}) }));
  };
  // (added for Check C) structure helpers. All read-only.
  //   parentOf(node)       the syntax-tree parent, or null
  //   bindingOf(ident)     the scope binding an identifier refers to ({ kind, name, declNode, path, init, assignments }), or null
  //   declaratorOf(node)   the VariableDeclarator whose value is this expression (through await, `as`, `!`), or null
  //   valueLeaves(node, call)  every leaf of a value, descending into object and array literals:
  //                        [{ key: 'a.b' | '*' (spread) | '' (the value itself), node, values }]
  FA.parentOf = (node) => (node ? parentsOf(node)?.get(node) ?? null : null);
  FA.bindingOf = (ident) => (ident?.type === "Identifier" ? bindingOf(ident) : null);
  FA.declaratorOf = (node) => {
    const parents = parentsOf(node);
    let cur = node;
    let p = parents?.get(cur);
    while (p && (p.type === "AwaitExpression" || p.type === "TSAsExpression" || p.type === "TSNonNullExpression" || p.type === "ParenthesizedExpression" || p.type === "TSSatisfiesExpression")) {
      cur = p;
      p = parents.get(cur);
    }
    return p?.type === "VariableDeclarator" && p.init === cur ? p : null;
  };
  FA.valueLeaves = (node, call = null, maxDepth = 4) => valueLeaves(node, call?.env ?? null, maxDepth);
  // (added for Check B) usesProperty(name): does any code in the function read a property called `name` other
  // than to show it (inside JSON.stringify, new Response, console.*)? A destructuring pattern that takes the key
  // counts as a use. Only names are compared, never text. Used to tell "reads the column to decide something"
  // from "selects the row and sends it back", the same line Check B draws for views (WHERE versus column list).
  let propUses = null;
  const OUTPUT_CALLS = new Set(["stringify", "log", "error", "warn", "info", "debug"]);
  const isOutputCall = (n) => {
    if (n.type === "NewExpression" && n.callee?.type === "Identifier" && n.callee.name === "Response") return true;
    if (n.type !== "CallExpression" && n.type !== "OptionalCallExpression") return false;
    const c = n.callee;
    if (!c || (c.type !== "MemberExpression" && c.type !== "OptionalMemberExpression")) return false;
    const obj = c.object?.type === "Identifier" ? c.object.name : null;
    const k = propName(c);
    return (obj === "JSON" && k === "stringify") || (obj === "console" && OUTPUT_CALLS.has(k)) || (k === "json" && (obj === "c" || obj === "ctx" || obj === "context"));
  };
  // Display only: the read reaches an output call through plain nesting (object, array, template, spread, `as`,
  // await, a member of it, or a ternary branch). A ternary test, a comparison, a logical operand, `!` or an argument
  // to any other call on the way is a decision, so it counts as a use even inside new Response(...).
  const DISPLAY_PASS = new Set(["ObjectProperty", "ObjectExpression", "ArrayExpression", "SpreadElement", "TemplateLiteral", "TSAsExpression", "TSNonNullExpression", "TSSatisfiesExpression", "ParenthesizedExpression", "AwaitExpression"]);
  const insideOutput = (mod, node) => {
    let cur = node;
    for (let i = 0; i < 200; i++) {
      const p = mod.scopes.parents.get(cur);
      if (!p || isFunctionNode(p)) return false;
      if (isOutputCall(p)) return (p.arguments ?? []).includes(cur);
      const pass = DISPLAY_PASS.has(p.type) || ((p.type === "MemberExpression" || p.type === "OptionalMemberExpression") && p.object === cur) || (p.type === "ConditionalExpression" && p.test !== cur) || (p.type === "ObjectProperty" && p.value === cur);
      if (!pass || (p.type === "ObjectProperty" && p.value !== cur)) return false;
      cur = p;
    }
    return false;
  };
  // (round 10) Code that reads keys it doesn't name (Object.values(p), Object.entries(p), for (k in p), p["ro" + "le"],
  // JSON.stringify(p).includes(...) in a decision) may decide on any column: every name counts as used.
  let anyKey = false;
  const KEY_WALKERS = new Set(["values", "entries", "keys", "getOwnPropertyNames", "ownKeys", "fromEntries"]);
  FA.usesProperty = (name) => {
    if (typeof name !== "string" || name.length > 63) return true;
    if (!propUses) {
      propUses = new Set();
      for (const mod of mods.values()) {
        walkNodes(mod.ast.program, (n, parent) => {
          if (n.type === "ForInStatement") anyKey = true;
          if ((n.type === "CallExpression" || n.type === "OptionalCallExpression") && (n.callee?.type === "MemberExpression" || n.callee?.type === "OptionalMemberExpression")) {
            const o = n.callee.object?.type === "Identifier" ? n.callee.object.name : null;
            const k = propName(n.callee);
            if ((o === "Object" || o === "Reflect") && KEY_WALKERS.has(k)) anyKey = true;
            if (o === "JSON" && k === "stringify" && parent && !insideOutput(mod, n) && ((parent.type === "MemberExpression" || parent.type === "OptionalMemberExpression") || parent.type === "BinaryExpression")) anyKey = true;
          }
          if ((n.type === "MemberExpression" || n.type === "OptionalMemberExpression") && n.computed) {
            const pr = n.property;
            if (pr && (pr.type === "BinaryExpression" || pr.type === "TemplateLiteral" || pr.type === "CallExpression")) anyKey = true;
          }
          if (n.type === "MemberExpression" || n.type === "OptionalMemberExpression") {
            const k = propName(n);
            if (typeof k === "string" && k.length <= 63 && !propUses.has(k) && !insideOutput(mod, n)) propUses.add(k);
          } else if (n.type === "ObjectPattern") {
            for (const pr of n.properties ?? []) {
              const k = pr.type === "ObjectProperty" ? (pr.computed ? (pr.key?.type === "StringLiteral" ? pr.key.value : null) : pr.key?.name ?? pr.key?.value) : null;
              if (typeof k === "string" && k.length <= 63) propUses.add(k);
            }
          }
        });
      }
    }
    return anyKey || propUses.has(name);
  };
  // (Round 12, 30 Nov 2026) gatesOnProperty(name): does the function decide whether to go on from a test that reads
  // a property, or a binding, with that name? The tests read: an `if` whose branch throws or returns
  // (`if (!profile || profile.generations_left <= 0) throw ...`), a `switch` with a case that returns or throws, a
  // ternary in a return (`return p.tokens > 0 ? run() : new Response(..., { status: 402 })`), and through a const
  // named in such a test (`const ok = p.tokens > 0; if (!ok) throw`). Names only, like usesProperty. Check B reads it
  // as "this function decides what the caller may do from that column" (a by-use privilege, like a policy).
  let gateNames = null;
  FA.gatesOnProperty = (name) => {
    if (typeof name !== "string" || name.length > 63) return false;
    if (!gateNames) {
      gateNames = new Set();
      const constReads = new Map(); // const name -> property and binding names its initialiser reads
      // A name read from the request (`const { email } = await req.json(); if (!email) throw`) is not a column the
      // function trusts: values with request taint are skipped.
      // Read from the binding's initialiser only (scope lookup, no value analysis, so nothing is cached here).
      const REQ_READS = new Set(["json", "formData", "text", "arrayBuffer", "blob", "searchParams", "param", "query", "header"]);
      const fromRequest = (n) => {
        let c = n;
        for (let i = 0; i < 12 && c && (c.type === "MemberExpression" || c.type === "OptionalMemberExpression"); i++) c = c.object;
        if (c?.type !== "Identifier") return false;
        const b = bindingOf(c);
        if (!b?.init) return false;
        let hit = false;
        walkNodes(b.init, (x) => {
          if (hit || (x !== b.init && isFunctionNode(x))) return false;
          if ((x.type === "MemberExpression" || x.type === "OptionalMemberExpression") && REQ_READS.has(propName(x))) hit = true;
        }, 2000);
        return hit;
      };
      const namesIn = (expr) => {
        const out = new Set();
        walkNodes(expr, (n) => {
          if (n !== expr && isFunctionNode(n)) return false;
          if (n.type === "MemberExpression" || n.type === "OptionalMemberExpression") {
            const k = propName(n);
            if (typeof k === "string" && k.length <= 63 && !fromRequest(n)) out.add(k);
          } else if (n.type === "Identifier" && n.name.length <= 63 && !fromRequest(n)) out.add(n.name);
        }, 5000);
        return out;
      };
      const tests = [];
      for (const mod of mods.values()) {
        walkNodes(mod.ast.program, (n) => {
          if (n.type === "VariableDeclarator" && n.id?.type === "Identifier" && n.init) constReads.set(n.id.name, namesIn(n.init));
          if (n.type === "IfStatement" && (exits(n.consequent) || (n.alternate && exits(n.alternate)))) tests.push(n.test);
          if (n.type === "SwitchStatement" && (n.cases ?? []).some((c) => (c.consequent ?? []).some((st) => exits(st)))) tests.push(n.discriminant);
          if (n.type === "ReturnStatement" && n.argument?.type === "ConditionalExpression") tests.push(n.argument.test);
        });
      }
      for (const t of tests) {
        for (const k of namesIn(t)) {
          gateNames.add(k);
          for (const k2 of constReads.get(k) ?? []) gateNames.add(k2);
        }
      }
    }
    return gateNames.has(name);
  };
  // The objects an array value holds, through nested arrays (flatMap's callback returning a .map, 30 Nov 2026).
  const arrayObjects = (v, level = 0, out = []) => {
    if (level > 3 || out.length > 20) return out;
    for (const p of v.parts ?? []) {
      if (p?.k === "obj") out.push(p);
      else if (p?.k === "array") arrayObjects(p, level + 1, out);
    }
    return out;
  };
  function valueLeaves(node, env, maxDepth) {
    const out = [];
    const stack = [{ key: "", node, env, depth: 0 }];
    while (stack.length && out.length < 200) {
      const cur = stack.pop();
      if (!cur.node) continue;
      const vals = evaluate(cur.node, cur.env);
      // expanded: the properties of an object value here are leaves of their own (the ledger reads them one by one).
      out.push({ key: cur.key, node: cur.node, env: cur.env, values: vals, expanded: cur.depth < maxDepth });
      if (cur.depth >= maxDepth) continue;
      const n = unwrap(cur.node);
      for (const v of vals) {
        if (v.k === "obj") {
          for (const [k, p] of v.props) if (p.node?.type !== "ObjectMethod") stack.push({ key: cur.key ? `${cur.key}.${k}` : k, node: p.node, env: p.env, depth: cur.depth + 1 });
        }
        // (Round 11, 30 Nov 2026) An array built in code (rows.map((x) => ({ owner: id, ... })), [a, b].concat(c)):
        // the objects it holds are read key by key like an array literal's elements, at element index 0. Before, only
        // a literal's elements were read, so an owner id from the request inside a .map callback's object was never a
        // sink and the call came out "no request value" (a holdout finder miss). An array literal is read below.
        if (v.k === "array" && n.type !== "ArrayExpression") {
          const base = cur.key ? `${cur.key}.0` : "0";
          for (const part of arrayObjects(v)) for (const [k, p] of part.props) if (p.node?.type !== "ObjectMethod") stack.push({ key: `${base}.${k}`, node: p.node, env: p.env, depth: cur.depth + 2 });
        }
      }
      // An array literal: its elements, each read on its own.
      if (n.type === "ArrayExpression") n.elements.forEach((e, i) => e && stack.push({ key: cur.key ? `${cur.key}.${i}` : String(i), node: e.type === "SpreadElement" ? e.argument : e, env: cur.env, depth: cur.depth + 1 }));
    }
    return out;
  }

  const guardsBefore = (node) => {
    const parents = parentsOf(node);
    if (!parents) return [];
    const out = [];
    let child = node;
    let p = parents.get(child);
    while (p) {
      const list = p.type === "BlockStatement" || p.type === "Program" ? p.body : p.type === "SwitchCase" ? p.consequent : null;
      if (list) {
        const idx = list.indexOf(child);
        for (let i = 0; i < idx; i++) {
          const s = list[i];
          if (s.type === "IfStatement" && exits(s.consequent)) out.push({ kind: "if-exit", test: s.test, node: s, where: where(s) });
          else if (s.type === "IfStatement" && s.alternate && exits(s.alternate)) out.push({ kind: "if-exit-else", test: s.test, negated: true, node: s, where: where(s) });
          else if (s.type === "TryStatement" && s.handler && exits(s.handler.body)) out.push({ kind: "try-exit", block: s.block, node: s, where: where(s) });
        }
      }
      if (p.type === "IfStatement" && (p.consequent === child || p.alternate === child)) out.push({ kind: "if-enclosing", test: p.test, negated: p.alternate === child, node: p, where: where(p) });
      if (p.type === "ConditionalExpression" && p.test !== child) out.push({ kind: "if-enclosing", test: p.test, negated: p.alternate === child, node: p, where: where(p) });
      if (p.type === "LogicalExpression" && p.operator === "&&" && p.right === child) out.push({ kind: "if-enclosing", test: p.left, negated: false, node: p, where: where(p) });
      child = p;
      p = parents.get(p);
    }
    return out;
  };

  // (added for Check C) A value at a secret-key call that comes from a parameter we couldn't follow: a callback
  // handed to another function (realtime, a library, a Promise) or a function passed around by name. Its caller
  // could pass a request value, so the function is partially read. A helper nobody uses is not flagged.
  const PRIVATE = new Set(["secret", "unknown"]);
  const valueNodesOf = (c) => [c.table?.node, c.rpc?.nameNode, c.rpc?.argsNode, c.payload?.node, c.storage?.bucketNode, c.urlNode, c.initNode, ...(c.filters ?? []).flatMap((f) => f.args ?? []), ...(c.admin?.args ?? []), ...(c.storage?.args ?? []), ...(c.sqlValues ?? [])].filter(Boolean);
  function usedAsValue(fnNode) {
    const p = parentNode(fnNode);
    if ((isCall(p) || p?.type === "NewExpression") && p.arguments.includes(fnNode)) return true;
    const mod = modOfNode.get(fnNode);
    const name = fnNode.type === "FunctionDeclaration" ? fnNode.id?.name : p?.type === "VariableDeclarator" && p.init === fnNode && p.id.type === "Identifier" ? p.id.name : null;
    if (!name || !mod) return !name ? p?.type !== "VariableDeclarator" : false;
    let found = false;
    walkNodes(mod.ast.program, (x) => {
      if (found) return false;
      if (x.type !== "Identifier" || x.name !== name || x === fnNode.id || (p?.type === "VariableDeclarator" && x === p.id)) return;
      const b = bindingOf(x);
      const refersHere = b && (b.fnNode === fnNode || b.init === fnNode);
      const px = parentNode(x);
      if (refersHere && !(isCall(px) && px.callee === x)) found = true;
    });
    return found;
  }
  const rootIdent = (n) => {
    let c = unwrap(n);
    for (let i = 0; i < 12 && isMember(c); i++) c = unwrap(c.object);
    return c?.type === "Identifier" ? c : null;
  };
  const untrackedWrites = (mod, b) => {
    const mine = (x) => x?.type === "Identifier" && x.name === b.name && bindingOf(x) === b;
    if (mod.scopes.memberWrites.some((w) => isMember(w.object) && mine(rootIdent(w.object)))) return true;
    let found = false;
    walkNodes(mod.ast.program, (x) => {
      if (found) return false;
      if (!isCall(x)) return;
      const callee = unwrap(x.callee);
      if (isMember(callee) && propName(callee) === "assign" && unwrap(callee.object)?.type === "Identifier" && unwrap(callee.object).name === "Object" && mine(unwrap(x.arguments[0]))) found = true;
    });
    return found;
  };
  // (30 Nov 2026) For the ledger (T2): the parameters, `this` values and context stores inside a value, and whether a
  // parameter belongs to a helper nothing calls or passes around (dead code: no caller can reach it).
  const handledParts = (v, level = 0, out = []) => {
    if (!v || level > 4 || out.length > 50) return out;
    if (v.k === "param" || v.k === "thisVal" || v.k === "ctxStore") out.push(v);
    else if (v.k === "array" || v.k === "str") for (const p of v.parts) handledParts(p, level + 1, out);
    else if (v.k === "obj") {
      for (const p of v.props.values()) if (p.node?.type !== "ObjectMethod") for (const x of evaluate(p.node, p.env)) handledParts(x, level + 1, out);
      for (const x of v.opaque ?? []) handledParts(x, level + 1, out);
    }
    return out;
  };
  FA.handledParts = (v) => handledParts(v);
  FA.deadParam = (v) => v?.k === "param" && !!v.binding?.fnNode && !(sitesOf(v.binding.fnNode).length > 0 || usedAsValue(v.binding.fnNode));
  for (const c of FA.calls) {
    if (!c.client || !PRIVATE.has(c.client.privilege)) continue;
    for (const vn of valueNodesOf(c)) {
      for (const leaf of valueLeaves(vn, c.env, 4)) {
        for (const v of leaf.values) {
          if (v.k === "ctxStore") partial("value-from-context-store", leaf.node);
          if (v.k === "thisVal") partial("this-value-not-followed", leaf.node);
          if (v.k !== "param" || !v.binding?.fnNode) continue;
          const fnNode = v.binding.fnNode;
          // A parameter still unbound here: its function is called in a way we couldn't follow (a callback, a
          // function passed by name, a spread argument). A helper nobody uses is dead code and not flagged.
          if (sitesOf(fnNode).length > 0 || usedAsValue(fnNode)) partial("callback-value-not-followed", leaf.node);
        }
        // An object changed in ways we don't track: nested writes (filter.a.b = x) or Object.assign(filter, ...).
        const ln = unwrap(leaf.node);
        if (ln?.type === "Identifier") {
          const b = bindingOf(ln);
          const mod = modOfNode.get(ln);
          if (b && mod && untrackedWrites(mod, b)) partial("value-built-by-property-writes", leaf.node);
        }
      }
    }
  }

  // ---------- reading limits only matter when a privileged client is involved ----------
  if (!FA.handlers.length && loaded.entry) partial("handler-unrecognised", entryMod?.ast?.program ?? null);
  FA.touchesPrivileged = FA.touchesPrivileged || FA.clients.some((c) => c.privilege === "secret" || c.privilege === "unknown");
  FA.readLimits = FA.partial;
  // Local code that wasn't read (a missing entry file, an unresolved or out-of-folder import, a file too complex to
  // walk) could hold the secret-key client itself, so those limits always count. Only limits about how a client we
  // did read is used are dropped when no secret or unknown-privilege client was found.
  // remote-helper-client, dynamic-import and analysis-depth always count: each can hide the secret-key client itself.
  const ONLY_IF_PRIVILEGED = new Set(["handler-unrecognised", "dynamic-property-on-client", "client-passed-to-library", "client-stored-in-object", "analysis-budget", "query-built-in-steps"]);
  FA.partial = FA.touchesPrivileged ? FA.partial : FA.partial.filter((p) => !ONLY_IF_PRIVILEGED.has(p.reason));
  // (30 Nov 2026, ledger refinements) A depth cut in a function with nothing of Supabase or a database in its code:
  // service-role rights need the key or a database login, and the code as written names neither (noDatabaseCode reads
  // the text itself, never evaluate(), whose depth cut is what this is about). Then the cut can't hide the secret-key
  // client and analysis-depth is dropped. Any other reading limit, any client, call, touch point or escape keeps it.
  if (!FA.touchesPrivileged && !FA.clients.length && !FA.calls.length && !FA.touchSites.length && !FA.escapes.length && FA.partial.length && FA.partial.every((p) => p.reason === "analysis-depth") && noDatabaseCode(loaded)) {
    FA.depthCutWithoutDatabase = FA.partial.length;
    FA.partial = [];
  }
  return FA;
}

// Does any loaded module name Supabase or a database, or read anything the key or a database URL could live in? Read
// from the syntax alone (never through evaluate(), whose depth cut is the question). (30 Nov 2026, review) An env
// variable can hold the service-role key and the admin API URL under any name (ADMIN_KEY, USERS_URL), and a URL path
// can be built from pieces no text test matches, so names and text can't prove the key absent. Now any env access at
// all counts (Deno.env, process, import.meta, a global object, Deno used for anything but Deno.serve), and so do a file
// or KV read, an import of Supabase or a database package, text naming Supabase or a key, and a long token-shaped
// string (a key written into the code). What is left can't hold the key: the request is the caller's own.
const DB_TEXT = /supabase|service_?role|postgres|postgrest|sb_secret_|sb_publishable_|\/rest\/v1|\/auth\/v1|\/storage\/v1|\/functions\/v1|database_url|db_url|db_pass|pg_|_pg|eyJ[A-Za-z0-9_-]{10,}/i;
const DB_SPEC = /supabase|postgres|(^|[^a-z0-9])pg([^a-z0-9]|$)|mysql|prisma|drizzle|kysely|knex|sequelize|typeorm|neon|slonik|planetscale|libsql|mongo|sql/i;
const TOKEN_TEXT = /^[A-Za-z0-9_.+/=-]{32,}$/;
const FILE_OR_STORE = new Set(["readTextFile", "readTextFileSync", "readFile", "readFileSync", "openKv"]);
const ENV_GLOBALS = new Set(["process", "globalThis", "window", "self", "global"]);
// (round 10) A key can be written into the code in pieces no text test matches (character codes, short parts) and the
// project URL with it, so the text can't prove the key absent. What service-role rights need besides the key is a
// request to the project: a function that names no way to send one (fetch, Request, a socket, XMLHttpRequest, a
// beacon) and imports no package (a package can send one) can't use the key, whatever its text holds.
const NET_NAMES = new Set(["fetch", "Request", "WebSocket", "WebSocketStream", "EventSource", "XMLHttpRequest", "navigator", "sendBeacon"]);
function noDatabaseCode(loaded) {
  for (const mod of loaded.modules.values()) {
    for (const imp of mod.imports?.values?.() ?? []) if (imp.kind !== "local" && imp.kind !== "data") return false;
    let ok = true;
    const done = walkNodes(mod.ast.program, (x, parent) => {
      if (!ok) return false;
      const t = x.type;
      if ((t === "ImportDeclaration" || t === "ExportNamedDeclaration" || t === "ExportAllDeclaration") && x.source && DB_SPEC.test(String(x.source.value))) ok = false;
      else if ((t === "StringLiteral" || t === "DirectiveLiteral") && (DB_TEXT.test(String(x.value)) || TOKEN_TEXT.test(String(x.value)))) ok = false;
      else if (t === "TemplateElement" && DB_TEXT.test(String(x.value?.cooked ?? x.value?.raw ?? ""))) ok = false;
      else if (t === "MetaProperty") ok = false;
      else if (t === "Identifier" && NET_NAMES.has(x.name)) ok = false;
      else if ((t === "ImportDeclaration" || t === "ExportNamedDeclaration" || t === "ExportAllDeclaration") && x.source && !/^\.{1,2}\//.test(String(x.source.value))) ok = false;
      else if (t === "ImportExpression" || t === "Import") ok = false;
      else if (t === "Identifier" && (FILE_OR_STORE.has(x.name) || x.name === "env" || ENV_GLOBALS.has(x.name))) ok = false;
      else if (t === "Identifier" && x.name === "Deno" && !(isMember(parent) && parent.object === x && !parent.computed && propName(parent) === "serve")) ok = false;
      else if (isMember(x) && propName(x) === "env") ok = false;
      return ok;
    });
    if (!done || !ok) return false;
  }
  return loaded.modules.size > 0;
}

function parseSelect(text) {
  if (typeof text !== "string") return null;
  if (text.length > 2000) return ["*"];
  const out = [];
  let depth = 0, cur = "";
  for (const ch of text) {
    if (ch === "(") depth++;
    if (ch === ")") depth--;
    if (ch === "," && depth === 0) {
      out.push(cur.trim());
      cur = "";
    } else cur += ch;
  }
  if (cur.trim()) out.push(cur.trim());
  return out.map((s) => {
    const alias = s.indexOf(":");
    const col = alias >= 0 ? s.slice(alias + 1) : s;
    const paren = col.indexOf("(");
    return (paren >= 0 ? col.slice(0, paren) : col).replace(/!.*$/, "").trim();
  });
}

// The functions to read: every folder under functions/, plus every [functions.<name>] with an `entrypoint`, which
// the Supabase CLI deploys even when it has no folder of its own (_Assumption_, not verified against the CLI source;
// reading it anyway can only add findings or NOT CHECKED).
export function functionNamesFor(project, config) {
  const names = new Set(project.functionNames);
  try {
    for (const [name, c] of config?.functions ?? []) if (c.entrypoints.length) names.add(name);
  } catch {
    // A config that can't be read here fails again inside each function's own read (analysis-error, NOT CHECKED).
  }
  return [...names].sort(compareBytes);
}

export function analyzeFunctions(project, files, config) {
  return functionNamesFor(project, config).map((name) => {
    try {
      return analyzeFunction(project, name, files, config);
    } catch {
      // One function that can't be read (too deep, too big) must not stop the others from being read. It is kept
      // as a partly read function, so the verdict is NOT CHECKED, never CLEAR. The message is dropped: it could
      // quote scanned text.
      return unreadFunction(project, name, config);
    }
  });
}

function unreadFunction(project, name, config) {
  let verifyJwt = { value: true, source: "default", overriddenBy: [] };
  try {
    if (config) verifyJwt = verifyJwtFor(config, name);
  } catch {
    // keep the default
  }
  const dir = `${project.root}/functions/${name}`;
  return { name, dir, entry: null, files: [], remoteImports: [], verifyJwt, handlers: [], clients: [], calls: [], identities: [], verifications: [], partial: [{ reason: "analysis-error", file: dir, line: 0 }], unparsed: [], touchesPrivileged: false };
}

export { children };
